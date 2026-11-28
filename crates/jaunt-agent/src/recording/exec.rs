use std::sync::Arc;
use std::time::SystemTime;

use jaunt_kube::{
    ChannelFrame, ChannelProtocol, ExecCast, ExecCastError, ExecStatus, RESIZE,
    parse_channel_message,
};
use jaunt_proto::ChildSessionKind;
use jaunt_record::{
    Clock as CastClock, MAX_MARKER_BYTES, MetadataOnly, RecordError, Recorder, RecorderConfig,
    SessionKind,
};
use serde_json::Value;

use super::session::{Concluded, End, MAX_COMMAND_BYTES, Recorded, Shared, bounded};
use crate::clock::unix_secs;

const DEFAULT_WIDTH: u16 = 80;
const DEFAULT_HEIGHT: u16 = 24;

pub(crate) struct ExecIdentity {
    pub(crate) session_id: String,
    pub(crate) user: String,
    pub(crate) started_at: SystemTime,
    pub(crate) kind: ChildSessionKind,
    pub(crate) tty: bool,
    pub(crate) record_input: bool,
    pub(crate) protocol: ChannelProtocol,
    pub(crate) command: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExecEnd {
    pub(crate) ended_at: SystemTime,
    pub(crate) status: ExecStatus,
    pub(crate) bytes_in: u64,
    pub(crate) bytes_out: u64,
    pub(crate) incomplete: bool,
}

pub(crate) struct ExecRecording {
    shared: Arc<Shared>,
    identity: ExecIdentity,
    node: String,
    cast_clock: Option<Box<dyn CastClock>>,
    cast: ExecCast,
    truncated: bool,
    done: bool,
}

impl ExecRecording {
    pub(super) fn new(
        shared: Arc<Shared>,
        mut identity: ExecIdentity,
        node: String,
        cast_clock: Box<dyn CastClock>,
    ) -> Self {
        identity.command = identity
            .command
            .take()
            .map(|command| bounded(command, MAX_COMMAND_BYTES));
        let cast = ExecCast::new(identity.protocol, identity.record_input);
        Self {
            shared,
            identity,
            node,
            cast_clock: Some(cast_clock),
            cast,
            truncated: false,
            done: false,
        }
    }

    pub(crate) fn casts(&self) -> bool {
        self.identity.tty
    }

    pub(crate) fn client_message(&mut self, message: &[u8]) {
        if !self.identity.tty || self.done {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let recorded = shared.record(|recorder| {
            if recorder.is_none() {
                if let Some((width, height)) = initial_size(self.identity.protocol, message) {
                    return self.open(recorder, width, height);
                }
                self.open(recorder, DEFAULT_WIDTH, DEFAULT_HEIGHT)?;
            }
            let recorder = recorder.as_mut().ok_or(RecordError::Finished)?;
            let applied = self.cast.client_message(recorder, message);
            self.absorb(applied)
        });
        self.settle(recorded);
    }

    pub(crate) fn server_message(&mut self, message: &[u8]) {
        if !self.identity.tty || self.done {
            return;
        }
        let shared = Arc::clone(&self.shared);
        let recorded = shared.record(|recorder| {
            if recorder.is_none() {
                self.open(recorder, DEFAULT_WIDTH, DEFAULT_HEIGHT)?;
            }
            let recorder = recorder.as_mut().ok_or(RecordError::Finished)?;
            let applied = self.cast.server_message(recorder, message);
            self.absorb(applied)
        });
        self.settle(recorded);
    }

    pub(crate) fn finish(mut self, end: ExecEnd) -> Concluded {
        self.done = true;
        let ended_at = u64::try_from(unix_secs(end.ended_at)).unwrap_or(0);
        let incomplete = end.incomplete || self.truncated;
        let shared = Arc::clone(&self.shared);
        let concluded = if self.identity.tty {
            shared.conclude(end.ended_at, incomplete, |recorder| {
                if recorder.is_none() {
                    self.open(recorder, DEFAULT_WIDTH, DEFAULT_HEIGHT)?;
                }
                let recorder = recorder.as_mut().ok_or(RecordError::Finished)?;
                self.cast
                    .finish_with_status(recorder, ended_at, end.status)
                    .map(|outcome| outcome.manifest)
                    .map_err(record_error)
            })
        } else {
            shared.conclude(end.ended_at, incomplete, |_| {
                Recorder::metadata_only(MetadataOnly {
                    session_id: self.identity.session_id.clone(),
                    kind: SessionKind::Exec,
                    node: self.node.clone(),
                    user: self.identity.user.clone(),
                    login: String::new(),
                    command: self.identity.command.clone(),
                    started_at: self.started_at(),
                    ended_at: Some(ended_at),
                    exit_status: end.status.exit_code(),
                    bytes_out: end.bytes_out,
                    bytes_in: end.bytes_in,
                })
            })
        };
        if concluded == (Concluded::Failed { first: true }) {
            recording_failed(&self.identity.session_id);
        }
        concluded
    }

    pub(crate) fn discard(mut self) {
        self.done = true;
        self.shared.end(End::Unused);
    }

    fn started_at(&self) -> u64 {
        u64::try_from(unix_secs(self.identity.started_at)).unwrap_or(0)
    }

    fn open(
        &mut self,
        recorder: &mut Option<Recorder>,
        width: u16,
        height: u16,
    ) -> Result<(), RecordError> {
        let clock = self.cast_clock.take().ok_or(RecordError::Finished)?;
        let config = RecorderConfig {
            session_id: self.identity.session_id.clone(),
            kind: SessionKind::Shell,
            node: self.node.clone(),
            user: self.identity.user.clone(),
            login: String::new(),
            command: None,
            started_at: self.started_at(),
            width,
            height,
            shell: String::new(),
            term: String::new(),
            record_input: self.identity.record_input,
        };
        let mut opened = Recorder::new(config, clock)?;
        opened.marker(&bounded(self.opening(), MAX_MARKER_BYTES))?;
        *recorder = Some(opened);
        Ok(())
    }

    fn opening(&self) -> String {
        let verb = self.identity.kind.as_str();
        match &self.identity.command {
            Some(command) => format!("{verb} {command}"),
            None => verb.to_owned(),
        }
    }

    fn absorb(&mut self, applied: Result<(), ExecCastError>) -> Result<(), RecordError> {
        match applied {
            Ok(()) => Ok(()),
            Err(ExecCastError::Record(error)) => Err(error),
            Err(error) => {
                if !self.truncated {
                    tracing::debug!(
                        target: "jaunt::agent",
                        session_id = self.identity.session_id.as_str(),
                        error = %error,
                        "an exec stream broke the channel rules; the recording is marked incomplete"
                    );
                }
                self.truncated = true;
                Ok(())
            }
        }
    }

    fn settle(&mut self, recorded: Recorded) {
        match recorded {
            Recorded::Kept => {}
            Recorded::Gone => self.done = true,
            Recorded::Failed { first } => {
                self.done = true;
                if first {
                    recording_failed(&self.identity.session_id);
                }
            }
        }
    }
}

impl Drop for ExecRecording {
    fn drop(&mut self) {
        if !self.done && self.shared.end(End::Failed) {
            recording_failed(&self.identity.session_id);
        }
    }
}

fn record_error(error: ExecCastError) -> RecordError {
    match error {
        ExecCastError::Record(error) => error,
        _ => RecordError::Finished,
    }
}

fn recording_failed(session_id: &str) {
    tracing::warn!(
        target: "jaunt::agent",
        event = "agent.kube.recording_dropped",
        session_id,
        reason = End::Failed.reason(),
        "the recording of this exec session was dropped"
    );
}

fn initial_size(protocol: ChannelProtocol, message: &[u8]) -> Option<(u16, u16)> {
    let Ok(ChannelFrame::Data {
        channel: RESIZE,
        payload,
    }) = parse_channel_message(protocol, message)
    else {
        return None;
    };
    let Ok(Value::Object(fields)) = serde_json::from_slice::<Value>(payload) else {
        return None;
    };
    let dimension = |name: &str| {
        let mut found = fields
            .iter()
            .filter(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value);
        let value = found.next()?;
        if found.next().is_some() {
            return None;
        }
        value
            .as_u64()
            .and_then(|number| u16::try_from(number).ok())
            .filter(|number| *number > 0)
    };
    Some((dimension("width")?, dimension("height")?))
}
