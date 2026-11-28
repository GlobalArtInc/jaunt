use std::io;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use hyper::upgrade::{OnUpgrade, Upgraded};
use hyper_util::rt::TokioIo;
use jaunt_kube::{
    CLOSE_SIGNAL, ChannelProtocol, Direction, EXEC_CHANNELS, ExecCast, ExecStatus, Received,
    ReceiverReader, STDIN, WsMessage, WsReader,
};
use jaunt_proto::ServiceOutcome;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::KubeLimits;
use super::child::{ChildLink, ExecTarget, LostRecording};
use super::upgrade::UpgradeLease;
use crate::clock::Clock;
use crate::recording::{Concluded, ExecEnd, ExecRecording};
use crate::runtime::events::EventSink;
use crate::runtime::handler::EndReason;

pub(super) struct ExecSide {
    pub(super) link: ChildLink,
    pub(super) target: ExecTarget,
    pub(super) recording: Option<ExecRecording>,
    pub(super) record_input: bool,
    pub(super) lost: Arc<LostRecording>,
}

pub(super) struct Splice {
    pub(super) client: OnUpgrade,
    pub(super) upstream: Upgraded,
    pub(super) lease: UpgradeLease,
    pub(super) exec: Option<ExecSide>,
    pub(super) channels: Option<ChannelProtocol>,
    pub(super) stopping: CancellationToken,
    pub(super) reason: EndReason,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) limits: KubeLimits,
    pub(super) events: EventSink,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ended {
    Closed,
    Idle,
    Stopped,
    UpstreamFailed,
    ProtocolError,
    NotHandedOver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pumped {
    Eof,
    ReadFailed(io::ErrorKind),
    WriteFailed(io::ErrorKind),
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Forward(usize),
    Swallow,
    Refuse,
}

trait Observe {
    fn observe(&mut self, bytes: &[u8]) -> Verdict;
}

#[derive(Default)]
struct Counts {
    up: AtomicU64,
    down: AtomicU64,
}

struct Activity(Mutex<SystemTime>);

impl Activity {
    fn touch(&self, now: SystemTime) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = now;
    }

    fn last(&self) -> SystemTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct TapState {
    session_id: String,
    truncated: AtomicBool,
    lagged: AtomicBool,
    swallowing: watch::Sender<bool>,
}

impl TapState {
    fn truncate(&self, side: &'static str, problem: &dyn std::fmt::Display) {
        if !self.truncated.swap(true, Ordering::AcqRel) {
            tracing::debug!(
                target: "jaunt::agent",
                session_id = self.session_id.as_str(),
                side,
                problem = %problem,
                "an exec stream broke the WebSocket rules; it is no longer read for the recording"
            );
        }
    }

    fn lag(&self) {
        if !self.lagged.swap(true, Ordering::AcqRel) {
            tracing::debug!(
                target: "jaunt::agent",
                session_id = self.session_id.as_str(),
                "the recorder of an exec session fell behind; frames are left out of the recording"
            );
        }
    }

    fn incomplete(&self) -> bool {
        self.truncated.load(Ordering::Acquire) || self.lagged.load(Ordering::Acquire)
    }
}

pub(super) struct Copied {
    pub(super) from_client: bool,
    pub(super) payload: Vec<u8>,
}

pub(super) struct Lane {
    messages: AtomicUsize,
    bytes: AtomicUsize,
    max_messages: usize,
    max_bytes: usize,
}

impl Lane {
    fn new(max_messages: usize, max_bytes: usize) -> Self {
        Self {
            messages: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            max_messages,
            max_bytes,
        }
    }

    fn reserve(&self, len: usize) -> bool {
        let counted = self
            .messages
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(1)
                    .filter(|total| *total <= self.max_messages)
            })
            .is_ok();
        if !counted {
            return false;
        }
        let sized = self
            .bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |held| {
                held.checked_add(len)
                    .filter(|total| *total <= self.max_bytes)
            })
            .is_ok();
        if !sized {
            self.messages.fetch_sub(1, Ordering::AcqRel);
        }
        sized
    }

    fn release(&self, len: usize) {
        self.messages.fetch_sub(1, Ordering::AcqRel);
        self.bytes.fetch_sub(len, Ordering::AcqRel);
    }

    #[cfg(test)]
    pub(super) fn held(&self) -> (usize, usize) {
        (
            self.messages.load(Ordering::Acquire),
            self.bytes.load(Ordering::Acquire),
        )
    }
}

pub(super) struct Lanes {
    pub(super) input: Lane,
    pub(super) output: Lane,
}

impl Lanes {
    fn of(&self, from_client: bool) -> &Lane {
        if from_client {
            &self.input
        } else {
            &self.output
        }
    }
}

pub(super) struct RecorderQueue {
    sender: mpsc::Sender<Copied>,
    lanes: Arc<Lanes>,
}

impl RecorderQueue {
    pub(super) fn new(limits: &KubeLimits) -> (Self, mpsc::Receiver<Copied>) {
        let capacity = limits
            .recorder_queue_messages
            .saturating_add(limits.recorder_input_messages)
            .clamp(1, tokio::sync::Semaphore::MAX_PERMITS);
        let (sender, receiver) = mpsc::channel(capacity);
        let lanes = Arc::new(Lanes {
            input: Lane::new(limits.recorder_input_messages, limits.recorder_input_bytes),
            output: Lane::new(limits.recorder_queue_messages, limits.recorder_queue_bytes),
        });
        (Self { sender, lanes }, receiver)
    }

    pub(super) fn lanes(&self) -> Arc<Lanes> {
        Arc::clone(&self.lanes)
    }

    pub(super) fn offer(&self, from_client: bool, payload: Vec<u8>) -> bool {
        let lane = self.lanes.of(from_client);
        let len = payload.len();
        if !lane.reserve(len) {
            return false;
        }
        if self
            .sender
            .try_send(Copied {
                from_client,
                payload,
            })
            .is_err()
        {
            lane.release(len);
            return false;
        }
        true
    }
}

struct ServerTap {
    reader: Option<WsReader>,
    status: Option<ExecCast>,
    queue: Option<Arc<RecorderQueue>>,
    state: Arc<TapState>,
}

impl Observe for ServerTap {
    fn observe(&mut self, bytes: &[u8]) -> Verdict {
        let Some(reader) = self.reader.as_mut() else {
            return Verdict::Forward(bytes.len());
        };
        let mut messages = Vec::new();
        if let Err(error) = reader.feed(bytes, &mut messages) {
            self.reader = None;
            self.state.truncate("server", &error);
        }
        for message in messages {
            let WsMessage::Binary(payload) = message else {
                continue;
            };
            if let Some(status) = self.status.as_mut()
                && let Err(error) = status.observe_status(&payload)
            {
                self.state.truncate("server", &error);
            }
            if let Some(queue) = &self.queue
                && !queue.offer(false, payload)
            {
                self.state.lag();
            }
        }
        Verdict::Forward(bytes.len())
    }
}

struct ClientTap {
    reader: Option<ReceiverReader>,
    queue: Option<Arc<RecorderQueue>>,
    record_input: bool,
    swallowing: bool,
    state: Arc<TapState>,
}

impl ClientTap {
    fn refuse(&self, problem: &'static str) -> Verdict {
        tracing::warn!(
            target: "jaunt::agent",
            session_id = self.state.session_id.as_str(),
            problem,
            "the input of an exec session cannot be recorded the way the API server reads it; the exec is ended"
        );
        self.state.truncate("client", &problem);
        Verdict::Refuse
    }

    fn swallow(&mut self) {
        self.swallowing = true;
        self.state.swallowing.send_replace(true);
    }

    fn queue(&self, channel: u8, payload: &[u8]) -> Result<(), Verdict> {
        let mut message = Vec::with_capacity(payload.len() + 1);
        message.push(channel);
        message.extend_from_slice(payload);
        let queued = self
            .queue
            .as_ref()
            .is_some_and(|queue| queue.offer(true, message));
        if queued {
            return Ok(());
        }
        if channel == STDIN {
            return Err(self.refuse("recorder_overflow"));
        }
        self.state.lag();
        Ok(())
    }

    fn flush(&self, pending: &mut Option<(u8, Vec<u8>)>) -> Result<(), Verdict> {
        match pending.take() {
            Some((channel, payload)) => self.queue(channel, &payload),
            None => Ok(()),
        }
    }
}

impl Observe for ClientTap {
    fn observe(&mut self, bytes: &[u8]) -> Verdict {
        if self.swallowing {
            return Verdict::Swallow;
        }
        let Some(reader) = self.reader.as_mut() else {
            return Verdict::Forward(bytes.len());
        };
        let mut received = Vec::new();
        let consumed = reader.feed(bytes, &mut received);
        let mut pending: Option<(u8, Vec<u8>)> = None;
        for item in received {
            match item {
                Received::Data { channel, payload } => {
                    if channel == STDIN && !self.record_input {
                        continue;
                    }
                    match pending.as_mut() {
                        Some((current, joined)) if *current == channel && channel == STDIN => {
                            joined.extend_from_slice(&payload);
                        }
                        _ => {
                            if let Err(verdict) = self.flush(&mut pending) {
                                return verdict;
                            }
                            pending = Some((channel, payload));
                        }
                    }
                }
                Received::Close { channel } => {
                    if let Err(verdict) = self.flush(&mut pending) {
                        return verdict;
                    }
                    let queued = self
                        .queue
                        .as_ref()
                        .is_some_and(|queue| queue.offer(true, vec![CLOSE_SIGNAL, channel]));
                    if !queued {
                        self.state.lag();
                    }
                }
                Received::End(end) => {
                    if let Err(verdict) = self.flush(&mut pending) {
                        return verdict;
                    }
                    self.swallow();
                    if !end.is_orderly() {
                        return self.refuse(end.as_str());
                    }
                    return Verdict::Forward(consumed);
                }
            }
        }
        if let Err(verdict) = self.flush(&mut pending) {
            return verdict;
        }
        Verdict::Forward(bytes.len())
    }
}

impl Splice {
    pub(super) async fn run(self) {
        let Splice {
            client,
            upstream,
            lease,
            mut exec,
            channels,
            stopping,
            reason,
            clock,
            limits,
            events,
        } = self;
        let session_id = exec
            .as_ref()
            .map(|exec| exec.link.session_id().to_owned())
            .unwrap_or_default();
        let state = Arc::new(TapState {
            session_id,
            truncated: AtomicBool::new(false),
            lagged: AtomicBool::new(false),
            swallowing: watch::Sender::new(false),
        });
        let casting = exec
            .as_ref()
            .and_then(|exec| exec.recording.as_ref())
            .is_some_and(ExecRecording::casts);
        let record_input = exec.as_ref().is_some_and(|exec| exec.record_input);
        let mut recorder: Option<JoinHandle<ExecRecording>> = None;
        let mut queue: Option<Arc<RecorderQueue>> = None;
        if casting && let Some(recording) = exec.as_mut().and_then(|exec| exec.recording.take()) {
            let (created, receiver) = RecorderQueue::new(&limits);
            let lanes = created.lanes();
            queue = Some(Arc::new(created));
            recorder = Some(tokio::spawn(record(receiver, lanes, recording)));
        }
        let mut client_tap = ClientTap {
            reader: channels
                .filter(|_| casting)
                .map(|protocol| ReceiverReader::new(protocol, EXEC_CHANNELS)),
            queue: queue.clone(),
            record_input: casting && record_input,
            swallowing: false,
            state: Arc::clone(&state),
        };
        let mut server_tap = ServerTap {
            reader: channels
                .filter(|_| exec.is_some())
                .map(|_| WsReader::new(Direction::ServerToClient, limits.upgrade_message_bytes)),
            status: channels
                .filter(|_| exec.is_some())
                .map(|protocol| ExecCast::new(protocol, false)),
            queue,
            state: Arc::clone(&state),
        };
        let counts = Counts::default();
        let now = clock.now();
        let deadline = now.checked_add(limits.head_timeout).unwrap_or(now);
        let accepted = tokio::select! {
            biased;
            () = stopping.cancelled() => Err(Ended::Stopped),
            () = clock.sleep_until(deadline) => Err(Ended::NotHandedOver),
            upgraded = client => upgraded.map_err(|error| {
                tracing::debug!(
                    target: "jaunt::agent",
                    error = %error,
                    "the client connection was not handed over after the upgrade"
                );
                Ended::NotHandedOver
            }),
        };
        let handed_over = accepted.is_ok();
        let ended = match accepted {
            Ok(client) => {
                let activity = Activity(Mutex::new(clock.now()));
                relay(
                    Streams {
                        client: TokioIo::new(client),
                        upstream: TokioIo::new(upstream),
                    },
                    &mut client_tap,
                    &mut server_tap,
                    &Watch {
                        counts: &counts,
                        activity: &activity,
                        stopping: &stopping,
                        clock: clock.as_ref(),
                        limits: &limits,
                        state: &state,
                    },
                )
                .await
            }
            Err(ended) => {
                drop(upstream);
                ended
            }
        };
        let outcome = match ended {
            Ended::Closed | Ended::NotHandedOver => ServiceOutcome::Closed,
            Ended::Idle => ServiceOutcome::IdleTimeout,
            Ended::Stopped => reason.peek().unwrap_or(ServiceOutcome::Closed),
            Ended::UpstreamFailed => ServiceOutcome::UpstreamError,
            Ended::ProtocolError => ServiceOutcome::ProtocolError,
        };
        lease.note(outcome);
        client_tap.queue = None;
        server_tap.queue = None;
        if let Some(exec) = exec {
            let status = server_tap
                .status
                .as_ref()
                .map_or(ExecStatus::Missing, ExecCast::status);
            let bytes_in = counts.up.load(Ordering::Acquire);
            let bytes_out = counts.down.load(Ordering::Acquire);
            let recording = match recorder {
                Some(task) => drained(task, clock.as_ref(), limits.recorder_drain).await,
                None => exec.recording,
            };
            let expected = casting || recording.is_some();
            let mut recording_incomplete = false;
            if handed_over {
                let concluded = recording.map(|recording| {
                    recording.finish(ExecEnd {
                        ended_at: clock.now(),
                        status,
                        bytes_in,
                        bytes_out,
                        incomplete: state.incomplete(),
                    })
                });
                recording_incomplete = expected && concluded != Some(Concluded::Complete);
                if recording_incomplete {
                    exec.lost.report();
                }
            } else if let Some(recording) = recording {
                recording.discard();
            }
            events
                .session(exec.link.session_id())
                .emit(exec.target.end_event(
                    status.exit_code(),
                    bytes_in.saturating_add(bytes_out),
                    recording_incomplete,
                ));
            exec.link.report(outcome, bytes_in, bytes_out);
        }
        drop(lease);
    }
}

async fn record(
    mut receiver: mpsc::Receiver<Copied>,
    lanes: Arc<Lanes>,
    mut recording: ExecRecording,
) -> ExecRecording {
    while let Some(copied) = receiver.recv().await {
        lanes.of(copied.from_client).release(copied.payload.len());
        if copied.from_client {
            recording.client_message(&copied.payload);
        } else {
            recording.server_message(&copied.payload);
        }
    }
    recording
}

async fn drained(
    mut task: JoinHandle<ExecRecording>,
    clock: &dyn Clock,
    limit: Duration,
) -> Option<ExecRecording> {
    let now = clock.now();
    let deadline = now.checked_add(limit).unwrap_or(now);
    tokio::select! {
        joined = &mut task => match joined {
            Ok(recording) => Some(recording),
            Err(error) => {
                tracing::error!(
                    target: "jaunt::agent",
                    error = %error,
                    "the recorder of an exec session failed; its recording is dropped"
                );
                None
            }
        },
        () = clock.sleep_until(deadline) => {
            task.abort();
            tracing::warn!(
                target: "jaunt::agent",
                "the recorder of an exec session did not catch up after the stream ended; its recording is dropped"
            );
            None
        }
    }
}

struct Streams {
    client: TokioIo<Upgraded>,
    upstream: TokioIo<Upgraded>,
}

struct Watch<'a> {
    counts: &'a Counts,
    activity: &'a Activity,
    stopping: &'a CancellationToken,
    clock: &'a dyn Clock,
    limits: &'a KubeLimits,
    state: &'a TapState,
}

async fn relay(
    streams: Streams,
    client_tap: &mut ClientTap,
    server_tap: &mut ServerTap,
    watch: &Watch<'_>,
) -> Ended {
    let (mut client_read, mut client_write) = tokio::io::split(streams.client);
    let (mut upstream_read, mut upstream_write) = tokio::io::split(streams.upstream);
    let mut up = pin!(pump(
        &mut client_read,
        &mut upstream_write,
        client_tap,
        &watch.counts.up,
        watch
    ));
    let mut down = pin!(pump(
        &mut upstream_read,
        &mut client_write,
        server_tap,
        &watch.counts.down,
        watch
    ));
    let mut idle = pin!(idle_out(watch));
    let mut swallowing = watch.state.swallowing.subscribe();
    let (mut up_done, mut down_done) = (false, false);
    loop {
        tokio::select! {
            biased;
            () = watch.stopping.cancelled() => return Ended::Stopped,
            () = &mut idle => return Ended::Idle,
            () = swallowed(&mut swallowing), if down_done && !up_done => return Ended::Closed,
            pumped = &mut up, if !up_done => match pumped {
                Pumped::Eof => up_done = true,
                Pumped::Refused => return Ended::ProtocolError,
                Pumped::ReadFailed(kind) => return failed("client", "read", kind, Ended::Closed),
                Pumped::WriteFailed(kind) => {
                    return failed("server", "write", kind, Ended::UpstreamFailed);
                }
            },
            pumped = &mut down, if !down_done => match pumped {
                Pumped::Eof => down_done = true,
                Pumped::Refused => return Ended::ProtocolError,
                Pumped::ReadFailed(kind) => {
                    return failed("server", "read", kind, Ended::UpstreamFailed);
                }
                Pumped::WriteFailed(kind) => return failed("client", "write", kind, Ended::Closed),
            },
        }
        if up_done && down_done {
            return Ended::Closed;
        }
    }
}

async fn swallowed(swallowing: &mut watch::Receiver<bool>) {
    if swallowing.wait_for(|on| *on).await.is_err() {
        std::future::pending::<()>().await;
    }
}

fn failed(side: &'static str, operation: &'static str, kind: io::ErrorKind, ended: Ended) -> Ended {
    tracing::debug!(
        target: "jaunt::agent",
        side,
        operation,
        error = %kind,
        "an upgraded Kubernetes stream failed"
    );
    ended
}

async fn pump<R, W, T>(
    from: &mut R,
    to: &mut W,
    tap: &mut T,
    count: &AtomicU64,
    watch: &Watch<'_>,
) -> Pumped
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: Observe,
{
    let mut buffer = vec![0_u8; watch.limits.upgrade_buffer.max(1)];
    loop {
        let read = match from.read(&mut buffer).await {
            Ok(0) => {
                if let Err(error) = to.shutdown().await {
                    tracing::debug!(
                        target: "jaunt::agent",
                        error = %error.kind(),
                        "closing the write side of an upgraded Kubernetes stream failed"
                    );
                }
                return Pumped::Eof;
            }
            Ok(read) => read,
            Err(error) => return Pumped::ReadFailed(error.kind()),
        };
        watch.activity.touch(watch.clock.now());
        let chunk = buffer.get(..read).unwrap_or_default();
        let chunk = match tap.observe(chunk) {
            Verdict::Forward(passed) => chunk.get(..passed).unwrap_or(chunk),
            Verdict::Swallow => continue,
            Verdict::Refuse => return Pumped::Refused,
        };
        if chunk.is_empty() {
            continue;
        }
        if let Err(error) = to.write_all(chunk).await {
            return Pumped::WriteFailed(error.kind());
        }
        if let Err(error) = to.flush().await {
            return Pumped::WriteFailed(error.kind());
        }
        count.fetch_add(
            u64::try_from(chunk.len()).unwrap_or(u64::MAX),
            Ordering::AcqRel,
        );
        watch.activity.touch(watch.clock.now());
    }
}

async fn idle_out(watch: &Watch<'_>) {
    loop {
        let last = watch.activity.last();
        let deadline = last.checked_add(watch.limits.upgrade_idle).unwrap_or(last);
        if watch.clock.now() >= deadline {
            return;
        }
        watch.clock.sleep_until(deadline).await;
    }
}
