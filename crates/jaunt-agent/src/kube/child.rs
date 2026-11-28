use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use jaunt_proto::{
    AgentEventValue, ChildSessionGrant, ChildSessionRequest, ServiceEnd, ServiceOutcome,
    SessionEndOutcome,
};
use jaunt_tunnel::BoxFuture;

use super::audit::cut;
use crate::clock::Clock;
use crate::run::api::{AgentApi, ApiError};
use crate::runtime::events::{EventSink, SessionEvent};
use crate::runtime::handler::EndReason;

pub(crate) const EXEC_START: &str = "kube.exec.start";
pub(crate) const EXEC_END: &str = "kube.exec.end";

const NAME_BYTES: usize = 128;
const HOST_BYTES: usize = 255;
const LOST_RECORDING: u64 = 1;

pub trait ChildSessions: Send + Sync {
    fn open<'a>(
        &'a self,
        request: &'a ChildSessionRequest,
    ) -> BoxFuture<'a, Result<ChildSessionGrant, ApiError>>;

    fn end<'a>(&'a self, end: &'a ServiceEnd)
    -> BoxFuture<'a, Result<SessionEndOutcome, ApiError>>;
}

impl ChildSessions for AgentApi {
    fn open<'a>(
        &'a self,
        request: &'a ChildSessionRequest,
    ) -> BoxFuture<'a, Result<ChildSessionGrant, ApiError>> {
        Box::pin(self.open_child_session(request))
    }

    fn end<'a>(
        &'a self,
        end: &'a ServiceEnd,
    ) -> BoxFuture<'a, Result<SessionEndOutcome, ApiError>> {
        Box::pin(self.end_service(end))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ExecTarget {
    pub(super) namespace: String,
    pub(super) pod: String,
    pub(super) container: String,
    pub(super) tty: bool,
}

impl ExecTarget {
    pub(super) fn start_event(&self) -> SessionEvent {
        SessionEvent {
            name: EXEC_START,
            fields: self.fields(),
        }
    }

    pub(super) fn end_event(
        &self,
        exit_status: Option<i32>,
        bytes: u64,
        recording_incomplete: bool,
    ) -> SessionEvent {
        let mut fields = self.fields();
        if let Some(code) = exit_status {
            fields.insert(
                "exit_status".to_owned(),
                AgentEventValue::Int(i64::from(code)),
            );
        }
        if recording_incomplete {
            fields.insert(
                "recording_incomplete".to_owned(),
                AgentEventValue::Bool(true),
            );
        }
        fields.insert(
            "bytes".to_owned(),
            AgentEventValue::Int(i64::try_from(bytes).unwrap_or(i64::MAX)),
        );
        SessionEvent {
            name: EXEC_END,
            fields,
        }
    }

    fn fields(&self) -> BTreeMap<String, AgentEventValue> {
        let mut fields = BTreeMap::new();
        let mut text = |name: &str, value: &str, max: usize| {
            if !value.is_empty() {
                fields.insert(
                    name.to_owned(),
                    AgentEventValue::Text(cut(value, max).to_owned()),
                );
            }
        };
        text("namespace", &self.namespace, NAME_BYTES);
        text("pod", &self.pod, HOST_BYTES);
        text("container", &self.container, NAME_BYTES);
        fields.insert("tty".to_owned(), AgentEventValue::Bool(self.tty));
        fields
    }
}

pub(super) struct ChildReporter {
    pub(super) children: Arc<dyn ChildSessions>,
    pub(super) events: EventSink,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) flush_timeout: Duration,
    pub(super) end_timeout: Duration,
}

impl ChildReporter {
    async fn send(self: Arc<Self>, end: ServiceEnd) {
        let now = self.clock.now();
        let flushed = self
            .events
            .flush(
                &end.session_id,
                now.checked_add(self.flush_timeout).unwrap_or(now),
            )
            .await;
        self.events.session_ended(&end.session_id);
        if !flushed {
            tracing::debug!(
                target: "jaunt::agent",
                session_id = end.session_id.as_str(),
                "the audit events of an exec session were not delivered before its end was reported; they stay queued"
            );
        }
        let now = self.clock.now();
        let deadline = now.checked_add(self.end_timeout).unwrap_or(now);
        let reported = tokio::select! {
            () = self.clock.sleep_until(deadline) => None,
            reported = self.children.end(&end) => Some(reported),
        };
        match reported {
            Some(Ok(_)) => tracing::debug!(
                target: "jaunt::agent",
                session_id = end.session_id.as_str(),
                outcome = end.outcome.as_str(),
                bytes_in = end.bytes_in,
                bytes_out = end.bytes_out,
                "reported the end of an exec session"
            ),
            Some(Err(error)) => tracing::warn!(
                target: "jaunt::agent",
                session_id = end.session_id.as_str(),
                outcome = end.outcome.as_str(),
                error = %error,
                "reporting the end of an exec session failed"
            ),
            None => tracing::warn!(
                target: "jaunt::agent",
                session_id = end.session_id.as_str(),
                outcome = end.outcome.as_str(),
                "reporting the end of an exec session timed out"
            ),
        }
    }
}

pub(super) struct ChildLink {
    session_id: String,
    reason: EndReason,
    reporter: Option<Arc<ChildReporter>>,
}

impl ChildLink {
    pub(super) fn new(session_id: String, reason: EndReason, reporter: Arc<ChildReporter>) -> Self {
        Self {
            session_id,
            reason,
            reporter: Some(reporter),
        }
    }

    pub(super) fn session_id(&self) -> &str {
        &self.session_id
    }

    pub(super) fn report(mut self, outcome: ServiceOutcome, bytes_in: u64, bytes_out: u64) {
        if let Some(reporter) = self.reporter.take() {
            spawn_report(
                reporter,
                ServiceEnd {
                    session_id: std::mem::take(&mut self.session_id),
                    outcome,
                    bytes_in,
                    bytes_out,
                },
            );
        }
    }
}

impl Drop for ChildLink {
    fn drop(&mut self) {
        if let Some(reporter) = self.reporter.take() {
            let outcome = self.reason.peek().unwrap_or(ServiceOutcome::Closed);
            spawn_report(
                reporter,
                ServiceEnd {
                    session_id: std::mem::take(&mut self.session_id),
                    outcome,
                    bytes_in: 0,
                    bytes_out: 0,
                },
            );
        }
    }
}

fn spawn_report(reporter: Arc<ChildReporter>, end: ServiceEnd) {
    match tokio::runtime::Handle::try_current() {
        Ok(runtime) => {
            runtime.spawn(reporter.send(end));
        }
        Err(_) => tracing::error!(
            target: "jaunt::agent",
            session_id = end.session_id.as_str(),
            "the end of an exec session cannot be reported outside the async runtime"
        ),
    }
}

pub(super) struct LostRecording {
    events: EventSink,
    session_id: String,
    reported: AtomicBool,
}

impl LostRecording {
    pub(super) fn new(events: EventSink, session_id: &str) -> Arc<Self> {
        Arc::new(Self {
            events,
            session_id: session_id.to_owned(),
            reported: AtomicBool::new(false),
        })
    }

    pub(super) fn report(&self) {
        if !self.reported.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                target: "jaunt::agent",
                event = "agent.kube.recording_incomplete",
                session_id = self.session_id.as_str(),
                "the recording of this exec session is incomplete; the session audit is marked incomplete"
            );
            self.events.lost(&self.session_id, LOST_RECORDING);
        }
    }
}
