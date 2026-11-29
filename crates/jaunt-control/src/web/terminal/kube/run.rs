use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket};
use futures_util::StreamExt;
use futures_util::stream::SplitStream;
use jaunt_audit::new_denial_reference;
use jaunt_ca::ssh_key::rand_core::{OsRng, RngCore};
use jaunt_kube::{
    ExecClient, ExecEvent, ExecFrameError, ExecStatus, UPGRADE_KEY_BYTES, close_frame, pong_frame,
    resize_frame, stdin_frame,
};
use jaunt_ssh::TerminalExit;
use jaunt_store::{Subjects, User};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::KubeGateRefusal;
use super::audit::{self, KubeClosed, KubeDenial, KubeOpened};
use super::dial::{self, DialRequest, KubeDial, KubeDialRefusal};
use super::target::KubeTarget;
use super::upgrade::{self, Exec, Switched};
use crate::authorize::DEFAULT_MAX_SESSION_SECS;
use crate::control::Control;
use crate::principal::{self, Channel};
use crate::revocation::revoked;
use crate::serve::SocketWrites;
use crate::web::terminal::live::{Admission, End, Refused, Stop};
use crate::web::terminal::protocol::{self, Command, Recording, Stage};
use crate::web::terminal::run::{
    AccountWatch, Flow, Out, PUMP_GRACE, SESSION_RECHECK, STORE_DEADLINE, Steps, WATCH_INTERVAL,
    Waiting, Writer, abrupt_cause, await_setup, bounded_setup, observe, read_end, recheck_cause,
    send_or_stop, settle, verdict,
};
use crate::web::terminal::{Installed, TERMINAL_MAX_FRAME_BYTES};

pub(crate) const UPGRADE_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const EXIT_GRACE: Duration = Duration::from_secs(2);
pub(crate) const STDIN_QUEUE: usize = 8;
pub(crate) const RESIZE_INTERVAL: Duration = Duration::from_millis(100);
pub(crate) const READ_CHUNK: usize = 64 * 1024;
const TEARDOWN: Duration = Duration::from_secs(3);

pub(crate) struct KubePlan {
    pub(crate) user: User,
    pub(crate) web_session: String,
    pub(crate) web_expires_at: i64,
    pub(crate) target: KubeTarget,
    pub(crate) node_id: String,
    pub(crate) cols: u16,
    pub(crate) rows: u16,
    pub(crate) client_addr: SocketAddr,
    pub(crate) socket_writes: Option<SocketWrites>,
    pub(crate) installed: Arc<Installed>,
}

impl KubePlan {
    fn denial<'a>(&'a self, reason: &'a str, session_id: Option<&'a str>) -> KubeDenial<'a> {
        KubeDenial {
            user_id: &self.user.id,
            session_id,
            reason,
            reference: None,
            cluster: &self.target.cluster,
            namespace: Some(&self.target.namespace),
            pod: Some(&self.target.pod),
            container: self.target.container.as_deref(),
            client_addr: Some(self.client_addr),
            phase: None,
        }
    }
}

fn record_denial(
    control: &Control,
    plan: &KubePlan,
    reason: &str,
    session_id: Option<&str>,
) -> Option<String> {
    audit::denied(
        &control.web.terminals.kube.denials,
        &plan.denial(reason, session_id),
        control.tick(),
    )
}

fn new_mask() -> Result<[u8; 4], End> {
    let mut mask = [0_u8; 4];
    OsRng.try_fill_bytes(&mut mask).map_err(|_| {
        tracing::error!(target: "jaunt::web", "the system entropy source failed");
        End::Unavailable
    })?;
    Ok(mask)
}

fn new_key() -> Result<[u8; UPGRADE_KEY_BYTES], End> {
    let mut key = [0_u8; UPGRADE_KEY_BYTES];
    OsRng.try_fill_bytes(&mut key).map_err(|_| {
        tracing::error!(target: "jaunt::web", "the system entropy source failed");
        End::Unavailable
    })?;
    Ok(key)
}

pub(crate) const fn dial_end(refusal: KubeDialRefusal) -> (End, &'static str) {
    match refusal {
        KubeDialRefusal::InvalidCluster => (End::Denied, "invalid_cluster"),
        KubeDialRefusal::NotConfigured => (End::Unavailable, "not_configured"),
        KubeDialRefusal::Revoked => (End::Revoked, "revoked"),
        KubeDialRefusal::Limit { .. } => (End::TooManyRequests, "x509_limit"),
        KubeDialRefusal::Unavailable => (End::Unavailable, "issuance"),
        KubeDialRefusal::Gate(KubeGateRefusal::UnknownCluster) => (End::Denied, "cluster_gone"),
        KubeDialRefusal::Gate(KubeGateRefusal::AddressLimit) => {
            (End::TooManyRequests, "address_limit")
        }
        KubeDialRefusal::Gate(KubeGateRefusal::ClusterLimit) => {
            (End::TooManyRequests, "cluster_limit")
        }
        KubeDialRefusal::Gate(KubeGateRefusal::NodeNotConnected) => {
            (End::Unavailable, "node_not_connected")
        }
        KubeDialRefusal::Gate(KubeGateRefusal::AgentUnavailable) => {
            (End::Unavailable, "agent_unavailable")
        }
        KubeDialRefusal::Gate(KubeGateRefusal::ControlUnavailable) => {
            (End::Unavailable, "control_unavailable")
        }
        KubeDialRefusal::Tls => (End::Unavailable, "tls"),
        KubeDialRefusal::Timeout => (End::Unavailable, "dial_timeout"),
    }
}

pub(crate) const fn recording_of(record: Option<bool>, record_input: Option<bool>) -> Recording {
    match (record, record_input) {
        (Some(false), _) => Recording::Off,
        (_, Some(false)) => Recording::Output,
        _ => Recording::Full,
    }
}

pub(crate) const fn status_end(status: Option<ExecStatus>) -> End {
    match status {
        Some(ExecStatus::Failed) => End::ExecFailed,
        Some(ExecStatus::Exited(_) | ExecStatus::Malformed | ExecStatus::Missing) | None => {
            End::Exited
        }
    }
}

pub(crate) const fn exit_code(status: Option<ExecStatus>) -> Option<u8> {
    match status {
        Some(ExecStatus::Exited(code)) => Some(code),
        _ => None,
    }
}

struct Opened {
    dial: KubeDial,
    leftover: Bytes,
    session_id: String,
    serial: u64,
    deadline: i64,
    recording: Option<Recording>,
}

#[derive(Default)]
struct Attempt {
    detail: Option<&'static str>,
}

async fn session_terms(control: &Control, session_id: &str) -> (i64, Option<Recording>) {
    let now = control.now().map_or(0, |now| now.secs);
    let default = i64::try_from(DEFAULT_MAX_SESSION_SECS).unwrap_or(i64::MAX);
    let fallback = (now.saturating_add(default), None);
    match tokio::time::timeout(STORE_DEADLINE, control.store.sessions().get(session_id)).await {
        Ok(Ok(Some(session))) => (
            session
                .authorized_at
                .unwrap_or(now)
                .saturating_add(session.max_duration_secs.unwrap_or(default)),
            Some(recording_of(session.record, session.record_input)),
        ),
        Ok(Ok(None)) => {
            tracing::warn!(target: "jaunt::web", "the session of a web kube terminal was not found");
            fallback
        }
        Ok(Err(err)) => {
            tracing::warn!(target: "jaunt::web", error = %err, "loading a web kube session failed");
            fallback
        }
        Err(_) => {
            tracing::warn!(target: "jaunt::web", "loading a web kube session timed out");
            fallback
        }
    }
}

async fn setup(
    control: &Control,
    plan: &KubePlan,
    stop: &Arc<Stop>,
    steps: &Arc<Steps>,
    attempt: &mut Attempt,
) -> Result<Opened, End> {
    let dialled = dial::dial(
        control,
        DialRequest {
            user: &plan.user,
            cluster: &plan.target.cluster,
            client_addr: plan.client_addr,
            shutdown: control.web.terminals.live.closing(),
        },
    )
    .await;
    let dial = match dialled {
        Ok(dial) => dial,
        Err(refusal) => {
            let (end, detail) = dial_end(refusal);
            attempt.detail = Some(detail);
            return Err(end);
        }
    };
    let (Ok(serial), Ok(parent)) = (
        u64::try_from(dial.serial()),
        u64::try_from(dial.parent_serial()),
    ) else {
        attempt.detail = Some("serial");
        return Err(End::Unavailable);
    };
    stop.kube_certificates_issued(serial, parent);
    stop.routed(dial.session_id());
    let session_id = dial.session_id().to_owned();
    steps.reach(Stage::Node);
    let kube_user = plan.target.impersonated();
    let exec = Exec {
        namespace: &plan.target.namespace,
        pod: &plan.target.pod,
        container: plan.target.container.as_deref(),
        kube_user: kube_user.as_ref(),
        key: new_key()?,
    };
    let bound = control.web.terminals.kube.upgrade_timeout();
    let switched = match tokio::time::timeout(bound, upgrade::switch(dial, &exec)).await {
        Ok(Ok(switched)) => switched,
        Ok(Err(failed)) => {
            attempt.detail = Some(failed.detail);
            return Err(failed.end);
        }
        Err(_) => {
            attempt.detail = Some("exec_timeout");
            return Err(End::Unavailable);
        }
    };
    let Switched { mut dial, leftover } = switched;
    let (deadline, recording) = session_terms(control, &session_id).await;
    let first = resize_frame(plan.cols, plan.rows, new_mask()?).map_err(|err| {
        tracing::error!(target: "jaunt::web", error = %err, "the first resize of a web kube terminal could not be encoded");
        End::Unavailable
    })?;
    if let Err(err) = write_frame(&mut dial, &first).await {
        tracing::debug!(target: "jaunt::web", error = %err, "the first resize of a web kube terminal could not be sent");
        attempt.detail = Some("exec_resize");
        return Err(End::Unavailable);
    }
    steps.reach(Stage::Shell);
    Ok(Opened {
        dial,
        leftover,
        session_id,
        serial,
        deadline,
        recording,
    })
}

async fn write_frame<W>(write: &mut W, frame: &[u8]) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    write.write_all(frame).await?;
    write.flush().await
}

#[derive(Default)]
struct ResizeSlot {
    latest: Mutex<Option<(u16, u16)>>,
    changed: Notify,
}

impl ResizeSlot {
    fn set(&self, cols: u16, rows: u16) {
        *self.latest.lock().unwrap_or_else(PoisonError::into_inner) = Some((cols, rows));
        self.changed.notify_one();
    }

    fn take(&self) -> Option<(u16, u16)> {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    fn pending(&self) -> bool {
        self.latest
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }
}

async fn resize_due(slot: &ResizeSlot, last: Option<Instant>) {
    while !slot.pending() {
        slot.changed.notified().await;
    }
    if let Some(last) = last {
        tokio::time::sleep_until(last + RESIZE_INTERVAL).await;
    }
}

struct Queued {
    frame: Vec<u8>,
    length: u64,
}

struct Upstream {
    control: Control,
    stop: Arc<Stop>,
    flow: Arc<Flow>,
    resize: Arc<ResizeSlot>,
    status: Arc<OnceLock<ExecStatus>>,
}

enum Outgoing {
    Stdin(Queued),
    Resize(u16, u16),
    Pong(Vec<u8>),
}

impl Upstream {
    async fn write(
        self,
        mut half: WriteHalf<KubeDial>,
        mut stdin: mpsc::Receiver<Queued>,
        mut pongs: mpsc::Receiver<Vec<u8>>,
    ) -> WriteHalf<KubeDial> {
        let mut last_resize = Some(Instant::now());
        let mut whole = true;
        loop {
            let outgoing = tokio::select! {
                biased;
                () = self.stop.cancelled() => break,
                Some(pong) = pongs.recv() => Outgoing::Pong(pong),
                () = resize_due(&self.resize, last_resize) => match self.resize.take() {
                    Some((cols, rows)) => {
                        last_resize = Some(Instant::now());
                        Outgoing::Resize(cols, rows)
                    }
                    None => continue,
                },
                queued = stdin.recv() => match queued {
                    Some(queued) => Outgoing::Stdin(queued),
                    None => break,
                },
            };
            let (frame, length) = match outgoing {
                Outgoing::Stdin(queued) => (queued.frame, Some(queued.length)),
                Outgoing::Pong(frame) => (frame, None),
                Outgoing::Resize(cols, rows) => {
                    let Ok(mask) = new_mask() else {
                        self.stop.stop(End::Unavailable);
                        break;
                    };
                    match resize_frame(cols, rows, mask) {
                        Ok(frame) => (frame, None),
                        Err(err) => {
                            tracing::error!(target: "jaunt::web", error = %err, "a resize of a web kube terminal could not be encoded");
                            continue;
                        }
                    }
                }
            };
            let written = tokio::select! {
                biased;
                () = self.stop.cancelled() => {
                    whole = false;
                    break;
                }
                written = write_frame(&mut half, &frame) => written,
            };
            if let Some(length) = length {
                self.flow.pending_input.fetch_sub(length, Ordering::Relaxed);
                if written.is_ok() {
                    self.flow.bytes_in.fetch_add(length, Ordering::Relaxed);
                }
                self.flow.touch(self.control.tick());
            }
            if let Err(err) = written {
                tracing::debug!(target: "jaunt::web", error = %err, "writing to the cluster of a web kube terminal failed");
                self.stop.stop(match self.status.get().copied() {
                    Some(status) => status_end(Some(status)),
                    None => End::Unavailable,
                });
                whole = false;
                break;
            }
        }
        if whole && let Ok(mask) = new_mask() {
            let closed = match close_frame(mask) {
                Ok(frame) => tokio::time::timeout(PUMP_GRACE, write_frame(&mut half, &frame))
                    .await
                    .is_ok_and(|written| written.is_ok()),
                Err(_) => false,
            };
            if !closed {
                tracing::debug!(target: "jaunt::web", "a web kube terminal could not send its close to the cluster");
            }
        }
        half
    }
}

enum Fed {
    Going,
    Closed,
    Violated,
    Stopped,
}

struct Downstream {
    control: Control,
    stop: Arc<Stop>,
    flow: Arc<Flow>,
    tx: mpsc::Sender<Out>,
    pongs: mpsc::Sender<Vec<u8>>,
    status: Arc<OnceLock<ExecStatus>>,
}

impl Downstream {
    async fn forward(&self, data: Vec<u8>) -> bool {
        let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let pending = self
            .flow
            .pending_output
            .fetch_add(length, Ordering::Relaxed)
            .saturating_add(length);
        self.control.web.terminals.counters.pending_output(pending);
        self.flow.bytes_out.fetch_add(length, Ordering::Relaxed);
        self.flow.touch(self.control.tick());
        let data = Bytes::from(data);
        let mut start = 0;
        while start < data.len() {
            let end = data.len().min(start + TERMINAL_MAX_FRAME_BYTES);
            let out = Out::Output {
                data: data.slice(start..end),
                window: None,
            };
            if !send_or_stop(&self.tx, &self.stop, out).await {
                return false;
            }
            start = end;
        }
        true
    }

    fn pong(&self, payload: &[u8]) {
        let Ok(mask) = new_mask() else {
            return;
        };
        match pong_frame(payload, mask) {
            Ok(frame) => {
                if self.pongs.try_send(frame).is_err() {
                    tracing::debug!(target: "jaunt::web", "a pong to the cluster of a web kube terminal was dropped");
                }
            }
            Err(err) => {
                tracing::debug!(target: "jaunt::web", error = %err, "a pong to the cluster of a web kube terminal could not be encoded");
            }
        }
    }

    async fn consume(&self, client: &mut ExecClient, bytes: &[u8]) -> Fed {
        let mut events = Vec::new();
        let fed = client.feed(bytes, &mut events);
        let mut closed = false;
        for event in events {
            match event {
                ExecEvent::Output(data) => {
                    if !self.forward(data).await {
                        return Fed::Stopped;
                    }
                }
                ExecEvent::Exit(status) => {
                    self.status.get_or_init(|| status);
                }
                ExecEvent::Ping(payload) => self.pong(&payload),
                ExecEvent::Closed => closed = true,
            }
        }
        if let Err(err) = fed {
            tracing::info!(
                target: "jaunt::web",
                reason = "node_violation",
                node_id = self.stop.node_id(),
                error = %err,
                "a web kube terminal was cut off from a cluster that broke the exec protocol"
            );
            return Fed::Violated;
        }
        if closed {
            return Fed::Closed;
        }
        Fed::Going
    }

    async fn read(self, mut half: ReadHalf<KubeDial>, leftover: Bytes) -> ReadHalf<KubeDial> {
        let mut client = ExecClient::new();
        let mut buffer = vec![0_u8; READ_CHUNK];
        let mut fed = if leftover.is_empty() {
            Fed::Going
        } else {
            self.consume(&mut client, &leftover).await
        };
        let mut exit_due = None;
        loop {
            if exit_due.is_none() && self.status.get().is_some() {
                exit_due = Some(Instant::now() + EXIT_GRACE);
            }
            match fed {
                Fed::Going => {}
                Fed::Closed => {
                    self.stop.stop(status_end(self.status.get().copied()));
                    return half;
                }
                Fed::Violated => {
                    self.stop.stop(End::NodeViolation);
                    return half;
                }
                Fed::Stopped => {
                    drain(&mut half, &mut client, &mut buffer).await;
                    return half;
                }
            }
            let read = tokio::select! {
                biased;
                () = self.stop.cancelled() => {
                    drain(&mut half, &mut client, &mut buffer).await;
                    return half;
                }
                () = until(exit_due) => {
                    self.stop.stop(status_end(self.status.get().copied()));
                    drain(&mut half, &mut client, &mut buffer).await;
                    return half;
                }
                read = half.read(&mut buffer) => read,
            };
            fed = match read {
                Ok(0) | Err(_) => {
                    let end = match self.status.get().copied() {
                        Some(status) => status_end(Some(status)),
                        None => abrupt_end(&self.control, &self.stop).await,
                    };
                    self.stop.stop(end);
                    return half;
                }
                Ok(read) => {
                    self.consume(&mut client, buffer.get(..read).unwrap_or_default())
                        .await
                }
            };
        }
    }
}

async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

async fn drain(half: &mut ReadHalf<KubeDial>, client: &mut ExecClient, buffer: &mut [u8]) {
    let closed = tokio::time::timeout(PUMP_GRACE, async {
        let mut events = Vec::new();
        loop {
            let read = match half.read(buffer).await {
                Ok(0) | Err(_) => return false,
                Ok(read) => read,
            };
            events.clear();
            let fed = client.feed(buffer.get(..read).unwrap_or_default(), &mut events);
            if events.contains(&ExecEvent::Closed) {
                return true;
            }
            if fed.is_err() {
                return false;
            }
        }
    })
    .await;
    if !matches!(closed, Ok(true)) {
        tracing::debug!(target: "jaunt::web", "a cluster did not answer the close of a web kube terminal");
    }
}

async fn abrupt_end(control: &Control, stop: &Stop) -> End {
    let serials = [stop.serial(), stop.parent_serial()];
    abrupt_cause(async {
        for serial in serials {
            let serial = serial.and_then(|serial| i64::try_from(serial).ok());
            let subjects = Subjects {
                user_id: &stop.user_id,
                serial,
                node_id: Some(stop.node_id()),
            };
            if revoked(control, subjects).await? {
                return Ok(true);
            }
        }
        Ok::<bool, jaunt_proto::ControlError>(false)
    })
    .await
}

struct Input {
    control: Control,
    stop: Arc<Stop>,
    flow: Arc<Flow>,
    tx: mpsc::Sender<Out>,
    stdin: mpsc::Sender<Queued>,
    resize: Arc<ResizeSlot>,
}

impl Input {
    async fn run(self, mut stream: SplitStream<WebSocket>, early: Vec<Message>) {
        for message in early {
            if !self.handle(message).await {
                return;
            }
        }
        loop {
            let message = tokio::select! {
                biased;
                () = self.stop.cancelled() => return,
                message = stream.next() => message,
            };
            let message = match message {
                None => {
                    self.stop.stop(End::ClientClosed);
                    return;
                }
                Some(Err(error)) => {
                    self.stop.stop(read_end(&error));
                    return;
                }
                Some(Ok(message)) => message,
            };
            if !self.handle(message).await {
                return;
            }
        }
    }

    async fn typed(&self, data: &[u8]) -> bool {
        let Ok(mask) = new_mask() else {
            self.stop.stop(End::Unavailable);
            return false;
        };
        let frame = match stdin_frame(data, mask) {
            Ok(frame) => frame,
            Err(ExecFrameError::EmptyStdin) => return true,
            Err(_) => {
                self.stop.stop(End::TooBig);
                return false;
            }
        };
        let length = u64::try_from(data.len()).unwrap_or(u64::MAX);
        let pending = self
            .flow
            .pending_input
            .fetch_add(length, Ordering::Relaxed)
            .saturating_add(length);
        self.control.web.terminals.counters.pending_input(pending);
        self.flow.touch(self.control.tick());
        self.flow.reading_blocked.store(true, Ordering::Relaxed);
        let sent = tokio::select! {
            biased;
            () = self.stop.cancelled() => return false,
            sent = self.stdin.send(Queued { frame, length }) => sent,
        };
        self.flow.reading_blocked.store(false, Ordering::Relaxed);
        self.flow.heard(self.control.tick());
        if sent.is_err() {
            self.flow.pending_input.fetch_sub(length, Ordering::Relaxed);
            return false;
        }
        true
    }

    async fn handle(&self, message: Message) -> bool {
        self.flow.heard(self.control.tick());
        match message {
            Message::Binary(data) => self.typed(&data).await,
            Message::Text(text) => match protocol::parse_text(text.as_str()) {
                Ok(Command::Resize(size)) => {
                    let (Ok(cols), Ok(rows)) = (u16::try_from(size.cols), u16::try_from(size.rows))
                    else {
                        self.stop.stop(End::Malformed);
                        return false;
                    };
                    self.resize.set(cols, rows);
                    true
                }
                Ok(Command::Ping) => {
                    send_or_stop(&self.tx, &self.stop, Out::Text(protocol::pong(None))).await
                }
                Ok(Command::Active) => {
                    self.flow.active(self.control.tick());
                    true
                }
                Err(_) => {
                    self.stop.stop(End::Malformed);
                    false
                }
            },
            Message::Ping(_) | Message::Pong(_) => true,
            Message::Close(_) => {
                self.stop.stop(End::ClientClosed);
                false
            }
        }
    }
}

async fn recheck(control: &Control, plan: &KubePlan, stop: &Stop) -> Option<End> {
    let now = control.now()?;
    let sessions = control.store.web_sessions();
    let serial = stop.serial().and_then(|serial| i64::try_from(serial).ok());
    recheck_cause(
        async {
            sessions
                .find_valid(&plan.web_session, now.secs)
                .await
                .map(|found| found.is_some())
        },
        principal::refuse_revoked(control, &plan.user.id, serial, Channel::WebSession),
    )
    .await
}

async fn watch(
    control: &Control,
    plan: &KubePlan,
    stop: &Stop,
    flow: &Flow,
    tx: &mpsc::Sender<Out>,
    deadline: i64,
) {
    let settings = plan.installed.settings;
    let mut interval = tokio::time::interval(WATCH_INTERVAL);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_ping = control.tick();
    let mut last_recheck = control.tick();
    loop {
        tokio::select! {
            biased;
            () = stop.cancelled() => return,
            _ = interval.tick() => {}
        }
        let tick = control.tick();
        if let Some(writes) = &plan.socket_writes
            && observe(flow, writes, tick)
        {
            control.web.terminals.counters.socket_progressed();
        }
        if tx.is_closed() {
            stop.stop(End::ClientClosed);
            return;
        }
        if let Some(warning) = flow.idle_warning(tick, settings.idle_timeout)
            && tx
                .try_send(Out::Text(protocol::idle(warning.seconds_left)))
                .is_ok()
        {
            flow.warned(&warning);
        }
        if let Some(end) = verdict(flow, tick, settings.idle_timeout) {
            if end == End::Wedged {
                tracing::info!(
                    target: "jaunt::web",
                    node_id = stop.node_id(),
                    "a web kube terminal made no progress while bytes were waiting and was closed"
                );
            }
            stop.stop(end);
            return;
        }
        if let Some(now) = control.now() {
            if now.secs >= plan.web_expires_at {
                stop.stop(End::WebSessionEnded);
                return;
            }
            if now.secs >= deadline {
                stop.stop(End::MaxDuration);
                return;
            }
        }
        if tick.saturating_sub(last_ping) >= crate::web::terminal::TERMINAL_PING_INTERVAL {
            last_ping = tick;
            flow.ask_for_ping();
        }
        if tick.saturating_sub(last_recheck) >= SESSION_RECHECK {
            last_recheck = tick;
            if let Some(end) = recheck(control, plan, stop).await {
                stop.stop(end);
                return;
            }
        }
    }
}

async fn join_within<T>(task: JoinHandle<T>, bound: Duration) -> Option<T> {
    let mut task = task;
    match tokio::time::timeout(bound, &mut task).await {
        Ok(Ok(value)) => Some(value),
        Ok(Err(_)) => None,
        Err(_) => {
            task.abort();
            None
        }
    }
}

async fn hang_up(
    reader: JoinHandle<ReadHalf<KubeDial>>,
    writer: JoinHandle<WriteHalf<KubeDial>>,
    input: JoinHandle<()>,
) {
    let written = join_within(writer, PUMP_GRACE + TEARDOWN).await;
    let read = join_within(reader, PUMP_GRACE + TEARDOWN).await;
    if settle(input).await.is_none() {
        tracing::debug!(target: "jaunt::web", "the input pump of a web kube terminal was stopped");
    }
    match (read, written) {
        (Some(read), Some(written)) => read.unsplit(written).close().await,
        _ => {
            tracing::debug!(target: "jaunt::web", "a web kube terminal was cut off from its cluster without a close");
        }
    }
}

pub(crate) async fn run(
    control: Control,
    socket: WebSocket,
    plan: KubePlan,
    admission: Result<Admission, Refused>,
) {
    let flow = Arc::new(Flow::starting(control.tick()));
    let (sink, mut stream) = socket.split();
    let writer = Writer::spawn(sink, control.clone(), Arc::clone(&flow));
    let admission = match admission {
        Ok(admission) => admission,
        Err(refused) => {
            let end = match refused {
                Refused::Full => End::Limit,
                Refused::Closing => End::Shutdown,
            };
            let reference = record_denial(&control, &plan, protocol::closing(end).audit, None);
            writer.finish(end, None, reference.as_deref()).await;
            return;
        }
    };
    let stop = Arc::clone(&admission.stop);
    let steps = Arc::new(Steps::default());
    let account = Arc::new(AccountWatch::default());
    let mut early = Vec::new();
    let mut attempt = Attempt::default();
    let opened = await_setup(
        bounded_setup(setup(&control, &plan, &stop, &steps, &mut attempt)),
        &Waiting {
            stop: &stop,
            tx: &writer.tx,
            account: &account,
            steps: &steps,
        },
        &mut stream,
        &mut early,
    )
    .await;
    let opened = match opened {
        Ok(opened) => opened,
        Err(end) => {
            stop.stop(end);
            let end = stop.end().unwrap_or(end);
            let reason = match (end, attempt.detail) {
                (End::Unavailable | End::TooManyRequests, Some(detail)) => detail,
                _ => protocol::closing(end).audit,
            };
            let reference = record_denial(&control, &plan, reason, stop.session_id());
            writer.finish(end, None, reference.as_deref()).await;
            drop(admission);
            return;
        }
    };
    let Opened {
        dial,
        leftover,
        session_id,
        serial,
        deadline,
        recording,
    } = opened;
    let started = control.tick();
    send_or_stop(
        &writer.tx,
        &stop,
        Out::Text(protocol::ready(&session_id, None, recording)),
    )
    .await;
    flow.touch(control.tick());
    audit::opened(&KubeOpened {
        user_id: &plan.user.id,
        session_id: &session_id,
        node_id: &plan.node_id,
        cluster: &plan.target.cluster,
        namespace: &plan.target.namespace,
        pod: &plan.target.pod,
        container: plan.target.container.as_deref(),
        kube_user: plan.target.kube_user.as_deref(),
        serial,
        client_addr: plan.client_addr,
    });
    let (read_half, write_half) = tokio::io::split(dial);
    let (stdin_tx, stdin_rx) = mpsc::channel(STDIN_QUEUE);
    let (pong_tx, pong_rx) = mpsc::channel(1);
    let resize = Arc::new(ResizeSlot::default());
    let status = Arc::new(OnceLock::new());
    let upstream = tokio::spawn(
        Upstream {
            control: control.clone(),
            stop: Arc::clone(&stop),
            flow: Arc::clone(&flow),
            resize: Arc::clone(&resize),
            status: Arc::clone(&status),
        }
        .write(write_half, stdin_rx, pong_rx),
    );
    let downstream = tokio::spawn(
        Downstream {
            control: control.clone(),
            stop: Arc::clone(&stop),
            flow: Arc::clone(&flow),
            tx: writer.tx.clone(),
            pongs: pong_tx,
            status: Arc::clone(&status),
        }
        .read(read_half, leftover),
    );
    let input = tokio::spawn(
        Input {
            control: control.clone(),
            stop: Arc::clone(&stop),
            flow: Arc::clone(&flow),
            tx: writer.tx.clone(),
            stdin: stdin_tx,
            resize,
        }
        .run(stream, early),
    );
    watch(&control, &plan, &stop, &flow, &writer.tx, deadline).await;
    let end = stop.end().unwrap_or(End::Unavailable);
    let exit_status = match end {
        End::Exited => exit_code(status.get().copied()),
        _ => None,
    };
    let exit = exit_status.map(|code| TerminalExit::Status(u32::from(code)));
    let closing = protocol::closing(end);
    let reference = (closing.code.is_some() && closing.error.is_some()).then(new_denial_reference);
    tokio::join!(
        writer.finish(end, exit.as_ref(), reference.as_deref()),
        hang_up(downstream, upstream, input),
    );
    audit::closed(&KubeClosed {
        user_id: &plan.user.id,
        session_id: &session_id,
        reason: closing.audit,
        exit_status,
        bytes_in: flow.bytes_in.load(Ordering::Relaxed),
        bytes_out: flow.bytes_out.load(Ordering::Relaxed),
        duration: control.tick().saturating_sub(started),
        serial,
        reference: reference.as_deref(),
    });
    drop(admission);
}

#[cfg(test)]
mod tests {
    use jaunt_kube::ExecStatus;

    use std::time::Duration;

    use super::{
        EXIT_GRACE, RESIZE_INTERVAL, STDIN_QUEUE, UPGRADE_TIMEOUT, dial_end, exit_code,
        recording_of, status_end,
    };
    use crate::web::terminal::kube::KubeGateRefusal;
    use crate::web::terminal::kube::dial::KubeDialRefusal;
    use crate::web::terminal::live::End;
    use crate::web::terminal::protocol::Recording;

    #[test]
    fn the_status_of_the_exec_decides_the_end_and_only_a_real_code_reaches_the_browser() {
        for (status, end, code) in [
            (Some(ExecStatus::Exited(0)), End::Exited, Some(0)),
            (Some(ExecStatus::Exited(3)), End::Exited, Some(3)),
            (Some(ExecStatus::Failed), End::ExecFailed, None),
            (Some(ExecStatus::Malformed), End::Exited, None),
            (Some(ExecStatus::Missing), End::Exited, None),
            (None, End::Exited, None),
        ] {
            assert_eq!(
                (status_end(status), exit_code(status)),
                (end, code),
                "{status:?}"
            );
        }
    }

    #[test]
    fn the_bounds_of_a_kube_terminal_are_pinned() {
        assert_eq!(
            (UPGRADE_TIMEOUT, EXIT_GRACE, RESIZE_INTERVAL, STDIN_QUEUE),
            (
                Duration::from_secs(15),
                Duration::from_secs(2),
                Duration::from_millis(100),
                8
            )
        );
    }

    #[test]
    fn the_recording_badge_follows_the_session_row() {
        for (record, record_input, expected) in [
            (Some(false), Some(true), Recording::Off),
            (Some(false), None, Recording::Off),
            (Some(true), Some(false), Recording::Output),
            (Some(true), Some(true), Recording::Full),
            (None, None, Recording::Full),
        ] {
            assert_eq!(
                recording_of(record, record_input),
                expected,
                "{record:?} {record_input:?}"
            );
        }
    }

    #[test]
    fn a_refused_dial_tells_the_browser_a_generic_code_and_the_audit_the_reason() {
        for (refusal, end) in [
            (KubeDialRefusal::Revoked, End::Revoked),
            (
                KubeDialRefusal::Limit {
                    retry_after: std::time::Duration::from_secs(6),
                },
                End::TooManyRequests,
            ),
            (
                KubeDialRefusal::Gate(KubeGateRefusal::ClusterLimit),
                End::TooManyRequests,
            ),
            (
                KubeDialRefusal::Gate(KubeGateRefusal::AddressLimit),
                End::TooManyRequests,
            ),
            (
                KubeDialRefusal::Gate(KubeGateRefusal::UnknownCluster),
                End::Denied,
            ),
            (
                KubeDialRefusal::Gate(KubeGateRefusal::NodeNotConnected),
                End::Unavailable,
            ),
            (KubeDialRefusal::Tls, End::Unavailable),
            (KubeDialRefusal::Timeout, End::Unavailable),
            (KubeDialRefusal::NotConfigured, End::Unavailable),
        ] {
            assert_eq!(dial_end(refusal).0, end, "{refusal:?}");
        }
    }
}
