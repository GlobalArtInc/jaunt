use std::future::poll_fn;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::header::{
    AUTHORIZATION, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST,
    SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, SEC_WEBSOCKET_PROTOCOL, TRANSFER_ENCODING,
    UPGRADE,
};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body::Body;
use hyper::body::Incoming;
use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use jaunt_kube::{
    ApiRequest, ChannelProtocol, Verb, protocol_from_response, query_flag, query_value,
    query_values, rewrite_subprotocol_offer, strip_websocket_extensions,
};
use jaunt_limits::{ConcurrencyGuard, ConcurrencyLimiter};
use jaunt_proto::{
    ChildSessionKind, ChildSessionRefusal, ChildSessionRequest, ServiceOutcome,
    is_kube_child_session_id,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinHandle;

use super::body::ProxyBody;
use super::child::{ChildLink, ChildReporter, ExecTarget, LostRecording};
use super::connection::Connection;
use super::policy::upstream_headers;
use super::splice::{ExecSide, Splice};
use super::status;
use super::upstream::{Upstream, UpstreamError};
use crate::recording::{ExecIdentity, ExecRecording};
use crate::run::api::ApiError;

const WEBSOCKET: &str = "websocket";
const SPDY: &str = "SPDY/3.1";
const UPGRADE_TOKEN: &str = "upgrade";
const PORT_FORWARD_TUNNEL: &str = "SPDY/3.1+portforward.k8s.io";
const STREAM_PROTOCOL: &str = "x-stream-protocol-version";
const USERS_TRACKED: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Exec,
    Attach,
    PortForward,
}

impl Kind {
    fn child(self) -> Option<ChildSessionKind> {
        match self {
            Kind::Exec => Some(ChildSessionKind::Exec),
            Kind::Attach => Some(ChildSessionKind::Attach),
            Kind::PortForward => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    WebSocket,
    Spdy,
}

impl Wire {
    fn token(self) -> &'static str {
        match self {
            Wire::WebSocket => WEBSOCKET,
            Wire::Spdy => SPDY,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Offered {
    Channels(ChannelProtocol),
    PortForwardTunnel,
}

struct Recognized {
    kind: Kind,
    wire: Wire,
    namespace: String,
    pod: String,
    container: String,
    tty: bool,
    command: Option<String>,
}

pub(super) struct UpgradeUsers(ConcurrencyLimiter<(String, String)>);

impl UpgradeUsers {
    pub(super) fn new(per_user: usize) -> Self {
        Self(ConcurrencyLimiter::new(per_user, USERS_TRACKED))
    }
}

pub(super) struct Upgrades {
    active: watch::Sender<usize>,
    outcome: Mutex<Option<ServiceOutcome>>,
    slots: Arc<Semaphore>,
}

impl Upgrades {
    pub(super) fn new(per_connection: usize) -> Arc<Self> {
        Arc::new(Self {
            active: watch::Sender::new(0),
            outcome: Mutex::new(None),
            slots: Arc::new(Semaphore::new(per_connection.min(Semaphore::MAX_PERMITS))),
        })
    }

    fn lease(
        self: &Arc<Self>,
        users: &UpgradeUsers,
        service: &str,
        user: &str,
    ) -> Option<UpgradeLease> {
        let connection = Arc::clone(&self.slots).try_acquire_owned().ok()?;
        let user = users
            .0
            .try_acquire((service.to_owned(), user.to_owned()))
            .ok()?;
        self.active
            .send_modify(|active| *active = active.saturating_add(1));
        Some(UpgradeLease {
            upgrades: Arc::clone(self),
            _connection: connection,
            _user: user,
        })
    }

    pub(super) async fn finished(&self) {
        let mut active = self.active.subscribe();
        drop(active.wait_for(|active| *active == 0).await);
    }

    pub(super) fn outcome(&self) -> Option<ServiceOutcome> {
        *self.outcome.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(super) struct UpgradeLease {
    upgrades: Arc<Upgrades>,
    _connection: OwnedSemaphorePermit,
    _user: ConcurrencyGuard<(String, String)>,
}

impl UpgradeLease {
    pub(super) fn note(&self, outcome: ServiceOutcome) {
        if outcome != ServiceOutcome::Closed {
            self.upgrades
                .outcome
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_or_insert(outcome);
        }
    }
}

impl Drop for UpgradeLease {
    fn drop(&mut self) {
        self.upgrades
            .active
            .send_modify(|active| *active = active.saturating_sub(1));
    }
}

struct Child {
    link: ChildLink,
    record: bool,
    record_input: bool,
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Pending {
    child: Option<Child>,
    recording: Option<ExecRecording>,
    lost: Option<Arc<LostRecording>>,
    record_input: bool,
}

impl Pending {
    fn give_up(mut self, outcome: ServiceOutcome) {
        if let Some(child) = self.child.take() {
            child.link.report(outcome, 0, 0);
        }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if let Some(recording) = self.recording.take() {
            recording.discard();
        }
    }
}

impl Connection {
    pub(super) async fn upgrade(
        &self,
        mut request: Request<Incoming>,
        classified: &ApiRequest,
    ) -> Response<ProxyBody> {
        let recognized = match recognize(&request, classified) {
            Ok(recognized) => recognized,
            Err(unfit) => return unfit.response(),
        };
        let Ok(decision) = &self.decision else {
            return status::decision_unusable();
        };
        let on_client = hyper::upgrade::on(&mut request);
        let (parts, body) = request.into_parts();
        drop(body);
        let mut headers = match upstream_headers(parts.headers, decision, self.client_ip) {
            Ok(headers) => headers,
            Err(refused) => return status::refused(refused, decision),
        };
        let offered = match recognized.wire {
            Wire::WebSocket => match offer(&mut headers, recognized.kind) {
                Some(offered) => Some(offered),
                None => return status::subprotocol_refused(),
            },
            Wire::Spdy => None,
        };
        let child_kind = recognized.kind.child();
        if recognized.wire == Wire::Spdy && child_kind.is_some() && self.record_exec {
            return status::spdy_needs_recording();
        }
        let shared = &self.shared;
        let Some(lease) = self
            .upgrades
            .lease(&shared.upgrade_users, &self.service, &self.user_id)
        else {
            return status::too_many_upgrades(shared.limits);
        };
        let upstream = &shared.upstream;
        let Some(bearer) = upstream.bearer() else {
            return status::unreachable();
        };
        let Some(uri) = parts
            .uri
            .path_and_query()
            .and_then(|path| Uri::builder().path_and_query(path.clone()).build().ok())
        else {
            return status::bad_path();
        };
        let Ok(host) = HeaderValue::from_str(upstream.authority().as_str()) else {
            return status::unreachable();
        };
        let target = ExecTarget {
            namespace: recognized.namespace.clone(),
            pod: recognized.pod.clone(),
            container: recognized.container.clone(),
            tty: recognized.tty,
        };
        let mut pending = Pending {
            child: None,
            recording: None,
            lost: None,
            record_input: false,
        };
        let channels = match offered {
            Some(Offered::Channels(protocol)) => Some(protocol),
            Some(Offered::PortForwardTunnel) | None => None,
        };
        if let Some(kind) = child_kind {
            if recognized.wire == Wire::WebSocket
                && self.record_exec
                && !shared.recordings.can_start()
            {
                tracing::warn!(
                    target: "jaunt::agent",
                    session_id = self.session_id.as_str(),
                    "the session recorder cannot start; an exec that must be recorded was refused"
                );
                return status::recorder_unavailable();
            }
            let child = match self.open_child(kind, &target).await {
                Ok(child) => child,
                Err(refused) => return refused.response(),
            };
            let records = child.record;
            let record_input = child.record_input;
            pending.record_input = record_input;
            let child_id = child.link.session_id().to_owned();
            pending.child = Some(child);
            if records {
                let Some(protocol) = channels else {
                    tracing::warn!(
                        target: "jaunt::agent",
                        session_id = child_id.as_str(),
                        "control asked to record an exec that arrived over SPDY; it was refused"
                    );
                    pending.give_up(ServiceOutcome::Closed);
                    return status::spdy_needs_recording();
                };
                let lost = LostRecording::new(shared.events.clone(), &child_id);
                let hook = Arc::clone(&lost);
                pending.lost = Some(lost);
                let opened = shared.recordings.open_exec(
                    ExecIdentity {
                        session_id: child_id.clone(),
                        user: self.user_id.clone(),
                        started_at: shared.clock.now(),
                        kind,
                        tty: recognized.tty,
                        record_input,
                        protocol,
                        command: recognized.command.clone(),
                    },
                    Box::new(move || hook.report()),
                );
                match opened {
                    Ok(recording) => pending.recording = Some(recording),
                    Err(reason) => {
                        tracing::warn!(
                            target: "jaunt::agent",
                            session_id = child_id.as_str(),
                            reason = reason.reason(),
                            "the recording of an exec cannot start; the exec was refused"
                        );
                        pending.give_up(ServiceOutcome::Closed);
                        return status::recorder_unavailable();
                    }
                }
            }
        }
        headers.insert(AUTHORIZATION, bearer);
        headers.insert(HOST, host);
        headers.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        headers.insert(UPGRADE, HeaderValue::from_static(recognized.wire.token()));
        let mut forwarded = Request::new(ProxyBody::Fixed(None));
        *forwarded.method_mut() = parts.method;
        *forwarded.uri_mut() = uri;
        *forwarded.version_mut() = Version::HTTP_11;
        *forwarded.headers_mut() = headers;
        let clock = &shared.clock;
        let now = clock.now();
        let deadline = now.checked_add(shared.limits.head_timeout).unwrap_or(now);
        let exchanged = tokio::select! {
            biased;
            () = self.stopping.cancelled() => {
                pending.give_up(ServiceOutcome::Closed);
                return status::ending();
            }
            () = clock.sleep_until(deadline) => {
                pending.give_up(ServiceOutcome::UpstreamError);
                return status::timeout();
            }
            exchanged = exchange(upstream, forwarded) => exchanged,
        };
        let (response, driver) = match exchanged {
            Ok(exchanged) => exchanged,
            Err(error) => {
                upstream.log_failure(&error);
                pending.give_up(ServiceOutcome::UpstreamError);
                return status::unreachable();
            }
        };
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            let relayed = tokio::select! {
                biased;
                () = self.stopping.cancelled() => status::ending(),
                () = clock.sleep_until(deadline) => status::timeout(),
                relayed = relay_refusal(response, shared.limits.upgrade_error_body_bytes) => relayed,
            };
            drop(driver);
            pending.give_up(ServiceOutcome::UpstreamError);
            return relayed;
        }
        if let Err(problem) = check_switch(response.headers(), recognized.wire, offered) {
            tracing::warn!(
                target: "jaunt::agent",
                problem,
                "the Kubernetes API server answered an upgrade in a way that cannot be relayed; the client got 502"
            );
            drop(driver);
            pending.give_up(ServiceOutcome::UpstreamError);
            return status::upgrade_failed();
        }
        let mut answer = Response::new(ProxyBody::Fixed(None));
        *answer.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        let answered = answer.headers_mut();
        answered.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        answered.insert(UPGRADE, HeaderValue::from_static(recognized.wire.token()));
        for name in [
            SEC_WEBSOCKET_ACCEPT,
            SEC_WEBSOCKET_PROTOCOL,
            HeaderName::from_static(STREAM_PROTOCOL),
        ] {
            for value in response.headers().get_all(&name) {
                answered.append(name.clone(), value.clone());
            }
        }
        let upstream_io: Result<Upgraded, ()> = tokio::select! {
            biased;
            () = self.stopping.cancelled() => Err(()),
            () = clock.sleep_until(deadline) => Err(()),
            upgraded = hyper::upgrade::on(response) => upgraded.map_err(|error| {
                tracing::debug!(
                    target: "jaunt::agent",
                    error = %error,
                    "the connection to the Kubernetes API server was not handed over after the upgrade"
                );
            }),
        };
        drop(driver);
        let Ok(upstream_io) = upstream_io else {
            pending.give_up(ServiceOutcome::UpstreamError);
            return status::upgrade_failed();
        };
        let exec = match pending.child.take() {
            Some(child) => {
                shared
                    .events
                    .session(child.link.session_id())
                    .emit(target.start_event());
                let lost = pending.lost.take().unwrap_or_else(|| {
                    LostRecording::new(shared.events.clone(), child.link.session_id())
                });
                Some(ExecSide {
                    link: child.link,
                    target,
                    recording: pending.recording.take(),
                    record_input: pending.record_input,
                    lost,
                })
            }
            None => None,
        };
        let splice = Splice {
            client: on_client,
            upstream: upstream_io,
            lease,
            exec,
            channels: channels.filter(|_| child_kind.is_some()),
            stopping: self.stopping.clone(),
            reason: self.reason.clone(),
            clock: Arc::clone(&shared.clock),
            limits: shared.limits,
            events: shared.events.clone(),
        };
        tokio::spawn(splice.run());
        answer
    }

    async fn open_child(
        &self,
        kind: ChildSessionKind,
        target: &ExecTarget,
    ) -> Result<Child, NoChild> {
        let request = ChildSessionRequest {
            parent_session_id: self.session_id.clone(),
            namespace: target.namespace.clone(),
            pod: target.pod.clone(),
            container: target.container.clone(),
            tty: target.tty,
            kind,
        };
        if !request.is_well_formed() {
            return Err(NoChild::Invalid);
        }
        let shared = &self.shared;
        let clock = &shared.clock;
        let now = clock.now();
        let deadline = now.checked_add(shared.limits.child_timeout).unwrap_or(now);
        let answer = tokio::select! {
            biased;
            () = self.stopping.cancelled() => return Err(NoChild::Ending),
            () = clock.sleep_until(deadline) => None,
            answer = shared.children.open(&request) => Some(answer),
        };
        let grant = match answer {
            Some(Ok(grant)) => grant,
            Some(Err(error)) => {
                if let Some((refusal, retry_after)) = refusal_of(&error) {
                    tracing::info!(
                        target: "jaunt::agent",
                        session_id = self.session_id.as_str(),
                        code = refusal.code(),
                        "control refused an exec session"
                    );
                    return Err(NoChild::Refused(refusal, retry_after));
                }
                tracing::warn!(
                    target: "jaunt::agent",
                    session_id = self.session_id.as_str(),
                    error = %error,
                    "asking control for an exec session failed"
                );
                return Err(NoChild::Failed);
            }
            None => {
                tracing::warn!(
                    target: "jaunt::agent",
                    session_id = self.session_id.as_str(),
                    "control did not answer about an exec session in time"
                );
                return Err(NoChild::Failed);
            }
        };
        if !is_kube_child_session_id(&grant.session_id) {
            tracing::error!(
                target: "jaunt::agent",
                session_id = self.session_id.as_str(),
                "control answered an exec session with an id that is not a child session id; the exec was refused"
            );
            return Err(NoChild::Failed);
        }
        let reporter = Arc::new(ChildReporter {
            children: Arc::clone(&shared.children),
            events: shared.events.clone(),
            clock: Arc::clone(&shared.clock),
            flush_timeout: shared.limits.child_flush_timeout,
            end_timeout: shared.limits.child_end_timeout,
        });
        Ok(Child {
            link: ChildLink::new(grant.session_id, self.reason.clone(), reporter),
            record: grant.record,
            record_input: grant.record_input,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoChild {
    Ending,
    Invalid,
    Refused(ChildSessionRefusal, Option<Duration>),
    Failed,
}

impl NoChild {
    fn response(self) -> Response<ProxyBody> {
        match self {
            NoChild::Ending => status::ending(),
            NoChild::Invalid => status::invalid_target(),
            NoChild::Refused(refusal, retry_after) => status::child_refused(refusal, retry_after),
            NoChild::Failed => status::child_failed(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unfit {
    Unsupported,
    Malformed,
}

impl Unfit {
    fn response(self) -> Response<ProxyBody> {
        match self {
            Unfit::Unsupported => status::upgrade_unsupported(),
            Unfit::Malformed => status::upgrade_malformed(),
        }
    }
}

fn refusal_of(error: &ApiError) -> Option<(ChildSessionRefusal, Option<Duration>)> {
    match error {
        ApiError::Status {
            code, retry_after, ..
        } => ChildSessionRefusal::from_code(code).map(|refusal| (refusal, *retry_after)),
        _ => None,
    }
}

fn recognize<B>(request: &Request<B>, classified: &ApiRequest) -> Result<Recognized, Unfit> {
    if request.version() != Version::HTTP_11 {
        return Err(Unfit::Unsupported);
    }
    let ApiRequest::Resource(resource) = classified else {
        return Err(Unfit::Unsupported);
    };
    let kind = match resource.verb() {
        Verb::Exec => Kind::Exec,
        Verb::Attach => Kind::Attach,
        Verb::PortForward => Kind::PortForward,
        _ => return Err(Unfit::Unsupported),
    };
    let (Some(namespace), Some(pod)) = (resource.namespace(), resource.name()) else {
        return Err(Unfit::Unsupported);
    };
    let headers = request.headers();
    if !lists_upgrade(headers) || carries_body(headers) {
        return Err(Unfit::Malformed);
    }
    let wire = match upgrade_token(headers) {
        Token::One(wire) => wire,
        Token::Other => return Err(Unfit::Unsupported),
        Token::Malformed => return Err(Unfit::Malformed),
    };
    if wire == Wire::WebSocket && request.method() != Method::GET {
        return Err(Unfit::Malformed);
    }
    let query = request.uri().query();
    let container = query_value(query, "container")
        .map(|value| String::from_utf8_lossy(&value).into_owned())
        .unwrap_or_default();
    let command = match kind {
        Kind::Exec => command_line(&query_values(query, "command").unwrap_or_default()),
        Kind::Attach | Kind::PortForward => None,
    };
    Ok(Recognized {
        kind,
        wire,
        namespace: namespace.to_owned(),
        pod: pod.to_owned(),
        container,
        tty: kind != Kind::PortForward && query_flag(query, "tty"),
        command,
    })
}

fn tokens(headers: &HeaderMap, name: &HeaderName) -> Vec<String> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|value| {
            value
                .as_bytes()
                .split(|byte| *byte == b',')
                .map(|token| String::from_utf8_lossy(token.trim_ascii()).into_owned())
                .collect::<Vec<_>>()
        })
        .collect()
}

fn lists_upgrade(headers: &HeaderMap) -> bool {
    tokens(headers, &CONNECTION)
        .iter()
        .any(|token| token.eq_ignore_ascii_case(UPGRADE_TOKEN))
}

fn carries_body(headers: &HeaderMap) -> bool {
    if headers.contains_key(TRANSFER_ENCODING) {
        return true;
    }
    let mut lengths = headers.get_all(CONTENT_LENGTH).iter();
    match (lengths.next(), lengths.next()) {
        (None, _) => false,
        (Some(length), None) => length.as_bytes() != b"0",
        (Some(_), Some(_)) => true,
    }
}

enum Token {
    One(Wire),
    Other,
    Malformed,
}

fn upgrade_token(headers: &HeaderMap) -> Token {
    let offered = tokens(headers, &UPGRADE);
    let [token] = offered.as_slice() else {
        return Token::Malformed;
    };
    if token.eq_ignore_ascii_case(WEBSOCKET) {
        Token::One(Wire::WebSocket)
    } else if token.eq_ignore_ascii_case(SPDY) {
        Token::One(Wire::Spdy)
    } else if token.is_empty() {
        Token::Malformed
    } else {
        Token::Other
    }
}

fn offer(headers: &mut HeaderMap, kind: Kind) -> Option<Offered> {
    strip_websocket_extensions(headers);
    match kind {
        Kind::Exec | Kind::Attach => rewrite_subprotocol_offer(headers).map(Offered::Channels),
        Kind::PortForward => {
            let offered = tokens(headers, &SEC_WEBSOCKET_PROTOCOL)
                .iter()
                .any(|token| token == PORT_FORWARD_TUNNEL);
            headers.remove(SEC_WEBSOCKET_PROTOCOL);
            offered.then(|| {
                headers.insert(
                    SEC_WEBSOCKET_PROTOCOL,
                    HeaderValue::from_static(PORT_FORWARD_TUNNEL),
                );
                Offered::PortForwardTunnel
            })
        }
    }
}

fn check_switch(
    headers: &HeaderMap,
    wire: Wire,
    offered: Option<Offered>,
) -> Result<(), &'static str> {
    if !lists_upgrade(headers) {
        return Err("connection");
    }
    match upgrade_token(headers) {
        Token::One(answered) if answered == wire => {}
        _ => return Err("upgrade"),
    }
    match (wire, offered) {
        (Wire::Spdy, _) => Ok(()),
        (Wire::WebSocket, _) if headers.contains_key(SEC_WEBSOCKET_EXTENSIONS) => Err("extension"),
        (Wire::WebSocket, Some(Offered::Channels(protocol))) => {
            protocol_from_response(headers, protocol)
                .map(|_| ())
                .map_err(|_| "subprotocol")
        }
        (Wire::WebSocket, Some(Offered::PortForwardTunnel)) => {
            let mut values = headers.get_all(SEC_WEBSOCKET_PROTOCOL).iter();
            match (values.next(), values.next()) {
                (Some(value), None) if value.as_bytes() == PORT_FORWARD_TUNNEL.as_bytes() => Ok(()),
                _ => Err("subprotocol"),
            }
        }
        (Wire::WebSocket, None) => Err("subprotocol"),
    }
}

async fn exchange(
    upstream: &Upstream,
    request: Request<ProxyBody>,
) -> Result<(Response<Incoming>, AbortOnDrop), UpstreamError> {
    let stream = upstream.connect_upgrade().await?;
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .handshake(TokioIo::new(stream))
        .await
        .map_err(UpstreamError::Http1)?;
    let driver = AbortOnDrop(tokio::spawn(async move {
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(
                target: "jaunt::agent",
                error = %error,
                "an upgrade connection to the Kubernetes API server ended with an error"
            );
        }
    }));
    let response = sender
        .send_request(request)
        .await
        .map_err(UpstreamError::Request)?;
    Ok((response, driver))
}

async fn relay_refusal(response: Response<Incoming>, max_bytes: usize) -> Response<ProxyBody> {
    let (parts, mut body) = response.into_parts();
    let mut collected: Vec<u8> = Vec::new();
    loop {
        let frame = poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await;
        match frame {
            None => break,
            Some(Ok(frame)) => {
                if let Ok(data) = frame.into_data() {
                    if collected.len().saturating_add(data.len()) > max_bytes {
                        return status::upgrade_failed();
                    }
                    collected.extend_from_slice(&data);
                }
            }
            Some(Err(error)) => {
                tracing::debug!(
                    target: "jaunt::agent",
                    error = %error,
                    "the refusal of an upgrade by the Kubernetes API server could not be read"
                );
                return status::upgrade_failed();
            }
        }
    }
    let mut relayed = Response::new(ProxyBody::fixed(Bytes::from(collected)));
    *relayed.status_mut() = parts.status;
    for name in [CONTENT_TYPE, CONTENT_ENCODING] {
        if let Some(value) = parts.headers.get(&name) {
            relayed.headers_mut().insert(name, value.clone());
        }
    }
    relayed
}

fn command_line(words: &[Vec<u8>]) -> Option<String> {
    if words.is_empty() {
        return None;
    }
    let quoted: Vec<String> = words
        .iter()
        .map(|word| quote(&String::from_utf8_lossy(word)))
        .collect();
    Some(quoted.join(" "))
}

fn quote(word: &str) -> String {
    let plain = !word.is_empty()
        && word.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
                )
        });
    if plain {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
pub(super) fn quoted_command(words: &[&str]) -> Option<String> {
    let words: Vec<Vec<u8>> = words.iter().map(|word| word.as_bytes().to_vec()).collect();
    command_line(&words)
}
