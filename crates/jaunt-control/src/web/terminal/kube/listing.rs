use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error as StdError;
use std::fmt;
use std::io;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequest, FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::{BodyExt, Empty};
use hyper::body::Incoming;
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use jaunt_audit::new_denial_reference;
use jaunt_limits::{Rate, RateLimiter};
use jaunt_policy::KubeDecision;
use jaunt_proto::{is_kube_container_name, is_kube_namespace, is_kube_pod_name};
use jaunt_store::{Service, ServiceKind, User};
use jaunt_tunnel::ServiceName;
use rustls::AlertDescription;
use serde::de::{IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, timeout_at};
use tokio_util::sync::CancellationToken;

use super::dial::{self, DialRequest, KubeDial, KubeDialRefusal};
use super::{KubeGateRefusal, locked};
use crate::control::Control;
use crate::http::{BodyFailure, error_response, json_body, json_response, server_error};
use crate::identity::policy_identity;
use crate::limits::too_many_requests;
use crate::nodes::MAX_NODES;
use crate::service_route::resource_of;
use crate::web::session::{Rejection, WebSession};
use crate::web::terminal::open::client_address;

pub(crate) const KUBE_LISTING_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_LISTINGS_PER_USER: usize = 2;
const MAX_LISTINGS: usize = 16;
const MAX_NAMESPACES: usize = 500;
const MAX_PODS: usize = 200;
const MAX_CONTAINERS: usize = 32;
const VERSION_BODY_BYTES: usize = 64 * 1024;
const NAMESPACE_BODY_BYTES: usize = 2 * 1024 * 1024;
const POD_BODY_BYTES: usize = 4 * 1024 * 1024;
const MIN_EXEC_MINOR: u32 = 30;
const CLOSE_BOUND: Duration = Duration::from_secs(1);
const VERSION_PATH: &str = "/version";
const NAMESPACES_PATH: &str = "/api/v1/namespaces?limit=500";
const PODS_QUERY: &str = "pods?limit=200&fieldSelector=status.phase%3DRunning";
const USER_AGENT: &str = concat!("jaunt-web/", env!("CARGO_PKG_VERSION"));
const ACCEPT: &str = "application/json";
const IMPERSONATE_USER: &str = "impersonate-user";
const PHASE: &str = "list";
const DENIALS_PER_USER: Rate = Rate::clamped(5, 6);
const DENIAL_USERS_TRACKED: usize = 4096;

#[derive(Default)]
struct Book {
    per_user: HashMap<String, usize>,
    total: usize,
}

pub(crate) struct Listings {
    book: Mutex<Book>,
    timeout: Mutex<Duration>,
    shutdown: CancellationToken,
    denials: RateLimiter<String>,
    held_back: AtomicU64,
}

impl Default for Listings {
    fn default() -> Self {
        Listings {
            book: Mutex::new(Book::default()),
            timeout: Mutex::new(KUBE_LISTING_TIMEOUT),
            shutdown: CancellationToken::new(),
            denials: RateLimiter::new(DENIALS_PER_USER, DENIAL_USERS_TRACKED),
            held_back: AtomicU64::new(0),
        }
    }
}

struct Slot<'a> {
    listings: &'a Listings,
    user_id: String,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        let mut book = self.listings.book();
        book.total = book.total.saturating_sub(1);
        if let Some(open) = book.per_user.get_mut(&self.user_id) {
            *open = open.saturating_sub(1);
            if *open == 0 {
                book.per_user.remove(&self.user_id);
            }
        }
    }
}

struct Denial<'a> {
    user_id: &'a str,
    reason: &'static str,
    cluster: &'a str,
    namespace: Option<&'a str>,
    client_addr: SocketAddr,
}

impl Listings {
    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn admit(&self, user_id: &str) -> Option<Slot<'_>> {
        let mut book = self.book();
        let open = book.per_user.get(user_id).copied().unwrap_or(0);
        if open >= MAX_LISTINGS_PER_USER || book.total >= MAX_LISTINGS {
            return None;
        }
        book.total += 1;
        book.per_user.insert(user_id.to_owned(), open + 1);
        Some(Slot {
            listings: self,
            user_id: user_id.to_owned(),
        })
    }

    fn timeout(&self) -> Duration {
        *locked(&self.timeout)
    }

    pub(crate) fn close(&self) {
        self.shutdown.cancel();
    }

    #[cfg(feature = "test-support")]
    pub(crate) fn set_timeout(&self, bound: Duration) {
        *locked(&self.timeout) = bound;
    }

    fn record(&self, denial: &Denial<'_>, now: Duration) -> Option<String> {
        if !self
            .denials
            .check(&denial.user_id.to_owned(), now)
            .is_allowed()
        {
            self.held_back.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let reference = new_denial_reference();
        let suppressed = self.held_back.swap(0, Ordering::Relaxed);
        tracing::info!(
            target: "jaunt::audit",
            event = "terminal.kube.denied",
            user_id = denial.user_id,
            reason = denial.reason,
            phase = PHASE,
            cluster = denial.cluster,
            namespace = denial.namespace,
            client_addr = %denial.client_addr,
            suppressed,
            "ref" = reference.as_str()
        );
        Some(reference)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamespacesRequest {
    cluster: String,
    #[serde(default)]
    user: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PodsRequest {
    cluster: String,
    namespace: String,
    #[serde(default)]
    user: Option<String>,
}

#[derive(Serialize)]
struct ClusterBody {
    cluster: String,
    labels: BTreeMap<String, String>,
    connected: bool,
    users: Vec<String>,
    recording: &'static str,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct NamespacesBody {
    exec_supported: bool,
    namespaces: Option<Vec<String>>,
    truncated: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    too_large: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct PodsBody {
    pods: Option<Vec<PodBody>>,
    truncated: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    too_large: bool,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct PodBody {
    name: String,
    containers: Vec<ContainerBody>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct ContainerBody {
    name: String,
    running: bool,
}

#[derive(Serialize)]
struct RefusalBody<'a> {
    error: &'static str,
    #[serde(rename = "ref", skip_serializing_if = "Option::is_none")]
    reference: Option<&'a str>,
}

struct Caller {
    session: WebSession,
    client_addr: SocketAddr,
}

impl Caller {
    fn user(&self) -> &User {
        self.session.user()
    }
}

fn not_found() -> Response {
    error_response(StatusCode::NOT_FOUND, "not_found")
}

fn invalid() -> Response {
    error_response(StatusCode::BAD_REQUEST, "invalid_request")
}

fn unavailable() -> Response {
    error_response(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
}

enum Stopped {
    Session(Rejection),
    Body(BodyFailure),
    Server,
}

impl IntoResponse for Stopped {
    fn into_response(self) -> Response {
        match self {
            Stopped::Session(rejection) => rejection.into_response(),
            Stopped::Body(failure) => failure.into_response(),
            Stopped::Server => server_error(),
        }
    }
}

async fn caller(control: &Control, parts: &mut Parts) -> Result<Caller, Stopped> {
    let session = WebSession::from_request_parts(parts, control)
        .await
        .map_err(Stopped::Session)?;
    let Some(client_addr) = client_address(parts) else {
        tracing::error!(target: "jaunt::web", "the peer address of a kube listing request is unknown");
        return Err(Stopped::Server);
    };
    Ok(Caller {
        session,
        client_addr,
    })
}

async fn read_json<T: serde::de::DeserializeOwned>(
    control: &Control,
    parts: Parts,
    body: Body,
) -> Result<T, Stopped> {
    let headers = parts.headers.clone();
    let bytes = Bytes::from_request(Request::from_parts(parts, body), control).await;
    json_body(&headers, bytes).map_err(Stopped::Body)
}

const fn recording(decision: &KubeDecision) -> &'static str {
    match (decision.record_exec, decision.record_input) {
        (false, _) => "off",
        (true, true) => "full",
        (true, false) => "output",
    }
}

fn routed<'a>(control: &Control, serving: &'a [Service]) -> (Option<&'a Service>, bool) {
    let connected = serving
        .iter()
        .find(|service| control.presence.connected_since(&service.node_id).is_some());
    match connected {
        Some(service) => (Some(service), true),
        None => (serving.first(), false),
    }
}

pub(crate) async fn clusters(State(control): State<Control>, request: Request) -> Response {
    if !control.web_kube_enabled() {
        return not_found();
    }
    let (mut parts, _body) = request.into_parts();
    let caller = match caller(&control, &mut parts).await {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let offered = match control.store.services().offered().await {
        Ok(offered) => offered,
        Err(err) => {
            tracing::error!(target: "jaunt::web", error = %err, "listing the clusters failed");
            return server_error();
        }
    };
    let mut by_name: BTreeMap<&str, Vec<Service>> = BTreeMap::new();
    for service in &offered {
        if service.kind == ServiceKind::Kubernetes {
            by_name
                .entry(service.name.as_str())
                .or_default()
                .push(service.clone());
        }
    }
    let policy = control.policy_snapshot();
    let identity = policy_identity(caller.user());
    let mut listed = Vec::new();
    for (name, mut serving) in by_name {
        serving.sort_by(|left, right| {
            (left.approved_at, &left.id).cmp(&(right.approved_at, &right.id))
        });
        let (Some(chosen), connected) = routed(&control, &serving) else {
            continue;
        };
        let decision = policy.authorize_kube(&identity, &resource_of(chosen));
        if !decision.allowed {
            continue;
        }
        listed.push(ClusterBody {
            cluster: name.to_owned(),
            labels: chosen.labels.clone(),
            connected,
            recording: recording(&decision),
            users: decision.users,
        });
        if listed.len() == MAX_NODES {
            break;
        }
    }
    json_response(StatusCode::OK, &listed)
}

pub(crate) async fn namespaces(State(control): State<Control>, request: Request) -> Response {
    if !control.web_kube_enabled() {
        return not_found();
    }
    let (mut parts, body) = request.into_parts();
    let caller = match caller(&control, &mut parts).await {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let asked: NamespacesRequest = match read_json(&control, parts, body).await {
        Ok(asked) => asked,
        Err(refused) => return refused.into_response(),
    };
    if ServiceName::new(&asked.cluster).is_err() {
        return invalid();
    }
    let target = Target {
        cluster: &asked.cluster,
        namespace: None,
    };
    list(&control, &caller, &target, asked.user.as_deref()).await
}

pub(crate) async fn pods(State(control): State<Control>, request: Request) -> Response {
    if !control.web_kube_enabled() {
        return not_found();
    }
    let (mut parts, body) = request.into_parts();
    let caller = match caller(&control, &mut parts).await {
        Ok(caller) => caller,
        Err(refused) => return refused.into_response(),
    };
    let asked: PodsRequest = match read_json(&control, parts, body).await {
        Ok(asked) => asked,
        Err(refused) => return refused.into_response(),
    };
    if ServiceName::new(&asked.cluster).is_err() || !is_kube_namespace(&asked.namespace) {
        return invalid();
    }
    let target = Target {
        cluster: &asked.cluster,
        namespace: Some(&asked.namespace),
    };
    list(&control, &caller, &target, asked.user.as_deref()).await
}

struct Target<'a> {
    cluster: &'a str,
    namespace: Option<&'a str>,
}

enum Reach {
    Allowed(KubeDecision),
    Denied,
    Away,
}

async fn reach(control: &Control, user: &User, cluster: &str) -> Result<Reach, Stopped> {
    let serving = control
        .store
        .services()
        .serving(ServiceKind::Kubernetes, cluster)
        .await
        .map_err(|err| {
            tracing::error!(target: "jaunt::web", error = %err, "looking up a cluster for the browser failed");
            Stopped::Server
        })?;
    let (Some(chosen), connected) = routed(control, &serving) else {
        return Ok(Reach::Denied);
    };
    let policy = control.policy_snapshot();
    let decision = policy.authorize_kube(&policy_identity(user), &resource_of(chosen));
    Ok(if !decision.allowed {
        Reach::Denied
    } else if !connected {
        Reach::Away
    } else {
        Reach::Allowed(decision)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Choice {
    NotAllowed,
    Required,
}

fn choose<'a>(users: &[String], asked: Option<&'a str>) -> Result<Option<&'a str>, Choice> {
    match asked {
        Some(user) if users.iter().any(|allowed| allowed == user) => Ok(Some(user)),
        Some(_) => Err(Choice::NotAllowed),
        None if users.len() > 1 => Err(Choice::Required),
        None => Ok(None),
    }
}

fn refuse(
    control: &Control,
    caller: &Caller,
    target: &Target<'_>,
    reason: &'static str,
    status: StatusCode,
    error: &'static str,
) -> Response {
    let reference = control.web.terminals.kube.listings.record(
        &Denial {
            user_id: &caller.user().id,
            reason,
            cluster: target.cluster,
            namespace: target.namespace,
            client_addr: caller.client_addr,
        },
        control.tick(),
    );
    json_response(
        status,
        &RefusalBody {
            error,
            reference: reference.as_deref(),
        },
    )
}

fn denied(
    control: &Control,
    caller: &Caller,
    target: &Target<'_>,
    reason: &'static str,
) -> Response {
    refuse(
        control,
        caller,
        target,
        reason,
        StatusCode::FORBIDDEN,
        "denied",
    )
}

async fn list(
    control: &Control,
    caller: &Caller,
    target: &Target<'_>,
    asked_user: Option<&str>,
) -> Response {
    let decision = match reach(control, caller.user(), target.cluster).await {
        Ok(Reach::Allowed(decision)) => decision,
        Ok(Reach::Denied) => return denied(control, caller, target, "denied"),
        Ok(Reach::Away) => return unavailable(),
        Err(failed) => return failed.into_response(),
    };
    let impersonate = match choose(&decision.users, asked_user) {
        Ok(None) => None,
        Ok(Some(user)) => match HeaderValue::from_str(user) {
            Ok(value) => Some(value),
            Err(_) => return invalid(),
        },
        Err(Choice::NotAllowed) => return denied(control, caller, target, "user_not_allowed"),
        Err(Choice::Required) => return invalid(),
    };
    let listings = &control.web.terminals.kube.listings;
    let Some(_slot) = listings.admit(&caller.user().id) else {
        return refuse(
            control,
            caller,
            target,
            "limit",
            StatusCode::TOO_MANY_REQUESTS,
            "limit",
        );
    };
    let token = listings.shutdown.child_token();
    let _cancel_when_dropped = token.clone().drop_guard();
    let deadline = Instant::now() + listings.timeout();
    let request = DialRequest {
        user: caller.user(),
        cluster: target.cluster,
        client_addr: caller.client_addr,
        shutdown: token.clone(),
    };
    let dialled = tokio::select! {
        biased;
        () = token.cancelled() => return unavailable(),
        dialled = timeout_at(deadline, dial::dial(control, request)) => dialled,
    };
    let mut dial = match dialled {
        Ok(Ok(dial)) => dial,
        Ok(Err(refusal)) => return refused_dial(control, caller, target, refusal),
        Err(_) => return timed_out(target),
    };
    let wanted = match target.namespace {
        Some(namespace) => Wanted::Pods(namespace),
        None => Wanted::Namespaces,
    };
    let fetched = tokio::select! {
        biased;
        () = token.cancelled() => Err(Broke::Unavailable),
        fetched = timeout_at(deadline, exchange(&mut dial, impersonate.as_ref(), wanted)) => {
            fetched.unwrap_or(Err(Broke::Timeout))
        }
    };
    let fetched = match fetched {
        Ok(listed) if !token.is_cancelled() => {
            let close_by = deadline.max(Instant::now() + CLOSE_BOUND);
            if timeout_at(close_by, dial.close()).await.is_err() {
                tracing::debug!(target: "jaunt::web", cluster = target.cluster, "closing a listing connection took too long; it was dropped");
            }
            Ok(listed)
        }
        Ok(_) => {
            token.cancel();
            drop(dial);
            Err(Broke::Unavailable)
        }
        Err(broke) => {
            token.cancel();
            drop(dial);
            Err(broke)
        }
    };
    match fetched {
        Ok(Listed::Namespaces(body)) => json_response(StatusCode::OK, &body),
        Ok(Listed::Pods(body)) => json_response(StatusCode::OK, &body),
        Err(Broke::Denied) => denied(control, caller, target, "denied_by_agent"),
        Err(Broke::Timeout) => timed_out(target),
        Err(Broke::Unavailable) => {
            tracing::debug!(target: "jaunt::web", cluster = target.cluster, "listing a cluster for the browser failed");
            unavailable()
        }
    }
}

fn timed_out(target: &Target<'_>) -> Response {
    tracing::warn!(target: "jaunt::web", cluster = target.cluster, "listing a cluster for the browser timed out");
    unavailable()
}

fn refused_dial(
    control: &Control,
    caller: &Caller,
    target: &Target<'_>,
    refusal: KubeDialRefusal,
) -> Response {
    match refusal {
        KubeDialRefusal::InvalidCluster => invalid(),
        KubeDialRefusal::Revoked => denied(control, caller, target, "revoked"),
        KubeDialRefusal::Limit { retry_after } => {
            control.web.terminals.kube.listings.record(
                &Denial {
                    user_id: &caller.user().id,
                    reason: "too_many_requests",
                    cluster: target.cluster,
                    namespace: target.namespace,
                    client_addr: caller.client_addr,
                },
                control.tick(),
            );
            too_many_requests(retry_after)
        }
        KubeDialRefusal::Timeout => timed_out(target),
        KubeDialRefusal::Gate(KubeGateRefusal::AddressLimit | KubeGateRefusal::ClusterLimit) => {
            refuse(
                control,
                caller,
                target,
                "gate_limit",
                StatusCode::TOO_MANY_REQUESTS,
                "too_many_requests",
            )
        }
        KubeDialRefusal::NotConfigured
        | KubeDialRefusal::Unavailable
        | KubeDialRefusal::Tls
        | KubeDialRefusal::Gate(
            KubeGateRefusal::UnknownCluster
            | KubeGateRefusal::NodeNotConnected
            | KubeGateRefusal::AgentUnavailable
            | KubeGateRefusal::ControlUnavailable,
        ) => {
            tracing::debug!(target: "jaunt::web", cluster = target.cluster, refusal = %refusal, "a cluster could not be reached for the browser");
            unavailable()
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum Wanted<'a> {
    Namespaces,
    Pods(&'a str),
}

#[derive(Debug, PartialEq, Eq)]
enum Listed {
    Namespaces(NamespacesBody),
    Pods(PodsBody),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Broke {
    Denied,
    Unavailable,
    Timeout,
}

enum Failure {
    Http(hyper::Error),
    Unavailable,
}

impl From<hyper::Error> for Failure {
    fn from(error: hyper::Error) -> Self {
        Failure::Http(error)
    }
}

struct Counted<'a> {
    inner: &'a mut KubeDial,
    answered: &'a AtomicBool,
}

impl AsyncRead for Counted<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let polled = Pin::new(&mut *this.inner).poll_read(cx, buf);
        if matches!(polled, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            this.answered.store(true, Ordering::Relaxed);
        }
        polled
    }
}

impl AsyncWrite for Counted<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().inner).poll_shutdown(cx)
    }
}

fn refusing_alert(error: &(dyn StdError + 'static)) -> Option<bool> {
    let mut current = Some(error);
    while let Some(error) = current {
        let tls = error.downcast_ref::<rustls::Error>().or_else(|| {
            error
                .downcast_ref::<io::Error>()
                .and_then(io::Error::get_ref)
                .and_then(|inner| inner.downcast_ref::<rustls::Error>())
        });
        if let Some(rustls::Error::AlertReceived(alert)) = tls {
            return Some(matches!(
                alert,
                AlertDescription::BadCertificate
                    | AlertDescription::UnknownCA
                    | AlertDescription::CertificateRequired
                    | AlertDescription::AccessDenied
            ));
        }
        current = error.source();
    }
    None
}

fn classify(failure: &Failure, ended: Option<&hyper::Error>, answered: bool) -> Broke {
    let Failure::Http(error) = failure else {
        return Broke::Unavailable;
    };
    let alert = refusing_alert(error).or_else(|| ended.and_then(|ended| refusing_alert(ended)));
    match alert {
        Some(true) => Broke::Denied,
        Some(false) => Broke::Unavailable,
        None if answered => Broke::Unavailable,
        None => Broke::Denied,
    }
}

struct Headers<'a> {
    host: HeaderValue,
    user: Option<&'a HeaderValue>,
}

async fn exchange(
    dial: &mut KubeDial,
    user: Option<&HeaderValue>,
    wanted: Wanted<'_>,
) -> Result<Listed, Broke> {
    let host = HeaderValue::from_str(dial.host()).map_err(|_| Broke::Unavailable)?;
    let answered = AtomicBool::new(false);
    let io = TokioIo::new(Counted {
        inner: dial,
        answered: &answered,
    });
    let (mut sender, connection) = http1::handshake::<_, Empty<Bytes>>(io)
        .await
        .map_err(|_| Broke::Unavailable)?;
    let headers = Headers { host, user };
    let mut work = pin!(fetch(&mut sender, &headers, wanted));
    let mut connection = pin!(connection);
    let mut ended = None;
    let mut running = true;
    loop {
        tokio::select! {
            biased;
            done = &mut work => {
                return done.map_err(|failure| {
                    classify(&failure, ended.as_ref(), answered.load(Ordering::Relaxed))
                });
            }
            outcome = &mut connection, if running => {
                running = false;
                ended = outcome.err();
            }
        }
    }
}

fn request(
    headers: &Headers<'_>,
    path: &str,
    last: bool,
) -> Result<hyper::Request<Empty<Bytes>>, Failure> {
    let mut builder = hyper::Request::get(path)
        .header(header::HOST, headers.host.clone())
        .header(header::USER_AGENT, USER_AGENT)
        .header(header::ACCEPT, ACCEPT);
    if last {
        builder = builder.header(header::CONNECTION, "close");
    }
    if let Some(user) = headers.user {
        builder = builder.header(IMPERSONATE_USER, user.clone());
    }
    builder.body(Empty::new()).map_err(|_| Failure::Unavailable)
}

enum Drained {
    Whole(Vec<u8>),
    TooLarge,
}

async fn read_capped(body: Incoming, cap: usize) -> Result<Drained, Failure> {
    let declared = hyper::body::Body::size_hint(&body).lower();
    if usize::try_from(declared).map_or(true, |declared| declared > cap) {
        return Ok(Drained::TooLarge);
    }
    let mut body = body;
    let mut bytes = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(data) = frame?.into_data() else {
            continue;
        };
        if data.len() > cap.saturating_sub(bytes.len()) {
            return Ok(Drained::TooLarge);
        }
        bytes.extend_from_slice(&data);
    }
    Ok(Drained::Whole(bytes))
}

fn plain(response: &hyper::Response<Incoming>) -> bool {
    response
        .headers()
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .all(|value| value.as_bytes().eq_ignore_ascii_case(b"identity"))
}

enum Page {
    Forbidden,
    TooLarge,
    Body(Vec<u8>),
}

async fn page(
    sender: &mut SendRequest<Empty<Bytes>>,
    headers: &Headers<'_>,
    path: &str,
    cap: usize,
    last: bool,
) -> Result<(Page, bool), Failure> {
    sender.ready().await?;
    let response = sender.send_request(request(headers, path, last)?).await?;
    match response.status() {
        StatusCode::FORBIDDEN => {
            let drained = !last
                && matches!(
                    read_capped(response.into_body(), VERSION_BODY_BYTES).await?,
                    Drained::Whole(_)
                );
            Ok((Page::Forbidden, drained))
        }
        StatusCode::OK if plain(&response) => match read_capped(response.into_body(), cap).await? {
            Drained::Whole(bytes) => Ok((Page::Body(bytes), true)),
            Drained::TooLarge => Ok((Page::TooLarge, false)),
        },
        _ => Err(Failure::Unavailable),
    }
}

async fn fetch(
    sender: &mut SendRequest<Empty<Bytes>>,
    headers: &Headers<'_>,
    wanted: Wanted<'_>,
) -> Result<Listed, Failure> {
    match wanted {
        Wanted::Namespaces => {
            let (page, reusable) = page(
                sender,
                headers,
                NAMESPACES_PATH,
                NAMESPACE_BODY_BYTES,
                false,
            )
            .await?;
            let listed = match page {
                Page::Forbidden => (None, false, false),
                Page::TooLarge => (None, false, true),
                Page::Body(bytes) => {
                    let (namespaces, truncated) =
                        parse_namespaces(&bytes).ok_or(Failure::Unavailable)?;
                    (Some(namespaces), truncated, false)
                }
            };
            let exec_supported = reusable && version(sender, headers).await;
            let (namespaces, truncated, too_large) = listed;
            Ok(Listed::Namespaces(NamespacesBody {
                exec_supported,
                namespaces,
                truncated,
                too_large,
            }))
        }
        Wanted::Pods(namespace) => {
            let encoded: String = form_urlencoded::byte_serialize(namespace.as_bytes()).collect();
            let path = format!("/api/v1/namespaces/{encoded}/{PODS_QUERY}");
            let body = match page(sender, headers, &path, POD_BODY_BYTES, true).await?.0 {
                Page::Forbidden => PodsBody {
                    pods: None,
                    truncated: false,
                    too_large: false,
                },
                Page::TooLarge => PodsBody {
                    pods: None,
                    truncated: false,
                    too_large: true,
                },
                Page::Body(bytes) => {
                    let (pods, truncated) = parse_pods(&bytes).ok_or(Failure::Unavailable)?;
                    PodsBody {
                        pods: Some(pods),
                        truncated,
                        too_large: false,
                    }
                }
            };
            Ok(Listed::Pods(body))
        }
    }
}

async fn version(sender: &mut SendRequest<Empty<Bytes>>, headers: &Headers<'_>) -> bool {
    if sender.ready().await.is_err() {
        return false;
    }
    let Ok(asked) = request(headers, VERSION_PATH, true) else {
        return false;
    };
    let Ok(response) = sender.send_request(asked).await else {
        return false;
    };
    if response.status() != StatusCode::OK || !plain(&response) {
        return false;
    }
    matches!(
        read_capped(response.into_body(), VERSION_BODY_BYTES).await,
        Ok(Drained::Whole(bytes)) if exec_supported(&bytes)
    )
}

#[derive(Deserialize)]
struct VersionInfo {
    #[serde(default)]
    major: Option<String>,
    #[serde(default)]
    minor: Option<String>,
}

fn exec_supported(body: &[u8]) -> bool {
    serde_json::from_slice::<VersionInfo>(body)
        .ok()
        .and_then(|info| Some(supports_exec(&info.major?, &info.minor?)))
        .unwrap_or(false)
}

fn supports_exec(major: &str, minor: &str) -> bool {
    let digits = minor.strip_suffix('+').unwrap_or(minor);
    major == "1"
        && !digits.is_empty()
        && digits.len() <= 9
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && digits
            .parse::<u32>()
            .is_ok_and(|minor| minor >= MIN_EXEC_MINOR)
}

struct Bounded<T, const N: usize> {
    kept: Vec<T>,
    over: bool,
}

impl<T, const N: usize> Default for Bounded<T, N> {
    fn default() -> Self {
        Bounded {
            kept: Vec::new(),
            over: false,
        }
    }
}

struct CappedVisitor<T, const N: usize>(PhantomData<T>);

impl<'de, T: Deserialize<'de>, const N: usize> Visitor<'de> for CappedVisitor<T, N> {
    type Value = Bounded<T, N>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a list")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut capped = Bounded::default();
        while capped.kept.len() < N {
            match seq.next_element::<T>()? {
                Some(item) => capped.kept.push(item),
                None => return Ok(capped),
            }
        }
        while seq.next_element::<IgnoredAny>()?.is_some() {
            capped.over = true;
        }
        Ok(capped)
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for Bounded<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_seq(CappedVisitor::<T, N>(PhantomData))
    }
}

#[derive(Deserialize, Default)]
struct ListMeta {
    #[serde(default, rename = "continue")]
    next: Option<String>,
}

impl ListMeta {
    fn continues(&self) -> bool {
        self.next.as_deref().is_some_and(|next| !next.is_empty())
    }
}

#[derive(Deserialize, Default)]
struct ObjectMeta {
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "deletionTimestamp")]
    deletion: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct Namespace {
    #[serde(default)]
    metadata: Option<ObjectMeta>,
}

#[derive(Deserialize)]
struct NamespaceList {
    #[serde(default)]
    metadata: Option<ListMeta>,
    #[serde(default)]
    items: Option<Bounded<Namespace, MAX_NAMESPACES>>,
}

#[derive(Deserialize)]
struct Pod {
    #[serde(default)]
    metadata: Option<ObjectMeta>,
    #[serde(default)]
    spec: Option<PodSpec>,
    #[serde(default)]
    status: Option<PodStatus>,
}

#[derive(Deserialize)]
struct PodSpec {
    #[serde(default)]
    containers: Option<Bounded<Container, MAX_CONTAINERS>>,
}

#[derive(Deserialize)]
struct Container {
    #[serde(default)]
    name: Option<String>,
}

#[derive(Deserialize)]
struct PodStatus {
    #[serde(default, rename = "containerStatuses")]
    statuses: Option<Bounded<ContainerStatus, MAX_CONTAINERS>>,
}

#[derive(Deserialize)]
struct ContainerStatus {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    state: Option<ContainerState>,
}

#[derive(Deserialize)]
struct ContainerState {
    #[serde(default)]
    running: Option<IgnoredAny>,
}

#[derive(Deserialize)]
struct PodList {
    #[serde(default)]
    metadata: Option<ListMeta>,
    #[serde(default)]
    items: Option<Bounded<Pod, MAX_PODS>>,
}

fn is_container_name(name: &str) -> bool {
    !name.is_empty() && is_kube_container_name(name)
}

fn note_dropped(what: &'static str, dropped: usize) {
    if dropped > 0 {
        tracing::debug!(target: "jaunt::web", what, dropped, "entries with names that are not kubernetes names were left out of a listing");
    }
}

fn parse_namespaces(body: &[u8]) -> Option<(Vec<String>, bool)> {
    let list: NamespaceList = serde_json::from_slice(body).ok()?;
    let items = list.items.unwrap_or_default();
    let mut dropped = 0;
    let mut names = BTreeSet::new();
    for namespace in items.kept {
        match namespace.metadata.and_then(|metadata| metadata.name) {
            Some(name) if is_kube_namespace(&name) => {
                names.insert(name);
            }
            _ => dropped += 1,
        }
    }
    note_dropped("namespaces", dropped);
    let truncated = items.over || list.metadata.is_some_and(|metadata| metadata.continues());
    Some((names.into_iter().collect(), truncated))
}

fn parse_pods(body: &[u8]) -> Option<(Vec<PodBody>, bool)> {
    let list: PodList = serde_json::from_slice(body).ok()?;
    let items = list.items.unwrap_or_default();
    let mut truncated = items.over || list.metadata.is_some_and(|metadata| metadata.continues());
    let mut dropped = 0;
    let mut pods: BTreeMap<String, Vec<ContainerBody>> = BTreeMap::new();
    for pod in items.kept {
        let metadata = pod.metadata.unwrap_or_default();
        if metadata.deletion.is_some() {
            continue;
        }
        let Some(name) = metadata.name.filter(|name| is_kube_pod_name(name)) else {
            dropped += 1;
            continue;
        };
        let statuses = pod
            .status
            .and_then(|status| status.statuses)
            .unwrap_or_default();
        let running: BTreeSet<String> = statuses
            .kept
            .into_iter()
            .filter(|status| {
                status
                    .state
                    .as_ref()
                    .is_some_and(|state| state.running.is_some())
            })
            .filter_map(|status| status.name)
            .collect();
        let declared = pod
            .spec
            .and_then(|spec| spec.containers)
            .unwrap_or_default();
        truncated |= declared.over;
        let mut containers = BTreeMap::new();
        for container in declared.kept {
            match container.name {
                Some(name) if is_container_name(&name) => {
                    let up = running.contains(&name);
                    containers.entry(name).or_insert(up);
                }
                _ => dropped += 1,
            }
        }
        pods.entry(name).or_insert_with(|| {
            containers
                .into_iter()
                .map(|(name, running)| ContainerBody { name, running })
                .collect()
        });
    }
    note_dropped("pods", dropped);
    Some((
        pods.into_iter()
            .map(|(name, containers)| PodBody { name, containers })
            .collect(),
        truncated,
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use std::io;

    use rustls::AlertDescription;

    use super::{
        Choice, ContainerBody, PodBody, choose, exec_supported, parse_namespaces, parse_pods,
        refusing_alert, supports_exec,
    };

    fn bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn named(names: &[String]) -> Value {
        json!({ "items": names.iter().map(|name| json!({ "metadata": { "name": name } })).collect::<Vec<_>>() })
    }

    #[test]
    fn exec_needs_kubernetes_1_30_or_later_and_garbage_says_no() {
        for (major, minor, supported) in [
            ("1", "29", false),
            ("1", "30", true),
            ("1", "30+", true),
            ("1", "31", true),
            ("1", "x", false),
            ("1", "", false),
            ("1", "+", false),
            ("1", "+30", false),
            ("1", "3 0", false),
            ("2", "31", false),
            ("01", "31", false),
        ] {
            assert_eq!(supports_exec(major, minor), supported, "{major}.{minor}");
        }
        assert!(exec_supported(
            br#"{"major":"1","minor":"30+","gitVersion":"v1.30.2"}"#
        ));
        for garbage in [
            b"not json".as_slice(),
            br#"{"major":1,"minor":31}"#,
            br#"{"minor":"31"}"#,
            br#"[]"#,
        ] {
            assert!(!exec_supported(garbage), "{garbage:?}");
        }
    }

    #[test]
    fn names_that_are_not_kubernetes_names_are_dropped() {
        let hostile = [
            "Prod".to_owned(),
            "a\u{7}b".to_owned(),
            "../etc".to_owned(),
            "a/b".to_owned(),
            "<b>x</b>".to_owned(),
            String::new(),
            "x".repeat(64),
            "kube-system".to_owned(),
        ];
        let (namespaces, truncated) = parse_namespaces(&bytes(&named(&hostile))).unwrap();
        assert_eq!(namespaces, ["kube-system"]);
        assert!(!truncated);

        let pod = |name: &str| {
            json!({
                "metadata": { "name": name },
                "spec": { "containers": [{ "name": "app" }, { "name": "Side" }, { "name": "" }] },
                "status": { "containerStatuses": [{ "name": "app", "state": { "running": {} } }] }
            })
        };
        let long = format!("{}.{}", "a".repeat(126), "b".repeat(127));
        let mut items: Vec<Value> = ["Api-1", "a\u{7}b", "../etc", "a/b", long.as_str()]
            .iter()
            .map(|name| pod(name))
            .collect();
        items.push(pod(&"c".repeat(63)));
        items.push(pod("api-1.web"));
        let (pods, _) = parse_pods(&bytes(&json!({ "items": items }))).unwrap();
        let app = || {
            vec![ContainerBody {
                name: "app".to_owned(),
                running: true,
            }]
        };
        assert_eq!(
            pods,
            [
                PodBody {
                    name: "api-1.web".to_owned(),
                    containers: app(),
                },
                PodBody {
                    name: "c".repeat(63),
                    containers: app(),
                },
            ]
        );
    }

    #[test]
    fn terminating_pods_are_dropped_and_declared_containers_show_once_sorted_with_their_state() {
        let body = json!({
            "items": [
                {
                    "metadata": { "name": "api-1" },
                    "spec": {
                        "initContainers": [{ "name": "migrate" }],
                        "ephemeralContainers": [{ "name": "debugger" }],
                        "containers": [{ "name": "sidecar" }, { "name": "app" }, { "name": "app" }]
                    },
                    "status": { "containerStatuses": [
                        { "name": "app", "state": { "running": { "startedAt": "now" } } },
                        { "name": "sidecar", "state": { "waiting": { "reason": "CrashLoopBackOff" } } },
                        { "name": "debugger", "state": { "running": {} } }
                    ] }
                },
                {
                    "metadata": { "name": "api-0", "deletionTimestamp": "2026-11-29T10:00:00Z" },
                    "spec": { "containers": [{ "name": "app" }] }
                },
                { "metadata": { "name": "api-2", "deletionTimestamp": null } },
                { "metadata": { "name": "api-2" }, "spec": { "containers": [{ "name": "other" }] } }
            ]
        });
        let (pods, truncated) = parse_pods(&bytes(&body)).unwrap();
        assert!(!truncated);
        assert_eq!(
            pods,
            [
                PodBody {
                    name: "api-1".to_owned(),
                    containers: vec![
                        ContainerBody {
                            name: "app".to_owned(),
                            running: true,
                        },
                        ContainerBody {
                            name: "sidecar".to_owned(),
                            running: false,
                        },
                    ],
                },
                PodBody {
                    name: "api-2".to_owned(),
                    containers: Vec::new(),
                },
            ]
        );
    }

    #[test]
    fn record_caps_and_a_continue_token_mark_a_listing_truncated() {
        let names = |count: usize| -> Vec<String> {
            (0..count).map(|index| format!("ns-{index:04}")).collect()
        };
        let (kept, truncated) = parse_namespaces(&bytes(&named(&names(500)))).unwrap();
        assert_eq!((kept.len(), truncated), (500, false));
        let (kept, truncated) = parse_namespaces(&bytes(&named(&names(501)))).unwrap();
        assert_eq!((kept.len(), truncated), (500, true));
        let mut continued = named(&names(3));
        continued["metadata"] = json!({ "continue": "eyJ2IjoibWV0YS5rOHMuaW8vdjEifQ" });
        assert!(parse_namespaces(&bytes(&continued)).unwrap().1);
        continued["metadata"] = json!({ "continue": "" });
        assert!(!parse_namespaces(&bytes(&continued)).unwrap().1);

        let pods = |count: usize, containers: usize| {
            json!({ "items": (0..count).map(|index| json!({
                "metadata": { "name": format!("pod-{index}") },
                "spec": { "containers": (0..containers).map(|slot| json!({ "name": format!("c-{slot}") })).collect::<Vec<_>>() }
            })).collect::<Vec<_>>() })
        };
        let (kept, truncated) = parse_pods(&bytes(&pods(200, 32))).unwrap();
        assert_eq!(
            (kept.len(), kept[0].containers.len(), truncated),
            (200, 32, false)
        );
        let (kept, truncated) = parse_pods(&bytes(&pods(201, 1))).unwrap();
        assert_eq!((kept.len(), truncated), (200, true));
        let (kept, truncated) = parse_pods(&bytes(&pods(1, 33))).unwrap();
        assert_eq!((kept[0].containers.len(), truncated), (32, true));
    }

    #[test]
    fn a_user_is_chosen_only_among_the_users_policy_gives() {
        let one = ["alice@example.com".to_owned()];
        let two = ["app".to_owned(), "dave".to_owned()];
        assert_eq!(choose(&one, None), Ok(None));
        assert_eq!(
            choose(&one, Some("alice@example.com")),
            Ok(Some("alice@example.com"))
        );
        assert_eq!(choose(&two, Some("app")), Ok(Some("app")));
        assert_eq!(choose(&two, None), Err(Choice::Required));
        for stranger in ["root", "App", "app ", ""] {
            assert_eq!(
                choose(&two, Some(stranger)),
                Err(Choice::NotAllowed),
                "{stranger:?}"
            );
        }
    }

    #[test]
    fn only_alerts_about_the_certificate_or_access_count_as_a_refusal() {
        let alerted = |alert| io::Error::other(rustls::Error::AlertReceived(alert));
        for (alert, refusal) in [
            (AlertDescription::BadCertificate, true),
            (AlertDescription::UnknownCA, true),
            (AlertDescription::CertificateRequired, true),
            (AlertDescription::AccessDenied, true),
            (AlertDescription::InternalError, false),
            (AlertDescription::HandshakeFailure, false),
        ] {
            assert_eq!(refusing_alert(&alerted(alert)), Some(refusal), "{alert:?}");
        }
        let eof = io::Error::from(io::ErrorKind::UnexpectedEof);
        assert_eq!(refusing_alert(&eof), None);
    }
}
