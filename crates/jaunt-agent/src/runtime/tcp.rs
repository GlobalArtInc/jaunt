use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use jaunt_limits::{ConcurrencyLimiter, LogThrottle};
use jaunt_proto::{
    AgentEventValue, AnnouncedService, MAX_SERVICES_PER_AGENT, ServiceKind, ServiceOutcome,
    ServiceSettings,
};
use jaunt_tunnel::{BoxFuture, ServiceName, StreamKind};
use rustix::net::sockopt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use super::directory::ServiceDirectory;
use super::events::{SessionEvent, SessionEvents};
use super::handler::{
    EndReason as SessionEnd, HandlerError, ServiceConnection, ServiceGrant, ServiceHandler,
    ServiceSession, ServiceStream,
};
use crate::clock::Clock;

const SPLICE_BUFFER: usize = 16 * 1024;
pub const CLIENT_ADDR_BYTES: usize = 64;
const SESSION_START: &str = "tcp.session.start";
const SESSION_END: &str = "tcp.session.end";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpLimits {
    pub sessions_per_service: usize,
    pub connect_timeout: Duration,
    pub half_close_grace: Duration,
    pub failures_before_pause: u32,
    pub failure_pause: Duration,
    pub keepalive_idle: Duration,
    pub keepalive_interval: Duration,
    pub keepalive_probes: u32,
    pub refusal_log_every: Duration,
}

pub const TCP_LIMITS: TcpLimits = TcpLimits {
    sessions_per_service: 256,
    connect_timeout: Duration::from_secs(10),
    half_close_grace: Duration::from_secs(30),
    failures_before_pause: 5,
    failure_pause: Duration::from_secs(5),
    keepalive_idle: Duration::from_secs(60),
    keepalive_interval: Duration::from_secs(20),
    keepalive_probes: 3,
    refusal_log_every: Duration::from_secs(60),
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    Closed,
    IdleTimeout,
    MaxDuration,
    Cancelled,
    UpstreamError,
    ClientError,
    ServiceLimit,
    UpstreamUnavailable,
    HalfCloseTimeout,
}

impl EndReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::IdleTimeout => "idle_timeout",
            Self::MaxDuration => "max_duration",
            Self::Cancelled => "cancelled",
            Self::UpstreamError => "upstream_error",
            Self::ClientError => "client_error",
            Self::ServiceLimit => "service_limit",
            Self::UpstreamUnavailable => "upstream_unavailable",
            Self::HalfCloseTimeout => "half_close_timeout",
        }
    }

    const fn outcome(self) -> ServiceOutcome {
        match self {
            Self::Closed | Self::Cancelled | Self::HalfCloseTimeout => ServiceOutcome::Closed,
            Self::IdleTimeout => ServiceOutcome::IdleTimeout,
            Self::MaxDuration => ServiceOutcome::MaxDuration,
            Self::ClientError => ServiceOutcome::ProtocolError,
            Self::UpstreamError | Self::ServiceLimit | Self::UpstreamUnavailable => {
                ServiceOutcome::UpstreamError
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFailure {
    TimedOut,
    Connect(io::ErrorKind),
    SocketOptions(io::ErrorKind),
}

impl DialFailure {
    const fn stage(self) -> &'static str {
        match self {
            Self::TimedOut => "connect_timeout",
            Self::Connect(_) => "connect",
            Self::SocketOptions(_) => "socket_options",
        }
    }

    const fn kind(self) -> io::ErrorKind {
        match self {
            Self::TimedOut => io::ErrorKind::TimedOut,
            Self::Connect(kind) | Self::SocketOptions(kind) => kind,
        }
    }
}

struct Upstream {
    address: String,
    idle_timeout: Duration,
    throttles: Arc<Throttles>,
}

#[derive(Debug, Default)]
struct DialHealth {
    failures: u32,
    paused_until: Option<SystemTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Dialed {
    service: ServiceName,
    address: String,
}

#[derive(Debug, Default)]
struct Health {
    upstreams: HashMap<Dialed, DialHealth>,
    overflow: DialHealth,
}

impl Health {
    fn full(&self) -> bool {
        self.upstreams.len() >= MAX_SERVICES_PER_AGENT
    }

    fn find(&self, dialed: &Dialed) -> Option<&DialHealth> {
        match self.upstreams.get(dialed) {
            Some(found) => Some(found),
            None if self.full() => Some(&self.overflow),
            None => None,
        }
    }

    fn entry(&mut self, dialed: &Dialed) -> &mut DialHealth {
        if !self.upstreams.contains_key(dialed) && self.full() {
            return &mut self.overflow;
        }
        self.upstreams.entry(dialed.clone()).or_default()
    }

    fn forget(&mut self, dialed: &Dialed) {
        if self.upstreams.remove(dialed).is_none() && self.full() {
            self.overflow = DialHealth::default();
        }
    }
}

fn serves(directory: &ServiceDirectory, dialed: &Dialed) -> bool {
    directory
        .find(StreamKind::Tcp, &dialed.service)
        .is_some_and(|entry| entry.declared.address.as_deref() == Some(dialed.address.as_str()))
}

struct Throttles {
    service_limit: LogThrottle,
    paused: LogThrottle,
    dial: LogThrottle,
}

impl Throttles {
    fn new(every: Duration) -> Self {
        Self {
            service_limit: LogThrottle::new(every),
            paused: LogThrottle::new(every),
            dial: LogThrottle::new(every),
        }
    }
}

pub trait Connect: Send + Sync {
    fn connect<'a>(&'a self, address: &'a str) -> BoxFuture<'a, io::Result<TcpStream>>;
}

pub struct SystemConnect;

impl Connect for SystemConnect {
    fn connect<'a>(&'a self, address: &'a str) -> BoxFuture<'a, io::Result<TcpStream>> {
        Box::pin(TcpStream::connect(address))
    }
}

struct Inner {
    clock: Arc<dyn Clock>,
    limits: TcpLimits,
    connect: Arc<dyn Connect>,
    directory: watch::Receiver<Arc<ServiceDirectory>>,
    sessions: ConcurrencyLimiter<String>,
    health: Mutex<Health>,
    throttles: Mutex<HashMap<String, Arc<Throttles>>>,
    overflow: Arc<Throttles>,
    unconfigured: LogThrottle,
}

pub struct TcpHandler {
    inner: Arc<Inner>,
}

fn declared_upstream(declared: &AnnouncedService, service: &str) -> Option<(String, Duration)> {
    if declared.kind != ServiceKind::Tcp || declared.name != service {
        return None;
    }
    let Ok(ServiceSettings::Tcp(settings)) = declared.settings() else {
        return None;
    };
    let address = declared.address.clone()?;
    Some((address, Duration::from_secs(settings.idle_timeout_secs)))
}

fn later(time: SystemTime, by: Duration) -> SystemTime {
    time.checked_add(by).unwrap_or(time)
}

fn since_epoch(time: SystemTime) -> Duration {
    time.duration_since(UNIX_EPOCH).unwrap_or_default()
}

fn widen(value: u128) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

pub fn bounded(text: &str, limit: usize) -> String {
    text.get(..text.floor_char_boundary(limit))
        .unwrap_or_default()
        .to_owned()
}

impl TcpHandler {
    pub fn new(
        clock: Arc<dyn Clock>,
        limits: TcpLimits,
        directory: watch::Receiver<Arc<ServiceDirectory>>,
    ) -> Self {
        Self::with_connect(clock, limits, Arc::new(SystemConnect), directory)
    }

    pub fn with_connect(
        clock: Arc<dyn Clock>,
        limits: TcpLimits,
        connect: Arc<dyn Connect>,
        directory: watch::Receiver<Arc<ServiceDirectory>>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                clock,
                limits,
                connect,
                directory,
                sessions: ConcurrencyLimiter::new(
                    limits.sessions_per_service,
                    MAX_SERVICES_PER_AGENT,
                ),
                health: Mutex::new(Health::default()),
                throttles: Mutex::new(HashMap::new()),
                overflow: Arc::new(Throttles::new(limits.refusal_log_every)),
                unconfigured: LogThrottle::new(limits.refusal_log_every),
            }),
        }
    }

    #[cfg(test)]
    pub fn sessions_held(&self, service: &str) -> usize {
        self.inner.sessions.held(&service.to_owned())
    }

    #[cfg(test)]
    pub fn hold_session(&self, service: &str) -> Option<jaunt_limits::ConcurrencyGuard<String>> {
        self.inner.sessions.try_acquire(service.to_owned()).ok()
    }

    #[cfg(test)]
    pub fn share_throttles(&self, first: &str, second: &str) -> bool {
        Arc::ptr_eq(&self.inner.throttles(first), &self.inner.throttles(second))
    }

    #[cfg(test)]
    pub fn fail_dial(&self, service: &ServiceName, address: &str) -> u32 {
        self.inner.dial_failed(&Dialed {
            service: service.clone(),
            address: address.to_owned(),
        })
    }

    #[cfg(test)]
    pub fn failures_at(&self, service: &ServiceName, address: &str) -> Option<u32> {
        let dialed = Dialed {
            service: service.clone(),
            address: address.to_owned(),
        };
        self.inner
            .health()
            .find(&dialed)
            .map(|health| health.failures)
    }

    #[cfg(test)]
    pub fn upstreams_tracked(&self) -> usize {
        self.inner.health().upstreams.len()
    }
}

impl ServiceHandler for TcpHandler {
    fn serve(
        &self,
        connection: ServiceConnection,
        _grant: ServiceGrant,
        session: ServiceSession,
    ) -> BoxFuture<'static, Result<ServiceOutcome, HandlerError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move { inner.serve(connection, session).await })
    }
}

impl Inner {
    async fn serve(
        &self,
        connection: ServiceConnection,
        session: ServiceSession,
    ) -> Result<ServiceOutcome, HandlerError> {
        let ServiceConnection {
            stream,
            client_addr,
            ..
        } = connection;
        let service = session.service.as_str();
        let mut ledger = Ledger::open(Arc::clone(&self.clock), &session, &client_addr);
        let Some((address, idle_timeout)) = declared_upstream(&session.declared, service) else {
            if let Some(suppressed) = self.unconfigured.admit(since_epoch(self.clock.now())) {
                tracing::error!(
                    target: "jaunt::agent",
                    session_id = session.session_id.as_str(),
                    service,
                    suppressed,
                    "a TCP session names a service whose entry has no usable address; the session is closed"
                );
            }
            ledger.finish(EndReason::UpstreamError);
            return Err(HandlerError);
        };
        let dialed = Dialed {
            service: session.service.clone(),
            address: address.clone(),
        };
        let upstream = Upstream {
            address,
            idle_timeout,
            throttles: self.throttles(service),
        };
        let Ok(_slot) = self.sessions.try_acquire(service.to_owned()) else {
            self.refused(&session, &upstream, EndReason::ServiceLimit);
            return Ok(ledger.finish(EndReason::ServiceLimit));
        };
        if self.paused(&dialed) {
            self.refused(&session, &upstream, EndReason::UpstreamUnavailable);
            return Ok(ledger.finish(EndReason::UpstreamUnavailable));
        }
        let connected = tokio::select! {
            biased;
            () = session.cancel.cancelled() => return Ok(ledger.finish(EndReason::Cancelled)),
            connected = dial(
                self.connect.connect(upstream.address.as_str()),
                &self.limits,
                self.clock.as_ref(),
            ) => connected,
        };
        let upstream_stream = match connected {
            Ok(upstream_stream) => {
                self.dial_succeeded(&dialed);
                upstream_stream
            }
            Err(failure) => {
                let failures = self.dial_failed(&dialed);
                self.dial_logged(&session, &upstream, failure, failures);
                return Ok(ledger.finish(EndReason::UpstreamError));
            }
        };
        let reason = splice(
            stream,
            upstream_stream,
            &Splicing {
                cancel: &session.cancel,
                clock: self.clock.as_ref(),
                idle_timeout: upstream.idle_timeout,
                grace: self.limits.half_close_grace,
                moved: &ledger.moved,
            },
        )
        .await;
        Ok(ledger.finish(reason))
    }

    fn health(&self) -> std::sync::MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn throttles(&self, service: &str) -> Arc<Throttles> {
        let mut throttles = self
            .throttles
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(found) = throttles.get(service) {
            return Arc::clone(found);
        }
        if throttles.len() >= MAX_SERVICES_PER_AGENT {
            return Arc::clone(&self.overflow);
        }
        let made = Arc::new(Throttles::new(self.limits.refusal_log_every));
        throttles.insert(service.to_owned(), Arc::clone(&made));
        made
    }

    fn paused(&self, dialed: &Dialed) -> bool {
        let now = self.clock.now();
        self.health()
            .find(dialed)
            .and_then(|health| health.paused_until)
            .is_some_and(|until| now < until)
    }

    fn dial_succeeded(&self, dialed: &Dialed) {
        self.health().forget(dialed);
    }

    fn dial_failed(&self, dialed: &Dialed) -> u32 {
        let now = self.clock.now();
        let directory = Arc::clone(&self.directory.borrow());
        let mut health = self.health();
        if !health.upstreams.contains_key(dialed) {
            health.upstreams.retain(|known, _| {
                serves(&directory, known)
                    || self.sessions.held(&known.service.as_str().to_owned()) > 0
            });
        }
        let entry = health.entry(dialed);
        entry.failures = entry.failures.saturating_add(1);
        if entry.failures >= self.limits.failures_before_pause {
            entry.paused_until = Some(later(now, self.limits.failure_pause));
        }
        entry.failures
    }

    fn refused(&self, session: &ServiceSession, upstream: &Upstream, reason: EndReason) {
        let throttle = match reason {
            EndReason::ServiceLimit => &upstream.throttles.service_limit,
            _ => &upstream.throttles.paused,
        };
        let Some(suppressed) = throttle.admit(since_epoch(self.clock.now())) else {
            return;
        };
        tracing::warn!(
            target: "jaunt::agent",
            session_id = session.session_id.as_str(),
            service = session.service.as_str(),
            reason = reason.as_str(),
            suppressed,
            "a TCP session was refused before the agent connected to the service"
        );
    }

    fn dial_logged(
        &self,
        session: &ServiceSession,
        upstream: &Upstream,
        failure: DialFailure,
        failures: u32,
    ) {
        let Some(suppressed) = upstream.throttles.dial.admit(since_epoch(self.clock.now())) else {
            return;
        };
        tracing::warn!(
            target: "jaunt::agent",
            session_id = session.session_id.as_str(),
            service = session.service.as_str(),
            stage = failure.stage(),
            error_kind = %failure.kind(),
            failures,
            paused = failures >= self.limits.failures_before_pause,
            suppressed,
            "connecting to a TCP service failed; the session is closed"
        );
    }
}

pub async fn dial(
    connect: impl Future<Output = io::Result<TcpStream>>,
    limits: &TcpLimits,
    clock: &dyn Clock,
) -> Result<TcpStream, DialFailure> {
    let deadline = later(clock.now(), limits.connect_timeout);
    let stream = tokio::select! {
        connected = connect => {
            connected.map_err(|error| DialFailure::Connect(error.kind()))?
        }
        () = clock.sleep_until(deadline) => return Err(DialFailure::TimedOut),
    };
    socket_options(&stream, limits)
        .map_err(|errno| DialFailure::SocketOptions(io::Error::from(errno).kind()))?;
    Ok(stream)
}

fn socket_options(stream: &TcpStream, limits: &TcpLimits) -> rustix::io::Result<()> {
    sockopt::set_tcp_nodelay(stream, true)?;
    sockopt::set_socket_keepalive(stream, true)?;
    sockopt::set_tcp_keepidle(stream, limits.keepalive_idle)?;
    sockopt::set_tcp_keepintvl(stream, limits.keepalive_interval)?;
    sockopt::set_tcp_keepcnt(stream, limits.keepalive_probes)
}

#[derive(Debug, Default)]
struct Moved {
    up: AtomicU64,
    down: AtomicU64,
}

pub struct Ledger {
    events: SessionEvents,
    session_id: String,
    clock: Arc<dyn Clock>,
    cancel: CancellationToken,
    decided: SessionEnd,
    service: String,
    started: SystemTime,
    moved: Moved,
    closed: bool,
}

impl Ledger {
    pub fn open(clock: Arc<dyn Clock>, session: &ServiceSession, client_addr: &str) -> Self {
        let service = session.service.as_str().to_owned();
        session.events.emit(SessionEvent {
            name: SESSION_START,
            fields: BTreeMap::from([(
                "client_addr".to_owned(),
                AgentEventValue::Text(bounded(client_addr, CLIENT_ADDR_BYTES)),
            )]),
        });
        Self {
            events: session.events.clone(),
            session_id: session.session_id.clone(),
            started: clock.now(),
            clock,
            cancel: session.cancel.clone(),
            decided: session.reason.clone(),
            service,
            moved: Moved::default(),
            closed: false,
        }
    }

    pub fn finish(&mut self, natural: EndReason) -> ServiceOutcome {
        let reason = match natural {
            EndReason::Cancelled | EndReason::MaxDuration => self.stopped(),
            natural => {
                let outcome = natural.outcome();
                let decided = self.decided.decide(outcome);
                if decided == outcome {
                    natural
                } else {
                    decided_reason(decided)
                }
            }
        };
        self.record(reason);
        reason.outcome()
    }

    fn stopped(&self) -> EndReason {
        match self.decided.peek() {
            Some(decided) => decided_reason(decided),
            None if self.cancel.is_cancelled() => EndReason::Cancelled,
            None => EndReason::MaxDuration,
        }
    }

    fn record(&mut self, reason: EndReason) {
        if self.closed {
            return;
        }
        self.closed = true;
        let bytes_up = self.moved.up.load(Ordering::Acquire);
        let bytes_down = self.moved.down.load(Ordering::Acquire);
        let duration_ms = widen(
            self.clock
                .now()
                .duration_since(self.started)
                .unwrap_or_default()
                .as_millis(),
        );
        self.events.emit(SessionEvent {
            name: SESSION_END,
            fields: BTreeMap::from([
                (
                    "bytes_up".to_owned(),
                    AgentEventValue::Int(widen(u128::from(bytes_up))),
                ),
                (
                    "bytes_down".to_owned(),
                    AgentEventValue::Int(widen(u128::from(bytes_down))),
                ),
                ("duration_ms".to_owned(), AgentEventValue::Int(duration_ms)),
                (
                    "reason".to_owned(),
                    AgentEventValue::Text(reason.as_str().to_owned()),
                ),
            ]),
        });
        tracing::debug!(
            target: "jaunt::agent",
            session_id = self.session_id.as_str(),
            service = self.service.as_str(),
            reason = reason.as_str(),
            bytes_up,
            bytes_down,
            duration_ms,
            "a TCP session ended"
        );
    }
}

const fn decided_reason(decided: ServiceOutcome) -> EndReason {
    match decided {
        ServiceOutcome::Closed => EndReason::Cancelled,
        ServiceOutcome::IdleTimeout => EndReason::IdleTimeout,
        ServiceOutcome::MaxDuration => EndReason::MaxDuration,
        ServiceOutcome::ProtocolError => EndReason::ClientError,
        ServiceOutcome::UpstreamError => EndReason::UpstreamError,
    }
}

impl Drop for Ledger {
    fn drop(&mut self) {
        let reason = match self.decided.peek() {
            Some(decided) => decided_reason(decided),
            None if std::thread::panicking() => EndReason::UpstreamError,
            None => self.stopped(),
        };
        self.record(reason);
    }
}

struct Activity<'a> {
    clock: &'a dyn Clock,
    last: AtomicU64,
}

fn stamp(time: SystemTime) -> u64 {
    u64::try_from(since_epoch(time).as_nanos()).unwrap_or(u64::MAX)
}

impl<'a> Activity<'a> {
    fn new(clock: &'a dyn Clock) -> Self {
        Self {
            last: AtomicU64::new(stamp(clock.now())),
            clock,
        }
    }

    fn touch(&self) {
        self.last.store(stamp(self.clock.now()), Ordering::Release);
    }

    async fn idle(&self, timeout: Duration) {
        loop {
            let last = later(
                UNIX_EPOCH,
                Duration::from_nanos(self.last.load(Ordering::Acquire)),
            );
            let deadline = later(last, timeout);
            if self.clock.now() >= deadline {
                return;
            }
            self.clock.sleep_until(deadline).await;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    Client,
    Upstream,
}

impl Fault {
    const fn reason(self) -> EndReason {
        match self {
            Self::Client => EndReason::ClientError,
            Self::Upstream => EndReason::UpstreamError,
        }
    }
}

struct Splicing<'a> {
    cancel: &'a CancellationToken,
    clock: &'a dyn Clock,
    idle_timeout: Duration,
    grace: Duration,
    moved: &'a Moved,
}

enum First {
    Up,
    Down,
}

async fn splice(client: ServiceStream, upstream: TcpStream, splicing: &Splicing<'_>) -> EndReason {
    let activity = Activity::new(splicing.clock);
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = upstream.into_split();
    let up = pump(
        client_read,
        upstream_write,
        &splicing.moved.up,
        &activity,
        Fault::Client,
        Fault::Upstream,
    );
    let down = pump(
        upstream_read,
        client_write,
        &splicing.moved.down,
        &activity,
        Fault::Upstream,
        Fault::Client,
    );
    let idle = activity.idle(splicing.idle_timeout);
    tokio::pin!(up, down, idle);
    let first = tokio::select! {
        biased;
        () = splicing.cancel.cancelled() => return EndReason::Cancelled,
        pumped = &mut up => pumped.map(|()| First::Up),
        pumped = &mut down => pumped.map(|()| First::Down),
        () = &mut idle => return EndReason::IdleTimeout,
    };
    match first {
        Err(fault) => fault.reason(),
        Ok(First::Up) => remaining(down, idle, splicing).await,
        Ok(First::Down) => remaining(up, idle, splicing).await,
    }
}

async fn remaining<F, I>(
    other: Pin<&mut F>,
    idle: Pin<&mut I>,
    splicing: &Splicing<'_>,
) -> EndReason
where
    F: Future<Output = Result<(), Fault>>,
    I: Future<Output = ()>,
{
    let deadline = later(splicing.clock.now(), splicing.grace);
    tokio::select! {
        biased;
        () = splicing.cancel.cancelled() => EndReason::Cancelled,
        pumped = other => match pumped {
            Ok(()) => EndReason::Closed,
            Err(fault) => fault.reason(),
        },
        () = idle => EndReason::IdleTimeout,
        () = splicing.clock.sleep_until(deadline) => EndReason::HalfCloseTimeout,
    }
}

async fn pump<R, W>(
    mut from: R,
    mut to: W,
    moved: &AtomicU64,
    activity: &Activity<'_>,
    read_fault: Fault,
    write_fault: Fault,
) -> Result<(), Fault>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0_u8; SPLICE_BUFFER];
    loop {
        let read = from.read(&mut buffer).await.map_err(|_| read_fault)?;
        let chunk = buffer.get(..read).ok_or(read_fault)?;
        if chunk.is_empty() {
            return to.shutdown().await.map_err(|_| write_fault);
        }
        activity.touch();
        to.write_all(chunk).await.map_err(|_| write_fault)?;
        to.flush().await.map_err(|_| write_fault)?;
        moved.fetch_add(u64::try_from(read).unwrap_or(u64::MAX), Ordering::AcqRel);
        activity.touch();
    }
}
