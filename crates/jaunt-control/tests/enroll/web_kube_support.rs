use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, header,
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::Full;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jaunt_ca::{InternalCa, SubjectPublicKey, fingerprint_hex};
use jaunt_control::{
    GateLink, GateRefusal, GateRequest, KubeGateLink, KubeGateRefusal, KubeGateRequest,
    KubeTerminalGate, TerminalGate, WebTerminalSettings,
};
use jaunt_kube::{
    ChannelProtocol, Direction, EXEC_CHANNELS, Opcode, Received, ReceiverReader, V5_PROTOCOL,
    WsMessage, WsReader, encode_frame,
};
use jaunt_proto::{
    BoxFuture, ControlPlane, NodeCaller, ServiceAuthorizeDecision, ServiceAuthorizeRequest,
    ServiceIdentity, ServiceKind,
};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{self, Message};
use tokio_tungstenite::{WebSocketStream, client_async_with_config};

use crate::issuance_support::{DOMAIN, parsed};
use crate::kube_agent_support::{AgentTls, agent_config, agent_tls};
use crate::service_support::{CLIENT, KUBE, Stand, active_issuer, web_stand};
use crate::session_support::{raw_pool, user};
use crate::support::{Harness, PUBLIC_ORIGIN, Reply, send};

pub const TERMINAL: &str = "/v1/web/kube/terminal";
pub const TICKET: &str = "/v1/web/kube/ticket";
pub const NAMESPACE: &str = "shop";
pub const POD: &str = "api-7c9d8f-x2kq";
pub const CONTAINER: &str = "app";
pub const QUERY: &str =
    "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&cols=80&rows=24";
pub const GREETING: &[u8] = b"greeting-in-the-switch-record\r\n";
pub const HOSTILE: &[u8] = b"\x1b]0;owned\x07\x1b[2J\x1b[?1049h\x9b31m\xff\xfe\x00tail\r\n";
pub const STATUS_SECRET: &str = "status-text-of-the-api-server";
pub const PATIENCE: Duration = Duration::from_secs(60);
const QUIET: Duration = Duration::from_secs(2);
pub const FLOOD_MESSAGE: usize = 512 * 1024;
pub const PODS_ROLE: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: pods }\nspec:\n  \
    members: { groups: [ops] }\n  kubernetes: { clusters: { env: [prod] }, groups: [view], recordInput: true }\n";
pub const TWO_USERS_ROLE: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: two }\nspec:\n  \
    members: { groups: [two] }\n  kubernetes: { clusters: { env: [prod] }, users: [view, edit], groups: [view], recordInput: false }\n";
pub const TERMINATORS_ROLE: &str = "apiVersion: jaunt/v1\nkind: Role\nmetadata: { name: terminators }\nspec:\n  \
    members: { users: [approver@example.com] }\n  admin: [sessions.read, sessions.terminate]\n";

pub async fn eventually(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

pub async fn settled(what: &str, counter: impl Fn() -> u64) -> u64 {
    eventually(what, || counter() > 0).await;
    let deadline = Instant::now() + PATIENCE;
    let mut last = counter();
    let mut since = Instant::now();
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        let now = counter();
        if now != last {
            last = now;
            since = Instant::now();
        } else if since.elapsed() >= QUIET {
            return now;
        }
        assert!(Instant::now() < deadline, "{what} never stopped growing");
    }
}

#[derive(Default)]
pub struct ExecLog {
    pub raw: Mutex<Vec<u8>>,
    pub stdin: AtomicU64,
    pub flooded: AtomicU64,
    pub resizes: Mutex<Vec<(Instant, String)>>,
    pub ended: Mutex<Option<Ended>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ended {
    CloseNotify,
    Cut,
}

impl ExecLog {
    pub fn raw(&self) -> Vec<u8> {
        self.raw.lock().unwrap().clone()
    }

    pub fn messages(&self) -> Vec<WsMessage> {
        let mut reader = WsReader::new(Direction::ClientToServer, 1 << 20);
        let mut messages = Vec::new();
        reader.feed(&self.raw(), &mut messages).unwrap();
        messages
    }

    pub fn received(&self) -> Vec<Received> {
        let mut reader = ReceiverReader::new(ChannelProtocol::V5, EXEC_CHANNELS);
        let mut received = Vec::new();
        reader.feed(&self.raw(), &mut received);
        received
    }

    pub fn channel_messages(&self) -> Vec<(u8, Vec<u8>)> {
        self.messages()
            .into_iter()
            .filter_map(|message| match message {
                WsMessage::Binary(bytes) => bytes
                    .split_first()
                    .map(|(channel, data)| (*channel, data.to_vec())),
                _ => None,
            })
            .collect()
    }
}

pub struct FakeApi {
    status: Mutex<u16>,
    max_duration_secs: Mutex<Option<i64>>,
    forget_sessions: Mutex<bool>,
    silent: Mutex<bool>,
    raw_switch: Mutex<bool>,
    pub heads: Mutex<Vec<String>>,
    pub requests: Mutex<Vec<(String, HeaderMap)>>,
    pub sessions: Mutex<Vec<Arc<ExecLog>>>,
    pub serials: Mutex<Vec<i64>>,
    pub refused: AtomicUsize,
}

impl Default for FakeApi {
    fn default() -> Self {
        FakeApi {
            status: Mutex::new(101),
            max_duration_secs: Mutex::new(None),
            forget_sessions: Mutex::new(false),
            silent: Mutex::new(false),
            raw_switch: Mutex::new(false),
            heads: Mutex::new(Vec::new()),
            requests: Mutex::new(Vec::new()),
            sessions: Mutex::new(Vec::new()),
            serials: Mutex::new(Vec::new()),
            refused: AtomicUsize::new(0),
        }
    }
}

impl FakeApi {
    pub fn answer_with(&self, status: u16) {
        *self.status.lock().unwrap() = status;
    }

    pub fn limit_sessions_to(&self, secs: i64) {
        *self.max_duration_secs.lock().unwrap() = Some(secs);
    }

    pub fn forget_sessions(&self) {
        *self.forget_sessions.lock().unwrap() = true;
    }

    pub fn never_answer(&self) {
        *self.silent.lock().unwrap() = true;
    }

    pub fn switch_with_output_in_one_write(&self) {
        *self.raw_switch.lock().unwrap() = true;
    }

    pub fn last_exec(&self) -> Arc<ExecLog> {
        Arc::clone(self.sessions.lock().unwrap().last().unwrap())
    }

    pub fn last_request(&self) -> (String, HeaderMap) {
        self.requests.lock().unwrap().last().cloned().unwrap()
    }

    pub fn last_serial(&self) -> i64 {
        *self.serials.lock().unwrap().last().unwrap()
    }
}

fn server_frame(opcode: Opcode, payload: &[u8]) -> Vec<u8> {
    encode_frame(opcode, true, payload, None).unwrap()
}

fn channel(number: u8, data: &[u8]) -> Vec<u8> {
    let message = [&[number][..], data].concat();
    server_frame(Opcode::Binary, &message)
}

fn exit_status(code: u8) -> Vec<u8> {
    let status = if code == 0 {
        json!({"metadata": {}, "status": "Success"})
    } else {
        json!({"metadata": {}, "status": "Failure", "message": STATUS_SECRET,
               "reason": "NonZeroExitCode",
               "details": {"causes": [{"reason": "ExitCode", "message": code.to_string()}]}})
    };
    channel(3, &serde_json::to_vec(&status).unwrap())
}

fn close() -> Vec<u8> {
    server_frame(Opcode::Close, &1000_u16.to_be_bytes())
}

type Writer = Arc<tokio::sync::Mutex<Box<dyn AsyncWrite + Send + Unpin>>>;

async fn put(write: &Writer, frame: &[u8]) -> bool {
    let mut write = write.lock().await;
    write.write_all(frame).await.is_ok() && write.flush().await.is_ok()
}

enum Act {
    Going,
    Closed,
    Gone,
    Sink,
}

async fn act(command: &[u8], write: &Writer, log: &Arc<ExecLog>) -> Act {
    let text = String::from_utf8_lossy(command);
    let text = text.trim();
    if let Some(code) = text.strip_prefix("exit ") {
        let code: u8 = code.parse().unwrap();
        put(write, &[exit_status(code), close()].concat()).await;
        return Act::Closed;
    }
    if let Some(code) = text.strip_prefix("exit-drop ") {
        put(write, &exit_status(code.parse().unwrap())).await;
        return Act::Gone;
    }
    if let Some(code) = text.strip_prefix("exit-hold ") {
        put(write, &exit_status(code.parse().unwrap())).await;
        return Act::Going;
    }
    match text {
        "fail" => {
            let status = json!({"metadata": {}, "status": "Failure", "message": STATUS_SECRET,
                                "reason": "InternalError"});
            put(
                write,
                &[channel(3, &serde_json::to_vec(&status).unwrap()), close()].concat(),
            )
            .await;
            Act::Closed
        }
        "garbage" => {
            put(write, &[channel(3, b"not json"), close()].concat()).await;
            Act::Closed
        }
        "close" => {
            put(write, &close()).await;
            Act::Closed
        }
        "drop" => Act::Gone,
        "hostile" => {
            put(write, &channel(1, HOSTILE)).await;
            Act::Going
        }
        "violate" => {
            put(write, &server_frame(Opcode::Text, b"hello")).await;
            Act::Going
        }
        "exit-violate" => {
            put(write, &exit_status(0)).await;
            put(write, &server_frame(Opcode::Text, b"hello")).await;
            Act::Going
        }
        "ping" => {
            put(write, &server_frame(Opcode::Ping, b"beat")).await;
            Act::Going
        }
        "flood" => {
            let write = Arc::clone(write);
            let log = Arc::clone(log);
            tokio::spawn(async move {
                let frame = channel(1, &vec![b'f'; FLOOD_MESSAGE]);
                while put(&write, &frame).await {
                    log.flooded
                        .fetch_add(u64::try_from(FLOOD_MESSAGE).unwrap(), Ordering::SeqCst);
                }
            });
            Act::Going
        }
        "sink" => {
            put(write, &channel(1, b"sinking\r\n")).await;
            Act::Sink
        }
        _ => Act::Going,
    }
}

async fn exec<IO>(io: IO, log: Arc<ExecLog>)
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (mut read, write) = tokio::io::split(io);
    let write: Writer = Arc::new(tokio::sync::Mutex::new(Box::new(write)));
    let mut reader = WsReader::new(Direction::ClientToServer, 1 << 20);
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut line = Vec::new();
    let mut closed = false;
    loop {
        let count = match read.read(&mut buffer).await {
            Ok(0) => {
                *log.ended.lock().unwrap() = Some(Ended::CloseNotify);
                return;
            }
            Err(_) => {
                *log.ended.lock().unwrap() = Some(Ended::Cut);
                return;
            }
            Ok(count) => count,
        };
        log.raw.lock().unwrap().extend_from_slice(&buffer[..count]);
        let mut messages = Vec::new();
        if reader.feed(&buffer[..count], &mut messages).is_err() {
            return;
        }
        for message in messages {
            match message {
                WsMessage::Binary(bytes) if bytes.first() == Some(&4) => {
                    let size = String::from_utf8_lossy(&bytes[1..]).into_owned();
                    log.resizes.lock().unwrap().push((Instant::now(), size));
                }
                WsMessage::Binary(bytes) if bytes.first() == Some(&0) => {
                    let data = &bytes[1..];
                    log.stdin
                        .fetch_add(u64::try_from(data.len()).unwrap(), Ordering::SeqCst);
                    if closed {
                        continue;
                    }
                    put(&write, &channel(1, data)).await;
                    line.extend_from_slice(data);
                    while let Some(end) = line.iter().position(|byte| *byte == b'\r') {
                        let command: Vec<u8> = line.drain(..=end).collect();
                        match act(&command[..end], &write, &log).await {
                            Act::Going => {}
                            Act::Closed => closed = true,
                            Act::Gone => return,
                            Act::Sink => std::future::pending::<()>().await,
                        }
                    }
                }
                WsMessage::Close(_) if !closed => {
                    put(&write, &close()).await;
                    closed = true;
                }
                _ => {}
            }
        }
    }
}

async fn switch_in_one_write<IO>(mut io: IO, api: Arc<FakeApi>)
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if io.read_exact(&mut byte).await.is_err() || head.len() > 64 * 1024 {
            return;
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8(head).unwrap();
    api.heads.lock().unwrap().push(text.clone());
    let mut lines = text.split("\r\n").filter(|line| !line.is_empty());
    let path = lines
        .next()
        .and_then(|first| first.split(' ').nth(1))
        .unwrap()
        .to_owned();
    let mut headers = HeaderMap::new();
    for line in lines {
        let (name, value) = line.split_once(':').unwrap();
        headers.append(
            HeaderName::from_bytes(name.trim().as_bytes()).unwrap(),
            HeaderValue::from_str(value.trim()).unwrap(),
        );
    }
    api.requests.lock().unwrap().push((path, headers.clone()));
    let accept = derive_accept_key(headers[header::SEC_WEBSOCKET_KEY].as_bytes());
    let answer = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {V5_PROTOCOL}\r\n\r\n"
    );
    let together = [answer.as_bytes(), &channel(1, GREETING)].concat();
    if io.write_all(&together).await.is_err() || io.flush().await.is_err() {
        return;
    }
    let log = Arc::new(ExecLog::default());
    api.sessions.lock().unwrap().push(Arc::clone(&log));
    exec(io, log).await;
}

async fn answer(
    request: hyper::Request<hyper::body::Incoming>,
    api: Arc<FakeApi>,
) -> Result<Response<Full<Bytes>>, Infallible> {
    api.requests
        .lock()
        .unwrap()
        .push((request.uri().to_string(), request.headers().clone()));
    let silent = *api.silent.lock().unwrap();
    if silent {
        std::future::pending::<()>().await;
    }
    let status = *api.status.lock().unwrap();
    if status != 101 {
        let body = json!({"kind": "Status", "status": "Failure", "message": STATUS_SECRET,
                          "reason": "Forbidden", "details": {"name": STATUS_SECRET}});
        return Ok(Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(serde_json::to_vec(&body).unwrap())))
            .unwrap());
    }
    let accept = derive_accept_key(request.headers()[header::SEC_WEBSOCKET_KEY].as_bytes());
    let log = Arc::new(ExecLog::default());
    api.sessions.lock().unwrap().push(Arc::clone(&log));
    tokio::spawn(async move {
        if let Ok(upgraded) = hyper::upgrade::on(request).await {
            exec(TokioIo::new(upgraded), log).await;
        }
    });
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept)
        .header(header::SEC_WEBSOCKET_PROTOCOL, V5_PROTOCOL)
        .body(Full::new(Bytes::new()))
        .unwrap())
}

pub struct FakeGate {
    acceptor: TlsAcceptor,
    control: jaunt_control::Control,
    store: jaunt_store::Store,
    pool: SqlitePool,
    node_id: String,
    issuer: String,
    refusal: Mutex<Option<KubeGateRefusal>>,
    connects: AtomicUsize,
    pub addresses: Mutex<Vec<SocketAddr>>,
    pub api: Arc<FakeApi>,
}

impl FakeGate {
    pub fn refuse_with(&self, refusal: KubeGateRefusal) {
        *self.refusal.lock().unwrap() = Some(refusal);
    }

    pub fn connects(&self) -> usize {
        self.connects.load(Ordering::SeqCst)
    }

    async fn authorize(&self, der: &[u8], session_id: &str) -> bool {
        let serial = i64::try_from(parsed(der).serial).unwrap();
        self.api.serials.lock().unwrap().push(serial);
        let row = self
            .store
            .certificates()
            .get(serial)
            .await
            .unwrap()
            .unwrap();
        let (_, certificate) = x509_parser::parse_x509_certificate(der).unwrap();
        let spki = SubjectPublicKey::from_spki_der(certificate.public_key().raw).unwrap();
        let decision = self
            .control
            .authorize_service(
                NodeCaller(self.node_id.clone()),
                ServiceAuthorizeRequest {
                    session_id: session_id.to_owned(),
                    kind: ServiceKind::Kubernetes,
                    service: KUBE.to_owned(),
                    identity: ServiceIdentity {
                        user_id: row.user_id,
                        serial: u64::try_from(serial).unwrap(),
                        subject_fingerprint: fingerprint_hex(&spki.to_ssh_key()),
                        issuer_fingerprint: self.issuer.clone(),
                    },
                    client_addr: CLIENT.to_owned(),
                    db: None,
                },
            )
            .await
            .unwrap();
        if matches!(decision, ServiceAuthorizeDecision::Deny { .. }) {
            return false;
        }
        let limit = *self.api.max_duration_secs.lock().unwrap();
        if let Some(secs) = limit {
            sqlx::query("UPDATE sessions SET max_duration_secs = ? WHERE id = ?")
                .bind(secs)
                .bind(session_id)
                .execute(&self.pool)
                .await
                .unwrap();
        }
        let forget = *self.api.forget_sessions.lock().unwrap();
        if forget {
            sqlx::query("DELETE FROM sessions WHERE id = ?")
                .bind(session_id)
                .execute(&self.pool)
                .await
                .unwrap();
        }
        true
    }

    async fn agent(self: Arc<Self>, far: DuplexStream, session_id: String) {
        let Ok(tls) = self.acceptor.accept(far).await else {
            self.api.refused.fetch_add(1, Ordering::SeqCst);
            return;
        };
        let der = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|chain| chain.first())
            .map(|der| der.to_vec())
            .unwrap();
        if !self.authorize(&der, &session_id).await {
            self.api.refused.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let raw = *self.api.raw_switch.lock().unwrap();
        if raw {
            switch_in_one_write(tls, Arc::clone(&self.api)).await;
            return;
        }
        let api = Arc::clone(&self.api);
        let served = hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(tls),
                service_fn(move |request| answer(request, Arc::clone(&api))),
            )
            .with_upgrades()
            .await;
        drop(served);
    }
}

pub struct GateHandle(pub Arc<FakeGate>);

impl KubeTerminalGate for GateHandle {
    fn services_domain(&self) -> String {
        DOMAIN.to_owned()
    }

    fn connect(
        &self,
        request: KubeGateRequest,
    ) -> BoxFuture<'_, Result<KubeGateLink, KubeGateRefusal>> {
        let gate = Arc::clone(&self.0);
        Box::pin(async move {
            let count = gate.connects.fetch_add(1, Ordering::SeqCst);
            gate.addresses.lock().unwrap().push(request.client_addr);
            let refusal = *gate.refusal.lock().unwrap();
            if let Some(refusal) = refusal {
                return Err(refusal);
            }
            let (near, far) = tokio::io::duplex(64 * 1024);
            let session_id = format!("k-{:032x}", 0x5e00 + count);
            let serve = Arc::clone(&gate).agent(far, session_id.clone());
            Ok(KubeGateLink {
                stream: Box::new(near),
                session_id,
                serve: Box::pin(serve),
            })
        })
    }
}

struct NoSshGate;

impl TerminalGate for NoSshGate {
    fn host_name(&self) -> String {
        "gate.jaunt.test".to_owned()
    }

    fn connect(&self, _request: GateRequest) -> Result<GateLink, GateRefusal> {
        Err(GateRefusal::Busy)
    }
}

pub async fn fake_gate(stand: &Stand, client_ca: Option<&InternalCa>) -> Arc<FakeGate> {
    let harness = &stand.harness;
    let config = agent_config(
        harness,
        AgentTls {
            client_ca,
            ..agent_tls()
        },
    );
    Arc::new(FakeGate {
        acceptor: TlsAcceptor::from(Arc::new(config)),
        control: harness.control.clone(),
        store: harness.store.clone(),
        pool: raw_pool(harness).await,
        node_id: stand.node_id.clone(),
        issuer: active_issuer(harness),
        refusal: Mutex::new(None),
        connects: AtomicUsize::new(0),
        addresses: Mutex::new(Vec::new()),
        api: Arc::new(FakeApi::default()),
    })
}

pub struct Browser {
    pub user_id: String,
    pub cookie: String,
    pub csrf: String,
}

pub async fn browser(harness: &Harness, subject: &str, groups: &[&str]) -> Browser {
    let user_id = user(harness, subject, groups).await;
    let opened = harness.control.open_web_session(&user_id).await.unwrap();
    Browser {
        user_id,
        cookie: opened.cookie,
        csrf: opened.csrf_token,
    }
}

pub struct KubeStand {
    pub stand: Stand,
    pub gate: Arc<FakeGate>,
    pub http: SocketAddr,
    pub alice: Browser,
    pub bob: Browser,
    pub carol: Browser,
    stop: Option<oneshot::Sender<()>>,
}

impl Drop for KubeStand {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(()).unwrap_or_default();
        }
    }
}

pub struct StandOptions {
    pub settings: WebTerminalSettings,
    pub kube: bool,
}

impl Default for StandOptions {
    fn default() -> Self {
        StandOptions {
            settings: WebTerminalSettings::default(),
            kube: true,
        }
    }
}

impl KubeStand {
    pub async fn start() -> KubeStand {
        KubeStand::with(StandOptions::default()).await
    }

    pub async fn with(options: StandOptions) -> KubeStand {
        let stand = web_stand(&[
            PODS_ROLE.to_owned(),
            TWO_USERS_ROLE.to_owned(),
            TERMINATORS_ROLE.to_owned(),
        ])
        .await;
        let harness = &stand.harness;
        harness
            .control
            .install_web_terminal(Arc::new(NoSshGate), options.settings);
        let gate = fake_gate(&stand, None).await;
        if options.kube {
            harness
                .control
                .install_kube_terminal_gate(Arc::new(GateHandle(Arc::clone(&gate))));
        }
        let alice = browser(harness, "alice", &["ops"]).await;
        let bob = browser(harness, "bob", &["two"]).await;
        let carol = browser(harness, "carol", &[]).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel::<()>();
        tokio::spawn(harness.control.clone().serve(listener, async move {
            drop(stopped.await);
        }));
        KubeStand {
            stand,
            gate,
            http,
            alice,
            bob,
            carol,
            stop: Some(stop),
        }
    }

    pub fn harness(&self) -> &Harness {
        &self.stand.harness
    }

    pub async fn replace_gate(&mut self, client_ca: Option<&InternalCa>) {
        let gate = fake_gate(&self.stand, client_ca).await;
        self.stand
            .harness
            .control
            .install_kube_terminal_gate(Arc::new(GateHandle(Arc::clone(&gate))));
        self.gate = gate;
    }

    pub fn api(&self) -> &FakeApi {
        &self.gate.api
    }

    pub async fn ticket_reply(&self, who: &Browser, body: &Value) -> Reply {
        ticket_reply(self.harness(), who, body).await
    }

    pub async fn ticket(&self, who: &Browser, body: &Value) -> String {
        let reply = self.ticket_reply(who, body).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        assert_eq!(reply.json()["expires_in"], 30);
        reply.json()["ticket"].as_str().unwrap().to_owned()
    }

    pub async fn connect(
        &self,
        who: &Browser,
        query: &str,
        ticket: &str,
    ) -> Result<Ws, StatusCode> {
        let tcp = TcpStream::connect(self.http).await.unwrap();
        let url = format!("ws://{}{TERMINAL}?{query}", self.http);
        let mut request = url.into_client_request().unwrap();
        let headers = request.headers_mut();
        headers.insert(header::ORIGIN, PUBLIC_ORIGIN.parse().unwrap());
        headers.insert(header::COOKIE, who.cookie.parse().unwrap());
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            format!("jaunt-terminal.v1, jaunt-ticket.{ticket}")
                .parse()
                .unwrap(),
        );
        let config = WebSocketConfig::default().max_message_size(Some(64 << 20));
        match client_async_with_config(request, tcp, Some(config)).await {
            Ok((socket, response)) => {
                assert_eq!(
                    response.headers()[header::SEC_WEBSOCKET_PROTOCOL],
                    "jaunt-terminal.v1"
                );
                Ok(Ws {
                    socket,
                    output: Vec::new(),
                    stages: Vec::new(),
                    warnings: Vec::new(),
                })
            }
            Err(tungstenite::Error::Http(response)) => Err(response.status()),
            Err(other) => panic!("the websocket handshake failed: {other}"),
        }
    }

    pub async fn open(&self, who: &Browser) -> Ws {
        self.open_at(who, &pod_body(), QUERY).await
    }

    pub async fn open_at(&self, who: &Browser, body: &Value, query: &str) -> Ws {
        let ticket = self.ticket(who, body).await;
        self.connect(who, query, &ticket).await.unwrap()
    }

    pub async fn ready(&self, who: &Browser) -> (Ws, Value) {
        let mut ws = self.open(who).await;
        let ready = ws.ready().await;
        (ws, ready)
    }
}

pub fn pod_body() -> Value {
    json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD, "container": CONTAINER})
}

pub async fn ticket_reply(harness: &Harness, who: &Browser, body: &Value) -> Reply {
    let request = Request::builder()
        .method(Method::POST)
        .uri(TICKET)
        .header(header::COOKIE, &who.cookie)
        .header("x-jaunt-csrf", &who.csrf)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap();
    send(harness.router.clone(), request).await
}

#[derive(Debug, Clone, PartialEq)]
pub enum Got {
    Output(Vec<u8>),
    Json(Value),
    Closed(Option<u16>),
}

pub struct Ws {
    pub socket: WebSocketStream<TcpStream>,
    pub output: Vec<u8>,
    pub stages: Vec<String>,
    pub warnings: Vec<u64>,
}

impl Ws {
    pub async fn next(&mut self) -> Got {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let message = tokio::time::timeout_at(deadline, self.socket.next())
                .await
                .expect("the terminal sent nothing in time");
            match message {
                Some(Ok(Message::Binary(data))) => return Got::Output(data.to_vec()),
                Some(Ok(Message::Text(text))) => {
                    let frame: Value = serde_json::from_str(text.as_str()).unwrap();
                    if frame["t"] == "progress" {
                        self.stages
                            .push(frame["stage"].as_str().unwrap_or_default().to_owned());
                        continue;
                    }
                    if frame["t"] == "idle" {
                        self.warnings
                            .push(frame["seconds_left"].as_u64().unwrap_or_default());
                        continue;
                    }
                    return Got::Json(frame);
                }
                Some(Ok(Message::Close(frame))) => {
                    return Got::Closed(frame.map(|frame| u16::from(frame.code)));
                }
                Some(Ok(_)) => {}
                Some(Err(_)) | None => return Got::Closed(None),
            }
        }
    }

    pub async fn ready(&mut self) -> Value {
        match self.next().await {
            Got::Json(value) if value["t"] == "ready" => value,
            other => panic!("the terminal did not become ready: {other:?}"),
        }
    }

    pub async fn send(&mut self, data: &[u8]) {
        self.socket
            .send(Message::Binary(Bytes::copy_from_slice(data)))
            .await
            .unwrap();
    }

    pub async fn send_text(&mut self, text: &str) {
        self.socket
            .send(Message::Text(text.to_owned().into()))
            .await
            .unwrap();
    }

    pub async fn output_until(&mut self, wanted: &[u8]) {
        while !self
            .output
            .windows(wanted.len())
            .any(|window| window == wanted)
        {
            match self.next().await {
                Got::Output(data) => self.output.extend_from_slice(&data),
                other => panic!(
                    "waiting for {:?} the terminal sent {other:?}",
                    String::from_utf8_lossy(wanted)
                ),
            }
        }
    }

    pub async fn ending(&mut self) -> (Vec<Value>, Option<u16>) {
        let mut messages = Vec::new();
        loop {
            match self.next().await {
                Got::Output(data) => self.output.extend_from_slice(&data),
                Got::Json(value) => messages.push(value),
                Got::Closed(code) => return (messages, code),
            }
        }
    }
}

pub fn without_ref(message: &Value) -> Value {
    let mut stripped = message.clone();
    if let Some(object) = stripped.as_object_mut()
        && let Some(reference) = object.remove("ref")
    {
        assert!(
            jaunt_proto::is_denial_reference(reference.as_str().unwrap()),
            "{message}"
        );
    }
    stripped
}
