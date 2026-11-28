use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jaunt_kube::{Direction, Opcode, WsMessage, WsReader, encode_frame};
use jaunt_proto::{
    BoxFuture, ChildSessionGrant, ChildSessionRequest, RecordingAck, RecordingChunk,
    RecordingComplete, RecordingKind, RecordingManifest, RecordingReceipt, RecordingState,
    ServiceEnd, SessionEndOutcome,
};
use jaunt_record::{Assembler, Chunk, Clock as CastClock, Limits, SessionKind, SessionManifest};
use jaunt_record::{Sink, SinkError};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use hyper::upgrade::Upgraded;
use hyper_util::rt::TokioIo;
use jaunt_proto::{KubeAccess, ServiceAccess, ServiceOutcome};
use tokio::io::DuplexStream;
use tokio_rustls::client::TlsStream;

use super::support::{Alpn, DNS_NAME, Kube, Options, PODS, Session, USER_A, raw_exchange};
use crate::kube::ChildSessions;
use crate::recording::{RecordingLimits, RecordingParts, RecordingTransport, Recordings};
use crate::run::api::ApiError;
use crate::testkit::{ManualClock, eventually, soon};

pub const NODE: &str = "0f8fad5b-d9cb-469f-a165-70867728950e";
pub const CUT: Duration = Duration::from_secs(1);
pub const OFFER: &str = "v5.channel.k8s.io, v4.channel.k8s.io";
pub const TUNNEL: &str = "SPDY/3.1+portforward.k8s.io";
pub const STATUS_OK: &[u8] = br#"{"metadata":{},"status":"Success"}"#;
pub const EXIT_THREE: &[u8] = br#"{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"3"}]}}"#;
pub const MASK: [u8; 4] = [0x11, 0x22, 0x33, 0x44];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildStep {
    Grant { record: bool, record_input: bool },
    GrantId(&'static str),
    Refuse(u16, &'static str, Option<u64>),
    Fail,
}

pub struct FakeChildren {
    script: Mutex<VecDeque<ChildStep>>,
    standing: Mutex<ChildStep>,
    opened: Mutex<Vec<ChildSessionRequest>>,
    ends: Mutex<Vec<ServiceEnd>>,
    next: AtomicU64,
}

impl Default for FakeChildren {
    fn default() -> Self {
        Self {
            script: Mutex::new(VecDeque::new()),
            standing: Mutex::new(ChildStep::Grant {
                record: true,
                record_input: false,
            }),
            opened: Mutex::new(Vec::new()),
            ends: Mutex::new(Vec::new()),
            next: AtomicU64::new(1),
        }
    }
}

impl FakeChildren {
    pub fn always(&self, step: ChildStep) {
        *self.standing.lock().unwrap() = step;
    }

    pub fn script(&self, step: ChildStep) {
        self.script.lock().unwrap().push_back(step);
    }

    pub fn opened(&self) -> Vec<ChildSessionRequest> {
        self.opened.lock().unwrap().clone()
    }

    pub fn ends(&self) -> Vec<ServiceEnd> {
        self.ends.lock().unwrap().clone()
    }

    pub fn id(index: u64) -> String {
        format!("kx-{index:032x}")
    }
}

impl ChildSessions for FakeChildren {
    fn open<'a>(
        &'a self,
        request: &'a ChildSessionRequest,
    ) -> BoxFuture<'a, Result<ChildSessionGrant, ApiError>> {
        self.opened.lock().unwrap().push(request.clone());
        let scripted = self.script.lock().unwrap().pop_front();
        let step = scripted.unwrap_or(*self.standing.lock().unwrap());
        let index = self.next.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match step {
                ChildStep::Grant {
                    record,
                    record_input,
                } => Ok(ChildSessionGrant {
                    session_id: Self::id(index),
                    record,
                    record_input,
                }),
                ChildStep::GrantId(session_id) => Ok(ChildSessionGrant {
                    session_id: session_id.to_owned(),
                    record: false,
                    record_input: false,
                }),
                ChildStep::Refuse(status, code, after) => Err(ApiError::Status {
                    status,
                    code: code.to_owned(),
                    retry_after: after.map(Duration::from_secs),
                }),
                ChildStep::Fail => Err(ApiError::CallTimeout),
            }
        })
    }

    fn end<'a>(
        &'a self,
        end: &'a ServiceEnd,
    ) -> BoxFuture<'a, Result<SessionEndOutcome, ApiError>> {
        self.ends.lock().unwrap().push(end.clone());
        Box::pin(async { Ok(SessionEndOutcome::Recorded) })
    }
}

#[derive(Default)]
struct CastSink(Vec<u8>);

impl Sink for CastSink {
    fn write(&mut self, _seq: u64, raw: &[u8]) -> Result<(), SinkError> {
        self.0.extend_from_slice(raw);
        Ok(())
    }
}

#[derive(Default)]
struct Upload {
    assembler: Option<Assembler>,
    sink: CastSink,
    manifest: Option<RecordingManifest>,
}

#[derive(Default)]
pub struct FakeRecordings {
    uploads: Mutex<HashMap<String, Upload>>,
    refusing: AtomicBool,
}

fn conflict() -> ApiError {
    ApiError::Status {
        status: 409,
        code: "conflict".to_owned(),
        retry_after: None,
    }
}

impl FakeRecordings {
    pub fn refuse(&self) {
        self.refusing.store(true, Ordering::SeqCst);
    }

    pub fn manifest(&self, session_id: &str) -> Option<RecordingManifest> {
        self.uploads
            .lock()
            .unwrap()
            .get(session_id)
            .and_then(|upload| upload.manifest.clone())
    }

    pub fn cast(&self, session_id: &str) -> String {
        self.uploads
            .lock()
            .unwrap()
            .get(session_id)
            .map(|upload| String::from_utf8(upload.sink.0.clone()).unwrap())
            .unwrap_or_default()
    }

    pub fn sessions(&self) -> usize {
        self.uploads.lock().unwrap().len()
    }
}

fn manifest(wire: &RecordingManifest) -> SessionManifest {
    SessionManifest {
        version: wire.version,
        session_id: wire.session_id.clone(),
        kind: match wire.kind {
            RecordingKind::Shell => SessionKind::Shell,
            RecordingKind::Exec => SessionKind::Exec,
            RecordingKind::Sftp => SessionKind::Sftp,
        },
        node: wire.node.clone(),
        user: wire.user.clone(),
        login: wire.login.clone(),
        started_at: wire.started_at,
        ended_at: wire.ended_at,
        exit_status: wire.exit_status,
        command: wire.command.clone(),
        bytes_out: wire.bytes_out,
        bytes_in: wire.bytes_in,
        input_recorded: wire.input_recorded,
        chunks: wire.chunks,
        raw_bytes: wire.raw_bytes,
        incomplete: wire.incomplete,
        dropped_chunks: wire.dropped_chunks,
        digest: wire.digest.clone(),
    }
}

impl RecordingTransport for FakeRecordings {
    fn chunk<'a>(
        &'a self,
        session_id: &'a str,
        chunk: &'a RecordingChunk,
    ) -> BoxFuture<'a, Result<RecordingAck, ApiError>> {
        if self.refusing.load(Ordering::SeqCst) {
            return Box::pin(async { Err(conflict()) });
        }
        let mut uploads = self.uploads.lock().unwrap();
        let upload = uploads.entry(session_id.to_owned()).or_default();
        let assembler = upload
            .assembler
            .get_or_insert_with(|| Assembler::new(session_id, Limits::default()));
        let decoded = Chunk {
            session_id: session_id.to_owned(),
            seq: chunk.seq,
            raw_len: chunk.raw_len,
            compressed: STANDARD.decode(&chunk.data).unwrap(),
            sha256: chunk.sha256.clone(),
            is_last: chunk.is_last,
        };
        assembler.accept(&decoded, &mut upload.sink).unwrap();
        let seq = chunk.seq;
        Box::pin(async move {
            Ok(RecordingAck {
                acked_through: Some(seq),
            })
        })
    }

    fn complete<'a>(
        &'a self,
        session_id: &'a str,
        complete: &'a RecordingComplete,
    ) -> BoxFuture<'a, Result<RecordingReceipt, ApiError>> {
        if self.refusing.load(Ordering::SeqCst) {
            return Box::pin(async { Err(conflict()) });
        }
        let mut uploads = self.uploads.lock().unwrap();
        let upload = uploads.entry(session_id.to_owned()).or_default();
        let assembler = upload
            .assembler
            .get_or_insert_with(|| Assembler::new(session_id, Limits::default()));
        let parsed = manifest(&complete.manifest);
        let verified = assembler
            .complete(&parsed, parsed.kind == SessionKind::Shell, &mut upload.sink)
            .unwrap();
        upload.manifest = Some(complete.manifest.clone());
        let receipt = RecordingReceipt {
            state: if verified.incomplete {
                RecordingState::Incomplete
            } else {
                RecordingState::Complete
            },
            chunks: verified.received_chunks,
        };
        Box::pin(async move { Ok(receipt) })
    }
}

#[derive(Default)]
pub struct TickClock(AtomicU64);

impl CastClock for TickClock {
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.0.fetch_add(1, Ordering::Relaxed))
    }
}

pub fn recordings(
    transport: Arc<FakeRecordings>,
    clock: Arc<ManualClock>,
    limits: RecordingLimits,
) -> Recordings {
    Recordings::new(RecordingParts {
        node_id: NODE.to_owned(),
        limits,
        transport,
        clock,
        jitter: Arc::new(|| 1.0),
        cast_clocks: Arc::new(|| Box::new(TickClock::default())),
    })
}

pub fn exec_path(query: &str) -> String {
    format!("{PODS}/web-0/exec?{query}")
}

pub fn websocket(path: &str, protocols: &str, extra: &str) -> Vec<u8> {
    let offer = if protocols.is_empty() {
        String::new()
    } else {
        format!("Sec-WebSocket-Protocol: {protocols}\r\n")
    };
    format!(
        "GET {path} HTTP/1.1\r\nHost: {DNS_NAME}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n{offer}{extra}\r\n"
    )
    .into_bytes()
}

pub fn spdy(path: &str) -> Vec<u8> {
    format!(
        "POST {path} HTTP/1.1\r\nHost: {DNS_NAME}\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\nContent-Length: 0\r\n\r\n"
    )
    .into_bytes()
}

pub struct Head {
    pub status: u16,
    pub text: String,
}

impl Head {
    pub fn header(&self, name: &str) -> Option<String> {
        self.text.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    }
}

pub async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Head {
    let mut head = Vec::new();
    let mut byte = [0_u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let read = soon("a response head", stream.read(&mut byte))
            .await
            .unwrap();
        assert_eq!(read, 1, "the connection closed before a response head");
        head.push(byte[0]);
    }
    let text = String::from_utf8(head).unwrap();
    Head {
        status: text[9..12].parse().unwrap(),
        text,
    }
}

pub fn client_frame(channel: u8, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![channel];
    message.extend_from_slice(payload);
    encode_frame(Opcode::Binary, true, &message, Some(MASK)).unwrap()
}

pub fn raw_client_frame(first: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![first];
    match u16::try_from(payload.len()) {
        Ok(short) if short < 126 => frame.push(0x80 | u8::try_from(short).unwrap()),
        Ok(medium) => {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&medium.to_be_bytes());
        }
        Err(_) => {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    frame.extend_from_slice(&MASK);
    frame.extend(
        payload
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ MASK[index % 4]),
    );
    frame
}

pub fn cast_events(cast: &str, kind: &str) -> Vec<String> {
    cast.lines()
        .skip(1)
        .filter_map(|line| {
            let event: serde_json::Value = serde_json::from_str(line).unwrap();
            (event[1] == kind).then(|| event[2].as_str().unwrap().to_owned())
        })
        .collect()
}

pub fn cast_header(cast: &str) -> serde_json::Value {
    serde_json::from_str(cast.lines().next().unwrap()).unwrap()
}

pub fn server_frame(channel: u8, payload: &[u8]) -> Vec<u8> {
    let mut message = vec![channel];
    message.extend_from_slice(payload);
    encode_frame(Opcode::Binary, true, &message, None).unwrap()
}

pub async fn send<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) {
    soon("bytes to be written", async {
        stream.write_all(bytes).await.unwrap();
        stream.flush().await.unwrap();
    })
    .await;
}

pub struct Frames {
    reader: WsReader,
    ready: VecDeque<Vec<u8>>,
}

impl Frames {
    pub fn new(direction: Direction) -> Self {
        Self {
            reader: WsReader::new(direction, 4 * 1024 * 1024),
            ready: VecDeque::new(),
        }
    }

    pub async fn next<S: AsyncRead + Unpin>(&mut self, stream: &mut S) -> Vec<u8> {
        loop {
            if let Some(message) = self.ready.pop_front() {
                return message;
            }
            let mut buffer = vec![0_u8; 64 * 1024];
            let read = soon_read(stream, &mut buffer).await;
            assert!(read > 0, "the stream ended before a whole message");
            let mut messages = Vec::new();
            self.reader
                .feed(buffer.get(..read).unwrap(), &mut messages)
                .unwrap();
            for message in messages {
                if let WsMessage::Binary(payload) = message {
                    self.ready.push_back(payload);
                }
            }
        }
    }
}

pub async fn soon_read<S: AsyncRead + Unpin>(stream: &mut S, buffer: &mut [u8]) -> usize {
    soon("bytes from the stream", stream.read(buffer))
        .await
        .unwrap()
}

pub async fn closed_within<S: AsyncRead + Unpin>(stream: &mut S, limit: Duration) -> bool {
    tokio::time::timeout(limit, async {
        let mut buffer = vec![0_u8; 64 * 1024];
        while let Ok(read) = stream.read(&mut buffer).await {
            if read == 0 {
                break;
            }
        }
    })
    .await
    .is_ok()
}

pub async fn read_to_end<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    let mut rest = Vec::new();
    drop(soon("the stream to end", stream.read_to_end(&mut rest)).await);
    rest
}

pub fn access(record_exec: bool) -> ServiceAccess {
    ServiceAccess::Kube(KubeAccess {
        users: vec!["alice@example.com".to_owned()],
        groups: vec!["view".to_owned()],
        record_exec,
        record_input: false,
    })
}

pub fn tty_exec() -> String {
    exec_path(
        "command=sh&command=-c&command=echo+SECRET-COMMAND&stdin=true&stdout=true&tty=true&container=main",
    )
}

pub fn port_forward() -> String {
    format!("{PODS}/web-0/portforward?ports=8080")
}

pub fn recording_limits(memory_budget_bytes: usize) -> RecordingLimits {
    RecordingLimits {
        memory_budget_bytes,
        ..Options::default().recording
    }
}

pub struct Opened {
    pub session: Session,
    pub client: TlsStream<DuplexStream>,
    pub server: TokioIo<Upgraded>,
    pub head: Head,
}

pub async fn upgraded_as(kube: &Kube, user: &str, access: ServiceAccess, request: &[u8]) -> Opened {
    let mut session = kube.open_as(user, access, Alpn::Http11).await;
    let mut client = session.take();
    send(&mut client, request).await;
    let head = read_head(&mut client).await;
    assert_eq!(head.status, 101, "{}", head.text);
    let server = kube.api.next_upgrade().await;
    Opened {
        session,
        client,
        server,
        head,
    }
}

pub async fn upgraded(kube: &Kube, access: ServiceAccess, request: &[u8]) -> Opened {
    upgraded_as(kube, USER_A, access, request).await
}

pub async fn refused(kube: &Kube, access: ServiceAccess, request: &[u8]) -> (u16, String) {
    let mut session = kube.open(access, Alpn::Http11).await;
    let mut tls = session.take();
    let answer = raw_exchange(&mut tls, request).await;
    session.cancel.cancel();
    session.finished().await;
    answer
}

impl Opened {
    pub async fn close(mut self) -> ServiceOutcome {
        soon("the server to close", self.server.shutdown())
            .await
            .unwrap();
        read_to_end(&mut self.client).await;
        soon("the client to close", self.client.shutdown())
            .await
            .unwrap();
        read_to_end(&mut self.server).await;
        self.session.finished().await
    }
}

pub async fn child_of(kube: &Kube) -> String {
    kube.events_settled("kube.exec.start", 1).await[0]
        .session_id
        .clone()
}

pub async fn stored(kube: &Kube, child: &str) -> RecordingManifest {
    eventually("the recording to be stored", || {
        kube.recorded.manifest(child).is_some()
    })
    .await;
    kube.recorded.manifest(child).unwrap()
}
