use std::fmt;
use std::net::Ipv6Addr;
use std::str::FromStr;

use http::header::{
    CONNECTION, HeaderMap, HeaderName, SEC_WEBSOCKET_ACCEPT, SEC_WEBSOCKET_EXTENSIONS, UPGRADE,
};
use http::uri::{Authority, PathAndQuery};
use http::{HeaderValue, StatusCode};
use jaunt_proto::{is_kube_container_name, is_kube_namespace, is_kube_pod_name};
use serde::Serialize;
use thiserror::Error;

use crate::accept::{accept_key, websocket_key};
use crate::channel::{
    ChannelError, ChannelFrame, ChannelProtocol, RESIZE, STATUS, STDERR, STDIN, STDOUT,
    V5_PROTOCOL, build_channel_message, parse_channel_message,
};
use crate::exec_cast::{ExecStatus, MAX_STATUS_BYTES, decode_status};
use crate::handshake::{SubprotocolError, protocol_from_response};
use crate::impersonation::KubeUser;
use crate::websocket::{
    Direction, MAX_CONTROL_PAYLOAD_BYTES, Opcode, WsError, WsMessage, WsReader, encode_frame,
};

pub const MAX_STDIN_BYTES: usize = 64 * 1024;
pub const MAX_SERVER_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_EXEC_ARGUMENTS: usize = 32;
pub const MAX_EXEC_ARGUMENT_BYTES: usize = 4096;
pub const MAX_UPGRADE_BODY_BYTES: usize = 4 * 1024;
pub const MAX_EXEC_PATH_BYTES: usize = 16 * 1024;
pub const UPGRADE_KEY_BYTES: usize = 16;

const NORMAL_CLOSURE: u16 = 1000;
const WEBSOCKET_TOKEN: &str = "websocket";
const UPGRADE_TOKEN: &str = "upgrade";

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ExecPathError {
    #[error("namespace is not a valid kubernetes namespace")]
    InvalidNamespace,
    #[error("pod name is not a valid kubernetes pod name")]
    InvalidPod,
    #[error("container name is not a valid kubernetes container name")]
    InvalidContainer,
    #[error("exec needs a command")]
    NoCommand,
    #[error("exec command has more than {MAX_EXEC_ARGUMENTS} arguments")]
    TooManyArguments,
    #[error("exec command argument exceeds {MAX_EXEC_ARGUMENT_BYTES} bytes")]
    ArgumentTooLong,
    #[error("exec command argument contains a NUL byte")]
    ArgumentHasNul,
    #[error("exec path exceeds {MAX_EXEC_PATH_BYTES} bytes")]
    PathTooLong,
}

pub fn exec_path(
    namespace: &str,
    pod: &str,
    container: &str,
    command: &[&str],
) -> Result<String, ExecPathError> {
    if !is_kube_namespace(namespace) {
        return Err(ExecPathError::InvalidNamespace);
    }
    if !is_kube_pod_name(pod) {
        return Err(ExecPathError::InvalidPod);
    }
    if container.is_empty() || !is_kube_container_name(container) {
        return Err(ExecPathError::InvalidContainer);
    }
    if command.is_empty() {
        return Err(ExecPathError::NoCommand);
    }
    if command.len() > MAX_EXEC_ARGUMENTS {
        return Err(ExecPathError::TooManyArguments);
    }
    for argument in command {
        if argument.len() > MAX_EXEC_ARGUMENT_BYTES {
            return Err(ExecPathError::ArgumentTooLong);
        }
        if argument.as_bytes().contains(&0) {
            return Err(ExecPathError::ArgumentHasNul);
        }
    }
    let mut path = String::from("/api/v1/namespaces/");
    percent_encode(namespace, &mut path);
    path.push_str("/pods/");
    percent_encode(pod, &mut path);
    path.push_str("/exec?container=");
    percent_encode(container, &mut path);
    for argument in command {
        path.push_str("&command=");
        percent_encode(argument, &mut path);
    }
    path.push_str("&stdin=true&stdout=true&tty=true");
    if path.len() > MAX_EXEC_PATH_BYTES {
        return Err(ExecPathError::PathTooLong);
    }
    Ok(path)
}

fn percent_encode(component: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in component.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push('%');
            for nibble in [byte >> 4, byte & 0x0f] {
                let digit = HEX.get(usize::from(nibble)).copied().unwrap_or(b'0');
                out.push(char::from(digit));
            }
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct UpgradeRequest<'a> {
    pub host: &'a str,
    pub user_agent: &'a str,
    pub path: &'a str,
    pub key: [u8; UPGRADE_KEY_BYTES],
    pub impersonate_user: Option<&'a KubeUser>,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeRequestError {
    #[error("upgrade request host is not a valid authority")]
    InvalidHost,
    #[error("upgrade request user agent is not a valid header value")]
    InvalidUserAgent,
    #[error("upgrade request path is not a valid request target")]
    InvalidPath,
}

pub fn upgrade_request(request: &UpgradeRequest<'_>) -> Result<Vec<u8>, UpgradeRequestError> {
    if !is_host(request.host) {
        return Err(UpgradeRequestError::InvalidHost);
    }
    if !is_user_agent(request.user_agent) {
        return Err(UpgradeRequestError::InvalidUserAgent);
    }
    if !is_request_target(request.path) {
        return Err(UpgradeRequestError::InvalidPath);
    }
    let mut head = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: {agent}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Protocol: {V5_PROTOCOL}\r\n",
        path = request.path,
        host = request.host,
        agent = request.user_agent,
        key = websocket_key(&request.key),
    );
    if let Some(user) = request.impersonate_user {
        head.push_str("Impersonate-User: ");
        head.push_str(user.as_str());
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    Ok(head.into_bytes())
}

fn is_host(host: &str) -> bool {
    let (name_ok, port) = match host.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((address, after)) => (
                Ipv6Addr::from_str(address).is_ok(),
                match after {
                    "" => None,
                    other => match other.strip_prefix(':') {
                        Some(port) => Some(port),
                        None => return false,
                    },
                },
            ),
            None => return false,
        },
        None => {
            let (name, port) = match host.rsplit_once(':') {
                Some((name, port)) => (name, Some(port)),
                None => (host, None),
            };
            (is_host_name(name), port)
        }
    };
    name_ok && port.is_none_or(is_port) && Authority::from_str(host).is_ok()
}

fn is_host_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

fn is_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|byte| byte.is_ascii_digit())
        && port.parse::<u16>().is_ok_and(|number| number != 0)
}

fn is_user_agent(agent: &str) -> bool {
    !agent.is_empty()
        && agent
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        && !agent.starts_with(' ')
        && !agent.ends_with(' ')
}

fn is_request_target(path: &str) -> bool {
    path.starts_with('/')
        && path.bytes().all(|byte| byte.is_ascii_graphic())
        && !path.contains('#')
        && PathAndQuery::from_str(path).is_ok_and(|parsed| parsed.as_str() == path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeRefusal {
    ClusterDenied,
    TargetGone,
    ExecFailed,
    Limit,
    Unavailable,
}

impl UpgradeRefusal {
    pub fn from_status(status: StatusCode) -> Self {
        match status {
            StatusCode::FORBIDDEN => Self::ClusterDenied,
            StatusCode::NOT_FOUND => Self::TargetGone,
            StatusCode::BAD_REQUEST => Self::ExecFailed,
            StatusCode::TOO_MANY_REQUESTS => Self::Limit,
            _ => Self::Unavailable,
        }
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeError {
    #[error("the exec upgrade was refused")]
    Refused(UpgradeRefusal),
    #[error("the upgrade response does not switch to websocket")]
    NotWebSocket,
    #[error("the upgrade response has no single websocket accept key")]
    MissingAccept,
    #[error("the upgrade response websocket accept key is wrong")]
    WrongAccept,
    #[error("the upgrade response subprotocol is not acceptable")]
    Subprotocol(#[from] SubprotocolError),
    #[error("the upgrade response negotiates websocket extensions")]
    Extensions,
}

pub fn check_upgrade(
    status: StatusCode,
    headers: &HeaderMap,
    key: &[u8; UPGRADE_KEY_BYTES],
) -> Result<ChannelProtocol, UpgradeError> {
    if status != StatusCode::SWITCHING_PROTOCOLS {
        return Err(UpgradeError::Refused(UpgradeRefusal::from_status(status)));
    }
    if !has_token(headers, &UPGRADE, WEBSOCKET_TOKEN)
        || !has_token(headers, &CONNECTION, UPGRADE_TOKEN)
    {
        return Err(UpgradeError::NotWebSocket);
    }
    let mut accepts = headers.get_all(SEC_WEBSOCKET_ACCEPT).iter();
    let (Some(accept), None) = (accepts.next(), accepts.next()) else {
        return Err(UpgradeError::MissingAccept);
    };
    let expected = accept_key(key);
    if trimmed(accept) != Some(expected.as_str()) {
        return Err(UpgradeError::WrongAccept);
    }
    let protocol = protocol_from_response(headers, ChannelProtocol::V5)?;
    if headers.contains_key(SEC_WEBSOCKET_EXTENSIONS) {
        return Err(UpgradeError::Extensions);
    }
    Ok(protocol)
}

fn trimmed(value: &HeaderValue) -> Option<&str> {
    value
        .to_str()
        .ok()
        .map(|text| text.trim_matches([' ', '\t']))
}

fn has_token(headers: &HeaderMap, name: &HeaderName, token: &str) -> bool {
    headers
        .get_all(name)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|item| item.trim_matches([' ', '\t']).eq_ignore_ascii_case(token))
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ExecFrameError {
    #[error("stdin frame carries no data")]
    EmptyStdin,
    #[error("stdin frame exceeds {MAX_STDIN_BYTES} bytes")]
    StdinTooLarge,
    #[error("terminal size must not be zero")]
    ZeroSize,
    #[error("pong payload exceeds {MAX_CONTROL_PAYLOAD_BYTES} bytes")]
    PongTooLong,
    #[error("terminal size could not be encoded")]
    ResizeEncoding,
    #[error("exec channel message could not be built")]
    Channel(#[from] ChannelError),
    #[error("websocket frame could not be encoded")]
    Frame(#[from] WsError),
}

#[derive(Serialize)]
struct TerminalSize {
    #[serde(rename = "Width")]
    width: u16,
    #[serde(rename = "Height")]
    height: u16,
}

pub fn stdin_frame(data: &[u8], mask: [u8; 4]) -> Result<Vec<u8>, ExecFrameError> {
    if data.is_empty() {
        return Err(ExecFrameError::EmptyStdin);
    }
    if data.len() > MAX_STDIN_BYTES {
        return Err(ExecFrameError::StdinTooLarge);
    }
    channel_frame(STDIN, data, mask)
}

pub fn resize_frame(cols: u16, rows: u16, mask: [u8; 4]) -> Result<Vec<u8>, ExecFrameError> {
    if cols == 0 || rows == 0 {
        return Err(ExecFrameError::ZeroSize);
    }
    let size = TerminalSize {
        width: cols,
        height: rows,
    };
    let json = serde_json::to_vec(&size).map_err(|_| ExecFrameError::ResizeEncoding)?;
    channel_frame(RESIZE, &json, mask)
}

pub fn pong_frame(payload: &[u8], mask: [u8; 4]) -> Result<Vec<u8>, ExecFrameError> {
    if payload.len() > MAX_CONTROL_PAYLOAD_BYTES {
        return Err(ExecFrameError::PongTooLong);
    }
    Ok(encode_frame(Opcode::Pong, true, payload, Some(mask))?)
}

pub fn close_frame(mask: [u8; 4]) -> Result<Vec<u8>, ExecFrameError> {
    Ok(encode_frame(
        Opcode::Close,
        true,
        &NORMAL_CLOSURE.to_be_bytes(),
        Some(mask),
    )?)
}

fn channel_frame(channel: u8, payload: &[u8], mask: [u8; 4]) -> Result<Vec<u8>, ExecFrameError> {
    let message = build_channel_message(
        ChannelProtocol::V5,
        &ChannelFrame::Data { channel, payload },
    )?;
    Ok(encode_frame(Opcode::Binary, true, &message, Some(mask))?)
}

pub fn exec_status(payload: &[u8]) -> ExecStatus {
    if payload.is_empty() {
        return ExecStatus::Missing;
    }
    if payload.len() > MAX_STATUS_BYTES {
        return ExecStatus::Malformed;
    }
    decode_status(payload)
}

#[derive(Clone, PartialEq, Eq)]
pub enum ExecEvent {
    Output(Vec<u8>),
    Exit(ExecStatus),
    Ping(Vec<u8>),
    Closed,
}

impl fmt::Debug for ExecEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Output(bytes) => f
                .debug_struct("Output")
                .field("bytes", &bytes.len())
                .finish(),
            Self::Exit(status) => f.debug_tuple("Exit").field(status).finish(),
            Self::Ping(bytes) => f.debug_struct("Ping").field("bytes", &bytes.len()).finish(),
            Self::Closed => f.write_str("Closed"),
        }
    }
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ExecViolation {
    #[error("websocket framing is not valid")]
    Frame(WsError),
    #[error("exec channel message is not valid")]
    Message(ChannelError),
    #[error("server sent data on channel {0}")]
    Channel(u8),
    #[error("server sent a second exec status")]
    SecondStatus,
    #[error("exec status exceeds {MAX_STATUS_BYTES} bytes")]
    StatusTooLarge,
}

#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum ExecClientError {
    #[error("the exec server broke the protocol")]
    Protocol(ExecViolation),
}

pub struct ExecClient {
    reader: WsReader,
    status_seen: bool,
    failed: Option<ExecClientError>,
}

impl fmt::Debug for ExecClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExecClient")
            .field("reader", &self.reader)
            .field("status_seen", &self.status_seen)
            .field("failed", &self.failed)
            .finish()
    }
}

impl Default for ExecClient {
    fn default() -> Self {
        Self::new()
    }
}

impl ExecClient {
    pub fn new() -> Self {
        Self {
            reader: WsReader::new(Direction::ServerToClient, MAX_SERVER_MESSAGE_BYTES),
            status_seen: false,
            failed: None,
        }
    }

    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<ExecEvent>) -> Result<(), ExecClientError> {
        if let Some(error) = self.failed {
            return Err(error);
        }
        let result = self.consume(bytes, out);
        if let Err(error) = result {
            self.failed = Some(error);
        }
        result
    }

    fn consume(&mut self, bytes: &[u8], out: &mut Vec<ExecEvent>) -> Result<(), ExecClientError> {
        let mut messages = Vec::new();
        let read = self.reader.feed(bytes, &mut messages);
        for message in messages {
            self.message(message, out)
                .map_err(ExecClientError::Protocol)?;
        }
        read.map_err(|error| ExecClientError::Protocol(ExecViolation::Frame(error)))
    }

    fn message(
        &mut self,
        message: WsMessage,
        events: &mut Vec<ExecEvent>,
    ) -> Result<(), ExecViolation> {
        match message {
            WsMessage::Binary(bytes) => self.channel_message(&bytes, events),
            WsMessage::Ping(payload) => {
                events.push(ExecEvent::Ping(payload));
                Ok(())
            }
            WsMessage::Pong(_) => Ok(()),
            WsMessage::Close(_) => {
                events.push(ExecEvent::Closed);
                Ok(())
            }
        }
    }

    fn channel_message(
        &mut self,
        message: &[u8],
        events: &mut Vec<ExecEvent>,
    ) -> Result<(), ExecViolation> {
        let frame = match parse_channel_message(ChannelProtocol::V5, message) {
            Err(ChannelError::Empty) => return Ok(()),
            Err(error) => return Err(ExecViolation::Message(error)),
            Ok(frame) => frame,
        };
        match frame {
            ChannelFrame::Close { .. } => Ok(()),
            ChannelFrame::Data {
                channel: STDOUT | STDERR,
                payload,
            } => {
                if !payload.is_empty() {
                    events.push(ExecEvent::Output(payload.to_vec()));
                }
                Ok(())
            }
            ChannelFrame::Data {
                channel: STATUS,
                payload,
            } => {
                if payload.is_empty() {
                    return Ok(());
                }
                if self.status_seen {
                    return Err(ExecViolation::SecondStatus);
                }
                if payload.len() > MAX_STATUS_BYTES {
                    return Err(ExecViolation::StatusTooLarge);
                }
                self.status_seen = true;
                events.push(ExecEvent::Exit(exec_status(payload)));
                Ok(())
            }
            ChannelFrame::Data { channel, .. } => Err(ExecViolation::Channel(channel)),
        }
    }
}
