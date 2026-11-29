use std::time::Duration;

use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Method, StatusCode};
use jaunt_kube::{
    ApiRequest, ChannelError, ChannelProtocol, Direction, EXEC_CHANNELS, ExecCast, ExecClient,
    ExecClientError, ExecEvent, ExecFrameError, ExecPathError, ExecStatus, ExecViolation, KubeUser,
    MAX_EXEC_ARGUMENT_BYTES, MAX_EXEC_ARGUMENTS, MAX_EXEC_PATH_BYTES, MAX_SERVER_MESSAGE_BYTES,
    MAX_STATUS_BYTES, MAX_STDIN_BYTES, MAX_UPGRADE_BODY_BYTES, Opcode, RECEIVER_MAX_PAYLOAD_BYTES,
    Received, ReceiverEnd, ReceiverReader, SubprotocolError, UpgradeError, UpgradeRefusal,
    UpgradeRequest, UpgradeRequestError, Verb, WsError, WsMessage, WsReader, check_upgrade,
    classify, close_frame, encode_frame, exec_path, exec_status, pong_frame, query_values,
    resize_frame, stdin_frame, upgrade_request,
};
use jaunt_record::{Chunk, Clock, Recorder, RecorderConfig, SessionKind};

const MASK: [u8; 4] = [0x9c, 0x01, 0xe7, 0x42];
const KEY: [u8; 16] = *b"the sample nonce";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
const SHELL: [&str; 3] = [
    "/bin/sh",
    "-c",
    "if command -v bash >/dev/null 2>&1; then exec bash; fi; exec sh",
];
const EXIT_THREE: &[u8] = br#"{"metadata":{},"status":"Failure","message":"command terminated with non-zero exit code: exit status 3","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"3"}]}}"#;

fn receiver_limit() -> usize {
    usize::try_from(RECEIVER_MAX_PAYLOAD_BYTES).unwrap()
}

fn server(opcode: Opcode, fin: bool, payload: &[u8]) -> Vec<u8> {
    encode_frame(opcode, fin, payload, None).unwrap()
}

fn on(channel: u8, payload: &[u8]) -> Vec<u8> {
    [&[channel][..], payload].concat()
}

type Fed = (Vec<ExecEvent>, Result<(), ExecClientError>);

fn feed_all(stream: &[u8], step: usize) -> Fed {
    let mut client = ExecClient::new();
    let mut events = Vec::new();
    for piece in stream.chunks(step) {
        if let Err(error) = client.feed(piece, &mut events) {
            return (events, Err(error));
        }
    }
    (events, Ok(()))
}

fn requestable(path: &str) -> bool {
    let request = UpgradeRequest {
        host: "api.cluster.local:6443",
        user_agent: "jaunt/0.1",
        path,
        key: KEY,
        impersonate_user: None,
    };
    upgrade_request(&request).is_ok()
}

type ClientFrame = (Vec<u8>, Option<(u8, Vec<u8>)>);

fn client_frames() -> Vec<ClientFrame> {
    let large = vec![0xffu8; MAX_STDIN_BYTES];
    let mut frames = vec![
        (
            resize_frame(80, 24, MASK).unwrap(),
            Some((4, br#"{"Width":80,"Height":24}"#.to_vec())),
        ),
        (pong_frame(b"", MASK).unwrap(), None),
        (pong_frame(&[7; 125], MASK).unwrap(), None),
        (close_frame(MASK).unwrap(), None),
    ];
    for data in [
        &b"l"[..],
        &[0xff, 0x00][..],
        &[0x04; 124],
        &[0; 125],
        &large,
    ] {
        frames.push((stdin_frame(data, MASK).unwrap(), Some((0, data.to_vec()))));
    }
    frames
}

#[test]
fn client_frames_are_masked_final_unreserved_single_frames() {
    for (frame, _) in client_frames() {
        let [first, second, ..] = frame[..] else {
            panic!("frame too short");
        };
        assert_eq!(first & 0x80, 0x80, "FIN");
        assert_eq!(first & 0x70, 0, "RSV");
        assert!(matches!(first & 0x0f, 0x2 | 0x8 | 0xa), "opcode {first:#x}");
        assert_eq!(second & 0x80, 0x80, "mask bit");
        let mask_at = match second & 0x7f {
            126 => 4,
            127 => 10,
            _ => 2,
        };
        assert_eq!(frame[mask_at..mask_at + 4], MASK);
        let mut reader = WsReader::new(Direction::ClientToServer, receiver_limit());
        let mut out = Vec::new();
        reader.feed(&frame, &mut out).unwrap();
        reader.end_of_stream().unwrap();
        assert_eq!(out.len(), 1);
    }
}

#[test]
fn stdin_is_bounded_and_never_empty() {
    assert!(stdin_frame(&vec![b'a'; MAX_STDIN_BYTES], MASK).is_ok());
    assert_eq!(
        stdin_frame(&vec![b'a'; MAX_STDIN_BYTES + 1], MASK),
        Err(ExecFrameError::StdinTooLarge)
    );
    assert_eq!(stdin_frame(b"", MASK), Err(ExecFrameError::EmptyStdin));
}

#[test]
fn resize_carries_only_the_exact_size_json() {
    for (cols, rows, json) in [
        (80, 24, r#"{"Width":80,"Height":24}"#),
        (500, 200, r#"{"Width":500,"Height":200}"#),
        (u16::MAX, 1, r#"{"Width":65535,"Height":1}"#),
    ] {
        let frame = resize_frame(cols, rows, MASK).unwrap();
        let mut reader = WsReader::new(Direction::ClientToServer, 1024);
        let mut out = Vec::new();
        reader.feed(&frame, &mut out).unwrap();
        assert_eq!(out, [WsMessage::Binary(on(4, json.as_bytes()))]);
    }
    for (cols, rows) in [(0, 24), (80, 0)] {
        assert_eq!(
            resize_frame(cols, rows, MASK),
            Err(ExecFrameError::ZeroSize)
        );
    }
}

#[test]
fn limits_are_pinned() {
    assert_eq!(MAX_STDIN_BYTES, 64 * 1024);
    assert_eq!(MAX_SERVER_MESSAGE_BYTES, 1024 * 1024);
    assert_eq!(MAX_STATUS_BYTES, 64 * 1024);
    assert_eq!(MAX_UPGRADE_BODY_BYTES, 4 * 1024);
    assert_eq!(MAX_EXEC_PATH_BYTES, 16 * 1024);
}

#[test]
fn pongs_echo_the_whole_ping_payload_within_a_control_frame() {
    let ping: Vec<u8> = (0..125).collect();
    for length in [0, 1, 125] {
        let payload = &ping[..length];
        let mut reader = WsReader::new(Direction::ClientToServer, 1024);
        let mut out = Vec::new();
        reader
            .feed(&pong_frame(payload, MASK).unwrap(), &mut out)
            .unwrap();
        assert_eq!(out, [WsMessage::Pong(payload.to_vec())]);
    }
    assert_eq!(
        pong_frame(&[0; 126], MASK),
        Err(ExecFrameError::PongTooLong)
    );
    for step in [ping.len() + 2, 1] {
        assert_eq!(
            feed_all(&server(Opcode::Ping, true, &ping), step),
            (vec![ExecEvent::Ping(ping.clone())], Ok(()))
        );
    }
}

#[test]
fn every_client_frame_reads_alike_at_the_api_server_and_the_recorder() {
    for (frame, data) in client_frames() {
        let mut receiver = ReceiverReader::new(ChannelProtocol::V5, EXEC_CHANNELS);
        let mut received = Vec::new();
        let consumed = receiver.feed(&frame, &mut received);
        let mut reader = WsReader::new(Direction::ClientToServer, receiver_limit());
        let mut messages = Vec::new();
        reader.feed(&frame, &mut messages).unwrap();
        match data {
            Some((channel, payload)) => {
                assert_eq!(consumed, frame.len());
                assert_eq!(messages, [WsMessage::Binary(on(channel, &payload))]);
                assert_eq!(received, [Received::Data { channel, payload }]);
            }
            None => match &messages[..] {
                [WsMessage::Close(code)] => {
                    assert_eq!(*code, Some(1000));
                    assert_eq!(received, [Received::End(ReceiverEnd::Close)]);
                }
                [WsMessage::Pong(_)] => {
                    assert_eq!(consumed, frame.len());
                    assert!(received.is_empty());
                }
                other => panic!("unexpected {other:?}"),
            },
        }
    }
}

struct StillClock;

impl Clock for StillClock {
    fn elapsed(&self) -> Duration {
        Duration::ZERO
    }
}

fn cast_text(chunks: &[Chunk]) -> String {
    chunks
        .iter()
        .map(|chunk| {
            String::from_utf8(zstd::stream::decode_all(&chunk.compressed[..]).unwrap()).unwrap()
        })
        .collect()
}

#[test]
fn a_client_session_is_recorded_as_it_was_sent() {
    let config = RecorderConfig {
        session_id: "exec-1".to_owned(),
        kind: SessionKind::Exec,
        node: "kube-stage".to_owned(),
        user: "alice@example.com".to_owned(),
        login: "alice@example.com".to_owned(),
        command: Some("sh".to_owned()),
        started_at: 1_700_000_000,
        width: 80,
        height: 24,
        shell: String::new(),
        term: "xterm".to_owned(),
        record_input: true,
    };
    let mut recorder = Recorder::new(config, Box::new(StillClock)).unwrap();
    let stream = [
        resize_frame(100, 30, MASK).unwrap(),
        stdin_frame(b"ls\r", MASK).unwrap(),
        pong_frame(b"beat", MASK).unwrap(),
        stdin_frame(b"\x7f\x1b[A", MASK).unwrap(),
        close_frame(MASK).unwrap(),
    ]
    .concat();
    let mut receiver = ReceiverReader::new(ChannelProtocol::V5, EXEC_CHANNELS);
    let mut received = Vec::new();
    receiver.feed(&stream, &mut received);
    let mut cast = ExecCast::new(ChannelProtocol::V5, true);
    let mut channels = Vec::new();
    for event in &received {
        if let Received::Data { channel, payload } = event {
            cast.client_message(&mut recorder, &on(*channel, payload))
                .unwrap();
            channels.push(*channel);
        }
    }
    assert_eq!(received.last(), Some(&Received::End(ReceiverEnd::Close)));
    assert!(channels.iter().all(|channel| matches!(channel, 0 | 4)));
    recorder.flush().unwrap();
    let text = cast_text(&recorder.take_chunks());
    assert!(text.contains(r#""r", "100x30""#), "{text}");
    let input: String = text
        .lines()
        .filter_map(|line| line.split_once(r#""i", "#))
        .map(|(_, rest)| rest.trim_end_matches(']').to_owned())
        .collect();
    assert_eq!(input, "\"ls\\r\"\"\u{7f}\\u001b[A\"");
}

#[test]
fn server_messages_become_the_same_events_and_error_however_the_stream_is_split() {
    use ExecEvent::{Closed, Exit, Output, Ping};
    let ab = server(Opcode::Binary, true, &on(1, b"AB"));
    let status = server(Opcode::Binary, true, &on(3, EXIT_THREE));
    let session = [
        server(Opcode::Binary, true, &on(1, b"hi")),
        server(Opcode::Binary, true, &on(2, b"warn")),
        server(Opcode::Binary, true, b""),
        server(Opcode::Binary, true, &on(1, b"")),
        server(Opcode::Binary, true, &[255, 0]),
        server(Opcode::Binary, true, &[255, 1]),
        server(Opcode::Binary, true, &[255, 2]),
        server(Opcode::Binary, true, &[255, 4]),
        server(Opcode::Binary, true, &[255, 200]),
        server(Opcode::Binary, true, &on(3, b"")),
        server(Opcode::Pong, true, b"late"),
        server(Opcode::Ping, true, b"p"),
        status.clone(),
        server(Opcode::Binary, true, &[255, 3]),
        server(Opcode::Binary, true, &on(1, b"bye")),
        server(Opcode::Close, true, &[0x03, 0xe8]),
    ]
    .concat();
    let violation = |violation| Err(ExecClientError::Protocol(violation));
    let output = |bytes: &[u8]| Output(bytes.to_vec());
    let cases: Vec<(Vec<u8>, Fed)> = vec![
        (
            session,
            (
                vec![
                    output(b"hi"),
                    output(b"warn"),
                    Ping(b"p".to_vec()),
                    Exit(ExecStatus::Exited(3)),
                    output(b"bye"),
                    Closed,
                ],
                Ok(()),
            ),
        ),
        (
            [
                ab.clone(),
                server(Opcode::Close, true, b""),
                server(Opcode::Binary, true, &on(1, b"more")),
            ]
            .concat(),
            (
                vec![output(b"AB"), Closed],
                violation(ExecViolation::Frame(WsError::AfterClose)),
            ),
        ),
        (
            [ab.clone(), server(Opcode::Text, true, &on(1, b"hi"))].concat(),
            (
                vec![output(b"AB")],
                violation(ExecViolation::Frame(WsError::TextMessage)),
            ),
        ),
        (
            [
                ab.clone(),
                status.clone(),
                server(Opcode::Binary, true, &[255, 3]),
            ]
            .concat(),
            (vec![output(b"AB"), Exit(ExecStatus::Exited(3))], Ok(())),
        ),
        (
            [
                ab.clone(),
                status.clone(),
                server(Opcode::Binary, true, &[255]),
            ]
            .concat(),
            (
                vec![output(b"AB"), Exit(ExecStatus::Exited(3))],
                violation(ExecViolation::Message(ChannelError::InvalidCloseSignal)),
            ),
        ),
        (
            [ab, status.clone(), status].concat(),
            (
                vec![output(b"AB"), Exit(ExecStatus::Exited(3))],
                violation(ExecViolation::SecondStatus),
            ),
        ),
    ];
    for (stream, expected) in cases {
        for step in [stream.len(), 1, 2, 3, 7] {
            assert_eq!(feed_all(&stream, step), expected, "step {step}");
        }
    }
    let largest = vec![b'x'; MAX_SERVER_MESSAGE_BYTES - 1];
    assert_eq!(
        feed_all(&server(Opcode::Binary, true, &on(1, &largest)), 4096),
        (vec![Output(largest)], Ok(()))
    );
}

#[test]
fn statuses_map_to_exit_events() {
    let padding = MAX_STATUS_BYTES - br#"{"status":"Success","reason":""}"#.len();
    let largest = format!(
        r#"{{"status":"Success","reason":"{}"}}"#,
        "x".repeat(padding)
    );
    let huge = format!(
        r#"{{"status":"Success","reason":"{}"}}"#,
        "x".repeat(padding + 1)
    );
    let success = br#"{"metadata":{},"status":"Success"}"#;
    let failed = br#"{"status":"Failure","reason":"InternalError","message":"no such file"}"#;
    let out_of_range = br#"{"status":"Failure","reason":"NonZeroExitCode","details":{"causes":[{"reason":"ExitCode","message":"300"}]}}"#;
    let exit = |status| vec![ExecEvent::Exit(status)];
    let violation = |violation| Err(ExecClientError::Protocol(violation));
    for (statuses, expected) in [
        (vec![&success[..]], (exit(ExecStatus::Exited(0)), Ok(()))),
        (vec![EXIT_THREE], (exit(ExecStatus::Exited(3)), Ok(()))),
        (vec![&failed[..]], (exit(ExecStatus::Failed), Ok(()))),
        (
            vec![&out_of_range[..]],
            (exit(ExecStatus::Malformed), Ok(())),
        ),
        (
            vec![&b"not json"[..]],
            (exit(ExecStatus::Malformed), Ok(())),
        ),
        (
            vec![largest.as_bytes()],
            (exit(ExecStatus::Exited(0)), Ok(())),
        ),
        (
            vec![huge.as_bytes()],
            (Vec::new(), violation(ExecViolation::StatusTooLarge)),
        ),
        (
            vec![&success[..], &success[..]],
            (
                exit(ExecStatus::Exited(0)),
                violation(ExecViolation::SecondStatus),
            ),
        ),
    ] {
        let stream: Vec<u8> = statuses
            .iter()
            .flat_map(|status| server(Opcode::Binary, true, &on(3, status)))
            .collect();
        assert_eq!(feed_all(&stream, stream.len()), expected);
    }
    assert_eq!(exec_status(b""), ExecStatus::Missing);
    assert_eq!(exec_status(huge.as_bytes()), ExecStatus::Malformed);
}

#[test]
fn server_protocol_violations_are_errors_and_stay_errors() {
    let mut masked = encode_frame(Opcode::Binary, true, &on(1, b"x"), Some(MASK)).unwrap();
    let mut reserved = server(Opcode::Binary, true, &on(1, b"x"));
    reserved[0] |= 0x40;
    let mut oversize = vec![0x82, 127];
    oversize.extend_from_slice(&(MAX_SERVER_MESSAGE_BYTES as u64 + 1).to_be_bytes());
    let fragmented = [
        server(Opcode::Binary, false, &on(1, b"a")),
        server(Opcode::Continuation, true, b"b"),
    ]
    .concat();
    use ExecViolation::{Channel, Frame, Message};
    for (stream, violation) in [
        (
            server(Opcode::Text, true, &on(1, b"hi")),
            Frame(WsError::TextMessage),
        ),
        (fragmented, Frame(WsError::FragmentedMessage)),
        (
            server(Opcode::Continuation, true, b"b"),
            Frame(WsError::FragmentedMessage),
        ),
        (std::mem::take(&mut masked), Frame(WsError::Masked)),
        (std::mem::take(&mut reserved), Frame(WsError::ReservedBits)),
        (
            oversize,
            Frame(WsError::TooLarge {
                limit: MAX_SERVER_MESSAGE_BYTES,
            }),
        ),
        (
            [&[0x89, 126, 0, 126][..], &[0; 126]].concat(),
            Frame(WsError::ControlTooLong),
        ),
        (server(Opcode::Binary, true, &on(0, b"x")), Channel(0)),
        (server(Opcode::Binary, true, &on(4, b"{}")), Channel(4)),
        (server(Opcode::Binary, true, &on(5, b"x")), Channel(5)),
        (server(Opcode::Binary, true, &on(254, b"x")), Channel(254)),
        (
            server(Opcode::Binary, true, &[255]),
            Message(ChannelError::InvalidCloseSignal),
        ),
        (
            server(Opcode::Binary, true, &[255, 1, 2]),
            Message(ChannelError::InvalidCloseSignal),
        ),
    ] {
        let mut client = ExecClient::new();
        let mut events = Vec::new();
        let error = Err(ExecClientError::Protocol(violation));
        assert_eq!(client.feed(&stream, &mut events), error, "{violation:?}");
        assert_eq!(
            client.feed(&server(Opcode::Binary, true, &on(1, b"ok")), &mut events),
            error
        );
        assert!(events.is_empty());
    }
}

#[test]
fn debug_output_never_shows_terminal_bytes() {
    let events = [
        ExecEvent::Output(b"password123".to_vec()),
        ExecEvent::Ping(b"password123".to_vec()),
    ];
    assert!(!format!("{events:?}").contains("password"));
}

fn response(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

#[test]
fn the_upgrade_response_must_switch_to_plain_v5_websocket() {
    let good = [
        ("upgrade", "WebSocket"),
        ("connection", "keep-alive, Upgrade"),
        ("sec-websocket-accept", ACCEPT),
        ("sec-websocket-protocol", "v5.channel.k8s.io"),
    ];
    let without = |name: &str| -> Vec<(&str, &str)> {
        good.iter()
            .copied()
            .filter(|(key, _)| *key != name)
            .collect()
    };
    let with = |name: &'static str, value: &'static str| -> Vec<(&str, &str)> {
        let mut pairs = without(name);
        pairs.push((name, value));
        pairs
    };
    let mut extended = good.to_vec();
    extended.push(("sec-websocket-extensions", "permessage-deflate"));
    let mut doubled = good.to_vec();
    doubled.push(("sec-websocket-accept", ACCEPT));
    let switching = StatusCode::SWITCHING_PROTOCOLS;
    for (status, pairs, expected) in [
        (switching, good.to_vec(), Ok(ChannelProtocol::V5)),
        (
            switching,
            with("sec-websocket-accept", "AAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            Err(UpgradeError::WrongAccept),
        ),
        (
            switching,
            without("sec-websocket-accept"),
            Err(UpgradeError::MissingAccept),
        ),
        (switching, doubled, Err(UpgradeError::MissingAccept)),
        (
            switching,
            with("sec-websocket-protocol", "v4.channel.k8s.io"),
            Err(SubprotocolError::Mismatch.into()),
        ),
        (
            switching,
            without("sec-websocket-protocol"),
            Err(SubprotocolError::Missing.into()),
        ),
        (switching, extended, Err(UpgradeError::Extensions)),
        (
            switching,
            without("upgrade"),
            Err(UpgradeError::NotWebSocket),
        ),
        (
            switching,
            with("connection", "keep-alive"),
            Err(UpgradeError::NotWebSocket),
        ),
        (
            StatusCode::OK,
            good.to_vec(),
            Err(UpgradeError::Refused(UpgradeRefusal::Unavailable)),
        ),
    ] {
        assert_eq!(
            check_upgrade(status, &response(&pairs), &KEY),
            expected,
            "{pairs:?}"
        );
    }
}

#[test]
fn a_refused_upgrade_is_classified_by_status_alone() {
    use UpgradeRefusal::{ClusterDenied, ExecFailed, Limit, TargetGone, Unavailable};
    for (code, refusal) in [
        (403, ClusterDenied),
        (404, TargetGone),
        (400, ExecFailed),
        (429, Limit),
        (401, Unavailable),
        (200, Unavailable),
        (302, Unavailable),
        (500, Unavailable),
        (503, Unavailable),
    ] {
        let status = StatusCode::from_u16(code).unwrap();
        assert_eq!(UpgradeRefusal::from_status(status), refusal, "{code}");
        assert_eq!(
            check_upgrade(status, &HeaderMap::new(), &KEY),
            Err(UpgradeError::Refused(refusal))
        );
    }
}

#[test]
fn the_upgrade_request_offers_only_v5_and_optional_impersonation() {
    let path = exec_path("default", "web-0", "app", &SHELL).unwrap();
    let alice = KubeUser::new("alice@example.com").unwrap();
    let mut request = UpgradeRequest {
        host: "10.0.0.1:6443",
        user_agent: "jaunt/0.1",
        path: &path,
        key: KEY,
        impersonate_user: None,
    };
    let plain = String::from_utf8(upgrade_request(&request).unwrap()).unwrap();
    let expected = format!(
        "GET {path} HTTP/1.1\r\nHost: 10.0.0.1:6443\r\nUser-Agent: jaunt/0.1\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"
    );
    assert_eq!(plain, expected);
    request.impersonate_user = Some(&alice);
    let impersonating = String::from_utf8(upgrade_request(&request).unwrap()).unwrap();
    assert_eq!(
        impersonating,
        expected.replace(
            "\r\n\r\n",
            "\r\nImpersonate-User: alice@example.com\r\n\r\n"
        )
    );
    let lowered = impersonating.to_ascii_lowercase();
    for absent in [
        "authorization",
        "origin",
        "sec-websocket-extensions",
        "impersonate-group",
    ] {
        assert!(!lowered.contains(absent), "{absent}");
    }
}

#[test]
fn a_key_using_every_base64_symbol_is_offered_and_accepted() {
    let key = [
        0xfb, 0xff, 0xbf, 0xfb, 0xef, 0xbe, 0xff, 0xff, 0xfb, 0xff, 0xbf, 0xfb, 0xef, 0xbe, 0xff,
        0xff,
    ];
    let request = UpgradeRequest {
        host: "api.cluster.local",
        user_agent: "jaunt/0.1",
        path: "/api/v1/namespaces/a/pods/b/exec?container=c&command=sh",
        key,
        impersonate_user: None,
    };
    let head = String::from_utf8(upgrade_request(&request).unwrap()).unwrap();
    assert!(head.contains("\r\nSec-WebSocket-Key: +/+/++++///7/7/7777//w==\r\n"));
    let headers = response(&[
        ("upgrade", "websocket"),
        ("connection", "Upgrade"),
        ("sec-websocket-accept", "6g1bFMFR9IC4AnJkLfImvJ3C/UU="),
        ("sec-websocket-protocol", "v5.channel.k8s.io"),
    ]);
    assert_eq!(
        check_upgrade(StatusCode::SWITCHING_PROTOCOLS, &headers, &key),
        Ok(ChannelProtocol::V5)
    );
}

#[test]
fn hostile_upgrade_request_fields_are_refused() {
    let base = UpgradeRequest {
        host: "api.cluster.local",
        user_agent: "jaunt/0.1",
        path: "/api/v1/namespaces/a/pods/b/exec?container=c&command=sh",
        key: KEY,
        impersonate_user: None,
    };
    for (host, agent, path, error) in [
        (
            "a\r\nAuthorization: x",
            base.user_agent,
            base.path,
            UpgradeRequestError::InvalidHost,
        ),
        (
            "user@api",
            base.user_agent,
            base.path,
            UpgradeRequestError::InvalidHost,
        ),
        (
            "",
            base.user_agent,
            base.path,
            UpgradeRequestError::InvalidHost,
        ),
        (
            base.host,
            "x\r\nOrigin: y",
            base.path,
            UpgradeRequestError::InvalidUserAgent,
        ),
        (
            base.host,
            "",
            base.path,
            UpgradeRequestError::InvalidUserAgent,
        ),
        (
            base.host,
            base.user_agent,
            "/x y",
            UpgradeRequestError::InvalidPath,
        ),
        (
            base.host,
            base.user_agent,
            "/x\r\nOrigin: y",
            UpgradeRequestError::InvalidPath,
        ),
        (
            base.host,
            base.user_agent,
            "relative",
            UpgradeRequestError::InvalidPath,
        ),
        (
            base.host,
            base.user_agent,
            "/x#y",
            UpgradeRequestError::InvalidPath,
        ),
    ]
    .into_iter()
    .chain(
        [
            ":80", "a,b", "h:0", "h:65536", "h:", "h:8x", "h:+80", "[::1", "[zz]:1", "[::1]x",
            "h:80:81",
        ]
        .map(|host| {
            (
                host,
                base.user_agent,
                base.path,
                UpgradeRequestError::InvalidHost,
            )
        }),
    ) {
        let request = UpgradeRequest {
            host,
            user_agent: agent,
            path,
            ..base
        };
        assert_eq!(
            upgrade_request(&request),
            Err(error),
            "{host:?} {agent:?} {path:?}"
        );
    }
    for host in ["h:1", "h:65535", "10.0.0.1:6443", "[::1]:6443", "[fd00::1]"] {
        let request = UpgradeRequest { host, ..base };
        assert!(upgrade_request(&request).is_ok(), "{host}");
    }
}

#[test]
fn exec_path_percent_encodes_every_argument_and_reads_back_at_the_agent() {
    assert_eq!(
        exec_path("default", "web-0", "app", &SHELL).unwrap(),
        "/api/v1/namespaces/default/pods/web-0/exec?container=app\
         &command=%2Fbin%2Fsh&command=-c\
         &command=if%20command%20-v%20bash%20%3E%2Fdev%2Fnull%202%3E%261%3B%20then%20exec%20bash%3B%20fi%3B%20exec%20sh\
         &stdin=true&stdout=true&tty=true"
    );
    let command = [
        "echo",
        "a b&command=rm&stdin=false",
        "/../../secrets?x=1#frag",
        "caf\u{e9} \u{1f600}+%41;",
    ];
    let path = exec_path("team-a", "web-0.blue", "app", &command).unwrap();
    assert!(requestable(&path));
    let (route, query) = path.split_once('?').unwrap();
    assert_eq!(route, "/api/v1/namespaces/team-a/pods/web-0.blue/exec");
    assert_eq!(query.split('&').count(), 1 + command.len() + 3);
    let ApiRequest::Resource(resource) = classify(&Method::GET, route, Some(query)) else {
        panic!("not a resource request");
    };
    assert_eq!(resource.verb(), Verb::Exec);
    assert_eq!(resource.namespace(), Some("team-a"));
    assert_eq!(resource.name(), Some("web-0.blue"));
    assert_eq!(resource.subresource(), Some("exec"));
    let expected: Vec<Vec<u8>> = command.iter().map(|arg| arg.as_bytes().to_vec()).collect();
    assert_eq!(query_values(Some(query), "command"), Some(expected));
    assert_eq!(
        query_values(Some(query), "container"),
        Some(vec![b"app".to_vec()])
    );
    for flag in ["stdin", "stdout", "tty"] {
        assert_eq!(
            query_values(Some(query), flag),
            Some(vec![b"true".to_vec()])
        );
    }
}

#[test]
fn exec_path_refuses_hostile_names() {
    use ExecPathError::{InvalidContainer, InvalidNamespace, InvalidPod};
    let long_label = "a".repeat(64);
    for (namespace, pod, container, error) in [
        ("../kube-system", "web", "app", InvalidNamespace),
        ("Default", "web", "app", InvalidNamespace),
        ("a/b", "web", "app", InvalidNamespace),
        ("a%2Fb", "web", "app", InvalidNamespace),
        ("", "web", "app", InvalidNamespace),
        (long_label.as_str(), "web", "app", InvalidNamespace),
        ("default", "a/b", "app", InvalidPod),
        ("default", "..", "app", InvalidPod),
        ("default", "web 0", "app", InvalidPod),
        ("default", "web?x=1", "app", InvalidPod),
        ("default", "web", "", InvalidContainer),
        ("default", "web", "a&command=x", InvalidContainer),
        ("default", "web", "App", InvalidContainer),
    ] {
        assert_eq!(
            exec_path(namespace, pod, container, &SHELL),
            Err(error),
            "{namespace:?} {pod:?} {container:?}"
        );
    }
}

#[test]
fn exec_command_arguments_and_the_encoded_path_are_bounded() {
    let longest = "a".repeat(MAX_EXEC_ARGUMENT_BYTES);
    let too_long = "a".repeat(MAX_EXEC_ARGUMENT_BYTES + 1);
    let spaces = " ".repeat(MAX_EXEC_ARGUMENT_BYTES);
    let separator = "&command=".len();
    let arguments = MAX_EXEC_PATH_BYTES.div_ceil(MAX_EXEC_ARGUMENT_BYTES) + 1;
    let base = exec_path("default", "web", "app", &[""]).unwrap().len();
    let mut letters = MAX_EXEC_PATH_BYTES - base - (arguments - 1) * separator;
    let filling: Vec<String> = (0..arguments)
        .map(|_| {
            let take = letters.min(MAX_EXEC_ARGUMENT_BYTES);
            letters -= take;
            "a".repeat(take)
        })
        .collect();
    assert_eq!(letters, 0);
    let fullest: Vec<&str> = filling.iter().map(String::as_str).collect();
    let one_more = format!("{}a", filling[arguments - 1]);
    let mut overfull = fullest.clone();
    overfull[arguments - 1] = &one_more;
    let most = vec!["a"; MAX_EXEC_ARGUMENTS];
    let too_many = vec!["a"; MAX_EXEC_ARGUMENTS + 1];
    assert_eq!(
        exec_path("default", "web", "app", &fullest).map(|path| path.len()),
        Ok(MAX_EXEC_PATH_BYTES)
    );
    for (command, expected) in [
        (vec![longest.as_str()], Ok(())),
        (most, Ok(())),
        (fullest, Ok(())),
        (overfull, Err(ExecPathError::PathTooLong)),
        (vec![spaces.as_str(); 6], Err(ExecPathError::PathTooLong)),
        (vec![too_long.as_str()], Err(ExecPathError::ArgumentTooLong)),
        (too_many, Err(ExecPathError::TooManyArguments)),
        (vec![], Err(ExecPathError::NoCommand)),
        (vec!["a\0b"], Err(ExecPathError::ArgumentHasNul)),
    ] {
        let path = exec_path("default", "web", "app", &command);
        if let Ok(path) = &path {
            assert!(requestable(path));
        }
        assert_eq!(path.map(|_| ()), expected);
    }
}
