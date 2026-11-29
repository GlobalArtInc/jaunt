use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{Method, Request, StatusCode, header};
use base64::Engine;
use futures_util::SinkExt;
use jaunt_audit::ScopedCapture;
use jaunt_control::{KubeGateRefusal, RevokeRequest};
use jaunt_kube::{MAX_SERVER_MESSAGE_BYTES, Received, ReceiverEnd, WsMessage, exec_path};
use jaunt_store::{NewRevocation, RevocationKind};
use serde_json::{Value, json};
use tokio_tungstenite::tungstenite::Message;

use crate::audit::{peek_recording, start_recording, take_recording};
use crate::kube_agent_support::{foreign_authority, kube_host};
use crate::service_support::KUBE;
use crate::session_support::{audit_events, raw_pool};
use crate::support::{APPROVER, PUBLIC_ORIGIN, Reply, send};
use crate::web_kube_support::{
    Browser, CONTAINER, Ended, FLOOD_MESSAGE, GREETING, Got, HOSTILE, KubeStand, NAMESPACE, POD,
    QUERY, STATUS_SECRET, StandOptions, TERMINAL, browser, eventually, pod_body, settled,
    ticket_reply, without_ref,
};

const PASSED_EVERY_CHECK: StatusCode = StatusCode::UPGRADE_REQUIRED;
const SHELL: [&str; 3] = [
    "/bin/sh",
    "-c",
    "if command -v bash >/dev/null 2>&1; then exec bash; fi; exec sh",
];
const CHUNK: u64 = 64 * 1024;
const REVOCATION_BOUND: Duration = Duration::from_secs(30);

fn session_id(index: usize) -> String {
    format!("k-{:032x}", 0x5e00 + index)
}

struct Handshake<'a> {
    method: Method,
    cookie: Option<&'a str>,
    origin: Option<&'a str>,
    protocols: Option<String>,
    second_protocol_line: Option<String>,
    query: &'a str,
    upgrade: bool,
}

impl<'a> Handshake<'a> {
    fn of(who: &'a Browser, ticket: &str) -> Handshake<'a> {
        Handshake {
            method: Method::GET,
            cookie: Some(&who.cookie),
            origin: Some(PUBLIC_ORIGIN),
            protocols: Some(format!("jaunt-terminal.v1, jaunt-ticket.{ticket}")),
            second_protocol_line: None,
            query: QUERY,
            upgrade: true,
        }
    }

    async fn send(self, stand: &KubeStand, csrf: Option<&str>) -> Reply {
        let mut builder = Request::builder()
            .method(self.method)
            .uri(format!("{TERMINAL}?{}", self.query));
        if self.upgrade {
            builder = builder
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket")
                .header(header::SEC_WEBSOCKET_VERSION, "13")
                .header(header::SEC_WEBSOCKET_KEY, "dGhlIHNhbXBsZSBub25jZQ==");
        }
        if let Some(cookie) = self.cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        if let Some(origin) = self.origin {
            builder = builder.header(header::ORIGIN, origin);
        }
        if let Some(protocols) = self.protocols {
            builder = builder.header(header::SEC_WEBSOCKET_PROTOCOL, protocols);
        }
        if let Some(line) = self.second_protocol_line {
            builder = builder.header(header::SEC_WEBSOCKET_PROTOCOL, line);
        }
        if let Some(csrf) = csrf {
            builder = builder.header("x-jaunt-csrf", csrf);
        }
        send(
            stand.harness().router.clone(),
            builder.body(Body::empty()).unwrap(),
        )
        .await
    }
}

fn denials(events: &[crate::audit::Captured]) -> Vec<String> {
    events
        .iter()
        .filter(|event| event.get("event").map(String::as_str) == Some("terminal.kube.denied"))
        .map(|event| event["reason"].clone())
        .collect()
}

fn closed_event(session_id: &str) -> Option<crate::audit::Captured> {
    audit_events(peek_recording()).into_iter().find(|event| {
        event.get("event").map(String::as_str) == Some("terminal.kube.closed")
            && event.get("session_id").map(String::as_str) == Some(session_id)
    })
}

async fn closed_reason(session_id: &str) -> crate::audit::Captured {
    eventually("the closed event of the terminal", || {
        closed_event(session_id).is_some()
    })
    .await;
    closed_event(session_id).unwrap()
}

async fn all_closed(stand: &KubeStand) {
    eventually("every terminal to close", || {
        stand.harness().control.web_terminal_counters().open == 0
    })
    .await;
}

#[tokio::test]
async fn every_handshake_refusal_happens_before_the_upgrade_and_leaves_the_ticket_usable() {
    let stand = KubeStand::start().await;
    let issued = stand.ticket(&stand.alice, &pod_body()).await;
    let alice = || Handshake::of(&stand.alice, &issued);
    let target = |query: &'static str| Handshake { query, ..alice() };
    let cases: Vec<(&str, Handshake<'_>, Option<&str>, StatusCode)> = vec![
        (
            "no cookie",
            Handshake {
                cookie: None,
                ..alice()
            },
            None,
            StatusCode::UNAUTHORIZED,
        ),
        (
            "a foreign origin",
            Handshake {
                origin: Some("https://evil.example"),
                ..alice()
            },
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "no origin",
            Handshake {
                origin: None,
                ..alice()
            },
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "a foreign origin and no cookie",
            Handshake {
                origin: Some("https://evil.example"),
                cookie: None,
                ..alice()
            },
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "another subprotocol",
            Handshake {
                protocols: Some(format!("jaunt-terminal.v2, jaunt-ticket.{issued}")),
                ..alice()
            },
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "an extra subprotocol",
            Handshake {
                protocols: Some(format!("jaunt-terminal.v1, chat, jaunt-ticket.{issued}")),
                ..alice()
            },
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "the ticket on a second protocol header line",
            Handshake {
                protocols: Some("jaunt-terminal.v1".to_owned()),
                second_protocol_line: Some(format!("jaunt-ticket.{issued}")),
                ..alice()
            },
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "no ticket",
            Handshake {
                protocols: Some("jaunt-terminal.v1".to_owned()),
                ..alice()
            },
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "another cluster",
            target(
                "cluster=prod-us&namespace=shop&pod=api-7c9d8f-x2kq&container=app&cols=80&rows=24",
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "another namespace",
            target(
                "cluster=prod-eu&namespace=billing&pod=api-7c9d8f-x2kq&container=app&cols=80&rows=24",
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "another pod",
            target(
                "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-zzzz&container=app&cols=80&rows=24",
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "another container",
            target(
                "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=sidecar&cols=80&rows=24",
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "no container",
            target("cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&cols=80&rows=24"),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "another kubernetes user",
            target(
                "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&user=view&cols=80&rows=24",
            ),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "a pod name outside the grammar",
            target("cluster=prod-eu&namespace=shop&pod=API&container=app&cols=80&rows=24"),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "a repeated parameter",
            target(
                "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&pod=other&container=app&cols=80&rows=24",
            ),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "a size out of bounds",
            target(
                "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&cols=501&rows=24",
            ),
            None,
            StatusCode::BAD_REQUEST,
        ),
        (
            "another web session",
            Handshake::of(&stand.bob, &issued),
            None,
            StatusCode::FORBIDDEN,
        ),
        (
            "a post",
            Handshake {
                method: Method::POST,
                ..alice()
            },
            Some(&stand.alice.csrf),
            StatusCode::METHOD_NOT_ALLOWED,
        ),
        (
            "not a websocket request",
            Handshake {
                upgrade: false,
                ..alice()
            },
            None,
            StatusCode::BAD_REQUEST,
        ),
    ];
    for (name, handshake, csrf, status) in cases {
        let reply = handshake.send(&stand, csrf).await;
        assert_eq!(reply.status, status, "{name}: {}", reply.text());
        assert!(
            reply.headers.get(header::SEC_WEBSOCKET_ACCEPT).is_none(),
            "{name}"
        );
        if status == StatusCode::FORBIDDEN {
            let expected = if name.contains("origin") {
                "forbidden"
            } else {
                "denied"
            };
            assert_eq!(reply.error_code(), expected, "{name}");
        }
    }
    let reply = alice().send(&stand, None).await;
    assert_eq!(reply.status, PASSED_EVERY_CHECK, "{}", reply.text());
    let bare = json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD});
    let without_container = stand.ticket(&stand.alice, &bare).await;
    let reply = Handshake {
        query: "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&cols=80&rows=24",
        ..Handshake::of(&stand.alice, &without_container)
    }
    .send(&stand, None)
    .await;
    assert_eq!(reply.status, PASSED_EVERY_CHECK, "{}", reply.text());
    assert_eq!(stand.gate.connects(), 0);
    assert_eq!(stand.harness().control.web_terminal_counters().open, 0);
}

#[tokio::test]
async fn an_expired_ticket_and_a_cluster_no_longer_allowed_are_refused_before_the_upgrade() {
    let stand = KubeStand::start().await;
    let expiring = stand.ticket(&stand.alice, &pod_body()).await;
    stand.harness().clock.advance(30);
    let reply = Handshake::of(&stand.alice, &expiring)
        .send(&stand, None)
        .await;
    assert_eq!(
        (reply.status, reply.error_code().as_str()),
        (StatusCode::FORBIDDEN, "denied")
    );
    let issued = stand.ticket(&stand.alice, &pod_body()).await;
    crate::session_support::apply_policy(
        stand.harness(),
        &[crate::web_kube_support::TERMINATORS_ROLE.to_owned()],
    );
    start_recording();
    let reply = Handshake::of(&stand.alice, &issued)
        .send(&stand, None)
        .await;
    let reasons = denials(&take_recording());
    assert_eq!(
        (reply.status, reply.error_code().as_str()),
        (StatusCode::FORBIDDEN, "denied")
    );
    assert_eq!(reasons, ["denied"]);
    assert_eq!(stand.gate.connects(), 0);
}

#[tokio::test]
async fn a_ticket_is_issued_only_for_an_allowed_cluster_and_kubernetes_user() {
    let stand = KubeStand::start().await;
    let with = |extra: Value| {
        let mut body = pod_body();
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    };
    stand.ticket(&stand.alice, &pod_body()).await;
    stand
        .ticket(
            &stand.alice,
            &json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD}),
        )
        .await;
    stand
        .ticket(&stand.bob, &with(json!({"user": "edit"})))
        .await;
    start_recording();
    for (who, body) in [
        (&stand.bob, pod_body()),
        (&stand.bob, with(json!({"user": "admin"}))),
        (&stand.alice, with(json!({"user": "view"}))),
        (&stand.carol, pod_body()),
        (&stand.alice, with(json!({"cluster": "prod-us"}))),
    ] {
        let reply = stand.ticket_reply(who, &body).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(
            without_ref(&reply.json()),
            json!({"error": "denied"}),
            "{body}"
        );
    }
    let reasons = denials(&take_recording());
    assert_eq!(
        reasons,
        [
            "kube_user",
            "kube_user",
            "kube_user",
            "denied",
            "cluster_gone"
        ]
    );
    for body in [
        json!({"cluster": KUBE, "namespace": NAMESPACE}),
        with(json!({"extra": 1})),
        with(json!({"cluster": "Prod-EU"})),
        with(json!({"namespace": "shop.v2"})),
        with(json!({"pod": "api/../../x"})),
        with(json!({"container": ""})),
        with(json!({"container": "App"})),
        with(json!({"user": ""})),
        with(json!({"user": "edit\r\nimpersonate-group: system:masters"})),
        with(json!({"command": ["id"]})),
    ] {
        let reply = stand.ticket_reply(&stand.alice, &body).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
    }
    let forged = Browser {
        user_id: stand.alice.user_id.clone(),
        cookie: stand.alice.cookie.clone(),
        csrf: stand.bob.csrf.clone(),
    };
    let reply = ticket_reply(stand.harness(), &forged, &pod_body()).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN);
    assert_eq!(stand.gate.connects(), 0);
}

#[tokio::test]
async fn every_kube_route_answers_not_found_while_the_feature_is_off() {
    let stand = KubeStand::with(StandOptions {
        kube: false,
        ..StandOptions::default()
    })
    .await;
    let reply = stand.ticket_reply(&stand.alice, &pod_body()).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = Handshake::of(&stand.alice, &"a".repeat(43))
        .send(&stand, None)
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let probe = Handshake {
        origin: Some("https://evil.example"),
        ..Handshake::of(&stand.alice, &"a".repeat(43))
    };
    assert_eq!(probe.send(&stand, None).await.status, StatusCode::NOT_FOUND);
    assert_eq!(stand.gate.connects(), 0);
}

#[tokio::test]
async fn ready_comes_after_node_and_shell_and_early_input_follows_the_first_resize() {
    let stand = KubeStand::start().await;
    let mut ws = stand.open(&stand.alice).await;
    ws.send(b"early\r").await;
    let ready = ws.ready().await;
    assert_eq!(ws.stages, ["node", "shell"]);
    assert_eq!(
        ready,
        json!({"t": "ready", "session_id": session_id(0), "account_created": false, "recording": "full"})
    );
    ws.output_until(b"early\r").await;
    let exec = stand.api().last_exec();
    let messages = exec.channel_messages();
    assert_eq!(
        messages[..2],
        [
            (4, br#"{"Width":80,"Height":24}"#.to_vec()),
            (0, b"early\r".to_vec())
        ]
    );
    let (path, headers) = stand.api().last_request();
    assert_eq!(
        path,
        exec_path(NAMESPACE, POD, Some(CONTAINER), &SHELL).unwrap()
    );
    assert_eq!(headers[header::HOST], kube_host().as_str());
    assert!(headers.get("impersonate-user").is_none());
    assert_eq!(
        stand.gate.addresses.lock().unwrap()[0].ip().to_string(),
        "127.0.0.1"
    );
}

const BARE_POD: &str = "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&cols=80&rows=24";

fn bare_pod() -> Value {
    json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD})
}

#[tokio::test]
async fn a_pod_named_without_a_container_runs_the_exec_without_the_container_parameter() {
    let stand = KubeStand::start().await;
    let mut ws = stand.open_at(&stand.alice, &bare_pod(), BARE_POD).await;
    ws.ready().await;
    ws.send(b"bare\r").await;
    ws.output_until(b"bare\r").await;
    ws.send(b"exit 0\r").await;
    assert_eq!(
        ws.ending().await,
        (
            vec![json!({"t": "exit", "status": 0, "signal": null})],
            Some(1000)
        )
    );
    let (path, _) = stand.api().last_request();
    assert_eq!(path, exec_path(NAMESPACE, POD, None, &SHELL).unwrap());
    assert!(!path.contains("container"), "{path}");
}

#[tokio::test]
async fn a_pod_with_several_containers_and_none_named_ends_as_exec_failed() {
    let stand = KubeStand::start().await;
    stand.api().answer_with(400);
    let mut ws = stand.open_at(&stand.alice, &bare_pod(), BARE_POD).await;
    let (messages, code) = ws.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (
            vec![json!({"t": "error", "code": "exec_failed"})],
            Some(1011)
        )
    );
    let (path, _) = stand.api().last_request();
    assert!(!path.contains("container"), "{path}");
}

#[tokio::test]
async fn ready_names_no_recording_when_the_session_cannot_be_read() {
    let stand = KubeStand::start().await;
    stand.api().forget_sessions();
    let (mut ws, ready) = stand.ready(&stand.alice).await;
    assert_eq!(
        ready,
        json!({"t": "ready", "session_id": session_id(0), "account_created": false})
    );
    ws.send(b"exit 0\r").await;
    assert_eq!(ws.ending().await.1, Some(1000));
}

#[tokio::test]
async fn input_output_resize_and_pongs_cross_as_single_frames_on_the_right_channels() {
    let stand = KubeStand::start().await;
    let body = json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD, "container": CONTAINER, "user": "edit"});
    let query = "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&user=edit&cols=100&rows=30";
    let mut ws = stand.open_at(&stand.bob, &body, query).await;
    let ready = ws.ready().await;
    assert_eq!(ready["recording"], "output");
    ws.send(b"ls\r").await;
    ws.output_until(b"ls\r").await;
    ws.send(b"").await;
    ws.send_text(r#"{"t":"resize","cols":120,"rows":40}"#).await;
    ws.send(b"ping\r").await;
    ws.send_text(r#"{"t":"ping"}"#).await;
    loop {
        match ws.next().await {
            Got::Json(pong) => {
                assert_eq!(pong, json!({"t": "pong"}));
                break;
            }
            Got::Output(data) => ws.output.extend_from_slice(&data),
            other => panic!("{other:?}"),
        }
    }
    let exec = stand.api().last_exec();
    eventually("the resize and the pong to reach the cluster", || {
        let messages = exec.messages();
        messages.contains(&WsMessage::Pong(b"beat".to_vec()))
            && messages.contains(&WsMessage::Binary(
                [&[4][..], br#"{"Width":120,"Height":40}"#].concat(),
            ))
    })
    .await;
    ws.send(b"exit 0\r").await;
    let (messages, code) = ws.ending().await;
    assert_eq!(
        (messages, code),
        (
            vec![json!({"t": "exit", "status": 0, "signal": null})],
            Some(1000)
        )
    );
    eventually("the close to reach the cluster", || {
        exec.received().last() == Some(&Received::End(ReceiverEnd::Close))
    })
    .await;
    for message in exec.messages() {
        match message {
            WsMessage::Binary(bytes) => assert!(matches!(bytes[0], 0 | 4), "{bytes:?}"),
            WsMessage::Pong(payload) => assert_eq!(payload, b"beat"),
            WsMessage::Close(code) => assert_eq!(code, Some(1000)),
            WsMessage::Ping(_) => panic!("the bridge pinged the cluster"),
        }
    }
    let received = exec.received();
    let (data, end) = received.split_at(received.len() - 1);
    assert_eq!(end, [Received::End(ReceiverEnd::Close)]);
    assert!(
        data.iter()
            .all(|event| matches!(event, Received::Data { channel: 0 | 4, .. }))
    );
    let typed: Vec<u8> = data
        .iter()
        .filter_map(|event| match event {
            Received::Data {
                channel: 0,
                payload,
            } => Some(payload.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(typed, b"ls\rping\rexit 0\r");
    assert_eq!(
        exec.channel_messages()
            .into_iter()
            .filter(|(channel, _)| *channel == 4)
            .map(|(_, json)| String::from_utf8(json).unwrap())
            .collect::<Vec<_>>(),
        [
            r#"{"Width":100,"Height":30}"#,
            r#"{"Width":120,"Height":40}"#
        ]
    );
    let (_, headers) = stand.api().last_request();
    assert_eq!(headers["impersonate-user"], "edit");
    assert_eq!(headers[header::SEC_WEBSOCKET_PROTOCOL], "v5.channel.k8s.io");
    assert!(
        headers[header::USER_AGENT]
            .to_str()
            .unwrap()
            .starts_with("jaunt-web/")
    );
    for absent in [
        "origin",
        "authorization",
        "impersonate-group",
        "sec-websocket-extensions",
        "cookie",
    ] {
        assert!(headers.get(absent).is_none(), "{absent}");
    }
}

#[tokio::test]
async fn the_end_of_the_exec_maps_to_the_exit_message_error_code_and_close_code() {
    let stand = KubeStand::start().await;
    start_recording();
    let exited = |status: Value| json!({"t": "exit", "status": status, "signal": null});
    let failed = |code: &str| json!({"t": "error", "code": code});
    for (index, (command, message, close, reason, exit_status)) in [
        ("exit 0", exited(json!(0)), 1000, "exit", Some("0")),
        ("exit 3", exited(json!(3)), 1000, "exit", Some("3")),
        ("fail", failed("exec_failed"), 1011, "exec_failed", None),
        ("garbage", exited(Value::Null), 1000, "exit", None),
        ("close", exited(Value::Null), 1000, "exit", None),
        ("drop", failed("unavailable"), 1011, "unavailable", None),
        (
            "violate",
            failed("unavailable"),
            1011,
            "node_violation",
            None,
        ),
        (
            "exit-violate",
            failed("unavailable"),
            1011,
            "node_violation",
            None,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let (mut ws, _) = stand.ready(&stand.alice).await;
        ws.send(format!("{command}\r").as_bytes()).await;
        let (messages, code) = ws.ending().await;
        let messages: Vec<Value> = messages.iter().map(without_ref).collect();
        assert_eq!((messages, code), (vec![message], Some(close)), "{command}");
        let closed = closed_reason(&session_id(index)).await;
        assert_eq!(closed["reason"], reason, "{command}");
        assert_eq!(
            closed.get("exit_status").map(String::as_str),
            exit_status,
            "{command}"
        );
        all_closed(&stand).await;
    }
    let recorded = take_recording();
    for event in &recorded {
        for value in event.values() {
            assert!(!value.contains(STATUS_SECRET), "{event:?}");
        }
    }
}

#[tokio::test]
async fn a_refused_exec_upgrade_maps_to_the_codes_of_the_table_without_the_status_text() {
    let stand = KubeStand::start().await;
    start_recording();
    for (status, code, close) in [
        (403, "cluster_denied", 1008),
        (404, "not_found", 1008),
        (400, "exec_failed", 1011),
        (429, "too_many_requests", 1008),
        (500, "unavailable", 1011),
    ] {
        stand.api().answer_with(status);
        let mut ws = stand.open(&stand.alice).await;
        let (messages, closed) = ws.ending().await;
        assert_eq!(ws.stages, ["node"], "{status}");
        assert_eq!(messages.len(), 1, "{status}");
        assert_eq!(
            without_ref(&messages[0]),
            json!({"t": "error", "code": code})
        );
        assert_eq!(closed, Some(close), "{status}");
        assert!(!messages[0].to_string().contains(STATUS_SECRET));
        all_closed(&stand).await;
    }
    let recorded = take_recording();
    assert_eq!(
        denials(&recorded),
        [
            "cluster_denied",
            "not_found",
            "exec_failed",
            "api_limit",
            "exec_refused"
        ]
    );
    for event in &recorded {
        for value in event.values() {
            assert!(!value.contains(STATUS_SECRET), "{event:?}");
        }
    }
}

#[tokio::test]
async fn an_agent_that_refuses_the_certificate_after_the_dial_is_a_denial() {
    let mut stand = KubeStand::start().await;
    let strangers = foreign_authority(stand.harness());
    stand.replace_gate(Some(&strangers)).await;
    let mut ws = stand.open(&stand.alice).await;
    let (messages, code) = ws.ending().await;
    assert_eq!(ws.stages, ["node"]);
    assert_eq!(
        messages.iter().map(without_ref).collect::<Vec<_>>(),
        [json!({"t": "error", "code": "denied"})]
    );
    assert_eq!(code, Some(1008));
    assert_eq!(
        stand
            .api()
            .refused
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

#[tokio::test]
async fn a_gate_refusal_or_the_x509_limit_is_too_many_requests_and_not_the_terminal_limit() {
    let stand = KubeStand::start().await;
    for _ in 0..10 {
        let dial = stand
            .harness()
            .control
            .dial_web_kube(
                &stand.alice.user_id,
                KUBE,
                "198.51.100.23:0".parse().unwrap(),
            )
            .await
            .unwrap();
        dial.close().await;
    }
    let mut ws = stand.open(&stand.alice).await;
    let (messages, code) = ws.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (
            vec![json!({"t": "error", "code": "too_many_requests"})],
            Some(1008)
        )
    );
    let body = json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD, "container": CONTAINER, "user": "view"});
    let query = "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&user=view&cols=80&rows=24";
    stand.gate.refuse_with(KubeGateRefusal::ClusterLimit);
    let mut ws = stand.open_at(&stand.bob, &body, query).await;
    let (messages, code) = ws.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (
            vec![json!({"t": "error", "code": "too_many_requests"})],
            Some(1008)
        )
    );
    stand.gate.refuse_with(KubeGateRefusal::NodeNotConnected);
    let mut ws = stand.open_at(&stand.bob, &body, query).await;
    let (messages, code) = ws.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (
            vec![json!({"t": "error", "code": "unavailable"})],
            Some(1011)
        )
    );
}

#[tokio::test]
async fn ssh_and_kube_terminals_share_the_limit_of_four_per_user() {
    let stand = KubeStand::start().await;
    let held: Vec<_> = (0..3)
        .map(|_| {
            stand
                .harness()
                .control
                .hold_web_terminal(&stand.alice.user_id, "browser", "n-ssh")
                .unwrap()
        })
        .collect();
    let spare = stand.ticket(&stand.alice, &pod_body()).await;
    let (_ws, _) = stand.ready(&stand.alice).await;
    let reply = stand.ticket_reply(&stand.alice, &pod_body()).await;
    assert_eq!(reply.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        without_ref(&reply.json()),
        json!({"error": "limit", "open": 4, "max": 4})
    );
    let mut fifth = stand.connect(&stand.alice, QUERY, &spare).await.unwrap();
    let (messages, code) = fifth.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "limit"})], Some(1008))
    );
    assert_eq!(stand.gate.connects(), 1);
    drop(held);
}

#[tokio::test]
async fn a_terminal_without_input_or_output_closes_at_the_idle_timeout() {
    let stand = KubeStand::start().await;
    start_recording();
    let (mut idle, _) = stand.ready(&stand.alice).await;
    stand.harness().clock.advance(1800);
    let (messages, code) = idle.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "timeout"})], Some(4002))
    );
    assert_eq!(
        closed_reason(&session_id(0)).await["reason"],
        "idle_timeout"
    );
}

#[tokio::test]
async fn a_terminal_closes_when_its_kubernetes_session_reaches_its_time_limit() {
    let stand = KubeStand::start().await;
    start_recording();
    stand.api().limit_sessions_to(600);
    let (mut limited, _) = stand.ready(&stand.alice).await;
    stand.harness().clock.advance(599);
    limited.send(b"still\r").await;
    limited.output_until(b"still\r").await;
    stand.harness().clock.advance(1);
    let (messages, code) = limited.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "timeout"})], Some(1008))
    );
    assert_eq!(
        closed_reason(&session_id(0)).await["reason"],
        "max_duration"
    );
}

#[tokio::test]
async fn a_flooding_pod_stalls_while_the_browser_does_not_read_and_memory_stays_bounded() {
    let stand = KubeStand::start().await;
    let (mut ws, _) = stand.ready(&stand.alice).await;
    ws.send(b"flood\r").await;
    let exec = stand.api().last_exec();
    let stalled = settled("the pod flood", || exec.flooded.load(Ordering::SeqCst)).await;
    assert!(stalled > 0 && stalled < 16 << 20, "{stalled}");
    let bound = u64::try_from(MAX_SERVER_MESSAGE_BYTES).unwrap() + 6 * CHUNK;
    let counters = stand.harness().control.web_terminal_counters();
    assert!(counters.max_pending_output <= bound, "{counters:?}");
    let mut read = 0_u64;
    while exec.flooded.load(Ordering::SeqCst) < stalled + 4 * u64::try_from(FLOOD_MESSAGE).unwrap()
    {
        match ws.next().await {
            Got::Output(data) => read += u64::try_from(data.len()).unwrap(),
            other => panic!("the flood ended: {other:?}"),
        }
    }
    assert!(read > 0);
    assert!(
        stand
            .harness()
            .control
            .web_terminal_counters()
            .max_pending_output
            <= bound
    );
}

#[tokio::test]
async fn a_flooding_browser_stalls_while_the_pod_does_not_read_and_memory_stays_bounded() {
    let stand = KubeStand::start().await;
    let (mut ws, _) = stand.ready(&stand.alice).await;
    ws.send(b"sink\r").await;
    ws.output_until(b"sinking\r\n").await;
    let exec = stand.api().last_exec();
    let (mut sink, _stream) = futures_util::StreamExt::split(ws.socket);
    let sent = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&sent);
    let flood = tokio::spawn(async move {
        let frame = Bytes::from(vec![b'y'; 60 * 1024]);
        while sink.send(Message::Binary(frame.clone())).await.is_ok() {
            counted.fetch_add(60 * 1024, Ordering::SeqCst);
        }
    });
    let stalled = settled("the browser flood", || sent.load(Ordering::SeqCst)).await;
    assert!(stalled > 0 && stalled < 16 << 20, "{stalled}");
    let counters = stand.harness().control.web_terminal_counters();
    assert!(counters.max_pending_input <= 10 * CHUNK, "{counters:?}");
    assert!(exec.stdin.load(Ordering::SeqCst) < stalled);
    flood.abort();
}

#[tokio::test]
async fn an_oversized_message_closes_with_1009_and_malformed_json_with_1008() {
    let stand = KubeStand::start().await;
    let (mut big, _) = stand.ready(&stand.alice).await;
    big.send(&vec![b'x'; 64 * 1024 + 1]).await;
    assert_eq!(big.ending().await, (Vec::new(), Some(1009)));
    let (mut bad, _) = stand.ready(&stand.alice).await;
    bad.send_text(r#"{"t":"resize","cols":80}"#).await;
    assert_eq!(bad.ending().await, (Vec::new(), Some(1008)));
    start_recording();
    let (mut command, _) = stand.ready(&stand.alice).await;
    command.send_text(r#"{"t":"exec","command":"id"}"#).await;
    assert_eq!(command.ending().await, (Vec::new(), Some(1008)));
    assert_eq!(closed_reason(&session_id(2)).await["reason"], "malformed");
}

#[tokio::test]
async fn a_browser_that_leaves_a_ping_unanswered_is_a_dead_peer() {
    let stand = KubeStand::start().await;
    start_recording();
    let (mut ws, _) = stand.ready(&stand.alice).await;
    let control = &stand.harness().control;
    let pings = control.web_terminal_counters().pings;
    stand.harness().clock.advance(20);
    eventually("the ping to the browser", || {
        control.web_terminal_counters().pings > pings
    })
    .await;
    stand.harness().clock.advance(60);
    all_closed(&stand).await;
    assert_eq!(closed_reason(&session_id(0)).await["reason"], "dead_peer");
    assert_eq!(ws.ending().await.1, None);
}

async fn revoke(stand: &KubeStand, kind: RevocationKind, subject: &str) -> Instant {
    let started = Instant::now();
    stand
        .harness()
        .control
        .revocations()
        .revoke(
            &RevokeRequest {
                kind,
                subject: subject.to_owned(),
                reason: "test".to_owned(),
            },
            APPROVER,
        )
        .await
        .unwrap();
    started
}

async fn ends_within(ws: &mut crate::web_kube_support::Ws, started: Instant, code: (&str, u16)) {
    let (messages, closed) = ws.ending().await;
    assert!(
        started.elapsed() <= REVOCATION_BOUND,
        "{:?}",
        started.elapsed()
    );
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), closed),
        (vec![json!({"t": "error", "code": code.0})], Some(code.1))
    );
}

#[tokio::test]
async fn revoking_the_child_or_the_parent_certificate_or_terminating_the_session_ends_the_terminal()
{
    let stand = KubeStand::start().await;
    let (mut child, _) = stand.ready(&stand.alice).await;
    let serial = stand.api().last_serial();
    let started = revoke(&stand, RevocationKind::Serial, &serial.to_string()).await;
    ends_within(&mut child, started, ("revoked", 4001)).await;

    let (mut parent, _) = stand.ready(&stand.alice).await;
    let serial = stand.api().last_serial();
    let row = stand
        .harness()
        .store
        .certificates()
        .get(serial)
        .await
        .unwrap()
        .unwrap();
    let parent_serial = row.parent_serial.unwrap();
    let started = revoke(&stand, RevocationKind::Serial, &parent_serial.to_string()).await;
    ends_within(&mut parent, started, ("revoked", 4001)).await;

    let (mut terminated, ready) = stand.ready(&stand.alice).await;
    let approver = browser(stand.harness(), "approver", &[]).await;
    let session = ready["session_id"].as_str().unwrap();
    let started = Instant::now();
    let reply = send(
        stand.harness().router.clone(),
        Request::builder()
            .method(Method::POST)
            .uri(format!("/v1/admin/sessions/{session}/terminate"))
            .header(header::COOKIE, &approver.cookie)
            .header("x-jaunt-csrf", &approver.csrf)
            .header(header::ORIGIN, PUBLIC_ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"reason":"left open"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT, "{}", reply.text());
    ends_within(&mut terminated, started, ("terminated", 4004)).await;
}

#[tokio::test]
async fn revoking_the_user_or_the_node_ends_exactly_their_terminals() {
    let stand = KubeStand::start().await;
    let (mut alice, _) = stand.ready(&stand.alice).await;
    let body = json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD, "container": CONTAINER, "user": "view"});
    let query = "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&user=view&cols=80&rows=24";
    let mut bob = stand.open_at(&stand.bob, &body, query).await;
    bob.ready().await;
    let started = revoke(&stand, RevocationKind::User, &stand.alice.user_id).await;
    ends_within(&mut alice, started, ("revoked", 4001)).await;
    bob.send(b"alive\r").await;
    bob.output_until(b"alive\r").await;
    let started = revoke(&stand, RevocationKind::Node, &stand.stand.node_id).await;
    ends_within(&mut bob, started, ("revoked", 4001)).await;
}

#[tokio::test]
async fn signing_out_of_the_console_closes_the_terminal_with_1008() {
    let stand = KubeStand::start().await;
    let (mut ws, _) = stand.ready(&stand.alice).await;
    let reply = send(
        stand.harness().router.clone(),
        Request::builder()
            .method(Method::POST)
            .uri("/v1/web/logout")
            .header(header::COOKIE, &stand.alice.cookie)
            .header("x-jaunt-csrf", &stand.alice.csrf)
            .header(header::ORIGIN, PUBLIC_ORIGIN)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(reply.status, StatusCode::NO_CONTENT);
    let (messages, code) = ws.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "timeout"})], Some(1008))
    );
}

#[tokio::test]
async fn hostile_pod_output_reaches_the_browser_as_the_same_bytes() {
    let stand = KubeStand::start().await;
    let (mut ws, _) = stand.ready(&stand.alice).await;
    ws.send(b"hostile\r").await;
    ws.output_until(HOSTILE).await;
    let echoed = b"hostile\r".len();
    assert_eq!(&ws.output[echoed..echoed + HOSTILE.len()], HOSTILE);
}

#[tokio::test]
async fn the_kube_terminal_events_fit_the_audit_schema_with_their_fields() {
    let stand = KubeStand::start().await;
    let capture = ScopedCapture::start();
    let (mut ws, ready) = stand.ready(&stand.alice).await;
    ws.send(b"exit 3\r").await;
    ws.ending().await;
    all_closed(&stand).await;
    let refused = stand.ticket_reply(&stand.carol, &pod_body()).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN);
    let snapshot = capture.snapshot();
    let events = capture.finish().await;
    assert_eq!(
        (snapshot.fields_dropped, snapshot.unmapped, snapshot.unbound),
        (0, 0, 0)
    );
    let kube: Vec<_> = events
        .iter()
        .filter(|event| event.kind().name().starts_with("terminal.kube."))
        .collect();
    let names: Vec<&str> = kube.iter().map(|event| event.kind().name()).collect();
    assert_eq!(
        names,
        [
            "terminal.kube.opened",
            "terminal.kube.closed",
            "terminal.kube.denied"
        ]
    );
    let session = ready["session_id"].as_str().unwrap();
    let serial = stand.api().last_serial();
    let opened = kube[0];
    assert_eq!(opened.actor().as_wire(), stand.alice.user_id);
    assert_eq!(opened.session_id(), Some(session));
    assert_eq!(opened.node(), Some(stand.stand.node_id.as_str()));
    assert_eq!(
        (
            opened.text("cluster"),
            opened.text("namespace"),
            opened.text("pod"),
            opened.text("container"),
            opened.text("kube_user"),
            opened.int("serial"),
        ),
        (
            Some(KUBE),
            Some(NAMESPACE),
            Some(POD),
            Some(CONTAINER),
            None,
            Some(serial)
        )
    );
    assert!(
        opened
            .text("client_addr")
            .unwrap()
            .starts_with("127.0.0.1:")
    );
    let closed = kube[1];
    assert_eq!(closed.session_id(), Some(session));
    assert_eq!(
        (
            closed.text("reason"),
            closed.int("exit_status"),
            closed.int("serial"),
            closed.text("ref")
        ),
        (Some("exit"), Some(3), Some(serial), None)
    );
    assert!(closed.int("bytes_in").unwrap() >= 7);
    assert!(closed.int("bytes_out").unwrap() >= 7);
    assert!(closed.int("duration_ms").is_some());
    let denied = kube[2];
    assert_eq!(denied.actor().as_wire(), stand.carol.user_id);
    assert_eq!(
        (
            denied.text("reason"),
            denied.text("cluster"),
            denied.text("namespace"),
            denied.text("pod"),
            denied.text("container"),
            denied.text("phase"),
        ),
        (
            Some("denied"),
            Some(KUBE),
            Some(NAMESPACE),
            Some(POD),
            Some(CONTAINER),
            None
        )
    );
}

#[tokio::test]
async fn tickets_cookies_typed_bytes_output_and_status_texts_never_reach_a_log_line() {
    let stand = KubeStand::start().await;
    start_recording();
    let ticket = stand.ticket(&stand.alice, &pod_body()).await;
    let mut ws = stand.connect(&stand.alice, QUERY, &ticket).await.unwrap();
    ws.ready().await;
    ws.send(b"typed-marker-5e1f\r").await;
    ws.output_until(b"typed-marker-5e1f\r").await;
    ws.send(b"fail\r").await;
    ws.ending().await;
    all_closed(&stand).await;
    stand.api().answer_with(403);
    let mut refused = stand.open(&stand.alice).await;
    refused.ending().await;
    all_closed(&stand).await;
    let cookie = stand.alice.cookie.split_once('=').unwrap().1.to_owned();
    let recorded = take_recording();
    assert!(!recorded.is_empty());
    for event in &recorded {
        for (name, value) in event {
            for secret in [
                ticket.as_str(),
                cookie.as_str(),
                stand.alice.csrf.as_str(),
                "typed-marker",
                STATUS_SECRET,
            ] {
                assert!(!value.contains(secret), "{name}: {event:?}");
            }
            assert!(
                !value.to_ascii_lowercase().contains("impersonate"),
                "{name}: {event:?}"
            );
        }
    }
}

#[tokio::test]
async fn the_web_session_owner_and_the_browser_address_reach_the_gate() {
    let stand = KubeStand::start().await;
    let other = browser(stand.harness(), "alice", &["ops"]).await;
    assert_eq!(other.user_id, stand.alice.user_id);
    let ticket = stand.ticket(&other, &pod_body()).await;
    let refused = stand.connect(&stand.alice, QUERY, &ticket).await;
    assert_eq!(refused.err(), Some(StatusCode::FORBIDDEN));
    let mut ws = stand.connect(&other, QUERY, &ticket).await.unwrap();
    ws.ready().await;
    let reused = stand.connect(&other, QUERY, &ticket).await;
    assert_eq!(reused.err(), Some(StatusCode::FORBIDDEN));
    assert_eq!(stand.gate.connects(), 1);
}

#[tokio::test]
async fn a_cut_without_close_is_a_revocation_only_when_the_database_records_one() {
    let stand = KubeStand::start().await;
    let (mut plain, _) = stand.ready(&stand.alice).await;
    plain.send(b"drop\r").await;
    let (messages, code) = plain.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (
            vec![json!({"t": "error", "code": "unavailable"})],
            Some(1011)
        )
    );
    all_closed(&stand).await;
    let (mut revoked, _) = stand.ready(&stand.alice).await;
    stand
        .harness()
        .store
        .revocations()
        .insert(
            &NewRevocation {
                kind: RevocationKind::User,
                subject: stand.alice.user_id.clone(),
                reason: "left the company".to_owned(),
                created_by: "cli:root".to_owned(),
            },
            stand.harness().clock.now_secs(),
        )
        .await
        .unwrap();
    revoked.send(b"drop\r").await;
    let (messages, code) = revoked.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "revoked"})], Some(4001))
    );
}

#[tokio::test]
async fn output_sent_in_the_same_write_as_the_switch_answer_reaches_the_browser() {
    let stand = KubeStand::start().await;
    stand.api().switch_with_output_in_one_write();
    let (mut ws, _) = stand.ready(&stand.alice).await;
    ws.output_until(GREETING).await;
    assert!(ws.output.starts_with(GREETING));
}

#[tokio::test]
async fn the_exec_request_on_the_wire_carries_only_the_upgrade_headers() {
    let stand = KubeStand::start().await;
    stand.api().switch_with_output_in_one_write();
    let body = json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD, "container": CONTAINER, "user": "edit"});
    let query = "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&user=edit&cols=80&rows=24";
    let mut ws = stand.open_at(&stand.bob, &body, query).await;
    ws.ready().await;
    let head = stand.api().heads.lock().unwrap().last().cloned().unwrap();
    let mut lines = head.split("\r\n").filter(|line| !line.is_empty());
    let target = exec_path(NAMESPACE, POD, Some(CONTAINER), &SHELL).unwrap();
    assert_eq!(
        lines.next(),
        Some(format!("GET {target} HTTP/1.1").as_str())
    );
    let mut fields: Vec<(String, String)> = lines
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.trim().to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    fields.sort();
    let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        [
            "connection",
            "host",
            "impersonate-user",
            "sec-websocket-key",
            "sec-websocket-protocol",
            "sec-websocket-version",
            "upgrade",
            "user-agent"
        ]
    );
    let value = |name: &str| {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.clone())
            .unwrap()
    };
    assert_eq!(value("host"), kube_host());
    assert_eq!(value("sec-websocket-protocol"), "v5.channel.k8s.io");
    assert_eq!(value("upgrade"), "websocket");
    assert_eq!(value("connection"), "Upgrade");
    assert_eq!(value("sec-websocket-version"), "13");
    assert_eq!(value("impersonate-user"), "edit");
    assert!(value("user-agent").starts_with("jaunt-web/"));
    let key = base64::engine::general_purpose::STANDARD
        .decode(value("sec-websocket-key"))
        .unwrap();
    assert_eq!(key.len(), 16);
}

#[tokio::test]
async fn a_normal_end_closes_the_tls_session_with_close_notify() {
    let stand = KubeStand::start().await;
    let (mut ws, _) = stand.ready(&stand.alice).await;
    ws.send(b"exit 0\r").await;
    assert_eq!(ws.ending().await.1, Some(1000));
    let exec = stand.api().last_exec();
    eventually("the end of the tls session at the agent", || {
        exec.ended.lock().unwrap().is_some()
    })
    .await;
    assert_eq!(*exec.ended.lock().unwrap(), Some(Ended::CloseNotify));
}

#[tokio::test]
async fn a_cluster_that_never_answers_the_exec_upgrade_ends_at_the_upgrade_bound() {
    let stand = KubeStand::start().await;
    stand
        .harness()
        .control
        .set_web_kube_upgrade_timeout(Duration::from_millis(300));
    stand.api().never_answer();
    start_recording();
    let mut ws = stand.open(&stand.alice).await;
    let (messages, code) = ws.ending().await;
    assert_eq!(ws.stages, ["node"]);
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (
            vec![json!({"t": "error", "code": "unavailable"})],
            Some(1011)
        )
    );
    all_closed(&stand).await;
    let denied: Vec<_> = audit_events(take_recording())
        .into_iter()
        .filter(|event| event.get("event").map(String::as_str) == Some("terminal.kube.denied"))
        .map(|event| (event["reason"].clone(), event.get("session_id").cloned()))
        .collect();
    assert_eq!(denied, [("exec_timeout".to_owned(), Some(session_id(0)))]);
}

fn long_idle() -> StandOptions {
    StandOptions {
        settings: jaunt_control::WebTerminalSettings {
            idle_timeout: Duration::from_secs(100_000),
            ..jaunt_control::WebTerminalSettings::default()
        },
        ..StandOptions::default()
    }
}

#[tokio::test]
async fn a_terminal_ends_when_the_web_session_it_opened_with_expires() {
    let stand = KubeStand::with(long_idle()).await;
    start_recording();
    let (mut ws, _) = stand.ready(&stand.alice).await;
    let pool = raw_pool(stand.harness()).await;
    sqlx::query("UPDATE web_sessions SET expires_at = expires_at + 86400 WHERE user_id = ?")
        .bind(&stand.alice.user_id)
        .execute(&pool)
        .await
        .unwrap();
    stand.harness().clock.advance(8 * 3600);
    let (messages, code) = ws.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "timeout"})], Some(1008))
    );
    assert_eq!(
        closed_reason(&session_id(0)).await["reason"],
        "web_session_ended"
    );
}

#[tokio::test]
async fn the_periodic_recheck_ends_terminals_whose_web_session_or_certificate_is_gone_from_the_database()
 {
    let stand = KubeStand::start().await;
    let (mut signed_out, _) = stand.ready(&stand.alice).await;
    let body = json!({"cluster": KUBE, "namespace": NAMESPACE, "pod": POD, "container": CONTAINER, "user": "view"});
    let query = "cluster=prod-eu&namespace=shop&pod=api-7c9d8f-x2kq&container=app&user=view&cols=80&rows=24";
    let mut revoked = stand.open_at(&stand.bob, &body, query).await;
    revoked.ready().await;
    let serial = stand.api().last_serial();
    let pool = raw_pool(stand.harness()).await;
    sqlx::query("DELETE FROM web_sessions WHERE user_id = ?")
        .bind(&stand.alice.user_id)
        .execute(&pool)
        .await
        .unwrap();
    stand
        .harness()
        .store
        .revocations()
        .insert(
            &NewRevocation {
                kind: RevocationKind::Serial,
                subject: serial.to_string(),
                reason: "left the company".to_owned(),
                created_by: "cli:root".to_owned(),
            },
            stand.harness().clock.now_secs(),
        )
        .await
        .unwrap();
    stand.harness().clock.advance(60);
    let (messages, code) = signed_out.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "timeout"})], Some(1008))
    );
    let (messages, code) = revoked.ending().await;
    assert_eq!(
        (messages.iter().map(without_ref).collect::<Vec<_>>(), code),
        (vec![json!({"t": "error", "code": "revoked"})], Some(4001))
    );
}

#[tokio::test]
async fn a_burst_of_resizes_reaches_the_pod_as_few_frames_with_the_last_size() {
    let stand = KubeStand::start().await;
    let (mut ws, _) = stand.ready(&stand.alice).await;
    for cols in 100..120 {
        ws.socket
            .feed(Message::Text(
                format!(r#"{{"t":"resize","cols":{cols},"rows":30}}"#).into(),
            ))
            .await
            .unwrap();
    }
    ws.socket.flush().await.unwrap();
    let exec = stand.api().last_exec();
    let last = r#"{"Width":119,"Height":30}"#;
    eventually("the last size to reach the pod", || {
        exec.resizes
            .lock()
            .unwrap()
            .last()
            .is_some_and(|(_, size)| size == last)
    })
    .await;
    let resizes = exec.resizes.lock().unwrap().clone();
    assert_eq!(resizes[0].1, r#"{"Width":80,"Height":24}"#);
    let span = resizes[resizes.len() - 1].0 - resizes[0].0;
    let allowed = 2 + usize::try_from(span.as_millis() / 100).unwrap();
    assert!(
        resizes.len() <= allowed,
        "{} frames in {span:?}: {resizes:?}",
        resizes.len()
    );
    assert!(resizes.len() < 21, "{resizes:?}");
}

#[tokio::test]
async fn an_exit_status_followed_by_a_cut_without_close_is_a_normal_exit() {
    let stand = KubeStand::start().await;
    start_recording();
    let (mut ws, _) = stand.ready(&stand.alice).await;
    ws.send(b"exit-drop 4\r").await;
    assert_eq!(
        ws.ending().await,
        (
            vec![json!({"t": "exit", "status": 4, "signal": null})],
            Some(1000)
        )
    );
    let closed = closed_reason(&session_id(0)).await;
    assert_eq!(
        (
            closed["reason"].as_str(),
            closed.get("exit_status").map(String::as_str)
        ),
        ("exit", Some("4"))
    );
}

#[tokio::test]
async fn an_exit_status_that_no_close_follows_reaches_the_browser_after_a_short_grace() {
    let stand = KubeStand::start().await;
    let (mut ws, _) = stand.ready(&stand.alice).await;
    ws.send(b"exit-hold 5\r").await;
    assert_eq!(
        ws.ending().await,
        (
            vec![json!({"t": "exit", "status": 5, "signal": null})],
            Some(1000)
        )
    );
}

async fn status_of(
    stand: &KubeStand,
    method: Method,
    path: &str,
    who: Option<&Browser>,
) -> StatusCode {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, PUBLIC_ORIGIN)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(who) = who {
        builder = builder
            .header(header::COOKIE, &who.cookie)
            .header("x-jaunt-csrf", &who.csrf);
    }
    send(
        stand.harness().router.clone(),
        builder.body(Body::from(pod_body().to_string())).unwrap(),
    )
    .await
    .status
}

#[tokio::test]
async fn the_kube_ticket_route_answers_other_methods_and_missing_sessions_as_the_ssh_route_does() {
    let on = KubeStand::start().await;
    let off = KubeStand::with(StandOptions {
        kube: false,
        ..StandOptions::default()
    })
    .await;
    for (stand, kube_ticket) in [
        (&on, StatusCode::METHOD_NOT_ALLOWED),
        (&off, StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let get = status_of(
            stand,
            Method::GET,
            "/v1/web/kube/ticket",
            Some(&stand.alice),
        )
        .await;
        let ssh_get = status_of(
            stand,
            Method::GET,
            "/v1/web/terminal/ticket",
            Some(&stand.alice),
        )
        .await;
        assert_eq!((get, ssh_get), (kube_ticket, kube_ticket));
        let anonymous = status_of(stand, Method::POST, "/v1/web/kube/ticket", None).await;
        let ssh_anonymous = status_of(stand, Method::POST, "/v1/web/terminal/ticket", None).await;
        assert_eq!(
            (anonymous, ssh_anonymous),
            (StatusCode::UNAUTHORIZED, StatusCode::UNAUTHORIZED)
        );
    }
}
