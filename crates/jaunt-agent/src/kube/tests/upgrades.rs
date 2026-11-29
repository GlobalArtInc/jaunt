use jaunt_kube::{Direction, Opcode, encode_frame};
use jaunt_proto::{AgentEvent, AgentEventValue, ChildSessionKind, RecordingKind, ServiceOutcome};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::exec_support::{
    CUT, ChildStep, EXIT_THREE, FakeChildren, Frames, MASK, NODE, OFFER, Opened, STATUS_OK, TUNNEL,
    access, child_of, client_frame, closed_within, exec_path, port_forward, read_to_end,
    recording_limits, refused, send, server_frame, spdy, stored, tty_exec, upgraded, upgraded_as,
    websocket,
};
use super::support::{
    Kube, Options, PODS, SESSION, Switch, USER_A, USER_B, int, message, pattern, text,
};
use crate::clock::{Clock, unix_secs};
use crate::kube::{KUBE_LIMITS, KubeLimits};
use crate::testkit::{LogCapture, eventually, soon};

const RESIZE: &[u8] = br#"{"Width":100,"Height":30}"#;
const GOLDEN: &str = include_str!("exec_tty.cast");

fn events_of(kube: &Kube, session_id: &str, name: &str) -> Vec<AgentEvent> {
    kube.captured
        .named(name)
        .into_iter()
        .filter(|event| event.session_id == session_id)
        .collect()
}

fn assert_no_content(kube: &Kube, log: &LogCapture) {
    for event in kube.captured.events() {
        for value in event.fields.values() {
            if let AgentEventValue::Text(text) = value {
                assert!(!text.contains("SECRET"), "{}: {text}", event.name);
            }
        }
    }
    assert!(!log.text().contains("SECRET"), "{}", log.text());
}

async fn play_tty_exec(kube: &Kube, status: &[u8]) -> String {
    let mut opened = upgraded(kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(
        opened.head.header("sec-websocket-protocol").as_deref(),
        Some("v5.channel.k8s.io")
    );
    assert_eq!(
        opened.head.header("sec-websocket-accept").as_deref(),
        Some("accepted-by-the-api")
    );
    let mut at_server = Frames::new(Direction::ClientToServer);
    let mut at_client = Frames::new(Direction::ServerToClient);
    send(&mut opened.client, &client_frame(4, RESIZE)).await;
    assert_eq!(
        at_server.next(&mut opened.server).await,
        [&[4][..], RESIZE].concat()
    );
    send(&mut opened.client, &client_frame(0, b"ls SECRET-INPUT\r")).await;
    at_server.next(&mut opened.server).await;
    let output = [
        server_frame(1, b"hello SECRET-OUTPUT\r\n"),
        server_frame(2, b"warn\r\n"),
    ]
    .concat();
    send(&mut opened.server, &output).await;
    at_client.next(&mut opened.client).await;
    at_client.next(&mut opened.client).await;
    send(
        &mut opened.client,
        &client_frame(4, br#"{"Width":120,"Height":40}"#),
    )
    .await;
    at_server.next(&mut opened.server).await;
    let closing = [server_frame(1, b"bye\r\n"), server_frame(3, status)].concat();
    send(&mut opened.server, &closing).await;
    assert_eq!(at_client.next(&mut opened.client).await, b"\x01bye\r\n");
    at_client.next(&mut opened.client).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    child_of(kube).await
}

#[tokio::test]
async fn a_tty_exec_becomes_the_golden_cast_and_its_events_carry_status_and_bytes_but_no_content() {
    let log = LogCapture::default();
    let _logging = log.install();
    let kube = Kube::new().await;
    let started = unix_secs(kube.clock.now());
    let child = play_tty_exec(&kube, STATUS_OK).await;
    let manifest = stored(&kube, &child).await;
    assert_eq!(
        kube.recorded.cast(&child),
        GOLDEN.replace("{TIMESTAMP}", &started.to_string())
    );
    assert_eq!(manifest.kind, RecordingKind::Shell);
    assert_eq!(
        (
            manifest.login.as_str(),
            manifest.user.as_str(),
            manifest.node.as_str()
        ),
        ("", USER_A, NODE)
    );
    assert_eq!(manifest.exit_status, Some(0));
    assert_eq!(manifest.command, None);
    assert!(!manifest.input_recorded && !manifest.incomplete);
    let opened = kube.children.opened();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].parent_session_id, SESSION);
    assert_eq!(
        (
            opened[0].namespace.as_str(),
            opened[0].pod.as_str(),
            opened[0].container.as_str(),
            opened[0].tty,
            opened[0].kind
        ),
        ("default", "web-0", "main", true, ChildSessionKind::Exec)
    );
    let offered: Vec<String> = kube
        .api
        .seen()
        .iter()
        .flat_map(|seen| seen.values("sec-websocket-protocol"))
        .collect();
    assert_eq!(offered, ["v5.channel.k8s.io"]);
    let start = events_of(&kube, &child, "kube.exec.start");
    assert_eq!(start.len(), 1);
    assert_eq!(text(&start[0], "pod").as_deref(), Some("web-0"));
    assert_eq!(
        start[0].fields.get("tty"),
        Some(&AgentEventValue::Bool(true))
    );
    assert_eq!(int(&start[0], "exit_status"), None);
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(end[0].session_id, child);
    assert_eq!(int(&end[0], "exit_status"), Some(0));
    assert_eq!(end[0].fields.get("recording_incomplete"), None);
    assert!(int(&end[0], "bytes").unwrap() > 0);
    eventually("the child end", || !kube.children.ends().is_empty()).await;
    let ends = kube.children.ends();
    assert_eq!(ends.len(), 1);
    assert_eq!(ends[0].session_id, child);
    assert_eq!(ends[0].outcome, ServiceOutcome::Closed);
    assert!(ends[0].bytes_in > 0 && ends[0].bytes_out > 0);
    let exec_requests: Vec<AgentEvent> = kube
        .captured
        .named("kube.request")
        .into_iter()
        .filter(|event| text(event, "subresource").as_deref() == Some("exec"))
        .collect();
    assert_eq!(exec_requests.len(), 1);
    assert_eq!(exec_requests[0].session_id, SESSION);
    assert_eq!(int(&exec_requests[0], "status"), Some(101));
    assert_no_content(&kube, &log);
}

#[tokio::test]
async fn input_is_recorded_only_when_allowed_and_a_failed_exit_code_is_kept() {
    let kube = Kube::new().await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: true,
    });
    let child = play_tty_exec(&kube, EXIT_THREE).await;
    let manifest = stored(&kube, &child).await;
    assert_eq!(manifest.exit_status, Some(3));
    assert!(manifest.input_recorded);
    assert!(
        kube.recorded
            .cast(&child)
            .contains(r#""i", "ls SECRET-INPUT\r"]"#),
        "{}",
        kube.recorded.cast(&child)
    );
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(int(&end[0], "exit_status"), Some(3));
}

#[tokio::test]
async fn an_exec_without_a_terminal_keeps_only_metadata() {
    let kube = Kube::new().await;
    let path = exec_path("command=cat&stdin=true&stdout=true");
    let mut opened = upgraded(
        &kube,
        access(true),
        &websocket(&path, "v4.channel.k8s.io", ""),
    )
    .await;
    let mut at_server = Frames::new(Direction::ClientToServer);
    let mut at_client = Frames::new(Direction::ServerToClient);
    send(&mut opened.client, &client_frame(0, b"SECRET-INPUT")).await;
    at_server.next(&mut opened.server).await;
    let output = [
        server_frame(1, b"SECRET-OUTPUT"),
        server_frame(3, EXIT_THREE),
    ]
    .concat();
    send(&mut opened.server, &output).await;
    at_client.next(&mut opened.client).await;
    at_client.next(&mut opened.client).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    let manifest = stored(&kube, &child).await;
    assert_eq!(manifest.kind, RecordingKind::Exec);
    assert_eq!((manifest.chunks, manifest.digest.as_deref()), (0, None));
    assert_eq!(manifest.command.as_deref(), Some("cat"));
    assert_eq!(manifest.exit_status, Some(3));
    assert!(manifest.bytes_in > 0 && manifest.bytes_out > 0);
    assert_eq!(manifest.login, "");
    assert!(kube.recorded.cast(&child).is_empty());
    assert!(!kube.children.opened()[0].tty);
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(int(&end[0], "exit_status"), Some(3));
}

#[tokio::test]
async fn a_large_exec_stream_is_spliced_both_ways_unchanged() {
    const FRAMES: usize = 64;
    const SIZE: usize = 32 * 1024;
    let kube = Kube::new().await;
    kube.children.always(ChildStep::Grant {
        record: false,
        record_input: false,
    });
    let path = exec_path("command=cat&stdin=true&stdout=true");
    let opened = upgraded(&kube, access(true), &websocket(&path, OFFER, "")).await;
    let (mut client_read, mut client_write) = tokio::io::split(opened.client);
    let (mut server_read, mut server_write) = tokio::io::split(opened.server);
    let chunk = |index: usize| pattern((index * SIZE) as u64, SIZE);
    let upload = async {
        for index in 0..FRAMES {
            send(&mut client_write, &client_frame(0, &chunk(index))).await;
        }
    };
    let download = async {
        for index in 0..FRAMES {
            send(&mut server_write, &server_frame(1, &chunk(index))).await;
        }
        send(&mut server_write, &server_frame(3, STATUS_OK)).await;
    };
    let at_server = async {
        let mut frames = Frames::new(Direction::ClientToServer);
        for index in 0..FRAMES {
            assert_eq!(
                frames.next(&mut server_read).await,
                [&[0][..], &chunk(index)].concat()
            );
        }
    };
    let at_client = async {
        let mut frames = Frames::new(Direction::ServerToClient);
        for index in 0..FRAMES {
            assert_eq!(
                frames.next(&mut client_read).await,
                [&[1][..], &chunk(index)].concat()
            );
        }
        frames.next(&mut client_read).await;
    };
    soon("the transfer", async {
        tokio::join!(upload, download, at_server, at_client)
    })
    .await;
    soon("the server to close", server_write.shutdown())
        .await
        .unwrap();
    read_to_end(&mut client_read).await;
    soon("the client to close", client_write.shutdown())
        .await
        .unwrap();
    read_to_end(&mut server_read).await;
    assert_eq!(opened.session.finished().await, ServiceOutcome::Closed);
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert!(int(&end[0], "bytes").unwrap() > (2 * FRAMES * SIZE) as i64);
    assert_eq!(int(&end[0], "exit_status"), Some(0));
    assert_eq!(kube.recorded.sessions(), 0);
}

#[tokio::test]
async fn a_server_frame_the_parser_refuses_is_still_relayed_and_marks_the_recording_incomplete() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let masked = encode_frame(Opcode::Binary, true, b"\x01masked", Some(MASK)).unwrap();
    let sent = [
        server_frame(1, b"seen\r\n"),
        masked,
        server_frame(1, b"after the error\r\n"),
        server_frame(3, STATUS_OK),
    ]
    .concat();
    send(&mut opened.server, &sent).await;
    let mut received = vec![0_u8; sent.len()];
    soon(
        "the raw frames at the client",
        opened.client.read_exact(&mut received),
    )
    .await
    .unwrap();
    assert_eq!(received, sent);
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    let manifest = stored(&kube, &child).await;
    assert!(manifest.incomplete);
    let cast = kube.recorded.cast(&child);
    assert!(
        cast.contains("seen") && !cast.contains("after the error"),
        "{cast}"
    );
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(
        end[0].fields.get("recording_incomplete"),
        Some(&AgentEventValue::Bool(true))
    );
    eventually("the incomplete audit to be reported", || {
        kube.captured
            .dropped()
            .iter()
            .any(|report| report.session_id == child && report.count > 0)
    })
    .await;
}

#[tokio::test]
async fn a_lagging_recorder_loses_frames_from_its_copy_but_never_stalls_the_stream() {
    const FRAMES: usize = 32;
    let kube = Kube::with(Options {
        limits: KubeLimits {
            recorder_queue_bytes: 128,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    send(&mut opened.client, &client_frame(4, RESIZE)).await;
    Frames::new(Direction::ClientToServer)
        .next(&mut opened.server)
        .await;
    let big = vec![b'B'; 16 * 1024];
    let mut burst: Vec<u8> = (0..FRAMES).flat_map(|_| server_frame(1, &big)).collect();
    burst.extend(server_frame(1, b"tail\r\n"));
    burst.extend(server_frame(3, STATUS_OK));
    let (mut client_read, client_write) = tokio::io::split(opened.client);
    let (server_read, mut server_write) = tokio::io::split(opened.server);
    let at_client = async {
        let mut frames = Frames::new(Direction::ServerToClient);
        for _ in 0..FRAMES {
            assert_eq!(
                frames.next(&mut client_read).await,
                [&[1][..], &big].concat()
            );
        }
        assert_eq!(frames.next(&mut client_read).await, b"\x01tail\r\n");
        frames.next(&mut client_read).await;
    };
    soon("the burst", async {
        tokio::join!(send(&mut server_write, &burst), at_client)
    })
    .await;
    let opened = Opened {
        session: opened.session,
        client: client_read.unsplit(client_write),
        server: server_read.unsplit(server_write),
        head: opened.head,
    };
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    let manifest = stored(&kube, &child).await;
    assert!(manifest.incomplete);
    let cast = kube.recorded.cast(&child);
    assert!(
        cast.contains("tail") && !cast.contains("BBBBBBBB"),
        "{cast}"
    );
}

#[tokio::test]
async fn a_refused_recording_upload_keeps_the_exec_running_and_marks_its_audit_incomplete() {
    let kube = Kube::new().await;
    kube.recorded.refuse();
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let mut at_client = Frames::new(Direction::ServerToClient);
    send(&mut opened.server, &server_frame(1, &vec![b'o'; 80 * 1024])).await;
    at_client.next(&mut opened.client).await;
    eventually("the refused upload to be counted", || {
        kube.sink.counters().dropped >= 1
    })
    .await;
    let output = [server_frame(1, b"still here"), server_frame(3, STATUS_OK)].concat();
    send(&mut opened.server, &output).await;
    assert_eq!(at_client.next(&mut opened.client).await, b"\x01still here");
    at_client.next(&mut opened.client).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    eventually("the incomplete audit to be reported", || {
        kube.captured
            .dropped()
            .iter()
            .any(|report| report.session_id == child)
    })
    .await;
    assert!(kube.recorded.manifest(&child).is_none());
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(int(&end[0], "exit_status"), Some(0));
}

#[tokio::test]
async fn an_exec_that_must_be_recorded_is_refused_before_the_api_when_the_recorder_cannot_start() {
    let kube = Kube::with(Options {
        recording: recording_limits(0),
        ..Options::default()
    })
    .await;
    let (status, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(status, 503, "{body}");
    assert!(message(&body).contains("recorder cannot start"), "{body}");
    assert!(kube.children.opened().is_empty());
    assert_eq!(kube.api.connections_accepted(), 0);
    kube.children.always(ChildStep::Grant {
        record: false,
        record_input: false,
    });
    let opened = upgraded(&kube, access(false), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
}

#[tokio::test]
async fn refusals_of_the_child_session_map_to_client_statuses_and_nothing_reaches_the_api() {
    let kube = Kube::new().await;
    for (step, status) in [
        (ChildStep::Refuse(404, "unknown_parent", None), 403),
        (ChildStep::Refuse(409, "parent_ended", None), 403),
        (ChildStep::Refuse(409, "not_kube", None), 403),
        (ChildStep::Refuse(409, "too_many_children", None), 429),
        (ChildStep::Refuse(400, "invalid", None), 400),
        (ChildStep::Refuse(429, "rate_limited", Some(7)), 429),
        (ChildStep::Refuse(500, "server_error", None), 502),
        (ChildStep::Fail, 502),
    ] {
        kube.children.script(step);
        let (got, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
        assert_eq!(got, status, "{step:?}: {body}");
        message(&body);
    }
    assert_eq!(kube.children.opened().len(), 8);
    let bad_container = exec_path("command=sh&tty=true&container=Bad_Name");
    let (got, body) = refused(&kube, access(true), &websocket(&bad_container, OFFER, "")).await;
    assert_eq!(got, 400, "{body}");
    assert_eq!(kube.children.opened().len(), 8);
    assert_eq!(kube.api.connections_accepted(), 0);
    assert!(kube.children.ends().is_empty());
}

#[tokio::test]
async fn spdy_exec_and_attach_are_refused_before_any_child_or_api_contact_when_recording_is_required()
 {
    let kube = Kube::new().await;
    for path in [
        exec_path("command=sh&stdin=true&tty=true"),
        format!("{PODS}/web-0/attach?stdin=true&tty=true"),
    ] {
        let (status, body) = refused(&kube, access(true), &spdy(&path)).await;
        assert_eq!(status, 403, "{body}");
        let said = message(&body);
        assert!(said.contains("fell back to SPDY"), "{body}");
        assert!(said.contains("pods/exec"), "{body}");
    }
    assert!(kube.children.opened().is_empty());
    assert_eq!(kube.api.connections_accepted(), 0);
    let audited: Vec<Option<i64>> = kube
        .events_settled("kube.request", 2)
        .await
        .iter()
        .map(|event| int(event, "status"))
        .collect();
    assert_eq!(audited, [Some(403), Some(403)]);
}

#[tokio::test]
async fn spdy_exec_passes_unrecorded_when_recording_is_not_required() {
    let kube = Kube::new().await;
    kube.children.always(ChildStep::Grant {
        record: false,
        record_input: false,
    });
    let path = exec_path("command=sh&stdin=true&tty=true");
    let mut opened = upgraded(&kube, access(false), &spdy(&path)).await;
    assert_eq!(
        opened.head.header("x-stream-protocol-version").as_deref(),
        Some("v4.channel.k8s.io")
    );
    send(&mut opened.client, b"spdy frames up").await;
    let mut up = [0_u8; 14];
    soon("bytes at the server", opened.server.read_exact(&mut up))
        .await
        .unwrap();
    assert_eq!(&up, b"spdy frames up");
    send(&mut opened.server, b"spdy frames down").await;
    let mut down = [0_u8; 16];
    soon("bytes at the client", opened.client.read_exact(&mut down))
        .await
        .unwrap();
    assert_eq!(&down, b"spdy frames down");
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(int(&end[0], "exit_status"), None);
    assert_eq!(int(&end[0], "bytes"), Some(30));
    eventually("the child end", || !kube.children.ends().is_empty()).await;
    assert_eq!(kube.children.ends()[0].session_id, child);
    assert_eq!(kube.recorded.sessions(), 0);
}

#[tokio::test]
async fn port_forward_passes_over_both_protocols_without_a_child_session() {
    let kube = Kube::new().await;
    let tunnel = format!("{TUNNEL}, v5.channel.k8s.io");
    for request in [
        spdy(&port_forward()),
        websocket(&port_forward(), &tunnel, ""),
    ] {
        let mut opened = upgraded(&kube, access(true), &request).await;
        send(&mut opened.client, b"ping").await;
        let mut got = [0_u8; 4];
        soon("bytes at the server", opened.server.read_exact(&mut got))
            .await
            .unwrap();
        assert_eq!(&got, b"ping");
        assert_eq!(opened.close().await, ServiceOutcome::Closed);
    }
    let offered: Vec<Vec<String>> = kube
        .api
        .seen()
        .iter()
        .map(|seen| seen.values("sec-websocket-protocol"))
        .collect();
    assert_eq!(offered, [vec![], vec![TUNNEL.to_owned()]]);
    assert!(kube.children.opened().is_empty());
    assert!(kube.captured.named("kube.exec.start").is_empty());
    let audited = kube.events_settled("kube.request", 2).await;
    for event in &audited {
        assert_eq!(text(event, "subresource").as_deref(), Some("portforward"));
        assert_eq!(text(event, "name").as_deref(), Some("web-0"));
        assert_eq!(int(event, "status"), Some(101));
    }
    let (status, body) = refused(
        &kube,
        access(true),
        &websocket(&port_forward(), "v5.channel.k8s.io", ""),
    )
    .await;
    assert_eq!(status, 403, "{body}");
}

#[tokio::test]
async fn extensions_are_stripped_and_subprotocols_must_match_the_offer() {
    let kube = Kube::new().await;
    let (status, body) = refused(
        &kube,
        access(true),
        &websocket(&tty_exec(), "base64.channel.k8s.io", ""),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert!(kube.children.opened().is_empty());
    assert_eq!(kube.api.connections_accepted(), 0);
    let opened = upgraded(
        &kube,
        access(true),
        &websocket(
            &tty_exec(),
            "v4.channel.k8s.io",
            "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n",
        ),
    )
    .await;
    assert_eq!(opened.head.header("sec-websocket-extensions"), None);
    assert_eq!(
        opened.head.header("sec-websocket-protocol").as_deref(),
        Some("v4.channel.k8s.io")
    );
    let seen = kube.api.seen();
    assert!(seen[0].values("sec-websocket-extensions").is_empty());
    assert_eq!(
        seen[0].values("sec-websocket-protocol"),
        ["v4.channel.k8s.io"]
    );
    opened.close().await;

    for (switch, status) in [
        (
            Switch {
                extensions: Some("permessage-deflate".to_owned()),
                ..Switch::default()
            },
            502,
        ),
        (
            Switch {
                protocol: Some("v4.channel.k8s.io".to_owned()),
                ..Switch::default()
            },
            502,
        ),
        (
            Switch {
                protocol: Some(String::new()),
                ..Switch::default()
            },
            502,
        ),
        (
            Switch {
                upgrade: Some("SPDY/3.1".to_owned()),
                ..Switch::default()
            },
            502,
        ),
        (
            Switch {
                status: Some(403),
                body: Some(r#"{"kind":"Status","message":"pods exec is forbidden"}"#.to_owned()),
                ..Switch::default()
            },
            403,
        ),
    ] {
        let kube = Kube::new().await;
        kube.api.script_switch(switch.clone());
        let (got, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
        assert_eq!(got, status, "{switch:?}: {body}");
        if status == 403 {
            assert!(body.contains("pods exec is forbidden"), "{body}");
        }
        eventually("the child end", || !kube.children.ends().is_empty()).await;
        assert_eq!(
            kube.children.ends()[0].outcome,
            ServiceOutcome::UpstreamError
        );
        assert!(kube.captured.named("kube.exec.start").is_empty());
    }
}

#[tokio::test]
async fn cancelling_the_session_closes_an_upgraded_stream_within_a_second() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    send(&mut opened.client, &client_frame(4, RESIZE)).await;
    Frames::new(Direction::ClientToServer)
        .next(&mut opened.server)
        .await;
    opened.session.reason.decide(ServiceOutcome::MaxDuration);
    opened.session.cancel.cancel();
    assert!(closed_within(&mut opened.client, CUT).await);
    assert!(closed_within(&mut opened.server, CUT).await);
    let outcome = tokio::time::timeout(CUT, opened.session.serving)
        .await
        .expect("the handler did not end within a second")
        .unwrap()
        .unwrap();
    assert_eq!(outcome, ServiceOutcome::MaxDuration);
    eventually("the child end", || !kube.children.ends().is_empty()).await;
    assert_eq!(kube.children.ends()[0].outcome, ServiceOutcome::MaxDuration);
    let child = child_of(&kube).await;
    assert!(!stored(&kube, &child).await.incomplete);
}

#[tokio::test]
async fn upgrades_are_limited_per_connection_and_per_user_and_cluster() {
    let kube = Kube::with(Options {
        limits: KubeLimits {
            upgrades_per_connection: 0,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    let (status, body) = refused(&kube, access(true), &spdy(&port_forward())).await;
    assert_eq!(status, 429, "{body}");
    assert_eq!(kube.api.connections_accepted(), 0);

    let kube = Kube::with(Options {
        limits: KubeLimits {
            upgrades_per_user: 1,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    let first = upgraded(&kube, access(true), &spdy(&port_forward())).await;
    let (status, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(status, 429, "{body}");
    assert!(kube.children.opened().is_empty());
    let other = upgraded_as(&kube, USER_B, access(true), &spdy(&port_forward())).await;
    assert_eq!(first.close().await, ServiceOutcome::Closed);
    let again = upgraded(&kube, access(true), &spdy(&port_forward())).await;
    assert_eq!(other.close().await, ServiceOutcome::Closed);
    assert_eq!(again.close().await, ServiceOutcome::Closed);
}

#[tokio::test]
async fn an_upgraded_stream_without_bytes_for_the_idle_time_is_closed() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let idle_at = kube.clock.now() + KUBE_LIMITS.upgrade_idle;
    kube.clock.wait_for_sleeper(idle_at).await;
    kube.clock.advance(KUBE_LIMITS.upgrade_idle);
    assert!(closed_within(&mut opened.client, CUT).await);
    assert!(closed_within(&mut opened.server, CUT).await);
    assert_eq!(opened.session.finished().await, ServiceOutcome::IdleTimeout);
    eventually("the child end", || !kube.children.ends().is_empty()).await;
    assert_eq!(kube.children.ends()[0].outcome, ServiceOutcome::IdleTimeout);
}

#[test]
fn a_command_is_written_with_its_word_boundaries() {
    use crate::kube::upgrade::quoted_command;
    assert_eq!(quoted_command(&[]), None);
    assert_eq!(
        quoted_command(&["sh", "-c", "echo 'a b'", "", "x=1,/y:z@w"]).as_deref(),
        Some(r#"sh -c 'echo '\''a b'\''' '' x=1,/y:z@w"#)
    );
    assert_eq!(FakeChildren::id(1), "kx-00000000000000000000000000000001");
}
