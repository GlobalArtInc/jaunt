use jaunt_kube::{Direction, RECEIVER_MAX_PAYLOAD_BYTES};
use jaunt_proto::{AgentEventValue, IncompleteReason, ServiceOutcome};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

use super::exec_support::{
    CUT, ChildStep, EXIT_THREE, Frames, MASK, OFFER, Opened, STATUS_OK, TUNNEL, access,
    cast_events, cast_header, child_of, client_frame, closed_within, exec_path, port_forward,
    raw_client_frame, read_to_end, recording_limits, refused, send, server_frame, spdy, stored,
    tty_exec, upgraded, websocket,
};
use super::support::{Alpn, Kube, Options, Switch, int, message};
use crate::clock::Clock;
use crate::kube::splice::RecorderQueue;
use crate::kube::{KUBE_LIMITS, KubeLimits};
use crate::recording::RecordingLimits;
use crate::testkit::{eventually, soon};

const BEFORE: &[u8] = b"before";
const AFTER: &[u8] = b"after";

enum Expect {
    Read {
        input: Vec<u8>,
        resizes: Vec<&'static str>,
    },
    Stop,
    Ends,
}

fn on(channel: u8, data: &[u8]) -> Vec<u8> {
    [&[channel][..], data].concat()
}

fn read(input: &[u8], resizes: &[&'static str]) -> Expect {
    Expect::Read {
        input: input.to_vec(),
        resizes: resizes.to_vec(),
    }
}

fn vectors() -> Vec<(&'static str, Vec<u8>, Expect)> {
    let large = vec![b'x'; 1024 * 1024];
    let mut high = vec![0x82, 0x80 | 127, 0x80, 0, 0, 0, 0, 0, 0, 5];
    high.extend_from_slice(&MASK);
    high.extend(
        on(0, b"high")
            .iter()
            .enumerate()
            .map(|(index, byte)| byte ^ MASK[index % 4]),
    );
    let mut unmasked = vec![0x82, 6];
    unmasked.extend(on(0, b"plain"));
    let mut oversize = vec![0x82, 0x80 | 127];
    oversize.extend((RECEIVER_MAX_PAYLOAD_BYTES + 1).to_be_bytes());
    oversize.extend(MASK);
    vec![
        (
            "text",
            raw_client_frame(0x81, &on(0, b"text")),
            read(b"text", &[]),
        ),
        (
            "fragmented binary and continuation",
            [
                raw_client_frame(0x02, &on(0, b"frag")),
                raw_client_frame(0x80, b"ment"),
            ]
            .concat(),
            read(b"frag", &[]),
        ),
        (
            "resize then continuation",
            [
                raw_client_frame(0x02, &on(4, br#"{"Width":80,"Height":24}"#)),
                raw_client_frame(0x80, &on(0, b"rm -rf /")),
            ]
            .concat(),
            read(b"rm -rf /", &["80x24"]),
        ),
        (
            "a megabyte and one byte",
            raw_client_frame(0x82, &on(0, &large)),
            read(&large, &[]),
        ),
        (
            "reserved opcode",
            raw_client_frame(0x83, &on(0, b"three")),
            read(b"three", &[]),
        ),
        (
            "long ping",
            raw_client_frame(0x89, &[b'p'; 126]),
            read(b"", &[]),
        ),
        (
            "unfinished ping",
            raw_client_frame(0x09, b"ping"),
            read(b"", &[]),
        ),
        ("high bit in a long length", high, read(b"high", &[])),
        (
            "reserved bits",
            raw_client_frame(0xf2, &on(0, b"rsv")),
            read(b"rsv", &[]),
        ),
        ("close", raw_client_frame(0x88, &[3, 232]), Expect::Stop),
        ("unmasked", unmasked, Expect::Ends),
        ("over 32 MiB", oversize, Expect::Ends),
        (
            "bad close signal",
            raw_client_frame(0x82, &[255, 0, 1]),
            Expect::Ends,
        ),
    ]
}

async fn collect<S: AsyncRead + Unpin>(stream: &mut S) -> Vec<u8> {
    soon("the stream to close", async {
        let mut collected = Vec::new();
        let mut buffer = vec![0_u8; 64 * 1024];
        while let Ok(read) = stream.read(&mut buffer).await {
            if read == 0 {
                break;
            }
            collected.extend_from_slice(&buffer[..read]);
        }
        collected
    })
    .await
}

fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[tokio::test]
async fn hostile_client_frames_are_recorded_as_the_api_server_reads_them_or_end_the_exec() {
    for (name, vector, expect) in vectors() {
        let kube = Kube::new().await;
        kube.children.always(ChildStep::Grant {
            record: true,
            record_input: true,
        });
        let opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
        let before = client_frame(0, BEFORE);
        let after = client_frame(0, AFTER);
        let sent = [before.clone(), vector.clone(), after.clone()].concat();
        let (mut client_read, mut client_write) = tokio::io::split(opened.client);
        let (mut server_read, mut server_write) = tokio::io::split(opened.server);
        match expect {
            Expect::Read { input, resizes } => {
                let mut received = vec![0_u8; sent.len()];
                let (_, got) = soon("the frames at the API server", async {
                    tokio::join!(
                        send(&mut client_write, &sent),
                        server_read.read_exact(&mut received)
                    )
                })
                .await;
                got.unwrap();
                assert_eq!(received, sent, "{name}");
                send(&mut server_write, &server_frame(3, STATUS_OK)).await;
                Frames::new(Direction::ServerToClient)
                    .next(&mut client_read)
                    .await;
                let opened = Opened {
                    session: opened.session,
                    client: client_read.unsplit(client_write),
                    server: server_read.unsplit(server_write),
                    head: opened.head,
                };
                assert_eq!(opened.close().await, ServiceOutcome::Closed, "{name}");
                let child = child_of(&kube).await;
                let manifest = stored(&kube, &child).await;
                let cast = kube.recorded.cast(&child);
                let typed: Vec<u8> = cast_events(&cast, "i").concat().into_bytes();
                assert_eq!(typed, [BEFORE, &input, AFTER].concat(), "{name}");
                assert_eq!(cast_events(&cast, "r"), resizes, "{name}");
                assert!(!manifest.incomplete, "{name}");
            }
            Expect::Stop => {
                send(&mut client_write, &sent).await;
                send(&mut server_write, &server_frame(3, STATUS_OK)).await;
                soon("the server to close", server_write.shutdown())
                    .await
                    .unwrap();
                read_to_end(&mut client_read).await;
                drop(soon("the client to close", client_write.shutdown()).await);
                let received = collect(&mut server_read).await;
                assert_eq!(received, sent[..before.len() + 6], "{name}");
                assert_eq!(opened.session.finished().await, ServiceOutcome::Closed);
                let child = child_of(&kube).await;
                stored(&kube, &child).await;
                let typed = cast_events(&kube.recorded.cast(&child), "i").concat();
                assert_eq!(typed.as_bytes(), BEFORE, "{name}");
            }
            Expect::Ends => {
                drop(client_write.write_all(&sent).await);
                let received = collect(&mut server_read).await;
                assert!(sent.starts_with(&received), "{name}");
                assert!(!holds(&received, &after), "{name}");
                assert!(closed_within(&mut client_read, CUT).await, "{name}");
                assert_eq!(
                    opened.session.finished().await,
                    ServiceOutcome::ProtocolError,
                    "{name}"
                );
                eventually("the child end", || !kube.children.ends().is_empty()).await;
                assert_eq!(
                    kube.children.ends()[0].outcome,
                    ServiceOutcome::ProtocolError,
                    "{name}"
                );
                let child = child_of(&kube).await;
                let typed = cast_events(&kube.recorded.cast(&child), "i").concat();
                if received.starts_with(&before) {
                    assert!(typed.starts_with("before"), "{name}");
                }
                assert!(!typed.contains("after"), "{name}");
                let end = kube.events_settled("kube.exec.end", 1).await;
                assert_eq!(
                    end[0].fields.get("recording_incomplete"),
                    Some(&AgentEventValue::Bool(true)),
                    "{name}"
                );
            }
        }
    }
}

#[tokio::test]
async fn an_output_flood_the_recorder_drops_leaves_the_typed_input_in_the_recording() {
    let kube = Kube::with(Options {
        limits: KubeLimits {
            recorder_queue_messages: 1,
            recorder_queue_bytes: 64,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: true,
    });
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let burst: Vec<u8> = (0..64).flat_map(|_| server_frame(1, b"flood")).collect();
    send(&mut opened.server, &burst).await;
    let mut at_client = Frames::new(Direction::ServerToClient);
    for _ in 0..64 {
        at_client.next(&mut opened.client).await;
    }
    send(&mut opened.client, &client_frame(0, b"typed")).await;
    Frames::new(Direction::ClientToServer)
        .next(&mut opened.server)
        .await;
    send(&mut opened.server, &server_frame(3, STATUS_OK)).await;
    at_client.next(&mut opened.client).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    let manifest = stored(&kube, &child).await;
    assert!(manifest.incomplete);
    let cast = kube.recorded.cast(&child);
    assert_eq!(cast_events(&cast, "i").concat(), "typed");
}

#[test]
fn output_never_takes_the_room_kept_for_input_and_a_failed_send_gives_its_room_back() {
    let limits = KubeLimits {
        recorder_queue_messages: 2,
        recorder_queue_bytes: 10,
        recorder_input_messages: 1,
        recorder_input_bytes: 4,
        ..KUBE_LIMITS
    };
    let (queue, receiver) = RecorderQueue::new(&limits);
    let lanes = queue.lanes();
    assert!(queue.offer(false, vec![1; 5]));
    assert!(queue.offer(false, vec![1; 5]));
    assert!(!queue.offer(false, vec![1]));
    assert!(!queue.offer(true, vec![2; 5]));
    assert_eq!(lanes.input.held(), (0, 0));
    assert!(queue.offer(true, vec![2; 4]));
    assert!(!queue.offer(true, vec![2]));
    assert_eq!(lanes.output.held(), (2, 10));
    assert_eq!(lanes.input.held(), (1, 4));
    let (closed, gone) = RecorderQueue::new(&KUBE_LIMITS);
    drop(gone);
    assert!(!closed.offer(true, vec![0; 3]));
    assert!(!closed.offer(false, vec![0; 3]));
    assert_eq!(closed.lanes().input.held(), (0, 0));
    assert_eq!(closed.lanes().output.held(), (0, 0));
    drop(receiver);
}

#[tokio::test]
async fn a_grant_to_record_that_cannot_be_kept_ends_the_child_before_the_api_is_contacted() {
    let kube = Kube::with(Options {
        recording: recording_limits(0),
        ..Options::default()
    })
    .await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: false,
    });
    let (status, body) = refused(&kube, access(false), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(status, 503, "{body}");
    let (status, body) = refused(&kube, access(false), &spdy(&tty_exec())).await;
    assert_eq!(status, 403, "{body}");
    assert!(message(&body).contains("pods/exec"), "{body}");
    assert_eq!(kube.api.connections_accepted(), 0);
    eventually("both children to end", || kube.children.ends().len() == 2).await;
    for end in kube.children.ends() {
        assert_eq!(end.outcome, ServiceOutcome::Closed);
        assert_eq!((end.bytes_in, end.bytes_out), (0, 0));
    }
}

#[tokio::test]
async fn a_port_forward_answer_without_the_tunnel_subprotocol_is_not_relayed() {
    for protocol in ["v4.channel.k8s.io", ""] {
        let kube = Kube::new().await;
        kube.api.script_switch(Switch {
            protocol: Some(protocol.to_owned()),
            ..Switch::default()
        });
        let (status, body) =
            refused(&kube, access(true), &websocket(&port_forward(), TUNNEL, "")).await;
        assert_eq!(status, 502, "{protocol:?}: {body}");
    }
}

#[tokio::test]
async fn the_terminal_flag_and_the_container_are_read_like_the_api_server_reads_them() {
    let kube = Kube::new().await;
    kube.children
        .always(ChildStep::Refuse(409, "too_many_children", None));
    let cases = [
        ("tty=false&tty=true", false),
        ("tty=", true),
        ("tty=no", true),
        ("tty=true&tty=false", true),
        ("tty=FALSE", false),
        ("tty=0", false),
        ("tty=%66alse", false),
        ("stdin=true", false),
    ];
    for (query, _) in cases {
        let path = exec_path(&format!("command=sh&{query}&container=a&container=b"));
        let (status, body) = refused(&kube, access(true), &websocket(&path, OFFER, "")).await;
        assert_eq!(status, 429, "{query}: {body}");
    }
    let opened = kube.children.opened();
    assert_eq!(opened.len(), cases.len());
    for ((query, tty), request) in cases.iter().zip(opened) {
        assert_eq!(request.tty, *tty, "{query}");
        assert_eq!(request.container, "a", "{query}");
    }
}

#[tokio::test]
async fn a_refusal_of_the_api_server_is_relayed_whole_up_to_its_limit() {
    let kube = Kube::new().await;
    let limit = KUBE_LIMITS.upgrade_error_body_bytes;
    for (size, status) in [(limit, 403), (limit + 1, 502)] {
        kube.api.script_switch(Switch {
            status: Some(403),
            body: Some("f".repeat(size)),
            ..Switch::default()
        });
        let (got, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
        assert_eq!(got, status, "{size}");
        if status == 403 {
            assert_eq!(body.len(), size);
        }
    }
}

#[tokio::test]
async fn a_refused_upgrade_frees_its_recording_without_marking_any_audit() {
    let kube = Kube::with(Options {
        recording: RecordingLimits {
            max_uploads: 1,
            ..Options::default().recording
        },
        ..Options::default()
    })
    .await;
    kube.api.script_switch(Switch {
        status: Some(403),
        body: Some("{}".to_owned()),
        ..Switch::default()
    });
    let (status, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(status, 403, "{body}");
    eventually("the upload slot to be free", || {
        kube.recordings.active_uploads() == 0
    })
    .await;
    let opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    assert!(kube.captured.dropped().is_empty());
    assert_eq!(kube.sink.counters().dropped, 0);
    assert_eq!(kube.recorded.sessions(), 1);
}

#[tokio::test]
async fn a_grant_with_an_id_that_is_not_a_child_id_is_refused_before_the_api() {
    let kube = Kube::new().await;
    kube.children
        .always(ChildStep::GrantId("k-0123456789abcdef0123456789abcdef"));
    let (status, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(status, 502, "{body}");
    assert_eq!(kube.api.connections_accepted(), 0);
}

#[tokio::test]
async fn an_exec_without_a_resize_keeps_the_default_terminal_size() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let output = [server_frame(1, b"prompt$ "), server_frame(3, STATUS_OK)].concat();
    send(&mut opened.server, &output).await;
    let mut at_client = Frames::new(Direction::ServerToClient);
    at_client.next(&mut opened.client).await;
    at_client.next(&mut opened.client).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    stored(&kube, &child).await;
    let header = cast_header(&kube.recorded.cast(&child));
    assert_eq!(
        (header["width"].as_u64(), header["height"].as_u64()),
        (Some(80), Some(24))
    );
}

#[tokio::test]
async fn the_child_end_and_the_exec_end_count_every_byte_relayed() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let up = [
        client_frame(4, br#"{"Width":90,"Height":20}"#),
        client_frame(0, b"ls\r"),
    ]
    .concat();
    send(&mut opened.client, &up).await;
    let mut received = vec![0_u8; up.len()];
    soon(
        "the frames at the API server",
        opened.server.read_exact(&mut received),
    )
    .await
    .unwrap();
    let down = [server_frame(1, b"a b c\r\n"), server_frame(3, STATUS_OK)].concat();
    send(&mut opened.server, &down).await;
    let mut seen = vec![0_u8; down.len()];
    soon(
        "the frames at the client",
        opened.client.read_exact(&mut seen),
    )
    .await
    .unwrap();
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    eventually("the child end", || !kube.children.ends().is_empty()).await;
    let end = &kube.children.ends()[0];
    assert_eq!(
        (end.bytes_in, end.bytes_out),
        (up.len() as u64, down.len() as u64)
    );
    let event = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(
        int(&event[0], "bytes"),
        Some((up.len() + down.len()) as i64)
    );
}

#[tokio::test]
async fn a_switch_without_connection_upgrade_is_not_relayed() {
    let kube = Kube::new().await;
    kube.api.script_switch(Switch {
        connection: Some(String::new()),
        ..Switch::default()
    });
    let (status, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(status, 502, "{body}");
}

#[tokio::test]
async fn a_client_that_leaves_before_the_switch_gets_no_recording_and_its_child_ends_once() {
    let kube = Kube::new().await;
    kube.api.script_switch(Switch {
        hold: true,
        ..Switch::default()
    });
    let mut session = kube.open(access(true), Alpn::Http11).await;
    let mut client = session.take();
    send(&mut client, &websocket(&tty_exec(), OFFER, "")).await;
    eventually("the upgrade to reach the API server", || {
        !kube.api.seen().is_empty()
    })
    .await;
    drop(client);
    kube.api.release_switch();
    session.finished().await;
    eventually("the child end", || kube.children.ends().len() == 1).await;
    eventually("the upload slot to be free", || {
        kube.recordings.active_uploads() == 0
    })
    .await;
    assert_eq!(kube.recorded.sessions(), 0);
    assert!(kube.captured.dropped().is_empty());
}

#[tokio::test]
async fn typed_input_that_cannot_be_queued_for_the_recording_ends_the_exec_before_it_is_passed_on()
{
    let kube = Kube::with(Options {
        limits: KubeLimits {
            recorder_input_messages: 0,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: true,
    });
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    drop(
        opened
            .client
            .write_all(&client_frame(0, b"unrecorded"))
            .await,
    );
    assert!(collect(&mut opened.server).await.is_empty());
    assert!(closed_within(&mut opened.client, CUT).await);
    assert_eq!(
        opened.session.finished().await,
        ServiceOutcome::ProtocolError
    );
    eventually("the child end", || !kube.children.ends().is_empty()).await;
    assert_eq!(
        kube.children.ends()[0].outcome,
        ServiceOutcome::ProtocolError
    );
}

#[tokio::test]
async fn nothing_the_client_writes_after_its_close_reaches_the_api_server() {
    let kube = Kube::new().await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: true,
    });
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let closing = [client_frame(0, BEFORE), raw_client_frame(0x88, &[3, 232])].concat();
    send(&mut opened.client, &closing).await;
    let mut seen = vec![0_u8; closing.len() - 2];
    soon(
        "the close header at the API server",
        opened.server.read_exact(&mut seen),
    )
    .await
    .unwrap();
    assert_eq!(seen, closing[..closing.len() - 2]);
    send(&mut opened.client, &client_frame(0, AFTER)).await;
    soon("the client to close", opened.client.shutdown())
        .await
        .unwrap();
    assert!(collect(&mut opened.server).await.is_empty());
    send(&mut opened.server, &server_frame(3, STATUS_OK)).await;
    soon("the server to close", opened.server.shutdown())
        .await
        .unwrap();
    read_to_end(&mut opened.client).await;
    assert_eq!(opened.session.finished().await, ServiceOutcome::Closed);
}

#[tokio::test]
async fn typed_input_that_is_not_recorded_passes_even_without_room_for_input() {
    let kube = Kube::with(Options {
        limits: KubeLimits {
            recorder_input_messages: 0,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    send(&mut opened.client, &client_frame(0, b"typed")).await;
    assert_eq!(
        Frames::new(Direction::ClientToServer)
            .next(&mut opened.server)
            .await,
        b"\x00typed"
    );
    send(&mut opened.server, &server_frame(3, STATUS_OK)).await;
    Frames::new(Direction::ServerToClient)
        .next(&mut opened.client)
        .await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
}

#[tokio::test]
async fn the_recording_and_the_exec_end_share_the_exit_status_when_the_status_frame_is_dropped() {
    let kube = Kube::with(Options {
        limits: KubeLimits {
            recorder_queue_messages: 1,
            recorder_queue_bytes: 64,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let burst: Vec<u8> = (0..4)
        .flat_map(|_| server_frame(1, b"x"))
        .chain(server_frame(3, EXIT_THREE))
        .collect();
    send(&mut opened.server, &burst).await;
    let mut at_client = Frames::new(Direction::ServerToClient);
    for _ in 0..5 {
        at_client.next(&mut opened.client).await;
    }
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    let manifest = stored(&kube, &child).await;
    assert!(manifest.incomplete);
    assert_eq!(manifest.exit_status, Some(3));
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(int(&end[0], "exit_status"), Some(3));
}

#[tokio::test]
async fn an_unusable_token_is_refused_before_any_child_session_is_opened() {
    let kube = Kube::new().await;
    std::fs::write(&kube.api.token_file, "").unwrap();
    let (status, body) = refused(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    assert_eq!(status, 502, "{body}");
    assert!(kube.children.opened().is_empty());
    assert_eq!(kube.api.connections_accepted(), 0);
}

#[tokio::test]
async fn a_client_that_never_takes_the_switch_leaves_no_recording_and_one_child_end() {
    let kube = Kube::with(Options {
        client_buffer: 64,
        ..Options::default()
    })
    .await;
    let mut session = kube.open(access(true), Alpn::Http11).await;
    let mut client = session.take();
    send(&mut client, &websocket(&tty_exec(), OFFER, "")).await;
    kube.events_settled("kube.exec.start", 1).await;
    let handover = kube.clock.now() + KUBE_LIMITS.head_timeout;
    kube.clock.wait_for_sleeper(handover).await;
    kube.clock.advance(KUBE_LIMITS.head_timeout);
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(end[0].fields.get("recording_incomplete"), None);
    eventually("the child end", || kube.children.ends().len() == 1).await;
    assert_eq!(kube.children.ends()[0].outcome, ServiceOutcome::Closed);
    eventually("the upload slot to be free", || {
        kube.recordings.active_uploads() == 0
    })
    .await;
    assert_eq!(kube.recorded.sessions(), 0);
    assert!(kube.captured.dropped().is_empty());
    session.cancel.cancel();
    drop(client);
    session.finished().await;
}

#[tokio::test]
async fn a_client_that_keeps_writing_after_the_api_server_left_does_not_keep_the_exec_alive() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    send(&mut opened.server, &server_frame(3, STATUS_OK)).await;
    soon("the server to close", opened.server.shutdown())
        .await
        .unwrap();
    Frames::new(Direction::ServerToClient)
        .next(&mut opened.client)
        .await;
    send(&mut opened.client, &raw_client_frame(0x88, &[3, 232])).await;
    let junk = vec![0x42_u8; 1024];
    soon("the agent to stop reading the client", async {
        while opened.client.write_all(&junk).await.is_ok() {}
    })
    .await;
    eventually("the child end", || !kube.children.ends().is_empty()).await;
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(int(&end[0], "exit_status"), Some(0));
    let child = child_of(&kube).await;
    assert!(!stored(&kube, &child).await.incomplete);
    assert_eq!(opened.session.finished().await, ServiceOutcome::Closed);
}

#[tokio::test]
async fn a_malformed_resize_keeps_the_exec_running_and_reports_an_incomplete_recording_not_a_drop()
{
    let kube = Kube::new().await;
    kube.captured.understand_marks();
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    kube.events_settled("kube.exec.start", 1).await;
    eventually("control to be known to take incomplete marks", || {
        kube.sink.marks_understood()
    })
    .await;
    let sent = [client_frame(4, b"{not a size}"), client_frame(0, AFTER)].concat();
    send(&mut opened.client, &sent).await;
    let mut seen = vec![0_u8; sent.len()];
    soon(
        "the frames at the API server",
        opened.server.read_exact(&mut seen),
    )
    .await
    .unwrap();
    assert_eq!(seen, sent);
    send(&mut opened.server, &server_frame(3, STATUS_OK)).await;
    Frames::new(Direction::ServerToClient)
        .next(&mut opened.client)
        .await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    assert!(stored(&kube, &child).await.incomplete);
    let end = kube.events_settled("kube.exec.end", 1).await;
    assert_eq!(
        end[0].fields.get("recording_incomplete"),
        Some(&AgentEventValue::Bool(true))
    );
    eventually("the incomplete recording to be reported", || {
        kube.captured
            .incomplete()
            .iter()
            .any(|mark| mark.session_id == child)
    })
    .await;
    let marks = kube.captured.incomplete();
    assert_eq!(marks.len(), 1);
    assert_eq!(marks[0].reason, IncompleteReason::RecordingIncomplete);
    assert!(
        kube.captured
            .dropped()
            .iter()
            .all(|report| report.session_id != child)
    );
}

#[tokio::test]
async fn a_bad_close_signal_ends_the_exec_without_passing_on_part_of_it_when_input_is_not_recorded()
{
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let resize = client_frame(4, br#"{"Width":90,"Height":20}"#);
    send(&mut opened.client, &resize).await;
    let mut seen = vec![0_u8; resize.len()];
    soon(
        "the resize at the API server",
        opened.server.read_exact(&mut seen),
    )
    .await
    .unwrap();
    let bad = raw_client_frame(0x82, &[255, 0, 1]);
    assert_eq!(bad.len(), 9);
    drop(opened.client.write_all(&bad).await);
    assert!(collect(&mut opened.server).await.is_empty());
    assert!(closed_within(&mut opened.client, CUT).await);
    assert_eq!(
        opened.session.finished().await,
        ServiceOutcome::ProtocolError
    );
}

#[tokio::test]
async fn two_thousand_one_byte_frames_in_one_read_are_recorded_and_passed_on() {
    let kube = Kube::new().await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: true,
    });
    let opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let typed: Vec<u8> = (0..2000).map(|index| b'a' + (index % 26) as u8).collect();
    let frames: Vec<u8> = typed
        .iter()
        .flat_map(|byte| client_frame(0, &[*byte]))
        .collect();
    let (mut client_read, mut client_write) = tokio::io::split(opened.client);
    let (mut server_read, mut server_write) = tokio::io::split(opened.server);
    let mut received = vec![0_u8; frames.len()];
    let (_, got) = soon("the frames at the API server", async {
        tokio::join!(
            send(&mut client_write, &frames),
            server_read.read_exact(&mut received)
        )
    })
    .await;
    got.unwrap();
    assert_eq!(received, frames);
    send(&mut server_write, &server_frame(3, STATUS_OK)).await;
    Frames::new(Direction::ServerToClient)
        .next(&mut client_read)
        .await;
    let opened = Opened {
        session: opened.session,
        client: client_read.unsplit(client_write),
        server: server_read.unsplit(server_write),
        head: opened.head,
    };
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    stored(&kube, &child).await;
    let cast = kube.recorded.cast(&child);
    assert_eq!(cast_events(&cast, "i").concat().into_bytes(), typed);
}

async fn relayed(opened: &mut Opened, up: &[u8]) {
    send(&mut opened.client, up).await;
    let mut received = vec![0_u8; up.len()];
    soon(
        "the frames at the API server",
        opened.server.read_exact(&mut received),
    )
    .await
    .unwrap();
    assert_eq!(received, up);
    send(&mut opened.server, &server_frame(3, STATUS_OK)).await;
    Frames::new(Direction::ServerToClient)
        .next(&mut opened.client)
        .await;
}

#[tokio::test]
async fn input_before_a_close_signal_in_one_read_is_recorded() {
    let kube = Kube::new().await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: true,
    });
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let up = [client_frame(0, b"typed"), raw_client_frame(0x82, &[255, 0])].concat();
    relayed(&mut opened, &up).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    stored(&kube, &child).await;
    let cast = kube.recorded.cast(&child);
    assert_eq!(cast_events(&cast, "i").concat(), "typed");
}

async fn refused_after(vector: Vec<u8>) {
    let kube = Kube::with(Options {
        limits: KubeLimits {
            recorder_input_messages: 0,
            ..KUBE_LIMITS
        },
        ..Options::default()
    })
    .await;
    kube.children.always(ChildStep::Grant {
        record: true,
        record_input: true,
    });
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let sent = [client_frame(0, b"typed"), vector].concat();
    drop(opened.client.write_all(&sent).await);
    assert!(collect(&mut opened.server).await.is_empty());
    assert_eq!(
        opened.session.finished().await,
        ServiceOutcome::ProtocolError
    );
}

#[tokio::test]
async fn unrecordable_input_followed_by_a_close_signal_is_not_passed_on() {
    refused_after(raw_client_frame(0x82, &[255, 4])).await;
}

#[tokio::test]
async fn unrecordable_input_followed_by_a_resize_is_not_passed_on() {
    refused_after(client_frame(4, br#"{"Width":90,"Height":20}"#)).await;
}

#[tokio::test]
async fn the_first_of_two_resizes_in_one_read_sets_the_terminal_size() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let up = [
        client_frame(4, br#"{"Width":100,"Height":30}"#),
        client_frame(4, br#"{"Width":120,"Height":40}"#),
    ]
    .concat();
    relayed(&mut opened, &up).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    stored(&kube, &child).await;
    let cast = kube.recorded.cast(&child);
    let header = cast_header(&cast);
    assert_eq!(
        (header["width"].as_u64(), header["height"].as_u64()),
        (Some(100), Some(30))
    );
    assert_eq!(cast_events(&cast, "r"), ["120x40"]);
}

#[tokio::test]
async fn two_hundred_resizes_in_one_read_are_all_recorded() {
    let kube = Kube::new().await;
    let mut opened = upgraded(&kube, access(true), &websocket(&tty_exec(), OFFER, "")).await;
    let sizes: Vec<(u32, u32)> = (0..200).map(|index| (10 + index, 5 + index % 50)).collect();
    let up: Vec<u8> = sizes
        .iter()
        .flat_map(|(width, height)| {
            client_frame(
                4,
                format!(r#"{{"Width":{width},"Height":{height}}}"#).as_bytes(),
            )
        })
        .collect();
    relayed(&mut opened, &up).await;
    assert_eq!(opened.close().await, ServiceOutcome::Closed);
    let child = child_of(&kube).await;
    let manifest = stored(&kube, &child).await;
    assert!(!manifest.incomplete);
    let cast = kube.recorded.cast(&child);
    let header = cast_header(&cast);
    assert_eq!(
        (header["width"].as_u64(), header["height"].as_u64()),
        (Some(10), Some(5))
    );
    let expected: Vec<String> = sizes[1..]
        .iter()
        .map(|(width, height)| format!("{width}x{height}"))
        .collect();
    assert_eq!(cast_events(&cast, "r"), expected);
}
