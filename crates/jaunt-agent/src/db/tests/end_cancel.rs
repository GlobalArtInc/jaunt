use std::collections::BTreeMap;
use std::time::Duration;

use jaunt_pgwire::BackendMessage;
use jaunt_proto::ServiceOutcome;
use tokio::io::AsyncWriteExt;

use super::fake_pg::{FakePg, Mark, Mode, message};
use super::harness::{DbHarness, DbOptions, PgClient, default_startup, query, startup};
use crate::db::{DB_LIMITS, DbLimits};
use crate::runtime::tests::support::{Opened, later};
use crate::testkit::{LogCapture, eventually};

fn fields_of(
    log: &LogCapture,
    keep: impl Fn(&serde_json::Value) -> bool,
) -> Vec<BTreeMap<String, String>> {
    log.text()
        .lines()
        .filter_map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).ok()?;
            let fields = value.get("fields")?.as_object()?;
            if !keep(value.get("fields")?) {
                return None;
            }
            let mut out: BTreeMap<String, String> = fields
                .iter()
                .filter(|(name, _)| name.as_str() != "message")
                .map(|(name, field)| {
                    let text = field
                        .as_str()
                        .map_or_else(|| field.to_string(), str::to_owned);
                    (name.clone(), text)
                })
                .collect();
            out.insert("level".to_owned(), value.get("level")?.as_str()?.to_owned());
            Some(out)
        })
        .collect()
}

fn cancel_lines(log: &LogCapture) -> Vec<BTreeMap<String, String>> {
    fields_of(log, |fields| {
        fields
            .get("event")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|event| event.starts_with("agent.db.cancel_on_end"))
    })
}

fn endings(log: &LogCapture) -> Vec<String> {
    fields_of(log, |fields| {
        fields.get("message").and_then(serde_json::Value::as_str)
            == Some("the database session ended")
    })
    .into_iter()
    .filter_map(|fields| fields.get("ending").cloned())
    .collect()
}

fn line(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

fn failed(session: &str, reason: &str) -> BTreeMap<String, String> {
    line(&[
        ("level", "DEBUG"),
        ("event", "agent.db.cancel_on_end"),
        ("session_id", session),
        ("outcome", "failed"),
        ("reason", reason),
    ])
}

fn warned(session: &str, reason: &str, error: &str, suppressed: &str) -> BTreeMap<String, String> {
    line(&[
        ("level", "WARN"),
        ("event", "agent.db.cancel_on_end_failed"),
        ("session_id", session),
        ("reason", reason),
        ("error", error),
        ("suppressed", suppressed),
    ])
}

async fn running(harness: &DbHarness, session: &str) -> (Opened, PgClient) {
    let (opened, mut client, _) = harness.login(session).await;
    client.send(&query("SLEEP")).await;
    harness
        .pg
        .wait("the query to reach the database", |seen| {
            !seen.messages.is_empty()
        })
        .await;
    (opened, client)
}

#[derive(Clone, Copy)]
enum End {
    Cancelled,
    MaxDuration,
}

#[tokio::test]
async fn an_end_by_the_agent_cancels_the_running_statement_on_a_second_connection() {
    for (end, outcome) in [
        (End::Cancelled, ServiceOutcome::Closed),
        (End::MaxDuration, ServiceOutcome::MaxDuration),
    ] {
        let log = LogCapture::default();
        let _guard = log.install();
        let harness = DbHarness::with(DbOptions {
            key_bytes: 32,
            ..DbOptions::default()
        })
        .await;
        harness.control.set_max_duration(60);
        let (opened, _client) = running(&harness, "s-busy").await;
        match end {
            End::Cancelled => opened.cancel.cancel(),
            End::MaxDuration => {
                let deadline = later(&harness.clock, Duration::from_secs(60));
                harness.clock.wait_for_sleeper(deadline).await;
                harness.clock.advance(Duration::from_secs(60));
            }
        }
        let seen = harness
            .pg
            .wait("the cancel and the close", |seen| {
                !seen.cancels.is_empty() && seen.closed == 1
            })
            .await;
        assert_eq!(
            seen.cancels,
            [(FakePg::process_id(1), harness.pg.secret_key(1))]
        );
        assert_eq!(seen.connections, 2);
        assert_eq!(seen.messages.last().map(|(tag, _)| *tag), Some(b'X'));
        opened.finished().await;
        assert_eq!(harness.ended("s-busy").await.outcome, outcome);
        assert_eq!(harness.named("s-busy", "db.session.end").len(), 1);
        eventually("the cancel to be logged", || !cancel_lines(&log).is_empty()).await;
        assert_eq!(
            cancel_lines(&log),
            [line(&[
                ("level", "DEBUG"),
                ("event", "agent.db.cancel_on_end"),
                ("session_id", "s-busy"),
                ("outcome", "sent"),
            ])]
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum Trigger {
    CloseNotify,
    Terminate,
    Vanish,
    FunctionCall,
    ServerCloseNotify,
    ServerVanish,
}

#[tokio::test]
async fn an_end_that_the_agent_did_not_decide_opens_no_cancel_connection() {
    for (trigger, ending) in [
        (Trigger::CloseNotify, "client_closed"),
        (Trigger::Terminate, "client_terminated"),
        (Trigger::Vanish, "client_io"),
        (Trigger::FunctionCall, "client_function_call"),
        (Trigger::ServerCloseNotify, "server_closed"),
        (Trigger::ServerVanish, "server_io"),
    ] {
        let log = LogCapture::default();
        let _guard = log.install();
        let harness = DbHarness::new().await;
        let (opened, mut client, _) = harness.login("s-own").await;
        let statement = match trigger {
            Trigger::ServerCloseNotify => "BYE",
            Trigger::ServerVanish => "DROP",
            _ => "SLEEP",
        };
        client.send(&query(statement)).await;
        harness
            .pg
            .wait("the query to reach the database", |seen| {
                !seen.messages.is_empty()
            })
            .await;
        match trigger {
            Trigger::CloseNotify => client.stream.shutdown().await.unwrap(),
            Trigger::Terminate => client.send(&message(b'X', &[])).await,
            Trigger::Vanish => drop(client),
            Trigger::FunctionCall => client.send(&message(b'F', &[0; 10])).await,
            Trigger::ServerCloseNotify | Trigger::ServerVanish => {}
        }
        opened.finished().await;
        harness.ended("s-own").await;
        assert_eq!(endings(&log), [ending], "{trigger:?}");
        assert_eq!(harness.handler.end_cancels().requested(), 0, "{trigger:?}");
        assert!(cancel_lines(&log).is_empty(), "{trigger:?}");
        let seen = harness.pg.seen();
        assert_eq!(seen.connections, 1, "{trigger:?}");
        assert!(seen.cancels.is_empty(), "{trigger:?}");
    }
}

#[tokio::test]
async fn a_session_that_ends_before_the_database_names_its_backend_sends_no_cancel() {
    for (session, mode) in [("s-starting", Mode::Silent), ("s-keyless", Mode::NoKey)] {
        let log = LogCapture::default();
        let _guard = log.install();
        let harness = DbHarness::new().await;
        harness.pg.set_mode(mode);
        let (opened, mut client) = harness.connect(session).await;
        client.send(&startup(&default_startup())).await;
        if mode == Mode::Silent {
            harness
                .pg
                .wait("the agent to connect", |seen| seen.connections == 1)
                .await;
        } else {
            let greeting = client.until_ready().await;
            assert!(
                !greeting
                    .iter()
                    .any(|message| matches!(message, BackendMessage::BackendKeyData(_)))
            );
        }
        opened.cancel.cancel();
        opened.finished().await;
        assert_eq!(harness.ended(session).await.outcome, ServiceOutcome::Closed);
        assert_eq!(
            cancel_lines(&log),
            [line(&[
                ("level", "DEBUG"),
                ("event", "agent.db.cancel_on_end"),
                ("session_id", session),
                ("outcome", "skipped"),
            ])],
            "{session}"
        );
        let seen = harness.pg.seen();
        assert_eq!(seen.connections, 1, "{session}");
        assert!(seen.cancels.is_empty(), "{session}");
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Stall,
    Down,
    NoTls,
    BadTls,
    Hangup,
}

#[tokio::test]
async fn a_failed_cancel_never_holds_up_the_end_and_is_logged_without_the_key() {
    for (fault, reason, error) in [
        (
            Fault::Stall,
            "timeout",
            "the database did not accept the connection in time",
        ),
        (
            Fault::Down,
            "connect",
            "connecting to the database failed: connection refused",
        ),
        (Fault::NoTls, "tls_refused", "the database refused TLS"),
        (
            Fault::BadTls,
            "tls_handshake",
            "the TLS handshake with the database failed: the TLS protocol failed",
        ),
        (
            Fault::Hangup,
            "io",
            "the connection to the database failed: unexpected end of file",
        ),
    ] {
        let log = LogCapture::default();
        let _guard = log.install();
        let harness = DbHarness::with(DbOptions {
            key_bytes: 32,
            ..DbOptions::default()
        })
        .await;
        let (opened, _client, _) = harness.login("s-cut").await;
        match fault {
            Fault::Stall => harness.pg.set_mode(Mode::Silent),
            Fault::Down => harness.pg.stop_listening().await,
            Fault::NoTls => harness.pg.set_mode(Mode::NoTls),
            Fault::BadTls => harness.pg.set_mode(Mode::BadTls),
            Fault::Hangup => harness.pg.set_mode(Mode::Hangup),
        }
        opened.cancel.cancel();
        opened.finished().await;
        assert_eq!(harness.ended("s-cut").await.outcome, ServiceOutcome::Closed);
        if fault == Fault::Stall {
            let seen = harness
                .pg
                .wait("the cancel connection", |seen| seen.connections == 2)
                .await;
            assert_eq!(seen.timeline, [Mark::Terminate, Mark::Closed]);
            assert_eq!(harness.named("s-cut", "db.session.end").len(), 1);
            assert!(cancel_lines(&log).is_empty());
            let deadline = later(&harness.clock, DB_LIMITS.end_cancel_timeout);
            harness.clock.wait_for_sleeper(deadline).await;
            harness.clock.advance(DB_LIMITS.end_cancel_timeout);
        }
        eventually("the failure to be logged", || cancel_lines(&log).len() == 2).await;
        assert_eq!(
            cancel_lines(&log),
            [failed("s-cut", reason), warned("s-cut", reason, error, "0")],
            "{fault:?}"
        );
        assert!(harness.pg.seen().cancels.is_empty(), "{fault:?}");
    }
}

#[tokio::test]
async fn a_client_that_reads_nothing_does_not_hold_back_the_cancel() {
    let harness = DbHarness::new().await;
    let (opened, mut client, _) = harness.login("s-stuck").await;
    client.send(&query("FLOOD")).await;
    harness
        .pg
        .wait("the query to reach the database", |seen| {
            !seen.messages.is_empty()
        })
        .await;
    opened.cancel.cancel();
    let seen = harness
        .pg
        .wait("the cancel", |seen| !seen.cancels.is_empty())
        .await;
    assert_eq!(
        seen.cancels,
        [(FakePg::process_id(1), harness.pg.secret_key(1))]
    );
    drop(client);
}

#[tokio::test]
async fn a_failing_database_gets_one_warning_a_minute_with_the_count_left_out() {
    let log = LogCapture::default();
    let _guard = log.install();
    let harness = DbHarness::new().await;
    let mut sessions = Vec::new();
    for index in 0..3 {
        sessions.push(harness.login(&format!("s-fail-{index}")).await);
    }
    harness.pg.set_mode(Mode::NoTls);
    let debug_lines = |log: &LogCapture| {
        cancel_lines(log)
            .into_iter()
            .filter(|line| line.get("level").map(String::as_str) == Some("DEBUG"))
            .count()
    };
    for (index, (opened, _, _)) in sessions.iter().enumerate() {
        if index == 2 {
            harness.clock.advance(Duration::from_secs(60));
        }
        opened.cancel.cancel();
        eventually("the failure to be logged", || {
            debug_lines(&log) == index + 1
        })
        .await;
    }
    let warnings: Vec<_> = cancel_lines(&log)
        .into_iter()
        .filter(|line| line.get("level").map(String::as_str) == Some("WARN"))
        .collect();
    let error = "the database refused TLS";
    assert_eq!(
        warnings,
        [
            warned("s-fail-0", "tls_refused", error, "0"),
            warned("s-fail-2", "tls_refused", error, "1"),
        ]
    );
}

#[tokio::test]
async fn at_most_the_configured_number_of_end_cancels_run_at_once() {
    let timeout = Duration::from_secs(7);
    let harness = DbHarness::with(DbOptions {
        limits: DbLimits {
            end_cancels_at_once: 2,
            end_cancel_timeout: timeout,
            ..DB_LIMITS
        },
        ..DbOptions::default()
    })
    .await;
    let mut sessions = Vec::new();
    for index in 0..4 {
        sessions.push(harness.login(&format!("s-mass-{index}")).await);
    }
    harness.pg.set_mode(Mode::Silent);
    for (opened, _, _) in &sessions {
        opened.cancel.cancel();
    }
    for index in 0..4 {
        harness.ended(&format!("s-mass-{index}")).await;
    }
    let waiting = |deadline| {
        let clock = harness.clock.clone();
        move || {
            clock
                .sleepers()
                .iter()
                .filter(|sleeper| **sleeper == deadline)
                .count()
        }
    };
    let first = later(&harness.clock, timeout);
    let in_first = waiting(first);
    eventually("two cancels to wait for the database", || in_first() == 2).await;
    let seen = harness
        .pg
        .wait("the first cancels to connect", |seen| seen.connections >= 6)
        .await;
    assert_eq!(seen.connections, 6);
    harness.clock.advance(timeout);
    let in_second = waiting(later(&harness.clock, timeout));
    eventually("the two queued cancels to start", || in_second() == 2).await;
    harness
        .pg
        .wait("the queued cancels to connect", |seen| {
            seen.connections == 8
        })
        .await;
    assert_eq!(in_first(), 0);
}

#[tokio::test]
async fn a_database_that_hangs_does_not_hold_back_cancels_to_another() {
    let harness = DbHarness::with(DbOptions {
        limits: DbLimits {
            end_cancels_at_once: 1,
            ..DB_LIMITS
        },
        ..DbOptions::default()
    })
    .await;
    let (first, _first_client, _) = harness.login("s-dead-1").await;
    let (second, _second_client, _) = harness.login("s-dead-2").await;
    let healthy = harness.another_database().await;
    harness.serve_as(&harness.declared_at(&healthy.address));
    let (live, _live_client, _) = harness.login("s-live").await;
    harness.pg.set_mode(Mode::Silent);
    first.cancel.cancel();
    second.cancel.cancel();
    harness.ended("s-dead-1").await;
    harness.ended("s-dead-2").await;
    harness
        .pg
        .wait("one cancel to hang", |seen| seen.connections == 3)
        .await;
    live.cancel.cancel();
    let seen = healthy
        .wait("the cancel to the healthy database", |seen| {
            !seen.cancels.is_empty()
        })
        .await;
    assert_eq!(
        seen.cancels,
        [(FakePg::process_id(1), healthy.secret_key(1))]
    );
    let stalled = harness.pg.seen();
    assert_eq!(stalled.connections, 3);
    assert!(stalled.cancels.is_empty());
}
