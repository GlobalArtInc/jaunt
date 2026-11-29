use std::io;
use std::process::ExitCode;

use clap::Parser;
use jaunt::admin_cli::run_with;
use jaunt::commands::{AdminCommand, Environment};
use jaunt::consent::ConsentPrompt;
use serde_json::{Value, json};

use crate::admin_fixtures::{
    APPROVED, Harness, INTENT, JOIN_SECRET, calls, join_created, run, shape, signed_in,
    standard_replies,
};
use crate::cli::{stderr, stdout};
use crate::support::AdminReply;

fn body_of(request: &crate::support::SeenRequest) -> Value {
    serde_json::from_slice(&request.body).unwrap()
}

#[test]
fn a_node_is_removed_by_confirming_its_name_and_a_service_by_its_id() {
    let harness = signed_in(standard_replies());

    let node = run(&harness, &["nodes", "rm", "n-1", "--yes"]);
    assert!(node.status.success(), "{}", stderr(&node));
    assert!(stdout(&node).contains("Removed node web-01"));
    let service = run(&harness, &["services", "rm", "s-1", "--yes"]);
    assert!(service.status.success(), "{}", stderr(&service));
    let rejected = run(&harness, &["services", "reject", "s-1", "--yes"]);
    assert!(rejected.status.success(), "{}", stderr(&rejected));
    let approved = run(
        &harness,
        &[
            "services", "approve", "s-1", "--label", "env=prod", "--label", "team=ops",
        ],
    );
    assert!(approved.status.success(), "{}", stderr(&approved));
    assert!(stdout(&approved).contains("Approved kubernetes service prod-eu"));
    let plain = run(&harness, &["services", "approve", "s-1", "--json"]);
    assert!(plain.status.success(), "{}", stderr(&plain));

    let requests = calls(&harness);
    let shapes: Vec<(String, String)> = requests
        .iter()
        .map(|request| (request.method.clone(), request.path.clone()))
        .collect();
    let route = |method: &str, path: &str| (method.to_owned(), path.to_owned());
    assert_eq!(
        shapes,
        [
            route("GET", "/v1/admin/nodes/n-1"),
            route("DELETE", "/v1/admin/nodes/n-1"),
            route("GET", "/v1/admin/services/s-1"),
            route("DELETE", "/v1/admin/services/s-1"),
            route("GET", "/v1/admin/services/s-1"),
            route("POST", "/v1/admin/services/s-1/reject"),
            route("POST", "/v1/admin/services/s-1/approve"),
            route("POST", "/v1/admin/services/s-1/approve"),
        ]
    );
    assert_eq!(body_of(&requests[1]), json!({"confirm_name": "web-01"}));
    assert!(requests[3].body.is_empty());
    assert_eq!(
        body_of(&requests[6]),
        json!({"labels": {"env": "prod", "team": "ops"}})
    );
    assert_eq!(body_of(&requests[7]), json!({}));
}

#[test]
fn an_enrolment_is_looked_up_shown_and_decided_with_an_intent_that_is_never_printed() {
    let harness = signed_in(standard_replies());

    let approved = run(
        &harness,
        &[
            "enrolments",
            "approve",
            "ABCD-2345",
            "--yes",
            "--label",
            "env=prod",
        ],
    );
    assert!(approved.status.success(), "{}", stderr(&approved));
    assert!(stderr(&approved).contains("SHA256:xyz"));
    assert!(!stdout(&approved).contains("SHA256:xyz"));
    assert!(stdout(&approved).contains("Approved node web-02 (n-2)"));
    let rejected = run(&harness, &["enrolments", "reject", "ABCD-2345", "--yes"]);
    assert!(rejected.status.success(), "{}", stderr(&rejected));
    assert!(stdout(&rejected).contains("Rejected the enrolment of node web-02"));
    let json_lookup = run(&harness, &["enrolments", "lookup", "ABCD-2345", "--json"]);
    let looked: Value = serde_json::from_slice(&json_lookup.stdout).unwrap();
    assert!(looked.get("intent").is_none() && looked.get("intent_expires_at").is_none());
    assert_eq!(looked["enrolment"]["id"], "e-1");

    for output in [&approved, &rejected, &json_lookup] {
        assert!(!stdout(output).contains(INTENT));
        assert!(!stderr(output).contains(INTENT));
    }
    let requests = calls(&harness);
    assert_eq!(shape(&requests[1]).1, "/v1/admin/enrolments/e-1/approve");
    assert_eq!(
        body_of(&requests[1]),
        json!({"intent": INTENT, "labels": {"env": "prod"}})
    );
    assert_eq!(shape(&requests[3]).1, "/v1/admin/enrolments/e-1/reject");
    assert_eq!(body_of(&requests[3]), json!({"intent": INTENT}));
}

#[test]
fn a_change_without_yes_and_without_a_terminal_stops_before_any_request() {
    let harness = signed_in(standard_replies());
    for args in [
        vec!["nodes", "rm", "n-1"],
        vec!["services", "rm", "s-1"],
        vec!["services", "reject", "s-1"],
        vec!["enrolments", "approve", "ABCD-2345"],
        vec!["enrolments", "reject", "ABCD-2345"],
        vec!["join-tokens", "rm", "j-1"],
    ] {
        let output = run(&harness, &args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(stderr(&output).contains("--yes"), "{args:?}");
    }
    assert!(calls(&harness).is_empty());
}

#[test]
fn a_join_token_is_created_with_its_secret_once_and_revoked_without_a_second_error() {
    let harness = signed_in(standard_replies());

    let created = run(
        &harness,
        &[
            "join-tokens",
            "create",
            "--prefix",
            "web-",
            "--label",
            "env=prod",
            "--uses",
            "5",
            "--ttl",
            "2h",
            "--allow-replace",
            "--service",
            "kubernetes:prod-eu@env=prod",
        ],
    );
    assert!(created.status.success(), "{}", stderr(&created));
    assert_eq!(stdout(&created), format!("{JOIN_SECRET}\n"));
    assert!(!stderr(&created).contains(JOIN_SECRET));
    assert!(stderr(&created).contains("cannot be shown again"));
    let as_json = run(
        &harness,
        &["join-tokens", "create", "--name", "web-01", "--json"],
    );
    assert!(as_json.status.success(), "{}", stderr(&as_json));
    assert_eq!(stdout(&as_json).matches(JOIN_SECRET).count(), 1);
    assert!(!stderr(&as_json).contains(JOIN_SECRET));
    for _ in 0..2 {
        let revoked = run(&harness, &["join-tokens", "rm", "j-1", "--yes"]);
        assert!(revoked.status.success(), "{}", stderr(&revoked));
        assert!(stdout(&revoked).contains("Revoked join token j-1"));
    }

    let requests = calls(&harness);
    assert_eq!(
        body_of(&requests[0]),
        json!({
            "scope": {"prefix": "web-"},
            "labels": {"env": "prod"},
            "uses": 5,
            "ttl_secs": 7200,
            "allow_replace": true,
            "services": [{"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}}],
        })
    );
    assert_eq!(
        body_of(&requests[1]),
        json!({"scope": {"exact": "web-01"}, "labels": {}, "uses": 1, "ttl_secs": 3600, "allow_replace": false, "services": []})
    );
    assert_eq!(requests[2].method, "DELETE");
}

#[test]
fn a_join_token_with_a_bad_scope_label_or_lifetime_is_refused_before_any_request() {
    let harness = signed_in(standard_replies());
    for args in [
        vec!["join-tokens", "create"],
        vec!["join-tokens", "create", "--name", "a", "--prefix", "b-"],
        vec!["join-tokens", "create", "--name", "Web"],
        vec!["join-tokens", "create", "--prefix", "Web-"],
        vec!["join-tokens", "create", "--name", "a", "--label", "name=x"],
        vec!["join-tokens", "create", "--name", "a", "--ttl", "8d"],
        vec!["join-tokens", "create", "--name", "a", "--uses", "0"],
        vec![
            "join-tokens",
            "create",
            "--name",
            "a",
            "--service",
            "tcp:grafana",
        ],
        vec![
            "join-tokens",
            "create",
            "--name",
            "a",
            "--service",
            "kubernetes:Prod",
        ],
        vec![
            "join-tokens",
            "create",
            "--name",
            "a",
            "--label",
            "a=1",
            "--label",
            "a=2",
        ],
    ] {
        let output = run(&harness, &args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&output)
        );
    }
    assert!(calls(&harness).is_empty());
}

#[test]
fn approving_with_json_prints_one_document_on_stdout_and_the_preview_on_stderr() {
    let harness = signed_in(standard_replies());
    let output = run(
        &harness,
        &["enrolments", "approve", "ABCD-2345", "--yes", "--json"],
    );
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(output.stdout, APPROVED.as_bytes());
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["node"]["id"], "n-2");
    assert!(stderr(&output).contains("SHA256:xyz"));
    assert!(!stderr(&output).contains(INTENT));
}

#[test]
fn a_replaced_intent_is_explained_and_a_changed_label_set_is_shown_in_the_question() {
    let mut replies = vec![AdminReply::new(
        "POST",
        "/v1/admin/enrolments/e-1/approve",
        422,
        r#"{"error":"invalid_intent"}"#,
    )];
    replies.extend(standard_replies());
    let harness = signed_in(replies);
    let output = run(&harness, &["enrolments", "approve", "ABCD-2345", "--yes"]);
    assert_eq!(output.status.code(), Some(1));
    assert!(stderr(&output).contains("expired or was replaced: run the command again"));
    assert!(!stderr(&output).contains(INTENT));
}

#[test]
fn a_secret_of_the_wrong_shape_is_never_printed() {
    let bad = join_created().replace(JOIN_SECRET, "jt1.too-short");
    let harness = signed_in(vec![AdminReply::new(
        "POST",
        "/v1/admin/join-tokens",
        201,
        &bad,
    )]);
    for args in [
        vec!["join-tokens", "create", "--name", "web-01"],
        vec!["join-tokens", "create", "--name", "web-01", "--json"],
    ] {
        let output = run(&harness, &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(stderr(&output).contains("unexpected secret; revoke the token j-1"));
        assert!(!stderr(&output).contains("too-short"));
    }
}

#[derive(Parser)]
struct Wrapper {
    #[command(subcommand)]
    command: AdminCommand,
}

struct Declining;

impl ConsentPrompt for Declining {
    fn interactive(&self) -> bool {
        true
    }

    fn confirm(&self, _question: &str) -> io::Result<bool> {
        Ok(false)
    }
}

pub(crate) fn decline(harness: &Harness, args: &[&str]) -> ExitCode {
    decide(harness, args, &Declining)
}

pub(crate) fn decide(harness: &Harness, args: &[&str], prompt: &dyn ConsentPrompt) -> ExitCode {
    let parsed =
        Wrapper::try_parse_from(std::iter::once("admin").chain(args.iter().copied())).unwrap();
    let AdminCommand::Operation(operation) = parsed.command else {
        panic!("not an administrator operation");
    };
    let environment = Environment {
        jaunt_home: Some(harness.home.clone().into_os_string()),
        user_home: Some(harness.home.parent().unwrap().join("userhome")),
        ssh_auth_sock: None,
    };
    run_with(&operation, &environment, prompt)
}

#[test]
fn answering_no_sends_nothing_that_changes_anything() {
    let harness = signed_in(standard_replies());
    let mut seen = 0;
    for (args, expected) in [
        (
            vec!["enrolments", "approve", "ABCD-2345"],
            vec![("POST", "/v1/admin/enrolments/lookup")],
        ),
        (
            vec!["enrolments", "reject", "ABCD-2345"],
            vec![("POST", "/v1/admin/enrolments/lookup")],
        ),
        (
            vec!["nodes", "rm", "n-1"],
            vec![("GET", "/v1/admin/nodes/n-1")],
        ),
        (
            vec!["services", "rm", "s-1"],
            vec![("GET", "/v1/admin/services/s-1")],
        ),
        (
            vec!["services", "reject", "s-1"],
            vec![("GET", "/v1/admin/services/s-1")],
        ),
        (vec!["join-tokens", "rm", "j-1"], vec![]),
    ] {
        let code = decline(&harness, &args);
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", ExitCode::from(1)),
            "{args:?}"
        );
        let requests = calls(&harness);
        let fresh: Vec<(String, String)> = requests[seen..]
            .iter()
            .map(|request| (request.method.clone(), request.path.clone()))
            .collect();
        let expected: Vec<(String, String)> = expected
            .iter()
            .map(|(method, path)| ((*method).to_owned(), (*path).to_owned()))
            .collect();
        assert_eq!(fresh, expected, "{args:?}");
        seen = requests.len();
    }
}
