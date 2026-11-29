use std::cell::RefCell;
use std::io;
use std::process::ExitCode;

use jaunt::consent::ConsentPrompt;

use serde_json::{Value, json};

use crate::admin_changes::{decide, decline};
use crate::admin_fixtures::{
    Harness, calls, revoked, run, session_detail, shape, signed_in, standard_replies,
};
use crate::cli::{stderr, stdout};
use crate::support::{AdminReply, SeenRequest};

fn body_of(request: &SeenRequest) -> Value {
    serde_json::from_slice(&request.body).unwrap()
}

fn routes(harness: &Harness) -> Vec<(String, String)> {
    calls(harness)
        .iter()
        .map(|request| (request.method.clone(), request.path.clone()))
        .collect()
}

fn route(method: &str, path: &str) -> (String, String) {
    (method.to_owned(), path.to_owned())
}

#[test]
fn a_subject_is_revoked_with_its_kind_and_reason_and_the_revocation_id_is_printed() {
    let harness = signed_in(standard_replies());
    for (args, expected) in [
        (
            vec![
                "revoke",
                "--user",
                "u-1",
                "--reason",
                "left the company",
                "--yes",
            ],
            json!({"kind": "user", "subject": "u-1", "reason": "left the company"}),
        ),
        (
            vec![
                "revoke",
                "--serial",
                "9223372036854775807",
                "--reason",
                "lost",
                "--yes",
            ],
            json!({"kind": "serial", "subject": "9223372036854775807", "reason": "lost"}),
        ),
        (
            vec![
                "revoke",
                "--node",
                "n-1",
                "--reason",
                "compromised",
                "--yes",
            ],
            json!({"kind": "node", "subject": "n-1", "reason": "compromised"}),
        ),
    ] {
        let output = run(&harness, &args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        assert!(
            stdout(&output).contains("revocation r-1"),
            "{}",
            stdout(&output)
        );
        assert!(stdout(&output).contains("2 open connections were cut"));
        let requests = calls(&harness);
        let last = requests.last().unwrap();
        assert_eq!(shape(last).0, "POST");
        assert_eq!(shape(last).1, "/v1/admin/revocations");
        assert_eq!(body_of(last), expected);
        assert_eq!(last.header("content-type"), Some("application/json"));
    }
    let json_output = run(
        &harness,
        &[
            "revoke", "--user", "u-1", "--reason", "x", "--yes", "--json",
        ],
    );
    assert_eq!(json_output.stdout, revoked(true, 2).as_bytes());
}

#[test]
fn revoking_twice_says_it_was_already_revoked_and_a_revocation_is_removed_by_id() {
    let harness = signed_in(vec![
        AdminReply::new("POST", "/v1/admin/revocations", 200, &revoked(false, 0)),
        AdminReply::new("DELETE", "/v1/admin/revocations/r-1", 204, ""),
    ]);
    let again = run(
        &harness,
        &["revoke", "--user", "u-1", "--reason", "x", "--yes"],
    );
    assert!(again.status.success(), "{}", stderr(&again));
    assert!(stdout(&again).contains("was already revoked (revocation r-1)"));
    let removed = run(&harness, &["unrevoke", "r-1", "--yes"]);
    assert!(removed.status.success(), "{}", stderr(&removed));
    assert!(stdout(&removed).contains("Removed revocation r-1."));
    let requests = calls(&harness);
    assert_eq!(shape(&requests[1]).0, "DELETE");
    assert_eq!(shape(&requests[1]).1, "/v1/admin/revocations/r-1");
    assert!(requests[1].body.is_empty());
}

#[test]
fn a_session_is_ended_with_or_without_a_reason_and_without_reading_it_first() {
    let harness = signed_in(standard_replies());
    let plain = run(&harness, &["sessions", "terminate", "s-1", "--yes"]);
    assert!(plain.status.success(), "{}", stderr(&plain));
    assert!(stdout(&plain).contains("Ended session s-1; the order reached its node."));
    let reasoned = run(
        &harness,
        &[
            "sessions",
            "terminate",
            "s-1",
            "--yes",
            "--reason",
            "left running",
        ],
    );
    assert!(reasoned.status.success(), "{}", stderr(&reasoned));
    assert_eq!(
        routes(&harness),
        [
            route("POST", "/v1/admin/sessions/s-1/terminate"),
            route("POST", "/v1/admin/sessions/s-1/terminate"),
        ]
    );
    let requests = calls(&harness);
    assert!(requests[0].body.is_empty());
    assert_eq!(body_of(&requests[1]), json!({"reason": "left running"}));
}

#[test]
fn the_answers_of_the_terminate_route_are_explained_and_an_undelivered_order_is_not_success() {
    for (status, body, shown) in [
        (202, r#"{"delivered":false}"#, "did not reach its node"),
        (
            409,
            r#"{"error":"already_ended"}"#,
            "HTTP 409 already_ended (the session had ended for another reason)",
        ),
        (
            409,
            r#"{"error":"child_session"}"#,
            "HTTP 409 child_session (this is a child session",
        ),
        (
            404,
            r#"{"error":"not_found"}"#,
            "HTTP 404 not_found (no such session)",
        ),
        (
            503,
            r#"{"error":"unavailable"}"#,
            "HTTP 503 unavailable (the server runs no session killer; nothing was changed)",
        ),
        (403, r#"{"error":"forbidden"}"#, "HTTP 403 forbidden"),
        (
            422,
            r#"{"error":"invalid_reason"}"#,
            "HTTP 422 invalid_reason (the server refuses a reason that looks like a secret",
        ),
    ] {
        let mut replies = vec![AdminReply::new(
            "POST",
            "/v1/admin/sessions/s-1/terminate",
            status,
            body,
        )];
        replies.extend(standard_replies());
        let harness = signed_in(replies);
        let output = run(&harness, &["sessions", "terminate", "s-1", "--yes"]);
        assert_eq!(output.status.code(), Some(1), "{status}");
        assert!(
            stderr(&output).contains(shown),
            "{status}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn forgetting_a_rejection_says_whether_a_revision_was_requested() {
    let harness = signed_in(standard_replies());
    let asked = run(
        &harness,
        &["services", "rejections", "forget", "x-1", "--yes"],
    );
    assert!(asked.status.success(), "{}", stderr(&asked));
    assert!(stdout(&asked).contains("pending revision of service s-1 was created"));
    assert!(stdout(&asked).contains("`jaunt admin services show s-1`"));
    let requests = calls(&harness);
    assert_eq!(shape(&requests[0]).0, "DELETE");
    assert_eq!(shape(&requests[0]).1, "/v1/admin/service-rejections/x-1");

    let quiet = signed_in(vec![AdminReply::new(
        "DELETE",
        "/v1/admin/service-rejections/x-1",
        200,
        r#"{ "requested" : null }"#,
    )]);
    let none = run(
        &quiet,
        &["services", "rejections", "forget", "x-1", "--yes"],
    );
    assert!(none.status.success(), "{}", stderr(&none));
    assert!(stdout(&none).contains("No pending revision was created"));
    let raw = run(
        &quiet,
        &["services", "rejections", "forget", "x-1", "--yes", "--json"],
    );
    assert_eq!(raw.stdout, br#"{ "requested" : null }"#);

    let hostile = signed_in(vec![AdminReply::new(
        "DELETE",
        "/v1/admin/service-rejections/x-1",
        200,
        r#"{"requested":"a/b\u001b"}"#,
    )]);
    let bad = run(
        &hostile,
        &["services", "rejections", "forget", "x-1", "--yes"],
    );
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
}

#[test]
fn a_refusal_of_a_change_prints_the_status_and_the_code() {
    let harness = signed_in(vec![
        AdminReply::new(
            "POST",
            "/v1/admin/revocations",
            404,
            r#"{"error":"unknown_subject"}"#,
        ),
        AdminReply::new(
            "DELETE",
            "/v1/admin/revocations/r-1",
            404,
            r#"{"error":"not_found"}"#,
        ),
        AdminReply::new(
            "DELETE",
            "/v1/admin/service-rejections/x-1",
            409,
            r#"{"error":"too_many_services"}"#,
        ),
        AdminReply::new(
            "DELETE",
            "/v1/admin/service-rejections/x-2",
            409,
            r#"{"error":"node_not_active"}"#,
        ),
    ]);
    for (args, shown) in [
        (
            vec!["revoke", "--user", "u-9", "--reason", "x", "--yes"],
            "HTTP 404 unknown_subject",
        ),
        (vec!["unrevoke", "r-1", "--yes"], "HTTP 404 not_found"),
        (
            vec!["services", "rejections", "forget", "x-1", "--yes"],
            "HTTP 409 too_many_services (the node already has 64 waiting revisions",
        ),
        (
            vec!["services", "rejections", "forget", "x-2", "--yes"],
            "HTTP 409 node_not_active (the node is no longer active",
        ),
    ] {
        let output = run(&harness, &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&output).contains(shown),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn a_change_without_yes_and_without_a_terminal_stops_before_any_request() {
    let harness = signed_in(standard_replies());
    for args in [
        vec!["revoke", "--user", "u-1", "--reason", "x"],
        vec!["unrevoke", "r-1"],
        vec!["sessions", "terminate", "s-1"],
        vec!["services", "rejections", "forget", "x-1"],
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
fn answering_no_sends_nothing_that_changes_anything() {
    let harness = signed_in(standard_replies());
    let mut seen = 0;
    for (args, expected) in [
        (vec!["revoke", "--node", "n-1", "--reason", "x"], vec![]),
        (vec!["unrevoke", "r-1"], vec![]),
        (
            vec!["sessions", "terminate", "s-1"],
            vec![route("GET", "/v1/admin/sessions/s-1")],
        ),
        (vec!["services", "rejections", "forget", "x-1"], vec![]),
    ] {
        let code = decline(&harness, &args);
        assert_eq!(
            format!("{code:?}"),
            format!("{:?}", ExitCode::from(1)),
            "{args:?}"
        );
        let all = routes(&harness);
        assert_eq!(all[seen..], expected, "{args:?}");
        seen = all.len();
    }
}

#[test]
fn a_malformed_revocation_argument_stops_before_any_request() {
    let harness = signed_in(standard_replies());
    let long = "x".repeat(257);
    for args in [
        vec!["revoke", "--reason", "x", "--yes"],
        vec![
            "revoke", "--user", "u-1", "--node", "n-1", "--reason", "x", "--yes",
        ],
        vec!["revoke", "--user", "u-1", "--yes"],
        vec!["revoke", "--user", "a b", "--reason", "x", "--yes"],
        vec![
            "revoke",
            "--user",
            "ann@example.com",
            "--reason",
            "x",
            "--yes",
        ],
        vec!["revoke", "--node", "a/b", "--reason", "x", "--yes"],
        vec!["revoke", "--serial", "0", "--reason", "x", "--yes"],
        vec!["revoke", "--serial", "007", "--reason", "x", "--yes"],
        vec!["revoke", "--serial", "-3", "--reason", "x", "--yes"],
        vec!["revoke", "--serial", "abc", "--reason", "x", "--yes"],
        vec![
            "revoke",
            "--serial",
            "9223372036854775808",
            "--reason",
            "x",
            "--yes",
        ],
        vec!["revoke", "--user", "u-1", "--reason", "  ", "--yes"],
        vec!["revoke", "--user", "u-1", "--reason", "a\nb", "--yes"],
        vec!["revoke", "--user", "u-1", "--reason", &long, "--yes"],
        vec!["unrevoke", "a/b", "--yes"],
        vec!["unrevoke", "", "--yes"],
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

struct Scripted {
    answer: bool,
    questions: RefCell<Vec<String>>,
}

impl Scripted {
    fn answering(answer: bool) -> Scripted {
        Scripted {
            answer,
            questions: RefCell::new(Vec::new()),
        }
    }
}

impl ConsentPrompt for Scripted {
    fn interactive(&self) -> bool {
        true
    }

    fn confirm(&self, question: &str) -> io::Result<bool> {
        self.questions.borrow_mut().push(question.to_owned());
        Ok(self.answer)
    }
}

fn denied_read_replies() -> Vec<AdminReply> {
    vec![
        AdminReply::new(
            "GET",
            "/v1/admin/sessions/s-1",
            403,
            r#"{"error":"forbidden"}"#,
        ),
        AdminReply::new("POST", "/v1/admin/sessions/s-1/terminate", 204, ""),
    ]
}

#[test]
fn a_role_that_may_terminate_but_not_read_sessions_can_still_end_one() {
    let harness = signed_in(denied_read_replies());
    let output = run(&harness, &["sessions", "terminate", "s-1", "--yes"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        routes(&harness),
        [route("POST", "/v1/admin/sessions/s-1/terminate")]
    );

    let yes = Scripted::answering(true);
    let code = decide(&harness, &["sessions", "terminate", "s-1"], &yes);
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::SUCCESS));
    let questions = yes.questions.borrow();
    assert_eq!(questions.len(), 1);
    assert!(
        questions[0].contains("details could not be shown"),
        "{questions:?}"
    );
    assert!(!questions[0].contains("ann@example.com"));
    assert_eq!(
        routes(&harness)[1..],
        [
            route("GET", "/v1/admin/sessions/s-1"),
            route("POST", "/v1/admin/sessions/s-1/terminate"),
        ]
    );

    let before = routes(&harness).len();
    let no = Scripted::answering(false);
    let code = decide(&harness, &["sessions", "terminate", "s-1"], &no);
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(1)));
    assert_eq!(
        routes(&harness)[before..],
        [route("GET", "/v1/admin/sessions/s-1")]
    );
}

#[test]
fn an_unknown_session_stops_the_question_and_the_question_never_carries_terminal_controls() {
    let missing = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/sessions/s-1",
            404,
            r#"{"error":"not_found"}"#,
        ),
        AdminReply::new("POST", "/v1/admin/sessions/s-1/terminate", 204, ""),
    ]);
    let prompt = Scripted::answering(true);
    let code = decide(&missing, &["sessions", "terminate", "s-1"], &prompt);
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(1)));
    assert!(prompt.questions.borrow().is_empty());
    assert_eq!(routes(&missing), [route("GET", "/v1/admin/sessions/s-1")]);

    let hostile = r"x\u001b[2J\u202e\u009by";
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/sessions/s-1",
            200,
            &session_detail()
                .replace("ann@example.com", hostile)
                .replace("web-01", hostile),
        ),
        AdminReply::new("POST", "/v1/admin/sessions/s-1/terminate", 204, ""),
    ]);
    let prompt = Scripted::answering(true);
    decide(&harness, &["sessions", "terminate", "s-1"], &prompt);
    let questions = prompt.questions.borrow();
    assert_eq!(questions.len(), 1);
    for forbidden in ['\u{1b}', '\u{202e}', '\u{9b}'] {
        assert!(!questions[0].contains(forbidden), "{:?}", questions[0]);
    }
    assert!(questions[0].contains("x?[2J??y"), "{:?}", questions[0]);
}
