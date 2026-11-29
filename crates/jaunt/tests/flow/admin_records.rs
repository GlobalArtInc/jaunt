use serde_json::Value;

use crate::admin_fixtures::{
    AUDIT_EVENT, CA, PREVIEW, REJECTIONS, SIGNED_HEADERS, audit_page, calls, revocations, run,
    session_detail, sessions, shape, signed_in, standard_replies,
};
use crate::cli::{stderr, stdout};
use crate::support::{AdminReply, SeenRequest};
use jaunt::admin_signature::content_digest;

fn assert_signed(request: &SeenRequest) {
    for name in SIGNED_HEADERS {
        assert!(request.header(name).is_some(), "{name} missing");
    }
    assert_eq!(
        request.header("content-digest"),
        Some(content_digest(&request.body).as_str())
    );
    assert!(request.header("authorization").is_none());
}

struct Case {
    args: &'static [&'static str],
    method: &'static str,
    path: &'static str,
    query: &'static str,
    shows: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        args: &["revocations", "ls", "--limit", "5"],
        method: "GET",
        path: "/v1/admin/revocations",
        query: "limit=5",
        shows: &["ID", "left the company", "signed:u-9"],
    },
    Case {
        args: &[
            "sessions",
            "ls",
            "--kind",
            "ssh",
            "--service",
            "svc-1",
            "--user",
            "ann@example.com",
            "--node",
            "web-01",
            "--state",
            "active",
        ],
        method: "GET",
        path: "/v1/admin/sessions",
        query: "state=active&user=ann%40example.com&node=web-01&kind=ssh&service_id=svc-1&limit=200",
        shows: &["ann@example.com", "web-01", "root"],
    },
    Case {
        args: &["sessions", "show", "s-1"],
        method: "GET",
        path: "/v1/admin/sessions/s-1",
        query: "",
        shows: &["Client address:", "203.0.113.9", "Certificate serial:"],
    },
    Case {
        args: &[
            "audit",
            "query",
            "--type",
            "session.",
            "--actor",
            "u-1",
            "--node",
            "n-1",
            "--session",
            "s-1",
            "--since",
            "2026-11-29T13:00:00+03:00",
            "--until",
            "2026-11-29T11:00:00Z",
        ],
        method: "GET",
        path: "/v1/admin/audit",
        query: "type=session.&actor=u-1&node=n-1&session=s-1&from=2026-11-29T10%3A00%3A00Z&to=2026-11-29T11%3A00%3A00Z&limit=200",
        shows: &[
            "session.start",
            "login=root serial=7",
            "2023-11-14T22:13:20.000Z",
        ],
    },
    Case {
        args: &[
            "access",
            "check",
            "--kind",
            "kubernetes",
            "--name",
            "prod-eu",
            "--label",
            "env=prod",
        ],
        method: "POST",
        path: "/v1/admin/access/preview",
        query: "",
        shows: &[
            "Kind:",
            "kubernetes",
            "Allowed by:",
            "ann@example.com",
            "no-prod",
        ],
    },
    Case {
        args: &["ca", "status"],
        method: "GET",
        path: "/v1/admin/ca",
        query: "",
        shows: &[
            "User CA",
            "aa11",
            "1 behind",
            "promote: blocked: 1 node behind",
            "Host CA",
        ],
    },
    Case {
        args: &["services", "rejections", "ls", "--node", "n-1"],
        method: "GET",
        path: "/v1/admin/service-rejections",
        query: "node_id=n-1&limit=200",
        shows: &["prod-eu", "signed:u-9", "yes"],
    },
];

#[test]
fn every_read_command_sends_its_signed_request_and_prints_a_table() {
    let harness = signed_in(standard_replies());
    let mut seen = 0;
    for case in CASES {
        let output = run(&harness, case.args);
        assert!(
            output.status.success(),
            "{:?}: {}",
            case.args,
            stderr(&output)
        );
        for shown in case.shows {
            assert!(
                stdout(&output).contains(shown),
                "{:?}: {shown}: {}",
                case.args,
                stdout(&output)
            );
        }
        assert!(!stdout(&output).contains('\u{1b}'));
        let requests = calls(&harness);
        let fresh = &requests[seen..];
        assert_eq!(fresh.len(), 1, "{:?}", case.args);
        assert_eq!(
            shape(&fresh[0]),
            (
                case.method.to_owned(),
                case.path.to_owned(),
                case.query.to_owned()
            ),
            "{:?}",
            case.args
        );
        assert_signed(&fresh[0]);
        seen = requests.len();
    }
    let preview = &calls(&harness)[4];
    let body: Value = serde_json::from_slice(&preview.body).unwrap();
    assert_eq!(
        body,
        serde_json::json!({"kind": "kubernetes", "name": "prod-eu", "labels": {"env": "prod"}})
    );
    assert_eq!(preview.header("content-type"), Some("application/json"));
}

#[test]
fn json_prints_the_body_of_the_server_byte_for_byte() {
    let spaced = |body: &str| body.replace(',', " ,");
    let bodies = [
        ("GET", "/v1/admin/revocations", spaced(&revocations())),
        ("GET", "/v1/admin/sessions", spaced(&sessions())),
        ("GET", "/v1/admin/sessions/s-1", spaced(&session_detail())),
        (
            "GET",
            "/v1/admin/audit",
            spaced(&audit_page(&[AUDIT_EVENT.to_owned()], None)),
        ),
        ("POST", "/v1/admin/access/preview", spaced(PREVIEW)),
        ("GET", "/v1/admin/ca", spaced(CA)),
        ("GET", "/v1/admin/service-rejections", spaced(REJECTIONS)),
    ];
    let harness = signed_in(
        bodies
            .iter()
            .map(|(method, path, body)| AdminReply::new(method, path, 200, body))
            .collect(),
    );
    for (args, index) in [
        (vec!["revocations", "ls"], 0),
        (vec!["sessions", "ls"], 1),
        (vec!["sessions", "show", "s-1"], 2),
        (vec!["audit", "query"], 3),
        (
            vec!["access", "check", "--kind", "tcp", "--name", "grafana"],
            4,
        ),
        (vec!["ca", "status"], 5),
        (vec!["services", "rejections", "ls", "--node", "n-1"], 6),
    ] {
        let mut full = args.clone();
        full.push("--json");
        let output = run(&harness, &full);
        assert!(output.status.success(), "{full:?}: {}", stderr(&output));
        assert_eq!(output.stdout, bodies[index].2.as_bytes(), "{full:?}");
    }
}

#[test]
fn text_from_the_server_never_reaches_the_terminal_in_human_output_but_json_is_unchanged() {
    let hostile = "x\\u001b[2J\\u202e\\u009by";
    let event = AUDIT_EVENT
        .replace("\"root\"", &format!("\"{hostile}\""))
        .replace("\"u-1\"", &format!("\"{hostile}\""));
    let sessions_body = sessions().replace("ann@example.com", hostile);
    let revocations_body = revocations().replace("left the company", hostile);
    let ca_body = CA
        .replace("aa11", hostile)
        .replace("1 node behind", hostile);
    let rejections_body = REJECTIONS
        .replace("signed:u-9", hostile)
        .replace("\"name\":\"prod-eu\"", &format!("\"name\":\"{hostile}\""))
        .replace("\"env\":\"prod\"", &format!("\"{hostile}\":\"{hostile}\""));
    let preview_body = PREVIEW
        .replace("no-prod", hostile)
        .replace("ann@example.com", hostile);
    let audit_body = audit_page(&[event], None);
    let harness = signed_in(vec![
        AdminReply::new("GET", "/v1/admin/sessions", 200, &sessions_body),
        AdminReply::new(
            "GET",
            "/v1/admin/sessions/s-1",
            200,
            &session_detail().replace("ann@example.com", hostile),
        ),
        AdminReply::new("GET", "/v1/admin/revocations", 200, &revocations_body),
        AdminReply::new("GET", "/v1/admin/audit", 200, &audit_body),
        AdminReply::new("GET", "/v1/admin/ca", 200, &ca_body),
        AdminReply::new("GET", "/v1/admin/service-rejections", 200, &rejections_body),
        AdminReply::new("POST", "/v1/admin/access/preview", 200, &preview_body),
    ]);
    for (args, body) in [
        (vec!["sessions", "ls"], &sessions_body),
        (vec!["revocations", "ls"], &revocations_body),
        (vec!["audit", "query"], &audit_body),
        (vec!["ca", "status"], &ca_body),
        (
            vec!["services", "rejections", "ls", "--node", "n-1"],
            &rejections_body,
        ),
        (
            vec!["access", "check", "--kind", "tcp", "--name", "g"],
            &preview_body,
        ),
    ] {
        let human = run(&harness, &args);
        assert!(human.status.success(), "{args:?}: {}", stderr(&human));
        let text = stdout(&human);
        assert!(
            !text.contains('\u{1b}') && !text.contains('\u{202e}'),
            "{args:?}: {text:?}"
        );
        assert!(!text.contains('\u{9b}'), "{args:?}: {text:?}");
        assert!(text.contains("x?[2J??y"), "{args:?}: {text}");
        let mut full = args.clone();
        full.push("--json");
        assert_eq!(run(&harness, &full).stdout, body.as_bytes(), "{args:?}");
    }
    let shown = run(&harness, &["sessions", "show", "s-1"]);
    assert!(shown.status.success(), "{}", stderr(&shown));
    assert!(!stdout(&shown).contains('\u{1b}'));
}

fn event_row(index: usize) -> String {
    AUDIT_EVENT.replace("e-1", &format!("e-{index}"))
}

fn events(from: usize, count: usize) -> Vec<String> {
    (from..from + count).map(event_row).collect()
}

#[test]
fn pages_follow_the_cursor_names_of_each_route_up_to_the_limit() {
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/audit",
            200,
            &audit_page(&events(3, 1), None),
        )
        .when_query_has("cursor=c1"),
        AdminReply::new(
            "GET",
            "/v1/admin/audit",
            200,
            &audit_page(&events(1, 2), Some("c1")),
        ),
        AdminReply::new(
            "GET",
            "/v1/admin/revocations",
            200,
            &revocations().replace("r-1", "r-2"),
        )
        .when_query_has("after=1700000000.r-1"),
        AdminReply::new(
            "GET",
            "/v1/admin/revocations",
            200,
            &revocations().replace("\"next\":null", "\"next\":\"1700000000.r-1\""),
        ),
        AdminReply::new("GET", "/v1/admin/sessions", 200, &sessions()).when_query_has("cursor=s2"),
        AdminReply::new(
            "GET",
            "/v1/admin/sessions",
            200,
            &sessions().replace("\"next\":null", "\"next\":\"s2\""),
        ),
    ]);
    let audit = run(&harness, &["audit", "query", "--limit", "3", "--json"]);
    let merged: Value = serde_json::from_slice(&audit.stdout).unwrap();
    assert_eq!(merged["events"].as_array().unwrap().len(), 3);
    assert_eq!(merged["next_cursor"], Value::Null);
    let revoked = run(&harness, &["revocations", "ls", "--limit", "2"]);
    assert!(revoked.status.success(), "{}", stderr(&revoked));
    assert!(stdout(&revoked).contains("r-2"));
    let listed = run(&harness, &["sessions", "ls", "--limit", "1"]);
    assert!(listed.status.success(), "{}", stderr(&listed));
    assert!(
        stdout(&listed).contains("more rows exist"),
        "{}",
        stdout(&listed)
    );
    let queries: Vec<String> = calls(&harness).iter().map(|call| shape(call).2).collect();
    assert_eq!(
        queries,
        [
            "limit=3",
            "limit=1&cursor=c1",
            "limit=2",
            "limit=1&after=1700000000.r-1",
            "limit=1",
        ]
    );
}

#[test]
fn an_export_prints_json_lines_and_stops_with_an_error_at_the_cap() {
    let harness = signed_in(vec![AdminReply::new(
        "GET",
        "/v1/admin/audit",
        200,
        &audit_page(&events(1, 2), None),
    )]);
    let output = run(&harness, &["audit", "export", "--type", "session."]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output).lines().count(), 2);
    for line in stdout(&output).lines() {
        let event: Value = serde_json::from_str(line).unwrap();
        assert_eq!(event["type"], "session.start");
    }
    assert_eq!(shape(&calls(&harness)[0]).2, "type=session.&limit=200");

    let mut replies: Vec<AdminReply> = (2..=50)
        .rev()
        .map(|page| {
            AdminReply::new(
                "GET",
                "/v1/admin/audit",
                200,
                &audit_page(&events((page - 1) * 200, 200), Some(&format!("c{page}"))),
            )
            .when_query_has(&format!("cursor=c{}", page - 1))
        })
        .collect();
    replies.push(AdminReply::new(
        "GET",
        "/v1/admin/audit",
        200,
        &audit_page(&events(0, 200), Some("c1")),
    ));
    let capped = signed_in(replies);
    let output = run(&capped, &["audit", "export"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert_eq!(stdout(&output).lines().count(), 10_000);
    assert!(
        stderr(&output).contains("stopped at 10000 events"),
        "{}",
        stderr(&output)
    );
    let explicit = run(&capped, &["audit", "export", "--limit", "400"]);
    assert!(explicit.status.success(), "{}", stderr(&explicit));
    assert_eq!(stdout(&explicit).lines().count(), 400);
    assert!(
        stderr(&explicit).contains("more events exist than --limit printed"),
        "{}",
        stderr(&explicit)
    );
    let whole = run(&harness_single(), &["audit", "export", "--limit", "5"]);
    assert!(whole.status.success(), "{}", stderr(&whole));
    assert!(
        !stderr(&whole).contains("more events"),
        "{}",
        stderr(&whole)
    );
}

fn harness_single() -> crate::admin_fixtures::Harness {
    signed_in(vec![AdminReply::new(
        "GET",
        "/v1/admin/audit",
        200,
        &audit_page(&events(1, 2), None),
    )])
}

#[test]
fn a_rate_limit_says_how_long_to_wait_only_when_the_server_gave_a_sane_number() {
    let limited = |body: &str| AdminReply::new("GET", "/v1/admin/ca", 429, body);
    for (body, shown, hidden) in [
        (
            r#"{"error":"too_many_requests","retry_after":7}"#,
            "retry after 7 s",
            "retry later",
        ),
        (
            r#"{"error":"too_many_requests"}"#,
            "retry later",
            "retry after",
        ),
        (
            r#"{"error":"too_many_requests","retry_after":99999999999}"#,
            "retry later",
            "retry after",
        ),
        (
            r#"{"error":"too_many_requests","retry_after":"7\u001b[2J"}"#,
            "retry later",
            "retry after",
        ),
    ] {
        let harness = signed_in(vec![limited(body)]);
        let output = run(&harness, &["ca", "status"]);
        assert_eq!(output.status.code(), Some(1), "{body}");
        assert!(stderr(&output).contains("HTTP 429 too_many_requests"));
        assert!(
            stderr(&output).contains(shown),
            "{body}: {}",
            stderr(&output)
        );
        assert!(
            !stderr(&output).contains(hidden),
            "{body}: {}",
            stderr(&output)
        );
        assert!(!stderr(&output).contains('\u{1b}'));
    }
}

#[test]
fn refusals_print_the_status_and_the_code_and_exit_one() {
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/audit",
            400,
            r#"{"error":"invalid_range"}"#,
        ),
        AdminReply::new("GET", "/v1/admin/sessions", 403, r#"{"error":"forbidden"}"#),
        AdminReply::new(
            "GET",
            "/v1/admin/ca",
            429,
            r#"{"error":"too_many_requests"}"#,
        ),
        AdminReply::new(
            "POST",
            "/v1/admin/access/preview",
            422,
            r#"{"error":"invalid_name"}"#,
        ),
        AdminReply::new(
            "GET",
            "/v1/admin/service-rejections",
            500,
            "<html>trace</html>",
        ),
    ]);
    for (args, shown) in [
        (vec!["audit", "query"], "HTTP 400 invalid_range"),
        (vec!["sessions", "ls"], "HTTP 403 forbidden"),
        (vec!["ca", "status"], "HTTP 429 too_many_requests"),
        (
            vec!["access", "check", "--kind", "tcp", "--name", "g"],
            "HTTP 422 invalid_name",
        ),
        (
            vec!["services", "rejections", "ls", "--node", "n-1"],
            "HTTP 500",
        ),
    ] {
        let output = run(&harness, &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&output).contains(shown),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(!stderr(&output).contains("trace"));
        assert!(output.stdout.is_empty());
    }
    let limited = run(&harness, &["ca", "status"]);
    assert!(stderr(&limited).contains("retry later"));
}

#[test]
fn a_malformed_argument_stops_before_any_request() {
    let harness = signed_in(standard_replies());
    let long_reason = "x".repeat(201);
    for args in [
        vec!["sessions", "show", "../x"],
        vec!["sessions", "ls", "--kind", "pod"],
        vec!["sessions", "ls", "--state", "open"],
        vec!["sessions", "ls", "--user", ""],
        vec!["sessions", "ls", "--service", "a/b"],
        vec!["sessions", "ls", "--limit", "0"],
        vec!["sessions", "terminate", "s-1", "--reason", "", "--yes"],
        vec!["sessions", "terminate", "s-1", "--reason", "a\nb", "--yes"],
        vec![
            "sessions",
            "terminate",
            "s-1",
            "--reason",
            "a\u{202e}b",
            "--yes",
        ],
        vec![
            "sessions",
            "terminate",
            "s-1",
            "--reason",
            &long_reason,
            "--yes",
        ],
        vec!["audit", "query", "--type", "Session."],
        vec!["audit", "query", "--type", "session%"],
        vec!["audit", "query", "--actor", ""],
        vec!["audit", "query", "--node", "a/b"],
        vec!["audit", "query", "--session", "a b"],
        vec!["audit", "query", "--since", "yesterday"],
        vec!["audit", "query", "--since", "2026-11-29"],
        vec!["audit", "query", "--since", "1969-12-31T23:59:59Z"],
        vec!["audit", "query", "--since", "0000-01-01T00:00:00Z"],
        vec!["audit", "query", "--until", "9999-12-31T23:59:59-01:00"],
        vec!["audit", "query", "--limit", "0"],
        vec!["audit", "query", "--limit", "10001"],
        vec!["audit", "query", "--type", "a", "--type", "b"],
        vec![
            "audit",
            "query",
            "--since",
            "2026-11-29T10:00:00Z",
            "--until",
            "2026-11-29T10:00:00Z",
        ],
        vec!["audit", "export", "--limit", "0"],
        vec!["access", "check", "--kind", "pod", "--name", "a"],
        vec!["access", "check", "--kind", "tcp", "--name", "Web"],
        vec!["access", "check", "--kind", "tcp", "--name", "-a"],
        vec!["access", "check", "--kind", "tcp"],
        vec![
            "access", "check", "--kind", "tcp", "--name", "a", "--label", "name=x",
        ],
        vec![
            "access", "check", "--kind", "tcp", "--name", "a", "--label", "env",
        ],
        vec![
            "access", "check", "--kind", "tcp", "--name", "a", "--label", "a=1", "--label", "a=2",
        ],
        vec!["services", "rejections", "ls"],
        vec!["services", "rejections", "ls", "--node", "a/b"],
        vec!["services", "rejections", "forget", "a/b", "--yes"],
        vec!["revocations", "ls", "--limit", "x"],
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
fn well_formed_arguments_are_sent_percent_encoded() {
    let harness = signed_in(standard_replies());
    for args in [
        vec![
            "sessions",
            "ls",
            "--user",
            "a b&c@example.com",
            "--node",
            "web 01",
        ],
        vec![
            "audit",
            "query",
            "--actor",
            "node:n-1",
            "--since",
            "2026-11-29T10:00:00.5Z",
        ],
        vec!["audit", "query", "--limit", "10000"],
        vec![
            "access",
            "check",
            "--kind",
            "server",
            "--name",
            "a",
            "--label",
            "k=A.b_c-1",
        ],
        vec![
            "sessions",
            "terminate",
            "s-1",
            "--yes",
            "--reason",
            "é 中 ok",
        ],
    ] {
        let output = run(&harness, &args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
    }
    let queries: Vec<String> = calls(&harness).iter().map(|call| shape(call).2).collect();
    assert_eq!(
        queries[0],
        "user=a%20b%26c%40example.com&node=web%2001&limit=200"
    );
    assert_eq!(
        queries[1],
        "actor=node%3An-1&from=2026-11-29T10%3A00%3A00.500Z&limit=200"
    );
    assert_eq!(queries[2], "limit=200");
}
