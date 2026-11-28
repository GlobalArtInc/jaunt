use jaunt::admin_signature::content_digest;

use crate::admin_fixtures::{
    ADD_CONFIG, NODES, PENDING, SIGNED_HEADERS, calls, run, service_rows, shape, signed_in,
    standard_replies,
};
use crate::cli::{stderr, stdout};
use crate::support::{AdminReply, SeenRequest};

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
    requests: &'static [(&'static str, &'static str, &'static str)],
    shows: &'static str,
}

const CASES: &[Case] = &[
    Case {
        args: &["pending"],
        requests: &[("GET", "/v1/admin/pending", "")],
        shows: "Enrolments waiting for a code: 2",
    },
    Case {
        args: &["nodes", "ls", "--state", "active", "--label", "env=prod"],
        requests: &[(
            "GET",
            "/v1/admin/nodes",
            "state=active&label=env%3Aprod&limit=200",
        )],
        shows: "web-01",
    },
    Case {
        args: &["nodes", "show", "n-1"],
        requests: &[
            ("GET", "/v1/admin/nodes/n-1", ""),
            ("GET", "/v1/admin/services", "node_id=n-1&limit=200"),
        ],
        shows: "Services on this node",
    },
    Case {
        args: &["nodes", "access", "n-1"],
        requests: &[("GET", "/v1/admin/nodes/n-1/access", "")],
        shows: "Allowed by",
    },
    Case {
        args: &["enrolments", "lookup", "ABCD-2345"],
        requests: &[("POST", "/v1/admin/enrolments/lookup", "")],
        shows: "SHA256:xyz",
    },
    Case {
        args: &[
            "services",
            "ls",
            "--state",
            "pending",
            "--node",
            "n-1",
            "--kind",
            "kubernetes",
        ],
        requests: &[(
            "GET",
            "/v1/admin/services",
            "state=pending&node_id=n-1&limit=200",
        )],
        shows: "prod-eu",
    },
    Case {
        args: &["services", "show", "s-1"],
        requests: &[("GET", "/v1/admin/services/s-1", "")],
        shows: "Sessions 24h:",
    },
    Case {
        args: &["services", "revisions", "s-1"],
        requests: &[("GET", "/v1/admin/services/s-1/revisions", "")],
        shows: "DECIDED BY",
    },
    Case {
        args: &["services", "access", "s-1"],
        requests: &[("GET", "/v1/admin/services/s-1/access", "")],
        shows: "kube_groups=view",
    },
    Case {
        args: &[
            "join-tokens",
            "ls",
            "--state",
            "active",
            "--created-by",
            "signed:u",
        ],
        requests: &[(
            "GET",
            "/v1/admin/join-tokens",
            "state=active&created_by=signed%3Au&limit=200",
        )],
        shows: "web-*",
    },
    Case {
        args: &["join-tokens", "show", "j-1"],
        requests: &[("GET", "/v1/admin/join-tokens/j-1", "")],
        shows: "Nodes enrolled with it",
    },
    Case {
        args: &[
            "resources",
            "ls",
            "--kind",
            "server",
            "--state",
            "connected",
            "--label",
            "a=b",
            "-q",
            "web",
        ],
        requests: &[(
            "GET",
            "/v1/admin/resources",
            "kind=server&state=connected&q=web&label=a%3Ab&limit=200",
        )],
        shows: "web-01  n-1",
    },
    Case {
        args: &["add-config", "--format", "helm"],
        requests: &[("GET", "/v1/admin/add-config", "")],
        shows: "caPin: \"sha256:abcd\"",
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
        assert!(
            stdout(&output).contains(case.shows),
            "{:?}: {}",
            case.args,
            stdout(&output)
        );
        assert!(!stdout(&output).contains('\u{1b}'));
        let requests = calls(&harness);
        let fresh = &requests[seen..];
        let shapes: Vec<(String, String, String)> = fresh.iter().map(shape).collect();
        let expected: Vec<(String, String, String)> = case
            .requests
            .iter()
            .map(|(method, path, query)| {
                (
                    (*method).to_owned(),
                    (*path).to_owned(),
                    (*query).to_owned(),
                )
            })
            .collect();
        assert_eq!(shapes, expected, "{:?}", case.args);
        for request in fresh {
            assert_signed(request);
        }
        seen = requests.len();
    }
    let lookup = &calls(&harness)[CASES[..4]
        .iter()
        .map(|case| case.requests.len())
        .sum::<usize>()];
    assert_eq!(lookup.body, br#"{"code":"ABCD-2345"}"#);
    assert_eq!(lookup.header("content-type"), Some("application/json"));
}

#[test]
fn json_prints_the_body_of_the_server_byte_for_byte() {
    let spaced = r#"{ "enrolments" : 2 , "services" : 1 }"#;
    let nodes = NODES.replace(',', " ,");
    let harness = signed_in(vec![
        AdminReply::new("GET", "/v1/admin/pending", 200, spaced),
        AdminReply::new("GET", "/v1/admin/nodes", 200, &nodes),
        AdminReply::new("GET", "/v1/admin/add-config", 200, ADD_CONFIG),
    ]);
    for (args, body) in [
        (vec!["pending", "--json"], spaced.to_owned()),
        (vec!["nodes", "ls", "--json"], nodes.clone()),
        (
            vec!["add-config", "--format", "json"],
            ADD_CONFIG.to_owned(),
        ),
    ] {
        let output = run(&harness, &args);
        assert!(output.status.success(), "{args:?}: {}", stderr(&output));
        assert_eq!(output.stdout, body.as_bytes(), "{args:?}");
    }
    assert_ne!(PENDING, spaced);
}

#[test]
fn pages_are_followed_up_to_the_limit_and_json_merges_them() {
    let row = |name: &str| {
        format!(
            r#"{{"kind":"server","name":"{name}","labels":{{}},"state":"connected","id":"{name}","flags":[]}}"#
        )
    };
    let page = |names: &[&str], next: &str| {
        format!(
            r#"{{"resources":[{}],"counts":{{"all":9}},"next":{next},"truncated":false}}"#,
            names
                .iter()
                .map(|name| row(name))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let harness = signed_in(vec![
        AdminReply::new("GET", "/v1/admin/resources", 200, &page(&["c"], r#""c2""#))
            .when_query_has("cursor=c1"),
        AdminReply::new(
            "GET",
            "/v1/admin/resources",
            200,
            &page(&["a", "b"], r#""c1""#),
        ),
    ]);
    let text = run(&harness, &["resources", "ls", "--limit", "3"]);
    assert!(text.status.success(), "{}", stderr(&text));
    for name in ["a", "b", "c"] {
        assert!(
            stdout(&text).contains(&format!("server  {name}")),
            "{}",
            stdout(&text)
        );
    }
    assert!(stdout(&text).contains("more rows exist"));
    let merged = run(&harness, &["resources", "ls", "--limit", "3", "--json"]);
    let body: serde_json::Value = serde_json::from_slice(&merged.stdout).unwrap();
    assert_eq!(body["resources"].as_array().unwrap().len(), 3);
    assert_eq!(body["next"], "c2");
    let queries: Vec<String> = calls(&harness)
        .iter()
        .map(|request| shape(request).2)
        .collect();
    assert_eq!(
        queries,
        [
            "limit=3",
            "limit=1&cursor=c1",
            "limit=3",
            "limit=1&cursor=c1"
        ]
    );
}

#[test]
fn refusals_print_the_status_and_the_code_and_exit_one_and_a_missing_sign_in_exits_three() {
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/services/s-1",
            409,
            r#"{"error":"service_approved"}"#,
        ),
        AdminReply::new("GET", "/v1/admin/pending", 403, r#"{"error":"forbidden"}"#),
        AdminReply::new("GET", "/v1/admin/nodes", 401, r#"{"error":"unauthorized"}"#),
        AdminReply::new(
            "GET",
            "/v1/admin/resources",
            500,
            "<html>secret stack trace</html>",
        ),
        AdminReply::new("GET", "/v1/admin/add-config", 404, ""),
    ]);
    for (args, code, shown) in [
        (
            vec!["services", "show", "s-1"],
            1,
            "HTTP 409 service_approved",
        ),
        (vec!["pending"], 1, "HTTP 403 forbidden"),
        (vec!["nodes", "ls"], 1, "signed request"),
        (vec!["resources", "ls"], 1, "HTTP 500"),
        (vec!["add-config"], 1, "no administrator API"),
    ] {
        let output = run(&harness, &args);
        assert_eq!(output.status.code(), Some(code), "{args:?}");
        assert!(
            stderr(&output).contains(shown),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(!stderr(&output).contains("stack trace"));
        assert!(output.stdout.is_empty());
    }
    let bare = tempfile::tempdir().unwrap();
    let output = crate::cli::jaunt(&bare.path().join("state"), &["admin", "pending"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr(&output));
}

#[test]
fn a_malformed_id_or_option_stops_before_any_request() {
    let harness = signed_in(standard_replies());
    for args in [
        vec!["nodes", "show", "../whoami"],
        vec!["services", "show", "a?b"],
        vec!["services", "show", ""],
        vec!["enrolments", "lookup", "a b"],
        vec!["nodes", "ls", "--label", "Env=x"],
        vec!["resources", "ls", "--kind", "pod"],
        vec!["resources", "ls", "--limit", "0"],
        vec!["services", "ls", "--kind", "tcp", "--json"],
        vec!["--token", "env", "pending"],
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

fn page_of(names: &[String], next: Option<&str>) -> String {
    let rows: Vec<String> = names
        .iter()
        .map(|name| {
            format!(
                r#"{{"kind":"server","name":"{name}","labels":{{}},"state":"connected","id":"{name}","flags":[]}}"#
            )
        })
        .collect();
    let next = next.map_or_else(|| "null".to_owned(), |cursor| format!("\"{cursor}\""));
    format!(
        r#"{{"resources":[{}],"counts":{{"all":9}},"next":{next},"truncated":false}}"#,
        rows.join(",")
    )
}

#[test]
fn a_cursor_that_comes_back_stops_the_list_with_an_error() {
    let one = |name: &str| vec![name.to_owned()];
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/resources",
            200,
            &page_of(&one("r3"), Some("cA")),
        )
        .when_query_has("cursor=cB"),
        AdminReply::new(
            "GET",
            "/v1/admin/resources",
            200,
            &page_of(&one("r2"), Some("cB")),
        )
        .when_query_has("cursor=cA"),
        AdminReply::new(
            "GET",
            "/v1/admin/resources",
            200,
            &page_of(&one("r1"), Some("cA")),
        ),
    ]);
    let output = run(&harness, &["resources", "ls", "--limit", "50"]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("repeat a cursor"),
        "{}",
        stderr(&output)
    );
    assert!(output.stdout.is_empty());
    assert_eq!(calls(&harness).len(), 3);
}

#[test]
fn the_page_cap_stops_the_list_and_does_not_blame_the_limit() {
    let mut replies: Vec<AdminReply> = (1..=63)
        .map(|index| {
            let name = format!("r{index:03}");
            let next = format!("c{:03}", index + 1);
            AdminReply::new(
                "GET",
                "/v1/admin/resources",
                200,
                &page_of(&[name], Some(&next)),
            )
            .when_query_has(&format!("cursor=c{index:03}"))
        })
        .collect();
    replies.push(AdminReply::new(
        "GET",
        "/v1/admin/resources",
        200,
        &page_of(&["r000".to_owned()], Some("c001")),
    ));
    let harness = signed_in(replies);
    let output = run(&harness, &["resources", "ls", "--limit", "1000"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(calls(&harness).len(), 64);
    assert!(
        stdout(&output).contains("at most 64 pages"),
        "{}",
        stdout(&output)
    );
    assert!(!stdout(&output).contains("--limit"));
    assert!(stdout(&output).contains("r063"));
}

#[test]
fn a_cursor_that_is_not_visible_ascii_or_is_too_long_is_a_bad_answer() {
    let services = service_rows(1, Some(&"c".repeat(513)));
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/nodes",
            200,
            r#"{"nodes":[],"next":"a b"}"#,
        ),
        AdminReply::new("GET", "/v1/admin/services", 200, &services),
        AdminReply::new(
            "GET",
            "/v1/admin/join-tokens",
            200,
            r#"{"join_tokens":[],"next":"a\u001b"}"#,
        ),
        AdminReply::new(
            "GET",
            "/v1/admin/resources",
            200,
            r#"{"resources":[],"next":7}"#,
        ),
    ]);
    for args in [
        vec!["nodes", "ls"],
        vec!["services", "ls"],
        vec!["join-tokens", "ls"],
        vec!["resources", "ls"],
    ] {
        let output = run(&harness, &args);
        assert_eq!(output.status.code(), Some(1), "{args:?}");
        assert!(
            stderr(&output).contains("cannot be understood"),
            "{args:?}: {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn the_kind_filter_of_services_runs_on_the_rows_after_the_limit() {
    let both = service_rows(1, None).replace(
        "]",
        r#",{"id":"s-2","node":{"id":"n-1","name":"web-01"},"kind":"tcp","name":"grafana","state":"approved","revision":1,"announced":true,"labels":{},"settings":{},"address_hint":null}]"#,
    );
    let harness = signed_in(vec![AdminReply::new(
        "GET",
        "/v1/admin/services",
        200,
        &both,
    )]);
    let output = run(&harness, &["services", "ls", "--kind", "tcp"]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("grafana"));
    assert!(!stdout(&output).contains("prod-eu"));
    assert_eq!(shape(&calls(&harness)[0]).2, "limit=200");
}

#[test]
fn a_node_with_more_services_than_one_page_of_the_cap_says_so() {
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            "/v1/admin/nodes/n-1",
            200,
            crate::admin_fixtures::NODE,
        ),
        AdminReply::new(
            "GET",
            "/v1/admin/services",
            200,
            &service_rows(200, Some("c1")),
        ),
    ]);
    let text = run(&harness, &["nodes", "show", "n-1"]);
    assert!(text.status.success(), "{}", stderr(&text));
    assert!(stdout(&text).contains("More services exist than the 200 shown"));
    let json = run(&harness, &["nodes", "show", "n-1", "--json"]);
    let body: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(body["services"].as_array().unwrap().len(), 200);
    assert_eq!(body["services_truncated"], true);
    assert_eq!(body["node"]["id"], "n-1");
}
