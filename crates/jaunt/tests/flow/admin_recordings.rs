use std::fs;
use std::io;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;
use std::process::{Command, ExitCode};

use clap::Parser;
use jaunt::admin_cli::run_on;
use jaunt::commands::{AdminCommand, Environment};
use jaunt::consent::ConsentPrompt;

use serde_json::Value;

use crate::admin_fixtures::{SESSION_FIELDS, SIGNED_HEADERS, calls, run, shape, signed_in};
use crate::cli::{stderr, stdout};
use crate::support::{AdminReply, SeenRequest};
use jaunt::admin_signature::content_digest;

const CAST: &[u8] = b"{\"version\":2,\"width\":80,\"height\":24}\n[0.1, \"o\", \"hi\\u001b]52;c;eA==\\u0007\"]\n\x00\xff\xfe\x1b]0;owned\x07end";

#[derive(Parser)]
struct Wrapper {
    #[command(subcommand)]
    command: AdminCommand,
}

struct NoPrompt;

impl ConsentPrompt for NoPrompt {
    fn interactive(&self) -> bool {
        false
    }

    fn confirm(&self, _question: &str) -> io::Result<bool> {
        Ok(false)
    }
}

fn manifest_path(session: &str) -> String {
    format!("/v1/admin/sessions/{session}/recording/manifest")
}

fn cast_path(session: &str) -> String {
    format!("/v1/admin/sessions/{session}/recording")
}

fn manifest(raw_bytes: usize, limit: usize, has_cast: bool) -> String {
    format!(
        r#"{{"state":"complete","kind":"shell","chunks":1,"raw_bytes":{raw_bytes},"incomplete":false,"salvaged":false,"input_recorded":false,"dropped_chunks":0,"has_cast":{has_cast},"started_at":1700000000,"ended_at":1700000090,"command":"top\u001b]0;owned\u0007","playback_limit_bytes":{limit}}}"#
    )
}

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

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

#[test]
fn ls_keeps_the_recorded_sessions_and_show_prints_the_manifest() {
    let unrecorded = SESSION_FIELDS
        .replace(r#""id":"s-1""#, r#""id":"s-2""#)
        .replace(r#""recording":"complete""#, r#""recording":"none""#);
    let first = format!(r#"{{"sessions":[{{{unrecorded}}}],"next":"1700000000.s-2"}}"#);
    let second = format!(r#"{{"sessions":[{{{SESSION_FIELDS}}},{{{unrecorded}}}],"next":null}}"#);
    let body = manifest(CAST.len(), 1000, true);
    let harness = signed_in(vec![
        AdminReply::new("GET", "/v1/admin/sessions", 200, &second)
            .when_query_has("cursor=1700000000.s-2"),
        AdminReply::new("GET", "/v1/admin/sessions", 200, &first),
        AdminReply::new("GET", &manifest_path("s-1"), 200, &body),
    ]);

    let listing = run(
        &harness,
        &[
            "recordings",
            "ls",
            "--kind",
            "ssh",
            "--user",
            "ann@example.com",
            "--node",
            "web-01",
            "--limit",
            "5",
        ],
    );
    assert!(listing.status.success(), "{}", stderr(&listing));
    let shown = stdout(&listing);
    for expected in ["RECORDING", "s-1", "complete", "ann@example.com", "web-01"] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    assert!(!shown.contains("s-2"), "{shown}");

    let json = run(&harness, &["recordings", "ls", "--json"]);
    let value: Value = serde_json::from_slice(&json.stdout).unwrap();
    let rows = value["sessions"].as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], "s-1");

    let show = run(&harness, &["recordings", "show", "s-1"]);
    assert!(show.status.success(), "{}", stderr(&show));
    let shown = stdout(&show);
    for expected in [
        &format!("{} bytes", CAST.len()),
        "Terminal output: yes",
        "Incomplete:      no",
        "top?]0;owned?",
    ] {
        assert!(shown.contains(expected), "{expected}: {shown}");
    }
    assert!(!shown.contains('\u{1b}') && !shown.contains('\u{7}'));
    let raw = run(&harness, &["recordings", "show", "s-1", "--json"]);
    assert_eq!(raw.stdout, body.as_bytes());

    let requests = calls(&harness);
    let shapes: Vec<(String, String, String)> = requests.iter().map(shape).collect();
    let seen = |path: &str, query: &str| ("GET".to_owned(), path.to_owned(), query.to_owned());
    assert_eq!(
        shapes,
        [
            seen(
                "/v1/admin/sessions",
                "user=ann%40example.com&node=web-01&kind=ssh&limit=200"
            ),
            seen(
                "/v1/admin/sessions",
                "user=ann%40example.com&node=web-01&kind=ssh&limit=200&cursor=1700000000.s-2"
            ),
            seen("/v1/admin/sessions", "limit=200"),
            seen("/v1/admin/sessions", "limit=200&cursor=1700000000.s-2"),
            seen(&manifest_path("s-1"), ""),
            seen(&manifest_path("s-1"), ""),
        ]
    );
    requests.iter().for_each(assert_signed);
}

#[test]
fn a_list_cut_inside_a_page_gives_no_cursor_that_would_skip_rows() {
    let second = SESSION_FIELDS.replace(r#""id":"s-1""#, r#""id":"s-2""#);
    let page =
        format!(r#"{{"sessions":[{{{SESSION_FIELDS}}},{{{second}}}],"next":"1700000000.s-2"}}"#);
    let harness = signed_in(vec![AdminReply::new(
        "GET",
        "/v1/admin/sessions",
        200,
        &page,
    )]);
    let json = run(&harness, &["recordings", "ls", "--limit", "1", "--json"]);
    assert!(json.status.success(), "{}", stderr(&json));
    let value: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(value["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(value["sessions"][0]["id"], "s-1");
    assert!(value["next"].is_null(), "{value}");
    let table = run(&harness, &["recordings", "ls", "--limit", "1"]);
    assert!(
        stdout(&table).contains("The list is cut"),
        "{}",
        stdout(&table)
    );
    assert_eq!(calls(&harness).len(), 2);
}

#[test]
fn a_single_page_printed_as_json_leaves_out_the_sessions_without_a_recording() {
    let unrecorded = SESSION_FIELDS
        .replace(r#""id":"s-1""#, r#""id":"s-2""#)
        .replace(r#""recording":"complete""#, r#""recording":"none""#);
    let page = format!(r#"{{"sessions":[{{{SESSION_FIELDS}}},{{{unrecorded}}}],"next":null}}"#);
    let harness = signed_in(vec![AdminReply::new(
        "GET",
        "/v1/admin/sessions",
        200,
        &page,
    )]);
    let json = run(&harness, &["recordings", "ls", "--json"]);
    assert!(json.status.success(), "{}", stderr(&json));
    let value: Value = serde_json::from_slice(&json.stdout).unwrap();
    let ids: Vec<&str> = value["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["s-1"]);
    assert!(!stdout(&json).contains(r#""none""#));
    assert_eq!(calls(&harness).len(), 1);
}

#[test]
fn download_saves_the_bytes_exactly_with_mode_0600_and_never_overwrites_without_force() {
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            &manifest_path("s-1"),
            200,
            &manifest(CAST.len(), 1000, true),
        ),
        AdminReply::cast(&cast_path("s-1"), CAST).when_query_has("download=1"),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("s-1.cast");
    let download = ["recordings", "download", "s-1", "-o", text(&out)];

    let saved = run(&harness, &download);
    assert!(saved.status.success(), "{}", stderr(&saved));
    assert!(saved.stdout.is_empty());
    assert!(stderr(&saved).contains("Saved the recording of session s-1"));
    assert_eq!(fs::read(&out).unwrap(), CAST);
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o7777,
        0o600
    );
    let requests = calls(&harness);
    assert_eq!(
        requests.iter().map(shape).collect::<Vec<_>>(),
        [
            ("GET".to_owned(), manifest_path("s-1"), String::new()),
            ("GET".to_owned(), cast_path("s-1"), "download=1".to_owned()),
        ]
    );
    requests.iter().for_each(assert_signed);
    assert_eq!(
        requests[1].header("accept"),
        Some("application/x-asciicast, application/json")
    );

    fs::write(&out, b"mine").unwrap();
    let kept = run(&harness, &download);
    assert_eq!(kept.status.code(), Some(2), "{}", stderr(&kept));
    assert!(stderr(&kept).contains("--force"));
    assert_eq!(fs::read(&out).unwrap(), b"mine");
    let forced = run(
        &harness,
        &["recordings", "download", "s-1", "-o", text(&out), "--force"],
    );
    assert!(forced.status.success(), "{}", stderr(&forced));
    assert_eq!(fs::read(&out).unwrap(), CAST);

    let piped = run(&harness, &["recordings", "download", "s-1"]);
    assert!(piped.status.success(), "{}", stderr(&piped));
    assert_eq!(piped.stdout, CAST);

    let before = calls(&harness).len();
    let outside = dir.path().join("outside");
    fs::write(&outside, b"keep").unwrap();
    let link = dir.path().join("link.cast");
    symlink(&outside, &link).unwrap();
    let sub = dir.path().join("sub");
    fs::create_dir(&sub).unwrap();
    let fifo = dir.path().join("fifo");
    assert!(
        Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    for target in [&link, &sub, &fifo] {
        for force in [false, true] {
            let mut args = vec!["recordings", "download", "s-1", "-o", text(target)];
            if force {
                args.push("--force");
            }
            let refused = run(&harness, &args);
            assert_eq!(
                refused.status.code(),
                Some(2),
                "{args:?}: {}",
                stderr(&refused)
            );
        }
    }
    assert_eq!(calls(&harness).len(), before);
    assert_eq!(fs::read(&outside).unwrap(), b"keep");
    assert_eq!(
        names(dir.path()),
        ["fifo", "link.cast", "outside", "s-1.cast", "sub"]
    );
}

#[test]
fn a_download_of_another_size_than_announced_fails_and_leaves_no_file() {
    let size = CAST.len();
    let ok = |session: &str, raw: usize, limit: usize| {
        AdminReply::new(
            "GET",
            &manifest_path(session),
            200,
            &manifest(raw, limit, true),
        )
    };
    let harness = signed_in(vec![
        ok("s-1", size, 1),
        AdminReply::cast(&cast_path("s-1"), CAST),
        ok("s-2", 10, 1000),
        AdminReply::cast(&cast_path("s-2"), CAST),
        ok("s-3", size, 1000),
        AdminReply::cast(&cast_path("s-3"), CAST).declaring_length(size + 100),
        ok("s-4", size + 1, 1000),
        AdminReply::cast(&cast_path("s-4"), CAST),
        ok("s-5", size, 1000),
        AdminReply::cast(&cast_path("s-5"), b""),
        ok("s-6", 600 * 1024 * 1024, 1000),
        AdminReply::cast(&cast_path("s-6"), CAST),
    ]);
    let dir = tempfile::tempdir().unwrap();
    let save = |session: &str| {
        let out = dir.path().join(format!("{session}.cast"));
        run(
            &harness,
            &["recordings", "download", session, "-o", text(&out)],
        )
    };

    let beyond_playback_limit = save("s-1");
    assert!(
        beyond_playback_limit.status.success(),
        "{}",
        stderr(&beyond_playback_limit)
    );
    for (session, says) in [
        ("s-2", "more than the 10 bytes the manifest announces"),
        ("s-3", "download failed"),
        (
            "s-4",
            &format!("stopped after {size} of the {} bytes", size + 1),
        ),
        ("s-5", &format!("stopped after 0 of the {size} bytes")),
    ] {
        let failed = save(session);
        assert_eq!(
            failed.status.code(),
            Some(1),
            "{session}: {}",
            stderr(&failed)
        );
        assert!(
            stderr(&failed).contains(says),
            "{session}: {}",
            stderr(&failed)
        );
        assert!(!stderr(&failed).contains("playback limit"), "{session}");
    }
    assert_eq!(names(dir.path()), ["s-1.cast"]);

    let piped = run(&harness, &["recordings", "download", "s-6"]);
    assert_eq!(piped.status.code(), Some(1), "{}", stderr(&piped));
    assert!(stderr(&piped).contains("give --output FILE"));
    assert!(piped.stdout.is_empty());
    assert!(
        !calls(&harness)
            .iter()
            .any(|request| request.path == cast_path("s-6"))
    );
}

#[test]
fn a_terminal_or_a_directory_that_cannot_be_written_is_refused_before_any_request() {
    let harness = signed_in(Vec::new());
    let parsed = Wrapper::try_parse_from(["admin", "recordings", "download", "s-1"]).unwrap();
    let AdminCommand::Operation(operation) = parsed.command else {
        panic!("not an administrator operation");
    };
    let environment = Environment {
        jaunt_home: Some(harness.home.clone().into_os_string()),
        user_home: Some(harness.home.parent().unwrap().join("userhome")),
        ssh_auth_sock: None,
    };
    let code = run_on(&operation, &environment, &NoPrompt, true);
    assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(2)));
    assert!(calls(&harness).is_empty());
    let piped = run_on(&operation, &environment, &NoPrompt, false);
    assert_eq!(format!("{piped:?}"), format!("{:?}", ExitCode::from(1)));
    assert_eq!(
        calls(&harness).iter().map(shape).collect::<Vec<_>>(),
        [("GET".to_owned(), manifest_path("s-1"), String::new())]
    );

    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let locked = dir.path().join("locked");
    fs::create_dir(&locked).unwrap();
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o500)).unwrap();
    let refused = run(
        &harness,
        &[
            "recordings",
            "download",
            "s-1",
            "-o",
            text(&locked.join("out.cast")),
        ],
    );
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("cannot create files"));
    assert_eq!(calls(&harness).len(), 1);
}

#[test]
fn play_needs_a_terminal_and_bad_arguments_or_refusals_stop_with_their_status() {
    let harness = signed_in(vec![
        AdminReply::new(
            "GET",
            &manifest_path("s-1"),
            409,
            r#"{"error":"recording_not_ready"}"#,
        ),
        AdminReply::new(
            "GET",
            &manifest_path("s-2"),
            200,
            &manifest(10, 1000, false),
        ),
    ]);
    for args in [
        &["recordings", "play", "s-9"][..],
        &["recordings", "play", "s-9", "--speed", "0"],
        &["recordings", "play", "s-9", "--speed", "21"],
        &["recordings", "play", "s-9", "--idle-limit", "9999"],
        &["recordings", "download", "../x"],
        &["recordings", "download", "s-9", "--force"],
        &["recordings", "show", "s 9"],
    ] {
        let refused = run(&harness, args);
        assert_eq!(
            refused.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr(&refused)
        );
    }
    assert!(stderr(&run(&harness, &["recordings", "play", "s-9"])).contains("needs a terminal"));
    assert!(calls(&harness).is_empty());

    let busy = run(&harness, &["recordings", "show", "s-1"]);
    assert_eq!(busy.status.code(), Some(1));
    assert!(
        stderr(&busy)
            .contains("HTTP 409 recording_not_ready (the recording is still being received")
    );
    let metadata = run(&harness, &["recordings", "download", "s-2"]);
    assert_eq!(metadata.status.code(), Some(1));
    assert!(stderr(&metadata).contains("no terminal recording"));
    assert!(metadata.stdout.is_empty());
}
