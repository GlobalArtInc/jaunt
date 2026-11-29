use serde_json::Value;

use super::{NONE_SHOWN, Table, array, cell, pairs, scalar, when, with_cut_note, yes_no};
use crate::admin_api::Cut;
use crate::display::{format_span, printable};

const AUDIT_DETAIL_CHARS: usize = 60;
const CA_SLOTS: [(&str, &str); 4] = [
    ("user", "User CA"),
    ("host", "Host CA"),
    ("user_x509", "User X.509 CA"),
    ("db_client", "Database client CA"),
];

pub fn render_revocations(rows: &[Value], more: Option<Cut>) -> String {
    if rows.is_empty() {
        return "No revocations.".to_owned();
    }
    let mut table = Table::new(&["ID", "KIND", "SUBJECT", "CREATED", "CREATED BY", "REASON"]);
    for row in rows {
        table.push(vec![
            cell(row, "id"),
            cell(row, "kind"),
            cell(row, "subject"),
            when(row, "created_at"),
            cell(row, "created_by"),
            cell(row, "reason"),
        ]);
    }
    with_cut_note(table.render(), more)
}

pub fn render_revoked(value: &Value) -> String {
    let revocation = value.get("revocation").unwrap_or(&Value::Null);
    let ended = value
        .get("terminated_sessions")
        .and_then(Value::as_i64)
        .map_or_else(|| NONE_SHOWN.to_owned(), |count| count.to_string());
    let subject = format!(
        "{} {}",
        cell(revocation, "kind"),
        cell(revocation, "subject")
    );
    if value.get("created").and_then(Value::as_bool) == Some(false) {
        format!(
            "The {subject} was already revoked (revocation {}); {ended} open connections were cut again.",
            cell(revocation, "id")
        )
    } else {
        format!(
            "Revoked {subject} (revocation {}); {ended} open connections were cut.",
            cell(revocation, "id")
        )
    }
}

pub fn render_sessions(rows: &[Value], more: Option<Cut>) -> String {
    if rows.is_empty() {
        return "No sessions.".to_owned();
    }
    let mut table = Table::new(&[
        "ID", "KIND", "STATE", "USER", "NODE", "SERVICE", "LOGIN", "STARTED", "ENDED", "REASON",
    ]);
    for row in rows {
        table.push(vec![
            cell(row, "id"),
            cell(row, "kind"),
            cell(row, "state"),
            cell(row, "user_email"),
            cell(row, "node_name"),
            cell(row, "service"),
            cell(row, "login"),
            when(row, "created_at"),
            when(row, "ended_at"),
            cell(row, "end_reason"),
        ]);
    }
    with_cut_note(table.render(), more)
}

pub fn render_session_detail(session: &Value) -> String {
    pairs(&[
        ("ID", cell(session, "id")),
        ("Kind", cell(session, "kind")),
        ("State", cell(session, "state")),
        ("User", cell(session, "user_email")),
        ("User ID", cell(session, "user_id")),
        ("Node", cell(session, "node_name")),
        ("Node ID", cell(session, "node_id")),
        ("Service", cell(session, "service")),
        ("Service ID", cell(session, "service_id")),
        ("Login", cell(session, "login")),
        ("Database user", cell(session, "db_user")),
        ("Database", cell(session, "db_name")),
        ("Target", cell(session, "target")),
        ("Origin", cell(session, "origin")),
        ("Client address", cell(session, "client_addr")),
        ("Certificate serial", cell(session, "serial")),
        ("Started", when(session, "created_at")),
        ("Authorized", when(session, "authorized_at")),
        ("Ended", when(session, "ended_at")),
        ("End reason", cell(session, "end_reason")),
        ("Exit status", cell(session, "exit_status")),
        ("Expires", when(session, "expires_at")),
        ("Longest duration (s)", cell(session, "max_duration_secs")),
        ("Bytes in", cell(session, "bytes_in")),
        ("Bytes out", cell(session, "bytes_out")),
        ("Recording", cell(session, "recording")),
        ("Audit incomplete", yes_no(session, "audit_incomplete")),
        ("Parent session", cell(session, "parent_session_id")),
    ])
}

fn shortened(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_owned();
    }
    let kept: String = text.chars().take(max).collect();
    format!("{kept}...")
}

fn audit_detail(event: &Value) -> String {
    let Some(fields) = event.get("fields").and_then(Value::as_object) else {
        return NONE_SHOWN.to_owned();
    };
    if fields.is_empty() {
        return NONE_SHOWN.to_owned();
    }
    let text = fields
        .iter()
        .map(|(key, value)| format!("{}={}", printable(key), scalar(value)))
        .collect::<Vec<_>>()
        .join(" ");
    shortened(&text, AUDIT_DETAIL_CHARS)
}

pub fn render_audit(rows: &[Value], more: Option<Cut>) -> String {
    if rows.is_empty() {
        return "No audit events.".to_owned();
    }
    let mut table = Table::new(&["TIME", "TYPE", "ACTOR", "SESSION", "DETAIL"]);
    for event in rows {
        table.push(vec![
            cell(event, "time"),
            cell(event, "type"),
            cell(event, "actor"),
            cell(event, "session_id"),
            audit_detail(event),
        ]);
    }
    with_cut_note(table.render(), more)
}

fn range_text(value: &Value, key: &str) -> String {
    let Some(range) = value.get(key).filter(|range| range.is_object()) else {
        return NONE_SHOWN.to_owned();
    };
    format!(
        "{} certificates, valid until {} to {}",
        cell(range, "count"),
        when(range, "nearest_valid_before"),
        when(range, "farthest_valid_before")
    )
}

fn ca_slot(title: &str, slot: &Value) -> String {
    let mut text = format!("{title}\n");
    let keys = array(slot, "keys");
    if keys.is_empty() {
        text.push_str("Keys: none\n");
    } else {
        let mut table = Table::new(&["KEY", "FINGERPRINT"]);
        for key in keys {
            table.push(vec![cell(key, "state"), cell(key, "fingerprint")]);
        }
        text.push_str(&table.render());
        text.push('\n');
    }
    let mut rows = vec![("Trust set", cell(slot, "trust_id"))];
    if let Some(nodes) = slot.get("nodes").filter(|nodes| nodes.is_object()) {
        rows.push((
            "Nodes",
            format!(
                "{} current, {} behind, {} offline",
                cell(nodes, "current"),
                cell(nodes, "behind"),
                cell(nodes, "offline")
            ),
        ));
        rows.push(("Behind", cell(nodes, "behind_names")));
        rows.push(("Offline", cell(nodes, "offline_names")));
    }
    if slot.get("old_certificates").is_some() {
        rows.push((
            "Certificates of old keys",
            range_text(slot, "old_certificates"),
        ));
    }
    if slot.get("old_host_trust_certificates").is_some() {
        rows.push((
            "Host certificates of old keys",
            range_text(slot, "old_host_trust_certificates"),
        ));
    }
    if let Some(old) = slot
        .get("nodes_on_previous_host_keys")
        .filter(|old| old.is_object())
    {
        rows.push((
            "Nodes on previous host keys",
            format!("{} ({})", cell(old, "count"), cell(old, "names")),
        ));
    }
    text.push_str(&pairs(&rows));
    let steps = array(slot, "steps");
    if !steps.is_empty() {
        text.push_str("\nNext steps:");
        for step in steps {
            text.push_str(&format!("\n  {}", cell(step, "line")));
        }
    }
    text
}

pub fn render_ca(value: &Value) -> String {
    let slots: Vec<String> = CA_SLOTS
        .iter()
        .filter_map(|(key, title)| {
            value
                .get(*key)
                .filter(|slot| slot.is_object())
                .map(|slot| ca_slot(title, slot))
        })
        .collect();
    if slots.is_empty() {
        return "The server reports no certificate authorities.".to_owned();
    }
    slots.join("\n\n")
}

pub fn render_rejections(rows: &[Value], more: Option<Cut>) -> String {
    if rows.is_empty() {
        return "No remembered rejections.".to_owned();
    }
    let mut table = Table::new(&[
        "ID",
        "KIND",
        "NAME",
        "LABELS",
        "ADDRESS",
        "REJECTED BY",
        "REJECTED",
        "LAST ANNOUNCED",
        "CURRENT",
    ]);
    for row in rows {
        table.push(vec![
            cell(row, "id"),
            cell(row, "kind"),
            cell(row, "name"),
            cell(row, "labels"),
            cell(row, "address_hint"),
            cell(row, "rejected_by"),
            when(row, "rejected_at"),
            when(row, "last_announced_at"),
            yes_no(row, "current"),
        ]);
    }
    with_cut_note(table.render(), more)
}

pub fn render_preview(value: &Value) -> String {
    format!(
        "{}\n{}",
        pairs(&[("Kind", cell(value, "kind"))]),
        super::render_access(value)
    )
}

pub fn forgotten_text(id: &str, requested: Option<&str>) -> String {
    match requested {
        Some(service) => format!(
            "Forgot the rejection {id}. A pending revision of service {service} was created at once: see it with `jaunt admin services show {service}`."
        ),
        None => format!(
            "Forgot the rejection {id}. No pending revision was created: the agent is asked again when it next announces this service."
        ),
    }
}

pub fn render_recordings(rows: &[Value], more: Option<Cut>) -> String {
    if rows.is_empty() {
        return "No recorded sessions.".to_owned();
    }
    let mut table = Table::new(&[
        "ID",
        "KIND",
        "RECORDING",
        "USER",
        "NODE",
        "STARTED",
        "ENDED",
    ]);
    for row in rows {
        table.push(vec![
            cell(row, "id"),
            cell(row, "kind"),
            cell(row, "recording"),
            cell(row, "user_email"),
            cell(row, "node_name"),
            when(row, "created_at"),
            when(row, "ended_at"),
        ]);
    }
    with_cut_note(table.render(), more)
}

pub fn incomplete_reason(manifest: &Value) -> Option<String> {
    let flag = |key: &str| manifest.get(key).and_then(Value::as_bool) == Some(true);
    if !flag("incomplete") && !flag("salvaged") {
        return None;
    }
    let mut reasons = Vec::new();
    if flag("salvaged") {
        reasons.push("the upload stopped and the server kept the part that had arrived".to_owned());
    }
    match manifest.get("dropped_chunks").and_then(Value::as_u64) {
        Some(dropped) if dropped > 0 => {
            reasons.push(format!("{dropped} chunks were dropped on the node"));
        }
        _ => {}
    }
    if reasons.is_empty() {
        reasons.push("the node could not record all of the session".to_owned());
    }
    Some(reasons.join("; "))
}

fn byte_count(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_u64)
        .map_or_else(|| NONE_SHOWN.to_owned(), |bytes| format!("{bytes} bytes"))
}

fn duration_of(manifest: &Value) -> String {
    let at = |key: &str| manifest.get(key).and_then(Value::as_u64);
    match (at("started_at"), at("ended_at")) {
        (Some(started), Some(ended)) if ended >= started => format_span(ended - started),
        _ => NONE_SHOWN.to_owned(),
    }
}

pub fn render_manifest(session: &str, manifest: &Value) -> String {
    let incomplete = incomplete_reason(manifest)
        .map_or_else(|| "no".to_owned(), |reason| format!("yes: {reason}"));
    pairs(&[
        ("Session", printable(session)),
        ("Kind", cell(manifest, "kind")),
        ("State", cell(manifest, "state")),
        ("Size", byte_count(manifest, "raw_bytes")),
        ("Chunks", cell(manifest, "chunks")),
        ("Started", when(manifest, "started_at")),
        ("Ended", when(manifest, "ended_at")),
        ("Duration", duration_of(manifest)),
        ("Terminal output", yes_no(manifest, "has_cast")),
        ("Input recorded", yes_no(manifest, "input_recorded")),
        ("Command", cell(manifest, "command")),
        ("Incomplete", incomplete),
        (
            "Playback limit",
            byte_count(manifest, "playback_limit_bytes"),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{
        incomplete_reason, render_audit, render_ca, render_manifest, render_preview, render_revoked,
    };

    #[test]
    fn a_manifest_says_whether_and_why_a_recording_is_incomplete() {
        let base = json!({"state": "complete", "kind": "shell", "chunks": 3, "raw_bytes": 222, "incomplete": false, "salvaged": false, "input_recorded": true, "dropped_chunks": 0, "has_cast": true, "started_at": 1_700_000_000, "ended_at": 1_700_000_090, "command": "top\u{1b}]0;x\u{7}", "playback_limit_bytes": 67_108_864});
        let text = render_manifest("s-1", &base);
        for shown in [
            "Size:            222 bytes",
            "Duration:        1m",
            "Input recorded:  yes",
            "Incomplete:      no",
            "Command:         top?]0;x?",
        ] {
            assert!(text.contains(shown), "{shown}: {text}");
        }
        assert!(!text.contains('\u{1b}'));
        let mut cut = base.clone();
        cut["incomplete"] = json!(true);
        assert_eq!(
            incomplete_reason(&cut).as_deref(),
            Some("the node could not record all of the session")
        );
        cut["dropped_chunks"] = json!(4);
        cut["salvaged"] = json!(true);
        assert_eq!(
            incomplete_reason(&cut).as_deref(),
            Some(
                "the upload stopped and the server kept the part that had arrived; 4 chunks were dropped on the node"
            )
        );
        let mut salvaged = base;
        salvaged["salvaged"] = json!(true);
        assert!(incomplete_reason(&salvaged).is_some());
    }

    #[test]
    fn a_ca_slot_shows_its_keys_counters_and_next_steps() {
        let ca = json!({"version": 1, "user": {
            "keys": [{"state": "active", "fingerprint": "aa11"}],
            "trust_id": "t-1",
            "nodes": {"current": 3, "behind": 1, "offline": 0, "behind_names": ["web-02"], "offline_names": []},
            "old_certificates": {"count": 2, "nearest_valid_before": null, "farthest_valid_before": null},
            "steps": [{"step": "promote", "allowed": false, "reasons": ["x"], "line": "promote: blocked: x"}]
        }});
        assert_eq!(
            render_ca(&ca),
            "User CA\nKEY     FINGERPRINT\nactive  aa11\nTrust set:                t-1\nNodes:                    3 current, 1 behind, 0 offline\nBehind:                   web-02\nOffline:                  -\nCertificates of old keys: 2 certificates, valid until - to -\nNext steps:\n  promote: blocked: x"
        );
        assert_eq!(
            render_ca(&json!({"version": 1})),
            "The server reports no certificate authorities."
        );
    }

    #[test]
    fn audit_details_are_cut_and_a_repeated_revocation_is_told_apart() {
        let long = "v".repeat(200);
        let events = [
            json!({"type": "t", "time": "2023-11-14T22:13:20.000Z", "actor": "u", "fields": {"a": long}}),
        ];
        let table = render_audit(&events, None);
        let detail = table.lines().nth(1).unwrap().split("  ").last().unwrap();
        assert_eq!(detail, format!("a={}...", "v".repeat(58)));
        let revoked = |created: bool| {
            render_revoked(
                &json!({"revocation": {"id": "r", "kind": "user", "subject": "u"}, "created": created, "terminated_sessions": 1}),
            )
        };
        assert_eq!(
            revoked(true),
            "Revoked user u (revocation r); 1 open connections were cut."
        );
        assert!(revoked(false).starts_with("The user u was already revoked (revocation r)"));
        assert!(
            render_preview(
                &json!({"kind": "tcp", "name": "g", "labels": {}, "allows": [], "denies": []})
            )
            .starts_with("Kind: tcp\nResource:")
        );
    }
}
