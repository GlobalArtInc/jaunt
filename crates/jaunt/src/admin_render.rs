use jaunt_proto::{
    JoinTokenDetail, JoinTokenList, JoinTokenScope, JoinTokenView, service_allowances_text,
};
use serde_json::Value;

use crate::admin_api::{Cut, MAX_PAGES};
use crate::display::{format_local, printable};

mod records;

pub use records::{
    forgotten_text, incomplete_reason, render_audit, render_ca, render_manifest, render_preview,
    render_recordings, render_rejections, render_revocations, render_revoked,
    render_session_detail, render_sessions,
};

const NONE_SHOWN: &str = "-";
const COLUMN_GAP: usize = 2;
const LIMIT_NOTE: &str = "The list is cut: more rows exist. Raise --limit to see them.";

pub struct Table {
    headers: Vec<&'static str>,
    rows: Vec<Vec<String>>,
}

impl Table {
    pub fn new(headers: &[&'static str]) -> Table {
        Table {
            headers: headers.to_vec(),
            rows: Vec::new(),
        }
    }

    pub fn push(&mut self, row: Vec<String>) {
        self.rows.push(row);
    }

    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub fn render(&self) -> String {
        let mut widths: Vec<usize> = self.headers.iter().map(|header| header.len()).collect();
        for row in &self.rows {
            for (width, cell) in widths.iter_mut().zip(row) {
                *width = (*width).max(cell.chars().count());
            }
        }
        let mut lines = vec![line(
            &self
                .headers
                .iter()
                .map(|header| (*header).to_owned())
                .collect::<Vec<_>>(),
            &widths,
        )];
        for row in &self.rows {
            lines.push(line(row, &widths));
        }
        lines.join("\n")
    }
}

fn line(cells: &[String], widths: &[usize]) -> String {
    let mut text = String::new();
    for (index, (cell, width)) in cells.iter().zip(widths).enumerate() {
        if index + 1 == cells.len() {
            text.push_str(cell);
        } else {
            let padded = width + COLUMN_GAP;
            text.push_str(&format!("{cell:<padded$}"));
        }
    }
    text
}

fn scalar(value: &Value) -> String {
    match value {
        Value::Null => NONE_SHOWN.to_owned(),
        Value::String(text) if text.is_empty() => NONE_SHOWN.to_owned(),
        Value::String(text) => printable(text),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Array(items) if items.is_empty() => NONE_SHOWN.to_owned(),
        Value::Array(items) => items.iter().map(scalar).collect::<Vec<_>>().join(","),
        Value::Object(map) if map.is_empty() => NONE_SHOWN.to_owned(),
        Value::Object(map) => map
            .iter()
            .map(|(key, value)| format!("{}={}", printable(key), scalar(value)))
            .collect::<Vec<_>>()
            .join(","),
    }
}

fn cell(value: &Value, key: &str) -> String {
    value.get(key).map_or_else(|| NONE_SHOWN.to_owned(), scalar)
}

fn nested(value: &Value, outer: &str, inner: &str) -> String {
    value.get(outer).map_or_else(
        || NONE_SHOWN.to_owned(),
        |inner_value| cell(inner_value, inner),
    )
}

fn when(value: &Value, key: &str) -> String {
    value
        .get(key)
        .and_then(Value::as_i64)
        .map_or_else(|| NONE_SHOWN.to_owned(), format_local)
}

fn yes_no(value: &Value, key: &str) -> String {
    match value.get(key).and_then(Value::as_bool) {
        Some(true) => "yes".to_owned(),
        Some(false) => "no".to_owned(),
        None => NONE_SHOWN.to_owned(),
    }
}

fn pairs(rows: &[(&str, String)]) -> String {
    let width = rows.iter().map(|(label, _)| label.len()).max().unwrap_or(0) + 1;
    rows.iter()
        .map(|(label, value)| format!("{:<width$} {value}", format!("{label}:")))
        .collect::<Vec<_>>()
        .join("\n")
}

fn with_cut_note(mut text: String, more: Option<Cut>) -> String {
    match more {
        Some(Cut::Limit) => {
            text.push('\n');
            text.push_str(LIMIT_NOTE);
        }
        Some(Cut::Pages) => {
            text.push_str(&format!(
                "\nThe list is cut: the command reads at most {MAX_PAGES} pages of the server."
            ));
        }
        None => {}
    }
    text
}

pub fn labels_text(value: &Value) -> String {
    scalar(value)
}

pub fn render_pending(value: &Value) -> String {
    let enrolments = value.get("enrolments").and_then(Value::as_i64).unwrap_or(0);
    let services = value.get("services").and_then(Value::as_i64).unwrap_or(0);
    let mut lines = vec![
        format!("Enrolments waiting for a code: {enrolments}"),
        format!("Service revisions waiting for approval: {services}"),
    ];
    if enrolments > 0 {
        lines.push(
            "Servers are approved by the code the agent prints: `jaunt admin enrolments approve CODE`."
                .to_owned(),
        );
    }
    if services > 0 {
        lines.push("List the services with `jaunt admin services ls --state pending`.".to_owned());
    }
    lines.join("\n")
}

pub fn render_node_list(value: &Value, rows: &[Value], more: Option<Cut>) -> String {
    let waiting = value
        .get("pending_enrolments")
        .and_then(Value::as_i64)
        .unwrap_or(0);
    let mut text = if rows.is_empty() {
        "No nodes.".to_owned()
    } else {
        let mut table = Table::new(&["ID", "NAME", "STATE", "CONNECTED", "LABELS", "AGENT"]);
        for node in rows {
            let state = if node.get("revoked").and_then(Value::as_bool) == Some(true) {
                "revoked".to_owned()
            } else {
                cell(node, "state")
            };
            table.push(vec![
                cell(node, "id"),
                cell(node, "name"),
                state,
                yes_no(node, "connected"),
                cell(node, "labels"),
                cell(node, "agent_version"),
            ]);
        }
        table.render()
    };
    if waiting > 0 {
        text.push_str(&format!(
            "\n{waiting} enrolments are waiting for a code: `jaunt admin enrolments approve CODE`."
        ));
    }
    with_cut_note(text, more)
}

pub fn render_node_detail(node: &Value, services: &[Value], more: Option<Cut>) -> String {
    let mut text = pairs(&[
        ("ID", cell(node, "id")),
        ("Name", cell(node, "name")),
        ("Hostname", cell(node, "hostname")),
        ("State", cell(node, "state")),
        ("Revoked", yes_no(node, "revoked")),
        ("Connected", yes_no(node, "connected")),
        ("Connected since", when(node, "connected_since")),
        ("Labels", cell(node, "labels")),
        ("Agent", cell(node, "agent_version")),
        ("SSH enabled", yes_no(node, "ssh_enabled")),
        ("Creates accounts", yes_no(node, "creates_accounts")),
        ("Certificates", nested(node, "certificates", "state")),
        ("Approved by", cell(node, "approved_by")),
        ("Created", when(node, "created_at")),
        ("Removed", when(node, "removed_at")),
        ("TLS key sha256", cell(node, "tls_spki_sha256")),
        ("SSH host key", cell(node, "ssh_host_key_fingerprint")),
        ("Sessions open", nested(node, "sessions", "open")),
        ("Sessions 24h", nested(node, "sessions", "last_24h")),
    ]);
    text.push_str("\n\nServices on this node:\n");
    if services.is_empty() {
        text.push_str("none");
    } else {
        text.push_str(&service_table(services).render());
    }
    if more.is_some() {
        text.push_str(&format!(
            "\nMore services exist than the {} shown: list them with `jaunt admin services ls --node {} --limit N`.",
            services.len(),
            cell(node, "id")
        ));
    }
    text
}

fn grant_details(entry: &Value) -> String {
    let Some(object) = entry.as_object() else {
        return NONE_SHOWN.to_owned();
    };
    let details: Vec<String> = object
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "role" | "users" | "groups"))
        .map(|(key, value)| format!("{}={}", printable(key), scalar(value)))
        .collect();
    if details.is_empty() {
        NONE_SHOWN.to_owned()
    } else {
        details.join(" ")
    }
}

fn access_table(entries: &[Value]) -> String {
    if entries.is_empty() {
        return "none".to_owned();
    }
    let mut table = Table::new(&["ROLE", "USERS", "GROUPS", "DETAILS"]);
    for entry in entries {
        table.push(vec![
            cell(entry, "role"),
            cell(entry, "users"),
            cell(entry, "groups"),
            grant_details(entry),
        ]);
    }
    table.render()
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

pub fn render_access(value: &Value) -> String {
    let (allowed_key, name_key) = if value.get("allows").is_some() {
        ("allows", "name")
    } else {
        ("roles", "node_name")
    };
    let mut text = pairs(&[
        ("Resource", cell(value, name_key)),
        ("Labels", cell(value, "labels")),
        ("Policy", cell(value, "policy_hash")),
        ("Policy loaded", when(value, "policy_loaded_at")),
    ]);
    text.push_str("\n\nAllowed by:\n");
    text.push_str(&access_table(array(value, allowed_key)));
    text.push_str("\n\nDenied by:\n");
    text.push_str(&access_table(array(value, "denies")));
    text
}

fn service_note(service: &Value) -> String {
    let mut notes = Vec::new();
    if service
        .get("replaces")
        .is_some_and(|value| !value.is_null())
    {
        notes.push("change waiting");
    }
    if service
        .get("conflict")
        .is_some_and(|value| !value.is_null())
    {
        notes.push("name taken");
    }
    if service.get("announced").and_then(Value::as_bool) == Some(false) {
        notes.push("withdrawn");
    }
    if notes.is_empty() {
        NONE_SHOWN.to_owned()
    } else {
        notes.join(", ")
    }
}

fn service_table(rows: &[Value]) -> Table {
    let mut table = Table::new(&[
        "ID", "KIND", "NAME", "STATE", "REV", "NODE", "LABELS", "NOTES",
    ]);
    for service in rows {
        let node = match service.get("node") {
            Some(node) if node.get("name").is_some_and(|name| !name.is_null()) => {
                cell(node, "name")
            }
            Some(node) => cell(node, "id"),
            None => NONE_SHOWN.to_owned(),
        };
        table.push(vec![
            cell(service, "id"),
            cell(service, "kind"),
            cell(service, "name"),
            cell(service, "state"),
            cell(service, "revision"),
            node,
            cell(service, "labels"),
            service_note(service),
        ]);
    }
    table
}

pub fn render_service_list(rows: &[Value], more: Option<Cut>) -> String {
    let text = if rows.is_empty() {
        "No services.".to_owned()
    } else {
        service_table(rows).render()
    };
    with_cut_note(text, more)
}

pub fn render_service_detail(service: &Value) -> String {
    let settings = service.get("settings").map_or_else(
        || NONE_SHOWN.to_owned(),
        |settings| printable(&settings.to_string()),
    );
    let mut text = pairs(&[
        ("ID", cell(service, "id")),
        ("Kind", cell(service, "kind")),
        ("Name", cell(service, "name")),
        ("State", cell(service, "state")),
        ("Revision", cell(service, "revision")),
        ("Node", nested(service, "node", "name")),
        ("Node ID", nested(service, "node", "id")),
        ("Node connected", nested(service, "node", "connected")),
        ("Announced", yes_no(service, "announced")),
        ("Labels", cell(service, "labels")),
        ("Announced labels", cell(service, "announced_labels")),
        ("Settings", settings),
        ("Address hint", cell(service, "address_hint")),
        ("Approved by", cell(service, "approved_by")),
        ("Approved at", when(service, "approved_at")),
        ("Created", when(service, "created_at")),
        ("Last seen", when(service, "last_seen_at")),
        ("Sessions open", nested(service, "sessions", "open")),
        ("Sessions 24h", nested(service, "sessions", "last_24h")),
    ]);
    if let Some(replaces) = service.get("replaces").filter(|value| !value.is_null()) {
        text.push_str(&format!(
            "\nReplaces revision {} (labels {})",
            cell(replaces, "revision"),
            cell(replaces, "labels")
        ));
    }
    if let Some(conflict) = service.get("conflict").filter(|value| !value.is_null()) {
        text.push_str(&format!(
            "\nName taken by node {} ({})",
            cell(conflict, "node_name"),
            cell(conflict, "node_id")
        ));
    }
    text
}

pub fn render_revisions(value: &Value) -> String {
    let revisions = array(value, "revisions");
    if revisions.is_empty() {
        return "No revisions.".to_owned();
    }
    let mut table = Table::new(&[
        "REV",
        "STATE",
        "LABELS",
        "ADDRESS",
        "DECIDED BY",
        "DECIDED AT",
        "ID",
    ]);
    for revision in revisions {
        table.push(vec![
            cell(revision, "revision"),
            cell(revision, "state"),
            cell(revision, "labels"),
            cell(revision, "address_hint"),
            cell(revision, "decided_by"),
            when(revision, "decided_at"),
            cell(revision, "id"),
        ]);
    }
    table.render()
}

pub fn render_lookup(value: &Value) -> String {
    let empty = Value::Null;
    let enrolment = value.get("enrolment").unwrap_or(&empty);
    pairs(&[
        ("ID", cell(enrolment, "id")),
        ("Node name", cell(enrolment, "name")),
        ("Hostname", cell(enrolment, "hostname")),
        ("Labels", cell(enrolment, "labels")),
        ("Peer address", cell(enrolment, "peer_addr")),
        ("Source network", cell(enrolment, "source_network")),
        ("Agent version", cell(enrolment, "agent_version")),
        ("TLS key sha256", cell(enrolment, "tls_key_sha256")),
        ("SSH host key", cell(enrolment, "ssh_host_key_fingerprint")),
        ("Replaces a node", yes_no(enrolment, "replace_existing")),
        ("Requested", when(enrolment, "requested_at")),
        ("Expires", when(enrolment, "expires_at")),
    ])
}

fn join_scope(scope: &JoinTokenScope) -> String {
    match scope {
        JoinTokenScope::Exact(name) => printable(name),
        JoinTokenScope::Prefix(prefix) => format!("{}*", printable(prefix)),
    }
}

fn join_labels(token: &JoinTokenView) -> String {
    if token.labels.is_empty() {
        return NONE_SHOWN.to_owned();
    }
    token
        .labels
        .iter()
        .map(|(key, value)| format!("{}={}", printable(key), printable(value)))
        .collect::<Vec<_>>()
        .join(",")
}

fn join_services(token: &JoinTokenView) -> String {
    if token.services.is_empty() {
        NONE_SHOWN.to_owned()
    } else {
        printable(&service_allowances_text(&token.services))
    }
}

pub fn render_join_token_list(list: &JoinTokenList, more: Option<Cut>) -> String {
    if list.join_tokens.is_empty() {
        return "No join tokens.".to_owned();
    }
    let mut table = Table::new(&[
        "ID",
        "NODE",
        "LABELS",
        "SERVICES",
        "STATE",
        "USES",
        "EXPIRES",
        "CREATED BY",
    ]);
    for token in &list.join_tokens {
        table.push(vec![
            printable(&token.id),
            join_scope(&token.scope),
            join_labels(token),
            join_services(token),
            token.state.as_str().to_owned(),
            format!("{}/{}", token.uses_left, token.max_uses),
            format_local(token.expires_at),
            printable(&token.created_by),
        ]);
    }
    with_cut_note(table.render(), more)
}

pub fn render_join_token_detail(detail: &JoinTokenDetail) -> String {
    let token = &detail.token;
    let mut text = pairs(&[
        ("ID", printable(&token.id)),
        ("Node", join_scope(&token.scope)),
        ("Labels", join_labels(token)),
        ("Services", join_services(token)),
        ("State", token.state.as_str().to_owned()),
        (
            "Uses left",
            format!("{}/{}", token.uses_left, token.max_uses),
        ),
        ("Allow replace", token.allow_replace.to_string()),
        ("Expires", format_local(token.expires_at)),
        ("Created by", printable(&token.created_by)),
        ("Created", format_local(token.created_at)),
        (
            "Revoked",
            token
                .revoked_at
                .map_or_else(|| NONE_SHOWN.to_owned(), format_local),
        ),
    ]);
    text.push_str("\n\nNodes enrolled with it:\n");
    if detail.nodes.is_empty() {
        text.push_str("none");
    } else {
        let mut table = Table::new(&["ID", "NAME", "STATE", "ENROLLED"]);
        for node in &detail.nodes {
            table.push(vec![
                printable(&node.id),
                printable(&node.name),
                printable(&node.state),
                format_local(node.created_at),
            ]);
        }
        text.push_str(&table.render());
    }
    if detail.nodes_truncated {
        text.push_str("\nOnly part of the node list is shown.");
    }
    text
}

pub fn created_summary(token: &JoinTokenView) -> String {
    format!(
        "Created join token {} for {}; {} uses; labels {}; services {}; expires {}.",
        printable(&token.id),
        join_scope(&token.scope),
        token.max_uses,
        join_labels(token),
        join_services(token),
        format_local(token.expires_at)
    )
}

pub fn render_resources(value: &Value, rows: &[Value], more: Option<Cut>) -> String {
    let mut text = if rows.is_empty() {
        "No resources.".to_owned()
    } else {
        let mut table = Table::new(&["KIND", "NAME", "ID", "STATE", "HOST", "LABELS", "FLAGS"]);
        for row in rows {
            let host = match row.get("host") {
                Some(host) if !host.is_null() => cell(host, "name"),
                _ => cell(row, "hostname"),
            };
            table.push(vec![
                cell(row, "kind"),
                cell(row, "name"),
                cell(row, "id"),
                cell(row, "state"),
                host,
                cell(row, "labels"),
                cell(row, "flags"),
            ]);
        }
        table.render()
    };
    if let Some(counts) = value.get("counts").filter(|counts| counts.is_object()) {
        text.push_str(&format!("\nCounts: {}", scalar(counts).replace(',', " ")));
    }
    if value.get("truncated").and_then(Value::as_bool) == Some(true) {
        text.push_str("\nThe server cut the inventory: some resources are not shown.");
    }
    with_cut_note(text, more)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddConfigFormat {
    Shell,
    Json,
    Helm,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AddConfigError {
    #[error("the server's answer lacks the {0} the command prints")]
    Missing(&'static str),
    #[error("the server sent a value with control or invisible characters")]
    Unsafe,
}

fn plain(value: &str) -> Result<&str, AddConfigError> {
    if printable(value) != value {
        Err(AddConfigError::Unsafe)
    } else {
        Ok(value)
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn text_field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key).and_then(Value::as_str)
}

pub fn render_add_config(value: &Value, format: AddConfigFormat) -> Result<String, AddConfigError> {
    let server = plain(text_field(value, "server").ok_or(AddConfigError::Missing("server"))?)?;
    let pin = plain(text_field(value, "ca_pin").ok_or(AddConfigError::Missing("ca_pin"))?)?;
    let domain = text_field(value, "services_domain")
        .map(plain)
        .transpose()?;
    match format {
        AddConfigFormat::Json => Ok(value.to_string()),
        AddConfigFormat::Shell => {
            let mut lines = vec![
                format!("JAUNT_SERVER={}", shell_quote(server)),
                format!("JAUNT_CA_PIN={}", shell_quote(pin)),
            ];
            if let Some(domain) = domain {
                lines.push(format!("JAUNT_SERVICES_DOMAIN={}", shell_quote(domain)));
            }
            Ok(lines.join("\n"))
        }
        AddConfigFormat::Helm => Ok([("server", server), ("caPin", pin)]
            .iter()
            .map(|(key, value)| format!("{key}: {}", Value::String((*value).to_owned())))
            .collect::<Vec<_>>()
            .join("\n")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::{AddConfigFormat, Table, render_add_config, render_node_list};

    #[test]
    fn a_table_pads_columns_and_never_pads_the_last_one() {
        let mut table = Table::new(&["ID", "NAME"]);
        table.push(vec!["a".to_owned(), "web-01".to_owned()]);
        table.push(vec!["long-id".to_owned(), "x".to_owned()]);
        assert_eq!(table.render(), "ID       NAME\na        web-01\nlong-id  x");
    }

    #[test]
    fn terminal_controls_from_the_server_never_reach_the_output() {
        let nodes = json!({"nodes": [{
            "id": "n1", "name": "web\u{1b}[2J", "state": "active", "revoked": false,
            "connected": true, "labels": {"env": "p\u{1b}"}, "agent_version": null
        }]});
        let rows = nodes["nodes"].as_array().unwrap();
        let text = render_node_list(&nodes, rows, None);
        assert!(!text.contains('\u{1b}'), "{text}");
        assert!(text.contains("web?[2J"));
    }

    #[test]
    fn add_config_values_are_quoted_for_the_shell_and_for_yaml() {
        let body = json!({
            "server": "https://jaunt.example", "ca_pin": "sha256:ab",
            "services_domain": "it's.example", "apt_repo": null
        });
        assert_eq!(
            render_add_config(&body, AddConfigFormat::Shell).unwrap(),
            "JAUNT_SERVER='https://jaunt.example'\nJAUNT_CA_PIN='sha256:ab'\nJAUNT_SERVICES_DOMAIN='it'\\''s.example'"
        );
        assert_eq!(
            render_add_config(&body, AddConfigFormat::Helm).unwrap(),
            "server: \"https://jaunt.example\"\ncaPin: \"sha256:ab\""
        );
        for hostile in [
            "a\nb",
            "a\u{202e}b",
            "a\u{2028}b",
            "a\u{200b}b",
            "a\u{feff}b",
        ] {
            let body = json!({"server": hostile, "ca_pin": "x", "services_domain": null});
            assert!(
                render_add_config(&body, AddConfigFormat::Shell).is_err(),
                "{hostile:?}"
            );
            assert!(
                render_add_config(&body, AddConfigFormat::Helm).is_err(),
                "{hostile:?}"
            );
        }
        assert!(render_add_config(&json!({"server": "s"}), AddConfigFormat::Shell).is_err());
    }
}
