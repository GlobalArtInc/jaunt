use std::path::PathBuf;
use std::process::Output;

use jaunt::agent::SshAgent;
use tempfile::TempDir;

use crate::agent::login_with;
use crate::cli::base_command;
use crate::support::{AdminReply, Behavior, FakeServer, SeenRequest, serial_section};

pub const JOIN_SECRET: &str = "jt1.AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";
pub const INTENT: &str = "intent-secret-value-0123456789";
pub const SIGNED_HEADERS: [&str; 4] = [
    "jaunt-certificate",
    "content-digest",
    "signature-input",
    "signature",
];

pub const PENDING: &str = r#"{"enrolments":2,"services":1}"#;
pub const NODES: &str = r#"{"nodes":[{"id":"n-1","name":"web-01","hostname":"h","labels":{"env":"prod"},"state":"active","revoked":false,"connected":true,"agent_version":"1.0"}],"next":null,"pending_enrolments":2}"#;
pub const NODE: &str = r#"{"id":"n-1","name":"web-01","hostname":"h","labels":{"env":"prod"},"state":"active","revoked":false,"connected":true,"agent_version":"1.0","tls_spki_sha256":"aa","ssh_host_key_fingerprint":"SHA256:xx","sessions":{"open":2,"last_24h":5}}"#;
pub const ACCESS: &str = r#"{"node_id":"n-1","node_name":"web-01","labels":{},"policy_hash":"abc","policy_loaded_at":1700000000,"roles":[{"role":"ops","users":[],"groups":["ops"],"logins":["root"],"port_forwarding":true}],"denies":[]}"#;
pub const LOOKUP: &str = r#"{"enrolment":{"id":"e-1","name":"web-02","labels":{},"hostname":"web-02.lan","peer_addr":"10.0.0.5:4000","source_network":"10.0.0.0/24","agent_version":"1.0","requested_at":1700000000,"expires_at":1700000900,"tls_key_sha256":"aabbcc","ssh_host_key_fingerprint":"SHA256:xyz","replace_existing":false},"intent":"intent-secret-value-0123456789","intent_expires_at":1700000300}"#;
pub const APPROVED: &str = r#"{"enrolment_id":"e-1","node":{"id":"n-2","name":"web-02"},"labels":{"env":"prod"},"replaced":null}"#;
pub const REJECTED: &str = r#"{"enrolment_id":"e-1","name":"web-02"}"#;
const SERVICE_FIELDS: &str = r#""id":"s-1","node":{"id":"n-1","name":"web-01","active":true,"connected":true},"kind":"kubernetes","name":"prod-eu","state":"pending","revision":1,"announced":true,"labels":{"env":"prod"},"announced_labels":{},"settings":{},"address_hint":null"#;
pub const JOIN_VIEW: &str = r#""id":"j-1","scope":{"prefix":"web-"},"labels":{"env":"prod"},"state":"active","max_uses":5,"uses_left":4,"expires_at":1700003600,"allow_replace":false,"services":[{"kind":"kubernetes","name":"prod-eu","labels":{"env":"prod"}}],"created_by":"signed:u","created_at":1700000000,"revoked_at":null"#;
pub const RESOURCES: &str = r#"{"resources":[{"kind":"server","name":"web-01","labels":{},"state":"connected","connect":null,"id":"n-1","hostname":"h","flags":[]}],"counts":{"all":1,"server":1,"kubernetes":0,"postgres":0,"tcp":0},"next":null,"truncated":false}"#;
pub const ADD_CONFIG: &str = r#"{"server":"https://jaunt.example","ca_pin":"sha256:abcd","services_domain":"svc.example","apt_repo":null}"#;

pub const REVOCATION: &str = r#""id":"r-1","kind":"user","subject":"u-1","reason":"left the company","created_at":1700000000,"created_by":"signed:u-9""#;
pub const SESSION_FIELDS: &str = r#""id":"s-1","state":"active","user_id":"u-1","user_email":"ann@example.com","node_id":"n-1","node_name":"web-01","login":"root","created_at":1700000000,"authorized_at":1700000001,"ended_at":null,"end_reason":null,"exit_status":null,"bytes_in":10,"bytes_out":20,"recording":"complete","origin":"ssh","audit_incomplete":false,"target":null,"parent_session_id":null,"kind":"ssh","service_id":null,"service":null,"db_user":null,"db_name":null"#;
pub const AUDIT_EVENT: &str = r#"{"v":1,"id":"e-1","type":"session.start","time":"2023-11-14T22:13:20.000Z","actor":"u-1","node":"n-1","session_id":"s-1","fields":{"login":"root","serial":7}}"#;
pub const PREVIEW: &str = r#"{"kind":"kubernetes","name":"prod-eu","labels":{"env":"prod"},"policy_hash":"abc","policy_loaded_at":1700000000,"allows":[{"role":"ops","users":["ann@example.com"],"groups":["ops"],"admin":[],"kube_users":["view"],"kube_groups":[],"record_exec":false,"record_input":false}],"denies":[{"role":"no-prod","users":[],"groups":["contractors"],"kube_users":null,"kube_groups":["admins"]}]}"#;
pub const CA: &str = r#"{"version":1,"user":{"keys":[{"state":"active","fingerprint":"aa11"},{"state":"next","fingerprint":"bb22"}],"trust_id":"t-1","nodes":{"current":3,"behind":1,"offline":0,"behind_names":["web-02"],"offline_names":[]},"old_certificates":{"count":2,"nearest_valid_before":1700000000,"farthest_valid_before":1700003600},"steps":[{"step":"promote","allowed":false,"reasons":["1 node behind"],"line":"promote: blocked: 1 node behind"}]},"host":{"keys":[{"state":"active","fingerprint":"cc33"}],"trust_id":"t-2","old_host_trust_certificates":{"count":0,"nearest_valid_before":null,"farthest_valid_before":null},"nodes_on_previous_host_keys":{"count":0,"names":[]},"steps":[]}}"#;
pub const REJECTIONS: &str = r#"{"rejections":[{"id":"x-1","kind":"kubernetes","name":"prod-eu","labels":{"env":"prod"},"address_hint":null,"settings":{},"rejected_by":"signed:u-9","rejected_at":1700000000,"last_announced_at":1700000100,"current":true}],"next":null}"#;

pub fn revocations() -> String {
    format!(r#"{{"revocations":[{{{REVOCATION}}}],"next":null}}"#)
}

pub fn revoked(created: bool, terminated: u32) -> String {
    format!(
        r#"{{"revocation":{{{REVOCATION}}},"created":{created},"terminated_sessions":{terminated}}}"#
    )
}

pub fn sessions() -> String {
    format!(r#"{{"sessions":[{{{SESSION_FIELDS}}}],"next":null}}"#)
}

pub fn session_detail() -> String {
    format!(
        r#"{{{SESSION_FIELDS},"serial":7,"expires_at":1700040000,"max_duration_secs":43200,"client_addr":"203.0.113.9"}}"#
    )
}

pub fn audit_page(events: &[String], next: Option<&str>) -> String {
    let next = next.map_or_else(|| "null".to_owned(), |cursor| format!("\"{cursor}\""));
    format!(
        r#"{{"events":[{}],"next_cursor":{next}}}"#,
        events.join(",")
    )
}

pub fn service_list() -> String {
    format!(r#"{{"services":[{{{SERVICE_FIELDS}}}],"next":null}}"#)
}

pub fn service_rows(count: usize, next: Option<&str>) -> String {
    let rows = vec![format!("{{{SERVICE_FIELDS}}}"); count].join(",");
    let next = next.map_or_else(|| "null".to_owned(), |cursor| format!("\"{cursor}\""));
    format!(r#"{{"services":[{rows}],"next":{next}}}"#)
}

pub fn service_detail() -> String {
    format!(r#"{{{SERVICE_FIELDS},"sessions":{{"open":0,"last_24h":3}}}}"#)
}

pub fn service_decided() -> String {
    format!(r#"{{"service":{{{SERVICE_FIELDS}}}}}"#)
}

pub fn revisions() -> String {
    r#"{"service_id":"s-1","revisions":[{"id":"r-1","revision":1,"state":"pending","labels":{},"announced_labels":{},"settings":{},"address_hint":null,"decided_by":null,"decided_at":null,"created_at":1}]}"#.to_owned()
}

pub fn service_access() -> String {
    r#"{"service_id":"s-1","kind":"kubernetes","name":"prod-eu","labels":{},"policy_hash":"abc","policy_loaded_at":null,"allows":[{"role":"ops","users":[],"groups":["ops"],"admin":[],"kube_users":[],"kube_groups":["view"]}],"denies":[]}"#.to_owned()
}

pub fn join_tokens() -> String {
    format!(r#"{{"join_tokens":[{{{JOIN_VIEW}}}],"next":null}}"#)
}

pub fn join_detail() -> String {
    format!(
        r#"{{{JOIN_VIEW},"nodes":[{{"id":"n-2","name":"web-02","state":"active","created_at":1700000100}}],"nodes_truncated":false}}"#
    )
}

pub fn join_created() -> String {
    format!(r#"{{{JOIN_VIEW},"secret":"{JOIN_SECRET}"}}"#)
}

pub fn removed_node() -> String {
    r#"{"id":"n-1","name":"web-01","state":"removed","removed_at":1,"sessions_closed":2}"#
        .to_owned()
}

pub fn standard_replies() -> Vec<AdminReply> {
    let ok = |method, path: &str, body: &str| AdminReply::new(method, path, 200, body);
    vec![
        ok("GET", "/v1/admin/pending", PENDING),
        ok("GET", "/v1/admin/nodes", NODES),
        ok("GET", "/v1/admin/nodes/n-1", NODE),
        ok("GET", "/v1/admin/nodes/n-1/access", ACCESS),
        ok("DELETE", "/v1/admin/nodes/n-1", &removed_node()),
        ok("POST", "/v1/admin/enrolments/lookup", LOOKUP),
        ok("POST", "/v1/admin/enrolments/e-1/approve", APPROVED),
        ok("POST", "/v1/admin/enrolments/e-1/reject", REJECTED),
        ok("GET", "/v1/admin/services", &service_list()),
        ok("GET", "/v1/admin/services/s-1", &service_detail()),
        ok("GET", "/v1/admin/services/s-1/revisions", &revisions()),
        ok("GET", "/v1/admin/services/s-1/access", &service_access()),
        ok("POST", "/v1/admin/services/s-1/approve", &service_decided()),
        ok("POST", "/v1/admin/services/s-1/reject", &service_decided()),
        ok("DELETE", "/v1/admin/services/s-1", &service_decided()),
        ok("GET", "/v1/admin/join-tokens", &join_tokens()),
        ok("GET", "/v1/admin/join-tokens/j-1", &join_detail()),
        AdminReply::new("POST", "/v1/admin/join-tokens", 201, &join_created()),
        AdminReply::new("DELETE", "/v1/admin/join-tokens/j-1", 204, ""),
        ok("GET", "/v1/admin/resources", RESOURCES),
        ok("GET", "/v1/admin/add-config", ADD_CONFIG),
        ok("GET", "/v1/admin/revocations", &revocations()),
        AdminReply::new("POST", "/v1/admin/revocations", 201, &revoked(true, 2)),
        AdminReply::new("DELETE", "/v1/admin/revocations/r-1", 204, ""),
        ok("GET", "/v1/admin/sessions", &sessions()),
        ok("GET", "/v1/admin/sessions/s-1", &session_detail()),
        AdminReply::new("POST", "/v1/admin/sessions/s-1/terminate", 204, ""),
        ok(
            "GET",
            "/v1/admin/audit",
            &audit_page(&[AUDIT_EVENT.to_owned()], None),
        ),
        ok("POST", "/v1/admin/access/preview", PREVIEW),
        ok("GET", "/v1/admin/ca", CA),
        ok("GET", "/v1/admin/service-rejections", REJECTIONS),
        ok(
            "DELETE",
            "/v1/admin/service-rejections/x-1",
            r#"{"requested":"s-1"}"#,
        ),
    ]
}

pub struct Harness {
    pub server: FakeServer,
    pub home: PathBuf,
    _root: TempDir,
}

pub fn signed_in(replies: Vec<AdminReply>) -> Harness {
    let server = FakeServer::start(Behavior {
        admin_replies: replies,
        ..Behavior::default()
    });
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("state");
    login_with(&server, &home, &SshAgent::new(None));
    Harness {
        server,
        home,
        _root: root,
    }
}

pub fn run(harness: &Harness, args: &[&str]) -> Output {
    let _serial = serial_section();
    base_command(&harness.home)
        .arg("admin")
        .args(args)
        .output()
        .unwrap()
}

pub fn calls(harness: &Harness) -> Vec<SeenRequest> {
    harness.server.seen(|seen| seen.admin_calls.clone())
}

pub fn shape(request: &SeenRequest) -> (String, String, String) {
    (
        request.method.clone(),
        request.path.clone(),
        request.query.clone().unwrap_or_default(),
    )
}
