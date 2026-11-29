export const NOW = Math.floor(Date.now() / 1000);

export const HOSTILE = {
  tag: '<img src=x onerror="window.__pwned=1">',
  quote: '"><script>window.__pwned=1</script>',
  rtl: "evil‮gpj.exe‬",
  control: "bell\u0007null\u0000esc\u001b[31m",
  long: "A".repeat(100_000),
  link: "javascript:alert(1)",
};

export function session(permissions, extra = {}) {
  return {
    user_id: "u-alice",
    email: "alice@example.com",
    display_name: null,
    groups: ["ops"],
    permissions,
    expires_at: NOW + 28_800,
    csrf_token: "csrf-token-one",
    ...extra,
  };
}

export const ALL = ["nodes.approve", "sessions.read", "recordings.read", "revocations.write", "audit.read"];
export const WITH_POLICY = [...ALL, "policy.read"];

export function node(overrides = {}) {
  return {
    id: "n-web-01",
    name: "web-01",
    hostname: "web-01.example.com",
    labels: { env: "prod", team: "web" },
    state: "active",
    revoked: false,
    connected: true,
    connected_since: NOW - 3600,
    agent_version: "0.4.2",
    certificates: { state: "delivered", x509_expires_at: NOW + 5 * 86400, ssh_host_expires_at: NOW + 4 * 86400 },
    approved_by: "alice@example.com",
    created_at: NOW - 30 * 86400,
    removed_at: null,
    ...overrides,
  };
}

export function nodeDetail(overrides = {}) {
  return {
    ...node(),
    tls_spki_sha256: "SHA256:q3Nf0ZyKc1v8xXK2mB9oA7tPq1Lw5eRZ0cYjH4uD2sE",
    ssh_host_key_fingerprint: "SHA256:Vd8kP2rL0tQx7mN4bWc9eYhJ3sAf6uGz1oKiR5nTqXw",
    sessions: { open: 2, last_24h: 7 },
    ...overrides,
  };
}

export function access() {
  return {
    node_id: "n-web-01",
    node_name: "web-01",
    labels: { env: "prod" },
    policy_hash: "3f9c2e1a",
    policy_loaded_at: NOW - 600,
    roles: [
      { role: "prod-ops", users: ["alice@example.com"], groups: ["infra-admins"], logins: ["deploy"], port_forwarding: false, record_input: false, admin: ["sessions.read"] },
    ],
  };
}

export function sessionRow(overrides = {}) {
  return {
    id: "5b1c0a42-aaaa-bbbb-cccc-111122223333",
    state: "active",
    user_id: "u-alice",
    user_email: "alice@example.com",
    node_id: "n-web-01",
    node_name: "web-01",
    login: "deploy",
    created_at: NOW - 600,
    authorized_at: NOW - 599,
    ended_at: null,
    end_reason: null,
    exit_status: null,
    bytes_in: 2048,
    bytes_out: 1_500_000,
    ...overrides,
  };
}

export function sessionDetail(overrides = {}) {
  return { ...sessionRow(), serial: "4242", expires_at: NOW + 120, max_duration_secs: 3600, client_addr: "203.0.113.9:51022", ...overrides };
}

export function revocation(overrides = {}) {
  return { id: "r-1", kind: "user", subject: "u-mallory", reason: "Left the company", created_at: NOW - 86400, created_by: "web:u-alice", ...overrides };
}

export function auditEvent(overrides = {}) {
  return {
    v: 1,
    id: "ev-1",
    type: "admin.node.approved",
    time: "2026-11-24T10:15:30.123Z",
    actor: "u-alice",
    node: "n-web-01",
    session_id: "5b1c0a42",
    policy_hash: "3f9c2e1a",
    fields: { name: "web-01", replaced: false, labels_count: 2 },
    ...overrides,
  };
}

export function lookup(overrides = {}) {
  return {
    enrolment: {
      id: "e-1",
      name: "web-03",
      labels: { env: "prod", team: "web" },
      hostname: "ip-10-0-3-17",
      peer_addr: "203.0.113.24:40022",
      source_network: "203.0.113.0/24",
      agent_version: "0.4.2",
      requested_at: NOW - 120,
      expires_at: NOW + 780,
      tls_key_sha256: "SHA256:q3Nf0ZyKc1v8xXK2mB9oA7tPq1Lw5eRZ0cYjH4uD2sE",
      ssh_host_key_fingerprint: "SHA256:Vd8kP2rL0tQx7mN4bWc9eYhJ3sAf6uGz1oKiR5nTqXw",
      replace_existing: false,
      ...overrides,
    },
    intent: "intent-opaque-1",
    intent_expires_at: NOW + 300,
  };
}

export const SESSION_ID = "5b1c0a42-aaaa-bbbb-cccc-111122223333";

export function recordingManifest(overrides = {}) {
  return {
    state: "complete",
    kind: "shell",
    chunks: 3,
    raw_bytes: 4096,
    incomplete: false,
    salvaged: false,
    input_recorded: false,
    dropped_chunks: 0,
    has_cast: true,
    started_at: NOW - 600,
    ended_at: NOW - 300,
    command: null,
    playback_limit_bytes: 64 * 1024 * 1024,
    ...overrides,
  };
}

export function castLines(...events) {
  return new TextEncoder().encode(['{"version":2,"width":80,"height":24,"timestamp":1700000000}', ...events.map((event) => (typeof event === "string" ? event : JSON.stringify(event)))].join("\n") + "\n");
}

export function resourceRow(overrides = {}) {
  return {
    kind: "server",
    id: "n-web-01",
    name: "web-01",
    labels: { env: "prod", role: "web" },
    state: "connected",
    revoked: false,
    host: null,
    hostname: "web-01.internal",
    address_hint: null,
    last_seen_at: NOW,
    flags: [],
    in_sync: null,
    rejection_id: null,
    connect: { logins: ["deploy"] },
    ...overrides,
  };
}

export function serviceRow(kind, overrides = {}) {
  const defaults = {
    tcp: { id: "s-tcp", name: "internal-wiki", hostname: null, address_hint: "192.0.2.41:8080", connect: {} },
    postgres: { id: "s-pg", name: "lk-ru-prod", hostname: null, address_hint: "192.0.2.15:5432", connect: { db_users: ["app", "readonly"], db_names: ["lk", "lk_archive"] } },
    kubernetes: { id: "s-kube", name: "prod-eu", hostname: null, address_hint: null, connect: { kube_groups: ["view", "deploy"] } },
  }[kind];
  return resourceRow({ kind, host: { id: "n-db-01", name: "db-01" }, in_sync: true, ...defaults, ...overrides });
}

export function rejectedRow(kind, overrides = {}) {
  return serviceRow(kind, { id: "rj-1", rejection_id: "rj-1", state: "rejected", in_sync: null, connect: null, flags: [], ...overrides });
}

export function rejection(kind, overrides = {}) {
  const detail = serviceDetail(kind);
  return {
    id: "rj-1",
    kind,
    name: detail.name,
    labels: { env: "prod", team: "lk" },
    address_hint: detail.address_hint,
    settings: detail.settings,
    rejected_by: "alice@example.com",
    rejected_at: NOW - 3600,
    last_announced_at: NOW - 120,
    current: true,
    ...overrides,
  };
}

export function personRow(row) {
  const { id: _id, revoked: _revoked, host: _host, hostname: _hostname, address_hint: _address, last_seen_at: _seen, flags: _flags, in_sync: _sync, rejection_id: _rejection, ...rest } = row;
  return rest;
}

export function resourcesAnswer(rows, extra = {}) {
  const counts = { all: rows.length, server: 0, kubernetes: 0, postgres: 0, tcp: 0 };
  for (const row of rows) {
    counts[row.kind] += 1;
  }
  return { resources: rows, counts, next: null, truncated: false, ...extra };
}

export function serviceDetail(kind, overrides = {}) {
  const settings = {
    tcp: { idle_timeout_secs: 3600 },
    postgres: { tls: { ca_file: "/etc/jaunt/pg-ca.pem", server_name: "lk-ru-prod-01" }, audit: { queries: "text", max_query_bytes: 4096 } },
    kubernetes: { api: "in-cluster", audit: "mutating" },
  }[kind];
  const names = { tcp: "grafana", postgres: "lk-ru-prod", kubernetes: "prod-eu" };
  return {
    id: "s-1",
    node: { id: "n-db-01", name: "db-01", active: true, connected: true },
    kind,
    name: names[kind],
    state: "approved",
    revision: 3,
    announced: true,
    in_sync: true,
    labels: { env: "prod", team: "lk" },
    announced_labels: { env: "prod", team: "lk" },
    settings,
    address_hint: kind === "kubernetes" ? null : "192.0.2.15:5432",
    approved_by: "alice@example.com",
    approved_at: NOW - 86400,
    created_at: NOW - 90000,
    last_seen_at: NOW - 60,
    replaces: null,
    conflict: null,
    sessions: { open: 2, last_24h: 14 },
    ...overrides,
  };
}

export function revision(kind, overrides = {}) {
  const detail = serviceDetail(kind);
  return {
    id: "s-1",
    revision: 3,
    state: "approved",
    labels: detail.labels,
    announced_labels: detail.labels,
    settings: detail.settings,
    address_hint: detail.address_hint,
    decided_by: "alice@example.com",
    decided_at: NOW - 86400,
    closed_by: null,
    closed_at: null,
    outcome: null,
    created_at: NOW - 90000,
    ...overrides,
  };
}

export function allowFor(kind, overrides = {}) {
  const extra = {
    tcp: {},
    postgres: { db_users: ["app"], db_names: ["lk"] },
    kubernetes: { kube_users: ["{username}"], kube_groups: ["view"], record_exec: true, record_input: false },
  }[kind];
  return { role: "ops", users: [], groups: ["ops"], admin: [], ...extra, ...overrides };
}

export function reachAnswer(kind, allows, denies = []) {
  return { kind, name: "x", labels: {}, policy_hash: "a1b2c3d", policy_loaded_at: NOW - 60, allows, denies };
}

export const TOKEN_ID = "5b0c0a3e-8d4f-4b1a-9c27-3f6e1d2a7b90";
export const SECRET = "jt1.QWERTYUIOPasdfghjklZXCVBNM0123456789_-abcde";
export const PIN = "sha256:" + "4f1c0b6e".repeat(8);

export const ADD_CONFIG = { server: "https://jaunt.example.com", ca_pin: PIN, services_domain: null, apt_repo: null };

export function joinToken(overrides = {}) {
  return {
    id: TOKEN_ID,
    scope: { prefix: "web-" },
    labels: { env: "prod", role: "web" },
    state: "active",
    max_uses: 3,
    uses_left: 3,
    expires_at: NOW + 3600,
    allow_replace: false,
    services: [],
    created_by: "web:u-alice",
    created_at: NOW - 60,
    revoked_at: null,
    ...overrides,
  };
}

export function joinTokenCreated(overrides = {}) {
  return { ...joinToken(overrides), secret: SECRET };
}

export function joinTokenDetail(overrides = {}, nodes = []) {
  return { ...joinToken(overrides), nodes, nodes_truncated: false };
}
