import { createServer } from "node:http";
import { randomBytes, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { createKubeBackend } from "./kube-stub.mjs";
import { createTerminalBackend } from "./terminal-stub.mjs";

const ASSETS = resolve(process.env.JAUNT_ASSETS || fileURLToPath(new URL("../../crates/jaunt-web/assets", import.meta.url)));
const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".ico": "image/x-icon", ".png": "image/png" };
const COOKIE = "jaunt_stub";

function now() {
  return Math.floor(Date.now() / 1000);
}

function seedNodes() {
  const t = now();
  const make = (index, name, labels, extra = {}) => ({
    id: "n-" + index,
    name,
    hostname: name + ".example.com",
    labels,
    state: "active",
    revoked: false,
    connected: true,
    connected_since: t - 3600 * (index + 1),
    agent_version: "0.4.2",
    certificates: { state: "delivered", x509_expires_at: t + 5 * 86400, ssh_host_expires_at: t + 4 * 86400 },
    approved_by: "alice@example.com",
    created_at: t - 30 * 86400,
    removed_at: null,
    tls_spki_sha256: "SHA256:q3Nf0ZyKc1v8xXK2mB9oA7tPq1Lw5eRZ0cYjH4uD2sE",
    ssh_host_key_fingerprint: "SHA256:Vd8kP2rL0tQx7mN4bWc9eYhJ3sAf6uGz1oKiR5nTqXw",
    ...extra,
  });
  return [
    make(1, "web-01", { env: "prod", team: "web" }),
    make(2, "web-02", { env: "prod", team: "web" }, { creates_accounts: true }),
    make(3, "db-01", { env: "prod", team: "data", tier: "primary" }),
    make(4, "db-replica-02", { env: "prod", team: "data" }, { connected: false, connected_since: null, certificates: { state: "delivered", x509_expires_at: t + 21 * 3600, ssh_host_expires_at: t + 21 * 3600 } }),
    make(5, "ci-runner-03", { env: "staging", team: "platform" }),
    make(6, "build-cache", { env: "dev", team: "platform" }, { connected: false, connected_since: null, revoked: true, certificates: { state: "delivered", x509_expires_at: t - 2 * 86400, ssh_host_expires_at: t - 2 * 86400 } }),
    make(7, "x".repeat(60) + "-very-long-node-name", { "a-very-long-label-key-for-testing": "value-" + "v".repeat(70) }, { hostname: "long-" + "h".repeat(70) + ".example.com" }),
    make(8, '<img src=x onerror="window.__pwned=1">', { '"><script>1</script>': "‮txt.exe" }),
    make(9, "queue-01", { env: "prod", team: "platform", service: "queue", region: "eu", tier: "gold" }),
    make(10, "cache-02", { env: "staging", team: "platform", service: "cache" }),
    make(11, "mail-01", { env: "prod", team: "comms" }, { connected: false, connected_since: null, certificates: { state: "pending" } }),
    make(12, "metrics-01", { env: "prod", team: "sre", service: "metrics", region: "us" }),
    make(13, "kube-prod-eu", { env: "prod" }, { ssh_enabled: false }),
  ];
}

export const LONG_NAME = "long-label-service-name-" + "x".repeat(35) + "-012";
const LONG_KEY = "k".repeat(63);
const LONG_VALUE = "a-very-long-label-value-" + "0123456789".repeat(3) + "012345678";

function seedServices() {
  const t = now();
  const record = (id, node_id, kind, name, revision, state, labels, extra = {}) => ({
    id,
    node_id,
    kind,
    name,
    revision,
    state,
    announced: true,
    in_sync: true,
    closed_by: null,
    closed_at: null,
    outcome: null,
    labels,
    announced_labels: labels,
    settings: kind === "tcp" ? { idle_timeout_secs: 3600 } : kind === "postgres" ? { tls: { ca_file: "/etc/jaunt/pg-ca.pem", server_name: name + "-01" }, audit: { queries: "text", max_query_bytes: 4096 } } : { api: "in-cluster", audit: "mutating" },
    address_hint: kind === "kubernetes" ? null : "192.0.2." + (10 + revision) + (kind === "postgres" ? ":5432" : ":8080"),
    approved_by: state === "pending" ? null : "alice@example.com",
    approved_at: state === "pending" ? null : t - 5 * 86400,
    created_at: t - 6 * 86400 + revision,
    last_seen_at: t - 60,
    ...extra,
  });
  return [
    record("s-wiki", "n-2", "tcp", "internal-wiki", 1, "approved", { team: "docs" }, { address_hint: "192.0.2.41:8080" }),
    record("s-analytics", "n-3", "postgres", "analytics", 1, "approved", { env: "prod", team: "data" }, { address_hint: "192.0.2.17:5432" }),
    record("s-lk-1", "n-3", "postgres", "lk-ru-prod", 1, "removed", { env: "prod", team: "lk-dev" }, { approved_by: null, approved_at: null, address_hint: "192.0.2.15:5432", created_at: t - 9 * 86400, closed_by: "bob@example.com", closed_at: t - 8 * 86400, outcome: "rejected" }),
    record("s-lk-2", "n-3", "postgres", "lk-ru-prod", 2, "removed", { env: "prod" }, { address_hint: "192.0.2.15:5432", created_at: t - 8 * 86400, closed_by: "alice@example.com", closed_at: t - 7 * 86400, outcome: "replaced" }),
    record("s-lk-3", "n-3", "postgres", "lk-ru-prod", 3, "approved", { env: "prod", team: "lk" }, { address_hint: "192.0.2.15:5432", created_at: t - 7 * 86400, in_sync: false }),
    record("s-lk-4", "n-3", "postgres", "lk-ru-prod", 4, "pending", { env: "prod", team: "platform", region: "ru" }, { address_hint: "192.0.2.15:5432", created_at: t - 600, settings: { tls: { ca_file: "/etc/jaunt/pg-ca.pem", server_name: "lk-ru-prod-01" }, audit: { queries: "digest", max_query_bytes: 4096 } } }),
    record("s-grafana", "n-1", "tcp", "grafana", 1, "pending", { team: "ops" }, { address_hint: "192.0.2.40:3000", created_at: t - 240 }),
    record("s-metabase-ok", "n-1", "tcp", "metabase", 1, "approved", { team: "data" }, { address_hint: "192.0.2.42:3000" }),
    record("s-metabase", "n-2", "tcp", "metabase", 1, "pending", { team: "data" }, { address_hint: "192.0.2.43:3000", created_at: t - 3600 }),
    record("s-prod-eu", "n-13", "kubernetes", "prod-eu", 1, "approved", { env: "prod", region: "eu" }),
    record("s-staging", "n-4", "kubernetes", "staging", 1, "approved", { env: "staging" }),
    record("s-billing", "n-3", "postgres", "billing-pg", 1, "approved", { env: "prod", team: "finance" }, { address_hint: "192.0.2.19:5432", in_sync: false }),
    record("s-reports", "n-3", "postgres", "reports", 1, "approved", { env: "prod", team: "finance" }, { address_hint: "192.0.2.18:5432" }),
    record("s-flow-approve", "n-1", "tcp", "flow-approve", 1, "pending", { team: "ops" }, { address_hint: "192.0.2.50:3000", created_at: t - 100 }),
    record("s-flow-reject", "n-1", "tcp", "flow-reject", 1, "pending", { team: "ops" }, { address_hint: "192.0.2.51:3000", created_at: t - 90 }),
    record("s-flow-remove", "n-1", "tcp", "flow-remove", 1, "approved", { team: "ops" }, { address_hint: "192.0.2.52:3000" }),
    record("s-long", "n-2", "tcp", LONG_NAME, 1, "pending", { [LONG_KEY]: LONG_VALUE, env: "dbstand" }, { address_hint: "192.0.2.77:3000", created_at: t - 30 }),
    record("s-hostile", "n-8", "tcp", '<img src=x onerror="window.__pwned=1">', 1, "approved", { '"><script>1</script>': "‮txt.exe" }, { address_hint: "‮evil.example:1" }),
  ];
}

function seedRejections() {
  const t = now();
  const make = (id, node_id, kind, name, labels, address_hint, extra = {}) => ({
    id,
    node_id,
    kind,
    name,
    labels,
    address_hint,
    settings: kind === "tcp" ? { idle_timeout_secs: 3600 } : { tls: { ca_file: "/etc/jaunt/pg-ca.pem", server_name: name + "-02" }, audit: { queries: "digest", max_query_bytes: 8192 } },
    rejected_by: "alice@example.com",
    rejected_at: t - 3600,
    last_announced_at: t - 90,
    current: true,
    ...extra,
  });
  return [
    make("rj-billing", "n-3", "postgres", "billing-pg", { env: "prod", team: "finance" }, "192.0.2.99:5432"),
    make("rj-metrics", "n-1", "tcp", "metrics-ui", { team: "ops" }, "192.0.2.60:3000"),
    make("rj-old-wiki", "n-3", "tcp", "old-wiki", { team: "docs" }, "192.0.2.61:8080", { rejected_at: t - 9 * 86400, last_announced_at: t - 8 * 86400, current: false, rejected_by: "bob@example.com" }),
    make("rj-hostile", "n-8", "tcp", '<img src=x onerror="window.__pwned=1">', { '"><script>1</script>': "‮txt.exe" }, "‮evil.example:1", { rejected_by: "<b>mallory</b>" }),
  ];
}

function seedTokens() {
  const t = now();
  const make = (id, scope, labels, extra = {}) => ({
    id,
    scope,
    labels,
    state: "active",
    max_uses: 3,
    uses_left: 3,
    expires_at: t + 3600,
    allow_replace: false,
    services: [],
    created_by: "web:u-alice",
    created_at: t - 3000,
    revoked_at: null,
    nodes: [],
    ...extra,
  });
  return [
    make("7f3a0000-1111-4222-8333-444455556666", { prefix: "web-" }, { env: "prod", role: "web" }, { uses_left: 2, expires_at: t + 52 * 60, nodes: [{ id: "n-1", name: "web-01", state: "active", created_at: t - 1200 }] }),
    make("81c30000-1111-4222-8333-444455556666", { exact: "kube-staging" }, { }, { max_uses: 1, uses_left: 1, expires_at: t + 6 * 86400, created_by: "web:u-bob", created_at: t - 86400, services: [{ kind: "kubernetes", name: "staging", labels: { env: "staging" } }] }),
    make("90aa0000-1111-4222-8333-444455556666", { exact: "build-02" }, { env: "ci" }, { max_uses: 1, uses_left: 1, expires_at: t + 20 * 60, allow_replace: true }),
    make("5e000000-1111-4222-8333-444455556666", { prefix: "db-" }, { env: "prod" }, { state: "spent", max_uses: 1, uses_left: 0, expires_at: t + 600, created_at: t - 7200 }),
    make("6a000000-1111-4222-8333-444455556666", { exact: "old-box" }, { env: "dev" }, { max_uses: 1, uses_left: 1, state: "revoked", revoked_at: t - 3600, created_at: t - 90000 }),
    make("7b000000-1111-4222-8333-444455556666", { prefix: '<img src=x onerror="window.__pwned=1">' }, { '"><script>1</script>': "‮txt.exe" }, { created_by: "web:‮evil" }),
  ];
}

function seedSessions() {
  const t = now();
  const row = (index, state, extra = {}) => ({
    id: "5b1c0a4" + index + "-aaaa-bbbb-cccc-111122223333",
    state,
    user_id: "u-alice",
    user_email: "alice@example.com",
    node_id: "n-1",
    node_name: "web-01",
    login: "deploy",
    origin: index % 2 === 0 ? "ssh" : "web",
    created_at: t - 600 * (index + 1),
    authorized_at: t - 600 * (index + 1) + 1,
    ended_at: state === "ended" ? t - 300 * index : null,
    end_reason: state === "ended" ? "closed" : null,
    exit_status: state === "ended" ? 0 : null,
    bytes_in: 2048 * index,
    bytes_out: 1_500_000 * (index + 1),
    ...extra,
  });
  const service = (index, state, extra = {}) => row(index, state, { kind: "db", parent_session_id: "5b1c0a41-aaaa-bbbb-cccc-111122223333", node_id: "n-3", node_name: "db-01", login: "readonly", service_id: "s-lk-3", service: "lk-ru-prod", db_user: "readonly", db_name: "lk", user_email: "carol@example.com", user_id: "u-carol", ...extra });
  return [row(1, "active"), row(2, "active", { user_email: "bob@example.com", user_id: "u-bob", node_id: "n-3", node_name: "db-01" }), row(3, "ended"), row(4, "ended", { end_reason: "revoked", exit_status: null }), row(5, "routed"), service(6, "active"), service(7, "ended", { db_user: "app", login: "app", db_name: "lk_archive" })];
}

export async function startStub({ permissions }) {
  const state = {
    nodes: seedNodes(),
    services: seedServices(),
    rejections: seedRejections(),
    tokens: seedTokens(),
    sessions: seedSessions(),
    revocations: [{ id: "r-1", kind: "user", subject: "u-mallory", reason: "Left the company", created_at: now() - 86400, created_by: "web:u-alice" }],
    enrolments: new Map(),
    sessionsTokens: new Map(),
    lookupLimited: false,
    adminCalls: [],
    targets: null,
    recent: [],
    recordings: new Map(),
    recordingRequests: [],
    terminations: [],
    failResources: false,
    tokenFailure: null,
    secrets: [],
    log: [],
  };
  const origin = { value: "" };
  const kube = createKubeBackend();
  const terminal = createTerminalBackend({ origin, kube });

  function auditEvents() {
    const events = [];
    for (let index = 0; index < 5; index += 1) {
      const time = new Date((now() - 600 * index) * 1000).toISOString();
      events.push({ v: 1, id: "ev-" + index, type: index % 2 === 0 ? "admin.node.approved" : "login.succeeded", time, actor: "u-alice", node: index % 2 === 0 ? "n-1" : undefined, session_id: undefined, policy_hash: "3f9c2e1a", fields: { name: "web-0" + index, replaced: false, count: index } });
    }
    return events.map((event) => JSON.parse(JSON.stringify(event)));
  }

  async function body(request) {
    const chunks = [];
    for await (const chunk of request) {
      chunks.push(chunk);
    }
    const text = Buffer.concat(chunks).toString("utf8");
    return text === "" ? undefined : JSON.parse(text);
  }

  function send(response, status, payload, headers = {}) {
    const text = payload === undefined ? "" : JSON.stringify(payload);
    response.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", ...headers });
    response.end(text);
  }

  function sessionOf(request) {
    const match = /(?:^|;\s*)jaunt_stub=([a-f0-9]+)/.exec(request.headers.cookie || "");
    return match ? state.sessionsTokens.get(match[1]) || null : null;
  }

  function page(items, url, key) {
    const limit = Math.min(Number(url.searchParams.get("limit") || 50), 200);
    const start = Number(url.searchParams.get("cursor") || url.searchParams.get("after") || 0);
    const slice = items.slice(start, start + limit);
    const next = start + limit < items.length ? String(start + limit) : null;
    return { [key]: slice, next };
  }


  const KINDS = ["server", "kubernetes", "postgres", "tcp"];

  function tokenState(token) {
    if (token.state === "revoked") return "revoked";
    return token.uses_left === 0 || token.expires_at <= now() || token.state === "spent" ? "spent" : "active";
  }

  function tokenView(token) {
    const { nodes: _nodes, ...view } = token;
    return { ...view, state: tokenState(token) };
  }

  function revisionState(record) {
    if (record.state === "pending") return "pending";
    if (record.state === "approved") return "approved";
    return record.approved_at === null ? "rejected" : "retired";
  }

  function nodeById(id) {
    return state.nodes.find((node) => node.id === id) || null;
  }

  function serviceBody(record) {
    const node = nodeById(record.node_id);
    const active = Boolean(node && node.state === "active");
    let conflict = null;
    if (record.state === "pending") {
      const holder = state.services.find((other) => other.state === "approved" && other.kind === record.kind && other.name === record.name && other.node_id !== record.node_id && nodeById(other.node_id) && nodeById(other.node_id).state === "active");
      if (holder) conflict = { node_id: holder.node_id, node_name: nodeById(holder.node_id).name };
    }
    return {
      id: record.id,
      node: { id: record.node_id, name: node ? node.name : null, active, connected: Boolean(active && node.connected) },
      kind: record.kind,
      name: record.name,
      state: record.state,
      revision: record.revision,
      announced: record.announced,
      in_sync: record.in_sync !== false,
      labels: record.labels,
      announced_labels: record.announced_labels,
      settings: record.settings,
      address_hint: record.address_hint,
      approved_by: record.approved_by,
      approved_at: record.approved_at,
      created_at: record.created_at,
      last_seen_at: record.last_seen_at,
      replaces: record.state === "pending" ? replacement(record) : null,
      conflict,
    };
  }

  function replacement(record) {
    const holder = state.services.find((other) => other.state === "approved" && other.kind === record.kind && other.name === record.name && other.node_id === record.node_id);
    return holder ? { id: holder.id, revision: holder.revision, labels: holder.labels } : null;
  }

  function sameSlot(record) {
    return state.services.filter((other) => other.node_id === record.node_id && other.kind === record.kind && other.name === record.name).sort((left, right) => right.revision - left.revision);
  }

  function resourceRows(admin) {
    const rows = [];
    const t = now();
    for (const node of state.nodes) {
      const usable = node.state === "active" && !node.revoked && node.ssh_enabled !== false;
      if (!admin && !usable) continue;
      rows.push({
        kind: "server",
        name: node.name,
        labels: node.labels,
        state: node.state === "removed" ? "removed" : node.connected ? "connected" : "offline",
        connect: usable ? { logins: ((state.targets || []).find((target) => target.node === node.name) || { logins: ["deploy", "ops"] }).logins } : null,
        ...(admin
          ? {
              id: node.id,
              revoked: node.revoked,
              host: null,
              hostname: node.hostname,
              address_hint: null,
              last_seen_at: node.connected ? t : t - 3 * 3600,
              flags: [...(node.ssh_enabled === false ? ["no_ssh"] : []), ...(node.creates_accounts && node.connected ? ["creates_accounts"] : [])],
              in_sync: null,
              rejection_id: null,
            }
          : {}),
      });
    }
    const slots = new Map();
    for (const record of state.services) {
      const key = record.node_id + "|" + record.kind + "|" + record.name;
      const slot = slots.get(key) || { approved: null, pending: null, removed: null };
      if (record.state === "approved") slot.approved = record;
      else if (record.state === "pending") slot.pending = record;
      else if (!slot.removed || slot.removed.revision < record.revision) slot.removed = record;
      slots.set(key, slot);
    }
    for (const slot of slots.values()) {
      const primary = slot.approved || (admin ? slot.pending : null) || (admin ? slot.removed : null);
      if (!primary) continue;
      const host = nodeById(primary.node_id);
      if (!host) continue;
      if (!admin && (host.state !== "active" || host.revoked || primary.state !== "approved" || !primary.announced)) continue;
      const body = serviceBody(primary);
      const reached = primary.name !== "reports" || !admin ? true : false;
      const usable = host.state === "active" && !host.revoked && primary.state === "approved" && reached;
      const connect = !usable ? null : primary.kind === "postgres" ? { db_users: ["app", "readonly"], db_names: ["lk", "lk_archive"] } : primary.kind === "kubernetes" ? { kube_groups: ["view", "deploy"] } : {};
      const rejection = state.rejections.find((entry) => entry.current && entry.node_id === primary.node_id && entry.kind === primary.kind && entry.name === primary.name);
      const changeRejected = admin && primary.state === "approved" && !slot.pending && primary.in_sync === false && Boolean(rejection);
      const shown = host.state !== "active" || primary.state === "removed" ? "removed" : primary.state === "pending" ? "pending" : changeRejected ? "change_rejected" : host.connected && primary.announced ? "connected" : "offline";
      const flags = [];
      if (primary.state === "approved" && slot.pending) flags.push("change_waiting");
      if (primary.state === "pending" && body.conflict) flags.push("name_taken");
      if (primary.state === "approved" && !reached) flags.push("not_reached");
      rows.push({
        kind: primary.kind,
        name: primary.name,
        labels: primary.labels,
        state: shown,
        connect,
        ...(admin ? { id: primary.id, revoked: Boolean(host.revoked), host: { id: host.id, name: host.name }, hostname: null, address_hint: primary.address_hint, last_seen_at: shown === "connected" ? t : primary.last_seen_at, flags, in_sync: primary.in_sync !== false, rejection_id: changeRejected ? rejection.id : null } : {}),
      });
    }
    for (const rejection of admin ? state.rejections : []) {
      const host = nodeById(rejection.node_id);
      if (!rejection.current || !host || host.state !== "active") continue;
      rows.push({
        kind: rejection.kind,
        name: rejection.name,
        labels: rejection.labels,
        state: "rejected",
        connect: null,
        id: rejection.id,
        revoked: Boolean(host.revoked),
        host: { id: host.id, name: host.name },
        hostname: null,
        address_hint: rejection.address_hint,
        last_seen_at: rejection.last_announced_at,
        flags: [],
        in_sync: null,
        rejection_id: rejection.id,
      });
    }
    return rows;
  }

  async function api(request, response, url) {
    const path = url.pathname;
    const method = request.method;
    if (path === "/v1/web/login") {
      const token = randomBytes(16).toString("hex");
      state.sessionsTokens.set(token, { csrf: randomBytes(16).toString("hex") });
      response.writeHead(302, { Location: "/", "Set-Cookie": COOKIE + "=" + token + "; Path=/; HttpOnly; SameSite=Strict", "Content-Security-Policy": CSP });
      response.end();
      return;
    }
    if (path === "/v1/agent/enroll" && method === "POST") {
      const input = await body(request);
      const code = randomBytes(4).toString("hex").toUpperCase();
      const id = "e-" + (state.enrolments.size + 1);
      state.enrolments.set(code, { id, state: "pending", name: input.name, labels: input.labels || {}, hostname: input.hostname || "ip-10-0-3-17" });
      send(response, 200, { code });
      return;
    }
    if (path === "/v1/client-config" && method === "GET") {
      send(response, 200, { ssh_suffix: "jaunt.example.com", gate: { host: "gate.example.com", port: 22 }, host_ca_keys: [] });
      return;
    }
    let match;
    if (path.startsWith("/v1/admin/")) {
      state.adminCalls.push(method + " " + path);
    }
    const current = sessionOf(request);
    if (!current) {
      send(response, 401, { error: "unauthorized" });
      return;
    }
    if (path === "/v1/web/session" && method === "GET") {
      send(response, 200, { user_id: "u-alice", email: "alice@example.com", display_name: null, groups: ["ops"], permissions, expires_at: now() + 28800, csrf_token: current.csrf });
      return;
    }
    if (method !== "GET") {
      const originHeader = request.headers.origin;
      if ((originHeader && originHeader !== origin.value) || request.headers["x-jaunt-csrf"] !== current.csrf) {
        send(response, 403, { error: "forbidden" });
        return;
      }
    }
    if (path === "/v1/web/terminal/targets" && method === "GET") {
      if (state.targets === null) return send(response, 404, { error: "not_found" });
      return send(response, 200, state.targets);
    }
    if (path === "/v1/web/terminal/limits" && method === "GET") {
      if (state.targets === null) return send(response, 404, { error: "not_found" });
      return send(response, 200, { max_per_user: terminal.control.maxPerUser, idle_timeout_secs: 1800 });
    }
    if (path === "/v1/web/terminal/recent" && method === "GET") {
      if (state.targets === null) return send(response, 404, { error: "not_found" });
      return send(response, 200, state.recent);
    }
    if ((match = /^\/v1\/web\/pins\/([^/]+)$/.exec(path)) && (method === "PUT" || method === "DELETE")) {
      const entry = (state.targets || []).find((target) => target.node === decodeURIComponent(match[1]));
      if (!entry) return send(response, 404, { error: "not_found" });
      if (method === "PUT" && !entry.pinned && state.targets.filter((target) => target.pinned).length >= 50) return send(response, 409, { error: "too_many_pins" });
      entry.pinned = method === "PUT";
      return send(response, 204, undefined);
    }
    if (path.startsWith("/v1/web/kube/")) {
      const reply = path === "/v1/web/kube/ticket" && method === "POST" ? (kube.control.enabled ? terminal.issueKube(current, await body(request)) : { status: 404, body: { error: "not_found" } }) : await kube.route(path, method, method === "POST" ? await body(request) : undefined);
      return send(response, reply.status, reply.body, reply.headers);
    }
    if (path === "/v1/web/terminal/ticket" && method === "POST") {
      const reply = terminal.issue(current, await body(request), state.targets);
      return send(response, reply.status, reply.body);
    }
    if (path === "/v1/web/logout" && method === "POST") {
      send(response, 204, undefined);
      return;
    }
    const need = (permission) => {
      if (!permissions.includes(permission)) {
        send(response, 403, { error: "forbidden" });
        return false;
      }
      return true;
    };
    if (path === "/v1/web/add-config" && method === "GET") {
      return send(response, 200, { server: "https://jaunt.example.com", ca_pin: "sha256:" + "4f1c0b6e".repeat(8), services_domain: null, apt_repo: null });
    }
    if (path === "/v1/admin/ca/db-client.pem" && method === "GET") {
      if (!need("nodes.approve")) return;
      response.writeHead(200, { "Content-Type": "application/x-pem-file", "Content-Disposition": 'attachment; filename="jaunt-db-client-ca.pem"', "Content-Security-Policy": CSP, "Cache-Control": "no-store" });
      response.end("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
      return;
    }
    if (path === "/v1/admin/join-tokens" && method === "GET") {
      if (!need("nodes.approve")) return;
      const wanted = url.searchParams.get("state");
      const items = state.tokens.filter((token) => tokenState(token) === wanted).map(tokenView);
      return send(response, 200, { join_tokens: items, next: null });
    }
    if (path === "/v1/admin/join-tokens" && method === "POST") {
      if (!need("nodes.approve")) return;
      const input = await body(request);
      if (state.tokenFailure) return send(response, state.tokenFailure.status, state.tokenFailure.body);
      const scope = input && input.scope;
      if (!scope || (typeof scope.exact !== "string" && typeof scope.prefix !== "string")) return send(response, 422, { error: "invalid_name" });
      const token = { id: randomUUID(), scope, labels: input.labels || {}, state: "active", max_uses: input.uses, uses_left: input.uses, expires_at: now() + input.ttl_secs, allow_replace: Boolean(input.allow_replace), services: input.services || [], created_by: "web:u-alice", created_at: now(), revoked_at: null, nodes: [] };
      state.tokens.unshift(token);
      state.secrets.push(token.id);
      return send(response, 201, { ...tokenView(token), secret: "jt1." + randomBytes(32).toString("base64url").slice(0, 43) });
    }
    if ((match = /^\/v1\/admin\/join-tokens\/([^/]+)$/.exec(path))) {
      if (!need("nodes.approve")) return;
      const token = state.tokens.find((entry) => entry.id === decodeURIComponent(match[1]));
      if (!token) return send(response, 404, { error: "not_found" });
      if (method === "GET") return send(response, 200, { ...tokenView(token), nodes: token.nodes, nodes_truncated: false });
      if (method === "DELETE") {
        if (token.state !== "revoked") {
          token.state = "revoked";
          token.revoked_at = now();
        }
        return send(response, 204, undefined);
      }
    }
    if (path === "/v1/web/resources" && method === "GET") {
      if (state.failResources) return send(response, 500, { error: "internal" });
      const admin = permissions.includes("nodes.approve");
      const kind = url.searchParams.get("kind");
      const shownState = url.searchParams.get("state");
      const prefix = url.searchParams.get("q") || "";
      const labels = url.searchParams.getAll("label").map((entry) => entry.split(":"));
      if (kind !== null && !KINDS.includes(kind)) return send(response, 422, { error: "invalid_kind" });
      const extreme = (row) => row.name.length > 40 || /[<">]/.test(row.name);
      const rows = resourceRows(admin).filter((row) => (prefix !== "" || !extreme(row)) && (!shownState || row.state === shownState) && row.name.startsWith(prefix) && labels.every(([key, value]) => row.labels[key] === value) && (admin || (row.state !== "pending" && row.state !== "removed")));
      rows.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : KINDS.indexOf(left.kind) - KINDS.indexOf(right.kind)));
      const counts = { all: rows.length, server: 0, kubernetes: 0, postgres: 0, tcp: 0 };
      for (const row of rows) counts[row.kind] += 1;
      const chosen = rows.filter((row) => !kind || row.kind === kind);
      const limit = Math.min(Number(url.searchParams.get("limit") || 100), 500);
      const start = Number(url.searchParams.get("cursor") || 0);
      const next = start + limit < chosen.length ? String(start + limit) : null;
      return send(response, 200, { resources: chosen.slice(start, start + limit), counts, next, truncated: false });
    }
    if (path === "/v1/admin/pending" && method === "GET") {
      if (!need("nodes.approve")) return;
      return send(response, 200, { enrolments: [...state.enrolments.values()].filter((entry) => entry.state === "pending").length, services: state.services.filter((record) => record.state === "pending").length });
    }
    if (path === "/v1/admin/services" && method === "GET") {
      if (!need("nodes.approve")) return;
      const wanted = url.searchParams.get("state");
      const nodeId = url.searchParams.get("node_id");
      const items = state.services.filter((record) => (!wanted || record.state === wanted) && (!nodeId || record.node_id === nodeId)).map(serviceBody);
      return send(response, 200, page(items, url, "services"));
    }
    if ((match = /^\/v1\/admin\/services\/([^/]+)(\/revisions|\/access|\/approve|\/reject)?$/.exec(path))) {
      const record = state.services.find((entry) => entry.id === decodeURIComponent(match[1]));
      const suffix = match[2] || "";
      if (!need(suffix === "/access" ? "sessions.read" : "nodes.approve")) return;
      if (!record) return send(response, 404, { error: "not_found" });
      if (suffix === "" && method === "GET") {
        const sessions = state.sessions.filter((entry) => entry.service_id === record.id);
        return send(response, 200, { ...serviceBody(record), sessions: { open: sessions.filter((entry) => entry.state === "active").length, last_24h: sessions.length } });
      }
      if (suffix === "" && method === "DELETE") {
        if (record.state !== "approved") return send(response, 409, { error: record.state === "pending" ? "service_pending" : "service_removed" });
        record.state = "removed";
        return send(response, 200, { service: serviceBody(record) });
      }
      if (suffix === "/revisions" && method === "GET") {
        const revisions = sameSlot(record).slice(0, 8).map((entry) => ({ id: entry.id, revision: entry.revision, state: revisionState(entry), labels: entry.labels, announced_labels: entry.announced_labels, settings: entry.settings, address_hint: entry.address_hint, decided_by: entry.approved_by, decided_at: entry.approved_at, closed_by: entry.closed_by, closed_at: entry.closed_at, outcome: entry.outcome, created_at: entry.created_at }));
        return send(response, 200, { service_id: record.id, revisions });
      }
      if (suffix === "/access" && method === "GET") {
        const grant = { tcp: {}, postgres: { db_users: ["app", "readonly"], db_names: ["lk", "lk_archive"] }, kubernetes: { kube_users: ["{username}"], kube_groups: ["view", "deploy"], record_exec: true, record_input: false } }[record.kind];
        const refuse = { tcp: {}, postgres: { db_users: ["postgres"], db_names: ["*"] }, kubernetes: { kube_users: null, kube_groups: ["*"] } }[record.kind];
        return send(response, 200, { service_id: record.id, kind: record.kind, name: record.name, labels: record.labels, policy_hash: "3f9c2e1a", policy_loaded_at: now() - 600, allows: [{ role: "ops", users: [], groups: ["ops"], admin: [], ...grant }, { role: "dba", users: ["alice@example.com"], groups: [], admin: [], ...grant }], denies: [{ role: "contractors", users: [], groups: ["contractors"], ...refuse }] });
      }
      if (suffix === "/approve" && method === "POST") {
        const input = (await body(request)) || {};
        if (record.state !== "pending") return send(response, 409, { error: record.state === "approved" ? "service_approved" : "service_removed" });
        const view = serviceBody(record);
        if (!view.node.active) return send(response, 409, { error: "node_not_active" });
        if (view.conflict) return send(response, 409, { error: "service_name_taken" });
        if (input.labels) record.labels = input.labels;
        for (const other of sameSlot(record)) if (other.state === "approved") other.state = "removed";
        record.state = "approved";
        record.approved_by = "web:u-alice";
        record.approved_at = now();
        return send(response, 200, { service: serviceBody(record), replaced: null });
      }
      if (suffix === "/reject" && method === "POST") {
        if (record.state !== "pending") return send(response, 409, { error: record.state === "approved" ? "service_approved" : "service_removed" });
        record.state = "removed";
        return send(response, 200, { service: serviceBody(record) });
      }
    }
    if ((match = /^\/v1\/admin\/service-rejections(?:\/([^/]+))?$/.exec(path))) {
      if (!need("nodes.approve")) return;
      if (!match[1] && method === "GET") {
        const nodeId = url.searchParams.get("node_id");
        if (!nodeId) return send(response, 422, { error: "invalid_node_id" });
        const items = state.rejections.filter((entry) => entry.node_id === nodeId).sort((left, right) => left.rejected_at - right.rejected_at || (left.id < right.id ? -1 : 1)).map(({ node_id: _node, ...view }) => view);
        return send(response, 200, page(items, url, "rejections"));
      }
      if (match[1] && method === "DELETE") {
        const found = state.rejections.find((entry) => entry.id === decodeURIComponent(match[1]));
        if (!found) return send(response, 404, { error: "not_found" });
        const host = nodeById(found.node_id);
        state.rejections = state.rejections.filter((entry) => entry !== found);
        if (!host || host.state !== "active") return send(response, 409, { error: "node_not_active" });
        if (!found.current) return send(response, 200, { requested: null });
        const revision = Math.max(0, ...sameSlot(found).map((entry) => entry.revision)) + 1;
        const created = { id: "s-asked-" + found.id, node_id: found.node_id, kind: found.kind, name: found.name, revision, state: "pending", announced: true, in_sync: true, closed_by: null, closed_at: null, outcome: null, labels: found.labels, announced_labels: found.labels, settings: found.settings, address_hint: found.address_hint, approved_by: null, approved_at: null, created_at: now(), last_seen_at: now() };
        state.services.push(created);
        return send(response, 200, { requested: created.id });
      }
    }
    if (path === "/v1/admin/access/preview" && method === "POST") {
      if (!need("policy.read")) return;
      const input = await body(request);
      const grant = { tcp: {}, postgres: { db_users: ["app"], db_names: ["lk"] }, kubernetes: { kube_users: ["{username}"], kube_groups: ["view"], record_exec: true, record_input: false } }[input.kind] || {};
      const team = input.labels && input.labels.team;
      const allows = [{ role: team ? "team-" + team : "ops-oncall", users: [], groups: [team || "ops"], admin: [], ...grant }];
      return send(response, 200, { kind: input.kind, name: input.name, labels: input.labels, policy_hash: "3f9c2e1a", policy_loaded_at: now() - 600, allows, denies: [] });
    }
    if (path === "/v1/admin/nodes" && method === "GET") {
      if (!need("nodes.approve")) return;
      const wanted = url.searchParams.get("state") || "active";
      const prefix = url.searchParams.get("q") || "";
      const labels = url.searchParams.getAll("label").map((entry) => entry.split(":"));
      const items = state.nodes.filter((node) => node.state === wanted && node.name.startsWith(prefix) && labels.every(([key, value]) => node.labels[key] === value));
      const pending = [...state.enrolments.values()].filter((entry) => entry.state === "pending").length;
      send(response, 200, { ...page(items, url, "nodes"), pending_enrolments: pending });
      return;
    }
    if ((match = /^\/v1\/admin\/nodes\/([^/]+)(\/access)?$/.exec(path))) {
      if (!need(match[2] ? "sessions.read" : "nodes.approve")) return;
      const node = state.nodes.find((entry) => entry.id === decodeURIComponent(match[1]));
      if (!node) return send(response, 404, { error: "not_found" });
      if (match[2]) {
        return send(response, 200, { node_id: node.id, node_name: node.name, labels: node.labels, policy_hash: "3f9c2e1a", policy_loaded_at: now() - 600, roles: [{ role: "prod-ops", users: ["alice@example.com"], groups: ["infra-admins"], logins: ["deploy"], port_forwarding: false, record_input: false, admin: ["sessions.read"] }], denies: [{ role: "contractors", users: [], groups: ["contractors"], logins: ["root"] }] });
      }
      if (method === "GET") {
        return send(response, 200, { ...node, sessions: { open: 2, last_24h: 7 } });
      }
      if (method === "DELETE") {
        const input = await body(request);
        if (input.confirm_name !== node.name) return send(response, 422, { error: "confirm_name_mismatch" });
        if (node.state !== "active") return send(response, 409, { error: "node_not_active" });
        node.state = "removed";
        node.removed_at = now();
        return send(response, 200, { id: node.id, name: node.name, state: "removed", removed_at: node.removed_at, sessions_closed: 2 });
      }
    }
    if (path === "/v1/admin/enrolments/lookup" && method === "POST") {
      if (!need("nodes.approve")) return;
      const input = await body(request);
      if (state.lookupLimited) {
        return send(response, 429, { error: "too_many_requests", retry_after: 30 }, { "Retry-After": "30" });
      }
      const code = String(input.code || "").replace(/-/g, "").toUpperCase();
      const entry = state.enrolments.get(code);
      if (!entry) return send(response, 422, { error: "no_pending_enrolment" });
      if (entry.state !== "pending") return send(response, 409, { error: "already_approved" });
      const t = now();
      send(response, 200, {
        enrolment: { id: entry.id, name: entry.name, labels: entry.labels, hostname: entry.hostname, peer_addr: "203.0.113.24:40022", source_network: "203.0.113.0/24", agent_version: "0.4.2", requested_at: t - 120, expires_at: t + 780, tls_key_sha256: "SHA256:q3Nf0ZyKc1v8xXK2mB9oA7tPq1Lw5eRZ0cYjH4uD2sE", ssh_host_key_fingerprint: "SHA256:Vd8kP2rL0tQx7mN4bWc9eYhJ3sAf6uGz1oKiR5nTqXw", replace_existing: state.nodes.some((node) => node.name === entry.name && node.state === "active") },
        intent: "intent-" + entry.id,
        intent_expires_at: t + 300,
      });
      return;
    }
    if ((match = /^\/v1\/admin\/enrolments\/([^/]+)\/(approve|reject)$/.exec(path)) && method === "POST") {
      if (!need("nodes.approve")) return;
      const input = await body(request);
      const entry = [...state.enrolments.values()].find((candidate) => candidate.id === match[1]);
      if (!entry || input.intent !== "intent-" + entry.id) return send(response, 422, { error: "invalid_intent" });
      if (entry.state !== "pending") return send(response, 409, { error: "already_approved" });
      if (match[2] === "reject") {
        entry.state = "rejected";
        return send(response, 200, { enrolment_id: entry.id, name: entry.name });
      }
      entry.state = "approved";
      const node = { ...seedNodes()[0], id: "n-new-" + entry.id, name: entry.name, labels: input.labels || {} };
      state.nodes.push(node);
      return send(response, 200, { enrolment_id: entry.id, node: { id: node.id, name: node.name }, labels: node.labels, replaced: null });
    }
    if ((match = /^\/v1\/admin\/sessions\/([^/]+)\/recording(\/manifest)?$/.exec(path)) && method === "GET") {
      if (!need("recordings.read")) return;
      const stored = state.recordings.get(decodeURIComponent(match[1]));
      state.recordingRequests.push({ path, query: url.search, session: decodeURIComponent(match[1]) });
      if (!stored) return send(response, 404, { error: "not_found" });
      if (match[2]) return send(response, 200, stored.manifest);
      if (!stored.cast) return send(response, 404, { error: "not_found" });
      if (!url.searchParams.has("download") && stored.manifest.raw_bytes > stored.manifest.playback_limit_bytes) return send(response, 413, { error: "recording_too_large" });
      const headers = { "Content-Type": "application/x-asciicast; charset=utf-8", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; sandbox", "X-Content-Type-Options": "nosniff" };
      if (url.searchParams.get("download") === "1") headers["Content-Disposition"] = 'attachment; filename="' + match[1] + '.cast"';
      response.writeHead(200, headers);
      response.end(stored.cast);
      return;
    }
    if (path === "/v1/admin/sessions" && method === "GET") {
      if (!need("sessions.read")) return;
      const wanted = url.searchParams.get("state");
      const origin = url.searchParams.get("origin");
      if (origin !== null && origin !== "web" && origin !== "ssh") return send(response, 400, { error: "invalid_origin" });
      const serviceId = url.searchParams.get("service_id");
      const items = state.sessions.filter((entry) => (!wanted || entry.state === wanted) && (!origin || entry.origin === origin) && (!serviceId || entry.service_id === serviceId));
      return send(response, 200, page(items, url, "sessions"));
    }
    if ((match = /^\/v1\/admin\/sessions\/([^/]+)\/terminate$/.exec(path)) && method === "POST") {
      if (!need("sessions.terminate")) return;
      const input = await body(request);
      const keys = input === undefined ? [] : Object.keys(input);
      const reasonOk = (value) => typeof value === "string" && Array.from(value).length <= 200 && !/[\u0000-\u001f\u007f-\u009f]/.test(value) && !/\b(bearer|basic)\s+\S+|\b(password|passwd|secret|token|api[_-]?key)\s*[:=]/i.test(value);
      if (keys.some((key) => key !== "reason") || (input && input.reason !== undefined && !reasonOk(input.reason))) return send(response, 422, { error: "invalid_reason" });
      const entry = state.sessions.find((candidate) => candidate.id === decodeURIComponent(match[1]));
      if (!entry) return send(response, 404, { error: "not_found" });
      if (entry.state === "ended") return send(response, 409, { error: "already_ended" });
      entry.state = "ended";
      entry.ended_at = now();
      entry.end_reason = "terminated";
      state.terminations.push({ id: entry.id, reason: input && input.reason !== undefined ? input.reason : null });
      return send(response, 204, undefined);
    }
    if ((match = /^\/v1\/admin\/sessions\/([^/]+)$/.exec(path)) && method === "GET") {
      if (!need("sessions.read")) return;
      const entry = state.sessions.find((candidate) => candidate.id === decodeURIComponent(match[1]));
      if (!entry) return send(response, 404, { error: "not_found" });
      const stored = state.recordings.get(entry.id);
      return send(response, 200, { ...entry, recording: stored ? stored.manifest.state : "none", serial: "4242", expires_at: now() + 120, max_duration_secs: 3600, client_addr: "203.0.113.9:51022" });
    }
    if (path === "/v1/admin/revocations") {
      if (method === "GET") {
        if (!need("sessions.read")) return;
        return send(response, 200, page(state.revocations, url, "revocations"));
      }
      if (method === "POST") {
        if (!need("revocations.write")) return;
        const input = await body(request);
        if (input.subject === "u-nobody") return send(response, 404, { error: "unknown_subject" });
        const revocation = { id: "r-" + (state.revocations.length + 1), kind: input.kind, subject: input.subject, reason: input.reason, created_at: now(), created_by: "web:u-alice" };
        state.revocations.unshift(revocation);
        return send(response, 201, { revocation, created: true, terminated_sessions: 2 });
      }
    }
    if ((match = /^\/v1\/admin\/revocations\/([^/]+)$/.exec(path)) && method === "DELETE") {
      if (!need("revocations.write")) return;
      const index = state.revocations.findIndex((entry) => entry.id === match[1]);
      if (index < 0) return send(response, 404, { error: "not_found" });
      state.revocations.splice(index, 1);
      return send(response, 204, undefined);
    }
    if (path === "/v1/admin/audit" && method === "GET") {
      if (!need("audit.read")) return;
      return send(response, 200, { events: auditEvents(), next_cursor: null });
    }
    send(response, 404, { error: "not_found" });
  }

  async function serveStatic(response, url) {
    const requested = url.pathname === "/favicon.ico" ? "assets/brand/favicon.ico" : url.pathname.startsWith("/assets/") ? url.pathname.slice(1) : "index.html";
    const file = normalize(join(ASSETS, requested));
    if (!file.startsWith(ASSETS + "/") && file !== ASSETS) {
      response.writeHead(404);
      response.end();
      return;
    }
    const headers = { "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Cache-Control": requested === "index.html" ? "no-cache" : "public, max-age=3600" };
    try {
      const bytes = await readFile(file);
      response.writeHead(200, { ...headers, "Content-Type": TYPES[extname(file)] || "application/octet-stream" });
      response.end(bytes);
    } catch {
      response.writeHead(404, headers);
      response.end();
    }
  }

  const server = createServer((request, response) => {
    const url = new URL(request.url, origin.value);
    const handler = url.pathname.startsWith("/v1/") ? api(request, response, url) : serveStatic(response, url);
    handler.catch((error) => {
      state.log.push(String(error && error.stack));
      if (!response.headersSent) {
        response.writeHead(500);
      }
      response.end();
    });
  });
  server.on("upgrade", (request, socket) => (request.url.startsWith("/v1/web/kube/") ? terminal.upgradeKube(request, socket, sessionOf) : terminal.upgrade(request, socket, sessionOf)));
  await new Promise((done) => server.listen(0, "127.0.0.1", done));
  origin.value = "http://127.0.0.1:" + server.address().port;
  return {
    origin: origin.value,
    state,
    terminal: terminal.control,
    kube: kube.control,
    async enrol(name, labels) {
      const reply = await fetch(origin.value + "/v1/agent/enroll", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name, labels }) });
      return (await reply.json()).code;
    },
    expireSessions: () => state.sessionsTokens.clear(),
    setRecording(id, manifest, cast) {
      state.recordings.set(id, { manifest, cast });
    },
    setTargets(targets) {
      state.targets = targets;
    },
    setRecent(recent) {
      state.recent = recent;
    },
    setNodes(nodes) {
      state.nodes = nodes;
    },
    setServices(services) {
      state.services = services;
    },
    failResources(value) {
      state.failResources = value;
    },
    resetTokens() {
      state.tokens = seedTokens();
    },
    failTokens(failure) {
      state.tokenFailure = failure;
    },
    enrolWithToken(id, name, connected = true) {
      const token = state.tokens.find((entry) => entry.id === id);
      const node = { ...seedNodes()[0], id: "n-tok-" + name, name, labels: token.labels, connected, connected_since: connected ? now() : null, approved_by: "join-token:" + id };
      state.nodes.push(node);
      token.nodes.push({ id: node.id, name, state: "active", created_at: now() });
      token.uses_left = Math.max(0, token.uses_left - 1);
    },
    lastTokenId: () => state.tokens[0].id,
    removeTokenNodes() {
      state.nodes = state.nodes.filter((node) => !node.id.startsWith("n-tok-"));
    },
    resetServices() {
      state.services = seedServices();
      state.rejections = seedRejections();
    },
    limitLookups(limited) {
      state.lookupLimited = limited;
    },
    close: () => new Promise((done) => server.close(done)),
  };
}
