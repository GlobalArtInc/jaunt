import { clean, recentAgo, span } from "../format.js";
import { S } from "../strings.js";

export const SERVICE_KINDS = ["kubernetes", "postgres", "tcp"];

function object(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function text(value) {
  return typeof value === "string" && value !== "" ? value : null;
}

function whole(value) {
  return Number.isInteger(value) && value >= 0 ? value : null;
}

function readLabelMap(value) {
  const labels = {};
  for (const [key, item] of Object.entries(object(value)).slice(0, 32)) {
    if (typeof item === "string") {
      labels[key] = item;
    }
  }
  return labels;
}

export function readService(raw) {
  if (!raw || typeof raw !== "object" || !SERVICE_KINDS.includes(raw.kind) || typeof raw.name !== "string" || typeof raw.id !== "string" || raw.id === "") {
    throw new Error("unexpected service answer");
  }
  const node = object(raw.node);
  const conflict = raw.conflict && typeof raw.conflict === "object" ? { nodeId: text(raw.conflict.node_id), nodeName: text(raw.conflict.node_name) } : null;
  const replaces = raw.replaces && typeof raw.replaces === "object" && Number.isInteger(raw.replaces.revision) ? { id: text(raw.replaces.id), revision: raw.replaces.revision, labels: readLabelMap(raw.replaces.labels) } : null;
  const counts = raw.sessions && typeof raw.sessions === "object" ? { open: whole(raw.sessions.open), day: whole(raw.sessions.last_24h) } : null;
  return {
    id: raw.id,
    kind: raw.kind,
    name: raw.name,
    state: typeof raw.state === "string" ? raw.state : "removed",
    revision: whole(raw.revision) === null ? 0 : raw.revision,
    announced: raw.announced === true,
    labels: readLabelMap(raw.labels),
    settings: object(raw.settings),
    addressHint: text(raw.address_hint),
    approvedBy: text(raw.approved_by),
    approvedAt: typeof raw.approved_at === "number" && Number.isFinite(raw.approved_at) ? raw.approved_at : null,
    createdAt: typeof raw.created_at === "number" && Number.isFinite(raw.created_at) ? raw.created_at : null,
    lastSeenAt: typeof raw.last_seen_at === "number" && Number.isFinite(raw.last_seen_at) ? raw.last_seen_at : null,
    node: { id: text(node.id), name: text(node.name), active: node.active === true, connected: node.connected === true },
    replaces,
    conflict,
    counts,
  };
}

export function readRevisions(raw) {
  const list = raw && Array.isArray(raw.revisions) ? raw.revisions : [];
  return list
    .filter((entry) => entry && typeof entry === "object" && typeof entry.id === "string" && Number.isInteger(entry.revision))
    .slice(0, 8)
    .map((entry) => ({
      id: entry.id,
      revision: entry.revision,
      state: typeof entry.state === "string" ? entry.state : "retired",
      labels: readLabelMap(entry.labels),
      settings: object(entry.settings),
      addressHint: text(entry.address_hint),
      decidedBy: text(entry.decided_by),
      decidedAt: typeof entry.decided_at === "number" && Number.isFinite(entry.decided_at) ? entry.decided_at : null,
      createdAt: typeof entry.created_at === "number" && Number.isFinite(entry.created_at) ? entry.created_at : null,
    }));
}

export function settingRows(kind, settings, addressHint) {
  const rows = [];
  const values = object(settings);
  if (kind !== "kubernetes") {
    rows.push({ key: "address", label: S.service.address, text: addressHint === null ? null : clean(addressHint), mono: true, note: S.service.addressNote });
  }
  if (kind === "tcp") {
    const seconds = whole(values.idle_timeout_secs);
    rows.push({ key: "idle", label: S.service.idleTimeout, text: seconds === null ? null : span(seconds), note: seconds === null ? null : S.service.idleTimeoutNote(span(seconds)) });
  }
  if (kind === "postgres") {
    const tls = object(values.tls);
    const name = text(tls.server_name);
    const authority = text(tls.ca_file);
    rows.push({ key: "tls", label: S.service.tlsRow, text: name === null && authority === null ? null : S.service.tlsValue(name === null ? null : clean(name), authority === null ? null : clean(authority)) });
    const audit = object(values.audit);
    const max = whole(audit.max_query_bytes);
    const label = audit.queries === "digest" ? S.service.queryAuditDigest(max === null ? "?" : max) : audit.queries === "text" ? S.service.queryAuditText(max === null ? "?" : max) : null;
    rows.push({ key: "audit", label: S.service.queryAudit, text: label, note: S.service.queryAuditNote });
  }
  if (kind === "kubernetes") {
    rows.push({ key: "api", label: S.service.apiServer, text: values.api === "in-cluster" ? S.service.apiInCluster : text(values.api) === null ? null : clean(values.api) });
    rows.push({ key: "audit", label: S.service.requestAudit, text: values.audit === "mutating" ? S.service.requestAuditMutating : values.audit === "all" ? S.service.requestAuditAll : null });
  }
  return rows;
}

export function labelDiff(before, after) {
  const removed = [];
  const added = [];
  const kept = [];
  for (const [key, value] of Object.entries(before)) {
    if (Object.hasOwn(after, key) && after[key] === value) {
      kept.push([key, value]);
    } else {
      removed.push([key, value]);
    }
  }
  for (const [key, value] of Object.entries(after)) {
    if (!Object.hasOwn(before, key) || before[key] !== value) {
      added.push([key, value]);
    }
  }
  return { kept, removed, added };
}

export function sameLabels(left, right) {
  const diff = labelDiff(left, right);
  return diff.removed.length === 0 && diff.added.length === 0;
}

export function changedParts(older, newer) {
  const parts = [];
  if (!sameLabels(older.labels, newer.labels)) {
    parts.push(S.service.changedLabels);
  }
  if (older.addressHint !== newer.addressHint) {
    parts.push(S.service.changedAddress);
  }
  if (JSON.stringify(older.settings) !== JSON.stringify(newer.settings)) {
    parts.push(S.service.changedSettings);
  }
  return parts;
}

export function agoText(seconds) {
  return seconds === null ? "" : recentAgo(seconds, Date.now());
}

export function describeAllow(kind, entry) {
  const who = [];
  const groups = Array.isArray(entry.groups) ? entry.groups.filter((item) => typeof item === "string") : [];
  const users = Array.isArray(entry.users) ? entry.users.filter((item) => typeof item === "string") : [];
  if (groups.length > 0) {
    who.push((groups.length === 1 ? S.service.describe.groupOne : S.service.describe.groupMany) + groups.map(clean).join(", "));
  }
  if (users.length > 0) {
    who.push((users.length === 1 ? S.service.describe.userOne : S.service.describe.userMany) + users.map(clean).join(", "));
  }
  const grants = [];
  const list = (value) => (Array.isArray(value) ? value.filter((item) => typeof item === "string").map((item) => (item === "*" ? S.service.anyValue : clean(item))).join(", ") : "");
  if (kind === "postgres") {
    grants.push(S.service.describe.dbUsers + list(entry.db_users));
    grants.push(S.service.describe.dbNames + list(entry.db_names));
  } else if (kind === "kubernetes") {
    grants.push(S.service.describe.kubeGroups + list(entry.kube_groups));
  }
  return { role: clean(entry.role), who: who.length > 0 ? who.join("; ") : "", grants: grants.join("; ") };
}
