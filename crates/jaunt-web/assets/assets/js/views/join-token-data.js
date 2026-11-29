import { clean, recentAgo, span, time } from "../format.js";
import { S } from "../strings.js";
import { isJoinSecret } from "../commands.js";
import { isIdentifier } from "./resource-parts.js";

const STATES = ["active", "spent", "revoked"];
const MAX_NODES = 500;
const MAX_SERVICES = 8;

function object(value) {
  return value && typeof value === "object" && !Array.isArray(value) ? value : {};
}

function whole(value) {
  return Number.isInteger(value) && value >= 0 ? value : null;
}

function stamp(value) {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function labelMap(value) {
  const labels = {};
  for (const [key, item] of Object.entries(object(value)).slice(0, 32)) {
    if (typeof item === "string") {
      labels[key] = item;
    }
  }
  return labels;
}

function readScope(value) {
  const scope = object(value);
  if (typeof scope.exact === "string") {
    return { mode: "exact", value: scope.exact };
  }
  if (typeof scope.prefix === "string") {
    return { mode: "prefix", value: scope.prefix };
  }
  return null;
}

function readAllowances(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .slice(0, MAX_SERVICES)
    .filter((entry) => entry && typeof entry === "object" && typeof entry.kind === "string" && typeof entry.name === "string")
    .map((entry) => ({ kind: entry.kind, name: entry.name, labels: labelMap(entry.labels) }));
}

export function readToken(raw) {
  const scope = readScope(raw && raw.scope);
  if (!raw || typeof raw !== "object" || !isIdentifier(raw.id) || scope === null) {
    throw new Error("unexpected join token answer");
  }
  const maxUses = whole(raw.max_uses);
  const usesLeft = whole(raw.uses_left);
  return {
    id: raw.id,
    scope,
    labels: labelMap(raw.labels),
    state: STATES.includes(raw.state) ? raw.state : "revoked",
    maxUses: maxUses === null ? 0 : maxUses,
    usesLeft: usesLeft === null ? 0 : usesLeft,
    expiresAt: stamp(raw.expires_at),
    allowReplace: raw.allow_replace === true,
    services: readAllowances(raw.services),
    createdBy: typeof raw.created_by === "string" ? raw.created_by : "",
    createdAt: stamp(raw.created_at),
    revokedAt: stamp(raw.revoked_at),
  };
}

export function readTokenDetail(raw) {
  const token = readToken(raw);
  const nodes = Array.isArray(raw.nodes)
    ? raw.nodes
        .slice(0, MAX_NODES)
        .filter((node) => node && typeof node === "object" && isIdentifier(node.id) && typeof node.name === "string")
        .map((node) => ({ id: node.id, name: node.name, state: typeof node.state === "string" ? node.state : "", createdAt: stamp(node.created_at) }))
    : [];
  return { ...token, nodes, nodesTruncated: raw.nodes_truncated === true };
}

export function readCreated(raw) {
  if (!raw || typeof raw !== "object" || !isJoinSecret(raw.secret)) {
    throw new Error("unexpected join token answer");
  }
  return { token: readToken(raw), secret: raw.secret };
}

export function shortId(id) {
  return "jt-" + id.slice(0, 8);
}

export function scopeText(token) {
  return token.scope.mode === "exact" ? S.joinTokens.scopeExact : S.joinTokens.scopePrefix;
}

export function allowanceText(allowance) {
  const labels = Object.entries(allowance.labels)
    .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
    .map(([key, value]) => key + "=" + value)
    .join(",");
  return clean(allowance.kind + ":" + allowance.name + (labels === "" ? "" : "@" + labels));
}

export function stateWord(token, nowSeconds) {
  if (token.state === "revoked") {
    return S.joinTokens.states.revoked;
  }
  if (token.state === "active") {
    return S.joinTokens.states.active;
  }
  if (token.usesLeft === 0) {
    return S.joinTokens.states.usedUp;
  }
  return token.expiresAt !== null && token.expiresAt <= nowSeconds ? S.joinTokens.states.expired : S.joinTokens.states.spent;
}

export function expiryText(token, nowSeconds) {
  if (token.expiresAt === null) {
    return S.none;
  }
  const delta = token.expiresAt - nowSeconds;
  return delta > 0 ? S.joinTokens.expiresIn(span(delta)) : S.joinTokens.expiredAgo(span(-delta));
}

export function createdText(token, nowMs) {
  const who = token.createdBy === "" ? "" : clean(token.createdBy);
  const when = token.createdAt === null ? "" : recentAgo(token.createdAt, nowMs);
  return [who, when].filter((part) => part !== "").join(", ");
}

export function fullTime(seconds) {
  return seconds === null ? "" : time(seconds);
}
