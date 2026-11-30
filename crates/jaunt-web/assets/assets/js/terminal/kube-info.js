import { readReference } from "./connection.js";
import { isClusterName, isContainerName, isKubeUser, isNamespace, isPodName } from "./kube-names.js";

export const CLUSTERS_PATH = "/v1/web/kube/clusters";
export const NAMESPACES_PATH = "/v1/web/kube/namespaces";
export const PODS_PATH = "/v1/web/kube/pods";
export const NAMESPACES_TTL_MS = 60000;
export const PODS_TTL_MS = 20000;
export const DEFAULT_WAIT_SECONDS = 60;

const MAX_CLUSTERS = 1000;
const MAX_LABELS = 32;
const MAX_USERS = 64;
const MAX_NAMESPACES = 500;
const MAX_PODS = 200;
const MAX_CONTAINERS = 32;
const MAX_CACHE = 32;
const RECORDING = new Set(["full", "output", "off"]);

function realClock() {
  return {
    now: () => Date.now(),
    setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
    clearTimeout: (id) => globalThis.clearTimeout(id),
  };
}

function readLabels(value) {
  const labels = Object.create(null);
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [key, item] of Object.entries(value).slice(0, MAX_LABELS)) {
      if (typeof item === "string") {
        labels[key] = item;
      }
    }
  }
  return labels;
}

export function readClusters(body) {
  if (!Array.isArray(body)) {
    return null;
  }
  const seen = new Set();
  const clusters = [];
  for (const entry of body.slice(0, MAX_CLUSTERS)) {
    if (!entry || typeof entry !== "object" || !isClusterName(entry.cluster) || seen.has(entry.cluster)) {
      continue;
    }
    const users = Array.isArray(entry.users) ? Array.from(new Set(entry.users.filter(isKubeUser))).slice(0, MAX_USERS) : [];
    if (users.length === 0) {
      continue;
    }
    seen.add(entry.cluster);
    clusters.push({
      cluster: entry.cluster,
      labels: readLabels(entry.labels),
      connected: entry.connected === true,
      users,
      recording: RECORDING.has(entry.recording) ? entry.recording : null,
    });
  }
  return clusters;
}

export function readNamespaces(body) {
  if (!body || typeof body !== "object" || typeof body.exec_supported !== "boolean") {
    return null;
  }
  let namespaces = null;
  if (Array.isArray(body.namespaces)) {
    namespaces = Array.from(new Set(body.namespaces.filter(isNamespace))).slice(0, MAX_NAMESPACES);
  } else if (body.namespaces !== null && body.namespaces !== undefined) {
    return null;
  }
  return { execSupported: body.exec_supported, namespaces, truncated: body.truncated === true, tooLarge: body.too_large === true };
}

function readContainers(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  const seen = new Set();
  const containers = [];
  for (const entry of value.slice(0, MAX_CONTAINERS)) {
    if (entry && typeof entry === "object" && isContainerName(entry.name) && entry.name !== "" && !seen.has(entry.name)) {
      seen.add(entry.name);
      containers.push({ name: entry.name, running: entry.running === true });
    }
  }
  return containers;
}

export function readPods(body) {
  if (!body || typeof body !== "object") {
    return null;
  }
  let pods = null;
  if (Array.isArray(body.pods)) {
    const seen = new Set();
    pods = [];
    for (const entry of body.pods.slice(0, MAX_PODS)) {
      if (entry && typeof entry === "object" && isPodName(entry.name) && !seen.has(entry.name)) {
        seen.add(entry.name);
        pods.push({ name: entry.name, containers: readContainers(entry.containers) });
      }
    }
  } else if (body.pods !== null && body.pods !== undefined) {
    return null;
  }
  return { pods, truncated: body.truncated === true, tooLarge: body.too_large === true };
}

export function failureOf(error) {
  const status = error && typeof error.status === "number" ? error.status : -1;
  const body = error && error.body ? error.body : null;
  if (status === 0) {
    return { kind: "network" };
  }
  if (status === 401) {
    return { kind: "expired" };
  }
  if (status === 403) {
    return { kind: "denied", reference: body ? readReference(body.ref) : null };
  }
  if (status === 404) {
    return { kind: "off" };
  }
  if (status === 400) {
    return { kind: "invalid" };
  }
  if (status === 429) {
    return error.code === "limit" ? { kind: "busy" } : { kind: "rate", retryAfter: error.retryAfter || null };
  }
  return { kind: "unavailable" };
}

export function createKubeInfo(api, { clock, onChange = () => undefined } = {}) {
  const fallback = realClock();
  const timing = () => (typeof clock === "function" ? clock() || fallback : fallback);
  let enabled = null;
  let clusters = [];
  let byName = new Map();
  let loadStatus = null;
  let blockedUntil = 0;
  let chain = Promise.resolve();
  const namespacesCache = new Map();
  const podsCache = new Map();

  function now() {
    return timing().now();
  }

  function fresh(cache, key, ttl) {
    const hit = cache.get(key);
    return hit !== undefined && now() - hit.at < ttl ? hit.value : null;
  }

  function store(cache, key, value) {
    cache.delete(key);
    cache.set(key, { at: now(), value });
    while (cache.size > MAX_CACHE) {
      cache.delete(cache.keys().next().value);
    }
  }

  function cooldown() {
    return Math.max(0, Math.ceil((blockedUntil - now()) / 1000));
  }

  function noteRate(retryAfter) {
    const seconds = Number.isFinite(retryAfter) && retryAfter >= 1 ? retryAfter : DEFAULT_WAIT_SECONDS;
    blockedUntil = Math.max(blockedUntil, now() + seconds * 1000);
    return seconds;
  }

  function noteFailure(failure) {
    if (failure.kind === "rate") {
      return { ...failure, retryAfter: noteRate(failure.retryAfter) };
    }
    if (failure.kind === "off") {
      enabled = false;
      clusters = [];
      byName = new Map();
      onChange();
    }
    return failure;
  }

  function enqueue(task, stale) {
    const guarded = () => (stale() ? { ok: false, failure: { kind: "stale" } } : task());
    const run = chain.then(guarded, guarded);
    chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  }

  async function list(cache, key, ttl, force, path, body, read) {
    const hit = force ? null : fresh(cache, key, ttl);
    if (hit !== null) {
      return { ok: true, value: hit, cached: true };
    }
    const wait = cooldown();
    if (wait > 0) {
      return { ok: false, failure: { kind: "rate", retryAfter: wait } };
    }
    try {
      const value = read(await api.post(path, body));
      if (value === null) {
        return { ok: false, failure: { kind: "unexpected" } };
      }
      store(cache, key, value);
      return { ok: true, value, cached: false };
    } catch (error) {
      return { ok: false, failure: noteFailure(failureOf(error)) };
    }
  }

  function invalid() {
    return Promise.resolve({ ok: false, failure: { kind: "invalid" } });
  }

  function withUser(body, user) {
    return user === null || user === undefined ? body : { ...body, user };
  }

  return {
    setClusters({ body, status }) {
      if (status === 404) {
        enabled = false;
        clusters = [];
        loadStatus = null;
      } else if (status !== null) {
        enabled = null;
        clusters = [];
        loadStatus = status;
      } else {
        const read = readClusters(body);
        enabled = read !== null;
        clusters = read === null ? [] : read;
        loadStatus = read === null ? 500 : null;
      }
      byName = new Map(clusters.map((entry) => [entry.cluster, entry]));
    },
    reset() {
      enabled = null;
      clusters = [];
      byName = new Map();
      loadStatus = null;
      blockedUntil = 0;
      namespacesCache.clear();
      podsCache.clear();
    },
    markOff() {
      enabled = false;
      clusters = [];
      byName = new Map();
      onChange();
    },
    enabled: () => enabled,
    loadError: () => loadStatus,
    loaded: () => enabled !== null || loadStatus !== null,
    clusters: () => clusters,
    cluster: (name) => byName.get(name) || null,
    available: () => enabled === true && clusters.length > 0,
    cooldown,
    noteRate,
    namespaces({ cluster, user = null, force = false, stale = () => false }) {
      if (!isClusterName(cluster) || (user !== null && !isKubeUser(user))) {
        return invalid();
      }
      return enqueue(() => list(namespacesCache, JSON.stringify([cluster, user]), NAMESPACES_TTL_MS, force, NAMESPACES_PATH, withUser({ cluster }, user), readNamespaces), stale);
    },
    pods({ cluster, namespace, user = null, force = false, stale = () => false }) {
      if (!isClusterName(cluster) || !isNamespace(namespace) || (user !== null && !isKubeUser(user))) {
        return invalid();
      }
      return enqueue(() => list(podsCache, JSON.stringify([cluster, user, namespace]), PODS_TTL_MS, force, PODS_PATH, withUser({ cluster, namespace }, user), readPods), stale);
    },
  };
}
