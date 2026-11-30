import { kubeNames } from "./terminal-stub.mjs";

const LISTING_KEYS = { namespaces: ["cluster", "user"], pods: ["cluster", "namespace", "user"] };

export function defaultKube() {
  return {
    clusters: [
      { cluster: "prod-eu", labels: { env: "prod", region: "eu" }, connected: true, users: ["alice@example.com", "sre-breakglass"], recording: "full" },
      { cluster: "ru-prod", labels: { env: "prod", region: "ru" }, connected: true, users: ["alice@example.com"], recording: "full" },
      { cluster: "staging-eu", labels: { env: "staging" }, connected: true, users: ["alice@example.com"], recording: "output" },
      { cluster: "lab-k3s", labels: { env: "lab" }, connected: false, users: ["view"], recording: "off" },
    ],
    namespaces: {
      default: { exec_supported: true, namespaces: ["billing", "checkout", "default", "fraud-scoring", "ingress-nginx", "ledger", "monitoring", "notifications", "payments", "payments-sandbox", "search", "statements"], truncated: false },
      "ru-prod": { exec_supported: false, namespaces: ["default"], truncated: false },
    },
    pods: {
      default: {
        pods: [
          { name: "api-7c9d8f-m4tz", containers: [{ name: "api", running: true }, { name: "istio-proxy", running: true }] },
          { name: "api-7c9d8f-x2kq", containers: [{ name: "api", running: true }, { name: "istio-proxy", running: true }] },
          { name: "ledger-0", containers: [{ name: "ledger", running: true }] },
          { name: "ledger-1", containers: [{ name: "ledger", running: true }] },
          { name: "reports-84d2c-zr7lp", containers: [{ name: "reports", running: false }] },
          { name: "worker-5f6b9c-q8wd", containers: [{ name: "worker", running: true }, { name: "metrics-exporter", running: false }] },
        ],
        truncated: false,
      },
    },
  };
}

export function createKubeBackend() {
  const control = { enabled: false, ...defaultKube(), calls: [], violations: [], queue: [], gate: null };

  function violate(message) {
    control.violations.push(message);
  }

  function clusters() {
    return control.enabled ? control.clusters : [];
  }

  async function listing(kind, input) {
    control.calls.push({ kind, body: input });
    if (control.gate !== null) {
      await control.gate;
    }
    const keys = LISTING_KEYS[kind];
    if (!input || typeof input !== "object" || Array.isArray(input) || Object.keys(input).some((key) => !keys.includes(key))) {
      violate(kind + " body has fields outside the contract: " + JSON.stringify(input).slice(0, 120));
      return { status: 400, body: { error: "invalid_request" } };
    }
    for (const name of Object.keys(input)) {
      if (!kubeNames[name === "cluster" ? "cluster" : name](input[name])) {
        violate(kind + " carries an invalid " + name + ": " + JSON.stringify(input[name]).slice(0, 80));
        return { status: 400, body: { error: "invalid_request" } };
      }
    }
    if (kind === "pods" && input.namespace === undefined) {
      return { status: 400, body: { error: "invalid_request" } };
    }
    const entry = control.clusters.find((item) => item.cluster === input.cluster);
    if (!entry || (input.user !== undefined && !entry.users.includes(input.user))) {
      return { status: 403, body: { error: "denied", ref: "D-0123ABCD" } };
    }
    if (input.user === undefined && entry.users.length > 1) {
      return { status: 400, body: { error: "invalid_request" } };
    }
    if (!entry.connected) {
      return { status: 503, body: { error: "unavailable" } };
    }
    const queued = control.queue.shift();
    if (queued) {
      return queued;
    }
    const table = control[kind];
    const reply = table[input.cluster + "/" + (input.namespace || "")] || table[input.cluster] || table.default;
    return { status: 200, body: reply };
  }

  async function route(path, method, body) {
    if (!path.startsWith("/v1/web/kube/")) {
      return null;
    }
    if (!control.enabled) {
      return { status: 404, body: { error: "not_found" } };
    }
    if (path === "/v1/web/kube/clusters" && method === "GET") {
      return { status: 200, body: control.clusters };
    }
    if (path === "/v1/web/kube/namespaces" && method === "POST") {
      return listing("namespaces", body);
    }
    if (path === "/v1/web/kube/pods" && method === "POST") {
      return listing("pods", body);
    }
    return { status: 404, body: { error: "not_found" } };
  }

  return { route, clusters, control };
}
