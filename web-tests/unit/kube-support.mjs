import { click, json, settle, until } from "./support.mjs";
import { GRANT, useRig } from "./workspace-support.mjs";

export const CLUSTERS_ROUTE = "GET /v1/web/kube/clusters";
export const NAMESPACES_ROUTE = "POST /v1/web/kube/namespaces";
export const PODS_ROUTE = "POST /v1/web/kube/pods";
export const KUBE_TICKET_ROUTE = "POST /v1/web/kube/ticket";

export const CLUSTERS = [
  { cluster: "prod-eu", labels: { env: "prod", region: "eu" }, connected: true, users: ["alice@example.com", "sre-breakglass"], recording: "full" },
  { cluster: "staging-eu", labels: { env: "staging" }, connected: true, users: ["alice@example.com"], recording: "output" },
  { cluster: "lab-k3s", labels: { env: "lab" }, connected: false, users: ["view"], recording: "off" },
];
export const NAMESPACES = { exec_supported: true, namespaces: ["billing", "checkout", "default", "payments", "payments-sandbox"], truncated: false };
export const PODS = {
  pods: [
    { name: "api-7c9d8f-x2kq", containers: [{ name: "api", running: true }, { name: "istio-proxy", running: true }] },
    { name: "ledger-0", containers: [{ name: "ledger", running: true }] },
    { name: "worker-5f6b9c-q8wd", containers: [{ name: "worker", running: true }, { name: "metrics-exporter", running: false }] },
    { name: "reports-84d2c-zr7lp", containers: [{ name: "reports", running: false }] },
  ],
  truncated: false,
};
export function deferred() {
  let release = null;
  const promise = new Promise((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

export const READY = { t: "ready", session_id: "k-" + "4f1c9a".repeat(5) + "ab", account_created: false };

export function kubeRoutes(extra = {}) {
  return {
    [CLUSTERS_ROUTE]: json(200, CLUSTERS),
    [NAMESPACES_ROUTE]: json(200, NAMESPACES),
    [PODS_ROUTE]: json(200, PODS),
    [KUBE_TICKET_ROUTE]: GRANT,
    ...extra,
  };
}

export function useKube() {
  const env = useRig();
  env.mountKube = (extra = {}, hash = "#/terminal", permissions = [], options = {}) => env.mount(kubeRoutes(extra), hash, permissions, options);
  env.scope = () => env.ui.root.querySelector(".kpick");
  env.step = (id) => env.scope().querySelector('.guide-step[data-id="' + id + '"]');
  env.stepIds = () => Array.from(env.scope().querySelectorAll(".guide-step")).map((item) => item.getAttribute("data-id"));
  env.stepClasses = () => Array.from(env.scope().querySelectorAll(".guide-step")).map((item) => item.className.replace("guide-step ", ""));
  env.press = async (scope, text, label = null) => {
    const found = Array.from(scope.querySelectorAll("button")).find((button) => (label === null ? button.textContent.trim() === text : button.getAttribute("aria-label") === label));
    if (!found) {
      throw new Error("no button " + (label || text) + " in " + scope.className);
    }
    click(found);
    await settle();
  };
  env.pickKind = async (kind) => {
    const radio = env.ui.root.querySelector('.kind-switch input[value="' + kind + '"]');
    radio.checked = true;
    radio.dispatchEvent(new window.Event("change", { bubbles: true }));
    await settle();
  };
  env.calls = (path) => env.ui.server.calls.filter((call) => call.path === path);
  env.toPods = async (cluster = "staging-eu", namespace = "payments") => {
    await env.pickKind("kube");
    await env.press(env.step("cluster"), "Choose", "Choose " + cluster);
    const list = env.step("namespace").querySelectorAll(".pick-btn");
    click(Array.from(list).find((button) => button.textContent === namespace));
    await settle();
  };
  env.podRow = (name) => Array.from(env.step("pod").querySelectorAll(".quick-row")).find((row) => row.querySelector(".name").textContent === name);
  env.openButton = () => env.ui.root.querySelector(".panel.quick footer .btn-primary, .modal.quick footer .btn-primary");
  env.openKube = async (cluster = "prod-eu", namespace = "payments", pod = "ledger-0") => {
    await env.pickKind("kube");
    await env.press(env.step("cluster"), "Choose", "Choose " + cluster);
    if (env.step("user")) {
      click(env.step("user").querySelectorAll(".pick-btn")[0]);
      await settle();
    }
    click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === namespace));
    await settle();
    await env.press(env.podRow(pod), "Choose", "Choose " + pod);
    const before = env.rig.sockets.length;
    click(env.openButton());
    return env.waitSocket(before);
  };
  env.waitSocket = async (before) => {
    await until(() => env.rig.sockets.length === before + 1, "the socket");
    await settle();
    return env.rig.sockets.at(-1);
  };
  return env;
}
