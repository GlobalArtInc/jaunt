import assert from "node:assert/strict";
import { test } from "node:test";

import { click, json, settle } from "./support.mjs";
import { CLUSTERS, CLUSTERS_ROUTE, KUBE_TICKET_ROUTE, NAMESPACES, NAMESPACES_ROUTE, PODS, PODS_ROUTE, READY, deferred, kubeRoutes, useKube } from "./kube-support.mjs";
import { bannerOf, pane } from "./workspace-support.mjs";

const env = useKube();

const podsWith = (change) => ({ pods: PODS.pods.map(change).filter(Boolean), truncated: false });
const choosePayments = () => click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));

test("after Refresh a selected one-container pod whose container stopped is no longer selected and Open stays off", async () => {
  await env.mountKube();
  await env.toPods();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  assert.equal(env.openButton().disabled, false);
  env.ui.server.set(PODS_ROUTE, json(200, podsWith((pod) => (pod.name === "ledger-0" ? { ...pod, containers: [{ name: "ledger", running: false }] } : pod))));
  await env.press(env.step("pod"), "Refresh the list");
  assert.equal(env.openButton().disabled, true);
  assert.equal(env.scope().querySelector(".target-line"), null);
  assert.equal(env.podRow("ledger-0").classList.contains("is-chosen"), false);
  assert.match(env.podRow("ledger-0").textContent, /No running container/);
});

test("after Refresh a chosen container of a several-container pod that stopped is cleared, one that still runs stays", async () => {
  await env.mountKube();
  await env.toPods();
  await env.press(env.podRow("api-7c9d8f-x2kq"), "Choose container");
  const radio = env.podRow("api-7c9d8f-x2kq").querySelector('input[value="api"]');
  radio.checked = true;
  radio.dispatchEvent(new window.Event("change", { bubbles: true }));
  await settle();
  assert.equal(env.openButton().disabled, false);
  await env.press(env.step("pod"), "Refresh the list");
  assert.equal(env.openButton().disabled, false);
  assert.match(env.scope().querySelector(".target-line").textContent, /api-7c9d8f-x2kq \/ api$/);
  const stopped = podsWith((pod) => (pod.name === "api-7c9d8f-x2kq" ? { ...pod, containers: [{ name: "api", running: false }, { name: "istio-proxy", running: true }] } : pod));
  env.ui.server.set(PODS_ROUTE, json(200, stopped));
  await env.press(env.step("pod"), "Refresh the list");
  assert.equal(env.openButton().disabled, true);
  assert.equal(env.scope().querySelector(".target-line"), null);
});

test("after Refresh a selected pod that vanished is no longer selected", async () => {
  await env.mountKube();
  await env.toPods();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  env.ui.server.set(PODS_ROUTE, json(200, podsWith((pod) => (pod.name === "ledger-0" ? null : pod))));
  await env.press(env.step("pod"), "Refresh the list");
  assert.equal(env.podRow("ledger-0"), undefined);
  assert.equal(env.openButton().disabled, true);
  assert.equal(env.scope().querySelector(".target-line"), null);
});

test("a namespaces answer that arrives after the choice changed is not applied", async () => {
  const first = deferred();
  const second = deferred();
  await env.mountKube({ [NAMESPACES_ROUTE]: [() => first.promise, () => second.promise] });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  await env.press(env.step("cluster"), "Change");
  await env.press(env.step("cluster"), "Choose", "Choose prod-eu");
  click(env.step("user").querySelectorAll(".pick-btn")[0]);
  await settle();
  first.release(json(200, { exec_supported: true, namespaces: ["stale-one"], truncated: false }));
  await settle();
  assert.equal(env.step("namespace").querySelector(".pick-list"), null);
  assert.equal(env.scope().textContent.includes("stale-one"), false);
  assert.ok(env.step("namespace").querySelector(".skel-list"));
  second.release(json(200, NAMESPACES));
  await settle();
  assert.equal(env.scope().textContent.includes("stale-one"), false);
  assert.ok(env.step("namespace").querySelector(".pick-list"));
});

test("a pods answer that arrives after the choice changed is not applied", async () => {
  const first = deferred();
  const second = deferred();
  await env.mountKube({ [PODS_ROUTE]: [() => first.promise, () => second.promise] });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  choosePayments();
  await settle();
  await env.press(env.step("namespace"), "Change");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "billing"));
  await settle();
  first.release(json(200, { pods: [{ name: "stale-pod", containers: [{ name: "c", running: true }] }], truncated: false }));
  await settle();
  assert.equal(env.scope().textContent.includes("stale-pod"), false);
  assert.ok(env.step("pod").querySelector(".skel-list"));
  second.release(json(200, PODS));
  await settle();
  assert.equal(env.scope().textContent.includes("stale-pod"), false);
  assert.ok(env.podRow("ledger-0"));
});

test("rapid choices send only the last listing: the ones that went stale while queued never reach the server", async () => {
  const first = deferred();
  await env.mountKube({ [NAMESPACES_ROUTE]: [() => first.promise, json(200, NAMESPACES)] });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  await env.press(env.step("cluster"), "Change");
  await env.press(env.step("cluster"), "Choose", "Choose prod-eu");
  click(env.step("user").querySelectorAll(".pick-btn")[0]);
  await settle();
  await env.press(env.step("user"), "Change");
  click(env.step("user").querySelectorAll(".pick-btn")[1]);
  await settle();
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  first.release(json(200, NAMESPACES));
  await settle();
  assert.deepEqual(env.calls("/v1/web/kube/namespaces").map((call) => call.body), [{ cluster: "staging-eu", user: "alice@example.com" }, { cluster: "prod-eu", user: "sre-breakglass" }]);
  assert.ok(env.step("namespace").querySelector(".pick-list"));
});

test("a cluster whose users list is empty is hidden from the picker and from the Connect entry: fail closed", async () => {
  const clusters = [...CLUSTERS, { cluster: "no-users", labels: {}, connected: true, users: [], recording: "full" }, { cluster: "bad-users", labels: {}, connected: true, users: ["-x", "a b"], recording: "full" }];
  await env.mountKube({ [CLUSTERS_ROUTE]: json(200, clusters) });
  await env.pickKind("kube");
  assert.deepEqual(Array.from(env.step("cluster").querySelectorAll(".quick-row .name")).map((item) => item.textContent), ["prod-eu", "staging-eu", "lab-k3s"]);
  assert.equal(env.ui.root.querySelector('button[aria-label="Choose no-users"]'), null);
  window.location.hash = "#/terminal?cluster=no-users";
  await settle();
  assert.match(env.ui.main().textContent, /You cannot open terminals in this cluster/);
});

test("a label named __proto__ is kept as a label and does not touch the prototype", async () => {
  const clusters = [{ ...CLUSTERS[1], labels: JSON.parse('{"__proto__": "x", "env": "staging"}') }];
  await env.mountKube({ [CLUSTERS_ROUTE]: json(200, clusters) });
  await env.pickKind("kube");
  assert.match(env.step("cluster").querySelector(".chips").textContent, /__proto__:\s*x/);
  assert.equal({}.x, undefined);
});

test("a session id that is not k- and 32 hexadecimal digits is not shown or offered for copying", async () => {
  await env.mountKube();
  const socket = await env.openKube();
  socket.accept();
  socket.control({ ...READY, session_id: "k-not-a-session" });
  await settle();
  assert.equal(pane(env.ui.root).querySelector(".statusbar .sid").hidden, true);
});

const STATUSES = [[0, "0"], [255, "255"], [1.5, null], [-1, null], [256, null], [1e300, null], ["7", null], [null, null]];

for (const [status, shown] of STATUSES) {
  test("an exit status of " + JSON.stringify(status) + (shown === null ? " is treated as unknown" : " is shown as it is"), async () => {
    await env.mountKube();
    const socket = await env.openKube();
    socket.accept();
    socket.control(READY);
    socket.control({ t: "exit", status, signal: null });
    socket.drop(1000);
    await settle();
    if (shown === null) {
      assert.match(bannerOf(env.ui.root), /Kubernetes did not report an exit status\./);
    } else {
      assert.match(bannerOf(env.ui.root), new RegExp("The shell exited with status " + shown + "\\."));
    }
  });
}

test("the Kubernetes stalled text talks about the pod and the cluster, never a node", async () => {
  await env.mountKube();
  const socket = await env.openKube();
  socket.accept();
  socket.control(READY);
  socket.control({ t: "error", code: "stalled" });
  socket.drop(4003);
  await settle();
  assert.match(bannerOf(env.ui.root), /Closed: this page stopped taking output\./);
  assert.equal(/node/i.test(bannerOf(env.ui.root)), false);
});

test("a too_many_requests that ends a terminal starts the shared cooldown: the next listing waits and the Refresh button shows the countdown", async () => {
  await env.mountKube();
  const first = await env.openKube();
  first.accept();
  first.control({ t: "progress", stage: "node" });
  first.control({ t: "error", code: "too_many_requests" });
  first.drop(1008);
  await settle();
  const pods = env.calls("/v1/web/kube/pods").length;
  const namespaces = env.calls("/v1/web/kube/namespaces").length;
  click(Array.from(env.ui.root.querySelectorAll(".tabbar button")).find((button) => button.textContent.trim() === "New terminal"));
  await settle();
  const dialog = document.querySelector(".modal.quick");
  const radio = dialog.querySelector(".kind-switch input[value=kube]");
  radio.checked = true;
  radio.dispatchEvent(new window.Event("change", { bubbles: true }));
  await settle();
  await env.press(dialog, "Choose", "Choose prod-eu");
  click(dialog.querySelector(".guide-step[data-id=user] .pick-btn"));
  await settle();
  click(Array.from(dialog.querySelectorAll(".guide-step[data-id=namespace] .pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  assert.equal(env.calls("/v1/web/kube/pods").length, pods);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, namespaces);
  const refresh = Array.from(dialog.querySelectorAll(".refresh-line button")).find((button) => button.textContent.trim() === "Refresh the list");
  assert.equal(refresh.disabled, true);
  assert.match(dialog.querySelector(".refresh-line").textContent, /Try again in 60 seconds\./);
  env.rig.clock.advance(61000);
  assert.equal(dialog.querySelector(".refresh-line button").disabled, false);
});

test("a 429 on the ticket with retry_after starts the cooldown for that many seconds", async () => {
  await env.mountKube({ [KUBE_TICKET_ROUTE]: json(429, { error: "too_many_requests", retry_after: 20 }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  choosePayments();
  await settle();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  click(env.openButton());
  await settle();
  assert.match(bannerOf(env.ui.root), /Try again in 20 seconds\./);
  env.rig.clock.advance(20000);
  await settle();
  assert.match(bannerOf(env.ui.root), /You can choose again now\./);
});

test("the sentences that name a cluster, a namespace or a user are 14 px data text, not small print", async () => {
  await env.mountKube({ [NAMESPACES_ROUTE]: json(200, { exec_supported: true, namespaces: null, truncated: false }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose prod-eu");
  const intro = env.step("user").querySelector("p.names");
  assert.ok(intro);
  assert.equal(intro.classList.contains("small"), false);
  click(env.step("user").querySelectorAll(".pick-btn")[0]);
  await settle();
  const reason = env.step("namespace").querySelector("p.names");
  assert.match(reason.textContent, /may not list namespaces in prod-eu/);
  assert.equal(reason.classList.contains("small"), false);
  assert.equal(env.scope().querySelectorAll("p.muted.small").length > 0, true);
  void kubeRoutes;
});
