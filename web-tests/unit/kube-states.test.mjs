import assert from "node:assert/strict";
import { test } from "node:test";

import { click, json, settle } from "./support.mjs";
import { CLUSTERS, CLUSTERS_ROUTE, NAMESPACES_ROUTE, PODS, PODS_ROUTE, useKube } from "./kube-support.mjs";

const env = useKube();

function deferred() {
  let release = null;
  const promise = new Promise((resolve) => {
    release = resolve;
  });
  return { promise, release };
}

const FAILURES = [
  ["503 unavailable", json(503, { error: "unavailable" }), /staging-eu did not answer\. The cluster or its agent is unavailable/, "Try again", "warn"],
  ["403 denied", json(403, { error: "denied", ref: "D-0123ABCD" }), /You cannot open terminals in staging-eu\. Your access may have changed/, "Choose another cluster", "danger"],
  ["429 limit", json(429, { error: "limit" }), /Too many lists at once\. Jaunt runs at most two lists for you at the same time/, "Try again", "warn"],
  ["400 invalid_request", json(400, { error: "invalid_request" }), /The request was refused\. Choose the cluster again\./, "Choose another cluster", "warn"],
  ["a body the page does not know", json(200, { hello: "world" }), /Unexpected reply\./, "Try again", "warn"],
  ["no connection", () => Promise.reject(new Error("offline")), /No connection\. The server could not be reached/, "Try again", "warn"],
];

for (const [name, reply, expected, action, kind] of FAILURES) {
  test("a namespaces listing that fails with " + name + " says so in the step and offers " + (action || "nothing"), async () => {
    await env.mountKube({ [NAMESPACES_ROUTE]: reply });
    await env.pickKind("kube");
    await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
    const shown = env.scope().querySelector(".banner");
    if (kind === "danger") {
      assert.deepEqual(env.stepClasses(), ["current", "later"]);
      assert.equal(env.step("cluster").querySelector(".banner"), shown);
    }
    assert.match(shown.textContent, expected);
    assert.equal(shown.classList.contains("banner-" + kind), true);
    const buttons = Array.from(shown.querySelectorAll("button")).map((button) => button.textContent.trim());
    assert.deepEqual(buttons, action === null ? [] : [action]);
    assert.equal(env.openButton().disabled, true);
  });
}

test("a 404 on a listing means the feature was turned off: the picker says so and offers nothing", async () => {
  await env.mountKube({ [NAMESPACES_ROUTE]: json(404, { error: "not_found" }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.match(env.step("cluster").textContent, /Terminals in pods are turned off/);
  assert.equal(env.openButton().disabled, true);
});

test("a pods listing that fails keeps the namespace step and offers Try again and another namespace", async () => {
  await env.mountKube({ [PODS_ROUTE]: json(503, { error: "unavailable" }) });
  await env.toPods();
  assert.match(env.step("pod").querySelector(".banner").textContent, /staging-eu did not answer/);
  assert.deepEqual(Array.from(env.step("pod").querySelectorAll(".banner button")).map((button) => button.textContent.trim()), ["Try again", "Choose another namespace"]);
  env.ui.server.set(PODS_ROUTE, json(200, PODS));
  await env.press(env.step("pod"), "Try again");
  assert.equal(env.calls("/v1/web/kube/pods").length, 2);
  assert.ok(env.podRow("ledger-0"));
});

test("429 too_many_requests counts down from retry_after, keeps Try again off until it ends and never retries by itself", async () => {
  await env.mountKube({ [NAMESPACES_ROUTE]: json(429, { error: "too_many_requests", retry_after: 42 }, { "Retry-After": "42" }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  const shown = () => env.step("namespace").querySelector(".banner");
  const again = () => shown().querySelector("button");
  assert.match(shown().textContent, /Too many requests to the cluster\. Each list signs in to the cluster for you, and Jaunt allows 10 sign-ins a minute, kubectl logins included\. Try again in 42 seconds\./);
  assert.equal(again().disabled, true);
  env.rig.clock.advance(1000);
  assert.match(shown().textContent, /Try again in 41 seconds\./);
  env.rig.clock.advance(40000);
  assert.match(shown().textContent, /Try again in 1 second\./);
  assert.equal(again().disabled, true);
  env.ui.server.set(NAMESPACES_ROUTE, json(200, { exec_supported: true, namespaces: ["default"], truncated: false }));
  env.rig.clock.advance(1000);
  assert.match(shown().textContent, /You can try again now\./);
  assert.equal(again().disabled, false);
  assert.equal(shown().querySelector("[aria-live=off]") !== null, true);
  assert.match(env.scope().querySelector("[role=status].visually-hidden").textContent, /You can try again now\./);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  click(again());
  await settle();
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 2);
  assert.ok(env.step("namespace").querySelector(".pick-btn"));
});

test("while a rate limit holds, no further listing leaves the page: another choice shows the same countdown", async () => {
  await env.mountKube({ [PODS_ROUTE]: json(429, { error: "too_many_requests", retry_after: 30 }) });
  await env.toPods();
  assert.match(env.step("pod").querySelector(".banner").textContent, /Try again in 30 seconds\./);
  await env.press(env.step("namespace"), "Change");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "billing"));
  await settle();
  assert.equal(env.calls("/v1/web/kube/pods").length, 1);
  assert.match(env.step("pod").querySelector(".banner").textContent, /Try again in 30 seconds\./);
  env.rig.clock.advance(31000);
  assert.equal(env.step("pod").querySelector(".banner button").disabled, false);
});

test("namespaces are kept for 60 seconds and pods for 20, per cluster, user and namespace, and nothing refreshes by itself", async () => {
  await env.mountKube();
  await env.toPods();
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  await env.press(env.step("cluster"), "Change");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  assert.equal(env.calls("/v1/web/kube/pods").length, 1);
  env.rig.clock.advance(21000);
  await env.press(env.step("namespace"), "Change");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  assert.equal(env.calls("/v1/web/kube/pods").length, 2);
  await env.press(env.step("cluster"), "Change");
  env.rig.clock.advance(61000);
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 2);
  env.rig.clock.advance(600000);
  await settle();
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 2);
  assert.equal(env.calls("/v1/web/kube/pods").length, 2);
});

test("arrowing and pressing keys over the choices never lists anything, and Refresh is off while a request runs", async () => {
  await env.mountKube();
  await env.toPods();
  const before = env.ui.server.calls.length;
  const buttons = Array.from(env.step("namespace").querySelectorAll("button"));
  for (const key of ["ArrowDown", "ArrowUp", "ArrowRight", "Tab", "Home", "End"]) {
    for (const target of [...buttons, ...env.step("pod").querySelectorAll("button, input")]) {
      target.dispatchEvent(new window.KeyboardEvent("keydown", { key, bubbles: true, cancelable: true }));
      target.dispatchEvent(new window.MouseEvent("mouseover", { bubbles: true }));
    }
  }
  await settle();
  assert.equal(env.ui.server.calls.length, before);
  const slow = deferred();
  env.ui.server.set(PODS_ROUTE, () => slow.promise);
  const refresh = () => Array.from(env.step("pod").querySelectorAll("button")).find((button) => button.textContent.trim() === "Refresh the list");
  click(refresh());
  await settle();
  assert.equal(refresh().disabled, true);
  assert.ok(env.podRow("ledger-0"));
  click(refresh());
  await settle();
  assert.equal(env.calls("/v1/web/kube/pods").length, 2);
  slow.release(json(200, PODS));
  await settle();
  assert.equal(refresh().disabled, false);
});

test("an offline cluster stays in the list, visible but not choosable", async () => {
  await env.mountKube({ [CLUSTERS_ROUTE]: json(200, [{ ...CLUSTERS[2] }]) });
  await env.pickKind("kube");
  const row = env.step("cluster").querySelector(".quick-row");
  assert.equal(row.classList.contains("is-off"), true);
  assert.match(row.textContent, /lab-k3s.*Offline.*Cannot open while offline/);
  assert.equal(env.openButton().disabled, true);
  assert.equal(row.querySelector("button"), null);
});

test("a cluster that is offline is explained in the step with a Refresh that re-reads the clusters", async () => {
  await env.mountKube({}, "#/terminal?cluster=lab-k3s");
  assert.deepEqual(env.stepIds(), ["cluster", "namespace"]);
  assert.match(env.step("cluster").querySelector(".banner").textContent, /lab-k3s is offline\. Its agent is not connected to Jaunt/);
  assert.match(env.step("namespace").textContent, /The cluster must be online\./);
  assert.match(env.scope().querySelector(".rec-plate").textContent, /Not recorded.*This session is not recorded\./);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 0);
  const online = CLUSTERS.map((cluster) => (cluster.cluster === "lab-k3s" ? { ...cluster, connected: true } : cluster));
  env.ui.server.set(CLUSTERS_ROUTE, json(200, online));
  await env.press(env.step("cluster"), "Refresh");
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  assert.deepEqual(env.stepClasses(), ["done", "current", "later"]);
});

test("before the first answer about clusters the step shows a skeleton and says what it waits for", async () => {
  await env.mountKube();
  const { createKubePicker } = await import("../../crates/jaunt-web/assets/assets/js/terminal/kube-picker.js");
  const { createKubeInfo } = await import("../../crates/jaunt-web/assets/assets/js/terminal/kube-info.js");
  const kube = createKubeInfo({ post: async () => ({}) });
  const picker = createKubePicker({ connect: { kube }, count: 0, max: 4, preselect: {}, inline: true, onOpen: () => undefined, onCancel: () => undefined });
  assert.match(picker.body.textContent, /Loading the clusters you can reach…/);
  assert.equal(picker.body.querySelectorAll(".skel-list li").length > 0, true);
  assert.equal(picker.body.querySelector(".skel-list").getAttribute("aria-hidden"), "true");
  assert.equal(picker.footer.at(-1).disabled, true);
  picker.dispose();
});
