import assert from "node:assert/strict";
import { test } from "node:test";

import { HOSTILE } from "../fixtures.mjs";
import { click, json, settle } from "./support.mjs";
import { CLUSTERS, CLUSTERS_ROUTE, NAMESPACES_ROUTE, PODS_ROUTE, READY, useKube } from "./kube-support.mjs";
import { pane } from "./workspace-support.mjs";

const env = useKube();

test("labels, names and users from the server are text: markup stays markup, controls and direction marks are replaced, bad names are dropped", async () => {
  const clusters = [
    { cluster: "prod-eu", labels: { [HOSTILE.tag]: HOSTILE.quote, rtl: HOSTILE.rtl, control: HOSTILE.control }, connected: true, users: ["alice@example.com", HOSTILE.tag, "evil\u202egpj", "-admin"], recording: "full" },
    { cluster: HOSTILE.tag, labels: {}, connected: true, users: ["a"], recording: "full" },
    { cluster: "Upper", labels: {}, connected: true, users: ["a"], recording: "full" },
    { cluster: "x".repeat(64), labels: {}, connected: true, users: ["a"], recording: "full" },
    { cluster: "staging-eu", labels: { env: "staging" }, connected: true, users: ["a"], recording: HOSTILE.tag },
  ];
  await env.mountKube({ [CLUSTERS_ROUTE]: json(200, clusters), [NAMESPACES_ROUTE]: json(200, { exec_supported: true, namespaces: [HOSTILE.tag, "Upper", "ok", "x".repeat(64), "a.b"], truncated: false }) });
  await env.pickKind("kube");
  assert.deepEqual(Array.from(env.step("cluster").querySelectorAll(".quick-row .name")).map((item) => item.textContent), ["prod-eu", "staging-eu"]);
  const chips = env.step("cluster").querySelector(".chips").textContent;
  assert.equal(/[\u202e\u0000\u0007\u001b]/.test(chips), false);
  assert.equal(chips.includes(HOSTILE.tag), true);
  assert.equal(env.ui.root.querySelector(".kpick img, .kpick script, .kpick svg[onload]"), null);
  assert.equal(globalThis.__pwned, undefined);
  await env.press(env.step("cluster"), "Choose", "Choose prod-eu");
  assert.deepEqual(env.stepIds(), ["cluster", "namespace", "pod"]);
  assert.match(env.step("cluster").textContent, /You act as the Kubernetes user alice@example\.com\./);
  await env.press(env.step("cluster"), "Change");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.equal(env.scope().querySelector(".rec-plate"), null);
  assert.deepEqual(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).map((button) => button.textContent), ["ok"]);
});

test("500 namespaces and a pod of 253 characters: the page draws a bounded list, shows the whole name as text and opens it", async () => {
  const many = Array.from({ length: 500 }, (_, index) => "team-" + String(index).padStart(3, "0"));
  const longPod = "p".repeat(253);
  const pods = [
    { name: longPod, containers: [{ name: "c".repeat(63), running: true }] },
    { name: HOSTILE.tag, containers: [{ name: "app", running: true }] },
    { name: "Upper", containers: [{ name: "app", running: true }] },
    { name: "p".repeat(254), containers: [{ name: "app", running: true }] },
    { name: "mixed", containers: [{ name: HOSTILE.quote, running: true }, { name: "ok", running: true }] },
  ];
  await env.mountKube({ [NAMESPACES_ROUTE]: json(200, { exec_supported: true, namespaces: many, truncated: true }), [PODS_ROUTE]: json(200, { pods, truncated: false }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.equal(env.step("namespace").querySelectorAll(".pick-btn").length, 50);
  click(env.step("namespace").querySelector(".pick-btn"));
  await settle();
  assert.deepEqual(Array.from(env.step("pod").querySelectorAll(".quick-row .name")).map((item) => item.textContent), [longPod, "mixed"]);
  assert.equal(env.podRow("mixed").querySelectorAll(".cont-line")[0].textContent.includes("ok"), true);
  await env.press(env.podRow(longPod), "Choose", "Choose " + longPod);
  assert.equal(env.scope().querySelector(".target-line .mono").textContent.includes(longPod), true);
  click(env.openButton());
  const socket = await env.waitSocket(0);
  assert.equal(env.calls("/v1/web/kube/ticket")[0].body.pod, longPod);
  socket.accept();
  socket.control(READY);
  await settle();
  const tab = env.ui.root.querySelector('[role="tab"]');
  assert.equal(tab.getAttribute("title").includes(longPod), true);
  const podItem = Array.from(pane(env.ui.root).querySelectorAll(".statusbar .item")).find((item) => item.querySelector(".k").textContent === "Pod");
  assert.equal(podItem.querySelector(".mono").textContent, longPod);
  assert.equal(env.ui.root.querySelector("img"), null);
});
