import assert from "node:assert/strict";
import { test } from "node:test";

import { click, json, settle, until } from "./support.mjs";
import { CLUSTERS, CLUSTERS_ROUTE, KUBE_TICKET_ROUTE, PODS, PODS_ROUTE, READY, useKube } from "./kube-support.mjs";
import { activeTab, bannerOf, pane, stateOf, tabLabels } from "./workspace-support.mjs";

const env = useKube();

async function openKube(cluster = "prod-eu", namespace = "payments", pod = "api-7c9d8f-x2kq", container = "api") {
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose " + cluster);
  if (env.step("user")) {
    click(env.step("user").querySelectorAll(".pick-btn")[0]);
    await settle();
  }
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === namespace));
  await settle();
  const row = env.podRow(pod);
  if (row.querySelector("[aria-expanded]")) {
    await env.press(row, "Choose container");
    const radio = Array.from(env.podRow(pod).querySelectorAll("input[type=radio]")).find((input) => input.value === container);
    radio.checked = true;
    radio.dispatchEvent(new window.Event("change", { bubbles: true }));
  } else {
    await env.press(row, "Choose", "Choose " + pod);
  }
  const before = env.rig.sockets.length;
  click(env.openButton());
  return env.waitSocket(before);
}

test("opening sends one ticket with exactly the chosen names and one socket with the same names as encoded parameters", async () => {
  await env.mountKube();
  const socket = await openKube();
  const post = env.calls("/v1/web/kube/ticket");
  assert.deepEqual(post.map((call) => call.body), [{ cluster: "prod-eu", namespace: "payments", pod: "api-7c9d8f-x2kq", container: "api", user: "alice@example.com" }]);
  assert.equal(post[0].headers["x-jaunt-csrf"], "csrf-token-one");
  const url = new URL(socket.url);
  assert.equal(url.protocol, "wss:");
  assert.equal(url.pathname, "/v1/web/kube/terminal");
  assert.deepEqual(Array.from(url.searchParams.keys()), ["cluster", "namespace", "pod", "container", "user", "cols", "rows"]);
  assert.equal(url.searchParams.get("user"), "alice@example.com");
  assert.equal(url.search.includes("user=alice%40example.com"), true);
  assert.deepEqual(socket.protocols, ["jaunt-terminal.v1", "jaunt-ticket." + "T".repeat(43)]);
  assert.equal(url.hash, "");
});

test("a pod entered by name without a container sends neither a container field nor a container parameter", async () => {
  await env.mountKube({ [PODS_ROUTE]: json(200, { pods: null, truncated: false }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  const field = env.step("pod").querySelector("input[type=text]");
  field.value = "api-7c9d8f-x2kq";
  field.dispatchEvent(new window.Event("input", { bubbles: true }));
  await env.press(env.step("pod"), "Use this pod");
  click(env.openButton());
  const socket = await env.waitSocket(0);
  assert.deepEqual(env.calls("/v1/web/kube/ticket")[0].body, { cluster: "staging-eu", namespace: "payments", pod: "api-7c9d8f-x2kq", user: "alice@example.com" });
  assert.equal(new URL(socket.url).searchParams.has("container"), false);
});

test("the tab is a Kubernetes tab: mark, the full label as title and name, cluster and namespace in a part that shrinks first", async () => {
  await env.mountKube();
  await env.openTab("web-01", "alice");
  await env.ready(env.rig.sockets[0]);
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
  const row = Array.from(dialog.querySelectorAll(".quick-row")).find((item) => item.querySelector(".name").textContent === "ledger-0");
  await env.press(row, "Choose", "Choose ledger-0");
  click(dialog.querySelector("footer .btn-primary"));
  const socket = await env.waitSocket(1);
  const root = env.ui.root;
  const tab = root.querySelectorAll('[role="tab"]')[1];
  assert.equal(tab.getAttribute("title"), "prod-eu / payments / ledger-0 / ledger");
  assert.equal(tab.querySelector(".lbl").className, "lbl kube");
  assert.equal(tab.querySelector(".lbl .pre").textContent, "prod-eu / payments /\u00a0");
  assert.equal(tab.querySelector(".lbl .tail").textContent, "ledger-0 / ledger");
  assert.equal(tab.querySelector("svg.kind-ic") !== null, true);
  assert.match(tab.textContent, /, Kubernetes pod, Connecting$/);
  assert.equal(tab.closest(".ttab").classList.contains("kube"), true);
  assert.equal(root.querySelector("button[aria-label='Close prod-eu / payments / ledger-0 / ledger']") !== null, true);
  assert.equal(root.querySelectorAll('[role="tab"]')[0].getAttribute("title"), "alice@web-01");
  assert.equal(root.querySelector(".switcher-btn").getAttribute("title"), "prod-eu / payments / ledger-0 / ledger");
  assert.equal(root.querySelector(".switcher-btn .lbl.kube .tail").textContent, "ledger-0 / ledger");
  assert.equal(root.querySelector(".switcher-btn .switcher-mark").hidden, false);
  assert.equal(document.title.startsWith("prod-eu / payments / ledger-0 / ledger"), true);
  assert.equal(socket.url.includes("kube"), true);
  assert.deepEqual(tabLabels(root).map((label) => label.replace(/\u00a0/g, " ")), ["alice@web-01", "prod-eu / payments / ledger-0 / ledger"]);
  click(root.querySelectorAll('[role="tab"]')[0]);
  assert.equal(root.querySelector(".switcher-btn .switcher-mark").hidden, true);
  assert.equal(root.querySelector(".switcher-btn .mono").textContent, "alice@web-01");
});

test("the status bar names cluster, namespace, pod, container and the Kubernetes user, and the opening steps have no account step", async () => {
  await env.mountKube();
  const socket = await openKube();
  const bar = pane(env.ui.root).querySelector(".statusbar");
  const fields = Array.from(bar.querySelectorAll(".item")).slice(0, 5).map((item) => [item.querySelector(".k").textContent, item.classList.contains("w-only")]);
  assert.deepEqual(fields, [["Cluster", true], ["Namespace", true], ["Pod", false], ["Container", false], ["As", true]]);
  assert.deepEqual(Array.from(bar.querySelectorAll(".item .mono")).slice(0, 5).map((item) => item.textContent), ["prod-eu", "payments", "api-7c9d8f-x2kq", "api", "alice@example.com"]);
  assert.equal(pane(env.ui.root).querySelector(".term-host").getAttribute("aria-label"), "Terminal in container api of pod api-7c9d8f-x2kq");
  socket.accept();
  socket.control({ t: "progress", stage: "node" });
  await settle();
  const steps = () => Array.from(pane(env.ui.root).querySelectorAll(".step-list li")).map((item) => item.textContent.replace(", done", ""));
  assert.deepEqual(steps(), ["✓Ticket", "2Reaching prod-eu", "3Starting the shell in api"]);
  socket.control({ t: "progress", stage: "account" });
  await settle();
  assert.equal(steps().length, 3);
  socket.control({ t: "progress", stage: "shell" });
  await settle();
  assert.deepEqual(steps(), ["✓Ticket", "✓Reaching prod-eu", "3Starting the shell in api"]);
});

test("ready shows the recording state only when it came, the session id as k-, and pong has no node leg", async () => {
  await env.mountKube();
  const socket = await openKube();
  socket.accept();
  socket.control({ ...READY, recording: "output" });
  await settle();
  const bar = () => pane(env.ui.root).querySelector(".statusbar");
  assert.match(bar().textContent, /Output only/);
  assert.equal(bar().querySelector(".sid .mono").textContent, READY.session_id.slice(0, 12));
  assert.equal(bar().querySelector(".sid .mono").textContent.startsWith("k-"), true);
  assert.equal(stateOf(env.ui.root), "Connected");
  socket.control({ t: "pong" });
  await settle();
  assert.match(pane(env.ui.root).querySelector(".term-status").textContent, /Latency: you to server \d+ ms$|Latency: you to server \d+ ms/);
  assert.equal(pane(env.ui.root).querySelector(".term-status").textContent.includes("server to node"), false);
  click(bar().querySelector(".sid .icon-btn"));
  await settle();
  assert.deepEqual(env.rig.clipboard.written, [READY.session_id]);
});

const RECORDING = [
  ["full", /This session is recorded/, "b-rec"],
  ["output", /Output is recorded, input is not/, "b-ro"],
  ["off", /Not recorded/, "b-off"],
  [undefined, null, null],
];

for (const [mode, words, className] of RECORDING) {
  test("a ready that carries recording " + String(mode) + (mode === undefined ? " shows no recording state at all" : " shows its badge"), async () => {
    await env.mountKube();
    const socket = await openKube();
    socket.accept();
    socket.control(mode === undefined ? READY : { ...READY, recording: mode });
    await settle();
    const item = Array.from(pane(env.ui.root).querySelectorAll(".statusbar .item")).find((entry) => entry.querySelector(".badge.b-rec, .badge.b-ro, .badge.b-off"));
    if (mode === undefined) {
      assert.equal(item, undefined);
    } else {
      assert.equal(item.hidden, false);
      assert.match(item.textContent, words);
      assert.equal(item.querySelector(".badge").classList.contains(className), true);
    }
  });
}

const ENDS = [
  ["exit 0", () => [{ t: "exit", status: 0, signal: null }], 1000, true, /Session ended\. The shell exited with status 0\./, ["Choose again", "Close terminal"], "primary"],
  ["exit 137", () => [{ t: "exit", status: 137, signal: null }], 1000, true, /The shell exited with status 137\./, ["Choose again", "Close terminal"], "primary"],
  ["exit with no status", () => [{ t: "exit", status: null, signal: null }], 1000, true, /The shell in the container ended\. Kubernetes did not report an exit status\./, ["Choose again", "Close terminal"], "primary"],
  ["cluster_denied", () => [{ t: "error", code: "cluster_denied" }], 1008, false, /Not opened: the cluster or its agent refused\./, ["Choose again", "Close terminal"], "plain"],
  ["not_found", () => [{ t: "error", code: "not_found" }], 1008, false, /Not opened: the pod or container is gone\. api-7c9d8f-x2kq or its container api no longer exists in payments\./, ["Choose again", "Close terminal"], "primary"],
  ["exec_failed", () => [{ t: "error", code: "exec_failed" }], 1011, false, /Not opened: the shell did not start\. Kubernetes could not start \/bin\/sh in container api\./, ["Choose again", "Close terminal"], "plain"],
  ["unavailable", () => [{ t: "error", code: "unavailable" }], 1011, true, /The cluster became unavailable\. The connection to prod-eu was lost/, ["Choose again", "Close terminal"], "primary"],
  ["limit", () => [{ t: "error", code: "limit" }], 1008, false, /Too many terminals\./, ["Show my terminals", "Close terminal"], null],
  ["too_many_requests", () => [{ t: "error", code: "too_many_requests" }], 1008, false, /Too many connection attempts\. Jaunt allows 10 sign-ins/, ["Choose again", "Close terminal"], "primary"],
  ["denied", () => [{ t: "error", code: "denied" }], 1008, false, /Access denied\. You cannot open this terminal\. The cluster, the Kubernetes user or your access may have changed/, ["Choose again", "Close terminal"], "plain"],
  ["revoked", () => [{ t: "error", code: "revoked" }], 4001, true, /Access revoked\./, ["Close terminal"], null],
  ["idle", () => [], 4002, true, /Closed for inactivity\./, ["Choose again", "Close terminal"], "primary"],
  ["stalled", () => [{ t: "error", code: "stalled" }], 4003, true, /Closed: this page stopped taking output\./, ["Choose again", "Close terminal"], "primary"],
  ["terminated", () => [{ t: "error", code: "terminated" }], 4004, true, /Ended by an administrator\./, ["Choose again", "Close terminal"], "primary"],
  ["a message that is too big", () => [], 1009, true, /Closed: message too large\./, ["Choose again", "Close terminal"], "primary"],
  ["a malformed message", () => [], 1008, true, /Closed by the server\. The server refused a message from this page/, ["Choose again", "Close terminal"], "primary"],
];

for (const [name, messages, code, ready, expected, actions, primary] of ENDS) {
  test("a Kubernetes terminal that ends with " + name + " says so, offers Choose again and never Reconnect", async () => {
    await env.mountKube();
    const socket = await openKube();
    socket.accept();
    if (ready) {
      socket.control(READY);
    } else {
      socket.control({ t: "progress", stage: "node" });
    }
    await settle();
    for (const message of messages()) {
      socket.control(message);
    }
    socket.drop(code);
    await settle();
    assert.match(bannerOf(env.ui.root), expected);
    const buttons = Array.from(pane(env.ui.root).querySelectorAll(".term-banner .banner .btn"));
    assert.deepEqual(buttons.map((button) => button.textContent.trim()), actions);
    assert.equal(buttons.some((button) => /Reconnect|Try again/.test(button.textContent)), false);
    if (primary !== null) {
      assert.equal(buttons[0].classList.contains("btn-primary"), primary === "primary");
    }
    const note = pane(env.ui.root).querySelector(".term-banner > p.muted");
    assert.equal(note !== null, ready && actions[0] === "Choose again");
    if (note !== null) {
      assert.equal(note.textContent, "A new terminal starts a new shell in a pod you choose again. The one that ended is not resumed.");
    }
  });
}

test("cluster_denied does not blame RBAC alone: it names the cluster or its agent and what to check", async () => {
  await env.mountKube();
  const socket = await openKube();
  socket.accept();
  socket.control({ t: "error", code: "cluster_denied" });
  socket.drop(1008);
  await settle();
  const text = bannerOf(env.ui.root);
  assert.match(text, /The cluster prod-eu or its agent refused to start the shell in payments\./);
  assert.match(text, /kubectl auth can-i create pods\/exec/);
  assert.match(text, /Kubernetes 1\.30 or newer/);
  assert.match(text, /your Jaunt access/);
  assert.equal(/RBAC/i.test(text), false);
});

test("a close code alone never picks the message: 1008 with the code cluster_denied, not_found and none are three different ends", async () => {
  const seen = [];
  for (const code of ["cluster_denied", "not_found", null]) {
    await env.mountKube();
    const socket = await openKube();
    socket.accept();
    socket.control({ t: "progress", stage: "node" });
    if (code !== null) {
      socket.control({ t: "error", code });
    }
    socket.drop(1008);
    await settle();
    seen.push(pane(env.ui.root).querySelector(".banner-title").textContent);
    env.ui.stop();
    env.ui = null;
    env.rig.sockets.length = 0;
  }
  assert.deepEqual(seen, ["Not opened: the cluster or its agent refused.", "Not opened: the pod or container is gone.", "Closed by the server."]);
});

test("codes that only the SSH terminal knows are ignored on a Kubernetes terminal", async () => {
  await env.mountKube();
  const socket = await openKube();
  socket.accept();
  socket.control({ t: "error", code: "no_account" });
  socket.drop(1008);
  await settle();
  assert.match(bannerOf(env.ui.root), /Closed by the server\./);
});

test("a refused ticket says why: limit with the numbers, rate with a countdown that frees Choose again, denied with the reference, feature off", async () => {
  await env.mountKube({ [KUBE_TICKET_ROUTE]: json(429, { error: "limit", open: 4, max: 4, ref: "D-0123ABCD" }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  click(env.openButton());
  await settle();
  assert.match(bannerOf(env.ui.root), /Too many terminals\. You have 4 terminals open, and 4 is the most allowed at once\./);
  assert.match(bannerOf(env.ui.root), /D-0123ABCD/);
  assert.equal(env.rig.sockets.length, 0);
});

test("a ticket refused by the rate limit counts down from retry_after and enables Choose again at the end", async () => {
  await env.mountKube({ [KUBE_TICKET_ROUTE]: json(429, { error: "too_many_requests", retry_after: 12 }, { "Retry-After": "12" }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  click(env.openButton());
  await settle();
  const again = () => Array.from(pane(env.ui.root).querySelectorAll(".term-banner .btn")).find((button) => button.textContent === "Choose again");
  assert.match(bannerOf(env.ui.root), /Too many connection attempts\./);
  assert.match(bannerOf(env.ui.root), /Try again in 12 seconds\./);
  assert.equal(again().disabled, true);
  env.rig.clock.advance(5000);
  assert.match(bannerOf(env.ui.root), /Try again in 7 seconds\./);
  env.rig.clock.advance(7000);
  assert.match(bannerOf(env.ui.root), /You can choose again now\./);
  assert.equal(again().disabled, false);
});

test("a ticket answered 404 means the feature is off: the page says so and the SSH terminal stays on", async () => {
  await env.mountKube({ [KUBE_TICKET_ROUTE]: json(404, { error: "not_found" }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  click(env.openButton());
  await settle();
  assert.match(bannerOf(env.ui.root), /Terminals in pods are turned off\./);
  assert.equal(env.ui.root.querySelector(".rail a[href='#/terminal']") !== null, true);
  assert.equal(env.ui.root.querySelector(".kind-switch"), null);
});

test("Choose again opens the picker with the cluster, user and namespace kept and the pods listed again; the new terminal replaces the ended one", async () => {
  await env.mountKube();
  const first = await openKube();
  first.accept();
  first.control(READY);
  first.control({ t: "exit", status: 0, signal: null });
  first.drop(1000);
  await settle();
  const namespaces = env.calls("/v1/web/kube/namespaces").length;
  const pods = env.calls("/v1/web/kube/pods").length;
  await env.press(pane(env.ui.root).querySelector(".term-banner"), "Choose again");
  await until(() => env.calls("/v1/web/kube/pods").length === pods + 1, "the fresh pods listing");
  await settle();
  const dialog = document.querySelector(".modal.quick");
  assert.equal(dialog.querySelector(".kind-switch input[value=kube]").checked, true);
  assert.deepEqual(Array.from(dialog.querySelectorAll(".guide-step")).map((item) => item.className.replace("guide-step ", "")), ["done", "done", "done", "current"]);
  assert.match(dialog.querySelector(".guide-step[data-id=namespace]").textContent, /payments/);
  assert.match(dialog.querySelector(".guide-step[data-id=user]").textContent, /alice@example\.com/);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, namespaces);
  assert.equal(env.calls("/v1/web/kube/pods").at(-1).body.namespace, "payments");
  const row = Array.from(dialog.querySelectorAll(".quick-row")).find((item) => item.querySelector(".name").textContent === "ledger-0");
  await env.press(row, "Choose", "Choose ledger-0");
  click(dialog.querySelector("footer .btn-primary"));
  await env.waitSocket(1);
  assert.deepEqual(tabLabels(env.ui.root).map((label) => label.replace(/\u00a0/g, " ")), ["prod-eu / payments / ledger-0 / ledger"]);
});

test("closing a connected Kubernetes terminal asks with the full label", async () => {
  await env.mountKube();
  const socket = await openKube();
  socket.accept();
  socket.control(READY);
  await settle();
  click(env.ui.root.querySelector("button[data-close]"));
  await settle();
  const dialog = document.querySelector("[role=dialog]");
  assert.match(dialog.querySelector("h2").textContent, /Close prod-eu \/ payments \/ api-7c9d8f-x2kq \/ api\?/);
  assert.equal(dialog.querySelector("strong").textContent, "prod-eu / payments / api-7c9d8f-x2kq / api");
});

test("Choose again when no cluster is left says so in the first step and Refresh asks the server again", async () => {
  await env.mountKube();
  const socket = await openKube();
  socket.accept();
  socket.control(READY);
  socket.control({ t: "exit", status: 0, signal: null });
  socket.drop(1000);
  await settle();
  env.ui.server.set(CLUSTERS_ROUTE, json(200, []));
  await env.press(pane(env.ui.root).querySelector(".term-banner"), "Choose again");
  await settle();
  const dialog = document.querySelector(".modal.quick");
  assert.match(dialog.querySelector(".guide-step[data-id=cluster]").textContent, /No clusters available to you.*None of your roles reaches a Kubernetes cluster yet/);
  env.ui.server.set(CLUSTERS_ROUTE, json(200, CLUSTERS));
  await env.press(dialog, "Refresh the list");
  assert.deepEqual(Array.from(dialog.querySelectorAll(".guide-step[data-id=cluster] .quick-row .name")).map((item) => item.textContent), ["prod-eu", "staging-eu", "lab-k3s"]);
});

async function fourTabsWithAnEndedKubeOne() {
  await env.mountKube();
  const kube = await openKube();
  kube.accept();
  kube.control(READY);
  kube.control({ t: "exit", status: 0, signal: null });
  kube.drop(1000);
  await settle();
  for (const [node, login] of [["web-01", "alice"], ["web-02", "deploy"], ["db-01", "postgres"]]) {
    await env.openTab(node, login);
  }
  assert.equal(tabLabels(env.ui.root).length, 4);
  click(env.ui.root.querySelector('[role="tab"]'));
  await settle();
}

function cancelDialog() {
  const dialog = document.querySelector(".modal.quick");
  click(Array.from(dialog.querySelectorAll("button")).find((item) => item.textContent.trim() === "Cancel"));
}

test("with the tab cap full of three live terminals and one ended Kubernetes one, Choose again can still open: the ended tab is replaced", async () => {
  await fourTabsWithAnEndedKubeOne();
  await env.press(pane(env.ui.root).querySelector(".term-banner"), "Choose again");
  await settle();
  const dialog = document.querySelector(".modal.quick");
  assert.match(dialog.querySelector("footer").textContent, /3 of 4 terminals open/);
  assert.equal(dialog.querySelector("footer").textContent.includes("All 4 terminals are open"), false);
  const row = Array.from(dialog.querySelectorAll(".quick-row")).find((item) => item.querySelector(".name").textContent === "ledger-0");
  await env.press(row, "Choose", "Choose ledger-0");
  const open = dialog.querySelector("footer .btn-primary");
  assert.equal(open.disabled, false);
  const before = env.rig.sockets.length;
  click(open);
  await env.waitSocket(before);
  const labels = tabLabels(env.ui.root).map((label) => label.replace(/\u00a0/g, " "));
  assert.equal(labels.length, 4);
  assert.deepEqual(labels.filter((label) => label.includes("/")), ["prod-eu / payments / ledger-0 / ledger"]);
});

test("Cancel in the Choose again dialog leaves the ended tab where it is", async () => {
  await fourTabsWithAnEndedKubeOne();
  const before = tabLabels(env.ui.root);
  await env.press(pane(env.ui.root).querySelector(".term-banner"), "Choose again");
  await settle();
  cancelDialog();
  await settle();
  assert.equal(document.querySelector(".modal.quick"), null);
  assert.deepEqual(tabLabels(env.ui.root), before);
  assert.match(bannerOf(env.ui.root), /Session ended/);
});
