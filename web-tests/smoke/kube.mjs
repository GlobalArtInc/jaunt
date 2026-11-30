import { PANE, closeAllTabs, fail, layout, until, waitConnected } from "./kit.mjs";
import { defaultKube } from "./kube-stub.mjs";

export const PICK = ".kpick";
const step = (id) => `.guide-step[data-id="${id}"]`;
const ROW = (name) => `${PICK} .quick-row:has(.name:text-is("${name}"))`;

export function arrangeKube(stub) {
  Object.assign(stub.kube, defaultKube(), { enabled: true, calls: [], violations: [], queue: [], gate: null });
  stub.kube.clusters.push({ cluster: "staging", labels: { env: "staging" }, connected: false, users: ["view"], recording: "off" });
  stub.terminal.kubeRecording = "full";
  stub.terminal.plan = null;
  stub.terminal.openOverride = null;
}

export async function newTerminalDialog(page, narrow) {
  if ((await page.locator(".modal.quick").count()) > 0) return;
  await page.click(narrow ? '.switcher .icon-btn[aria-label="New terminal"]' : '.tabbar button:has-text("New terminal")');
  await page.waitForSelector(".modal.quick");
}

export async function toKubeKind(page) {
  await page.click('.kind-switch label:has-text("Kubernetes pod")');
}

export async function chooseUntilPods(page, context, { cluster, user = null, namespace }) {
  await page.click(`${PICK} button[aria-label="Choose ${cluster}"]`);
  if (user !== null) {
    await page.waitForSelector(`${step("user")}.current`);
    await page.click(`${step("user")} .pick-btn:has-text("${user}")`);
  }
  await page.waitForSelector(`${step("namespace")} .pick-list, ${step("namespace")} .banner, ${step("namespace")} .manual`);
  if ((await page.locator(`${step("namespace")} .pick-list`).count()) > 0) {
    await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("${namespace}"))`);
  }
  await page.waitForSelector(`${step("pod")} .quick-row, ${step("pod")} .banner, ${step("pod")} .manual, ${step("pod")} .empty`);
}

export async function pickPod(page, pod, container) {
  const row = ROW(pod);
  if ((await page.locator(`${row} button[aria-expanded]`).count()) > 0) {
    await page.click(`${row} button[aria-expanded]`);
    await page.click(`${row} label.pick-login:has(input[value="${container}"])`);
  } else {
    await page.click(`${row} button:text-is("Choose")`);
  }
}

export async function openKubeTerminal(page, stub, context, narrow, { cluster = "prod-eu", user = "alice@example.com", namespace = "payments", pod = "ledger-0", container = "ledger" } = {}) {
  const before = stub.terminal.sessions.length;
  const inline = (await page.locator(".panel.quick").count()) > 0;
  if (!inline) {
    await newTerminalDialog(page, narrow);
  }
  if ((await page.locator('.kind-switch input[value="kube"]:checked').count()) === 0) await toKubeKind(page);
  await chooseUntilPods(page, context, { cluster, user: stub.kube.clusters.find((entry) => entry.cluster === cluster).users.length > 1 ? user : null, namespace });
  await pickPod(page, pod, container);
  const scope = inline ? ".panel.quick" : ".modal.quick";
  await page.waitForSelector(`${scope} footer .btn-primary:not([disabled])`);
  await page.click(`${scope} footer .btn-primary`);
  await until(() => stub.terminal.sessions.length === before + 1, "the kube session", context);
  return stub.terminal.sessions.at(-1);
}

async function measure(page, context, label, narrow) {
  const result = await layout(page, context, label, narrow);
  const states = await page.evaluate(() => {
    const live = document.querySelectorAll("[role=status], [role=alert]").length;
    const hoverOnly = document.querySelectorAll("[title]:not(.ttab-btn):not(.switcher-btn):not([aria-label]):not(button):not(.tabbar-end *)").length;
    return { live, hoverOnly };
  });
  if (states.live === 0) fail(context, `${label}: no live region on the page`);
  return result;
}

export async function freshPicker(page, stub, hash = "#/terminal?cluster=prod-eu", reply = null) {
  await page.goto(stub.origin + "/#/terminal");
  await page.reload();
  await page.waitForSelector(".panel.quick");
  if (reply !== null) stub.kube.queue.push(reply);
  await page.evaluate((value) => {
    location.hash = value;
  }, hash);
  await page.waitForSelector(PICK);
}

async function setHash(page, hash) {
  await page.evaluate((value) => {
    location.hash = value;
  }, hash);
  await page.waitForTimeout(150);
}

export async function kubeScreens(page, stub, context, width, theme, narrow, snap) {
  arrangeKube(stub);
  await page.goto(stub.origin + "/#/terminal");
  await page.waitForSelector(".panel.quick");
  await measure(page, context, "kube-switch-ssh", narrow);
  await snap(page, "k1b-switch-server", width, theme);
  await toKubeKind(page);
  await measure(page, context, "kube-clusters", narrow);
  await snap(page, "k2-picker-clusters", width, theme);
  await chooseUntilPods(page, context, { cluster: "prod-eu", user: "alice@example.com", namespace: "payments" });
  await measure(page, context, "kube-pods", narrow);
  await snap(page, "k2b-picker-pods", width, theme);
  await page.fill(`${step("pod")} input[type=search]`, "ledger");
  await page.click(`${ROW("ledger-0")} button:text-is("Choose")`);
  await measure(page, context, "kube-pod-chosen", narrow);
  await snap(page, "k2b-picker-ready", width, theme);
  const enabled = await page.locator(".panel.quick footer .btn-primary:not([disabled])").count();
  if (enabled !== 1) fail(context, "Open is not enabled for a complete choice");
  const calls = stub.kube.calls.map((call) => call.kind);
  if (calls.join() !== "namespaces,pods") fail(context, "the listing calls were " + calls.join());

  await page.click(".panel.quick footer .btn-primary");
  await until(() => stub.terminal.sessions.length > 0, "the kube session", context);
  await page.waitForSelector(`${PANE} .term-host canvas`);
  await waitConnected(page);
  await measure(page, context, "kube-terminal", narrow);
  await snap(page, "k4-terminal", width, theme);
  const text = await page.locator(`${PANE} .statusbar`).textContent();
  for (const word of ["Cluster", "prod-eu", "Namespace", "payments", "Pod", "ledger-0", "Container", "ledger", "As", "alice@example.com", "This session is recorded"]) {
    if (!narrow && !text.includes(word)) fail(context, "the status bar lacks " + word);
  }
  const record = stub.terminal.sessions.at(-1);
  await page.click(`${PANE} .term-host`);
  await page.keyboard.type("echo hello\n");
  await until(() => record.input.flat().length >= 11, "typed input", context);

  await snap(page, "k4-terminal-tab", width, theme, false);
  await openKubeTerminal(page, stub, context, narrow, { pod: "api-7c9d8f-x2kq", container: "api" });
  await page.waitForSelector(`${PANE} .term-host canvas`);
  await waitConnected(page);
  await measure(page, context, "kube-two-tabs", narrow);
  await snap(page, "k4-two-kube-tabs", width, theme, false);
  if (narrow) {
    const plus = await page.locator('.switcher .icon-btn[aria-label="New terminal"]').boundingBox();
    if (!plus || plus.width < 40) fail(context, "the New terminal button of the switcher shrank to " + (plus && plus.width));
  }

  record.sendText({ t: "exit", status: 137, signal: null });
  record.close(1000, "exit");
  await until(() => page.locator(".ttab-btn .st-off, .switcher-btn .st-off").count().then((count) => count > 0).catch(() => false), "the ended state", context).catch(() => undefined);
  if (!narrow) {
    await page.click('.ttab-btn:has(.tail:text-is("ledger-0 / ledger"))');
  } else {
    await page.click(".switcher-btn");
    await page.click('.switcher .menu [role=menuitemradio]:has-text("ledger-0")');
  }
  await page.waitForSelector(`${PANE} .term-banner .banner`);
  const banner = await page.locator(`${PANE} .term-banner`).textContent();
  if (!banner.includes("The shell exited with status 137.") || /Reconnect/.test(banner)) fail(context, "the exit banner says " + banner);
  await measure(page, context, "kube-exit", narrow);
  await snap(page, "k4b-exit", width, theme);

  const before = stub.kube.calls.length;
  await page.click(`${PANE} .term-banner button:text-is("Choose again")`);
  await page.waitForSelector(`.modal.quick ${PICK}`);
  await page.waitForSelector(`.modal.quick ${step("pod")} .quick-row`);
  const after = stub.kube.calls.slice(before).map((call) => call.kind);
  if (after.join() !== "pods") fail(context, "Choose again listed " + after.join());
  await measure(page, context, "kube-choose-again", narrow);
  await snap(page, "k1b-choose-again-dialog", width, theme, false);
  await page.click('.modal.quick button:text-is("Cancel")');
  await closeAllTabs(page, narrow);
}

const ENDS = [
  ["cluster_denied", { refuse: { code: "cluster_denied", close: 1008 } }, /the cluster or its agent refused/],
  ["not_found", { refuse: { code: "not_found", close: 1008 } }, /pod or container is gone/],
  ["exec_failed", { refuse: { code: "exec_failed", close: 1011 } }, /shell did not start/],
  ["too_many_requests", { refuse: { code: "too_many_requests", close: 1008 } }, /Too many connection attempts/],
  ["unavailable", { refuse: { code: "unavailable", close: 1011 } }, /cluster became unavailable/],
  ["revoked", { refuse: { code: "revoked", close: 4001 } }, /Access revoked/],
  ["denied", { refuse: { code: "denied", close: 1008 } }, /Access denied/],
  ["limit", { refuse: { code: "limit", close: 1008 } }, /Too many terminals/],
];

export async function kubeEnds(page, stub, context, width, theme, narrow, snap) {
  arrangeKube(stub);
  await page.goto(stub.origin + "/#/terminal");
  await page.waitForSelector(".panel.quick");
  for (const [name, plan, expected] of ENDS) {
    stub.terminal.plan = plan;
    await openKubeTerminal(page, stub, context, narrow);
    await page.waitForSelector(`${PANE} .term-banner .banner`);
    const banner = await page.locator(`${PANE} .term-banner`).textContent();
    if (!expected.test(banner)) fail(context, `${name}: the banner says ${banner}`);
    if (/Reconnect|RBAC/.test(banner)) fail(context, `${name}: the banner offers Reconnect or blames RBAC`);
    await measure(page, context, "kube-end-" + name, narrow);
    if (["cluster_denied", "not_found", "exec_failed", "too_many_requests"].includes(name)) await snap(page, "k4b-end-" + name, width, theme, false);
    await closeAllTabs(page, narrow);
    await page.goto(stub.origin + "/#/terminal");
    await page.waitForSelector(".panel.quick");
  }
  stub.terminal.plan = null;
  const record = await openKubeTerminal(page, stub, context, narrow);
  await waitConnected(page);
  record.idle(25);
  await page.waitForSelector(`${PANE} .term-banner .banner-warn`);
  await measure(page, context, "kube-idle-warning", narrow);
  record.sendText({ t: "error", code: "timeout" });
  record.close(4002, "idle");
  await page.waitForFunction(() => /inactivity/.test(document.querySelector(".term-pane:not([hidden]) .term-banner")?.textContent || ""));
  await measure(page, context, "kube-idle-end", narrow);
  await closeAllTabs(page, narrow);
}

async function pickStateScreens(page, stub, context, width, theme, narrow, snap) {
  const shot = async (name, label) => {
    await measure(page, context, label, narrow);
    await snap(page, name, width, theme);
  };
  const freshPicker = async (hash = "#/terminal?cluster=prod-eu", reply = null) => {
    await page.goto(stub.origin + "/#/terminal");
    await page.reload();
    await page.waitForSelector(".panel.quick");
    if (reply !== null) stub.kube.queue.push(reply);
    await page.evaluate((value) => {
      location.hash = value;
    }, hash.replace(/^#/, "#"));
    await page.waitForSelector(PICK);
  };

  let release = null;
  stub.kube.gate = new Promise((resolve) => {
    release = resolve;
  });
  await freshPicker("#/terminal?cluster=staging-eu");
  await page.waitForSelector(`${step("namespace")} .skel-list`);
  await shot("k3-loading", "kube-loading");
  release();
  stub.kube.gate = null;
  await page.waitForSelector(`${step("namespace")} .pick-list`);

  await freshPicker("#/terminal?cluster=ru-prod");
  await page.waitForSelector(`${step("namespace")} pre.command`);
  await shot("k3-exec-unsupported", "kube-exec-unsupported");

  await freshPicker("#/terminal?cluster=staging-eu", { status: 200, body: { exec_supported: true, namespaces: null, truncated: false } });
  await page.waitForSelector(`${step("namespace")} .manual`);
  await shot("k3-namespaces-null", "kube-namespaces-null");

  await freshPicker("#/terminal?cluster=staging-eu", { status: 200, body: { exec_supported: true, namespaces: null, truncated: false, too_large: true } });
  await page.waitForSelector(`${step("namespace")} .manual`);
  await shot("k3-too-large", "kube-too-large");

  await freshPicker("#/terminal?cluster=staging-eu");
  stub.kube.queue.push({ status: 200, body: { pods: null, truncated: false } });
  await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("payments"))`);
  await page.waitForSelector(`${step("pod")} .manual`);
  await shot("k3-pods-null", "kube-pods-null");

  await freshPicker("#/terminal?cluster=staging-eu");
  stub.kube.queue.push({ status: 200, body: { pods: [], truncated: false } });
  await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("payments-sandbox"))`);
  await page.waitForSelector(`${step("pod")} .empty`);
  await shot("k3-no-pods", "kube-no-pods");

  await freshPicker("#/terminal?cluster=staging-eu");
  stub.kube.queue.push({ status: 200, body: { pods: stub.kube.pods.default.pods, truncated: true } });
  await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("checkout"))`);
  await page.waitForSelector(`${step("pod")} .banner-info`);
  await shot("k2b-truncated", "kube-pods-truncated");

  await freshPicker("#/terminal?cluster=lab-k3s");
  await page.waitForSelector(`${step("cluster")} .banner-warn`);
  await shot("k3-offline", "kube-offline");

  for (const [name, reply, selector] of [
    ["k3-unavailable", { status: 503, body: { error: "unavailable" } }, ".banner-warn"],
    ["k3-denied", { status: 403, body: { error: "denied", ref: "D-0123ABCD" } }, ".banner-danger"],
    ["k3-rate", { status: 429, headers: { "Retry-After": "42" }, body: { error: "too_many_requests", retry_after: 42 } }, ".banner-warn"],
    ["k3-limit", { status: 429, body: { error: "limit" } }, ".banner-warn"],
  ]) {
    await freshPicker("#/terminal?cluster=staging-eu", reply);
    await page.waitForSelector(`${PICK} ${selector}`);
    await shot(name, "kube-" + name);
  }

}

async function hostileScreens(page, stub, context, width, theme, narrow, snap) {
  const many = Array.from({ length: 500 }, (_, index) => "team-" + String(index).padStart(3, "0"));
  const longPod = "api-" + "x".repeat(147);
  stub.kube.namespaces.default = { exec_supported: true, namespaces: many, truncated: true };
  stub.kube.pods.default = {
    pods: [
      { name: longPod, containers: [{ name: "c".repeat(63), running: true }] },
      { name: "mixed", containers: [{ name: "app", running: true }, { name: "sidecar", running: true }] },
    ],
    truncated: false,
  };
  stub.kube.clusters[2].labels = { "<img src=x onerror=1>": '"><script>window.__pwned=1</script>', rtl: "evil\u202egpj.exe", ["k".repeat(63)]: "v".repeat(63) };
  await page.goto(stub.origin + "/#/terminal");
  await page.reload();
  await page.waitForSelector(".panel.quick");
  await setHash(page, "#/terminal?cluster=staging-eu");
  await page.waitForSelector(`${step("namespace")} .pick-list`);
  const drawn = await page.locator(`${step("namespace")} .pick-btn`).count();
  if (drawn !== 50) fail(context, "the namespace list drew " + drawn);
  await measure(page, context, "kube-hostile-namespaces", narrow);
  await snap(page, "k5-hostile-namespaces", width, theme);
  await page.fill(`${step("namespace")} input[type=search]`, "team-49");
  await page.click(`${step("namespace")} .pick-btn >> nth=0`);
  await page.waitForSelector(`${step("pod")} .quick-row`);
  await page.click(`${ROW(longPod)} button:text-is("Choose")`);
  await measure(page, context, "kube-hostile-pod", narrow);
  await snap(page, "k5-hostile-pod", width, theme);
  stub.kube.pods.default.pods[0].containers[0].name = "c".repeat(63);
  await page.click(".panel.quick footer .btn-primary");
  await page.waitForSelector(`${PANE} .term-host canvas`);
  await waitConnected(page);
  await measure(page, context, "kube-hostile-terminal", narrow);
  await snap(page, "k5-hostile-terminal", width, theme);
  await newTerminalDialog(page, narrow);
  await page.waitForSelector(".modal.quick .quick-row");
  await measure(page, context, "kube-hostile-dialog-server", narrow);
  await snap(page, "k5-hostile-dialog-server", width, theme, false);
  await toKubeKind(page);
  await page.waitForSelector(`.modal.quick ${PICK} .quick-row .chip`);
  await measure(page, context, "kube-hostile-dialog-clusters", narrow);
  await snap(page, "k5-hostile-dialog-clusters", width, theme, false);
  const chipOverflow = await page.evaluate(() => Array.from(document.querySelectorAll(".modal .chip")).filter((chip) => chip.scrollWidth > chip.clientWidth + 1 || chip.getBoundingClientRect().right > document.documentElement.clientWidth).length);
  if (chipOverflow > 0) fail(context, chipOverflow + " chips of the dialog are clipped or stick out of the window");
  await page.click('.modal.quick button:text-is("Cancel")');
  const injected = await page.evaluate(() => ({ pwned: window.__pwned || null, images: document.querySelectorAll("main img, main script").length }));
  if (injected.pwned !== null || injected.images > 0) fail(context, "hostile names ran or created elements: " + JSON.stringify(injected));
  await closeAllTabs(page, narrow);
  Object.assign(stub.kube, defaultKube());
  stub.kube.clusters.push({ cluster: "staging", labels: { env: "staging" }, connected: false, users: ["view"], recording: "off" });
}

export async function kubePicker(page, stub, context, width, theme, narrow, snap) {
  arrangeKube(stub);
  await pickStateScreens(page, stub, context, width, theme, narrow, snap);
  await hostileScreens(page, stub, context, width, theme, narrow, snap);
  const violations = stub.kube.violations.concat(stub.terminal.violations);
  if (violations.length > 0) fail(context, "the stub saw requests outside the contract: " + violations.join("; "));
  const rejected = stub.terminal.handshakeFailures;
  if (rejected.length > 0) fail(context, "handshake refused: " + rejected.join(", "));
  stub.terminal.handshakeFailures.length = 0;
}
