import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath, pathToFileURL } from "node:url";

import { chromium } from "playwright";

import { PANE, closeAllTabs, quickOpen, until, waitConnected } from "./kit.mjs";
import { arrangeKube, chooseUntilPods, freshPicker, newTerminalDialog, openKubeTerminal, pickPod, toKubeKind } from "./kube.mjs";
import { startStub } from "./stub.mjs";

const ROOT = (process.env.PAIR_OUT || fileURLToPath(new URL("../screenshots-out/k8b/", import.meta.url))).replace(/\/?$/, "/");
const MOCKUPS = process.env.MOCKUP_DIR || "/Users/rozmarinus/.local/share/jaunt-coord/mockups/kube-exec/";
const WIDTHS = [1440, 380];
const PERMISSIONS = ["nodes.approve", "sessions.read", "sessions.terminate", "audit.read"];
const step = (id) => `.guide-step[data-id="${id}"]`;
const t = Math.floor(Date.now() / 1000);
const TARGETS = [
  { node: "web-01", labels: { env: "prod" }, connected: true, pinned: false, logins: ["alice"], hidden_logins: [] },
  { node: "db-01", labels: { env: "prod" }, connected: true, pinned: false, logins: ["postgres"], hidden_logins: [] },
  { node: "db-02", labels: { env: "staging" }, connected: true, pinned: false, logins: ["alice"], hidden_logins: [] },
  { node: "web-02", labels: { env: "staging" }, connected: true, pinned: false, logins: ["deploy"], hidden_logins: [] },
];

function arrange(stub) {
  stub.setTargets(TARGETS.map((entry) => ({ ...entry })));
  stub.setRecent([]);
  arrangeKube(stub);
  stub.kube.pods["staging-eu/checkout"] = { pods: [{ name: "web-6d5f8-p2xqz", containers: [{ name: "web", running: true }] }], truncated: false };
  stub.terminal.nodeMs = null;
  stub.terminal.recording = "full";
  stub.terminal.maxPerUser = 4;
  stub.terminal.openOverride = null;
  stub.terminal.denyNext = null;
}

async function signIn(page, stub) {
  await page.goto(stub.origin + "/");
  await page.click("a.btn-primary");
  await page.waitForSelector(".rail a", { state: "attached" });
}

const NAMES = { pod: "api-7c9d8f-x2kq", container: "api" };

async function resourcesMenu(page, stub, name) {
  await page.goto(stub.origin + "/#/resources");
  await page.reload();
  await page.waitForSelector("table.data tbody tr");
  await page.waitForTimeout(200);
  await page.click(`table.data tbody tr:has(a.name:text-is("${name}")) .btn-connect`);
  await page.waitForSelector(".menu");
}

async function fresh(page, stub) {
  await page.goto(stub.origin + "/#/terminal");
  await page.reload();
  await page.waitForSelector(".panel.quick");
}

async function ended(page, stub, narrow, plan, afterOpen) {
  await fresh(page, stub);
  stub.terminal.plan = plan;
  const record = await openKubeTerminal(page, stub, "pairs", narrow, NAMES);
  if (afterOpen) {
    await afterOpen(record);
  }
  await page.waitForSelector(`${PANE} .term-banner .banner`);
  return PANE;
}

async function connected(page, stub, narrow, options = {}) {
  await fresh(page, stub);
  const record = await openKubeTerminal(page, stub, "pairs", narrow, { ...NAMES, ...options });
  await page.waitForSelector(`${PANE} .term-host canvas`);
  await waitConnected(page);
  return record;
}

async function typeLine(page, line) {
  await page.click(`${PANE} .term-host`);
  await page.keyboard.type(line + "\n");
}

const P = [];
function pair(spec) {
  P.push(spec);
}

pair({ id: "1-menu-online", mock: ["1-entry.html", ".mock-variants .mock-variant .menu", 0], themes: ["light", "dark"], ours: async (page, stub) => { await resourcesMenu(page, stub, "prod-eu"); return ".menu"; } });
pair({ id: "1-menu-offline", mock: ["1-entry.html", ".mock-variants .mock-variant .menu", 1], themes: ["light"], ours: async (page, stub) => { await resourcesMenu(page, stub, "staging"); return ".menu"; } });
pair({
  id: "1-menu-off",
  mock: ["1-entry.html", ".mock-variants .mock-variant .menu", 2],
  themes: ["light"],
  ours: async (page, stub) => {
    stub.kube.enabled = false;
    await resourcesMenu(page, stub, "prod-eu");
    return ".menu";
  },
});
pair({
  id: "1-menu-cluster-page",
  mock: ["1-entry.html", ".menu.menu-static", 3],
  themes: ["light"],
  ours: async (page, stub) => {
    await page.goto(stub.origin + "/#/resources/service/s-prod-eu");
    await page.reload();
    await page.waitForSelector(".btn-connect");
    await page.waitForTimeout(300);
    await page.click(".btn-connect");
    await page.waitForSelector(".menu");
    return ".menu";
  },
});
pair({
  id: "1b-new-terminal",
  mock: ["1b-new-terminal.html", ".modal.quick", 0],
  themes: ["light", "dark"],
  ours: async (page, stub, narrow) => {
    await fresh(page, stub);
    await quickOpen(page, "web-01", "alice", narrow);
    await page.waitForSelector(`${PANE} .term-host canvas`);
    await newTerminalDialog(page, narrow);
    await toKubeKind(page);
    return ".modal.quick";
  },
});
pair({
  id: "2-picker-namespaces",
  mock: ["2-picker.html", "section.panel.quick", 0],
  themes: ["light"],
  ours: async (page, stub) => {
    await freshPicker(page, stub, "#/terminal?cluster=prod-eu");
    await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`);
    await page.waitForSelector(`${step("namespace")} .pick-list`);
    return ".panel.quick";
  },
});
pair({ id: "2-picker-user", mock: ["2-picker.html", "section.panel.quick", 1], themes: ["light"], ours: async (page, stub) => { await freshPicker(page, stub, "#/terminal?cluster=prod-eu"); return ".panel.quick"; } });
pair({
  id: "2-picker-loading",
  mock: ["2-picker.html", "section.panel.quick", 2],
  themes: ["light"],
  ours: async (page, stub) => {
    await page.goto(stub.origin + "/#/terminal");
    await page.reload();
    await page.waitForSelector(".panel.quick");
    stub.kube.gate = new Promise((resolve) => {
      stub.kube.release = resolve;
    });
    await page.evaluate(() => {
      location.hash = "#/terminal?cluster=staging-eu";
    });
    await page.waitForSelector(`${step("namespace")} .skel-list`);
    return ".panel.quick";
  },
  after: async (page, stub) => {
    stub.kube.release();
    stub.kube.gate = null;
  },
});
pair({
  id: "2b-pods-containers",
  mock: ["2b-picker-ready.html", "section.panel.quick", 0],
  themes: ["light", "dark"],
  ours: async (page, stub) => {
    await freshPicker(page, stub, "#/terminal?cluster=prod-eu");
    await chooseUntilPods(page, "pairs", { cluster: "prod-eu", user: null, namespace: "payments" }).catch(async () => {
      await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`);
      await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("payments"))`);
    });
    await page.waitForSelector(`${step("pod")} .quick-row`);
    await pickPod(page, "api-7c9d8f-x2kq", "api");
    return ".panel.quick";
  },
});
pair({
  id: "2b-one-container",
  mock: ["2b-picker-ready.html", "section.panel.quick", 1],
  themes: ["light"],
  ours: async (page, stub) => {
    await freshPicker(page, stub, "#/terminal?cluster=prod-eu");
    await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`);
    await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("payments"))`);
    await page.waitForSelector(`${step("pod")} .quick-row`);
    await page.fill(`${step("pod")} input[type=search]`, "ledger");
    await page.click('.kpick button[aria-label="Choose ledger-0"]');
    return ".panel.quick";
  },
});
pair({
  id: "2b-truncated",
  mock: ["2b-picker-ready.html", "section.panel.quick", 2],
  themes: ["light"],
  ours: async (page, stub) => {
    await freshPicker(page, stub, "#/terminal?cluster=prod-eu");
    await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`);
    stub.kube.queue.push({ status: 200, body: { pods: [{ name: "checkout-7b8c9d-2kfjq", containers: [{ name: "checkout", running: true }] }], truncated: true } });
    await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("checkout"))`);
    await page.waitForSelector(`${step("pod")} .banner-info`);
    await page.fill(`${step("pod")} input[type=search]`, "checkout-7");
    await page.fill(`${step("pod")} input[type=text] >> nth=0`, "checkout-7b8c9d-zz41p");
    await page.click(`${step("pod")} button:text-is("Use this pod")`);
    return ".panel.quick";
  },
});

async function stateAt(page, stub, cluster, reply, after) {
  await freshPicker(page, stub, "#/terminal?cluster=" + cluster, reply || null);
  if (after) await after();
  return ".panel.quick";
}

pair({ id: "3-exec-unsupported", mock: ["3-picker-states.html", ".mock-variant .panel.quick", 1], themes: ["light"], ours: async (page, stub) => { await stateAt(page, stub, "ru-prod"); await page.waitForSelector(`${step("namespace")} pre.command`); return ".panel.quick"; } });
pair({ id: "3-namespaces-null", mock: ["3-picker-states.html", ".mock-variant .panel.quick", 2], themes: ["light"], ours: async (page, stub) => { await freshPicker(page, stub, "#/terminal?cluster=prod-eu", { status: 200, body: { exec_supported: true, namespaces: null, truncated: false } }); await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`); await page.waitForSelector(`${step("namespace")} .manual`); await page.fill(`${step("namespace")} input[type=text]`, "payments"); return ".panel.quick"; } });
pair({ id: "3-too-large", mock: ["3-picker-states.html", ".mock-variant .panel.quick", 3], themes: ["light"], ours: async (page, stub) => { await freshPicker(page, stub, "#/terminal?cluster=prod-eu", { status: 200, body: { exec_supported: true, namespaces: null, truncated: false, too_large: true } }); await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`); await page.waitForSelector(`${step("namespace")} .manual`); return ".panel.quick"; } });
pair({
  id: "3-pods-null",
  mock: ["3-picker-states.html", ".mock-variant .panel.quick", 4],
  themes: ["light"],
  ours: async (page, stub) => {
    await freshPicker(page, stub, "#/terminal?cluster=prod-eu");
    await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`);
    stub.kube.queue.push({ status: 200, body: { pods: null, truncated: false } });
    await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("payments"))`);
    await page.waitForSelector(`${step("pod")} .manual`);
    await page.fill(`${step("pod")} input[type=text] >> nth=0`, "api-7c9d8f-x2kq");
    return ".panel.quick";
  },
});
pair({
  id: "3-no-pods",
  mock: ["3-picker-states.html", ".mock-variant .panel.quick", 5],
  themes: ["light"],
  ours: async (page, stub) => {
    await freshPicker(page, stub, "#/terminal?cluster=prod-eu");
    await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`);
    stub.kube.queue.push({ status: 200, body: { pods: [], truncated: false } });
    await page.click(`${step("namespace")} .pick-btn:has(.mono:text-is("payments-sandbox"))`);
    await page.waitForSelector(`${step("pod")} .empty`);
    return ".panel.quick";
  },
});
pair({ id: "3-offline", mock: ["3-picker-states.html", ".mock-variant .panel.quick", 6], themes: ["light"], ours: async (page, stub) => { await stateAt(page, stub, "lab-k3s"); await page.waitForSelector(`${step("cluster")} .banner-warn`); return ".panel.quick"; } });
for (const [id, index, reply, selector] of [
  ["3-unavailable", 7, { status: 503, body: { error: "unavailable" } }, ".banner-warn"],
  ["3-denied", 8, { status: 403, body: { error: "denied", ref: "D-0123ABCD" } }, ".banner-danger"],
  ["3-rate", 10, { status: 429, headers: { "Retry-After": "42" }, body: { error: "too_many_requests", retry_after: 42 } }, ".banner-warn"],
]) {
  pair({
    id,
    mock: ["3-picker-states.html", ".mock-variant .panel.quick", index],
    themes: ["light"],
    ours: async (page, stub) => {
      await freshPicker(page, stub, "#/terminal?cluster=prod-eu", reply);
      await page.click(`${step("user")} .pick-btn:has-text("alice@example.com")`);
      await page.waitForSelector(`.kpick ${selector}`);
      return ".panel.quick";
    },
  });
}
pair({
  id: "3-terminals-limit",
  tall: true,
  mock: ["3-picker-states.html", ".mock-variant .panel.quick", 9],
  themes: ["light"],
  ours: async (page, stub, narrow) => {
    await fresh(page, stub);
    for (const [node, login] of [["web-01", "alice"], ["db-01", "postgres"], ["db-02", "alice"]]) {
      await quickOpen(page, node, login, narrow);
      await page.waitForSelector(`${PANE} .term-host canvas`);
      await newTerminalDialog(page, narrow);
      await page.click('.modal.quick button:text-is("Cancel")');
    }
    await openKubeTerminal(page, stub, "pairs", narrow, { pod: "api-7c9d8f-x2kq", container: "api" });
    await page.waitForSelector(`${PANE} .term-host canvas`);
    await waitConnected(page);
    await page.evaluate(() => {
      location.hash = "#/terminal?cluster=prod-eu";
    });
    await page.waitForSelector(`.modal.quick ${step("user")}.current`);
    await page.click(`.modal.quick ${step("user")} .pick-btn:has-text("alice@example.com")`);
    await page.click(`.modal.quick ${step("namespace")} .pick-btn:has(.mono:text-is("payments"))`);
    await page.waitForSelector(`.modal.quick ${step("pod")} .quick-row`);
    await pickPod(page, "api-7c9d8f-x2kq", "api");
    const footer = await page.locator(".modal.quick footer").textContent();
    if (!/All 4 terminals are open\. Close one to open another\./.test(footer)) throw new Error("the footer of the limited dialog says " + footer);
    return ".modal.quick";
  },
});
pair({
  id: "3-no-clusters",
  mock: ["3-picker-states.html", ".mock-variant .panel.quick", 11],
  themes: ["light"],
  ours: async (page, stub, narrow) => {
    await connected(page, stub, narrow);
    await typeLine(page, "exit");
    await page.waitForSelector(`${PANE} .term-banner .banner`);
    stub.kube.clusters = [];
    await page.click(`${PANE} .term-banner button:text-is("Choose again")`);
    await page.waitForSelector(`.modal.quick .empty`);
    return ".modal.quick";
  },
});

pair({
  id: "4-terminal",
  mock: ["4-terminal.html", "main > .ws", 0],
  themes: ["light", "dark"],
  ours: async (page, stub, narrow) => {
    await fresh(page, stub);
    await quickOpen(page, "web-01", "alice", narrow);
    await page.waitForSelector(`${PANE} .term-host canvas`);
    await newTerminalDialog(page, narrow);
    await toKubeKind(page);
    await chooseUntilPods(page, "pairs", { cluster: "prod-eu", user: "alice@example.com", namespace: "payments" });
    await pickPod(page, "api-7c9d8f-x2kq", "api");
    await page.click(".modal.quick footer .btn-primary");
    await until(() => stub.terminal.sessions.length === 2, "the kube session", "pairs");
    await waitConnected(page);
    await newTerminalDialog(page, narrow);
    await page.click('.modal.quick .kind-switch label:has-text("Kubernetes pod")');
    await page.click('.modal.quick button[aria-label="Choose staging-eu"]');
    await page.click('.modal.quick .guide-step[data-id="namespace"] .pick-btn:has(.mono:text-is("checkout"))');
    await page.click('.modal.quick button[aria-label="Choose web-6d5f8-p2xqz"]');
    await page.click(".modal.quick footer .btn-primary");
    await until(() => stub.terminal.sessions.length === 3, "the second kube session", "pairs");
    await waitConnected(page);
    await typeLine(page, "exit");
    await page.waitForSelector(`${PANE} .term-banner .banner`);
    if (narrow) {
      await page.click(".switcher-btn");
      await page.click('.switcher .menu [role=menuitemradio]:has-text("api-7c9d8f-x2kq")');
    } else {
      await page.click('.ttab-btn:has(.tail:text-is("api-7c9d8f-x2kq / api"))');
    }
    await page.waitForSelector(`${PANE} .term-host canvas`);
    await page.waitForTimeout(400);
    return ".ws";
  },
});

pair({ id: "4b-opening", mock: ["4b-terminal-ends.html", ".mock-variant .term-pane", 0], themes: ["light"], ours: async (page, stub, narrow) => { await fresh(page, stub); stub.terminal.plan = { hold: true }; await openKubeTerminal(page, stub, "pairs", narrow, NAMES); await page.waitForSelector(`${PANE} .step-list`); return PANE; } });
for (const [id, index, line] of [["4b-exit-0", 1, "exit"], ["4b-exit-137", 2, "exit 137"], ["4b-exit-null", 3, "exit null"]]) {
  pair({
    id,
    mock: ["4b-terminal-ends.html", ".mock-variant .term-pane", index],
    themes: ["light"],
    ours: async (page, stub, narrow) => {
      await connected(page, stub, narrow);
      await typeLine(page, line);
      await page.waitForSelector(`${PANE} .term-banner .banner`);
      return PANE;
    },
  });
}
for (const [id, index, plan] of [
  ["4b-cluster-denied", 4, { refuse: { code: "cluster_denied", close: 1008 } }],
  ["4b-not-found", 5, { refuse: { code: "not_found", close: 1008 } }],
  ["4b-exec-failed", 6, { refuse: { code: "exec_failed", close: 1011 } }],
]) {
  pair({ id, mock: ["4b-terminal-ends.html", ".mock-variant .term-pane", index], themes: ["light"], ours: async (page, stub, narrow) => ended(page, stub, narrow, plan) });
}
pair({ id: "4b-revoked", mock: ["4b-terminal-ends.html", ".mock-variant .term-pane", 7], themes: ["light"], ours: async (page, stub, narrow) => { const record = await connected(page, stub, narrow); record.sendText({ t: "error", code: "revoked" }); record.close(4001, "revoked"); await page.waitForSelector(`${PANE} .term-banner .banner`); return PANE; } });
for (const [id, index, code] of [["4b-idle", 8, 4002], ["4b-too-big", 9, 1009]]) {
  pair({
    id,
    mock: ["4b-terminal-ends.html", ".mock-variant .term-pane", index],
    themes: ["light"],
    ours: async (page, stub, narrow) => {
      const record = await connected(page, stub, narrow);
      record.close(code, "x");
      await page.waitForSelector(`${PANE} .term-banner .banner`);
      return PANE;
    },
  });
}
pair({ id: "4b-unavailable", mock: ["4b-terminal-ends.html", ".mock-variant .term-pane", 10], themes: ["light"], ours: async (page, stub, narrow) => { const record = await connected(page, stub, narrow); record.sendText({ t: "error", code: "unavailable" }); record.close(1011, "x"); await page.waitForSelector(`${PANE} .term-banner .banner`); return PANE; } });
pair({
  id: "4b-ticket-limit",
  mock: ["4b-terminal-ends.html", ".mock-variant .term-pane", 11],
  themes: ["light"],
  ours: async (page, stub, narrow) => {
    await fresh(page, stub);
    stub.terminal.denyNext = { status: 429, body: { error: "limit", open: 4, max: 4, ref: "D-0123ABCD" } };
    await page.evaluate(() => undefined);
    const before = stub.terminal.sessions.length;
    await openKubeTerminal(page, stub, "pairs", narrow, NAMES).catch(() => undefined);
    await page.waitForSelector(`${PANE} .term-banner .banner`);
    void before;
    return PANE;
  },
});

async function measureOurs(page, selector, narrow) {
  return page.evaluate(
    ({ selector: query, narrow: isNarrow }) => {
      const root = document.querySelector(query);
      const visible = (node) => {
        const box = node.getBoundingClientRect();
        const style = getComputedStyle(node);
        return box.width > 0 && box.height > 0 && style.visibility !== "hidden" && style.display !== "none";
      };
      let smallest = 99;
      let dataSmallest = 99;
      const dataOffenders = [];
      const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
      while (walker.nextNode()) {
        const parent = walker.currentNode.parentElement;
        if (!parent || walker.currentNode.data.trim() === "" || parent.closest(".term-host, .visually-hidden") || !visible(parent)) continue;
        const size = parseFloat(getComputedStyle(parent).fontSize);
        smallest = Math.min(smallest, size);
        if (parent.matches(".statusbar .mono, .pick-btn .mono, .quick-row .name, .guide-summary > .mono, .tail, .pre, .target-line .mono, .logins .mono, .cont-line, .pick-login .mono, .names, .names .mono, .chip, .chip .k, .switcher-btn .mono")) {
          dataSmallest = Math.min(dataSmallest, size);
          if (size < 14) dataOffenders.push((parent.className || parent.tagName) + ": " + walker.currentNode.data.trim().slice(0, 24) + " " + size);
        }
      }
      const targets = [];
      for (const node of root.querySelectorAll("button, a.btn, .pick-btn, .pick-login, .seg label, input[type=text], input[type=search]")) {
        if (!visible(node)) continue;
        targets.push(Math.round(node.getBoundingClientRect().height));
      }
      const clipped = [];
      for (const node of root.querySelectorAll("*")) {
        if (!visible(node) || node.closest(".term-host")) continue;
        const style = getComputedStyle(node);
        if (node.scrollWidth > node.clientWidth + 1 && style.overflowX !== "visible" && style.textOverflow !== "ellipsis" && !node.matches("pre, .visually-hidden, .ttabs") && !node.closest(".visually-hidden")) clipped.push(node.className || node.tagName);
      }
      const box = root.getBoundingClientRect();
      return {
        smallestText: smallest === 99 ? null : smallest,
        smallestDataText: dataSmallest === 99 ? null : dataSmallest,
        dataOffenders: dataOffenders.slice(0, 5),
        smallestTarget: targets.length ? Math.min(...targets) : null,
        targetsUnder40: isNarrow ? targets.filter((height) => height < 40).length : null,
        horizontalScroll: document.documentElement.scrollWidth - window.innerWidth,
        clippedElements: clipped.slice(0, 5),
        width: Math.round(box.width),
        height: Math.round(box.height),
      };
    },
    { selector, narrow },
  );
}

function lines(text) {
  return text
    .replace(/\u00a0/g, " ")
    .split("\n")
    .map((line) => line.replace(/\s+/g, " ").trim())
    .filter((line) => line !== "");
}

async function compose(browser, name, left, right, width) {
  const page = await browser.newPage({ viewport: { width: width === 380 ? 800 : 2000, height: 600 } });
  const a = left.toString("base64");
  const b = right.toString("base64");
  await page.setContent(`<body style="margin:0;font:14px sans-serif;background:#888"><div style="display:flex;gap:12px;align-items:flex-start;padding:8px"><div><div style="color:#fff;padding:2px 0">mockup</div><img src="data:image/png;base64,${a}"></div><div><div style="color:#fff;padding:2px 0">ours</div><img src="data:image/png;base64,${b}"></div></div></body>`);
  await page.screenshot({ path: `${ROOT}side-by-side/${name}.png`, fullPage: true });
  await page.close();
}

async function main() {
  for (const dir of ["ours", "mockup", "side-by-side"]) await mkdir(ROOT + dir, { recursive: true });
  const browser = await chromium.launch();
  const report = [];
  const only = process.env.PAIR_ONLY ? process.env.PAIR_ONLY.split(",") : null;
  const stub = await startStub({ permissions: PERMISSIONS });
  try {
    for (const width of WIDTHS) {
      const narrow = width <= 640;
      for (const theme of ["light", "dark"]) {
        const context = await browser.newContext({ viewport: { width, height: width === 380 ? 800 : 900 }, colorScheme: theme, deviceScaleFactor: 1, reducedMotion: "reduce" });
        const page = await context.newPage();
        page.on("pageerror", (error) => console.error("page error", String(error)));
        await signIn(page, stub);
        const mockContext = await browser.newContext({ viewport: { width, height: width === 380 ? 800 : 900 }, colorScheme: theme, deviceScaleFactor: 1 });
        const mockPage = await mockContext.newPage();
        for (const spec of P) {
          if (!spec.themes.includes(theme) || (only && !only.includes(spec.id))) continue;
          arrange(stub);
          const name = `${spec.id}-${width}-${theme}`;
          try {
            if (spec.tall) await page.setViewportSize({ width, height: width === 380 ? 1800 : 1400 });
            const selector = await spec.ours(page, stub, narrow);
            await page.waitForTimeout(250);
            const oursLocator = page.locator(selector).first();
            const ours = await oursLocator.screenshot({ path: `${ROOT}ours/${name}.png` });
            const measures = await measureOurs(page, selector, narrow);
            const oursText = await oursLocator.innerText();
            if (spec.after) await spec.after(page, stub);
            if (spec.tall) await page.setViewportSize({ width, height: width === 380 ? 800 : 900 });
            await mockPage.goto(pathToFileURL(MOCKUPS + spec.mock[0]).href + (theme === "dark" ? "?theme=dark" : ""));
            await mockPage.waitForTimeout(100);
            const mockLocator = mockPage.locator(spec.mock[1]).nth(spec.mock[2]);
            const mock = await mockLocator.screenshot({ path: `${ROOT}mockup/${name}.png` });
            const mockText = await mockLocator.innerText();
            await compose(browser, name, mock, ours, width);
            const mockLines = lines(mockText);
            const ourLines = lines(oursText);
            report.push({
              pair: name,
              measurements: measures,
              onlyInMockup: mockLines.filter((line) => !ourLines.includes(line)),
              onlyInOurs: ourLines.filter((line) => !mockLines.includes(line)),
            });
          } catch (error) {
            report.push({ pair: name, error: String(error).split("\n")[0] });
            console.error(name, String(error).split("\n").slice(0, 3).join(" | "));
          }
        }
        await context.close();
        await mockContext.close();
      }
    }
  } finally {
    await browser.close();
    await stub.close();
  }
  await writeFile(`${ROOT}report.json`, JSON.stringify(report, null, 2));
  console.log(`pairs: ${report.length}, with errors: ${report.filter((entry) => entry.error).length}`);
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
