import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright";

import { LONG_NAME, startStub } from "./stub.mjs";

const OUT = (process.env.SCREENSHOT_DIR || fileURLToPath(new URL("../screenshots-out/after/", import.meta.url))).replace(/\/?$/, "/");
const ALL = ["nodes.approve", "sessions.read", "sessions.terminate", "recordings.read", "revocations.write", "audit.read", "policy.read"];
const WIDTHS = process.env.SMOKE_WIDTHS ? process.env.SMOKE_WIDTHS.split(",").map(Number) : [380, 900, 1440];
const PAIRS = (process.env.PAIR_DIR || fileURLToPath(new URL("../screenshots-out/r1a/ours/", import.meta.url))).replace(/\/?$/, "/");
const THEMES = process.env.SMOKE_THEMES ? process.env.SMOKE_THEMES.split(",") : ["light", "dark"];

const TEXT_PAIRS = [
  ["--text", "--bg"], ["--text", "--canvas"], ["--text", "--surface"], ["--text", "--surface-2"], ["--text", "--surface-3"], ["--text", "--hover"],
  ["--text-muted", "--bg"], ["--text-muted", "--canvas"], ["--text-muted", "--surface"], ["--text-muted", "--surface-2"], ["--text-muted", "--surface-3"], ["--text-muted", "--hover"],
  ["--accent", "--bg"], ["--accent", "--canvas"], ["--accent", "--surface"], ["--accent", "--accent-weak"], ["--on-accent", "--accent"], ["--text", "--accent-weak"], ["--text-muted", "--accent-weak"],
  ["--info", "--info-weak"], ["--text", "--info-weak"], ["--ok", "--ok-weak"], ["--warn", "--warn-weak"], ["--danger", "--danger-weak"], ["--ok", "--bg"], ["--warn", "--bg"], ["--danger", "--bg"], ["--danger", "--canvas"], ["--danger", "--surface"],
  ["--text", "--warn-weak"], ["--text", "--danger-weak"], ["--text", "--ok-weak"], ["--on-danger", "--danger-fill"],
];
const NON_TEXT_PAIRS = [["--border-strong", "--bg"], ["--border-strong", "--canvas"], ["--border-strong", "--surface"], ["--border-strong", "--surface-3"], ["--focus", "--bg"], ["--focus", "--canvas"], ["--focus", "--surface"], ["--focus", "--accent-weak"]];
const TOKENS = Array.from(new Set([...TEXT_PAIRS, ...NON_TEXT_PAIRS].flat()));

const measurements = [];
let touchChecked = 0;
const failures = [];
const report = [];
const RUN_LIMIT_MS = Number(process.env.SMOKE_RUN_LIMIT_MS || 30 * 60 * 1000);

setTimeout(() => {
  console.error(`the run exceeded ${RUN_LIMIT_MS / 1000} s and was stopped`);
  for (const entry of failures) console.error(" - " + entry);
  process.exit(1);
}, RUN_LIMIT_MS).unref();

function fail(context, message) {
  failures.push(context + ": " + message);
}

function luminance(hex) {
  const value = hex.trim().replace("#", "");
  const channels = [0, 2, 4].map((offset) => parseInt(value.slice(offset, offset + 2), 16) / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function ratio(first, second) {
  const [high, low] = [luminance(first), luminance(second)].sort((a, b) => b - a);
  return (high + 0.05) / (low + 0.05);
}

async function tokenContrast(page, context) {
  const tokens = await page.evaluate((names) => {
    const style = getComputedStyle(document.documentElement);
    return Object.fromEntries(names.map((name) => [name, style.getPropertyValue(name)]));
  }, TOKENS);
  for (const [foreground, background] of TEXT_PAIRS) {
    const value = ratio(tokens[foreground], tokens[background]);
    if (value < 4.5) fail(context, `${foreground} on ${background} is ${value.toFixed(2)}`);
  }
  for (const [foreground, background] of NON_TEXT_PAIRS) {
    const value = ratio(tokens[foreground], tokens[background]);
    if (value < 3) fail(context, `${foreground} on ${background} is ${value.toFixed(2)}`);
  }
}

async function layoutChecks(page, context) {
  const result = await page.evaluate(() => {
    const secondary = ".small, .muted, .badge, .chip, th, dt, label, legend, .field-hint, .sub, .crumbs, .nav-count, .num, .steps, .code, caption, .step-list li, .rail-label, .menu-hint, .menu-heading, .bell-count, .avatar, .subnav-foot, .link-btn, .node-type, .node-warning, .node-meta, .sort-note, .node-host";
    const small = [];
    const lowContrast = [];
    const parse = (value) => {
      const match = /rgba?\(([^)]+)\)/.exec(value);
      if (!match) return null;
      const parts = match[1].split(/[ ,\/]+/).filter(Boolean).map(Number);
      return { rgb: parts.slice(0, 3), alpha: parts.length > 3 ? parts[3] : 1 };
    };
    const lum = (rgb) => {
      const [r, g, b] = rgb.map((c) => c / 255).map((c) => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const backgroundOf = (element) => {
      for (let node = element; node; node = node.parentElement) {
        const color = parse(getComputedStyle(node).backgroundColor);
        if (color && color.alpha === 1) return color.rgb;
      }
      return [255, 255, 255];
    };
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    const seen = new Set();
    while (walker.nextNode()) {
      const text = walker.currentNode;
      const element = text.parentElement;
      if (!element || seen.has(element) || text.data.trim() === "" || element.closest("[hidden]") || element.closest(".visually-hidden") || element.closest("[inert]") && !element.closest(".scrim")) continue;
      const style = getComputedStyle(element);
      if (style.display === "none" || style.visibility === "hidden") continue;
      const rect = element.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0) continue;
      seen.add(element);
      const size = parseFloat(style.fontSize);
      const minimum = element.closest(secondary) || element.closest("pre") ? 13 : 14;
      if (size < minimum) small.push(`${element.tagName.toLowerCase()}.${element.className} ${size}px < ${minimum}px "${text.data.trim().slice(0, 30)}"`);
      const foreground = parse(style.color);
      if (!foreground) continue;
      const back = backgroundOf(element);
      const high = Math.max(lum(foreground.rgb), lum(back));
      const low = Math.min(lum(foreground.rgb), lum(back));
      const contrast = (high + 0.05) / (low + 0.05);
      const needed = element.closest("[disabled]") ? 3 : 4.5;
      if (contrast < needed) lowContrast.push(`${element.tagName.toLowerCase()}.${element.className} ${contrast.toFixed(2)} "${text.data.trim().slice(0, 30)}"`);
    }
    const controls = Array.from(document.querySelectorAll("input:not([type=hidden]):not([type=checkbox]):not([type=radio]), select, textarea, button")).filter((control) => control.getBoundingClientRect().width > 0 && !control.closest("[inert]"));
    const smallControls = controls.filter((control) => parseFloat(getComputedStyle(control).fontSize) < 14).map((control) => control.tagName.toLowerCase() + "." + control.className);
    const touch = [];
    let checked = 0;
    if (window.innerWidth <= 520) {
      const targets = document.querySelectorAll("button, a.btn, select, textarea, input:not([type=hidden]):not([type=checkbox]):not([type=radio]), .rail a, .subnav a, .tab, .icon-btn, .menu-item, table.data a, .crumbs a, a.chip, .node-name, .switch-field");
      for (const target of targets) {
        const rect = target.getBoundingClientRect();
        if (rect.width === 0 || rect.height === 0 || rect.bottom <= 0 || rect.top < -50 || target.closest(".visually-hidden") || target.classList.contains("skip")) continue;
        if (target.closest("[inert]") && !target.closest(".scrim")) continue;
        if (getComputedStyle(target).visibility === "hidden" || target.closest("[hidden]")) continue;
        checked += 1;
        if (rect.height < 43.5) touch.push(target.tagName.toLowerCase() + "." + target.className + " " + rect.height.toFixed(1) + "px");
      }
    }
    const chipProblems = [];
    for (const chip of document.querySelectorAll(".chips .chip")) {
      const rect = chip.getBoundingClientRect();
      if (rect.width === 0 || rect.height === 0 || chip.closest("[hidden]") || chip.closest("[inert]") || chip.closest(".visually-hidden")) continue;
      const label = chip.textContent.trim();
      if (chip.scrollWidth > chip.clientWidth + 1 || chip.scrollHeight > chip.clientHeight + 1) chipProblems.push(`clipped chip "${label.slice(0, 30)}"`);
      const range = document.createRange();
      range.selectNodeContents(chip);
      const tops = Array.from(range.getClientRects()).map((box) => box.top).sort((a, b) => a - b);
      const lines = tops.filter((top, index) => index === 0 || top - tops[index - 1] > 6).length;
      if (label.length <= 24 && lines > 1) chipProblems.push(`short chip "${label}" breaks into ${lines} lines`);
    }
    return {
      chipProblems: chipProblems.slice(0, 8),
      touch: touch.slice(0, 8),
      touchChecked: checked,
      overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      small: small.slice(0, 8),
      lowContrast: lowContrast.slice(0, 8),
      smallControls,
    };
  });
  if (result.overflow > 0) fail(context, `document overflows horizontally by ${result.overflow}px`);
  for (const entry of result.chipProblems) fail(context, entry);
  for (const entry of result.small) fail(context, "text below the minimum size: " + entry);
  for (const entry of result.lowContrast) fail(context, "rendered text contrast below 4.5: " + entry);
  touchChecked += result.touchChecked;
  for (const entry of result.touch) fail(context, "touch target below 44px: " + entry);
  for (const entry of result.smallControls) fail(context, "control font below 14px: " + entry);
}

async function focusRing(page, context) {
  await page.evaluate(() => document.activeElement && document.activeElement.blur && document.activeElement.blur());
  let checked = 0;
  for (let step = 0; step < 4; step += 1) {
    await page.keyboard.press("Tab");
    const ring = await page.evaluate(() => {
      const active = document.activeElement;
      if (!active || active === document.body) return null;
      const style = getComputedStyle(active);
      return { style: style.outlineStyle, width: parseFloat(style.outlineWidth), color: style.outlineColor, tag: active.tagName.toLowerCase(), text: (active.textContent || "").trim().slice(0, 20) };
    });
    if (!ring) continue;
    checked += 1;
    if (ring.style === "none" || ring.width < 2 || /rgba\(0, 0, 0, 0\)/.test(ring.color)) fail(context, `no visible focus ring on ${ring.tag} "${ring.text}": ${JSON.stringify(ring)}`);
  }
  if (checked === 0) fail(context, "nothing took keyboard focus");
}


const FOCUS_KINDS = ["hamburger", "rail-item", "subnav-item", "btn-connect", "tab", "search-input", "switch-input", "icon-btn", "account-btn", "node-name", "kind-chip", "name", "link-btn", "menu-item", "brand"];

async function activeRing(page) {
  return page.evaluate((kinds) => {
    const active = document.activeElement;
    if (!active || active === document.body) return null;
    const classes = (active.getAttribute("class") || "").split(/\s+/);
    const kind = kinds.find((name) => classes.includes(name)) || active.localName;
    const target = classes.includes("switch-input") ? active.nextElementSibling : active;
    const style = getComputedStyle(target);
    return {
      kind,
      index: Array.from(document.querySelectorAll("*")).indexOf(active),
      style: style.outlineStyle,
      width: parseFloat(style.outlineWidth),
      color: style.outlineColor,
      text: (active.textContent || active.getAttribute("aria-label") || "").trim().slice(0, 24),
    };
  }, FOCUS_KINDS);
}

function ringProblem(ring) {
  return ring.style === "none" || ring.width < 2 || /rgba\(0, 0, 0, 0\)/.test(ring.color);
}

async function walkTabOrder(page, context, required) {
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.focus(".skip");
  const seen = new Set();
  const kinds = new Set();
  for (let step = 0; step < 160; step += 1) {
    await page.keyboard.press("Tab");
    const ring = await activeRing(page);
    if (!ring || seen.has(ring.index)) break;
    seen.add(ring.index);
    kinds.add(ring.kind);
    if (ringProblem(ring)) fail(context, `no visible focus ring on ${ring.kind} "${ring.text}": ${ring.style} ${ring.width}px ${ring.color}`);
  }
  for (const kind of required) {
    if (!kinds.has(kind)) fail(context, `the tab order never reached a ${kind}`);
  }
  report.push(`${context} tab order ${seen.size} stops`);
}

async function walkMenu(page, context) {
  await page.focus(".btn-connect");
  await page.keyboard.press("Enter");
  await page.waitForSelector(".menu");
  let items = 0;
  for (let step = 0; step < 4; step += 1) {
    const ring = await activeRing(page);
    if (ring && ring.kind === "menu-item") {
      items += 1;
      if (ringProblem(ring)) fail(context, `no visible focus ring on a menu item "${ring.text}": ${ring.style} ${ring.width}px ${ring.color}`);
    }
    await page.keyboard.press("ArrowDown");
  }
  if (items < 2) fail(context, "the menu walk reached fewer than two items");
  await page.keyboard.press("Escape");
}

async function switchTarget(page, context, width) {
  const box = await page.evaluate(() => {
    const field = document.querySelector(".switch-field");
    const rect = field ? field.getBoundingClientRect() : null;
    return rect ? { width: rect.width, height: rect.height } : null;
  });
  if (!box) return fail(context, "the Advanced switch is missing");
  if (width <= 520 && box.height < 43.5) fail(context, `the Advanced switch is ${box.height.toFixed(1)}px tall`);
  if (width <= 520 && box.width < 43.5) fail(context, `the Advanced switch is ${box.width.toFixed(1)}px wide`);
}

async function measure(page, screen, context) {
  const result = await page.evaluate(() => {
    const sizes = [];
    const walker = document.createTreeWalker(document.querySelector("main") || document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const text = walker.currentNode;
      const element = text.parentElement;
      if (!element || text.data.trim() === "" || element.closest("[hidden]") || element.closest(".visually-hidden") || element.closest(".mock-bar")) continue;
      const style = getComputedStyle(element);
      const rect = element.getBoundingClientRect();
      if (style.display === "none" || style.visibility === "hidden" || rect.width === 0) continue;
      sizes.push(parseFloat(style.fontSize));
    }
    const taps = [];
    if (window.innerWidth <= 520) {
      for (const target of document.querySelectorAll("main button, main a.btn, main select, main input:not([type=hidden]):not([type=checkbox]):not([type=radio]), main table.data a, main .kind-chip, main summary")) {
        const rect = target.getBoundingClientRect();
        if (rect.width > 0 && rect.height > 0 && !target.closest("[hidden]") && !target.closest(".visually-hidden")) taps.push(Math.round(rect.height * 10) / 10);
      }
    }
    const columns = Array.from(document.querySelectorAll("main table.data thead th")).slice(0, 8).map((cell) => Math.round(cell.getBoundingClientRect().width));
    const clipped = Array.from(document.querySelectorAll("main .badge, main .chip, main .btn, main .kind")).filter((node) => node.scrollWidth > node.clientWidth + 1 && getComputedStyle(node).overflow !== "visible").length;
    return { minFont: Math.min(...sizes), under14: sizes.filter((size) => size < 14).length, minTap: taps.length === 0 ? null : Math.min(...taps), tapCount: taps.length, columns, overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, clipped, height: document.documentElement.scrollHeight };
  });
  measurements.push({ screen, context, ...result });
}

async function shot(page, name, context, checks = {}) {
  await page.waitForTimeout(50);
  await page.screenshot({ path: `${OUT}${context}-${name}.png`, fullPage: checks.fullPage !== false });
  if (checks.pair) {
    const [theme, width] = context.split("-");
    await page.screenshot({ path: `${PAIRS}${checks.pair}-${width}-${theme}.png`, fullPage: checks.fullPage !== false });
    await measure(page, checks.pair, context);
  }
  await layoutChecks(page, `${context} ${name}`);
  if (checks.focus !== false) await focusRing(page, `${context} ${name}`);
  report.push(`${context} ${name}`);
}

async function navigationChecks(page, context, width) {
  const drawer = width <= 900;
  const state = await page.evaluate(() => {
    const visible = (node) => node && node.getClientRects().length > 0 && getComputedStyle(node).visibility !== "hidden";
    const rail = document.querySelector(".rail");
    const subnav = document.querySelector(".subnav");
    return {
      hamburger: visible(document.querySelector(".hamburger")),
      rail: visible(rail),
      railWidth: rail ? rail.getBoundingClientRect().width : 0,
      subnav: visible(subnav),
      subnavWidth: subnav ? subnav.getBoundingClientRect().width : 0,
      bell: visible(document.querySelector(".bell")),
      account: visible(document.querySelector(".account-btn")),
      mainLeft: document.querySelector("main").getBoundingClientRect().left,
    };
  });
  if (!state.bell || !state.account) fail(context, "the bell or the account menu is not visible");
  if (drawer) {
    if (!state.hamburger) fail(context, "no hamburger in the drawer layout");
    if (state.rail || state.subnav) fail(context, "the navigation is visible while the drawer is closed");
    await page.click(".hamburger");
    await page.waitForSelector(".drawer-open .sidebar");
    const inside = await page.evaluate(() => document.querySelector("#sidebar").contains(document.activeElement));
    if (!inside) fail(context, "focus did not move into the open drawer");
    await shot(page, "drawer", context, { focus: false, fullPage: false });
    for (let step = 0; step < 14; step += 1) await page.keyboard.press("Tab");
    const trapped = await page.evaluate(() => document.querySelector("#sidebar").contains(document.activeElement));
    if (!trapped) fail(context, "focus left the open drawer");
    await page.keyboard.press("Escape");
    const returned = await page.evaluate(() => document.activeElement === document.querySelector(".hamburger"));
    if (!returned) fail(context, "focus did not return to the hamburger");
    const closed = await page.evaluate(() => document.querySelector(".sidebar").getClientRects().length === 0);
    if (!closed) fail(context, "the drawer did not close on Escape");
  } else {
    if (state.hamburger) fail(context, "the hamburger shows on a wide screen");
    if (!state.rail || !state.subnav) fail(context, "the rail and the secondary panel are not both visible");
    if (Math.abs(state.railWidth - 84) > 1 || Math.abs(state.subnavWidth - 220) > 1) fail(context, `rail ${state.railWidth}px and panel ${state.subnavWidth}px, expected 84 and 220`);
  }
}

const ICON_TYPES = { "/assets/brand/favicon.svg": "image/svg+xml", "/assets/brand/favicon.ico": "image/x-icon", "/assets/brand/apple-touch-icon.png": "image/png", "/favicon.ico": "image/x-icon" };

async function iconChecks(page, context) {
  const declared = await page.$$eval('link[rel~="icon"], link[rel="apple-touch-icon"]', (links) => links.map((link) => link.getAttribute("href")));
  if (declared.join() !== "/assets/brand/favicon.ico,/assets/brand/favicon.svg,/assets/brand/apple-touch-icon.png") fail(context, "the page declares icons " + declared.join());
  const themeColors = await page.$$eval('meta[name="theme-color"]', (metas) => metas.map((meta) => meta.getAttribute("media") + " " + meta.getAttribute("content")));
  if (themeColors.length !== 2) fail(context, "theme-color metas: " + themeColors.join());
  for (const [path, type] of Object.entries(ICON_TYPES)) {
    const result = await page.evaluate(async (href) => {
      const reply = await fetch(href);
      const bytes = (await reply.arrayBuffer()).byteLength;
      const loaded = await new Promise((resolve) => {
        const image = new Image();
        image.onload = () => resolve(true);
        image.onerror = () => resolve(false);
        image.src = href;
      });
      return { status: reply.status, type: reply.headers.get("content-type"), bytes, loaded };
    }, path);
    if (result.status !== 200 || result.type !== type || result.bytes === 0) fail(context, `${path} answered ${result.status} ${result.type} ${result.bytes} bytes`);
    if (!result.loaded) fail(context, `${path} does not load as an image`);
    if (process.env.SMOKE_VERBOSE_ICONS) console.log(`${context} ${path} ${result.status} ${result.type} ${result.bytes} bytes loaded=${result.loaded}`);
  }
}

function pinTargets(stub) {
  return stub.state.nodes
    .filter((node) => node.state === "active" && !node.revoked && node.ssh_enabled !== false)
    .map((node, index) => ({ node: node.name, labels: node.labels, connected: node.connected, pinned: index % 5 === 2, logins: ["deploy", "ops"] }));
}

async function pinCheck(page, stub, context) {
  const name = "web-01";
  const selector = `button.pin-btn[data-pin="${name}"]`;
  const before = await page.locator("main table.data tbody th .name").allTextContents();
  if ((await page.getAttribute(selector, "aria-pressed")) !== "false") fail(context, "the pin toggle of web-01 starts pressed");
  if ((await page.getAttribute(selector, "aria-label")) !== `Pin ${name} to the terminal quick open`) fail(context, "the pin toggle has no readable name");
  await page.click(selector);
  await page.waitForSelector(`${selector}[aria-pressed="true"]`);
  const focused = await page.evaluate(() => document.activeElement && document.activeElement.getAttribute("data-pin"));
  if (focused !== name) fail(context, "focus left the pin toggle after pinning");
  if (!stub.state.targets.find((target) => target.node === name).pinned) fail(context, "the pin did not reach the server");
  const after = await page.locator("main table.data tbody th .name").allTextContents();
  if (JSON.stringify(before) !== JSON.stringify(after)) fail(context, "pinning changed the order of the list");
  await page.click(selector);
  await page.waitForSelector(`${selector}[aria-pressed="false"]`);
  if (stub.state.targets.find((target) => target.node === name).pinned) fail(context, "the unpin did not reach the server");
}

async function runMatrix(browser, stub, width, theme) {
  const context = `${theme}-${width}`;
  const browserContext = await browser.newContext({ viewport: { width, height: width < 600 ? 800 : 900 }, colorScheme: theme, deviceScaleFactor: 1 });
  const page = await browserContext.newPage();
  const problems = [];
  page.on("console", (message) => {
    const optional = /\/v1\/(web\/terminal\/(targets|recent|limits)|web\/kube\/clusters|client-config)$/.test(message.location().url || "") && /status of 404/.test(message.text());
    const refused = /\/v1\/web\/resources/.test(message.location().url || "") && /status of 500/.test(message.text());
    const tokenLimit = /\/v1\/admin\/join-tokens$/.test(message.location().url || "") && /status of 409/.test(message.text());
    if (message.type() === "error" && !optional && !refused && !tokenLimit && !/status of (401|429)/.test(message.text())) problems.push("console: " + message.text());
  });
  page.on("pageerror", (error) => problems.push("pageerror: " + error.message));
  if (process.env.SMOKE_VERBOSE_ICONS) page.on("response", (reply) => /brand|favicon/.test(reply.url()) && console.log(`${context} network ${reply.status()} ${reply.url()} ${reply.headers()["content-type"]}`));
  await page.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (event) => {
      console.error("csp violation " + event.violatedDirective + " " + event.blockedURI);
    });
  });

  stub.setTargets(pinTargets(stub));
  await page.goto(stub.origin + "/");
  await page.waitForSelector("a.btn-primary");
  await tokenContrast(page, context);
  await iconChecks(page, context);
  await shot(page, "signin", context);

  await page.click("a.btn-primary");
  await page.waitForSelector(".rail a", { state: "attached" });
  await page.waitForSelector("table.data tbody tr");
  if (!page.url().endsWith("#/resources")) fail(context, "sign-in did not land on the resources screen: " + page.url());
  await page.waitForSelector("button.pin-btn");
  await shot(page, "resources", context, { pair: "1-resources" });
  await pinCheck(page, stub, context);
  await navigationChecks(page, context, width);
  await switchTarget(page, context, width);
  const wide = width > 900;
  await walkTabOrder(page, context + " resources", ["search-input", "switch-input", "kind-chip", "btn-connect", "name", "icon-btn", "account-btn", ...(wide ? ["rail-item", "subnav-item"] : ["hamburger"])]);
  await walkMenu(page, context + " connect menu");

  await page.click("table.data tbody tr:has(a.name:text-is('analytics')) .btn-connect");
  await page.waitForSelector(".menu");
  await shot(page, "resources-connect-database", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  await page.click("table.data tbody tr:has(a.name:text-is('prod-eu')) .btn-connect");
  await page.waitForSelector(".menu");
  await shot(page, "resources-connect-kubernetes", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  stub.kube.enabled = true;
  stub.kube.clusters.push({ cluster: "staging", labels: { env: "staging" }, connected: false, users: ["view"], recording: "off" });
  await page.reload();
  await page.waitForSelector("table.data tbody tr");
  await page.waitForTimeout(150);
  await page.click("table.data tbody tr:has(a.name:text-is('prod-eu')) .btn-connect");
  await page.waitForSelector(".menu");
  const kubeLabels = await page.locator(".menu [role=menuitem] .menu-label").allTextContents();
  if (kubeLabels[0] !== "Open a terminal in a pod…") failures.push(context + ": the first entry of the cluster menu is " + JSON.stringify(kubeLabels));
  await shot(page, "resources-connect-kubernetes-terminal", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  await page.click("table.data tbody tr:has(a.name:text-is('staging')) .btn-connect");
  await page.waitForSelector(".menu");
  if ((await page.locator('.menu [role=menuitem][aria-disabled="true"]').count()) !== 1) failures.push(context + ": the offline cluster does not show the entry disabled");
  await shot(page, "resources-connect-kubernetes-offline", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  await page.click("table.data tbody tr:has(a.name:text-is('prod-eu')) .btn-connect");
  await page.click(".menu [role=menuitem] >> nth=0");
  await page.waitForSelector(".kpick .guide-step.current");
  if ((await page.evaluate(() => location.hash)) !== "#/terminal?cluster=prod-eu") failures.push(context + ": the entry went to " + (await page.evaluate(() => location.hash)));
  await shot(page, "kube-picker-from-entry", context, { focus: false });
  stub.kube.enabled = false;
  stub.kube.clusters.pop();
  await page.goto(stub.origin + "/#/resources");
  await page.reload();
  await page.waitForSelector("table.data tbody tr");
  await page.click("table.data tbody tr:has(a.name:text-is('internal-wiki')) .btn-connect");
  await page.waitForSelector(".menu");
  await shot(page, "resources-connect-tcp", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  stub.setTargets([{ node: "web-01", labels: {}, connected: true, logins: ["deploy", "root"] }]);
  await page.reload();
  await page.waitForSelector("table.data tbody tr");
  await page.waitForTimeout(150);
  await page.click("table.data tbody tr:has(a.name:text-is('web-01')) .btn-connect");
  await page.waitForSelector(".menu [role=menuitem]:has-text('deploy')");
  await shot(page, "resources-connect-server", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  stub.setTargets(null);

  await page.click(".kind-chip:has-text('Databases')");
  await page.waitForSelector("table.data tbody tr");
  await shot(page, "resources-databases", context);
  await page.goto(stub.origin + "/#/resources?q=web");
  await page.waitForSelector("table.data tbody tr");
  await page.click(".switch-field");
  await page.waitForSelector(".advanced:not([hidden])");
  await shot(page, "resources-advanced", context);
  await page.goto(stub.origin + "/#/resources?state=pending");
  await page.waitForSelector("table.data tbody tr");
  await shot(page, "resources-pending", context);
  for (const prefix of ["%3Cimg", "xxxxxxxx"]) {
    await page.goto(stub.origin + "/#/resources?q=" + prefix);
    await page.waitForSelector("table.data tbody tr");
    await shot(page, "resources-hostile-" + (prefix === "xxxxxxxx" ? "long" : "markup"), context);
  }
  await page.goto(stub.origin + "/#/resources?q=long-label");
  await page.waitForSelector("table.data tbody tr");
  if ((await page.locator("main table.data .chips .chip").count()) < 2) fail(context, "the long labels are not in the Resources list");
  await shot(page, "resources-long-labels", context, { pair: "1e-resources-long-labels" });
  await page.goto(stub.origin + "/#/nodes?q=web&label=env%3Aprod");
  await page.waitForSelector("table.data tbody tr");
  if (!page.url().endsWith("#/resources?kind=server&q=web&label=env%3Aprod")) fail(context, "the old nodes address did not redirect: " + page.url());
  await page.goto(stub.origin + "/#/nodes/n-1");
  await page.waitForSelector(".kv");
  if (!page.url().endsWith("#/resources/server/n-1")) fail(context, "the old node address did not redirect: " + page.url());
  await page.goto(stub.origin + "/#/terminal");
  await page.waitForSelector(".empty");
  await shot(page, "terminal", context);
  await page.click(".account-btn");
  await page.waitForSelector(".menu");
  await shot(page, "account-menu", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  await page.goto(stub.origin + "/#/resources/server/n-3");
  await page.waitForSelector(".kv");
  await page.waitForSelector("section[aria-label='Who can reach this server'] table");
  await page.waitForSelector("section[aria-label='Services on this server'] table");
  await page.waitForSelector("section[aria-label='Rejected requests'] table");
  await shot(page, "server", context, { pair: "2-server" });

  await page.click("button:has-text('Remove…')");
  await page.waitForSelector("[role=dialog]");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Tab");
  await page.keyboard.press("Tab");
  const trapped = await page.evaluate(() => document.querySelector("[role=dialog]").contains(document.activeElement));
  if (!trapped) fail(context, "focus left the open dialog");
  await shot(page, "remove-dialog", context, { focus: false });
  await page.fill("[role=dialog] input[type=text]", "db-01");
  const enabled = await page.isEnabled("[role=dialog] button:has-text('Remove db-01')");
  if (!enabled) fail(context, "typed node name did not enable the confirm button");
  await page.keyboard.press("Escape");
  const closed = await page.evaluate(() => document.querySelector("[role=dialog]") === null);
  if (!closed) fail(context, "Escape did not close the dialog");

  await page.goto(stub.origin + "/#/resources/service/s-lk-3");
  await page.waitForSelector(".panel-accent");
  await page.waitForSelector("section[aria-label='Who can reach this database'] table");
  await shot(page, "service-database", context, { pair: "2b-database" });
  await page.click("button:has-text('Edit labels, then approve')");
  await page.waitForSelector(".panel-accent .label-rows");
  await shot(page, "service-database-edit", context);
  await page.click("button:has-text('Remove…')");
  await page.waitForSelector("[role=dialog]");
  await page.fill("[role=dialog] input[type=text]", "lk-ru-pr");
  if (await page.isEnabled("[role=dialog] button:has-text('Remove lk-ru-prod')")) fail(context, "a partial name enabled the remove button");
  await shot(page, "service-remove-dialog", context, { focus: false, pair: "2e-remove-confirm" });
  await page.keyboard.press("Escape");
  await page.click("button:has-text('Reject change…')");
  await page.waitForSelector("[role=dialog]");
  await shot(page, "service-reject-change-dialog", context, { focus: false });
  await page.keyboard.press("Escape");

  await page.goto(stub.origin + "/#/resources/service/s-prod-eu");
  await page.waitForSelector(".facts-wide");
  await page.waitForSelector("section[aria-label='Who can reach this cluster'] table");
  await shot(page, "service-kubernetes", context, { pair: "2c-kubernetes" });

  await page.goto(stub.origin + "/#/resources/service/s-grafana");
  await page.waitForSelector(".subject");
  await page.waitForSelector("section[aria-label='Who will reach it with these labels'] table");
  await shot(page, "service-review", context, { pair: "2d-tcp-review" });
  await page.click("button:has-text('Reject request…')");
  await page.waitForSelector("[role=dialog]");
  await shot(page, "service-reject-dialog", context, { focus: false, pair: "2f-reject-confirm" });
  await page.keyboard.press("Escape");
  await page.goto(stub.origin + "/#/resources/service/s-metabase");
  await page.waitForSelector(".subject");
  await shot(page, "service-review-name-taken", context);
  await page.goto(stub.origin + "/#/resources/service/s-hostile");
  await page.waitForSelector(".facts-wide");
  await shot(page, "service-hostile", context);

  const code = await stub.enrol("web-" + context, { env: "prod", team: "web" });
  await page.goto(stub.origin + "/#/approve");
  await page.waitForSelector("input.code-input");
  await shot(page, "approve-code", context);
  await page.fill("input.code-input", code);
  await page.click("button:has-text('Continue')");
  await page.waitForSelector("text=Is this the server you expect?");
  await shot(page, "approve-check", context);
  await page.click(`button:has-text('Approve web-${context}')`);
  await page.waitForSelector("text=is approved");
  await shot(page, "approve-done", context);

  await page.goto(stub.origin + "/#/sessions");
  await page.waitForSelector("tbody tr");
  await shot(page, "sessions", context);
  await page.goto(stub.origin + "/#/sessions/5b1c0a41-aaaa-bbbb-cccc-111122223333");
  await page.waitForSelector(".kv");
  await shot(page, "session", context);

  await page.goto(stub.origin + "/#/revocations");
  await page.waitForSelector("tbody tr");
  await shot(page, "revocations", context);
  await page.click("button:has-text('New revocation')");
  await page.waitForSelector("[role=dialog]");
  await shot(page, "revoke-dialog", context, { focus: false });
  await page.keyboard.press("Escape");

  await page.goto(stub.origin + "/#/audit");
  await page.waitForSelector("tbody tr");
  await shot(page, "audit", context);
  await page.click("tbody tr button:has-text('Details')");
  await page.waitForSelector("[role=dialog]");
  await shot(page, "audit-drawer", context, { focus: false });
  await page.keyboard.press("Escape");

  await page.goto(stub.origin + "/#/resources/service/s-flow-approve");
  await page.waitForSelector(".subject");
  await page.click("button:has-text('Approve flow-approve')");
  await page.waitForSelector("text=flow-approve is approved");
  if (!page.url().endsWith("#/resources/service/s-flow-approve")) fail(context, "approving left the address at " + page.url());
  await shot(page, "service-approved", context);
  await page.goto(stub.origin + "/#/resources/service/s-flow-reject");
  await page.waitForSelector(".subject");
  await page.click("button:has-text('Reject request…')");
  await page.waitForSelector("[role=dialog]");
  await page.click("[role=dialog] button:has-text('Reject request')");
  await page.waitForSelector("text=flow-reject was rejected");
  if (!page.url().endsWith("#/resources")) fail(context, "rejecting a new request left the address at " + page.url());
  await page.goto(stub.origin + "/#/resources/service/s-flow-remove");
  await page.waitForSelector(".facts-wide");
  await page.click("button:has-text('Remove…')");
  await page.waitForSelector("[role=dialog]");
  await page.fill("[role=dialog] input[type=text]", "flow-remove");
  await page.click("[role=dialog] button:has-text('Remove flow-remove')");
  await page.waitForSelector("text=flow-remove was removed");
  if (!page.url().endsWith("#/resources")) fail(context, "removing a service left the address at " + page.url());
  await rejectionScreens(page, stub, context);
  stub.resetServices();

  await addScreens(page, stub, context, width);
  await approvalScreens(page, stub, context);
  await tokenScreens(page, stub, context);

  const original = stub.state.nodes;
  const originalServices = stub.state.services;
  stub.setNodes([]);
  stub.setServices([]);
  await page.goto(stub.origin + "/#/resources");
  await page.reload();
  await page.waitForSelector("text=Nothing to reach yet");
  await shot(page, "resources-empty", context, { pair: "1c-resources-empty" });
  await page.goto(stub.origin + "/#/resources?kind=postgres");
  await page.waitForSelector("text=No databases yet");
  await shot(page, "resources-empty-kind", context);
  await page.goto(stub.origin + "/#/resources?q=billing&kind=tcp&label=env%3Aprod");
  await page.waitForSelector("text=Nothing matches these filters");
  await shot(page, "resources-empty-filtered", context);
  stub.setNodes(original);
  stub.setServices(originalServices);
  stub.failResources(true);
  await page.goto(stub.origin + "/#/resources");
  await page.waitForSelector("text=The list of resources could not be loaded");
  await shot(page, "resources-error", context, { pair: "1d-resources-states" });
  stub.failResources(false);

  stub.limitLookups(true);
  await page.goto(stub.origin + "/#/approve");
  await page.waitForSelector("input.code-input");
  await page.fill("input.code-input", "ZZZZ-ZZZZ");
  await page.click("button:has-text('Continue')");
  await page.waitForSelector("text=Try again in");
  await shot(page, "approve-rate-limited", context);
  stub.limitLookups(false);

  await page.goto(stub.origin + "/#/sessions");
  await page.waitForSelector("tbody tr");
  stub.expireSessions();
  await page.click("button:has-text('Refresh')");
  await page.waitForSelector("[role=dialog]:has-text('Session expired')");
  await shot(page, "session-expired", context, { focus: false });

  const pwned = await page.evaluate(() => window.__pwned);
  if (pwned !== undefined) fail(context, "hostile fixture executed script");
  for (const problem of problems) fail(context, problem);
  await browserContext.close();
}


const SECRET_SHAPE = /jt1\.[A-Za-z0-9_-]{43}/;

async function rejectionScreens(page, stub, context) {
  await page.goto(stub.origin + "/#/resources?q=billing-pg");
  await page.waitForSelector("table.data tbody tr");
  const states = await page.evaluate(() => Array.from(document.querySelectorAll("table.data tbody tr td[data-label='State']")).map((cell) => cell.textContent));
  if (states.length !== 2 || !states[0].includes("Change rejected") || !states[1].includes("Rejected")) fail(context, "the two rows of a rejected change are not listed together: " + JSON.stringify(states));
  await shot(page, "resources-change-rejected", context, { pair: "x2b-resources-states" });
  await page.goto(stub.origin + "/#/resources?state=rejected");
  await page.waitForSelector("table.data tbody tr");
  await shot(page, "resources-rejected", context);
  await page.goto(stub.origin + "/#/resources/service/s-billing");
  await page.waitForSelector(".banner-warn");
  await page.waitForSelector("section[aria-label='Who can reach this database'] table");
  await shot(page, "service-change-rejected", context, { pair: "x2b-service-change-rejected" });
  await page.goto(stub.origin + "/#/resources/rejection/rj-billing?node=n-3");
  await page.waitForSelector(".kv");
  await shot(page, "rejection", context, { pair: "x2b-rejection" });
  await page.click("button:has-text('Forget this rejection…')");
  await page.waitForSelector("[role=dialog]");
  await shot(page, "rejection-forget-dialog", context, { focus: false, pair: "x2b-rejection-forget-dialog" });
  await page.keyboard.press("Escape");
  await page.goto(stub.origin + "/#/resources/rejection/rj-old-wiki?node=n-3");
  await page.waitForSelector(".kv");
  await shot(page, "rejection-past", context);
  await page.goto(stub.origin + "/#/resources/rejection/rj-hostile?node=n-8");
  await page.waitForSelector(".kv");
  await shot(page, "rejection-hostile", context);
  if (await page.evaluate(() => window.__pwned !== undefined)) fail(context, "hostile rejection text ran");
  await page.goto(stub.origin + "/#/resources/rejection/rj-metrics?node=n-1");
  await page.waitForSelector(".kv");
  await page.click("button:has-text('Forget this rejection…')");
  await page.waitForSelector("[role=dialog]");
  await page.click("[role=dialog] button:has-text('Forget the rejection')");
  await page.waitForSelector("text=metrics-ui is waiting for your approval");
  if (!page.url().endsWith("#/resources/service/s-asked-rj-metrics")) fail(context, "forgetting a current rejection left the address at " + page.url());
  await shot(page, "rejection-forgotten-request", context);
  await page.goto(stub.origin + "/#/resources/server/n-3");
  await page.waitForSelector("section[aria-label='Rejected requests'] table");
  await page.click("button[aria-label='Forget the rejection of old-wiki']");
  await page.waitForSelector("[role=dialog]");
  await page.click("[role=dialog] button:has-text('Forget the rejection')");
  await page.waitForSelector("text=Nothing is pending because the agent no longer announces this");
  if (await page.evaluate(() => document.querySelectorAll("section[aria-label='Rejected requests'] tbody tr").length) !== 1) fail(context, "the forgotten rejection is still listed");
  await shot(page, "server-rejection-forgotten", context);
}

async function secretInPage(page) {
  return page.evaluate((source) => {
    const pattern = new RegExp(source);
    return pattern.test(document.documentElement.outerHTML) || pattern.test(location.href) || pattern.test(JSON.stringify(Object.entries(localStorage))) || pattern.test(JSON.stringify(Object.entries(sessionStorage)));
  }, SECRET_SHAPE.source);
}

async function addLabel(page, key, value) {
  const inputs = page.locator(".label-rows + .label-row input");
  await inputs.nth(0).fill(key);
  await inputs.nth(1).fill(value);
  await page.click(".label-rows + .label-row button");
}

async function chooseAgent(page, id) {
  await page.waitForFunction((value) => Array.from(document.querySelectorAll("main select option")).some((option) => option.value === value), id);
  await page.selectOption("main select >> nth=0", id);
}

async function addScreens(page, stub, context, width) {
  stub.resetTokens();
  const hold = width !== 900;
  await page.goto(stub.origin + "/#/add");
  await page.waitForSelector("a.choice");
  await shot(page, "add", context, { pair: "3-add" });
  const railAdd = await page.evaluate(() => document.querySelector(".rail-foot [aria-current]") !== null);
  if (!railAdd) fail(context, "the Add new rail item is not marked on the chooser");

  await page.goto(stub.origin + "/#/add/server");
  await page.waitForSelector(".radio-list");
  await page.fill("[aria-label='Name prefix']", "web-");
  await addLabel(page, "env", "prod");
  await addLabel(page, "role", "web");
  await page.fill("input[type=number]", "3");
  await shot(page, "add-server", context, { pair: "3a-add-server" });
  stub.failTokens({ status: 409, body: { error: "too_many_tokens" } });
  await page.click("button:has-text('Create token')");
  await page.waitForSelector("text=You already hold 50 live join tokens");
  await shot(page, "add-server-error", context);
  stub.failTokens(null);
  await page.click("button:has-text('Create token')");
  await page.waitForSelector(".secret-box");
  if (!/^jt1\.•+$/.test(await page.textContent(".secret"))) fail(context, "the token is not masked after creation");
  if (await secretInPage(page)) fail(context, "the token is in the page before it was revealed");
  await shot(page, "add-server-command", context, { pair: "3a2-add-server-command" });
  await page.click("button:has-text('Show the token')");
  if (!SECRET_SHAPE.test(await page.textContent(".secret"))) fail(context, "Show the token did not show the token");
  await shot(page, "add-server-secret", context, { focus: false });
  const tokenId = stub.lastTokenId();
  if (hold) {
    const enrolled = "tok-" + context;
    stub.enrolWithToken(tokenId, enrolled, false);
    await page.waitForSelector(".wait.stuck", { timeout: 20000 });
    await shot(page, "add-server-enrolled", context);
    stub.state.nodes.find((node) => node.name === enrolled).connected = true;
    await page.waitForSelector(".wait.found", { timeout: 20000 });
    await shot(page, "add-server-found", context);
  }
  await page.goto(stub.origin + "/#/join-tokens");
  await page.waitForSelector("table.data tbody tr");
  if (await secretInPage(page)) fail(context, "the token is still in the page, the address or the storage after leaving the step");
  await page.goBack();
  await page.waitForSelector(".radio-list");
  if (await secretInPage(page)) fail(context, "the token came back with the Back button");

  await page.goto(stub.origin + "/#/add/kubernetes");
  await page.waitForSelector("form");
  await page.fill("input[maxlength='58']", "prod-eu");
  await addLabel(page, "env", "prod");
  await addLabel(page, "region", "eu");
  await page.click("button:has-text('Create token')");
  await page.waitForSelector(".secret-box");
  const kubeToken = stub.state.tokens[0];
  if (JSON.stringify(kubeToken.services) !== JSON.stringify([{ kind: "kubernetes", name: "prod-eu", labels: { env: "prod", region: "eu" } }]) || kubeToken.scope.exact !== "kube-prod-eu") fail(context, "the cluster token does not pin the service: " + JSON.stringify(kubeToken));
  await shot(page, "add-kubernetes", context, { pair: "3b-add-kubernetes" });
  if (hold) {
    stub.enrolWithToken(kubeToken.id, "kube-prod-eu", true);
    await page.waitForSelector(".wait.found", { timeout: 20000 });
    await shot(page, "add-kubernetes-found", context);
  }

  await page.goto(stub.origin + "/#/add/database");
  await page.waitForSelector("main select");
  await chooseAgent(page, "n-3");
  await page.getByLabel("Agent address as the database sees it", { exact: true }).fill("192.0.2.25");
  await page.getByLabel("Name people will use", { exact: true }).fill("lk-ru-prod");
  await page.getByLabel("Database address", { exact: true }).fill("192.0.2.15:5432");
  await page.getByLabel("Name on the database certificate", { exact: true }).fill("lk-ru-prod-01");
  await page.getByLabel("CA file on the agent's server that signs it", { exact: true }).fill("/etc/jaunt/pg-ca.pem");
  await addLabel(page, "env", "prod");
  await page.click("button:has-text('I reloaded the agent, start watching')");
  await page.waitForSelector(".wait.found");
  await shot(page, "add-database", context, { pair: "3c-add-database" });
  const download = await page.getAttribute("a[download]", "href");
  if (download !== "/v1/admin/ca/db-client.pem") fail(context, "the CA download points at " + download);
  const pem = await page.evaluate(async () => (await fetch("/v1/admin/ca/db-client.pem")).headers.get("content-disposition"));
  if (!/attachment/.test(pem || "")) fail(context, "the CA download is not an attachment");

  await page.goto(stub.origin + "/#/add/tcp");
  await page.waitForSelector("main select");
  await chooseAgent(page, "n-1");
  await page.getByLabel("Name people will use", { exact: true }).fill("grafana");
  await page.getByLabel("Address the agent connects to", { exact: true }).fill("192.0.2.40:3000");
  await addLabel(page, "team", "ops");
  await page.click("button:has-text('I reloaded the agent, start watching')");
  await page.waitForSelector(".wait.found");
  await shot(page, "add-tcp", context, { pair: "3d-add-tcp" });
  stub.removeTokenNodes();
}

async function approvalScreens(page, stub, context) {
  await page.goto(stub.origin + "/#/approvals");
  await page.waitForSelector("table.data tbody tr");
  await page.check("tr:has(th a:text-is('metabase')) input[type=checkbox]");
  const reach = await page.evaluate((longName) => {
    const wrapper = document.querySelector("main .table-wrap");
    const table = wrapper.querySelector("table.data");
    const row = Array.from(table.querySelectorAll("tbody tr")).find((candidate) => candidate.querySelector("th a.name") && candidate.querySelector("th a.name").textContent === longName);
    if (!row) return null;
    const review = row.querySelector("td.row-actions a");
    const frame = wrapper.getBoundingClientRect();
    const button = review.getBoundingClientRect();
    const name = row.querySelector("th a.name");
    return { tableOverflow: wrapper.scrollWidth - wrapper.clientWidth, cards: getComputedStyle(table).display === "block", inside: button.left >= frame.left - 1 && button.right <= frame.right + 1 && button.width > 0, title: name.getAttribute("title") };
  }, LONG_NAME);
  if (reach === null) fail(context, "the pending request with the 63-character name is not listed");
  else {
    if (reach.title !== LONG_NAME) fail(context, "the long service name has no full title: " + reach.title);
    if (!reach.cards && reach.tableOverflow > 0) fail(context, `the approvals table is ${reach.tableOverflow}px wider than its wrapper`);
    if (!reach.inside) fail(context, "the Review button of the long-named request is outside the table wrapper");
  }
  await shot(page, "approvals", context, { pair: "4-approvals" });
  await page.click("button:has-text('Reject selected…')");
  await page.waitForSelector("[role=dialog]");
  await shot(page, "approvals-reject-dialog", context, { focus: false });
  await page.keyboard.press("Escape");
}

async function tokenScreens(page, stub, context) {
  stub.resetTokens();
  await page.goto(stub.origin + "/#/join-tokens");
  await page.waitForSelector("table.data tbody tr");
  await shot(page, "join-tokens", context, { pair: "5-join-tokens" });
  await page.click("tr:has(th a:text-is('jt-7f3a0000')) button:has-text('Revoke…')");
  await page.waitForSelector("[role=dialog]");
  await shot(page, "join-token-revoke", context, { focus: false, pair: "5b-join-token-revoke" });
  await page.keyboard.press("Escape");
  await page.click("tr:has(th a:text-is('jt-90aa0000')) button:has-text('Revoke…')");
  await page.waitForSelector("[role=dialog]");
  await page.click("[role=dialog] button:has-text('Revoke jt-90aa0000')");
  await page.waitForSelector("text=jt-90aa0000 was revoked");
  if (stub.state.tokens.find((token) => token.id.startsWith("90aa0000")).state !== "revoked") fail(context, "the revoke did not reach the server");
  await page.click(".tabs a:has-text('Revoked')");
  await page.waitForSelector("table.data tbody tr");
  await shot(page, "join-tokens-revoked", context);
  await page.click(".tabs a:has-text('Used up or expired')");
  await page.waitForSelector("table.data tbody tr");
  await shot(page, "join-tokens-spent", context);
  await page.goto(stub.origin + "/#/join-tokens/" + stub.state.tokens[0].id);
  await page.waitForSelector(".facts-wide");
  await shot(page, "join-token-detail", context);
  await page.goto(stub.origin + "/#/join-tokens?state=active");
  await page.waitForSelector("table.data tbody tr");
  await shot(page, "join-tokens-hostile", context);
}

async function runForbidden(browser, width, theme) {
  const context = `${theme}-${width}`;
  const stub = await startStub({ permissions: ["sessions.read"] });
  const browserContext = await browser.newContext({ viewport: { width, height: width < 600 ? 800 : 900 }, colorScheme: theme, deviceScaleFactor: 1 });
  const page = await browserContext.newPage();
  await page.goto(stub.origin + "/");
  await page.click("a.btn-primary");
  await page.waitForSelector(".rail a", { state: "attached" });
  await page.goto(stub.origin + "/#/resources/server/n-1");
  await page.waitForSelector("text=Not allowed");
  const links = await page.$$eval(".rail a", (nodes) => nodes.map((node) => node.getAttribute("href")));
  if (links.join() !== "#/resources,#/sessions,#/terminal,#/revocations") fail(context, "navigation shows " + links.join());
  await shot(page, "forbidden", context);
  const admin = [];
  page.on("request", (request) => /\/v1\/(admin|web\/add-config)/.test(request.url()) && admin.push(request.url()));
  for (const hash of ["#/add", "#/add/server", "#/add/kubernetes", "#/add/database", "#/add/tcp", "#/approvals", "#/join-tokens", "#/join-tokens/7f3a0000-1111-4222-8333-444455556666"]) {
    await page.goto(stub.origin + "/" + hash);
    await page.waitForSelector("text=Not allowed");
  }
  if (admin.length > 0) fail(context, "the not-allowed pages called the admin API: " + admin.join(", "));
  await browserContext.close();
  await stub.close();
}

async function runPerson(browser, width, theme) {
  const context = `${theme}-${width}`;
  const stub = await startStub({ permissions: [] });
  stub.setTargets(pinTargets(stub));
  const browserContext = await browser.newContext({ viewport: { width, height: width < 600 ? 800 : 900 }, colorScheme: theme, deviceScaleFactor: 1 });
  const page = await browserContext.newPage();
  const problems = [];
  page.on("console", (message) => {
    const optional = /\/v1\/(web\/terminal\/(targets|recent|limits)|web\/kube\/clusters|client-config)$/.test(message.location().url || "") && /status of 404/.test(message.text());
    if (message.type() === "error" && !optional && !/status of 401/.test(message.text())) problems.push("console: " + message.text());
  });
  page.on("pageerror", (error) => problems.push("pageerror: " + error.message));
  await page.goto(stub.origin + "/");
  await page.click("a.btn-primary");
  await page.waitForSelector(".rail a", { state: "attached" });
  await page.goto(stub.origin + "/#/resources");
  await page.waitForSelector("table.data tbody tr");
  const text = await page.evaluate(() => document.querySelector("main").textContent);
  if (/192\.0\.2\.|Add new|Review|Lives on/.test(text)) fail(context, "the person's list shows administrator details");
  if (await page.evaluate(() => document.querySelectorAll("table.data tbody th a").length) > 0) fail(context, "the person's list links names to pages that are not theirs");
  await page.waitForSelector("button.pin-btn");
  await shot(page, "resources-person", context, { pair: "1b-resources-user" });
  await page.click("table.data tbody tr:has(.name:text-is('lk-ru-prod')) .btn-connect");
  await page.waitForSelector(".menu");
  await shot(page, "resources-person-menu", context, { focus: false, fullPage: false });
  await page.keyboard.press("Escape");
  stub.setNodes([]);
  stub.setServices([]);
  await page.reload();
  await page.waitForSelector("text=No resources available to you");
  await shot(page, "resources-person-empty", context);
  for (const problem of problems) fail(context, problem);
  await browserContext.close();
  await stub.close();
}

async function main() {
  await mkdir(OUT, { recursive: true });
  await mkdir(PAIRS, { recursive: true });
  const stub = await startStub({ permissions: ALL });
  const browser = await chromium.launch();
  try {
    for (const theme of THEMES) {
      for (const width of WIDTHS) {
        await runMatrix(browser, stub, width, theme);
        await runForbidden(browser, width, theme);
        await runPerson(browser, width, theme);
      }
    }
  } finally {
    await browser.close();
    await stub.close();
  }
  console.log(`screens checked: ${report.length}, touch targets measured: ${touchChecked}`);
  console.log(`screenshots: ${OUT}`);
  await writeFile(PAIRS + "../measurements-ours.json", JSON.stringify(measurements, null, 1));
  if (failures.length > 0) {
    console.error(`${failures.length} failure(s):`);
    for (const entry of failures) console.error(" - " + entry);
    process.exitCode = 1;
  } else {
    console.log("all layout, font size, contrast, focus and dialog checks passed");
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
