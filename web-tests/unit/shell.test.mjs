import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { NOW, nodeDetail, resourceRow, resourcesAnswer, sessionRow } from "../fixtures.mjs";
import { byText, click, json, mount, press, setHidden, settle, signedIn } from "./support.mjs";

let ui = null;
afterEach(() => {
  mock.timers.reset();
  if (ui) {
    ui.stop();
    ui = null;
  }
});

const LIST = "GET /v1/web/resources";
const EMPTY = json(200, resourcesAnswer([]));
const pendingAnswer = (enrolments, services = 0) => json(200, { enrolments, services });
const sessionsPage = json(200, { sessions: [sessionRow()], next: null });
const hrefs = (scope) => Array.from(scope.querySelectorAll("a")).map((link) => link.getAttribute("href"));

test("the shell has a header, one navigation landmark and a main region, with the wordmark and the server", async () => {
  ui = await mount({ ...signedIn(), [LIST]: EMPTY }, "#/resources");
  assert.equal(ui.root.querySelectorAll("header.topbar").length, 1);
  assert.equal(ui.root.querySelectorAll("nav.sidebar").length, 1);
  assert.equal(ui.root.querySelectorAll("main#main").length, 1);
  assert.equal(ui.root.querySelector(".wordmark-text").textContent, "Jaunt");
  assert.match(ui.root.querySelector(".subnav-foot").textContent, /jaunt\.test/);
});

test("the rail and the secondary panel show what the session may use and mark the current area and page", async () => {
  ui = await mount({ ...signedIn(), [LIST]: EMPTY, "GET /v1/admin/pending": pendingAnswer(1, 3) }, "#/resources");
  assert.deepEqual(hrefs(ui.root.querySelector(".rail-list")), ["#/resources", "#/sessions", "#/terminal", "#/revocations", "#/audit"]);
  assert.deepEqual(hrefs(ui.root.querySelector(".rail-foot")), ["#/add"]);
  assert.equal(ui.root.querySelector(".rail [aria-current]").textContent, "Resources");
  assert.equal(ui.root.querySelector(".subnav-title").textContent, "Resources");
  assert.deepEqual(hrefs(ui.root.querySelector(".subnav-list")), ["#/resources", "#/approvals", "#/join-tokens"]);
  assert.equal(ui.root.querySelector(".subnav [aria-current]").textContent, "All resources");
  assert.equal(ui.root.querySelector(".subnav-list a[href='#/approvals'] .nav-count").textContent, "4");
  window.location.hash = "#/approvals";
  await settle();
  assert.match(ui.root.querySelector(".subnav [aria-current]").textContent, /^Pending approvals/);
  assert.equal(ui.root.querySelector(".rail [aria-current]").textContent, "Resources");
  window.location.hash = "#/join-tokens";
  await settle();
  assert.match(ui.root.querySelector(".subnav [aria-current]").textContent, /^Join tokens/);
});

test("a session with fewer permissions sees fewer areas and no add new item, but still the Resources area", async () => {
  ui = await mount({ ...signedIn(["audit.read"]), "GET /v1/admin/audit": json(200, { events: [], next_cursor: null }) }, "#/audit");
  assert.deepEqual(hrefs(ui.root.querySelector(".rail-list")), ["#/resources", "#/terminal", "#/audit"]);
  assert.equal(ui.root.querySelector(".rail-foot").children.length, 0);
  assert.equal(ui.root.querySelector(".bell"), null);
  assert.equal(ui.root.querySelector(".subnav-title").textContent, "Audit");
});

test("the terminal area opens for any signed-in user without any admin permission", async () => {
  ui = await mount({ ...signedIn([]) }, "#/terminal");
  assert.match(ui.main().textContent, /No nodes available to you/);
  assert.equal(ui.root.querySelector(".rail [aria-current]").textContent, "Terminal");
});

test("the bell counts servers waiting for a code and pending services from any page, links to Approve and hides at zero", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/pending": pendingAnswer(100, 20) }, "#/sessions");
  const bell = ui.root.querySelector(".bell");
  assert.equal(bell.getAttribute("href"), "#/approvals");
  assert.equal(bell.querySelector(".bell-count").textContent, "99+");
  assert.equal(bell.getAttribute("aria-label"), "120 pending approvals");
  assert.equal(ui.server.calls.filter((call) => call.path === "/v1/admin/nodes").length, 0);
  ui.stop();
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/pending": pendingAnswer(0, 0) }, "#/sessions");
  assert.equal(ui.root.querySelector(".bell-count"), null);
  assert.equal(ui.root.querySelector(".bell").getAttribute("aria-label"), "No pending approvals");
  ui.stop();
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/pending": pendingAnswer(0, 1) }, "#/sessions");
  assert.equal(ui.root.querySelector(".bell").getAttribute("aria-label"), "1 pending approval");
});

test("the account menu names the user, switches the theme and signs out", async () => {
  ui = await mount({ ...signedIn(), [LIST]: EMPTY }, "#/resources");
  const trigger = ui.root.querySelector(".account-btn");
  assert.equal(trigger.querySelector(".account-name").textContent, "alice@example.com");
  assert.equal(trigger.querySelector(".avatar").textContent, "A");
  click(trigger);
  const items = Array.from(ui.root.querySelectorAll('.menu [role^="menuitem"]'));
  assert.deepEqual(items.map((item) => item.querySelector(".menu-label").textContent), ["Auto (system)", "Light", "Dark", "Sign out"]);
  assert.equal(items[0].getAttribute("aria-checked"), "true");
  click(items[2]);
  assert.equal(document.documentElement.getAttribute("data-theme"), "dark");
  assert.equal(window.localStorage.getItem("jaunt-theme"), "dark");
  assert.equal(ui.root.querySelector(".menu"), null);
});

test("the drawer opens from the hamburger, makes the page inert, traps focus and returns it on Escape", async () => {
  ui = await mount({ ...signedIn(), [LIST]: EMPTY }, "#/resources");
  const hamburger = ui.root.querySelector(".hamburger");
  const sidebar = ui.root.querySelector("#sidebar");
  assert.equal(hamburger.getAttribute("aria-expanded"), "false");
  hamburger.focus();
  click(hamburger);
  assert.equal(hamburger.getAttribute("aria-expanded"), "true");
  assert.ok(ui.root.querySelector(".app").classList.contains("drawer-open"));
  assert.ok(ui.root.querySelector("header.topbar").hasAttribute("inert"));
  assert.ok(ui.main().hasAttribute("inert"));
  assert.ok(sidebar.contains(document.activeElement));
  const focusables = Array.from(sidebar.querySelectorAll("a[href], button")).filter((item) => !item.classList.contains("collapse-btn"));
  focusables[focusables.length - 1].focus();
  const wrapped = press(sidebar, "Tab");
  assert.equal(wrapped.defaultPrevented, true);
  assert.equal(document.activeElement, focusables[0]);
  const back = press(sidebar, "Tab", { shiftKey: true });
  assert.equal(back.defaultPrevented, true);
  assert.equal(document.activeElement, focusables[focusables.length - 1]);
  press(sidebar, "Escape");
  assert.equal(hamburger.getAttribute("aria-expanded"), "false");
  assert.equal(ui.main().hasAttribute("inert"), false);
  assert.equal(document.activeElement, hamburger);
});

test("choosing a destination or the close button closes the drawer, and a route change closes it too", async () => {
  ui = await mount({ ...signedIn(), [LIST]: EMPTY, "GET /v1/admin/sessions": sessionsPage }, "#/resources");
  const hamburger = ui.root.querySelector(".hamburger");
  click(hamburger);
  click(ui.root.querySelector(".drawer-close"));
  assert.equal(ui.root.querySelector(".app").classList.contains("drawer-open"), false);
  click(hamburger);
  click(byText(ui.root, ".rail-item", "Sessions"));
  assert.equal(ui.root.querySelector(".app").classList.contains("drawer-open"), false);
  click(hamburger);
  window.location.hash = "#/resources";
  await settle();
  assert.equal(ui.root.querySelector(".app").classList.contains("drawer-open"), false);
  assert.equal(ui.main().hasAttribute("inert"), false);
  click(hamburger);
  click(ui.root.querySelector(".drawer-scrim"));
  assert.equal(hamburger.getAttribute("aria-expanded"), "false");
});

test("collapsing the secondary panel is remembered in local storage and restored", async () => {
  ui = await mount({ ...signedIn(), [LIST]: EMPTY }, "#/resources");
  const toggle = ui.root.querySelector(".collapse-btn");
  assert.equal(toggle.getAttribute("aria-expanded"), "true");
  click(toggle);
  assert.ok(ui.root.querySelector(".app").classList.contains("nav-collapsed"));
  assert.equal(toggle.getAttribute("aria-expanded"), "false");
  assert.equal(toggle.getAttribute("aria-label"), "Expand navigation");
  assert.equal(window.localStorage.getItem("jaunt-nav-collapsed"), "1");
  ui.stop();
  ui = await mount({ ...signedIn(), [LIST]: EMPTY }, "#/resources", { before: (win) => win.localStorage.setItem("jaunt-nav-collapsed", "1") });
  assert.ok(ui.root.querySelector(".app").classList.contains("nav-collapsed"));
  click(ui.root.querySelector(".collapse-btn"));
  assert.equal(window.localStorage.getItem("jaunt-nav-collapsed"), null);
});

test("opening a server page keeps the resources area marked, and so does the old address after its redirect", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()), [LIST]: EMPTY }, "#/resources/server/n-web-01");
  assert.equal(ui.root.querySelector(".rail [aria-current]").textContent, "Resources");
  assert.equal(ui.root.querySelector(".subnav [aria-current]").textContent, "All resources");
  ui.stop();
  ui = await mount({ ...signedIn(), "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()), [LIST]: EMPTY }, "#/nodes/n-web-01");
  assert.equal(window.location.hash, "#/resources/server/n-web-01");
  assert.equal(ui.root.querySelector(".subnav [aria-current]").textContent, "All resources");
});

test("table pages show an empty state with an icon and a sentence", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": json(200, { sessions: [], next: null }), [LIST]: EMPTY }, "#/sessions");
  const empty = ui.root.querySelector(".empty");
  assert.ok(empty.querySelector("svg.icon"));
  assert.equal(empty.querySelector("h2").textContent, "No sessions yet.");
});

const pendingCalls = () => ui.server.calls.filter((call) => call.method === "GET" && call.path === "/v1/admin/pending");

test("the bell makes no request while the tab is hidden", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/pending": pendingAnswer(3) }, "#/sessions", { before: () => setHidden(true) });
  assert.equal(pendingCalls().length, 0);
  assert.equal(ui.root.querySelector(".bell-count"), null);
  setHidden(false);
  window.location.hash = "#/audit";
  await settle();
  assert.equal(pendingCalls().length, 1);
});

test("the pending count is asked again only after ten seconds, however often the route changes", async () => {
  mock.timers.enable({ apis: ["Date"], now: NOW * 1000 });
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/audit": json(200, { events: [], next_cursor: null }), "GET /v1/admin/pending": pendingAnswer(1) }, "#/sessions");
  assert.equal(pendingCalls().length, 1);
  for (const hash of ["#/audit", "#/sessions", "#/audit"]) {
    window.location.hash = hash;
    await settle();
  }
  assert.equal(pendingCalls().length, 1);
  mock.timers.tick(9_000);
  window.location.hash = "#/sessions";
  await settle();
  assert.equal(pendingCalls().length, 1);
  mock.timers.tick(2_000);
  window.location.hash = "#/audit";
  await settle();
  assert.equal(pendingCalls().length, 2);
});

test("a timer asks for the count about every half minute while the tab is visible and not while it is hidden", async () => {
  mock.timers.enable({ apis: ["Date", "setInterval"], now: NOW * 1000 });
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/pending": pendingAnswer(1) }, "#/sessions");
  assert.equal(pendingCalls().length, 1);
  mock.timers.tick(30_000);
  await settle();
  assert.equal(pendingCalls().length, 2);
  setHidden(true);
  mock.timers.tick(30_000);
  await settle();
  assert.equal(pendingCalls().length, 2);
  setHidden(false);
  mock.timers.tick(30_000);
  await settle();
  assert.equal(pendingCalls().length, 3);
});

test("a refused count stops the asking for good, a rate limit waits for the time it names", async () => {
  mock.timers.enable({ apis: ["Date"], now: NOW * 1000 });
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/audit": json(200, { events: [], next_cursor: null }), "GET /v1/admin/pending": json(403, { error: "forbidden" }) }, "#/sessions");
  assert.equal(pendingCalls().length, 1);
  mock.timers.tick(120_000);
  window.location.hash = "#/audit";
  await settle();
  assert.equal(pendingCalls().length, 1);
  ui.stop();
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/audit": json(200, { events: [], next_cursor: null }), "GET /v1/admin/pending": json(429, { error: "rate_limited", retry_after: 45 }, { "Retry-After": "45" }) }, "#/sessions");
  assert.equal(pendingCalls().length, 1);
  mock.timers.tick(20_000);
  window.location.hash = "#/audit";
  await settle();
  assert.equal(pendingCalls().length, 1);
  mock.timers.tick(30_000);
  window.location.hash = "#/sessions";
  await settle();
  assert.equal(pendingCalls().length, 2);
});

test("a session without nodes.approve never asks for the pending count", async () => {
  ui = await mount({ ...signedIn(["sessions.read"]), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/pending": json(403, { error: "forbidden" }) }, "#/sessions");
  window.location.hash = "#/revocations";
  await settle();
  assert.equal(pendingCalls().length, 0);
  assert.equal(ui.root.querySelector(".bell"), null);
});

test("an answer that repaints the navigation keeps the keyboard focus on the same item", async () => {
  let release;
  const gate = new Promise((resolve) => {
    release = resolve;
  });
  ui = await mount({ ...signedIn(), "GET /v1/admin/sessions": sessionsPage, "GET /v1/admin/pending": async () => {
    await gate;
    return pendingAnswer(5);
  } }, "#/sessions");
  const before = byText(ui.root, ".rail-item", "Audit");
  before.focus();
  assert.equal(document.activeElement, before);
  release();
  await settle();
  assert.equal(ui.root.querySelector(".bell-count").textContent, "5");
  const after = byText(ui.root, ".rail-item", "Audit");
  assert.notEqual(after, before);
  assert.equal(document.activeElement, after);
});

function brokenStorage(win) {
  const refuse = () => {
    throw new Error("storage refused");
  };
  Object.defineProperty(globalThis, "localStorage", { configurable: true, writable: true, value: { getItem: refuse, setItem: refuse, removeItem: refuse } });
  Object.defineProperty(win, "localStorage", { configurable: true, get: refuse });
}

test("with storage that throws on every call the resources page renders and the panel still switches", async () => {
  ui = await mount({ ...signedIn(), [LIST]: json(200, resourcesAnswer([resourceRow()])) }, "#/resources", { before: brokenStorage });
  assert.equal(ui.root.querySelectorAll("table.data tbody tr").length, 1);
  click(ui.root.querySelector(".collapse-btn"));
  assert.ok(ui.root.querySelector(".app").classList.contains("nav-collapsed"));
  click(ui.root.querySelector(".collapse-btn"));
  assert.equal(ui.root.querySelector(".app").classList.contains("nav-collapsed"), false);
});

test("the wordmark is an aria-hidden svg of three fixed shapes next to the product name as real text", async () => {
  const { installDom } = await import("./support.mjs");
  installDom();
  const { wordmark } = await import("../../crates/jaunt-web/assets/assets/js/shell.js");
  const root = wordmark();
  const mark = root.querySelector("svg.brand-mark");
  assert.ok(mark);
  assert.equal(mark.getAttribute("aria-hidden"), "true");
  assert.equal(mark.getAttribute("focusable"), "false");
  assert.equal(mark.getAttribute("viewBox"), "0 0 64 64");
  assert.equal(mark.hasAttribute("width"), false);
  assert.equal(mark.hasAttribute("height"), false);
  assert.deepEqual(
    Array.from(mark.children).map((shape) => shape.localName),
    ["rect", "path", "circle"],
  );
  const [tile, arch, dot] = Array.from(mark.children);
  assert.deepEqual([tile.getAttribute("fill"), tile.getAttribute("stroke")], ["#17143F", "#4A4590"]);
  assert.deepEqual([arch.getAttribute("fill"), arch.getAttribute("stroke")], ["none", "#FFFFFF"]);
  assert.equal(dot.getAttribute("fill"), "#B7A4FF");
  assert.equal(mark.textContent, "");
  assert.equal(mark.getAttribute("role"), null);
  assert.equal(mark.getAttribute("aria-label"), null);
  const name = root.querySelector(".wordmark-text");
  assert.equal(name.textContent, "Jaunt");
  assert.equal(name.children.length, 0);
  assert.equal(root.querySelector("img, script, foreignObject, use, style"), null);
  assert.equal(root.textContent, "Jaunt");
});
