import assert from "node:assert/strict";
import { test } from "node:test";

import { HOSTILE, NOW, WITH_POLICY, nodeDetail, resourceRow, resourcesAnswer, serviceRow } from "../fixtures.mjs";
import { byText, click, json, press, settle, type, until } from "./support.mjs";
import { CONFIG_ROUTE, CONFIG, LIMITS_ROUTE, RECENT_ROUTE, TARGETS_ROUTE, pane, useRig } from "./workspace-support.mjs";

const env = useRig();

const LIST = "GET /v1/web/resources";
const ROWS = [
  resourceRow({ id: "n-1", name: "web-01", connect: { logins: ["deploy", "alice", "root"] } }),
  resourceRow({ id: "n-2", name: "db-01", connect: { logins: ["postgres"] } }),
  resourceRow({ id: "n-3", name: "web 03", connect: { logins: ["ops"] } }),
];
const TARGETS = [
  { node: "web-01", labels: {}, connected: true, pinned: false, logins: ["deploy", "alice", "root"], hidden_logins: ["Alice.M"] },
  { node: "db-01", labels: {}, connected: true, pinned: true, logins: ["postgres"] },
  { node: "web 03", labels: {}, connected: true, pinned: false, logins: ["ops"] },
];

function open(extra = {}, rows = ROWS, hash = "#/resources") {
  return env.mount({ [LIST]: json(200, resourcesAnswer(rows)), "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }), [TARGETS_ROUTE]: json(200, TARGETS), ...extra }, hash, WITH_POLICY);
}

const trigger = (label) => Array.from(env.ui.root.querySelectorAll("button")).find((button) => button.getAttribute("aria-label") === label);
const menuLabels = () => Array.from(env.ui.root.querySelectorAll('.menu [role^="menuitem"] .menu-label')).map((item) => item.textContent);
const menuText = () => env.ui.root.querySelector(".menu").textContent;

test("choosing a login in the Connect menu opens that terminal with one ticket and shows the workspace", async () => {
  await open();
  click(trigger("Connect to web-01"));
  click(byText(env.ui.root, '.menu [role="menuitem"]', "deploy"));
  await until(() => env.rig.sockets.length === 1, "the socket");
  const posts = env.ui.server.calls.filter((call) => call.method === "POST" && call.path === "/v1/web/terminal/ticket");
  assert.deepEqual(posts.map((call) => call.body), [{ node: "web-01", login: "deploy" }]);
  assert.equal(window.location.hash, "#/terminal");
  assert.equal(pane(env.ui.root).querySelector(".statusbar .mono").textContent, "web-01");
});

test("choosing a login at the terminal limit opens nothing and pre-fills quick open with the limit note", async () => {
  await open({ [LIMITS_ROUTE]: json(200, { max_per_user: 1, idle_timeout_secs: 1800 }) });
  click(trigger("Connect to web-01"));
  click(byText(env.ui.root, '.menu [role="menuitem"]', "deploy"));
  await until(() => env.rig.sockets.length === 1, "the first socket");
  window.location.hash = "#/resources";
  await settle();
  click(trigger("Connect to db-01"));
  click(byText(env.ui.root, '.menu [role="menuitem"]', "postgres"));
  await settle();
  assert.equal(env.rig.sockets.length, 1);
  assert.equal(window.location.hash, "#/terminal?node=db-01&login=postgres");
  const modal = document.querySelector("[role=dialog].quick");
  assert.match(modal.querySelector("footer").textContent, /All 1 terminals are open/);
  assert.equal(modal.querySelector("footer .btn-primary").disabled, true);
});

test("the menu lists logins as terminal entries with the last used one first and marked, the hidden logins in one line and no filter below six", async () => {
  await open({ [RECENT_ROUTE]: json(200, [{ node: "web-01", login: "root", last_at: NOW - 7200 }]) });
  click(trigger("Connect to web-01"));
  assert.equal(env.ui.root.querySelector(".menu .menu-heading").textContent, "Open a terminal as");
  assert.deepEqual(menuLabels().slice(0, 3), ["root", "deploy", "alice"]);
  assert.equal(env.ui.root.querySelector(".menu .menu-meta").textContent, "Last used 2 h ago");
  assert.equal(env.ui.root.querySelectorAll(".menu .menu-meta").length, 1);
  assert.equal(env.ui.root.querySelector('.menu a[href^="#/terminal"]'), null);
  assert.equal(env.ui.root.querySelector('.menu a[role="menuitem"]').getAttribute("href"), "#/resources/server/n-1");
  assert.equal(env.ui.root.querySelector(".menu .menu-search"), null);
  assert.match(env.ui.root.querySelector(".menu .menu-note").textContent, /^Not shown: Alice\.M, from your roles, because it cannot be an account name on a server\.$/);
  assert.equal(env.ui.root.querySelector(".menu .menu-note .mono").textContent, "Alice.M");
});

test("with six or more logins the menu has a filter that narrows the list and keeps its focus, and with five it has none", async () => {
  const many = ["alice", "deploy", "backup", "monitor", "nginx", "release", "root"];
  await open({}, [resourceRow({ id: "n-1", name: "web-01", connect: { logins: many } }), resourceRow({ id: "n-2", name: "db-01", connect: { logins: many.slice(0, 5) } })]);
  click(trigger("Connect to web-01"));
  const input = env.ui.root.querySelector(".menu .menu-search input");
  assert.equal(input.getAttribute("aria-label"), "Filter logins");
  assert.equal(env.ui.root.querySelector(".menu .menu-scroll").querySelectorAll('[role="menuitem"]').length, 7);
  input.focus();
  type(input, "re");
  assert.deepEqual(menuLabels().slice(0, 1), ["release"]);
  assert.equal(document.activeElement, input);
  type(input, "zzz");
  assert.match(menuText(), /No login matches the filter/);
  assert.equal(press(input, "ArrowDown").defaultPrevented, true);
  type(input, "");
  assert.equal(env.ui.root.querySelector(".menu .menu-scroll").querySelectorAll('[role="menuitem"]').length, 7);
  click(trigger("Connect to web-01"));
  click(trigger("Connect to db-01"));
  assert.equal(env.ui.root.querySelector(".menu .menu-search"), null);
  assert.equal(env.ui.root.querySelector(".menu .menu-scroll"), null);
});

test("a server with one login says so, an offline one disables its logins with a note, and no allowed login is stated", async () => {
  const rows = [
    resourceRow({ id: "n-1", name: "web-01", connect: { logins: ["deploy"] } }),
    resourceRow({ id: "n-2", name: "db-01", connect: { logins: [] } }),
    resourceRow({ id: "n-3", name: "web 03", state: "offline", connect: { logins: ["ops"] } }),
  ];
  const targets = [{ node: "db-01", labels: {}, connected: true, logins: [], hidden_logins: ["Bob.X"] }];
  await open({ [TARGETS_ROUTE]: json(200, targets) }, rows);
  click(trigger("Connect to web-01"));
  assert.equal(menuLabels()[0], "deploy");
  assert.match(menuText(), /Your roles allow one login on this server\./);
  click(trigger("Connect to web-01"));
  click(trigger("Connect to db-01"));
  assert.equal(env.ui.root.querySelector('.menu [role="menuitem"]').getAttribute("aria-disabled"), "true");
  assert.match(menuText(), /No login availableYour roles allow no login on this server\./);
  assert.match(env.ui.root.querySelector(".menu-note").textContent, /Not shown: Bob\.X/);
  click(trigger("Connect to db-01"));
  click(trigger("Connect to web 03"));
  assert.equal(env.ui.root.querySelector('.menu [role="menuitem"]').getAttribute("aria-disabled"), "true");
  assert.match(env.ui.root.querySelector(".menu-note").textContent, /web 03 is offline, so a terminal cannot open now\./);
});

test("the menu explains account creation only for a server that creates accounts and is connected", async () => {
  const rows = [resourceRow({ id: "n-1", name: "web-01", flags: ["creates_accounts"] }), resourceRow({ id: "n-2", name: "db-01" })];
  await open({}, rows);
  click(trigger("Connect to web-01"));
  assert.match(env.ui.root.querySelector(".menu .menu-info").textContent, /web-01 creates your account/);
  click(trigger("Connect to web-01"));
  click(trigger("Connect to db-01"));
  assert.equal(env.ui.root.querySelector(".menu .menu-info"), null);
});

test("hostile hidden logins and server names in the menu are text only", async () => {
  const targets = [{ node: HOSTILE.tag, labels: {}, connected: true, pinned: true, logins: ["ok"], hidden_logins: [HOSTILE.tag, HOSTILE.control, HOSTILE.long, 5, null] }];
  await open({ [TARGETS_ROUTE]: json(200, targets) }, [resourceRow({ id: "n-x", name: HOSTILE.tag, connect: { logins: ["ok"] } })]);
  assert.equal(env.ui.root.querySelector(".results img"), null);
  click(env.ui.root.querySelector(".btn-connect"));
  assert.equal(env.ui.root.querySelector(".menu img, .menu script"), null);
  const note = Array.from(env.ui.root.querySelectorAll(".menu-note")).at(-1).textContent;
  assert.ok(note.includes(HOSTILE.tag));
  assert.equal(note.includes("A".repeat(100)), false);
  assert.equal(window.__pwned, undefined);
});

test("the list keeps working when the terminal data is missing and the menu says the terminal is off", async () => {
  await open({ [TARGETS_ROUTE]: json(404, { error: "not_found" }), [RECENT_ROUTE]: json(404, { error: "not_found" }), [CONFIG_ROUTE]: json(200, CONFIG), [LIMITS_ROUTE]: json(404, { error: "not_found" }) });
  assert.equal(env.ui.root.querySelectorAll("table.data tbody tr").length, 3);
  click(trigger("Connect to web-01"));
  assert.match(menuText(), /The web terminal is turned off on this console/);
  assert.equal(byText(env.ui.root, '[role="menuitem"]', "deploy").getAttribute("aria-disabled"), "true");
});

test("opening a pair is refused for an unknown node, an offline node, a login that is no longer allowed and a full limit, and allowed otherwise", async () => {
  const { openPair } = await import("../../crates/jaunt-web/assets/assets/js/views/resource-parts.js");
  const make = ({ connected = true, logins = ["alice"], atLimit = false, known = true } = {}) => {
    const calls = { opened: [], navigated: [] };
    const ctx = {
      connect: { target: (node) => (known && node === "web-01" ? { node, connected, logins } : null) },
      workspace: { atLimit: () => atLimit, open: (pair) => calls.opened.push(pair) },
      navigate: (path, query) => calls.navigated.push([path, query === undefined ? null : query]),
    };
    return { ctx, calls };
  };
  const cases = [
    [{ connected: false }, false],
    [{ logins: ["deploy"] }, false],
    [{ atLimit: true }, false],
    [{ known: false }, false],
    [{}, true],
  ];
  for (const [state, opens] of cases) {
    const { ctx, calls } = make(state);
    openPair(ctx, "web-01", "alice");
    assert.deepEqual(calls.opened, opens ? [{ node: "web-01", login: "alice" }] : [], JSON.stringify(state));
    assert.deepEqual(calls.navigated, [opens ? ["/terminal", null] : ["/terminal", { node: "web-01", login: "alice" }]], JSON.stringify(state));
  }
});

const pinFor = (name, pinned = false) => trigger(pinned ? "Unpin " + name + " from the terminal quick open" : "Pin " + name + " to the terminal quick open");
const rowNames = () => Array.from(env.ui.root.querySelectorAll("table.data tbody th .name")).map((item) => item.textContent);
const pageText = () => env.ui.main().textContent;

test("a server that is a terminal target has a pin toggle with its own name and pressed state, other rows have none, and the order does not change", async () => {
  await open({}, [...ROWS, serviceRow("tcp", { id: "s-t", name: "internal-wiki" }), resourceRow({ id: "n-4", name: "no-target", connect: { logins: ["a"] } })]);
  assert.equal(pinFor("web-01").getAttribute("aria-pressed"), "false");
  assert.equal(pinFor("db-01", true).getAttribute("aria-pressed"), "true");
  assert.ok(pinFor("web 03"));
  assert.equal(env.ui.root.querySelectorAll(".pin-btn").length, 3);
  assert.equal(env.ui.root.querySelector("table.data tbody tr:has(a.name:not([href*='server'])) .pin-btn"), null);
  assert.deepEqual(rowNames(), ["db-01", "internal-wiki", "no-target", "web 03", "web-01"]);
  assert.equal(env.ui.root.querySelectorAll("h2").length > 0, true);
  assert.equal(Array.from(env.ui.root.querySelectorAll("h2")).some((heading) => /Pinned|Recent terminals/.test(heading.textContent)), false);
});

test("without terminal data there is no pin toggle at all", async () => {
  await open({ [TARGETS_ROUTE]: json(404, { error: "not_found" }) });
  assert.equal(env.ui.root.querySelector(".pin-btn"), null);
});

test("a person gets the pin toggle on the servers of the terminal too", async () => {
  await env.mount({ [LIST]: json(200, resourcesAnswer(ROWS.map(({ id: _id, ...row }) => row))), [TARGETS_ROUTE]: json(200, TARGETS) }, "#/resources", []);
  assert.ok(pinFor("web-01"));
  assert.ok(pinFor("db-01", true));
});

test("pinning sends PUT with the CSRF header and keeps focus on the toggle, unpinning sends DELETE, names are encoded in the path, the list keeps its order", async () => {
  await open({ "PUT /v1/web/pins/web-01": json(204), "PUT /v1/web/pins/web%2003": json(204), "DELETE /v1/web/pins/db-01": json(204) });
  const before = rowNames();
  const toggle = pinFor("web-01");
  toggle.focus();
  click(toggle);
  await settle();
  const put = env.ui.server.calls.find((call) => call.method === "PUT");
  assert.equal(put.path, "/v1/web/pins/web-01");
  assert.equal(put.headers["x-jaunt-csrf"], "csrf-token-one");
  assert.equal(put.body, undefined);
  assert.equal(pinFor("web-01", true).getAttribute("aria-pressed"), "true");
  assert.equal(document.activeElement, pinFor("web-01", true));
  assert.equal(env.ui.root.querySelector('[role="status"][aria-live="polite"]').textContent, "web-01 pinned.");
  click(pinFor("web 03"));
  await settle();
  assert.ok(env.ui.server.calls.some((call) => call.method === "PUT" && call.path === "/v1/web/pins/web%2003"));
  click(pinFor("db-01", true));
  await settle();
  const del = env.ui.server.calls.find((call) => call.method === "DELETE");
  assert.equal(del.path, "/v1/web/pins/db-01");
  assert.equal(del.headers["x-jaunt-csrf"], "csrf-token-one");
  assert.equal(pinFor("db-01").getAttribute("aria-pressed"), "false");
  assert.equal(env.ui.root.querySelector('[role="status"][aria-live="polite"]').textContent, "db-01 unpinned.");
  assert.deepEqual(rowNames(), before);
});

test("a refused pin leaves the toggle as it was, the limit has its own text and other failures a general one", async () => {
  await open({ "PUT /v1/web/pins/web-01": [json(409, { error: "too_many_pins" }), json(500, { error: "internal" })] });
  click(pinFor("web-01"));
  await settle();
  assert.match(pageText(), /You can pin at most 50 servers\. Unpin one first\./);
  assert.equal(pinFor("web-01").getAttribute("aria-pressed"), "false");
  click(pinFor("web-01"));
  await settle();
  assert.match(pageText(), /The pin could not be changed\. Try again\./);
  assert.equal(pageText().includes("at most 50"), false);
  assert.equal(pinFor("web-01").getAttribute("aria-pressed"), "false");
});

test("a pin path escapes the server name, and the name only counts as pinned once the server answered", async () => {
  const targets = [{ node: "a%b/c d", labels: {}, connected: true, pinned: false, logins: ["ok"] }];
  await open({ [TARGETS_ROUTE]: json(200, targets), "PUT /v1/web/pins/a%25b%2Fc%20d": json(204), "DELETE /v1/web/pins/a%25b%2Fc%20d": json(204) }, [resourceRow({ id: "n-p", name: "a%b/c d", connect: { logins: ["ok"] } })]);
  click(pinFor("a%b/c d"));
  await settle();
  assert.deepEqual(env.ui.server.calls.filter((call) => call.method === "PUT").map((call) => call.path), ["/v1/web/pins/a%25b%2Fc%20d"]);
  assert.equal(pinFor("a%b/c d", true).getAttribute("aria-pressed"), "true");
  click(pinFor("a%b/c d", true));
  await settle();
  assert.deepEqual(env.ui.server.calls.filter((call) => call.method === "DELETE").map((call) => call.path), ["/v1/web/pins/a%25b%2Fc%20d"]);
});

test("a hostile server name in the pin label is text only", async () => {
  const targets = [{ node: HOSTILE.tag, labels: {}, connected: true, pinned: true, logins: ["ok"] }];
  await open({ [TARGETS_ROUTE]: json(200, targets) }, [resourceRow({ id: "n-x", name: HOSTILE.tag, connect: { logins: ["ok"] } })]);
  assert.equal(env.ui.root.querySelector(".results img"), null);
  assert.equal(env.ui.root.querySelector(".pin-btn").getAttribute("aria-label"), "Unpin " + HOSTILE.tag + " from the terminal quick open");
});

test("the server page has the pin toggle in its header and it works there too", async () => {
  await open({ "GET /v1/admin/nodes/n-1": json(200, nodeDetail({ id: "n-1", name: "web-01" })), "GET /v1/admin/nodes/n-1/access": json(200, { roles: [], denies: [], policy_hash: "p" }), "GET /v1/admin/services": json(200, { services: [], next: null }), "PUT /v1/web/pins/web-01": json(204) }, ROWS, "#/resources/server/n-1");
  const toggle = env.ui.root.querySelector(".page-head .pin-btn");
  assert.equal(toggle.getAttribute("aria-label"), "Pin web-01 to the terminal quick open");
  click(toggle);
  await settle();
  assert.equal(toggle.getAttribute("aria-pressed"), "true");
  assert.equal(toggle.getAttribute("aria-label"), "Unpin web-01 from the terminal quick open");
  assert.equal(env.ui.server.calls.filter((call) => call.method === "PUT").length, 1);
});

test("pinned and recent stay in the terminal quick open as before", async () => {
  await open({ [RECENT_ROUTE]: json(200, [{ node: "web-01", login: "deploy", last_at: NOW - 100 }]) }, ROWS, "#/terminal");
  const rows = Array.from(env.ui.main().querySelectorAll(".quick-row .name")).map((item) => item.textContent);
  assert.equal(rows[0], "deploy@web-01");
  assert.ok(rows.indexOf("db-01") > 0 && rows.indexOf("db-01") < rows.indexOf("web-01"));
});
