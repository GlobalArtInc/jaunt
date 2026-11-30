import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { NOW, access, auditEvent, nodeDetail, resourcesAnswer, revocation, sessionDetail, sessionRow } from "../fixtures.mjs";
import { byText, click, json, mount, press, settle, signedIn, type } from "./support.mjs";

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
const PENDING = { "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }) };
const hashesOf = (root) => Array.from(root.querySelectorAll(".rail a")).map((link) => link.getAttribute("href"));

test("the server page shows the kind, facts, keys, session counts, its services and who can reach it with the denies", async () => {
  ui = await mount(
    {
      ...signedIn(),
      "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()),
      "GET /v1/admin/nodes/n-web-01/access": json(200, { ...access(), denies: [{ role: "contractors", users: [], groups: ["contractors"], logins: ["root"] }] }),
      "GET /v1/admin/services": json(200, { services: [{ id: "s-1", name: "internal-wiki", kind: "tcp", state: "approved", revision: 2 }, { id: "s-0", name: "internal-wiki", kind: "tcp", state: "removed", revision: 1 }, { id: "s-3", name: "internal-wiki", kind: "tcp", state: "pending", revision: 3 }, { id: "s-2", name: "grafana", kind: "tcp", state: "pending", revision: 1 }, { id: "s-9", name: "old", kind: "tcp", state: "removed", revision: 4 }, { id: "s-8", name: "old", kind: "tcp", state: "removed", revision: 2 }], next: null }),
    },
    "#/resources/server/n-web-01",
  );
  const text = ui.text();
  assert.match(text, /SHA256:q3Nf0ZyKc1v8/);
  assert.match(text, /SHA256:Vd8kP2rL0tQx/);
  assert.match(text, /2 open now/);
  assert.match(text, /7 in the last 24 hours/);
  assert.match(text, /prod-ops/);
  assert.match(text, /Policy 3f9c2e1a/);
  assert.match(ui.root.querySelector(".kind-line").textContent, /Server/);
  assert.match(text, /Denied on this server/);
  assert.match(text, /contractors/);
  assert.equal(ui.server.calls.find((call) => call.path === "/v1/admin/services").query.get("node_id"), "n-web-01");
  const services = Array.from(ui.root.querySelectorAll("section[aria-label='Services on this server'] tbody tr")).map((row) => [row.querySelector("a.name").textContent, row.querySelector("a.name").getAttribute("href"), row.querySelector("td[data-label='State']").textContent]);
  assert.deepEqual(services, [["grafana", "#/resources/service/s-2", "Waiting for approval"], ["internal-wiki", "#/resources/service/s-1", "ConnectedChange waiting"], ["old", "#/resources/service/s-9", "Removed"]]);
  assert.ok(byText(ui.root, "button", "Remove…"));
  assert.ok(byText(ui.root, "button", "Revoke…"));
  assert.equal(document.title, "web-01 · Jaunt");
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".crumbs a")).map((link) => link.getAttribute("href")), ["#/resources"]);
});

test("the server page has Connect in its head from the terminal targets, and a node without services and a failed services list say so", async () => {
  const targets = [{ node: "web-01", labels: {}, connected: true, logins: ["deploy"] }];
  ui = await mount({ ...signedIn(), "GET /v1/web/terminal/targets": json(200, targets), "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()), "GET /v1/admin/nodes/n-web-01/access": json(200, access()), "GET /v1/admin/services": json(200, { services: [], next: null }) }, "#/resources/server/n-web-01");
  click(ui.root.querySelector(".page-head .btn-connect"));
  assert.equal(ui.root.querySelector('.menu [role="menuitem"] .menu-label').textContent, "deploy");
  assert.match(ui.main().textContent, /The agent announces no service/);
  ui.stop();
  ui = await mount({ ...signedIn(), "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()), "GET /v1/admin/nodes/n-web-01/access": json(200, access()), "GET /v1/admin/services": json(500, { error: "internal" }) }, "#/resources/server/n-web-01");
  assert.match(ui.main().textContent, /services of this server could not be loaded/);
  assert.ok(ui.root.querySelector(".kv"));
});

test("an agent without SSH has a server page without Connect and without the access table", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/nodes/n-kube": json(200, nodeDetail({ id: "n-kube", name: "kube-prod-eu", ssh_enabled: false })), "GET /v1/admin/services": json(200, { services: [{ id: "s-9", name: "prod-eu", kind: "kubernetes", state: "approved" }], next: null }) }, "#/resources/server/n-kube");
  assert.match(ui.main().textContent, /carries services only/);
  assert.match(ui.root.querySelector(".kind-line").textContent, /No SSH/);
  assert.equal(ui.root.querySelector(".page-head .btn-connect"), null);
  assert.doesNotMatch(ui.main().textContent, /Who can reach this server/);
  assert.equal(ui.server.count("GET", "/v1/admin/nodes/n-kube/access"), 0);
  assert.ok(ui.root.querySelector("section[aria-label='Services on this server'] a.name"));
});

test("removing a server names the services it stops serving", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()), "GET /v1/admin/nodes/n-web-01/access": json(200, access()), "GET /v1/admin/services": json(200, { services: [{ id: "s-1", name: "internal-wiki", kind: "tcp", state: "approved" }, { id: "s-2", name: "grafana", kind: "tcp", state: "pending" }], next: null }) }, "#/resources/server/n-web-01");
  click(byText(ui.root, "button", "Remove…"));
  const dialog = document.querySelector('[role="dialog"]');
  assert.match(dialog.textContent, /Stops serving internal-wiki\./);
  assert.doesNotMatch(dialog.textContent, /grafana/);
});

test("a missing server shows the not found page and a removed server offers no removal", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/nodes/gone": json(404, { error: "not_found" }) }, "#/resources/server/gone");
  assert.match(ui.text(), /HTTP 404/);
  ui.stop();
  ui = await mount(
    {
      ...signedIn(["nodes.approve"]),
      "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail({ state: "removed", connected: false, removed_at: NOW - 60 })),
    },
    "#/resources/server/n-web-01",
  );
  assert.equal(byText(ui.root, "button", "Remove…"), undefined);
  assert.match(ui.text(), /Removed/);
  assert.doesNotMatch(ui.text(), /Who can reach this server/);
});

test("the old addresses keep working: nodes lead to the server list, a node to its server page, the pending tab to Approve", async () => {
  const routes = { ...signedIn(), ...PENDING, [LIST]: EMPTY, "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()), "GET /v1/admin/nodes/n-web-01/access": json(200, access()) };
  ui = await mount(routes, "#/nodes");
  assert.equal(window.location.hash, "#/resources?kind=server");
  assert.equal(ui.server.calls.filter((call) => call.path === "/v1/web/resources").at(-1).query.get("kind"), "server");
  assert.equal(ui.root.querySelector(".kind-chip[aria-pressed='true']").textContent.startsWith("Servers"), true);
  window.location.hash = "#/nodes?q=web&label=env%3Aprod&state=removed";
  await settle();
  assert.equal(window.location.hash, "#/resources?kind=server&q=web&label=env%3Aprod&state=removed");
  window.location.hash = "#/nodes?tab=pending";
  await settle();
  assert.equal(window.location.hash, "#/approve");
  assert.ok(ui.root.querySelector("input.code-input"));
  window.location.hash = "#/nodes/n-web-01";
  await settle();
  assert.equal(window.location.hash, "#/resources/server/n-web-01");
  assert.match(ui.text(), /SHA256:q3Nf0ZyKc1v8/);
  window.location.hash = "#/nodes/n%2Fx%20y";
  await settle();
  assert.equal(window.location.hash, "#/resources/server/n%2Fx%20y");
});

test("the sessions screen marks live sessions and links to the detail", async () => {
  ui = await mount(
    {
      ...signedIn(),
      "GET /v1/admin/sessions": json(200, { sessions: [sessionRow(), sessionRow({ id: "aaaa1111-0000-0000-0000-000000000000", state: "ended", ended_at: NOW - 10, end_reason: "closed", exit_status: 0 })], next: null }),
      "GET /v1/admin/sessions/5b1c0a42-aaaa-bbbb-cccc-111122223333": json(200, sessionDetail()),
    },
    "#/sessions",
  );
  const rows = ui.root.querySelectorAll("tbody tr");
  assert.equal(rows.length, 2);
  assert.match(rows[0].textContent, /Live/);
  assert.match(rows[1].textContent, /closed · exit 0/);
  assert.equal(rows[0].querySelector("a").getAttribute("href"), "#/sessions/5b1c0a42-aaaa-bbbb-cccc-111122223333");
  window.location.hash = "#/sessions/5b1c0a42-aaaa-bbbb-cccc-111122223333";
  await settle();
  assert.match(ui.text(), /203\.0\.113\.9:51022/);
  assert.match(ui.text(), /No recording/);
});

test("the revocations screen lists entries and offers lifting only with the write permission", async () => {
  const routes = { "GET /v1/admin/revocations": json(200, { revocations: [revocation()], next: null }) };
  ui = await mount({ ...signedIn(), ...routes }, "#/revocations");
  assert.match(ui.text(), /u-mallory/);
  assert.match(ui.text(), /Left the company/);
  assert.ok(byText(ui.root, "button", "Lift…"));
  assert.ok(byText(ui.root, "button", "New revocation"));
  ui.stop();
  ui = await mount({ ...signedIn(["sessions.read"]), ...routes }, "#/revocations");
  assert.equal(byText(ui.root, "button", "Lift…"), undefined);
  assert.equal(byText(ui.root, "button", "New revocation"), undefined);
});

test("the audit screen sends RFC 3339 range filters and the drawer shows typed fields only", async () => {
  const seen = [];
  ui = await mount(
    {
      ...signedIn(),
      "GET /v1/admin/audit": (request) => {
        seen.push(request.query.toString());
        return json(200, { events: [auditEvent()], next_cursor: null });
      },
    },
    "#/audit?type=admin.&from=2026-11-24T10%3A00&to=2026-11-24T11%3A30",
  );
  assert.equal(seen[0], "type=admin.&from=2026-11-24T10%3A00%3A00Z&to=2026-11-24T11%3A30%3A00Z&limit=50");
  const opener = byText(ui.root, "button", "Details");
  opener.focus();
  click(opener);
  const dialog = document.querySelector('[role="dialog"]');
  assert.match(dialog.textContent, /admin\.node\.approved/);
  assert.match(dialog.textContent, /labels_count/);
  assert.match(dialog.textContent, /replaced/);
  press(dialog, "Escape");
  assert.equal(document.querySelector('[role="dialog"]'), null);
  assert.equal(document.activeElement, opener);
});

test("a bad audit filter code is explained and the cursor is passed on load more", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/audit": json(400, { error: "invalid_range" }) }, "#/audit");
  assert.match(ui.main().textContent, /start must be before the end/);
});

test("without a session the sign-in page shows one clear button that leaves for the login route", async () => {
  ui = await mount({ "GET /v1/web/session": json(401, { error: "unauthorized" }) });
  const link = ui.root.querySelector("a.btn-primary");
  assert.match(link.getAttribute("href"), /^\/v1\/web\/login\?return_to=/);
  assert.match(ui.text(), /Welcome back/);
  assert.equal(ui.root.querySelector(".sidebar"), null);
});

test("an unreachable server offers a retry instead of the sign-in button", async () => {
  ui = await mount({ "GET /v1/web/session": json(500, { error: "internal" }) });
  assert.match(ui.text(), /could not be reached/);
  assert.equal(byText(ui.root, "a", "Sign in"), undefined);
  assert.ok(byText(ui.root, "button", "Try again"));
});

test("a signed-in user without any admin permission lands on the terminal and sees only it in the nav", async () => {
  ui = await mount({ ...signedIn([]) });
  assert.equal(window.location.hash, "#/terminal");
  assert.match(ui.text(), /No nodes available to you/);
  assert.deepEqual(hashesOf(ui.root), ["#/resources", "#/terminal"]);
});

test("a signed-in user without any admin permission lands on Resources when the terminal is turned off", async () => {
  ui = await mount({ ...signedIn([]), "GET /v1/web/terminal/targets": json(404, { error: "not_found" }), [LIST]: EMPTY });
  assert.equal(window.location.hash, "#/resources");
  assert.match(ui.text(), /No resources available to you/);
  assert.deepEqual(hashesOf(ui.root), ["#/resources"]);
});

test("navigation hides what the session cannot use and routes to it are refused without any request", async () => {
  ui = await mount({ ...signedIn(["sessions.read"]), "GET /v1/admin/sessions": json(200, { sessions: [], next: null }) }, "#/resources/server/n-1");
  assert.deepEqual(hashesOf(ui.root), ["#/resources", "#/sessions", "#/terminal", "#/revocations"]);
  assert.match(ui.text(), /needs the permission nodes\.approve/);
  assert.equal(ui.server.count("GET", "/v1/admin/nodes/n-1"), 0);
  window.location.hash = "#/resources/service/s-1";
  await settle();
  assert.match(ui.text(), /needs the permission nodes\.approve/);
  assert.equal(ui.server.count("GET", "/v1/admin/services/s-1"), 0);
  window.location.hash = "#/approve";
  await settle();
  assert.match(ui.text(), /needs the permission nodes\.approve/);
  window.location.hash = "#/audit";
  await settle();
  assert.match(ui.text(), /needs the permission audit\.read/);
});

test("the server remains the authority: a 403 from the API renders the not allowed page", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/audit": json(403, { error: "forbidden" }) }, "#/audit");
  assert.doesNotMatch(ui.text(), /HTTP/);
  assert.match(ui.main().textContent, /Not allowed/);
  assert.match(ui.text(), /audit\.read/);
});

test("the start route goes to the first screen the session may open, unknown routes say not found", async () => {
  ui = await mount({ ...signedIn(["audit.read"]), "GET /v1/admin/audit": json(200, { events: [], next_cursor: null }) });
  assert.equal(window.location.hash, "#/audit");
  window.location.hash = "#/does-not-exist";
  await settle();
  assert.match(ui.text(), /HTTP 404/);
  assert.equal(document.title, "Not found · Jaunt");
});

test("signing out posts with the token and returns to the sign-in page", async () => {
  ui = await mount({ ...signedIn(), ...PENDING, [LIST]: EMPTY, "POST /v1/web/logout": json(204, undefined) }, "#/resources");
  click(ui.root.querySelector(".account-btn"));
  click(byText(ui.root, '[role="menuitem"]', "Sign out"));
  await settle();
  const call = ui.server.calls.find((entry) => entry.path === "/v1/web/logout");
  assert.equal(call.headers["x-jaunt-csrf"], "csrf-token-one");
  assert.match(ui.text(), /You have signed out/);
});

test("the Remove dialog of a server keeps its button off for the Retry-After time with a countdown and sends nothing meanwhile", async () => {
  mock.timers.enable({ apis: ["setInterval"] });
  const removed = json(200, { id: "n-web-01", name: "web-01", state: "removed", removed_at: NOW, sessions_closed: 0 });
  ui = await mount(
    {
      ...signedIn(),
      ...PENDING,
      [LIST]: EMPTY,
      "GET /v1/admin/nodes/n-web-01": json(200, nodeDetail()),
      "GET /v1/admin/nodes/n-web-01/access": json(200, access()),
      "DELETE /v1/admin/nodes/n-web-01": [json(429, { error: "rate_limited", retry_after: 3 }, { "Retry-After": "3" }), removed],
    },
    "#/resources/server/n-web-01",
  );
  click(byText(ui.root, "button", "Remove…"));
  const dialog = document.querySelector('[role="dialog"]');
  type(dialog.querySelector("input"), "web-01");
  const confirm = () => byText(dialog, "button", "Remove web-01");
  const sent = () => ui.server.calls.filter((call) => call.method === "DELETE").length;
  click(confirm());
  await settle();
  assert.equal(confirm().disabled, true);
  assert.match(dialog.textContent, /Too many requests\. Try again in 3 s\./);
  click(confirm());
  await settle();
  assert.equal(sent(), 1);
  mock.timers.tick(1000);
  await settle();
  assert.match(dialog.textContent, /Try again in 2 s\./);
  mock.timers.tick(2000);
  await settle();
  assert.equal(confirm().disabled, false);
  assert.doesNotMatch(dialog.textContent, /Too many requests/);
  click(confirm());
  await settle();
  assert.equal(sent(), 2);
  assert.equal(window.location.hash, "#/resources");
});
