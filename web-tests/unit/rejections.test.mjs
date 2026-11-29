import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

import { ALL, HOSTILE, NOW, access, allowFor, nodeDetail, personRow, rejectedRow, rejection, resourceRow, resourcesAnswer, revision, serviceDetail, serviceRow } from "../fixtures.mjs";
import { byText, click, json, mount, settle, signedIn } from "./support.mjs";

let ui = null;
afterEach(() => {
  if (ui) {
    ui.stop();
    ui = null;
  }
});

const LIST = "GET /v1/web/resources";
const REJECTIONS = "/v1/admin/service-rejections";
const config = { "GET /v1/client-config": json(200, { ssh_suffix: "jaunt.example.com", gate: { host: "g", port: 22 }, host_ca_keys: [] }) };
const pending = { "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }) };
const dialog = () => document.querySelector('[role="dialog"]');
const dialogButton = (text) => byText(dialog(), "button", text);
const trigger = (text) => Array.from(ui.root.querySelectorAll("button")).find((button) => button.getAttribute("aria-label") === text || button.textContent.trim() === text);
const rowsNamed = (name) => Array.from(ui.root.querySelectorAll("table.data tbody tr")).filter((row) => row.querySelector(".name").textContent === name);
const words = (row) => Array.from(row.querySelectorAll("td[data-label='State'] .badge")).map((badge) => badge.textContent);
const forgets = () => ui.server.calls.filter((call) => call.method === "DELETE" && call.path.startsWith(REJECTIONS + "/"));
const PAGE = "#/resources/rejection/rj-1?node=n-db-01";

function rejectionRoutes(extra = {}) {
  return {
    ...signedIn(),
    ...config,
    ...pending,
    "GET /v1/admin/nodes/n-db-01": json(200, nodeDetail({ id: "n-db-01", name: "db-01" })),
    ["GET " + REJECTIONS]: json(200, { rejections: [rejection("postgres"), rejection("tcp", { id: "rj-2", name: "grafana", current: false })], next: null }),
    ["DELETE " + REJECTIONS + "/rj-1"]: json(200, { requested: "s-9" }),
    "GET /v1/admin/services/s-9": json(200, serviceDetail("postgres", { id: "s-9", state: "pending", revision: 4, approved_by: null, approved_at: null })),
    "GET /v1/admin/services/s-9/revisions": json(200, { service_id: "s-9", revisions: [] }),
    ...extra,
  };
}

test("the list shows Rejected and Change rejected rows, the two rows of one change side by side, and both link to what the administrator can do next", async () => {
  const rows = [
    serviceRow("postgres", { id: "s-pg", name: "lk-ru-prod", state: "change_rejected", in_sync: false, rejection_id: "rj-1" }),
    rejectedRow("postgres", { id: "rj-1", rejection_id: "rj-1", name: "lk-ru-prod", address_hint: "192.0.2.99:5432" }),
    serviceRow("tcp", { id: "s-a", name: "aaa", host: { id: "n-web", name: "web-02" } }),
    serviceRow("tcp", { id: "s-z", name: "zzz", host: { id: "n-web", name: "web-02" } }),
  ];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(rows)) }, "#/resources");
  const pair = rowsNamed("lk-ru-prod");
  assert.equal(pair.length, 2);
  assert.deepEqual(words(pair[0]), ["Change rejected"]);
  assert.deepEqual(words(pair[1]), ["Rejected"]);
  assert.match(pair[0].textContent, /The agent announces a change you rejected, listed again as Rejected/);
  assert.match(pair[1].textContent, /An announcement you rejected/);
  assert.match(pair[1].textContent, /192\.0\.2\.99:5432/);
  assert.equal(pair[1].querySelector(".name").getAttribute("href"), PAGE);
  assert.equal(pair[1].querySelector("td.row-actions a").getAttribute("href"), PAGE);
  assert.equal(pair[0].querySelector(".name").getAttribute("href"), "#/resources/service/s-pg");
  assert.deepEqual(Array.from(pair[0].querySelectorAll("td.row-actions button")).map((button) => button.textContent.trim()), ["Connect"]);
  assert.equal(pair[1].querySelector("td.row-actions .btn-primary"), null);
  const order = Array.from(ui.root.querySelectorAll("table.data tbody tr .name")).map((node) => node.textContent);
  assert.deepEqual(order, ["aaa", "lk-ru-prod", "lk-ru-prod", "zzz"]);
});

test("the state filter sends rejected and change_rejected", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([])) }, "#/resources?state=rejected");
  assert.equal(ui.server.calls.find((call) => call.path === "/v1/web/resources").query.get("state"), "rejected");
  assert.match(ui.main().textContent, /State: Rejected/);
  ui.stop();
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([])) }, "#/resources?state=change_rejected");
  assert.match(ui.main().textContent, /State: Change rejected/);
});

test("rejected rows never count as waiting: the bell and the banner follow the pending answer only", async () => {
  const rows = [rejectedRow("tcp", { name: "grafana" }), serviceRow("tcp", { id: "s-x", name: "x", state: "change_rejected", in_sync: false, rejection_id: "rj-1" })];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(rows)) }, "#/resources");
  assert.equal(ui.root.querySelector(".banner"), null);
  assert.equal(ui.root.querySelector(".bell-count"), null);
});

test("a person sees none of it: no rejected row, no such state in the menu, and the page of a rejection is refused without a request", async () => {
  ui = await mount({ ...signedIn(["sessions.read"]), ...config, [LIST]: json(200, resourcesAnswer([personRow(serviceRow("tcp", { name: "wiki" }))])) }, "#/resources");
  click(trigger("State: Any"));
  assert.deepEqual(Array.from(ui.root.querySelectorAll('.menu [role="menuitemradio"]')).map((item) => item.textContent), ["Any", "Connected", "Offline"]);
  ui.stop();
  ui = await mount({ ...signedIn(["sessions.read"]), ...config, [LIST]: json(200, resourcesAnswer([])) }, PAGE);
  assert.match(ui.main().textContent, /Not allowed/);
  assert.deepEqual(ui.server.calls.filter((call) => call.path.startsWith("/v1/admin")).map((call) => call.path), []);
});

test("the rejection page says what was rejected, who rejected it and whether the agent announces it now", async () => {
  ui = await mount(rejectionRoutes(), PAGE);
  assert.equal(document.title, "lk-ru-prod · Jaunt");
  const call = ui.server.calls.find((entry) => entry.path === REJECTIONS);
  assert.equal(call.query.get("node_id"), "n-db-01");
  assert.match(ui.main().querySelector("h1").textContent, /Rejected database lk-ru-prod/);
  assert.equal(trigger("Forget this rejection…").getAttribute("aria-label"), null);
  const what = ui.main().textContent;
  assert.match(what, /192\.0\.2\.15:5432/);
  assert.match(what, /The certificate must name lk-ru-prod-01/);
  assert.match(what, /Full text, up to 4096 bytes/);
  assert.match(what, /env:\s*prod/);
  assert.match(what, /alice@example\.com/);
  assert.match(what, /Yes\. The agent announces exactly this now/);
  assert.equal(byText(ui.root, "a", "db-01").getAttribute("href"), "#/resources/server/n-db-01");
  assert.ok(ui.root.querySelector(".kind-line .b-warn"));
});

const adminCalls = () => ui.server.calls.filter((call) => call.path.startsWith("/v1/admin") && call.path !== "/v1/admin/pending");

test("a rejection that is not current says so, and an unknown rejection is not found", async () => {
  ui = await mount(rejectionRoutes(), "#/resources/rejection/rj-2?node=n-db-01");
  assert.match(ui.main().textContent, /No\. The agent announces something else, or nothing/);
  ui.stop();
  ui = await mount(rejectionRoutes(), "#/resources/rejection/nope?node=n-db-01");
  assert.match(ui.main().textContent, /HTTP 404/);
});

test("a bad identifier, a hostile, empty, over-long or missing node is not found and nothing is asked of the server", async () => {
  for (const hash of ["#/resources/rejection/a%2Fb?node=n-db-01", "#/resources/rejection/rj-1", "#/resources/rejection/rj-1?node=", "#/resources/rejection/rj-1?node=a%2Fb", "#/resources/rejection/rj-1?node=" + "a".repeat(65), "#/resources/rejection/" + "a".repeat(65) + "?node=n-db-01"]) {
    ui = await mount(rejectionRoutes(), hash);
    assert.match(ui.main().textContent, /HTTP 404/, hash);
    assert.deepEqual(adminCalls().map((call) => call.path), [], hash);
    ui.stop();
  }
  ui = null;
});

test("the rejection page follows the cursor to find its rejection on a later page", async () => {
  const calls = [];
  ui = await mount(
    rejectionRoutes({
      ["GET " + REJECTIONS]: (request) => {
        calls.push(request.query.get("cursor"));
        return request.query.get("cursor") === "17.rj-9" ? json(200, { rejections: [rejection("postgres")], next: null }) : json(200, { rejections: [rejection("tcp", { id: "rj-9", name: "other" })], next: "17.rj-9" });
      },
    }),
    PAGE,
  );
  assert.deepEqual(calls, [null, "17.rj-9"]);
  assert.match(ui.main().querySelector("h1").textContent, /Rejected database lk-ru-prod/);
});

test("hostile text from the server stays text on the rejection page", async () => {
  const hostile = rejection("tcp", { id: "rj-1", name: HOSTILE.tag, labels: { [HOSTILE.quote]: HOSTILE.rtl }, address_hint: HOSTILE.control, rejected_by: HOSTILE.tag });
  ui = await mount(rejectionRoutes({ ["GET " + REJECTIONS]: json(200, { rejections: [hostile], next: null }) }), PAGE);
  assert.equal(ui.root.querySelector("img"), null);
  assert.equal(ui.root.querySelector("script"), null);
  assert.equal(window.__pwned, undefined);
});

test("Forget this rejection asks first, says what happens, and a created request leads to its page and raises the bell", async () => {
  ui = await mount(rejectionRoutes(), PAGE);
  click(trigger("Forget this rejection…"));
  assert.match(dialog().querySelector("h2").textContent, /Forget the rejection of the database lk-ru-prod\?/);
  assert.match(dialog().textContent, /The agent will be asked about this exact announcement again\. A pending request is created at once and appears in Pending approvals\./);
  assert.equal(forgets().length, 0);
  click(dialogButton("Keep the rejection"));
  assert.equal(dialog(), null);
  click(trigger("Forget this rejection…"));
  click(dialogButton("Forget the rejection"));
  await settle();
  assert.equal(forgets().length, 1);
  assert.equal(forgets()[0].headers["x-jaunt-csrf"], "csrf-token-one");
  assert.equal(window.location.hash, "#/resources/service/s-9");
  assert.match(ui.main().textContent, /Forgotten\. lk-ru-prod is waiting for your approval\./);
  assert.equal(ui.root.querySelector(".bell-count").textContent, "1");
});

test("when nothing was requested the page says so and goes to the server; a rejection that is not current says nothing is asked now", async () => {
  ui = await mount(rejectionRoutes({ ["DELETE " + REJECTIONS + "/rj-2"]: json(200, { requested: null }), "GET /v1/admin/nodes/n-db-01/access": json(200, access()) }), "#/resources/rejection/rj-2?node=n-db-01");
  click(trigger("Forget this rejection…"));
  assert.match(dialog().textContent, /Nothing is pending now, because the agent does not announce this/);
  click(dialogButton("Forget the rejection"));
  await settle();
  assert.equal(window.location.hash, "#/resources/server/n-db-01");
  assert.match(ui.main().textContent, /Forgotten\. Nothing is pending because the agent no longer announces this\./);
});

for (const [name, status, body, expected] of [
  ["too many waiting", 409, { error: "too_many_services" }, /already has 64 requests waiting.*The rejection is kept/],
  ["node not active", 409, { error: "node_not_active" }, /node db-01 is no longer active.*deleted with it/],
  ["already forgotten", 404, { error: "not_found" }, /already forgotten/],
]) {
  test(`Forget refused as ${name} says so in words and keeps the dialog`, async () => {
    ui = await mount(rejectionRoutes({ ["DELETE " + REJECTIONS + "/rj-1"]: json(status, body) }), PAGE);
    click(trigger("Forget this rejection…"));
    click(dialogButton("Forget the rejection"));
    await settle();
    assert.match(dialog().textContent, expected);
    assert.equal(window.location.hash, PAGE);
  });
}

test("a rate-limited Forget holds the button for the time the server names", async () => {
  ui = await mount(rejectionRoutes({ ["DELETE " + REJECTIONS + "/rj-1"]: json(429, { error: "rate_limited" }, { "Retry-After": "7" }) }), PAGE);
  click(trigger("Forget this rejection…"));
  click(dialogButton("Forget the rejection"));
  await settle();
  assert.equal(dialogButton("Forget the rejection").disabled, true);
  assert.match(dialog().textContent, /Try again in 7 s/);
  click(dialogButton("Forget the rejection"));
  assert.equal(forgets().length, 1);
});

test("an answer without a usable requested id never claims that a request was made", async () => {
  ui = await mount(rejectionRoutes({ ["DELETE " + REJECTIONS + "/rj-1"]: json(200, { requested: "../x" }) }), PAGE);
  click(trigger("Forget this rejection…"));
  click(dialogButton("Forget the rejection"));
  await settle();
  assert.match(ui.main().textContent, /Check Pending approvals to see whether a request was created/);
  assert.doesNotMatch(window.location.hash, /\.\./);
});

function serverRoutes(extra = {}) {
  return {
    ...signedIn(),
    ...config,
    ...pending,
    "GET /v1/admin/nodes/n-db-01": json(200, nodeDetail({ id: "n-db-01", name: "db-01" })),
    "GET /v1/admin/nodes/n-db-01/access": json(200, access()),
    "GET /v1/admin/services": json(200, { services: [], next: null }),
    ["GET " + REJECTIONS]: json(200, { rejections: [rejection("postgres"), rejection("tcp", { id: "rj-2", name: "grafana", current: false, rejected_by: null })], next: null }),
    ...extra,
  };
}

test("the server page lists its rejected requests with who, when and a Forget per row", async () => {
  ui = await mount(serverRoutes(), "#/resources/server/n-db-01");
  const panel = Array.from(ui.root.querySelectorAll("section.panel")).find((entry) => entry.querySelector("h2").textContent === "Rejected requests");
  const rows = Array.from(panel.querySelectorAll("tbody tr"));
  assert.equal(rows.length, 2);
  assert.equal(rows[0].querySelector(".name").getAttribute("href"), PAGE);
  assert.match(rows[0].textContent, /By alice@example\.com/);
  assert.deepEqual(Array.from(rows[0].querySelectorAll("td[data-label='Announced'] .badge")).map((badge) => badge.textContent), ["Announced now"]);
  assert.deepEqual(Array.from(rows[1].querySelectorAll("td[data-label='Announced'] .badge")).map((badge) => badge.textContent), ["Not announced now"]);
  assert.match(rows[1].textContent, /Rejected,/);
  assert.equal(ui.server.calls.find((call) => call.path === REJECTIONS).query.get("node_id"), "n-db-01");
  const forget = byText(rows[0], "button", "Forget");
  assert.ok(forget.getAttribute("aria-label").startsWith(forget.textContent));
  assert.equal(forget.getAttribute("aria-label"), "Forget the rejection of lk-ru-prod");
});

test("the server panel forgets a rejection in place: nothing requested reloads the list and says so", async () => {
  let list = [rejection("postgres"), rejection("tcp", { id: "rj-2", name: "grafana", current: false })];
  ui = await mount(serverRoutes({ ["GET " + REJECTIONS]: () => json(200, { rejections: list, next: null }), ["DELETE " + REJECTIONS + "/rj-2"]: () => { list = [list[0]]; return json(200, { requested: null }); } }), "#/resources/server/n-db-01");
  const forget = Array.from(ui.root.querySelectorAll("button")).find((button) => button.getAttribute("aria-label") === "Forget the rejection of grafana");
  assert.equal(forget.textContent, "Forget");
  click(forget);
  click(dialogButton("Forget the rejection"));
  await settle();
  assert.equal(forgets().length, 1);
  assert.equal(window.location.hash, "#/resources/server/n-db-01");
  assert.match(ui.main().textContent, /Forgotten\. Nothing is pending because the agent no longer announces this\./);
  assert.equal(ui.root.querySelectorAll("section.panel[aria-label='Rejected requests'] tbody tr .name").length, 1);
  assert.equal(document.activeElement, ui.root.querySelector("section.panel[aria-label='Rejected requests'] [role=status][tabindex='-1']"));
});

test("the server panel pages by the cursor of the API, says when nothing was rejected and says when the list cannot be loaded", async () => {
  const calls = [];
  ui = await mount(
    serverRoutes({
      ["GET " + REJECTIONS]: (request) => {
        calls.push(request.query.get("cursor"));
        return request.query.get("cursor") === "17.rj-1" ? json(200, { rejections: [rejection("tcp", { id: "rj-2", name: "grafana" })], next: null }) : json(200, { rejections: [rejection("postgres")], next: "17.rj-1" });
      },
    }),
    "#/resources/server/n-db-01",
  );
  click(byText(ui.root, "button", "Load more"));
  await settle();
  assert.deepEqual(calls, [null, "17.rj-1"]);
  assert.equal(ui.root.querySelectorAll("section.panel[aria-label='Rejected requests'] tbody tr").length, 2);
  ui.stop();
  ui = await mount(serverRoutes({ ["GET " + REJECTIONS]: json(200, { rejections: [], next: null }) }), "#/resources/server/n-db-01");
  assert.match(ui.main().textContent, /No request was rejected on this server\./);
  ui.stop();
  ui = await mount(serverRoutes({ ["GET " + REJECTIONS]: json(500, { error: "server_error" }) }), "#/resources/server/n-db-01");
  assert.match(ui.main().textContent, /rejected requests of this server could not be loaded/);
  assert.ok(byText(ui.root, "button", "Try again"));
});

const SVC = "/v1/admin/services/s-1";

function pageRoutes({ state = "change_rejected", inSync = false, revisions = [revision("postgres")], extraRows = [], detail = {} } = {}) {
  return {
    ...signedIn(),
    ...pending,
    "GET /v1/client-config": config["GET /v1/client-config"],
    [`GET ${SVC}`]: json(200, serviceDetail("postgres", { id: "s-1", in_sync: inSync, ...detail })),
    [`GET ${SVC}/revisions`]: json(200, { service_id: "s-1", revisions }),
    [`GET ${SVC}/access`]: json(200, { service_id: "s-1", kind: "postgres", name: "lk-ru-prod", labels: {}, policy_hash: "a1b2c3d", policy_loaded_at: NOW - 60, allows: [allowFor("postgres")], denies: [] }),
    "GET /v1/admin/sessions": json(200, { sessions: [], next: null }),
    [LIST]: json(200, resourcesAnswer([serviceRow("postgres", { id: "s-1", name: "lk-ru-prod", state, in_sync: inSync, rejection_id: state === "change_rejected" ? "rj-1" : null }), ...extraRows])),
  };
}

test("the page of a service whose change was rejected says so, keeps Connect and links to the rejection", async () => {
  ui = await mount(pageRoutes(), "#/resources/service/s-1");
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".kind-line .badge")).map((badge) => badge.textContent), ["Change rejected"]);
  const note = ui.root.querySelector(".banner-warn");
  assert.equal(note.querySelector(".banner-title").textContent, "Change rejected.");
  assert.match(note.textContent, /You rejected this change\. The approved version keeps running; the agent will not ask again until it announces something different\. Forget the rejection to be asked again\./);
  assert.equal(byText(note, "a", "Show the rejection").getAttribute("href"), PAGE);
  assert.ok(trigger("Connect to lk-ru-prod"));
});

test("a service that is in order has no such note", async () => {
  ui = await mount(pageRoutes({ state: "connected", inSync: true }), "#/resources/service/s-1");
  assert.equal(ui.root.querySelector(".banner-warn"), null);
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".kind-line .badge")).map((badge) => badge.textContent), ["Connected"]);
  assert.match(ui.root.querySelector(".facts-wide").textContent, /What the agent may serve/);
  assert.equal(ui.root.querySelector(".facts-wide h2").textContent, "Approved settings");
});

function waiting(settings, overrides = {}) {
  return revision("postgres", { id: "s-4", revision: 4, state: "pending", decided_by: null, decided_at: null, created_at: NOW - 600, settings, ...overrides });
}

function changeRoutes(pendingRevision, inSync) {
  const base = pageRoutes({ state: "connected", inSync, revisions: [pendingRevision, revision("postgres")] });
  return { ...base, "POST /v1/admin/access/preview": json(200, { policy_hash: "a1b2c3d", policy_loaded_at: NOW, allows: [], denies: [] }) };
}

test("a settings-only change shows every changed setting as its own row, says what differs, and says the service is down after a restart until you decide", async () => {
  const detail = serviceDetail("postgres");
  const settings = { tls: { ca_file: "/etc/jaunt/other-ca.pem", server_name: "lk-ru-prod-02" }, audit: { queries: "digest", max_query_bytes: 8192 } };
  ui = await mount(changeRoutes(waiting(settings, { address_hint: "192.0.2.77:5432", labels: detail.labels }), false), "#/resources/service/s-1");
  const change = ui.root.querySelector(".panel-accent");
  assert.match(change.textContent, /The approved version keeps working until the agent restarts; after a restart the service is down until you decide\./);
  assert.match(change.textContent, /What differs from the approved revision: Address, TLS name, CA file, Query audit, Longest query kept\./);
  const rows = Object.fromEntries(Array.from(change.querySelectorAll("tbody tr")).map((row) => [row.querySelector("th").textContent, row.querySelector("td[data-label^='Requested']").textContent]));
  assert.match(rows.Address, /removed − 192\.0\.2\.15:5432.*added \+ 192\.0\.2\.77:5432/);
  assert.match(rows["TLS name"], /lk-ru-prod-01.*lk-ru-prod-02/);
  assert.match(rows["CA file"], /other-ca\.pem/);
  assert.match(rows["Query audit"], /Full text.*Digest only/);
  assert.match(rows["Longest query kept"], /4096 bytes.*8192 bytes/);
  assert.equal(rows.Labels, "Same");
});

test("a change of the labels alone says the approved version keeps working until you decide, with the settings rows marked Same", async () => {
  const detail = serviceDetail("postgres");
  ui = await mount(changeRoutes(waiting(detail.settings, { labels: { env: "prod", team: "platform" } }), true), "#/resources/service/s-1");
  const change = ui.root.querySelector(".panel-accent");
  assert.match(change.textContent, /The approved version keeps working until you decide\./);
  assert.doesNotMatch(change.textContent, /after a restart/);
  assert.match(change.textContent, /What differs from the approved revision: Labels\./);
  const same = Array.from(change.querySelectorAll("tbody tr")).filter((row) => row.querySelector(".same"));
  assert.equal(same.length, 5);
});

test("the revision history names who approved each revision and how and by whom it was closed", async () => {
  const revisions = [
    revision("postgres", { id: "s-3", revision: 3 }),
    revision("postgres", { id: "s-2", revision: 2, state: "retired", closed_by: "bob@example.com", closed_at: NOW - 3600, outcome: "replaced" }),
    revision("postgres", { id: "s-1", revision: 1, state: "rejected", decided_by: null, decided_at: null, closed_by: "carol@example.com", closed_at: NOW - 7200, outcome: "rejected" }),
    revision("postgres", { id: "s-0", revision: 0, state: "retired", closed_by: null, closed_at: null, outcome: "removed" }),
    revision("postgres", { id: "s-x", revision: -1, state: "rejected", decided_by: null, decided_at: null, closed_by: HOSTILE.tag, outcome: "bogus" }),
  ];
  ui = await mount(pageRoutes({ state: "connected", inSync: true, revisions }), "#/resources/service/s-1");
  const history = Array.from(ui.root.querySelectorAll("table.data")).find((table) => table.querySelector("caption").textContent === "Revisions of lk-ru-prod");
  const cells = Array.from(history.querySelectorAll("tbody tr")).map((row) => [row.querySelector("td[data-label='Approved']").textContent, row.querySelector("td[data-label='Outcome']").textContent]);
  assert.match(cells[0][0], /Approved by alice@example\.com/);
  assert.equal(cells[0][1], "—");
  assert.match(cells[1][1], /^Replaced by bob@example\.com, /);
  assert.equal(cells[2][0], "Never approved");
  assert.match(cells[2][1], /^Rejected by carol@example\.com, /);
  assert.equal(cells[3][1], "Removed");
  assert.match(cells[4][1], /^Closed by <img src=x onerror="window\.__pwned=1">/);
  assert.equal(history.querySelector("img"), null);
});

test("a rejected row with hostile text stays text and one with an unsafe identifier gets no link", async () => {
  const rows = [
    rejectedRow("tcp", { id: "rj-1", rejection_id: "rj-1", name: HOSTILE.tag, address_hint: HOSTILE.rtl, labels: { [HOSTILE.quote]: HOSTILE.control } }),
    rejectedRow("tcp", { id: "rj-2", rejection_id: "../x", name: "bad-id" }),
    rejectedRow("tcp", { id: "rj-3", rejection_id: "rj-3", name: "bad-node", host: { id: "a/b", name: "x" } }),
  ];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(rows)) }, "#/resources");
  assert.equal(ui.root.querySelector("img"), null);
  assert.equal(ui.root.querySelector("script"), null);
  for (const name of ["bad-id", "bad-node"]) {
    const row = rowsNamed(name)[0];
    assert.equal(row.querySelector("a.name"), null, name);
    assert.equal(row.querySelector("td.row-actions a"), null, name);
  }
  assert.equal(window.__pwned, undefined);
});

test("the server panel skips a rejection whose id is not an identifier and says so", async () => {
  ui = await mount(serverRoutes({ ["GET " + REJECTIONS]: json(200, { rejections: [rejection("postgres"), rejection("tcp", { id: "../x", name: "sneaky" })], next: null }) }), "#/resources/server/n-db-01");
  const panel = ui.root.querySelector("section.panel[aria-label='Rejected requests']");
  assert.equal(panel.querySelectorAll("tbody tr").length, 1);
  assert.doesNotMatch(panel.textContent, /sneaky/);
  assert.equal(panel.querySelector("a[href*='..']"), null);
  assert.match(panel.textContent, /1 entry could not be shown/);
});

test("the server page of a removed node has no Rejected requests panel and asks for no rejections", async () => {
  ui = await mount(serverRoutes({ "GET /v1/admin/nodes/n-db-01": json(200, nodeDetail({ id: "n-db-01", name: "db-01", state: "removed", connected: false, removed_at: NOW - 60 })) }), "#/resources/server/n-db-01");
  assert.ok(ui.root.querySelector(".kv"));
  assert.equal(ui.root.querySelector("section.panel[aria-label='Rejected requests']"), null);
  assert.equal(ui.server.calls.filter((call) => call.path === REJECTIONS).length, 0);
});

test("the page of a rejected revision says it was rejected, one that was removed says so, and neither calls its settings approved", async () => {
  const gone = { state: "removed", approved_by: null, approved_at: null };
  ui = await mount(pageRoutes({ state: "connected", inSync: true, detail: gone, revisions: [revision("postgres", { state: "rejected", decided_by: null, decided_at: null, closed_by: "carol@example.com", closed_at: NOW - 60, outcome: "rejected" })] }), "#/resources/service/s-1");
  assert.equal(ui.root.querySelector(".banner-title").textContent, "lk-ru-prod was rejected.");
  assert.equal(ui.root.querySelector(".facts-wide h2").textContent, "Settings");
  assert.doesNotMatch(ui.root.querySelector(".facts-wide").textContent, /What the agent may serve/);
  ui.stop();
  ui = await mount(pageRoutes({ state: "connected", inSync: true, detail: gone, revisions: [revision("postgres", { state: "retired", closed_by: "carol@example.com", closed_at: NOW - 60, outcome: "removed" })] }), "#/resources/service/s-1");
  assert.equal(ui.root.querySelector(".banner-title").textContent, "lk-ru-prod was removed.");
  assert.equal(ui.root.querySelector(".facts-wide h2").textContent, "Settings");
  assert.doesNotMatch(ui.root.querySelector(".facts-wide").textContent, /What the agent may serve/);
});
