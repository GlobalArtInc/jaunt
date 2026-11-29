import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { ALL, NOW, WITH_POLICY, allowFor, reachAnswer, resourcesAnswer, revision, serviceDetail, serviceRow, sessionRow } from "../fixtures.mjs";
import { byText, click, json, mount, settle, signedIn, type } from "./support.mjs";

let ui = null;
afterEach(() => {
  mock.timers.reset();
  if (ui) {
    ui.stop();
    ui = null;
  }
});

const SVC = "/v1/admin/services/s-1";
const PENDING_ID = "s-4";
const trigger = (text) => Array.from(ui.root.querySelectorAll("button")).find((button) => button.getAttribute("aria-label") === text || button.textContent.trim() === text);
const panelOf = (title) => Array.from(ui.root.querySelectorAll("section.panel")).find((panel) => panel.querySelector("h2").textContent.startsWith(title));
const dialog = () => document.querySelector('[role="dialog"]');
const dialogButton = (text) => byText(dialog(), "button", text);
const posts = (suffix) => ui.server.calls.filter((call) => call.method === "POST" && call.path.endsWith(suffix));

function changeRevisions(kind, pendingOverrides = {}) {
  return [
    revision(kind, { id: PENDING_ID, revision: 4, state: "pending", labels: { env: "prod", team: "platform", region: "ru" }, decided_by: null, decided_at: null, created_at: NOW - 600, ...pendingOverrides }),
    revision(kind, {}),
    revision(kind, { id: "s-2", revision: 2, state: "retired", labels: { env: "prod" }, decided_at: NOW - 5 * 86400 }),
    revision(kind, { id: "s-0", revision: 1, state: "rejected", labels: { env: "prod", team: "lk-dev" }, decided_by: null, decided_at: null }),
  ];
}

function previewByLabels(request) {
  const labels = request.body.labels;
  const allows = labels.team === "platform" ? [allowFor("postgres", { role: "platform-dba", groups: ["platform"], db_users: ["app", "readonly"], db_names: ["*"] })] : [allowFor("postgres", { role: "lk-dev", groups: ["lk-dev"], db_users: ["app"], db_names: ["lk"] })];
  return json(200, reachAnswer("postgres", allows));
}

function serviceRoutes(kind, extra = {}, permissions = WITH_POLICY) {
  return {
    ...signedIn(permissions),
    "GET /v1/admin/pending": json(200, { enrolments: 0, services: 1 }),
    "GET /v1/client-config": json(200, { ssh_suffix: "jaunt.example.com", gate: { host: "g", port: 22 }, host_ca_keys: [] }),
    [`GET ${SVC}`]: json(200, serviceDetail(kind, { id: "s-1" })),
    [`GET ${SVC}/revisions`]: json(200, { service_id: "s-1", revisions: [revision(kind)] }),
    [`GET ${SVC}/access`]: json(200, { service_id: "s-1", kind, name: "x", labels: {}, policy_hash: "a1b2c3d", policy_loaded_at: NOW - 60, allows: [allowFor(kind)], denies: [] }),
    "GET /v1/admin/sessions": json(200, { sessions: [], next: null }),
    "GET /v1/web/resources": json(200, resourcesAnswer([serviceRow(kind, { id: "s-1", name: serviceDetail(kind).name })])),
    ...extra,
  };
}

function changeRoutes(extra = {}, permissions = WITH_POLICY) {
  return serviceRoutes(
    "postgres",
    {
      [`GET ${SVC}/revisions`]: json(200, { service_id: "s-1", revisions: changeRevisions("postgres") }),
      "POST /v1/admin/access/preview": previewByLabels,
      [`POST /v1/admin/services/${PENDING_ID}/approve`]: json(200, { service: serviceDetail("postgres", { id: PENDING_ID, revision: 4 }), replaced: null }),
      [`POST /v1/admin/services/${PENDING_ID}/reject`]: json(200, { service: serviceDetail("postgres", { id: PENDING_ID, state: "removed" }) }),
      ...extra,
    },
    permissions,
  );
}

function reviewRoutes(kind, detailOverrides = {}, extra = {}) {
  const detail = serviceDetail(kind, { id: PENDING_ID, state: "pending", revision: 1, approved_by: null, approved_at: null, ...detailOverrides });
  return serviceRoutes(kind, {
    [`GET /v1/admin/services/${PENDING_ID}`]: json(200, detail),
    [`GET /v1/admin/services/${PENDING_ID}/revisions`]: json(200, { service_id: PENDING_ID, revisions: [revision(kind, { id: PENDING_ID, revision: 1, state: "pending", decided_by: null, decided_at: null, created_at: NOW - 240, labels: detail.labels, address_hint: detail.address_hint })] }),
    "POST /v1/admin/access/preview": json(200, reachAnswer(kind, [allowFor(kind, { role: "ops-oncall" })])),
    [`POST /v1/admin/services/${PENDING_ID}/approve`]: json(200, { service: detail, replaced: null }),
    [`POST /v1/admin/services/${PENDING_ID}/reject`]: json(200, { service: detail }),
    ...extra,
  });
}

test("a waiting change shows the approved revision against the requested one with marked additions and removals, and who gains and loses access", async () => {
  ui = await mount(changeRoutes(), "#/resources/service/s-1");
  assert.equal(document.title, "lk-ru-prod · Jaunt");
  const change = ui.root.querySelector(".panel-accent");
  assert.match(change.querySelector("h2").textContent, /A change is waiting for your approval/);
  assert.match(change.querySelector(".sub").textContent, /Revision 4, announced 10 min ago by the agent on db-01/);
  const head = Array.from(change.querySelectorAll("thead th")).map((cell) => cell.textContent);
  assert.deepEqual(head, ["Setting", "Approved now (revision 3)", "Requested (revision 4)"]);
  const labels = change.querySelector("tbody tr");
  assert.match(labels.querySelector("td[data-label^='Requested']").textContent, /removed − team: lk/);
  assert.match(labels.querySelector("td[data-label^='Requested']").textContent, /added \+ team: platform/);
  assert.match(labels.querySelector("td[data-label^='Requested']").textContent, /added \+ region: ru/);
  assert.equal(labels.querySelectorAll("del.chg").length, 1);
  assert.equal(labels.querySelectorAll("ins.chg").length, 2);
  const same = Array.from(change.querySelectorAll("tbody tr")).filter((row) => row.querySelector(".same"));
  assert.equal(same.length, 5);
  const blocks = change.querySelectorAll(".impact > div");
  assert.match(blocks[0].textContent, /Gains access if you approve/);
  assert.match(blocks[0].textContent, /Role platform-dba \(group platform\): database users app, readonly; databases all/);
  assert.match(blocks[1].textContent, /Loses access if you approve/);
  assert.match(blocks[1].textContent, /Role lk-dev \(group lk-dev\): database users app; databases lk/);
  assert.match(change.textContent, /Computed from the policy loaded now \(a1b2c3d\)/);
  assert.deepEqual(Array.from(change.querySelectorAll("footer button")).map((button) => button.textContent), ["Approve revision 4", "Edit labels, then approve", "Reject change…"]);
  assert.deepEqual(posts("/access/preview").map((call) => call.body.labels), [{ env: "prod", team: "lk" }, { env: "prod", team: "platform", region: "ru" }]);
});

test("approving a change posts to the waiting revision, says it is approved and shows the page of the revision now in use", async () => {
  const now = serviceDetail("postgres", { id: PENDING_ID, revision: 4 });
  ui = await mount(changeRoutes({ "GET /v1/admin/services/s-4": json(200, now), "GET /v1/admin/services/s-4/revisions": json(200, { service_id: "s-4", revisions: [revision("postgres", { id: PENDING_ID, revision: 4 })] }), "GET /v1/admin/services/s-4/access": json(403, { error: "forbidden" }) }), "#/resources/service/s-1");
  click(trigger("Approve revision 4"));
  await settle();
  assert.equal(posts("/s-4/approve").length, 1);
  assert.deepEqual(posts("/s-4/approve")[0].body, {});
  assert.equal(posts("/s-4/approve")[0].headers["x-jaunt-csrf"], "csrf-token-one");
  assert.equal(window.location.hash, "#/resources/service/s-4");
  assert.match(ui.main().textContent, /lk-ru-prod is approved\. Clients can reach it within a few seconds/);
  assert.equal(ui.root.querySelector(".panel-accent"), null);
});

test("Edit labels, then approve reveals the label editor and sends the edited labels", async () => {
  ui = await mount(changeRoutes(), "#/resources/service/s-1");
  click(trigger("Edit labels, then approve"));
  const editor = ui.root.querySelector(".panel-accent .label-rows");
  assert.ok(editor);
  const inputs = editor.querySelectorAll("input");
  assert.deepEqual(Array.from(inputs).map((input) => input.value), ["env", "prod", "team", "platform", "region", "ru"]);
  type(inputs[3], "data");
  click(trigger("Approve revision 4"));
  await settle();
  assert.deepEqual(posts("/s-4/approve")[0].body, { labels: { env: "prod", team: "data", region: "ru" } });
});

test("rejecting a change asks first and says the approved revision keeps working and that the rejection is remembered and can be forgotten", async () => {
  ui = await mount(changeRoutes(), "#/resources/service/s-1");
  click(trigger("Reject change…"));
  assert.match(dialog().querySelector("h2").textContent, /Reject lk-ru-prod from db-01\?/);
  assert.match(dialog().textContent, /Revision 3 keeps working as approved/);
  assert.match(dialog().textContent, /remembered for this exact announcement: the agent on db-01 is not asked again while it announces the same address, settings and labels/);
  assert.match(dialog().textContent, /forget the rejection later, on the page of db-01 under Rejected requests/);
  assert.doesNotMatch(dialog().textContent, /does not remember/);
  assert.equal(posts("/reject").length, 0);
  click(dialogButton("Keep the change"));
  assert.equal(dialog(), null);
  click(trigger("Reject change…"));
  click(dialogButton("Reject change"));
  await settle();
  assert.equal(posts("/s-4/reject").length, 1);
  assert.match(ui.main().textContent, /lk-ru-prod was rejected\./);
});

test("a new TCP service shows the address first and large, the request, the label editor and who will reach it", async () => {
  ui = await mount(reviewRoutes("tcp", { address_hint: "192.0.2.40:3000" }), "#/resources/service/s-4");
  assert.match(ui.root.querySelector("h1").textContent, /Approve the TCP app grafana\?/);
  const subject = ui.root.querySelector(".subject");
  assert.match(subject.querySelector(".subject-label").textContent, /If you approve, the agent on db-01 connects to/);
  assert.equal(subject.querySelector(".subject-value").textContent, "192.0.2.40:3000");
  assert.match(subject.textContent, /Clients only name grafana; they never choose the address/);
  assert.match(ui.root.querySelector(".kind-line").textContent, /Waiting for approval/);
  assert.match(ui.root.querySelector(".kind-line").textContent, /New service, revision 1/);
  assert.match(ui.main().textContent, /The name is free/);
  assert.match(ui.main().textContent, /Idle timeout/);
  assert.match(ui.main().textContent, /A connection with no traffic for 1 h is closed/);
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".label-rows input")).map((input) => input.value), ["env", "prod", "team", "lk"]);
  assert.match(ui.main().textContent, /Who will reach it with these labels/);
  assert.match(ui.root.querySelector('table[class*="data"] td[data-label="Role"], table.data th[data-label="Role"]').textContent, /ops-oncall/);
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".actions button")).map((button) => button.textContent), ["Approve grafana", "Reject request…"]);
});

test("editing the labels of a new service asks for the reach again with the edited labels, and Approve sends them", async () => {
  ui = await mount(reviewRoutes("tcp"), "#/resources/service/s-4");
  const before = posts("/access/preview").length;
  const inputs = ui.root.querySelectorAll(".label-rows input");
  type(inputs[1], "staging");
  inputs[1].dispatchEvent(new window.Event("change", { bubbles: true }));
  await settle();
  assert.equal(posts("/access/preview").length, before + 1);
  assert.deepEqual(posts("/access/preview").at(-1).body, { kind: "tcp", name: "grafana", labels: { env: "staging", team: "lk" } });
  click(trigger("Approve grafana"));
  await settle();
  assert.deepEqual(posts("/s-4/approve")[0].body, { labels: { env: "staging", team: "lk" } });
});

test("Approve leaves the labels alone when they were not edited", async () => {
  ui = await mount(reviewRoutes("tcp"), "#/resources/service/s-4");
  click(trigger("Approve grafana"));
  await settle();
  assert.deepEqual(posts("/s-4/approve")[0].body, {});
  assert.match(ui.main().textContent, /grafana is approved/);
});

test("a database and a cluster to approve show their settings first: TLS name and audit mode, API mode and audit mode", async () => {
  ui = await mount(reviewRoutes("postgres", { name: "lk-ru-prod" }), "#/resources/service/s-4");
  assert.match(ui.root.querySelector("h1").textContent, /Approve the database lk-ru-prod\?/);
  assert.equal(ui.root.querySelector(".subject-value").textContent, "192.0.2.15:5432");
  assert.match(ui.root.querySelector(".subject").textContent, /The certificate must name lk-ru-prod-01\. It must chain to \/etc\/jaunt\/pg-ca\.pem/);
  assert.match(ui.root.querySelector(".subject").textContent, /Full text, up to 4096 bytes/);
  ui.stop();
  ui = await mount(reviewRoutes("kubernetes", { name: "prod-eu", address_hint: null }), "#/resources/service/s-4");
  assert.match(ui.root.querySelector("h1").textContent, /Approve the Kubernetes cluster prod-eu\?/);
  assert.equal(ui.root.querySelector(".subject-value").textContent, "API server: In the cluster · Request audit: Changes only");
});

test("Approve is off while the name is taken or the node is not active, with the reason in words", async () => {
  ui = await mount(reviewRoutes("tcp", { conflict: { node_id: "n-web-02", node_name: "web-02" } }), "#/resources/service/s-4");
  assert.equal(trigger("Approve grafana").disabled, true);
  assert.match(ui.main().textContent, /Taken by web-02/);
  assert.equal(byText(ui.root, "a", "web-02").getAttribute("href"), "#/resources/server/n-web-02");
  ui.stop();
  ui = await mount(reviewRoutes("tcp", { node: { id: "n-db-01", name: "db-01", active: false, connected: false } }), "#/resources/service/s-4");
  assert.equal(trigger("Approve grafana").disabled, true);
  assert.match(ui.main().textContent, /grafana cannot be approved: its node db-01 is no longer active/);
});

test("rejecting a new request says that nothing changes for anyone, and goes back to the list", async () => {
  ui = await mount(reviewRoutes("tcp", {}, { "GET /v1/web/resources": json(200, resourcesAnswer([])) }), "#/resources/service/s-4");
  click(trigger("Reject request…"));
  assert.match(dialog().textContent, /No version of grafana was approved before, so nothing changes for anyone/);
  assert.match(dialog().textContent, /remembered for this exact announcement/);
  click(dialogButton("Reject request"));
  await settle();
  assert.equal(posts("/s-4/reject").length, 1);
  assert.equal(window.location.hash, "#/resources");
  assert.match(ui.main().textContent, /grafana was rejected\./);
});

for (const [code, expected] of [
  ["node_not_active", /grafana cannot be approved: its node db-01 is no longer active/],
  ["service_name_taken", /Another node already serves the TCP app grafana/],
  ["invalid_labels", /did not accept these labels/],
]) {
  test(`an approval refused with ${code} says so in words and keeps the page`, async () => {
    const status = code === "invalid_labels" ? 422 : 409;
    ui = await mount(reviewRoutes("tcp", {}, { [`POST /v1/admin/services/${PENDING_ID}/approve`]: json(status, { error: code }) }), "#/resources/service/s-4");
    click(trigger("Approve grafana"));
    await settle();
    assert.match(ui.root.querySelector(".banner-danger").textContent, expected);
    assert.equal(trigger("Approve grafana").disabled, false);
    assert.match(ui.root.querySelector("h1").textContent, /Approve the TCP app grafana\?/);
  });
}

test("an approval that lost to another decision reloads the page and says someone decided first", async () => {
  ui = await mount(reviewRoutes("tcp", {}, { [`POST /v1/admin/services/${PENDING_ID}/approve`]: json(409, { error: "service_approved" }) }), "#/resources/service/s-4");
  click(trigger("Approve grafana"));
  await settle();
  assert.match(ui.main().textContent, /grafana was already decided by someone else/);
  assert.equal(ui.server.count("GET", "/v1/admin/services/s-4"), 2);
});

test("a rate-limited approval names the wait and keeps the button off until it has passed", async () => {
  ui = await mount(reviewRoutes("tcp", {}, { [`POST /v1/admin/services/${PENDING_ID}/approve`]: json(429, { error: "rate_limited", retry_after: 7 }, { "Retry-After": "7" }) }), "#/resources/service/s-4");
  click(trigger("Approve grafana"));
  await settle();
  assert.match(ui.root.querySelector(".banner-danger").textContent, /Too many requests\. Try again in 7 s\./);
  assert.equal(trigger("Approve grafana").disabled, true);
  assert.equal(posts("/s-4/approve").length, 1);
});

test("Remove needs the exact name, says what it does to open sessions from the page's own counts, and deletes the approved revision", async () => {
  ui = await mount(serviceRoutes("postgres", { "DELETE /v1/admin/services/s-1": json(200, { service: serviceDetail("postgres", { state: "removed" }) }), "GET /v1/web/resources": json(200, resourcesAnswer([])) }), "#/resources/service/s-1");
  click(trigger("Remove…"));
  assert.match(dialog().querySelector("h2").textContent, /Remove the database lk-ru-prod\?/);
  const facts = dialog().textContent;
  assert.match(facts, /PostgreSQL/);
  assert.match(facts, /db-01/);
  assert.match(facts, /192\.0\.2\.15:5432/);
  assert.match(dialog().textContent, /2 open sessions are using it now/);
  assert.match(dialog().textContent, /Clients can no longer connect to lk-ru-prod from now on/);
  assert.match(dialog().textContent, /announced again at the next connection or after a reload and waits for approval as a new request/);
  const confirm = dialogButton("Remove lk-ru-prod");
  assert.equal(confirm.disabled, true);
  const input = dialog().querySelector("input");
  type(input, "lk-ru-pro");
  assert.equal(confirm.disabled, true);
  type(input, "lk-ru-prod");
  assert.equal(confirm.disabled, false);
  click(confirm);
  await settle();
  assert.equal(ui.server.calls.filter((call) => call.method === "DELETE").length, 1);
  assert.equal(window.location.hash, "#/resources");
  assert.match(ui.main().textContent, /lk-ru-prod was removed\./);
});

test("Remove with a change waiting says the change stays a request, and a refused removal says why", async () => {
  ui = await mount(changeRoutes({ "DELETE /v1/admin/services/s-1": json(409, { error: "service_removed" }) }), "#/resources/service/s-1");
  click(trigger("Remove…"));
  assert.match(dialog().textContent, /A change that is still waiting stays as a request for approval until you reject it/);
  type(dialog().querySelector("input"), "lk-ru-prod");
  click(dialogButton("Remove lk-ru-prod"));
  await settle();
  assert.match(dialog().textContent, /already removed or was replaced/);
  assert.ok(dialog());
});

test("a page for a pending service has no Remove, a removed service says it was removed", async () => {
  ui = await mount(reviewRoutes("tcp"), "#/resources/service/s-4");
  assert.equal(trigger("Remove…"), undefined);
  ui.stop();
  ui = await mount(serviceRoutes("tcp", { [`GET ${SVC}`]: json(200, serviceDetail("tcp", { state: "removed" })), [`GET ${SVC}/revisions`]: json(200, { service_id: "s-1", revisions: [revision("tcp", { state: "retired" })] }) }), "#/resources/service/s-1");
  assert.match(ui.root.querySelector(".banner").textContent, /grafana was removed\./);
  assert.equal(trigger("Remove…"), undefined);
});

test("the page of an approved service shows the settings, the counts, the revisions of its history and who can reach it with the denies", async () => {
  const denies = [{ role: "contractors", users: [], groups: ["contractors"], db_users: ["postgres"], db_names: ["*"] }];
  ui = await mount(
    serviceRoutes("postgres", {
      [`GET ${SVC}/revisions`]: json(200, { service_id: "s-1", revisions: changeRevisions("postgres").slice(1) }),
      [`GET ${SVC}/access`]: json(200, { service_id: "s-1", kind: "postgres", name: "lk-ru-prod", labels: {}, policy_hash: "a1b2c3d", policy_loaded_at: NOW - 60, allows: [allowFor("postgres", { role: "dba", groups: ["dba-team"], db_users: ["postgres", "app"], db_names: ["*"] })], denies }),
      "GET /v1/admin/sessions": json(200, { sessions: [sessionRow({ id: "d-7f3a9c2e-0000-0000-0000-000000000000", kind: "db", db_user: "readonly", db_name: "lk", user_email: "carol@example.com", node_id: "n-db-01", node_name: "db-01" })], next: null }),
    }),
    "#/resources/service/s-1",
  );
  assert.match(ui.root.querySelector(".kind-line").textContent, /Database/);
  assert.match(ui.root.querySelector(".kind-line").textContent, /PostgreSQL/);
  assert.match(ui.root.querySelector(".kind-line").textContent, /Connected/);
  const facts = ui.root.querySelector(".facts-wide").textContent;
  assert.match(facts, /192\.0\.2\.15:5432/);
  assert.match(facts, /Required\. The certificate must name lk-ru-prod-01/);
  assert.match(facts, /Full text, up to 4096 bytes/);
  assert.match(facts, /Revision 3, .* by alice@example\.com/);
  assert.match(ui.main().textContent, /2 open now · 14 in the last 24 hours/);
  assert.equal(byText(ui.root, "a", "d-7f3a9c").getAttribute("href"), "#/sessions/d-7f3a9c2e-0000-0000-0000-000000000000");
  assert.deepEqual(ui.server.calls.find((call) => call.path === "/v1/admin/sessions").query.get("service_id"), "s-1");
  const history = Array.from(ui.root.querySelectorAll("table.data")).find((table) => table.querySelector("caption").textContent === "Revisions of lk-ru-prod");
  const states = Array.from(history.querySelectorAll("tbody tr")).map((row) => [row.querySelector("th").textContent, row.querySelector("td[data-label='State']").textContent, row.querySelector("td[data-label='What changed']").textContent]);
  assert.deepEqual(states, [["3", "In use", "Labels"], ["2", "Retired", "Labels"], ["1", "Rejected", "First request"]]);
  assert.match(history.textContent, /Approved by alice@example\.com/);
  assert.match(ui.main().textContent, /The last 8 revisions are kept/);
  const access = panelOf("Who can reach").textContent;
  assert.match(access, /Who can reach this database/);
  assert.match(access, /Policy a1b2c3d/);
  assert.match(access, /Denied on this database/);
  assert.match(access, /contractors/);
  assert.match(access, /Database users refused/);
});

test("access tables follow the kind: cluster groups and exec recording, TCP roles only, a server's logins", async () => {
  ui = await mount(serviceRoutes("kubernetes", { [`GET ${SVC}/access`]: json(200, { allows: [allowFor("kubernetes", { role: "platform", kube_groups: ["view", "deploy"] })], denies: [{ role: "block", users: [], groups: ["x"], kube_users: null, kube_groups: ["*"] }], policy_hash: "p", policy_loaded_at: NOW }) }), "#/resources/service/s-1");
  const tables = Array.from(panelOf("Who can reach").querySelectorAll("table.data"));
  assert.deepEqual(Array.from(tables[0].querySelectorAll("th[scope='col']")).map((cell) => cell.textContent), ["Role", "Users", "Groups", "Kubernetes users", "Kubernetes groups", "Exec recorded", "Input recorded"]);
  assert.match(tables[0].textContent, /view, deploy/);
  assert.match(tables[1].textContent, /not named/);
  assert.match(tables[1].textContent, /all/);
  ui.stop();
  ui = await mount(serviceRoutes("tcp"), "#/resources/service/s-1");
  const tcp = panelOf("Who can reach").querySelector("table.data");
  assert.deepEqual(Array.from(tcp.querySelectorAll("th[scope='col']")).map((cell) => cell.textContent), ["Role", "Users", "Groups"]);
});

test("a cluster page shows the API mode and audit mode, and its Connect menu comes from the resource list", async () => {
  ui = await mount(serviceRoutes("kubernetes"), "#/resources/service/s-1");
  const facts = ui.root.querySelector(".facts-wide").textContent;
  assert.match(facts, /API serverIn the cluster/);
  assert.match(facts, /Request auditChanges only/);
  click(trigger("Connect to prod-eu"));
  assert.match(ui.root.querySelector(".menu").textContent, /jaunt kube login prod-eu/);
});

test("a failed section does not break the page: history, sessions and access each say what went wrong", async () => {
  ui = await mount(
    serviceRoutes("postgres", {
      [`GET ${SVC}/revisions`]: json(500, { error: "internal" }),
      [`GET ${SVC}/access`]: json(403, { error: "forbidden" }),
      "GET /v1/admin/sessions": json(500, { error: "internal" }),
      "GET /v1/web/resources": json(500, { error: "internal" }),
    }),
    "#/resources/service/s-1",
  );
  assert.match(ui.root.querySelector("h1").textContent, /lk-ru-prod/);
  assert.match(ui.main().textContent, /The revision history could not be loaded/);
  assert.match(ui.main().textContent, /The sessions could not be loaded/);
  assert.match(ui.main().textContent, /Showing who can reach it needs the sessions\.read permission/);
  assert.equal(trigger("Connect to lk-ru-prod"), undefined);
  assert.ok(trigger("Remove…"));
});

test("without sessions.read the page has no sessions and no access section and does not ask for them", async () => {
  ui = await mount(serviceRoutes("postgres", {}, ["nodes.approve"]), "#/resources/service/s-1");
  assert.doesNotMatch(ui.main().textContent, /Recent sessions|Who can reach this database/);
  assert.equal(ui.server.count("GET", "/v1/admin/sessions"), 0);
  assert.equal(ui.server.count("GET", SVC + "/access"), 0);
  assert.ok(ui.root.querySelector(".facts-wide"));
});

test("without policy.read a waiting change says what it cannot show and still offers the decision", async () => {
  ui = await mount(changeRoutes({}, ALL), "#/resources/service/s-1");
  assert.match(ui.root.querySelector(".panel-accent").textContent, /needs the policy\.read permission/);
  assert.equal(ui.server.calls.filter((call) => call.path === "/v1/admin/access/preview").length, 0);
  assert.ok(trigger("Approve revision 4"));
});

test("a failed preview says so and keeps the decision buttons", async () => {
  ui = await mount(changeRoutes({ "POST /v1/admin/access/preview": json(500, { error: "internal" }) }), "#/resources/service/s-1");
  assert.match(ui.root.querySelector(".panel-accent").textContent, /could not be computed now/);
  assert.ok(trigger("Approve revision 4"));
});

test("a service that does not exist shows the not-found page and one without permission shows not allowed", async () => {
  ui = await mount({ ...signedIn(), "GET /v1/admin/services/gone": json(404, { error: "not_found" }) }, "#/resources/service/gone");
  assert.match(ui.main().textContent, /Not found/);
  ui.stop();
  ui = await mount({ ...signedIn([]), "GET /v1/web/terminal/targets": json(200, []) }, "#/resources/service/s-1");
  assert.match(ui.main().textContent, /Needed permissionnodes\.approve/);
});

const requestsTo = (prefix) => ui.server.calls.filter((call) => call.path.startsWith(prefix));

test("the Remove dialog says that open sessions are not closed when there are some, and has no such line when there are none", async () => {
  ui = await mount(serviceRoutes("postgres"), "#/resources/service/s-1");
  click(trigger("Remove…"));
  assert.match(dialog().textContent, /2 open sessions are using it now/);
  assert.match(dialog().textContent, /Open sessions are not closed by this; they end when the person disconnects/);
  ui.stop();
  ui = await mount(serviceRoutes("postgres", { [`GET ${SVC}`]: json(200, serviceDetail("postgres", { id: "s-1", sessions: { open: 0, last_24h: 3 } })) }), "#/resources/service/s-1");
  click(trigger("Remove…"));
  assert.match(dialog().textContent, /No session is open to it now/);
  assert.doesNotMatch(dialog().textContent, /not closed by this/);
});

const limited = () => json(429, { error: "rate_limited", retry_after: 3 }, { "Retry-After": "3" });

async function holdCheck(confirmLabel, requestCount) {
  const confirm = () => dialogButton(confirmLabel);
  click(confirm());
  await settle();
  assert.equal(confirm().disabled, true);
  assert.match(dialog().textContent, /Too many requests\. Try again in 3 s\./);
  assert.equal(requestCount(), 1);
  click(confirm());
  await settle();
  assert.equal(requestCount(), 1);
  mock.timers.tick(1000);
  await settle();
  assert.match(dialog().textContent, /Try again in 2 s\./);
  assert.equal(confirm().disabled, true);
  mock.timers.tick(2000);
  await settle();
  assert.equal(confirm().disabled, false);
  assert.doesNotMatch(dialog().textContent, /Too many requests/);
  click(confirm());
  await settle();
  assert.equal(requestCount(), 2);
}

test("the Remove dialog of a service keeps its button off for the Retry-After time with a countdown and sends nothing meanwhile", async () => {
  mock.timers.enable({ apis: ["setInterval"] });
  ui = await mount(serviceRoutes("postgres", { "DELETE /v1/admin/services/s-1": [limited(), json(200, { service: serviceDetail("postgres", { state: "removed" }) })], "GET /v1/web/resources": json(200, resourcesAnswer([])) }), "#/resources/service/s-1");
  click(trigger("Remove…"));
  type(dialog().querySelector("input"), "lk-ru-prod");
  await holdCheck("Remove lk-ru-prod", () => ui.server.calls.filter((call) => call.method === "DELETE").length);
});

test("the Reject dialog of a service keeps its button off for the Retry-After time with a countdown and sends nothing meanwhile", async () => {
  mock.timers.enable({ apis: ["setInterval"] });
  ui = await mount(changeRoutes({ [`POST /v1/admin/services/${PENDING_ID}/reject`]: [limited(), json(200, { service: serviceDetail("postgres", { id: PENDING_ID, state: "removed" }) })] }), "#/resources/service/s-1");
  click(trigger("Reject change…"));
  await holdCheck("Reject change", () => posts("/s-4/reject").length);
});

test("an identifier that is not a plain token is refused with the not found page and without any request", async () => {
  for (const hash of ["#/resources/service/a%2Fb", "#/resources/service/..", "#/resources/service/%2e%2e", "#/resources/server/%2e%2e", "#/resources/server/a%2Fb", "#/nodes/a%2Fb", "#/nodes/..", "#/resources/service/" + "a".repeat(65)]) {
    ui = await mount({ ...signedIn(), "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }) }, hash);
    assert.match(ui.main().textContent, /Not found/, hash);
    assert.equal(requestsTo("/v1/admin/services").length + requestsTo("/v1/admin/nodes").length + requestsTo("/v1/admin/").filter((call) => call.path !== "/v1/admin/pending").length, 0, hash);
    ui.stop();
  }
  ui = await mount(serviceRoutes("tcp", { "GET /v1/admin/services/0b0e5c1e-7c1d-4f43-9a3a-3f3f3f3f3f3f": json(200, serviceDetail("tcp", { id: "0b0e5c1e-7c1d-4f43-9a3a-3f3f3f3f3f3f" })) }), "#/resources/service/0b0e5c1e-7c1d-4f43-9a3a-3f3f3f3f3f3f");
  assert.ok(ui.root.querySelector(".facts-wide"));
});

function windowRoutes({ approvedListed }) {
  const revs = [revision("postgres", { id: "s-9", revision: 9, state: "pending", labels: { env: "prod", team: "platform" }, decided_by: null, decided_at: null, created_at: NOW - 600 })];
  for (let number = 8; number >= 2; number -= 1) {
    revs.push(revision("postgres", { id: "s-r" + number, revision: number, state: "rejected", labels: { env: "prod" }, decided_by: null, decided_at: null }));
  }
  const approved = serviceDetail("postgres", { id: "s-1", revision: 1 });
  return serviceRoutes("postgres", {
    "GET /v1/admin/services/s-9": json(200, serviceDetail("postgres", { id: "s-9", state: "pending", revision: 9, labels: { env: "prod", team: "platform" }, approved_by: null, approved_at: null })),
    "GET /v1/admin/services/s-9/revisions": json(200, { service_id: "s-9", revisions: revs }),
    "GET /v1/admin/services/s-9/access": json(403, { error: "forbidden" }),
    "GET /v1/admin/services": json(200, { services: approvedListed ? [{ ...approved, sessions: undefined }] : [], next: null }),
    "GET /v1/admin/services/s-1": json(200, { ...approved, sessions: { open: 5, last_24h: 9 } }),
    "GET /v1/web/resources": json(200, resourcesAnswer([serviceRow("postgres", { id: "s-1", name: approved.name })])),
    "POST /v1/admin/access/preview": previewByLabels,
    "DELETE /v1/admin/services/s-1": json(200, { service: approved }),
  });
}

test("a waiting revision opened by its own address finds the approved one outside the last eight, shows the change and keeps Remove and Connect on the approved revision", async () => {
  ui = await mount(windowRoutes({ approvedListed: true }), "#/resources/service/s-9");
  assert.ok(ui.root.querySelector(".panel-accent"));
  assert.doesNotMatch(ui.main().textContent, /New service/);
  assert.equal(ui.server.calls.find((call) => call.path === "/v1/admin/services").query.get("state"), "approved");
  assert.ok(ui.root.querySelector(".page-head .btn-connect"));
  click(trigger("Remove…"));
  assert.match(dialog().textContent, /5 open sessions are using it now/);
  type(dialog().querySelector("input"), "lk-ru-prod");
  click(dialogButton("Remove lk-ru-prod"));
  await settle();
  assert.equal(ui.server.calls.filter((call) => call.method === "DELETE").map((call) => call.path).join(), "/v1/admin/services/s-1");
});

test("a waiting revision with no approved one anywhere is not called new: neutral words in the line and in the Reject dialog", async () => {
  ui = await mount(windowRoutes({ approvedListed: false }), "#/resources/service/s-9");
  assert.equal(ui.root.querySelector(".panel-accent"), null);
  assert.doesNotMatch(ui.root.querySelector(".kind-line").textContent, /New service/);
  assert.match(ui.root.querySelector(".kind-line").textContent, /Revision 9/);
  click(trigger("Reject request…"));
  assert.doesNotMatch(dialog().textContent, /was approved before/);
  assert.match(dialog().textContent, /No approved version of lk-ru-prod is in use now/);
  assert.equal(trigger("Remove…"), undefined);
});

test("a change opened by the waiting revision has the page head of the approved one: Connect and Remove", async () => {
  ui = await mount(changeRoutes({ "GET /v1/admin/services/s-4": json(200, serviceDetail("postgres", { id: PENDING_ID, state: "pending", revision: 4 })), "GET /v1/admin/services/s-4/revisions": json(200, { service_id: "s-4", revisions: changeRevisions("postgres") }), "GET /v1/admin/services/s-4/access": json(403, { error: "forbidden" }) }), "#/resources/service/s-4");
  assert.ok(ui.root.querySelector(".panel-accent"));
  assert.ok(trigger("Remove…"));
  assert.ok(ui.root.querySelector(".page-head .btn-connect"));
});

test("who will reach a new database or cluster is listed with what the approver decides on: database users and databases, Kubernetes groups", async () => {
  const database = allowFor("postgres", { role: "dba", db_users: ["app", "readonly"], db_names: ["lk"] });
  ui = await mount(reviewRoutes("postgres", {}, { "POST /v1/admin/access/preview": json(200, reachAnswer("postgres", [database])) }), "#/resources/service/s-4");
  const table = panelOf("Who will reach it").querySelector("table.data");
  assert.deepEqual(Array.from(table.querySelectorAll("th[scope='col']")).map((cell) => cell.textContent), ["Role", "Users", "Groups", "Database users", "Databases"]);
  assert.match(table.textContent, /app, readonly/);
  assert.match(table.textContent, /lk/);
  ui.stop();
  const cluster = allowFor("kubernetes", { role: "sre", kube_groups: ["view", "deploy"] });
  ui = await mount(reviewRoutes("kubernetes", {}, { "POST /v1/admin/access/preview": json(200, reachAnswer("kubernetes", [cluster])) }), "#/resources/service/s-4");
  const kube = panelOf("Who will reach it").querySelector("table.data");
  assert.ok(Array.from(kube.querySelectorAll("th[scope='col']")).some((cell) => cell.textContent === "Kubernetes groups"));
  assert.match(kube.textContent, /view, deploy/);
  ui.stop();
  ui = await mount(reviewRoutes("tcp"), "#/resources/service/s-4");
  assert.deepEqual(Array.from(panelOf("Who will reach it").querySelectorAll("th[scope='col']")).map((cell) => cell.textContent), ["Role", "Users", "Groups"]);
});

test("editing the labels of a waiting change recomputes who gains and loses access, and keeping them as announced goes back", async () => {
  ui = await mount(changeRoutes(), "#/resources/service/s-1");
  const gains = () => ui.root.querySelectorAll(".impact > div")[0].textContent;
  assert.match(gains(), /platform-dba/);
  const before = posts("/access/preview").length;
  click(trigger("Edit labels, then approve"));
  const inputs = ui.root.querySelectorAll(".panel-accent .label-rows input");
  type(inputs[3], "lk");
  inputs[3].dispatchEvent(new window.Event("change", { bubbles: true }));
  await settle();
  assert.equal(posts("/access/preview").length, before + 1);
  assert.deepEqual(posts("/access/preview").at(-1).body.labels, { env: "prod", team: "lk", region: "ru" });
  assert.match(gains(), /No role gains access/);
  click(trigger("Keep the labels as announced"));
  await settle();
  assert.deepEqual(posts("/access/preview").at(-1).body.labels, { env: "prod", team: "platform", region: "ru" });
  assert.match(gains(), /platform-dba/);
});
