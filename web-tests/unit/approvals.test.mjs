import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { HOSTILE, NOW, serviceDetail } from "../fixtures.mjs";
import { byText, click, json, mount, settle, signedIn } from "./support.mjs";

let ui = null;
afterEach(() => {
  mock.timers.reset();
  if (ui) {
    ui.stop();
    ui = null;
  }
});

const LIST = "GET /v1/admin/services";
const edge = { id: "n-1", name: "edge-01", active: true, connected: true };

function pending(kind, overrides) {
  return serviceDetail(kind, { state: "pending", revision: 1, approved_by: null, approved_at: null, replaces: null, conflict: null, node: edge, ...overrides });
}

const GRAFANA = pending("tcp", { id: "s-grafana", name: "grafana", address_hint: "192.0.2.40:3000", labels: { team: "ops" }, created_at: NOW - 240 });
const BILLING = pending("postgres", { id: "s-billing", name: "billing-pg", address_hint: "192.0.2.16:5432", labels: { env: "prod", team: "billing" }, node: { id: "n-2", name: "db-02", active: true, connected: true }, settings: { tls: { ca_file: "/ca.pem", server_name: "billing-01" }, audit: { queries: "text", max_query_bytes: 4096 } }, created_at: NOW - 720 });
const CHANGE = pending("postgres", { id: "s-lk-4", name: "lk-ru-prod", revision: 4, address_hint: "192.0.2.15:5432", labels: { env: "prod", team: "platform", region: "ru" }, replaces: { id: "s-lk-3", revision: 3, labels: { env: "prod", team: "lk" } }, node: { id: "n-3", name: "db-01", active: true, connected: false }, created_at: NOW - 600 });
const TAKEN = pending("tcp", { id: "s-metabase", name: "metabase", address_hint: "192.0.2.42:3000", labels: { team: "data" }, conflict: { node_id: "n-9", node_name: "web-02" }, created_at: NOW - 3600 });
const CLUSTER = pending("kubernetes", { id: "s-prod-eu", name: "prod-eu", address_hint: null, labels: { env: "prod" }, settings: { api: "in-cluster", audit: "mutating" } });

function routes(services = [GRAFANA, BILLING, CHANGE, TAKEN], extra = {}) {
  return { ...signedIn(), "GET /v1/admin/pending": json(200, { enrolments: 2, services: services.length }), [LIST]: json(200, { services, next: null }), ...extra };
}

const rowOf = (name) => Array.from(ui.root.querySelectorAll("table.data tbody tr")).find((row) => row.querySelector("th a").textContent === name);
const box = (name) => rowOf(name).querySelector("input[type=checkbox]");
const dialog = () => document.querySelector("[role=dialog]");
const rejects = () => ui.server.calls.filter((call) => call.method === "POST" && call.path.endsWith("/reject"));

function tick(input) {
  input.checked = !input.checked;
  input.dispatchEvent(new window.Event("change", { bubbles: true }));
}

test("servers are a count and a code entry, never a list, and the services show what is being approved", async () => {
  ui = await mount(routes(), "#/approvals");
  assert.equal(document.title, "Pending approvals · Jaunt");
  assert.equal(ui.root.querySelector(".subnav [aria-current]").textContent.replace(/\d+$/, ""), "Pending approvals");
  const servers = ui.root.querySelector("section.panel");
  assert.match(servers.textContent, /Servers that asked to join with a code/);
  assert.match(servers.textContent, /2 servers ran jaunt-agent enroll without a join token and are waiting/);
  assert.equal(byText(servers, "a", "Enter a code").getAttribute("href"), "#/approve");
  assert.match(servers.textContent, /They are not listed here on purpose/);
  assert.equal(ui.server.calls.filter((call) => call.path === "/v1/admin/nodes").length, 0);
  const asked = ui.server.calls.find((call) => call.path === "/v1/admin/services");
  assert.equal(asked.query.get("state"), "pending");
  assert.match(ui.root.querySelector(".page-head").textContent, /6 waiting/);
  const grafana = rowOf("grafana");
  assert.equal(grafana.querySelector("th a").getAttribute("href"), "#/resources/service/s-grafana");
  assert.match(grafana.querySelector(".approve-what").textContent, /^192\.0\.2\.40:3000$/);
  assert.match(grafana.textContent, /team: ops/);
  assert.match(grafana.querySelector("td[data-label='Request']").textContent, /^New$/);
  assert.match(grafana.querySelector("td[data-label='Node']").textContent, /edge-01 Connected/);
  assert.equal(grafana.querySelector("td[data-label='Node'] a").getAttribute("href"), "#/resources/server/n-1");
  assert.match(grafana.querySelector("td[data-label='Requested']").textContent, /4 min ago/);
  assert.equal(byText(grafana, "a", "Review").getAttribute("href"), "#/resources/service/s-grafana");
  const billing = rowOf("billing-pg");
  assert.match(billing.querySelector("td[data-label='What you approve']").textContent, /192\.0\.2\.16:5432TLS name billing-01 · query audit: full text/);
  assert.match(billing.querySelector("th").textContent, /PostgreSQL/);
});

test("a change shows the label difference and that the approved revision keeps working, a taken name shows a warning", async () => {
  ui = await mount(routes(), "#/approvals");
  const change = rowOf("lk-ru-prod");
  assert.match(change.querySelector("td[data-label='Request']").textContent, /Change, revision 4/);
  assert.equal(change.querySelectorAll("del.chg").length, 1);
  assert.equal(change.querySelectorAll("ins.chg").length, 2);
  assert.match(change.querySelector("del.chg").textContent, /removed − team: lk/);
  assert.match(change.textContent, /Revision 3 keeps working until you decide/);
  assert.match(change.querySelector("td[data-label='Node']").textContent, /db-01 Offline/);
  assert.ok(byText(change, "a", "Review change"));
  assert.equal(byText(change, "a", "Review change").getAttribute("aria-label"), "Review the change of lk-ru-prod");
  assert.match(rowOf("metabase").querySelector("td[data-label='Request']").textContent, /New\s*Name taken by web-02/);
});

test("there is no approve action anywhere in the queue: approving is one service at a time on the review page", async () => {
  ui = await mount(routes([GRAFANA, CLUSTER]), "#/approvals");
  assert.equal(byText(ui.root, "button", "Approve selected…"), undefined);
  assert.ok(!/approve (all|selected)/i.test(ui.main().textContent));
  assert.deepEqual(Array.from(ui.root.querySelectorAll("main button")).map((button) => button.textContent).filter((text) => /^approve/i.test(text)), []);
  assert.match(rowOf("prod-eu").querySelector(".approve-what").textContent, /In the cluster/);
  assert.match(rowOf("prod-eu").textContent, /audits changes only/);
  assert.match(ui.main().textContent, /Approving happens on the review page, one service at a time/);
});

test("Reject selected needs a selection, counts it in a live region and names every request in the confirmation", async () => {
  ui = await mount(routes(), "#/approvals");
  const reject = byText(ui.root, "button", "Reject selected…");
  assert.equal(reject.disabled, true);
  tick(box("grafana"));
  tick(box("billing-pg"));
  assert.equal(reject.disabled, false);
  assert.equal(ui.root.querySelector(".queue-head [role=status]").textContent, "2 selected");
  tick(box("billing-pg"));
  assert.equal(ui.root.querySelector(".queue-head [role=status]").textContent, "1 selected");
  tick(box("billing-pg"));
  click(reject);
  assert.match(dialog().querySelector("h2").textContent, /Reject 2 service requests\?/);
  assert.match(dialog().textContent, /grafana \(TCP app\) on edge-01/);
  assert.match(dialog().textContent, /billing-pg \(database\) on db-02/);
  assert.match(dialog().textContent, /Where an approved revision exists, it keeps working as approved/);
  assert.match(dialog().textContent, /remembered for its exact announcement/);
  assert.match(dialog().textContent, /under Rejected requests/);
  assert.ok(byText(dialog(), "button", "Reject 2 requests"));
  assert.equal(rejects().length, 0);
  click(byText(dialog(), "button", "Keep them"));
  assert.equal(dialog(), null);
  assert.equal(rejects().length, 0);
});

test("confirming rejects each selected request once, refreshes the queue and lowers the counts", async () => {
  let services = [GRAFANA, BILLING, CHANGE, TAKEN];
  ui = await mount(
    routes(undefined, {
      [LIST]: () => json(200, { services, next: null }),
      "GET /v1/admin/pending": () => json(200, { enrolments: 2, services: services.length }),
      "POST /v1/admin/services/s-grafana/reject": () => {
        services = services.filter((entry) => entry.id !== "s-grafana");
        return json(200, { service: GRAFANA });
      },
      "POST /v1/admin/services/s-metabase/reject": () => {
        services = services.filter((entry) => entry.id !== "s-metabase");
        return json(200, { service: TAKEN });
      },
    }),
    "#/approvals",
  );
  assert.equal(ui.root.querySelector(".nav-count").textContent, "6");
  tick(box("grafana"));
  tick(box("metabase"));
  click(byText(ui.root, "button", "Reject selected…"));
  click(byText(dialog(), "button", "Reject 2 requests"));
  await settle();
  assert.deepEqual(rejects().map((call) => call.path).sort(), ["/v1/admin/services/s-grafana/reject", "/v1/admin/services/s-metabase/reject"]);
  assert.equal(rejects()[0].headers["x-jaunt-csrf"], "csrf-token-one");
  assert.equal(dialog(), null);
  assert.match(ui.main().textContent, /2 requests were rejected\.(?! 1)/);
  assert.equal(rowOf("grafana"), undefined);
  assert.ok(rowOf("billing-pg"));
  assert.equal(ui.root.querySelector(".subnav-list .nav-count").textContent, "4");
  assert.equal(ui.root.querySelector(".queue-head .nav-count").textContent, "2");
  assert.equal(byText(ui.root, "button", "Reject selected…").disabled, true);
});

test("a request that someone else already decided counts as done, a failure leaves the dialog open and a retry sends only the rest", async () => {
  let failing = true;
  ui = await mount(
    routes([GRAFANA, BILLING, TAKEN], {
      "POST /v1/admin/services/s-grafana/reject": json(409, { error: "service_removed" }),
      "POST /v1/admin/services/s-billing/reject": () => (failing ? json(500, { error: "internal" }) : json(200, { service: BILLING })),
      "POST /v1/admin/services/s-metabase/reject": json(200, { service: TAKEN }),
    }),
    "#/approvals",
  );
  for (const name of ["grafana", "billing-pg", "metabase"]) tick(box(name));
  click(byText(ui.root, "button", "Reject selected…"));
  click(byText(dialog(), "button", "Reject 3 requests"));
  await settle();
  assert.ok(dialog());
  assert.match(dialog().textContent, /1 of 3 could not be rejected: billing-pg\. The others were rejected\. Try again for the rest\./);
  failing = false;
  const before = rejects().length;
  click(byText(dialog(), "button", "Reject 3 requests"));
  await settle();
  const retried = rejects().slice(before).map((call) => call.path);
  assert.deepEqual(retried, ["/v1/admin/services/s-billing/reject"]);
  assert.equal(dialog(), null);
});

test("a rate limit holds the confirm button for the time the server names", async () => {
  mock.timers.enable({ apis: ["setInterval"] });
  ui = await mount(routes([GRAFANA], { "POST /v1/admin/services/s-grafana/reject": json(429, { error: "too_many_requests", retry_after: 4 }, { "Retry-After": "4" }) }), "#/approvals");
  tick(box("grafana"));
  click(byText(ui.root, "button", "Reject selected…"));
  const confirm = byText(dialog(), "button", "Reject 1 request");
  click(confirm);
  await settle();
  assert.equal(confirm.disabled, true);
  assert.match(dialog().textContent, /Too many requests\. Try again in 4 s/);
  mock.timers.tick(4000);
  assert.equal(confirm.disabled, false);
});

test("an empty queue says so, and a failed load offers to try again without hiding the server count", async () => {
  ui = await mount(routes([]), "#/approvals");
  assert.match(ui.main().textContent, /No service is waiting for approval/);
  assert.equal(ui.root.querySelector("table.data"), null);
  assert.match(ui.main().textContent, /2 servers/);
  ui.stop();
  ui = await mount(routes([], { [LIST]: json(500, { error: "internal" }) }), "#/approvals");
  assert.match(ui.main().textContent, /The waiting services could not be loaded/);
  assert.ok(byText(ui.root, "button", "Try again"));
  assert.match(ui.main().textContent, /2 servers/);
});

test("text from the server stays text, links stay inside the console and a malformed entry is counted, not hidden", async () => {
  const hostile = pending("tcp", { id: "s-evil", name: HOSTILE.tag, address_hint: HOSTILE.rtl, labels: { [HOSTILE.quote]: HOSTILE.control }, node: { id: "../x", name: HOSTILE.link, active: true, connected: true } });
  ui = await mount(routes([hostile, { kind: "tcp", name: 5 }, GRAFANA]), "#/approvals");
  assert.equal(window.__pwned, undefined);
  assert.equal(ui.root.querySelector("table img"), null);
  assert.equal(ui.root.querySelector("table script"), null);
  const row = ui.root.querySelector("table.data tbody tr");
  assert.ok(row.textContent.includes("<img src=x"));
  assert.equal(row.querySelector("td[data-label='Node'] a"), null);
  assert.ok(!/[‮\u0007\u001b]/.test(ui.root.textContent));
  for (const link of ui.root.querySelectorAll("main a[href]")) assert.match(link.getAttribute("href"), /^#\//);
  assert.match(ui.main().textContent, /1 entry could not be shown/);
  assert.ok(rowOf("grafana"));
});

test("a request someone else decided is counted apart, and a retry lowers the bell only by the new ones", async () => {
  const many = Array.from({ length: 10 }, (_, index) => pending("tcp", { id: "s-" + index, name: "app-" + index, address_hint: "192.0.2." + index + ":80", labels: {} }));
  let failing = true;
  const reject = {};
  for (const [index, service] of many.entries()) {
    reject["POST /v1/admin/services/" + service.id + "/reject"] = () => {
      if (index < 2) return json(200, { service });
      if (index === 2) return json(409, { error: "service_removed" });
      return failing ? json(500, { error: "internal" }) : json(200, { service });
    };
  }
  ui = await mount(routes(many, { ...reject, "GET /v1/admin/pending": json(200, { enrolments: 0, services: 10 }) }), "#/approvals");
  assert.equal(ui.root.querySelector(".subnav-list .nav-count").textContent, "10");
  for (const index of [0, 1, 2, 3, 4, 5]) tick(box("app-" + index));
  click(byText(ui.root, "button", "Reject selected…"));
  click(byText(dialog(), "button", "Reject 6 requests"));
  await settle();
  assert.match(dialog().textContent, /3 of 6 could not be rejected/);
  assert.equal(ui.root.querySelector(".subnav-list .nav-count").textContent, "7");
  assert.match(ui.main().textContent, /2 requests were rejected\. 1 request was already decided by someone else\./);
  failing = false;
  click(byText(dialog(), "button", "Reject 6 requests"));
  await settle();
  assert.equal(dialog(), null);
  assert.equal(ui.root.querySelector(".subnav-list .nav-count").textContent, "4");
  assert.match(ui.main().textContent, /5 requests were rejected\. 1 request was already decided by someone else\./);
});
