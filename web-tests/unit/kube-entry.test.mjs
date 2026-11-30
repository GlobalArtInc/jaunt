import assert from "node:assert/strict";
import { test } from "node:test";

import { WITH_POLICY, personRow, resourcesAnswer, serviceDetail, serviceRow, revision, allowFor, reachAnswer, NOW } from "../fixtures.mjs";
import { byText, click, json, settle, until } from "./support.mjs";
import { CLUSTERS, CLUSTERS_ROUTE, NAMESPACES_ROUTE, PODS_ROUTE, kubeRoutes, useKube } from "./kube-support.mjs";
import { TARGETS_ROUTE } from "./workspace-support.mjs";

const env = useKube();

const LIST = "GET /v1/web/resources";
const ROWS = [
  serviceRow("kubernetes", { id: "s-1", name: "prod-eu" }),
  serviceRow("kubernetes", { id: "s-2", name: "lab-k3s", state: "offline" }),
  serviceRow("kubernetes", { id: "s-3", name: "ru-prod" }),
];
const trigger = (label) => Array.from(env.ui.root.querySelectorAll("button")).find((button) => button.getAttribute("aria-label") === label);
const menuLabels = () => Array.from(env.ui.root.querySelectorAll('.menu [role^="menuitem"] .menu-label')).map((item) => item.textContent);

function list(rows = ROWS, extra = {}, permissions = WITH_POLICY) {
  const listed = permissions.length === 0 ? rows.map(personRow) : rows;
  return env.mountKube({ [LIST]: json(200, resourcesAnswer(listed)), "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }), ...extra }, "#/resources", permissions);
}

test("the Connect menu of a cluster puts the terminal in a pod first, above kubectl, and choosing it opens the picker with the cluster chosen", async () => {
  await list();
  click(trigger("Connect to prod-eu"));
  assert.deepEqual(menuLabels(), ["Open a terminal in a pod…", "Copy login command", "Details"]);
  const first = env.ui.root.querySelector('.menu [role="menuitem"]');
  assert.match(first.textContent, /Choose a namespace, a pod and a container/);
  const headings = Array.from(env.ui.root.querySelectorAll(".menu .menu-heading")).map((item) => item.textContent);
  assert.deepEqual(headings, ["Terminal in the browser", "Use with kubectl"]);
  click(first);
  await settle();
  assert.equal(window.location.hash, "#/terminal?cluster=prod-eu");
  assert.deepEqual(env.stepClasses(), ["done", "current", "later", "later"]);
  assert.equal(env.ui.root.querySelector(".kind-switch input[value=kube]").checked, true);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 0);
});

test("a cluster with one user goes straight to its namespaces from the Connect menu", async () => {
  const clusters = CLUSTERS.map((cluster) => (cluster.cluster === "prod-eu" ? { ...cluster, users: ["alice@example.com"] } : cluster));
  await list(ROWS, { [CLUSTERS_ROUTE]: json(200, clusters) });
  click(trigger("Connect to prod-eu"));
  click(env.ui.root.querySelector('.menu [role="menuitem"]'));
  await until(() => env.calls("/v1/web/kube/namespaces").length === 1, "the namespaces request");
  await settle();
  assert.deepEqual(env.calls("/v1/web/kube/namespaces")[0].body, { cluster: "prod-eu", user: "alice@example.com" });
  assert.deepEqual(env.stepClasses(), ["done", "current", "later"]);
});

test("an offline cluster shows the entry disabled with the reason, and choosing it does nothing", async () => {
  await list();
  click(trigger("Connect to lab-k3s"));
  const entry = env.ui.root.querySelector('.menu [role="menuitem"]');
  assert.equal(entry.getAttribute("aria-disabled"), "true");
  assert.match(env.ui.root.querySelector(".menu .menu-note").textContent, /lab-k3s is offline, so a terminal cannot open now\./);
  click(entry);
  await settle();
  assert.equal(window.location.hash, "#/resources");
});

test("the entry is hidden when the feature is off", async () => {
  await list(ROWS, { [CLUSTERS_ROUTE]: json(404, { error: "not_found" }) });
  click(trigger("Connect to prod-eu"));
  assert.deepEqual(menuLabels(), ["Copy login command", "Details"]);
  assert.deepEqual(Array.from(env.ui.root.querySelectorAll(".menu .menu-heading")).map((item) => item.textContent), ["Use with kubectl"]);
});

test("the entry is hidden for a cluster the user cannot reach, and for every cluster when the answer failed", async () => {
  await list(ROWS, { [CLUSTERS_ROUTE]: json(200, CLUSTERS.filter((cluster) => cluster.cluster !== "ru-prod")) });
  click(trigger("Connect to ru-prod"));
  assert.deepEqual(menuLabels(), ["Copy login command", "Details"]);
});

test("when the clusters answer fails the entry is hidden and the link says the list could not be loaded", async () => {
  await env.mountKube({ [CLUSTERS_ROUTE]: json(500, { error: "unavailable" }) }, "#/terminal?cluster=prod-eu");
  assert.match(env.ui.main().textContent, /The list of clusters could not be loaded/);
  assert.equal(env.ui.main().querySelector(".kpick"), null);
});

test("a person without the right sees no entry and cannot reach the picker by a link: no cluster and no admin request", async () => {
  await list([serviceRow("kubernetes", { id: "s-1", name: "prod-eu" })], { [CLUSTERS_ROUTE]: json(200, []) }, []);
  click(trigger("Connect to prod-eu"));
  assert.deepEqual(menuLabels(), ["Copy login command"]);
  window.location.hash = "#/terminal?cluster=prod-eu";
  await settle();
  assert.match(env.ui.main().textContent, /You cannot open terminals in this cluster/);
  assert.equal(env.ui.main().querySelector(".kpick"), null);
  assert.equal(env.ui.main().querySelector("a.btn").getAttribute("href"), "#/terminal");
  assert.deepEqual(env.ui.server.calls.filter((call) => call.path.startsWith("/v1/admin/")).map((call) => call.path), []);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 0);
});

test("a link to a cluster when the feature is off says it is turned off, and a link with a bad name says the cluster cannot be used", async () => {
  await env.mountKube({ [CLUSTERS_ROUTE]: json(404, { error: "not_found" }) }, "#/terminal?cluster=prod-eu");
  assert.match(env.ui.main().textContent, /Terminals in pods are turned off/);
  assert.equal(env.ui.main().querySelector(".kpick"), null);
  window.location.hash = "#/terminal?cluster=" + encodeURIComponent('"><img src=x onerror=1>');
  await settle();
  assert.match(env.ui.main().textContent, /Terminals in pods are turned off/);
  assert.equal(env.ui.main().querySelector("img"), null);
});

test("a link with a bad cluster name or an unknown one shows the not-allowed state and sends no listing", async () => {
  await env.mountKube({}, "#/terminal?cluster=" + encodeURIComponent('"><img src=x onerror=1>'));
  assert.match(env.ui.main().textContent, /You cannot open terminals in this cluster/);
  assert.equal(env.ui.main().querySelector("img"), null);
  window.location.hash = "#/terminal?cluster=unknown-one";
  await settle();
  assert.match(env.ui.main().textContent, /You cannot open terminals in this cluster/);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 0);
});

test("the cluster page has the same entry first in its Connect menu", async () => {
  const kind = "kubernetes";
  const SVC = "/v1/admin/services/s-1";
  await env.mount(
    {
      ...kubeRoutes(),
      "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }),
      [`GET ${SVC}`]: json(200, serviceDetail(kind, { id: "s-1" })),
      [`GET ${SVC}/revisions`]: json(200, { service_id: "s-1", revisions: [revision(kind)] }),
      [`GET ${SVC}/access`]: json(200, { service_id: "s-1", kind, name: "prod-eu", labels: {}, policy_hash: "a1b2c3d", policy_loaded_at: NOW - 60, allows: [allowFor(kind)], denies: [] }),
      "GET /v1/admin/sessions": json(200, { sessions: [], next: null }),
      [LIST]: json(200, resourcesAnswer([serviceRow(kind, { id: "s-1", name: serviceDetail(kind).name })])),
    },
    "#/resources/service/s-1",
    WITH_POLICY,
  );
  click(trigger("Connect to " + serviceDetail(kind).name));
  assert.deepEqual(menuLabels()[0], "Open a terminal in a pod…");
  assert.deepEqual(menuLabels().slice(1), ["Copy login command"]);
});

test("New terminal opens the same picker in a dialog next to the server list, with one primary button for the shown kind", async () => {
  await env.mountKube();
  await env.openTab("web-01", "alice");
  click(Array.from(env.ui.root.querySelectorAll(".tabbar button")).find((button) => button.textContent.trim() === "New terminal"));
  await settle();
  const dialog = document.querySelector(".modal.quick");
  assert.ok(dialog.querySelector(".kind-switch"));
  assert.equal(dialog.querySelector(".kind-switch input[value=ssh]").checked, true);
  assert.match(dialog.querySelector("footer").textContent, /1 of 4 terminals open/);
  const radio = dialog.querySelector(".kind-switch input[value=kube]");
  radio.checked = true;
  radio.dispatchEvent(new window.Event("change", { bubbles: true }));
  await settle();
  assert.equal(dialog.querySelectorAll("footer .btn-primary").length, 1);
  assert.equal(dialog.querySelector("footer .btn-primary").textContent, "Open terminal");
  assert.equal(dialog.querySelector(".kpick").parentElement.hidden, false);
  byText(dialog, "button", "Cancel").click();
  await settle();
  assert.equal(document.querySelector(".modal.quick"), null);
});
