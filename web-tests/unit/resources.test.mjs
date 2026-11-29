import assert from "node:assert/strict";
import { afterEach, test } from "node:test";

import { NOW, personRow, resourceRow, resourcesAnswer, serviceRow } from "../fixtures.mjs";
import { byText, click, json, mount, press, settle, signedIn, submit, type } from "./support.mjs";

let ui = null;
afterEach(() => {
  if (ui) {
    ui.stop();
    ui = null;
  }
  delete globalThis.navigator;
});

const LIST = "GET /v1/web/resources";
const config = { "GET /v1/client-config": json(200, { ssh_suffix: "jaunt.example.com", gate: { host: "g", port: 22 }, host_ca_keys: [] }) };
const pending = { "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }) };
const trigger = (text) => Array.from(ui.root.querySelectorAll("button")).find((button) => button.getAttribute("aria-label") === text || button.textContent.trim() === text);
const menuLabels = () => Array.from(ui.root.querySelectorAll('.menu [role^="menuitem"] .menu-label')).map((item) => item.textContent);
const menuText = () => ui.root.querySelector(".menu").textContent;
const rowFor = (name) => Array.from(ui.root.querySelectorAll("table.data tbody tr")).find((row) => row.querySelector(".name").textContent === name);
const calls = () => ui.server.calls.filter((call) => call.method === "GET" && call.path === "/v1/web/resources");

const FLEET = [
  resourceRow({ id: "n-build", name: "build-01", hostname: "build-01.internal", labels: { env: "ci" } }),
  resourceRow({ id: "n-edge", name: "edge-01", hostname: "edge-01.internal", state: "offline", last_seen_at: NOW - 3 * 3600, connect: { logins: ["ops"] } }),
  serviceRow("postgres", { id: "s-pg", name: "analytics" }),
  serviceRow("tcp", { id: "s-tcp", name: "internal-wiki", host: { id: "n-web", name: "web-02" } }),
  serviceRow("kubernetes", { id: "s-kube", name: "prod-eu", host: { id: "n-kube", name: "kube-prod-eu" } }),
];

test("an administrator sees one table for every kind: kind as icon and word, address under the name, the node a service lives on and the last seen time", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources");
  assert.equal(document.title, "Resources · Jaunt");
  const headers = Array.from(ui.root.querySelectorAll("table.data thead th")).map((cell) => cell.textContent);
  assert.deepEqual(headers, ["Name", "Kind", "Labels", "State", "Lives on", "Last seen", "Actions"]);
  assert.deepEqual(Array.from(ui.root.querySelectorAll("table.data tbody th .name")).map((name) => name.textContent), ["analytics", "build-01", "edge-01", "internal-wiki", "prod-eu"]);
  const database = rowFor("analytics");
  assert.match(database.querySelector(".kind").textContent, /Database/);
  assert.ok(database.querySelector(".kind svg"));
  assert.equal(database.querySelector("td[data-label='Kind'] .sub-line").textContent, "PostgreSQL");
  assert.equal(database.querySelector("th .sub-line").textContent, "192.0.2.15:5432");
  assert.equal(database.querySelector("td[data-label='Lives on'] a").getAttribute("href"), "#/resources/server/n-db-01");
  assert.equal(database.querySelector("th a.name").getAttribute("href"), "#/resources/service/s-pg");
  assert.equal(rowFor("build-01").querySelector("th .sub-line").textContent, "build-01.internal");
  assert.equal(rowFor("build-01").querySelector("th a.name").getAttribute("href"), "#/resources/server/n-build");
  assert.equal(rowFor("build-01").querySelector("td[data-label='Lives on']").textContent, "—");
  assert.match(rowFor("prod-eu").querySelector(".kind").textContent, /Kubernetes/);
  assert.match(rowFor("internal-wiki").querySelector(".kind").textContent, /TCP app/);
  assert.equal(rowFor("build-01").querySelector("td[data-label='Last seen']").textContent, "now");
  assert.equal(rowFor("edge-01").querySelector("td[data-label='Last seen']").textContent, "3 h ago");
  assert.equal(ui.root.querySelector(".page-head .sub").textContent, "5 shown");
  assert.equal(byText(ui.root, "a.btn", "Add new").getAttribute("href"), "#/add");
});

test("the list has no destructive action: no Remove, Revoke or Reject button on any row", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources");
  for (const row of ui.root.querySelectorAll("table.data tbody tr")) {
    assert.doesNotMatch(row.textContent, /Remove|Revoke|Reject/);
  }
  click(trigger("Connect to analytics"));
  assert.doesNotMatch(menuText(), /Remove|Revoke|Reject/);
});

test("every state has its own word and the flags add marks: change waiting, name taken, no SSH, revoked, not announced and creates accounts", async () => {
  const rows = [
    resourceRow({ id: "a", name: "a-connected" }),
    resourceRow({ id: "b", name: "b-offline", state: "offline" }),
    serviceRow("tcp", { id: "c", name: "c-pending", state: "pending", connect: null }),
    serviceRow("tcp", { id: "d", name: "d-change", flags: ["change_waiting"] }),
    serviceRow("tcp", { id: "e", name: "e-taken", state: "pending", flags: ["name_taken"], connect: null }),
    resourceRow({ id: "f", name: "f-nossh", flags: ["no_ssh"], connect: null }),
    resourceRow({ id: "g", name: "g-revoked", revoked: true, connect: null }),
    serviceRow("tcp", { id: "h", name: "h-withdrawn", state: "offline", flags: ["withdrawn"] }),
    resourceRow({ id: "i", name: "i-accounts", flags: ["creates_accounts"] }),
  ];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(rows)) }, "#/resources");
  const words = (name) => Array.from(rowFor(name).querySelectorAll("td[data-label='State'] .badge")).map((badge) => badge.textContent);
  assert.deepEqual(words("a-connected"), ["Connected"]);
  assert.deepEqual(words("b-offline"), ["Offline"]);
  assert.deepEqual(words("c-pending"), ["Waiting for approval"]);
  assert.deepEqual(words("d-change"), ["Connected", "Change waiting"]);
  assert.deepEqual(words("e-taken"), ["Waiting for approval", "Name taken"]);
  assert.deepEqual(words("f-nossh"), ["Connected", "No SSH"]);
  assert.deepEqual(words("g-revoked"), ["Connected", "Revoked"]);
  assert.deepEqual(words("h-withdrawn"), ["Offline", "Not announced"]);
  assert.deepEqual(words("i-accounts"), ["Connected", "Creates accounts"]);
  ui.stop();
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([resourceRow({ state: "removed", connect: null })])) }, "#/resources?state=removed");
  assert.deepEqual(Array.from(ui.root.querySelectorAll("td[data-label='State'] .badge")).map((badge) => badge.textContent), ["Removed"]);
});

test("a waiting service has Review, a change waiting has Connect and Review change, and a row the administrator's own roles do not reach says so with Details", async () => {
  const rows = [
    serviceRow("tcp", { id: "s-new", name: "grafana", state: "pending", connect: null }),
    serviceRow("postgres", { id: "s-lk", name: "lk-ru-prod", flags: ["change_waiting"] }),
    serviceRow("postgres", { id: "s-rep", name: "reports", connect: null, flags: ["not_reached"] }),
    resourceRow({ id: "n-kube", name: "kube-prod-eu", flags: ["no_ssh"], connect: null }),
  ];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(rows)) }, "#/resources");
  const actions = (name) => Array.from(rowFor(name).querySelectorAll("td.row-actions a, td.row-actions button, td.row-actions .muted")).map((node) => node.textContent.trim());
  assert.deepEqual(actions("grafana"), ["Review"]);
  assert.equal(rowFor("grafana").querySelector("td.row-actions a").getAttribute("href"), "#/resources/service/s-new");
  assert.deepEqual(actions("lk-ru-prod"), ["Connect", "Review change"]);
  assert.deepEqual(actions("reports"), ["Your roles do not reach it", "Details"]);
  assert.deepEqual(actions("kube-prod-eu"), ["Details"]);
});

test("the kind chips show the counts of the answer, mark the chosen kind and filter on click", async () => {
  const answer = resourcesAnswer(FLEET);
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: (request) => json(200, request.query.get("kind") === "tcp" ? { ...answer, resources: [FLEET[3]] } : answer) }, "#/resources");
  const chips = () => Array.from(ui.root.querySelectorAll(".kind-chip")).map((chip) => [chip.textContent, chip.getAttribute("aria-pressed")]);
  assert.deepEqual(chips(), [["All5", "true"], ["Servers2", "false"], ["Kubernetes1", "false"], ["Databases1", "false"], ["TCP apps1", "false"]]);
  assert.ok(ui.root.querySelector(".kind-chip svg"));
  click(Array.from(ui.root.querySelectorAll(".kind-chip"))[4]);
  await settle();
  assert.equal(window.location.hash, "#/resources?kind=tcp");
  assert.equal(calls().at(-1).query.get("kind"), "tcp");
  assert.deepEqual(chips()[4], ["TCP apps1", "true"]);
  assert.deepEqual(chips()[0], ["All5", "false"]);
  assert.equal(ui.root.querySelectorAll("table.data tbody tr").length, 1);
  click(Array.from(ui.root.querySelectorAll(".kind-chip"))[0]);
  await settle();
  assert.equal(window.location.hash, "#/resources");
});

test("the search sends the name prefix and says it matches the start of a name, label filters are checked and sent once each", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources?q=an&kind=postgres&state=offline&label=env%3Aprod");
  const input = ui.root.querySelector(".search-input");
  assert.equal(input.value, "an");
  assert.match(input.getAttribute("placeholder"), /starts with/);
  assert.match(ui.root.querySelector(".advanced").textContent, /start of a name, not the middle/);
  assert.equal(ui.root.querySelector(".advanced").hidden, false);
  const query = calls().at(-1).query;
  assert.deepEqual([query.get("q"), query.get("kind"), query.get("state"), query.getAll("label")], ["an", "postgres", "offline", ["env:prod"]]);
  type(input, "wi");
  const enter = press(input, "Enter");
  assert.equal(enter.defaultPrevented, true);
  await settle();
  assert.equal(window.location.hash, "#/resources?kind=postgres&state=offline&q=wi&label=env%3Aprod");
  type(ui.root.querySelector(".advanced input"), "nocolon");
  const before = calls().length;
  submit(ui.root.querySelector("form.filters"));
  assert.match(ui.main().textContent, /A label must look like key:value/);
  assert.equal(calls().length, before);
});

test("the State menu offers the six states to an administrator and the Labels menu offers the labels of the loaded rows", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources");
  click(trigger("State: Any"));
  const radios = Array.from(ui.root.querySelectorAll('.menu [role="menuitemradio"]'));
  assert.deepEqual(radios.map((item) => [item.textContent, item.getAttribute("aria-checked")]), [["Any", "true"], ["Connected", "false"], ["Offline", "false"], ["Waiting for approval", "false"], ["Removed", "false"], ["Rejected", "false"], ["Change rejected", "false"]]);
  click(radios[3]);
  await settle();
  assert.equal(window.location.hash, "#/resources?state=pending");
  window.location.hash = "#/resources";
  await settle();
  click(trigger("Labels"));
  const options = Array.from(ui.root.querySelectorAll('.menu [role="menuitemcheckbox"]')).map((item) => item.textContent);
  assert.ok(options.includes("env:ci") && options.includes("env:prod") && options.includes("role:web"));
  click(ui.root.querySelectorAll('.menu [role="menuitemcheckbox"]')[0]);
  await settle();
  assert.match(window.location.hash, /^#\/resources\?label=/);
});

test("Load more follows the cursor and appends, and a truncated inventory is said in words", async () => {
  ui = await mount(
    {
      ...signedIn(),
      ...config,
      ...pending,
      [LIST]: (request) => json(200, request.query.get("cursor") ? resourcesAnswer([FLEET[1]], { truncated: true }) : resourcesAnswer([FLEET[0]], { next: "cursor-1", truncated: true })),
    },
    "#/resources",
  );
  assert.equal(ui.root.querySelectorAll("table.data tbody tr").length, 1);
  assert.match(ui.main().textContent, /larger than one list can scan/);
  assert.match(ui.main().textContent, /Showing 1 so far/);
  click(byText(ui.root, "button", "Load more"));
  await settle();
  assert.equal(calls().at(-1).query.get("cursor"), "cursor-1");
  assert.equal(ui.root.querySelectorAll("table.data tbody tr").length, 2);
  assert.equal(byText(ui.root, "button", "Load more").hidden, true);
});

test("sorting by name works among the loaded rows and says so while more are to come", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(FLEET, { next: "more" })) }, "#/resources");
  click(trigger("Sort resources: Name, A–Z"));
  click(byText(ui.root, '[role="menuitemradio"]', "Name, Z–A"));
  await settle();
  assert.equal(window.location.hash, "#/resources?sort=name-desc");
  assert.deepEqual(Array.from(ui.root.querySelectorAll("table.data tbody th .name")).map((name) => name.textContent), ["prod-eu", "internal-wiki", "edge-01", "build-01", "analytics"]);
  assert.equal(ui.root.querySelector(".sort-note").hidden, false);
});

test("the Connect menu of a server lists its logins, opens the terminal for a login and copies the ssh command", async () => {
  const written = [];
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async (text) => written.push(text) } } });
  const targets = [{ node: "build-01", labels: {}, connected: true, logins: ["deploy", "root"] }];
  ui = await mount(
    { ...signedIn(), ...config, ...pending, "GET /v1/web/terminal/targets": json(200, targets), [LIST]: json(200, resourcesAnswer([resourceRow({ id: "n-build", name: "build-01", connect: { logins: ["deploy", "root"] } })])) },
    "#/resources",
  );
  click(trigger("Connect to build-01"));
  assert.deepEqual(menuLabels(), ["deploy", "root", "Copy SSH command", "Details"]);
  assert.equal(ui.root.querySelector('.menu a[role="menuitem"]').getAttribute("href"), "#/resources/server/n-build");
  click(byText(ui.root, '[role="menuitem"]', "Copy SSH command" + "Replace YOUR_LOGIN with your login on the server."));
  await settle();
  assert.deepEqual(written, ["ssh YOUR_LOGIN@build-01.jaunt.example.com"]);
  assert.equal(ui.root.querySelector('[role="status"][aria-live="polite"]').textContent, "Command copied.");
  click(trigger("Connect to build-01"));
  click(byText(ui.root, '[role="menuitem"]', "root"));
  await settle();
  assert.match(window.location.hash, /^#\/terminal/);
});

test("the Connect menu of an offline server cannot open a terminal and says why, and with the terminal turned off it says that", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([FLEET[1]])) }, "#/resources");
  click(trigger("Connect to edge-01"));
  assert.equal(ui.root.querySelector('.menu [role="menuitem"]').getAttribute("aria-disabled"), "true");
  assert.match(ui.root.querySelector(".menu-note").textContent, /edge-01 is offline, so a terminal cannot open now/);
  ui.stop();
  ui = await mount({ ...signedIn(), ...config, ...pending, "GET /v1/web/terminal/targets": json(404, { error: "not_found" }), [LIST]: json(200, resourcesAnswer([FLEET[0]])) }, "#/resources");
  click(trigger("Connect to build-01"));
  assert.match(menuText(), /web terminal is turned off on this console/);
  assert.equal(byText(ui.root, '[role="menuitem"]', "deploy").getAttribute("aria-disabled"), "true");
});

test("the Connect menu of a cluster copies the kube login command and names the groups, a database gives one command per database user and a proxy line, a TCP app gives the proxy command", async () => {
  const written = [];
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async (text) => written.push(text) } } });
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([FLEET[2], FLEET[3], FLEET[4]])) }, "#/resources");
  click(trigger("Connect to prod-eu"));
  assert.match(menuText(), /Your roles give you the Kubernetes groups view, deploy/);
  click(byText(ui.root, '[role="menuitem"]', "Copy login commandjaunt kube login prod-eu"));
  await settle();
  click(trigger("Connect to analytics"));
  assert.deepEqual(menuLabels(), ["app", "readonly", "Copy proxy command for a GUI client", "Details"]);
  assert.match(menuText(), /Databases you may open: lk, lk_archive\./);
  click(byText(ui.root, '[role="menuitem"]', "readonlyjaunt db connect analytics --user readonly"));
  await settle();
  click(trigger("Connect to analytics"));
  click(byText(ui.root, '[role="menuitem"]', "Copy proxy command for a GUI clientjaunt db proxy analytics --tcp"));
  await settle();
  click(trigger("Connect to internal-wiki"));
  assert.match(menuText(), /Replace LOCAL_PORT with a free port/);
  click(byText(ui.root, '[role="menuitem"]', "Copy commandjaunt proxy tcp internal-wiki --port LOCAL_PORT"));
  await settle();
  assert.deepEqual(written, ["jaunt kube login prod-eu", "jaunt db connect analytics --user readonly", "jaunt db proxy analytics --tcp", "jaunt proxy tcp internal-wiki --port LOCAL_PORT"]);
});

test("a database that allows any database says so, and a role without database users gets no command", async () => {
  ui = await mount(
    { ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([serviceRow("postgres", { name: "any-db", connect: { db_users: ["app"], db_names: ["*"] } }), serviceRow("postgres", { name: "no-users", connect: { db_users: [], db_names: [] } })])) },
    "#/resources",
  );
  click(trigger("Connect to any-db"));
  assert.match(menuText(), /You may open any database that your database user is allowed/);
  click(trigger("Connect to any-db"));
  click(trigger("Connect to no-users"));
  assert.equal(byText(ui.root, '[role="menuitem"]', "Your roles name no database user").getAttribute("aria-disabled"), "true");
});

test("a name that is not a DNS label never goes into a command", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([serviceRow("tcp", { name: "x; rm -rf ~" }), serviceRow("kubernetes", { name: "Bad Name" })])) }, "#/resources");
  for (const name of ["x; rm -rf ~", "Bad Name"]) {
    click(trigger("Connect to " + name));
    const entry = ui.root.querySelector('.menu [role="menuitem"]');
    assert.equal(entry.getAttribute("aria-disabled"), "true");
    assert.match(entry.textContent, /cannot be used in a command/);
    click(trigger("Connect to " + name));
  }
});

test("when the browser refuses clipboard access the command is shown in a dialog to copy by hand", async () => {
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async () => Promise.reject(new Error("denied")) } } });
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer([FLEET[3]])) }, "#/resources");
  click(trigger("Connect to internal-wiki"));
  click(byText(ui.root, '[role="menuitem"]', "Copy commandjaunt proxy tcp internal-wiki --port LOCAL_PORT"));
  await settle();
  const dialog = document.querySelector('[role="dialog"]');
  assert.match(dialog.textContent, /Copy this command/);
  assert.equal(dialog.querySelector("pre").textContent, "jaunt proxy tcp internal-wiki --port LOCAL_PORT");
});

test("a person without admin rights gets name, kind, labels, state and Connect only: no node, address, links, Add new or admin menus", async () => {
  const rows = [personRow(FLEET[0]), personRow(FLEET[2]), personRow(FLEET[3])];
  ui = await mount({ ...signedIn([]), ...config, [LIST]: json(200, resourcesAnswer(rows)) }, "#/resources");
  assert.equal(window.location.hash, "#/resources");
  const headers = Array.from(ui.root.querySelectorAll("table.data thead th")).map((cell) => cell.textContent);
  assert.deepEqual(headers, ["Name", "Kind", "Labels", "State", "Actions"]);
  assert.equal(ui.root.querySelectorAll("table.data tbody th a").length, 0);
  assert.equal(ui.root.querySelectorAll("table.data .sub-line.mono").length, 0);
  assert.doesNotMatch(ui.main().textContent, /192\.0\.2\.|web-02|db-01|Review|Add new/);
  assert.equal(byText(ui.root, "a", "Add new"), undefined);
  assert.equal(ui.server.count("GET", "/v1/admin/pending"), 0);
  assert.equal(ui.root.querySelector(".page-head .sub").textContent, "3 you can reach");
  assert.match(ui.main().textContent, /You see only what your roles let you reach/);
  click(trigger("Connect to analytics"));
  assert.deepEqual(menuLabels(), ["app", "readonly", "Copy proxy command for a GUI client"]);
});

test("a person's list has the connect help, open at first and remembered when closed, and the rail has Resources", async () => {
  ui = await mount({ ...signedIn([]), ...config, [LIST]: json(200, resourcesAnswer([personRow(FLEET[0])])) }, "#/resources");
  const help = ui.root.querySelector("details.help");
  assert.equal(help.open, true);
  assert.match(help.textContent, /jaunt login --server https:\/\/jaunt\.test/);
  assert.match(help.textContent, /ssh LOGIN@NODE\.jaunt\.example\.com/);
  assert.match(help.textContent, /jaunt kube login CLUSTER/);
  assert.match(help.textContent, /jaunt db connect NAME --user DB_USER/);
  assert.match(help.textContent, /jaunt proxy tcp NAME --port LOCAL_PORT/);
  help.open = false;
  help.dispatchEvent(new window.Event("toggle"));
  assert.equal(window.localStorage.getItem("jaunt-resources-help"), "closed");
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".rail-list:not(.rail-foot) a")).map((link) => link.getAttribute("href")), ["#/resources", "#/terminal"]);
  assert.equal(ui.root.querySelector(".rail-foot a"), null);
});

test("a person's State menu has no pending or removed state", async () => {
  ui = await mount({ ...signedIn([]), ...config, [LIST]: json(200, resourcesAnswer([personRow(FLEET[0])])) }, "#/resources");
  click(trigger("State: Any"));
  assert.deepEqual(Array.from(ui.root.querySelectorAll('.menu [role="menuitemradio"]')).map((item) => item.textContent), ["Any", "Connected", "Offline"]);
});

test("the empty states: first run, each kind, filters that match nothing, and the two for a person", async () => {
  const empty = (counts) => json(200, { resources: [], counts: { all: 0, server: 0, kubernetes: 0, postgres: 0, tcp: 0, ...counts }, next: null, truncated: false });
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: empty({}) }, "#/resources");
  assert.match(ui.main().textContent, /Nothing to reach yet/);
  assert.equal(ui.root.querySelector(".empty a").getAttribute("href"), "#/add");
  ui.stop();
  for (const [kind, heading] of [["server", "No servers yet"], ["kubernetes", "No Kubernetes clusters yet"], ["postgres", "No databases yet"], ["tcp", "No TCP apps yet"]]) {
    ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: empty({ all: 3, server: kind === "server" ? 0 : 3 }) }, "#/resources?kind=" + kind);
    assert.match(ui.root.querySelector(".empty h2").textContent, new RegExp(heading));
    assert.equal(Boolean(byText(ui.root, "a", "Enter a code")), kind === "server");
    ui.stop();
  }
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: empty({}) }, "#/resources?q=billing&kind=tcp&label=env%3Aprod");
  assert.match(ui.root.querySelector(".empty h2").textContent, /Nothing matches these filters/);
  assert.match(ui.root.querySelector(".empty p").textContent, /Search: billing · Kind: TCP apps · Labels: env:prod/);
  click(byText(ui.root, "button", "Clear filters"));
  await settle();
  assert.equal(window.location.hash, "#/resources");
  ui.stop();
  ui = await mount({ ...signedIn([]), ...config, [LIST]: empty({}) }, "#/resources");
  assert.match(ui.root.querySelector(".empty h2").textContent, /No resources available to you/);
  assert.ok(byText(ui.root, "button", "Refresh"));
  assert.equal(byText(ui.root, "button", "Request access"), undefined);
  ui.stop();
  ui = await mount({ ...signedIn([]), ...config, [LIST]: empty({ all: 4, server: 4 }) }, "#/resources?kind=postgres");
  assert.match(ui.root.querySelector(".empty h2").textContent, /No databases available to you/);
  click(byText(ui.root, "button", "Show all kinds"));
  await settle();
  assert.equal(window.location.hash, "#/resources");
});

test("a list that cannot be loaded says so and offers Try again, an invalid filter names the filter", async () => {
  const answers = [json(500, { error: "internal" }), json(200, resourcesAnswer(FLEET))];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: answers }, "#/resources");
  assert.match(ui.main().textContent, /The list of resources could not be loaded/);
  assert.equal(ui.root.querySelector("table.data"), null);
  click(byText(ui.root, "button", "Try again"));
  await settle();
  assert.equal(ui.root.querySelectorAll("table.data tbody tr").length, 5);
  assert.doesNotMatch(ui.main().textContent, /could not be loaded/);
  ui.stop();
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(422, { error: "invalid_label" }) }, "#/resources?label=bad");
  assert.match(ui.main().textContent, /A label must look like key:value/);
});

test("a list refused with 403 shows the not-allowed page and never the table", async () => {
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(403, { error: "forbidden" }) }, "#/resources");
  assert.match(ui.main().textContent, /Not allowed/);
  assert.equal(ui.root.querySelector("table.data"), null);
});

test("the banner counts servers waiting for a code and service requests and links to both", async () => {
  ui = await mount({ ...signedIn(), ...config, "GET /v1/admin/pending": json(200, { enrolments: 2, services: 4 }), [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources");
  const banner = ui.root.querySelector(".banner");
  assert.match(banner.textContent, /6 waiting for approval/);
  assert.match(banner.textContent, /2 servers asked to join with a code and 4 service requests\./);
  assert.equal(byText(banner, "a", "Enter code").getAttribute("href"), "#/approve");
  assert.equal(byText(banner, "a", "Show waiting services").getAttribute("href"), "#/approvals");
});

test("the banner says each number once: a breakdown when both kinds wait, one plain sentence when only one does", async () => {
  ui = await mount({ ...signedIn(), ...config, "GET /v1/admin/pending": json(200, { enrolments: 2, services: 4 }), [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources");
  const both = ui.root.querySelector(".banner").textContent;
  assert.equal((both.match(/\d+/g) || []).join(","), "6,2,4");
  ui.stop();
  ui = await mount({ ...signedIn(), ...config, "GET /v1/admin/pending": json(200, { enrolments: 0, services: 3 }), [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources");
  const services = ui.root.querySelector(".banner").textContent;
  assert.equal((services.match(/\d+/g) || []).join(","), "3");
  assert.match(services, /3 service requests are waiting for approval/);
  ui.stop();
  ui = await mount({ ...signedIn(), ...config, "GET /v1/admin/pending": json(200, { enrolments: 1, services: 0 }), [LIST]: json(200, resourcesAnswer(FLEET)) }, "#/resources");
  assert.match(ui.root.querySelector(".banner").textContent, /^1 server asked to join with a code/);
  assert.equal(byText(ui.root, "a", "Enter code").getAttribute("href"), "#/approve");
  assert.equal(byText(ui.root, "a", "Show waiting services"), undefined);
});

test("rows keep the order the server sends them in after Load more, so no later row lands in the middle", async () => {
  const first = [resourceRow({ id: "n-1", name: "Banana" }), resourceRow({ id: "n-2", name: "apple" })];
  const second = [resourceRow({ id: "n-3", name: "pear" })];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: (request) => json(200, request.query.get("cursor") ? resourcesAnswer(second) : resourcesAnswer(first, { next: "c1" })) }, "#/resources");
  const names = () => Array.from(ui.root.querySelectorAll("table.data tbody th .name")).map((item) => item.textContent);
  assert.deepEqual(names(), ["Banana", "apple"]);
  click(byText(ui.root, "button", "Load more"));
  await settle();
  assert.deepEqual(names(), ["Banana", "apple", "pear"]);
  assert.equal(ui.root.querySelector(".sort-note").hidden, true);
});

test("an identifier that is not safe in an address never becomes a link", async () => {
  const rows = [resourceRow({ id: "../x", name: "bad-id" }), serviceRow("tcp", { id: "ok-id", name: "good", host: { id: "a/b", name: "host-x" } })];
  ui = await mount({ ...signedIn(), ...config, ...pending, [LIST]: json(200, resourcesAnswer(rows)) }, "#/resources");
  assert.equal(rowFor("bad-id").querySelector("a.name"), null);
  assert.equal(rowFor("good").querySelector("a.name").getAttribute("href"), "#/resources/service/ok-id");
  assert.equal(rowFor("good").querySelector("td[data-label='Lives on'] a"), null);
  assert.match(rowFor("good").querySelector("td[data-label='Lives on']").textContent, /host-x/);
});
