import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { S } from "../../crates/jaunt-web/assets/assets/js/strings.js";
import { ADD_CONFIG, NOW, SECRET, TOKEN_ID, joinTokenCreated, joinTokenDetail, rejectedRow, resourceRow, resourcesAnswer, serviceDetail, serviceRow } from "../fixtures.mjs";
import { byText, click, json, mount, setHidden, settle, signedIn, submit, type } from "./support.mjs";

let ui = null;
afterEach(() => {
  mock.timers.reset();
  setHidden(false);
  if (ui) {
    ui.stop();
    ui = null;
  }
});

const TOKENS = "/v1/admin/join-tokens";
const NODE_ROW = resourceRow({ id: "n-db-01", name: "db-01", state: "connected", flags: [] });
const KUBE_TOKEN = { scope: { exact: "kube-prod-eu" }, labels: {}, max_uses: 1, uses_left: 1, services: [{ kind: "kubernetes", name: "prod-eu", labels: { env: "prod" } }] };

function routes(extra = {}) {
  return {
    ...signedIn(),
    "GET /v1/web/add-config": json(200, ADD_CONFIG),
    "POST /v1/admin/join-tokens": json(201, joinTokenCreated(KUBE_TOKEN)),
    ["GET " + TOKENS + "/" + TOKEN_ID]: json(200, joinTokenDetail(KUBE_TOKEN)),
    "GET /v1/web/resources": (request) => json(200, resourcesAnswer(request.query.get("kind") === "server" ? [NODE_ROW, resourceRow({ id: "n-ssh", name: "kube-prod-eu", flags: ["no_ssh"] })] : [])),
    "GET /v1/admin/services": json(200, { services: [], next: null }),
    ...extra,
  };
}

const control = (label) => ui.root.querySelector(`[aria-label="${label}"]`);
const snippets = () => Array.from(ui.root.querySelectorAll(".snippet")).map((node) => node.querySelector("code").textContent);
const posts = () => ui.server.calls.filter((call) => call.method === "POST" && call.path === TOKENS);

function addLabel(key, value) {
  const addRow = ui.root.querySelector(".label-rows").nextElementSibling;
  const inputs = addRow.querySelectorAll("input");
  type(inputs[0], key);
  type(inputs[1], value);
  click(byText(addRow, "button", "Add"));
}

function labelled(text) {
  return Array.from(ui.root.querySelectorAll(".field")).find((field) => field.querySelector("label") && field.querySelector("label").textContent === text);
}

async function createCluster(name = "prod-eu") {
  type(labelled("Cluster name").querySelector("input"), name);
  addLabel("env", "prod");
  submit(ui.root.querySelector("form"));
  await settle();
}

test("the cluster form creates a token that pins the Kubernetes service with the same labels", async () => {
  ui = await mount(routes(), "#/add/kubernetes");
  assert.equal(ui.root.querySelector(".subnav [aria-current]").textContent, "Kubernetes cluster");
  await createCluster();
  assert.equal(posts().length, 1);
  assert.deepEqual(posts()[0].body, { scope: { exact: "kube-prod-eu" }, labels: {}, uses: 1, ttl_secs: 3600, allow_replace: false, services: [{ kind: "kubernetes", name: "prod-eu", labels: { env: "prod" } }] });
  assert.match(ui.root.querySelector(".guide-summary").textContent, /Cluster prod-eu, agent node kube-prod-eu/);
  assert.match(ui.root.querySelector(".guide-summary").textContent, /Pre-approves the Kubernetes cluster prod-eu with these labels/);
  assert.match(ui.root.querySelector(".guide-summary").textContent, /env: prod/);
});

test("the cluster name and labels are validated before anything is sent", async () => {
  ui = await mount(routes(), "#/add/kubernetes");
  submit(ui.root.querySelector("form"));
  assert.match(ui.main().textContent, /Type the cluster name/);
  for (const bad of ["Prod_EU", "a".repeat(59), "-x", "x y", "x;ls"]) {
    type(labelled("Cluster name").querySelector("input"), bad);
    submit(ui.root.querySelector("form"));
    assert.match(ui.main().textContent, /Use lower-case letters, digits and dashes, starting and ending with a letter or digit, at most 58 characters/, bad);
  }
  type(labelled("Cluster name").querySelector("input"), "prod-eu");
  addLabel("name", "x");
  submit(ui.root.querySelector("form"));
  assert.match(ui.main().textContent, /The label key name is reserved/);
  assert.equal(posts().length, 0);
});

test("the Helm commands follow the chart README: a Secret from a file, the labels of the token, the risk and the rights stated plainly", async () => {
  ui = await mount(routes(), "#/add/kubernetes");
  await createCluster();
  const [namespace, file, secret, helm] = snippets();
  assert.match(namespace, /kubectl create namespace jaunt\nkubectl label namespace jaunt pod-security\.kubernetes\.io\/enforce=restricted/);
  assert.equal(file, "(umask 077 && cat > join-token.txt)");
  assert.match(secret, /kubectl -n jaunt create secret generic jaunt-join-token --from-file=join-token=join-token\.txt\nshred -u join-token\.txt/);
  assert.match(helm, /--set-string server=https:\/\/jaunt\.example\.com/);
  assert.match(helm, /--set-string caPin=sha256:[0-9a-f]{64}/);
  assert.match(helm, /--set-string cluster\.name=prod-eu/);
  assert.match(helm, /--set-string cluster\.labels\.env=prod/);
  assert.match(helm, /--set-string joinToken\.existingSecret=jaunt-join-token/);
  for (const text of snippets()) assert.ok(!text.includes(SECRET) && !text.includes("joinToken.value"));
  const text = ui.main().textContent;
  assert.match(text, /The chart README recommends a Secret over the value joinToken\.value/);
  assert.match(text, /The agent is as strong as the identities it may impersonate/);
  assert.match(text, /cluster-admin in effect/);
  assert.match(text, /Replace the four words in capitals/);
  const rights = Array.from(ui.root.querySelectorAll(".access-table tbody tr")).map((row) => row.querySelector("th").textContent);
  assert.deepEqual(rights, ["impersonate", "get, update", "Limits you set"]);
  assert.match(text, /system:masters is never allowed/);
  assert.match(ui.root.querySelector(".secret").textContent, /^jt1\.•+$/);
  assert.match(text, /Anyone who has it can enrol the agent named kube-prod-eu/);
});

test("the cluster wait step: enrolled, then connected and approved by the token", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  let nodes = [];
  let rows = [];
  ui = await mount(
    routes({
      ["GET " + TOKENS + "/" + TOKEN_ID]: () => json(200, joinTokenDetail(KUBE_TOKEN, nodes)),
      "GET /v1/web/resources": () => json(200, resourcesAnswer(rows)),
    }),
    "#/add/kubernetes",
  );
  await createCluster();
  assert.match(ui.root.querySelector(".wait").textContent, /Waiting for kube-prod-eu to connect/);
  nodes = [{ id: "n-kube", name: "kube-prod-eu", state: "active", created_at: NOW }];
  mock.timers.tick(5000);
  await settle();
  assert.match(ui.root.querySelector(".wait").textContent, /kube-prod-eu enrolled\. Waiting for the cluster to be announced/);
  rows = [serviceRow("kubernetes", { id: "s-other", host: { id: "n-x", name: "kube-other" } }), serviceRow("kubernetes", { id: "s-kube", state: "connected", host: { id: "n-kube", name: "kube-prod-eu" } })];
  mock.timers.tick(5000);
  await settle();
  const found = ui.root.querySelector(".wait.found");
  assert.match(found.textContent, /prod-eu is connected and approved\./);
  assert.match(found.textContent, /Approved by join token jt-5b0c0a3e/);
  assert.equal(byText(found, "a", "Open prod-eu").getAttribute("href"), "#/resources/service/s-kube");
  const before = ui.server.calls.length;
  mock.timers.tick(60_000);
  await settle();
  assert.equal(ui.server.calls.length, before);
});

test("when the labels differ the cluster waits for approval and the page says why", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  const node = { id: "n-kube", name: "kube-prod-eu", state: "active", created_at: NOW };
  ui = await mount(
    routes({
      ["GET " + TOKENS + "/" + TOKEN_ID]: json(200, joinTokenDetail(KUBE_TOKEN, [node])),
      "GET /v1/web/resources": json(200, resourcesAnswer([serviceRow("kubernetes", { id: "s-kube", state: "pending", labels: { env: "prod", tier: "gold" }, host: { id: "n-kube", name: "kube-prod-eu" } })])),
    }),
    "#/add/kubernetes",
  );
  await createCluster();
  const stuck = ui.root.querySelector(".wait.stuck");
  assert.match(stuck.textContent, /kube-prod-eu connected, and prod-eu waits for approval/);
  assert.match(stuck.textContent, /env: prod, tier: gold/);
  assert.match(stuck.textContent, /Labels must match the token exactly/);
  assert.equal(byText(stuck, "a", "Review prod-eu").getAttribute("href"), "#/resources/service/s-kube");
});

const DB_FIELDS = { name: "Name people will use", address: "Database address", tls: "Name on the database certificate", ca: "CA file on the agent's server that signs it" };

async function chooseAgent(id = "n-db-01") {
  const select = labelled("Agent on").querySelector("select");
  select.value = id;
  select.dispatchEvent(new window.Event("change", { bubbles: true }));
}

test("the agent list is the connected servers of the Resources API; an empty list points to Add a server", async () => {
  ui = await mount(routes(), "#/add/database");
  const call = ui.server.calls.find((entry) => entry.path === "/v1/web/resources");
  assert.equal(call.query.get("kind"), "server");
  assert.equal(call.query.get("state"), "connected");
  const options = Array.from(labelled("Agent on").querySelectorAll("option")).map((option) => option.textContent);
  assert.deepEqual(options, ["Choose a server", "db-01 (connected)", "kube-prod-eu (connected, no SSH)"]);
  assert.equal(byText(ui.root, "a", "Add a server first").getAttribute("href"), "#/add/server");
  ui.stop();
  ui = await mount(routes({ "GET /v1/web/resources": json(200, resourcesAnswer([])) }), "#/add/tcp");
  assert.match(ui.main().textContent, /No connected server was found/);
  assert.equal(labelled("Agent on").querySelector("select").disabled, true);
  ui.stop();
  ui = await mount(routes({ "GET /v1/web/resources": json(500, { error: "internal" }) }), "#/add/tcp");
  assert.match(ui.main().textContent, /The list of servers could not be loaded/);
  assert.ok(byText(ui.root, "button", "Try again"));
});

test("the database page: CA download, the agent address for pg_hba, a validated form and the agent configuration", async () => {
  ui = await mount(routes(), "#/add/database");
  const download = ui.root.querySelector("a[download]");
  assert.equal(download.getAttribute("href"), "/v1/admin/ca/db-client.pem");
  assert.match(download.textContent, /Download the database CA \(PEM\)/);
  assert.match(snippets()[0], /ssl = on\nssl_ca_file = '\/etc\/postgresql\/jaunt-db-client-ca\.pem'/);
  const ip = labelled("Agent address as the database sees it").querySelector("input");
  type(ip, "192.0.2.25");
  assert.equal(snippets()[1], "hostssl  all  all  192.0.2.25/32  cert");
  type(ip, "192.0.2.25; cat /etc/passwd");
  assert.match(ui.main().textContent, /Type an IPv4 or IPv6 address/);
  assert.equal(ui.root.querySelectorAll(".snippet-body")[1].hidden, true);
  assert.match(ui.main().textContent, /Accept this CA from the agent's address only/);
  await chooseAgent();
  assert.match(ui.main().textContent, /Add to \/etc\/jaunt\/agent\.yaml on db-01/);
  assert.match(ui.main().textContent, /Fill in the form to see the configuration/);
  type(labelled(DB_FIELDS.name).querySelector("input"), "lk-ru-prod");
  type(labelled(DB_FIELDS.address).querySelector("input"), "192.0.2.15:5432");
  type(labelled(DB_FIELDS.tls).querySelector("input"), "lk-ru-prod-01");
  type(labelled(DB_FIELDS.ca).querySelector("input"), "/etc/jaunt/pg-ca.pem");
  addLabel("env", "prod");
  addLabel("team", "lk");
  const yaml = () => snippets().find((text) => text.startsWith("  - kind:"));
  assert.equal(
    yaml(),
    ["  - kind: postgres", "    name: lk-ru-prod", "    labels: { env: prod, team: lk }", '    address: "192.0.2.15:5432"', "    postgres:", '      tls: { ca_file: "/etc/jaunt/pg-ca.pem", server_name: lk-ru-prod-01 }', "      audit: { queries: text, max_query_bytes: 4096 }"].join("\n"),
  );
  click(ui.root.querySelectorAll("input[type=radio]")[1]);
  assert.match(yaml(), /audit: \{ queries: digest, max_query_bytes: 4096 \}/);
  type(labelled(DB_FIELDS.address).querySelector("input"), "192.0.2.15");
  assert.match(ui.main().textContent, /Use host:port with a DNS name or an IP address/);
  assert.equal(yaml(), undefined);
  type(labelled(DB_FIELDS.address).querySelector("input"), "192.0.2.15:5432");
  type(labelled(DB_FIELDS.ca).querySelector("input"), "/etc/ca'; id; '");
  assert.match(ui.main().textContent, /Use an absolute path with letters, digits and \. _ - \/ \+ @ only/);
  assert.equal(yaml(), undefined);
  type(labelled(DB_FIELDS.name).querySelector("input"), "Lk Ru");
  assert.match(ui.main().textContent, /Use lower-case letters, digits and dashes/);
});

test("the apply step says to reload the agent, that SSH sessions stay, how to check the journal and where older agents are handled, and the words come from one string", async () => {
  ui = await mount(routes(), "#/add/tcp");
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  const step = Array.from(ui.root.querySelectorAll(".guide-step")).find((node) => node.querySelector("h2").textContent.includes("Apply it on the server"));
  const applyText = step.textContent;
  assert.match(applyText, new RegExp(S.add.apply.sessions("db-01").replace(/\./g, "\\.")));
  assert.match(applyText, /Reloading does not end the open SSH sessions on db-01\./);
  const codes = Array.from(step.querySelectorAll("code")).map((node) => node.textContent);
  assert.equal(codes[0], "sudo systemctl reload jaunt-agent");
  assert.equal(codes[1], "journalctl -u jaunt-agent -o cat | grep agent.config");
  assert.match(applyText, /exits 0 even when the agent refuses the file/);
  assert.match(applyText, /agent\.config\.reloaded means the new set is in use\. agent\.config\.reload_failed names the reason/);
  assert.match(applyText, /ExecReload.*the documentation, section “Adding or changing a service on a node”/);
  assert.doesNotMatch(applyText, /docs\//);
  assert.match(applyText, /An empty file is refused/);
  assert.doesNotMatch(applyText, /restart|Restart/);
  assert.equal(step.querySelector("a"), null);
  assert.equal(S.add.apply.command, "sudo systemctl reload jaunt-agent");
  assert.ok(byText(step, "button", "I reloaded the agent, start watching"));
});

test("both service guides show one list item and say where it goes in a file that has services or none", async () => {
  for (const kind of ["tcp", "database"]) {
    ui = await mount(routes(), "#/add/" + kind);
    await chooseAgent();
    const place = Array.from(ui.root.querySelectorAll("p.note")).find((node) => node.textContent.startsWith("Add it as one more item under the existing"));
    assert.equal(place.textContent, S.add.yamlPlace);
    assert.match(place.textContent, /If the file has no “services:” key yet, put the line “services:” above it; a second “services:” key makes the agent refuse the file\./);
    ui.stop();
    ui = null;
  }
});

test("the TCP page validates and writes the agent configuration", async () => {
  ui = await mount(routes(), "#/add/tcp");
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  labelled("Close idle connections after").querySelector("select").value = "28800";
  labelled("Close idle connections after").querySelector("select").dispatchEvent(new window.Event("change", { bubbles: true }));
  addLabel("team", "ops");
  const yaml = () => snippets().find((text) => text.startsWith("  - kind:"));
  assert.equal(yaml(), ["  - kind: tcp", "    name: grafana", "    labels: { team: ops }", '    address: "192.0.2.40:3000"', "    tcp: { idle_timeout_secs: 28800 }"].join("\n"));
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:70000");
  assert.equal(yaml(), undefined);
  assert.match(ui.main().textContent, /port from 1 to 65535/);
  assert.match(ui.main().textContent, /Only TCP; no UDP/);
});

test("watching starts on the button, asks for the pending services of that node, finds the service and links its review page", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  let list = [];
  ui = await mount(routes({ "GET /v1/admin/services": () => json(200, { services: list, next: null }) }), "#/add/tcp");
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  addLabel("team", "ops");
  const calls = () => ui.server.calls.filter((call) => call.path === "/v1/admin/services");
  assert.equal(calls().length, 0);
  assert.match(ui.root.querySelector(".wait").textContent, /After you reload the agent, start watching here/);
  click(byText(ui.root, "button", "I reloaded the agent, start watching"));
  await settle();
  assert.equal(calls().length, 1);
  assert.equal(calls()[0].query.get("state"), "pending");
  assert.equal(calls()[0].query.get("node_id"), "n-db-01");
  assert.match(ui.root.querySelector(".wait").textContent, /Waiting for db-01 to announce grafana/);
  mock.timers.tick(5000);
  await settle();
  assert.equal(calls().length, 2);
  list = [serviceDetail("tcp", { id: "s-other", name: "other", state: "pending" }), serviceDetail("tcp", { id: "s-graf", name: "grafana", state: "pending", address_hint: "192.0.2.40:3000", node: { id: "n-db-01", name: "db-01", active: true, connected: true } })];
  mock.timers.tick(5000);
  await settle();
  const found = ui.root.querySelector(".wait.found");
  assert.match(found.textContent, /grafana was announced by db-01 and waits for you\./);
  assert.match(found.textContent, /Address 192\.0\.2\.40:3000, labels team: ops\./);
  assert.match(found.textContent, /Approval usually takes effect within a minute\./);
  assert.equal(byText(found, "a", "Review and approve grafana").getAttribute("href"), "#/resources/service/s-graf");
  const before = calls().length;
  mock.timers.tick(30_000);
  await settle();
  assert.equal(calls().length, before);
});

test("changing the details while watching stops the checks and says so", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  ui = await mount(routes(), "#/add/tcp");
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  click(byText(ui.root, "button", "I reloaded the agent, start watching"));
  await settle();
  const count = () => ui.server.calls.filter((call) => call.path === "/v1/admin/services").length;
  type(labelled("Name people will use").querySelector("input"), "grafana2");
  assert.match(ui.root.querySelector(".wait").textContent, /The details changed, so watching stopped/);
  const before = count();
  mock.timers.tick(30_000);
  await settle();
  assert.equal(count(), before);
  assert.equal(byText(ui.root, "button", "I reloaded the agent, start watching").disabled, false);
});

test("the service watch stops after 15 minutes and offers to look again; a tab that hides is not asked", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  ui = await mount(routes(), "#/add/tcp");
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  click(byText(ui.root, "button", "I reloaded the agent, start watching"));
  await settle();
  const count = () => ui.server.calls.filter((call) => call.path === "/v1/admin/services").length;
  setHidden(true);
  document.dispatchEvent(new window.Event("visibilitychange"));
  const hiddenAt = count();
  mock.timers.tick(120_000);
  await settle();
  assert.equal(count(), hiddenAt);
  setHidden(false);
  document.dispatchEvent(new window.Event("visibilitychange"));
  await settle();
  for (let step = 0; step < 180; step += 1) {
    mock.timers.tick(5000);
    await settle(2);
  }
  assert.match(ui.root.querySelector(".wait.stuck").textContent, /Stopped looking/);
  assert.ok(byText(ui.root, "button", "Look again"));
});

test("the chooser lists the four kinds as links and keeps the code and the join tokens one click away", async () => {
  ui = await mount(routes(), "#/add");
  const cards = Array.from(ui.root.querySelectorAll("a.choice")).map((link) => [link.querySelector(".choice-title").textContent, link.getAttribute("href")]);
  assert.deepEqual(cards, [["Server", "#/add/server"], ["Kubernetes cluster", "#/add/kubernetes"], ["Database", "#/add/database"], ["TCP app", "#/add/tcp"]]);
  assert.ok(ui.root.querySelector(".choice-need"));
  assert.equal(byText(ui.root, "a", "Enter the code").getAttribute("href"), "#/approve");
  assert.equal(byText(ui.root, "a", "Join tokens").getAttribute("href"), "#/join-tokens");
  assert.equal(ui.root.querySelector(".rail-foot [aria-current]").textContent, "Add new");
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".subnav-list a")).map((link) => link.getAttribute("href")), ["#/add", "#/add/server", "#/add/kubernetes", "#/add/database", "#/add/tcp", "#/approve"]);
  assert.equal(ui.server.calls.filter((call) => call.path.startsWith("/v1/admin/")).length, 1);
});

test("the old code entry still works and lives under Add new", async () => {
  ui = await mount(routes(), "#/approve");
  assert.ok(ui.root.querySelector("input.code-input"));
  assert.equal(ui.root.querySelector(".rail-foot [aria-current]").textContent, "Add new");
  assert.equal(ui.root.querySelector(".subnav [aria-current]").textContent, "Enter a server's code");
});

async function startTcpWatch(list) {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  ui = await mount(routes({ "GET /v1/admin/services": () => json(200, { services: list(), next: null }) }), "#/add/tcp");
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  click(byText(ui.root, "button", "I reloaded the agent, start watching"));
  await settle();
}

test("a pending entry with the same name but another address is not taken for the user's own request", async () => {
  let list = [serviceDetail("tcp", { id: "s-other", name: "grafana", state: "pending", address_hint: "192.0.2.99:3000", node: { id: "n-db-01", name: "db-01", active: true, connected: true } })];
  await startTcpWatch(() => list);
  const box = ui.root.querySelector(".wait.stuck");
  assert.ok(box);
  assert.match(box.textContent, /Another request named grafana is waiting, with different details/);
  assert.match(box.textContent, /address 192\.0\.2\.99:3000, not what you entered/);
  assert.equal(byText(box, "a", "Review that request").getAttribute("href"), "#/resources/service/s-other");
  assert.equal(ui.root.querySelector(".wait.found"), null);
  list = [...list, serviceDetail("tcp", { id: "s-mine", name: "grafana", state: "pending", address_hint: "192.0.2.40:3000", node: { id: "n-db-01", name: "db-01", active: true, connected: true } })];
  mock.timers.tick(5000);
  await settle();
  const found = ui.root.querySelector(".wait.found");
  assert.equal(byText(found, "a", "Review and approve grafana").getAttribute("href"), "#/resources/service/s-mine");
});

test("for a database the TLS name must match too", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  const entry = (tls) => serviceDetail("postgres", { id: "s-pg", name: "lk-ru-prod", state: "pending", address_hint: "192.0.2.15:5432", settings: { tls: { ca_file: "/etc/jaunt/pg-ca.pem", server_name: tls }, audit: { queries: "text", max_query_bytes: 4096 } }, node: { id: "n-db-01", name: "db-01", active: true, connected: true } });
  let list = [entry("other-host")];
  ui = await mount(routes({ "GET /v1/admin/services": () => json(200, { services: list, next: null }) }), "#/add/database");
  await chooseAgent();
  type(labelled(DB_FIELDS.name).querySelector("input"), "lk-ru-prod");
  type(labelled(DB_FIELDS.address).querySelector("input"), "192.0.2.15:5432");
  type(labelled(DB_FIELDS.tls).querySelector("input"), "lk-ru-prod-01");
  type(labelled(DB_FIELDS.ca).querySelector("input"), "/etc/jaunt/pg-ca.pem");
  click(byText(ui.root, "button", "I reloaded the agent, start watching"));
  await settle();
  assert.ok(ui.root.querySelector(".wait.stuck"));
  assert.equal(ui.root.querySelector(".wait.found"), null);
  list = [entry("lk-ru-prod-01")];
  mock.timers.tick(5000);
  await settle();
  assert.ok(ui.root.querySelector(".wait.found"));
});

test("changing the address while watching stops the watch", async () => {
  await startTcpWatch(() => []);
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.41:3000");
  assert.match(ui.root.querySelector(".wait").textContent, /The details changed, so watching stopped/);
});

test("the waiting step says when a rejection exists for this name, address and labels, links the rejection, and finds the request once the rejection is forgotten", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  let rejected = [rejectedRow("tcp", { id: "rj-7", rejection_id: "rj-7", name: "grafana", address_hint: "192.0.2.40:3000", labels: { team: "ops" } })];
  let list = [];
  ui = await mount(
    routes({
      "GET /v1/admin/services": () => json(200, { services: list, next: null }),
      "GET /v1/web/resources": (request) => json(200, resourcesAnswer(request.query.get("state") === "rejected" ? rejected : request.query.get("kind") === "server" ? [NODE_ROW] : [])),
    }),
    "#/add/tcp",
  );
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  addLabel("team", "ops");
  click(byText(ui.root, "button", "I reloaded the agent, start watching"));
  await settle();
  const query = ui.server.calls.filter((call) => call.path === "/v1/web/resources" && call.query.get("state") === "rejected")[0].query;
  assert.deepEqual([query.get("kind"), query.get("q")], ["tcp", "grafana"]);
  const box = ui.root.querySelector(".wait.stuck");
  assert.match(box.textContent, /A rejection exists for grafana with this address and these labels on this server\./);
  assert.match(box.textContent, /The settings may differ from what you entered/);
  assert.match(box.textContent, /Forget the rejection and Jaunt asks again/);
  assert.doesNotMatch(box.textContent, /exact configuration/);
  assert.equal(byText(box, "a", "Show the rejection").getAttribute("href"), "#/resources/rejection/rj-7?node=n-db-01");
  rejected = [];
  list = [serviceDetail("tcp", { id: "s-mine", name: "grafana", state: "pending", address_hint: "192.0.2.40:3000", node: { id: "n-db-01", name: "db-01", active: true, connected: true } })];
  mock.timers.tick(5000);
  await settle();
  assert.equal(byText(ui.root.querySelector(".wait.found"), "a", "Review and approve grafana").getAttribute("href"), "#/resources/service/s-mine");
});

test("a rejection of another address, of other labels or on another node is not taken for this configuration", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  const rows = [
    rejectedRow("tcp", { id: "rj-1", rejection_id: "rj-1", name: "grafana", address_hint: "192.0.2.99:3000", labels: { team: "ops" } }),
    rejectedRow("tcp", { id: "rj-2", rejection_id: "rj-2", name: "grafana", address_hint: "192.0.2.40:3000", labels: { team: "other" } }),
    rejectedRow("tcp", { id: "rj-3", rejection_id: "rj-3", name: "grafana", address_hint: "192.0.2.40:3000", labels: { team: "ops" }, host: { id: "n-other", name: "other-01" } }),
  ];
  ui = await mount(routes({ "GET /v1/web/resources": (request) => json(200, resourcesAnswer(request.query.get("state") === "rejected" ? rows : request.query.get("kind") === "server" ? [NODE_ROW] : [])) }), "#/add/tcp");
  await chooseAgent();
  type(labelled("Name people will use").querySelector("input"), "grafana");
  type(labelled("Address the agent connects to").querySelector("input"), "192.0.2.40:3000");
  addLabel("team", "ops");
  click(byText(ui.root, "button", "I reloaded the agent, start watching"));
  await settle();
  assert.equal(ui.root.querySelector(".wait.stuck"), null);
  assert.match(ui.root.querySelector(".wait").textContent, /Waiting for db-01 to announce grafana/);
});
