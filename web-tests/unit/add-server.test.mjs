import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { ADD_CONFIG, NOW, SECRET, TOKEN_ID, joinTokenCreated, joinTokenDetail, resourceRow, resourcesAnswer } from "../fixtures.mjs";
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
const DETAIL = "GET " + TOKENS + "/" + TOKEN_ID;
const created = (overrides) => json(201, joinTokenCreated(overrides));

function routes(extra = {}) {
  return {
    ...signedIn(),
    "GET /v1/web/add-config": json(200, ADD_CONFIG),
    "POST /v1/admin/join-tokens": created(),
    [DETAIL]: json(200, joinTokenDetail()),
    "GET /v1/web/resources": json(200, resourcesAnswer([])),
    ...extra,
  };
}

const control = (label) => ui.root.querySelector(`[aria-label="${label}"]`);
const posts = () => ui.server.calls.filter((call) => call.method === "POST" && call.path === TOKENS);
const form = () => ui.root.querySelector("form");

function addLabel(key, value) {
  const addRow = ui.root.querySelector(".label-rows").nextElementSibling;
  const inputs = addRow.querySelectorAll("input");
  type(inputs[0], key);
  type(inputs[1], value);
  click(byText(addRow, "button", "Add"));
}

async function createToken({ prefix = "web-", labels = { env: "prod" } } = {}) {
  type(control("Name prefix"), prefix);
  for (const [key, value] of Object.entries(labels)) addLabel(key, value);
  submit(form());
  await settle();
}

const secretText = () => ui.root.querySelector(".secret").textContent;
const snippets = () => Array.from(ui.root.querySelectorAll(".snippet")).map((node) => node.querySelector("code").textContent);

test("the server page is a three-step guide with the code path as the alternative", async () => {
  ui = await mount(routes(), "#/add/server");
  assert.equal(document.title, "Add a server · Jaunt");
  assert.deepEqual(Array.from(ui.root.querySelectorAll(".guide-step h2")).map((node) => node.textContent.replace(/^Step \d of \d[^:]*: /, "")), ["Create a join token", "Install the agent and enrol", "Wait for the server"]);
  assert.equal(ui.root.querySelector(".guide-step.current .guide-num").textContent, "1");
  assert.equal(byText(ui.root, "a.btn", "I already ran enroll on the server").getAttribute("href"), "#/approve");
  assert.match(ui.main().textContent, /The commands appear here once the token exists/);
  assert.equal(ui.root.querySelector(".subnav [aria-current]").textContent, "Server");
});

test("nothing is sent until the form is valid, and the first problem takes the focus", async () => {
  ui = await mount(routes(), "#/add/server");
  submit(form());
  await settle();
  assert.equal(posts().length, 0);
  assert.match(ui.main().textContent, /Type the name prefix/);
  assert.equal(document.activeElement, control("Name prefix"));
  type(control("Name prefix"), "Web_");
  submit(form());
  assert.match(ui.main().textContent, /Use lower-case letters, digits and dashes, starting with a letter or digit/);
  type(control("Name prefix"), "web-");
  addLabel("name", "x");
  submit(form());
  assert.match(ui.main().textContent, /The label key name is reserved/);
  assert.equal(posts().length, 0);
  ui.root.querySelector(".label-rows").nextElementSibling.querySelectorAll("input").forEach((input) => type(input, ""));
  ui.root.querySelectorAll(".label-row").forEach((row) => {
    const remove = row.querySelector("button[aria-label^='Remove label']");
    if (remove) click(remove);
  });
  for (const bad of ["0", "1001", "2.5", "x"]) {
    type(ui.root.querySelector("input[type=number]"), bad);
    submit(form());
    assert.match(ui.main().textContent, /Use a whole number from 1 to 1000/, bad);
  }
  assert.equal(posts().length, 0);
});

test("the token request carries the scope, labels, uses, lifetime and replace flag as entered", async () => {
  ui = await mount(routes(), "#/add/server");
  type(control("Name prefix"), "web-");
  addLabel("env", "prod");
  addLabel("role", "web");
  type(ui.root.querySelector("input[type=number]"), "3");
  const ttl = ui.root.querySelector("select");
  ttl.value = "604800";
  click(ui.root.querySelector("input[type=checkbox]"));
  submit(form());
  await settle();
  assert.equal(posts().length, 1);
  assert.deepEqual(posts()[0].body, { scope: { prefix: "web-" }, labels: { env: "prod", role: "web" }, uses: 3, ttl_secs: 604800, allow_replace: true });
  assert.equal(posts()[0].headers["x-jaunt-csrf"], "csrf-token-one");
  ui.stop();
  ui = await mount(routes(), "#/add/server");
  click(ui.root.querySelector("input[type=radio]"));
  type(control("Exact server name"), "web-03");
  submit(form());
  await settle();
  assert.deepEqual(posts()[0].body.scope, { exact: "web-03" });
  assert.deepEqual(posts()[0].body, { scope: { exact: "web-03" }, labels: {}, uses: 1, ttl_secs: 3600, allow_replace: false });
});

test("after creation the summary, the commands and the waiting step appear, and the token is in none of the commands", async () => {
  ui = await mount(routes(), "#/add/server");
  await createToken();
  assert.match(ui.root.querySelector(".guide-summary").textContent, /jt-5b0c0a3e/);
  assert.match(ui.root.querySelector(".guide-summary").textContent, /Names starting with web-/);
  assert.match(ui.root.querySelector(".guide-summary").textContent, /env: prod/);
  assert.equal(ui.root.querySelector(".guide-summary a").getAttribute("href"), "#/join-tokens/" + TOKEN_ID);
  const [file, enrol] = snippets();
  assert.equal(file, "sudo sh -c 'umask 077 && cat > /root/jaunt-join-token'");
  assert.match(enrol, /--server https:\/\/jaunt\.example\.com \\/);
  assert.match(enrol, /--name web-01 \\/);
  assert.match(enrol, /--labels env=prod,role=web \\/);
  assert.match(enrol, /--ca-pin sha256:[0-9a-f]{64} \\/);
  assert.match(enrol, /--token-file \/root\/jaunt-join-token/);
  assert.match(enrol, /sudo rm -- \/root\/jaunt-join-token$/);
  for (const text of snippets()) assert.ok(!text.includes(SECRET) && !text.includes("jt1."));
  assert.match(ui.main().textContent, /This is the only time the token is shown/);
  assert.match(ui.main().textContent, /Anyone who has it can enrol up to 3 servers named web-… for the next/);
  assert.match(ui.main().textContent, /never part of a command line/);
  assert.match(ui.main().textContent, /Waiting for a server to enrol with jt-5b0c0a3e/);
  const name = ui.root.querySelector(".guide-step.current input[type=text]");
  type(name, "web-17");
  assert.match(snippets()[1], /--name web-17 \\/);
  type(name, "db-01");
  assert.match(ui.main().textContent, /The name must start with web- and use lower-case letters, digits and dashes/);
  assert.equal(ui.root.querySelectorAll(".snippet-body")[1].hidden, true);
  assert.equal(ui.root.querySelectorAll(".snippet .btn")[1].disabled, true);
});

test("an exact token fixes the name in the command", async () => {
  ui = await mount(routes({ "POST /v1/admin/join-tokens": created({ scope: { exact: "web-03" }, labels: {}, max_uses: 1, uses_left: 1 }) }), "#/add/server");
  click(ui.root.querySelector("input[type=radio]"));
  type(control("Exact server name"), "web-03");
  submit(form());
  await settle();
  assert.match(snippets()[1], /--name web-03 \\/);
  assert.ok(!snippets()[1].includes("--labels"));
  assert.equal(ui.root.querySelector(".guide-step.current input[type=text]"), null);
});

test("the secret is masked, shown on request, copied on request and never part of the page text until shown", async () => {
  const written = [];
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async (text) => written.push(text) } } });
  ui = await mount(routes(), "#/add/server");
  await createToken();
  assert.match(secretText(), /^jt1\.•+$/);
  assert.ok(!document.documentElement.outerHTML.includes(SECRET));
  assert.equal(ui.root.querySelector(".secret").getAttribute("aria-label"), "join token, hidden");
  click(byText(ui.root, "button", "Show the token"));
  assert.equal(secretText(), SECRET);
  assert.equal(byText(ui.root, "button", "Hide the token").getAttribute("aria-pressed"), "true");
  click(byText(ui.root, "button", "Hide the token"));
  assert.match(secretText(), /^jt1\.•+$/);
  click(byText(ui.root, "button", "Copy the token"));
  await settle();
  assert.deepEqual(written, [SECRET]);
  assert.match(ui.root.querySelector(".secret-box [role=status]").textContent, /Token copied/);
  assert.equal(byText(ui.root, "a", "Revoke…").getAttribute("href"), "#/join-tokens/" + TOKEN_ID);
});

test("when the browser refuses the clipboard the token is shown to copy by hand, not put into a dialog", async () => {
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async () => { throw new Error("denied"); } } } });
  ui = await mount(routes(), "#/add/server");
  await createToken();
  click(byText(ui.root, "button", "Copy the token"));
  await settle();
  assert.equal(secretText(), SECRET);
  assert.equal(document.querySelector("[role=dialog]"), null);
  assert.match(ui.root.querySelector(".secret-box [role=status]").textContent, /did not allow copying/);
});

test("the secret is gone from the page, the address, the history and the storage when the user leaves the step", async () => {
  ui = await mount(routes(), "#/add/server");
  await createToken();
  click(byText(ui.root, "button", "Show the token"));
  assert.equal(secretText(), SECRET);
  assert.ok(!window.location.href.includes("jt1") && !window.location.href.includes(SECRET));
  assert.equal(window.history.state, null);
  assert.equal(window.localStorage.length, 0);
  assert.equal(window.sessionStorage.length, 0);
  for (const call of ui.server.calls) assert.ok(!call.url.includes(SECRET), call.url);
  window.location.hash = "#/join-tokens";
  await settle();
  assert.ok(!document.documentElement.outerHTML.includes(SECRET));
  window.history.back();
  await settle();
  assert.ok(!document.documentElement.outerHTML.includes(SECRET));
  assert.equal(ui.root.querySelector(".secret"), null);
  assert.equal(window.localStorage.length, 0);
});

test("the answer of the server is checked: a secret of the wrong shape is never shown", async () => {
  ui = await mount(routes({ "POST /v1/admin/join-tokens": json(201, { ...joinTokenCreated(), secret: "jt1.short;rm -rf /" }) }), "#/add/server");
  await createToken();
  assert.equal(ui.root.querySelector(".secret"), null);
  assert.match(ui.main().textContent, /the answer could not be read, so it cannot be shown/);
  assert.ok(!document.documentElement.outerHTML.includes("rm -rf"));
});

test("errors of the join-token route have readable messages and none leaves a half-built page", async () => {
  const cases = [
    [json(422, { error: "invalid_prefix" }), /The server refused the prefix/],
    [json(422, { error: "invalid_labels" }), /The server refused the labels/],
    [json(422, { error: "invalid_uses" }), /The number of uses must be between 1 and 1000/],
    [json(422, { error: "invalid_ttl" }), /The lifetime must be between 1 second and 7 days/],
    [json(409, { error: "too_many_tokens" }), /You already hold 50 live join tokens/],
    [json(409, { error: "too_many_server_tokens" }), /The server holds the most live join tokens it allows/],
    [json(422, { error: "something_new" }), /The server did not accept the request\. Nothing was created/],
    [json(403, { error: "forbidden" }), /The server refused this request/],
    [json(500, { error: "internal" }), /The server did not answer properly\. If the token was created, it is listed under Join tokens/],
    [json(502, { error: "bad_gateway" }), /If the token was created, it is listed under Join tokens/],
    [json(408, { error: "timeout" }), /If the token was created, it is listed under Join tokens/],
  ];
  for (const [reply, pattern] of cases) {
    ui = await mount(routes({ "POST /v1/admin/join-tokens": reply }), "#/add/server");
    await createToken();
    assert.match(ui.main().textContent, pattern, JSON.stringify(reply.body));
    assert.equal(ui.root.querySelector(".secret"), null);
    assert.equal(byText(ui.root, "button", "Create token").disabled, false);
    ui.stop();
  }
});

test("a rate limit holds the button for the time the server names, then frees it", async () => {
  mock.timers.enable({ apis: ["setInterval"] });
  ui = await mount(routes({ "POST /v1/admin/join-tokens": json(429, { error: "too_many_requests", retry_after: 3 }, { "Retry-After": "3" }) }), "#/add/server");
  await createToken();
  const button = byText(ui.root, "button", "Create token");
  assert.equal(button.disabled, true);
  assert.match(ui.main().textContent, /Too many requests\. Try again in 3 s/);
  submit(form());
  await settle();
  assert.equal(posts().length, 1);
  mock.timers.tick(1000);
  assert.match(ui.main().textContent, /Try again in 2 s/);
  mock.timers.tick(2000);
  assert.equal(button.disabled, false);
});

test("a network failure says the token may exist and where to revoke it", async () => {
  ui = await mount(routes({ "POST /v1/admin/join-tokens": () => Promise.reject(new TypeError("offline")) }), "#/add/server");
  type(control("Name prefix"), "web-");
  const original = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    if ((init.method || "GET") === "POST") throw new TypeError("offline");
    return original(input, init);
  };
  submit(form());
  await settle();
  assert.match(ui.main().textContent, /If the token was created, it is listed under Join tokens/);
});

test("hostile text from the console configuration never reaches a command: no command is shown, copying is off", async () => {
  for (const bad of [{ server: "https://x.example.com;rm -rf /" }, { ca_pin: "sha256:zz'; id #" }, { server: "http://jaunt.example.com" }]) {
    ui = await mount(routes({ "GET /v1/web/add-config": json(200, { ...ADD_CONFIG, ...bad }) }), "#/add/server");
    await createToken();
    assert.match(ui.main().textContent, /No command can be shown/);
    assert.equal(ui.root.querySelectorAll(".snippet-body")[1].hidden, true);
    assert.ok(!ui.root.textContent.includes("rm -rf") && !ui.root.textContent.includes("id #"));
    ui.stop();
  }
});

test("without the address and the CA pin nothing is created and the page offers to try again", async () => {
  ui = await mount(routes({ "GET /v1/web/add-config": json(500, { error: "internal" }) }), "#/add/server");
  assert.match(ui.main().textContent, /could not read the server address and the CA pin/);
  assert.equal(form(), null);
  assert.ok(byText(ui.root, "button", "Try again"));
  assert.equal(posts().length, 0);
});

test("the wait step checks the token every 5 seconds, tells enrolled from connected, and offers to keep waiting", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  const node = { id: "n-new", name: "web-01", state: "active", created_at: NOW + 10 };
  let nodes = [];
  let state = "offline";
  ui = await mount(
    routes({
      [DETAIL]: () => json(200, joinTokenDetail({ uses_left: nodes.length === 0 ? 3 : 2 }, nodes)),
      "GET /v1/web/resources": () => json(200, resourcesAnswer([resourceRow({ id: "n-new", name: "web-01", state })])),
    }),
    "#/add/server",
  );
  await createToken();
  const detailCalls = () => ui.server.calls.filter((call) => call.path === TOKENS + "/" + TOKEN_ID).length;
  assert.equal(detailCalls(), 1);
  assert.match(ui.root.querySelector(".wait").textContent, /Waiting for a server to enrol with jt-5b0c0a3e/);
  mock.timers.tick(5000);
  await settle();
  assert.equal(detailCalls(), 2);
  nodes = [node];
  mock.timers.tick(5000);
  await settle();
  assert.match(ui.root.querySelector(".wait.stuck").textContent, /web-01 enrolled but has not connected yet/);
  assert.match(ui.root.querySelector(".wait.stuck").textContent, /sudo systemctl start jaunt-agent/);
  state = "connected";
  mock.timers.tick(5000);
  await settle();
  const found = ui.root.querySelector(".wait.found");
  assert.match(found.textContent, /web-01 enrolled and connected\./);
  assert.match(found.textContent, /Labels env: prod, role: web\. 2 uses of jt-5b0c0a3e are left\./);
  assert.equal(byText(found, "a", "Open web-01").getAttribute("href"), "#/resources/server/n-new");
  const before = detailCalls();
  mock.timers.tick(30_000);
  await settle();
  assert.equal(detailCalls(), before);
  click(byText(found, "button", "Keep waiting for more"));
  await settle();
  assert.equal(detailCalls(), before + 1);
  assert.match(ui.root.querySelector(".wait").textContent, /Waiting for a server to enrol/);
  assert.ok(!ui.root.querySelector(".wait.found"));
});

test("the wait step stops after 15 minutes and offers to look again", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  ui = await mount(routes(), "#/add/server");
  await createToken();
  for (let step = 0; step < 181; step += 1) {
    mock.timers.tick(5000);
    await settle(2);
  }
  assert.match(ui.root.querySelector(".wait.stuck").textContent, /Stopped looking/);
  const calls = ui.server.calls.filter((call) => call.path === TOKENS + "/" + TOKEN_ID).length;
  assert.ok(calls >= 170 && calls <= 182, String(calls));
  click(byText(ui.root, "button", "Look again"));
  await settle();
  assert.equal(ui.server.calls.filter((call) => call.path === TOKENS + "/" + TOKEN_ID).length, calls + 1);
});

test("the wait step asks nothing while the tab is hidden", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  ui = await mount(routes(), "#/add/server");
  await createToken();
  setHidden(true);
  document.dispatchEvent(new window.Event("visibilitychange"));
  const before = ui.server.calls.length;
  mock.timers.tick(60_000);
  await settle();
  assert.equal(ui.server.calls.length, before);
  assert.match(ui.root.querySelector(".wait").textContent, /Checking is paused while this tab is hidden/);
  setHidden(false);
  document.dispatchEvent(new window.Event("visibilitychange"));
  await settle();
  assert.ok(ui.server.calls.length > before);
});

test("leaving the page stops the checks", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  ui = await mount(routes(), "#/add/server");
  await createToken();
  window.location.hash = "#/join-tokens";
  await settle();
  const before = ui.server.calls.filter((call) => call.path === TOKENS + "/" + TOKEN_ID).length;
  mock.timers.tick(60_000);
  await settle();
  assert.equal(ui.server.calls.filter((call) => call.path === TOKENS + "/" + TOKEN_ID).length, before);
});

test("the pages need nodes.approve: others get the not-allowed page and no admin request", async () => {
  for (const hash of ["#/add", "#/add/server", "#/add/kubernetes", "#/add/database", "#/add/tcp", "#/approvals", "#/join-tokens", "#/join-tokens/" + TOKEN_ID]) {
    ui = await mount(signedIn(["sessions.read"]), hash);
    assert.match(ui.main().textContent, /Not allowed/, hash);
    assert.match(ui.main().textContent, /nodes\.approve/, hash);
    assert.deepEqual(ui.server.calls.filter((call) => /^\/v1\/(admin|web\/add-config|web\/resources)/.test(call.path)), [], hash);
    assert.equal(ui.root.querySelector(".rail-foot").children.length, 0);
    ui.stop();
  }
});

test("after the token is created the focus moves into step 2, to its heading", async () => {
  ui = await mount(routes(), "#/add/server");
  await createToken();
  const step = ui.root.querySelectorAll(".guide-step")[1];
  assert.ok(step.contains(document.activeElement));
  assert.equal(document.activeElement.tagName, "H2");
  assert.equal(step.getAttribute("aria-current"), "step");
});

test("a poll tick in the same phase leaves the live region alone and moves only the caption", async () => {
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: NOW * 1000 });
  ui = await mount(routes(), "#/add/server");
  await createToken();
  const live = () => ui.root.querySelector(".wait [role=status]");
  const caption = () => ui.root.querySelector(".wait-meta").textContent;
  const first = live().innerHTML;
  const before = caption();
  assert.match(before, /Last checked/);
  mock.timers.tick(5000);
  await settle();
  assert.equal(live().innerHTML, first);
  assert.notEqual(caption(), before);
  assert.ok(!live().textContent.includes("Last checked"));
});

test("a 502 warns that a token may exist before the retry, and the retry makes a second token", async () => {
  let attempt = 0;
  ui = await mount(routes({ "POST /v1/admin/join-tokens": () => (++attempt === 1 ? json(502, { error: "bad_gateway" }) : created()) }), "#/add/server");
  await createToken();
  assert.equal(posts().length, 1);
  assert.match(ui.main().textContent, /If the token was created, it is listed under Join tokens: revoke it there/);
  assert.equal(ui.root.querySelector(".secret"), null);
  submit(form());
  await settle();
  assert.equal(posts().length, 2);
  assert.ok(ui.root.querySelector(".secret"));
});

test("an allow-replace token adds --replace to the enrol command, and a plain one does not", async () => {
  ui = await mount(routes({ "POST /v1/admin/join-tokens": created({ allow_replace: true }) }), "#/add/server");
  type(control("Name prefix"), "web-");
  click(ui.root.querySelector("input[type=checkbox]"));
  submit(form());
  await settle();
  assert.match(snippets()[1], /  --replace \\\n  --ca-pin/);
  ui.stop();
  ui = await mount(routes(), "#/add/server");
  await createToken();
  assert.ok(!snippets()[1].includes("--replace"));
});

test("two submits before the answer make one request", async () => {
  let release = null;
  ui = await mount(routes({ "POST /v1/admin/join-tokens": () => new Promise((resolve) => { release = () => resolve(created()); }) }), "#/add/server");
  type(control("Name prefix"), "web-");
  submit(form());
  submit(form());
  await settle();
  assert.equal(posts().length, 1);
  release();
  await settle();
  assert.equal(posts().length, 1);
  assert.ok(ui.root.querySelector(".secret"));
});

test("a Copy button held after leaving the page writes nothing, and the page says the token may need revoking", async () => {
  const written = [];
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async (text) => written.push(text) } } });
  ui = await mount(routes(), "#/add/server");
  await createToken();
  assert.match(ui.main().textContent, /The token exists as soon as you press Create\. If you leave this page without copying it, revoke it in Join tokens/);
  const copy = byText(ui.root, "button", "Copy the token");
  const show = byText(ui.root, "button", "Show the token");
  window.location.hash = "#/join-tokens";
  await settle();
  click(copy);
  click(show);
  await settle();
  assert.deepEqual(written, []);
  assert.ok(!document.documentElement.outerHTML.includes(SECRET));
});

test("the token never reaches the console", async () => {
  const seen = [];
  const originals = {};
  for (const method of ["log", "info", "warn", "error", "debug", "trace"]) {
    originals[method] = console[method];
    console[method] = (...args) => seen.push(args.map(String).join(" "));
  }
  try {
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async () => {} } } });
    ui = await mount(routes(), "#/add/server");
    await createToken();
    click(byText(ui.root, "button", "Show the token"));
    click(byText(ui.root, "button", "Copy the token"));
    await settle();
  } finally {
    Object.assign(console, originals);
  }
  assert.ok(seen.every((line) => !line.includes(SECRET)), seen.join("\n"));
});

test("leaving during a rate limit hold clears the countdown", async () => {
  mock.timers.enable({ apis: ["setInterval"] });
  const live = new Set();
  const setReal = globalThis.setInterval;
  const clearReal = globalThis.clearInterval;
  globalThis.setInterval = (fn, ms, ...rest) => {
    const id = setReal(fn, ms, ...rest);
    if (ms === 1000) live.add(id);
    return id;
  };
  globalThis.clearInterval = (id) => {
    live.delete(id);
    return clearReal(id);
  };
  try {
    ui = await mount(routes({ "POST /v1/admin/join-tokens": json(429, { error: "too_many_requests", retry_after: 30 }, { "Retry-After": "30" }) }), "#/add/server");
    await createToken();
    assert.equal(live.size, 1);
    window.location.hash = "#/join-tokens";
    await settle();
    assert.equal(live.size, 0);
  } finally {
    globalThis.setInterval = setReal;
    globalThis.clearInterval = clearReal;
  }
});
