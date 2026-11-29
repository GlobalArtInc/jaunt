import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { HOSTILE, NOW, TOKEN_ID, joinToken, joinTokenDetail } from "../fixtures.mjs";
import { byText, click, json, mount, settle, signedIn } from "./support.mjs";

let ui = null;
afterEach(() => {
  mock.timers.reset();
  if (ui) {
    ui.stop();
    ui = null;
  }
});

const LIST = "GET /v1/admin/join-tokens";
const KUBE_ID = "81c2aaaa-0000-4000-8000-000000000002";
const REPLACE_ID = "90aaaaaa-0000-4000-8000-000000000003";
const WEB = joinToken({ uses_left: 2 });
const KUBE = joinToken({ id: KUBE_ID, scope: { exact: "kube-staging" }, labels: {}, max_uses: 1, uses_left: 1, expires_at: NOW + 6 * 86400 + 3600, services: [{ kind: "kubernetes", name: "staging", labels: { region: "eu", env: "staging" } }], created_by: "web:u-bob", created_at: NOW - 90000 });
const REPLACE = joinToken({ id: REPLACE_ID, scope: { exact: "build-02" }, labels: { env: "ci" }, max_uses: 1, uses_left: 1, expires_at: NOW + 1200, allow_replace: true });

const listOf = (items) => json(200, { join_tokens: items, next: null });
const routes = (items = [WEB, KUBE, REPLACE], extra = {}) => ({ ...signedIn(), "GET /v1/admin/pending": json(200, { enrolments: 0, services: 0 }), [LIST]: listOf(items), ...extra });
const rowOf = (id) => Array.from(ui.root.querySelectorAll("table.data tbody tr")).find((row) => row.querySelector("th a").textContent === id);
const dialog = () => document.querySelector("[role=dialog]");
const listCalls = () => ui.server.calls.filter((call) => call.method === "GET" && call.path === "/v1/admin/join-tokens");

test("the list shows what a token allows, grants and pre-approves, how many uses are left, when it ends and who made it, and never a secret or a hash", async () => {
  ui = await mount(routes([{ ...WEB, secret: "jt1.must-not-show", secret_hash: "deadbeef" }, KUBE, REPLACE]), "#/join-tokens");
  assert.equal(document.title, "Join tokens · Jaunt");
  assert.match(ui.root.querySelector(".page-head").textContent, /Join tokens\s*3 active/);
  assert.equal(byText(ui.root, "a.btn", "For a server").getAttribute("href"), "#/add/server");
  assert.equal(byText(ui.root, "a.btn", "For a Kubernetes cluster").getAttribute("href"), "#/add/kubernetes");
  assert.equal(listCalls()[0].query.get("state"), "active");
  const web = rowOf("jt-5b0c0a3e");
  assert.match(web.querySelector("td[data-label='For']").textContent, /Names starting with web-/);
  assert.match(web.querySelector("td[data-label='Labels']").textContent, /env: prod.*role: web/);
  assert.match(web.querySelector("td[data-label='Pre-approves']").textContent, /^—$/);
  assert.equal(web.querySelector("td[data-label='Uses left']").textContent, "2 of 3");
  assert.match(web.querySelector("td[data-label='Expires']").textContent, /^in (59 min|1 h)/);
  assert.match(web.querySelector("td[data-label='Created']").textContent, /web:u-alice, 1 min ago/);
  const kube = rowOf("jt-81c2aaaa");
  assert.match(kube.querySelector("td[data-label='For']").textContent, /Exactly kube-staging/);
  assert.equal(kube.querySelector("td[data-label='Pre-approves']").textContent, "kubernetes:staging@env=staging,region=eu");
  assert.match(kube.querySelector("td[data-label='Expires']").textContent, /^in 6 d/);
  assert.match(rowOf("jt-90aaaaaa").querySelector("td[data-label='For']").textContent, /Exactly build-02\s*Can replace/);
  assert.ok(!/must-not-show|deadbeef/.test(ui.root.textContent));
  assert.equal(byText(web, "a", "Details").getAttribute("href"), "#/join-tokens/" + TOKEN_ID);
  assert.equal(web.querySelector("th a").getAttribute("href"), "#/join-tokens/" + TOKEN_ID);
});

test("the three tabs ask for their own state, an unknown state is the active tab, and only active tokens can be revoked", async () => {
  ui = await mount(routes([WEB]), "#/join-tokens");
  const tabs = Array.from(ui.root.querySelectorAll(".tabs a")).map((link) => [link.textContent, link.getAttribute("href"), link.getAttribute("aria-current")]);
  assert.deepEqual(tabs, [["Active", "#/join-tokens", "page"], ["Used up or expired", "#/join-tokens?state=spent", null], ["Revoked", "#/join-tokens?state=revoked", null]]);
  assert.ok(byText(rowOf("jt-5b0c0a3e"), "button", "Revoke…"));
  ui.stop();
  const spent = joinToken({ id: KUBE_ID, state: "spent", uses_left: 0, expires_at: NOW + 60 });
  const expired = joinToken({ id: REPLACE_ID, state: "spent", uses_left: 2, expires_at: NOW - 7200 });
  ui = await mount(routes([spent, expired]), "#/join-tokens?state=spent");
  assert.equal(listCalls()[0].query.get("state"), "spent");
  assert.equal(ui.root.querySelector(".tabs [aria-current]").textContent, "Used up or expired");
  assert.equal(ui.root.querySelector("table.data caption").textContent, "Used up or expired join tokens");
  assert.equal(ui.root.querySelectorAll("table.data tbody button").length, 0);
  assert.match(rowOf("jt-90aaaaaa").querySelector("td[data-label='Expires']").textContent, /2 h ago/);
  ui.stop();
  ui = await mount(routes([joinToken({ state: "revoked", revoked_at: NOW - 5 })]), "#/join-tokens?state=revoked");
  assert.equal(listCalls()[0].query.get("state"), "revoked");
  assert.equal(rowOf("jt-5b0c0a3e").querySelector("td[data-label='Expires']").textContent, "Revoked");
  assert.equal(ui.root.querySelectorAll("table.data tbody button").length, 0);
  ui.stop();
  ui = await mount(routes([]), "#/join-tokens?state=bogus");
  assert.equal(listCalls()[0].query.get("state"), "active");
  assert.match(ui.main().textContent, /No active join token/);
});

test("the revoke dialog names the token and says truthfully what revoking does and does not do", async () => {
  ui = await mount(routes(), "#/join-tokens");
  click(byText(rowOf("jt-5b0c0a3e"), "button", "Revoke…"));
  assert.match(dialog().querySelector("h2").textContent, /Revoke the join token jt-5b0c0a3e\?/);
  const facts = dialog().querySelector("dl").textContent;
  assert.match(facts, /ForNames starting with web-/);
  assert.match(facts, /Uses left2 of 3/);
  const text = dialog().textContent;
  assert.match(text, /No new server or cluster can enrol with it\. The 2 remaining uses are lost\./);
  assert.match(text, /Nodes and services that already enrolled with it stay as they are\. Revoking does not remove them\./);
  assert.match(text, /An enrolment that already started with this token and has not collected its certificates is not stopped either\./);
  assert.match(text, /Revoking again is harmless/);
  assert.doesNotMatch(text, /refused/i);
  assert.doesNotMatch(text, /Services that the token already approved/);
  assert.equal(document.activeElement, byText(dialog(), "button", "Keep the token"));
  click(byText(dialog(), "button", "Keep the token"));
  assert.equal(ui.server.calls.filter((call) => call.method === "DELETE").length, 0);
  click(byText(rowOf("jt-81c2aaaa"), "button", "Revoke…"));
  assert.match(dialog().textContent, /Services that the token already approved stay approved\./);
});

test("revoking sends one DELETE with the guard header, says so and shows the list again", async () => {
  let items = [WEB, KUBE];
  ui = await mount(
    routes(undefined, {
      [LIST]: () => listOf(items),
      ["DELETE /v1/admin/join-tokens/" + TOKEN_ID]: () => {
        items = [KUBE];
        return json(204, undefined);
      },
    }),
    "#/join-tokens",
  );
  click(byText(rowOf("jt-5b0c0a3e"), "button", "Revoke…"));
  click(byText(dialog(), "button", "Revoke jt-5b0c0a3e"));
  await settle();
  const deletes = ui.server.calls.filter((call) => call.method === "DELETE");
  assert.equal(deletes.length, 1);
  assert.equal(deletes[0].path, "/v1/admin/join-tokens/" + TOKEN_ID);
  assert.equal(deletes[0].headers["x-jaunt-csrf"], "csrf-token-one");
  assert.equal(dialog(), null);
  assert.match(ui.main().textContent, /jt-5b0c0a3e was revoked\./);
  assert.equal(rowOf("jt-5b0c0a3e"), undefined);
  assert.ok(rowOf("jt-81c2aaaa"));
});

test("a token that is gone, a server error and a rate limit each leave the dialog open with a plain message", async () => {
  ui = await mount(routes([WEB], { ["DELETE /v1/admin/join-tokens/" + TOKEN_ID]: json(404, { error: "not_found" }) }), "#/join-tokens");
  click(byText(rowOf("jt-5b0c0a3e"), "button", "Revoke…"));
  click(byText(dialog(), "button", "Revoke jt-5b0c0a3e"));
  await settle();
  assert.match(dialog().textContent, /This token does not exist any more\./);
  ui.stop();
  ui = await mount(routes([WEB], { ["DELETE /v1/admin/join-tokens/" + TOKEN_ID]: json(500, { error: "internal" }) }), "#/join-tokens");
  click(byText(rowOf("jt-5b0c0a3e"), "button", "Revoke…"));
  click(byText(dialog(), "button", "Revoke jt-5b0c0a3e"));
  await settle();
  assert.match(dialog().textContent, /The server failed to complete the request/);
  ui.stop();
  mock.timers.enable({ apis: ["setInterval"] });
  ui = await mount(routes([WEB], { ["DELETE /v1/admin/join-tokens/" + TOKEN_ID]: json(429, { error: "too_many_requests", retry_after: 2 }, { "Retry-After": "2" }) }), "#/join-tokens");
  click(byText(rowOf("jt-5b0c0a3e"), "button", "Revoke…"));
  const confirm = byText(dialog(), "button", "Revoke jt-5b0c0a3e");
  click(confirm);
  await settle();
  assert.equal(confirm.disabled, true);
  mock.timers.tick(2000);
  assert.equal(confirm.disabled, false);
});

test("an empty tab and a failed load say so", async () => {
  ui = await mount(routes([]), "#/join-tokens");
  assert.match(ui.main().textContent, /No active join token/);
  assert.match(ui.main().textContent, /Create one for a server or for a Kubernetes cluster/);
  ui.stop();
  ui = await mount(routes([], { [LIST]: json(500, { error: "internal" }) }), "#/join-tokens");
  assert.match(ui.main().textContent, /The join tokens could not be loaded/);
  assert.ok(byText(ui.root, "button", "Try again"));
});

test("the detail page shows the token, the nodes enrolled with it and what revoking leaves alone", async () => {
  const nodes = [{ id: "n-web-01", name: "web-01", state: "active", created_at: NOW - 600 }, { id: "n-web-02", name: "web-02", state: "removed", created_at: NOW - 300 }];
  ui = await mount(routes([], { ["GET /v1/admin/join-tokens/" + TOKEN_ID]: json(200, { ...joinTokenDetail({ uses_left: 1 }, nodes), nodes_truncated: true, secret_hash: "deadbeef" }) }), "#/join-tokens/" + TOKEN_ID);
  assert.equal(document.title, "jt-5b0c0a3e · Jaunt");
  const facts = ui.root.querySelector(".panel.facts-wide").textContent;
  assert.match(facts, new RegExp(TOKEN_ID));
  assert.match(facts, /StateActive/);
  assert.match(facts, /ForNames starting with web-/);
  assert.match(facts, /Uses left1 of 3/);
  assert.match(facts, /Created by\s*web:u-alice/);
  assert.match(facts, /The token itself was shown once, when it was created/);
  const names = Array.from(ui.root.querySelectorAll("table.data tbody th a")).map((link) => [link.textContent, link.getAttribute("href")]);
  assert.deepEqual(names, [["web-01", "#/resources/server/n-web-01"], ["web-02", "#/resources/server/n-web-02"]]);
  assert.match(ui.main().textContent, /Only the first 500 nodes are listed/);
  assert.match(ui.main().textContent, /Revoking the token does not remove these nodes/);
  assert.ok(!/deadbeef/.test(ui.root.textContent));
  assert.ok(byText(ui.root, "button", "Revoke…"));
  assert.equal(byText(ui.root, "a", "Join tokens").getAttribute("href"), "#/join-tokens");
});

test("a token with nothing enrolled says so; a revoked one has no revoke button and shows when it was revoked", async () => {
  ui = await mount(routes([], { ["GET /v1/admin/join-tokens/" + TOKEN_ID]: json(200, joinTokenDetail({ state: "revoked", revoked_at: NOW - 60 })) }), "#/join-tokens/" + TOKEN_ID);
  assert.match(ui.main().textContent, /Nothing has enrolled with this token yet/);
  assert.match(ui.root.querySelector(".page-head").textContent, /Revoked/);
  assert.equal(byText(ui.root, "button", "Revoke…"), undefined);
  assert.match(ui.root.querySelector(".panel.facts-wide").textContent, /Revoked\d+ \w+ \d{4}/);
});

test("revoking on the detail page returns to the page with the state changed", async () => {
  let revoked = false;
  ui = await mount(
    routes([], {
      ["GET /v1/admin/join-tokens/" + TOKEN_ID]: () => json(200, joinTokenDetail(revoked ? { state: "revoked", revoked_at: NOW } : {})),
      ["DELETE /v1/admin/join-tokens/" + TOKEN_ID]: () => {
        revoked = true;
        return json(204, undefined);
      },
    }),
    "#/join-tokens/" + TOKEN_ID,
  );
  click(byText(ui.root, "button", "Revoke…"));
  click(byText(dialog(), "button", "Revoke jt-5b0c0a3e"));
  await settle();
  assert.match(ui.main().textContent, /jt-5b0c0a3e was revoked\./);
  assert.match(ui.root.querySelector(".page-head").textContent, /Revoked/);
  assert.equal(byText(ui.root, "button", "Revoke…"), undefined);
});

test("an identifier that is not one, or an unknown token, is a not-found page and asks nothing for the first", async () => {
  ui = await mount(routes(), "#/join-tokens/..%2Fadmin");
  assert.match(ui.main().textContent, /Not found/);
  assert.equal(ui.server.calls.filter((call) => call.path.startsWith("/v1/admin/join-tokens")).length, 0);
  ui.stop();
  ui = await mount(routes([], { ["GET /v1/admin/join-tokens/" + TOKEN_ID]: json(404, { error: "not_found" }) }), "#/join-tokens/" + TOKEN_ID);
  assert.match(ui.main().textContent, /Not found/);
});

test("names, labels and services from the server stay text; entries of the wrong shape are counted", async () => {
  const hostile = joinToken({ id: "evil-1", scope: { prefix: HOSTILE.tag }, labels: { [HOSTILE.quote]: HOSTILE.control }, services: [{ kind: "kubernetes", name: HOSTILE.rtl, labels: { x: HOSTILE.link } }], created_by: HOSTILE.long });
  ui = await mount(routes([hostile, { id: 5 }, { id: "ok-1" }]), "#/join-tokens");
  assert.equal(window.__pwned, undefined);
  assert.equal(ui.root.querySelector("table img"), null);
  assert.equal(ui.root.querySelector("table script"), null);
  const row = ui.root.querySelector("table.data tbody tr");
  assert.ok(row.textContent.includes("<img src=x"));
  assert.ok(!/[‮\u0007\u001b]/.test(ui.root.textContent));
  assert.ok(row.textContent.length < 5000);
  for (const link of ui.root.querySelectorAll("main a[href]")) assert.match(link.getAttribute("href"), /^#\//);
  assert.match(ui.main().textContent, /2 entries could not be shown/);
  ui.stop();
  ui = await mount(routes([], { ["GET /v1/admin/join-tokens/evil-1"]: json(200, joinTokenDetail({ id: "evil-1", scope: { exact: HOSTILE.tag } }, [{ id: "n-1", name: HOSTILE.tag, state: HOSTILE.quote, created_at: NOW }])) }), "#/join-tokens/evil-1");
  assert.equal(window.__pwned, undefined);
  assert.equal(ui.root.querySelector("main img"), null);
});
