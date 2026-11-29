import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";

import { installDom } from "./support.mjs";

const JS = "../../crates/jaunt-web/assets/assets/";

test("query strings encode separators, fragments and unicode so every value round-trips", async () => {
  installDom();
  const { queryString } = await import(JS + "js/api.js");
  const values = { label: ["env:prod", "k:v&x=1"], q: "a#b c", user: "jürgen@example.com", skip: "", none: null, gone: undefined, limit: 50 };
  const text = queryString(values);
  assert.ok(!text.includes("#") && !text.includes(" ") && !text.slice(1).includes("?"));
  const parsed = new URLSearchParams(text);
  assert.deepEqual(parsed.getAll("label"), ["env:prod", "k:v&x=1"]);
  assert.equal(parsed.get("q"), "a#b c");
  assert.equal(parsed.get("user"), "jürgen@example.com");
  assert.equal(parsed.get("limit"), "50");
  assert.equal(parsed.has("skip") || parsed.has("none") || parsed.has("gone"), false);
  assert.equal(queryString({}), "");
});

test("the theme setting takes auto, light and dark, persists the choice and the early script restores it", async () => {
  const dom = installDom();
  const { setTheme, currentTheme } = await import(JS + "js/theme.js");
  assert.equal(currentTheme(), "auto");
  assert.equal(setTheme("light"), "light");
  assert.equal(window.localStorage.getItem("jaunt-theme"), "light");
  assert.equal(setTheme("dark"), "dark");
  assert.equal(window.localStorage.getItem("jaunt-theme"), "dark");
  document.documentElement.removeAttribute("data-theme");
  window.eval(await readFile(new URL(JS + "theme-init.js", import.meta.url), "utf8"));
  assert.equal(document.documentElement.getAttribute("data-theme"), "dark");
  assert.equal(setTheme("auto"), "auto");
  assert.equal(setTheme("<bad>"), "auto");
  assert.equal(window.localStorage.getItem("jaunt-theme"), null);
  assert.equal(document.documentElement.hasAttribute("data-theme"), false);
  window.localStorage.setItem("jaunt-theme", "<script>");
  window.eval(await readFile(new URL(JS + "theme-init.js", import.meta.url), "utf8"));
  assert.equal(document.documentElement.hasAttribute("data-theme"), false);
  dom.window.close();
});

test("every error code the resource routes can answer has a readable message, and a 429 names the wait", async () => {
  installDom();
  const { genericMessage } = await import(JS + "js/errors.js");
  const { S } = await import(JS + "js/strings.js");
  const answers = [
    [409, "node_not_active", /node of this service is no longer active/],
    [409, "service_name_taken", /Another node already serves/],
    [409, "service_pending", /still waiting/],
    [409, "service_approved", /already approved/],
    [409, "service_removed", /already rejected or removed/],
    [422, "invalid_labels", /did not accept these labels/],
    [422, "invalid_kind", /kind is not valid/],
    [422, "invalid_name", /name is not valid/],
    [422, "invalid_state", /state filter is not valid/],
    [422, "invalid_label", /key:value/],
    [422, "invalid_prefix", /prefix is not valid/],
    [422, "invalid_limit", /page size is not valid/],
    [422, "invalid_node_id", /node identifier/],
    [422, "invalid_service_id", /service identifier/],
    [400, "invalid_request", /did not understand/],
  ];
  for (const [status, code, pattern] of answers) {
    assert.match(genericMessage({ status, code }), pattern, code);
  }
  assert.equal(genericMessage({ status: 403, code: "forbidden" }), S.api.forbidden);
  assert.equal(genericMessage({ status: 404, code: "not_found" }), S.api.notFound);
  assert.equal(genericMessage({ status: 422, code: "something_new" }), S.api.invalid);
  assert.equal(genericMessage({ status: 429, code: "rate_limited", retryAfter: 12 }), "Too many requests. Try again in 12 s.");
  assert.equal(genericMessage({ status: 429, code: "rate_limited", retryAfter: null }), S.api.busy);
  assert.equal(genericMessage({ status: 500, code: "node_not_active" }), S.api.server);
  assert.equal(genericMessage({ status: 0 }), S.failure.network);
});
