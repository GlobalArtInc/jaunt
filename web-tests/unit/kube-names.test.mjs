import assert from "node:assert/strict";
import { test } from "node:test";

const JS = "../../crates/jaunt-web/assets/assets/js/terminal/kube-names.js";

const TABLE = [
  ["isClusterName", ["prod-eu", "a", "a1", "x".repeat(63)], ["", "Prod", "-a", "a-", "x".repeat(64), "a.b", "a b", "a\n"]],
  ["isNamespace", ["default", "payments-sandbox", "0", "a".repeat(63)], ["", "A", "a.b", "a_b", "-a", "a-", "a".repeat(64), "a\n", "../x"]],
  ["isPodName", ["api-7c9d8f-x2kq", "a.b.c", "ledger-0", "p".repeat(253)], ["", "A", "a..b", ".a", "a.", "a_b", "p".repeat(254), "a b", "a/b", "<img>"]],
  ["isContainerName", ["api", "istio-proxy", "c".repeat(63)], ["", "Api", "a.b", "c".repeat(64), "a_b", "-a"]],
  ["isKubeUser", ["alice@example.com", "oidc:platform", "A.b_c+d=e-f", "9", "a-", "a".repeat(253)], ["", "-admin", "a b", "a/b", "a\n", "a".repeat(254), "é"]],
];

for (const [name, good, bad] of TABLE) {
  test(name + " follows the grammar of the server", async () => {
    const check = (await import(JS))[name];
    for (const value of good) {
      assert.equal(check(value), true, JSON.stringify(value));
    }
    for (const value of bad) {
      assert.equal(check(value), false, JSON.stringify(value));
    }
    for (const value of [null, undefined, 7, {}, []]) {
      assert.equal(check(value), false);
    }
  });
}
