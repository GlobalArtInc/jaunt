import assert from "node:assert/strict";
import { test } from "node:test";

import {
  helmInstallCommand,
  isAbsolutePath,
  isCaPin,
  isClusterName,
  isDnsLabel,
  isHostPort,
  isIpAddress,
  isJoinSecret,
  isNamePrefix,
  isServerOrigin,
  kubernetesSecretCommands,
  labelProblem,
  pgHbaLine,
  postgresServiceYaml,
  serverEnrolCommands,
  shellWord,
  tcpServiceYaml,
} from "../../crates/jaunt-web/assets/assets/js/commands.js";
import { safeHref } from "../../crates/jaunt-web/assets/assets/js/dom.js";
import { PIN, SECRET } from "../fixtures.mjs";

const SERVER = "https://jaunt.example.com";

test("names, prefixes, labels and addresses follow the rules the server enforces", () => {
  const cases = [
    [isDnsLabel, ["web-01", "a", "0a", "a".repeat(63)], ["", "-a", "a-", "Web", "a_b", "a.b", "a".repeat(64), "web 01", "a;b"]],
    [isNamePrefix, ["web-", "w", "9-"], ["", "-web", "Web", "web_", "a".repeat(64)]],
    [isClusterName, ["prod-eu", "a".repeat(58)], ["a".repeat(59), "Prod"]],
    [isHostPort, ["192.0.2.15:5432", "db.internal:1", "db:65535", "[::1]:5432"], ["db", "db:0", "db:65536", ":80", "db:80x", "a b:80", "db:80;ls", "[::1:80", "::1:80", "db..x:80"]],
    [isIpAddress, ["192.0.2.25", "::1", "2001:db8::25", "::ffff:1.2.3.4", "1:2:3:4:5:6:7:8", "1:2:3:4:5:6:1.2.3.4", "1::"], ["1:2:3:4:5:6:7", "1::2::3", ":::", "1.2.3.4::", "12345::", "1:2:3:4:5:6:7:8:9", "", "01.2.3.4", "256.1.1.1", "db.internal", "2001:db8::25;ls", "1.2.3"]],
    [isAbsolutePath, ["/etc/jaunt/pg-ca.pem", "/a"], ["etc/pg.pem", "/etc/a b", "/etc/a'b", "/etc/$(id)", "/etc/a\nb", "/a;b"]],
    [isCaPin, [PIN], ["sha256:abc", PIN.toUpperCase(), PIN + "0", "sha1:" + "a".repeat(40)]],
    [isServerOrigin, [SERVER, "https://jaunt.example.com:8443", "https://[2001:db8::1]:8443"], ["http://jaunt.example.com", "https://jaunt.example.com/", "https://jaunt.example.com;rm -rf /", "https://a.b:99999", "https://exa mple.com", "https://x'y.com", "javascript:alert(1)"]],
    [isJoinSecret, [SECRET], ["jt1.short", SECRET + "x", "jt2." + "a".repeat(43), "jt1." + "a".repeat(42) + "$"]],
  ];
  for (const [check, good, bad] of cases) {
    for (const value of good) assert.equal(check(value), true, check.name + " accepts " + value);
    for (const value of bad) assert.equal(check(value), false, check.name + " refuses " + JSON.stringify(value));
  }
  assert.equal(labelProblem({ env: "prod", "team.a-b_c": "x.y_z-1" }), null);
  assert.equal(labelProblem({ name: "x" }), "reserved");
  assert.equal(labelProblem({ Env: "x" }), "key");
  assert.equal(labelProblem({ env: "a b" }), "value");
  assert.equal(labelProblem({ env: "a;ls" }), "value");
  assert.equal(labelProblem(Object.fromEntries(Array.from({ length: 17 }, (_, index) => ["k" + index, "v"]))), "count");
});

test("shellWord leaves safe words alone, quotes the rest and refuses what quoting cannot keep safe", () => {
  assert.equal(shellWord("sha256:abc/def=1,2@x"), "sha256:abc/def=1,2@x");
  assert.equal(shellWord("https://[::1]:8443"), "'https://[::1]:8443'");
  assert.equal(shellWord("a\\b"), "'a\\b'");
  for (const value of ["", "it's", "a\nb", "a\u0000b", "a\u007fb", null, 3]) assert.equal(shellWord(value), null, String(value));
});

test("the server commands carry the validated values and never the token", () => {
  const text = serverEnrolCommands({ server: SERVER, pin: PIN, name: "web-03", labels: { role: "web", env: "prod" } });
  assert.equal(
    text,
    ["sudo jaunt-agent install", "sudo jaunt-agent enroll \\", "  --server https://jaunt.example.com \\", "  --name web-03 \\", "  --labels env=prod,role=web \\", "  --ca-pin " + PIN + " \\", "  --token-file /root/jaunt-join-token", "sudo systemctl start jaunt-agent", "sudo rm -- /root/jaunt-join-token"].join("\n"),
  );
  assert.ok(!text.includes("jt1."));
  assert.ok(!serverEnrolCommands({ server: SERVER, pin: PIN, name: "web-03", labels: {} }).includes("--labels"));
  const quoted = serverEnrolCommands({ server: "https://[2001:db8::1]:8443", pin: PIN, name: "web-03", labels: {} });
  assert.match(quoted, /--server 'https:\/\/\[2001:db8::1\]:8443' \\/);
});

test("hostile values are refused in every builder, so nothing from the server or a form reaches a shell", () => {
  const evil = ["a;rm -rf /", "$(id)", "`id`", "a b", "a\nb", "a'b", "a&b", "a|b", "a>b", "../x", "a\\"];
  for (const value of evil) {
    assert.equal(serverEnrolCommands({ server: SERVER, pin: PIN, name: value, labels: {} }), null, "name " + JSON.stringify(value));
    assert.equal(serverEnrolCommands({ server: value, pin: PIN, name: "web-03", labels: {} }), null, "server " + JSON.stringify(value));
    assert.equal(serverEnrolCommands({ server: SERVER, pin: value, name: "web-03", labels: {} }), null, "pin " + JSON.stringify(value));
    assert.equal(serverEnrolCommands({ server: SERVER, pin: PIN, name: "web-03", labels: { env: value } }), null, "label value " + JSON.stringify(value));
    assert.equal(serverEnrolCommands({ server: SERVER, pin: PIN, name: "web-03", labels: { [value]: "x" } }), null, "label key " + JSON.stringify(value));
    assert.equal(helmInstallCommand({ server: SERVER, pin: PIN, name: value, labels: {} }), null);
    assert.equal(helmInstallCommand({ server: SERVER, pin: PIN, name: "prod-eu", labels: { env: value } }), null);
    assert.equal(postgresServiceYaml({ name: value, labels: {}, address: "db:5432", serverName: "", caFile: "/etc/ca.pem", audit: "text" }), null);
    assert.equal(postgresServiceYaml({ name: "db", labels: { env: value }, address: "db:5432", serverName: "", caFile: "/etc/ca.pem", audit: "text" }), null);
    assert.equal(tcpServiceYaml({ name: "app", labels: {}, address: value + ":80", idleSecs: 60 }), null, "address " + JSON.stringify(value));
    assert.equal(pgHbaLine(value), null);
  }
  assert.equal(postgresServiceYaml({ name: "db", labels: {}, address: "db:5432", serverName: "x;y", caFile: "/etc/ca.pem", audit: "text" }), null);
  assert.equal(postgresServiceYaml({ name: "db", labels: {}, address: "db:5432", serverName: "", caFile: "/etc/ca pem", audit: "text" }), null);
  assert.equal(postgresServiceYaml({ name: "db", labels: {}, address: "db:5432", serverName: "", caFile: "/etc/ca.pem", audit: "full" }), null);
  assert.equal(tcpServiceYaml({ name: "app", labels: {}, address: "db:5432", idleSecs: 0 }), null);
  assert.equal(tcpServiceYaml({ name: "app", labels: {}, address: "db:5432", idleSecs: 86401 }), null);
});

test("the Helm command follows the chart README: the token comes from a Secret, labels are strings, dotted keys are escaped", () => {
  const text = helmInstallCommand({ server: SERVER, pin: PIN, name: "prod-eu", labels: { env: "prod", "a.b": "1" } });
  assert.match(text, /^helm install jaunt-agent deploy\/helm\/jaunt-kube-agent --namespace jaunt \\\n/);
  assert.match(text, /--set-string server=https:\/\/jaunt\.example\.com \\/);
  assert.match(text, new RegExp("--set-string caPin=" + PIN + " \\\\"));
  assert.match(text, /--set-string cluster\.name=prod-eu \\/);
  assert.match(text, /--set-string cluster\.labels\.env=prod \\/);
  assert.match(text, /--set-string 'cluster\.labels\.a\\\.b=1' \\/);
  assert.match(text, /--set-string joinToken\.existingSecret=jaunt-join-token \\/);
  assert.ok(!text.includes("joinToken.value") && !text.includes("jt1."));
  for (const word of ["IMAGE_REPOSITORY", "IMAGE_TAG", "API_SERVER_CIDR", "JAUNT_SERVER_CIDR"]) assert.ok(text.includes(word), word);
  assert.match(kubernetesSecretCommands(), /create secret generic jaunt-join-token --from-file=join-token=join-token\.txt\nshred -u join-token\.txt$/);
});

test("the agent configuration is valid YAML for every value: plain where safe, quoted where YAML would read another type", () => {
  const postgres = postgresServiceYaml({ name: "lk-ru-prod", labels: { team: "lk", env: "prod" }, address: "192.0.2.15:5432", serverName: "lk-ru-prod-01", caFile: "/etc/jaunt/pg-ca.pem", audit: "text" });
  assert.equal(
    postgres,
    ["services:", "  - kind: postgres", "    name: lk-ru-prod", "    labels: { env: prod, team: lk }", '    address: "192.0.2.15:5432"', "    postgres:", '      tls: { ca_file: "/etc/jaunt/pg-ca.pem", server_name: lk-ru-prod-01 }', "      audit: { queries: text, max_query_bytes: 4096 }"].join("\n"),
  );
  assert.ok(!postgresServiceYaml({ name: "db", labels: {}, address: "db:5432", serverName: "", caFile: "/ca.pem", audit: "digest" }).includes("server_name"));
  const tricky = tcpServiceYaml({ name: "123", labels: { y: "true", env: "1e3", on: "yes" }, address: "[::1]:3000", idleSecs: 3600 });
  assert.match(tricky, /name: "123"/);
  assert.match(tricky, /labels: \{ env: "1e3", "on": "yes", "y": "true" \}/);
  assert.match(tricky, /address: "\[::1\]:3000"/);
  assert.match(tricky, /tcp: \{ idle_timeout_secs: 3600 \}/);
  assert.equal(pgHbaLine("192.0.2.25"), "hostssl  all  all  192.0.2.25/32  cert");
  assert.equal(pgHbaLine("2001:db8::25"), "hostssl  all  all  2001:db8::25/128  cert");
});

test("the tightened rules: odd origins, paths, IPv4-looking hosts and invisible characters are refused", () => {
  for (const origin of ["https://[:::]", "https://[1:2]", "https://a.b:0", "https://a.b:65536", "https://01.2.3.4", "https://[::1]:99999"]) assert.equal(isServerOrigin(origin), false, origin);
  for (const origin of ["https://[::1]:8443", "https://1.2.3.4:8443", "https://jaunt.example.com"]) assert.equal(isServerOrigin(origin), true, origin);
  for (const path of ["/", "/etc/../pg.pem", "/..", "/a/../b", "/a/.."]) assert.equal(isAbsolutePath(path), false, path);
  for (const path of ["/etc/jaunt/pg.pem", "/a/.b", "/a..b"]) assert.equal(isAbsolutePath(path), true, path);
  for (const address of ["01.2.3.4:5432", "999.1.1.1:80", "1.2.3:80", "1.2.3.4.5:80"]) assert.equal(isHostPort(address), false, address);
  assert.equal(isHostPort("1.2.3.4:5432"), true);
  assert.equal(isHostPort("db1.internal:5432"), true);
  for (const word of ["ab\u202e", "a\u0085b", "a\u2028b", "a\u200bb", "a\u2066b", "a\ufeffb", "a\u061cb"]) assert.equal(shellWord(word), null, JSON.stringify(word));
  assert.equal(shellWord("caf\u00e9"), "'caf\u00e9'");
});

test("an origin with brackets is quoted in the Helm and the enrol commands, and a bad pin or origin gives no Helm command", () => {
  const server = "https://[::1]:8443";
  assert.match(helmInstallCommand({ server, pin: PIN, name: "prod-eu", labels: {} }), /--set-string server='https:\/\/\[::1\]:8443' \\/);
  assert.match(serverEnrolCommands({ server, pin: PIN, name: "web-03", labels: {} }), /--server 'https:\/\/\[::1\]:8443' \\/);
  for (const pin of ["sha256:xyz", PIN.slice(0, -1), PIN + "0", "", "sha256:" + "A".repeat(64)]) {
    assert.equal(helmInstallCommand({ server: SERVER, pin, name: "prod-eu", labels: {} }), null, pin);
  }
  assert.equal(helmInstallCommand({ server: "https://x;y.example.com", pin: PIN, name: "prod-eu", labels: {} }), null);
});

test("the enrol command carries --replace exactly when asked", () => {
  assert.match(serverEnrolCommands({ server: SERVER, pin: PIN, name: "web-03", labels: {}, replace: true }), /  --name web-03 \\\n  --replace \\\n  --ca-pin /);
  assert.ok(!serverEnrolCommands({ server: SERVER, pin: PIN, name: "web-03", labels: {} }).includes("--replace"));
});

test("only the exact CA download address is a safe link outside the hash routes", () => {
  assert.equal(safeHref("/v1/admin/ca/db-client.pem"), "/v1/admin/ca/db-client.pem");
  for (const bad of ["/v1/admin/ca/other", "/v1/admin/ca/db-client.pem?x", "/v1/admin/ca/db-client.pem/", "/v1/admin/ca/db-client.pem#x", "/v1/admin/ca/db-client.pemx", "//evil.example/v1/admin/ca/db-client.pem", "x/v1/admin/ca/db-client.pem"]) {
    assert.throws(() => safeHref(bad), /unsafe/, bad);
  }
});
