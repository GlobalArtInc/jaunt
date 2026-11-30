import assert from "node:assert/strict";
import { test } from "node:test";

import { HOSTILE } from "../fixtures.mjs";
import { installDom, settle } from "./support.mjs";
import { FakeSocket, PROTOCOL, TICKET, fakeClock } from "./terminal-support.mjs";

const JS = "../../crates/jaunt-web/assets/assets/js/";
const TARGET = { kind: "kube", cluster: "prod-eu", namespace: "payments", pod: "api-7c9d8f-x2kq", container: "api", user: "alice@example.com" };

async function rig(target, reply = { ticket: TICKET, expires_in: 30 }) {
  installDom();
  const { createConnection } = await import(JS + "terminal/connection.js");
  const calls = [];
  const sockets = [];
  const ended = [];
  const messages = [];
  const clock = fakeClock();
  const hooks = {
    createSocket: (url, protocols) => {
      const socket = new FakeSocket(url, protocols);
      sockets.push(socket);
      return socket;
    },
    base: () => "https://jaunt.test/#/terminal",
    isHidden: () => false,
    clock,
  };
  const api = {
    post: async (path, body) => {
      calls.push([path, body]);
      if (reply instanceof Error) {
        throw reply;
      }
      return reply;
    },
  };
  const connection = createConnection({
    api,
    target,
    size: () => ({ cols: 120, rows: 30 }),
    hooks,
    handlers: { onOutput: () => undefined, onEnd: (info) => ended.push(info), onProgress: (stage) => messages.push(stage) },
  });
  return { connection, calls, sockets, ended, messages, clock };
}

test("the ticket goes to the Kubernetes route with the names, the socket opens with the two subprotocols and the same names", async () => {
  const kit = await rig(TARGET);
  await kit.connection.start();
  assert.deepEqual(kit.calls, [["/v1/web/kube/ticket", { cluster: "prod-eu", namespace: "payments", pod: "api-7c9d8f-x2kq", container: "api", user: "alice@example.com" }]]);
  const url = new URL(kit.sockets[0].url);
  assert.equal(url.pathname, "/v1/web/kube/terminal");
  assert.deepEqual(Object.fromEntries(url.searchParams), { cluster: "prod-eu", namespace: "payments", pod: "api-7c9d8f-x2kq", container: "api", user: "alice@example.com", cols: "120", rows: "30" });
  assert.deepEqual(kit.sockets[0].protocols, [PROTOCOL, "jaunt-ticket." + TICKET]);
  assert.equal(kit.sockets[0].url.includes(TICKET), false);
});

test("an absent container and an absent user are left out of the ticket and of the address, never sent empty", async () => {
  const kit = await rig({ ...TARGET, container: null, user: null });
  await kit.connection.start();
  assert.deepEqual(kit.calls[0][1], { cluster: "prod-eu", namespace: "payments", pod: "api-7c9d8f-x2kq" });
  assert.deepEqual(Array.from(new URL(kit.sockets[0].url).searchParams.keys()), ["cluster", "namespace", "pod", "cols", "rows"]);
});

const BAD = [
  ["a cluster with capitals", { cluster: "Prod-EU" }],
  ["a namespace with a dot", { namespace: "pay.ments" }],
  ["a namespace of 64 characters", { namespace: "a".repeat(64) }],
  ["a pod of 254 characters", { pod: "a".repeat(254) }],
  ["a pod with markup", { pod: HOSTILE.tag }],
  ["a pod with a line break", { pod: "api\nx" }],
  ["a container with a slash", { container: "../x" }],
  ["an empty container", { container: "" , __keep: true }],
  ["a user starting with a dash", { user: "-admin" }],
  ["a user with a space", { user: "a b" }],
  ["a user of 254 characters", { user: "a".repeat(254) }],
];

for (const [name, change] of BAD) {
  test("a target with " + name + " never reaches the network: the terminal ends as refused", async () => {
    const { __keep, ...rest } = change;
    const kit = await rig({ ...TARGET, ...rest });
    await kit.connection.start();
    if (__keep) {
      assert.equal(kit.calls.length, 1);
      assert.deepEqual(kit.calls[0][1].container, undefined);
      return;
    }
    assert.deepEqual(kit.calls, []);
    assert.deepEqual(kit.sockets, []);
    assert.equal(kit.ended[0].cause, "invalid");
  });
}

test("only the Kubernetes stages count: account is ignored, and the codes of the SSH terminal are not codes here", async () => {
  const kit = await rig(TARGET);
  await kit.connection.start();
  const socket = kit.sockets[0];
  socket.accept();
  socket.control({ t: "progress", stage: "account" });
  socket.control({ t: "progress", stage: "node" });
  socket.control({ t: "progress", stage: "shell" });
  socket.control({ t: "error", code: "account_failed" });
  socket.drop(1008);
  await settle();
  assert.deepEqual(kit.messages, ["node", "shell"]);
  assert.equal(kit.ended[0].cause, "policy");
});

test("a refused ticket gives the cause by status: 404 off, 403 denied, 429 limit with the numbers, 429 rate with retry_after", async () => {
  for (const [status, code, cause] of [[404, "not_found", "disabled"], [403, "denied", "denied"], [429, "limit", "limit"], [429, "too_many_requests", "busy"], [400, "invalid_request", "invalid"], [0, "network", "network"]]) {
    const { ApiError } = await import(JS + "api.js");
    const kit = await rig(TARGET, new ApiError(status, code, code === "too_many_requests" ? 17 : null, code === "limit" ? { error: "limit", open: 4, max: 4, ref: "D-0123ABCD" } : null));
    await kit.connection.start();
    assert.equal(kit.ended[0].cause, cause, String(status));
    if (code === "too_many_requests") {
      assert.equal(kit.ended[0].retryAfter, 17);
    }
    if (code === "limit") {
      assert.deepEqual(kit.ended[0].limit, { open: 4, max: 4 });
      assert.equal(kit.ended[0].reference, "D-0123ABCD");
    }
  }
});
