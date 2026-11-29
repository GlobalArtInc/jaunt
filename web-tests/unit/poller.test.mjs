import assert from "node:assert/strict";
import { afterEach, mock, test } from "node:test";

import { installDom, setHidden, settle } from "./support.mjs";

let poller = null;
afterEach(() => {
  if (poller) {
    poller.destroy();
    poller = null;
  }
  mock.timers.reset();
  setHidden(false);
});

async function build(options = {}) {
  installDom();
  setHidden(false);
  mock.timers.enable({ apis: ["setTimeout", "Date"], now: 1_000_000 });
  const { createPoller } = await import("../../crates/jaunt-web/assets/assets/js/poller.js");
  const log = { checks: 0, updates: [], stops: [], trouble: [], pauses: [] };
  const script = options.script || (() => ({ done: false }));
  poller = createPoller({
    check: async () => {
      log.checks += 1;
      return script(log.checks);
    },
    onUpdate: (result) => log.updates.push(result),
    onStop: (reason) => log.stops.push(reason),
    onTrouble: (error, delay) => log.trouble.push([error.status, delay]),
    onPause: (paused) => log.pauses.push(paused),
    ...options.config,
  });
  return log;
}

async function advance(milliseconds) {
  mock.timers.tick(milliseconds);
  await settle();
}

test("the first check runs at once, then one every 5 seconds until the answer says done", async () => {
  const log = await build({ script: (count) => ({ done: count === 3 }) });
  poller.start();
  await settle();
  assert.equal(log.checks, 1);
  await advance(4999);
  assert.equal(log.checks, 1);
  await advance(1);
  assert.equal(log.checks, 2);
  await advance(5000);
  assert.equal(log.checks, 3);
  assert.deepEqual(log.stops, ["done"]);
  await advance(60_000);
  assert.equal(log.checks, 3);
  assert.equal(poller.active(), false);
});

test("it gives up when the deadline passes and says so once", async () => {
  const log = await build({ config: { deadlineMs: 20_000 } });
  poller.start();
  await settle();
  for (let step = 0; step < 6; step += 1) {
    await advance(5000);
  }
  assert.deepEqual(log.stops, ["deadline"]);
  assert.equal(log.checks, 4);
});

test("nothing is requested while the tab is hidden, and checking resumes at once when it shows again", async () => {
  const log = await build();
  poller.start();
  await settle();
  setHidden(true);
  document.dispatchEvent(new window.Event("visibilitychange"));
  assert.deepEqual(log.pauses, [true]);
  await advance(60_000);
  assert.equal(log.checks, 1);
  setHidden(false);
  document.dispatchEvent(new window.Event("visibilitychange"));
  await settle();
  assert.equal(log.checks, 2);
  assert.deepEqual(log.pauses, [true, false]);
  await advance(5000);
  assert.equal(log.checks, 3);
});

test("the deadline counts hidden time too, so a tab that returns late stops at once", async () => {
  const log = await build({ config: { deadlineMs: 30_000 } });
  poller.start();
  await settle();
  setHidden(true);
  document.dispatchEvent(new window.Event("visibilitychange"));
  await advance(60_000);
  setHidden(false);
  document.dispatchEvent(new window.Event("visibilitychange"));
  await settle();
  assert.deepEqual(log.stops, ["deadline"]);
  assert.equal(log.checks, 1);
});

test("a hidden tab at the start waits for the first look", async () => {
  const log = await build();
  setHidden(true);
  poller.start();
  await settle();
  assert.equal(log.checks, 0);
  setHidden(false);
  document.dispatchEvent(new window.Event("visibilitychange"));
  await settle();
  assert.equal(log.checks, 1);
});

test("failures: 401 and 403 stop it, 429 waits as long as the server asks, anything else tries again", async () => {
  const fail = (status, retryAfter) => Object.assign(new Error("x"), { status, retryAfter });
  const log = await build({
    script: (count) => {
      if (count === 1) throw fail(0);
      if (count === 2) throw fail(429, 30);
      if (count === 3) return { done: false };
      throw fail(403);
    },
  });
  poller.start();
  await settle();
  assert.deepEqual(log.trouble, [[0, 5000]]);
  await advance(5000);
  assert.deepEqual(log.trouble.at(-1), [429, 30_000]);
  await advance(29_999);
  assert.equal(log.checks, 2);
  await advance(1);
  assert.equal(log.checks, 3);
  await advance(5000);
  assert.deepEqual(log.stops, ["refused"]);
  poller.destroy();
  mock.timers.reset();
  const second = await build({ script: () => { throw fail(401); } });
  poller.start();
  await settle();
  assert.deepEqual(second.stops, ["unauthorized"]);
});

test("stop and destroy end the timers and ignore a check that was still running", async () => {
  let release = null;
  const log = await build({ script: () => new Promise((resolve) => { release = resolve; }) });
  poller.start();
  await settle();
  poller.stop();
  release({ done: true });
  await settle();
  assert.deepEqual(log.updates, []);
  assert.deepEqual(log.stops, []);
  poller.start();
  await settle();
  poller.destroy();
  await advance(60_000);
  assert.equal(log.checks, 2);
});
