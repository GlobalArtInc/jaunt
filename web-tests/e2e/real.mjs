import { mkdir, writeFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { chromium } from "playwright";

const ORIGIN = "https://jaunt.e2e.test";
const IDP_PRIME =
  "https://idp.e2e.test/authorize?response_type=code&client_id=jaunt-e2e&code_challenge=e2e-test-only-challenge&code_challenge_method=S256" +
  "&redirect_uri=https%3A%2F%2Fjaunt.e2e.test%2Fv1%2Flogin%2Fcallback&state=e2e-prime&login_hint=admin";
const WIDTHS = [380, 1440];
const OUT = process.env.E2E_SCREENSHOTS || fileURLToPath(new URL("../../target/e2e/screenshots/", import.meta.url));

function required(name) {
  const value = process.env[name];
  if (!value) {
    throw new Error(`${name} is not set; run this through \`just e2e-web\``);
  }
  return value;
}

const WEB_PORT = required("E2E_WEB_PORT");
const IDP_PORT = required("E2E_IDP_PORT");
const PENDING = required("E2E_PENDING").split(",").map((pair) => pair.split(":"));
const REVOKE = required("E2E_REVOKE_USERS").split(",");
const TERMINAL_USER = required("E2E_TERMINAL_USER");
const TERMINAL_OUT = required("E2E_TERMINAL_OUT");
const TERMINAL_WAIT_MS = 30000;
const failures = [];
const seen = [];
const terminals = [];

function fail(context, message) {
  failures.push(`${context}: ${message}`);
}

async function shot(page, context, name) {
  await page.waitForTimeout(100);
  await page.screenshot({ path: `${OUT}${context}-${name}.png`, fullPage: true });
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (overflow > 0) {
    fail(`${context} ${name}`, `the page overflows horizontally by ${overflow}px`);
  }
  seen.push(`${context} ${name}`);
}

async function signIn(page, context) {
  await page.goto(`${ORIGIN}/`);
  await page.waitForSelector("a.btn-primary");
  await shot(page, context, "signin");
  await page.click("a.btn-primary");
  await page.waitForSelector(".rail a", { state: "attached" });
  if (!page.url().endsWith("#/resources")) {
    fail(context, `sign-in did not land on the resources screen: ${page.url()}`);
  }
}

async function listNodes(page, context) {
  await page.waitForSelector("table.data tbody tr");
  const text = await page.innerText("table.data");
  for (const name of ["node-a", "node-b"]) {
    if (!text.includes(name)) {
      fail(context, `the resource list does not show ${name}: ${text.slice(0, 200)}`);
    }
  }
  await shot(page, context, "resources");
}

async function approvePending(page, context, code, name) {
  await page.goto(`${ORIGIN}/#/approve`);
  await page.waitForSelector("input.code-input");
  await page.fill("input.code-input", code);
  await page.click("button:has-text('Continue')");
  await page.waitForSelector("text=Is this the server you expect?");
  await shot(page, context, "approve-check");
  await page.click(`button:has-text('Approve ${name}')`);
  await page.waitForSelector("text=is approved");
  await shot(page, context, "approve-done");
}


const SECRET_SHAPE = /^jt1\.[A-Za-z0-9_-]{43}$/;

async function leaked(page, secret) {
  return page.evaluate(
    (value) => document.documentElement.outerHTML.includes(value) || location.href.includes(value) || JSON.stringify(Object.entries(localStorage)).includes(value) || JSON.stringify(Object.entries(sessionStorage)).includes(value),
    secret,
  );
}

async function addLabel(page, key, value) {
  const inputs = page.locator(".label-rows + .label-row input");
  await inputs.nth(0).fill(key);
  await inputs.nth(1).fill(value);
  await page.click(".label-rows + .label-row button");
}

async function pendingQueue(page, context) {
  await page.goto(`${ORIGIN}/#/approvals`);
  await page.waitForSelector("text=Servers that asked to join with a code");
  const text = await page.innerText("main");
  if (!/\d+ servers? ran jaunt-agent enroll/.test(text)) {
    fail(context, `the approvals page does not count the servers waiting for a code: ${text.slice(0, 300)}`);
  }
  if (text.includes("web-pending")) {
    fail(context, "the approvals page lists a pending server by name");
  }
  await shot(page, context, "approvals");
  await page.goto(`${ORIGIN}/#/add`);
  await page.waitForSelector("a.choice");
  const cards = await page.$$eval("a.choice", (links) => links.map((link) => link.getAttribute("href")));
  if (cards.join() !== "#/add/server,#/add/kubernetes,#/add/database,#/add/tcp") {
    fail(context, `the Add new page offers ${cards.join()}`);
  }
  await shot(page, context, "add-new");
}

async function serverToken(page, context, prefix) {
  await page.goto(`${ORIGIN}/#/add/server`);
  await page.waitForSelector(".radio-list");
  await page.fill("[aria-label='Name prefix']", prefix);
  await addLabel(page, "env", "e2e");
  await page.fill("input[type=number]", "2");
  await page.click("button:has-text('Create token')");
  await page.waitForSelector(".secret-box .secret");
  const masked = await page.textContent(".secret");
  if (!/^jt1\.•+$/.test(masked)) {
    fail(context, `the token is not masked after creation: ${masked}`);
  }
  const commands = await page.$$eval(".snippet code", (nodes) => nodes.map((node) => node.textContent));
  const enrol = commands.find((text) => text.includes("jaunt-agent enroll")) || "";
  if (!enrol.includes("--server https://jaunt.e2e.test") || !/--ca-pin sha256:[0-9a-f]{64}/.test(enrol) || !enrol.includes(`--name ${prefix}01`) || !enrol.includes("--labels env=e2e")) {
    fail(context, `the enrol commands are wrong: ${enrol}`);
  }
  await page.click("button:has-text('Show the token')");
  const secret = await page.textContent(".secret");
  if (!SECRET_SHAPE.test(secret)) {
    fail(context, `the shown token has an unexpected shape: ${secret.length} characters`);
    return;
  }
  if (commands.some((text) => text.includes(secret))) {
    fail(context, "a command contains the token");
  }
  await shot(page, context, "add-server-token");
  await page.goto(`${ORIGIN}/#/join-tokens`);
  await page.waitForSelector("table.data tbody tr");
  if (await leaked(page, secret)) {
    fail(context, "the token is still in the page, the address or the storage after the user left the step");
  }
  const text = (await page.innerText("table.data")).replace(/\s+/g, " ");
  if (!text.includes(`Names starting with ${prefix}`) || !text.includes("env: e2e")) {
    fail(context, `the new token is not in the list: ${text.slice(0, 300)}`);
  }
  await shot(page, context, "join-tokens");
  const row = page.locator(`tr:has-text("Names starting with ${prefix}")`);
  await row.locator("a.name").click();
  await page.waitForSelector(".facts-wide");
  const detail = (await page.innerText(".facts-wide")).replace(/\s+/g, " ");
  if (!/Uses left 2 of 2/.test(detail)) {
    fail(context, `the token page shows ${detail.slice(0, 300)}`);
  }
  await shot(page, context, "join-token-detail");
  await page.goto(`${ORIGIN}/#/join-tokens`);
  await page.waitForSelector("table.data tbody tr");
  await page.locator(`tr:has-text("Names starting with ${prefix}") button:has-text("Revoke")`).click();
  await page.waitForSelector("[role=dialog]");
  await shot(page, context, "join-token-revoke");
  await page.click("[role=dialog] button:has-text('Revoke jt-')");
  await page.waitForSelector("text=was revoked");
  if ((await page.locator(`tr:has-text("Names starting with ${prefix}")`).count()) !== 0) {
    fail(context, "the revoked token is still in the active list");
  }
  await page.click(".tabs a:has-text('Revoked')");
  await page.waitForSelector("table.data tbody tr");
  if ((await page.locator(`tr:has-text("Names starting with ${prefix}")`).count()) !== 1) {
    fail(context, "the revoked token is not in the Revoked tab");
  }
  await shot(page, context, "join-tokens-revoked");
}

async function clusterToken(page, context, name) {
  await page.goto(`${ORIGIN}/#/add/kubernetes`);
  await page.waitForSelector("form");
  await page.fill("input[maxlength='58']", name);
  await addLabel(page, "env", "e2e");
  await page.click("button:has-text('Create token')");
  await page.waitForSelector(".secret-box .secret");
  const commands = await page.$$eval(".snippet code", (nodes) => nodes.map((node) => node.textContent));
  const helm = commands.find((text) => text.startsWith("helm install")) || "";
  if (!helm.includes(`--set-string cluster.name=${name}`) || !helm.includes("--set-string cluster.labels.env=e2e") || !/--set-string caPin=sha256:[0-9a-f]{64}/.test(helm) || helm.includes("joinToken.value")) {
    fail(context, `the Helm command is wrong: ${helm}`);
  }
  await shot(page, context, "add-kubernetes");
  await page.goto(`${ORIGIN}/#/join-tokens`);
  await page.waitForSelector("table.data tbody tr");
  const row = page.locator(`tr:has-text("Exactly kube-${name}")`);
  const text = (await row.innerText()).replace(/\s+/g, " ");
  if (!text.includes(`kubernetes:${name}@env=e2e`)) {
    fail(context, `the token of the cluster does not pre-approve it: ${text}`);
  }
  await shot(page, context, "join-tokens-cluster");
  await row.locator("button:has-text('Revoke')").click();
  await page.waitForSelector("[role=dialog]");
  await page.click("[role=dialog] button:has-text('Revoke jt-')");
  await page.waitForSelector("text=was revoked");
}

async function sessionsShow(page, context, expectState) {
  await page.goto(`${ORIGIN}/#/sessions`);
  await page.waitForSelector("tbody tr");
  const text = await page.innerText("tbody");
  if (!text.includes("node-a") || !text.includes("deploy")) {
    fail(context, `the session list does not show the session on node-a: ${text.slice(0, 200)}`);
  }
  if (expectState && !new RegExp(`\\b${expectState}\\b`, "i").test(text)) {
    fail(context, `no ${expectState} session in the list: ${text.slice(0, 300)}`);
  }
  await shot(page, context, `sessions-${expectState || "list"}`);
}

async function revoke(page, context, subject) {
  await page.goto(`${ORIGIN}/#/revocations`);
  await page.waitForSelector("button:has-text('New revocation')");
  await page.click("button:has-text('New revocation')");
  await page.waitForSelector("[role=dialog]");
  await page.fill("#revoke-subject", subject);
  await page.fill("#revoke-reason", "revoked from the end-to-end browser run");
  await shot(page, context, "revoke-form");
  await page.click("[role=dialog] button:has-text('Review effect')");
  await page.waitForSelector("#revoke-understand");
  await page.check("#revoke-understand");
  await shot(page, context, "revoke-review");
  await page.click("[role=dialog] button:has-text('Revoke now')");
  await page.waitForSelector(`tbody >> text=${subject}`);
  const text = await page.innerText("tbody");
  if (!text.includes(subject)) {
    fail(context, `the revocation of ${subject} is not listed: ${text.slice(0, 300)}`);
  }
  await shot(page, context, "revocations");
}

function watch(page, problems) {
  page.on("console", (message) => {
    if (message.type() === "error" && !/Failed to load resource/.test(message.text())) {
      problems.push(`console: ${message.text()}`);
    }
  });
  page.on("response", (response) => {
    if (response.status() >= 400 && ![401, 429].includes(response.status())) {
      problems.push(`HTTP ${response.status()} for ${response.url()}`);
    }
  });
  page.on("pageerror", (error) => problems.push(`pageerror: ${error.message}`));
}

async function instrument(browserContext) {
  await browserContext.addInitScript(() => {
    window.__csp = [];
    window.__terminals = [];
    document.addEventListener("securitypolicyviolation", (event) => window.__csp.push(`${event.violatedDirective} ${event.blockedURI}`));
    let constructor;
    Object.defineProperty(window, "Terminal", {
      configurable: true,
      get: () => constructor,
      set(value) {
        constructor = new Proxy(value, {
          construct(target, args, newTarget) {
            const created = Reflect.construct(target, args, newTarget);
            window.__terminals.push(created);
            return created;
          },
        });
      },
    });
  });
}

async function terminalText(page) {
  return page.evaluate(() => {
    const terminal = window.__terminals[window.__terminals.length - 1];
    if (!terminal) {
      return "";
    }
    const buffer = terminal.buffer.active;
    const lines = [];
    for (let row = 0; row < buffer.length; row += 1) {
      const line = buffer.getLine(row);
      lines.push(line ? line.translateToString(true) : "");
    }
    return lines.join("\n");
  });
}

async function terminalShows(page, context, what, pattern) {
  const deadline = Date.now() + TERMINAL_WAIT_MS;
  let text = "";
  while (Date.now() < deadline) {
    text = await terminalText(page);
    const found = text.match(pattern);
    if (found) {
      return found;
    }
    await page.waitForTimeout(100);
  }
  fail(context, `${what} did not appear in the terminal within ${TERMINAL_WAIT_MS / 1000} s: ${JSON.stringify(text.slice(-300))}`);
  return null;
}

async function typeLine(page, line) {
  await page.keyboard.type(line);
  await page.keyboard.press("Enter");
}

async function terminalSize(page) {
  return page.evaluate(() => {
    const terminal = window.__terminals[window.__terminals.length - 1];
    return terminal ? `${terminal.rows}x${terminal.cols}` : "";
  });
}

async function webTerminal(browser, width) {
  const context = `terminal-${width}`;
  const height = width < 600 ? 800 : 900;
  const browserContext = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width, height }, deviceScaleFactor: 1 });
  await instrument(browserContext);
  const priming = await browserContext.newPage();
  await priming.goto(IDP_PRIME.replace("login_hint=admin", `login_hint=${encodeURIComponent(TERMINAL_USER)}`));
  await priming.close();
  const page = await browserContext.newPage();
  const problems = [];
  const frames = [];
  page.on("websocket", (socket) =>
    socket.on("framereceived", (event) => {
      if (typeof event.payload === "string") {
        frames.push(event.payload);
      }
    }),
  );
  watch(page, problems);
  await page.goto(`${ORIGIN}/`);
  await page.waitForSelector("a.btn-primary");
  await page.click("a.btn-primary");
  await page.waitForSelector(".rail a", { state: "attached" });
  await page.goto(`${ORIGIN}/#/terminal`);
  await page.waitForSelector(".panel.quick");
  await page.click('.quick-row:has(.name:text-is("node-a")) button:has-text("Choose login")');
  await page.click('.quick-row:has(.name:text-is("node-a")) label.pick-login:has(input[value="deploy"])');
  await shot(page, context, "terminal-picker");
  await page.click(".panel.quick footer .btn-primary");
  await page.waitForSelector(".term-host canvas");
  await page.waitForFunction(() => /Connected/.test(document.querySelector(".statusbar [role=status]")?.textContent || ""), null, { timeout: TERMINAL_WAIT_MS });
  await page.click(".term-host");
  await typeLine(page, "echo hello-$((6*7))");
  await terminalShows(page, context, "hello-42", /^hello-42$/m);
  await typeLine(page, "seq 1 200000 | tail -n 1");
  await terminalShows(page, context, "200000", /^200000$/m);
  await shot(page, context, "terminal-session");
  await typeLine(page, "echo size-before-$(stty size | tr ' ' x)");
  const before = await terminalShows(page, context, "the size before the resize", /^size-before-(\d+x\d+)$/m);
  const shown = await terminalSize(page);
  if (before && before[1] !== shown) {
    fail(context, `the shell sees ${before[1]} while the page shows ${shown}`);
  }
  await page.setViewportSize(width < 600 ? { width, height: height - 240 } : { width: width - 360, height: height - 200 });
  const resizeDeadline = Date.now() + TERMINAL_WAIT_MS;
  while ((await terminalSize(page)) === shown && Date.now() < resizeDeadline) {
    await page.waitForTimeout(100);
  }
  const resized = await terminalSize(page);
  if (resized === shown) {
    fail(context, `the terminal kept ${shown} after the window was resized`);
  }
  await typeLine(page, "echo size-after-$(stty size | tr ' ' x)");
  const after = await terminalShows(page, context, "the size after the resize", /^size-after-(\d+x\d+)$/m);
  if (after && after[1] !== resized) {
    fail(context, `after the resize the shell sees ${after[1]} while the page shows ${resized}`);
  }
  await typeLine(page, "exit");
  await page.waitForSelector(".term-banner:has-text('Session ended')", { timeout: TERMINAL_WAIT_MS });
  const ended = await page.textContent(".term-banner");
  if (!/exited with status 0/.test(ended)) {
    fail(context, `the ended banner says: ${ended.slice(0, 160)}`);
  }
  const session = frames
    .map((payload) => {
      try {
        return JSON.parse(payload);
      } catch {
        return {};
      }
    })
    .find((frame) => frame.t === "ready" && typeof frame.session_id === "string");
  const sessionId = session ? session.session_id : null;
  if (!sessionId) {
    fail(context, "the server sent no session id in the ready frame");
  } else {
    terminals.push({ width, session: sessionId });
  }
  await shot(page, context, "terminal-ended");
  for (const violation of await page.evaluate(() => window.__csp)) {
    problems.push(`CSP violation: ${violation}`);
  }
  for (const problem of problems) {
    fail(context, problem);
  }
  await browserContext.close();
}

async function run(browser, width, index) {
  const context = `real-${width}`;
  const browserContext = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width, height: width < 600 ? 800 : 900 },
    deviceScaleFactor: 1,
  });
  const priming = await browserContext.newPage();
  await priming.goto(IDP_PRIME);
  await priming.close();
  const page = await browserContext.newPage();
  const problems = [];
  watch(page, problems);
  await signIn(page, context);
  await listNodes(page, context);
  await pendingQueue(page, context);
  await serverToken(page, context, `e2e${index}-`);
  await clusterToken(page, context, `e2e-kube-${index}`);
  const [code, name] = PENDING[index];
  await approvePending(page, context, code, name);
  await sessionsShow(page, context, index === 0 ? "live" : null);
  await revoke(page, context, REVOKE[index]);
  if (index === 0) {
    await sessionsShow(page, context, "ended");
  }
  for (const problem of problems) {
    fail(context, problem);
  }
  await browserContext.close();
}

async function main() {
  await mkdir(OUT, { recursive: true });
  const browser = await chromium.launch({
    args: [`--host-resolver-rules=MAP jaunt.e2e.test 127.0.0.1:${WEB_PORT}, MAP idp.e2e.test 127.0.0.1:${IDP_PORT}`],
  });
  try {
    for (const [index, width] of WIDTHS.entries()) {
      await webTerminal(browser, width);
      await run(browser, width, index);
    }
  } finally {
    await browser.close();
    await writeFile(TERMINAL_OUT, JSON.stringify({ sessions: terminals }));
  }
  console.log(`screens captured: ${seen.length}`);
  console.log(`screenshots: ${OUT}`);
  if (failures.length > 0) {
    console.error(`${failures.length} failure(s):`);
    for (const entry of failures) {
      console.error(` - ${entry}`);
    }
    process.exitCode = 1;
  } else {
    console.log("the real-stack browser run passed");
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
