import { el, encodeSegment, replace } from "../dom.js";
import { isDnsLabel, serverEnrolCommands, serverTokenFileCommand } from "../commands.js";
import { span, timeWithSeconds } from "../format.js";
import { createPoller } from "../poller.js";
import { S } from "../strings.js";
import { banner, button, crumbs, linkButton, pageHead } from "../ui.js";
import { currentStep, guideList, guideStep, labelsText, readAddConfig, snippet, tokenSummary, validatedField, waitBox } from "./add-parts.js";
import { readTokenDetail, shortId } from "./join-token-data.js";
import { secretBox } from "./secret-box.js";
import { tokenForm } from "./token-form.js";

const TOKENS = "/v1/admin/join-tokens";
const RESOURCES = "/v1/web/resources";

async function isConnected(ctx, name) {
  const page = await ctx.api.get(RESOURCES, { kind: "server", q: name, limit: 20 });
  const rows = Array.isArray(page && page.resources) ? page.resources : [];
  const row = rows.find((entry) => entry && entry.kind === "server" && entry.name === name);
  return row !== undefined && row.state === "connected";
}

export async function addServerView(ctx) {
  const text = S.add.server;
  let config;
  try {
    config = await readAddConfig(ctx);
  } catch (error) {
    if (error.status === 401) {
      return;
    }
    replace(ctx.main, banner("danger", S.add.config.failedTitle, S.add.config.failedBody, button(S.retry, { onClick: () => ctx.reload() })));
    return;
  }
  if (!ctx.isCurrent()) {
    return;
  }
  const steps = [0, 1, 2].map((position) => guideStep({ index: position + 1, total: 3, title: text.steps[position] }));
  const form = tokenForm(ctx, { mode: "server", onCreated: showCreated });
  steps[0].set(form.element);
  steps[1].set(el("p", { class: "muted", text: text.pendingEnrol }));
  steps[2].set(el("p", { class: "muted", text: text.pendingWait }));
  currentStep(steps, 0);

  replace(
    ctx.main,
    crumbs([{ text: S.add.crumb, href: "#/add" }, { text: S.nav.add.server }]),
    pageHead(text.heading),
    el("p", { text: text.intro }),
    guideList(...steps),
    banner("info", text.codeTitle, text.codeBody, linkButton(text.codeLink, "#/approve", { small: true })),
  );
  form.focus();

  function showCreated(created) {
    const { token } = created;
    const scope = token.scope;
    steps[0].setTitle(text.doneTitle);
    steps[0].set(tokenSummary({ token }));
    currentStep(steps, 1);

    const left = token.expiresAt === null ? "" : span(Math.max(0, token.expiresAt - Math.floor(Date.now() / 1000)));
    const secret = secretBox(ctx, {
      secret: created.secret,
      warning: S.add.secret.warnServer(token.maxUses, scope.mode === "exact" ? scope.value : scope.value + "…", left),
      revokeHref: "#/join-tokens/" + encodeSegment(token.id),
    });

    const nameInput = el("input", { type: "text", value: scope.mode === "exact" ? scope.value : scope.value + "01", maxlength: "63", autocomplete: "off", spellcheck: "false" });
    const nameField = validatedField({ label: text.nameLabel, control: nameInput });
    const fileSnippet = snippet(ctx, { title: text.fileTitle });
    const enrolSnippet = snippet(ctx, { title: text.enrolTitle });
    fileSnippet.setText(serverTokenFileCommand());
    const usable = config.usable;

    function currentName() {
      const name = nameInput.value.trim();
      const allowed = scope.mode === "exact" ? name === scope.value : name.startsWith(scope.value);
      return isDnsLabel(name) && allowed ? name : null;
    }

    function paintEnrol() {
      const name = currentName();
      if (name === null) {
        nameField.error(text.nameInvalid(scope.value));
        enrolSnippet.setText(null, text.nameInvalid(scope.value));
        return;
      }
      nameField.clear();
      const commands = serverEnrolCommands({ server: config.server, pin: config.pin, name, labels: token.labels, replace: token.allowReplace });
      enrolSnippet.setText(commands, S.add.config.unusable);
    }

    if (scope.mode === "prefix") {
      nameInput.addEventListener("input", paintEnrol);
    } else {
      nameInput.readOnly = true;
    }
    paintEnrol();

    steps[1].set(
      el("p", { text: scope.mode === "exact" ? text.introExact(scope.value) : text.introPrefix(scope.value) }),
      usable ? null : banner("danger", S.add.config.unusableTitle, S.add.config.unusable),
      secret.element,
      el("p", { class: "muted note", text: S.add.secret.leaveNote }),
      el("p", { class: "muted note", text: text.install }),
      scope.mode === "prefix" ? nameField.element : null,
      el("h3", { text: text.fileHeading }),
      fileSnippet.element,
      el("p", { class: "muted note", text: text.fileNote }),
      el("h3", { text: text.enrolHeading }),
      enrolSnippet.element,
      el("p", { class: "muted note", text: text.enrolNote }),
    );
    startWaiting(token);
    steps[1].focus();
  }

  function startWaiting(token) {
    const box = waitBox();
    const seen = new Set();
    const connected = new Set();
    let turn = 0;
    const state = { phase: "waiting", paused: false, trouble: null, checkedAt: "", found: [], stuck: [], detail: null };
    let poller = null;

    function caption() {
      if (state.paused) {
        return S.add.wait.paused;
      }
      if (state.trouble !== null) {
        return state.trouble;
      }
      return state.checkedAt === "" ? null : S.add.wait.checked(state.checkedAt);
    }

    function paint() {
      const wait = S.add.wait;
      if (state.phase === "found") {
        const names = state.found;
        const detail = state.detail;
        const single = names.length === 1 ? names[0] : null;
        const actions = [];
        if (single !== null) {
          actions.push(linkButton(wait.open(single.name), "#/resources/server/" + encodeSegment(single.id), { kind: "primary", small: true }));
        }
        if (detail.state === "active" && detail.usesLeft > 0) {
          actions.push(button(wait.keep, { small: true, onClick: keepWaiting }));
        }
        box.show({
          tone: "found",
          title: single !== null ? wait.serverFound(single.name) : wait.serverFoundMany(names.length),
          lines: [wait.serverFoundBody(labelsText(detail.labels), detail.usesLeft, shortId(detail.id))],
          actions,
          meta: caption(),
        });
      } else if (state.phase === "timeout") {
        box.show({ tone: "stuck", title: wait.timeoutTitle, lines: [wait.timeoutBody], actions: [button(wait.again, { small: true, onClick: keepWaiting })] });
      } else if (state.phase === "refused") {
        box.show({ tone: "stuck", title: wait.stopped, lines: [wait.refusedBody] });
      } else if (state.stuck.length > 0) {
        box.show({ tone: "stuck", title: wait.serverStuckTitle(state.stuck[0].name), lines: [wait.serverStuckBody], meta: caption() });
      } else {
        box.show({ tone: "waiting", title: wait.serverTitle(shortId(token.id)), lines: [wait.leave], meta: caption() });
      }
    }

    async function check() {
      const detail = readTokenDetail(await ctx.api.get(TOKENS + "/" + encodeURIComponent(token.id)));
      const fresh = detail.nodes.filter((node) => !seen.has(node.id));
      const unknown = fresh.filter((node) => !connected.has(node.id));
      if (unknown.length > 0) {
        const candidate = unknown[turn % unknown.length];
        turn += 1;
        if (await isConnected(ctx, candidate.name)) {
          connected.add(candidate.id);
        }
      }
      const ready = fresh.filter((node) => connected.has(node.id));
      const waiting = fresh.filter((node) => !connected.has(node.id));
      return { done: fresh.length > 0 && waiting.length === 0, detail, ready, waiting };
    }

    function keepWaiting() {
      state.phase = "waiting";
      state.stuck = [];
      state.found = [];
      paint();
      poller.start();
    }

    poller = createPoller({
      check,
      onUpdate(result) {
        state.checkedAt = timeWithSeconds(Math.floor(Date.now() / 1000));
        state.trouble = null;
        state.detail = result.detail;
        state.stuck = result.waiting;
        if (result.done) {
          state.found = result.ready;
          for (const node of result.ready) {
            seen.add(node.id);
          }
          state.phase = "found";
        }
        paint();
      },
      onStop(reason) {
        if (reason === "deadline") {
          state.phase = "timeout";
        } else if (reason === "refused") {
          state.phase = "refused";
        }
        paint();
      },
      onTrouble(error, delay) {
        state.trouble = error && error.status === 429 ? S.add.wait.troubleBusy(Math.ceil(delay / 1000)) : S.add.wait.trouble;
        paint();
      },
      onPause(paused) {
        state.paused = paused;
        paint();
      },
    });
    ctx.onCleanup(() => poller.destroy());
    steps[2].set(box.element);
    paint();
    poller.start();
  }
}
