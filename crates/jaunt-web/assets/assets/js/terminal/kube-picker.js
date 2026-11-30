import { el, replace, uniqueId } from "../dom.js";
import { clean } from "../format.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { badge, banner, button, chips, errorLine } from "../ui.js";
import { copyCommand } from "../views/resource-parts.js";
import { emptyState } from "../views/shared.js";
import { startCountdown } from "./countdown.js";
import { terminalHooks } from "./hooks.js";
import { isClusterName, isContainerName, isKubeTarget, isKubeUser, isNamespace, isPodName, MAX_CONTAINER, MAX_NAMESPACE, MAX_POD } from "./kube-names.js";

const MAX_QUERY = 128;
const MAX_DRAWN = 50;
const SKELETON_ROWS = 6;
const PLATE_BADGES = { full: "rec", output: "ro", off: "off" };

function includesText(haystack, query) {
  return query === "" || haystack.toLowerCase().includes(query);
}

function clusterMatches(entry, query) {
  const labels = Object.entries(entry.labels).map(([key, value]) => key + ":" + value + " " + key + "=" + value);
  return includesText([entry.cluster, ...labels].join(" "), query);
}

function podMatches(pod, query) {
  return includesText([pod.name, ...pod.containers.map((container) => container.name)].join(" "), query);
}

function runningWord(container) {
  const text = S.terminal.kube.picker;
  return el("span", { class: "run " + (container.running ? "run-on" : "run-off") }, container.running ? text.running : text.notRunning);
}

function skeleton(rows = SKELETON_ROWS) {
  return el("ul", { class: "skel-list", "aria-hidden": "true" }, Array.from({ length: rows }, () => el("li")));
}

function loadingRow(message) {
  return el("div", { class: "status-row", role: "status" }, icon("refresh", { size: "sm" }), el("span", { text: message }));
}

export function createKubePicker({ connect, count, max, preselect, inline, onOpen, onCancel }) {
  const text = S.terminal.kube.picker;
  const kube = connect.kube;
  const limited = max !== null && count >= max;
  const clock = () => terminalHooks.connection.clock;
  const state = { cluster: null, user: null, namespace: null, pod: null, container: null, manualPod: false };
  const ui = {
    clusterQuery: "",
    clustersBusy: false,
    ns: { phase: "idle", data: null, failure: null, manual: false, query: "", draft: "" },
    pods: { phase: "idle", data: null, failure: null, manual: false, query: "", podDraft: "", containerDraft: "", expanded: null, refreshing: false },
  };
  const tokens = { ns: 0, pods: 0 };
  let countdown = null;
  let disposed = false;
  let activated = false;
  let preselectDone = false;
  let focusStep = null;

  const live = el("p", { class: "visually-hidden", role: "status" });
  const guide = el("ol", { class: "guide" });
  const plateSlot = el("div", {});
  const targetSlot = el("div", {});
  const body = el("div", { class: "kpick" }, guide, targetSlot, plateSlot, live);
  const countText = el("span", { class: "muted small grow", text: text.count(count, max) });
  const primary = button(text.openWaiting, { kind: "primary", disabled: true, onClick: () => submit() });
  const cancel = button(text.cancel, { onClick: () => onCancel() });
  const footer = inline ? [countText, primary] : [countText, cancel, primary];

  function say(message) {
    live.textContent = message;
  }

  function cluster() {
    return state.cluster === null ? null : kube.cluster(state.cluster);
  }

  function needsUserStep() {
    const entry = cluster();
    return entry !== null && entry.users.length > 1;
  }

  function execBlocked() {
    return ui.ns.phase === "ready" && ui.ns.data !== null && !ui.ns.data.execSupported;
  }

  function refusedByPolicy() {
    return (ui.ns.failure !== null && ui.ns.failure.kind === "denied") || (ui.pods.failure !== null && ui.pods.failure.kind === "denied");
  }

  function currentStep() {
    const entry = cluster();
    if (entry === null || !entry.connected || refusedByPolicy()) {
      return "cluster";
    }
    if (needsUserStep() && state.user === null) {
      return "user";
    }
    if (state.namespace === null || execBlocked()) {
      return "namespace";
    }
    return "pod";
  }

  function stepList() {
    const entry = cluster();
    if (entry !== null && (!entry.connected || refusedByPolicy())) {
      return ["cluster", "namespace"];
    }
    if (entry === null && kube.loaded() && (kube.loadError() !== null || kube.enabled() === false || kube.clusters().length === 0)) {
      return ["cluster"];
    }
    const list = ["cluster"];
    if (needsUserStep()) {
      list.push("user");
    }
    list.push("namespace");
    if (!execBlocked()) {
      list.push("pod");
    }
    return list;
  }

  function targetValue() {
    const entry = cluster();
    if (entry === null || !entry.connected || state.namespace === null || state.pod === null || execBlocked()) {
      return null;
    }
    const target = { cluster: entry.cluster, namespace: state.namespace, pod: state.pod, container: state.container, user: state.user };
    return isKubeTarget(target) ? target : null;
  }

  function targetSummary(target) {
    return [target.cluster, target.namespace, target.pod, target.container === null ? text.onlyContainer : target.container].map(clean).join(" / ");
  }

  function paintFooter() {
    const target = targetValue();
    const ok = target !== null && !limited;
    primary.textContent = ok ? text.openIn(clean(target.container === null ? target.pod : target.container)) : text.openWaiting;
    primary.disabled = !ok;
    countText.textContent = limited ? text.atLimit(max) : text.count(count, max);
  }

  function paintTarget() {
    const target = targetValue();
    replace(targetSlot, target === null ? null : el("p", { class: "target-line" }, text.opensIn, el("span", { class: "mono", text: targetSummary(target) })));
    paintFooter();
  }

  function paintPlate() {
    const entry = cluster();
    const denied = ui.ns.failure !== null && ui.ns.failure.kind === "denied";
    if (entry === null || entry.recording === null || denied) {
      replace(plateSlot);
      return;
    }
    const [short, long] = text.plate[entry.recording];
    replace(plateSlot, el("div", { class: "rec-plate", role: "note" }, badge(PLATE_BADGES[entry.recording], short), el("p", { text: long })));
  }

  function submit() {
    const target = targetValue();
    if (target === null || limited) {
      return;
    }
    onOpen({ cluster: target.cluster, namespace: target.namespace, pod: target.pod, container: target.container, user: target.user });
  }

  function clearBelow(step) {
    const from = ["cluster", "user", "namespace"].indexOf(step);
    tokens.pods += 1;
    if (from <= 1) {
      tokens.ns += 1;
      ui.ns = { phase: "idle", data: null, failure: null, manual: false, query: "", draft: "" };
      state.namespace = null;
      state.user = null;
    }
    if (from === 0) {
      state.cluster = null;
      ui.clusterQuery = "";
    }
    if (from === 2) {
      state.namespace = null;
    }
    state.pod = null;
    state.container = null;
    state.manualPod = false;
    ui.pods = { phase: "idle", data: null, failure: null, manual: false, query: "", podDraft: "", containerDraft: "", expanded: null, refreshing: false };
  }

  function stepTitle(id) {
    return text.steps[id];
  }

  function stepNumber(id, list) {
    return list.indexOf(id) + 1;
  }

  function summaryRow(id, value, extra) {
    const change = button(text.change, { small: true, onClick: () => changeStep(id) });
    change.setAttribute("aria-label", text.changeLabel(stepTitle(id), value));
    return el("div", { class: "guide-summary" }, el("span", { class: "mono", text: clean(value) }), ...extra, change);
  }

  function clusterSummary(entry) {
    const labels = Object.keys(entry.labels).length > 0 ? chips(entry.labels) : null;
    return summaryRow("cluster", entry.cluster, [entry.connected ? badge("ok", text.online) : badge("off", text.offline), labels]);
  }

  function doneBody(id) {
    if (id === "cluster") {
      const entry = cluster();
      const single = entry !== null && entry.users.length === 1 && state.user !== null ? el("p", { class: "muted names" }, text.actBefore, el("span", { class: "mono", text: clean(state.user) }), text.actAfter) : null;
      return [clusterSummary(entry), single];
    }
    if (id === "user") {
      return [summaryRow("user", state.user, [])];
    }
    if (id === "namespace") {
      return [summaryRow("namespace", state.namespace, [])];
    }
    return [];
  }

  function stepItem(id, list, current) {
    const position = list.indexOf(id);
    const currentPosition = list.indexOf(current);
    const done = position < currentPosition;
    const isCurrent = id === current;
    const heading = el("h2", { tabindex: "-1", data: { step: id } }, stepTitle(id), done ? el("span", { class: "visually-hidden", text: text.doneWord }) : null);
    let content;
    if (done) {
      content = doneBody(id);
    } else if (isCurrent) {
      content = currentBody(id);
    } else {
      content = [el("p", { class: "muted small", text: laterHint(id) })];
    }
    return el(
      "li",
      { class: "guide-step " + (done ? "done" : isCurrent ? "current" : "later"), "aria-current": isCurrent ? "step" : null, data: { id } },
      el("span", { class: "guide-num", "aria-hidden": "true", text: done ? text.doneMark : String(stepNumber(id, list)) }),
      el("div", { class: "guide-body" }, heading, ...content),
    );
  }

  function laterHint(id) {
    const entry = cluster();
    if (id === "pod") {
      return namespaceTyped() ? text.waitNamespaceEnter : text.waitNamespace;
    }
    if (entry === null) {
      return text.waitCluster;
    }
    if (!entry.connected) {
      return text.waitOnline;
    }
    return needsUserStep() && state.user === null ? text.waitUser : text.waitCluster;
  }

  function namespaceTyped() {
    return ui.ns.manual || (ui.ns.data !== null && (ui.ns.data.namespaces === null || ui.ns.data.tooLarge));
  }

  function paint() {
    if (disposed) {
      return;
    }
    stopCountdown();
    const list = stepList();
    const current = currentStep();
    replace(
      guide,
      list.map((id) => stepItem(id, list, current)),
    );
    paintPlate();
    paintTarget();
    if (focusStep !== null) {
      const wanted = focusStep;
      focusStep = null;
      const scope = guide.querySelector('[data-id="' + wanted + '"]');
      const first = scope === null ? null : scope.querySelector("[data-first]:not(:disabled)") || scope.querySelector("h2");
      if (first !== null) {
        first.focus();
      }
    }
  }

  function claimFocus(step) {
    const holder = document.activeElement;
    if (!holder || holder === document.body || guide.contains(holder)) {
      focusStep = step;
    }
  }

  function stopCountdown() {
    if (countdown !== null) {
      countdown.stop();
      countdown = null;
    }
  }

  function changeStep(id) {
    clearBelow(id);
    focusStep = id;
    if (id === "namespace" && ui.ns.data === null) {
      loadNamespaces();
      return;
    }
    paint();
  }

  function chooseCluster(entry) {
    clearBelow("cluster");
    state.cluster = entry.cluster;
    if (entry.users.length === 1) {
      state.user = entry.users[0];
    }
    say(text.clusterChosen(clean(entry.cluster)));
    if (!entry.connected) {
      focusStep = "cluster";
      paint();
      return;
    }
    if (entry.users.length > 1) {
      focusStep = "user";
      paint();
      return;
    }
    focusStep = "namespace";
    loadNamespaces();
  }

  function chooseUser(user) {
    clearBelow("user");
    state.user = user;
    focusStep = "namespace";
    loadNamespaces();
  }

  async function loadNamespaces({ force = false } = {}) {
    tokens.ns += 1;
    const mine = tokens.ns;
    ui.ns = { ...ui.ns, phase: "loading", failure: null };
    paint();
    const result = await kube.namespaces({ cluster: state.cluster, user: state.user, force, stale: () => mine !== tokens.ns || disposed });
    if (mine !== tokens.ns || disposed) {
      return;
    }
    if (result.ok) {
      ui.ns = { ...ui.ns, phase: "ready", data: result.value, failure: null, manual: false };
      say(namespacesAnnouncement(result.value));
    } else {
      ui.ns = { ...ui.ns, phase: "failed", failure: result.failure };
    }
    claimFocus("namespace");
    paint();
  }

  function namespacesAnnouncement(data) {
    if (!data.execSupported) {
      return text.unsupportedTitle(clean(state.cluster));
    }
    return data.namespaces === null || data.tooLarge ? text.namespacesManual : text.namespacesLoaded(data.namespaces.length);
  }

  function chooseNamespace(name) {
    if (!isNamespace(name)) {
      return;
    }
    tokens.pods += 1;
    ui.ns.manual = false;
    state.namespace = name;
    state.pod = null;
    state.container = null;
    state.manualPod = false;
    ui.pods = { phase: "idle", data: null, failure: null, manual: false, query: "", podDraft: "", containerDraft: "", expanded: null, refreshing: false };
    focusStep = "pod";
    loadPods();
  }

  async function loadPods({ force = false } = {}) {
    tokens.pods += 1;
    const mine = tokens.pods;
    const again = ui.pods.data !== null && ui.pods.phase !== "failed";
    ui.pods = { ...ui.pods, phase: again ? "ready" : "loading", refreshing: again, failure: null };
    paint();
    const result = await kube.pods({ cluster: state.cluster, namespace: state.namespace, user: state.user, force, stale: () => mine !== tokens.pods || disposed });
    if (mine !== tokens.pods || disposed) {
      return;
    }
    if (result.ok) {
      ui.pods = { ...ui.pods, phase: "ready", data: result.value, failure: null, refreshing: false, expanded: null };
      if (state.pod !== null && !state.manualPod && !stillSelectable(result.value.pods || [])) {
        state.pod = null;
        state.container = null;
      }
      say(result.value.pods === null ? text.podsManual : text.podsLoaded(result.value.pods.length));
    } else {
      ui.pods = { ...ui.pods, phase: "failed", failure: result.failure, refreshing: false };
    }
    claimFocus("pod");
    paint();
  }

  function stillSelectable(pods) {
    const pod = pods.find((entry) => entry.name === state.pod);
    return pod !== undefined && pod.containers.some((container) => container.name === state.container && container.running);
  }

  function failureBanner(failure, { retry, another }) {
    const entry = text.failures[failure.kind] || text.failures.unexpected;
    const named = clean(state.cluster === null ? "" : state.cluster);
    const actions = [];
    if (failure.kind === "denied" || failure.kind === "invalid") {
      const choose = button(text.chooseOtherCluster, { small: true, onClick: () => changeStep("cluster") });
      choose.setAttribute("data-first", "");
      actions.push(choose);
    } else if (failure.kind !== "off" && failure.kind !== "expired") {
      const again = button(text.tryAgain, { small: true, onClick: retry });
      again.setAttribute("data-first", "");
      actions.push(again);
      if (another) {
        actions.push(another);
      }
    }
    const shown = banner(failure.kind === "denied" ? "danger" : "warn", entry.title(named), typeof entry.body === "function" ? entry.body(named) : entry.body, ...actions);
    if (failure.kind === "rate") {
      const left = el("span", { "aria-live": "off" });
      const again = actions[0];
      shown.querySelector(".banner-body > p").append(" ", left);
      again.disabled = true;
      stopCountdown();
      countdown = startCountdown({
        clock: clock(),
        seconds: Math.max(1, kube.cooldown() || failure.retryAfter || 1),
        onTick: (seconds) => {
          left.textContent = text.retryIn(seconds);
        },
        onDone: () => {
          left.textContent = text.tryNow;
          again.disabled = false;
          countdown = null;
          say(text.tryNow);
        },
      });
    }
    return shown;
  }

  function searchField({ label, placeholder, value, onInput }) {
    const input = el("input", { type: "search", class: "search-input search-solo", placeholder, "aria-label": label, autocomplete: "off", spellcheck: "false", maxlength: String(MAX_QUERY), value, data: { first: "" } });
    input.addEventListener("input", () => onInput(input.value));
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
      }
    });
    return el("label", { class: "search-field" }, el("span", { class: "visually-hidden", text: label }), icon("search"), input);
  }

  function manualField({ label, hint, value, validate, buttonLabel, onSubmit, onInput, maxlength, first }) {
    const id = uniqueId("kube-name");
    const errorSlot = el("div", {});
    const input = el("input", {
      id,
      type: "text",
      value,
      autocomplete: "off",
      spellcheck: "false",
      autocapitalize: "off",
      maxlength: String(maxlength),
      "aria-describedby": id + "-hint",
      data: first ? { first: "" } : {},
    });
    function commit() {
      const wanted = input.value.trim();
      const problem = validate(wanted);
      if (problem !== null) {
        replace(errorSlot, errorLine(problem));
        input.setAttribute("aria-invalid", "true");
        input.focus();
        return;
      }
      replace(errorSlot);
      input.removeAttribute("aria-invalid");
      onSubmit(wanted);
    }
    input.addEventListener("input", () => {
      replace(errorSlot);
      input.removeAttribute("aria-invalid");
      onInput(input.value.trim());
    });
    input.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        commit();
      }
    });
    return el(
      "div",
      { class: "manual" },
      el(
        "div",
        { class: "inline-form" },
        el("div", { class: "field" }, el("label", { for: id, text: label }), input, el("p", { class: "field-hint", id: id + "-hint", text: hint }), errorSlot),
        button(buttonLabel, { onClick: commit }),
      ),
    );
  }

  function namespaceBody() {
    const phase = ui.ns.phase;
    const named = clean(state.cluster);
    if (phase === "loading" || phase === "idle") {
      return [loadingRow(text.asking(named)), skeleton()];
    }
    if (phase === "failed") {
      return [failureBanner(ui.ns.failure, { retry: () => loadNamespaces({ force: true }) })];
    }
    const data = ui.ns.data;
    if (!data.execSupported) {
      return [unsupportedBanner()];
    }
    const manualOnly = data.namespaces === null || data.tooLarge;
    if (manualOnly || ui.ns.manual || data.namespaces.length === 0) {
      return namespaceManual(data, manualOnly);
    }
    return namespaceList(data);
  }

  function unsupportedBanner() {
    const cluster = state.cluster;
    const command = "jaunt kube login " + cluster;
    const copy = button(text.copyLogin, { small: true, onClick: () => copyCommand({ announce: say }, command) });
    copy.setAttribute("data-first", "");
    copy.prepend(icon("copy", { size: "sm" }), " ");
    const shown = banner("warn", text.unsupportedTitle(clean(cluster)), text.unsupportedBody, copy);
    shown.querySelector(".banner-body > p").after(el("pre", { class: "command", text: command + "\n" + text.unsupportedKubectl }));
    return shown;
  }

  function namespaceManual(data, manualOnly) {
    const named = clean(state.cluster);
    const reason = data.tooLarge ? text.namespacesTooLarge(named) : data.namespaces === null ? text.namespacesDenied(named) : data.namespaces.length === 0 ? text.namespacesNone(named) : null;
    const form = manualField({
      label: text.namespaceLabel,
      hint: text.namespaceHint,
      value: ui.ns.draft,
      validate: (value) => (isNamespace(value) ? null : text.namespaceInvalid),
      buttonLabel: text.listPods,
      onInput: (value) => {
        ui.ns.draft = value;
      },
      onSubmit: (value) => chooseNamespace(value),
      maxlength: MAX_NAMESPACE,
      first: true,
    });
    const back = manualOnly || data.namespaces === null || data.namespaces.length === 0 ? null : el("p", { class: "pick-more" }, button(text.showList, { kind: "ghost", small: true, onClick: () => toggleNamespaceManual(false) }));
    return [reason === null ? null : el("p", { class: "muted names", text: reason }), form, back];
  }

  function toggleNamespaceManual(value) {
    ui.ns.manual = value;
    focusStep = "namespace";
    paint();
  }

  function namespaceList(data) {
    const slot = el("div", {});
    function paintList() {
      const wanted = ui.ns.query.trim().toLowerCase();
      const found = data.namespaces.filter((name) => includesText(name, wanted));
      const shown = found.slice(0, MAX_DRAWN);
      replace(
        slot,
        found.length === 0
          ? el("p", { class: "muted", text: text.noNamespaceMatch })
          : el(
              "ul",
              { class: "pick-list cols" },
              shown.map((name) => el("li", {}, el("button", { type: "button", class: "pick-btn", on: { click: () => chooseNamespace(name) } }, el("span", { class: "mono", text: clean(name) })))),
            ),
        found.length > shown.length ? el("p", { class: "muted small", text: text.drawnMore(shown.length, found.length) }) : null,
      );
    }
    const search = searchField({
      label: text.namespaceFilter,
      placeholder: text.namespacePlaceholder(data.namespaces.length),
      value: ui.ns.query,
      onInput: (value) => {
        ui.ns.query = value;
        paintList();
      },
    });
    paintList();
    return [
      search,
      data.truncated ? banner("info", text.namespacesTruncated(data.namespaces.length), text.namespacesTruncatedBody) : null,
      slot,
      el("p", { class: "pick-more" }, button(text.enterName, { kind: "ghost", small: true, onClick: () => toggleNamespaceManual(true) })),
    ];
  }

  function podBody() {
    const phase = ui.pods.phase;
    const named = clean(state.namespace);
    if (phase === "loading" || phase === "idle") {
      return [loadingRow(text.askingPods(named)), skeleton()];
    }
    if (phase === "failed") {
      return [
        failureBanner(ui.pods.failure, {
          retry: () => loadPods({ force: true }),
          another: button(text.chooseOtherNamespace, { small: true, onClick: () => changeStep("namespace") }),
        }),
      ];
    }
    const data = ui.pods.data;
    const manualOnly = data.pods === null || data.tooLarge;
    if (manualOnly) {
      return [el("p", { class: "muted names", text: data.tooLarge ? text.podsTooLarge(named) : text.podsDenied(named) }), ...podManual(true)];
    }
    if (data.pods.length === 0 && !data.truncated && !ui.pods.manual) {
      return [podsEmpty(named)];
    }
    return podList(data, named);
  }

  function podsEmpty(named) {
    const refresh = refreshButton(true);
    return emptyState(
      text.noPodsTitle(named),
      text.noPodsBody,
      el("div", { class: "actions center" }, refresh, holdWhileWaiting(refresh), button(text.chooseOtherNamespace, { onClick: () => changeStep("namespace") })),
      "kubernetes",
    );
  }

  function holdWhileWaiting(control) {
    const wait = kube.cooldown();
    if (wait <= 0) {
      return null;
    }
    control.disabled = true;
    const left = el("span", { class: "muted small", "aria-live": "off" });
    stopCountdown();
    countdown = startCountdown({
      clock: clock(),
      seconds: wait,
      onTick: (seconds) => {
        left.textContent = text.retryIn(seconds);
      },
      onDone: () => {
        left.textContent = text.tryNow;
        control.disabled = false;
        countdown = null;
        say(text.tryNow);
      },
    });
    return left;
  }

  function refreshButton(plain) {
    const busy = ui.pods.refreshing || ui.pods.phase === "loading";
    const control = button(text.refreshList, { kind: plain ? undefined : "ghost", small: !plain, disabled: busy, onClick: () => loadPods({ force: true }) });
    control.prepend(icon("refresh", { size: "sm" }), " ");
    control.setAttribute("data-first", "");
    return control;
  }

  function podManual(withFirst) {
    const podField = manualField({
      label: text.podLabel,
      hint: text.podHint,
      value: ui.pods.podDraft,
      validate: (value) => (isPodName(value) ? null : text.podInvalid),
      buttonLabel: text.usePod,
      onInput: (value) => {
        ui.pods.podDraft = value;
        if (state.manualPod && state.pod !== value) {
          state.pod = null;
          paintTarget();
        }
      },
      onSubmit: (value) => {
        state.pod = value;
        state.manualPod = true;
        ui.pods.podDraft = value;
        say(text.podChosen(clean(value)));
        paintTarget();
      },
      maxlength: MAX_POD,
      first: withFirst,
    });
    const containerField = manualField({
      label: text.containerLabel,
      hint: text.containerHint,
      value: ui.pods.containerDraft,
      validate: (value) => (value === "" || isContainerName(value) ? null : text.containerInvalid),
      buttonLabel: text.useContainer,
      onInput: (value) => {
        ui.pods.containerDraft = value;
        if (state.manualPod && state.container !== null && state.container !== value) {
          state.container = null;
          paintTarget();
        }
      },
      onSubmit: (value) => {
        state.container = value === "" ? null : value;
        ui.pods.containerDraft = value;
        say(value === "" ? text.containerCleared : text.containerChosen(clean(value)));
        paintTarget();
      },
      maxlength: MAX_CONTAINER,
      first: false,
    });
    return [podField, containerField];
  }

  function podList(data, named) {
    const slot = el("div", {});
    function paintList() {
      const wanted = ui.pods.query.trim().toLowerCase();
      const found = data.pods.filter((pod) => podMatches(pod, wanted));
      const shown = found.slice(0, MAX_DRAWN);
      replace(
        slot,
        found.length === 0 ? el("p", { class: "muted", text: text.noPodMatch }) : el("ul", { class: "quick-list" }, shown.map(podRow)),
        found.length > shown.length ? el("p", { class: "muted small", text: text.drawnMore(shown.length, found.length) }) : null,
      );
    }
    function podRow(pod) {
      return podRowNode(pod, repaintRow);
    }
    function repaintRow() {
      paintList();
      paintTarget();
    }
    const search = searchField({
      label: text.podFilter,
      placeholder: data.truncated ? text.podPlaceholderTruncated(data.pods.length) : text.podPlaceholder(data.pods.length),
      value: ui.pods.query,
      onInput: (value) => {
        ui.pods.query = value;
        paintList();
      },
    });
    paintList();
    const manual = data.truncated || ui.pods.manual;
    return [
      search,
      data.truncated ? banner("info", text.podsTruncated(data.pods.length), text.podsTruncatedBody) : null,
      slot,
      manual ? el("div", {}, ...podManual(false)) : null,
      manual ? null : el("p", { class: "pick-more" }, button(text.enterName, { kind: "ghost", small: true, onClick: () => togglePodManual(true) })),
      refreshLine(),
    ];
  }

  function refreshLine() {
    const control = refreshButton(false);
    return el("p", { class: "muted small refresh-line" }, text.onlyRunning, " ", control, holdWhileWaiting(control));
  }

  function togglePodManual(value) {
    ui.pods.manual = value;
    focusStep = "pod";
    paint();
  }

  function podRowNode(pod, repaint) {
    const containers = pod.containers;
    const runnable = containers.filter((container) => container.running);
    const only = containers.length === 1 && containers[0].running ? containers[0] : null;
    const chosen = state.pod === pod.name && !state.manualPod;
    const expanded = ui.pods.expanded === pod.name;
    const row = el("li", { class: "quick-row" + (expanded ? " is-open" : "") + (chosen ? " is-chosen" : "") + (runnable.length === 0 ? " is-off" : "") });
    const refocus = (match) => {
      repaint();
      const again = Array.from(guide.querySelectorAll("[data-pod]")).find((node) => node.getAttribute("data-pod") === pod.name && match(node));
      if (again) {
        again.focus();
      }
    };
    const mark = (control, label) => {
      control.setAttribute("data-pod", pod.name);
      control.setAttribute("aria-label", label);
      return control;
    };
    row.appendChild(el("span", { class: "name mono", text: clean(pod.name) }));
    if (runnable.length === 0) {
      row.appendChild(el("span", { class: "muted small", text: text.noRunning }));
    } else if (only !== null && chosen) {
      row.append(
        badge("info", text.selected),
        mark(
          button(text.change, {
            small: true,
            onClick: () => {
              state.pod = null;
              state.container = null;
              refocus(() => true);
            },
          }),
          text.changePodLabel(clean(pod.name)),
        ),
      );
    } else if (only !== null) {
      row.appendChild(
        mark(
          button(text.choose, {
            small: true,
            onClick: () => {
              state.pod = pod.name;
              state.container = only.name;
              state.manualPod = false;
              say(text.podAndContainerChosen(clean(pod.name), clean(only.name)));
              refocus(() => true);
            },
          }),
          text.chooseLabel(clean(pod.name)),
        ),
      );
    } else {
      const toggle = mark(
        button(expanded ? text.hideContainers : text.chooseContainer, {
          small: true,
          onClick: () => {
            ui.pods.expanded = expanded ? null : pod.name;
            refocus((node) => node.hasAttribute("aria-expanded"));
          },
        }),
        (expanded ? text.hideContainers : text.chooseContainer) + ": " + clean(pod.name),
      );
      toggle.setAttribute("aria-expanded", String(expanded));
      row.appendChild(toggle);
    }
    row.appendChild(
      el(
        "span",
        { class: "muted cont-line" },
        text.containersLine(containers.length),
        " ",
        containers.map((container, index) => [index > 0 ? ", " : null, clean(container.name), " ", runningWord(container)]),
      ),
    );
    if (only !== null && chosen) {
      row.appendChild(el("p", { class: "muted cont-line", text: text.oneContainer(clean(only.name)) }));
    }
    if (only === null && expanded && runnable.length > 0) {
      row.appendChild(containerChoices(pod, chosen, refocus));
    }
    return row;
  }

  function containerChoices(pod, chosen, refocus) {
    const groupName = "pc-" + pod.name;
    return el(
      "div",
      { class: "logins" },
      el(
        "fieldset",
        {},
        el("legend", { text: text.containersLegend(clean(pod.name)) }),
        el(
          "ul",
          { class: "plain pick-logins" },
          pod.containers.map((container) => {
            const input = el("input", { type: "radio", name: groupName, value: container.name, checked: chosen && state.container === container.name, disabled: !container.running });
            input.setAttribute("data-pod", pod.name);
            input.addEventListener("change", () => {
              state.pod = pod.name;
              state.container = container.name;
              state.manualPod = false;
              say(text.podAndContainerChosen(clean(pod.name), clean(container.name)));
              refocus((node) => node.value === container.name);
            });
            return el("li", {}, el("label", { class: "pick-login" + (container.running ? "" : " is-off") }, input, el("span", { class: "mono", text: clean(container.name) }), runningWord(container)));
          }),
        ),
      ),
    );
  }

  function clusterBody() {
    const entry = cluster();
    if (entry !== null) {
      return [clusterSummary(entry), offlineBanner(entry), refusedByPolicy() ? deniedBanner() : null];
    }
    if (!kube.loaded()) {
      return [loadingRow(text.loadingClusters), skeleton()];
    }
    if (kube.loadError() !== null) {
      const retry = button(text.tryAgain, { small: true, disabled: ui.clustersBusy, onClick: () => reloadClusters() });
      retry.setAttribute("data-first", "");
      return [banner("warn", text.clustersFailed, text.clustersFailedBody, retry)];
    }
    if (kube.enabled() === false) {
      return [emptyState(text.offTitle, text.offBody, null, "kubernetes")];
    }
    const clusters = kube.clusters();
    if (clusters.length === 0) {
      const refresh = button(text.refreshList, { disabled: ui.clustersBusy, onClick: () => reloadClusters() });
      refresh.setAttribute("data-first", "");
      return [emptyState(text.noClustersTitle, text.noClustersBody, el("div", { class: "actions center" }, refresh), "kubernetes")];
    }
    const slot = el("div", {});
    function paintList() {
      const wanted = ui.clusterQuery.trim().toLowerCase();
      const found = clusters.filter((item) => clusterMatches(item, wanted));
      replace(slot, found.length === 0 ? el("p", { class: "muted", text: text.noClusterMatch }) : el("ul", { class: "quick-list" }, found.slice(0, MAX_DRAWN).map(clusterRow)));
    }
    const search = searchField({
      label: text.clusterSearch,
      placeholder: text.clusterSearch,
      value: ui.clusterQuery,
      onInput: (value) => {
        ui.clusterQuery = value;
        paintList();
      },
    });
    paintList();
    return [search, slot];
  }

  function clusterRow(entry) {
    const choose = button(text.choose, { small: true, onClick: () => chooseCluster(entry) });
    choose.setAttribute("aria-label", text.chooseLabel(clean(entry.cluster)));
    return el(
      "li",
      { class: "quick-row" + (entry.connected ? "" : " is-off") },
      el("span", { class: "name", text: clean(entry.cluster) }),
      entry.connected ? badge("ok", text.online) : badge("off", text.offline),
      Object.keys(entry.labels).length > 0 ? chips(entry.labels) : null,
      entry.connected ? choose : el("span", { class: "muted small", text: text.offlineHint }),
    );
  }

  function deniedBanner() {
    const failure = ui.ns.failure !== null && ui.ns.failure.kind === "denied" ? ui.ns.failure : ui.pods.failure;
    return failureBanner(failure, { retry: () => undefined });
  }

  function offlineBanner(entry) {
    if (entry.connected) {
      return null;
    }
    const refresh = button(text.refresh, { small: true, disabled: ui.clustersBusy, onClick: () => reloadClusters() });
    refresh.setAttribute("data-first", "");
    return banner("warn", text.offlineTitle(clean(entry.cluster)), text.offlineBody, refresh);
  }

  async function reloadClusters() {
    ui.clustersBusy = true;
    focusStep = "cluster";
    paint();
    try {
      await connect.refresh();
    } finally {
      ui.clustersBusy = false;
    }
    if (!disposed) {
      reconcile();
    }
  }

  function userBody() {
    const entry = cluster();
    return [
      el("p", { class: "muted names", text: text.userIntro(clean(state.cluster)) }),
      el(
        "ul",
        { class: "pick-list" },
        entry.users.map((user, index) => {
          const pick = el("button", { type: "button", class: "pick-btn", on: { click: () => chooseUser(user) } }, el("span", { class: "mono", text: clean(user) }));
          if (index === 0) {
            pick.setAttribute("data-first", "");
          }
          return el("li", {}, pick);
        }),
      ),
    ];
  }

  function currentBody(id) {
    if (id === "cluster") {
      return clusterBody();
    }
    if (id === "user") {
      return userBody();
    }
    if (id === "namespace") {
      return namespaceBody();
    }
    return podBody();
  }

  function applyPreselect() {
    if (preselectDone || !preselect || preselect.kind !== "kube" || !kube.loaded()) {
      return;
    }
    preselectDone = true;
    if (!isClusterName(preselect.cluster)) {
      return;
    }
    const entry = kube.cluster(preselect.cluster);
    if (entry === null) {
      return;
    }
    clearBelow("cluster");
    state.cluster = entry.cluster;
    if (entry.users.length === 1) {
      state.user = entry.users[0];
    } else if (isKubeUser(preselect.user) && entry.users.includes(preselect.user)) {
      state.user = preselect.user;
    }
    if (!entry.connected || (entry.users.length > 1 && state.user === null)) {
      focusStep = entry.connected ? "user" : "cluster";
      return;
    }
    if (isNamespace(preselect.namespace)) {
      state.namespace = preselect.namespace;
      focusStep = "pod";
      loadPods({ force: preselect.fresh === true });
      return;
    }
    focusStep = "namespace";
    loadNamespaces();
  }

  function reconcile() {
    if (disposed) {
      return;
    }
    if (state.cluster !== null) {
      const entry = cluster();
      if (entry === null) {
        clearBelow("cluster");
        focusStep = "cluster";
      } else if (entry.connected && ui.ns.phase === "idle" && state.namespace === null && (entry.users.length <= 1 || state.user !== null)) {
        focusStep = "namespace";
        loadNamespaces();
        return;
      }
    }
    applyPreselect();
    paint();
  }

  paint();

  return {
    body,
    footer,
    activate() {
      activated = true;
      reconcile();
    },
    focus() {
      const scope = guide.querySelector('[aria-current="step"]');
      const first = scope === null ? null : scope.querySelector("[data-first]:not(:disabled)") || scope.querySelector("h2");
      if (first !== null) {
        first.focus();
      }
    },
    refresh() {
      if (activated) {
        reconcile();
      } else {
        paint();
      }
    },
    dispose() {
      disposed = true;
      stopCountdown();
      tokens.ns += 1;
      tokens.pods += 1;
    },
    state: () => ({ ...state }),
  };
}
