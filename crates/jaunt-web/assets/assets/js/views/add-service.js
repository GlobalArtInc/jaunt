import { el, replace, uniqueId } from "../dom.js";
import { isAbsolutePath, isDnsLabel, isHost, isHostPort, isIpAddress, labelProblem, pgHbaLine, postgresConfSnippet, postgresServiceYaml, tcpServiceYaml } from "../commands.js";
import { clean, timeWithSeconds } from "../format.js";
import { icon } from "../icons.js";
import { createPoller } from "../poller.js";
import { S } from "../strings.js";
import { banner, button, crumbs, errorLine, linkButton, pageHead, selectInput, textInput } from "../ui.js";
import { currentStep, guideList, guideStep, labelsText, loadServers, snippet, validatedField, waitBox } from "./add-parts.js";
import { labelEditor } from "./label-editor.js";
import { readResource, rejectionHref, serviceHref } from "./resource-parts.js";
import { readService, sameLabels } from "./service-data.js";

const SERVICES = "/v1/admin/services";
const RESOURCES = "/v1/web/resources";
const PAGE = 200;
const PAGES = 3;
const LABEL_MESSAGES = { count: S.add.form.labelsCount, key: S.add.form.labelsKey, reserved: S.add.form.labelsReserved, value: S.add.form.labelsValue };

function sameRequest(service, wanted) {
  if (service.addressHint !== wanted.address) {
    return false;
  }
  if (wanted.serverName === "") {
    return true;
  }
  const tls = service.settings && typeof service.settings.tls === "object" && service.settings.tls !== null ? service.settings.tls : {};
  return tls.server_name === wanted.serverName;
}

async function findPending(ctx, nodeId, kind, name, wanted) {
  let other = null;
  let cursor = null;
  for (let round = 0; round < PAGES; round += 1) {
    const page = await ctx.api.get(SERVICES, { state: "pending", node_id: nodeId, limit: PAGE, cursor });
    const list = Array.isArray(page && page.services) ? page.services : [];
    for (const entry of list) {
      if (entry && entry.kind === kind && entry.name === name) {
        const service = readService(entry);
        if (sameRequest(service, wanted)) {
          return { match: service, other: null };
        }
        if (other === null) {
          other = service;
        }
      }
    }
    cursor = page && typeof page.next === "string" && page.next !== "" ? page.next : null;
    if (cursor === null) {
      break;
    }
  }
  return { match: null, other };
}

async function findRejected(ctx, nodeId, kind, name, wanted) {
  let cursor = null;
  for (let round = 0; round < PAGES; round += 1) {
    const page = await ctx.api.get(RESOURCES, { kind, state: "rejected", q: name, limit: PAGE, cursor });
    const rows = Array.isArray(page && page.resources) ? page.resources.map(readResource).filter((row) => row !== null) : [];
    const match = rows.find(
      (row) => row.state === "rejected" && row.kind === kind && row.name === name && row.rejectionId !== null && row.host !== null && row.host.id === nodeId && row.addressHint === wanted.address && sameLabels(row.labels, wanted.labels),
    );
    if (match !== undefined) {
      return match;
    }
    cursor = page && typeof page.next === "string" && page.next !== "" ? page.next : null;
    if (cursor === null) {
      break;
    }
  }
  return null;
}

function agentStep(ctx, onChange) {
  const select = el("select", {}, el("option", { value: "", text: S.add.agent.loading }));
  select.disabled = true;
  const slot = el("div", { role: "alert" });
  select.id = uniqueId("agent");
  const fieldNode = el("div", { class: "field" }, el("label", { for: select.id, text: S.add.agent.label }), select, slot);
  let servers = [];

  function placeholder() {
    select.replaceChildren(el("option", { value: "", text: S.add.agent.pick }));
    select.disabled = true;
  }

  async function load() {
    slot.replaceChildren();
    let loaded;
    try {
      loaded = await loadServers(ctx);
    } catch (error) {
      if (error.status === 401 || !ctx.isCurrent()) {
        return;
      }
      placeholder();
      slot.replaceChildren(errorLine(S.add.agent.failed), button(S.retry, { small: true, onClick: load }));
      return;
    }
    if (!ctx.isCurrent()) {
      return;
    }
    servers = loaded.servers;
    if (servers.length === 0) {
      placeholder();
      slot.replaceChildren(el("p", { class: "muted", role: "status", text: S.add.agent.none }));
      return;
    }
    select.replaceChildren(el("option", { value: "", text: S.add.agent.pick }), ...servers.map((server) => el("option", { value: server.id, text: S.add.agent.option(server.name, server.noSsh) })));
    select.disabled = false;
    if (loaded.more) {
      slot.replaceChildren(el("p", { class: "muted small", text: S.add.agent.more }));
    }
  }

  select.addEventListener("change", onChange);
  const hint = el("p", { class: "field-hint" }, S.add.agent.hint, " ", S.add.agent.addFirst, " ", el("a", { href: "#/add/server", text: S.add.agent.addFirstLink }));
  return { element: el("div", {}, fieldNode, hint), load, current: () => servers.find((server) => server.id === select.value) || null };
}

function createForm(kind, text, onChange) {
  const postgres = kind === "postgres";
  const name = textInput({ placeholder: postgres ? "lk-ru-prod" : "grafana", maxlength: 63 });
  const address = textInput({ placeholder: postgres ? "192.0.2.15:5432" : "192.0.2.40:3000", maxlength: 300 });
  const labels = labelEditor({}, { onChange });
  const labelsError = el("div", { role: "alert" });
  const parts = {
    name,
    address,
    labels,
    labelsError,
    nameField: validatedField({ label: text.nameLabel, control: name }),
    addressField: validatedField({ label: text.addressLabel, control: address, hint: text.addressHint }),
    labelsBlock: el("fieldset", { class: "field wide" }, el("legend", { text: text.labelsHeading }), labels.element, labelsError),
  };
  if (postgres) {
    parts.tls = textInput({ placeholder: "lk-ru-prod-01", maxlength: 253 });
    parts.tlsField = validatedField({ label: text.tlsLabel, control: parts.tls, hint: text.tlsHint });
    parts.ca = textInput({ placeholder: "/etc/jaunt/pg-ca.pem", maxlength: 1024 });
    parts.caField = validatedField({ label: text.caLabel, control: parts.ca, hint: text.caHint });
    const group = uniqueId("audit");
    parts.auditText = el("input", { type: "radio", name: group, id: uniqueId("audit-text"), checked: true });
    parts.auditDigest = el("input", { type: "radio", name: group, id: uniqueId("audit-digest") });
  } else {
    parts.idle = selectInput(text.idle, "3600");
    parts.idleField = validatedField({ label: text.idleLabel, control: parts.idle });
  }
  return parts;
}

function formNodes(postgres, parts, text) {
  const base = [parts.nameField.element, parts.addressField.element];
  if (!postgres) {
    return [...base, parts.idleField.element, parts.labelsBlock];
  }
  const option = (input, title, note) => el("div", { class: "check" }, input, el("label", { for: input.id }, title, el("br"), el("span", { class: "muted small", text: note })));
  return [
    ...base,
    parts.tlsField.element,
    parts.caField.element,
    el(
      "fieldset",
      { class: "field wide" },
      el("legend", { text: text.auditLegend }),
      el("div", { class: "radio-list" }, option(parts.auditText, text.auditText, text.auditTextNote), option(parts.auditDigest, text.auditDigest, text.auditDigestNote)),
      el("p", { class: "field-hint", text: text.auditHint }),
    ),
    parts.labelsBlock,
  ];
}

function readForm(postgres, parts) {
  const common = S.add.fields;
  const name = parts.name.value.trim();
  const address = parts.address.value.trim();
  let ok = true;
  parts.nameField.clear();
  parts.addressField.clear();
  parts.labelsError.replaceChildren();
  if (name !== "" && !isDnsLabel(name)) {
    parts.nameField.error(common.nameInvalid);
    ok = false;
  }
  if (address !== "" && !isHostPort(address)) {
    parts.addressField.error(common.addressInvalid);
    ok = false;
  }
  const labels = parts.labels.read();
  if (labels === null) {
    ok = false;
  } else if (labelProblem(labels) !== null) {
    parts.labelsError.replaceChildren(errorLine(LABEL_MESSAGES[labelProblem(labels)]));
    ok = false;
  }
  const complete = ok && name !== "" && address !== "";
  if (!postgres) {
    const idleSecs = Number(parts.idle.value);
    return { yaml: complete ? tcpServiceYaml({ name, labels, address, idleSecs }) : null, name, address, serverName: "", labels };
  }
  const tls = parts.tls.value.trim();
  const ca = parts.ca.value.trim();
  parts.tlsField.clear();
  parts.caField.clear();
  if (tls !== "" && !isHost(tls)) {
    parts.tlsField.error(common.tlsInvalid);
    ok = false;
  }
  if (ca !== "" && !isAbsolutePath(ca)) {
    parts.caField.error(common.caInvalid);
    ok = false;
  }
  const audit = parts.auditDigest.checked ? "digest" : "text";
  const yaml = complete && ok && ca !== "" ? postgresServiceYaml({ name, labels, address, serverName: tls, caFile: ca, audit }) : null;
  return { yaml, name, address, serverName: tls, labels };
}

function trustStep(ctx) {
  const text = S.add.database;
  const download = el("a", { class: "btn", href: "/v1/admin/ca/db-client.pem", download: "jaunt-db-client-ca.pem" }, icon("copy", { size: "sm" }), el("span", { text: text.download }));
  const conf = snippet(ctx, { title: text.confTitle });
  conf.setText(postgresConfSnippet());
  const ip = textInput({ placeholder: "192.0.2.25", maxlength: 45 });
  const ipField = validatedField({ label: text.agentIp, control: ip, hint: text.agentIpHint });
  const hba = snippet(ctx, { title: text.hbaTitle });
  hba.setText(null, text.hbaNeeds);
  const reload = snippet(ctx, { title: text.reloadTitle });
  reload.setText(text.reloadCommand);
  ip.addEventListener("input", () => {
    const value = ip.value.trim();
    ipField.clear();
    if (value !== "" && !isIpAddress(value)) {
      ipField.error(text.agentIpInvalid);
    }
    hba.setText(value !== "" && isIpAddress(value) ? pgHbaLine(value) : null, text.hbaNeeds);
  });
  return [
    el("p", { text: text.trustIntro }),
    el("p", {}, download, el("span", { class: "muted small inline-hint", text: " " + text.downloadNote })),
    conf.element,
    el("p", { class: "muted note", text: text.confNote }),
    ipField.element,
    hba.element,
    reload.element,
    banner("warn", text.trustWarnTitle, text.trustWarnBody),
  ];
}

export async function addServiceView(ctx, kind) {
  const postgres = kind === "postgres";
  const text = postgres ? S.add.database : S.add.tcp;
  const indexes = postgres ? { agent: 0, trust: 1, describe: 2, apply: 3, wait: 4 } : { agent: 0, describe: 1, apply: 2, wait: 3 };
  const steps = text.steps.map((title, position) => guideStep({ index: position + 1, total: text.steps.length, title }));
  const agent = agentStep(ctx, update);
  const parts = createForm(kind, text, update);
  const yaml = snippet(ctx, { title: text.yamlTitle("…") });
  const apply = snippet(ctx, { title: S.add.apply.snippetTitle("…") });
  const sessionsNote = el("p", { class: "muted note", hidden: true });
  const watch = button(S.add.apply.watch, { kind: "primary", small: true, disabled: true });
  const box = waitBox();
  let poller = null;
  let watching = null;

  steps[indexes.agent].set(agent.element);
  if (postgres) {
    steps[indexes.trust].set(...trustStep(ctx));
  }
  steps[indexes.describe].set(el("div", { class: "form-grid two" }, ...formNodes(postgres, parts, text)), yaml.element, el("p", { class: "muted note", text: S.add.yamlPlace }), postgres ? null : el("p", { class: "muted note", text: text.yamlNote }));
  steps[indexes.apply].set(
    apply.element,
    sessionsNote,
    el("p", { class: "muted note", text: S.add.apply.note }),
    el("p", { class: "muted note" }, S.add.apply.check, " ", el("code", { text: S.add.apply.checkCommand }), " ", S.add.apply.checkResult),
    el("p", { class: "muted note", text: S.add.apply.older }),
    el("div", { class: "actions" }, watch),
  );
  steps[indexes.wait].set(box.element);
  box.show({ tone: "waiting", title: S.add.apply.idle });
  replace(ctx.main, crumbs([{ text: S.add.crumb, href: "#/add" }, { text: postgres ? S.nav.add.database : S.nav.add.tcp }]), pageHead(text.heading), el("p", { text: text.intro }), guideList(...steps));

  function stamp(node, form) {
    return [node.id, form.name, form.address, form.serverName].join("|");
  }

  function stateOf() {
    return { node: agent.current(), form: readForm(postgres, parts) };
  }

  function update() {
    const { node, form } = stateOf();
    const nodeName = node === null ? null : node.name;
    yaml.element.querySelector(".snippet-head span").textContent = text.yamlTitle(nodeName === null ? "…" : nodeName);
    apply.element.querySelector(".snippet-head span").textContent = S.add.apply.snippetTitle(nodeName === null ? "…" : nodeName);
    yaml.setText(form.yaml, text.yamlNeeds);
    apply.setText(node === null ? null : S.add.apply.command, S.add.apply.needs);
    sessionsNote.hidden = nodeName === null;
    sessionsNote.textContent = nodeName === null ? "" : S.add.apply.sessions(nodeName);
    const ready = node !== null && form.yaml !== null;
    watch.disabled = !ready || (poller !== null && poller.active());
    if (watching !== null && (!ready || watching !== stamp(node, form))) {
      poller.stop();
      watching = null;
      watch.textContent = S.add.apply.watch;
      watch.disabled = !ready;
      box.show({ tone: "waiting", title: S.add.apply.changed });
    }
    currentStep(steps, node === null ? indexes.agent : form.yaml === null ? indexes.describe : indexes.apply);
  }

  function startWatching() {
    const { node, form } = stateOf();
    if (node === null || form.yaml === null) {
      return;
    }
    if (poller !== null) {
      poller.destroy();
    }
    const name = form.name;
    const address = form.address;
    const labels = form.labels;
    const wanted = { address, serverName: form.serverName, labels };
    watching = stamp(node, form);
    watch.disabled = true;
    watch.textContent = S.add.apply.watching;
    const view = { phase: "waiting", found: null, other: null, rejected: null, line: null, paused: false };

    function paint() {
      if (view.phase === "found") {
        box.show({
          tone: "found",
          title: text.found(name, node.name),
          lines: [text.foundBody(address, labelsText(labels)), S.add.approvalDelay],
          actions: [linkButton(text.review(name), serviceHref(view.found.id), { kind: "primary", small: true })],
        });
      } else if (view.rejected !== null && view.phase === "waiting") {
        box.show({
          tone: "stuck",
          title: S.add.rejectedBefore.title(name),
          lines: [S.add.rejectedBefore.body, S.add.wait.leave],
          actions: [linkButton(S.add.rejectedBefore.show, rejectionHref(view.rejected.rejectionId, node.id), { kind: "primary", small: true })],
          meta: view.paused ? S.add.wait.paused : view.line,
        });
      } else if (view.other !== null) {
        box.show({
          tone: "stuck",
          title: text.otherTitle(name),
          lines: [text.otherBody(node.name, view.other.addressHint === null ? S.none : clean(view.other.addressHint)), S.add.wait.leave],
          actions: [linkButton(text.otherReview, serviceHref(view.other.id), { kind: "primary", small: true })],
          meta: view.paused ? S.add.wait.paused : view.line,
        });
      } else if (view.phase === "timeout") {
        box.show({ tone: "stuck", title: S.add.wait.timeoutTitle, lines: [S.add.wait.timeoutBody], actions: [button(S.add.wait.again, { small: true, onClick: startWatching })] });
      } else if (view.phase === "refused") {
        box.show({ tone: "stuck", title: S.add.wait.stopped, lines: [S.add.wait.refusedBody] });
      } else {
        box.show({ tone: "waiting", title: text.waiting(node.name, name), lines: [S.add.wait.leave], meta: view.paused ? S.add.wait.paused : view.line });
      }
    }

    poller = createPoller({
      check: async () => {
        const found = await findPending(ctx, node.id, kind, name, wanted);
        const rejected = found.match === null ? await findRejected(ctx, node.id, kind, name, wanted) : null;
        return { done: found.match !== null, service: found.match, other: found.other, rejected };
      },
      onUpdate(result) {
        view.line = S.add.wait.checked(timeWithSeconds(Math.floor(Date.now() / 1000)));
        view.other = result.other;
        view.rejected = result.rejected;
        if (result.done) {
          view.found = result.service;
          view.phase = "found";
        }
        paint();
      },
      onStop(reason) {
        if (reason === "deadline") {
          view.phase = "timeout";
        } else if (reason === "refused" || reason === "unauthorized") {
          view.phase = "refused";
        }
        watch.textContent = S.add.apply.watch;
        watch.disabled = false;
        if (view.phase !== "found") {
          watching = null;
        }
        paint();
      },
      onTrouble(error, delay) {
        view.line = error && error.status === 429 ? S.add.wait.troubleBusy(Math.ceil(delay / 1000)) : S.add.wait.trouble;
        paint();
      },
      onPause(value) {
        view.paused = value;
        paint();
      },
    });
    paint();
    poller.start();
  }

  ctx.onCleanup(() => {
    if (poller !== null) {
      poller.destroy();
    }
  });
  watch.addEventListener("click", startWatching);
  const inputs = [parts.name, parts.address, parts.tls, parts.ca].filter(Boolean);
  for (const control of inputs) {
    control.addEventListener("input", update);
  }
  for (const control of [parts.auditText, parts.auditDigest, parts.idle].filter(Boolean)) {
    control.addEventListener("change", update);
  }
  update();
  await agent.load();
  update();
}

export const addDatabaseView = (ctx) => addServiceView(ctx, "postgres");
export const addTcpView = (ctx) => addServiceView(ctx, "tcp");
