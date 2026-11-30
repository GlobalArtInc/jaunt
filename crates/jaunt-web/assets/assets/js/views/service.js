import { el, encodeSegment, replace, uniqueId } from "../dom.js";
import { openConfirm } from "../dialog.js";
import { genericMessage } from "../errors.js";
import { clean, time } from "../format.js";
import { S } from "../strings.js";
import { badge, banner, button, chips, crumbs, dataTable, facts, linkButton, pageHead, panel } from "../ui.js";
import { accessSection, rolesTable } from "./access-tables.js";
import { labelEditor } from "./label-editor.js";
import { canConnect, connectMenu, isIdentifier, kindMark, labelLink, readResource, rejectionHref, serverHref, stateBadges } from "./resource-parts.js";
import { agoText, changedParts, comparisonRows, describeAllow, labelDiff, readRevisions, readService, sameLabels, settingRows } from "./service-data.js";
import { setFlash, takeFlash } from "./shared.js";

const SERVICES = "/v1/admin/services";
const SESSIONS = "/v1/admin/sessions";
const PREVIEW = "/v1/admin/access/preview";
const RESOURCES = "/v1/web/resources";
const RECENT_LIMIT = 10;
const DECIDED_CODES = ["service_pending", "service_approved", "service_removed"];

function path(id, suffix = "") {
  return SERVICES + "/" + encodeURIComponent(id) + suffix;
}

async function section(load) {
  try {
    return { value: await load(), error: null };
  } catch (error) {
    if (error && error.status === 401) {
      throw error;
    }
    return { value: null, error };
  }
}

function dash() {
  return el("span", { class: "muted", "aria-label": S.resources.notApplicable, text: S.none });
}

function rowLike(service, { changeWaiting, changeRejected }) {
  const flags = [];
  if (changeWaiting) {
    flags.push("change_waiting");
  }
  if (service.state === "pending" && service.conflict !== null) {
    flags.push("name_taken");
  }
  if (service.state === "approved" && !service.announced) {
    flags.push("withdrawn");
  }
  const state = changeRejected ? "change_rejected" : service.state === "approved" ? (service.node.connected && service.announced ? "connected" : "offline") : service.state;
  return { kind: service.kind, state, flags, revoked: false };
}

function hostLink(service) {
  if (service.node.id === null || service.node.name === null) {
    return dash();
  }
  return el("a", { href: serverHref(service.node.id), text: clean(service.node.name) });
}

export function factValue(row) {
  if (row.text === null) {
    return S.service.unknownValue;
  }
  const value = row.mono ? el("span", { class: "mono", text: row.text }) : row.text;
  return row.note ? el("span", {}, value, el("span", { class: "sub-line", text: row.note })) : value;
}

function labelChips(labels) {
  return chips(labels, labelLink);
}

function markedLabel(sign, key, value, word, tag) {
  return el(tag, { class: "chg" }, el("span", { class: "visually-hidden", text: word }), sign + " " + clean(key) + ": " + clean(value));
}

export function labelDiffCell(before, after) {
  const { kept, removed, added } = labelDiff(before, after);
  if (removed.length === 0 && added.length === 0) {
    return el("span", { class: "same", text: S.service.same });
  }
  return el(
    "span",
    {},
    kept.length > 0 ? chips(Object.fromEntries(kept)) : null,
    removed.map(([key, value]) => [markedLabel("−", key, value, S.service.removedWord, "del"), " "]),
    added.map(([key, value]) => [markedLabel("+", key, value, S.service.addedWord, "ins"), " "]),
  );
}

function settingDiffCell(before, after) {
  if (before === after) {
    return el("span", { class: "same", text: S.service.same });
  }
  return el(
    "span",
    {},
    before === null ? null : el("del", { class: "chg" }, el("span", { class: "visually-hidden", text: S.service.removedWord }), "− " + before),
    " ",
    after === null ? null : el("ins", { class: "chg" }, el("span", { class: "visually-hidden", text: S.service.addedWord }), "+ " + after),
  );
}

function diffTable(kind, approved, requested) {
  const before = comparisonRows(kind, approved.settings, approved.addressHint);
  const after = comparisonRows(kind, requested.settings, requested.addressHint);
  const rows = [[S.service.labels, labelChips(approved.labels), labelDiffCell(approved.labels, requested.labels)]];
  for (const row of before) {
    const other = after.find((candidate) => candidate.key === row.key);
    rows.push([row.label, row.text === null ? S.service.unknownValue : row.text, settingDiffCell(row.text, other ? other.text : null)]);
  }
  return dataTable({
    caption: S.service.changeCaption,
    columns: [{ label: S.service.colSetting }, { label: S.service.colApproved(approved.revision) }, { label: S.service.colRequested(requested.revision) }],
    rows,
  });
}

function lineKey(prefix, kind, entry) {
  const line = describeAllow(kind, entry);
  return { key: prefix + "|" + line.role + "|" + line.who + "|" + line.grants, line, prefix };
}

function lineNode({ line, prefix }) {
  return el("li", {}, prefix === "" ? null : prefix + " ", S.service.roleWord, el("strong", { text: line.role }), line.who ? " (" + line.who + ")" : "", line.grants ? ": " + line.grants : "");
}

function reachLines(kind, preview, prefixAllow, prefixDeny) {
  const list = (value) => (Array.isArray(value) ? value.filter((entry) => entry && typeof entry === "object" && typeof entry.role === "string") : []);
  return [...list(preview.allows).map((entry) => lineKey(prefixAllow, kind, entry)), ...list(preview.denies).map((entry) => lineKey(prefixDeny, kind, entry))];
}

function impactBlocks(kind, before, after) {
  const was = reachLines(kind, before, "", S.service.deniedPrefix);
  const now = reachLines(kind, after, "", S.service.deniedPrefix);
  const wasKeys = new Set(was.map((entry) => entry.key));
  const nowKeys = new Set(now.map((entry) => entry.key));
  const gains = [...now.filter((entry) => entry.prefix === "" && !wasKeys.has(entry.key)), ...was.filter((entry) => entry.prefix !== "" && !nowKeys.has(entry.key))];
  const loses = [...was.filter((entry) => entry.prefix === "" && !nowKeys.has(entry.key)), ...now.filter((entry) => entry.prefix !== "" && !wasKeys.has(entry.key))];
  const block = (title, list, none) =>
    el("div", {}, el("h3", { text: title }), list.length === 0 ? el("p", { class: "muted", text: none }) : el("ul", {}, list.map(lineNode)));
  return el("div", { class: "impact" }, block(S.service.gains, gains, S.service.noGain), block(S.service.loses, loses, S.service.noLose));
}

async function preview(ctx, kind, name, labels) {
  return ctx.api.post(PREVIEW, { kind, name, labels });
}

function settingsPanel(service, approvedRev) {
  const shown = approvedRev || service;
  const rows = settingRows(service.kind, shown.settings, shown.addressHint);
  const entries = [
    [S.service.colKind, el("span", {}, kindMark(service.kind), " " + S.service.kindSuffix[service.kind])],
    [S.service.nameForClients, el("code", { text: clean(service.name) })],
    [S.service.livesOn, service.node.id === null ? null : el("span", {}, hostLink(service), " ", badge(service.node.connected ? "ok" : "off", service.node.connected ? S.resources.states.connected : S.resources.states.offline))],
    ...rows.map((row) => [row.label, factValue(row)]),
    [S.service.labels, labelChips(shown.labels)],
    [S.service.approvedFact, approvedRev && approvedRev.approvedAt !== null ? S.service.approvedBy(approvedRev.revision, time(approvedRev.approvedAt), approvedRev.approvedBy === null ? null : clean(approvedRev.approvedBy)) : service.state === "approved" && service.approvedAt !== null ? S.service.approvedBy(service.revision, time(service.approvedAt), service.approvedBy === null ? null : clean(service.approvedBy)) : null],
    [S.service.lastAnnounced, service.announced ? agoText(service.lastSeenAt) || null : S.service.notAnnounced],
  ];
  const approved = approvedRev !== null;
  return panel(approved ? S.service.settingsTitle : S.service.settingsTitleNeutral, el("div", {}, approved ? el("p", { class: "muted small", text: S.service.settingsNote }) : null, facts(entries)));
}

function sessionStateBadge(state) {
  const word = Object.hasOwn(S.service.sessionStates, state) ? S.service.sessionStates[state] : clean(state);
  return badge(state === "active" ? "live" : state === "routed" ? "info" : "off", word);
}

function sessionsTable(service, rows) {
  const database = service.kind === "postgres";
  const columns = [{ label: S.service.colSession }, { label: S.service.colUser }, ...(database ? [{ label: S.service.colDbUser }] : []), { label: S.service.colState }, { label: S.service.colStarted, className: "cell-time" }, { label: S.service.colOutcome, className: "cell-time" }];
  return dataTable({
    caption: S.service.recentCaption(clean(service.name)),
    columns,
    rows: rows.map((session) => [
      typeof session.id === "string" ? el("a", { class: "mono name", href: "#/sessions/" + encodeSegment(session.id), text: clean(session.id.slice(0, 8)) }) : S.none,
      clean(session.user_email || session.user_id),
      ...(database ? [el("span", {}, el("code", { text: clean(session.db_user) }), " / ", el("code", { text: clean(session.db_name) }))] : []),
      sessionStateBadge(session.state),
      typeof session.created_at === "number" ? time(session.created_at) : S.none,
      typeof session.ended_at === "number" ? time(session.ended_at) : S.none,
    ]),
  });
}

function historyTable(service, revisions) {
  const stateBadge = (rev) => {
    const word = S.service.revisionStates[rev.state] || clean(rev.state);
    const mark = badge(rev.state === "pending" ? "wait" : rev.state === "approved" ? "ok" : "off", word);
    if (rev.state === "retired") {
      mark.setAttribute("title", S.service.retiredTip);
    }
    return mark;
  };
  const approvedCell = (rev) => {
    if (rev.state === "pending") {
      return S.service.requestedAt(agoText(rev.createdAt));
    }
    if (rev.approvedAt === null && rev.approvedBy === null) {
      return S.service.neverApproved;
    }
    return S.service.approvedByOn(rev.approvedBy === null ? null : clean(rev.approvedBy), rev.approvedAt === null ? "" : time(rev.approvedAt));
  };
  const outcomeCell = (rev) => {
    if (rev.state === "pending") {
      return S.service.outcomeWaiting;
    }
    if (rev.state === "approved") {
      return S.none;
    }
    const who = rev.closedBy === null ? null : clean(rev.closedBy);
    const when = rev.closedAt === null ? "" : time(rev.closedAt);
    return rev.outcome === null ? S.service.outcomeClosed(who, when) : S.service.outcomes[rev.outcome](who, when);
  };
  const changed = (rev, index) => {
    const older = revisions[index + 1];
    if (!older) {
      return rev.revision === 1 ? S.service.firstRequest : S.service.earlierNotShown;
    }
    const parts = changedParts(service.kind, older, rev);
    return parts.length > 0 ? parts.join("; ") : S.service.noChange;
  };
  return dataTable({
    caption: S.service.historyCaption(clean(service.name)),
    columns: [{ label: S.service.colRevision }, { label: S.service.colState }, { label: S.service.colLabels, className: "cell-labels" }, { label: S.service.colChanged }, { label: S.service.colApprovedBy }, { label: S.service.colClosed }],
    rows: revisions.map((rev, index) => [el("span", { class: rev.state === "approved" ? "rev-current" : null, text: String(rev.revision) }), stateBadge(rev), labelChips(rev.labels), changed(rev, index), approvedCell(rev), outcomeCell(rev)]),
  });
}

function noteLine(text) {
  return el("p", { class: "muted", text });
}

function failureNote(error, deniedText, failedText) {
  return noteLine(error && error.status === 403 ? deniedText : failedText);
}

function mapDecisionError(error, service) {
  if (error.status === 409 && error.code === "node_not_active") {
    return { title: S.service.nodeGone(clean(service.name), clean(service.node.name || "")), body: S.service.nodeGoneBody };
  }
  if (error.status === 409 && error.code === "service_name_taken") {
    return { title: S.service.nameTaken(S.resources.kinds[service.kind], clean(service.name), service.conflict && service.conflict.nodeName ? clean(service.conflict.nodeName) : ""), body: S.service.nameTakenBody };
  }
  return { title: genericMessage(error), body: null };
}

function notFound() {
  return Object.assign(new Error("not found"), { status: 404 });
}

async function findApproved(ctx, service) {
  const page = await ctx.api.get(SERVICES, { node_id: service.node.id, state: "approved", limit: 200 });
  const list = Array.isArray(page && page.services) ? page.services : [];
  for (const entry of list) {
    if (entry && entry.kind === service.kind && entry.name === service.name) {
      return readService(entry);
    }
  }
  return null;
}

function revisionOf(service, state) {
  return { id: service.id, revision: service.revision, labels: service.labels, settings: service.settings, addressHint: service.addressHint, approvedBy: state === "approved" ? service.approvedBy : null, approvedAt: state === "approved" ? service.approvedAt : null, closedBy: null, closedAt: null, outcome: null, createdAt: service.createdAt, state };
}

function holdButton(ctx, control, seconds) {
  if (!seconds) {
    return;
  }
  control.disabled = true;
  const timer = setTimeout(() => {
    control.disabled = false;
  }, seconds * 1000);
  ctx.onCleanup(() => clearTimeout(timer));
}

export async function serviceView(ctx) {
  const [id] = ctx.params;
  if (!isIdentifier(id)) {
    throw notFound();
  }
  const service = readService(await ctx.api.get(path(id)));
  if (!ctx.isCurrent()) {
    return;
  }
  ctx.setTitle(clean(service.name));
  const canSessions = ctx.can("sessions.read");
  const canPolicy = ctx.can("policy.read");
  const name = clean(service.name);
  const hostName = clean(service.node.name || "");

  const [revisionsResult, accessResult, sessionsResult] = await Promise.all([
    section(async () => readRevisions(await ctx.api.get(path(id, "/revisions")))),
    canSessions ? section(() => ctx.api.get(path(id, "/access"))) : Promise.resolve(null),
    canSessions ? section(() => ctx.api.get(SESSIONS, { service_id: id, limit: RECENT_LIMIT })) : Promise.resolve(null),
  ]);
  if (!ctx.isCurrent()) {
    return;
  }
  const revisions = revisionsResult.value || [];
  let approvedRev = service.state === "approved" ? revisions.find((rev) => rev.id === service.id) || revisionOf(service, "approved") : revisions.find((rev) => rev.state === "approved") || null;
  const pendingRev = service.state === "pending" ? revisions.find((rev) => rev.id === service.id) || revisionOf(service, "pending") : revisions.find((rev) => rev.state === "pending") || null;
  let approvedService = service.state === "approved" ? service : null;
  if (pendingRev !== null && approvedRev === null && pendingRev.revision > 1 && service.node.id !== null) {
    const found = await section(() => findApproved(ctx, service));
    if (found.value) {
      approvedService = found.value;
      approvedRev = revisionOf(found.value, "approved");
    }
  }
  const needCounts = approvedRev !== null && approvedRev.id !== service.id && (approvedService === null || approvedService.counts === null);
  const [countedResult, connectResult] = await Promise.all([
    needCounts ? section(async () => readService(await ctx.api.get(path(approvedRev.id)))) : Promise.resolve(null),
    approvedRev !== null
      ? section(async () => {
          const page = await ctx.api.get(RESOURCES, { kind: service.kind, q: service.name, limit: 50 });
          const rows = Array.isArray(page && page.resources) ? page.resources.map(readResource).filter((row) => row !== null) : [];
          return rows.find((row) => row.id === approvedRev.id) || null;
        })
      : Promise.resolve(null),
  ]);
  if (!ctx.isCurrent()) {
    return;
  }
  if (countedResult !== null && countedResult.value) {
    approvedService = countedResult.value;
  }
  const counts = approvedService !== null ? approvedService.counts : service.counts;
  const review = pendingRev !== null && approvedRev === null;
  const change = pendingRev !== null && approvedRev !== null;
  const removeId = approvedRev !== null ? approvedRev.id : null;

  const previews = { before: null, after: null, error: null };
  if (change && canPolicy) {
    const outcome = await section(async () => ({
      before: await preview(ctx, service.kind, service.name, approvedRev.labels),
      after: await preview(ctx, service.kind, service.name, pendingRev.labels),
    }));
    previews.before = outcome.value ? outcome.value.before : null;
    previews.after = outcome.value ? outcome.value.after : null;
    previews.error = outcome.error;
  }
  let reachPreview = null;
  let reachError = null;
  if (review && canPolicy) {
    const outcome = await section(() => preview(ctx, service.kind, service.name, pendingRev.labels));
    reachPreview = outcome.value;
    reachError = outcome.error;
  }
  if (!ctx.isCurrent()) {
    return;
  }

  const actionError = el("div", {});
  const connectRow = connectResult && connectResult.value;
  if (connectRow && connectRow.kind === "kubernetes" && canConnect(connectRow)) {
    await ctx.connect.load();
    if (!ctx.isCurrent()) {
      return;
    }
  }
  const rejectionLink = !review && !change && connectRow && connectRow.state === "change_rejected" && connectRow.rejectionId !== null && isIdentifier(service.node.id) ? rejectionHref(connectRow.rejectionId, service.node.id) : null;
  const approvedInSync = approvedService !== null ? approvedService.inSync : null;

  function showDecisionError(error) {
    if (error.status === 409 && DECIDED_CODES.includes(error.code)) {
      setFlash("warn", S.service.someoneDecided(name));
      ctx.reload();
      return;
    }
    const mapped = mapDecisionError(error, service);
    replace(actionError, banner("danger", mapped.title, mapped.body));
  }

  function openRemove() {
    const open = counts && counts.open !== null ? counts.open : null;
    const effects = [S.service.effectsNewConnections(name)];
    if (open !== null) {
      effects.unshift(...(open > 0 ? [S.service.effectOpenSessions(open), S.service.effectsSessionsStay] : [S.service.effectOpenSessions(open)]));
    }
    if (pendingRev !== null) {
      effects.push(S.service.effectsWaiting);
    }
    effects.push(S.service.effectsAgent(hostName), S.service.effectsKept);
    const entries = [
      [S.service.removeFactKind, S.service.removeKindFact[service.kind]],
      [S.service.removeFactLivesOn, hostName],
      [S.service.removeFactAddress, approvedRev.addressHint === null ? null : clean(approvedRev.addressHint), { mono: true }],
      [S.service.removeFactOpen, open === null ? S.service.removeFactOpenUnknown : String(open)],
    ];
    openConfirm({
      title: S.service.removeTitle(S.service.kindWord[service.kind], name),
      extra: { before: [facts(entries)], after: [] },
      effects,
      danger: true,
      confirmLabel: S.service.removeConfirm(name),
      cancelLabel: S.service.removeKeep,
      typed: { expected: service.name, label: S.service.removeType(name) },
      onConfirm: () => ctx.api.del(path(removeId)),
      onError: (error) => (error.status === 409 && DECIDED_CODES.includes(error.code) ? S.service.removeAlready : null),
      onDone: () => {
        setFlash("info", S.service.removedDone(name));
        ctx.navigate("/resources", {});
      },
    });
  }

  function openReject() {
    const labelsText = Object.entries(pendingRev.labels).map(([key, value]) => clean(key) + ": " + clean(value)).join(", ");
    const entries = [
      [S.service.rejectFactAddress, pendingRev.addressHint === null ? null : clean(pendingRev.addressHint), { mono: true }],
      [S.service.rejectFactLabels, labelsText === "" ? S.none : labelsText],
    ];
    openConfirm({
      title: S.service.rejectTitle(name, hostName),
      extra: { before: [facts(entries)], after: [] },
      effects: [...(change ? S.service.rejectEffectsChange(approvedRev.revision) : S.service.rejectEffectsNew(name, pendingRev.revision)), ...S.service.rejectEffectsRemembered(hostName)],
      danger: true,
      confirmLabel: change ? S.service.rejectConfirmChange : S.service.rejectConfirmNew,
      cancelLabel: change ? S.service.rejectKeepChange : S.service.rejectKeepNew,
      onConfirm: () => ctx.api.post(path(pendingRev.id, "/reject")),
      onError: (error) => (error.status === 409 && DECIDED_CODES.includes(error.code) ? S.service.removeAlready : null),
      onDone: () => {
        ctx.adjustPending({ services: -1 });
        setFlash("info", S.service.rejected(name));
        if (change) {
          ctx.reload();
        } else {
          ctx.navigate("/resources", {});
        }
      },
    });
  }

  async function approve(control, labels) {
    control.disabled = true;
    replace(actionError);
    try {
      await ctx.api.post(path(pendingRev.id, "/approve"), labels === null ? {} : { labels });
    } catch (error) {
      if (!ctx.isCurrent()) {
        return;
      }
      showDecisionError(error);
      control.disabled = false;
      holdButton(ctx, control, error.status === 429 ? error.retryAfter : 0);
      return;
    }
    if (!ctx.isCurrent()) {
      return;
    }
    ctx.adjustPending({ services: -1 });
    setFlash("info", S.service.approved(name));
    ctx.navigate("/resources/service/" + encodeSegment(pendingRev.id), {});
  }

  const headActions = [];
  if (connectRow && canConnect(connectRow)) {
    headActions.push(connectMenu(ctx, connectRow));
  }
  if (removeId !== null) {
    headActions.push(button(S.service.remove, { kind: "danger-outline", onClick: openRemove }));
  }

  const kindLine = el(
    "div",
    { class: "kind-line" },
    kindMark(service.kind, { sub: false }),
    service.kind === "postgres" ? el("span", { class: "muted", text: S.resources.kindSub.postgres }) : null,
    stateBadges(rowLike(service, { changeWaiting: change, changeRejected: rejectionLink !== null })),
    review ? el("span", { class: "muted", text: S.service.reviewKindLine(pendingRev.revision) }) : null,
  );

  const parts = [crumbs([{ text: S.service.crumbResources, href: "#/resources" }, { text: name }]), takeFlash()];

  if (review) {
    const label = S.service.kindSentence[service.kind];
    const nameTaken = service.conflict !== null;
    const blocked = nameTaken || !service.node.active;
    const reviewRows = settingRows(service.kind, pendingRev.settings, pendingRev.addressHint);
    const address = reviewRows.find((row) => row.key === "address");
    const lead = service.kind === "kubernetes" ? S.service.subjectLeadKubernetes(hostName) : service.kind === "postgres" ? S.service.subjectLeadDatabase(hostName) : S.service.subjectLead(hostName);
    const subjectValue = service.kind === "kubernetes" ? reviewRows.filter((row) => row.text !== null).map((row) => row.label + ": " + row.text).join(" · ") : address && address.text !== null ? address.text : S.service.unknownValue;
    const extra = service.kind === "postgres" ? reviewRows.filter((row) => row.key !== "address" && row.text !== null).map((row) => row.label + ": " + row.text).join(" · ") : "";
    const editor = labelEditor(pendingRev.labels, { onChange: () => refreshReach() });
    const reachSlot = el("div", {});
    let stamp = 0;

    function paintReach(result, error) {
      if (!canPolicy) {
        replace(reachSlot, noteLine(S.service.previewDenied));
        return;
      }
      if (error !== null) {
        replace(reachSlot, noteLine(error.status === 403 ? S.service.previewDenied : S.service.previewFailed));
        return;
      }
      const allows = result && Array.isArray(result.allows) ? result.allows.filter((entry) => entry && typeof entry === "object" && typeof entry.role === "string") : [];
      replace(reachSlot, allows.length === 0 ? noteLine(S.service.reachNone) : rolesTable(service.kind, allows, S.service.reachCaption));
    }

    async function refreshReach() {
      if (!canPolicy) {
        return;
      }
      const labels = editor.read();
      if (labels === null) {
        return;
      }
      stamp += 1;
      const mine = stamp;
      const outcome = await section(() => preview(ctx, service.kind, service.name, labels));
      if (mine === stamp && ctx.isCurrent()) {
        paintReach(outcome.value, outcome.error);
      }
    }

    paintReach(reachPreview, reachError);
    const approveButton = button(S.service.approve(name), {
      kind: "primary",
      disabled: blocked,
      onClick: () => {
        const labels = editor.read();
        if (labels !== null) {
          approve(approveButton, sameLabels(labels, pendingRev.labels) ? null : labels);
        }
      },
    });
    const reasons = [];
    if (nameTaken) {
      const holder = service.conflict.nodeId === null ? [] : [linkButton(clean(service.conflict.nodeName || ""), serverHref(service.conflict.nodeId), { small: true })];
      reasons.push(banner("warn", S.service.nameTakenBy(clean(service.conflict.nodeName || "")), S.service.nameTakenBody, ...holder));
    }
    if (!service.node.active) {
      reasons.push(banner("danger", S.service.nodeGone(name, hostName), S.service.nodeGoneBody));
    }
    parts.push(
      pageHead(S.service.reviewTitle(label, name)),
      kindLine,
      el(
        "div",
        { class: "subject" },
        el("p", { class: "subject-label", text: lead }),
        el("p", { class: "subject-value", text: subjectValue }),
        extra === "" ? null : el("p", { class: "muted", text: extra }),
        el("p", { class: "muted", text: service.kind === "kubernetes" ? S.service.subjectTailKubernetes(name) : S.service.subjectTail(name) }),
      ),
      ...reasons,
      el(
        "div",
        { class: "cols" },
        panel(
          S.service.requestTitle,
          facts([
            [S.service.requestName, el("span", {}, el("strong", { class: "mono", text: name }), " ", nameTaken ? el("span", { class: "warn-line", text: S.service.nameTakenBy(clean(service.conflict.nodeName || "")) }) : el("span", { class: "ok-line", text: S.service.nameFree })), {}],
            [S.service.colKind, kindMark(service.kind)],
            [S.service.announcedBy, el("span", {}, hostLink(service), " ", badge(service.node.connected ? "ok" : "off", service.node.connected ? S.resources.states.connected : S.resources.states.offline))],
            ...reviewRows.map((row) => [row.label, factValue(row)]),
            [S.service.requested, pendingRev.createdAt === null ? null : time(pendingRev.createdAt) + " (" + agoText(pendingRev.createdAt) + ")"],
          ]),
        ),
        el(
          "div",
          {},
          panel(S.service.labelsTitle, el("div", {}, el("p", { text: S.service.labelsBody(name) }), editor.element)),
          panel(S.service.reachTitle, el("div", {}, el("p", { class: "muted small", text: S.service.reachNote }), reachSlot)),
        ),
      ),
      actionError,
      el("div", { class: "actions" }, approveButton, button(S.service.rejectRequest, { kind: "danger-outline", onClick: openReject })),
      blocked ? el("p", { class: "muted small", text: S.service.approveBlocked }) : null,
      el("p", { class: "muted small", text: S.service.approveHint(name) }),
    );
    replace(ctx.main, ...parts);
    return;
  }

  parts.push(pageHead(name, { actions: headActions }), kindLine);
  if (service.state === "removed") {
    const closed = revisions.find((rev) => rev.id === service.id);
    const word = closed && closed.outcome === "rejected" ? S.service.rejectedBanner : S.service.removedBanner;
    parts.push(banner("warn", word(name), S.service.removedBannerBody, linkButton(S.service.backToResources, "#/resources", { small: true })));
  }

  if (rejectionLink !== null) {
    parts.push(banner("warn", S.service.changeRejectedTitle, S.service.changeRejectedBody, linkButton(S.service.showRejection, rejectionLink, { small: true })));
  }

  if (change) {
    let editing = false;
    let impactStamp = 0;
    const impactSlot = el("div", {});
    const editor = labelEditor(pendingRev.labels, { onChange: () => refreshImpact() });
    const editPanel = el("div", { hidden: true }, el("h3", { text: S.service.labelsTitle }), el("p", { class: "muted small", text: S.service.labelsBody(name) }), editor.element);

    function paintImpact(after, error) {
      if (previews.before === null || after === null) {
        replace(impactSlot, noteLine(!canPolicy || (error && error.status === 403) ? S.service.previewDenied : S.service.previewFailed));
        return;
      }
      replace(impactSlot, impactBlocks(service.kind, previews.before, after), el("p", { class: "muted small", text: S.service.previewNote(clean(after.policy_hash || "")) }));
    }

    async function refreshImpact() {
      if (!canPolicy || previews.before === null) {
        return;
      }
      const labels = editing ? editor.read() : pendingRev.labels;
      if (labels === null) {
        return;
      }
      impactStamp += 1;
      const mine = impactStamp;
      const outcome = await section(() => preview(ctx, service.kind, service.name, labels));
      if (mine === impactStamp && ctx.isCurrent()) {
        paintImpact(outcome.value, outcome.error);
      }
    }

    paintImpact(previews.after, previews.error);
    const approveButton = button(S.service.approveRevision(pendingRev.revision), {
      kind: "primary",
      disabled: !service.node.active,
      onClick: () => {
        const labels = editing ? editor.read() : null;
        if (editing && labels === null) {
          return;
        }
        approve(approveButton, labels === null || sameLabels(labels, pendingRev.labels) ? null : labels);
      },
    });
    const editButton = button(S.service.editLabelsApprove, {
      onClick: () => {
        editing = !editing;
        editPanel.hidden = !editing;
        editButton.textContent = editing ? S.service.hideLabelEdit : S.service.editLabelsApprove;
        if (editing) {
          editPanel.querySelector("input").focus();
        } else {
          refreshImpact();
        }
      },
    });
    const headingId = uniqueId("change-title");
    const changeParts = changedParts(service.kind, approvedRev, pendingRev);
    parts.push(
      el(
        "section",
        { class: "panel panel-accent", "aria-labelledby": headingId },
        el("header", {}, el("h2", { id: headingId, text: S.service.changeTitle }), el("span", { class: "sub", text: S.service.changeSub(pendingRev.revision, agoText(pendingRev.createdAt), hostName) })),
        el(
          "div",
          { class: "body" },
          el("p", { text: approvedInSync === true ? S.service.changeWaitingLabels : S.service.changeWaitingSettings }),
          changeParts.length > 0 ? el("p", { class: "muted", text: S.service.changeLead(changeParts) }) : null,
          diffTable(service.kind, approvedRev, pendingRev),
          impactSlot,
          editPanel,
          actionError,
        ),
        el("footer", {}, approveButton, editButton, button(S.service.rejectChange, { kind: "danger-outline", onClick: openReject })),
      ),
    );
  }

  parts.push(
    el(
      "div",
      { class: "cols" },
      el("div", { class: "facts-wide" }, settingsPanel(service, approvedRev)),
      counts && counts.open !== null && counts.day !== null ? panel(S.service.sessionsTitle, el("p", {}, S.service.sessionsOpen(counts.open) + " · " + S.service.sessionsDay(counts.day))) : null,
    ),
  );

  if (canSessions) {
    let body;
    if (sessionsResult.error) {
      body = failureNote(sessionsResult.error, S.service.recentDenied, S.service.recentFailed);
    } else {
      const list = Array.isArray(sessionsResult.value && sessionsResult.value.sessions) ? sessionsResult.value.sessions.filter((entry) => entry && typeof entry === "object").slice(0, RECENT_LIMIT) : [];
      body = list.length === 0 ? noteLine(S.service.recentNone) : sessionsTable(service, list);
    }
    parts.push(panel(S.service.recentTitle, body));
  }

  let historyBody;
  if (revisionsResult.error) {
    historyBody = noteLine(S.service.historyFailed);
  } else if (revisions.length === 0) {
    historyBody = noteLine(S.service.historyNone);
  } else {
    historyBody = el("div", {}, historyTable(service, revisions), el("p", { class: "muted small", text: S.service.historyNote }));
  }
  parts.push(panel(S.service.historyTitle, historyBody));

  if (canSessions) {
    const hint = service.kind === "postgres" ? S.service.accessHintDatabase : service.kind === "kubernetes" ? S.service.accessHintKubernetes : S.service.accessHint;
    const body = accessResult.error ? failureNote(accessResult.error, S.service.accessDenied, S.service.accessFailed) : accessSection(service.kind, accessResult.value, { kindWord: S.service.kindWord[service.kind], hint });
    parts.push(panel(S.service.accessTitle(S.service.kindWord[service.kind]), body));
  }

  replace(ctx.main, ...parts);
}
