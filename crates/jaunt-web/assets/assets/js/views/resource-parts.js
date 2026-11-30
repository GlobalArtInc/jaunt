import { el, encodeSegment } from "../dom.js";
import { openDialog } from "../dialog.js";
import { isSafeLogin } from "../connect.js";
import { clean, recentAgo } from "../format.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { badge, button, errorLine, linkButton } from "../ui.js";
import { dropdown } from "./shared.js";

export const KINDS = ["server", "kubernetes", "postgres", "tcp"];
const KIND_ICONS = { server: "server", kubernetes: "kubernetes", postgres: "database", tcp: "plug" };
const SERVICE_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const IDENTIFIER = /^[A-Za-z0-9_-]{1,64}$/;
const LOGIN_FILTER_FROM = 6;
const MAX_LIST = 64;
const MAX_TEXT_ITEM = 128;

export function isIdentifier(value) {
  return typeof value === "string" && IDENTIFIER.test(value);
}

function isSafeServiceName(name) {
  return typeof name === "string" && SERVICE_NAME.test(name);
}

function textList(value) {
  if (!Array.isArray(value)) {
    return [];
  }
  return value.filter((item) => typeof item === "string" && item !== "" && item.length <= MAX_TEXT_ITEM).slice(0, MAX_LIST);
}

function readConnect(kind, value) {
  if (value === null || value === undefined || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  if (kind === "server") {
    return { logins: textList(value.logins).filter(isSafeLogin) };
  }
  if (kind === "postgres") {
    return { users: textList(value.db_users).filter(isSafeLogin), names: textList(value.db_names) };
  }
  if (kind === "kubernetes") {
    return { groups: textList(value.kube_groups) };
  }
  return {};
}

function readLabels(value) {
  const labels = {};
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [key, item] of Object.entries(value).slice(0, 32)) {
      if (typeof item === "string") {
        labels[key] = item;
      }
    }
  }
  return labels;
}

function textOrNull(value) {
  return typeof value === "string" && value !== "" ? value : null;
}

export function readResource(raw) {
  if (!raw || typeof raw !== "object" || !KINDS.includes(raw.kind) || typeof raw.name !== "string" || raw.name === "") {
    return null;
  }
  const host = raw.host && typeof raw.host === "object" && typeof raw.host.name === "string" ? { id: isIdentifier(raw.host.id) ? raw.host.id : null, name: raw.host.name } : null;
  return {
    kind: raw.kind,
    name: raw.name,
    labels: readLabels(raw.labels),
    state: typeof raw.state === "string" ? raw.state : "offline",
    id: isIdentifier(raw.id) ? raw.id : null,
    revoked: raw.revoked === true,
    host,
    hostname: textOrNull(raw.hostname),
    addressHint: textOrNull(raw.address_hint),
    lastSeenAt: typeof raw.last_seen_at === "number" && Number.isFinite(raw.last_seen_at) ? raw.last_seen_at : null,
    flags: textList(raw.flags),
    inSync: typeof raw.in_sync === "boolean" ? raw.in_sync : null,
    rejectionId: isIdentifier(raw.rejection_id) ? raw.rejection_id : null,
    connect: readConnect(raw.kind, raw.connect),
  };
}

export function readCounts(value) {
  const counts = {};
  for (const key of ["all", ...KINDS]) {
    counts[key] = value && Number.isInteger(value[key]) && value[key] >= 0 ? value[key] : null;
  }
  return counts;
}

export function serverHref(id) {
  return "#/resources/server/" + encodeSegment(id);
}

export function serviceHref(id) {
  return "#/resources/service/" + encodeSegment(id);
}

export function rejectionHref(rejectionId, nodeId) {
  return "#/resources/rejection/" + encodeSegment(rejectionId) + "?node=" + encodeSegment(nodeId);
}

export function resourceHref(row) {
  if (row.state === "rejected") {
    return row.rejectionId !== null && row.host !== null && row.host.id !== null ? rejectionHref(row.rejectionId, row.host.id) : null;
  }
  if (row.id === null) {
    return null;
  }
  return row.kind === "server" ? serverHref(row.id) : serviceHref(row.id);
}

export function labelLink(key, value) {
  return "#/resources?label=" + encodeSegment(key + ":" + value);
}

export function kindMark(kind, { sub = false } = {}) {
  const mark = el("span", { class: "kind" }, icon(KIND_ICONS[kind]), el("span", { text: S.resources.kinds[kind] }));
  if (sub && S.resources.kindSub[kind]) {
    return el("span", { class: "cv" }, mark, el("span", { class: "sub-line", text: S.resources.kindSub[kind] }));
  }
  return mark;
}

export function kindIconName(kind) {
  return KIND_ICONS[kind];
}

export function createsAccountsBadge() {
  const mark = badge("acct", S.resources.createsAccounts);
  mark.setAttribute("title", S.resources.createsAccountsTip);
  return mark;
}

function titled(mark, title) {
  mark.setAttribute("title", title);
  return mark;
}

export function stateBadges(row, { createsAccounts = false } = {}) {
  const badges = [];
  if (row.state === "removed") {
    badges.push(badge("off", S.resources.states.removed));
  } else if (row.state === "pending") {
    badges.push(badge("wait", S.resources.states.pending));
  } else if (row.state === "connected") {
    badges.push(badge("ok", S.resources.states.connected));
  } else if (row.state === "offline") {
    badges.push(badge("off", S.resources.states.offline));
  } else if (row.state === "rejected") {
    badges.push(titled(badge("off", S.resources.states.rejected), S.resources.rejectedTip));
  } else if (row.state === "change_rejected") {
    badges.push(titled(badge("warn", S.resources.states.change_rejected), S.resources.changeRejectedTip));
  } else {
    badges.push(badge("plain", clean(row.state)));
  }
  if (row.flags.includes("change_waiting")) {
    badges.push(titled(badge("info", S.resources.changeWaiting), S.resources.changeWaitingTip));
  }
  if (row.flags.includes("name_taken")) {
    badges.push(titled(badge("warn", S.resources.nameTaken), S.resources.nameTakenTip));
  }
  if (row.flags.includes("no_ssh")) {
    badges.push(titled(badge("plain", S.resources.noSsh), S.resources.noSshTip));
  }
  if (row.flags.includes("withdrawn")) {
    badges.push(titled(badge("warn", S.resources.withdrawn), S.resources.withdrawnTip));
  }
  if (row.revoked) {
    badges.push(badge("danger", S.resources.revoked));
  }
  if (row.kind === "server" && row.state === "connected" && (createsAccounts || row.flags.includes("creates_accounts"))) {
    badges.push(createsAccountsBadge());
  }
  return el("span", { class: "chips" }, ...badges);
}

export function lastSeenText(row) {
  if (row.state === "connected") {
    return S.resources.now;
  }
  if (row.lastSeenAt === null) {
    return S.none;
  }
  return recentAgo(row.lastSeenAt, Date.now());
}

export async function copyCommand(ctx, command) {
  try {
    await navigator.clipboard.writeText(command);
    ctx.announce(S.resources.copied);
  } catch {
    const handle = openDialog({
      title: S.resources.copyTitle,
      body: [el("p", { text: S.resources.copyBody }), el("pre", { class: "command", text: command })],
      footer: [button(S.close, { onClick: () => handle.close() })],
    });
  }
}

export function openPair(ctx, node, login) {
  const target = ctx.connect.target(node);
  if (target !== null && target.connected && target.logins.includes(login) && !ctx.workspace.atLimit()) {
    ctx.workspace.open({ node, login });
    ctx.navigate("/terminal");
    return;
  }
  ctx.navigate("/terminal", { node, login });
}

function orderedLogins(logins, used) {
  const withUse = logins.filter((login) => used.has(login)).sort((left, right) => used.get(right) - used.get(left));
  return [...withUse, ...logins.filter((login) => !used.has(login))];
}

function detailsEntry(row, withDetails) {
  const href = resourceHref(row);
  return withDetails && href !== null ? [{ type: "separator" }, { text: S.resources.details, icon: "info", href }] : [];
}

function serverEntries(ctx, row, filter, holder, withDetails) {
  const text = S.resources.connectMenu;
  const connect = ctx.connect;
  const logins = row.connect.logins;
  const online = row.state === "connected";
  const terminalOff = connect.terminalEnabled() === false;
  const entries = [];
  if (online && (row.flags.includes("creates_accounts") || connect.createsAccounts(row.name))) {
    entries.push({ type: "info", title: text.createsAccountsTitle(clean(row.name)), text: text.createsAccountsText });
  }
  entries.push({ type: "heading", text: text.terminalHeading });
  if (logins.length === 0) {
    entries.push({ text: text.noLogin, disabled: true, hint: text.noLoginHint });
  } else {
    if (!online) {
      entries.push({ type: "note", text: text.offlineNote(clean(row.name)) });
    }
    if (terminalOff) {
      entries.push({ type: "note", text: text.terminalOff });
    }
    const used = connect.lastUsed(row.name);
    const wanted = filter.query.trim().toLowerCase();
    const shown = orderedLogins(logins, used).filter((login) => wanted === "" || login.toLowerCase().includes(wanted));
    const items = shown.map((login) => ({
      text: login,
      mono: true,
      icon: "terminal",
      disabled: !online || terminalOff,
      onSelect: () => openPair(ctx, row.name, login),
      meta: used.has(login) ? text.lastUsed(recentAgo(used.get(login), Date.now())) : null,
    }));
    if (logins.length >= LOGIN_FILTER_FROM) {
      entries.push({
        type: "search",
        label: text.filterLogins,
        placeholder: text.filterLogins,
        value: filter.query,
        onInput: (value) => {
          filter.query = value;
          holder.current.refresh();
        },
      });
      entries.push({ type: "scroll", entries: items });
      if (items.length === 0) {
        entries.push({ type: "note", text: text.noLoginMatch });
      }
    } else {
      entries.push(...items);
    }
    if (logins.length === 1) {
      entries.push({ type: "note", text: text.oneLogin });
    }
  }
  const hidden = connect.hiddenLoginsFor(row.name);
  if (hidden.length > 0) {
    entries.push({ type: "note", before: text.hiddenBefore, names: hidden.map(clean), after: text.hiddenAfter });
  }
  entries.push({ type: "separator" });
  const only = logins.length === 1 ? logins[0] : undefined;
  const command = connect.command(row.name, only);
  if (command === null) {
    entries.push({ text: text.copySsh, icon: "copy", disabled: true, hint: text.copySshUnavailable });
  } else {
    entries.push({
      text: only ? text.copySshAs(only) : text.copySsh,
      icon: "copy",
      hint: only ? null : text.copySshHint(text.loginPlaceholder),
      onSelect: () => copyCommand(ctx, command),
    });
  }
  entries.push(...detailsEntry(row, withDetails));
  return entries;
}

function commandEntry(ctx, row, { label, mono, command, hint, icon: iconName = "copy" }) {
  if (!isSafeServiceName(row.name)) {
    return { text: label, mono, icon: iconName, disabled: true, hint: S.resources.unsafeName };
  }
  return { text: label, mono, icon: iconName, hint: hint || command, onSelect: () => copyCommand(ctx, command) };
}

export function openKubeTerminal(ctx, cluster) {
  ctx.navigate("/terminal", { cluster });
}

function kubeTerminalEntries(ctx, row) {
  const text = S.resources.connectMenu;
  const entry = isSafeServiceName(row.name) ? ctx.connect.kube.cluster(row.name) : null;
  if (ctx.connect.kube.enabled() !== true || entry === null) {
    return [];
  }
  const online = row.state === "connected" && entry.connected;
  const entries = [{ type: "heading", text: text.webHeading }];
  if (!online) {
    entries.push({ type: "note", text: text.webOffline(clean(row.name)) });
  }
  entries.push({ text: text.webOpen, icon: "terminal", disabled: !online, hint: online ? text.webHint : null, onSelect: () => openKubeTerminal(ctx, row.name) });
  entries.push({ type: "separator" });
  return entries;
}

function kubernetesEntries(ctx, row, withDetails) {
  const text = S.resources.connectMenu;
  const groups = row.connect.groups;
  return [
    ...kubeTerminalEntries(ctx, row),
    { type: "heading", text: text.kubeHeading },
    commandEntry(ctx, row, { label: text.kubeCopy, command: "jaunt kube login " + row.name }),
    { type: "note", text: groups.length > 0 ? text.kubeGroups(groups.map(clean).join(", ")) : text.kubeNoGroups },
    ...detailsEntry(row, withDetails),
  ];
}

function databaseEntries(ctx, row, withDetails) {
  const text = S.resources.connectMenu;
  const { users, names } = row.connect;
  const entries = [{ type: "heading", text: text.dbHeading }];
  if (users.length === 0) {
    entries.push({ text: text.dbNoUser, disabled: true });
  }
  for (const user of users) {
    entries.push(commandEntry(ctx, row, { label: user, mono: true, command: "jaunt db connect " + row.name + " --user " + user }));
  }
  if (names.includes("*")) {
    entries.push({ type: "note", text: text.dbAnyName });
  } else if (names.length > 0) {
    entries.push({ type: "note", text: text.dbNames(names.map(clean).join(", ")) });
  }
  if (users.length > 0) {
    entries.push({ type: "note", text: text.dbPair });
  }
  entries.push({ type: "separator" });
  entries.push(commandEntry(ctx, row, { label: text.dbProxy, command: "jaunt db proxy " + row.name + " --tcp" }));
  entries.push(...detailsEntry(row, withDetails));
  return entries;
}

function tcpEntries(ctx, row, withDetails) {
  const text = S.resources.connectMenu;
  return [
    { type: "heading", text: text.tcpHeading },
    commandEntry(ctx, row, { label: text.tcpCopy, command: "jaunt proxy tcp " + row.name + " --port " + text.tcpPlaceholder }),
    { type: "note", text: text.tcpHint(text.tcpPlaceholder) },
    ...detailsEntry(row, withDetails),
  ];
}

export function connectEntries(ctx, row, filter, holder, withDetails) {
  if (row.kind === "server") {
    return serverEntries(ctx, row, filter, holder, withDetails);
  }
  if (row.kind === "kubernetes") {
    return kubernetesEntries(ctx, row, withDetails);
  }
  if (row.kind === "postgres") {
    return databaseEntries(ctx, row, withDetails);
  }
  return tcpEntries(ctx, row, withDetails);
}

export function canConnect(row) {
  return row.connect !== null && (row.state === "connected" || row.state === "offline" || row.state === "change_rejected");
}

export function connectMenu(ctx, row, { withDetails = false } = {}) {
  const filter = { query: "" };
  const holder = { current: null };
  const menu = dropdown({
    label: S.resources.connect,
    className: "btn btn-menu btn-connect",
    align: "end",
    items: () => connectEntries(ctx, row, filter, holder, withDetails),
    onOpen: () => {
      filter.query = "";
    },
  });
  holder.current = menu;
  menu.button.setAttribute("aria-label", S.resources.connectLabel(clean(row.name)));
  return menu.element;
}

export function detailsButton(row) {
  const href = resourceHref(row);
  if (href === null) {
    return null;
  }
  const link = linkButton(S.resources.details, href, { small: true });
  link.setAttribute("aria-label", S.resources.detailsLabel(clean(row.name)));
  return link;
}

export function reviewButton(row) {
  const href = resourceHref(row);
  if (href === null) {
    return null;
  }
  const waitingChange = row.flags.includes("change_waiting");
  const link = linkButton(waitingChange ? S.resources.reviewChange : S.resources.review, href, { kind: "primary", small: true });
  link.setAttribute("aria-label", waitingChange ? S.resources.reviewChangeLabel(clean(row.name)) : S.resources.reviewLabel(clean(row.name)));
  return link;
}

export function pinButton(ctx, name, errorSlot) {
  if (!ctx.connect.canPin(name)) {
    return null;
  }
  const shown = clean(name);
  const control = el("button", { type: "button", class: "icon-btn pin-btn", data: { pin: name } }, icon("pin"));
  let busy = false;

  function paint() {
    const pinned = ctx.connect.isPinned(name);
    control.setAttribute("aria-pressed", String(pinned));
    control.setAttribute("aria-label", pinned ? S.resources.unpin(shown) : S.resources.pin(shown));
  }

  paint();
  control.addEventListener("click", async () => {
    if (busy) {
      return;
    }
    busy = true;
    const next = !ctx.connect.isPinned(name);
    try {
      await ctx.connect.setPinned(name, next);
    } catch (error) {
      busy = false;
      if (error.status === 401) {
        return;
      }
      errorSlot.replaceChildren(errorLine(error.status === 0 ? S.failure.network : error.status === 409 ? S.resources.pinLimit : S.resources.pinFailed));
      return;
    }
    busy = false;
    errorSlot.replaceChildren();
    paint();
    ctx.announce(next ? S.resources.pinnedDone(shown) : S.resources.unpinnedDone(shown));
  });
  return control;
}
