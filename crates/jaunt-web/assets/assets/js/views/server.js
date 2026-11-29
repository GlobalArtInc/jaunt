import { el, replace, encodeSegment } from "../dom.js";
import { openConfirm } from "../dialog.js";
import { clean, time, untilOrSince } from "../format.js";
import { S } from "../strings.js";
import { banner, button, chips, crumbs, dataTable, facts, fingerprint, linkButton, pageHead, panel } from "../ui.js";
import { setFlash, takeFlash } from "./shared.js";
import { openRevokeDialog } from "./revocations.js";
import { accessSection } from "./access-tables.js";
import { rejectionsPanel } from "./rejection-parts.js";
import { SERVICE_KINDS } from "./service-data.js";
import { canConnect, connectMenu, isIdentifier, kindMark, labelLink, pinButton, readResource, serviceHref, stateBadges } from "./resource-parts.js";

const NODES = "/v1/admin/nodes";
const SERVICES = "/v1/admin/services";
const SERVICE_LIST_LIMIT = 200;
const SERVICE_PAGES = 5;
const REMOVE_SERVICE_NAMES = 5;

async function loadAccess(ctx, id) {
  try {
    const access = await ctx.api.get(NODES + "/" + encodeURIComponent(id) + "/access");
    return accessSection("server", access, { kindWord: S.service.kindWord.server, hint: S.node.accessHint });
  } catch (error) {
    if (error.status === 403) {
      return el("p", { class: "muted", text: S.node.accessDenied });
    }
    if (error.status === 401) {
      throw error;
    }
    return el("p", { class: "inline-error", text: S.failure.body });
  }
}

function currentServices(list) {
  const slots = new Map();
  for (const entry of list) {
    const key = entry.kind + "\u0000" + entry.name;
    const slot = slots.get(key) || { approved: null, pending: null, removed: null };
    if (entry.state === "approved") {
      slot.approved = entry;
    } else if (entry.state === "pending") {
      slot.pending = entry;
    } else if (slot.removed === null || (Number.isInteger(entry.revision) && entry.revision > slot.removed.revision)) {
      slot.removed = entry;
    }
    slots.set(key, slot);
  }
  return Array.from(slots.values())
    .map((slot) => {
      const primary = slot.approved || slot.pending || slot.removed;
      return { ...primary, changeWaiting: slot.approved !== null && slot.pending !== null };
    })
    .sort((left, right) => String(left.name).localeCompare(String(right.name), "en", { numeric: true, sensitivity: "base" }));
}

async function loadServices(ctx, id) {
  try {
    const list = [];
    let cursor = null;
    for (let round = 0; round < SERVICE_PAGES; round += 1) {
      const page = await ctx.api.get(SERVICES, { node_id: id, limit: SERVICE_LIST_LIMIT, cursor });
      list.push(...(Array.isArray(page && page.services) ? page.services : []));
      cursor = page && typeof page.next === "string" && page.next !== "" ? page.next : null;
      if (cursor === null) {
        break;
      }
    }
    return currentServices(
      list
        .filter((entry) => entry && typeof entry === "object" && isIdentifier(entry.id) && typeof entry.name === "string" && SERVICE_KINDS.includes(entry.kind))
        .map((entry) => ({ id: entry.id, name: entry.name, kind: entry.kind, state: typeof entry.state === "string" ? entry.state : "removed", revision: entry.revision })),
    );
  } catch (error) {
    if (error.status === 401) {
      throw error;
    }
    return null;
  }
}

function servicesPanel(node, services) {
  const body = [el("p", { class: "muted small", text: S.service.server.servicesBody(clean(node.name)) })];
  if (services === null) {
    body.push(el("p", { class: "inline-error", text: S.service.server.servicesFailed }));
  } else if (services.length === 0) {
    body.push(el("p", { text: S.service.server.servicesNone }));
  } else {
    body.push(
      dataTable({
        caption: S.service.server.servicesCaption(clean(node.name)),
        columns: [{ label: S.resources.colName }, { label: S.resources.colKind }, { label: S.resources.colState }],
        rows: services.map((service) => [
          el("span", { class: "cv" }, el("a", { class: "name", href: serviceHref(service.id), text: clean(service.name) })),
          el("span", { class: "cv" }, kindMark(service.kind, { sub: true })),
          el("span", { class: "cv" }, stateBadges({ kind: service.kind, state: service.state === "pending" ? "pending" : service.state === "removed" ? "removed" : node.connected ? "connected" : "offline", flags: service.changeWaiting ? ["change_waiting"] : [], revoked: false })),
        ]),
      }),
    );
  }
  return panel(S.service.server.servicesTitle, el("div", {}, ...body));
}

function serverRow(node, logins) {
  const state = node.state === "removed" ? "removed" : node.connected ? "connected" : "offline";
  const flags = [];
  if (node.ssh_enabled === false) {
    flags.push("no_ssh");
  }
  if (node.creates_accounts === true) {
    flags.push("creates_accounts");
  }
  const usable = node.state === "active" && node.revoked !== true && node.ssh_enabled !== false && Array.isArray(logins);
  return readResource({ kind: "server", name: node.name, labels: node.labels, state, revoked: node.revoked === true, flags, connect: usable ? { logins } : null });
}

export async function serverView(ctx) {
  const [id] = ctx.params;
  if (!isIdentifier(id)) {
    throw Object.assign(new Error("not found"), { status: 404 });
  }
  const node = await ctx.api.get(NODES + "/" + encodeURIComponent(id));
  if (!ctx.isCurrent()) {
    return;
  }
  ctx.setTitle(clean(node.name));
  const canReadSessions = ctx.can("sessions.read");
  const noSsh = node.ssh_enabled === false;
  const [services, access] = await Promise.all([loadServices(ctx, id), canReadSessions && !noSsh ? loadAccess(ctx, id) : Promise.resolve(null)]);
  await ctx.connect.load();
  if (!ctx.isCurrent()) {
    return;
  }
  const row = serverRow(node, ctx.connect.loginsFor(node.name));

  const pinError = el("div", { role: "alert" });
  const actions = [];
  const pin = node.state === "active" ? pinButton(ctx, node.name, pinError) : null;
  if (pin !== null) {
    actions.push(pin);
  }
  if (row !== null && canConnect(row)) {
    actions.push(connectMenu(ctx, row));
  }
  if (ctx.can("revocations.write") && node.state !== "removed") {
    actions.push(
      button(S.node.revoke, {
        kind: "danger-outline",
        onClick: () => openRevokeDialog(ctx, { kind: "node", subject: node.id, display: clean(node.name), onDone: () => ctx.reload() }),
      }),
    );
  }
  if (node.state === "active") {
    actions.push(button(S.node.remove, { kind: "danger-outline", onClick: () => openRemove(ctx, node, services) }));
  }

  const connected = node.connected && node.connected_since ? time(node.connected_since) : S.node.notConnected;
  const certificates = node.certificates || {};
  const badges = row === null ? null : stateBadges(row);
  const entries = [
    [S.node.kind, el("span", {}, kindMark("server"), " " + S.service.kindSuffix.server)],
    [S.node.state, badges],
    [S.node.address, clean(node.hostname), { mono: true }],
    [S.node.labels, chips(node.labels, labelLink)],
    [S.node.connected, connected],
    [S.node.agent, node.agent_version ? clean(node.agent_version) : S.none, { mono: true }],
    [S.node.tlsCertificate, certificates.x509_expires_at ? expiryText(certificates.x509_expires_at) : null],
    [S.node.sshCertificate, certificates.ssh_host_expires_at ? expiryText(certificates.ssh_host_expires_at) : null],
    [S.node.tlsKey, node.tls_spki_sha256 ? fingerprint(node.tls_spki_sha256) : null],
    [S.node.hostKey, node.ssh_host_key_fingerprint ? fingerprint(node.ssh_host_key_fingerprint) : null],
    [S.node.enrolled, S.node.enrolledBy(time(node.created_at), clean(node.approved_by))],
    [S.node.removedAt, node.removed_at ? time(node.removed_at) : null],
  ];
  const rejections = node.state === "active" ? rejectionsPanel(ctx, { id, name: node.name }) : null;
  const sessions = node.sessions || { open: 0, last_24h: 0 };
  const sessionsBody = el(
    "div",
    {},
    el("p", {}, S.node.sessionsOpen(sessions.open) + " \u00b7 " + S.node.sessionsDay(sessions.last_24h)),
    canReadSessions ? linkButton(S.node.sessionsLink, "#/sessions?node=" + encodeSegment(node.id), { small: true }) : null,
  );
  replace(
    ctx.main,
    crumbs([{ text: S.node.crumbNodes, href: "#/resources" }, { text: clean(node.name) }]),
    takeFlash(),
    pageHead(clean(node.name), { actions }),
    pinError,
    el("div", { class: "kind-line" }, kindMark("server"), row === null ? null : stateBadges(row)),
    node.revoked ? banner("danger", S.resources.revoked + ".") : null,
    noSsh ? banner("info", S.service.server.noSshNote) : null,
    el(
      "div",
      { class: "cols" },
      panel(S.node.factsTitle, facts(entries)),
      el("div", {}, panel(S.node.sessionsTitle, sessionsBody), servicesPanel(node, services)),
    ),
    rejections === null ? null : rejections.element,
    canReadSessions && !noSsh ? panel(S.node.accessTitle, access) : null,
  );
  if (rejections !== null) {
    await rejections.load();
  }
}

function expiryText(seconds) {
  const { text } = untilOrSince(seconds, Date.now());
  return time(seconds) + " (" + text + ")";
}

function openRemove(ctx, node, services) {
  const name = node.name;
  const served = (services || []).filter((service) => service.state === "approved").map((service) => clean(service.name));
  const serviceLine = served.length > 0 ? [S.service.server.removeServices(served.slice(0, REMOVE_SERVICE_NAMES), Math.max(0, served.length - REMOVE_SERVICE_NAMES))] : [];
  openConfirm({
    title: S.node.removeTitle(clean(name)),
    effects: [...S.node.removeEffects((node.sessions && node.sessions.open) || 0), ...serviceLine],
    danger: true,
    confirmLabel: S.node.removeConfirm(clean(name)),
    typed: { expected: name, label: S.node.removeType(clean(name)) },
    onConfirm: () => ctx.api.del(NODES + "/" + encodeURIComponent(node.id), { confirm_name: name }),
    onError: (error) => {
      if (error.status === 422 && error.code === "confirm_name_mismatch") {
        return S.node.removeMismatch;
      }
      if (error.status === 409 && error.code === "node_not_active") {
        return S.node.removeNotActive;
      }
      return null;
    },
    onDone: (result) => {
      const closed = result && Number.isInteger(result.sessions_closed) ? result.sessions_closed : 0;
      setFlash("info", S.node.removedNotice(clean(name), closed));
      ctx.navigate("/resources", {});
    },
  });
}
