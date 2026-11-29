import { el } from "../dom.js";
import { clean, time } from "../format.js";
import { S } from "../strings.js";
import { dataTable } from "../ui.js";

const MAX_ROWS = 200;
const MAX_VALUES = 64;

function strings(values) {
  return Array.isArray(values) ? values.filter((item) => typeof item === "string").slice(0, MAX_VALUES) : [];
}

function dash() {
  return el("span", { class: "muted", "aria-label": S.resources.notApplicable, text: S.none });
}

function plain(values) {
  const list = strings(values);
  return list.length > 0 ? list.map(clean).join(", ") : dash();
}

function codes(values) {
  const list = strings(values);
  if (list.length === 0) {
    return dash();
  }
  const nodes = [];
  list.forEach((value, index) => {
    if (index > 0) {
      nodes.push(", ");
    }
    nodes.push(value === "*" ? S.service.anyValue : el("code", { text: clean(value) }));
  });
  return el("span", {}, ...nodes);
}

function refused(values) {
  if (values === null || values === undefined) {
    return el("span", { class: "muted", text: S.service.notNamed });
  }
  return codes(values);
}

function yesNo(value) {
  return value === true ? S.yes : S.no;
}

function roleName(entry) {
  return el("span", { class: "name", text: clean(entry.role) });
}

const ALLOW_COLUMNS = {
  server: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
    [S.service.colLogins, (entry) => codes(entry.logins)],
    [S.service.colForwarding, (entry) => yesNo(entry.port_forwarding)],
    [S.service.colInput, (entry) => yesNo(entry.record_input)],
    [S.service.colAdmin, (entry) => plain(entry.admin)],
  ],
  postgres: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
    [S.service.colDbUsers, (entry) => codes(entry.db_users)],
    [S.service.colDbNames, (entry) => codes(entry.db_names)],
  ],
  kubernetes: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
    [S.service.colKubeUser, (entry) => codes(entry.kube_users)],
    [S.service.colKubeGroups, (entry) => codes(entry.kube_groups)],
    [S.service.colExec, (entry) => yesNo(entry.record_exec)],
    [S.service.colInput, (entry) => yesNo(entry.record_input)],
  ],
  tcp: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
  ],
};

const DENY_COLUMNS = {
  server: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
    [S.service.colLoginsRefused, (entry) => refused(entry.logins)],
  ],
  postgres: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
    [S.service.colDbUsersRefused, (entry) => refused(entry.db_users)],
    [S.service.colDbNamesRefused, (entry) => refused(entry.db_names)],
  ],
  kubernetes: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
    [S.service.colKubeUsersRefused, (entry) => refused(entry.kube_users)],
    [S.service.colKubeGroupsRefused, (entry) => refused(entry.kube_groups)],
  ],
  tcp: [
    [S.service.colRole, roleName],
    [S.service.colUsers, (entry) => plain(entry.users)],
    [S.service.colGroups, (entry) => plain(entry.groups)],
  ],
};

function entriesOf(value) {
  return Array.isArray(value) ? value.filter((entry) => entry && typeof entry === "object" && typeof entry.role === "string").slice(0, MAX_ROWS) : [];
}

export function rolesTable(kind, entries, caption, { denied = false } = {}) {
  const spec = (denied ? DENY_COLUMNS : ALLOW_COLUMNS)[kind];
  return dataTable({
    caption,
    columns: spec.map(([label]) => ({ label, className: "access-cell" })),
    rows: entries.map((entry) => spec.map(([, build]) => build(entry))),
  });
}

export function accessSection(kind, answer, { kindWord, hint }) {
  const access = answer && typeof answer === "object" ? answer : {};
  const allows = entriesOf(kind === "server" ? access.roles : access.allows);
  const denies = entriesOf(access.denies);
  const loaded = typeof access.policy_loaded_at === "number" ? time(access.policy_loaded_at) : "";
  const policy = typeof access.policy_hash === "string" ? S.service.accessPolicyLine(clean(access.policy_hash), loaded) : null;
  return el(
    "div",
    {},
    el("p", { class: "muted small", text: hint }),
    policy ? el("p", { class: "muted small mono", text: policy }) : null,
    allows.length === 0 ? el("p", { text: S.service.accessNone }) : rolesTable(kind, allows, S.service.accessAllowedCaption),
    denies.length > 0
      ? el("div", {}, el("h3", { class: "access-deny-head", text: S.service.deniedTitle(kindWord) }), el("p", { class: "muted small", text: S.service.deniedHint }), rolesTable(kind, denies, S.service.accessDeniedCaption, { denied: true }))
      : null,
  );
}
