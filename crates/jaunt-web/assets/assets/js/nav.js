import { S } from "./strings.js";

export function hasPermission(session, permission) {
  if (permission === null) {
    return Boolean(session);
  }
  return Boolean(session && Array.isArray(session.permissions) && session.permissions.includes(permission));
}

export const AREAS = [
  {
    id: "resources",
    label: S.nav.areas.resources,
    icon: "layers",
    pages: [
      { id: "resources", label: S.nav.pages.resources, href: "#/resources", icon: "layers", permission: null, landing: "nodes.approve" },
      { id: "approvals", label: S.nav.pages.approvals, href: "#/approvals", icon: "clock", permission: "nodes.approve", count: "pending" },
      { id: "joinTokens", label: S.nav.pages.joinTokens, href: "#/join-tokens", icon: "key", permission: "nodes.approve" },
    ],
  },
  {
    id: "sessions",
    label: S.nav.areas.sessions,
    icon: "pulse",
    pages: [{ id: "sessions", label: S.nav.pages.sessions, href: "#/sessions", icon: "pulse", permission: "sessions.read" }],
  },
  {
    id: "terminal",
    label: S.nav.areas.terminal,
    icon: "terminal",
    pages: [{ id: "terminal", label: S.nav.pages.terminal, href: "#/terminal", icon: "terminal", permission: null }],
  },
  {
    id: "access",
    label: S.nav.areas.access,
    icon: "shield",
    pages: [{ id: "revocations", label: S.nav.pages.revocations, href: "#/revocations", icon: "shield", permission: "sessions.read" }],
  },
  {
    id: "audit",
    label: S.nav.areas.audit,
    icon: "audit",
    pages: [{ id: "audit", label: S.nav.pages.audit, href: "#/audit", icon: "audit", permission: "audit.read" }],
  },
];

export const ADD_NEW = { id: "add", label: S.nav.areas.add, href: "#/add", icon: "add", permission: "nodes.approve" };

export const ADD_AREA = {
  id: "add",
  label: S.nav.areas.add,
  icon: "add",
  pages: [
    { id: "choose", label: S.nav.add.choose, href: "#/add", icon: "add", permission: "nodes.approve" },
    { id: "server", label: S.nav.add.server, href: "#/add/server", icon: "server", permission: "nodes.approve" },
    { id: "kubernetes", label: S.nav.add.kubernetes, href: "#/add/kubernetes", icon: "kubernetes", permission: "nodes.approve" },
    { id: "database", label: S.nav.add.database, href: "#/add/database", icon: "database", permission: "nodes.approve" },
    { id: "tcp", label: S.nav.add.tcp, href: "#/add/tcp", icon: "plug", permission: "nodes.approve" },
    { id: "code", label: S.nav.add.code, href: "#/approve", icon: "key", permission: "nodes.approve" },
  ],
};

export function visiblePages(area, session) {
  return area.pages.filter((page) => hasPermission(session, page.permission));
}

export function visibleAreas(session, features = {}) {
  return AREAS.filter((area) => !(area.id === "terminal" && features.terminal === false))
    .map((area) => ({ area, pages: visiblePages(area, session) }))
    .filter((entry) => entry.pages.length > 0);
}

export function firstAllowedHref(session) {
  for (const area of AREAS) {
    for (const page of area.pages) {
      const gate = page.permission === null ? page.landing : page.permission;
      if (gate && hasPermission(session, gate)) {
        return page.href.slice(1);
      }
    }
  }
  return null;
}
