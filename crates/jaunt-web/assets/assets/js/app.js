import { createApi } from "./api.js";
import { el, encodeSegment, replace } from "./dom.js";
import { closeRouteDialogs, openDialog } from "./dialog.js";
import { renderForbidden, renderNotFound, renderProblem } from "./errors.js";
import { S } from "./strings.js";
import { closeOpenMenu } from "./menu.js";
import { createConnectInfo } from "./connect.js";
import { firstAllowedHref, hasPermission } from "./nav.js";
import { createShell } from "./shell.js";
import { terminalHooks } from "./terminal/hooks.js";
import { createWorkspace } from "./terminal/workspace.js";
import { button } from "./ui.js";
import { auditView } from "./views/audit.js";
import { addView } from "./views/add.js";
import { addKubernetesView } from "./views/add-kubernetes.js";
import { addDatabaseView, addTcpView } from "./views/add-service.js";
import { addServerView } from "./views/add-server.js";
import { approvalsView } from "./views/approvals.js";
import { approveView } from "./views/approve.js";
import { joinTokenView, joinTokensView } from "./views/join-tokens.js";
import { serverView } from "./views/server.js";
import { rejectionView } from "./views/rejection.js";
import { resourcesView } from "./views/resources.js";
import { serviceView } from "./views/service.js";
import { revocationsView } from "./views/revocations.js";
import { renderSignIn, loginHref } from "./views/signin.js";
import { sessionView, sessionsView } from "./views/sessions.js";
import { terminalView } from "./views/terminal.js";

const PENDING_MIN_MS = 10000;
const PENDING_POLL_MS = 30000;
const PENDING_PATH = "/v1/admin/pending";

function nodesRedirect(_params, query) {
  if (query.get("tab") === "pending") {
    return { path: "/approve", query: {} };
  }
  return { path: "/resources", query: { kind: "server", q: query.get("q"), label: query.getAll("label"), state: query.get("state") === "removed" ? "removed" : "" } };
}

function nodeRedirect([id]) {
  return { path: "/resources/server/" + encodeSegment(id), query: {} };
}

function readPending(body) {
  if (!body || !Number.isInteger(body.enrolments) || !Number.isInteger(body.services) || body.enrolments < 0 || body.services < 0) {
    return null;
  }
  return { enrolments: body.enrolments, services: body.services };
}

const ROUTES = [
  { pattern: /^\/resources$/, view: resourcesView, permission: null, area: "resources", page: () => "resources", title: S.titles.resources },
  { pattern: /^\/resources\/server\/([^/]+)$/, view: serverView, permission: "nodes.approve", area: "resources", page: () => "resources", title: S.titles.resources },
  { pattern: /^\/resources\/service\/([^/]+)$/, view: serviceView, permission: "nodes.approve", area: "resources", page: () => "resources", title: S.titles.resources },
  { pattern: /^\/resources\/rejection\/([^/]+)$/, view: rejectionView, permission: "nodes.approve", area: "resources", page: () => "resources", title: S.titles.resources },
  { pattern: /^\/nodes$/, redirect: nodesRedirect, area: "resources", page: () => "resources", title: S.titles.resources },
  { pattern: /^\/nodes\/([^/]+)$/, redirect: nodeRedirect, area: "resources", page: () => "resources", title: S.titles.resources },
  { pattern: /^\/approvals$/, view: approvalsView, permission: "nodes.approve", area: "resources", page: () => "approvals", title: S.titles.approvals },
  { pattern: /^\/join-tokens$/, view: joinTokensView, permission: "nodes.approve", area: "resources", page: () => "joinTokens", title: S.titles.joinTokens },
  { pattern: /^\/join-tokens\/([^/]+)$/, view: joinTokenView, permission: "nodes.approve", area: "resources", page: () => "joinTokens", title: S.titles.joinToken },
  { pattern: /^\/add$/, view: addView, permission: "nodes.approve", area: "add", page: () => "choose", title: S.titles.add },
  { pattern: /^\/add\/server$/, view: addServerView, permission: "nodes.approve", area: "add", page: () => "server", title: S.titles.addServer },
  { pattern: /^\/add\/kubernetes$/, view: addKubernetesView, permission: "nodes.approve", area: "add", page: () => "kubernetes", title: S.titles.addKubernetes },
  { pattern: /^\/add\/database$/, view: addDatabaseView, permission: "nodes.approve", area: "add", page: () => "database", title: S.titles.addDatabase },
  { pattern: /^\/add\/tcp$/, view: addTcpView, permission: "nodes.approve", area: "add", page: () => "tcp", title: S.titles.addTcp },
  { pattern: /^\/approve$/, view: approveView, permission: "nodes.approve", area: "add", page: () => "code", title: S.titles.approve },
  { pattern: /^\/sessions$/, view: sessionsView, permission: "sessions.read", area: "sessions", page: () => "sessions", title: S.titles.sessions },
  { pattern: /^\/sessions\/([^/]+)$/, view: sessionView, permission: "sessions.read", area: "sessions", page: () => "sessions", title: S.titles.sessions },
  { pattern: /^\/revocations$/, view: revocationsView, permission: "sessions.read", area: "access", page: () => "revocations", title: S.titles.revocations },
  { pattern: /^\/audit$/, view: auditView, permission: "audit.read", area: "audit", page: () => "audit", title: S.titles.audit },
  { pattern: /^\/terminal$/, view: terminalView, permission: null, area: "terminal", page: () => "terminal", title: S.titles.terminal },
];

export { hasPermission };

function parseHash() {
  const raw = location.hash.replace(/^#/, "");
  const cut = raw.indexOf("?");
  const path = cut === -1 ? raw : raw.slice(0, cut);
  const query = new URLSearchParams(cut === -1 ? "" : raw.slice(cut + 1));
  return { path: path === "" ? "/" : path, query };
}

function matchRoute(path) {
  for (const route of ROUTES) {
    const match = route.pattern.exec(path);
    if (match) {
      try {
        return { route, params: match.slice(1).map(decodeURIComponent) };
      } catch {
        return null;
      }
    }
  }
  return null;
}

function hashFor(path, query) {
  const pairs = [];
  for (const [key, value] of Object.entries(query || {})) {
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item !== "" && item !== null && item !== undefined) {
        pairs.push([key, item]);
      }
    }
  }
  const text = new URLSearchParams(pairs).toString();
  return "#" + path + (text === "" ? "" : "?" + text);
}

export function start(root) {
  const state = { session: null, wasSignedIn: false, token: 0, cleanups: [], expiredDialog: null, shell: null, active: true, counts: {}, current: { area: null, page: null }, pending: null, pendingAt: 0, pendingStopped: false, pendingBlockedUntil: 0, pendingBusy: null, pendingTimer: null };

  const api = createApi({
    onUnauthorized: () => showExpired(),
    onSession: (session) => {
      if (state.session && state.session.user_id !== session.user_id) {
        connect.reset();
      }
      state.session = session;
      refreshNav();
    },
  });

  const connect = createConnectInfo(api, { clock: () => terminalHooks.connection.clock });
  connect.onChange(() => refreshNav());

  function runCleanups() {
    const pending = state.cleanups;
    state.cleanups = [];
    for (const cleanup of pending) {
      cleanup();
    }
  }

  function showExpired() {
    if (!state.wasSignedIn || state.expiredDialog) {
      return;
    }
    const status = el("p", { class: "inline-error", role: "alert", hidden: true, text: S.expired.stillOut });
    const signIn = el("a", { class: "btn btn-primary", href: loginHref(), target: "_blank", rel: "noopener", "data-autofocus": "" }, S.expired.signIn);
    const proceed = button(S.expired.continue, {
      onClick: async () => {
        status.hidden = true;
        try {
          state.session = await api.session();
          refreshNav();
          state.expiredDialog.close();
        } catch (error) {
          status.textContent = error.status === 401 ? S.expired.stillOut : S.failure.network;
          status.hidden = false;
        }
      },
    });
    state.expiredDialog = openDialog({
      title: S.expired.heading,
      body: [el("p", { text: S.expired.body }), el("p", { text: S.expired.keep }), status],
      footer: [signIn, proceed],
      dismissable: false,
      onClose: () => {
        state.expiredDialog = null;
      },
    });
  }

  function go(path, query, options = {}) {
    const hash = hashFor(path, query);
    if (hash === location.hash) {
      render();
    } else if (options.replace) {
      history.replaceState(null, "", hash);
      render();
    } else {
      location.hash = hash;
    }
  }

  function currentModel() {
    return { session: state.session, current: state.current, counts: state.counts, terminal: connect.terminalEnabled(), terminals: state.shell && state.shell.workspace ? state.shell.workspace.count() : 0 };
  }

  function buildShell() {
    connect.reset();
    const shell = createShell({ root, onSignOut: signOutNow });
    state.shell = { main: shell.view, focus: shell.main, live: shell.live, handle: shell, workspace: null };
    state.shell.workspace = createWorkspace({
      host: shell.workspaceHost,
      api,
      connect,
      announce: (message) => {
        shell.live.textContent = message;
      },
      markTerminalOff: () => connect.markTerminal(false),
      onChange: () => refreshNav(),
      setTitle: (label) => {
        if (state.current.area === "terminal") {
          document.title = label + " · " + S.product;
        }
      },
    });
    state.counts = {};
    state.pending = null;
    state.pendingAt = 0;
    state.pendingStopped = false;
    state.pendingBlockedUntil = 0;
    state.current = { area: null, page: null };
    stopPendingTimer();
    state.pendingTimer = setInterval(() => {
      if (!document.hidden) {
        refreshPending();
      }
    }, PENDING_POLL_MS);
    refreshNav();
  }

  function refreshNav() {
    if (!state.shell) {
      return;
    }
    state.shell.handle.update(currentModel());
  }

  function stopPendingTimer() {
    if (state.pendingTimer !== null) {
      clearInterval(state.pendingTimer);
      state.pendingTimer = null;
    }
  }

  function publishPending() {
    state.counts.pending = state.pending ? state.pending.enrolments + state.pending.services : 0;
    refreshNav();
  }

  function refreshPending() {
    if (state.pendingBusy !== null) {
      return state.pendingBusy;
    }
    const now = Date.now();
    if (!state.shell || state.pendingStopped || !hasPermission(state.session, "nodes.approve") || now - state.pendingAt < PENDING_MIN_MS || now < state.pendingBlockedUntil) {
      return Promise.resolve(state.pending);
    }
    state.pendingAt = now;
    state.pendingBusy = (async () => {
      try {
        const pending = readPending(await api.get(PENDING_PATH));
        if (state.shell && pending !== null) {
          state.pending = pending;
          publishPending();
        }
      } catch (error) {
        if (error.status === 401 || error.status === 403) {
          state.pendingStopped = true;
        } else if (error.status === 429) {
          state.pendingBlockedUntil = Date.now() + (error.retryAfter || 60) * 1000;
        }
      } finally {
        state.pendingBusy = null;
      }
      return state.pending;
    })();
    return state.pendingBusy;
  }

  function adjustPending({ enrolments = 0, services = 0 }) {
    if (!state.shell || state.pending === null) {
      return;
    }
    state.pending = { enrolments: Math.max(0, state.pending.enrolments + enrolments), services: Math.max(0, state.pending.services + services) };
    publishPending();
  }

  async function signOutNow() {
    try {
      await api.post("/v1/web/logout");
    } catch (error) {
      if (error.status !== 401) {
        state.shell.main.prepend(el("p", { class: "inline-error", role: "alert", text: S.api.server }));
        return;
      }
    }
    api.forget();
    stopPendingTimer();
    runCleanups();
    state.session = null;
    state.wasSignedIn = false;
    state.shell.workspace.destroy();
    state.shell.handle.destroy();
    state.shell = null;
    renderSignIn(root, { notice: S.signIn.signedOut });
  }

  async function render() {
    if (!state.active || !state.shell) {
      return;
    }
    runCleanups();
    closeRouteDialogs();
    closeOpenMenu();
    state.shell.handle.closeDrawer();
    state.token += 1;
    const mine = state.token;
    const view = state.shell.main;
    const main = state.shell.focus;
    const { path, query } = parseHash();
    if (path === "/") {
      const target = firstAllowedHref(state.session);
      if (target) {
        go(target, null, { replace: true });
        return;
      }
      await connect.load();
      if (state.token !== mine || !state.active) {
        return;
      }
      go(connect.terminalEnabled() !== false ? "/terminal" : "/resources", null, { replace: true });
      return;
    }
    const matched = matchRoute(path);
    if (matched && matched.route.redirect) {
      const target = matched.route.redirect(matched.params, query);
      go(target.path, target.query, { replace: true });
      return;
    }
    view.replaceChildren();
    if (!matched) {
      state.current = { area: null, page: null };
      refreshNav();
      document.title = S.titles.notFound + " · " + S.product;
      renderNotFound(view);
      main.focus({ preventScroll: true });
      return;
    }
    const { route, params } = matched;
    state.current = { area: route.area, page: route.page(query) };
    refreshNav();
    document.title = route.title + " · " + S.product;
    if (!hasPermission(state.session, route.permission)) {
      document.title = S.titles.notAllowed + " · " + S.product;
      renderForbidden(view, { session: state.session, permission: route.permission, path: "#" + path });
      main.focus({ preventScroll: true });
      return;
    }
    const ctx = {
      api,
      main: view,
      workspace: state.shell.workspace,
      query,
      params,
      path: "#" + path,
      permission: route.permission,
      session: () => state.session,
      can: (permission) => hasPermission(state.session, permission),
      isCurrent: () => state.token === mine && state.active,
      navigate: go,
      reload: () => render(),
      setTitle: (text) => {
        document.title = text + " · " + S.product;
      },
      pending: () => state.pending,
      refreshPending,
      adjustPending,
      connect,
      onCleanup: (cleanup) => state.cleanups.push(cleanup),
      announce: (text) => {
        state.shell.live.textContent = text;
      },
    };
    main.setAttribute("aria-busy", "true");
    if (!document.hidden) {
      refreshPending();
    }
    try {
      await route.view(ctx);
    } catch (error) {
      renderProblem(ctx, error, render);
    } finally {
      if (ctx.isCurrent()) {
        main.removeAttribute("aria-busy");
        main.focus({ preventScroll: true });
      }
    }
  }

  function onHashChange() {
    render();
  }

  function onLinkClick(event) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    const link = event.target && typeof event.target.closest === "function" ? event.target.closest("a[href]") : null;
    if (link === null || (link.target && link.target !== "_self")) {
      return;
    }
    const href = link.getAttribute("href");
    if (href.startsWith("#/") && href === location.hash) {
      event.preventDefault();
      render();
    }
  }

  async function boot() {
    replace(root, el("p", { class: "boot", role: "status", text: S.loading }));
    let session;
    try {
      session = await api.session();
    } catch (error) {
      if (error.status === 401) {
        renderSignIn(root, {});
      } else {
        renderSignIn(root, { error: S.signIn.unreachable, onRetry: boot });
      }
      return;
    }
    state.session = session;
    state.wasSignedIn = true;
    buildShell();
    await render();
  }

  function onVisibility() {
    if (!document.hidden) {
      refreshPending();
    }
  }

  window.addEventListener("hashchange", onHashChange);
  document.addEventListener("visibilitychange", onVisibility);
  root.addEventListener("click", onLinkClick);
  const booted = boot();

  return {
    ready: booted,
    stop() {
      if (!state.active) {
        return;
      }
      state.active = false;
      window.removeEventListener("hashchange", onHashChange);
      document.removeEventListener("visibilitychange", onVisibility);
      root.removeEventListener("click", onLinkClick);
      stopPendingTimer();
      runCleanups();
      if (state.shell) {
        state.shell.workspace.destroy();
        state.shell.handle.destroy();
      }
    },
  };
}
