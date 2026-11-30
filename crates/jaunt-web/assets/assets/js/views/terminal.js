import { el, replace } from "../dom.js";
import { genericMessage } from "../errors.js";
import { S } from "../strings.js";
import { isClusterName } from "../terminal/kube-names.js";
import { createOpenPanel } from "../terminal/open-panel.js";
import { banner, button, linkButton, pageHead } from "../ui.js";
import { emptyState } from "./shared.js";

function failure(ctx, error, retry) {
  replace(ctx.main, pageHead(S.terminal.heading), banner("danger", S.terminal.loadFailed, genericMessage(error)), el("div", { class: "actions" }, button(S.retry, { kind: "primary", onClick: retry })));
}

function clusterProblem(ctx, wanted) {
  const kube = ctx.connect.kube;
  if (kube.enabled() === false) {
    return { title: S.terminal.kube.offTitle, body: S.terminal.kube.offBody, icon: "kubernetes" };
  }
  if (kube.enabled() === null) {
    return { title: S.terminal.kube.unknownTitle, body: S.terminal.kube.unknownBody, icon: "kubernetes", retry: true };
  }
  if (!isClusterName(wanted) || kube.cluster(wanted) === null) {
    return { title: S.terminal.kube.notAllowedTitle, body: S.terminal.kube.notAllowedBody, icon: "kubernetes", choose: true };
  }
  return null;
}

function problemCard(ctx, problem) {
  const actions = [];
  if (problem.retry) {
    actions.push(button(S.terminal.refresh, { onClick: () => ctx.reload() }));
  }
  if (problem.choose) {
    actions.push(linkButton(S.terminal.kube.chooseCluster, "#/terminal"));
  }
  return el("section", { class: "surface-card", "aria-label": S.terminal.heading }, emptyState(problem.title, problem.body, actions.length > 0 ? el("div", { class: "actions center" }, ...actions) : null, problem.icon));
}

export async function terminalView(ctx) {
  const workspace = ctx.workspace;
  const hasTabs = workspace.count() > 0;
  if (hasTabs) {
    workspace.setVisible(true);
    replace(ctx.main, el("h1", { class: "visually-hidden", text: S.terminal.workspaceHeading }));
  } else {
    replace(ctx.main, pageHead(S.terminal.heading), el("p", { class: "muted", role: "status", text: S.terminal.loading }));
  }
  ctx.onCleanup(() => workspace.setVisible(false));
  await ctx.connect.refresh();
  if (!ctx.isCurrent()) {
    return;
  }
  if (ctx.connect.terminalEnabled() === false) {
    workspace.setVisible(false);
    replace(ctx.main, pageHead(S.terminal.heading), el("section", { class: "surface-card", "aria-label": S.terminal.heading }, emptyState(S.terminal.disabledTitle, S.terminal.disabledBody, null, "terminal")));
    return;
  }
  const status = ctx.connect.targetsError();
  if (status === 401) {
    return;
  }
  const kube = ctx.connect.kube;
  const wantedCluster = ctx.query.get("cluster");
  if (wantedCluster !== null && !hasTabs) {
    const problem = clusterProblem(ctx, wantedCluster);
    if (problem !== null) {
      workspace.setVisible(false);
      replace(ctx.main, pageHead(S.terminal.heading), problemCard(ctx, problem));
      return;
    }
  }
  if (status !== null && !hasTabs && !kube.available()) {
    failure(ctx, { status }, () => ctx.reload());
    return;
  }
  workspace.setMax(ctx.connect.terminalConfig().maxPerUser);

  const wantedNode = ctx.query.get("node");
  const wantedLogin = ctx.query.get("login");
  let preselect = {};
  if (wantedNode) {
    preselect = { node: wantedNode, login: wantedLogin };
  } else if (wantedCluster !== null) {
    preselect = { kind: "kube", cluster: wantedCluster };
  }

  let inline = null;
  let showing = null;

  function disposeInline() {
    if (inline !== null) {
      inline.dispose();
      inline = null;
    }
  }

  function paint(focusSearch) {
    if (!ctx.isCurrent()) {
      return;
    }
    workspace.setVisible(true);
    if (workspace.count() > 0) {
      if (showing !== "workspace") {
        showing = "workspace";
        disposeInline();
        replace(ctx.main, el("h1", { class: "visually-hidden", text: S.terminal.workspaceHeading }));
      }
      return;
    }
    if (showing === "inline") {
      return;
    }
    showing = "inline";
    if (ctx.connect.targets().length === 0 && !kube.available()) {
      replace(
        ctx.main,
        pageHead(S.terminal.heading),
        el("section", { class: "surface-card", "aria-label": S.terminal.heading }, emptyState(S.terminal.emptyTitle, S.terminal.emptyBody, el("div", { class: "actions center" }, button(S.terminal.refresh, { onClick: () => ctx.reload() })), "terminal")),
      );
      return;
    }
    disposeInline();
    inline = createOpenPanel({
      connect: ctx.connect,
      now: () => Date.now(),
      count: 0,
      max: workspace.max(),
      preselect,
      inline: true,
      onOpen: (node, login) => {
        workspace.open({ node, login });
      },
      onOpenKube: (target) => {
        workspace.open({ kind: "kube", ...target });
      },
      onCancel: () => undefined,
    });
    replace(
      ctx.main,
      el("div", { class: "page-head" }, el("h1", {}, S.terminal.heading, el("span", { class: "sub", text: kube.available() ? S.terminal.kube.intro : S.terminal.intro }))),
      el("section", { class: "panel quick", "aria-labelledby": "quick-inline-title" }, el("header", {}, el("h2", { id: "quick-inline-title", text: S.terminal.quick.title })), el("div", { class: "body" }, inline.body), el("footer", {}, ...inline.footer)),
    );
    if (focusSearch) {
      inline.focus();
    }
  }

  const stop = workspace.onChange(() => {
    if (workspace.count() === 0 && showing === "workspace") {
      showing = null;
    }
    paint(true);
  });
  ctx.onCleanup(stop);
  ctx.onCleanup(disposeInline);

  if (hasTabs && wantedNode) {
    workspace.openNew(preselect);
  } else if (hasTabs && wantedCluster !== null) {
    const problem = clusterProblem(ctx, wantedCluster);
    if (problem === null) {
      workspace.openNew(preselect);
    } else {
      ctx.main.append(banner("warn", problem.title, problem.body));
    }
  }
  showing = hasTabs ? "workspace" : null;
  paint(false);
}
