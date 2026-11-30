import { el, encodeSegment, replace } from "../dom.js";
import { openConfirm } from "../dialog.js";
import { genericMessage } from "../errors.js";
import { clean } from "../format.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { badge, banner, button, chips, crumbs, dataTable, facts, linkButton, pageHead, panel } from "../ui.js";
import { allowanceText, createdText, expiryText, fullTime, readToken, readTokenDetail, scopeText, shortId, stateWord } from "./join-token-data.js";
import { isIdentifier, serverHref } from "./resource-parts.js";
import { emptyState, pagedTable, setFlash, takeFlash } from "./shared.js";

const TOKENS = "/v1/admin/join-tokens";
const PAGE_SIZE = 100;
const STATES = ["active", "spent", "revoked"];

export function afterRevoke(ctx, token) {
  ctx.announce(S.joinTokens.revoked(shortId(token.id)));
  setFlash("info", S.joinTokens.revoked(shortId(token.id)));
  ctx.reload();
}

function tokenPath(id) {
  return TOKENS + "/" + encodeURIComponent(id);
}

function forCell(token) {
  const parts = [scopeText(token), " ", el("span", { class: "mono", text: clean(token.scope.value) })];
  if (token.allowReplace) {
    const mark = badge("warn", S.joinTokens.canReplace);
    mark.setAttribute("title", S.joinTokens.canReplaceTip);
    parts.push(" ", mark);
  }
  return el("span", { class: "cv" }, ...parts);
}

function servicesCell(token) {
  if (token.services.length === 0) {
    return el("span", { class: "cv" }, el("span", { class: "muted", "aria-label": S.resources.notApplicable, text: S.none }));
  }
  return el("span", { class: "cv" }, ...token.services.map((service) => el("span", { class: "sub-line mono", text: allowanceText(service) })));
}

export function openRevokeToken(ctx, token, { onDone }) {
  const id = shortId(token.id);
  const nowSeconds = Math.floor(Date.now() / 1000);
  const effects = S.joinTokens.revokeEffects(token.usesLeft).map((line) => line.trim());
  if (token.services.length > 0) {
    effects.splice(2, 0, S.joinTokens.revokeServices);
  }
  const summary = facts([
    [S.joinTokens.revokeFacts.for, scopeText(token) + " " + clean(token.scope.value)],
    [S.joinTokens.revokeFacts.uses, S.joinTokens.usesOf(token.usesLeft, token.maxUses)],
    [S.joinTokens.revokeFacts.expires, expiryText(token, nowSeconds)],
  ]);
  return openConfirm({
    title: S.joinTokens.revokeTitle(id),
    extra: { before: [summary], after: [] },
    effects,
    danger: true,
    confirmLabel: S.joinTokens.revokeConfirm(id),
    cancelLabel: S.joinTokens.revokeKeep,
    focusCancel: true,
    onConfirm: () => ctx.api.del(tokenPath(token.id)),
    onError: (error) => (error.status === 404 ? S.joinTokens.revokeGone : genericMessage(error)),
    onDone: () => onDone(),
  });
}

export async function joinTokensView(ctx) {
  const text = S.joinTokens;
  const requested = ctx.query.get("state");
  const state = STATES.includes(requested) ? requested : "active";
  let skipped = 0;
  const headSlot = el("div", {});
  const skippedSlot = el("div", {});
  const loadError = el("div", {});

  function tabs() {
    return el(
      "nav",
      { class: "tabs", "aria-label": text.tabsLabel },
      STATES.map((value) => el("a", { class: "tab", href: "#/join-tokens" + (value === "active" ? "" : "?state=" + value), "aria-current": value === state ? "page" : null, text: text.tabs[value] })),
    );
  }

  function paintHead(items, more) {
    replace(
      headSlot,
      pageHead(text.heading, {
        sub: state === "active" ? text.active(items.length) + (more ? "+" : "") : null,
        actions: [
          el("a", { class: "btn btn-primary", href: "#/add/server" }, icon("plus", { size: "sm" }), el("span", { text: text.forServer })),
          el("a", { class: "btn", href: "#/add/kubernetes" }, icon("plus", { size: "sm" }), el("span", { text: text.forCluster })),
        ],
      }),
    );
  }

  function row(token) {
    const nowMs = Date.now();
    const id = shortId(token.id);
    const detail = linkButton(text.details, "#/join-tokens/" + encodeSegment(token.id), { small: true });
    detail.setAttribute("aria-label", text.detailsLabel(id));
    const actions = [detail];
    if (token.state === "active") {
      const revoke = button(text.revoke, { kind: "danger-outline", small: true, onClick: () => openRevokeToken(ctx, token, { onDone: () => afterRevoke(ctx, token) }) });
      revoke.setAttribute("aria-label", text.revokeLabel(id));
      actions.push(revoke);
    }
    return [
      el("a", { class: "mono name", href: "#/join-tokens/" + encodeSegment(token.id), text: id }),
      forCell(token),
      el("span", { class: "cv" }, chips(token.labels)),
      servicesCell(token),
      el("span", { class: "cv", text: text.usesOf(token.usesLeft, token.maxUses) }),
      el("span", { class: "cv", text: state === "revoked" ? text.states.revoked : expiryText(token, Math.floor(nowMs / 1000)) }),
      el("span", { class: "cv", text: createdText(token, nowMs) }),
      el("span", { class: "cv" }, ...actions),
    ];
  }

  const table = pagedTable({
    caption: text.tableCaption[state],
    columns: [],
    renderItems: (items) =>
      dataTable({
        caption: text.tableCaption[state],
        columns: [
          { label: text.colToken },
          { label: text.colFor },
          { label: text.colLabels, className: "cell-labels" },
          { label: text.colPreApproves },
          { label: text.colUses },
          { label: text.colExpires, className: "cell-time" },
          { label: text.colCreated },
          { label: text.colActions, className: "row-actions" },
        ],
        rows: items.map(row),
      }),
    empty: () => el("section", { class: "surface-card empty-card" }, emptyState(text.emptyHeading[state], text.emptyBody[state], null, "key")),
    fetchPage: async (cursor) => {
      const page = await ctx.api.get(TOKENS, { state, limit: PAGE_SIZE, cursor });
      const list = Array.isArray(page && page.join_tokens) ? page.join_tokens : [];
      const items = [];
      for (const entry of list) {
        try {
          items.push(readToken(entry));
        } catch {
          skipped += 1;
        }
      }
      return { items, next: page && typeof page.next === "string" && page.next !== "" ? page.next : null };
    },
    onLoaded: (page, items) => {
      paintHead(items, page.next !== null);
      replace(skippedSlot, skipped > 0 ? banner("warn", text.unreadable(skipped)) : null);
    },
  });

  paintHead([], false);
  replace(ctx.main, takeFlash(), headSlot, el("p", { text: text.intro }), tabs(), skippedSlot, loadError, table.element);
  try {
    await table.load();
  } catch (error) {
    if (error.status === 403) {
      throw error;
    }
    if (error.status !== 401) {
      replace(loadError, banner("danger", text.loadFailedTitle, error.status === 0 ? S.failure.network : text.loadFailedBody, button(S.retry, { onClick: () => ctx.reload() })));
    }
  }
}

export async function joinTokenView(ctx) {
  const [id] = ctx.params;
  if (!isIdentifier(id)) {
    throw Object.assign(new Error("not found"), { status: 404 });
  }
  const text = S.joinTokens;
  const token = readTokenDetail(await ctx.api.get(tokenPath(id)));
  if (!ctx.isCurrent()) {
    return;
  }
  const short = shortId(token.id);
  ctx.setTitle(short);
  const nowMs = Date.now();
  const nowSeconds = Math.floor(nowMs / 1000);
  const entries = [
    [text.detailFacts.id, el("span", { class: "mono", text: token.id })],
    [text.detailFacts.state, badge(token.state === "active" ? "ok" : token.state === "revoked" ? "danger" : "off", stateWord(token, nowSeconds))],
    [text.detailFacts.for, el("span", {}, scopeText(token), " ", el("span", { class: "mono", text: clean(token.scope.value) }))],
    [text.detailFacts.labels, chips(token.labels)],
    [text.detailFacts.preApproves, token.services.length === 0 ? null : el("span", {}, ...token.services.map((service) => el("span", { class: "sub-line mono", text: allowanceText(service) })))],
    [text.detailFacts.uses, text.usesOf(token.usesLeft, token.maxUses)],
    [text.detailFacts.expires, token.state === "revoked" ? null : expiryText(token, nowSeconds) + (token.expiresAt === null ? "" : " (" + fullTime(token.expiresAt) + ")")],
    [text.detailFacts.replace, token.allowReplace ? text.detailFacts.replaceYes : text.detailFacts.replaceNo],
    [text.detailFacts.created, fullTime(token.createdAt)],
    [text.detailFacts.createdBy, token.createdBy === "" ? null : el("span", { class: "mono", text: clean(token.createdBy) })],
    [text.detailFacts.revoked, token.revokedAt === null ? null : fullTime(token.revokedAt)],
  ];
  const actions = [];
  if (token.state === "active") {
    actions.push(button(text.revoke, { kind: "danger-outline", onClick: () => openRevokeToken(ctx, token, { onDone: () => afterRevoke(ctx, token) }) }));
  }
  const nodesBody =
    token.nodes.length === 0
      ? el("p", { class: "muted", text: text.nodesNone })
      : dataTable({
          caption: text.nodesCaption,
          columns: [{ label: text.colNode }, { label: text.colState }, { label: text.colEnrolled, className: "cell-time" }],
          rows: token.nodes.map((node) => [
            el("a", { class: "name", href: serverHref(node.id), text: clean(node.name) }),
            clean(node.state),
            fullTime(node.createdAt),
          ]),
        });
  replace(
    ctx.main,
    takeFlash(),
    crumbs([{ text: text.crumb, href: "#/join-tokens" }, { text: short }]),
    pageHead(short, { sub: stateWord(token, nowSeconds), actions }),
    el("section", { class: "panel facts-wide", "aria-label": text.detailFacts.id }, el("div", { class: "body" }, facts(entries), el("p", { class: "muted small", text: text.secretNote }))),
    panel(
      text.nodesHeading,
      [nodesBody, token.nodesTruncated ? el("p", { class: "muted small", text: text.nodesTruncated }) : null, el("p", { class: "muted small", text: text.nodesNote })],
    ),
  );
}
