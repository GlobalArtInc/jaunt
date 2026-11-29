import { el, encodeSegment, replace } from "../dom.js";
import { openConfirm } from "../dialog.js";
import { genericMessage } from "../errors.js";
import { clean, recentAgo, time } from "../format.js";
import { S } from "../strings.js";
import { badge, banner, button, errorLine, panel } from "../ui.js";
import { isIdentifier, kindMark, rejectionHref } from "./resource-parts.js";
import { readRejection } from "./service-data.js";
import { pagedTable, setFlash } from "./shared.js";

export const REJECTIONS = "/v1/admin/service-rejections";
const PANEL_PAGE = 20;

export function rejectionPath(id) {
  return REJECTIONS + "/" + encodeURIComponent(id);
}

function forgetMessage(error, node) {
  if (error.status === 409 && error.code === "too_many_services") {
    return S.rejection.tooMany;
  }
  if (error.status === 409 && error.code === "node_not_active") {
    return S.rejection.nodeGone(clean(node.name));
  }
  if (error.status === 404) {
    return S.rejection.gone;
  }
  return genericMessage(error);
}

export function openForget(ctx, rejection, node, { onNothing }) {
  const name = clean(rejection.name);
  const entries = [
    [S.rejection.factNode, clean(node.name)],
    [S.rejection.factName, name],
    [S.rejection.factRejectedBy, rejection.rejectedBy === null ? null : clean(rejection.rejectedBy)],
  ];
  const list = el("dl", { class: "kv" });
  for (const [term, value] of entries) {
    if (value !== null) {
      list.append(el("dt", { text: term }), el("dd", { text: value }));
    }
  }
  return openConfirm({
    title: S.rejection.forgetTitle(S.rejection.kindWord[rejection.kind], name),
    extra: { before: [list], after: [] },
    effects: rejection.current ? S.rejection.effectsCurrent : S.rejection.effectsPast,
    danger: true,
    confirmLabel: S.rejection.forgetConfirm,
    cancelLabel: S.rejection.forgetKeep,
    onConfirm: () => ctx.api.del(rejectionPath(rejection.id)),
    onError: (error) => forgetMessage(error, node),
    onDone: (result) => {
      const requested = result && typeof result === "object" ? result.requested : undefined;
      if (isIdentifier(requested)) {
        ctx.adjustPending({ services: 1 });
        setFlash("info", S.rejection.forgottenRequested(name));
        ctx.navigate("/resources/service/" + encodeSegment(requested), {});
        return;
      }
      onNothing(requested === null ? S.rejection.forgottenNothing : S.rejection.forgottenUnknown);
    },
  });
}

function currentBadge(rejection) {
  return rejection.current ? badge("warn", S.rejection.currentBadge) : badge("off", S.rejection.pastBadge);
}

export function rejectionsPanel(ctx, node) {
  const text = S.service.server;
  const notice = el("div", { role: "status", tabindex: "-1" });
  const loadError = el("div", {});
  let skipped = 0;

  function row(rejection) {
    const forget = button(text.forgetRow, { small: true, kind: "danger-outline" });
    forget.setAttribute("aria-label", S.rejection.forgetLabel(clean(rejection.name)));
    forget.addEventListener("click", () =>
      openForget(ctx, rejection, node, {
        onNothing: async (message) => {
          if (!ctx.isCurrent()) {
            return;
          }
          replace(notice, banner("info", message));
          await reload();
          if (ctx.isCurrent()) {
            notice.focus();
          }
        },
      }),
    );
    return [
      el("span", { class: "cv" }, el("a", { class: "name", href: rejectionHref(rejection.id, node.id), text: clean(rejection.name) })),
      el("span", { class: "cv" }, kindMark(rejection.kind, { sub: true })),
      el("span", { class: "cv" }, text.rejectedBy(rejection.rejectedBy === null ? null : clean(rejection.rejectedBy), rejection.rejectedAt === null ? "" : time(rejection.rejectedAt))),
      el("span", { class: "cv" }, currentBadge(rejection), rejection.lastAnnouncedAt === null ? null : el("span", { class: "sub-line", text: recentAgo(rejection.lastAnnouncedAt, Date.now()) })),
      el("span", { class: "cv" }, forget),
    ];
  }

  const table = pagedTable({
    caption: text.rejectionsCaption(clean(node.name)),
    columns: [{ label: text.colRequest }, { label: S.resources.colKind }, { label: text.colRejected }, { label: text.colAnnounced }, { label: text.colActions, className: "row-actions" }],
    toRow: row,
    empty: () => el("p", { text: text.rejectionsNone }),
    fetchPage: async (cursor) => {
      const page = await ctx.api.get(REJECTIONS, { node_id: node.id, limit: PANEL_PAGE, cursor });
      const items = [];
      for (const entry of Array.isArray(page && page.rejections) ? page.rejections : []) {
        const rejection = readRejection(entry);
        if (rejection === null) {
          skipped += 1;
        } else {
          items.push(rejection);
        }
      }
      return { items, next: page && typeof page.next === "string" && page.next !== "" ? page.next : null };
    },
    onLoaded: () => replace(loadError, skipped > 0 ? banner("warn", S.approvals.skipped(skipped)) : null),
  });

  async function reload() {
    skipped = 0;
    try {
      await table.load();
    } catch (error) {
      if (error.status === 401 || !ctx.isCurrent()) {
        return;
      }
      replace(loadError, errorLine(error.status === 0 ? S.failure.network : text.rejectionsFailed), button(S.retry, { small: true, onClick: reload }));
    }
  }

  const element = panel(text.rejectionsTitle, el("div", {}, el("p", { class: "muted small", text: text.rejectionsBody(clean(node.name)) }), notice, loadError, table.element));
  return { element, load: reload };
}
