import { el, replace } from "../dom.js";
import { openConfirm } from "../dialog.js";
import { genericMessage } from "../errors.js";
import { clean, recentAgo } from "../format.js";
import { S } from "../strings.js";
import { badge, banner, button, chips, linkButton, pageHead, panel } from "../ui.js";
import { isIdentifier, kindMark, serverHref, serviceHref } from "./resource-parts.js";
import { readService, settingRows } from "./service-data.js";
import { emptyState, pagedTable } from "./shared.js";
import { labelDiffCell } from "./service.js";

const SERVICES = "/v1/admin/services";
const PAGE_SIZE = 50;
const NAMES_SHOWN = 10;

function approveWhat(service) {
  const rows = settingRows(service.kind, service.settings, service.addressHint);
  const parts = [];
  if (service.kind === "kubernetes") {
    const api = rows.find((row) => row.key === "api");
    const audit = service.settings.audit;
    parts.push(el("span", { class: "approve-what", text: api && api.text !== null ? api.text : S.approvals.clusterApi }));
    if (audit === "mutating" || audit === "all") {
      parts.push(el("span", { class: "sub-line", text: S.approvals.clusterAudit(audit) }));
    }
    return parts;
  }
  parts.push(el("span", { class: "approve-what", text: service.addressHint === null ? S.none : clean(service.addressHint) }));
  if (service.kind === "postgres") {
    const tls = service.settings.tls && typeof service.settings.tls === "object" ? service.settings.tls : {};
    const audit = service.settings.audit && typeof service.settings.audit === "object" ? service.settings.audit : {};
    const bits = [];
    if (typeof tls.server_name === "string" && tls.server_name !== "") {
      bits.push(S.approvals.tlsName(clean(tls.server_name)));
    }
    if (audit.queries === "text" || audit.queries === "digest") {
      bits.push(S.approvals.queryAudit(audit.queries));
    }
    if (bits.length > 0) {
      parts.push(el("span", { class: "sub-line", text: bits.join(" · ") }));
    }
  }
  return parts;
}

function requestCell(service) {
  const change = service.replaces !== null;
  const parts = [change ? S.approvals.requestChange(service.revision) : S.approvals.requestNew];
  if (service.conflict !== null && service.conflict.nodeName !== null) {
    parts.push(" ", badge("warn", S.approvals.nameTakenBy(clean(service.conflict.nodeName))));
  } else if (service.conflict !== null) {
    parts.push(" ", badge("warn", S.approvals.nameTaken));
  }
  return el("span", { class: "cv" }, ...parts);
}

function nodeCell(service) {
  const name = service.node.name === null ? S.none : clean(service.node.name);
  const link = service.node.id !== null && isIdentifier(service.node.id) && service.node.name !== null ? el("a", { href: serverHref(service.node.id), text: name }) : name;
  return el("span", { class: "cv" }, link, " ", badge(service.node.connected ? "ok" : "off", service.node.connected ? S.resources.states.connected : S.resources.states.offline));
}

function labelsCell(service) {
  if (service.replaces === null) {
    return chips(service.labels);
  }
  return el("span", {}, labelDiffCell(service.replaces.labels, service.labels), el("span", { class: "sub-line", text: S.approvals.keepsWorking(service.replaces.revision) }));
}

function reviewLink(service) {
  const change = service.replaces !== null;
  const link = linkButton(change ? S.approvals.reviewChange : S.approvals.review, serviceHref(service.id), { kind: "primary", small: true });
  link.setAttribute("aria-label", change ? S.approvals.reviewChangeLabel(clean(service.name)) : S.approvals.reviewLabel(clean(service.name)));
  return link;
}

export async function approvalsView(ctx) {
  const text = S.approvals;
  const selected = new Set();
  let skipped = 0;
  let loadedItems = [];

  const head = el("div", {});
  const serversSlot = el("div", {});
  const count = el("span", { class: "nav-count" });
  const status = el("span", { class: "muted small", role: "status" });
  const rejectButton = button(text.rejectSelected, { kind: "danger-outline", small: true, disabled: true });
  const notice = el("div", { role: "status" });
  const loadError = el("div", {});
  const skippedSlot = el("div", {});

  function paintSelection() {
    status.textContent = selected.size === 0 ? "" : text.selected(selected.size);
    rejectButton.disabled = selected.size === 0;
  }

  function paintHead(pending) {
    const total = (pending ? pending.enrolments : 0) + loadedItems.length;
    replace(head, pageHead(text.heading, { sub: total === 0 ? null : text.waiting(pending ? pending.enrolments + pending.services : loadedItems.length) }));
  }

  function paintServers(pending) {
    const waiting = pending ? pending.enrolments : null;
    const body = [];
    if (waiting === null) {
      body.push(el("p", { text: text.serversUnknown }));
    } else if (waiting === 0) {
      body.push(el("p", { text: text.serversNone }));
    } else {
      body.push(el("p", {}, el("strong", { text: text.serversWaiting(waiting) }), text.serversBody(waiting)));
    }
    body.push(el("div", { class: "actions" }, linkButton(text.enterCode, "#/approve", { kind: "primary" })));
    body.push(el("p", { class: "muted small inline-hint", text: text.serversNote }));
    replace(serversSlot, panel(text.serversHeading, body, waiting === null || waiting === 0 ? null : el("span", { class: "sub", text: text.waiting(waiting) })));
  }

  function renderTable(items) {
    const rows = items.map((service) => {
      const box = el("input", { type: "checkbox", "aria-label": text.select(clean(service.name)), checked: selected.has(service.id) });
      box.addEventListener("change", () => {
        if (box.checked) {
          selected.add(service.id);
        } else {
          selected.delete(service.id);
        }
        paintSelection();
      });
      return el(
        "tr",
        {},
        el("td", { class: "cell-check", data: { label: text.colSelect } }, box),
        el("th", { scope: "row", class: "cell-primary", data: { label: text.colService } }, el("span", { class: "cv" }, el("a", { class: "name", href: serviceHref(service.id), title: clean(service.name), text: clean(service.name) })), kindMark(service.kind, { sub: true })),
        el("td", { class: "cell-approve", data: { label: text.colApprove } }, el("span", { class: "cv" }, ...approveWhat(service), labelsCell(service))),
        el("td", { data: { label: text.colRequest } }, requestCell(service)),
        el("td", { data: { label: text.colNode } }, nodeCell(service)),
        el("td", { class: "cell-time", data: { label: text.colRequested } }, el("span", { class: "cv", text: service.createdAt === null ? S.none : recentAgo(service.createdAt, Date.now()) })),
        el("td", { class: "row-actions cell-act", data: { label: text.colActions } }, el("span", { class: "cv" }, reviewLink(service))),
      );
    });
    return el(
      "div",
      { class: "table-wrap" },
      el(
        "table",
        { class: "data approvals" },
        el("caption", { class: "visually-hidden", text: text.tableCaption }),
        el(
          "thead",
          {},
          el(
            "tr",
            {},
            el("th", { scope: "col", class: "cell-check" }, el("span", { class: "visually-hidden", text: text.colSelect })),
            ...[[text.colService, null], [text.colApprove, "cell-approve"], [text.colRequest, null], [text.colNode, null]].map(([label, name]) => el("th", { scope: "col", class: name, text: label })),
            el("th", { scope: "col", class: "cell-time", text: text.colRequested }),
            el("th", { scope: "col", class: "cell-act", text: text.colActions }),
          ),
        ),
        el("tbody", {}, ...rows),
      ),
    );
  }

  const table = pagedTable({
    caption: text.tableCaption,
    columns: [],
    renderItems: (items) => renderTable(items),
    empty: () => el("section", { class: "surface-card empty-card" }, emptyState(text.emptyHeading, text.emptyBody, null, "clock")),
    fetchPage: async (cursor) => {
      const page = await ctx.api.get(SERVICES, { state: "pending", limit: PAGE_SIZE, cursor });
      const list = Array.isArray(page && page.services) ? page.services : [];
      const items = [];
      for (const entry of list) {
        try {
          items.push(readService(entry));
        } catch {
          skipped += 1;
        }
      }
      return { items, next: page && typeof page.next === "string" && page.next !== "" ? page.next : null };
    },
    onLoaded: (_page, items) => {
      loadedItems = items;
      count.textContent = String(items.length);
      replace(skippedSlot, skipped > 0 ? banner("warn", text.skipped(skipped)) : null);
      paintHead(ctx.pending());
    },
  });

  function openReject() {
    const chosen = loadedItems.filter((service) => selected.has(service.id));
    if (chosen.length === 0) {
      return;
    }
    const done = new Set();
    const already = new Set();
    const counted = new Set();
    const list = el(
      "ul",
      { class: "effects" },
      ...chosen.slice(0, NAMES_SHOWN).map((service) => el("li", { text: text.rejectItem(clean(service.name), S.service.kindWord[service.kind], clean(service.node.name || "")) })),
      chosen.length > NAMES_SHOWN ? el("li", { text: text.rejectMore(chosen.length - NAMES_SHOWN) }) : null,
    );
    openConfirm({
      title: text.rejectTitle(chosen.length),
      intro: text.rejectIntro,
      extra: { before: [list], after: [] },
      effects: text.rejectEffects,
      danger: true,
      confirmLabel: text.rejectConfirm(chosen.length),
      cancelLabel: text.rejectKeep,
      onConfirm: async () => {
        const failed = [];
        for (const service of chosen) {
          if (done.has(service.id)) {
            continue;
          }
          try {
            await ctx.api.post(SERVICES + "/" + encodeURIComponent(service.id) + "/reject");
            done.add(service.id);
          } catch (error) {
            if (error.status === 409 || error.status === 404) {
              done.add(service.id);
              already.add(service.id);
            } else if (error.status === 429 || error.status === 401) {
              throw error;
            } else {
              failed.push(service);
            }
          }
        }
        if (failed.length > 0) {
          throw Object.assign(new Error("partial"), { partial: failed });
        }
      },
      onError: (error) => {
        if (error.partial) {
          afterReject(done, already, counted);
          return text.rejectPartial(error.partial.length, chosen.length, error.partial.slice(0, NAMES_SHOWN).map((service) => clean(service.name)).join(", "));
        }
        return genericMessage(error);
      },
      onDone: () => afterReject(done, already, counted),
    });
  }

  function afterReject(done, already, counted) {
    if (!ctx.isCurrent()) {
      return;
    }
    const fresh = Array.from(done).filter((id) => !counted.has(id));
    for (const id of fresh) {
      counted.add(id);
    }
    if (done.size === 0) {
      return;
    }
    if (fresh.length > 0) {
      ctx.adjustPending({ services: -fresh.length });
    }
    const message = text.rejectDone(done.size - already.size, already.size);
    ctx.announce(message);
    replace(notice, banner("info", message));
    selected.clear();
    paintSelection();
    reload();
  }

  async function reload() {
    replace(loadError);
    skipped = 0;
    try {
      await table.load();
    } catch (error) {
      if (error.status === 401 || !ctx.isCurrent()) {
        return;
      }
      replace(loadError, banner("danger", text.loadFailedTitle, error.status === 0 ? S.failure.network : text.loadFailedBody, button(S.retry, { onClick: reload })));
    }
  }

  rejectButton.addEventListener("click", openReject);
  paintHead(ctx.pending());
  paintServers(ctx.pending());
  replace(
    ctx.main,
    head,
    serversSlot,
    el("div", { class: "queue-head" }, el("h2", {}, text.servicesHeading, " ", count), el("div", { class: "actions" }, status, rejectButton)),
    notice,
    skippedSlot,
    loadError,
    table.element,
    el("p", { class: "muted small inline-hint", text: text.footnote }),
  );
  ctx.refreshPending().then((pending) => {
    if (ctx.isCurrent()) {
      paintServers(pending);
      paintHead(pending);
    }
  });
  try {
    await table.load();
  } catch (error) {
    if (error.status === 403) {
      throw error;
    }
    if (error.status !== 401) {
      replace(loadError, banner("danger", text.loadFailedTitle, error.status === 0 ? S.failure.network : text.loadFailedBody, button(S.retry, { onClick: reload })));
    }
  }
}
