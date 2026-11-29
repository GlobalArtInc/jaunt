import { el, replace } from "../dom.js";
import { clean } from "../format.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { banner, button, chips, dataTable, errorLine, field, linkButton, pageHead, textInput } from "../ui.js";
import { KINDS, canConnect, connectMenu, detailsButton, kindIconName, kindMark, labelLink, lastSeenText, pinButton, readCounts, readResource, resourceHref, reviewButton, serverHref, stateBadges } from "./resource-parts.js";
import { dropdown, emptyState, filterBar, iconButton, pagedTable, radioItems, splitLabels, takeFlash, toolbar } from "./shared.js";

const RESOURCES = "/v1/web/resources";
const LABEL_PATTERN = /^[^:\s]+:\S+$/;
const MAX_LABEL_FILTERS = 16;
const MAX_LABEL_MENU = 60;
const PAGE_SIZE = 50;
const HELP_KEY = "jaunt-resources-help";
const SORT_VALUES = ["name", "name-desc"];

function compareRows(left, right) {
  if (left.name !== right.name) {
    return left.name < right.name ? -1 : 1;
  }
  const kinds = KINDS.indexOf(left.kind) - KINDS.indexOf(right.kind);
  if (kinds !== 0) {
    return kinds;
  }
  const rejected = Number(left.state === "rejected") - Number(right.state === "rejected");
  if (rejected !== 0) {
    return rejected;
  }
  const first = left.id === null ? "" : left.id;
  const second = right.id === null ? "" : right.id;
  return first < second ? -1 : first > second ? 1 : 0;
}

export function sortResources(items, sort) {
  const copy = items.slice().sort(compareRows);
  return sort === "name-desc" ? copy.reverse() : copy;
}

function helpClosed() {
  try {
    return localStorage.getItem(HELP_KEY) === "closed";
  } catch {
    return false;
  }
}

function rememberHelp(open) {
  try {
    if (open) {
      localStorage.removeItem(HELP_KEY);
    } else {
      localStorage.setItem(HELP_KEY, "closed");
    }
  } catch {
    return;
  }
}

function connectHelp(ctx) {
  const text = S.resources.help;
  const suffixed = ctx.connect.command("node");
  const ssh = suffixed === null ? text.sshUnknown : suffixed.replace(/^ssh YOUR_LOGIN@node/, "ssh LOGIN@NODE");
  const details = el(
    "details",
    { class: "surface-card help", open: !helpClosed() },
    el("summary", { text: text.summary }),
    el(
      "div",
      { class: "body" },
      el("ol", {}, text.steps(location.origin).map(([line, command]) => el("li", {}, line, command === null ? null : el("code", { text: command })))),
      el(
        "dl",
        { class: "kind-commands" },
        el("dt", {}, kindMark("server")),
        el("dd", {}, el("code", { text: ssh }), " ", text.server),
        el("dt", {}, kindMark("kubernetes")),
        el("dd", {}, el("code", { text: text.kubernetes })),
        el("dt", {}, kindMark("postgres")),
        el("dd", {}, el("code", { text: text.postgres })),
        el("dt", {}, kindMark("tcp")),
        el("dd", {}, el("code", { text: text.tcp })),
      ),
    ),
  );
  details.addEventListener("toggle", () => rememberHelp(details.open));
  return details;
}

function labelList(row) {
  return chips(row.labels, labelLink);
}

function actionsCell(ctx, row, admin, errorSlot) {
  const parts = [];
  if (row.kind === "server") {
    parts.push(pinButton(ctx, row.name, errorSlot));
  }
  const decision = admin && (row.state === "pending" || row.flags.includes("change_waiting"));
  const connectable = canConnect(row);
  if (connectable) {
    parts.push(connectMenu(ctx, row, { withDetails: admin }));
  } else if (admin && row.flags.includes("not_reached")) {
    parts.push(el("span", { class: "muted small", text: S.resources.notReached }));
  }
  if (decision) {
    parts.push(reviewButton(row));
  } else if (admin && !connectable) {
    parts.push(detailsButton(row));
  }
  return el("span", { class: "cv" }, ...parts.filter(Boolean));
}

function nameCell(row, admin) {
  const href = admin ? resourceHref(row) : null;
  const name = href === null ? el("span", { class: "name", text: clean(row.name) }) : el("a", { class: "name", href, text: clean(row.name) });
  const line = row.kind === "server" ? row.hostname : row.addressHint;
  const note = row.state === "rejected" ? S.resources.rejectedLine : row.state === "change_rejected" ? S.resources.changeRejectedLine : null;
  return el("span", { class: "cv" }, name, admin && line ? el("span", { class: "sub-line mono", text: clean(line) }) : null, admin && note !== null ? el("span", { class: "sub-line", text: note }) : null);
}

function hostCell(row) {
  if (row.host === null) {
    return el("span", { class: "cv" }, el("span", { class: "muted", "aria-label": S.resources.notApplicable, text: S.none }));
  }
  const name = clean(row.host.name);
  return el("span", { class: "cv" }, row.host.id === null ? name : el("a", { href: serverHref(row.host.id), text: name }));
}

function columnsFor(admin) {
  const base = [{ label: S.resources.colName }, { label: S.resources.colKind }, { label: S.resources.colLabels, className: "cell-labels" }, { label: S.resources.colState }];
  if (!admin) {
    return [...base, { label: S.resources.colActions, className: "row-actions" }];
  }
  return [...base, { label: S.resources.colLivesOn }, { label: S.resources.colLastSeen, className: "cell-time" }, { label: S.resources.colActions, className: "row-actions" }];
}

export async function resourcesView(ctx) {
  const admin = ctx.can("nodes.approve");
  const kind = KINDS.includes(ctx.query.get("kind")) ? ctx.query.get("kind") : "";
  const stateValues = admin ? ["connected", "offline", "pending", "removed", "rejected", "change_rejected"] : ["connected", "offline"];
  const state = stateValues.includes(ctx.query.get("state")) ? ctx.query.get("state") : "";
  const prefix = ctx.query.get("q") || "";
  const labels = ctx.query.getAll("label");
  const sort = SORT_VALUES.includes(ctx.query.get("sort")) ? ctx.query.get("sort") : "name";
  const filtered = state !== "" || prefix !== "" || labels.length > 0;
  let counts = readCounts(null);
  let truncated = false;

  function go(overrides) {
    const next = { kind, state, q: prefix, label: labels, sort, ...overrides };
    ctx.navigate("/resources", { kind: next.kind, state: next.state, q: next.q, label: next.label, sort: next.sort === "name" ? "" : next.sort });
  }

  const filterError = el("div", { role: "alert" });
  const loadError = el("div", {});
  const truncatedSlot = el("div", {});
  const bannerSlot = el("div", {});
  const headSlot = el("div", {});
  const chipSlot = el("div", {});
  const helpSlot = el("div", {});
  const sortNote = el("p", { class: "muted small sort-note", hidden: true, text: S.resources.sortNote });
  const loading = el("div", { class: "surface-card" }, el("div", { class: "status-row", role: "status" }, icon("refresh"), el("span", { text: S.resources.loading })));

  const labelInput = textInput({ value: labels.join(" "), placeholder: "env:prod team:web" });
  const search = filterBar({
    label: S.resources.searchLabel,
    placeholder: S.resources.searchPlaceholder,
    value: prefix,
    advancedOpen: labels.length > 0,
    advancedLabel: S.advanced,
    advanced: [field({ label: S.resources.advancedLabels, control: labelInput, hint: S.resources.labelsHint, wide: true })],
    onSubmit: () => {
      const wanted = splitLabels(labelInput.value);
      if (wanted.length > MAX_LABEL_FILTERS) {
        filterError.replaceChildren(errorLine(S.resources.tooManyLabels));
        return;
      }
      if (wanted.some((entry) => !LABEL_PATTERN.test(entry))) {
        filterError.replaceChildren(errorLine(S.resources.invalidFilter.invalid_label));
        return;
      }
      filterError.replaceChildren();
      go({ q: search.input.value.trim(), label: wanted });
    },
    onReset: () => ctx.navigate("/resources", {}),
  });

  const stateNames = { "": S.resources.stateAny, connected: S.resources.states.connected, offline: S.resources.states.offline, pending: S.resources.states.pending, removed: S.resources.states.removed, rejected: S.resources.states.rejected, change_rejected: S.resources.states.change_rejected };
  const stateMenu = dropdown({
    label: S.resources.stateButton(stateNames[state]),
    items: () => radioItems([["", stateNames[""]], ...stateValues.map((value) => [value, stateNames[value]])], state, (value) => go({ state: value })),
  });
  const labelsMenu = dropdown({
    label: labels.length > 0 ? S.resources.labelsButtonActive(labels.length) : S.resources.labelsButton,
    items: () => {
      const known = new Set(labels);
      for (const row of table.items()) {
        for (const [key, value] of Object.entries(row.labels)) {
          if (known.size < MAX_LABEL_MENU) {
            known.add(key + ":" + value);
          }
        }
      }
      const options = Array.from(known).sort();
      if (options.length === 0) {
        return [{ type: "heading", text: S.resources.labelsMenuNone }];
      }
      const full = labels.length >= MAX_LABEL_FILTERS;
      return [
        { type: "heading", text: S.resources.labelsMenuHeading },
        ...(table.hasMore() ? [{ type: "heading", text: S.resources.labelsMenuPartial }] : []),
        ...options.map((option) => {
          const active = labels.includes(option);
          return {
            text: clean(option),
            role: "menuitemcheckbox",
            checked: active,
            disabled: full && !active,
            onSelect: () => go({ label: active ? labels.filter((entry) => entry !== option) : [...labels, option] }),
          };
        }),
      ];
    },
  });
  const sortLabels = { name: S.resources.sorts.nameAsc, "name-desc": S.resources.sorts.nameDesc };
  const sortMenu = dropdown({
    label: sortLabels[sort],
    icon: "sort",
    align: "end",
    items: () => radioItems(SORT_VALUES.map((value) => [value, sortLabels[value]]), sort, (value) => go({ sort: value })),
  });
  sortMenu.button.setAttribute("aria-label", S.resources.sortLabel + ": " + sortLabels[sort]);
  const refreshButton = iconButton({ name: "refresh", label: S.resources.refresh, onClick: () => reload() });

  function paintChips() {
    const entries = [["all", S.resources.kindsPlural.all, null], ...KINDS.map((value) => [value, S.resources.kindsPlural[value], value])];
    replace(
      chipSlot,
      el(
        "div",
        { class: "kind-filter", role: "group", "aria-label": S.resources.kindFilter },
        entries.map(([value, label, iconKind]) => {
          const pressed = (kind === "" && value === "all") || kind === value;
          const count = counts[value];
          const iconName = iconKind === null ? null : kindIconName(iconKind);
          const chip = el(
            "button",
            { type: "button", class: "chip kind-chip", "aria-pressed": String(pressed) },
            iconName ? icon(iconName) : null,
            el("span", { text: label }),
            el("span", { class: "n", text: count === null ? S.none : String(count) }),
          );
          chip.addEventListener("click", () => go({ kind: value === "all" ? "" : value }));
          return chip;
        }),
      ),
    );
  }

  function paintHead(items) {
    const total = counts[kind === "" ? "all" : kind];
    const sub = admin ? S.resources.shown(items.length, total) : S.resources.reachable(counts.all === null ? items.length : counts.all);
    replace(
      headSlot,
      pageHead(S.resources.heading, {
        sub: items.length === 0 && counts.all === null ? null : sub,
        actions: admin ? [el("a", { class: "btn btn-primary", href: "#/add" }, icon("plus", { size: "sm" }), el("span", { text: S.resources.addNew }))] : null,
      }),
    );
  }

  function paintBanner() {
    const pending = admin ? ctx.pending() : null;
    const total = pending ? pending.enrolments + pending.services : 0;
    if (total === 0) {
      replace(bannerSlot);
      return;
    }
    const text = S.resources.banner;
    const parts = [];
    if (pending.enrolments > 0) {
      parts.push(text.servers(pending.enrolments));
    }
    if (pending.services > 0) {
      parts.push(text.services(pending.services));
    }
    const actions = [];
    if (pending.enrolments > 0) {
      actions.push(linkButton(text.enterCode, "#/approve", { kind: "primary", small: true }));
    }
    if (pending.services > 0) {
      actions.push(linkButton(text.showServices, "#/approvals", { small: true }));
    }
    const title = parts.length === 2 ? text.title(total) : pending.enrolments > 0 ? text.titleServers(pending.enrolments) : text.titleServices(pending.services);
    replace(bannerSlot, banner("info", title, parts.length === 2 ? text.body(parts) : null, ...actions));
  }

  function emptyView() {
    const text = S.resources.empty;
    const none = counts.all === 0 && !filtered;
    let content;
    if (!none && filtered) {
      const lines = [];
      if (prefix !== "") {
        lines.push(text.filteredSearch(clean(prefix)));
      }
      if (kind !== "") {
        lines.push(text.filteredKind(S.resources.kindsPlural[kind]));
      }
      if (state !== "") {
        lines.push(text.filteredState(stateNames[state]));
      }
      if (labels.length > 0) {
        lines.push(text.filteredLabels(labels.map(clean).join(", ")));
      }
      content = emptyState(text.filteredHeading, lines.join(" · "), el("div", { class: "actions center" }, button(text.clear, { onClick: () => ctx.navigate("/resources", {}) })), "search");
    } else if (admin && (counts.all === 0 || counts.all === null) && kind === "") {
      content = emptyState(text.adminHeading, text.adminBody, el("div", { class: "actions center" }, linkButton(S.resources.addNew, "#/add", { kind: "primary" })), "layers");
    } else if (admin && kind !== "") {
      content = emptyState(text.kindHeading[kind], text.kindBody[kind], kind === "server" ? el("div", { class: "actions center" }, linkButton(text.enterCode, "#/approve", { kind: "primary" })) : null, "layers");
    } else if (!admin && kind !== "" && counts.all > 0) {
      content = emptyState(text.personKindHeading[kind], text.personKindBody, el("div", { class: "actions center" }, button(text.showAllKinds, { onClick: () => go({ kind: "" }) })), "layers");
    } else {
      content = emptyState(text.personHeading, text.personBody, el("div", { class: "actions center" }, button(text.refresh, { onClick: () => reload() })), "layers");
    }
    return el("section", { class: "surface-card empty-card" }, content);
  }

  const table = pagedTable({
    caption: admin ? S.resources.tableCaption : S.resources.tableCaptionPerson,
    columns: [],
    renderItems: (items, more) => {
      sortNote.hidden = !(more && sort !== "name");
      const sorted = sortResources(items, sort);
      return dataTable({
        className: "resources",
        caption: admin ? S.resources.tableCaption : S.resources.tableCaptionPerson,
        columns: columnsFor(admin),
        rows: sorted.map((row) => {
          const common = [nameCell(row, admin), el("span", { class: "cv" }, kindMark(row.kind, { sub: true })), el("span", { class: "cv" }, labelList(row)), el("span", { class: "cv" }, stateBadges(row, { createsAccounts: !admin && ctx.connect.createsAccounts(row.name) }))];
          if (!admin) {
            return [...common, actionsCell(ctx, row, false, filterError)];
          }
          return [...common, hostCell(row), el("span", { class: "cv", text: lastSeenText(row) }), actionsCell(ctx, row, true, filterError)];
        }),
      });
    },
    empty: emptyView,
    fetchPage: async (cursor) => {
      const page = await ctx.api.get(RESOURCES, { kind, state, q: prefix, label: labels, limit: PAGE_SIZE, cursor });
      const rows = Array.isArray(page && page.resources) ? page.resources.map(readResource).filter((row) => row !== null) : [];
      return { items: rows, next: typeof page.next === "string" && page.next !== "" ? page.next : null, counts: page.counts, truncated: page.truncated === true };
    },
    onLoaded: (page, items) => {
      counts = readCounts(page.counts);
      truncated = page.truncated;
      paintChips();
      paintHead(items);
      replace(truncatedSlot, truncated ? banner("warn", S.resources.truncated) : null);
      paintBanner();
    },
  });

  function showLoadFailure(error) {
    if (error.status === 401) {
      return;
    }
    if (error.status === 422 && S.resources.invalidFilter[error.code]) {
      replace(loadError, errorLine(S.resources.invalidFilter[error.code]));
      return;
    }
    replace(
      loadError,
      banner("danger", S.resources.loadFailedTitle, error.status === 0 ? S.failure.network : S.resources.loadFailedBody, button(S.retry, { onClick: () => reload() })),
    );
  }

  async function reload() {
    replace(loadError);
    try {
      await table.load();
    } catch (error) {
      showLoadFailure(error);
    }
  }

  ctx.connect.load().then(() => {
    if (!ctx.isCurrent()) {
      return;
    }
    if (!admin) {
      replace(helpSlot, connectHelp(ctx));
    }
    if (table.items().length > 0) {
      table.repaint();
    }
  });

  paintChips();
  replace(headSlot, pageHead(S.resources.heading, { actions: admin ? [el("a", { class: "btn btn-primary", href: "#/add" }, icon("plus", { size: "sm" }), el("span", { text: S.resources.addNew }))] : null }));
  replace(
    ctx.main,
    takeFlash(),
    headSlot,
    bannerSlot,
    admin ? null : el("p", { class: "muted small", text: S.resources.personNote }),
    helpSlot,
    chipSlot,
    search.element,
    filterError,
    toolbar([stateMenu.element, labelsMenu.element], [refreshButton, sortMenu.element]),
    sortNote,
    truncatedSlot,
    loadError,
    el("section", { class: "results", "aria-label": S.resources.heading }, loading, table.element),
  );
  try {
    await table.load();
  } catch (error) {
    if (error.status === 403) {
      throw error;
    }
    showLoadFailure(error);
  }
  loading.remove();
  if (admin) {
    ctx.refreshPending().then(() => {
      if (ctx.isCurrent()) {
        paintBanner();
      }
    });
  }
}
