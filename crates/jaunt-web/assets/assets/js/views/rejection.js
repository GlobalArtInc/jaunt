import { el, encodeSegment, replace } from "../dom.js";
import { clean, time } from "../format.js";
import { S } from "../strings.js";
import { badge, button, chips, crumbs, facts, pageHead, panel } from "../ui.js";
import { REJECTIONS, openForget } from "./rejection-parts.js";
import { isIdentifier, kindMark, labelLink, serverHref } from "./resource-parts.js";
import { agoText, readRejection, settingRows } from "./service-data.js";
import { factValue } from "./service.js";
import { setFlash, takeFlash } from "./shared.js";

const NODES = "/v1/admin/nodes";
const PAGE = 200;
const PAGES = 3;

function notFound() {
  return Object.assign(new Error("not found"), { status: 404 });
}

async function findRejection(ctx, nodeId, id) {
  let cursor = null;
  for (let round = 0; round < PAGES; round += 1) {
    const page = await ctx.api.get(REJECTIONS, { node_id: nodeId, limit: PAGE, cursor });
    for (const entry of Array.isArray(page && page.rejections) ? page.rejections : []) {
      if (entry && entry.id === id) {
        return readRejection(entry);
      }
    }
    cursor = page && typeof page.next === "string" && page.next !== "" ? page.next : null;
    if (cursor === null) {
      break;
    }
  }
  return null;
}

export async function rejectionView(ctx) {
  const [id] = ctx.params;
  const nodeId = ctx.query.get("node");
  if (!isIdentifier(id) || !isIdentifier(nodeId)) {
    throw notFound();
  }
  const [node, rejection] = await Promise.all([ctx.api.get(NODES + "/" + encodeURIComponent(nodeId)), findRejection(ctx, nodeId, id)]);
  if (!ctx.isCurrent()) {
    return;
  }
  if (rejection === null || !node || typeof node.name !== "string") {
    throw notFound();
  }
  const name = clean(rejection.name);
  const hostName = clean(node.name);
  const kindWord = S.rejection.kindWord[rejection.kind];
  ctx.setTitle(name);

  const entries = [
    [S.rejection.factKind, kindMark(rejection.kind)],
    [S.rejection.factName, el("code", { text: name })],
    [S.rejection.factNode, el("a", { href: serverHref(nodeId), text: hostName })],
    ...settingRows(rejection.kind, rejection.settings, rejection.addressHint).map((row) => [row.label, factValue(row)]),
    [S.rejection.factLabels, chips(rejection.labels, labelLink)],
  ];
  const who = [
    [S.rejection.factRejectedBy, rejection.rejectedBy === null ? S.rejection.unknownPerson : clean(rejection.rejectedBy)],
    [S.rejection.factRejectedAt, rejection.rejectedAt === null ? null : time(rejection.rejectedAt) + " (" + agoText(rejection.rejectedAt) + ")"],
    [S.rejection.factLastAnnounced, rejection.lastAnnouncedAt === null ? null : time(rejection.lastAnnouncedAt) + " (" + agoText(rejection.lastAnnouncedAt) + ")"],
    [S.rejection.factCurrent, rejection.current ? S.rejection.currentYes : S.rejection.currentNo],
  ];
  const forget = button(S.rejection.forget, {
    kind: "danger-outline",
    onClick: () =>
      openForget(ctx, rejection, { id: nodeId, name: node.name }, {
        onNothing: (message) => {
          setFlash("info", message);
          ctx.navigate("/resources/server/" + encodeSegment(nodeId), {});
        },
      }),
  });
  replace(
    ctx.main,
    crumbs([{ text: S.rejection.crumbResources, href: "#/resources" }, { text: hostName, href: serverHref(nodeId) }, { text: name }]),
    takeFlash(),
    pageHead(S.rejection.heading(kindWord, name), { actions: [forget] }),
    el("div", { class: "kind-line" }, kindMark(rejection.kind), rejection.current ? badge("warn", S.rejection.currentBadge) : badge("off", S.rejection.pastBadge)),
    el("p", { class: "muted", text: S.rejection.intro }),
    el("div", { class: "cols" }, panel(S.rejection.whatTitle, facts(entries)), panel(S.rejection.whoTitle, facts(who))),
  );
}
