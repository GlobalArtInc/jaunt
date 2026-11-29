import { el, replace } from "../dom.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { pageHead, panel } from "../ui.js";

const CARDS = [
  ["server", "#/add/server", "server"],
  ["kubernetes", "#/add/kubernetes", "kubernetes"],
  ["database", "#/add/database", "database"],
  ["tcp", "#/add/tcp", "plug"],
];

function card([key, href, iconName]) {
  const text = S.add.chooser.cards[key];
  return el(
    "li",
    {},
    el(
      "a",
      { class: "choice", href },
      el("span", { class: "node-icon" }, icon(iconName, { size: "lg" })),
      el("span", {}, el("span", { class: "choice-title", text: text.title }), el("span", { class: "choice-desc", text: text.desc }), el("span", { class: "choice-need", text: text.need })),
      icon("chevronRight"),
    ),
  );
}

export async function addView(ctx) {
  const text = S.add.chooser;
  const other = panel(
    text.otherHeading,
    el(
      "ul",
      { class: "plain stack-sm" },
      el("li", {}, icon("key", { size: "sm" }), " ", text.codeBefore, el("code", { text: text.codeCommand }), text.codeAfter, el("a", { href: "#/approve", text: text.codeLink })),
      el("li", {}, icon("list", { size: "sm" }), " ", text.tokensBefore, el("a", { href: "#/join-tokens", text: text.tokensLink })),
    ),
  );
  replace(ctx.main, pageHead(text.heading), el("p", { text: text.intro }), el("ul", { class: "choice-grid", "aria-label": text.listLabel }, CARDS.map(card)), other);
}
