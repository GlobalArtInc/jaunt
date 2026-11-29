import { el, encodeSegment, replace } from "../dom.js";
import { openDialog } from "../dialog.js";
import { isCaPin, isServerOrigin } from "../commands.js";
import { clean, span } from "../format.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { button, chips, errorLine, field } from "../ui.js";
import { shortId } from "./join-token-data.js";
import { isIdentifier } from "./resource-parts.js";

const ADD_CONFIG = "/v1/web/add-config";
const RESOURCES = "/v1/web/resources";
const SERVER_LIMIT = 500;

export async function readAddConfig(ctx) {
  const raw = await ctx.api.get(ADD_CONFIG);
  const server = raw && typeof raw.server === "string" ? raw.server : "";
  const pin = raw && typeof raw.ca_pin === "string" ? raw.ca_pin : "";
  return { server, pin, usable: isServerOrigin(server) && isCaPin(pin) };
}

export function guideStep({ index, total, title: initialTitle }) {
  let title = initialTitle;
  const number = el("span", { class: "guide-num", "aria-hidden": "true" });
  const heading = el("h2");
  const body = el("div", { class: "guide-body" }, heading);
  const element = el("li", { class: "guide-step" }, number, body);
  let state = "idle";

  function paintHeading() {
    replace(heading, el("span", { class: "visually-hidden", text: S.add.stepWord(index, total, state) }), title);
  }

  function setState(next) {
    state = next;
    element.className = "guide-step" + (next === "current" ? " current" : next === "done" ? " done" : "");
    number.textContent = next === "done" ? "✓" : String(index);
    if (next === "current") {
      element.setAttribute("aria-current", "step");
    } else {
      element.removeAttribute("aria-current");
    }
    paintHeading();
  }

  setState("idle");
  return {
    element,
    heading,
    setState,
    focus() {
      heading.setAttribute("tabindex", "-1");
      heading.focus({ preventScroll: false });
    },
    setTitle(next) {
      title = next;
      paintHeading();
    },
    state: () => state,
    set(...children) {
      body.replaceChildren(heading, ...children.filter((child) => child !== null && child !== undefined));
    },
  };
}

export function guideList(...steps) {
  return el("ol", { class: "guide" }, ...steps.map((step) => step.element));
}

export function currentStep(steps, doneUntil) {
  steps.forEach((step, position) => step.setState(position < doneUntil ? "done" : position === doneUntil ? "current" : "idle"));
}

export async function copyText(ctx, text, { announce = S.add.copied } = {}) {
  try {
    await navigator.clipboard.writeText(text);
    ctx.announce(announce);
    return true;
  } catch {
    const handle = openDialog({
      title: S.resources.copyTitle,
      body: [el("p", { text: S.add.copyBlocked }), el("pre", { class: "command", text })],
      footer: [button(S.close, { onClick: () => handle.close() })],
    });
    return false;
  }
}

export function snippet(ctx, { title }) {
  const code = el("code");
  const copy = button(S.add.copyCommands, { small: true, disabled: true });
  copy.replaceChildren(icon("copy", { size: "sm" }), el("span", { text: S.add.copyCommands }));
  const placeholder = el("p", { class: "muted snippet-empty", hidden: true });
  const pre = el("pre", { class: "snippet-body" }, code);
  const element = el("div", { class: "snippet" }, el("div", { class: "snippet-head" }, el("span", { text: title }), copy), pre, placeholder);
  let current = null;
  copy.addEventListener("click", () => {
    if (current !== null) {
      copyText(ctx, current);
    }
  });
  return {
    element,
    setText(text, empty) {
      current = typeof text === "string" && text !== "" ? text : null;
      code.textContent = current === null ? "" : current;
      pre.hidden = current === null;
      placeholder.hidden = current !== null;
      placeholder.textContent = current === null && empty ? empty : "";
      copy.disabled = current === null;
    },
    text: () => current,
  };
}

export function waitBox() {
  const glyph = el("span", { class: "wait-glyph", "aria-hidden": "true" });
  const live = el("div", { role: "status", "aria-live": "polite" });
  const meta = el("p", { class: "muted small wait-meta" });
  const element = el("div", { class: "wait" }, glyph, el("div", {}, live, meta));
  const glyphs = { waiting: "◌", found: "✓", stuck: "▲" };
  let shown = null;
  return {
    element,
    show({ tone = "waiting", title, lines = [], actions = [], meta: caption = null }) {
      meta.textContent = caption === null ? "" : caption;
      meta.hidden = caption === null;
      const signature = JSON.stringify([tone, title, lines, actions.map((action) => action.textContent)]);
      if (signature === shown) {
        return;
      }
      shown = signature;
      element.className = "wait" + (tone === "found" ? " found" : tone === "stuck" ? " stuck" : "");
      glyph.textContent = glyphs[tone] || glyphs.waiting;
      replace(live, el("p", { class: "wait-title", text: title }), ...lines.map((line) => el("p", { class: "muted note", text: line })), actions.length > 0 ? el("div", { class: "actions" }, ...actions) : null);
    },
  };
}

export function validatedField({ label, control, hint, wide }) {
  const slot = el("div", { role: "alert" });
  const element = field({ label, control, hint, error: slot, wide });
  return {
    element,
    control,
    error(message) {
      slot.replaceChildren(errorLine(message));
      control.setAttribute("aria-invalid", "true");
    },
    clear() {
      slot.replaceChildren();
      control.removeAttribute("aria-invalid");
    },
  };
}

export async function loadServers(ctx) {
  const page = await ctx.api.get(RESOURCES, { kind: "server", state: "connected", limit: SERVER_LIMIT });
  const rows = Array.isArray(page && page.resources) ? page.resources : [];
  const servers = rows
    .filter((row) => row && row.kind === "server" && typeof row.name === "string" && isIdentifier(row.id))
    .map((row) => ({ id: row.id, name: row.name, noSsh: Array.isArray(row.flags) && row.flags.includes("no_ssh") }));
  servers.sort((left, right) => (left.name < right.name ? -1 : left.name > right.name ? 1 : 0));
  return { servers, more: typeof page.next === "string" && page.next !== "" };
}

export function labelsText(labels) {
  return Object.keys(labels)
    .sort()
    .map((key) => key + ": " + labels[key])
    .join(", ");
}

export function tokenSummary({ token, cluster, node }) {
  const text = S.add.summary;
  const left = token.expiresAt === null ? null : span(Math.max(0, token.expiresAt - Math.floor(Date.now() / 1000)));
  const parts = [el("span", { class: "mono", text: shortId(token.id) })];
  if (cluster) {
    parts.push(el("span", {}, text.cluster(clean(cluster), clean(node))));
    parts.push(chips(clusterLabels(token, cluster)));
    parts.push(el("span", { text: text.preApproves(clean(cluster)) }));
  } else {
    parts.push(el("span", { text: text.names(token.scope.mode, clean(token.scope.value)) }));
    parts.push(chips(token.labels));
  }
  parts.push(el("span", { text: cluster ? text.uses(token.maxUses) : text.servers(token.maxUses) }));
  if (left !== null) {
    parts.push(el("span", { text: text.expires(left) }));
  }
  parts.push(el("a", { href: "#/join-tokens/" + encodeSegment(token.id), text: text.manage }));
  return el("div", { class: "guide-summary" }, ...parts);
}

function clusterLabels(token, cluster) {
  const match = token.services.find((service) => service.kind === "kubernetes" && service.name === cluster);
  return match ? match.labels : {};
}
