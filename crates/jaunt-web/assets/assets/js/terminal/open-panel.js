import { el, replace, uniqueId } from "../dom.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { createKubePicker } from "./kube-picker.js";
import { createQuickOpen } from "./quick-open.js";

export function createOpenPanel({ connect, now, count, max, preselect, inline, onOpen, onOpenKube, onCancel }) {
  const text = S.terminal.kube.picker;
  const wantsKube = Boolean(preselect) && preselect.kind === "kube";
  let mode = wantsKube ? "kube" : "ssh";
  const server = createQuickOpen({ connect, now, count, max, preselect, inline, onOpen, onCancel });
  const kube = createKubePicker({ connect, count, max, preselect, inline, onOpen: onOpenKube, onCancel });
  const groupName = uniqueId("open-kind");
  const serverInput = el("input", { type: "radio", name: groupName, value: "ssh", checked: mode === "ssh" });
  const kubeInput = el("input", { type: "radio", name: groupName, value: "kube", checked: mode === "kube" });
  const kindSwitch = el(
    "fieldset",
    { class: "kind-switch" },
    el("legend", { class: "visually-hidden", text: text.kindLegend }),
    el("div", { class: "seg" }, el("label", {}, serverInput, icon("server", { size: "sm" }), el("span", { text: text.kinds.ssh })), el("label", {}, kubeInput, icon("kubernetes", { size: "sm" }), el("span", { text: text.kinds.kube }))),
  );
  const serverHolder = el("div", {}, server.body);
  const kubeHolder = el("div", {}, kube.body);
  const body = el("div", { class: "open-panel" }, kindSwitch, serverHolder, kubeHolder);
  const footerSlot = el("div", { class: "footer-slot" });
  const footer = [footerSlot];

  function visibleSwitch() {
    return connect.kube.available() || wantsKube;
  }

  function apply() {
    kindSwitch.hidden = !visibleSwitch();
    serverInput.checked = mode === "ssh";
    kubeInput.checked = mode === "kube";
    serverHolder.hidden = mode !== "ssh";
    kubeHolder.hidden = mode !== "kube";
    replace(footerSlot, ...(mode === "ssh" ? server.footer : kube.footer));
  }

  function choose(next, { focus = true } = {}) {
    mode = next;
    apply();
    if (next === "kube") {
      kube.activate();
    }
    if (focus) {
      (next === "kube" ? kube : server).focus();
    }
  }

  serverInput.addEventListener("change", () => choose("ssh", { focus: false }));
  kubeInput.addEventListener("change", () => choose("kube", { focus: false }));
  apply();
  if (mode === "kube") {
    kube.activate();
  }

  return {
    body,
    footer,
    focus() {
      if (mode === "kube") {
        kube.focus();
      } else {
        server.focus();
      }
    },
    refresh() {
      server.refresh();
      kube.refresh();
      apply();
    },
    dispose() {
      kube.dispose();
    },
    mode: () => mode,
    state: () => server.state(),
    kube,
  };
}
