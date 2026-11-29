import { el } from "../dom.js";
import { icon } from "../icons.js";
import { S } from "../strings.js";
import { banner, button, linkButton } from "../ui.js";

export function secretBox(ctx, { secret, warning, revokeHref }) {
  let value = secret;
  let shown = false;
  const code = el("code", { class: "secret mono", "aria-label": S.add.secret.hiddenLabel, text: S.add.secret.masked });
  const reveal = button(S.add.secret.show, { small: true });
  const copy = button(S.add.secret.copy, { small: true });
  copy.replaceChildren(icon("copy", { size: "sm" }), el("span", { text: S.add.secret.copy }));
  const status = el("p", { class: "muted small", role: "status" });

  function paint() {
    if (value === null) {
      return;
    }
    code.textContent = shown ? value : S.add.secret.masked;
    if (shown) {
      code.removeAttribute("aria-label");
    } else {
      code.setAttribute("aria-label", S.add.secret.hiddenLabel);
    }
    reveal.textContent = shown ? S.add.secret.hide : S.add.secret.show;
    reveal.setAttribute("aria-pressed", String(shown));
  }

  reveal.addEventListener("click", () => {
    shown = !shown;
    paint();
  });

  copy.addEventListener("click", async () => {
    if (value === null) {
      return;
    }
    try {
      await navigator.clipboard.writeText(value);
      status.textContent = S.add.secret.copied;
      ctx.announce(S.add.secret.copied);
    } catch {
      shown = true;
      paint();
      status.textContent = S.add.secret.copyBlocked;
    }
  });

  const actions = [reveal, copy, revokeHref ? linkButton(S.add.secret.revoke, revokeHref, { small: true }) : null].filter((node) => node !== null);
  const holder = el("div", { class: "secret-box" });
  const warn = banner("warn", S.add.secret.warnTitle, warning);
  const row = el("div", { class: "secret-row" }, code, el("div", { class: "actions" }, ...actions));
  holder.append(warn, row, status, el("p", { class: "muted note", text: S.add.secret.neverInCommand }));

  function clear() {
    value = null;
    shown = false;
    holder.replaceChildren(el("p", { class: "muted", role: "status", text: S.add.secret.gone }));
  }

  ctx.onCleanup(clear);
  return { element: holder, clear, isCleared: () => value === null };
}
