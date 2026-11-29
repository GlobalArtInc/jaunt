import { el } from "../dom.js";
import { clean } from "../format.js";
import { S } from "../strings.js";
import { button, errorLine } from "../ui.js";

export function labelEditor(initial, { onChange } = {}) {
  const rows = el("div", { class: "label-rows" });
  const error = el("div", { role: "alert" });

  function changed() {
    if (onChange) {
      onChange();
    }
  }

  function labelRow(key, value) {
    const keyInput = el("input", { type: "text", value: key, "aria-label": S.labels.labelKey, autocomplete: "off", spellcheck: "false", maxlength: "128" });
    const valueInput = el("input", { type: "text", value, "aria-label": S.labels.labelValue, autocomplete: "off", spellcheck: "false", maxlength: "128" });
    const row = el(
      "div",
      { class: "label-row" },
      keyInput,
      el("span", { class: "eq", "aria-hidden": "true", text: "=" }),
      valueInput,
      button(S.labels.labelRemove(clean(key)).split(" ")[0], {
        kind: "ghost",
        onClick: () => {
          row.remove();
          addKey.focus();
          changed();
        },
      }),
    );
    row.querySelector("button").setAttribute("aria-label", S.labels.labelRemove(clean(key)));
    keyInput.addEventListener("change", changed);
    valueInput.addEventListener("change", changed);
    return row;
  }

  for (const [key, value] of Object.entries(initial || {})) {
    rows.appendChild(labelRow(String(key), String(value)));
  }
  const addKey = el("input", { type: "text", placeholder: S.labels.labelKey, "aria-label": S.labels.labelKey, autocomplete: "off", spellcheck: "false", maxlength: "128" });
  const addValue = el("input", { type: "text", placeholder: S.labels.labelValue, "aria-label": S.labels.labelValue, autocomplete: "off", spellcheck: "false", maxlength: "128" });
  const add = button(S.labels.labelAdd, {
    onClick: () => {
      error.replaceChildren();
      const key = addKey.value.trim();
      const value = addValue.value.trim();
      if (key === "" && value === "") {
        addKey.focus();
        return;
      }
      if (key === "" || value === "") {
        error.replaceChildren(errorLine(S.labels.labelIncomplete));
        return;
      }
      rows.appendChild(labelRow(key, value));
      addKey.value = "";
      addValue.value = "";
      addKey.focus();
      changed();
    },
  });
  const addRow = el("div", { class: "label-row" }, addKey, el("span", { class: "eq", "aria-hidden": "true", text: "=" }), addValue, add);

  function read() {
    error.replaceChildren();
    const labels = {};
    const entries = Array.from(rows.querySelectorAll(".label-row")).map((row) => {
      const inputs = row.querySelectorAll("input");
      return [inputs[0].value.trim(), inputs[1].value.trim()];
    });
    const pendingKey = addKey.value.trim();
    const pendingValue = addValue.value.trim();
    if (pendingKey !== "" || pendingValue !== "") {
      entries.push([pendingKey, pendingValue]);
    }
    for (const [key, value] of entries) {
      if (key === "" || value === "") {
        error.replaceChildren(errorLine(S.labels.labelIncomplete));
        return null;
      }
      if (Object.prototype.hasOwnProperty.call(labels, key)) {
        error.replaceChildren(errorLine(S.labels.labelDuplicate));
        return null;
      }
      labels[key] = value;
    }
    return labels;
  }

  return { element: el("div", {}, rows, addRow, error), read };
}
