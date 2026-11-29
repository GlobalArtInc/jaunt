import { el, uniqueId } from "../dom.js";
import { genericMessage } from "../errors.js";
import { isClusterName, isDnsLabel, isNamePrefix, labelProblem, MAX_USES } from "../commands.js";
import { S } from "../strings.js";
import { button, errorLine, selectInput, textInput } from "../ui.js";
import { readCreated } from "./join-token-data.js";
import { labelEditor } from "./label-editor.js";
import { validatedField } from "./add-parts.js";

const TOKENS = "/v1/admin/join-tokens";
const LABEL_MESSAGES = { count: S.add.form.labelsCount, key: S.add.form.labelsKey, reserved: S.add.form.labelsReserved, value: S.add.form.labelsValue };
const FIELD_OF_CODE = {
  invalid_name: "name",
  invalid_prefix: "name",
  invalid_labels: "labels",
  invalid_service_labels: "labels",
  invalid_service_name: "name",
  invalid_uses: "uses",
  invalid_ttl: "ttl",
};

export function tokenErrorMessage(error) {
  if (error && error.status === 0) {
    return S.add.errors.network;
  }
  if (error && typeof error.status === "number" && (error.status >= 500 || error.status === 408)) {
    return S.add.errors.unsure;
  }
  if (error && (error.status === 422 || error.status === 409) && typeof error.code === "string" && Object.hasOwn(S.add.errors, error.code)) {
    return S.add.errors[error.code];
  }
  if (error && error.status === 422) {
    return S.add.errors.unexpected;
  }
  return genericMessage(error);
}

function usesField(label, hint, initial) {
  const input = el("input", { type: "number", min: "1", max: String(MAX_USES), step: "1", inputmode: "numeric", value: String(initial), autocomplete: "off" });
  return validatedField({ label, control: input, hint });
}

function ttlField() {
  const select = selectInput(S.add.form.ttl, "3600");
  return validatedField({ label: S.add.form.ttlLabel, control: select });
}

function readUses(input) {
  const text = input.value.trim();
  if (!/^[0-9]{1,4}$/.test(text)) {
    return null;
  }
  const value = Number(text);
  return value >= 1 && value <= MAX_USES ? value : null;
}

function readTtl(select) {
  const value = Number(select.value);
  return S.add.form.ttl.some(([option]) => Number(option) === value) ? value : null;
}

export function tokenForm(ctx, { mode, onCreated }) {
  const cluster = mode === "kubernetes";
  const labels = labelEditor({});
  const submit = button(S.add.form.create, { kind: "primary", type: "submit" });
  const formError = el("div", { role: "alert" });
  const status = el("p", { class: "muted small", role: "status" });
  const fields = {};
  let hold = null;
  let busy = false;

  const labelsBlock = el("fieldset", { class: "field wide" }, el("legend", { text: cluster ? S.add.kubernetes.labelsHeading : S.add.form.labelsHeading }), labels.element, el("span", { class: "field-hint", text: cluster ? S.add.kubernetes.labelsHint : S.add.form.labelsHint }));
  const labelsError = el("div", { role: "alert" });
  const ttl = ttlField();
  fields.ttl = ttl;
  const uses = cluster ? usesField(S.add.kubernetes.usesLabel, S.add.kubernetes.usesHint, 1) : usesField(S.add.form.usesLabel, S.add.form.usesHint, 1);
  fields.uses = uses;

  const children = [];
  let exactInput = null;
  let prefixInput = null;
  let exactRadio = null;
  let prefixRadio = null;
  let clusterInput = null;
  let replace = null;

  if (cluster) {
    clusterInput = textInput({ placeholder: "prod-eu", maxlength: 58 });
    fields.name = validatedField({ label: S.add.kubernetes.nameLabel, control: clusterInput, hint: S.add.kubernetes.nameHint, wide: true });
    children.push(fields.name.element);
  } else {
    exactInput = textInput({ placeholder: S.add.form.exactPlaceholder, maxlength: 63 });
    prefixInput = textInput({ placeholder: S.add.form.prefixPlaceholder, maxlength: 63 });
    exactInput.setAttribute("aria-label", S.add.form.exactLabel);
    prefixInput.setAttribute("aria-label", S.add.form.prefixLabel);
    const group = uniqueId("scope");
    exactRadio = el("input", { type: "radio", name: group, id: uniqueId("scope-exact") });
    prefixRadio = el("input", { type: "radio", name: group, id: uniqueId("scope-prefix"), checked: true });
    const nameError = el("div", { role: "alert" });
    fields.name = {
      get control() {
        return exactRadio.checked ? exactInput : prefixInput;
      },
      error(message) {
        nameError.replaceChildren(errorLine(message));
        (exactRadio.checked ? exactInput : prefixInput).setAttribute("aria-invalid", "true");
      },
      clear() {
        nameError.replaceChildren();
        exactInput.removeAttribute("aria-invalid");
        prefixInput.removeAttribute("aria-invalid");
      },
    };
    const sync = () => {
      exactInput.disabled = !exactRadio.checked;
      prefixInput.disabled = !prefixRadio.checked;
    };
    exactRadio.addEventListener("change", sync);
    prefixRadio.addEventListener("change", sync);
    sync();
    children.push(
      el(
        "fieldset",
        { class: "field wide" },
        el("legend", { text: S.add.form.scopeLegend }),
        el(
          "div",
          { class: "radio-list" },
          el("div", { class: "check" }, exactRadio, el("label", { for: exactRadio.id }, S.add.form.scopeExact, el("br"), exactInput)),
          el("div", { class: "check" }, prefixRadio, el("label", { for: prefixRadio.id }, S.add.form.scopePrefix, el("br"), prefixInput)),
        ),
        el("p", { class: "field-hint", text: S.add.form.scopeHint }),
        nameError,
      ),
    );
  }
  children.push(labelsBlock, labelsError);
  children.push(ttl.element, uses.element);
  if (!cluster) {
    replace = el("input", { type: "checkbox", id: uniqueId("replace") });
    children.push(
      el(
        "div",
        { class: "check wide" },
        replace,
        el("label", { for: replace.id }, S.add.form.replaceLabel, el("br"), el("span", { class: "muted small", text: S.add.form.replaceNote })),
      ),
    );
  }

  const form = el("form", { novalidate: true }, el("div", { class: "form-grid two" }, ...children), formError, el("div", { class: "actions" }, submit, status));

  function clearErrors() {
    formError.replaceChildren();
    labelsError.replaceChildren();
    fields.name.clear();
    uses.clear();
    ttl.clear();
  }

  function read() {
    clearErrors();
    const problems = [];
    let name = "";
    let scope = null;
    if (cluster) {
      name = clusterInput.value.trim();
      if (name === "") {
        problems.push([fields.name, clusterInput, S.add.kubernetes.nameRequired]);
      } else if (!isClusterName(name)) {
        problems.push([fields.name, clusterInput, S.add.kubernetes.nameInvalid]);
      }
      scope = { exact: "kube-" + name };
    } else if (exactRadio.checked) {
      name = exactInput.value.trim();
      if (name === "") {
        problems.push([fields.name, exactInput, S.add.form.nameRequired]);
      } else if (!isDnsLabel(name)) {
        problems.push([fields.name, exactInput, S.add.form.nameInvalid]);
      }
      scope = { exact: name };
    } else {
      name = prefixInput.value.trim();
      if (name === "") {
        problems.push([fields.name, prefixInput, S.add.form.prefixRequired]);
      } else if (!isNamePrefix(name)) {
        problems.push([fields.name, prefixInput, S.add.form.prefixInvalid]);
      }
      scope = { prefix: name };
    }
    const labelMap = labels.read();
    if (labelMap === null) {
      problems.push([null, null, null]);
    } else {
      const problem = labelProblem(labelMap);
      if (problem !== null) {
        labelsError.replaceChildren(errorLine(LABEL_MESSAGES[problem]));
        problems.push([null, null, null]);
      }
    }
    const count = readUses(uses.control);
    if (count === null) {
      problems.push([uses, uses.control, S.add.form.usesInvalid]);
    }
    const seconds = readTtl(ttl.control);
    if (seconds === null) {
      problems.push([ttl, ttl.control, S.add.form.ttlInvalid]);
    }
    if (problems.length > 0) {
      let focused = false;
      for (const [slot, control, message] of problems) {
        if (slot !== null) {
          slot.error(message);
        }
        if (!focused) {
          const target = control || labelsBlock.querySelector("input");
          if (target) {
            target.focus();
            focused = true;
          }
        }
      }
      return null;
    }
    const request = { scope, labels: labelMap, uses: count, ttl_secs: seconds, allow_replace: cluster ? false : replace.checked };
    if (cluster) {
      request.labels = {};
      request.services = [{ kind: "kubernetes", name, labels: labelMap }];
    }
    return { request, name, labels: labelMap, uses: count, seconds, mode: cluster ? "cluster" : exactRadio.checked ? "exact" : "prefix" };
  }

  function holdFor(seconds) {
    let left = seconds;
    submit.disabled = true;
    status.textContent = S.api.busyIn(left);
    hold = setInterval(() => {
      left -= 1;
      if (left <= 0) {
        clearInterval(hold);
        hold = null;
        status.textContent = "";
        submit.disabled = false;
      } else {
        status.textContent = S.api.busyIn(left);
      }
    }, 1000);
  }
  ctx.onCleanup(() => {
    if (hold !== null) {
      clearInterval(hold);
      hold = null;
    }
  });

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || hold !== null) {
      return;
    }
    const entered = read();
    if (entered === null) {
      return;
    }
    busy = true;
    submit.disabled = true;
    submit.textContent = S.add.form.creating;
    let created = null;
    let failure = null;
    try {
      created = await ctx.api.post(TOKENS, entered.request);
    } catch (error) {
      failure = error;
    }
    busy = false;
    submit.textContent = S.add.form.create;
    if (!ctx.isCurrent()) {
      return;
    }
    if (failure !== null) {
      submit.disabled = false;
      if (failure.status === 401) {
        return;
      }
      if (failure.status === 429 && Number.isInteger(failure.retryAfter) && failure.retryAfter > 0) {
        holdFor(failure.retryAfter);
        return;
      }
      const message = tokenErrorMessage(failure);
      const target = failure.status === 422 ? FIELD_OF_CODE[failure.code] : undefined;
      if (target === "labels") {
        labelsError.replaceChildren(errorLine(message));
        const input = labelsBlock.querySelector("input");
        if (input) {
          input.focus();
        }
      } else if (target && fields[target]) {
        fields[target].error(message);
        fields[target].control.focus();
      } else {
        formError.replaceChildren(errorLine(message));
      }
      return;
    }
    let result;
    try {
      result = readCreated(created);
    } catch {
      submit.disabled = false;
      formError.replaceChildren(errorLine(S.add.errors.unreadable));
      return;
    }
    created = null;
    onCreated({ token: result.token, secret: result.secret, name: entered.name, labels: entered.labels, mode: entered.mode });
  });

  return { element: form, focus: () => (cluster ? clusterInput : prefixInput).focus() };
}
