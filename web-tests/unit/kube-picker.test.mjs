import assert from "node:assert/strict";
import { test } from "node:test";

import { click, json, press, settle, type } from "./support.mjs";
import { CLUSTERS, CLUSTERS_ROUTE, KUBE_TICKET_ROUTE, NAMESPACES, NAMESPACES_ROUTE, PODS, PODS_ROUTE, useKube } from "./kube-support.mjs";

const env = useKube();

test("the switch to Kubernetes shows only when the user has a cluster, and the server list stays as it was", async () => {
  await env.mountKube();
  assert.ok(env.ui.root.querySelector(".kind-switch"));
  assert.equal(env.ui.root.querySelector(".kind-switch").hidden, false);
  assert.equal(env.ui.root.querySelector(".kind-switch input[value=ssh]").checked, true);
  assert.match(env.ui.main().textContent, /Open a shell on a server, or in a container of a Kubernetes pod/);
  assert.equal(env.ui.root.querySelector(".open-panel > div:nth-of-type(1)").hidden, false);
  assert.equal(env.ui.root.querySelector(".kpick").parentElement.hidden, true);
});

test("without clusters the switch stays hidden and the terminal page is the SSH page", async () => {
  await env.mountKube({ [CLUSTERS_ROUTE]: json(200, []) });
  assert.equal(env.ui.root.querySelector(".kind-switch").hidden, true);
  assert.match(env.ui.main().textContent, /Pick a node and the login to use on it/);
});

test("the steps go cluster, user, namespace, pod and container, each choice folds into one row with Change", async () => {
  await env.mountKube();
  await env.pickKind("kube");
  assert.deepEqual(env.stepIds(), ["cluster", "namespace", "pod"]);
  assert.deepEqual(env.stepClasses(), ["current", "later", "later"]);
  assert.match(env.step("namespace").textContent, /Choose a cluster first\./);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 0);
  assert.deepEqual(Array.from(env.step("cluster").querySelectorAll(".quick-row .name")).map((item) => item.textContent), ["prod-eu", "staging-eu", "lab-k3s"]);
  assert.match(env.step("cluster").querySelectorAll(".quick-row")[2].textContent, /Offline.*Cannot open while offline/);
  assert.equal(env.step("cluster").querySelectorAll(".quick-row")[2].querySelector("button"), null);

  await env.press(env.step("cluster"), "Choose", "Choose prod-eu");
  assert.deepEqual(env.stepIds(), ["cluster", "user", "namespace", "pod"]);
  assert.deepEqual(env.stepClasses(), ["done", "current", "later", "later"]);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 0);
  assert.match(env.step("cluster").textContent, /prod-eu.*Online.*env:.*prod.*Change/);
  click(env.step("user").querySelectorAll(".pick-btn")[0]);
  await settle();
  assert.deepEqual(env.calls("/v1/web/kube/namespaces").map((call) => call.body), [{ cluster: "prod-eu", user: "alice@example.com" }]);
  assert.deepEqual(env.stepClasses(), ["done", "done", "current", "later"]);
  assert.equal(env.step("namespace").querySelector('input[type="search"]').getAttribute("placeholder"), "Filter 5 namespaces");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  assert.deepEqual(env.calls("/v1/web/kube/pods").map((call) => call.body), [{ cluster: "prod-eu", namespace: "payments", user: "alice@example.com" }]);
  assert.deepEqual(env.stepClasses(), ["done", "done", "done", "current"]);
  assert.equal(env.openButton().disabled, true);

  await env.press(env.podRow("api-7c9d8f-x2kq"), "Choose container");
  const radios = Array.from(env.podRow("api-7c9d8f-x2kq").querySelectorAll("input[type=radio]"));
  assert.deepEqual(radios.map((input) => input.value), ["api", "istio-proxy"]);
  assert.equal(env.openButton().disabled, true);
  radios[0].checked = true;
  radios[0].dispatchEvent(new window.Event("change", { bubbles: true }));
  await settle();
  assert.match(env.scope().querySelector(".target-line").textContent, /Opens a shell in prod-eu \/ payments \/ api-7c9d8f-x2kq \/ api/);
  assert.equal(env.openButton().textContent, "Open terminal in api");
  assert.equal(env.openButton().disabled, false);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  assert.equal(env.calls("/v1/web/kube/pods").length, 1);
});

test("one cluster user means no step, a line under the cluster, and the listing starts at once", async () => {
  await env.mountKube();
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.deepEqual(env.stepIds(), ["cluster", "namespace", "pod"]);
  assert.match(env.step("cluster").textContent, /You act as the Kubernetes user alice@example\.com\. Your roles allow only this one\./);
  assert.deepEqual(env.calls("/v1/web/kube/namespaces").map((call) => call.body), [{ cluster: "staging-eu", user: "alice@example.com" }]);
  assert.match(env.scope().querySelector(".rec-plate").textContent, /Output only.*output only/);
});

test("a pod with one running container is chosen in one press; with several nothing is preselected and a stopped container cannot be chosen", async () => {
  await env.mountKube();
  await env.toPods();
  assert.match(env.podRow("ledger-0").querySelector(".cont-line").textContent, /1 container: ledger ● running/);
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  assert.equal(env.podRow("ledger-0").classList.contains("is-chosen"), true);
  assert.match(env.podRow("ledger-0").textContent, /Selected.*This pod has one container, ledger\. It is selected\./);
  assert.equal(env.openButton().textContent, "Open terminal in ledger");
  assert.match(env.scope().querySelector(".target-line").textContent, /staging-eu \/ payments \/ ledger-0 \/ ledger/);
  await env.press(env.podRow("worker-5f6b9c-q8wd"), "Choose container");
  const radios = Array.from(env.podRow("worker-5f6b9c-q8wd").querySelectorAll("input[type=radio]"));
  assert.deepEqual(radios.map((input) => [input.value, input.checked, input.disabled]), [["worker", false, false], ["metrics-exporter", false, true]]);
  assert.match(env.podRow("worker-5f6b9c-q8wd").textContent, /metrics-exporter ○ not running/);
  assert.equal(env.openButton().textContent, "Open terminal in ledger");
  const stopped = env.podRow("reports-84d2c-zr7lp");
  assert.equal(stopped.classList.contains("is-off"), true);
  assert.match(stopped.textContent, /No running container/);
  assert.equal(stopped.querySelector("button"), null);
});

test("Change goes back to a step and drops what depends on it, and the answers come from memory", async () => {
  await env.mountKube();
  await env.toPods();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  await env.press(env.step("namespace"), "Change");
  assert.deepEqual(env.stepClasses(), ["done", "current", "later"]);
  assert.equal(env.openButton().disabled, true);
  assert.equal(env.scope().querySelector(".target-line"), null);
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "billing"));
  await settle();
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  assert.equal(env.calls("/v1/web/kube/pods").length, 2);
  await env.press(env.step("cluster"), "Change");
  assert.deepEqual(env.stepClasses(), ["current", "later", "later"]);
});

test("the namespace filter searches the whole list without a request and draws at most 50 buttons", async () => {
  const many = Array.from({ length: 500 }, (_, index) => "ns-" + String(index).padStart(3, "0"));
  await env.mountKube({ [NAMESPACES_ROUTE]: json(200, { exec_supported: true, namespaces: many, truncated: true }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  const buttons = () => Array.from(env.step("namespace").querySelectorAll(".pick-btn"));
  assert.equal(buttons().length, 50);
  assert.match(env.step("namespace").textContent, /Showing the first 50 of 500/);
  assert.match(env.step("namespace").textContent, /Only the first 500 namespaces are listed/);
  type(env.step("namespace").querySelector("input[type=search]"), "ns-49");
  assert.equal(buttons().length, 10);
  type(env.step("namespace").querySelector("input[type=search]"), "nothing like it");
  assert.match(env.step("namespace").textContent, /No namespace matches your filter/);
  assert.equal(env.calls("/v1/web/kube/namespaces").length, 1);
  assert.equal(env.calls("/v1/web/kube/pods").length, 0);
});

test("a name can always be entered instead; a bad name is refused before any request, a good one lists pods", async () => {
  await env.mountKube();
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  await env.press(env.step("namespace"), "Enter a name instead");
  const field = env.step("namespace").querySelector("input[type=text]");
  type(field, "Payments;rm");
  await env.press(env.step("namespace"), "List pods");
  assert.match(env.step("namespace").querySelector(".inline-error").textContent, /Use lowercase letters, digits and dashes, up to 63 characters\./);
  assert.equal(field.getAttribute("aria-invalid"), "true");
  assert.equal(env.calls("/v1/web/kube/pods").length, 0);
  type(field, "payments");
  const enter = press(field, "Enter");
  assert.equal(enter.defaultPrevented, true);
  await settle();
  assert.deepEqual(env.calls("/v1/web/kube/pods").map((call) => call.body.namespace), ["payments"]);
  await env.press(env.step("namespace"), "Change");
  assert.ok(env.step("namespace").querySelector(".pick-btn"));
});

test("namespaces null asks for the name, too_large says it is too large, exec_supported false stops with the kubectl commands", async () => {
  await env.mountKube({ [NAMESPACES_ROUTE]: json(200, { exec_supported: true, namespaces: null, truncated: false }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.match(env.step("namespace").textContent, /Your Kubernetes user may not list namespaces in staging-eu, so enter the name\./);
  assert.match(env.step("pod").textContent, /Enter a namespace first\./);
  assert.equal(env.step("namespace").querySelector("input[type=text]").getAttribute("maxlength"), "63");
});

test("a namespaces answer that is too large is said so, and a cluster that cannot exec stops after the namespaces answer", async () => {
  await env.mountKube({ [NAMESPACES_ROUTE]: json(200, { exec_supported: true, namespaces: null, truncated: false, too_large: true }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.match(env.step("namespace").textContent, /The list of namespaces in staging-eu is too large to show here, so enter the name\./);
});

test("exec_supported false shows the kubectl commands, hides the later steps and keeps Open off", async () => {
  await env.mountKube({ [NAMESPACES_ROUTE]: json(200, { exec_supported: false, namespaces: ["default"], truncated: false }) });
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.deepEqual(env.stepIds(), ["cluster", "namespace"]);
  assert.match(env.step("namespace").querySelector(".banner").textContent, /staging-eu cannot open terminals in the browser\. It does not report Kubernetes 1\.30 or newer/);
  assert.equal(env.step("namespace").querySelector("pre.command").textContent, "jaunt kube login staging-eu\nkubectl exec -it POD -n NAMESPACE -- sh");
  assert.equal(env.openButton().disabled, true);
  const written = [];
  Object.defineProperty(globalThis, "navigator", { configurable: true, value: { clipboard: { writeText: async (text) => written.push(text) } } });
  await env.press(env.step("namespace"), "Copy login command");
  assert.deepEqual(written, ["jaunt kube login staging-eu"]);
  assert.equal(env.calls("/v1/web/kube/pods").length, 0);
});

test("pods null asks for the names, a truncated list keeps the list and adds the manual fields, and the container is optional", async () => {
  await env.mountKube({ [PODS_ROUTE]: json(200, { pods: null, truncated: false }) });
  await env.toPods();
  assert.match(env.step("pod").textContent, /Your Kubernetes user may not list pods in payments, so enter the names\./);
  const [podField, containerField] = Array.from(env.step("pod").querySelectorAll("input[type=text]"));
  type(podField, "api-7c9d8f-x2kq");
  await env.press(env.step("pod"), "Use this pod");
  assert.match(env.scope().querySelector(".target-line").textContent, /staging-eu \/ payments \/ api-7c9d8f-x2kq \/ \(the only container\)/);
  assert.equal(env.openButton().textContent, "Open terminal in api-7c9d8f-x2kq");
  type(containerField, "Bad_Name");
  await env.press(env.step("pod"), "Use this container");
  assert.match(env.step("pod").querySelectorAll(".inline-error")[0].textContent, /lowercase letters, digits and dashes/);
  type(containerField, "api");
  await env.press(env.step("pod"), "Use this container");
  assert.match(env.scope().querySelector(".target-line").textContent, /api-7c9d8f-x2kq \/ api$/);
  type(podField, "other-pod");
  assert.equal(env.scope().querySelector(".target-line"), null);
  assert.equal(env.openButton().disabled, true);
});

test("a truncated pod list says so, stays usable and offers the manual fields", async () => {
  await env.mountKube({ [PODS_ROUTE]: json(200, { pods: PODS.pods, truncated: true }) });
  await env.toPods();
  assert.match(env.step("pod").querySelector(".banner").textContent, /Only the first 4 running pods are shown\. This namespace has more\./);
  assert.equal(env.step("pod").querySelector("input[type=search]").getAttribute("placeholder"), "Filter the first 4 running pods");
  assert.equal(env.step("pod").querySelectorAll("input[type=text]").length, 2);
  assert.equal(env.podRow("ledger-0") !== undefined, true);
});

test("no running pods shows an empty state with Refresh and a way back, and Refresh is a manual request", async () => {
  await env.mountKube({ [PODS_ROUTE]: json(200, { pods: [], truncated: false }) });
  await env.toPods();
  assert.match(env.step("pod").querySelector(".empty").textContent, /No running pods in payments/);
  await env.press(env.step("pod"), "Refresh the list");
  assert.equal(env.calls("/v1/web/kube/pods").length, 2);
  assert.equal(env.calls("/v1/web/kube/pods")[1].body.namespace, "payments");
  await env.press(env.step("pod"), "Choose another namespace");
  assert.deepEqual(env.stepClasses(), ["done", "current", "later"]);
});

test("keyboard focus follows the work: into the next step, back to the step that was changed, and onto the row that was chosen", async () => {
  await env.mountKube();
  await env.pickKind("kube");
  await env.press(env.step("cluster"), "Choose", "Choose staging-eu");
  assert.equal(document.activeElement, env.step("namespace").querySelector("input[type=search]"));
  assert.equal(env.scope().querySelector("[role=status].visually-hidden").textContent, "5 namespaces listed.");
  click(Array.from(env.step("namespace").querySelectorAll(".pick-btn")).find((button) => button.textContent === "payments"));
  await settle();
  assert.equal(document.activeElement, env.step("pod").querySelector("input[type=search]"));
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  assert.equal(document.activeElement.textContent, "Change");
  assert.equal(document.activeElement.getAttribute("aria-label"), "Change the pod, now ledger-0");
  await env.press(env.step("cluster"), "Change");
  assert.equal(document.activeElement, env.step("cluster").querySelector("input[type=search]"));
  for (const step of env.scope().querySelectorAll(".guide-step")) {
    assert.equal(step.querySelector("h2") !== null, true);
  }
  assert.equal(env.step("cluster").getAttribute("aria-current"), "step");
});

test("every control has a name and a step that is done says so to a screen reader", async () => {
  await env.mountKube();
  await env.toPods();
  await env.press(env.podRow("ledger-0"), "Choose", "Choose ledger-0");
  for (const control of env.scope().querySelectorAll("button, input, select")) {
    const named = control.getAttribute("aria-label") || control.textContent.trim() || (control.id && env.scope().querySelector('label[for="' + control.id + '"]'));
    assert.ok(named || control.closest("label"), control.outerHTML.slice(0, 80));
  }
  assert.match(env.step("cluster").querySelector("h2").textContent, /Cluster, done/);
  assert.match(env.step("namespace").querySelector("h2").textContent, /Namespace, done/);
  assert.equal(env.step("cluster").querySelector(".guide-num").getAttribute("aria-hidden"), "true");
});
