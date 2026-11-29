import { el, encodeSegment, replace } from "../dom.js";
import { helmInstallCommand, kubernetesNamespaceCommands, kubernetesSecretCommands, kubernetesTokenFileCommand } from "../commands.js";
import { span, timeWithSeconds } from "../format.js";
import { createPoller } from "../poller.js";
import { S } from "../strings.js";
import { banner, button, crumbs, dataTable, linkButton, pageHead } from "../ui.js";
import { currentStep, guideList, guideStep, labelsText, readAddConfig, snippet, tokenSummary, waitBox } from "./add-parts.js";
import { readTokenDetail, shortId } from "./join-token-data.js";
import { readResource, resourceHref } from "./resource-parts.js";
import { secretBox } from "./secret-box.js";
import { tokenForm } from "./token-form.js";

const TOKENS = "/v1/admin/join-tokens";
const RESOURCES = "/v1/web/resources";

function rightsTable() {
  const text = S.add.kubernetes;
  return dataTable({
    caption: text.rightsCaption,
    className: "access-table",
    columns: [{ label: text.colRight }, { label: text.colOn }, { label: text.colWhy }],
    rows: text.rights.map(([right, on, why]) => [el("code", { text: right }), el("span", { class: "cv", text: on }), el("span", { class: "cv", text: why })]),
  });
}

export async function addKubernetesView(ctx) {
  const text = S.add.kubernetes;
  let config;
  try {
    config = await readAddConfig(ctx);
  } catch (error) {
    if (error.status === 401) {
      return;
    }
    replace(ctx.main, banner("danger", S.add.config.failedTitle, S.add.config.failedBody, button(S.retry, { onClick: () => ctx.reload() })));
    return;
  }
  if (!ctx.isCurrent()) {
    return;
  }
  const steps = [0, 1, 2, 3].map((position) => guideStep({ index: position + 1, total: 4, title: text.steps[position] }));
  const form = tokenForm(ctx, { mode: "kubernetes", onCreated: showCreated });
  steps[0].set(form.element);
  steps[1].set(el("p", { class: "muted", text: text.pendingInstall }));
  steps[2].set(el("p", { text: text.rightsIntro }), rightsTable(), el("p", { class: "muted note", text: text.networkNote }));
  steps[3].set(el("p", { class: "muted", text: text.pendingWait }));
  currentStep(steps, 0);
  replace(
    ctx.main,
    crumbs([{ text: S.add.crumb, href: "#/add" }, { text: S.nav.add.kubernetes }]),
    pageHead(text.heading),
    el("p", { text: text.intro }),
    guideList(...steps),
  );
  form.focus();

  function showCreated(created) {
    const { token } = created;
    const name = created.name;
    const node = "kube-" + name;
    steps[0].setTitle(text.doneTitle);
    steps[0].set(tokenSummary({ token, cluster: name, node }));
    currentStep(steps, 1);
    const left = token.expiresAt === null ? "" : span(Math.max(0, token.expiresAt - Math.floor(Date.now() / 1000)));
    const secret = secretBox(ctx, { secret: created.secret, warning: S.add.secret.warnCluster(node, left), revokeHref: "#/join-tokens/" + encodeSegment(token.id) });
    const namespace = snippet(ctx, { title: text.namespaceTitle });
    const file = snippet(ctx, { title: text.fileTitle });
    const secretCommands = snippet(ctx, { title: text.secretTitle });
    const helm = snippet(ctx, { title: text.helmTitle });
    namespace.setText(kubernetesNamespaceCommands());
    file.setText(kubernetesTokenFileCommand());
    secretCommands.setText(kubernetesSecretCommands());
    helm.setText(helmInstallCommand({ server: config.server, pin: config.pin, name, labels: created.labels }), S.add.config.unusable);
    steps[1].set(
      el("p", { text: text.installIntro }),
      banner("warn", text.riskTitle, text.riskBody),
      config.usable ? null : banner("danger", S.add.config.unusableTitle, S.add.config.unusable),
      secret.element,
      el("p", { class: "muted note", text: S.add.secret.leaveNote }),
      namespace.element,
      el("h3", { text: text.fileHeading }),
      file.element,
      el("p", { class: "muted note", text: text.fileNote }),
      secretCommands.element,
      el("p", { class: "muted note", text: text.secretNote }),
      el("h3", { text: text.helmHeading }),
      helm.element,
      el("p", { class: "muted note", text: text.helmNote }),
      el("p", { class: "muted note", text: text.recommends }),
      el("p", { class: "muted note", text: text.afterConnect }),
    );
    startWaiting(token, name, node);
    steps[1].focus();
  }

  function startWaiting(token, name, node) {
    const box = waitBox();
    const state = { phase: "waiting", paused: false, trouble: null, checkedAt: "", enrolled: false, row: null, labels: "" };
    let poller = null;

    function caption() {
      if (state.paused) {
        return S.add.wait.paused;
      }
      if (state.trouble !== null) {
        return state.trouble;
      }
      return state.checkedAt === "" ? null : S.add.wait.checked(state.checkedAt);
    }

    function paint() {
      const wait = S.add.wait;
      const row = state.row;
      if (state.phase === "approved") {
        const href = resourceHref(row);
        box.show({
          tone: "found",
          title: wait.clusterApproved(name),
          lines: [wait.clusterApprovedBody(shortId(token.id), state.labels)],
          actions: href === null ? [] : [linkButton(wait.clusterOpen(name), href, { kind: "primary", small: true })],
        });
      } else if (state.phase === "pending") {
        const href = resourceHref(row);
        box.show({
          tone: "stuck",
          title: wait.clusterWaitingTitle(node, name),
          lines: [wait.clusterWaitingBody(labelsText(row.labels)), text.mismatch],
          actions: href === null ? [] : [linkButton(wait.clusterReview(name), href, { kind: "primary", small: true })],
        });
      } else if (state.phase === "timeout") {
        box.show({ tone: "stuck", title: wait.timeoutTitle, lines: [wait.timeoutBody], actions: [button(wait.again, { small: true, onClick: again })] });
      } else if (state.phase === "refused") {
        box.show({ tone: "stuck", title: wait.stopped, lines: [wait.refusedBody] });
      } else {
        box.show({
          tone: "waiting",
          title: state.enrolled ? wait.clusterEnrolled(node) : wait.clusterTitle(node),
          lines: [wait.clusterBody, wait.leave],
          meta: caption(),
        });
      }
    }

    async function check() {
      const detail = readTokenDetail(await ctx.api.get(TOKENS + "/" + encodeURIComponent(token.id)));
      const enrolled = detail.nodes.some((entry) => entry.name === node);
      if (!enrolled) {
        return { done: false, enrolled: false, row: null };
      }
      const page = await ctx.api.get(RESOURCES, { kind: "kubernetes", q: name, limit: 20 });
      const rows = Array.isArray(page && page.resources) ? page.resources.map(readResource).filter((entry) => entry !== null) : [];
      const row = rows.find((entry) => entry.kind === "kubernetes" && entry.name === name && entry.host !== null && entry.host.name === node) || null;
      return { done: row !== null, enrolled: true, row };
    }

    function again() {
      state.phase = "waiting";
      paint();
      poller.start();
    }

    poller = createPoller({
      check,
      onUpdate(result) {
        state.checkedAt = timeWithSeconds(Math.floor(Date.now() / 1000));
        state.trouble = null;
        state.enrolled = result.enrolled;
        if (result.done) {
          state.row = result.row;
          state.phase = result.row.state === "pending" ? "pending" : "approved";
          state.labels = labelsText(result.row.labels);
        }
        paint();
      },
      onStop(reason) {
        if (reason === "deadline") {
          state.phase = "timeout";
        } else if (reason === "refused") {
          state.phase = "refused";
        }
        paint();
      },
      onTrouble(error, delay) {
        state.trouble = error && error.status === 429 ? S.add.wait.troubleBusy(Math.ceil(delay / 1000)) : S.add.wait.trouble;
        paint();
      },
      onPause(paused) {
        state.paused = paused;
        paint();
      },
    });
    ctx.onCleanup(() => poller.destroy());
    steps[3].set(box.element);
    paint();
    poller.start();
  }
}
