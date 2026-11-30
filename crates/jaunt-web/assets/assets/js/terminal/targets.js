import { clean } from "../format.js";

const NO_BREAK_SPACE = " ";

export function sshTarget({ node, login }) {
  return { kind: "ssh", node, login };
}

export function kubeTarget({ cluster, namespace, pod, container = null, user = null }) {
  return { kind: "kube", cluster, namespace, pod, container: container === "" ? null : container, user: user === "" ? null : user };
}

export function normaliseTarget(target) {
  return target && target.kind === "kube" ? kubeTarget(target) : sshTarget(target);
}

export function describeTarget(target) {
  if (target.kind === "kube") {
    const names = {
      cluster: clean(target.cluster),
      namespace: clean(target.namespace),
      pod: clean(target.pod),
      container: target.container === null ? null : clean(target.container),
      user: target.user === null ? null : clean(target.user),
    };
    const tail = names.container === null ? names.pod : names.pod + " / " + names.container;
    const pre = names.cluster + " / " + names.namespace + " /";
    return {
      kind: "kube",
      names,
      label: pre + " " + tail,
      where: pre + " " + tail,
      tab: { pre: pre + NO_BREAK_SPACE, tail },
      context: names.cluster,
    };
  }
  const names = { node: clean(target.node), login: clean(target.login) };
  const label = names.login + "@" + names.node;
  return { kind: "ssh", names, label, where: names.node, tab: null, context: names.node };
}
