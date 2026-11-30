const LABEL = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const CLUSTER = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const PRINCIPAL = /^[A-Za-z0-9._@:+=][A-Za-z0-9._@:+=-]*$/;

export const MAX_NAMESPACE = 63;
export const MAX_POD = 253;
export const MAX_CONTAINER = 63;
export const MAX_PRINCIPAL = 253;

export function isClusterName(value) {
  return typeof value === "string" && CLUSTER.test(value);
}

export function isNamespace(value) {
  return typeof value === "string" && value.length <= MAX_NAMESPACE && LABEL.test(value);
}

export function isPodName(value) {
  return typeof value === "string" && value.length >= 1 && value.length <= MAX_POD && value.split(".").every((part) => LABEL.test(part));
}

export function isContainerName(value) {
  return typeof value === "string" && value.length <= MAX_CONTAINER && LABEL.test(value);
}

export function isKubeUser(value) {
  return typeof value === "string" && value.length <= MAX_PRINCIPAL && PRINCIPAL.test(value);
}

export function isKubeTarget(target) {
  return (
    Boolean(target) &&
    isClusterName(target.cluster) &&
    isNamespace(target.namespace) &&
    isPodName(target.pod) &&
    (target.container === null || target.container === undefined || isContainerName(target.container)) &&
    (target.user === null || target.user === undefined || isKubeUser(target.user))
  );
}
