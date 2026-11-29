export const TOKEN_FILE = "/root/jaunt-join-token";
export const KUBE_TOKEN_FILE = "join-token.txt";
export const KUBE_NAMESPACE = "jaunt";
export const KUBE_SECRET = "jaunt-join-token";
export const MAX_LABELS = 16;
export const MAX_CLUSTER_NAME = 58;
export const MAX_USES = 1000;
export const MAX_TTL_SECS = 7 * 86400;
export const TCP_IDLE_MAX_SECS = 86400;
export const QUERY_BYTES_DEFAULT = 4096;

const DNS_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const NAME_PREFIX = /^[a-z0-9][a-z0-9-]{0,62}$/;
const LABEL_KEY = /^[a-z][a-z0-9_.-]{0,62}$/;
const LABEL_VALUE = /^[A-Za-z0-9._-]{1,63}$/;
const HOST_LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;
const SERVER_ORIGIN = /^https:\/\/([^:/\[\]]+|\[[0-9A-Fa-f:.]{2,45}\])(:[0-9]{1,5})?$/;
const CA_PIN = /^sha256:[0-9a-f]{64}$/;
const JOIN_SECRET = /^jt1\.[A-Za-z0-9_-]{43}$/;
const SAFE_PATH = /^\/[A-Za-z0-9._/+@-]{0,1023}$/;
const UNPRINTABLE = /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]/;
const SAFE_WORD = /^[A-Za-z0-9._/:=,@%+-]+$/;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
const IPV6_CHARS = /^[0-9A-Fa-f:.]{2,45}$/;
const PLAIN_YAML = /^[A-Za-z][A-Za-z0-9_-]*$/;
const YAML_WORDS = new Set(["true", "false", "yes", "no", "on", "off", "null", "y", "n"]);

export function isDnsLabel(value) {
  return typeof value === "string" && DNS_LABEL.test(value);
}

export function isClusterName(value) {
  return isDnsLabel(value) && value.length <= MAX_CLUSTER_NAME;
}

export function isNamePrefix(value) {
  return typeof value === "string" && NAME_PREFIX.test(value);
}

export function isJoinSecret(value) {
  return typeof value === "string" && JOIN_SECRET.test(value);
}

export function isServerOrigin(value) {
  if (typeof value !== "string") {
    return false;
  }
  const match = SERVER_ORIGIN.exec(value);
  if (match === null) {
    return false;
  }
  const host = match[1];
  const hostOk = host.startsWith("[") ? isIpv6(host.slice(1, -1)) : isHost(host);
  const port = match[2];
  return hostOk && (port === undefined || (Number(port.slice(1)) >= 1 && Number(port.slice(1)) <= 65535));
}

export function isCaPin(value) {
  return typeof value === "string" && CA_PIN.test(value);
}

function isIpv4(value) {
  const match = IPV4.exec(value);
  if (match === null) {
    return false;
  }
  return match.slice(1).every((part) => Number(part) <= 255 && (part === "0" || !part.startsWith("0")));
}

function isIpv6(value) {
  if (typeof value !== "string" || !IPV6_CHARS.test(value) || !value.includes(":")) {
    return false;
  }
  const halves = value.split("::");
  if (halves.length > 2) {
    return false;
  }
  const groups = halves.flatMap((half) => (half === "" ? [] : half.split(":")));
  let units = 0;
  for (let index = 0; index < groups.length; index += 1) {
    const group = groups[index];
    const last = index === groups.length - 1 && !value.endsWith(":");
    if (/^[0-9A-Fa-f]{1,4}$/.test(group)) {
      units += 1;
    } else if (last && group.includes(".") && isIpv4(group)) {
      units += 2;
    } else {
      return false;
    }
  }
  if (halves.length === 1) {
    return units === 8;
  }
  return units <= 7 && !value.includes(":::");
}

export function isIpAddress(value) {
  return typeof value === "string" && (isIpv4(value) || isIpv6(value));
}

function isDnsName(value) {
  if (typeof value === "string" && /^[0-9.]+$/.test(value)) {
    return isIpv4(value);
  }
  return typeof value === "string" && value.length <= 253 && value.split(".").every((part) => HOST_LABEL.test(part));
}

export function isHost(value) {
  return isIpAddress(value) || isDnsName(value);
}

export function isHostPort(value) {
  if (typeof value !== "string") {
    return false;
  }
  const cut = value.lastIndexOf(":");
  if (cut < 1) {
    return false;
  }
  const host = value.slice(0, cut);
  const port = value.slice(cut + 1);
  if (!/^[0-9]{1,5}$/.test(port) || Number(port) < 1 || Number(port) > 65535) {
    return false;
  }
  if (host.startsWith("[")) {
    return host.endsWith("]") && isIpv6(host.slice(1, -1));
  }
  return isIpv4(host) || isDnsName(host);
}

export function isAbsolutePath(value) {
  return typeof value === "string" && value !== "/" && SAFE_PATH.test(value) && !value.split("/").includes("..");
}

export function labelProblem(labels) {
  const entries = Object.entries(labels || {});
  if (entries.length > MAX_LABELS) {
    return "count";
  }
  for (const [key, value] of entries) {
    if (key === "name") {
      return "reserved";
    }
    if (!LABEL_KEY.test(key)) {
      return "key";
    }
    if (typeof value !== "string" || !LABEL_VALUE.test(value)) {
      return "value";
    }
  }
  return null;
}

export function sortedLabels(labels) {
  return Object.keys(labels)
    .sort()
    .map((key) => [key, labels[key]]);
}

export function labelsArgument(labels) {
  if (labelProblem(labels) !== null) {
    return null;
  }
  return sortedLabels(labels)
    .map(([key, value]) => key + "=" + value)
    .join(",");
}

export function shellWord(value) {
  if (typeof value !== "string" || value === "" || value.includes("'") || UNPRINTABLE.test(value)) {
    return null;
  }
  return SAFE_WORD.test(value) ? value : "'" + value + "'";
}

class Refused extends Error {}

function word(value) {
  const quoted = shellWord(value);
  if (quoted === null) {
    throw new Refused("a value cannot be put into a command");
  }
  return quoted;
}

function guarded(build) {
  try {
    return build();
  } catch (error) {
    if (error instanceof Refused) {
      return null;
    }
    throw error;
  }
}

export function serverEnrolCommands({ server, pin, name, labels, replace = false }) {
  if (!isServerOrigin(server) || !isCaPin(pin) || !isDnsLabel(name) || labelProblem(labels) !== null) {
    return null;
  }
  const arg = labelsArgument(labels);
  return guarded(() =>
    [
      "sudo jaunt-agent install",
      "sudo jaunt-agent enroll \\",
      "  --server " + word(server) + " \\",
      "  --name " + word(name) + " \\",
      arg === "" ? null : "  --labels " + word(arg) + " \\",
      replace ? "  --replace \\" : null,
      "  --ca-pin " + word(pin) + " \\",
      "  --token-file " + TOKEN_FILE,
      "sudo systemctl start jaunt-agent",
      "sudo rm -- " + TOKEN_FILE,
    ]
      .filter((row) => row !== null)
      .join("\n"),
  );
}

export function serverTokenFileCommand() {
  return "sudo sh -c 'umask 077 && cat > " + TOKEN_FILE + "'";
}

export function kubernetesNamespaceCommands() {
  return ["kubectl create namespace " + KUBE_NAMESPACE, "kubectl label namespace " + KUBE_NAMESPACE + " pod-security.kubernetes.io/enforce=restricted"].join("\n");
}

export function kubernetesTokenFileCommand() {
  return "(umask 077 && cat > " + KUBE_TOKEN_FILE + ")";
}

export function kubernetesSecretCommands() {
  return ["kubectl -n " + KUBE_NAMESPACE + " create secret generic " + KUBE_SECRET + " --from-file=join-token=" + KUBE_TOKEN_FILE, "shred -u " + KUBE_TOKEN_FILE].join("\n");
}

function labelSetting(key, value) {
  return word("cluster.labels." + key.replace(/\./g, "\\.") + "=" + value);
}

export const HELM_PLACEHOLDERS = { imageRepository: "IMAGE_REPOSITORY", imageTag: "IMAGE_TAG", apiServer: "API_SERVER_CIDR", jauntServer: "JAUNT_SERVER_CIDR" };

export function helmInstallCommand({ server, pin, name, labels, placeholders = HELM_PLACEHOLDERS }) {
  if (!isServerOrigin(server) || !isCaPin(pin) || !isClusterName(name) || labelProblem(labels) !== null) {
    return null;
  }
  return guarded(() =>
    [
      "helm install jaunt-agent deploy/helm/jaunt-kube-agent --namespace " + KUBE_NAMESPACE + " \\",
      "  --set-string server=" + word(server) + " \\",
      "  --set-string caPin=" + word(pin) + " \\",
      "  --set-string cluster.name=" + word(name) + " \\",
      ...sortedLabels(labels).map(([key, value]) => "  --set-string " + labelSetting(key, value) + " \\"),
      "  --set-string joinToken.existingSecret=" + KUBE_SECRET + " \\",
      "  --set-string image.repository=" + placeholders.imageRepository + " \\",
      "  --set-string image.tag=" + placeholders.imageTag + " \\",
      "  --set 'networkPolicy.egress.apiServer.cidrs={" + placeholders.apiServer + "}' \\",
      "  --set 'networkPolicy.egress.jauntServer.cidrs={" + placeholders.jauntServer + "}'",
    ].join("\n"),
  );
}

export function pgHbaLine(address) {
  if (!isIpAddress(address)) {
    return null;
  }
  return "hostssl  all  all  " + address + (isIpv4(address) ? "/32" : "/128") + "  cert";
}

export const POSTGRES_CA_FILE = "/etc/postgresql/jaunt-db-client-ca.pem";

export function postgresConfSnippet() {
  return ["ssl = on", "ssl_ca_file = '" + POSTGRES_CA_FILE + "'"].join("\n");
}

function yamlScalar(value) {
  if (PLAIN_YAML.test(value) && !YAML_WORDS.has(value.toLowerCase())) {
    return value;
  }
  return '"' + value + '"';
}

function yamlLabels(labels) {
  const entries = sortedLabels(labels);
  if (entries.length === 0) {
    return null;
  }
  return "    labels: { " + entries.map(([key, value]) => yamlScalar(key) + ": " + yamlScalar(value)).join(", ") + " }";
}

export const AUDIT_MODES = ["text", "digest"];

export function postgresServiceYaml({ name, labels, address, serverName, caFile, audit }) {
  if (!isDnsLabel(name) || labelProblem(labels) !== null || !isHostPort(address) || !isAbsolutePath(caFile) || !AUDIT_MODES.includes(audit)) {
    return null;
  }
  if (serverName !== "" && !isHost(serverName)) {
    return null;
  }
  const tls = ["ca_file: " + yamlScalar(caFile), serverName === "" ? null : "server_name: " + yamlScalar(serverName)].filter((part) => part !== null);
  return [
    "services:",
    "  - kind: postgres",
    "    name: " + yamlScalar(name),
    yamlLabels(labels),
    "    address: " + yamlScalar(address),
    "    postgres:",
    "      tls: { " + tls.join(", ") + " }",
    "      audit: { queries: " + audit + ", max_query_bytes: " + QUERY_BYTES_DEFAULT + " }",
  ]
    .filter((row) => row !== null)
    .join("\n");
}

export function tcpServiceYaml({ name, labels, address, idleSecs }) {
  if (!isDnsLabel(name) || labelProblem(labels) !== null || !isHostPort(address) || !Number.isInteger(idleSecs) || idleSecs < 1 || idleSecs > TCP_IDLE_MAX_SECS) {
    return null;
  }
  return ["services:", "  - kind: tcp", "    name: " + yamlScalar(name), yamlLabels(labels), "    address: " + yamlScalar(address), "    tcp: { idle_timeout_secs: " + idleSecs + " }"]
    .filter((row) => row !== null)
    .join("\n");
}
