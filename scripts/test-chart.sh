#!/usr/bin/env bash
set -euo pipefail

HELM_IMAGE=docker.io/alpine/helm:3.20.0@sha256:2240b3c3e917a156c4af570c7f8bdf951072196de69f2a0d06e2cd2fc0ba40a8
KUBECONFORM_IMAGE=ghcr.io/yannh/kubeconform:v0.8.0@sha256:faffaf43f95aa6425306e1ab8d6fcad72acb9049158f38e574c085ea1ec0f64e
KUBERNETES_VERSION=1.35.0
CHART=deploy/helm/jaunt-kube-agent
RELEASE=jaunt-agent
NAMESPACE=jaunt
TOKEN=jt1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA

ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

usage() {
  cat <<EOF
usage: test-chart.sh

Lints and renders the chart in $CHART, validates every render with kubeconform (strict, Kubernetes $KUBERNETES_VERSION)
and checks that invalid values are refused.

CHART_TOOLS selects the tools:
  auto       helm and kubeconform from PATH; else the pinned images through CONTAINER_ENGINE (podman, else docker);
             else skip with exit status 0 (the default)
  host       helm and kubeconform from PATH, fail if one is missing
  container  the pinned images ($HELM_IMAGE, $KUBECONFORM_IMAGE), fail if no engine
EOF
}

die() {
  echo "test-chart: $*" >&2
  exit 1
}

case "${1:-}" in
  "") ;;
  -h | --help)
    usage
    exit 0
    ;;
  *)
    usage >&2
    exit 2
    ;;
esac

helm_cmd=()
kubeconform_cmd=()

choose_engine() {
  local name=${CONTAINER_ENGINE:-}
  if [ -z "$name" ]; then
    if command -v podman >/dev/null 2>&1; then
      name=podman
    elif command -v docker >/dev/null 2>&1; then
      name=docker
    else
      return 1
    fi
  fi
  command -v "$name" >/dev/null 2>&1 || return 1
  printf '%s' "$name"
}

use_host() {
  helm_cmd=(helm)
  kubeconform_cmd=(kubeconform)
  echo "test-chart: helm $(helm version --short) and kubeconform $(kubeconform -v) from PATH"
}

use_container() {
  local engine=$1
  helm_cmd=("$engine" run --rm -i --network none -e KUBECONFIG=/nonexistent -v "$ROOT/$CHART:/chart:ro" -w / "$HELM_IMAGE")
  kubeconform_cmd=("$engine" run --rm -i "$KUBECONFORM_IMAGE")
  echo "test-chart: $HELM_IMAGE and $KUBECONFORM_IMAGE through $engine"
}

host_tools_present() {
  command -v helm >/dev/null 2>&1 && command -v kubeconform >/dev/null 2>&1
}

mode=${CHART_TOOLS:-auto}
case "$mode" in
  host)
    host_tools_present || die "CHART_TOOLS=host needs helm and kubeconform in PATH"
    use_host
    ;;
  container)
    engine=$(choose_engine) || die "CHART_TOOLS=container needs podman or docker (or CONTAINER_ENGINE)"
    use_container "$engine"
    ;;
  auto)
    if host_tools_present; then
      use_host
    elif engine=$(choose_engine); then
      use_container "$engine"
    else
      echo "test-chart: SKIPPED: neither helm and kubeconform in PATH nor podman or docker to run their images"
      exit 0
    fi
    ;;
  *) die "CHART_TOOLS must be auto, host or container, not $mode" ;;
esac

chart_path() {
  if [ "${helm_cmd[0]}" = helm ]; then
    printf '%s' "$CHART"
  else
    printf '/chart'
  fi
}

CHART_IN=$(chart_path)
REQUIRED=(-f "$CHART_IN/ci/required-values.yaml")
ALL=(-f "$CHART_IN/ci/all-options-values.yaml")
TOKEN_VALUE=(-f "$CHART_IN/ci/required-values.yaml" -f "$CHART_IN/ci/token-value-values.yaml")

FULLNAME=$RELEASE-jaunt-kube-agent

passed=0
failed=0
work=$(mktemp -d "${TMPDIR:-/tmp}/test-chart.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

pass() {
  passed=$((passed + 1))
  echo "ok   $1"
}

fail() {
  failed=$((failed + 1))
  echo "FAIL $1"
  if [ -s "$work/err" ]; then
    tail -n 12 "$work/err" | sed 's/^/     /'
  fi
}

render() {
  "${helm_cmd[@]}" template "$RELEASE" "$CHART_IN" --namespace "$NAMESPACE" "$@"
}

document() {
  awk -v kind="kind: $2" -v name="  name: ${3:-}" -v named="${3:+1}" '
    function flush() { if (is && (has_name || !named) && !printed) { printf "%s", text; printed = 1 } }
    /^---/ { flush(); is = 0; has_name = 0; text = ""; next }
    $0 == kind { is = 1 }
    $0 == name { has_name = 1 }
    { text = text $0 "\n" }
    END { flush() }' "$1"
}

block() {
  document "$1" "$2" | awk -v start="$3" '
    on {
      match($0, /^ */)
      if ($0 != "" && RLENGTH > depth) { print; next }
      exit
    }
    $0 == start { on = 1; match($0, /^ */); depth = RLENGTH; print }'
}

lint_case() {
  local name=$1
  shift
  if "${helm_cmd[@]}" lint "$CHART_IN" --strict --namespace "$NAMESPACE" "$@" >"$work/out" 2>"$work/err"; then
    pass "lint: $name"
  else
    cat "$work/out" >>"$work/err"
    fail "lint: $name"
  fi
}

render_case() {
  local name=$1 out=$2
  shift 2
  if ! render "$@" >"$out" 2>"$work/err"; then
    fail "render: $name"
    return
  fi
  if "${kubeconform_cmd[@]}" -strict -summary -kubernetes-version "$KUBERNETES_VERSION" - <"$out" >"$work/err" 2>&1; then
    pass "kubeconform: $name ($(tail -n 1 "$work/err"))"
  else
    fail "kubeconform: $name"
  fi
}

refused_case() {
  local name=$1 expected=$2
  shift 2
  if render "$@" >/dev/null 2>"$work/err"; then
    : >"$work/err"
    fail "refused: $name (the render succeeded)"
  elif grep -Fq -- "$expected" "$work/err"; then
    pass "refused: $name"
  else
    echo "expected the error to mention: $expected" >>"$work/err"
    fail "refused: $name (another error)"
  fi
}

lines_case() {
  local file=$1 kind=$2 name=${3:-} line
  document "$file" "$kind" "$name" >"$work/doc"
  while IFS= read -r line; do
    if grep -Fxq -- "$line" "$work/doc"; then
      pass "$kind has: $line"
    else
      : >"$work/err"
      fail "$kind lacks: $line"
    fi
  done
}

absent_case() {
  local file=$1 kind=$2 name=$3 pattern=$4
  document "$file" "$kind" >"$work/doc"
  if grep -Eq -- "$pattern" "$work/doc"; then
    grep -En -- "$pattern" "$work/doc" >"$work/err" || true
    fail "$kind: $name"
  else
    pass "$kind: $name"
  fi
}

block_case() {
  local name=$1 file=$2 kind=$3 start=$4 expected actual
  expected=$(cat)
  actual=$(block "$file" "$kind" "$start")
  if [ "$actual" = "$expected" ]; then
    pass "$kind: $name"
  else
    diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >"$work/err" || true
    fail "$kind: $name (expected < > rendered)"
  fi
}

DEFAULT=$work/default.yaml
EVERY=$work/every.yaml
WITH_TOKEN=$work/token.yaml

lint_case "required values" "${REQUIRED[@]}"
lint_case "every option" "${ALL[@]}"
lint_case "join token from a value" "${TOKEN_VALUE[@]}"

render_case "required values" "$DEFAULT" "${REQUIRED[@]}"
render_case "every option" "$EVERY" "${ALL[@]}"
render_case "join token from a value, no NetworkPolicy" "$WITH_TOKEN" "${TOKEN_VALUE[@]}"

lines_case "$DEFAULT" Deployment <<EOF
  replicas: 1
    type: Recreate
      serviceAccountName: $FULLNAME
      automountServiceAccountToken: true
      terminationGracePeriodSeconds: 30
            secretName: $FULLNAME-join-token
EOF
lines_case "$DEFAULT" ServiceAccount <<EOF
  name: $FULLNAME
automountServiceAccountToken: true
EOF
absent_case "$DEFAULT" Deployment "no host namespaces" 'host(Network|PID|IPC|Users)'
absent_case "$DEFAULT" Deployment "no environment variables" '^ *env(From)?:'
absent_case "$EVERY" Deployment "no environment variables with every option" '^ *env(From)?:'

block_case "pod securityContext" "$DEFAULT" Deployment "      securityContext:" <<'EOF'
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
EOF
block_case "container securityContext" "$DEFAULT" Deployment "          securityContext:" <<'EOF'
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            runAsGroup: 65532
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            privileged: false
            capabilities:
              drop: ["ALL"]
            seccompProfile:
              type: RuntimeDefault
EOF
block_case "agent arguments" "$DEFAULT" Deployment "          args:" <<'EOF'
          args:
            - run
            - --config
            - /etc/jaunt/agent.yaml
            - --state-backend
            - kubernetes
            - --server
            - "https://jaunt.example.org"
            - --name
            - "kube-example"
            - --ca-pin
            - "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
EOF
lines_case "$EVERY" Deployment <<'EOF'
            - --labels
            - "env=prod,role=kube"
EOF
block_case "mounts" "$DEFAULT" Deployment "          volumeMounts:" <<'EOF'
          volumeMounts:
            - name: config
              mountPath: /etc/jaunt
              readOnly: true
            - name: state
              mountPath: /var/lib/jaunt
            - name: join-token
              mountPath: /var/run/secrets/jaunt
              readOnly: true
EOF
block_case "volumes" "$DEFAULT" Deployment "      volumes:" <<EOF
      volumes:
        - name: config
          configMap:
            name: $FULLNAME
            defaultMode: 0444
        - name: state
          emptyDir:
            medium: Memory
            sizeLimit: 16Mi
        - name: join-token
          secret:
            secretName: $FULLNAME-join-token
            defaultMode: 0440
            optional: true
            items:
              - key: join-token
                path: join-token
EOF

block_case "agent configuration" "$DEFAULT" ConfigMap "  agent.yaml: |" <<'EOF'
  agent.yaml: |
    ssh:
      enabled: false
    state_dir: /var/lib/jaunt/state
    services:
      - kind: kubernetes
        name: "example"
        kubernetes:
          api: in-cluster
          audit: "mutating"
EOF
block_case "cluster labels and audit all" "$EVERY" ConfigMap "  agent.yaml: |" <<'EOF'
  agent.yaml: |
    ssh:
      enabled: false
    state_dir: /var/lib/jaunt/state
    services:
      - kind: kubernetes
        name: "prod-eu"
        labels:
          "env": "prod"
          "region": "eu-1"
        kubernetes:
          api: in-cluster
          audit: "all"
EOF

lines_case "$DEFAULT" Secret jaunt-agent-state <<'EOF'
    helm.sh/resource-policy: keep
type: Opaque
EOF
absent_case "$DEFAULT" Secret "the state Secret is rendered without data" '^(data|stringData):'

block_case "Role rules" "$DEFAULT" Role "rules:" <<'EOF'
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    resourceNames: ["jaunt-agent-state"]
    verbs: ["get", "update"]
EOF
for kind in RoleBinding ClusterRoleBinding; do
  block_case "subjects" "$DEFAULT" "$kind" "subjects:" <<EOF
subjects:
  - kind: ServiceAccount
    name: $FULLNAME
    namespace: $NAMESPACE
EOF
done
block_case "roleRef" "$DEFAULT" RoleBinding "roleRef:" <<EOF
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: Role
  name: $FULLNAME
EOF
block_case "roleRef" "$DEFAULT" ClusterRoleBinding "roleRef:" <<EOF
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: $FULLNAME
EOF
block_case "ClusterRole rules without lists" "$DEFAULT" ClusterRole "rules:" <<'EOF'
rules:
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["impersonate"]
  - apiGroups: [""]
    resources: ["groups"]
    verbs: ["impersonate"]
  - apiGroups: ["authentication.k8s.io"]
    resources: ["userextras/jaunt-session-id"]
    verbs: ["impersonate"]
EOF
block_case "ClusterRole rules bounded by userNames and groupNames" "$EVERY" ClusterRole "rules:" <<'EOF'
rules:
  - apiGroups: [""]
    resources: ["users"]
    verbs: ["impersonate"]
    resourceNames:
      - "alice@example.org"
      - "ci-deployer"
  - apiGroups: [""]
    resources: ["groups"]
    verbs: ["impersonate"]
    resourceNames:
      - "developers"
      - "sre"
  - apiGroups: ["authentication.k8s.io"]
    resources: ["userextras/jaunt-session-id"]
    verbs: ["impersonate"]
EOF

block_case "policy types" "$DEFAULT" NetworkPolicy "  policyTypes:" <<'EOF'
  policyTypes:
    - Ingress
    - Egress
EOF
lines_case "$DEFAULT" NetworkPolicy <<'EOF'
  ingress: []
EOF
absent_case "$EVERY" NetworkPolicy "no allow-all egress rule" '^ *- \{\}$|egress: \[\{\}\]|^ *- to: \[\]$'
block_case "egress" "$DEFAULT" NetworkPolicy "  egress:" <<'EOF'
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: "kube-system"
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
    - to:
        - ipBlock:
            cidr: "10.43.0.1/32"
        - ipBlock:
            cidr: "192.0.2.10/32"
      ports:
        - protocol: TCP
          port: 443
        - protocol: TCP
          port: 6443
    - to:
        - ipBlock:
            cidr: "203.0.113.10/32"
      ports:
        - protocol: TCP
          port: 443
        - protocol: TCP
          port: 8444
EOF
if [ -z "$(document "$WITH_TOKEN" NetworkPolicy)" ]; then
  pass "networkPolicy.enabled=false renders no NetworkPolicy"
else
  : >"$work/err"
  fail "networkPolicy.enabled=false still renders a NetworkPolicy"
fi

lines_case "$WITH_TOKEN" Secret "$FULLNAME-join-token" <<EOF
  join-token: "$(printf '%s' "$TOKEN" | base64 | tr -d '\n')"
EOF

refused_case "no values" "server" --set-json 'networkPolicy={"enabled":false}'
refused_case "server missing" "server" "${REQUIRED[@]}" --set server=null
refused_case "caPin missing" "caPin" "${REQUIRED[@]}" --set caPin=null
refused_case "cluster.name missing" "name" "${REQUIRED[@]}" --set cluster.name=null
refused_case "server over plain http" "/server" "${REQUIRED[@]}" --set server=http://jaunt.example.org
refused_case "server port out of range" "/server" "${REQUIRED[@]}" --set server=https://jaunt.example.org:99999
refused_case "caPin malformed" "/caPin" "${REQUIRED[@]}" --set caPin=sha256:abc
refused_case "both joinToken.value and existingSecret" "set only one of them" "${REQUIRED[@]}" --set "joinToken.value=$TOKEN" --set joinToken.existingSecret=jaunt-join-token
refused_case "unknown top-level key" "unknown" "${REQUIRED[@]}" --set unknown=1
refused_case "unknown nested key" "registry" "${REQUIRED[@]}" --set image.registry=registry.example.org
refused_case "cluster label with the reserved key name" "name" "${REQUIRED[@]}" --set cluster.labels.name=prod
refused_case "cluster label with an invalid key" "Env" "${REQUIRED[@]}" --set cluster.labels.Env=prod
refused_case "system:masters in groupNames" "/impersonation/groupNames/1" "${REQUIRED[@]}" --set-json 'impersonation.groupNames=["developers","system:masters"]'
refused_case "system:masters in groupNames without the schema" "must not hold system:masters" "${REQUIRED[@]}" --skip-schema-validation --set-json 'impersonation.groupNames=["system:masters"]'
refused_case "cluster label name without the schema" "must not hold the key name" "${REQUIRED[@]}" --skip-schema-validation --set cluster.labels.name=prod
refused_case "empty user name" "userNames" "${REQUIRED[@]}" --set-json 'impersonation.userNames=[""]'
refused_case "NetworkPolicy without API server CIDRs" "networkPolicy.egress.apiServer.cidrs is required" "${REQUIRED[@]}" --set-json 'networkPolicy.egress.apiServer.cidrs=[]'
refused_case "NetworkPolicy without a way to the Jaunt server" "networkPolicy.egress.jauntServer.cidrs is required" "${REQUIRED[@]}" --set-json 'networkPolicy.egress.jauntServer.cidrs=[]'
refused_case "IPv6 CIDR without an address" "cidrs" "${REQUIRED[@]}" --set-json 'networkPolicy.egress.apiServer.cidrs=[":/0"]'
refused_case "extra egress rule without destinations" "'to'" "${REQUIRED[@]}" --set-json 'networkPolicy.egress.extra=[{"ports":[{"port":443}]}]'

echo "test-chart: $passed passed, $failed failed"
[ "$failed" = 0 ]
