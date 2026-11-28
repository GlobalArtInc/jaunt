#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"

PROJECT=${KUBE_STAND_PROJECT:-jaunt-kube}
STAND_DIR=${KUBE_STAND_DIR:-$ROOT/target/kube-stand}
AGENT_IMAGE=${AGENT_IMAGE:-localhost/jaunt-agent:dev}
NAMESPACE=jaunt-chart-test
RELEASE=jaunt-agent
FULLNAME=$RELEASE-jaunt-kube-agent
SA=system:serviceaccount:$NAMESPACE:$FULLNAME
TOKEN=jt1.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
PIN=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
LOG_DEADLINE=120

usage() {
  cat <<EOF
usage: test-chart-install.sh

Installs deploy/helm/jaunt-kube-agent into the running kube stand (scripts/kube-stand.sh up) in a namespace that enforces
the PodSecurity level restricted, and checks that the pod is admitted, that the agent reads its state Secret and its join
token, that its ServiceAccount may do exactly what the chart promises, and that the state Secret keeps its data through
upgrade, rollback, uninstall and a new install. No Jaunt server is needed: the agent stops at the enrollment. The
namespace $NAMESPACE and the releases are removed at the end.

Environment: AGENT_IMAGE (default localhost/jaunt-agent:dev, built with podman build --target agent; it is imported into
k3s), KUBE_STAND_PROJECT, KUBE_STAND_DIR, CONTAINER_ENGINE, KUBE_STAND_PODMAN_CONNECTION (as for kube-stand.sh).
EOF
}

die() {
  echo "test-chart-install: $*" >&2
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

for tool in helm kubectl; do
  command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

engine=${CONTAINER_ENGINE:-podman}
command -v "$engine" >/dev/null 2>&1 || die "$engine is not installed"
stand_engine=("$engine")
if [ "$engine" = podman ]; then
  connection=${KUBE_STAND_PODMAN_CONNECTION:-}
  if [ -z "$connection" ] && [ "$(podman info --format '{{.Host.Security.Rootless}}')" = true ]; then
    connection=$(podman system connection list --format '{{.Name}} {{.Default}}' | awk '$2 == "true" { print $1 "-root"; exit }')
  fi
  if [ -n "$connection" ]; then
    stand_engine=(podman --connection "$connection")
  fi
fi

export KUBECONFIG=$STAND_DIR/kubeconfig
[ -f "$KUBECONFIG" ] || die "no kubeconfig in $STAND_DIR: run scripts/kube-stand.sh up first"
kubectl get --raw /readyz >/dev/null || die "the kube stand does not answer"
"$engine" image inspect "$AGENT_IMAGE" >/dev/null 2>&1 || die "the image $AGENT_IMAGE is missing: podman build --target agent -t $AGENT_IMAGE ."

passed=0
failed=0
pass() {
  passed=$((passed + 1))
  echo "ok   $1"
}
fail() {
  failed=$((failed + 1))
  echo "FAIL $1"
}

cleanup() {
  helm uninstall "$RELEASE" --namespace "$NAMESPACE" >/dev/null 2>&1 || true
  helm uninstall jaunt-agent-renamed --namespace "$NAMESPACE" >/dev/null 2>&1 || true
  kubectl delete namespace "$NAMESPACE" --ignore-not-found --wait=false >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "importing $AGENT_IMAGE into k3s"
"$engine" save "$AGENT_IMAGE" | "${stand_engine[@]}" exec -i "$PROJECT-k3s" ctr images import - >/dev/null

api_ip=$(kubectl -n default get service kubernetes -o jsonpath='{.spec.clusterIP}')
endpoint_ips=$(kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}')
cidrs="$api_ip/32"
for ip in $endpoint_ips; do
  cidrs="$cidrs,$ip/32"
done

kubectl create namespace "$NAMESPACE" >/dev/null
kubectl label namespace "$NAMESPACE" pod-security.kubernetes.io/enforce=restricted pod-security.kubernetes.io/warn=restricted >/dev/null
kubectl -n "$NAMESPACE" create secret generic jaunt-join-token --from-literal="join-token=$TOKEN" >/dev/null
kubectl -n "$NAMESPACE" create secret generic unrelated --from-literal=key=value >/dev/null

repository=${AGENT_IMAGE%:*}
tag=${AGENT_IMAGE##*:}
values=(
  --set server=https://jaunt.example.invalid
  --set caPin="$PIN"
  --set cluster.name=stand
  --set cluster.labels.env=stand
  --set joinToken.existingSecret=jaunt-join-token
  --set 'impersonation.groupNames={developers}'
  --set image.repository="$repository"
  --set image.tag="$tag"
  --set image.pullPolicy=Never
  --set "networkPolicy.egress.apiServer.cidrs={$cidrs}"
  --set 'networkPolicy.egress.jauntServer.cidrs={192.0.2.10/32}'
)
helm install "$RELEASE" deploy/helm/jaunt-kube-agent --namespace "$NAMESPACE" "${values[@]}" >/dev/null

agent_log() {
  kubectl -n "$NAMESPACE" logs "deployment/$FULLNAME" --all-containers 2>/dev/null || true
  kubectl -n "$NAMESPACE" logs "deployment/$FULLNAME" --previous 2>/dev/null || true
}

wait_for_log() {
  local pattern=$1 deadline=$((SECONDS + LOG_DEADLINE))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if agent_log | grep -Eq -- "$pattern"; then
      return 0
    fi
    sleep 2
  done
  return 1
}

if wait_for_log 'enrolling with the join token'; then
  pass "the pod is admitted under PodSecurity restricted; the agent read its Secret, probed the update and read the token"
else
  fail "the agent did not reach the enrollment within ${LOG_DEADLINE}s"
  kubectl -n "$NAMESPACE" get pods -o wide || true
  kubectl -n "$NAMESPACE" get events --sort-by=.lastTimestamp | tail -n 10 || true
  agent_log | tail -n 5
fi
if wait_for_log 'enrollment from the join token failed: .*cannot connect to the server'; then
  pass "the enrollment stopped only at the unreachable server"
else
  fail "the enrollment failed for another reason"
  agent_log | grep -F 'error' | tail -n 3
fi

can() {
  local expected=$1
  shift
  local answer
  answer=$(kubectl auth can-i --as="$SA" "$@" 2>/dev/null || true)
  if [ "$answer" = "$expected" ]; then
    pass "can-i $* -> $expected"
  else
    fail "can-i $* -> $answer, expected $expected"
  fi
}

can yes get secret/jaunt-agent-state -n "$NAMESPACE"
can yes update secret/jaunt-agent-state -n "$NAMESPACE"
can no patch secret/jaunt-agent-state -n "$NAMESPACE"
can no delete secret/jaunt-agent-state -n "$NAMESPACE"
can no get secret/unrelated -n "$NAMESPACE"
can no get secret/jaunt-join-token -n "$NAMESPACE"
can no list secrets -n "$NAMESPACE"
can no watch secrets -n "$NAMESPACE"
can no create secrets -n "$NAMESPACE"
can no get secrets -n kube-system
can no update "deployment/$FULLNAME" -n "$NAMESPACE"
can no patch "deployment/$FULLNAME" -n "$NAMESPACE"
can no create pods -n "$NAMESPACE"
can no create serviceaccounts/token -n "$NAMESPACE"
can yes impersonate users/alice@example.org
can yes impersonate groups/developers
can no impersonate groups/system:masters
can no impersonate serviceaccounts -n kube-system

server=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')
sa_token=$(kubectl -n "$NAMESPACE" create token "$FULLNAME" --duration=10m)
as_agent() {
  kubectl --kubeconfig=/dev/null --server="$server" --insecure-skip-tls-verify --token="$sa_token" "$@"
}
if as_agent auth whoami --as alice@example.org --as-group developers --as-user-extra jaunt-session-id=s-1 -o jsonpath='{.status.userInfo.extra.jaunt-session-id[0]}' 2>/dev/null | grep -qx s-1; then
  pass "the agent impersonates a user, an allowed group and the session id extra"
else
  fail "the agent cannot impersonate a user with an allowed group and the session id extra"
fi
if as_agent auth whoami --as alice@example.org --as-user-extra scopes=x >/dev/null 2>&1; then
  fail "the agent impersonated another extra key"
else
  pass "the agent cannot impersonate another extra key"
fi

can yes impersonate users/system:kube-controller-manager
if as_agent get secrets -n kube-system --as system:kube-controller-manager -o name >/dev/null 2>&1; then
  pass "without userNames the agent reads kube-system Secrets as system:kube-controller-manager (the documented escalation)"
else
  fail "the agent could not read kube-system Secrets as system:kube-controller-manager: update the risk statement"
fi
if [ "$(kubectl auth can-i --as=system:kube-controller-manager create serviceaccounts/token -n kube-system 2>/dev/null || true)" = yes ]; then
  pass "system:kube-controller-manager may mint ServiceAccount tokens (the documented escalation)"
else
  fail "system:kube-controller-manager may not mint ServiceAccount tokens: update the risk statement"
fi
helm upgrade "$RELEASE" deploy/helm/jaunt-kube-agent --namespace "$NAMESPACE" --reuse-values \
  --set 'impersonation.userNames={alice@example.org}' >/dev/null
can no impersonate users/system:kube-controller-manager
can yes impersonate users/alice@example.org
can no impersonate users/bob@example.org

kubectl -n "$NAMESPACE" delete secret jaunt-join-token >/dev/null
kubectl -n "$NAMESPACE" delete pod -l app.kubernetes.io/instance="$RELEASE" --wait=false >/dev/null
if wait_for_log 'holds no enrollment and there is no join token at /var/run/secrets/jaunt/join-token'; then
  pass "without the token Secret the pod still starts and the agent asks for a token"
else
  fail "without the token Secret the agent did not start"
fi

MARKER=bWFya2Vy
state() {
  kubectl -n "$NAMESPACE" get secret jaunt-agent-state -o jsonpath="$1" 2>/dev/null || true
}
marker_kept() {
  if [ "$(state '{.data.marker}')" = "$MARKER" ]; then
    pass "the state Secret keeps its data $1"
  else
    fail "the state Secret lost its data $1"
  fi
}
put_marker() {
  kubectl -n "$NAMESPACE" patch secret jaunt-agent-state --type=merge -p "{\"data\":{\"marker\":\"$MARKER\"}}" >/dev/null
}

put_marker
helm upgrade "$RELEASE" deploy/helm/jaunt-kube-agent --namespace "$NAMESPACE" --reuse-values --set cluster.audit=all >/dev/null
marker_kept "after helm upgrade"
helm rollback "$RELEASE" --namespace "$NAMESPACE" >/dev/null
marker_kept "after helm rollback"
helm uninstall "$RELEASE" --namespace "$NAMESPACE" >/dev/null
if [ "$(state '{.metadata.annotations.helm\.sh/resource-policy}')" = keep ]; then
  pass "helm uninstall keeps the state Secret"
else
  fail "helm uninstall removed the state Secret or its keep annotation"
fi
marker_kept "after helm uninstall"
helm install "$RELEASE" deploy/helm/jaunt-kube-agent --namespace "$NAMESPACE" "${values[@]}" >/dev/null
marker_kept "after helm install over the kept Secret"

kubectl -n "$NAMESPACE" delete secret jaunt-agent-state >/dev/null
kubectl -n "$NAMESPACE" create secret generic jaunt-agent-state >/dev/null
put_marker
helm upgrade "$RELEASE" deploy/helm/jaunt-kube-agent --namespace "$NAMESPACE" --reuse-values >/dev/null
if [ "$(state '{.metadata.annotations.helm\.sh/resource-policy}')" = keep ] \
  && [ "$(state '{.metadata.labels.app\.kubernetes\.io/managed-by}')" = Helm ]; then
  pass "helm upgrade gives a hand-made state Secret the chart's labels and keep annotation"
else
  fail "helm upgrade did not restore the labels and the keep annotation of a hand-made state Secret"
fi
marker_kept "after helm upgrade over a hand-made Secret"

helm uninstall "$RELEASE" --namespace "$NAMESPACE" >/dev/null
kubectl -n "$NAMESPACE" annotate secret jaunt-agent-state meta.helm.sh/release-name=jaunt-agent-renamed --overwrite >/dev/null
if helm install jaunt-agent-renamed deploy/helm/jaunt-kube-agent --namespace "$NAMESPACE" "${values[@]}" >/dev/null 2>&1; then
  pass "a release of another name adopts the kept Secret after the annotation is handed over"
else
  fail "a release of another name did not adopt the kept Secret"
fi
marker_kept "after the hand-over to another release name"
helm uninstall jaunt-agent-renamed --namespace "$NAMESPACE" >/dev/null 2>&1 || true

echo "test-chart-install: $passed passed, $failed failed"
[ "$failed" = 0 ]
