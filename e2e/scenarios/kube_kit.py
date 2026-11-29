import os

from stand import audit, services
from stand.layout import OUT, PROJECT

NAMESPACE = "e2e"
CAROL_NAMESPACE = "carol-only"
USERS = ("alice", "carol", "dave")
USER_NAMES = ["alice@e2e.test", "carol@e2e.test", "dave@e2e.test"]
GROUP_NAMES = ["e2e-viewers", "e2e-operators", "e2e-carol"]
POLICY_FILE = "e2e-kube.yaml"
DENY_FILE = "e2e-kube-deny.yaml"
ARTIFACTS = os.path.join(OUT, "artifacts", PROJECT, "kube")
POD = "shell"
QUIET_POD = "quiet"
HTTP_PORT = 8080
MARKER_TEXT = "kube-e2e-marker"

POLICY = """apiVersion: jaunt/v1
kind: Role
metadata: {{ name: kube-ops }}
spec:
  members: {{ users: [alice@e2e.test] }}
  kubernetes:
    clusters: {{ env: [stand] }}
    groups: [e2e-viewers, e2e-operators]
    recordExec: {record_exec}
    recordInput: false
---
apiVersion: jaunt/v1
kind: Role
metadata: {{ name: kube-audited }}
spec:
  members: {{ users: [dave@e2e.test] }}
  kubernetes:
    clusters: {{ name: [stand] }}
    groups: [e2e-viewers, e2e-operators]
    recordExec: true
    recordInput: true
---
apiVersion: jaunt/v1
kind: Role
metadata: {{ name: kube-carol }}
spec:
  members: {{ users: [carol@e2e.test] }}
  kubernetes:
    clusters: {{ env: [stand] }}
    groups: [e2e-carol]
"""

DENY_CLUSTER = """apiVersion: jaunt/v1
kind: Role
metadata: {{ name: kube-deny-{user} }}
spec:
  members: {{ users: [{user}@e2e.test] }}
  deny:
    kubernetes: {{ clusters: {{ name: [stand] }} }}
"""

DENY_GROUP = """apiVersion: jaunt/v1
kind: Role
metadata: { name: kube-deny-operators }
spec:
  members: { users: [alice@e2e.test] }
  deny:
    kubernetes: { clusters: { name: [stand] }, groups: [e2e-operators] }
"""

WORKLOAD = """apiVersion: v1
kind: Namespace
metadata: {{ name: {ns} }}
---
apiVersion: v1
kind: Namespace
metadata: {{ name: {carol_ns} }}
---
apiVersion: v1
kind: Pod
metadata: {{ name: {pod}, namespace: {ns} }}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: main
      image: {image}
      imagePullPolicy: Never
      command: ["sh", "-c", "mkdir -p /srv && printf '{marker}' >/srv/marker.txt && cd /srv && exec python3 -m http.server {port}"]
---
apiVersion: v1
kind: Pod
metadata: {{ name: {quiet}, namespace: {ns} }}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: main
      image: {image}
      imagePullPolicy: Never
      command: ["sh", "-c", "echo first-line; exec sleep 100000"]
---
apiVersion: v1
kind: Pod
metadata: {{ name: other, namespace: {carol_ns} }}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: main
      image: {image}
      imagePullPolicy: Never
      command: ["sleep", "100000"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {{ name: e2e-viewer }}
rules:
  - apiGroups: [""]
    resources: [pods, nodes, namespaces]
    verbs: [get, list, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {{ name: e2e-viewers }}
roleRef: {{ apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: e2e-viewer }}
subjects:
  - {{ apiGroup: rbac.authorization.k8s.io, kind: Group, name: e2e-viewers }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{ name: e2e-operator, namespace: {ns} }}
rules:
  - apiGroups: [""]
    resources: [pods, pods/log]
    verbs: [get, list, watch]
  - apiGroups: [""]
    resources: [pods/exec, pods/attach, pods/portforward]
    verbs: [get, create]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {{ name: e2e-operators, namespace: {ns} }}
roleRef: {{ apiGroup: rbac.authorization.k8s.io, kind: Role, name: e2e-operator }}
subjects:
  - {{ apiGroup: rbac.authorization.k8s.io, kind: Group, name: e2e-operators }}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {{ name: carol-reader, namespace: {carol_ns} }}
rules:
  - apiGroups: [""]
    resources: [pods]
    verbs: [get, list, watch]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {{ name: carol-readers, namespace: {carol_ns} }}
roleRef: {{ apiGroup: rbac.authorization.k8s.io, kind: Role, name: carol-reader }}
subjects:
  - {{ apiGroup: rbac.authorization.k8s.io, kind: Group, name: e2e-carol }}
"""


def policy_text(record_exec=True):
    return POLICY.format(record_exec="true" if record_exec else "false")


def workload_text(image):
    return WORKLOAD.format(ns=NAMESPACE, carol_ns=CAROL_NAMESPACE, pod=POD, quiet=QUIET_POD, image=image, marker=MARKER_TEXT, port=HTTP_PORT)


def kubectl(stand, user, args, binary="kubectl", timeout=60, request_timeout=None):
    limited = args[0] in ("get", "auth", "create", "delete", "version") and not {"-w", "--watch"} & set(args)
    flags = ["--request-timeout={}s".format(request_timeout or max(timeout - 10, 5))] if limited else []
    return stand.on_client([binary, *flags, *args], user=user, timeout=timeout)


def events(stand, marker, prefix, **fields):
    return services.events_since(stand, marker, prefix, **fields)


def wait_events(stand, marker, prefix, count, timeout=30, where=None, **fields):
    return services.wait_events(stand, marker, prefix, count, timeout=timeout, where=where, **fields)


def requests_of(stand, marker, user):
    principal = stand.certs[user]["principal"]
    return audit.by_actor(events(stand, marker, "kube.request"), principal)
