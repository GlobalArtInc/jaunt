import base64
import json
import re
import time

from stand import audit, cast, engine, services
from stand.kube import FULLNAME
from stand.layout import AGENTS_PORT, CONTROL_PORT, KUBE_CLUSTER, KUBE_HOST, KUBE_NODE, SUFFIX, container
from stand.stand import SECRET_PATTERNS

from . import hygiene, kube_exec, kube_kit as kit

RESTART_DEADLINE_SECS = 150
CA_FILE = "/tmp/kube-ca.pem"
UNKNOWN_HOST = "nosuch.kube.svc.{}".format(SUFFIX)
FOREIGN_HOST = "other.kube.svc.{}".format(SUFFIX)
HANDSHAKE_FAILURE = re.compile(r"certificate required|bad certificate|unexpected eof|handshake failure", re.I)


def prepare_curl(stand, user):
    written = stand.on_client([
        "sh", "-c", "kubectl config view --raw --minify -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' | base64 -d > " + CA_FILE,
    ], user=user)
    return written


def run_misdirected(stand, report, kube, state):
    with report.step("a TLS handshake for a cluster that does not exist is closed by the gate and no certificate is shown") as step:
        marker = stand.marker()
        shown = stand.on_client([
            "sh", "-c", "openssl s_client -connect {host}:443 -servername {name} </dev/null 2>&1".format(host=KUBE_HOST, name=UNKNOWN_HOST)], user="alice", timeout=60)
        step.expect("BEGIN CERTIFICATE" not in shown.out, shown.text()[-600:])
        step.expect("no peer certificate available" in shown.out or "error" in shown.out.lower() or "unexpected eof" in shown.out.lower(), shown.text()[-600:])
        refused = kit.wait_events(stand, marker, "gate.", 1, timeout=30)
        step.note(", ".join("{} {}".format(event["type"], event["fields"].get("reason")) for event in refused))
        step.expect(any(event["fields"].get("reason") in ("unknown_cluster", "unknown_sni") for event in refused), str([event["fields"] for event in refused]))

    with report.step("a request whose Host is another cluster than the SNI is answered 421 by the agent") as step:
        step.expect(prepare_curl(stand, "alice").ok, "no CA file")
        cert = "/home/alice/.jaunt/default/x509/cert.pem"
        key = "/home/alice/.jaunt/default/x509/key.pem"
        shown = stand.on_client([
            "curl", "-sS", "--max-time", "20", "--cacert", CA_FILE, "--cert", cert, "--key", key, "-H", "Host: {}".format(FOREIGN_HOST),
            "-o", "/dev/null", "-w", "%{http_code}", "https://{}/version".format(KUBE_HOST)], user="alice", timeout=40)
        step.expect(shown.out.strip() == "421", shown.text())
        good = stand.on_client([
            "curl", "-sS", "--max-time", "20", "--cacert", CA_FILE, "--cert", cert, "--key", key, "-o", "/dev/null", "-w", "%{http_code}",
            "https://{}/version".format(KUBE_HOST)], user="alice", timeout=40)
        step.expect(good.out.strip() == "200", good.text())

    with report.step("a TLS handshake without a client certificate is rejected and no byte of the API server reaches the client") as step:
        marker = stand.marker()
        shown = stand.on_client([
            "curl", "-sS", "--max-time", "20", "--cacert", CA_FILE, "-D", "-", "-o", "/tmp/no-cert-body", "-w", "[%{http_code}]",
            "https://{}/version".format(KUBE_HOST)], user="alice", timeout=40)
        step.expect(not shown.ok and shown.out.strip().endswith("[000]"), shown.text())
        step.expect(HANDSHAKE_FAILURE.search(shown.err), "the failure is not a TLS handshake failure: {}".format(shown.err.strip()[-300:]))
        step.expect("HTTP/" not in shown.out and "gitVersion" not in shown.text(), shown.text())
        body = stand.on_client(["sh", "-c", "wc -c < /tmp/no-cert-body 2>/dev/null || echo 0"], user="alice").out.strip()
        step.expect(body == "0", "{} bytes of body".format(body))
        streams = kit.wait_events(stand, marker, "gate.kube.stream", 1, timeout=30, service=KUBE_CLUSTER)
        stand.wait_until("the agent to log the refusal", lambda: "no_certificate" in kube.agent_log(tail=-1), 30, interval=1)
        step.note("gate.kube.stream: {}".format([(event["fields"].get("outcome"), event["fields"].get("reason"), event["fields"].get("bytes_down")) for event in streams]))
        step.expect(all(event["fields"].get("outcome") == "closed" for event in streams), str([e["fields"] for e in streams]))
        step.note(shown.err.strip().splitlines()[-1][:200] if shown.err.strip() else "")


def run_network_policy(stand, report, kube, state):
    with report.step("the NetworkPolicy of the chart is enforced by k3s: the agent pod reaches jauntd on 8444 and not on 8443") as step:
        address = kube.jauntd_address()
        deployment = "deploy/{}".format(FULLNAME)
        reached = {}
        for port in (AGENTS_PORT, CONTROL_PORT):
            shown = kube.admin("-n", "jaunt", "exec", deployment, "--", "timeout", "5", "bash", "-c", "exec 3<>/dev/tcp/{}/{}".format(address, port))
            reached[port] = shown.ok
        step.expect(reached == {AGENTS_PORT: True, CONTROL_PORT: False}, "reachable: {}".format(reached))


def node_identity(kube):
    shown = kube.admin_ok("-n", "jaunt", "get", "secret", "jaunt-agent-state", "-o", "jsonpath={.data.state\\.json}")
    return json.loads(base64.b64decode(shown))["node_id"]


def run_restart(stand, report, kube, state):
    with report.step("the agent pod is deleted: it restarts with the same node identity and the cluster is reachable again") as step:
        before = node_identity(kube)
        node_ids = [item["id"] for item in services.listed(stand) if item["node"]["name"] == KUBE_NODE]
        step.expect(node_ids, "the cluster service is not listed")
        marker = stand.marker()
        old_pod = kube.agent_pod()
        started = time.monotonic()
        kube.admin_ok("-n", "jaunt", "delete", "pod", old_pod, "--wait=false")
        kube.admin_ok("-n", "jaunt", "wait", "--for=delete", "pod/{}".format(old_pod), "--timeout=120s", timeout=140)
        stand.wait_until("a new agent pod", lambda: kube.agent_pod() not in ("", old_pod), 60, interval=1)
        new_pod = kube.agent_pod()
        kube.admin_ok("-n", "jaunt", "wait", "--for=condition=Ready", "pod/{}".format(new_pod), "--timeout=120s", timeout=140)
        ready = time.monotonic() - started
        stand.wait_until("the cluster to answer through the gate", lambda: kit.kubectl(stand, "alice", ["get", "ns", kit.NAMESPACE], timeout=30).ok, RESTART_DEADLINE_SECS, interval=2)
        took = time.monotonic() - started
        step.note("the old pod was gone and the new one ready {:.1f} s after the delete, the cluster answered {:.1f} s after it".format(ready, took))
        state["restart_secs"] = took
        step.expect(new_pod != old_pod, "the pod was not replaced")
        step.expect(node_identity(kube) == before, "the node identity in the state Secret changed")
        step.expect(took <= RESTART_DEADLINE_SECS, "{:.1f} s".format(took))

    with report.step("audit: the node reconnects as the same node, no new enrolment, the service stays approved") as step:
        connected = kit.wait_events(stand, marker, "agent.connected", 1, timeout=60, where=lambda event: event.get("node") == stand.kube_node_id)
        step.expect(connected, "no agent.connected of the cluster node")
        events = audit.after(stand.audit_events(), marker)
        step.expect(not audit.of_type(events, "node.enroll"), audit.kinds(audit.of_type(events, "node.enroll")))
        found = services.find(stand, KUBE_NODE, "kubernetes", KUBE_CLUSTER, "approved")
        step.expect(found is not None and found["id"] == state["service_id"], "the service is no longer the approved one")


def full_log(stand, role):
    shown = engine.engine("logs", container(role))
    return shown.out + shown.err


def run_hygiene(stand, report, kube, state):
    texts = {
        "audit trail": json.dumps(stand.audit_events()),
        "jauntd log": full_log(stand, "jauntd"),
        "agent log": kube.agent_log(tail=-1),
        "edge log": full_log(stand, "edge-kube"),
    }
    with report.step("hygiene: markers that must be in the recordings are in no audit event and no log, and so are the service account token and the impersonation headers") as step:
        token = kube.admin_ok("-n", "jaunt", "exec", "deploy/{}".format(FULLNAME), "--", "cat", "/var/run/secrets/kubernetes.io/serviceaccount/token").strip()
        step.expect(token.count(".") == 2 and len(token) > 100, "no service account token read")
        typed = state["typed"]
        dave_session = state["exec_sessions"]["dave"]
        detail, header, events = kube_exec.parsed_cast(stand, dave_session, "hygiene-dave.cast")
        step.expect(events is not None and typed["dave"] in cast.joined(events, "i"), "the line typed by dave is not in his cast: the marker would prove nothing")
        pinned = state["pin_rows"][0]
        step.expect(state["pin_token"] in (pinned["cast"] or ""), "the pinning token is not in the cast of its exec: the marker would prove nothing")
        for name, needle in (("audit trail", "kube.exec.end"), ("jauntd log", "kube.exec.end"), ("agent log", "recording_stored")):
            step.expect(needle in texts[name], "the {} holds no {}: nothing to scan".format(name, needle))
        markers = list(state["secrets"]) + [token, token.split(".")[2]]
        step.expect(typed["alice"] in markers and typed["dave"] in markers and state["pin_token"] in markers, "markers are missing")
        for name, text in texts.items():
            for marker in markers:
                step.expect(marker not in text, "a marker of {} characters is in the {}".format(len(marker), name))
            for pattern in SECRET_PATTERNS:
                step.expect(not pattern.search(text), "{} matches {} in the {}".format(pattern.pattern[:30], "a secret pattern", name))
            for forbidden in ("Impersonate-User", "Impersonate-Group", "Authorization:"):
                step.expect(forbidden not in text, "{} is in the {}".format(forbidden, name))
        step.note("scanned {} bytes of audit trail, {} of jauntd log, {} of agent log".format(len(texts["audit trail"]), len(texts["jauntd log"]), len(texts["agent log"])))

    with report.step("hygiene: no ERROR lines in the jauntd log and the agent log of the pod") as step:
        allowed = hygiene.allowed_errors()
        found = []
        for name in ("jauntd log", "agent log"):
            for line in hygiene.error_lines(texts[name], allowed):
                found.append("{}: {}".format(name, line))
        step.expect(not found, "\n".join(found[:10]))
