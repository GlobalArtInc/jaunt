from stand import engine, services
from stand.engine import Streaming
from stand.layout import container

from . import kube_exec, kube_kit as kit

SPDY_REFUSAL = "exec and attach over SPDY are refused while recording is required: this kubectl is older than 1.30 or fell back to SPDY after the API server refused the WebSocket exec; check your rights for pods/exec"
PORT_FORWARD_LOCAL = 18080


def run_spdy(stand, report, state):
    marker = stand.marker()
    alice = stand.certs["alice"]["principal"]
    with report.step("kubectl 1.29 (SPDY) exec is refused with 403 and a clear message while recordExec is on") as step:
        shown = kit.kubectl(stand, "alice", kube_exec.exec_argv(tty=False, stdin=False, command=("echo", "spdy-out")), binary="kubectl-1.29")
        step.expect(not shown.ok and "spdy-out" not in shown.out, shown.text())
        step.expect(SPDY_REFUSAL in shown.err, shown.err.strip()[-300:])
        step.note(shown.err.strip().splitlines()[-1][:200])

    with report.step("audit: the refused SPDY exec is a kube.request with status 403 and no exec session") as step:
        stand.wait_until("the 403 exec request", lambda: any(
            event["fields"].get("subresource") == "exec" and event["fields"]["status"] == 403
            for event in kit.requests_of(stand, marker, "alice")), 30, interval=1)
        step.expect(not kit.events(stand, marker, "kube.exec.start"), "an exec session started")

    with report.step("with recordExec off the same kubectl 1.29 exec works and is audited") as step:
        services.put_policy(stand, kit.POLICY_FILE, kit.policy_text(record_exec=False))
        try:
            second = stand.marker()
            shown = kit.kubectl(stand, "alice", kube_exec.exec_argv(tty=False, stdin=False, command=("echo", "spdy-out")), binary="kubectl-1.29")
            step.expect(shown.ok and "spdy-out" in shown.out, shown.text())
            stand.wait_until("the exec request", lambda: any(
                event["fields"].get("subresource") == "exec" and event["fields"]["status"] in (101, 200)
                for event in kit.requests_of(stand, second, "alice")), 30, interval=1)
        finally:
            services.put_policy(stand, kit.POLICY_FILE, kit.policy_text())


def forwarded(stand, user, binary, local, extra_env=None):
    argv = ["sh", "-c", "exec env {} {} port-forward -n {} pod/{} {}:{}".format(
        " ".join("{}={}".format(key, value) for key, value in (extra_env or {}).items()) or "A=1",
        binary, kit.NAMESPACE, kit.POD, local, kit.HTTP_PORT)]
    return Streaming(engine.exec_argv(container("client"), argv, user=user, env=stand.user_env(user)))


def fetch_marker(stand, user, local):
    shown = stand.on_client(["curl", "-sS", "--max-time", "15", "http://127.0.0.1:{}/marker.txt".format(local)], user=user, timeout=30)
    return shown.out


def run_port_forward(stand, report, state):
    variants = [
        ("kubectl (WebSocket)", "kubectl", {}),
        ("kubectl with SPDY forced", "kubectl", {"KUBECTL_PORT_FORWARD_WEBSOCKETS": "false"}),
        ("kubectl 1.29 (SPDY)", "kubectl-1.29", {}),
    ]
    alice = stand.certs["alice"]["principal"]
    for index, (label, binary, env) in enumerate(variants):
        local = PORT_FORWARD_LOCAL + index
        with report.step("port-forward by {} works for alice, is audited with its bytes and ends with the session".format(label)) as step:
            marker = stand.marker()
            stream = forwarded(stand, "alice", binary, local, env)
            try:
                step.expect(stream.wait_for_text("Forwarding from 127.0.0.1:{}".format(local), 40), stream.output())
                step.expect(fetch_marker(stand, "alice", local) == kit.MARKER_TEXT, "the marker did not come back through the forward")
            finally:
                stand.on_client(["pkill", "-TERM", "-f", "port-forward.*{}:{}".format(local, kit.HTTP_PORT)], user="alice")
                stream.finish(15)
            stand.wait_until("the port-forward request", lambda: any(
                event["fields"].get("subresource") == "portforward" for event in kit.requests_of(stand, marker, "alice")), 30, interval=1)
            forwarded_session = [event for event in kit.requests_of(stand, marker, "alice") if event["fields"].get("subresource") == "portforward"][0]["session_id"]
            mine = kit.wait_events(stand, marker, "kube.session.end", 1, where=lambda event: event["session_id"] == forwarded_session)
            step.expect(mine[0]["actor"] == alice and mine[0]["fields"]["bytes_down"] > 0 and mine[0]["fields"]["bytes_up"] > 0, str([e["fields"] for e in mine]))
            step.note("session bytes_up/bytes_down: {}".format((mine[0]["fields"]["bytes_up"], mine[0]["fields"]["bytes_down"])))


def run_port_forward_denied(stand, report, state):
    with report.step("port-forward is refused while a deny removes the group that may forward, and works again once it is lifted") as step:
        services.put_policy(stand, kit.DENY_FILE, kit.DENY_GROUP)
        try:
            marker = stand.marker()
            shown = stand.on_client([
                "kubectl", "port-forward", "-n", kit.NAMESPACE, "pod/{}".format(kit.POD), "{}:{}".format(PORT_FORWARD_LOCAL + 9, kit.HTTP_PORT)],
                user="alice", timeout=60)
            step.expect(not shown.ok and "Forwarding from" not in shown.out, shown.text())
            step.expect("forbidden" in shown.err.lower(), shown.err.strip()[-300:])
            stand.wait_until("the refused port-forward request", lambda: any(
                event["fields"].get("subresource") == "portforward" and event["fields"]["status"] == 403
                for event in kit.requests_of(stand, marker, "alice")), 30, interval=1)
        finally:
            services.drop_policy(stand, kit.DENY_FILE)
        stream = forwarded(stand, "alice", "kubectl", PORT_FORWARD_LOCAL + 9)
        try:
            step.expect(stream.wait_for_text("Forwarding from 127.0.0.1:{}".format(PORT_FORWARD_LOCAL + 9), 40), stream.output())
        finally:
            stand.on_client(["pkill", "-TERM", "-f", "port-forward.*{}:{}".format(PORT_FORWARD_LOCAL + 9, kit.HTTP_PORT)], user="alice")
            stream.finish(15)
