import json
import time

from stand import audit, engine, services
from stand.kube import Kube, NAMESPACE as AGENT_NAMESPACE
from stand.report import StepFailed
from stand.layout import AGENTS_PORT, KUBE_CLUSTER, KUBE_HOST, KUBE_NODE, container

from . import kube_edge, kube_exec, kube_flow, kube_kit as kit, kube_pin, kube_streams as streams, kube_web, kube_web_off

SERVE_DEADLINE_SECS = 240
LABELS = {"env": "stand"}


def run(stand, report):
    kube = Kube(stand)
    state = {}
    base = report.failed()
    try:
        setup(stand, report, kube, state)
    except Exception:
        cleanup(stand, report, kube, report.failed() > base)
        raise
    try:
        scenarios(stand, report, kube, state)
    finally:
        cleanup(stand, report, kube, report.failed() > base)


def proceed(report, base):
    if report.failed() > base:
        raise StepFailed("a setup step failed; the scenarios are not run")


def setup(stand, report, kube, state):
    base = report.failed()
    with report.step("the k3s stand starts next to the e2e containers and joins their network") as step:
        started = time.monotonic()
        kube.up()
        step.note("k3s was ready {:.0f} s after the start".format(time.monotonic() - started))
        shown = kube.admin_ok("get", "nodes", "--no-headers")
        step.expect(any(line.split()[1] == "Ready" for line in shown.splitlines() if len(line.split()) > 1), shown)
    proceed(report, base)

    with report.step("kubectl binaries for the host and the client container are fetched with their published checksums") as step:
        versions = kube.install_kubectls()
        step.note(", ".join("{} is {}".format(name, version) for name, version in sorted(versions.items())))
    proceed(report, base)

    with report.step("the agent image built from this checkout and the pod image are imported into k3s") as step:
        kube.build_agent_image()
        kube.import_image(stand.tool_image)
    proceed(report, base)

    with report.step("the workload, the namespaces and the in-cluster RBAC are applied") as step:
        kube.apply(kit.workload_text(kube.pod_image(stand.tool_image)))
        kube.admin_ok("wait", "--for=condition=Ready", "pod/{}".format(kit.POD), "pod/{}".format(kit.QUIET_POD), "-n", kit.NAMESPACE, "--timeout=180s", timeout=200)
        kube.admin_ok("wait", "--for=condition=Ready", "pod/other", "-n", kit.CAROL_NAMESPACE, "--timeout=120s", timeout=140)
    proceed(report, base)

    with report.step("the agent enrols outside the pod with a join token that approves the cluster, and its state Secret is seeded") as step:
        kube.admin_ok("create", "namespace", AGENT_NAMESPACE)
        kube.admin_ok("label", "namespace", AGENT_NAMESPACE, "pod-security.kubernetes.io/enforce=restricted", "pod-security.kubernetes.io/warn=restricted")
        marker = stand.marker()
        state["install_marker"] = marker
        kube.enrol_agent_outside_the_pod("env=stand")
        kube.collect_state()
        kube.seed_state_secret()
        created = services.events_since(stand, marker, "join_token.created")
        step.expect(created, "no join_token.created event")
        step.expect("kubernetes:{}@env=stand".format(KUBE_CLUSTER) in str(created[-1]["fields"]), str(created[-1]["fields"]))
    proceed(report, base)

    with report.step("the chart is installed with the seeded Secret and the pod starts from it under the restricted PodSecurity level") as step:
        jauntd = kube.jauntd_address()
        kube.install_chart(
            stand.ca_pin, LABELS, kit.USER_NAMES, kit.GROUP_NAMES, [address + "/32" for address in kube.api_addresses()], jauntd + "/32")
        kube.alias_agents_name(jauntd)
        stand.wait_until("the agent pod to run", lambda: kube.admin("-n", AGENT_NAMESPACE, "get", "pods", "--no-headers").out.count("Running") >= 1, 120)
        stand.wait_until("the agent to connect its tunnel", lambda: "the tunnel is connected" in kube.agent_log(), 120)
    proceed(report, base)

    with report.step("the cluster service is approved by the join token and served once its certificate is ready") as step:
        found = services.wait_service(stand, KUBE_NODE, "kubernetes", KUBE_CLUSTER, "approved", timeout=120)
        step.expect(found["approved_by"].startswith("join-token:"), "approved by {}".format(found["approved_by"]))
        step.expect(found["labels"] == LABELS, "labels {}".format(found["labels"]))
        state["service_id"] = found["id"]
        stand.kube_node_id = found["node"]["id"]
        events = audit.after(stand.audit_events(), state["install_marker"])
        mine = [event for event in audit.of_type(events, "service.") if event["fields"].get("name") == KUBE_CLUSTER]
        step.expect(audit.appears_in_order(mine, ["service.requested", "service.approved"]), audit.kinds(mine))
    proceed(report, base)

    with report.step("the edge on port 443 relays to the gate, the policy is loaded and every person logs in to the cluster") as step:
        stand.create("edge-kube", stand.tool_image, [KUBE_HOST], [], ["socat", "TCP-LISTEN:443,fork,reuseaddr", "TCP:jauntd:{}".format(AGENTS_PORT)])
        services.put_policy(stand, kit.POLICY_FILE, kit.policy_text())
        kube.admin_ok("-n", AGENT_NAMESPACE, "get", "pods")
        state["login_marker"] = stand.marker()
        status, output, browser = stand.login("dave")
        step.expect(status == 0, output)
        stand.certs["dave"] = stand.certificate_info("dave")
        for user in ("alice", "bob", "carol", "dave"):
            shown = services.cli(stand, user, ["kube", "login", KUBE_CLUSTER])
            step.expect(shown.ok, shown.text())
        listed = services.cli(stand, "alice", ["kube", "ls"])
        step.expect(listed.ok and KUBE_CLUSTER in listed.out, listed.text())
    proceed(report, base)

    with report.step("a kubectl request of alice reaches the API server through the gate and the agent") as step:
        started = time.monotonic()
        stand.wait_until(
            "kubectl get ns through the gate",
            lambda: kit.kubectl(stand, "alice", ["get", "ns", kit.NAMESPACE], timeout=40).ok, SERVE_DEADLINE_SECS, interval=3)
        step.note("the cluster answered {:.0f} s after the login".format(time.monotonic() - started))
    proceed(report, base)


def scenarios(stand, report, kube, state):
    reads_and_rbac(stand, report, kube, state)
    streams.start_quiet_streams(stand, report, state)
    refusals(stand, report, kube, state)
    denies(stand, report, kube, state)
    kube_exec.run_interactive(stand, report, state)
    kube_web.run(stand, report, kube, state)
    state["pin_marker"] = stand.marker()
    kube_pin.run(stand, report, kube, state)
    kube_pin.run_lane(stand, report, kube, state)
    kube_exec.run_large_input(stand, report, state)
    kube_flow.run_spdy(stand, report, state)
    kube_flow.run_port_forward(stand, report, state)
    kube_flow.run_port_forward_denied(stand, report, state)
    streams.finish_quiet_streams(stand, report, kube, state)
    streams.run_revocation(stand, report, state)
    kube_edge.run_misdirected(stand, report, kube, state)
    kube_edge.run_network_policy(stand, report, kube, state)
    kube_edge.run_hygiene(stand, report, kube, state)
    kube_edge.run_restart(stand, report, kube, state)
    kube_web_off.run(stand, report, kube, state)


def denies(stand, report, kube, state):
    alice = stand.certs["alice"]["principal"]
    marker = stand.marker()
    with report.step("a Jaunt deny rule for the cluster makes kubectl fail at the gate or the agent, and lifting it works again") as step:
        services.put_policy(stand, kit.DENY_FILE, kit.DENY_CLUSTER.format(user="alice"))
        try:
            shown = kit.kubectl(stand, "alice", ["get", "--raw", "/api/v1/namespaces"], timeout=60, request_timeout=5)
            step.expect(not shown.ok and shown.out.strip() == "", shown.text())
            step.note(shown.err.strip().splitlines()[-1][:300] if shown.err.strip() else "no stderr")
            state["deny_refusal"] = shown.err
            denies_seen = kit.wait_events(stand, marker, "authz.", 1, timeout=30)
            step.note(", ".join("{} {}".format(event["type"], event["fields"]) for event in denies_seen)[:300])
            step.expect(any(event["actor"] == alice and event["fields"].get("reason") == "denied_by_rule" and event["fields"].get("kind") == "kube"
                            for event in denies_seen), str(denies_seen))
        finally:
            services.drop_policy(stand, kit.DENY_FILE)
        again = kit.kubectl(stand, "alice", ["get", "ns", kit.NAMESPACE], timeout=40)
        step.expect(again.ok, again.text())

    with report.step("a Jaunt deny of one Kubernetes group removes it from the impersonation, the API server refuses the exec upgrade with its own 403, and kubectl fails") as step:
        services.put_policy(stand, kit.DENY_FILE, kit.DENY_GROUP)
        try:
            whoami = json.loads(kit.kubectl(stand, "alice", ["auth", "whoami", "-o", "json"]).out)["status"]["userInfo"]
            step.expect("e2e-operators" not in whoami["groups"] and "e2e-viewers" in whoami["groups"], str(whoami))
            exec_shown = kit.kubectl(stand, "alice", kube_exec.exec_argv(tty=False, stdin=False, command=("echo", "denied-exec")))
            step.expect(not exec_shown.ok and "denied-exec" not in exec_shown.out, exec_shown.text())
            step.note("what kubectl prints after the API server refused the WebSocket and Jaunt refused the SPDY retry: {}".format(exec_shown.err.strip()[-160:]))
            refused = kube.ws("alice", {"path": kube_pin.exec_path("/tmp/denied", 5), "steps": []})
            step.expect(refused["end"] == "refused" and " 403 " in refused["handshake"], str(refused)[:400])
            step.expect("forbidden" in refused["body"] and "pods/exec" in refused["body"] and "alice@e2e.test" in refused["body"],
                        "the 403 of the WebSocket upgrade is not the API server's own answer: {}".format(refused["body"][:300]))
            listed = kit.kubectl(stand, "alice", ["get", "pods", "-n", kit.NAMESPACE, "-o", "name"])
            step.expect(listed.ok, listed.text())
        finally:
            services.drop_policy(stand, kit.DENY_FILE)
        step.expect(kit.kubectl(stand, "alice", ["exec", "-n", kit.NAMESPACE, kit.POD, "--", "echo", "allowed-again"]).ok, "exec after lifting the deny failed")


def reads_and_rbac(stand, report, kube, state):
    marker = stand.marker()
    state["reads_marker"] = marker
    alice = stand.certs["alice"]["principal"]

    with report.step("alice lists pods and nodes through the gate and the cluster's own RBAC answers") as step:
        pods = kit.kubectl(stand, "alice", ["get", "pods", "-n", kit.NAMESPACE, "-o", "name"])
        step.expect(pods.ok and "pod/{}".format(kit.POD) in pods.out and "pod/{}".format(kit.QUIET_POD) in pods.out, pods.text())
        nodes = kit.kubectl(stand, "alice", ["get", "nodes", "-o", "name"])
        step.expect(nodes.ok and nodes.out.startswith("node/"), nodes.text())

    with report.step("a verb outside her groups gets 403 from the API server, not from Jaunt") as step:
        secrets = kit.kubectl(stand, "alice", ["get", "secrets", "-n", kit.NAMESPACE])
        step.expect(not secrets.ok and "forbidden" in secrets.err and 'User "alice@e2e.test"' in secrets.err, secrets.text())
        step.note(secrets.err.strip().splitlines()[-1][:200])

    with report.step("kubectl auth whoami shows alice with her mapped groups and the Jaunt session") as step:
        shown = kit.kubectl(stand, "alice", ["auth", "whoami", "-o", "json"])
        step.expect(shown.ok, shown.text())
        info = json.loads(shown.out)["status"]["userInfo"]
        step.expect(info["username"] == "alice@e2e.test", str(info))
        step.expect({"e2e-viewers", "e2e-operators"} <= set(info["groups"]), str(info))
        step.expect(not any(group.startswith("system:masters") for group in info["groups"]), str(info))
        session_ids = info.get("extra", {}).get("jaunt-session-id", [])
        step.expect(len(session_ids) == 1, str(info))
        state["whoami_session"] = session_ids[0]

    with report.step("audit: kube.session.start and kube.request with verb, resource and status, and no bodies or tokens") as step:
        starts = [event for event in kit.events(stand, marker, "kube.session.start") if event["actor"] == alice]
        step.expect(starts, "no kube.session.start for alice")
        step.expect({"service", "user", "groups", "client_addr"} <= set(starts[-1]["fields"]), str(starts[-1]["fields"]))
        step.expect(starts[-1]["fields"]["service"] == KUBE_CLUSTER and starts[-1]["fields"]["user"] == "alice@e2e.test", str(starts[-1]["fields"]))
        step.expect(state["whoami_session"] in {event["session_id"] for event in starts}, "the session of whoami is not in the audit")
        stand.wait_until("the kube.request events of alice", lambda: len(kit.requests_of(stand, marker, "alice")) >= 4, 30, interval=1)
        requests = kit.requests_of(stand, marker, "alice")
        by_resource = {(event["fields"]["verb"], event["fields"]["resource"]): event["fields"] for event in requests}
        step.expect(by_resource.get(("list", "pods"), {}).get("status") == 200, str(sorted(by_resource)))
        step.expect(by_resource.get(("list", "nodes"), {}).get("status") == 200, str(sorted(by_resource)))
        step.expect(by_resource.get(("list", "secrets"), {}).get("status") == 403, str(by_resource.get(("list", "secrets"))))
        allowed = {"verb", "api_group", "api_version", "resource", "subresource", "namespace", "name", "status", "duration_ms", "observed_at"}
        step.expect(all(set(event["fields"]) <= allowed for event in requests), str([sorted(set(e["fields"]) - allowed) for e in requests]))
        trail = json.dumps(audit.after(stand.audit_events(), marker))
        for forbidden in ("Bearer ", "authorization", "Authorization", "Impersonate-", "BEGIN CERTIFICATE"):
            step.expect(forbidden not in trail, "{!r} is in the audit trail".format(forbidden))


def refusals(stand, report, kube, state):
    marker = stand.marker()
    bob = stand.certs["bob"]["principal"]
    carol = stand.certs["carol"]["principal"]

    with report.step("bob has no role: every request is refused and nothing of the API server reaches him") as step:
        shown = kit.kubectl(stand, "bob", ["get", "--raw", "/api/v1/namespaces"], timeout=60, request_timeout=5)
        step.expect(not shown.ok and shown.out.strip() == "", shown.text())
        step.note(shown.err.strip().splitlines()[-1][:300] if shown.err.strip() else "no stderr")
        state["bob_refusal"] = shown.err

    with report.step("audit: the refusal of bob is recorded and no kube session of bob exists") as step:
        events = audit.after(stand.audit_events(), marker)
        mine = audit.by_actor(events, bob)
        step.note(str(audit.kinds(mine)))
        step.expect(not [event for event in mine if event["type"].startswith("kube.")], audit.kinds(mine))
        denials = [event for event in mine if event["type"].startswith("authz.") and event["fields"].get("kind") == "kube"]
        step.expect(denials, "no authz event of kind kube with the actor bob: {}".format(audit.kinds(mine)))

    with report.step("carol sees only what her own group allows in the cluster") as step:
        own = kit.kubectl(stand, "carol", ["get", "pods", "-n", kit.CAROL_NAMESPACE, "-o", "name"])
        step.expect(own.ok and "pod/other" in own.out, own.text())
        other = kit.kubectl(stand, "carol", ["get", "pods", "-n", kit.NAMESPACE])
        step.expect(not other.ok and "forbidden" in other.err and "carol@e2e.test" in other.err, other.text())
        nodes = kit.kubectl(stand, "carol", ["get", "nodes"])
        step.expect(not nodes.ok and "forbidden" in nodes.err, nodes.text())
        whoami = json.loads(kit.kubectl(stand, "carol", ["auth", "whoami", "-o", "json"]).out)["status"]["userInfo"]
        step.expect(whoami["username"] == "carol@e2e.test" and "e2e-carol" in whoami["groups"], str(whoami))
        step.expect("e2e-viewers" not in whoami["groups"] and "e2e-operators" not in whoami["groups"], str(whoami))
        sessions = [event for event in kit.events(stand, marker, "kube.session.start") if event["actor"] == carol]
        step.expect(sessions and sessions[-1]["fields"]["groups"] == "e2e-carol", str([event["fields"] for event in sessions]))


def cleanup(stand, report, kube, failed):
    if stand.keep:
        return
    if failed and kube.started:
        kube.collect_diagnostics(stand.log_dir)
    with report.step("cleanup: the policy file, the edge, the chart, the k3s stand and its images are removed") as step:
        services.drop_policy(stand, kit.POLICY_FILE)
        services.drop_policy(stand, kit.DENY_FILE)
        stand.on_node("node-a", ["rm", "-rf", "/tmp/kube-state", "/tmp/kube-join-token"])
        removed = engine.engine("rm", "--force", container("edge-kube"))
        step.expect(removed.ok or "no such" in removed.text().lower(), removed.text())
        kube.down()
