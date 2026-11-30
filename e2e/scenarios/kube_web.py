import json

from stand import webdrive
from stand.layout import KUBE_CLUSTER

from . import kube_kit as kit, kube_web_kit as wk, kube_web_ops as ops, kube_web_refuse as refuse, kube_web_term as term

LISTED_NAMESPACES = {kit.NAMESPACE, kit.CAROL_NAMESPACE, "jaunt", "default", "kube-system"}
DENIED_SHAPE = {"error", "ref"}


def run(stand, report, kube, state):
    web = wk.Web(stand, kube)
    state["web"] = web
    base = report.failed()
    try:
        setup(stand, report, kube, web)
        if report.failed() > base:
            return
        clusters(stand, report, web)
        namespaces(stand, report, web)
        pods(stand, report, web)
        term.run_terminals(stand, report, kube, web)
        refuse.run(stand, report, web)
        ops.run_revocation(stand, report, web)
        ops.run_limits(stand, report, web)
        ops.run_hygiene(stand, report, kube, web)
    finally:
        web.stop()


def setup(stand, report, kube, web):
    with report.step("the console client is installed, the people sign in to the web console and the pods for the web part are applied") as step:
        webdrive.install(stand)
        kube.apply(wk.workload_text(web))
        kube.admin_ok("wait", "--for=condition=Ready", "pod/{}".format(wk.ENV_POD), "pod/{}".format(wk.TWIN_POD), "-n", kit.NAMESPACE, "--timeout=180s", timeout=200)
        for name in ("alice", "alice-2", "bob", "carol", "dave"):
            web.sign_in(name)
        for name in ("alice", "bob", "carol", "dave"):
            step.expect(web.user_id(name) == stand.certs[name]["principal"],
                        "{} signs in to the console as user {} but the certificate of {} names {}".format(name, web.user_id(name), name, stand.certs[name]["principal"]))
        step.expect(web.user_id("alice-2") == web.user_id("alice"),
                    "the second session of alice belongs to user {}, the first to {}".format(web.user_id("alice-2"), web.user_id("alice")))
        step.expect(web.sessions["alice"]["csrf"] != web.sessions["alice-2"]["csrf"], "the two sessions of alice have the same CSRF token")
        shown = kube.admin_ok("-n", kit.NAMESPACE, "get", "pod", wk.ENV_POD, "-o", "json")
        pod = json.loads(shown)
        envs = {entry["name"]: entry.get("value") for entry in pod["spec"]["containers"][0]["env"]}
        step.expect(envs.get("WEB_ENV_MARKER") == web.env_marker, "the marker is not in the env of the pod: the absence checks would prove nothing")
        step.expect(pod["metadata"]["annotations"].get("e2e.test/marker") == web.note_marker, "the marker is not in the annotations of the pod")


def clusters(stand, report, web):
    marker = stand.marker()
    people = {name: web.user_id(name) for name in ("alice", "bob", "carol", "dave")}
    with report.step("GET /v1/web/kube/clusters: alice and dave see the cluster with their Kubernetes user and the recording, carol too, bob sees none") as step:
        shown = {name: web.browser(name).get("/v1/web/kube/clusters") for name in people}
        for name, answer in shown.items():
            step.expect(answer["status"] == 200 and isinstance(answer["body"], list), "{}: {}".format(name, str(answer)[:300]))
        for name, recording in (("alice", "output"), ("dave", "full")):
            entries = shown[name]["body"]
            step.expect(len(entries) == 1, "{} sees {}".format(name, entries))
            entry = entries[0]
            step.expect(set(entry) == {"cluster", "labels", "connected", "users", "recording"}, str(entry))
            step.expect(entry["cluster"] == KUBE_CLUSTER and entry["labels"] == {"env": "stand"} and entry["connected"] is True, str(entry))
            step.expect(entry["users"] == ["{}@e2e.test".format(name)] and entry["recording"] == recording, str(entry))
        carol = shown["carol"]["body"]
        step.expect(len(carol) == 1 and carol[0]["users"] == ["carol@e2e.test"] and carol[0]["recording"] == "output", str(carol))
        step.expect(shown["bob"]["body"] == [], "bob sees {}".format(shown["bob"]["body"]))
        anonymous = web.browser("alice").get("/v1/web/kube/clusters", cookies=False)
        step.expect(anonymous["status"] == 401, "without a session the answer is {}".format(anonymous["status"]))
        web.windows["clusters"] = marker


def namespaces(stand, report, web):
    alice = web.user_id("alice")
    marker = stand.marker()
    web.windows["namespaces"] = marker
    with report.step("POST /v1/web/kube/namespaces: alice gets the namespaces her RBAC allows and exec_supported, carol (no list on namespaces) gets null") as step:
        answer = web.browser("alice").post("/v1/web/kube/namespaces", {"cluster": KUBE_CLUSTER})
        body = answer["body"]
        step.expect(answer["status"] == 200 and body, str(answer)[:300])
        step.expect(set(body) == {"exec_supported", "namespaces", "truncated"}, str(body)[:300])
        step.expect(body["exec_supported"] is True and body["truncated"] is False, str(body)[:300])
        step.expect(body["namespaces"] == sorted(body["namespaces"]) and LISTED_NAMESPACES <= set(body["namespaces"]), str(body["namespaces"]))
        issued = wk.wait_user_events(stand, marker, "cert.x509.issued", alice, 1, origin="web")
        step.expect(len(issued) == 1 and issued[0]["fields"]["serial"] != issued[0]["fields"]["parent_serial"], str([event["fields"] for event in issued]))
        carol = web.browser("carol").post("/v1/web/kube/namespaces", {"cluster": KUBE_CLUSTER})
        step.expect(carol["status"] == 200 and carol["body"]["namespaces"] is None and carol["body"]["exec_supported"] is True, str(carol)[:300])
        step.expect(carol["body"]["truncated"] is False, str(carol["body"]))
        mine = [row for row in wk.web_sessions(stand) if row["user_id"] == alice and row["kind"] == "kube"]
        step.expect(mine, "no Kubernetes session with origin web for alice: {}".format(wk.web_sessions(stand)[:3]))

    with report.step("audit: listing the clusters connected nothing, listing the namespaces issued certificates and opened sessions with origin web") as step:
        first, second = web.windows["clusters"], web.windows["namespaces"]
        quiet = (first, second)
        before = wk.within(wk.events_of(stand, first, "cert.x509.issued", origin="web") + wk.events_of(stand, first, "kube.session.start"), quiet)
        kit.wait_events(stand, second, "kube.session.start", 1)
        issued = wk.events_of(stand, second, "cert.x509.issued", origin="web")
        started = wk.events_of(stand, second, "kube.session.start")
        step.expect(not before, "listing the clusters connected: {}".format([event["type"] for event in before]))
        step.expect(issued and started, "listing the namespaces: {} certificates, {} sessions".format(len(issued), len(started)))

    with report.step("an unknown cluster and a cluster bob may not reach answer 403 denied with the same shape, and no certificate is issued for either") as step:
        marker = stand.marker()
        control = web.browser("carol").post("/v1/web/kube/pods", {"cluster": KUBE_CLUSTER, "namespace": kit.CAROL_NAMESPACE})
        step.expect(control["status"] == 200, str(control)[:300])
        wk.wait_user_events(stand, marker, "cert.x509.issued", web.user_id("carol"), 1, origin="web")
        wk.wait_user_events(stand, marker, "kube.session.start", web.user_id("carol"), 1)
        bob = web.browser("bob")
        forbidden = bob.post("/v1/web/kube/namespaces", {"cluster": KUBE_CLUSTER})
        unknown = bob.post("/v1/web/kube/namespaces", {"cluster": "nosuch"})
        for answer in (forbidden, unknown):
            step.expect(answer["status"] == 403 and answer["body"]["error"] == "denied", str(answer)[:300])
        step.expect(set(forbidden["body"]) == set(unknown["body"]) == DENIED_SHAPE, "{} {}".format(forbidden["body"], unknown["body"]))
        step.expect(len(forbidden["text"]) == len(unknown["text"]), "the two refusals differ in length: {} {}".format(forbidden["text"], unknown["text"]))
        reasons = []
        for answer in (forbidden, unknown):
            event = wk.denial_of(stand, answer["body"]["ref"])
            reasons.append(event["fields"]["reason"])
            step.expect(event["type"] == "terminal.kube.denied" and event["actor"] == web.user_id("bob") and event["fields"]["phase"] == "list", str(event))
        step.note("the audit reasons of the two refusals: {}".format(reasons))
        stranger = web.browser("alice").post("/v1/web/kube/namespaces", {"cluster": KUBE_CLUSTER, "user": "mallory@e2e.test"})
        step.expect(stranger["status"] == 403 and stranger["body"]["error"] == "denied", str(stranger)[:300])
        issued = wk.events_of(stand, marker, "cert.x509.issued", origin="web")
        started = wk.events_of(stand, marker, "kube.session.start")
        step.expect(len(issued) == 1 and issued[0]["actor"] == web.user_id("carol"), "certificates since the control: {}".format([event["actor"] for event in issued]))
        step.expect(len(started) == 1 and started[0]["actor"] == web.user_id("carol"), "sessions since the control: {}".format([event["actor"] for event in started]))


def pods(stand, report, web):
    with report.step("POST /v1/web/kube/pods: pods and containers with running, and nothing of the pod spec in any answer") as step:
        answer = web.browser("alice").post("/v1/web/kube/pods", {"cluster": KUBE_CLUSTER, "namespace": kit.NAMESPACE})
        body = answer["body"]
        step.expect(answer["status"] == 200 and body and set(body) == {"pods", "truncated"} and body["truncated"] is False, str(answer)[:300])
        names = [pod["name"] for pod in body["pods"]]
        step.expect(names == sorted(names) and {kit.POD, kit.QUIET_POD, wk.ENV_POD, wk.TWIN_POD} <= set(names), str(names))
        by_name = {pod["name"]: pod for pod in body["pods"]}
        step.expect(by_name[wk.ENV_POD] == {"name": wk.ENV_POD, "containers": [{"name": wk.MAIN, "running": True}]}, str(by_name[wk.ENV_POD]))
        step.expect(by_name[wk.TWIN_POD]["containers"] == [{"name": "a", "running": True}, {"name": "b", "running": True}], str(by_name[wk.TWIN_POD]))
        step.expect(all(set(pod) == {"name", "containers"} for pod in body["pods"]), str(body["pods"])[:300])
        step.expect(all(set(entry) == {"name", "running"} for pod in body["pods"] for entry in pod["containers"]), str(body["pods"])[:300])
        for hidden in (web.env_marker, web.note_marker, "WEB_ENV_MARKER", "annotations"):
            step.expect(hidden not in answer["text"], "{!r} is in the answer".format(hidden))
        other = web.browser("alice").post("/v1/web/kube/pods", {"cluster": KUBE_CLUSTER, "namespace": kit.CAROL_NAMESPACE})
        step.expect(other["status"] == 200 and [pod["name"] for pod in other["body"]["pods"]] == ["other"], str(other)[:300])

    with report.step("carol lists the pods of her own namespace and gets null for the namespace her RBAC does not give") as step:
        own = web.browser("carol").post("/v1/web/kube/pods", {"cluster": KUBE_CLUSTER, "namespace": kit.CAROL_NAMESPACE})
        step.expect(own["status"] == 200 and [pod["name"] for pod in own["body"]["pods"]] == ["other"], str(own)[:300])
        foreign = web.browser("carol").post("/v1/web/kube/pods", {"cluster": KUBE_CLUSTER, "namespace": kit.NAMESPACE})
        step.expect(foreign["status"] == 200 and foreign["body"]["pods"] is None and foreign["body"]["truncated"] is False, str(foreign)[:300])
