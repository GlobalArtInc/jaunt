import re
import time
import uuid

from stand import audit, engine
from stand.engine import Streaming
from stand.layout import container

from . import kube_kit as kit

QUIET_SECS = 95
END_DEADLINE_SECS = 10
END_TARGET_SECS = 5


def stream(stand, user, argv):
    return Streaming(engine.exec_argv(container("client"), argv, user=user, env=stand.user_env(user)))


def start_quiet_streams(stand, report, state):
    with report.step("dave opens kubectl logs -f on a quiet pod and kubectl get -w, both stay open while the other checks run") as step:
        logs = stream(stand, "dave", ["kubectl", "logs", "-f", "-n", kit.NAMESPACE, kit.QUIET_POD])
        watch = stream(stand, "dave", ["kubectl", "get", "pods", "-n", kit.NAMESPACE, "-w", "-o", "name"])
        step.expect(logs.wait_for_text("first-line", 60), "no first line:\n" + logs.output())
        step.expect(watch.wait_for_text("pod/{}".format(kit.QUIET_POD), 60), "the watch listed nothing:\n" + watch.output())
        state["quiet"] = {"logs": logs, "watch": watch, "since": time.monotonic(), "marker": stand.marker()}


def finish_quiet_streams(stand, report, kube, state):
    quiet = state["quiet"]
    with report.step("after at least {} s of silence both streams are still open and deliver what is written later".format(QUIET_SECS)) as step:
        wait = quiet["since"] + QUIET_SECS - time.monotonic()
        if wait > 0:
            step.note("the remaining quiet time was {:.0f} s".format(wait))
        stand.wait_until("the quiet time", lambda: time.monotonic() >= quiet["since"] + QUIET_SECS, QUIET_SECS + 5, interval=1)
        step.expect(quiet["logs"].running() and quiet["watch"].running(), "a stream ended: logs {} watch {}".format(quiet["logs"].output(), quiet["watch"].output()))
        line = "late-{}".format(uuid.uuid4().hex)
        written = kube.admin("-n", kit.NAMESPACE, "exec", kit.QUIET_POD, "--", "sh", "-c", "echo {} > /proc/1/fd/1".format(line))
        step.expect(written.ok, written.text())
        before = quiet["watch"].output().count("pod/{}".format(kit.QUIET_POD))
        kube.admin_ok("-n", kit.NAMESPACE, "label", "pod", kit.QUIET_POD, "tick={}".format(uuid.uuid4().hex[:8]), "--overwrite")
        step.expect(quiet["logs"].wait_for_text(line, 15), "the late line did not arrive:\n" + quiet["logs"].output())
        stand.wait_until("the watch to report the change", lambda: quiet["watch"].output().count("pod/{}".format(kit.QUIET_POD)) > before, 15, interval=0.5)
        step.note("both streams were open {:.0f} s".format(time.monotonic() - quiet["since"]))
        stand.on_client(["pkill", "-TERM", "-u", "dave", "-f", "kubectl (logs|get)"], user="dave")
        quiet["logs"].finish(15)
        quiet["watch"].finish(15)


def run_revocation(stand, report, state):
    carol = stand.certs["carol"]["principal"]
    marker = stand.marker()
    with report.step("revoking carol ends her open watch within {} s and new requests fail".format(END_DEADLINE_SECS)) as step:
        watch = stream(stand, "carol", ["kubectl", "get", "pods", "-n", kit.CAROL_NAMESPACE, "-w", "-o", "name"])
        step.expect(watch.wait_for_text("pod/other", 60), "the watch listed nothing:\n" + watch.output())
        started = time.monotonic()
        revoked = stand.jauntd("revoke", "user", carol, "--reason", "e2e kube revoke")
        returned = time.monotonic()
        step.expect(revoked.ok, revoked.text())
        found = re.search(r"\(revocation (\S+)\)", revoked.out)
        step.expect(found, revoked.text())
        state["carol_revocation"] = found.group(1)
        deadline = started + 30
        while watch.running() and time.monotonic() < deadline:
            time.sleep(0.05)
        ended = time.monotonic()
        step.note("the watch ended {:.2f} s after the revocation call started, {:.2f} s after it returned".format(ended - started, ended - returned))
        step.expect(not watch.running(), "the watch is still open 30 s after the revocation")
        step.expect(ended - started <= END_DEADLINE_SECS, "the watch needed {:.2f} s".format(ended - started))
        state["revocation_secs"] = ended - started
        watch.finish(5)
        refused = kit.kubectl(stand, "carol", ["get", "pods", "-n", kit.CAROL_NAMESPACE], timeout=40)
        step.expect(not refused.ok and "other" not in refused.out, refused.text())

    with report.step("audit: the revocation is recorded and the Kubernetes session of carol ends after it") as step:
        events = audit.after(stand.audit_events(), marker)
        created = [event for event in audit.of_type(events, "revoke.created") if event["fields"].get("subject") == carol]
        step.expect(len(created) == 1, "revoke.created events: {}".format(len(created)))
        ends = [event for event in audit.by_actor(audit.of_type(events, "kube.session.end"), carol)
                if (event["time"], event["id"]) > (created[0]["time"], created[0]["id"])]
        step.expect(ends, "no kube.session.end for carol after the revocation: {}".format(audit.kinds(audit.by_actor(events, carol))))
        step.note("kube.session.end reasons: {}".format([event["fields"].get("reason") for event in ends]))

    with report.step("lifting the revocation and a new sign-in give carol her access back") as step:
        removed = stand.jauntd("revocations", "rm", state["carol_revocation"])
        step.expect(removed.ok, removed.text())
        status, output, browser = stand.login("carol")
        step.expect(status == 0, output)
        stand.certs["carol"] = stand.certificate_info("carol")
        shown = kit.kubectl(stand, "carol", ["get", "pods", "-n", kit.CAROL_NAMESPACE, "-o", "name"])
        step.expect(shown.ok and "pod/other" in shown.out, shown.text())
