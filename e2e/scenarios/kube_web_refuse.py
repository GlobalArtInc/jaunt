from . import kube_kit as kit, kube_web_kit as wk

FOREIGN_ORIGIN = "https://evil.example"
ABSENT_ORIGIN = None
CLOSE_POLICY = 1008
CLOSE_UNAVAILABLE = 1011


def expect_end(step, web, name, label, aim, code, close):
    browser = web.browser(name)
    ticket, _ = wk.open_terminal(step, web, name, label, aim, ready=False)
    found = browser.wait_event(label, "closed", wk.CLOSE_SECS)
    step.expect(found, "the terminal {} never closed: {}".format(label, browser.messages(label)))
    messages = browser.messages(label)
    errors = [message for message in messages if message["t"] == "error"]
    step.expect(len(errors) == 1 and errors[0]["code"] == code, "{}: {}".format(label, messages))
    step.expect(not any(message["t"] in ("ready", "exit") for message in messages), "{}: {}".format(label, messages))
    step.expect(found[1]["code"] == close, "{} closed with {}".format(label, found[1]))
    return errors[0]


def refused_at_connect(step, browser, label, aim, ticket, **fields):
    refused = browser.open(label, aim, ticket, **fields)
    step.expect(refused["status"] == 403, "the connect answered {}: {}".format(refused["status_line"], refused.get("text", "")[:200]))
    return refused


def run(stand, report, web):
    alice = web.browser("alice")
    with report.step("a foreign or a missing Origin is refused with 403 before any upgrade, and the same ticket then opens a terminal without a container name in a one-container pod") as step:
        marker = stand.marker()
        aim = wk.target(container=None)
        ticket = alice.ticket(aim)
        step.expect(ticket["status"] == 200, str(ticket)[:300])
        web.tickets.append(ticket["body"]["ticket"])
        for index, origin in enumerate((FOREIGN_ORIGIN, ABSENT_ORIGIN)):
            refused = refused_at_connect(step, alice, "origin-{}".format(index), aim, ticket["body"]["ticket"], origin=origin)
            step.expect(refused["body"] == {"error": "forbidden"}, str(refused)[:300])
            step.expect(not refused["headers"].get("sec-websocket-accept") and not refused["headers"].get("upgrade"), str(refused["headers"]))
        bogus = refused_at_connect(step, alice, "bogus", aim, "A" * 43)
        step.expect(bogus["body"]["error"] == "denied", str(bogus["body"]))
        denials = wk.wait_user_events(stand, marker, "terminal.kube.denied", web.user_id("alice"), 1)
        step.expect(len(denials) == 1 and denials[0]["fields"]["reason"] == "ticket_unknown", "the denials of alice: {}".format([event["fields"] for event in denials]))
        opened = alice.open("single", aim, ticket["body"]["ticket"])
        step.expect(opened["status"] == 101, "the ticket was spent by the refused connects: {}".format(str(opened)[:300]))
        found = alice.wait_event("single", "ready", wk.READY_SECS)
        step.expect(found, "no ready: {}".format(alice.messages("single")))
        web.parents.append(found[1]["message"]["session_id"])
        wk.finish_terminal(step, alice, "single", 0)
        opened_events = wk.session_events(stand, marker, "terminal.kube.opened", found[1]["message"]["session_id"])
        step.expect(len(opened_events) == 1 and not opened_events[0]["fields"].get("container"), str(opened_events))

    with report.step("a ticket of another web session of the same user is refused and still works for its own session") as step:
        marker = stand.marker()
        other = web.browser("alice-2")
        aim = wk.target(container=None)
        minted = other.ticket(aim)
        step.expect(minted["status"] == 200, str(minted)[:300])
        web.tickets.append(minted["body"]["ticket"])
        stolen = refused_at_connect(step, alice, "foreign", aim, minted["body"]["ticket"])
        step.expect(stolen["body"]["error"] == "denied" and stolen["body"]["ref"], str(stolen["body"]))
        foreign = wk.denial_of(stand, stolen["body"]["ref"])
        step.expect(foreign["fields"]["reason"] == "ticket_foreign" and foreign["actor"] == web.user_id("alice"), str(foreign["fields"]))
        own = other.open("own", aim, minted["body"]["ticket"])
        step.expect(own["status"] == 101, "the ticket does not work for the session that minted it: {}".format(str(own)[:300]))
        found = other.wait_event("own", "ready", wk.READY_SECS)
        step.expect(found, "no ready: {}".format(other.messages("own")))
        web.parents.append(found[1]["message"]["session_id"])
        wk.finish_terminal(step, other, "own", 0)

    with report.step("RBAC without pods/exec (cluster-admin kubectl confirms the rights) gives cluster_denied, a pod that does not exist gives not_found, and the audit trail has the reasons with the Kubernetes session") as step:
        marker = stand.marker()
        for namespace, wanted in ((kit.CAROL_NAMESPACE, "no"), (kit.NAMESPACE, "yes")):
            asked = web.kube.admin(
                "auth", "can-i", "create", "pods", "--subresource=exec", "-n", namespace, "--as", "alice@e2e.test", "--as-group", "e2e-operators", "--as-group", "e2e-viewers")
            step.expect(asked.out.strip() == wanted, "can alice exec in {}: {} {}".format(namespace, asked.out.strip(), asked.err.strip()[:200]))
        denied = expect_end(step, web, "alice", "rbac", wk.target(kit.CAROL_NAMESPACE, "other"), "cluster_denied", CLOSE_POLICY)
        missing = expect_end(step, web, "dave", "missing", wk.target(pod=wk.ABSENT), "not_found", CLOSE_POLICY)
        for error, name, pod, namespace in ((denied, "alice", "other", kit.CAROL_NAMESPACE), (missing, "dave", wk.ABSENT, kit.NAMESPACE)):
            step.expect(error.get("ref"), "no ref in {}".format(error))
            event = wk.denial_of(stand, error["ref"])
            step.expect(event["fields"]["reason"] == error["code"] and event["actor"] == web.user_id(name), str(event))
            step.expect(event["fields"]["pod"] == pod and event["fields"]["namespace"] == namespace and event["fields"]["cluster"] == "stand", str(event["fields"]))
            step.expect(event.get("session_id", "").startswith("k-"), "the denial carries no Kubernetes session: {}".format(event))
        step.expect(not wk.events_of(stand, marker, "terminal.kube.opened"), "a terminal that never became ready was audited as opened")

    with report.step("a pod with two containers and none named gives exec_failed, and the same pod works with a container named") as step:
        failed = expect_end(step, web, "dave", "twin-none", wk.target(pod=wk.TWIN_POD, container=None), "exec_failed", CLOSE_UNAVAILABLE)
        event = wk.denial_of(stand, failed["ref"])
        step.expect(event["fields"]["reason"] == "exec_failed" and event["fields"]["pod"] == wk.TWIN_POD, str(event["fields"]))
        step.expect("container" not in event["fields"] or not event["fields"]["container"], str(event["fields"]))
        dave = web.browser("dave")
        _, ready = wk.open_terminal(step, web, "dave", "twin-b", wk.target(pod=wk.TWIN_POD, container="b"))
        dave.call("send", label="twin-b", text="hostname; echo twin-$((20+22))\n")
        found = dave.call("wait", label="twin-b", text="twin-42", fresh=True, timeout=30, limit=45)
        step.expect(found["found"] and wk.TWIN_POD in found["output"], found["output"][-300:])
        wk.finish_terminal(step, dave, "twin-b", 0)
