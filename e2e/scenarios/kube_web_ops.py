import json
import time

from stand import audit, engine, recordings
from stand.layout import container
from stand.stand import SECRET_PATTERNS

from . import kube_kit as kit, kube_web_kit as wk

REVOKE_DEADLINE_SECS = 10.0
REVOKE_TARGET_SECS = 5.0
MAX_TERMINALS = 4
SLOT_SECS = 30
MAX_RATE_RETRIES = 20
MAX_RATE_WAIT_SECS = 40.0
CLOSED_CODE_REVOKED = 4001


def alive(step, browser, label, word):
    browser.call("send", label=label, text="echo {}-$((20+22))\n".format(word))
    found = browser.call("wait", label=label, text="{}-42".format(word), fresh=True, timeout=30, limit=45)
    step.expect(found["found"], "{} does not answer:\n{}".format(label, found["output"][-300:]))


def run_revocation(stand, report, web):
    alice = web.user_id("alice")
    ba, bd = web.browser("alice"), web.browser("dave")
    state = {}
    with report.step("revoking alice closes her open web terminal with 4001 within {:.0f} s, the terminal of dave stays, new tickets of alice are refused".format(REVOKE_DEADLINE_SECS)) as step:
        marker = stand.marker()
        state["marker"] = marker
        _, ready_a = wk.open_terminal(step, web, "alice", "rev-alice", wk.target())
        _, ready_d = wk.open_terminal(step, web, "dave", "rev-dave", wk.target())
        alive(step, ba, "rev-alice", "before-a")
        alive(step, bd, "rev-dave", "before-d")
        started = time.monotonic()
        status, body = stand.api("POST", "/v1/admin/revocations", {"kind": "user", "subject": alice, "reason": "e2e web kube revoke"})
        returned = time.monotonic()
        step.expect(status in (200, 201) and body, "the revocation answered {} {}".format(status, body))
        state["revocation"] = body["revocation"]["id"]
        found = ba.wait_event("rev-alice", "closed", 30, since=started)
        step.expect(found, "the terminal of alice is still open 30 s after the revocation: {}".format(ba.messages("rev-alice")[-3:]))
        elapsed = found[0] - started
        step.note("MEASURED: the terminal of alice closed {:.2f} s after the revocation call started, {:.2f} s after it returned; the design says {:.0f} s ({})".format(
            elapsed, found[0] - returned, REVOKE_TARGET_SECS, "that holds" if elapsed <= REVOKE_TARGET_SECS else "that does not hold"))
        step.expect(found[1]["code"] == CLOSED_CODE_REVOKED, "closed with {}".format(found[1]))
        step.expect(elapsed <= REVOKE_DEADLINE_SECS, "the terminal needed {:.2f} s".format(elapsed))
        errors = [message for message in ba.messages("rev-alice") if message["t"] == "error"]
        step.expect(len(errors) == 1 and errors[0]["code"] == "revoked", str(ba.messages("rev-alice")[-3:]))
        step.expect(bd.closed("rev-dave") is None, "the terminal of dave closed with the revocation of alice")
        alive(step, bd, "rev-dave", "after-d")
        refused = ba.ticket(wk.target())
        step.note("a ticket of alice while she is revoked: {} {}".format(refused["status"], refused["text"][:120]))
        step.expect(refused["status"] == 401 and refused["body"] == {"error": "unauthorized"}, str(refused)[:300])
        state["parents"] = (ready_a["session_id"], ready_d["session_id"])

    with report.step("audit: the revocation, the closed terminal with reason revoked and the Kubernetes session of alice that ended, and nothing for dave") as step:
        marker = state["marker"]
        created = kit.wait_events(stand, marker, "revoke.created", 1, where=lambda event: event["fields"].get("subject") == alice)
        step.expect(len(created) == 1, str(created))
        closed = wk.session_events(stand, marker, "terminal.kube.closed", state["parents"][0])
        step.expect(len(closed) == 1 and closed[0]["fields"]["reason"] == "revoked" and closed[0]["actor"] == alice, str(closed))
        try:
            gap = wk.seconds(closed[0]["time"]) - wk.seconds(created[0]["time"])
            step.note("on the server clock terminal.kube.closed is {:.2f} s after revoke.created".format(gap))
        except (ValueError, KeyError, TypeError):
            step.note("the audit times could not be compared: {} {}".format(created[0].get("time"), closed[0].get("time")))
        ended = wk.session_events(stand, marker, "kube.session.end", state["parents"][0], timeout=60)
        row = recordings.session_detail(stand, state["parents"][0])
        step.note("the Kubernetes session of alice ended with reason {} (agent event) and is {} with end reason {} in the session list".format(
            ended[0]["fields"].get("reason"), row["state"], row["end_reason"]))
        step.expect(not wk.session_events_now(stand, marker, "terminal.kube.closed", state["parents"][1]), "the terminal of dave was audited as closed")
        wk.finish_terminal(step, bd, "rev-dave", 0)
        step.expect(ba.call("state", label="rev-alice")["violations"] == [], "the terminal broke the frame rules")

    with report.step("lifting the revocation and a new sign-in give alice her access back") as step:
        status, body = stand.api("DELETE", "/v1/admin/revocations/{}".format(state["revocation"]))
        step.expect(status in (200, 204), "delete answered {} {}".format(status, body))
        signed, output, browser = stand.login("alice")
        step.expect(signed == 0, "jaunt login: {}\nbrowser: {}".format(output, browser.text()))
        stand.certs["alice"] = stand.certificate_info("alice")
        fresh = web.sign_in("alice-3", "alice")
        listed = fresh.get("/v1/web/kube/clusters")
        step.expect(listed["status"] == 200 and len(listed["body"]) == 1, str(listed)[:300])


def run_limits(stand, report, web):
    dave = web.browser("dave")
    user = web.user_id("dave")
    with report.step("limits: four terminals of one user are open, the fifth ticket is refused with limit, a ticket taken earlier is refused at connect, and closing one frees a place") as step:
        marker = stand.marker()
        for index in range(MAX_TERMINALS - 1):
            wk.open_terminal(step, web, "dave", "limit-{}".format(index), wk.target())
        spare = dave.ticket(wk.target())
        spare_at = time.monotonic()
        step.expect(spare["status"] == 200, str(spare)[:300])
        web.tickets.append(spare["body"]["ticket"])
        wk.open_terminal(step, web, "dave", "limit-{}".format(MAX_TERMINALS - 1), wk.target())
        fifth = dave.ticket(wk.target())
        step.expect(fifth["status"] == 429 and fifth["body"]["error"] == "limit", str(fifth)[:300])
        step.expect(fifth["body"]["open"] == MAX_TERMINALS and fifth["body"]["max"] == MAX_TERMINALS and fifth["body"]["ref"], str(fifth["body"]))
        late = dave.open("limit-late", wk.target(), spare["body"]["ticket"])
        step.expect(time.monotonic() - spare_at < wk.TICKET_TTL_SECS - 5, "the ticket taken earlier was used {:.1f} s after it was minted".format(time.monotonic() - spare_at))
        step.expect(late["status"] == 101, "the connect answered {}".format(late["status_line"]))
        closed = dave.wait_event("limit-late", "closed", wk.CLOSE_SECS)
        errors = [message for message in dave.messages("limit-late") if message["t"] == "error"]
        step.expect(closed and closed[1]["code"] == 1008 and len(errors) == 1 and errors[0]["code"] == "limit", str(dave.messages("limit-late")))
        step.expect(not any(message["t"] == "ready" for message in dave.messages("limit-late")), "the fifth terminal became ready")
        for reference in (fifth["body"]["ref"], errors[0].get("ref")):
            step.expect(reference, "a limit refusal carries no reference: {} {}".format(fifth["body"], errors))
            event = wk.denial_of(stand, reference)
            step.expect(event["type"] == "terminal.kube.denied" and event["fields"]["reason"] == "limit" and event["actor"] == user, str(event))
        first = dave.call("close", label="limit-0")
        step.expect(first["ended"], "the server did not end the connection after the close of limit-0")
        step.note("after the close frame of the browser the server {}".format("answered with a close frame" if first["echoed"] else "dropped the connection without a close frame"))
        held = {}

        def freed():
            held["answer"] = dave.ticket(wk.target())
            return held["answer"]["status"] == 200

        stand.wait_until("a place to be freed by closing a terminal", freed, SLOT_SECS, interval=1)
        web.tickets.append(held["answer"]["body"]["ticket"])
        for index in range(1, MAX_TERMINALS):
            step.expect(dave.call("close", label="limit-{}".format(index))["ended"], "the server did not end the connection after the close of limit-{}".format(index))
        step.note("there is no SSH web terminal step in the Kubernetes stand: the four terminals are all Kubernetes ones")
        parents = [message["session_id"] for index in range(MAX_TERMINALS) for message in dave.messages("limit-{}".format(index)) if message["t"] == "ready"]
        step.expect(len(parents) == MAX_TERMINALS, str(parents))
        for parent in parents:
            closed_events = wk.session_events(stand, marker, "terminal.kube.closed", parent)
            step.expect(closed_events[0]["fields"]["reason"] == "client_closed", str(closed_events[0]["fields"]))


def jar_values(stand, web):
    values = []
    for name, session in web.sessions.items():
        text = stand.on_client(["cat", session["jar"]]).out
        for line in text.splitlines():
            parts = line.split("\t")
            if len(parts) == 7:
                values.append(parts[6])
        values.append(session["csrf"])
    return values


def run_hygiene(stand, report, kube, web):
    with report.step("hygiene: markers, tickets, cookies and CSRF tokens are in no audit event and no log, and every source holds the sessions of this part") as step:
        events = stand.audit_events()
        logged = engine.engine("logs", container("jauntd"))
        texts = {
            "audit trail": json.dumps(events),
            "jauntd log": logged.out + logged.err,
            "agent log": kube.agent_log(tail=-1),
        }
        opened = {event["session_id"] for event in audit.of_type(events, "terminal.kube.opened")}
        step.expect(set(web.parents) <= opened and len(web.parents) >= 10, "terminal.kube.opened is missing sessions: {} of {}".format(len(opened & set(web.parents)), len(web.parents)))
        for session_id in web.parents:
            step.expect(session_id in texts["jauntd log"], "the jauntd log does not hold the session {}".format(session_id))
        children = sorted(row["id"] for row in wk.web_sessions(stand) if row.get("parent_session_id") in set(web.parents))
        step.expect(len(children) == len(web.parents) and set(web.children) <= set(children), "child sessions {} of {} terminals".format(len(children), len(web.parents)))
        for child in children:
            step.expect(child in texts["jauntd log"], "the jauntd log does not hold the child session {}".format(child))

        def stored():
            texts["agent log"] = kube.agent_log(tail=-1)
            return all(child in texts["agent log"] for child in children)

        stand.wait_until("the agent log to hold the recording of every child session", stored, 60, interval=2)
        for run in web.runs.values():
            detail, events_of_cast = wk.read_cast(stand, run["child"], "hygiene-web.cast")
            output, typed_in = wk.cast_output(events_of_cast)
            step.expect(run["typed"] in output, "the typed marker is not in the cast of a terminal: the absence checks would prove nothing")
            step.expect((run["secret"] in typed_in) == run["input"], "the hidden line and the grant of recordInput disagree")
        values = jar_values(stand, web)
        tickets = list(web.tickets)
        step.expect(len(tickets) >= 12 and all(len(ticket) == 43 for ticket in tickets), "tickets: {}".format(len(tickets)))
        step.expect(len(values) >= 8 and all(len(value) >= 20 for value in values), "cookie and CSRF values: {}".format([len(value) for value in values]))
        collected = "\n".join(web.collected())
        for ticket in tickets:
            step.expect(ticket in collected, "a ticket is not in the answers the client saw: the scan would prove nothing")
        for value in values:
            step.expect(value not in collected, "a cookie or CSRF value is in an answer of the server")
        for marker in (web.env_marker, web.note_marker, "WEB_ENV_MARKER"):
            step.expect(marker not in collected, "{} is in an answer or a message of the terminal".format(marker[:8]))
        needles = web.typed + web.secrets + tickets + values + [web.env_marker, web.note_marker, "WEB_ENV_MARKER"]
        for name, text in texts.items():
            for needle in needles:
                step.expect(needle not in text, "a value of {} characters is in the {}".format(len(needle), name))
            for pattern in SECRET_PATTERNS:
                step.expect(not pattern.search(text), "{} matches a secret pattern in the {}".format(pattern.pattern[:30], name))
            for forbidden in ("Impersonate-User", "Impersonate-Group", "Authorization:", "jaunt-ticket."):
                step.expect(forbidden not in text, "{} is in the {}".format(forbidden, name))
        retries, waited = web.rate_waits()
        step.note("the console's request limit made the client wait {} times, {:.1f} s in all".format(retries, waited))
        step.expect(retries <= MAX_RATE_RETRIES and waited <= MAX_RATE_WAIT_SECS,
                    "the client waited {} times, {:.1f} s: the limit of the console is tighter than this run was written for".format(retries, waited))
        step.note("scanned {} bytes of audit trail, {} of jauntd log, {} of agent log".format(*(len(texts[name]) for name in ("audit trail", "jauntd log", "agent log"))))
