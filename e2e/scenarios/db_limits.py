import time

from stand import db, services

from . import db_kit as kit

REFUSED_STARTS = {
    "garbage first bytes": [{"op": "send", "hex": "ffffffff474554202f20485454502f312e300d0a0d0a"}, {"op": "read", "timeout": 10}],
    "an oversized startup packet": [{"op": "padded_startup", "length": 65536, "timeout": 20}],
    "a replication startup": [{"op": "startup", "user": "app", "database": "shop", "params": {"replication": "database"}, "timeout": 20}],
}
EXPECTED_REFUSAL = {
    "garbage first bytes": "not valid PostgreSQL protocol 3",
    "an oversized startup packet": "not valid PostgreSQL protocol 3",
    "a replication startup": "replication connections are refused",
}


def db_session_starts(stand):
    return len(stand.audit_events(type="db.session.start"))


def settled(stand, step, database, expected, what):
    def reached():
        return len(database.agent_lines("received")) >= expected[0] and db_session_starts(stand) >= expected[1]

    stand.wait_until("the database log and the trail to show {}".format(what), reached, 30, interval=1)
    seen = (len(database.agent_lines("received")), db_session_starts(stand))
    step.expect(seen == expected, "{} must show in the database log and the trail as {}, they show {}".format(what, expected, seen))
    return seen


def hygiene(stand, report, database, state):
    port = state["proxies"]["tcp"].port
    conn = state["proxies"][kit.FULL].conninfo("app", "shop")
    with report.step("garbage, an oversized startup packet and a replication startup are refused and never reach the database; the agent serves on") as step:
        before = (len(database.agent_lines("received")), db_session_starts(stand))
        legit = db.psql(stand, "alice", conn, "-c", "select 1")
        step.expect(legit.ok, legit.text())
        control = settled(stand, step, database, (before[0] + 1, before[1] + 1), "a normal connection")
        for name, ops in REFUSED_STARTS.items():
            answered = db.raw(stand, "alice", port, ops)
            seen = [message for result in answered for message in result.get("messages", [])]
            step.expect([message["type"] for message in seen] == ["E"] and answered[-1]["end"] == "eof", "{}: {}".format(name, answered))
            step.expect(seen[0]["fields"]["C"] == "08P01" and EXPECTED_REFUSAL[name] in seen[0]["fields"]["M"], "{}: {}".format(name, seen[0]))
            again = db.psql(stand, "alice", conn, "-c", "select 2")
            step.expect(again.ok and again.out.strip() == "2", "the agent stopped serving after {}: {}".format(name, again.text()))
        settled(stand, step, database, (control[0] + 3, control[1] + 3), "only the three normal connections")
        step.note("the replies of the agent: 08P01 for each of the three, then a normal session; the database log shows only the normal connections")


def switch_to(stand, state, wrong):
    stand.agent_config(kit.NODE, state["agent_base"].rstrip("\n") + "\n" + services.services_block(kit.declared(wrong_name=wrong)))
    reloads = kit.agent_logs(stand).count("agent.config.reloaded")
    db.reload_agent(stand, kit.NODE)
    stand.wait_until("the agent to reload its configuration", lambda: kit.agent_logs(stand).count("agent.config.reloaded") > reloads, 30, interval=1)


def waiting_revision(stand, before):
    waiting = services.wait_service(stand, kit.NODE, "postgres", kit.NAMED, "pending")
    requested = services.wait_events(stand, before, "service.requested", 1, name=kit.NAMED)
    return waiting, requested[-1]


def name_change_requested(stand, report, state):
    with report.step("a wrong tls.server_name on pgname waits for approval while the approved revision keeps serving; the admin approves the change") as step:
        proxy = state["proxies"][kit.NAMED]
        before = stand.marker()
        switch_to(stand, state, True)
        waiting, requested = waiting_revision(stand, before)
        step.expect(waiting["id"] != stand.service_ids[kit.NAMED], "the waiting revision has the id of the approved one")
        step.expect(requested["fields"].get("change") == "settings", str(requested["fields"]))
        working = db.psql(stand, "alice", proxy.conninfo("app", "shop"), "-c", "select 1")
        step.expect(working.ok and working.out.strip() == "1", "the approved revision stopped serving: {}".format(working.text()))
        step.expect("does not carry the expected name" not in kit.agent_logs(stand), "the refusal is already in the agent log: the check below would pass on old lines")
        approved = services.approve(stand, waiting["id"])
        step.expect(approved[0] == 200, "approving the change answered {}".format(approved))
        state["name_approved_at"] = time.monotonic()


def name_refused(stand, report, database, state):
    with report.step("with a certificate that does not carry tls.server_name the agent refuses the database; the user sees a refusal and the others still work") as step:
        proxy = state["proxies"][kit.NAMED]
        before = stand.marker()
        holder = {}

        def refused():
            holder["shown"] = db.psql(stand, "alice", proxy.conninfo("app", "shop"), "-c", "select 1")
            return not holder["shown"].ok

        stand.wait_until("pgname to be refused after the approval", refused, kit.SWITCH_DEADLINE_SECS, interval=3)
        step.note("pgname was refused when this step looked, {:.0f} s after the approval".format(time.monotonic() - state["name_approved_at"]))
        step.expect("not available" in holder["shown"].err, "the refusal does not say that the service is not available: {}".format(holder["shown"].text()))
        step.expect("does not carry the expected name" in kit.agent_logs(stand), "the agent log does not name the certificate problem")
        authorized = kit.expect_authorized_rises(step, stand, database, "alice", state["proxies"][kit.FULL].conninfo("app", "shop"))
        for _ in range(2):
            again = db.psql(stand, "alice", proxy.conninfo("app", "shop"), "-c", "select 1")
            step.expect(not again.ok, "pgname connected after the refusal: {}".format(again.text()))
        step.expect(len(database.agent_lines("authorized")) == authorized, "the database authorised a connection that the agent refused")
        ends = services.wait_events(stand, before, "session.service.end", 1, outcome="upstream_error")
        step.expect(ends[-1]["actor"] == stand.certs["alice"]["principal"], str(ends[-1]))
        other = db.psql(stand, "alice", state["proxies"][kit.FULL].conninfo("app", "shop"), "-c", "select 1")
        step.expect(other.ok and other.out.strip() == "1", "the other service stopped serving: {}".format(other.text()))


def name_restore_requested(stand, report, state):
    with report.step("the right name in the configuration waits for a new approval; the admin approves it") as step:
        before = stand.marker()
        switch_to(stand, state, False)
        waiting, requested = waiting_revision(stand, before)
        approved = services.approve(stand, waiting["id"])
        step.expect(approved[0] == 200, "approving the change answered {}".format(approved))
        state["name_restored_at"] = time.monotonic()


def name_served_again(stand, report, state):
    with report.step("pgname serves again once the agent has the approved right name") as step:
        db.wait_serving(stand, "alice", state["proxies"][kit.NAMED], "app", "shop", kit.SWITCH_DEADLINE_SECS)
        step.note("pgname served again {:.0f} s after the approval".format(time.monotonic() - state["name_restored_at"]))


def accounting(stand, report, state):
    with report.step("the sessions list shows db_user and db_name of every database session; none stays active and none leaks") as step:
        listed = {session["id"]: session for session in db.sessions(stand)}
        events = stand.audit_events(type="db.session.start")
        step.expect(len(events) >= 10, "db.session.start events: {}".format(len(events)))
        for event in events:
            session = listed.get(event["session_id"])
            step.expect(session is not None, "session {} is not in the list".format(event["session_id"]))
            step.expect((session["db_user"], session["db_name"], session["service"]) == (event["fields"]["db_user"], event["fields"]["db_name"], event["fields"]["service"]),
                        "the list says {} for {}".format(session, event["fields"]))
        ended = [session for session in listed.values() if session["state"] == "ended"]
        step.expect(ended and all(session["end_reason"] for session in ended), "ended sessions without a reason: {}".format([s["id"] for s in ended if not s["end_reason"]]))
        reasons = sorted({session["end_reason"] for session in ended})
        step.note("end reasons: {}".format(", ".join(reasons)))
        stand.wait_until("no session of a database stays active", lambda: not db.sessions(stand, "active"), 30, interval=1)
        started = time.monotonic()
        stand.wait_until("the sessions that never reached the database to be swept", lambda: not db.sessions(stand, "routed"), kit.SWEEP_DEADLINE_SECS, interval=5)
        step.note("sessions that were refused before they started were closed {:.0f} s after this step began".format(time.monotonic() - started))
        for session in db.sessions(stand):
            step.expect(session["state"] == "ended" and session["end_reason"], "an open or unexplained session: {}".format(session))

