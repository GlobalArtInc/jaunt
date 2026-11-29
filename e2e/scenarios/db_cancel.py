import re
import threading
import time

from stand import audit, db, services
from stand.layout import PG_HOST, PG_PORT
from stand.report import StepFailed

from . import db_kit as kit

CANCELLED = "canceling statement due to user request"
ACTIVE_SLEEP = "select count(*) from pg_stat_activity where application_name = '{}' and state = 'active' and query like 'select pg_sleep%'"
SESSIONS = "select count(*) from pg_stat_activity where application_name like '{}-%'"


def sleeping(database, app):
    return database.scalar(ACTIVE_SLEEP.format(app)) == "1"


def ctrl_c(stand, report, database, state):
    app = db.tag("e2e-cancel")
    marker = stand.marker()
    alive = db.tag("alive")
    with report.step("Ctrl-C in psql cancels a running statement through the agent within seconds and the session goes on") as step:
        session = db.interactive(stand, "alice", ["jaunt", "db", "connect", kit.FULL, "--user", "app", "--database", "shop"], env={"PGAPPNAME": app})
        try:
            step.expect(session.expect("shop=>", 60), "no prompt: {}".format(session.text()[-300:]))
            session.send("select pg_sleep(60);\n")
            stand.wait_until("the database to run pg_sleep", lambda: sleeping(database, app), 30, interval=0.5)
            started = time.monotonic()
            session.send("\x03")
            step.expect(session.expect(CANCELLED, 15), "no cancellation message: {}".format(session.text()[-300:]))
            seconds = time.monotonic() - started
            step.note("the statement ended {:.2f} s after Ctrl-C".format(seconds))
            step.expect(seconds < 10, "the cancellation needed {:.1f} s".format(seconds))
            session.send("select '{}' as still;\n".format(alive))
            step.expect(session.expect(alive, 30), "the session does not answer after the cancellation: {}".format(session.text()[-300:]))
            session.send("\\q\n")
            step.expect(session.wait(30) == 0, "psql exited with {}".format(session.process.poll()))
            for line in session.text().splitlines():
                if "cut off" in line:
                    step.note("jaunt printed after the session: {}".format(line.strip()))
        finally:
            session.close()
        step.expect(not sleeping(database, app), "the database still runs the statement")

    with report.step("audit: the cancelled statement is db.error 57014 in its session, the session ends and counts its statements") as step:
        start, events = db.wait_session(stand, marker, app)
        errors = audit.of_type(events, "db.error")
        step.expect([event["fields"]["sqlstate"] for event in errors] == ["57014"], str([event["fields"] for event in errors]))
        step.expect(CANCELLED in errors[0]["fields"].get("error_message", ""), str(errors[0]["fields"]))
        step.expect(any("pg_sleep(60)" in event["fields"].get("text", "") for event in db.queries(events)), audit.kinds(events))
        ended = audit.of_type(events, "db.session.end")[0]["fields"]
        step.expect(ended["errors"] == 1 and ended["queries"] == len(db.queries(events)) == 2, str(ended))


def forged(stand, report, database, state):
    app = db.tag("e2e-forged")
    port = state["proxies"]["tcp"].port
    with report.step("a CancelRequest with a wrong key or for an unknown process does nothing; a real cancel of the same session works") as step:
        running = db.psql_stream(stand, "alice", state["proxies"][kit.FULL].conninfo("app", "shop", app=app), "-c", "select pg_sleep(120)")
        try:
            stand.wait_until("the database to run the victim statement", lambda: sleeping(database, app), 30, interval=0.5)
            pid = int(database.scalar("select pid from pg_stat_activity where application_name = '{}' and state = 'active'".format(app)))
            for target, key in ((pid, "00000000"), (pid, "ffffffff"), (pid + 1000, "00000000")):
                answered = db.raw(stand, "alice", port, [{"op": "cancel", "pid": target, "key_hex": key}])
                step.expect(answered[0]["end"] == "eof" and not answered[0]["messages"], "the forged cancel for {} got {}".format(target, answered))
            step.expect(sleeping(database, app), "a forged cancel stopped the statement")
            wrong_key = "wrong key in cancel request for process {}".format(pid)
            unknown = "PID {} in cancel request did not match any process".format(pid + 1000)
            step.expect(wrong_key not in database.log() and unknown not in database.log(),
                        "the database already logged a forged cancel: the control below would count it")
            for target in (pid, pid + 1000):
                direct = db.raw(stand, "alice", PG_PORT, [{"op": "cancel", "pid": target, "key_hex": "00000000"}], host=PG_HOST)
                step.expect(direct[0]["end"] == "eof", "the database kept the direct forged cancel open: {}".format(direct))
            stand.wait_until("the database to log the forged cancels sent straight to it",
                             lambda: wrong_key in database.log() and unknown in database.log(), 15, interval=0.5)
            logged = database.log()
            step.expect(logged.count(wrong_key) == 1 and logged.count(unknown) == 1,
                        "the database logged {} and {} forged cancels, only the two sent straight to it may show: the agent forwarded one".format(
                            logged.count(wrong_key), logged.count(unknown)))
            step.expect(running.running(), "psql ended after a forged cancel: {}".format(running.output()))
            step.expect(database.scalar("select pg_cancel_backend({})".format(pid)) == "t", "the database refused the control cancel")
            step.expect(running.finish(30) not in (0, 124) and CANCELLED in running.output(), "the control cancel did not end the statement: {}".format(running.output()))
        finally:
            running.finish(5)
            database.sql("select pg_terminate_backend(pid) from pg_stat_activity where application_name = '{}'".format(app))


def revocation(stand, report, database, state):
    marker = stand.marker()
    dave = stand.certs["dave"]["principal"]
    proxy = state["proxies"]["dave"]
    app = db.tag("e2e-rev")
    with report.step("revoking dave ends a running session and an idle one within {} s and closes the idle backend; a new connection fails".format(kit.LIVE_LIMIT_SECS)) as step:
        busy = db.psql_stream(stand, "dave", proxy.conninfo("readonly", "shop", app=app + "-busy"), "-c", "select pg_sleep(120)")
        idle = db.interactive(stand, "dave", ["psql", "-X", "-P", "pager=off", proxy.conninfo("readonly", "shop", app=app + "-idle")])
        try:
            step.expect(idle.expect("shop=>", 60), "no prompt: {}".format(idle.text()[-300:]))
            stand.wait_until("the database to run both sessions", lambda: sleeping(database, app + "-busy"), 30, interval=0.5)
            step.expect(database.scalar(SESSIONS.format(app)) == "2", "the database does not hold two sessions of dave")
            authorized = kit.expect_authorized_rises(step, stand, database, "dave", proxy.conninfo("readonly", "shop"))
            started = time.monotonic()
            done = stand.jauntd("revoke", "user", dave, "--reason", "e2e revoke of a database user")
            step.expect(done.ok, done.text())
            identified = re.search(r"\(revocation (\S+)\)", done.out)
            step.expect(identified, "no revocation id in: {}".format(done.out))
            state["revocation_id"] = identified.group(1)
            ended = {}
            deadline = started + kit.LIVE_LIMIT_SECS + 20
            while time.monotonic() < deadline and len(ended) < 2:
                if "the running psql" not in ended and not busy.running():
                    ended["the running psql"] = time.monotonic() - started
                if "the idle backend" not in ended and database.scalar("select count(*) from pg_stat_activity where application_name = '{}-idle'".format(app)) == "0":
                    ended["the idle backend"] = time.monotonic() - started
                time.sleep(0.1)
            step.note("after the start of the revocation call: {}".format(", ".join("{} {:.2f} s".format(key, ended[key]) for key in sorted(ended))))
            step.expect(len(ended) == 2, "not everything ended: {}".format(ended))
            step.expect(all(seconds <= kit.LIVE_LIMIT_SECS for seconds in ended.values()), "too slow: {}".format(ended))
            step.expect("server closed the connection unexpectedly" in busy.output(), busy.output())
            idle.send("select 1;\n")
            step.expect(idle.expect("server closed the connection unexpectedly", 30), "the idle psql does not report the lost connection: {}".format(idle.text()[-300:]))
            refused = db.psql(stand, "dave", proxy.conninfo("readonly", "shop"), "-c", "select 1")
            step.expect(not refused.ok, "a revoked user connected: {}".format(refused.text()))
            stand.wait_until("the refusal line of the proxy of dave", lambda: services.REFUSED_BY_THE_GATE in proxy.output(), 20)
            step.expect(len(database.agent_lines("authorized")) == authorized, "the database authorised a connection after the revocation")
        finally:
            busy.finish(5)
            idle.close()

    with report.step("the statement of the revoked session does not keep running in the database") as step:
        try:
            stand.wait_until("the database to stop the statement of the revoked user",
                             lambda: database.scalar("select count(*) from pg_stat_activity where application_name = '{}-busy'".format(app)) == "0",
                             kit.LIVE_LIMIT_SECS)
        finally:
            database.sql("select pg_terminate_backend(pid) from pg_stat_activity where application_name like '{}-%'".format(app))

    with report.step("lifting the revocation and signing in again restores access") as step:
        step.expect(state.get("revocation_id"), "no revocation id was printed")
        removed = stand.jauntd("revocations", "rm", state["revocation_id"])
        step.expect(removed.ok, removed.text())
        state["revocation_id"] = None
        status, output, browser = stand.login("dave")
        step.expect(status == 0, output)
        stand.certs["dave"] = stand.certificate_info("dave")
        shown = db.psql(stand, "dave", proxy.conninfo("readonly", "shop"), "-c", "select 1")
        step.expect(shown.ok and shown.out.strip() == "1", shown.text())

    with report.step("audit: both sessions of dave end as revoked, the new connection is refused at the gate") as step:
        events = audit.after(stand.audit_events(), marker)
        starts = [event for event in audit.of_type(events, "db.session.start") if event["fields"].get("application_name", "").startswith(app)]
        step.expect(len(starts) == 2, "db.session.start for the two sessions: {}".format(len(starts)))
        listed = {session["id"]: session for session in db.sessions(stand)}
        for start in starts:
            mine = audit.of_session(events, start["session_id"])
            step.expect(audit.appears_in_order(mine, ["db.session.start", "session.terminated"]) and audit.of_type(mine, "db.session.end"), audit.kinds(mine))
            ended = audit.of_type(mine, "session.end")
            step.expect(ended and ended[0]["fields"]["outcome"] == "revoked", str(ended))
            step.expect(listed[start["session_id"]]["state"] == "ended" and listed[start["session_id"]]["end_reason"] == "revoked", str(listed[start["session_id"]]))
        denies = [event for event in audit.of_type(events, "authz.service.deny") if event["fields"].get("reason") == "revoked"]
        step.expect(denies and denies[-1]["fields"]["phase"] == "route", str([event["fields"] for event in denies]))


def read_by_the_client(holder):
    if "error" in holder:
        return "the raw client failed: {}".format(holder["error"][-200:])
    result = holder.get("result")
    if not result:
        return "the raw client returned nothing"
    last = result[-1]
    if "error" in last:
        return "the raw client ended with {}".format(last["error"])
    seen = [message.get("type", "?") + ":" + message.get("fields", {}).get("C", "") for message in last.get("messages", [])]
    return "the raw client read {} and the connection ended with {}".format(seen, last.get("end"))


def pipelined(stand, report, database, state):
    dave = stand.certs["dave"]["principal"]
    app = db.tag("e2e-pipe")
    marker = stand.marker()
    holder = {}
    with report.step("documented limit: two statements sent back to back and a revocation; what follows is recorded, not asserted") as step:
        proxy = db.start_proxy(stand, "dave", kit.FULL, tcp=True)

        def hostile_client():
            try:
                holder["result"] = db.raw(stand, "dave", proxy.port, [
                    {"op": "ssl"},
                    {"op": "startup", "user": "readonly", "database": "shop", "params": {"application_name": app}},
                    {"op": "pipeline", "sqls": ["select pg_sleep(60)", "select pg_sleep(60)"]},
                    {"op": "read", "timeout": 40},
                ], timeout=120)
            except StepFailed as failure:
                holder["error"] = str(failure)

        client = threading.Thread(target=hostile_client)
        client.start()
        try:
            stand.wait_until("the database to run the first statement", lambda: sleeping(database, app), 30, interval=0.5)
            started = time.monotonic()
            done = stand.jauntd("revoke", "user", dave, "--reason", "e2e revoke with two pipelined statements")
            step.expect(done.ok, done.text())
            identified = re.search(r"\(revocation (\S+)\)", done.out)
            step.expect(identified, "no revocation id in: {}".format(done.out))
            state["revocation_id"] = identified.group(1)
            client.join(60)
            step.note("{} s after the revocation call: the client thread is {}; {}".format(
                round(time.monotonic() - started, 1), "still running" if client.is_alive() else "finished", read_by_the_client(holder)))
            deadline = time.monotonic() + kit.LIVE_LIMIT_SECS
            rows = None
            while time.monotonic() < deadline:
                shown = database.sql("select coalesce(string_agg(state || ' ' || query, '; '), '') from pg_stat_activity where application_name = '{}'".format(app))
                rows = shown.out.strip() if shown.ok else "the query failed: {}".format(shown.text())
                if rows == "":
                    break
                time.sleep(1)
            step.note("{:.0f} s after the call the database shows for the session: {}".format(time.monotonic() - started, rows if rows else "nothing"))
        finally:
            client.join(5)
            database.sql("select pg_terminate_backend(pid) from pg_stat_activity where application_name = '{}'".format(app))
            proxy.stop()
        try:
            start, events = db.wait_session(stand, marker, app)
            step.note("audit of the session: {}".format(", ".join(audit.kinds(events))))
        except StepFailed as failure:
            step.note("the end of the session was not observed in the audit: {}".format(failure))

    with report.step("the revocation of the pipelined session is lifted and dave signs in again") as step:
        removed = stand.jauntd("revocations", "rm", state["revocation_id"])
        step.expect(removed.ok, removed.text())
        state["revocation_id"] = None
        status, output, browser = stand.login("dave")
        step.expect(status == 0, output)
        stand.certs["dave"] = stand.certificate_info("dave")
