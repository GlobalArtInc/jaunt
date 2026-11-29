from stand import audit, db

from . import db_kit as kit

SCRIPT = """select '{full}' as m;
select '{long}' as long;
select 1/0;
select * from missing_table;
alter role app password '{pw_ok}';
create role e2e_tmp password '{pw_failed}';
select $1::text, $2::int \\bind '{bound}' 7 \\g
select label from items where id = 3;
"""


def password(stand, report, database, state):
    proxy = state["proxies"][kit.FULL]
    typed, sent = db.tag("pwenv"), db.tag("pwraw")
    marker = stand.marker()
    app = db.tag("e2e-pw")
    found = {}
    with report.step("a role that needs a password: the user reads that the database asked for one and Jaunt uses certificates, and the trail says why (psql never sends its PGPASSWORD here)") as step:
        shown = db.psql(stand, "alice", proxy.conninfo("pwuser", "shop", app=app), "-c", "select 1", env={"PGPASSWORD": typed})
        step.expect(not shown.ok, "the connection worked with a role that needs a password: {}".format(shown.text()))
        step.expect("asked for a password" in shown.err and "cert authentication" in shown.err, shown.text())
        start, events = db.wait_session(stand, marker, app)
        errors = audit.of_type(events, "db.protocol_error")
        step.expect([event["fields"]["reason"] for event in errors] == ["password_requested"], audit.kinds(events))
        step.expect(not db.queries(events), "a query was recorded for a session that never started")
        found["asked"] = start["session_id"]

    with report.step("a client that sends a password nobody asked for loses its session; that password is in no event and no log (the proof; the PGPASSWORD of the step before never left psql)") as step:
        opened = db.raw(stand, "alice", state["proxies"]["tcp"].port, [
            {"op": "ssl"},
            {"op": "startup", "user": "app", "database": "shop", "params": {"application_name": app + "-raw"}},
            {"op": "password", "text": sent},
            {"op": "query", "sql": "select 1", "timeout": 10},
        ])
        step.expect(opened[0]["answer"] == "N", "the agent did not answer N to SSLRequest: {}".format(opened[0]))
        ready = opened[1]["messages"]
        step.expect(ready and ready[0]["type"] == "R" and ready[-1]["type"] == "Z", "the session did not reach ReadyForQuery: {}".format(opened[1]))
        step.expect(opened[3]["end"] == "eof" and not opened[3]["messages"], "the session was not closed after the unexpected message: {}".format(opened[3]))
        start, events = db.wait_session(stand, marker, app + "-raw")
        errors = audit.of_type(events, "db.protocol_error")
        step.expect([event["fields"]["reason"] for event in errors] == ["client_unexpected_message"], audit.kinds(events))
        found["sent"] = start["session_id"]
        kit.expect_clean(step, kit.sources(stand, state), [typed, sent], list(found.values()))


def modes(stand, report, database, state):
    marker = stand.marker()
    digest_text, full_text = "dg" + db.tag("m"), "fl" + db.tag("m")
    secrets = {"pw_ok": db.tag("pwa"), "pw_failed": db.tag("pwb"), "bound": db.tag("bnd")}
    digest_app, full_app = db.tag("e2e-dg"), db.tag("e2e-fl")
    long_text = "x" * 300
    found = {}
    with report.step("digest mode: db.query carries the SHA-256, the length and the command, and neither text nor literal") as step:
        digest_sql = "select '{}' as m".format(digest_text)
        shown = db.psql(stand, "alice", state["proxies"][kit.DIGEST].conninfo("app", "shop", app=digest_app), "-c", digest_sql)
        step.expect(shown.ok and shown.out.strip() == digest_text, shown.text())
        start, events = db.wait_session(stand, marker, digest_app)
        sent = db.queries(events)
        step.expect(len(sent) == 1, "db.query events: {}".format(audit.kinds(events)))
        fields = sent[0]["fields"]
        step.expect(fields.get("sha256") == kit.sha(digest_sql) and fields.get("length") == len(digest_sql) and fields.get("command") == "select", str(fields))
        step.expect("text" not in fields and "truncated" not in fields, "a digest event carries text: {}".format(fields))
        found["digest"] = start["session_id"]

    with report.step("text mode: the statement text up to max_query_bytes with the truncated flag, the error of the database, the SQLSTATE") as step:
        db.write_client_file(stand, "alice", "/tmp/db-audit.sql", SCRIPT.format(full=full_text, long=long_text, **secrets))
        shown = db.psql(stand, "alice", state["proxies"][kit.FULL].conninfo("app", "shop", app=full_app), "-v", "ON_ERROR_STOP=0", "-f", "/tmp/db-audit.sql")
        for shown_text in (full_text, state["row_marker"], secrets["bound"]):
            step.expect(shown_text in shown.out, "psql did not print {}: {}".format(shown_text, shown.text()))
        start, events = db.wait_session(stand, marker, full_app)
        found["full"] = start["session_id"]
        by_text = {event["fields"]["text"]: event["fields"] for event in db.queries(events)}
        plain = "select '{}' as m;".format(full_text)
        step.expect(by_text.get(plain, {}).get("truncated") is False and by_text[plain]["sha256"] == kit.sha(plain), str(by_text.get(plain)))
        long_sql = "select '{}' as long;".format(long_text)
        cut = [fields for text, fields in by_text.items() if text.startswith("select 'xxxx")]
        step.expect(len(cut) == 1 and len(cut[0]["text"]) == kit.QUERY_LIMIT and cut[0]["truncated"] is True, str(cut))
        step.expect(cut[0]["length"] == len(long_sql) and cut[0]["sha256"] == kit.sha(long_sql), str(cut))
        errors = {event["fields"]["sqlstate"]: event["fields"] for event in audit.of_type(events, "db.error")}
        step.expect(sorted(errors) == ["22012", "42501", "42P01"], str(errors))
        step.expect(errors["22012"]["error_message"] == "division by zero", str(errors["22012"]))
        step.expect("missing_table" in errors["42P01"]["error_message"], str(errors["42P01"]))
        ended = audit.of_type(events, "db.session.end")[0]["fields"]
        step.expect(ended["queries"] == len(db.queries(events)) == 8 and ended["errors"] == 3, str(ended))

    with report.step("text mode: a statement with a credential is masked with no digest, and the message of its error is withheld") as step:
        masked = {event["fields"]["text"]: event["fields"] for event in db.queries(events) if "role" in event["fields"].get("text", "")}
        step.expect(sorted(masked) == ["alter role app password '?';", "create role e2e_tmp password '?';"], str(masked))
        for fields in masked.values():
            step.expect("sha256" not in fields and "length" not in fields and fields["command"] == "ddl", "a credential statement carries a digest: {}".format(fields))
        failed = [event for event in audit.of_type(events, "db.error") if event["fields"]["sqlstate"] == "42501"]
        step.expect("error_message" not in failed[0]["fields"], "the error of a credential statement carries its message: {}".format(failed[0]["fields"]))
        step.expect(secrets["pw_failed"] in database.log(), "the failed statement never reached the database: the control for the scan is missing")

    with report.step("text mode: a prepared statement is recorded as extended with its text and without its bound values") as step:
        extended = [event["fields"] for event in db.queries(events) if event["fields"]["protocol"] == "extended"]
        step.expect(len(extended) == 1 and extended[0]["text"].strip() == "select $1::text, $2::int", str(extended))
        step.expect(extended[0]["truncated"] is False and extended[0]["command"] == "select", str(extended))

    with report.step("text mode: a named statement parsed, bound twice and executed by hand is one db.query and its parameters are not recorded") as step:
        named_app = db.tag("e2e-named")
        sql = "select $1::text || '-' || $2::text as joined"
        first, second = (db.tag("left"), db.tag("right")), (db.tag("up"), db.tag("down"))
        answered = db.raw(stand, "alice", state["proxies"]["tcp"].port, [
            {"op": "ssl"},
            {"op": "startup", "user": "app", "database": "shop", "params": {"application_name": named_app}},
            {"op": "extended", "statement": "e2e_named", "sql": sql, "params": list(first)},
            {"op": "extended", "statement": "e2e_named", "parse": False, "params": list(second)},
            {"op": "terminate"},
        ])
        for result, values in ((answered[2], first), (answered[3], second)):
            rows = [message["values"] for message in result["messages"] if message["type"] == "D"]
            step.expect(rows == [["{}-{}".format(*values)]], "the statement answered {}".format(result))
        start, named_events = db.wait_session(stand, marker, named_app)
        found["named"] = start["session_id"]
        sent = db.queries(named_events)
        step.expect(len(sent) == 1 and sent[0]["fields"]["protocol"] == "extended" and sent[0]["fields"]["text"] == sql, audit.kinds(named_events))
        secrets["first"], secrets["second"] = "-".join(first), "-".join(second)
        secrets["left"], secrets["up"] = first[0], second[0]

    with report.step("audit: no literal of the digest service, no password, no bound value and no result row in the trail or any log") as step:
        scan = kit.sources(stand, state)
        step.expect(full_text in scan["audit trail"] and full_text in scan["jauntd log"], "the text of the text-mode service is not in the trail or the jauntd log: the scan cannot see literals")
        kit.expect_clean(step, scan, [digest_text, *secrets.values(), state["row_marker"]], list(found.values()))
        state["audited"] = found
