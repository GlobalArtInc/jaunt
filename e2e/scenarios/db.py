import time

from stand import audit, db, pg, services
from stand.report import StepFailed

from . import db_access, db_audit, db_cancel, db_kit as kit, db_limits, db_sql

AGENT_LOG_LEVEL = "log_level: debug"


def run(stand, report):
    database = pg.Postgres(stand)
    db.pacing_reset()
    state = {"proxies": {}, "revocation_id": None}
    base = report.failed()
    try:
        setup(stand, report, database, state)
        proceed(report, base)
        announce_and_approve(stand, report, state)
        proceed(report, base)
        policy_and_serving(stand, report, state)
        proceed(report, base)
        scenarios(stand, report, database, state)
    finally:
        cleanup(stand, report, database, state, report.failed() > base)


def proceed(report, base):
    if report.failed() > base:
        raise StepFailed("a setup step failed; the scenarios are not run")


def setup(stand, report, database, state):
    with report.step("the postgres:17 container starts with TLS and certificate login for the db-client authority") as step:
        started = time.monotonic()
        status, parsed, pem = stand.curl_json(stand.admin["jar"], "GET", "/v1/admin/ca/db-client.pem")
        step.expect(status == 200 and "BEGIN CERTIFICATE" in pem, "db-client.pem answered {}: {}".format(status, pem[:200]))
        database.up(pem, pg.address_of(kit.NODE))
        state["ca_pem"] = database.ca_pem
        state["row_marker"] = database.row_marker
        step.note("the database was ready {:.0f} s after the start of the step".format(time.monotonic() - started))
        step.expect(database.scalar("show ssl") == "on", "ssl is off")
        step.expect(database.scalar("select count(*) from items", "shop") == "3", "the table has no rows")
        step.expect(database.scalar("select count(*) from pg_hba_file_rules where error is not null") == "0", "pg_hba.conf has faulty lines")
        rules = database.scalar("select string_agg(type || ' ' || auth_method, ',' order by line_number) from pg_hba_file_rules")
        step.expect(rules == "local trust,hostssl scram-sha-256,hostssl cert,host reject", "pg_hba.conf is {}".format(rules))


def announce_and_approve(stand, report, state):
    node_id = stand.node_ids[kit.NODE]
    marker = stand.marker()
    with report.step("node-a announces the postgres services pgdigest, pgfull and pgname and they wait as pending") as step:
        written = stand.on_node(kit.NODE, ["sh", "-c", 'printf "%s" "$0" >{p} && chmod 0644 {p}'.format(p=kit.CA_PATH), state["ca_pem"]])
        step.expect(written.ok, written.text())
        original = stand.on_node(kit.NODE, ["cat", services.AGENT_CONFIG]).out
        step.expect("log_level: info" in original, "the agent configuration has no log level: {}".format(original))
        state["agent_original"] = original
        state["agent_base"] = original.replace("log_level: info", AGENT_LOG_LEVEL)
        stand.agent_bases[kit.NODE] = state["agent_base"]
        services.add_services(stand, kit.NODE, kit.declared())
        for name in kit.SERVICE_NAMES:
            found = services.wait_service(stand, kit.NODE, "postgres", name, "pending")
            step.expect(found["labels"] == kit.LABELS, "labels {}".format(found["labels"]))
            step.expect(found["address_hint"] == kit.ADDRESS, "address hint {}".format(found["address_hint"]))
            step.expect(found["node"]["id"] == node_id and found["node"]["connected"], "node {}".format(found["node"]))
            stand.service_ids[name] = found["id"]

    with report.step("the admin approves them and the audit trail records who approved which address and settings") as step:
        for name in kit.SERVICE_NAMES:
            status, body = services.approve(stand, stand.service_ids[name])
            step.expect(status == 200 and body and body["service"]["state"] == "approved", "approve {} answered {} {}".format(name, status, body))
        state["approved_at"] = time.monotonic()
        events = audit.after(stand.audit_events(), marker)
        for name in kit.SERVICE_NAMES:
            mine = [event for event in audit.of_type(events, "service.") if event["fields"].get("name") == name]
            step.expect(audit.appears_in_order(mine, ["service.requested", "service.approved"]), "{}: {}".format(name, audit.kinds(mine)))
            approved = audit.of_type(mine, "service.approved")[0]
            step.expect(approved["actor"] == "web:" + stand.admin["user_id"], str(approved))
            step.expect(approved["fields"].get("address") == kit.ADDRESS and approved["fields"].get("settings"), str(approved["fields"]))


def policy_and_serving(stand, report, state):
    with report.step("the policy gives alice and dave the databases and every service serves once the agent has read the approval") as step:
        services.put_policy(stand, kit.POLICY_FILE, kit.POLICY)
        status, output, browser = stand.login("dave")
        step.expect(status == 0, output)
        stand.certs["dave"] = stand.certificate_info("dave")
        db.install_raw_client(stand)
        for name in kit.SERVICE_NAMES:
            state["proxies"][name] = db.start_proxy(stand, "alice", name)
        state["proxies"]["dave"] = db.start_proxy(stand, "dave", kit.FULL)
        for name in kit.SERVICE_NAMES:
            db.wait_serving(stand, "alice", state["proxies"][name], "app", "shop", kit.SERVE_DEADLINE_SECS)
        db.wait_serving(stand, "dave", state["proxies"]["dave"], "readonly", "shop", kit.SERVE_DEADLINE_SECS)
        step.note("every service answered {:.0f} s after the approval".format(time.monotonic() - state["approved_at"]))


def scenarios(stand, report, database, state):
    db_access.listing(stand, report)
    db_limits.name_change_requested(stand, report, state)
    db_sql.through_socket(stand, report, database, state)
    db_sql.through_tcp(stand, report, state)
    db_access.policy(stand, report, database, state)
    db_limits.hygiene(stand, report, database, state)
    db_cancel.forged(stand, report, database, state)
    db_audit.password(stand, report, database, state)
    db_audit.modes(stand, report, database, state)
    db_cancel.ctrl_c(stand, report, database, state)
    db_limits.name_refused(stand, report, database, state)
    db_limits.name_restore_requested(stand, report, state)
    db_cancel.revocation(stand, report, database, state)
    db_cancel.pipelined(stand, report, database, state)
    db_limits.accounting(stand, report, state)
    db_limits.name_served_again(stand, report, state)


def cleanup(stand, report, database, state, failed):
    with report.step("cleanup: proxies stopped, policy files, revocation and services removed, the agent configuration restored, the database removed") as step:
        problems = []
        if failed:
            database.collect(stand.log_dir)
        try:
            for proxy in state["proxies"].values():
                if proxy.running():
                    proxy.stop()
            services.drop_policy(stand, kit.POLICY_FILE)
            services.drop_policy(stand, kit.DENY_FILE)
            if state.get("revocation_id"):
                lifted = stand.jauntd("revocations", "rm", state["revocation_id"])
                if not lifted.ok:
                    problems.append("lifting the revocation: " + lifted.text())
            if "agent_original" in state:
                stand.agent_bases[kit.NODE] = state["agent_original"]
                services.restore_agent(stand, kit.NODE)
            for row in kit.service_rows(stand):
                status, body = services.remove(stand, row["id"])
                if status not in (200, 204):
                    problems.append("removing {} answered {} {}".format(row["name"], status, body))
            for name in kit.SERVICE_NAMES:
                stand.service_ids.pop(name, None)
            stand.wait_until("node-a to be reachable", lambda: stand.agent_reconnected(kit.NODE), 60)
        finally:
            database.down()
        step.note(db.pacing_summary())
        step.expect(not problems, "; ".join(problems))
