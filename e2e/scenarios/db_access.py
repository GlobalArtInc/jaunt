import json

from stand import audit, db, services
from stand.report import StepFailed

from . import db_kit as kit

ALICE_USERS = ["app", "pwuser", "readonly"]
ALICE_NAMES = ["scratch", "shop"]
NOBODY = "No reachable services."


def reach(stand, who):
    session = stand.web_login(who, "/tmp/{}-web-cookies".format(who))
    status, body, text = stand.curl_json(session["jar"], "GET", "/v1/web/resources?kind=postgres&limit=100")
    if status != 200 or body is None:
        raise StepFailed("the resource list of {} answered {}: {}".format(who, status, text[:300]))
    return {row["name"]: row.get("connect") for row in body["resources"] if row["kind"] == "postgres"}


def listing(stand, report):
    with report.step("jaunt db ls lists the three databases for alice and the console shows her users and names; bob and carol see none") as step:
        shown = services.cli(stand, "alice", ["db", "ls"])
        rows = [line.split() for line in shown.out.splitlines()[1:]]
        step.expect(shown.ok and sorted(row[1] for row in rows) == sorted(kit.SERVICE_NAMES), shown.text())
        step.expect(all(row[0] == "db" and "env=dbstand" in row for row in rows), shown.text())
        as_json = services.cli(stand, "alice", ["db", "ls", "--format", "json"])
        step.expect(as_json.ok and sorted(item["name"] for item in json.loads(as_json.out)["services"]) == sorted(kit.SERVICE_NAMES), as_json.text())
        for who in ("bob", "carol"):
            none = services.cli(stand, who, ["db", "ls"])
            step.expect(none.ok and none.out.strip() == NOBODY, "{}: {}".format(who, none.text()))
            step.expect(reach(stand, who) == {}, "{} reaches a database in the console".format(who))
        alice = reach(stand, "alice")
        step.expect(sorted(alice) == sorted(kit.SERVICE_NAMES), "the console of alice lists {}".format(sorted(alice)))
        for name, connect in alice.items():
            step.expect(connect and sorted(connect["db_users"]) == ALICE_USERS and sorted(connect["db_names"]) == ALICE_NAMES,
                        "{}: connect {}".format(name, connect))
        step.note("jaunt db ls prints names, labels and connected only; the allowed users and names come from the console resource list")


def denial_events(stand, before, count, **fields):
    return services.wait_events(stand, before, "authz.service.deny", count, service=kit.FULL, **fields)


def policy(stand, report, database, state):
    proxy = state["proxies"][kit.FULL]
    with report.step("a database user or name that is not allowed is refused with a clear message and an authz.service.deny event") as step:
        allowed = db.psql(stand, "alice", proxy.conninfo("app", "shop"), "-c", "select current_user")
        step.expect(allowed.ok and allowed.out.strip() == "app", allowed.text())
        before = stand.marker()
        authorized = kit.expect_authorized_rises(step, stand, database, "alice", proxy.conninfo("app", "shop"))
        for db_user, db_name in (("intruder", "shop"), ("app", "postgres"), ("postgres", "shop")):
            kit.expect_denied(step, db.psql(stand, "alice", proxy.conninfo(db_user, db_name), "-c", "select 1"))
            events = denial_events(stand, before, 1, login=db_user, db_name=db_name)
            step.expect(events[-1]["actor"] == stand.certs["alice"]["principal"], str(events[-1]))
            step.expect(events[-1]["fields"]["reason"] == "no_matching_role" and events[-1]["fields"]["phase"] == "authorize", str(events[-1]["fields"]))
        step.expect(len(database.agent_lines("authorized")) == authorized, "the database saw a connection of a refused request")

    with report.step("bob has no database role: the gate refuses his connection and nothing reaches the database") as step:
        before = stand.marker()
        authorized = kit.expect_authorized_rises(step, stand, database, "alice", proxy.conninfo("app", "shop"))
        bob = db.start_proxy(stand, "bob", kit.FULL)
        try:
            shown = db.psql(stand, "bob", bob.conninfo("app", "shop"), "-c", "select 1")
            step.expect(not shown.ok, "bob connected: {}".format(shown.text()))
            stand.wait_until("the refusal line of bob's proxy", lambda: services.REFUSED_BY_THE_GATE in bob.output(), 20)
        finally:
            bob.stop()
        denies = audit.by_actor(denial_events(stand, before, 1), stand.certs["bob"]["principal"])
        step.expect(denies and denies[-1]["fields"]["phase"] == "route", str([event["fields"] for event in denies]))
        step.expect(len(database.agent_lines("authorized")) == authorized, "the database saw a connection of bob")

    with report.step("a deny rule for a database name refuses it although a role allows it; lifting the rule works again") as step:
        scratch = proxy.conninfo("app", "scratch")
        works = db.psql(stand, "alice", scratch, "-c", "select current_database()")
        step.expect(works.ok and works.out.strip() == "scratch", "scratch before the rule: {}".format(works.text()))
        before = stand.marker()
        services.put_policy(stand, kit.DENY_FILE, kit.DENY_POLICY)
        try:
            kit.expect_denied(step, db.psql(stand, "alice", scratch, "-c", "select current_database()"))
            events = denial_events(stand, before, 1, db_name="scratch")
            step.expect(events[-1]["fields"]["reason"] == "denied_by_rule", str(events[-1]["fields"]))
            other = db.psql(stand, "alice", proxy.conninfo("app", "shop"), "-c", "select current_database()")
            step.expect(other.ok and other.out.strip() == "shop", "the other database stopped working: {}".format(other.text()))
        finally:
            services.drop_policy(stand, kit.DENY_FILE)
        again = db.psql(stand, "alice", scratch, "-c", "select current_database()")
        step.expect(again.ok and again.out.strip() == "scratch", "scratch after the rule was lifted: {}".format(again.text()))
