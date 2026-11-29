import hashlib

from stand import db, services
from stand.layout import PG_HOST, PG_PORT

NODE = "node-a"
LABELS = {"env": "dbstand"}
DIGEST = "pgdigest"
FULL = "pgfull"
NAMED = "pgname"
SERVICE_NAMES = (DIGEST, FULL, NAMED)
CA_PATH = "/etc/jaunt/pg-ca.pem"
ADDRESS = "{}:{}".format(PG_HOST, PG_PORT)
QUERY_LIMIT = 100
WRONG_NAME = "wrong.e2e.test"
POLICY_FILE = "e2e-db.yaml"
DENY_FILE = "e2e-db-deny.yaml"
SERVE_DEADLINE_SECS = 240
SWITCH_DEADLINE_SECS = 150
SWEEP_DEADLINE_SECS = 240
LIVE_LIMIT_SECS = 10.0
POLICY = """apiVersion: jaunt/v1
kind: Role
metadata: { name: e2e-db }
spec:
  members: { users: [alice@e2e.test, dave@e2e.test] }
  databases:
    servers: { env: [dbstand] }
    users: [app, readonly, pwuser]
    names: [shop, scratch]
"""
DENY_POLICY = """apiVersion: jaunt/v1
kind: Role
metadata: { name: e2e-db-deny }
spec:
  members: { users: [alice@e2e.test] }
  deny:
    databases: { servers: { env: [dbstand] }, names: [scratch] }
"""


def settings(queries, server_name=PG_HOST):
    return {"tls": {"ca_file": CA_PATH, "server_name": server_name}, "audit": {"queries": queries, "max_query_bytes": QUERY_LIMIT}}


def declared(wrong_name=False):
    return [
        {"kind": "postgres", "name": DIGEST, "address": ADDRESS, "labels": LABELS, "settings": settings("digest")},
        {"kind": "postgres", "name": FULL, "address": ADDRESS, "labels": LABELS, "settings": settings("text")},
        {"kind": "postgres", "name": NAMED, "address": ADDRESS, "labels": LABELS,
         "settings": settings("digest", WRONG_NAME if wrong_name else PG_HOST)},
    ]


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


def agent_logs(stand):
    text = stand.on_node(NODE, ["cat", "/tmp/agent.log"]).out
    for saved in stand.saved_agent_logs(NODE).values():
        text += saved
    return text


def sources(stand, state):
    scan = {
        "audit trail": str(stand.audit_events()),
        "jauntd log": stand.tail_of("jauntd", 200000),
        "agent log": agent_logs(stand),
    }
    for name, proxy in state["proxies"].items():
        scan["output of the proxy {}".format(name)] = proxy.output()
    return scan


def expect_clean(step, scan, secrets, session_ids):
    for name in ("audit trail", "jauntd log", "agent log"):
        for session_id in session_ids:
            step.expect(session_id in scan[name], "the {} holds nothing of session {}: the scan of it proves nothing".format(name, session_id))
    for secret in secrets:
        for name, text in scan.items():
            step.expect(secret not in text, "the marker {} is in the {}".format(secret, name))


def expect_denied(step, shown, text="access denied"):
    step.expect(not shown.ok, "the connection was not refused: {}".format(shown.text()))
    step.expect(text in shown.err, "the refusal does not say {!r}: {}".format(text, shown.text()))


def service_rows(stand):
    return [row for row in services.listed(stand) if row["node"]["name"] == NODE and row["kind"] == "postgres" and row["name"] in SERVICE_NAMES]


def expect_authorized_rises(step, stand, database, user, conninfo):
    before = len(database.agent_lines("authorized"))
    shown = db.psql(stand, user, conninfo, "-c", "select 1")
    step.expect(shown.ok and shown.out.strip() == "1", "the control connection failed: {}".format(shown.text()))
    stand.wait_until("the database log to show the control connection as authorized", lambda: len(database.agent_lines("authorized")) > before, 15, interval=0.5)
    return len(database.agent_lines("authorized"))
