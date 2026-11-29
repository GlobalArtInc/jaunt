import json
import os
import time
import uuid

from . import audit, engine
from .engine import Streaming, exec_argv
from .interactive import Interactive
from .layout import ROOT, container
from .report import StepFailed
from .services import free_port, stand_exec

LISTING = 'psql "host='
PSQL_FLAGS = ["-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"]
CLIENT_ENV = {"PGCONNECT_TIMEOUT": "30", "PAGER": "cat"}
RAW_CLIENT = os.path.join(ROOT, "e2e", "stand", "pgraw.py")
RAW_CLIENT_REMOTE = "/usr/local/lib/pgraw.py"
ISSUANCE_BURST = 12.0
ISSUANCE_PER_MINUTE = 15.0
buckets = {}
pacing = {"connections": 0, "throttled": 0, "waited": 0.0, "longest": 0.0}


def pacing_reset():
    buckets.clear()
    pacing.update({"connections": 0, "throttled": 0, "waited": 0.0, "longest": 0.0})


def pacing_summary():
    return "pacing of database connections: {} connections, {} had to wait, {:.1f} s waited in total, the longest wait {:.1f} s".format(
        pacing["connections"], pacing["throttled"], pacing["waited"], pacing["longest"])


def paced(user):
    pacing["connections"] += 1
    started = time.monotonic()
    slept = False
    while True:
        now = time.monotonic()
        tokens, seen = buckets.get(user, (ISSUANCE_BURST, now))
        tokens = min(ISSUANCE_BURST, tokens + (now - seen) * ISSUANCE_PER_MINUTE / 60.0)
        if tokens >= 1.0:
            buckets[user] = (tokens - 1.0, now)
            waited = now - started
            if slept:
                pacing["throttled"] += 1
                pacing["waited"] += waited
                pacing["longest"] = max(pacing["longest"], waited)
            return
        buckets[user] = (tokens, now)
        slept = True
        time.sleep(0.25)


def tag(prefix):
    return "{}-{}".format(prefix, uuid.uuid4().hex[:10])


def socket_dir(user, name):
    return "/home/{}/.jaunt/default/db/{}".format(user, name)


class Proxy:
    def __init__(self, stand, user, name, stream, port):
        self.stand = stand
        self.user = user
        self.name = name
        self.stream = stream
        self.port = port

    def conninfo(self, db_user, db_name, app=None):
        host = "host=127.0.0.1 port={}".format(self.port) if self.port else "host={} port=5432".format(socket_dir(self.user, self.name))
        text = "{} user={} dbname={} connect_timeout=30".format(host, db_user, db_name)
        return text + (" application_name={}".format(app) if app else "")

    def stop(self, timeout=15):
        pattern = "^jaunt db proxy {}{}$".format(self.name, " --tcp {}".format(self.port) if self.port else "")
        self.stand.on_client(["pkill", "-TERM", "-u", self.user, "-f", pattern], user=self.user)
        return self.stream.finish(timeout)

    def running(self):
        return self.stream.running()

    def output(self):
        return self.stream.output()


def start_proxy(stand, user, name, tcp=False):
    port = free_port(stand, user) if tcp else None
    argv = ["jaunt", "db", "proxy", name] + (["--tcp", str(port)] if tcp else [])
    stream = Streaming(stand_exec(stand, user, argv))
    if not stream.wait_for_text(LISTING, 30):
        stream.finish(5)
        raise StepFailed("jaunt db proxy printed no psql line:\n" + stream.output())
    return Proxy(stand, user, name, stream, port)


def psql(stand, user, conninfo, *args, timeout=60, env=None):
    paced(user)
    return stand.on_client(["psql", *PSQL_FLAGS, *args, conninfo], user=user, timeout=timeout, extra_env=dict(CLIENT_ENV, **(env or {})))


def psql_stream(stand, user, conninfo, *args, env=None):
    paced(user)
    environment = dict(stand.user_env(user), **CLIENT_ENV, **(env or {}))
    return Streaming(exec_argv(container("client"), ["psql", *PSQL_FLAGS, *args, conninfo], user=user, env=environment))


def interactive(stand, user, argv, env=None):
    paced(user)
    environment = dict(stand.user_env(user), **CLIENT_ENV, TERM="dumb", PGCLIENTENCODING="UTF8", **(env or {}))
    return Interactive(argv, user, environment)


def write_client_file(stand, user, path, text):
    written = stand.on_client(["sh", "-c", 'printf "%s" "$0" >{}'.format(path), text], user=user)
    if not written.ok:
        raise StepFailed("cannot write {} in the client: {}".format(path, written.text()))


def install_raw_client(stand):
    copied = engine.engine("cp", RAW_CLIENT, "{}:{}".format(container("client"), RAW_CLIENT_REMOTE))
    if not copied.ok:
        raise StepFailed("copying the raw protocol client into the client container failed: " + copied.text())


def raw(stand, user, port, ops, timeout=60, host=None):
    if any(op["op"] in ("startup", "padded_startup") for op in ops):
        paced(user)
    shown = engine.run(
        exec_argv(container("client"), ["python3", "-I", RAW_CLIENT_REMOTE], user=user, env=stand.user_env(user), interactive=True),
        timeout=timeout, input_text=json.dumps({"port": port, "ops": ops, **({"host": host} if host else {})}))
    if not shown.ok:
        raise StepFailed("the raw protocol client failed: " + shown.text()[-1500:])
    return json.loads(shown.out)


def wait_serving(stand, user, proxy, db_user, db_name, timeout):
    def answers():
        return psql(stand, user, proxy.conninfo(db_user, db_name), "-c", "select 1", timeout=60).out.strip() == "1"

    stand.wait_until("{} to serve a query through the proxy".format(proxy.name), answers, timeout, interval=2)


def wait_session(stand, marker, app, ended=True, timeout=30):
    holder = {}

    def found():
        events = audit.after(stand.audit_events(type="db."), marker)
        starts = [event for event in events if event["type"] == "db.session.start" and event["fields"].get("application_name") == app]
        if not starts:
            return False
        mine = audit.of_session(events, starts[0]["session_id"])
        holder["start"] = starts[0]
        holder["events"] = mine
        return not ended or bool(audit.of_type(mine, "db.session.end"))

    stand.wait_until("the audit trail of the database session {}{}".format(app, " to end" if ended else ""), found, timeout, interval=1)
    return holder["start"], holder["events"]


def queries(events):
    return audit.of_type(events, "db.query")


def reload_agent(stand, node):
    sent = stand.on_node(node, ["sh", "-c", "kill -HUP $(cat /tmp/agent.pid)"])
    if not sent.ok:
        raise StepFailed("cannot send SIGHUP to the agent on {}: {}".format(node, sent.text()))


def sessions(stand, state=None):
    status, body = stand.api("GET", "/v1/admin/sessions?kind=db&limit=200" + ("&state={}".format(state) if state else ""))
    if status != 200 or body is None:
        raise StepFailed("the session list answered {} {}".format(status, body))
    return body["sessions"]
