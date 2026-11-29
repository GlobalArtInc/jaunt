import json
import os
import re

from . import audit, engine
from .engine import Streaming, exec_argv, exec_detached
from .layout import container
from .report import StepFailed
from .stand import write_file

AGENT_CONFIG = "/etc/jaunt/agent.yaml"
LISTENING = "Listening on "
REFUSED_BY_THE_GATE = "the gate refused the connection"
SESSION_CLASS_PREFIXES = ("tcp.session.", "session.service.", "gate.svc.stream", "authz.service.deny")
APPROVAL_EVENT_LINE = re.compile(r'"(?:event|type)":"service\.(?:requested|approved|rejected|out_of_sync|in_sync|superseded)"')


def label_flow(labels):
    return "{ " + ", ".join("{}: {}".format(key, value) for key, value in sorted(labels.items())) + " }"


def services_block(services):
    lines = ["services:"]
    for service in services:
        lines.append("  - kind: {}".format(service["kind"]))
        lines.append("    name: {}".format(service["name"]))
        if service.get("address"):
            lines.append("    address: {}".format(service["address"]))
        if service.get("labels"):
            lines.append("    labels: {}".format(label_flow(service["labels"])))
        if service.get("settings"):
            lines.append("    {}: {}".format(service["kind"], json.dumps(service["settings"], sort_keys=True)))
    return "\n".join(lines) + "\n"


def restart_agent(stand, node):
    stopped = stand.agent_stop(node)
    if stopped != "0":
        raise StepFailed("the agent on {} stopped with {}".format(node, stopped))
    stand.agent_start(node)


def add_services(stand, node, services):
    if node not in stand.agent_bases:
        stand.agent_bases[node] = stand.on_node(node, ["cat", AGENT_CONFIG]).out
    base = stand.agent_bases[node]
    stand.agent_config(node, base.rstrip("\n") + "\n" + services_block(services))
    restart_agent(stand, node)


def restore_agent(stand, node):
    if node not in stand.agent_bases:
        return
    stand.agent_config(node, stand.agent_bases.pop(node))
    restart_agent(stand, node)


def listed(stand, state=None):
    path = "/v1/admin/services?limit=200" + ("&state={}".format(state) if state else "")
    status, body = stand.api("GET", path)
    if status != 200 or body is None:
        raise StepFailed("the service list answered {} {}".format(status, body))
    return body["services"]


def find(stand, node, kind, name, state=None):
    for service in listed(stand, state):
        if service["node"]["name"] == node and service["kind"] == kind and service["name"] == name:
            return service
    return None


def wait_service(stand, node, kind, name, state, timeout=60):
    holder = {}

    def reached():
        holder["service"] = find(stand, node, kind, name, state)
        return holder["service"] is not None

    stand.wait_until("{} service {} on {} to be {}".format(kind, name, node, state), reached, timeout)
    return holder["service"]


def approve(stand, service_id, labels=None):
    body = {} if labels is None else {"labels": labels}
    return stand.api("POST", "/v1/admin/services/{}/approve".format(service_id), body)


def remove(stand, service_id):
    return stand.api("DELETE", "/v1/admin/services/{}".format(service_id))


def start_target(stand, node, directory, port, user="deploy"):
    started = exec_detached(container(node), [
        "python3", "-m", "http.server", str(port), "--bind", "127.0.0.1", "--directory", directory,
    ], user=user)
    if not started.ok:
        raise StepFailed("cannot start the target on {}: {}".format(node, started.text()))
    probe = "import urllib.request; urllib.request.urlopen('http://127.0.0.1:{}/', timeout=3).read()".format(port)
    stand.wait_until("the target on {}:{}".format(node, port), lambda: stand.on_node(node, ["python3", "-c", probe]).ok, 30)


def stop_target(stand, node, port):
    stand.on_node(node, ["pkill", "-f", "http.server {} ".format(port)])
    probe = "import socket; socket.create_connection(('127.0.0.1', {}), timeout=2)".format(port)
    stand.wait_until("the target on {}:{} to stop".format(node, port), lambda: not stand.on_node(node, ["python3", "-c", probe]).ok, 30)


def free_port(stand, user):
    shown = stand.on_client([
        "python3", "-c", "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])",
    ], user=user)
    if not shown.ok or not shown.out.strip().isdigit():
        raise StepFailed("no free port: {}".format(shown.text()))
    return int(shown.out.strip())


class Proxy:
    def __init__(self, stand, user, stream, port):
        self.stand = stand
        self.user = user
        self.stream = stream
        self.port = port

    def stop(self, timeout=15):
        pattern = "jaunt proxy .* --port {}".format(self.port)
        self.stand.on_client(["pkill", "-TERM", "-u", self.user, "-f", pattern], user=self.user)
        status = self.stream.finish(timeout)
        if status == 124:
            self.stand.on_client(["pkill", "-KILL", "-u", self.user, "-f", pattern], user=self.user)
        return status

    def output(self):
        return self.stream.output()


def start_proxy(stand, user, kind_words, port=None):
    port = port or free_port(stand, user)
    stream = Streaming(stand_exec(stand, user, ["jaunt", "proxy", *kind_words, "--port", str(port)]))
    if stream.wait_for_line(LISTENING, 30) is None:
        stream.finish(5)
        raise StepFailed("the proxy printed no listening address:\n" + stream.output())
    return Proxy(stand, user, stream, port)


def stand_exec(stand, user, argv):
    return exec_argv(container("client"), argv, user=user, env=stand.user_env(user))


def fetch_through(stand, user, port, path, target, timeout=60):
    return stand.on_client([
        "curl", "-sS", "--max-time", str(timeout), "-o", target, "-w", "%{http_code}", "http://127.0.0.1:{}/{}".format(port, path),
    ], user=user, timeout=timeout + 30)


def fetch_in_parallel(stand, user, port, path, targets, timeout=60):
    script = 'for t in "$@"; do curl -sS --max-time {} -o "$t" "http://127.0.0.1:{}/{}" & done; wait'.format(timeout, port, path)
    return stand.on_client(["sh", "-c", script, "sh", *targets], user=user, timeout=timeout + 30)


HOLD = """
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.sendall(b"GET /" + sys.argv[2].encode() + b" HTTP/1.1\\r\\nHost: held\\r\\n")
print("held", flush=True)
while s.recv(4096):
    pass
print("closed", flush=True)
"""


def hold_connection(stand, user, port, path):
    stream = Streaming(stand_exec(stand, user, ["python3", "-c", HOLD, str(port), path]))
    if stream.wait_for_line("held", 30) is None:
        stream.finish(5)
        raise StepFailed("the held connection never opened:\n" + stream.output())
    return stream


def copy_out(remote, local):
    os.makedirs(os.path.dirname(local), exist_ok=True)
    copied = engine.engine("cp", "{}:{}".format(container("client"), remote), local)
    if not copied.ok:
        raise StepFailed("copying {} out of the client failed: {}".format(remote, copied.text()))
    with open(local, "rb") as handle:
        return handle.read()


def events_since(stand, marker, prefix, where=None, **fields):
    found = audit.of_type(audit.after(stand.audit_events(type=prefix), marker), prefix)
    matching = [event for event in found if all(event["fields"].get(key) == value for key, value in fields.items())]
    return [event for event in matching if where is None or where(event)]


def wait_events(stand, marker, prefix, count, timeout=30, where=None, **fields):
    holder = {}

    def enough():
        holder["events"] = events_since(stand, marker, prefix, where, **fields)
        return len(holder["events"]) >= count

    stand.wait_until("{} {} events".format(count, prefix), enough, timeout, interval=1)
    return holder["events"]


def policy_path(stand, name):
    return os.path.join(stand.etc, "policy", name)


def put_policy(stand, name, text):
    marker = stand.marker()
    write_file(policy_path(stand, name), text)
    wait_policy_reload(stand, marker)


def drop_policy(stand, name):
    marker = stand.marker()
    path = policy_path(stand, name)
    if os.path.exists(path):
        os.remove(path)
        wait_policy_reload(stand, marker)


def wait_policy_reload(stand, marker, timeout=30):
    def applied():
        reloads = audit.of_type(audit.after(stand.audit_events(type="policy.reload"), marker), "policy.reload")
        if any(event["fields"].get("applied") is False for event in reloads):
            raise StepFailed("a policy reload was refused: {}".format([event["fields"] for event in reloads]))
        return any(event["fields"].get("applied") is True for event in reloads)

    stand.wait_until("the policy to reload", applied, timeout, interval=1)


def cli(stand, user, argv, timeout=60):
    return stand.on_client(["jaunt", *argv], user=user, timeout=timeout)


def session_class(events):
    return [event for event in events if event["type"].startswith(SESSION_CLASS_PREFIXES)]


def without_approval_lines(text):
    return "\n".join(line for line in text.splitlines() if not APPROVAL_EVENT_LINE.search(line))
