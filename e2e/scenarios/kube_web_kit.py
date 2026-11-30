import calendar
import re
import time

from stand import audit, cast, recordings
from stand.layout import KUBE_CLUSTER
from stand.report import StepFailed
from stand.webdrive import Browser

from . import kube_exec, kube_kit as kit

ENV_POD = "webenv"
TWIN_POD = "twin"
MAIN = "main"
ABSENT = "nosuchpod"
READY_SECS = 60
TICKET_TTL_SECS = 30
CLOSE_SECS = 30
CHILD_SECS = 30
FRACTION = re.compile(r"\.(\d+)")

WORKLOAD = """apiVersion: v1
kind: Pod
metadata:
  name: {env_pod}
  namespace: {ns}
  annotations: {{ e2e.test/marker: "{note}" }}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: {main}
      image: {image}
      imagePullPolicy: Never
      env:
        - {{ name: WEB_ENV_MARKER, value: "{env}" }}
      command: ["sleep", "100000"]
---
apiVersion: v1
kind: Pod
metadata: {{ name: {twin}, namespace: {ns} }}
spec:
  terminationGracePeriodSeconds: 1
  containers:
    - name: a
      image: {image}
      imagePullPolicy: Never
      command: ["sleep", "100000"]
    - name: b
      image: {image}
      imagePullPolicy: Never
      command: ["sleep", "100000"]
"""


def target(namespace=kit.NAMESPACE, pod=ENV_POD, container=MAIN, user=None, cluster=KUBE_CLUSTER):
    return {"cluster": cluster, "namespace": namespace, "pod": pod, "container": container, "user": user}


class Web:
    def __init__(self, stand, kube):
        self.stand = stand
        self.kube = kube
        self.sessions = {}
        self.browsers = {}
        self.bodies = []
        self.tickets = []
        self.typed = []
        self.secrets = []
        self.parents = []
        self.children = []
        self.runs = {}
        self.windows = {}
        self.waited = 0.0
        self.retries = 0
        self.env_marker = recordings.unique_token("kube-env")
        self.note_marker = recordings.unique_token("kube-note")

    def sign_in(self, name, hint=None):
        jar = "/tmp/k8e-web-{}".format(name)
        self.sessions[name] = self.stand.web_login(hint or name.rstrip("0123456789").rstrip("-"), jar)
        self.sessions[name]["name"] = name
        self.browsers[name] = Browser(name, self.sessions[name])
        return self.browsers[name]

    def user_id(self, name):
        return self.sessions[name]["user_id"]

    def browser(self, name):
        return self.browsers[name]

    def collected(self):
        texts = list(self.bodies)
        for browser in self.browsers.values():
            texts.extend(browser.bodies)
        return texts

    def rate_waits(self):
        browsers = list(self.browsers.values())
        return self.retries + sum(browser.retries for browser in browsers), self.waited + sum(browser.waited for browser in browsers)

    def stop(self):
        for browser in self.browsers.values():
            self.bodies.extend(browser.bodies)
            self.retries += browser.retries
            self.waited += browser.waited
            browser.stop()
        self.browsers = {}


def workload_text(web):
    return WORKLOAD.format(
        env_pod=ENV_POD, twin=TWIN_POD, ns=kit.NAMESPACE, main=MAIN, image=web.kube.pod_image(web.stand.tool_image),
        env=web.env_marker, note=web.note_marker)


def seconds(text):
    stamp, _, _ = text.partition(".")
    base = calendar.timegm(time.strptime(stamp.rstrip("Z"), "%Y-%m-%dT%H:%M:%S"))
    found = FRACTION.search(text)
    return base + (float("0." + found.group(1)) if found else 0.0)


def events_of(stand, marker, prefix, **fields):
    return kit.events(stand, marker, prefix, **fields)


def within(events, window):
    return [event for event in events if window[0] < (event["time"], event.get("id", "")) <= window[1]]


def user_events(stand, marker, prefix, user_id, **fields):
    return audit.by_actor(events_of(stand, marker, prefix, **fields), user_id)


def wait_user_events(stand, marker, prefix, user_id, count, timeout=30, **fields):
    holder = {}

    def enough():
        holder["events"] = user_events(stand, marker, prefix, user_id, **fields)
        return len(holder["events"]) >= count

    stand.wait_until("{} {} events of the user".format(count, prefix), enough, timeout, interval=1)
    return holder["events"]


def session_events_now(stand, marker, prefix, session_id):
    return audit.of_session(events_of(stand, marker, prefix), session_id)


def session_events(stand, marker, prefix, session_id, count=1, timeout=30):
    holder = {}

    def enough():
        holder["events"] = audit.of_session(events_of(stand, marker, prefix), session_id)
        return len(holder["events"]) >= count

    stand.wait_until("{} {} events of {}".format(count, prefix, session_id[:10]), enough, timeout, interval=1)
    return holder["events"]


def denial_of(stand, reference):
    status, page = stand.api("GET", "/v1/admin/audit?ref={}".format(reference))
    found = page["events"] if status == 200 and page else []
    if len(found) != 1:
        raise StepFailed("GET /v1/admin/audit?ref={} answered {} with {} events".format(reference, status, len(found)))
    return found[0]


def web_sessions(stand):
    found = []
    cursor = None
    for _ in range(20):
        path = "/v1/admin/sessions?origin=web&limit=100" + ("&cursor={}".format(cursor) if cursor else "")
        status, page = stand.api("GET", path)
        if status != 200 or page is None:
            raise StepFailed("the session list answered {} {}".format(status, page))
        found.extend(page["sessions"])
        cursor = page.get("next")
        if not cursor:
            break
    return found


def child_of(stand, parent_id):
    holder = {}

    def reported():
        holder["found"] = [row for row in web_sessions(stand) if row.get("parent_session_id") == parent_id]
        return bool(holder["found"])

    stand.wait_until("the child session of {}".format(parent_id[:10]), reported, CHILD_SECS, interval=1)
    return holder["found"]


def open_terminal(step, web, name, label, aim, cols=100, rows=30, ready=True):
    browser = web.browser(name)
    ticket = browser.ticket(aim)
    step.expect(ticket["status"] == 200 and ticket["body"] and set(ticket["body"]) == {"ticket", "expires_in"}, str(ticket)[:300])
    step.expect(ticket["body"]["expires_in"] == 30 and len(ticket["body"]["ticket"]) == 43, str(ticket["body"]["expires_in"]))
    web.tickets.append(ticket["body"]["ticket"])
    opened = browser.open(label, aim, ticket["body"]["ticket"], cols=cols, rows=rows)
    step.expect(opened["status"] == 101 and opened["accept_ok"] and opened["protocol"] == "jaunt-terminal.v1", str(opened)[:400])
    step.expect(opened["alpn"] in (None, "http/1.1"), str(opened["alpn"]))
    if not ready:
        return ticket["body"]["ticket"], None
    found = browser.wait_event(label, "ready", READY_SECS)
    step.expect(found, "no ready message of {}: {}".format(label, browser.messages(label)))
    message = found[1]["message"]
    step.expect(message["session_id"].startswith("k-") and len(message["session_id"]) == 34, str(message))
    step.expect(message["account_created"] is False and "home" not in message, str(message))
    web.parents.append(message["session_id"])
    return ticket["body"]["ticket"], message


def progress_order(step, browser, label):
    kinds = [message.get("stage") or message["t"] for message in browser.messages(label)]
    step.expect(kinds[:3] == ["node", "shell", "ready"], "the messages before the shell are {}".format(kinds))


def finish_terminal(step, browser, label, status=0):
    browser.call("send", label=label, text="exit {}\n".format(status))
    closed = browser.wait_event(label, "closed", CLOSE_SECS)
    step.expect(closed and closed[1]["code"] == 1000, "the terminal {} did not close with 1000: {}".format(label, browser.messages(label)[-3:]))
    exits = [message for message in browser.messages(label) if message["t"] == "exit"]
    step.expect(len(exits) == 1 and exits[0] == {"t": "exit", "status": status, "signal": None}, str(exits))
    return closed


def read_cast(stand, child_id, name):
    detail, header, events = kube_exec.parsed_cast(stand, child_id, name)
    return detail, events


def cast_output(events):
    return cast.joined(events, "o"), cast.joined(events, "i")
