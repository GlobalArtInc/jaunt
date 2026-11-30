import json
import os
import subprocess
import threading
import time

from . import engine
from .layout import CA_PEM, ROOT, WEB_ORIGIN, container
from .report import StepFailed

CLIENT = os.path.join(ROOT, "e2e", "stand", "webws.py")
CLIENT_REMOTE = "/usr/local/lib/webws.py"
CALL_SECS = 60
PATIENT_CALL_SECS = 150
READER_JOIN_SECS = 5


def install(stand):
    copied = engine.engine("cp", CLIENT, "{}:{}".format(container("client"), CLIENT_REMOTE))
    if not copied.ok:
        raise StepFailed("copying the console client into the client container failed: " + copied.text())


class Browser:
    def __init__(self, label, session):
        self.label = label
        self.session = session
        argv = engine.exec_argv(
            container("client"), ["python3", "-I", CLIENT_REMOTE, "--origin", WEB_ORIGIN, "--ca", CA_PEM], interactive=True)
        self.process = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, bufsize=1)
        self.cond = threading.Condition()
        self.results = {}
        self.events = []
        self.garbage = []
        self.errors = []
        self.bodies = []
        self.waited = 0.0
        self.retries = 0
        self.count = 0
        self.readers = [
            threading.Thread(target=self.read_out, daemon=True),
            threading.Thread(target=self.read_err, daemon=True),
        ]
        for reader in self.readers:
            reader.start()
        self.call("session", jar=session["jar"], csrf=session["csrf"])

    def read_out(self):
        for line in self.process.stdout:
            arrived = time.monotonic()
            try:
                value = json.loads(line)
            except ValueError:
                value = None
            with self.cond:
                if isinstance(value, dict) and "id" in value:
                    self.results[value["id"]] = (arrived, value)
                elif isinstance(value, dict) and "event" in value:
                    self.events.append((arrived, value))
                    self.bodies.append(line.rstrip("\n"))
                else:
                    self.garbage.append(line.rstrip("\n")[:300])
                self.cond.notify_all()
        with self.cond:
            self.cond.notify_all()

    def read_err(self):
        for line in self.process.stderr:
            with self.cond:
                self.errors.append(line.rstrip("\n"))

    def diagnostics(self):
        with self.cond:
            return "stderr: {}; unparsed: {}".format(" | ".join(self.errors[-5:])[:600], self.garbage[-3:])

    def call(self, op, limit=CALL_SECS, **fields):
        self.count += 1
        ident = self.count
        sent = time.monotonic()
        try:
            self.process.stdin.write(json.dumps(dict(fields, op=op, id=ident)) + "\n")
            self.process.stdin.flush()
        except OSError as error:
            raise StepFailed("the console client of {} is gone: {} ({})".format(self.label, error, self.diagnostics()))
        deadline = sent + limit
        while True:
            with self.cond:
                if ident in self.results:
                    arrived, value = self.results.pop(ident)
                    break
                exited = self.process.poll() is not None
                remaining = deadline - time.monotonic()
                if not exited and remaining > 0:
                    self.cond.wait(min(remaining, 1.0))
                    continue
            if exited:
                self.readers[0].join(READER_JOIN_SECS)
                with self.cond:
                    if ident in self.results:
                        arrived, value = self.results.pop(ident)
                        break
                raise StepFailed("the console client of {} ended during {}: {}".format(self.label, op, self.diagnostics()))
            raise StepFailed("the console client of {} gave no answer to {} in {} s: {}".format(self.label, op, limit, self.diagnostics()))
        if "error" in value:
            raise StepFailed("the console client of {} failed {}: {}".format(self.label, op, value["error"]))
        self.waited += value.get("waited", 0.0)
        self.retries += value.get("retries", 0)
        for field in ("text", "output"):
            if value.get(field):
                self.bodies.append(value[field])
        value["sent_at"] = sent
        value["arrived_at"] = arrived
        return value

    def http(self, method, path, body=None, patient=True, **fields):
        return self.call("http", method=method, path=path, body=body, patient=patient, limit=PATIENT_CALL_SECS, **fields)

    def get(self, path, **fields):
        return self.http("GET", path, **fields)

    def post(self, path, body, patient=True, **fields):
        return self.http("POST", path, body, patient=patient, **fields)

    def ticket(self, target, **fields):
        return self.post("/v1/web/kube/ticket", target, **fields)

    def open(self, label, target, ticket, patient=True, **fields):
        return self.call("open", label=label, target=target, ticket=ticket, patient=patient, limit=PATIENT_CALL_SECS, **fields)

    def wait_event(self, label, kind, timeout, since=0.0):
        deadline = time.monotonic() + timeout
        with self.cond:
            while True:
                for arrived, value in self.events:
                    if arrived < since or value.get("label") != label:
                        continue
                    if value["event"] == kind or (value["event"] == "message" and value["message"].get("t") == kind):
                        return arrived, value
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self.process.poll() is not None:
                    return None
                self.cond.wait(min(remaining, 0.5))

    def messages(self, label):
        with self.cond:
            return [value["message"] for _, value in self.events if value["event"] == "message" and value.get("label") == label]

    def closed(self, label):
        with self.cond:
            for _, value in self.events:
                if value["event"] == "closed" and value.get("label") == label:
                    return value
        return None

    def stop(self):
        try:
            self.process.stdin.close()
        except OSError:
            pass
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        for reader in self.readers:
            reader.join(5)
