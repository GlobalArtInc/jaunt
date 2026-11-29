import hashlib
import json
import os
import time
import uuid

from stand import audit, services
from stand.layout import OUT, PROJECT

NODE = "node-a"
SERVICE = "web"
TARGET_PORT = 8080
TARGET_ADDRESS = "127.0.0.1:{}".format(TARGET_PORT)
TARGET_DIR = "/srv/e2e-web"
SERVE_DEADLINE_SECS = 150
PAYLOAD_BYTES = 1 << 20
PAYLOAD_NAME = "known.bin"
MARKER_NAME = "marker.txt"
GENERATE = "import sys; sys.stdout.buffer.write(bytes((i * 31 + (i >> 8)) & 255 for i in range({})))".format(PAYLOAD_BYTES)
REVOKE_FILE = "e2e-tcp-revoke.yaml"
REVOKE_POLICY = """apiVersion: jaunt/v1
kind: Role
metadata: { name: tcp-revoked }
spec:
  members: { users: [alice@e2e.test] }
  deny:
    tcp: { services: { name: [web] } }
"""
ARTIFACTS = os.path.join(OUT, "artifacts", PROJECT, "tcp")


def payload():
    return bytes((i * 31 + (i >> 8)) & 255 for i in range(PAYLOAD_BYTES))


def reaches(stand, step, port, token):
    shown = services.fetch_through(stand, "alice", port, MARKER_NAME, "/tmp/tcp-marker")
    step.expect(shown.ok and shown.out.strip() == "200", "marker: {}".format(shown.text()))
    return stand.on_client(["cat", "/tmp/tcp-marker"], user="alice").out == token


def refused(stand, port, path="/tmp/tcp-refused"):
    stand.on_client(["rm", "-f", path], user="alice")
    shown = services.fetch_through(stand, "alice", port, MARKER_NAME, path, timeout=20)
    left = stand.on_client(["sh", "-c", "wc -c < {} 2>/dev/null || echo 0".format(path)], user="alice").out.strip()
    return shown, left


def run(stand, report):
    marker = stand.marker()
    token = "tcp-e2e-" + uuid.uuid4().hex
    node_id = stand.node_ids[NODE]
    proxies = []
    try:
        prepare(stand, report, token)
        approved_at = announce_and_approve(stand, report, marker, node_id)
        serve_after_approval(stand, report, approved_at)
        listings(stand, report)
        carry(stand, report, marker, node_id, token, proxies)
        refuse_bob(stand, report, proxies)
        hold_and_close(stand, report, proxies)
        revoke(stand, report, token, proxies)
        upstream_down(stand, report, token, proxies)
    finally:
        cleanup(stand, report, proxies)


def prepare(stand, report, token):
    with report.step("a plain HTTP server on {} serves a known file and a marker on {}".format(NODE, TARGET_ADDRESS)) as step:
        made = stand.on_node(NODE, ["sh", "-c", "rm -rf {d} && mkdir -p {d} && chmod 0755 {d}".format(d=TARGET_DIR)])
        step.expect(made.ok, made.text())
        written = stand.on_node(NODE, ["sh", "-c", 'python3 -c "{}" >{}/{} && printf "%s" "{}" >{}/{} && chmod 0644 {}/*'.format(
            GENERATE, TARGET_DIR, PAYLOAD_NAME, token, TARGET_DIR, MARKER_NAME, TARGET_DIR)])
        step.expect(written.ok, written.text())
        size = stand.on_node(NODE, ["stat", "-c", "%s", "{}/{}".format(TARGET_DIR, PAYLOAD_NAME)]).out.strip()
        step.expect(size == str(PAYLOAD_BYTES), "the file is {} bytes".format(size))
        services.start_target(stand, NODE, TARGET_DIR, TARGET_PORT)


def announce_and_approve(stand, report, marker, node_id):
    with report.step("node-a announces the tcp service web and it waits as pending") as step:
        services.add_services(stand, NODE, [
            {"kind": "tcp", "name": SERVICE, "address": TARGET_ADDRESS, "labels": {"env": "stand"}},
        ])
        found = services.wait_service(stand, NODE, "tcp", SERVICE, "pending")
        step.expect(found["labels"] == {"env": "stand"}, "labels {}".format(found["labels"]))
        step.expect(found["address_hint"] == TARGET_ADDRESS, "address hint {}".format(found["address_hint"]))
        step.expect(found["node"]["id"] == node_id and found["node"]["connected"], "node {}".format(found["node"]))
        stand.service_ids[SERVICE] = found["id"]
        step.expect(services.find(stand, NODE, "tcp", SERVICE, "approved") is None, "web is already approved")

    with report.step("alice does not see a pending service") as step:
        shown = services.cli(stand, "alice", ["ls", "--kind", "tcp"])
        step.expect(shown.ok and SERVICE not in shown.out, shown.text())

    with report.step("the admin approves web through the admin API") as step:
        status, body = services.approve(stand, stand.service_ids[SERVICE])
        step.expect(status == 200 and body, "approve answered {} {}".format(status, body))
        step.expect(body["service"]["state"] == "approved", str(body["service"]))
        found = services.find(stand, NODE, "tcp", SERVICE, "approved")
        step.expect(found is not None and found["approved_by"] == "web:" + stand.admin["user_id"], "approved_by {}".format(found))
        approved_at = time.monotonic()

    with report.step("audit: service.requested and service.approved for web, approved by the admin") as step:
        events = audit.after(stand.audit_events(), marker)
        mine = [event for event in audit.of_type(events, "service.") if event["fields"].get("name") == SERVICE]
        step.expect(audit.appears_in_order(mine, ["service.requested", "service.approved"]), audit.kinds(mine))
        approved = audit.of_type(mine, "service.approved")
        step.expect(approved and approved[0]["actor"] == "web:" + stand.admin["user_id"], "approved: {}".format(approved))
        step.expect(approved[0]["fields"].get("address") == TARGET_ADDRESS, "the approved address is not in service.approved: {}".format(approved[0]["fields"]))
        step.expect(approved[0]["fields"].get("settings"), "no settings in service.approved: {}".format(approved[0]["fields"]))
    return approved_at


def serve_after_approval(stand, report, approved_at):
    with report.step("the agent picks up the approval on its own and serves web once its certificate is ready") as step:
        proxy = services.start_proxy(stand, "alice", ["tcp", SERVICE])
        try:
            stand.wait_until("web to answer through the proxy", lambda: services.fetch_through(
                stand, "alice", proxy.port, MARKER_NAME, "/tmp/tcp-ready", timeout=10).out.strip() == "200", SERVE_DEADLINE_SECS, interval=2)
        finally:
            proxy.stop()
        step.note("web answered {:.1f} s after the approval".format(time.monotonic() - approved_at))


def listings(stand, report):
    with report.step("jaunt ls --kind tcp lists web for alice with its label, and nothing for bob") as step:
        stand.wait_until("web in the list of alice", lambda: SERVICE in services.cli(stand, "alice", ["ls", "--kind", "tcp"]).out, 30)
        alice = services.cli(stand, "alice", ["ls", "--kind", "tcp"])
        row = [line.split() for line in alice.out.splitlines() if line.split()[:2] == ["tcp", SERVICE]]
        step.expect(alice.ok and row and "env=stand" in row[0], alice.text())
        as_json = services.cli(stand, "alice", ["ls", "--kind", "tcp", "--format", "json"])
        listed = json.loads(as_json.out)["services"] if as_json.ok else []
        step.expect([entry["name"] for entry in listed] == [SERVICE], as_json.text())
        bob = services.cli(stand, "bob", ["ls", "--kind", "tcp"])
        step.expect(bob.ok and SERVICE not in bob.out, bob.text())

    with report.step("login stored services.json (mode 0600) that names jaunt-svc/1") as step:
        stored = stand.on_client(["sh", "-c", "stat -c '%a' /home/alice/.jaunt/default/services.json && cat /home/alice/.jaunt/default/services.json"], user="alice")
        step.expect(stored.ok and stored.out.startswith("600"), stored.text()[:200])
        parsed = json.loads(stored.out.split("\n", 1)[1])
        step.expect("jaunt-svc/1" in json.dumps(parsed), "no jaunt-svc/1 in services.json")


def carry(stand, report, marker, node_id, token, proxies):
    transfers = stand.marker()
    with report.step("alice's proxy carries a download: the bytes equal the file") as step:
        proxy = services.start_proxy(stand, "alice", ["tcp", SERVICE])
        proxies.append(proxy)
        step.expect(proxy.output().count("Listening on 127.0.0.1:{}".format(proxy.port)) == 1, proxy.output())
        shown = services.fetch_through(stand, "alice", proxy.port, PAYLOAD_NAME, "/tmp/tcp-one.bin")
        step.expect(shown.ok and shown.out.strip() == "200", "curl: {}\n{}".format(shown.text(), proxy.output()))
        got = services.copy_out("/tmp/tcp-one.bin", os.path.join(ARTIFACTS, "one.bin"))
        step.expect(got == payload(), "the download differs: {} bytes, sha256 {}".format(len(got), hashlib.sha256(got).hexdigest()))
        step.expect(reaches(stand, step, proxy.port, token), "the marker file came back different")

    with report.step("a second and a third connection run in parallel through the same proxy") as step:
        targets = ["/tmp/tcp-par-1.bin", "/tmp/tcp-par-2.bin"]
        shown = services.fetch_in_parallel(stand, "alice", proxies[0].port, PAYLOAD_NAME, targets)
        step.expect(shown.ok, shown.text())
        for index, target in enumerate(targets, start=1):
            got = services.copy_out(target, os.path.join(ARTIFACTS, "par-{}.bin".format(index)))
            step.expect(got == payload(), "parallel download {} differs: {} bytes".format(index, len(got)))

    with report.step("audit: the sessions of alice are routed, started and ended by the server, the gate counts the bytes") as step:
        alice = stand.certs["alice"]["principal"]
        streams = services.wait_events(
            stand, transfers, "gate.svc.stream", 3, service=SERVICE, outcome="closed", reason="closed",
            where=lambda event: event["fields"]["bytes_down"] >= PAYLOAD_BYTES)
        ends = services.events_since(stand, transfers, "session.service.end", outcome="closed")
        routed = services.events_since(stand, transfers, "session.service.routed", service=SERVICE)
        started = services.events_since(stand, transfers, "session.service.start", service=SERVICE)
        step.expect(len(streams) == 3, "streams that carried the file: {}".format([event["fields"]["bytes_down"] for event in streams]))
        step.expect(len(routed) >= 3 and len(started) >= 3 and len(ends) >= 3, "routed {} started {} ended {}".format(len(routed), len(started), len(ends)))
        step.expect(all(event["actor"] == alice and event.get("node") == node_id for event in routed + started + ends + streams),
                    "actors or nodes differ: {}".format({(event["actor"], event.get("node")) for event in routed + started + ends + streams}))
        step.expect(all(event["fields"]["bytes_up"] > 0 for event in streams), str([event["fields"] for event in streams]))

    with report.step("audit: tcp.session.start and tcp.session.end of the agent, reason closed and bytes moved") as step:
        alice = stand.certs["alice"]["principal"]
        big = services.wait_events(
            stand, transfers, "tcp.session.end", 3, service=SERVICE,
            where=lambda event: event["fields"]["bytes_down"] >= PAYLOAD_BYTES)
        ends = services.events_since(stand, transfers, "tcp.session.end", service=SERVICE)
        starts = services.events_since(stand, transfers, "tcp.session.start", service=SERVICE)
        step.expect(len(big) == 3, "sessions that carried the file: {}".format(len(big)))
        step.expect(all(event["actor"] == alice for event in starts + ends), "actors: {}".format({event["actor"] for event in starts + ends}))
        step.expect(all(event.get("node") == node_id for event in starts + ends), "nodes: {}".format({event.get("node") for event in starts + ends}))
        step.expect({event["fields"]["reason"] for event in ends} == {"closed"}, "reasons: {}".format([event["fields"]["reason"] for event in ends]))
        step.expect(all(event["fields"]["bytes_up"] > 0 and event["fields"]["bytes_down"] > 0 for event in ends), str([event["fields"] for event in ends]))
        step.expect({event["session_id"] for event in starts} >= {event["session_id"] for event in ends}, "ends without starts")

    with report.step("audit: no content of the transfer anywhere, no upstream address in session events or logs") as step:
        events = audit.after(stand.audit_events(), marker)
        trail = json.dumps(events)
        sessions = json.dumps(services.session_class(events))
        logs = stand.tail_of("jauntd", 2000) + stand.tail_of("client", 200)
        step.expect(token not in trail, "the transfer content is in the audit trail")
        step.expect(token not in logs, "the transfer content is in the jauntd or client log")
        step.expect(services.session_class(events), "no session events to scan")
        step.expect(TARGET_ADDRESS not in sessions, "the upstream address is in a session event")
        step.expect(TARGET_ADDRESS not in services.without_approval_lines(logs), "the upstream address is in a log line that is not an approval event")


def refuse_bob(stand, report, proxies):
    with report.step("bob's proxy starts, every connection through it is refused with a clear message") as step:
        before = stand.marker()
        proxy = services.start_proxy(stand, "bob", ["tcp", SERVICE])
        proxies.append(proxy)
        stand.on_client(["rm", "-f", "/tmp/tcp-bob"], user="bob")
        shown = services.fetch_through(stand, "bob", proxy.port, MARKER_NAME, "/tmp/tcp-bob", timeout=20)
        step.expect(not shown.ok, "curl succeeded for bob: {}".format(shown.text()))
        got = stand.on_client(["sh", "-c", "wc -c < /tmp/tcp-bob 2>/dev/null || echo 0"], user="bob").out.strip()
        step.expect(got == "0", "bob received {} bytes".format(got))
        stand.wait_until("the refusal line of bob's proxy", lambda: services.REFUSED_BY_THE_GATE in proxy.output(), 20)
        step.expect(proxy.stream.running(), "the proxy stopped instead of refusing connection by connection")
        step.note(proxy.output().strip().splitlines()[-1])
        status = proxy.stop()
        step.expect(status == 0, "the proxy exited with {}".format(status))

    with report.step("audit: authz.service.deny for bob, no session for bob") as step:
        denies = services.wait_events(stand, before, "authz.service.deny", 1, service=SERVICE)
        bob = stand.certs["bob"]["principal"]
        mine = audit.by_actor(denies, bob)
        step.expect(mine, "no deny for bob: {}".format(denies))
        step.note(str(mine[0]["fields"]))
        everything = audit.after(stand.audit_events(), before)
        step.expect(not audit.by_actor([event for event in everything if event["type"].startswith(("tcp.", "session.service."))], bob),
                    "a session event exists for bob: {}".format(audit.kinds(audit.by_actor(everything, bob))))


def hold_and_close(stand, report, proxies):
    held = {}
    with report.step("closing the proxy ends a session that is held open") as step:
        before = stand.marker()
        held["before"] = before
        proxy = services.start_proxy(stand, "alice", ["tcp", SERVICE])
        proxies.append(proxy)
        stream = services.hold_connection(stand, "alice", proxy.port, PAYLOAD_NAME)
        started = services.wait_events(stand, before, "session.service.start", 1, service=SERVICE)
        held["session_id"] = started[0]["session_id"]
        step.expect(not services.events_since(stand, before, "session.service.end"), "the session ended before the proxy was closed")
        status = proxy.stop()
        step.expect(status == 0, "the proxy exited with {}".format(status))
        step.expect(stream.finish(30) == 0 and "closed" in stream.output(), "the held connection did not end: {}".format(stream.output()))
        ended = services.wait_events(stand, before, "session.service.end", 1)
        step.expect(ended[0]["session_id"] == held["session_id"], "end of another session: {}".format(ended[0]))
        step.expect(ended[0]["fields"]["outcome"] in ("closed", "protocol_error"), str(ended[0]["fields"]))
        step.note("outcome {}".format(ended[0]["fields"]["outcome"]))
        step.expect(ended[0]["fields"]["bytes_in"] > 0, str(ended[0]["fields"]))

    with report.step("audit: the agent ends the held session with tcp.session.end") as step:
        ends = services.wait_events(stand, held["before"], "tcp.session.end", 1, service=SERVICE)
        step.expect(ends[0]["session_id"] == held["session_id"], "end of another session")
        step.expect(ends[0]["fields"]["bytes_up"] > 0, str(ends[0]["fields"]))
        step.note("reason {}".format(ends[0]["fields"]["reason"]))


def revoke(stand, report, token, proxies):
    with report.step("a policy deny for alice makes a new connection fail, lifting it makes it work again") as step:
        proxy = services.start_proxy(stand, "alice", ["tcp", SERVICE])
        proxies.append(proxy)
        step.expect(reaches(stand, step, proxy.port, token), "no access before the deny")
        before = stand.marker()
        services.put_policy(stand, REVOKE_FILE, REVOKE_POLICY)
        shown, got = refused(stand, proxy.port)
        step.expect(not shown.ok and got == "0", "a connection worked after the deny: {} {} bytes".format(shown.text(), got))
        stand.wait_until("the refusal line", lambda: services.REFUSED_BY_THE_GATE in proxy.output(), 20)
        denies = services.wait_events(stand, before, "authz.service.deny", 1, service=SERVICE)
        step.expect(denies[0]["actor"] == stand.certs["alice"]["principal"], str(denies[0]))
        services.drop_policy(stand, REVOKE_FILE)
        step.expect(reaches(stand, step, proxy.port, token), "no access after the deny was lifted")
        proxy.stop()


def upstream_down(stand, report, token, proxies):
    state = {}
    with report.step("with the target stopped a new connection ends with an upstream error and no bytes") as step:
        proxy = services.start_proxy(stand, "alice", ["tcp", SERVICE])
        proxies.append(proxy)
        step.expect(reaches(stand, step, proxy.port, token), "the target does not answer before it is stopped")
        state["before"] = stand.marker()
        services.stop_target(stand, NODE, TARGET_PORT)
        shown, got = refused(stand, proxy.port)
        step.expect(not shown.ok and got == "0", "bytes came back from a stopped target: {} {}".format(shown.text(), got))
        ended = services.wait_events(stand, state["before"], "session.service.end", 1, outcome="upstream_error")
        step.expect(ended[0]["actor"] == stand.certs["alice"]["principal"], str(ended[0]))
        step.expect(ended[0]["fields"]["bytes_out"] == 0, str(ended[0]["fields"]))
        state["session_id"] = ended[0]["session_id"]
        proxy.stop()

    with report.step("audit: tcp.session.end with reason upstream_error, and no upstream address in session events") as step:
        ends = services.wait_events(stand, state["before"], "tcp.session.end", 1, service=SERVICE, reason="upstream_error")
        step.expect(ends[0]["session_id"] == state["session_id"] and ends[0]["fields"]["bytes_down"] == 0, str(ends[0]))
        trail = json.dumps(services.session_class(audit.after(stand.audit_events(), state["before"])))
        step.expect(TARGET_ADDRESS not in trail, "the upstream address is in a session event")


def cleanup(stand, report, proxies):
    with report.step("cleanup: proxies stopped, the policy deny and the service removed, the agent config restored") as step:
        for proxy in proxies:
            if proxy.stream.running():
                proxy.stop()
        services.drop_policy(stand, REVOKE_FILE)
        services.restore_agent(stand, NODE)
        service_id = stand.service_ids.pop(SERVICE, None)
        if service_id:
            status, body = services.remove(stand, service_id)
            step.expect(status in (200, 204), "removing the service answered {} {}".format(status, body))
        services.stop_target(stand, NODE, TARGET_PORT)
        stand.on_node(NODE, ["rm", "-rf", TARGET_DIR])
        stand.wait_until("node-a to be reachable", lambda: stand.agent_reconnected(NODE), 60)
