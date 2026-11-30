import time

from stand import recordings
from stand.layout import KUBE_CLUSTER

from . import kube_kit as kit, kube_web_kit as wk

EXIT_STATUS = 3
START_SIZE = (100, 30)
NEW_SIZE = (120, 40)


def interact(step, web, name, label, typed, secret):
    browser = web.browser(name)
    browser.call("send", label=label, text="echo {}-$((6*7))\n".format(typed))
    found = browser.call("wait", label=label, text="{}-42".format(typed), timeout=30, limit=45)
    step.expect(found["found"], "the echo never came back:\n" + found["output"][-400:])
    first = browser.call("until", label=label, send="stty size\n", text="{} {}".format(START_SIZE[1], START_SIZE[0]), timeout=30, limit=45)
    step.expect(first["found"], "stty size never showed the size of the connect request:\n" + first["output"][-300:])
    browser.call("resize", label=label, cols=NEW_SIZE[0], rows=NEW_SIZE[1])
    second = browser.call("until", label=label, send="stty size\n", text="{} {}".format(NEW_SIZE[1], NEW_SIZE[0]), timeout=30, limit=45)
    step.expect(second["found"], "stty size never showed the resized terminal:\n" + second["output"][-300:])
    browser.call("send", label=label, text="stty -echo; echo echo-is-$((3+4))\n")
    off = browser.call("wait", label=label, text="echo-is-7", fresh=True, timeout=30, limit=45)
    step.expect(off["found"], "echo was not switched off:\n" + off["output"][-300:])
    browser.call("send", label=label, text="read -r line\n")
    browser.call("send", label=label, text=secret + "\n")
    browser.call("send", label=label, text="echo got-${#line}\n")
    got = browser.call("wait", label=label, text="got-{}".format(len(secret)), fresh=True, timeout=30, limit=45)
    step.expect(got["found"], "the hidden line was not read:\n" + got["output"][-300:])
    browser.call("send", label=label, text="stty echo\n")
    counts = browser.call("count", label=label, needles=[secret])["counts"]
    step.expect(counts[secret] == 0, "the hidden line is in the output of the terminal")
    return wk.finish_terminal(step, browser, label, EXIT_STATUS)


def run_terminals(stand, report, kube, web):
    for name, record_input in (("alice", False), ("dave", True)):
        secret = recordings.unique_token("kube-web-secret")
        typed = recordings.unique_token("kube-web-echo")
        web.secrets.append(secret)
        web.typed.append(typed)
        label = "term-{}".format(name)
        with report.step("{} opens a web terminal in a pod (recordInput {}): the echo comes back, stty size follows the resize, exit {} ends it with 1000".format(
                name, "on" if record_input else "off", EXIT_STATUS)) as step:
            marker = stand.marker()
            started = time.monotonic()
            browser = web.browser(name)
            ticket, ready = wk.open_terminal(step, web, name, label, wk.target())
            step.note("ready {:.1f} s after the ticket request".format(time.monotonic() - started))
            replay = browser.open("replay-{}".format(name), wk.target(), ticket)
            within = time.monotonic() - started
            step.expect(within < wk.TICKET_TTL_SECS - 10, "the replay came {:.1f} s after the ticket was minted: it would prove nothing about use".format(within))
            step.expect(replay["status"] == 403 and replay["body"]["error"] == "denied" and replay["body"]["ref"], str(replay)[:300])
            spent = wk.denial_of(stand, replay["body"]["ref"])
            step.expect(spent["fields"]["reason"] == "ticket_unknown" and spent["actor"] == web.user_id(name), str(spent["fields"]))
            step.note("the ticket of {} was presented again {:.1f} s after it was minted and refused as {}".format(name, within, spent["fields"]["reason"]))
            step.expect(ready["recording"] == ("full" if record_input else "output"), str(ready))
            wk.progress_order(step, web.browser(name), label)
            closed = interact(step, web, name, label, typed, secret)
            step.expect(web.browser(name).call("state", label=label)["violations"] == [], "the terminal broke the frame rules")
            web.runs[name] = {"marker": marker, "parent": ready["session_id"], "ticket": ticket, "typed": typed, "secret": secret, "input": record_input}
            step.note("closed with {} {}".format(closed[1]["code"], closed[1]["reason"]))
        audit_terminal(stand, report, web, name)


def audit_terminal(stand, report, web, name):
    run = web.runs[name]
    session_id = run["parent"]
    marker = run["marker"]
    user_id = web.user_id(name)
    with report.step("audit: terminal.kube.opened and closed, cert.x509.issued with origin web and the Kubernetes session of {} agree".format(name)) as step:
        opened = wk.session_events(stand, marker, "terminal.kube.opened", session_id)
        step.expect(len(opened) == 1, str(opened))
        fields = opened[0]["fields"]
        step.expect(opened[0]["actor"] == user_id and opened[0].get("node") == stand.kube_node_id, str(opened[0]))
        expected = {"cluster": KUBE_CLUSTER, "namespace": kit.NAMESPACE, "pod": wk.ENV_POD, "container": wk.MAIN}
        step.expect({key: fields.get(key) for key in expected} == expected, str(fields))
        step.expect(isinstance(fields["serial"], int) and fields.get("client_addr"), str(fields))
        step.expect(not fields.get("kube_user"), "the ticket named no user but the event does: {}".format(fields))
        closed = wk.session_events(stand, marker, "terminal.kube.closed", session_id)
        step.expect(len(closed) == 1, str(closed))
        end = closed[0]["fields"]
        step.expect(end["reason"] == "exit" and end["exit_status"] == EXIT_STATUS and end["serial"] == fields["serial"], str(end))
        step.expect(end["bytes_in"] > 0 and end["bytes_out"] > 0 and end["duration_ms"] > 0 and not end.get("ref"), str(end))
        issued = [event for event in wk.user_events(stand, marker, "cert.x509.issued", user_id, origin="web") if event["fields"]["serial"] == fields["serial"]]
        step.expect(len(issued) == 1 and issued[0]["fields"]["parent_serial"] != fields["serial"], str(issued))
        run["serial"] = fields["serial"]
        starts = wk.session_events(stand, marker, "kube.session.start", session_id)
        step.expect(len(starts) == 1 and starts[0]["fields"]["service"] == KUBE_CLUSTER and starts[0]["fields"]["user"] == "{}@e2e.test".format(name), str(starts))
        stopped = wk.session_events(stand, marker, "kube.session.end", session_id)
        step.expect(len(stopped) == 1, str(stopped))
        step.note("the Kubernetes session ended with reason {}".format(stopped[0]["fields"].get("reason")))
        status, parent = stand.api("GET", "/v1/admin/sessions/{}".format(session_id))
        step.expect(status == 200 and parent["origin"] == "web" and parent["user_id"] == user_id and parent["parent_session_id"] is None, str(parent))

    with report.step("the exec is a child session of the Kubernetes session with origin web and the agent's events and recording ({} input)".format("with" if run["input"] else "without")) as step:
        children = wk.child_of(stand, session_id)
        step.expect(len(children) == 1, str(children))
        child = children[0]
        step.expect(child["origin"] == "web" and child["user_id"] == user_id and child["parent_session_id"] == session_id, str(child))
        step.expect(child["target"] == "{}/{}/{}".format(kit.NAMESPACE, wk.ENV_POD, wk.MAIN) and child["id"].startswith("kx-"), str(child))
        child_id = child["id"]
        web.children.append(child_id)
        run["child"] = child_id
        starts = wk.session_events(stand, marker, "kube.exec.start", child_id)
        ends = wk.session_events(stand, marker, "kube.exec.end", child_id)
        step.expect(len(starts) == 1 and len(ends) == 1, "{} {}".format(starts, ends))
        end = ends[0]["fields"]
        step.expect(ends[0]["actor"] == user_id and end["exit_status"] == EXIT_STATUS and end["tty"] is True and end["bytes"] > 0, str(end))
        step.expect(end["container"] == wk.MAIN and end["pod"] == wk.ENV_POD and end["namespace"] == kit.NAMESPACE, str(end))
        step.expect(not end.get("recording_incomplete"), "the recording is marked incomplete: {}".format(end))
        detail, events = wk.read_cast(stand, child_id, "web-{}.cast".format(name))
        step.expect(detail["recording"] == "complete" and events is not None, "recording {}".format(detail["recording"]))
        output, typed_in = wk.cast_output(events)
        step.expect("{}-42".format(run["typed"]) in output, "the output of the command is not in the cast")
        step.expect("{} {}".format(NEW_SIZE[1], NEW_SIZE[0]) in output, "the resized terminal is not in the cast")
        step.expect(run["secret"] not in output, "the hidden line is in the output of the cast")
        if run["input"]:
            step.expect("echo {}-$((6*7))\n".format(run["typed"]) in typed_in and run["secret"] in typed_in, "the typed input is missing from the cast: {!r}".format(typed_in[:200]))
        else:
            step.expect(typed_in == "", "input is in the cast although recordInput is off: {!r}".format(typed_in[:200]))
        resizes = [event[2] for event in events if event[1] == "r"]
        step.note("the cast has {} resize events: {}".format(len(resizes), resizes[:4]))
        step.expect({"{}x{}".format(*START_SIZE), "{}x{}".format(*NEW_SIZE)} <= set(resizes), "the resizes in the cast: {}".format(resizes))
        verified = stand.jauntd("recordings", "verify", child_id)
        step.expect(verified.ok, verified.text())
