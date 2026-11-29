import hashlib
import os

from stand import audit, cast, recordings
from stand.interactive import Interactive
from stand.recordings import fetch, wait_recording

from . import kube_kit as kit


def exec_argv(tty=True, stdin=True, command=("sh",)):
    flags = "-{}{}".format("i" if stdin else "", "t" if tty else "")
    argv = ["exec"]
    if flags != "-":
        argv.append(flags)
    return argv + ["-n", kit.NAMESPACE, kit.POD, "--", *command]


def exec_ends(stand, marker, user, **fields):
    principal = stand.certs[user]["principal"]
    return audit.by_actor(kit.events(stand, marker, "kube.exec.end", **fields), principal)


def wait_exec_end(stand, marker, user, count=1, timeout=60, **fields):
    holder = {}

    def reached():
        holder["events"] = exec_ends(stand, marker, user, **fields)
        return len(holder["events"]) >= count

    stand.wait_until("{} kube.exec.end events of {}".format(count, user), reached, timeout, interval=1)
    return holder["events"]


def fetch_cast(stand, session_id, name):
    detail = wait_recording(stand, session_id, ("complete", "incomplete"))
    got = fetch(stand, stand.admin, "/v1/admin/sessions/{}/recording".format(session_id), name)
    return detail, got


def parsed_cast(stand, session_id, name):
    detail, got = fetch_cast(stand, session_id, name)
    if got.status != 200:
        return detail, None, None
    header, events = cast.parse(got.body())
    return detail, header, events


def interactive(stand, step, user, secret, label):
    marker = stand.marker()
    session = Interactive(["kubectl", *exec_argv()], user, stand.user_env(user))
    try:
        session.send("echo ready-$((6*7))\n")
        step.expect(session.expect("ready-42", 90), "the shell never answered:\n" + session.text()[-500:])
        session.send("stty -echo; echo echo-is-$((3+4))\n")
        step.expect(session.expect("echo-is-7", 30), "echo was not switched off:\n" + session.text()[-500:])
        session.send("read -r line\n")
        session.send("{}\n".format(secret))
        session.send("echo got-${#line}\n")
        step.expect(session.expect("got-{}".format(len(secret)), 30), "the hidden line was not read:\n" + session.text()[-500:])
        session.send("stty echo\n")
        session.send("exit\n")
        status = session.wait(30)
        step.expect(status == 0, "kubectl exited {}:\n{}".format(status, session.text()[-500:]))
        step.expect(secret not in session.text(), "the hidden line was echoed to the terminal")
    finally:
        session.close()
    return marker


def check_recording(stand, step, user, marker, secret, record_input, label):
    ends = wait_exec_end(stand, marker, user, pod=kit.POD, tty=True)
    end = ends[-1]
    step.expect("recording_incomplete" not in end["fields"] or end["fields"]["recording_incomplete"] is False, str(end["fields"]))
    step.expect(end["fields"]["exit_status"] == 0 and end["fields"]["namespace"] == kit.NAMESPACE, str(end["fields"]))
    step.expect(end["fields"]["bytes"] > 0, str(end["fields"]))
    session_id = end["session_id"]
    detail, header, events = parsed_cast(stand, session_id, "kube-{}.cast".format(label))
    step.expect(detail["recording"] == "complete", "the recording is {}".format(detail["recording"]))
    step.expect(events is not None, "the recording endpoint did not serve a cast")
    output = cast.joined(events, "o")
    typed = cast.joined(events, "i")
    step.expect("ready-42" in output, "the cast has no output of the command")
    step.expect(secret not in output, "the hidden line is in the output of the cast")
    if record_input:
        step.expect("echo ready-$((6*7))\n" in typed and secret in typed, "the typed input is missing from the cast: {!r}".format(typed[:200]))
    else:
        step.expect(typed == "" and secret not in typed, "input is in the cast although recordInput is off: {!r}".format(typed[:200]))
    status, manifest = stand.api("GET", "/v1/admin/sessions/{}/recording/manifest".format(session_id))
    step.expect(status == 200 and manifest, "the manifest answered {}".format(status))
    verified = stand.jauntd("recordings", "verify", session_id)
    step.expect(verified.ok, verified.text())
    return session_id


def run_interactive(stand, report, state):
    for user, record_input in (("alice", False), ("dave", True)):
        secret = recordings.unique_token("kube-secret")
        state.setdefault("secrets", []).append(secret)
        state.setdefault("typed", {})[user] = secret
        label = "{} recordInput {}".format(user, "on" if record_input else "off")
        with report.step("kubectl exec -it as {} works interactively, and the cast has the output and the input only with recordInput on".format(label)) as step:
            marker = interactive(stand, step, user, secret, label)
            state.setdefault("exec_sessions", {})[user] = check_recording(stand, step, user, marker, secret, record_input, user)
            step.note("kube.exec.end carries no recording_incomplete; the cast verifies with jauntd recordings verify")

    with report.step("kubectl exec without a terminal leaves a metadata-only recording and reports the exit status") as step:
        marker = stand.marker()
        shown = kit.kubectl(stand, "alice", exec_argv(tty=False, stdin=False, command=("sh", "-c", "echo plain-out; exit 7")))
        step.expect(shown.status == 7 and "plain-out" in shown.out, "exit {}: {}".format(shown.status, shown.text()))
        ends = wait_exec_end(stand, marker, "alice", pod=kit.POD, tty=False)
        step.expect(ends[-1]["fields"]["exit_status"] == 7, str(ends[-1]["fields"]))
        detail, got = fetch_cast(stand, ends[-1]["session_id"], "kube-plain.cast")
        step.expect(detail["recording"] == "complete" and got.status == 404, "recording {} served {}".format(detail["recording"], got.status))


def digest(data):
    return hashlib.sha256(data).hexdigest()


PASTE_BYTES = 64 * 1024
PIPE_FILE = "/tmp/kube-up.bin"
ALPHABET = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def pattern(size):
    text = "".join(ALPHABET[(index * 7 + index // 62) % 62] for index in range(size))
    return text


def run_large_input(stand, report, state):
    data = pattern(PASTE_BYTES)
    expected = digest(data.encode())

    with report.step("a 64 KiB file piped into kubectl exec -i arrives intact at the pod") as step:
        written = stand.on_client(["python3", "-c", "import sys; open(sys.argv[1], 'w').write(sys.argv[2])", PIPE_FILE, data], user="dave")
        step.expect(written.ok, written.text())
        shown = stand.on_client(
            ["sh", "-c", "kubectl exec -i -n {} {} -- sha256sum < {}".format(kit.NAMESPACE, kit.POD, PIPE_FILE)], user="dave", timeout=120)
        step.expect(shown.ok and shown.out.split()[0] == expected, "sha256 {} expected {}: {}".format(shown.out.strip()[:80], expected, shown.err[-200:]))

    with report.step("a 64 KiB paste through the terminal arrives intact at the pod and is in the cast of dave byte for byte") as step:
        marker = stand.marker()
        script = "stty raw -echo; echo READY; head -c {n} > /tmp/paste.bin; sha256sum < /tmp/paste.bin".format(n=PASTE_BYTES)
        session = Interactive(["kubectl", *exec_argv(command=("sh", "-c", script))], "dave", stand.user_env("dave"))
        try:
            step.expect(session.expect("READY", 60), "the terminal was never switched to raw mode:\n" + session.text()[-400:])
            for offset in range(0, PASTE_BYTES, 1024):
                session.send(data[offset:offset + 1024])
                session.pump(0)
            step.expect(session.expect(expected, 60), "the digest never came back:\n" + session.text()[-400:])
            status = session.wait(30)
            step.expect(status == 0, "kubectl exited {}".format(status))
        finally:
            session.close()
        ends = wait_exec_end(stand, marker, "dave", pod=kit.POD, tty=True)
        session_id = ends[-1]["session_id"]
        detail, header, events = parsed_cast(stand, session_id, "kube-paste.cast")
        step.expect(detail["recording"] == "complete" and events is not None, "recording {}".format(detail["recording"]))
        typed = cast.joined(events, "i")
        step.expect(typed == data, "the cast holds {} bytes of input, {} were pasted; equal prefix {}".format(
            len(typed), len(data), len(os.path.commonprefix([typed, data]))))
        step.expect("recording_incomplete" not in ends[-1]["fields"], str(ends[-1]["fields"]))
