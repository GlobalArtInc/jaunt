import base64
import hashlib
import urllib.parse

from stand import cast, recordings

from . import kube_exec, kube_kit as kit

SENTINEL = "@@END@@"
POD_SCRIPT = (
    "import os, select, sys, time, tty\n"
    "tty.setraw(0)\n"
    "os.write(1, b'READY')\n"
    "end = b'@@END@@'\n"
    "buf = b''\n"
    "stop = time.time() + float(sys.argv[2])\n"
    "while end not in buf and time.time() < stop:\n"
    "    ready, _, _ = select.select([0], [], [], 0.5)\n"
    "    if ready:\n"
    "        chunk = os.read(0, 1 << 20)\n"
    "        if not chunk:\n"
    "            break\n"
    "        buf += chunk\n"
    "open(sys.argv[1], 'wb').write(buf.split(end)[0])\n"
    "os.write(1, b'DONE')\n"
)


def frame(text=None, hex_payload=None, channel=0, **options):
    step = {"op": "frame"}
    if hex_payload is not None:
        step["hex"] = hex_payload
    else:
        step["hex"] = (bytes([channel]) + text.encode()).hex()
    step.update(options)
    return step


def end_frame():
    return frame(SENTINEL)


def delivered(pod):
    return [{"pod": pod, "end": "close_frame"}]


REFUSED = [{"pod": None, "end": "eof"}, {"pod": None, "end": "send_failed"}]
HIGH_BIT = delivered("HIGHAFTERHIGH") + REFUSED


def vectors(token):
    big = kube_exec.pattern(40000)
    bigger = kube_exec.pattern(70000)
    return [
        ("plain", "one binary frame, channel 0", [frame("BASE" + token), end_frame()], {"expect": delivered("BASE" + token)}),
        ("fin0-continuation-with-channel", "binary FIN=0 then a continuation frame that starts with channel byte 0",
         [frame("AAA", fin=False), frame("BBB", opcode=0), end_frame()], {"expect": delivered("AAABBB")}),
        ("fin0-continuation-bare", "binary FIN=0 then a continuation frame without a channel byte",
         [frame("AAA", fin=False), {"op": "frame", "opcode": 0, "text": "BBB"}, end_frame()], {"expect": delivered("AAA")}),
        ("text-frame", "a text frame carrying channel 0", [frame("TEXT", opcode=1), end_frame()], {"expect": delivered("TEXT")}),
        ("frame-40000-bytes", "one frame with a 16-bit length that crosses reads of the agent", [frame(big), end_frame()], {"expect": delivered(big)}),
        ("frame-70000-bytes", "one frame with a 64-bit length that crosses reads of the agent", [frame(bigger), end_frame()], {"expect": delivered(bigger)}),
        ("rsv1-frame", "a binary frame with RSV1 set", [frame("RSVBITS", rsv=4), end_frame()], {"expect": delivered("RSVBITS")}),
        ("ping-126", "a ping with 126 bytes, an unsolicited pong, then data",
         [{"op": "frame", "opcode": 9, "text": "P" * 126}, {"op": "frame", "opcode": 10, "text": "PONG"}, frame("AFTERPING"), end_frame()],
         {"expect": delivered("AFTERPING")}),
        ("resize-valid", "a channel 4 resize with valid JSON, then data",
         [frame('{"Width":100,"Height":30}', channel=4), frame("AFTERRESIZE"), end_frame()], {"expect": delivered("AFTERRESIZE")}),
        ("resize-malformed", "a channel 4 resize that is not JSON, then data",
         [frame("{not json", channel=4), frame("AFTERBADRESIZE"), end_frame()], {"expect": delivered("AFTERBADRESIZE")}),
        ("close-stdin-then-data", "close signal for channel 0, then stdin",
         [frame("BEFORECLOSE"), {"op": "frame", "hex": "ff00"}, frame("AFTERCLOSE"), end_frame()],
         {"deadline": 12, "finishes": False, "expect": delivered("BEFORECLOSE")}),
        ("length-64-high-bit", "a 64-bit length with the high bit set, 5 payload bytes, then data",
         [frame("HIGH", length_mode="64", declared=(1 << 63) | 5), frame("AFTERHIGH"), end_frame()], {"deadline": 12, "expect": HIGH_BIT}),
        ("unmasked", "an unmasked client frame", [frame("PLAIN", mask=False), frame("AFTERUNMASKED"), end_frame()],
         {"deadline": 12, "expect": REFUSED, "protocol_error": True}),
        ("larger-than-32-MiB", "a header that announces 40 MiB, then 6 bytes",
         [frame("HUGE", length_mode="64", declared=40 << 20), frame("AFTERHUGE"), end_frame()],
         {"deadline": 12, "expect": REFUSED, "protocol_error": True}),
    ]


def exec_path(pod_file, deadline):
    query = [
        ("container", "main"), ("stdin", "true"), ("stdout", "true"), ("stderr", "true"), ("tty", "true"),
        ("command", "python3"), ("command", "-c"), ("command", POD_SCRIPT), ("command", pod_file), ("command", str(deadline)),
    ]
    return "/api/v1/namespaces/{}/pods/{}/exec?{}".format(kit.NAMESPACE, kit.POD, urllib.parse.urlencode(query))


def pod_bytes(kube, pod_file):
    shown = kube.admin("-n", kit.NAMESPACE, "exec", kit.POD, "--", "sh", "-c", "base64 -w0 {} 2>/dev/null || true".format(pod_file))
    return base64.b64decode(shown.out.strip()) if shown.out.strip() else None


def is_subsequence(needle, haystack):
    position = 0
    for char in needle:
        position = haystack.find(char, position)
        if position < 0:
            return False
        position += 1
    return True


def run_vector(stand, kube, user, name, description, steps, options):
    pod_file = "/tmp/rcv-{}.bin".format(name)
    deadline = options.get("deadline", 25)
    marker = stand.marker()
    plan = [{"op": "wait", "text": "READY", "timeout": 40}] + steps + [{"op": "finish", "timeout": 30}]
    result = kube.ws(user, {"path": exec_path(pod_file, deadline), "steps": plan}, timeout=150)
    ends = kube_exec.wait_exec_end(stand, marker, user, pod=kit.POD, tty=True, timeout=60)
    session_id = ends[-1]["session_id"]
    detail, header, events = kube_exec.parsed_cast(stand, session_id, "pin-{}.cast".format(name))
    typed = cast.joined(events, "i") if events is not None else None
    received = pod_bytes(kube, pod_file)
    row = {
        "vector": name, "description": description, "session": session_id, "end": result["end"], "elapsed": result["elapsed"],
        "closes": result["closes"], "pongs": result["pongs"], "status": result["status"][:120], "stdout": result["stdout"][:40],
        "send_error": result["send_error"], "exec_end": ends[-1]["fields"], "recording": detail["recording"],
        "pod": None if received is None else received.decode("latin-1"),
        "cast": None if typed is None else typed.split(SENTINEL)[0] if SENTINEL in typed else typed,
        "cast_has_sentinel": bool(typed and SENTINEL in typed),
    }
    row["matched"] = any(entry["pod"] == row["pod"] and entry["end"] == row["end"] for entry in options["expect"])
    row["completed"] = row["end"] != "close_frame" or "DONE" in result["stdout"] or not options.get("finishes", True)
    row["protocol_error"] = options.get("protocol_error", False)
    expected_cast = row["pod"] if row["pod"] is not None else ""
    if row["cast"] is None:
        row["verdict"] = "NO CAST"
    elif row["pod"] is not None and not is_subsequence(row["pod"], row["cast"]):
        row["verdict"] = "DISAGREE: the pod received bytes the cast does not hold"
    elif row["cast"] != expected_cast:
        row["verdict"] = "the cast holds more than the pod received"
    elif row["pod"] is None:
        row["verdict"] = "nothing reached the pod and nothing is in the cast"
    else:
        row["verdict"] = "equal"
    row["ok"] = row["matched"] and row["completed"] and row["verdict"] in ("equal", "nothing reached the pod and nothing is in the cast")
    return row


def shown(value):
    if value is None or len(value) <= 40:
        return repr(value)
    return "<{} bytes, sha256 {}>".format(len(value), hashlib.sha256(value.encode("latin-1")).hexdigest()[:12])


def table(rows):
    lines = []
    for row in rows:
        lines.append("{:<32} pod={:<34} cast={:<34} end={} closes={} pongs={} incomplete={} -> {}".format(
            row["vector"], shown(row["pod"]), shown(row["cast"]), row["end"], row["closes"], row["pongs"],
            row["exec_end"].get("recording_incomplete", False), row["verdict"]))
    return lines


LANE_CHUNK = 16 * 1024 - 1
LANE_CHUNKS = 288


def run_lane(stand, report, kube, state):
    with report.step("4.5 MiB of stdin sent at line speed (the recorder lane holds 4 MiB): the pod and the cast agree or the exec ends as a protocol error") as step:
        chunk = kube_exec.pattern(LANE_CHUNK)
        steps = [{"op": "bulk", "hex": b"\x00".hex() + chunk.encode().hex(), "count": LANE_CHUNKS}, end_frame()]
        row = run_vector(stand, kube, "dave", "lane-4.5MiB", "288 frames of 16 KiB", steps, {"deadline": 90, "expect": delivered(chunk * LANE_CHUNKS)})
        pod, typed = row["pod"], row["cast"]
        sent = LANE_CHUNK * LANE_CHUNKS
        step.note("sent {} bytes; the pod got {}; the cast holds {}; end {} after {} s; incomplete {}".format(
            sent, None if pod is None else len(pod), None if typed is None else len(typed), row["end"], row["elapsed"],
            row["exec_end"].get("recording_incomplete", False)))
        outcomes = [event for event in kit.events(stand, state["pin_marker"], "session.service.end") if event["session_id"] == row["session"]]
        outcome = outcomes[-1]["fields"].get("outcome") if outcomes else None
        step.note("outcome {}".format(outcome))
        if pod is not None and typed is not None and pod == typed and len(pod) == sent:
            step.note("every byte arrived and is in the cast")
            return
        step.expect(outcome == "protocol_error" and row["exec_end"].get("recording_incomplete") is True,
                    "input was lost without a protocol_error: pod {} bytes, cast {} bytes, outcome {}".format(
                        None if pod is None else len(pod), None if typed is None else len(typed), outcome))
        step.expect(pod is None or typed is not None and is_subsequence(pod[:2000], typed), "the cast does not hold what the pod received")


def run(stand, report, kube, state):
    rows = []
    with report.step("receiver pinning: the exec WebSocket of dave takes hand-made client frames, and the pod's stdin is compared with the cast") as step:
        token = recordings.unique_token("pin")
        state.setdefault("secrets", []).append(token)
        state["pin_token"] = token
        for name, description, steps, options in vectors(token):
            rows.append(run_vector(stand, kube, "dave", name, description, steps, options))
        state["pin_rows"] = rows
        for line in table(rows):
            step.note(line)
        disagreeing = [row["vector"] for row in rows if row["verdict"].startswith("DISAGREE")]
        step.expect(not disagreeing, "the pod received input that the cast does not hold for: {}".format(", ".join(disagreeing)))
        unexpected = ["{} (pod {}, end {}, cast {}, stdout {!r}, error {})".format(
            row["vector"], shown(row["pod"]), row["end"], shown(row["cast"]), row["stdout"], row["send_error"]) for row in rows if not row["ok"]]
        step.expect(not unexpected, "vectors that did not end as pinned: {}".format("; ".join(unexpected)))

    with report.step("every vector ends in time, and the unmasked frame and the 32 MiB header end the exec as a protocol error") as step:
        for row in rows:
            step.expect(row["elapsed"] < 40, "{} needed {} s".format(row["vector"], row["elapsed"]))
        for row in [row for row in rows if row["protocol_error"]]:
            step.note("{}: the exec ended {} after {} s; recording {}".format(row["vector"], row["end"], row["elapsed"], row["recording"]))
            step.expect(row["exec_end"].get("recording_incomplete") is True, "{} was not reported as incomplete: {}".format(row["vector"], row["exec_end"]))
            outcomes = [event for event in kit.events(stand, state["pin_marker"], "session.service.end") if event["session_id"] == row["session"]]
            step.expect(outcomes and outcomes[-1]["fields"].get("outcome") == "protocol_error", "{} outcome: {}".format(row["vector"], [e["fields"] for e in outcomes]))
