import argparse
import base64
import hashlib
import http.client
import json
import os
import select
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.parse

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TERMINAL_PROTOCOL = "jaunt-terminal.v1"
TERMINAL_PATH = "/v1/web/kube/terminal"
READ_SLICE = 0.2
WRITE_TIMEOUT = 10
MAX_HEAD = 65536
OUTPUT_TAIL = 4000
BODY_TAIL = 4000
PATIENT_LIMIT = 40
PATIENT_TRIES = 3

PRINT = threading.Lock()


def emit(value):
    with PRINT:
        sys.stdout.write(json.dumps(value) + "\n")
        sys.stdout.flush()


def cookies_of(jar):
    pairs = []
    with open(jar) as handle:
        for line in handle:
            line = line.rstrip("\n")
            if line.startswith("#HttpOnly_"):
                line = line[len("#HttpOnly_"):]
            elif not line.strip() or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) == 7:
                pairs.append("{}={}".format(parts[5], parts[6]))
    return "; ".join(pairs)


def frame_bytes(opcode, payload):
    mask = os.urandom(4)
    length = len(payload)
    if length < 126:
        header = struct.pack("!BB", 0x80 | opcode, 0x80 | length)
    elif length < 65536:
        header = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, length)
    else:
        header = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, length)
    return header + mask + bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))


class Terminal:
    def __init__(self, label, sock, leftover):
        self.label = label
        self.sock = sock
        self.io = threading.Lock()
        self.cond = threading.Condition()
        self.buffer = bytearray(leftover)
        self.output = bytearray()
        self.messages = []
        self.close = None
        self.eof = False
        self.pings = 0
        self.violations = []
        self.mark = 0
        self.thread = threading.Thread(target=self.pump, daemon=True)
        self.thread.start()

    def fill(self, wanted):
        while len(self.buffer) < wanted:
            with self.io:
                waiting = self.sock.pending()
            if not waiting:
                try:
                    readable, _, _ = select.select([self.sock], [], [], READ_SLICE)
                except (OSError, ValueError):
                    return False
                if not readable:
                    continue
            with self.io:
                self.sock.settimeout(0.0)
                try:
                    chunk = self.sock.recv(65536)
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
                    continue
                except (OSError, ssl.SSLError):
                    return False
            if not chunk:
                return False
            self.buffer.extend(chunk)
        return True

    def frame(self):
        if not self.fill(2):
            return None
        first, second = self.buffer[0], self.buffer[1]
        length = second & 0x7F
        offset = 2
        if length == 126:
            if not self.fill(4):
                return None
            length = struct.unpack("!H", bytes(self.buffer[2:4]))[0]
            offset = 4
        elif length == 127:
            if not self.fill(10):
                return None
            length = struct.unpack("!Q", bytes(self.buffer[2:10]))[0]
            offset = 10
        if not self.fill(offset + length):
            return None
        payload = bytes(self.buffer[offset:offset + length])
        del self.buffer[:offset + length]
        return first & 0x0F, bool(first & 0x80), bool(second & 0x80), payload

    def write(self, data):
        with self.io:
            self.sock.settimeout(WRITE_TIMEOUT)
            self.sock.sendall(data)

    def violation(self, text):
        with self.cond:
            self.violations.append(text)
            self.cond.notify_all()

    def dispatch(self, opcode, fin, masked, payload):
        if masked:
            self.violation("a masked frame from the server")
        if opcode == 1 and fin:
            try:
                message = json.loads(payload.decode("utf-8"))
            except ValueError:
                self.violation("a text frame that is not JSON")
                return True
            with self.cond:
                self.messages.append(message)
                self.cond.notify_all()
            emit({"event": "message", "label": self.label, "message": message})
        elif opcode == 2 and fin:
            with self.cond:
                self.output.extend(payload)
                self.cond.notify_all()
        elif opcode == 9:
            self.pings += 1
            try:
                self.write(frame_bytes(10, payload[:125]))
            except OSError:
                return False
        elif opcode == 10:
            pass
        elif opcode == 8:
            code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 0
            reason = payload[2:].decode("utf-8", "replace")
            emit({"event": "closed", "label": self.label, "code": code, "reason": reason})
            with self.cond:
                self.close = {"code": code, "reason": reason}
                self.cond.notify_all()
            try:
                self.write(frame_bytes(8, payload[:2]))
            except OSError:
                pass
            return False
        else:
            self.violation("opcode {} fin {}".format(opcode, fin))
        return True

    def pump(self):
        while True:
            got = self.frame()
            if got is None or self.dispatch(*got) is False:
                break
        with self.cond:
            ended_cleanly = self.close is not None
            self.eof = True
            self.cond.notify_all()
        if not ended_cleanly:
            emit({"event": "eof", "label": self.label})

    def wait(self, predicate, timeout):
        deadline = time.monotonic() + timeout
        with self.cond:
            while not predicate():
                if self.eof:
                    return predicate()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return False
                self.cond.wait(remaining)
            return True

    def send_binary(self, text):
        with self.cond:
            self.mark = len(self.output)
        self.write(frame_bytes(2, text.encode("utf-8")))

    def send_text(self, text):
        self.write(frame_bytes(1, text.encode("utf-8")))

    def has_output(self, needle, fresh):
        start = self.mark if fresh else 0
        return needle.encode("utf-8") in bytes(self.output[start:])

    def has_message(self, kind):
        return any(message.get("t") == kind for message in self.messages)

    def state(self):
        with self.cond:
            return {
                "output": bytes(self.output[-OUTPUT_TAIL:]).decode("utf-8", "replace"),
                "output_bytes": len(self.output),
                "messages": list(self.messages),
                "close": self.close,
                "eof": self.eof,
                "pings": self.pings,
                "violations": list(self.violations),
            }

    def shut(self):
        try:
            self.sock.close()
        except OSError:
            pass


class Console:
    def __init__(self, origin, ca):
        parsed = urllib.parse.urlparse(origin)
        self.origin = origin
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.check_hostname = True
        self.context.verify_mode = ssl.CERT_REQUIRED
        self.context.load_verify_locations(cafile=ca)
        self.context.set_alpn_protocols(["http/1.1"])
        self.cookie = ""
        self.csrf = ""
        self.terminals = {}

    def session(self, command):
        self.cookie = cookies_of(command["jar"]) if command.get("jar") else ""
        self.csrf = command.get("csrf", "")
        return {"cookies": self.cookie.count("=")}

    def headers(self, command, body):
        headers = {}
        origin = command.get("origin", "public")
        if origin == "public":
            headers["Origin"] = self.origin
        elif origin is not None:
            headers["Origin"] = origin
        if self.cookie and command.get("cookies", True):
            headers["Cookie"] = self.cookie
        if self.csrf and command.get("csrf", True) and command["method"] != "GET":
            headers["x-jaunt-csrf"] = self.csrf
        if body is not None:
            headers["Content-Type"] = "application/json"
        return headers

    def once(self, command, body):
        connection = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=30)
        try:
            connection.request(command["method"], command["path"], body=body, headers=self.headers(command, body))
            answer = connection.getresponse()
            raw = answer.read(1 << 20).decode("utf-8", "replace")
            return answer.status, raw, answer.getheader("Retry-After")
        finally:
            connection.close()

    def http(self, command):
        body = json.dumps(command["body"]).encode() if command.get("body") is not None else None
        retries = 0
        waited = 0.0
        while True:
            status, raw, retry_after = self.once(command, body)
            patient = command.get("patient") and status == 429 and retry_after and retries < PATIENT_TRIES
            if not patient:
                break
            delay = min(float(retry_after) + 0.5, PATIENT_LIMIT)
            retries += 1
            waited += delay
            time.sleep(delay)
        try:
            parsed = json.loads(raw) if raw.strip() else None
        except ValueError:
            parsed = None
        return {"status": status, "body": parsed, "text": raw[:BODY_TAIL], "retry_after": retry_after, "retries": retries, "waited": waited}

    def upgrade_request(self, command, key):
        target = {name: value for name, value in command["target"].items() if value is not None}
        target["cols"] = command.get("cols", 100)
        target["rows"] = command.get("rows", 30)
        path = command.get("path", TERMINAL_PATH) + "?" + urllib.parse.urlencode(target)
        protocols = TERMINAL_PROTOCOL
        if command.get("ticket"):
            protocols += ", jaunt-ticket." + command["ticket"]
        lines = ["GET {} HTTP/1.1".format(path), "Host: {}".format(self.host)]
        origin = command.get("origin", "public")
        if origin == "public":
            lines.append("Origin: {}".format(self.origin))
        elif origin is not None:
            lines.append("Origin: {}".format(origin))
        if self.cookie and command.get("cookies", True):
            lines.append("Cookie: {}".format(self.cookie))
        lines += [
            "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Key: {}".format(key),
            "Sec-WebSocket-Version: 13", "Sec-WebSocket-Protocol: {}".format(protocols), "", "",
        ]
        return "\r\n".join(lines).encode()

    def read_head(self, sock):
        head = b""
        while b"\r\n\r\n" not in head and len(head) < MAX_HEAD:
            chunk = sock.recv(4096)
            if not chunk:
                break
            head += chunk
        first, _, rest = head.partition(b"\r\n\r\n")
        lines = first.decode("latin-1").split("\r\n")
        headers = {}
        for line in lines[1:]:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        return lines[0], headers, rest

    def read_body(self, sock, headers, rest):
        wanted = int(headers.get("content-length", "0") or 0)
        body = bytearray(rest)
        deadline = time.monotonic() + 5
        while len(body) < wanted and time.monotonic() < deadline:
            sock.settimeout(1.0)
            try:
                chunk = sock.recv(4096)
            except (TimeoutError, OSError):
                break
            if not chunk:
                break
            body.extend(chunk)
        return body.decode("utf-8", "replace")

    def connect(self, command):
        raw = socket.create_connection((self.host, self.port), timeout=20)
        sock = self.context.wrap_socket(raw, server_hostname=self.host)
        key = base64.b64encode(os.urandom(16)).decode()
        sock.sendall(self.upgrade_request(command, key))
        sock.settimeout(20)
        status_line, headers, rest = self.read_head(sock)
        parts = status_line.split(" ", 2)
        status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        return sock, key, status_line, status, headers, rest

    def open(self, command):
        retries = 0
        waited = 0.0
        while True:
            sock, key, status_line, status, headers, rest = self.connect(command)
            result = {"status_line": status_line, "status": status, "headers": headers, "alpn": sock.selected_alpn_protocol()}
            if status != 101:
                result["text"] = self.read_body(sock, headers, rest)[:BODY_TAIL]
                sock.close()
                if command.get("patient") and status == 429 and headers.get("retry-after") and retries < PATIENT_TRIES:
                    delay = min(float(headers["retry-after"]) + 0.5, PATIENT_LIMIT)
                    retries += 1
                    waited += delay
                    time.sleep(delay)
                    continue
                try:
                    result["body"] = json.loads(result["text"])
                except ValueError:
                    result["body"] = None
                result["retries"] = retries
                result["waited"] = waited
                return result
            accept = base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode()
            result["accept_ok"] = headers.get("sec-websocket-accept") == accept
            result["protocol"] = headers.get("sec-websocket-protocol")
            result["retries"] = retries
            result["waited"] = waited
            self.terminals[command["label"]] = Terminal(command["label"], sock, rest)
            return result

    def terminal(self, command):
        return self.terminals[command["label"]]

    def wait(self, command):
        term = self.terminal(command)
        timeout = command.get("timeout", 20)
        if "text" in command:
            found = term.wait(lambda: term.has_output(command["text"], command.get("fresh", False)), timeout)
        elif "message" in command:
            found = term.wait(lambda: term.has_message(command["message"]), timeout)
        else:
            found = term.wait(lambda: term.close is not None, timeout)
        return {"found": found, **term.state()}

    def send(self, command):
        term = self.terminal(command)
        term.send_binary(command["text"])
        return {}

    def resize(self, command):
        self.terminal(command).send_text(json.dumps({"t": "resize", "cols": command["cols"], "rows": command["rows"]}))
        return {}

    def text(self, command):
        self.terminal(command).send_text(command["text"])
        return {}

    def ping(self, command):
        term = self.terminal(command)
        before = sum(1 for message in term.messages if message.get("t") == "pong")
        term.send_text(json.dumps({"t": "ping"}))
        found = term.wait(lambda: sum(1 for message in term.messages if message.get("t") == "pong") > before, command.get("timeout", 10))
        return {"found": found}

    def until(self, command):
        term = self.terminal(command)
        deadline = time.monotonic() + command.get("timeout", 20)
        while time.monotonic() < deadline:
            term.send_binary(command["send"])
            if term.wait(lambda: term.has_output(command["text"], True), command.get("every", 1.0)):
                return {"found": True, **term.state()}
        return {"found": False, **term.state()}

    def state(self, command):
        return self.terminal(command).state()

    def count(self, command):
        term = self.terminal(command)
        with term.cond:
            data = bytes(term.output)
        return {"counts": {needle: data.count(needle.encode("utf-8")) for needle in command["needles"]}}

    def close(self, command):
        term = self.terminal(command)
        term.write(frame_bytes(8, struct.pack("!H", 1000)))
        ended = term.wait(lambda: term.close is not None or term.eof, command.get("timeout", 5))
        result = {"ended": ended, "echoed": term.close is not None, **term.state()}
        term.shut()
        return result

    def drop(self, command):
        self.terminal(command).shut()
        return {}

    def handle(self, command):
        handler = {
            "session": self.session, "http": self.http, "open": self.open, "wait": self.wait, "send": self.send,
            "resize": self.resize, "text": self.text, "ping": self.ping, "until": self.until, "state": self.state, "count": self.count,
            "close": self.close, "drop": self.drop,
        }[command["op"]]
        return handler(command)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--origin", required=True)
    parser.add_argument("--ca", required=True)
    args = parser.parse_args()
    console = Console(args.origin, args.ca)
    for line in sys.stdin:
        if not line.strip():
            continue
        command = json.loads(line)
        try:
            result = console.handle(command)
        except Exception as error:
            result = {"error": "{}: {}".format(type(error).__name__, error)}
        result["id"] = command.get("id")
        emit(result)
    for term in console.terminals.values():
        term.shut()


if __name__ == "__main__":
    main()
