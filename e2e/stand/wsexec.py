import json
import os
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import base64
import urllib.parse

PROTOCOL = "v5.channel.k8s.io"


def kubeconfig_view():
    shown = subprocess.run(["kubectl", "config", "view", "--raw", "--minify", "-o", "json"], capture_output=True, check=True)
    return json.loads(shown.stdout)


def credentials(view):
    plugin = view["users"][0]["user"]["exec"]
    shown = subprocess.run([plugin["command"], *plugin.get("args", [])], capture_output=True, check=True)
    return json.loads(shown.stdout)["status"]


def open_tls(view, spec):
    cluster = view["clusters"][0]["cluster"]
    host = urllib.parse.urlparse(cluster["server"]).hostname
    port = urllib.parse.urlparse(cluster["server"]).port or 443
    authority = base64.b64decode(cluster["certificate-authority-data"]).decode()
    material = credentials(view)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cadata=authority)
    context.set_alpn_protocols(["http/1.1"])
    if spec.get("client_certificate", True):
        with tempfile.TemporaryDirectory() as directory:
            chain = os.path.join(directory, "chain.pem")
            key = os.path.join(directory, "key.pem")
            with open(chain, "w") as handle:
                handle.write(material["clientCertificateData"])
            with open(key, "w") as handle:
                handle.write(material["clientKeyData"])
            os.chmod(key, 0o600)
            context.load_cert_chain(chain, key)
    raw = socket.create_connection((host, port), timeout=20)
    return context.wrap_socket(raw, server_hostname=host), host


def handshake(connection, host, path):
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        "GET {} HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\n"
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {}\r\n\r\n"
    ).format(path, host, key, PROTOCOL)
    connection.sendall(request.encode())
    head = b""
    while b"\r\n\r\n" not in head:
        chunk = connection.recv(4096)
        if not chunk:
            break
        head += chunk
        if len(head) > 65536:
            break
    first, _, rest = head.partition(b"\r\n\r\n")
    return first.decode("latin-1"), rest


def encode_frame(fin, opcode, payload, rsv=0, length_mode="auto", declared=None, mask=True):
    first = (0x80 if fin else 0) | (rsv << 4) | opcode
    length = len(payload) if declared is None else declared
    flag = 0x80 if mask else 0
    if length_mode == "auto":
        length_mode = "7" if length < 126 else "16" if length < 65536 else "64"
    if length_mode == "7":
        header = struct.pack("!BB", first, flag | length)
    elif length_mode == "16":
        header = struct.pack("!BBH", first, flag | 126, length)
    else:
        header = struct.pack("!BBQ", first, flag | 127, length)
    if not mask:
        return header + payload
    key = os.urandom(4)
    masked = bytes(byte ^ key[index % 4] for index, byte in enumerate(payload))
    return header + key + masked


class Reader:
    def __init__(self, connection, leftover):
        self.connection = connection
        self.buffer = bytearray(leftover)
        self.eof = False

    def fill(self, wanted, deadline):
        while len(self.buffer) < wanted:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self.connection.settimeout(min(remaining, 1.0))
            try:
                chunk = self.connection.recv(65536)
            except socket.timeout:
                continue
            except (ssl.SSLError, OSError) as error:
                self.eof = True
                self.error = str(error)
                return False
            if not chunk:
                self.eof = True
                return False
            self.buffer.extend(chunk)
        return True

    def frame(self, deadline):
        if not self.fill(2, deadline):
            return None
        first, second = self.buffer[0], self.buffer[1]
        length = second & 0x7F
        offset = 2
        if length == 126:
            if not self.fill(4, deadline):
                return None
            length = struct.unpack("!H", bytes(self.buffer[2:4]))[0]
            offset = 4
        elif length == 127:
            if not self.fill(10, deadline):
                return None
            length = struct.unpack("!Q", bytes(self.buffer[2:10]))[0]
            offset = 10
        if not self.fill(offset + length, deadline):
            return None
        payload = bytes(self.buffer[offset:offset + length])
        del self.buffer[:offset + length]
        return {"fin": bool(first & 0x80), "opcode": first & 0x0F, "payload": payload}


def run(spec):
    started = time.monotonic()
    result = {"handshake": "", "stdout": "", "stderr": "", "status": "", "pongs": [], "closes": [], "frames_from_server": 0,
              "end": "timeout", "send_error": "", "sent_frames": 0}
    view = kubeconfig_view()
    try:
        connection, host = open_tls(view, spec)
    except (ssl.SSLError, OSError) as error:
        result["end"] = "tls_refused"
        result["send_error"] = "{}: {}".format(type(error).__name__, error)
        result["elapsed"] = round(time.monotonic() - started, 3)
        return result
    result["alpn"] = connection.selected_alpn_protocol()
    result["peer_certificate_names"] = [entry[1] for entry in connection.getpeercert().get("subjectAltName", [])]
    response, leftover = handshake(connection, host, spec["path"])
    result["handshake"] = response.splitlines()[0] if response else ""
    reader = Reader(connection, leftover)
    if " 101 " not in result["handshake"]:
        reader.fill(len(reader.buffer) + 1, time.monotonic() + 2)
        result["body"] = reader.buffer.decode("latin-1")[:600]
        result["end"] = "refused"
        result["elapsed"] = round(time.monotonic() - started, 3)
        return result
    collected = {1: bytearray(), 2: bytearray(), 3: bytearray()}

    def absorb(deadline):
        frame = reader.frame(deadline)
        if frame is None:
            return False
        result["frames_from_server"] += 1
        opcode, payload = frame["opcode"], frame["payload"]
        if opcode == 9:
            connection.sendall(encode_frame(True, 10, payload))
        elif opcode == 10:
            result["pongs"].append(len(payload))
        elif opcode == 8:
            result["closes"].append(struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 0)
            result["end"] = "close_frame"
            return False
        elif payload and payload[0] in collected:
            collected[payload[0]].extend(payload[1:])
        return True

    def wait_for(text, timeout):
        deadline = time.monotonic() + timeout
        while text.encode() not in bytes(collected[1]):
            if not absorb(deadline):
                return text.encode() in bytes(collected[1])
        return True

    ended = False
    for step in spec["steps"]:
        if ended:
            break
        kind = step["op"]
        try:
            if kind == "wait":
                if not wait_for(step["text"], step.get("timeout", 20)):
                    result["send_error"] = "no {!r} in the output".format(step["text"])
                    ended = True
            elif kind == "frame":
                payload = bytes.fromhex(step["hex"]) if "hex" in step else step["text"].encode("latin-1")
                connection.sendall(encode_frame(
                    step.get("fin", True), step.get("opcode", 2), payload, step.get("rsv", 0), step.get("length_mode", "auto"),
                    step.get("declared"), step.get("mask", True)))
                result["sent_frames"] += 1
            elif kind == "raw":
                connection.sendall(bytes.fromhex(step["hex"]))
                result["sent_frames"] += 1
            elif kind == "bulk":
                chunk = bytes.fromhex(step["hex"])
                frame = encode_frame(True, 2, chunk)
                for _ in range(step["count"]):
                    connection.sendall(frame)
                    result["sent_frames"] += 1
            elif kind == "read":
                deadline = time.monotonic() + step["secs"]
                while absorb(deadline):
                    pass
                if result["end"] == "close_frame":
                    ended = True
            elif kind == "finish":
                deadline = time.monotonic() + step.get("timeout", 30)
                while absorb(deadline):
                    pass
                if result["end"] == "timeout" and reader.eof:
                    result["end"] = "eof"
                ended = True
        except (ssl.SSLError, OSError) as error:
            result["send_error"] = "{}: {}".format(type(error).__name__, error)
            result["end"] = "send_failed"
            ended = True
    result["stdout"] = bytes(collected[1]).decode("utf-8", "replace")
    result["stderr"] = bytes(collected[2]).decode("utf-8", "replace")
    result["status"] = bytes(collected[3]).decode("utf-8", "replace")
    result["elapsed"] = round(time.monotonic() - started, 3)
    try:
        connection.close()
    except OSError:
        pass
    return result


if __name__ == "__main__":
    json.dump(run(json.load(sys.stdin)), sys.stdout)
