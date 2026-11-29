import json
import socket
import struct
import sys
import time

PROTOCOL_3 = 196608
SSL_REQUEST = 80877103
CANCEL_REQUEST = 80877102


def receive(sock, count, deadline):
    data = b""
    while len(data) < count:
        left = deadline - time.monotonic()
        if left <= 0:
            return data, "timeout"
        sock.settimeout(left)
        try:
            chunk = sock.recv(count - len(data))
        except socket.timeout:
            return data, "timeout"
        except OSError as error:
            return data, "error:" + error.__class__.__name__
        if not chunk:
            return data, "eof"
        data += chunk
    return data, None


def fields(body):
    found = {}
    for part in body.split(b"\0"):
        if part:
            found[chr(part[0])] = part[1:].decode("utf-8", "replace")
    return found


def data_row(body):
    count = struct.unpack(">H", body[:2])[0]
    offset = 2
    values = []
    for _ in range(count):
        length = struct.unpack(">i", body[offset:offset + 4])[0]
        offset += 4
        if length < 0:
            values.append(None)
            continue
        values.append(body[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return values


def describe(kind, body):
    row = {"type": kind}
    if kind == "E" or kind == "N":
        row["fields"] = fields(body)
    elif kind == "R":
        row["auth"] = struct.unpack(">I", body[:4])[0]
    elif kind == "Z":
        row["status"] = chr(body[0])
    elif kind == "K":
        row["pid"] = struct.unpack(">I", body[:4])[0]
        row["key_hex"] = body[4:].hex()
    elif kind == "S":
        name, _, rest = body.partition(b"\0")
        row["name"] = name.decode("utf-8", "replace")
        row["value"] = rest.rstrip(b"\0").decode("utf-8", "replace")
    elif kind == "D":
        row["values"] = data_row(body)
    elif kind == "C":
        row["tag"] = body.rstrip(b"\0").decode("utf-8", "replace")
    return row


def read_messages(sock, until, timeout):
    deadline = time.monotonic() + timeout
    messages = []
    end = None
    while True:
        head, end = receive(sock, 5, deadline)
        if end:
            if head:
                messages.append({"type": "partial", "hex": head.hex()})
            break
        kind = chr(head[0])
        length = struct.unpack(">I", head[1:5])[0]
        body, end = receive(sock, max(length - 4, 0), deadline)
        messages.append(describe(kind, body))
        if end:
            break
        if until == "ready" and kind == "Z":
            break
    return {"messages": messages, "end": end}


def startup_packet(user, database, params):
    pairs = [("user", user), ("database", database)] + sorted(params.items())
    body = b"".join(key.encode() + b"\0" + value.encode() + b"\0" for key, value in pairs) + b"\0"
    return struct.pack(">II", 8 + len(body), PROTOCOL_3) + body


def frame(kind, body):
    return kind.encode() + struct.pack(">I", len(body) + 4) + body


def step(sock, op):
    name = op["op"]
    if name == "ssl":
        sock.sendall(struct.pack(">II", 8, SSL_REQUEST))
        answer, end = receive(sock, 1, time.monotonic() + op.get("timeout", 10))
        return {"answer": answer.decode("latin-1"), "end": end}
    if name == "startup":
        sock.sendall(startup_packet(op["user"], op["database"], op.get("params", {})))
        return read_messages(sock, "ready", op.get("timeout", 30))
    if name == "send":
        sock.sendall(bytes.fromhex(op["hex"]))
        return {"sent": len(op["hex"]) // 2}
    if name == "padded_startup":
        body = b"user\0app\0database\0shop\0"
        sock.sendall(struct.pack(">II", op["length"], PROTOCOL_3) + body + b"x" * (op["length"] - 8 - len(body)))
        return read_messages(sock, "eof", op.get("timeout", 10))
    if name == "extended":
        statement = op.get("statement", "").encode() + b"\0"
        params = [value.encode() for value in op.get("params", [])]
        parse = frame("P", statement + op["sql"].encode() + b"\0" + struct.pack(">H", 0)) if op.get("parse", True) else b""
        values = b"".join(struct.pack(">i", len(value)) + value for value in params)
        bind = frame("B", b"\0" + statement + struct.pack(">HH", 0, len(params)) + values + struct.pack(">H", 0))
        sock.sendall(parse + bind + frame("E", b"\0" + struct.pack(">i", 0)) + frame("S", b""))
        return read_messages(sock, "ready", op.get("timeout", 30))
    if name == "query":
        sock.sendall(frame("Q", op["sql"].encode() + b"\0"))
        return read_messages(sock, "ready", op.get("timeout", 30))
    if name == "pipeline":
        sock.sendall(b"".join(frame("Q", sql.encode() + b"\0") for sql in op["sqls"]))
        return {"sent": len(op["sqls"])}
    if name == "password":
        sock.sendall(frame("p", op["text"].encode() + b"\0"))
        return {"sent": len(op["text"])}
    if name == "cancel":
        key = bytes.fromhex(op["key_hex"])
        sock.sendall(struct.pack(">III", 12 + len(key), CANCEL_REQUEST, op["pid"]) + key)
        return read_messages(sock, "eof", op.get("timeout", 10))
    if name == "read":
        return read_messages(sock, "eof", op.get("timeout", 10))
    if name == "terminate":
        sock.sendall(frame("X", b""))
        return {"sent": 5}
    raise SystemExit("unknown op {}".format(name))


def main():
    spec = json.load(sys.stdin)
    sock = socket.create_connection((spec.get("host", "127.0.0.1"), spec["port"]), timeout=10)
    results = []
    try:
        for op in spec["ops"]:
            results.append(step(sock, op))
    except OSError as error:
        results.append({"error": error.__class__.__name__ + ": " + str(error)})
    finally:
        sock.close()
    json.dump(results, sys.stdout)


main()
