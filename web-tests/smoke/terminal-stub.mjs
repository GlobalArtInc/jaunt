import { createHash, randomBytes } from "node:crypto";

const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const SUBPROTOCOL = "jaunt-terminal.v1";
const TICKET_PREFIX = "jaunt-ticket.";
const ESC = "\u001b";
const MAX_FRAME = 65536;
const REFERENCE = /^[DH]-[0-9A-F]{8}$/;
const STAGES = new Set(["node", "account", "shell"]);
const KUBE_STAGES = new Set(["node", "shell"]);
const KUBE_FIELDS = ["cluster", "namespace", "pod", "container", "user"];
const LABEL = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/;
const PRINCIPAL = /^[A-Za-z0-9._@:+=][A-Za-z0-9._@:+=-]*$/;

export const kubeNames = {
  cluster: (value) => typeof value === "string" && /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(value),
  namespace: (value) => typeof value === "string" && value.length <= 63 && LABEL.test(value),
  pod: (value) => typeof value === "string" && value.length >= 1 && value.length <= 253 && value.split(".").every((part) => LABEL.test(part)),
  container: (value) => typeof value === "string" && value.length >= 1 && value.length <= 63 && LABEL.test(value),
  user: (value) => typeof value === "string" && value.length <= 253 && PRINCIPAL.test(value),
};
const RECORDING = new Set(["full", "output", "off"]);
const MIN_ACTIVE_GAP_MS = 10000;

function encodeFrame(opcode, payload) {
  const length = payload.length;
  let header;
  if (length < 126) {
    header = Buffer.from([0x80 | opcode, length]);
  } else if (length < 65536) {
    header = Buffer.from([0x80 | opcode, 126, length >> 8, length & 0xff]);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(length), 2);
  }
  return Buffer.concat([header, payload]);
}

function takeFrames(state) {
  const frames = [];
  for (;;) {
    const buffer = state.buffer;
    if (buffer.length < 2) {
      break;
    }
    const opcode = buffer[0] & 0x0f;
    const masked = (buffer[1] & 0x80) !== 0;
    let length = buffer[1] & 0x7f;
    let offset = 2;
    if (length === 126) {
      if (buffer.length < 4) break;
      length = buffer.readUInt16BE(2);
      offset = 4;
    } else if (length === 127) {
      if (buffer.length < 10) break;
      length = Number(buffer.readBigUInt64BE(2));
      offset = 10;
    }
    const total = offset + (masked ? 4 : 0) + length;
    if (buffer.length < total) {
      break;
    }
    const payload = Buffer.from(buffer.subarray(offset + (masked ? 4 : 0), total));
    if (masked) {
      const mask = buffer.subarray(offset, offset + 4);
      for (let index = 0; index < payload.length; index += 1) {
        payload[index] ^= mask[index % 4];
      }
    }
    frames.push({ opcode, payload });
    state.buffer = buffer.subarray(total);
  }
  return frames;
}

export function hostileStream() {
  const parts = [];
  parts.push(`start of hostile output\r\n`);
  parts.push(`${ESC}]0;pwned-title\u0007${ESC}]2;pwned-title\u0007${ESC}]1;pwned-icon\u0007`);
  parts.push(`${ESC}]52;c;cHduZWQ=\u0007${ESC}]52;p;cHduZWQ=${ESC}\\${ESC}]52;c;?\u0007`);
  parts.push(`${ESC}]8;;javascript:window.__pwned=1${ESC}\\click-me${ESC}]8;;${ESC}\\ ${ESC}]8;;https://evil.example/x${ESC}\\evil-link${ESC}]8;;${ESC}\\\r\n`);
  parts.push(`${ESC}]10;?\u0007${ESC}]11;?\u0007${ESC}]4;1;?\u0007\r\n`);
  parts.push(`${ESC}P1000p${ESC}\\${ESC}_apc payload${ESC}\\${ESC}^pm payload${ESC}\\${ESC}Xsos payload${ESC}\\\r\n`);
  parts.push(`<img src=x onerror=window.__pwned=1> <script>window.__pwned=1</script> "><svg onload=window.__pwned=1>\r\n`);
  parts.push(`${ESC}[?1049h${ESC}[2J${ESC}[?2004h${ESC}[?25l\u0007\u0007\u0007${ESC}[?25h${ESC}[?2004l${ESC}[?1049l\r\n`);
  parts.push(`${ESC}[999999999;999999999H${ESC}[999999999A${ESC}[999999999@${ESC}[999999999X${ESC}[999999999b\r\n`);
  for (const final of ["b", "L", "M", "S", "T", "Z", "I", "^", "@", "P", "X"]) {
    parts.push(`x${ESC}[999999999${final}${ESC}[2147483647${final}\r\n`);
  }
  parts.push(`${"A".repeat(300000)}\r\n`);
  parts.push(`${ESC}]0;${"T".repeat(200000)}\u0007${ESC}]52;c;${"Zm9v".repeat(50000)}\u0007`);
  parts.push(`${ESC}[0m\r\nend of hostile output\r\n`);
  return Buffer.from(parts.join(""), "utf8");
}

export function queryStream() {
  return Buffer.from(
    [`${ESC}[c`, `${ESC}[>c`, `${ESC}[5n`, `${ESC}[6n`, `${ESC}[?6n`, `${ESC}[?15n`, `${ESC}[18t`, `${ESC}[14t`, `${ESC}[21t`, `${ESC}[?2004$p`, `${ESC}[4$p`, `${ESC}P$qm${ESC}\\`, `${ESC}P$q"p${ESC}\\`, `${ESC}]10;?\u0007`, `${ESC}]11;?\u0007`, `${ESC}]52;c;?\u0007`, `${ESC}Z`, `\r\nend of queries\r\n`].join(""),
    "utf8",
  );
}

export function createTerminalBackend({ origin, kube }) {
  const tickets = new Map();
  const sessions = [];
  const control = { sessions, tickets, denyNext: null, handshakeFailures: [], plan: null, violations: [], nodeMs: null, recording: "full", kubeRecording: "full", maxPerUser: 4, openOverride: null };

  function openCount() {
    return control.openOverride !== null ? control.openOverride : sessions.filter((record) => record.alive).length;
  }

  function violate(message) {
    control.violations.push(message);
  }

  function checkReference(value) {
    if (value !== undefined && !REFERENCE.test(value)) {
      violate("reference " + JSON.stringify(value) + " does not match the contract");
    }
  }

  function issue(current, input, targets) {
    if (control.denyNext) {
      const reply = control.denyNext;
      control.denyNext = null;
      if (reply.body && reply.body.ref !== undefined) {
        checkReference(reply.body.ref);
      }
      return reply;
    }
    const node = input && typeof input.node === "string" ? input.node : null;
    const login = input && typeof input.login === "string" ? input.login : null;
    if (node === null || login === null) {
      return { status: 400, body: { error: "invalid_request" } };
    }
    const target = (targets || []).find((entry) => entry.node === node);
    if (!target || !target.logins.includes(login) || !target.connected) {
      return { status: 403, body: { error: "denied", ref: "D-" + randomBytes(4).toString("hex").toUpperCase() } };
    }
    if (openCount() >= control.maxPerUser) {
      return { status: 429, body: { error: "limit", open: openCount(), max: control.maxPerUser, ref: "D-" + randomBytes(4).toString("hex").toUpperCase() } };
    }
    const ticket = randomBytes(32).toString("base64url");
    tickets.set(ticket, { node, login, session: current, used: false });
    return { status: 200, body: { ticket, expires_in: 30 } };
  }

  function issueKube(current, input) {
    if (control.denyNext) {
      const reply = control.denyNext;
      control.denyNext = null;
      return reply;
    }
    const given = input && typeof input === "object" && !Array.isArray(input) ? input : null;
    if (given === null || Object.keys(given).some((key) => !KUBE_FIELDS.includes(key))) {
      violate("kube ticket body has fields outside the contract: " + JSON.stringify(input).slice(0, 120));
      return { status: 400, body: { error: "invalid_request" } };
    }
    for (const name of KUBE_FIELDS) {
      const value = given[name];
      const optional = name === "container" || name === "user";
      if (value === undefined || (optional && value === null)) {
        if (!optional) {
          return { status: 400, body: { error: "invalid_request" } };
        }
        continue;
      }
      if (!kubeNames[name](value)) {
        violate("kube ticket carries an invalid " + name + ": " + JSON.stringify(value).slice(0, 80));
        return { status: 400, body: { error: "invalid_request" } };
      }
    }
    const entry = kube.clusters().find((item) => item.cluster === given.cluster);
    const user = given.user === undefined || given.user === null ? null : given.user;
    if (!entry || !entry.connected || (user !== null && !entry.users.includes(user)) || (user === null && entry.users.length > 1)) {
      return { status: 403, body: { error: "denied", ref: "D-" + randomBytes(4).toString("hex").toUpperCase() } };
    }
    if (openCount() >= control.maxPerUser) {
      return { status: 429, body: { error: "limit", open: openCount(), max: control.maxPerUser, ref: "D-" + randomBytes(4).toString("hex").toUpperCase() } };
    }
    const ticket = randomBytes(32).toString("base64url");
    tickets.set(ticket, { kube: { cluster: given.cluster, namespace: given.namespace, pod: given.pod, container: given.container || null, user }, session: current, used: false });
    return { status: 200, body: { ticket, expires_in: 30 } };
  }

  function upgradeKube(request, socket, sessionOf) {
    const url = new URL(request.url, origin.value);
    if (url.pathname !== "/v1/web/kube/terminal") {
      refuse(socket, "path");
      return;
    }
    if (request.headers.origin !== origin.value) {
      refuse(socket, "origin");
      return;
    }
    const current = sessionOf(request);
    if (!current) {
      refuse(socket, "session");
      return;
    }
    const allowed = [...KUBE_FIELDS, "cols", "rows"];
    for (const key of new Set(url.searchParams.keys())) {
      if (!allowed.includes(key) || url.searchParams.getAll(key).length !== 1) {
        refuse(socket, "query " + key);
        return;
      }
    }
    for (const name of ["cluster", "namespace", "pod", "cols", "rows"]) {
      if (url.searchParams.getAll(name).length !== 1) {
        refuse(socket, "query " + name);
        return;
      }
    }
    const cols = Number(url.searchParams.get("cols"));
    const rows = Number(url.searchParams.get("rows"));
    if (!(cols >= 1 && cols <= 500 && rows >= 1 && rows <= 200)) {
      refuse(socket, "size");
      return;
    }
    const offered = String(request.headers["sec-websocket-protocol"] || "").split(",").map((item) => item.trim());
    const ticketName = offered.find((item) => item.startsWith(TICKET_PREFIX));
    const ticket = ticketName ? tickets.get(ticketName.slice(TICKET_PREFIX.length)) : null;
    const wanted = { cluster: url.searchParams.get("cluster"), namespace: url.searchParams.get("namespace"), pod: url.searchParams.get("pod"), container: url.searchParams.get("container"), user: url.searchParams.get("user") };
    const same = ticket && ticket.kube && KUBE_FIELDS.every((name) => (ticket.kube[name] === null ? wanted[name] === null : ticket.kube[name] === wanted[name]));
    if (!offered.includes(SUBPROTOCOL) || !ticket || ticket.used || ticket.session !== current || !same) {
      refuse(socket, "ticket");
      return;
    }
    ticket.used = true;
    const key = request.headers["sec-websocket-key"];
    const accept = createHash("sha1").update(key + GUID).digest("base64");
    socket.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept, "Sec-WebSocket-Protocol: " + SUBPROTOCOL, "", ""].join("\r\n"));
    startSession(socket, { node: ticket.kube.cluster, login: "app", cols, rows, kube: ticket.kube });
  }

  function refuse(socket, why) {
    control.handshakeFailures.push(why);
    socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    socket.destroy();
  }

  function upgrade(request, socket, sessionOf) {
    const url = new URL(request.url, origin.value);
    if (url.pathname !== "/v1/web/terminal") {
      refuse(socket, "path");
      return;
    }
    if (request.headers.origin !== origin.value) {
      refuse(socket, "origin");
      return;
    }
    const current = sessionOf(request);
    if (!current) {
      refuse(socket, "session");
      return;
    }
    const names = ["node", "login", "cols", "rows"];
    for (const name of names) {
      if (url.searchParams.getAll(name).length !== 1) {
        refuse(socket, "query " + name);
        return;
      }
    }
    const cols = Number(url.searchParams.get("cols"));
    const rows = Number(url.searchParams.get("rows"));
    if (!(cols >= 1 && cols <= 500 && rows >= 1 && rows <= 200)) {
      refuse(socket, "size");
      return;
    }
    const offered = String(request.headers["sec-websocket-protocol"] || "").split(",").map((item) => item.trim());
    const ticketName = offered.find((item) => item.startsWith(TICKET_PREFIX));
    const ticket = ticketName ? tickets.get(ticketName.slice(TICKET_PREFIX.length)) : null;
    if (!offered.includes(SUBPROTOCOL) || !ticket || ticket.used || ticket.session !== current || ticket.node !== url.searchParams.get("node") || ticket.login !== url.searchParams.get("login")) {
      refuse(socket, "ticket");
      return;
    }
    ticket.used = true;
    const key = request.headers["sec-websocket-key"];
    const accept = createHash("sha1").update(key + GUID).digest("base64");
    socket.write(["HTTP/1.1 101 Switching Protocols", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Accept: " + accept, "Sec-WebSocket-Protocol: " + SUBPROTOCOL, "", ""].join("\r\n"));
    startSession(socket, { node: ticket.node, login: ticket.login, cols, rows });
  }

  function startSession(socket, query) {
    const record = { query, input: [], resizes: [], pings: 0, actives: [], closed: null, line: "", escape: null, muted: false, oversized: 0 };
    const state = { buffer: Buffer.alloc(0) };
    const sendText = (message) => socket.write(encodeFrame(1, Buffer.from(JSON.stringify(message))));
    const sendBinary = (bytes) => {
      const buffer = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
      for (let offset = 0; offset < buffer.length; offset += MAX_FRAME) {
        socket.write(encodeFrame(2, buffer.subarray(offset, offset + MAX_FRAME)));
      }
    };
    const prompt = () => sendBinary(query.kube ? `${ESC}[1;32mapp@${query.kube.pod.slice(0, 40)}${ESC}[0m:/app$ ` : `${ESC}[1;32m${query.login}@${query.node}${ESC}[0m:~$ `);
    const close = (code, reason = "") => {
      const payload = Buffer.alloc(2 + Buffer.byteLength(reason));
      payload.writeUInt16BE(code, 0);
      payload.write(reason, 2);
      socket.write(encodeFrame(8, payload));
      record.closed = code;
      socket.end();
    };
    Object.assign(record, { sendText, sendBinary, close, alive: true });
    sessions.push(record);
    const plan = control.plan;
    control.plan = null;
    const greet = (fields) => {
      const mode = query.kube ? control.kubeRecording : control.recording;
      if (mode !== undefined && mode !== null && !RECORDING.has(mode)) {
        violate("recording " + JSON.stringify(mode) + " is not in the contract");
      }
      const identity = query.kube ? { session_id: "k-" + randomBytes(16).toString("hex"), account_created: false } : { session_id: "stub-session-" + sessions.length };
      sendText({ t: "ready", ...identity, ...(mode === undefined || mode === null ? {} : { recording: mode }), ...fields });
      sendBinary(query.kube ? `Connected to ${query.kube.cluster} / ${query.kube.namespace}\r\n` : `Connected to ${query.node} as ${query.login}\r\n`);
      prompt();
    };
    const progress = (stage) => {
      if (!(query.kube ? KUBE_STAGES : STAGES).has(stage)) {
        violate("progress stage " + JSON.stringify(stage) + " is not in the contract");
      }
      sendText({ t: "progress", stage });
    };
    record.progress = progress;
    if (plan && plan.refuse) {
      checkReference(plan.refuse.ref);
      progress("node");
      if (plan.refuse.code.startsWith("account_")) {
        progress("account");
      }
      sendText({ t: "error", code: plan.refuse.code, ref: plan.refuse.ref });
      close(plan.refuse.close || 1008, plan.refuse.code);
    } else if (plan && plan.account) {
      progress("node");
      progress("account");
      record.release = () => {
        progress("shell");
        greet({ account_created: true, home: plan.account.home });
      };
    } else if (plan && plan.hold) {
      progress("node");
      record.release = () => {
        progress("shell");
        greet({});
      };
    } else {
      progress("node");
      progress("shell");
      greet({});
    }
    record.idle = (secondsLeft) => sendText({ t: "idle", seconds_left: secondsLeft });
    record.terminate = () => {
      sendText({ t: "error", code: "terminated" });
      close(4004, "terminated");
    };

    function sendBypass(kind) {
      const finals = ["L", "S", "T", "M", "Z", "@", "P", "X", "b"];
      const cycle = (open, join) => finals.map((final) => open + join + "4999" + final).join("");
      const frame = (unit) => Buffer.from(unit.repeat(Math.floor(MAX_FRAME / Buffer.byteLength(unit))), "utf8");
      if (kind === "bypassnul") {
        sendBinary(frame(cycle(ESC + "[", "\u0000")));
      } else if (kind === "bypassdel") {
        sendBinary(frame(cycle(ESC + "[", "\u007f")));
      } else if (kind === "bypass8bit") {
        sendBinary(frame(cycle("\u009b", "\u0000")));
      } else if (kind === "bypasssplit") {
        for (let pair = 0; pair < 1500; pair += 1) {
          sendBinary(Buffer.from(ESC + "[" + "\u0000".repeat(70) + "4999"));
          sendBinary(Buffer.from("L"));
        }
      }
      sendBinary(`\r\nend of ${kind}\r\n`);
    }

    function runLine(line) {
      sendBinary("\r\n");
      if (line === "echo hello") {
        sendBinary("hello\r\n");
      } else if (line === "hostile") {
        sendBinary(hostileStream());
      } else if (line === "flood4k") {
        sendBinary(`${"x" + ESC + "[5000S"}`.repeat(500) + "\r\nend of flood4k\r\n");
      } else if (line === "flood86k") {
        sendBinary(("x" + ["S", "T", "L", "M", "Z", "@", "P", "X", "b"].map((final) => ESC + "[5000" + final).join("")).repeat(2000) + "\r\nend of flood86k\r\n");
      } else if (line === "delflood") {
        sendBinary(Buffer.alloc(MAX_FRAME, 0x7f));
        sendBinary("\r\nend of delflood\r\n");
      } else if (line === "marks3") {
        const marks = Array.from({ length: 63 }, (_, offset) => String.fromCodePoint(0x300 + offset)).join("");
        sendBinary(Buffer.from("e" + marks.slice(0, 21), "utf8"));
        sendBinary(Buffer.from(marks.slice(21, 42), "utf8"));
        sendBinary(Buffer.from(marks.slice(42), "utf8"));
        sendBinary("\r\nend of marks3\r\n");
      } else if (line.startsWith("bypass")) {
        sendBypass(line);
      } else if (line === "queryflood") {
        sendBinary(`${ESC}[6n`.repeat(3000) + "\r\nend of queryflood\r\n");
      } else if (line === "bracketed") {
        sendBinary(`${ESC}[?2004h`);
      } else if (line === "queries") {
        sendBinary(queryStream());
      } else if (line === "exit" || /^exit (\d+|null)$/.test(line)) {
        const given = line === "exit" ? 0 : line.slice(5) === "null" ? null : Number(line.slice(5));
        sendText({ t: "exit", status: given, signal: null });
        close(1000, "exit");
        return;
      } else if (line !== "") {
        sendBinary(`bash: command not found\r\n`);
      }
      prompt();
    }

    function onInput(bytes) {
      record.input.push(Array.from(bytes));
      for (const byte of bytes) {
        if (record.escape === "start") {
          record.escape = byte === 0x5b || byte === 0x4f ? "sequence" : null;
        } else if (record.escape === "sequence") {
          if (byte >= 0x40 && byte <= 0x7e) {
            record.escape = null;
          }
        } else if (byte === 27) {
          record.escape = "start";
        } else if (byte === 3) {
          record.line = "";
          sendBinary("^C\r\n");
          prompt();
        } else if (byte === 13) {
          const line = record.line;
          record.line = "";
          runLine(line);
        } else if (byte === 127) {
          if (record.line.length > 0) {
            record.line = record.line.slice(0, -1);
            sendBinary("\b \b");
          }
        } else if (byte >= 32 && byte < 127) {
          record.line += String.fromCharCode(byte);
          sendBinary(Buffer.from([byte]));
        }
      }
    }

    socket.on("data", (chunk) => {
      state.buffer = Buffer.concat([state.buffer, chunk]);
      for (const frame of takeFrames(state)) {
        if (frame.opcode === 2) {
          if (frame.payload.length > MAX_FRAME) {
            record.oversized += 1;
            close(1009, "frame too big");
            return;
          }
          onInput(frame.payload);
        } else if (frame.opcode === 1) {
          let message = null;
          try {
            message = JSON.parse(frame.payload.toString("utf8"));
          } catch {
            close(1008, "malformed");
            return;
          }
          const keys = message !== null && typeof message === "object" ? Object.keys(message).sort().join(",") : "";
          if (message && message.t === "resize" && keys === "cols,rows,t" && Number.isInteger(message.cols) && Number.isInteger(message.rows)) {
            record.resizes.push([message.cols, message.rows]);
          } else if (message && message.t === "ping" && keys === "t") {
            record.pings += 1;
            if (!record.muted) {
              sendText(control.nodeMs === null ? { t: "pong" } : { t: "pong", node_ms: control.nodeMs });
            }
          } else if (message && message.t === "active" && keys === "t") {
            const at = Date.now();
            const last = record.actives.at(-1);
            if (last !== undefined && at - last < MIN_ACTIVE_GAP_MS) {
              violate("active frames closer than " + MIN_ACTIVE_GAP_MS + " ms");
            }
            record.actives.push(at);
          } else {
            violate("unknown message " + JSON.stringify(message).slice(0, 80));
            close(1008, "unknown message");
            return;
          }
        } else if (frame.opcode === 8) {
          record.closed = record.closed === null ? 1000 : record.closed;
          record.alive = false;
          socket.end(encodeFrame(8, frame.payload.subarray(0, 2)));
        } else if (frame.opcode === 9) {
          socket.write(encodeFrame(10, frame.payload));
        }
      }
    });
    socket.on("close", () => {
      record.alive = false;
      if (record.closed === null) {
        record.closed = 1006;
      }
    });
    socket.on("error", () => {
      record.alive = false;
    });
  }

  return { issue, issueKube, upgrade, upgradeKube, control };
}
