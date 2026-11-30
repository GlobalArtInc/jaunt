import { clampSize } from "./fit.js";
import { isKubeTarget } from "./kube-names.js";
import { normaliseTarget } from "./targets.js";

export const SUBPROTOCOL = "jaunt-terminal.v1";
export const TICKET_PREFIX = "jaunt-ticket.";
export const TICKET_PATH = "/v1/web/terminal/ticket";
export const SOCKET_PATH = "/v1/web/terminal";
export const KUBE_TICKET_PATH = "/v1/web/kube/ticket";
export const KUBE_SOCKET_PATH = "/v1/web/kube/terminal";
export const PING_INTERVAL_MS = 20000;
export const RECENT_INPUT_MS = 10000;
export const DEAD_PEER_MS = 60000;
export const NORMAL_TICK_MS = 30000;
export const NORMAL_TICKS_BEFORE_VERDICT = 2;
export const MAX_INPUT_FRAME = 65536;
export const MAX_BUFFERED_BYTES = 1048576;
export const ACTIVE_MIN_GAP_MS = 10000;

const MAX_CONTROL_TEXT = 4096;
const MAX_SIGNAL_LENGTH = 32;
const OPEN = 1;
const TICKET_SHAPE = /^[A-Za-z0-9._~-]{16,128}$/;
const SESSION_ID_SHAPE = /^[A-Za-z0-9._-]{1,128}$/;
const KUBE_SESSION_ID_SHAPE = /^k-[0-9a-f]{32}$/;
const MAX_EXIT_STATUS = 255;
const SIGNAL_SHAPE = /^[A-Za-z0-9_+-]+$/;
const SHARED_ERROR_CODES = ["denied", "unavailable", "limit", "revoked", "timeout", "stalled", "terminated"];
const REFERENCE_SHAPE = /^[DH]-[0-9A-F]{8}$/;
const RECORDING_MODES = new Set(["full", "output", "off"]);
const MAX_HOME_CHARS = 256;
const MAX_NODE_MS = 3600000;
const MAX_IDLE_SECONDS = 86400;
const MAX_LIMIT_NUMBER = 1000;

export function realHooks() {
  return {
    createSocket: (url, protocols) => new WebSocket(url, protocols),
    base: () => globalThis.location.href,
    isHidden: () => Boolean(globalThis.document && globalThis.document.hidden),
    clock: {
      now: () => Date.now(),
      setInterval: (callback, ms) => globalThis.setInterval(callback, ms),
      clearInterval: (id) => globalThis.clearInterval(id),
      setTimeout: (callback, ms) => globalThis.setTimeout(callback, ms),
      clearTimeout: (id) => globalThis.clearTimeout(id),
    },
  };
}

const KINDS = {
  ssh: {
    ticketPath: TICKET_PATH,
    socketPath: SOCKET_PATH,
    sessionId: SESSION_ID_SHAPE,
    valid: (target) => typeof target.node === "string" && target.node !== "" && typeof target.login === "string" && target.login !== "",
    fields: (target) => [
      ["node", target.node],
      ["login", target.login],
    ],
    errorCodes: new Set([...SHARED_ERROR_CODES, "account_refused", "account_failed", "no_account"]),
    stages: new Set(["node", "account", "shell"]),
  },
  kube: {
    ticketPath: KUBE_TICKET_PATH,
    socketPath: KUBE_SOCKET_PATH,
    sessionId: KUBE_SESSION_ID_SHAPE,
    valid: isKubeTarget,
    fields: (target) => [
      ["cluster", target.cluster],
      ["namespace", target.namespace],
      ["pod", target.pod],
      ["container", target.container],
      ["user", target.user],
    ],
    errorCodes: new Set([...SHARED_ERROR_CODES, "cluster_denied", "not_found", "exec_failed", "too_many_requests"]),
    stages: new Set(["node", "shell"]),
  },
};

function present(fields) {
  return fields.filter(([, value]) => value !== null && value !== undefined);
}

export function ticketBody(target) {
  return Object.fromEntries(present(KINDS[target.kind].fields(target)));
}

export function socketUrlFor(base, target, { cols, rows }) {
  const url = new URL(KINDS[target.kind].socketPath, base);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.search = "";
  url.hash = "";
  for (const [name, value] of present(KINDS[target.kind].fields(target))) {
    url.searchParams.set(name, value);
  }
  url.searchParams.set("cols", String(cols));
  url.searchParams.set("rows", String(rows));
  return url.toString();
}

export function socketUrl(base, { node, login, cols, rows }) {
  return socketUrlFor(base, { kind: "ssh", node, login }, { cols, rows });
}

export function ticketCause(error) {
  const status = error && typeof error.status === "number" ? error.status : -1;
  if (status === 401) {
    return "expired";
  }
  if (status === 403) {
    return "denied";
  }
  if (status === 404) {
    return "disabled";
  }
  if (status === 400) {
    return "invalid";
  }
  if (status === 429) {
    return error.code === "limit" ? "limit" : "busy";
  }
  if (status === 0) {
    return "network";
  }
  return "unavailable";
}

function closeCause({ code, exit, errorCode, ready }) {
  if (exit !== null) {
    return "exit";
  }
  if (code === 4002) {
    return "idle";
  }
  if (errorCode !== null) {
    return errorCode;
  }
  if (code === 4001) {
    return "revoked";
  }
  if (code === 4003) {
    return "stalled";
  }
  if (code === 4004) {
    return "terminated";
  }
  if (code === 1000) {
    return "closed";
  }
  if (code === 1001 || code === 1011) {
    return "unavailable";
  }
  if (code === 1008) {
    return "policy";
  }
  if (code === 1009) {
    return "too_large";
  }
  return ready ? "lost" : "connect_failed";
}

export function readReference(value) {
  return typeof value === "string" && REFERENCE_SHAPE.test(value) ? value : null;
}

function readCount(value) {
  return Number.isInteger(value) && value >= 0 && value <= MAX_LIMIT_NUMBER ? value : null;
}

export function readLimit(body) {
  if (!body || typeof body !== "object") {
    return null;
  }
  const open = readCount(body.open);
  const max = readCount(body.max);
  return open === null || max === null ? null : { open, max };
}

function readNodeMs(message) {
  return typeof message.node_ms === "number" && Number.isFinite(message.node_ms) && message.node_ms >= 0 && message.node_ms <= MAX_NODE_MS ? Math.round(message.node_ms) : null;
}

function readSecondsLeft(message) {
  return Number.isInteger(message.seconds_left) && message.seconds_left >= 0 && message.seconds_left <= MAX_IDLE_SECONDS ? message.seconds_left : null;
}

function readHome(message) {
  if (typeof message.home !== "string" || message.home === "") {
    return null;
  }
  return message.home.length > MAX_HOME_CHARS ? message.home.slice(0, MAX_HOME_CHARS) + "…" : message.home;
}

function readExit(message) {
  const status = Number.isInteger(message.status) && message.status >= 0 && message.status <= MAX_EXIT_STATUS ? message.status : null;
  const signal = typeof message.signal === "string" && message.signal.length <= MAX_SIGNAL_LENGTH && SIGNAL_SHAPE.test(message.signal) ? message.signal : null;
  return { status, signal };
}

export function createConnection({ api, target: given, node, login, size, hooks = realHooks(), handlers }) {
  const target = normaliseTarget(given || { node, login });
  const kind = KINDS[target.kind];
  const { clock } = hooks;
  const encoder = new TextEncoder();
  let socket = null;
  let phase = "idle";
  let ready = false;
  let ended = false;
  let exit = null;
  let errorCode = null;
  let reference = null;
  let sessionId = null;
  let pingTimer = null;
  let pingSentAt = null;
  let lastInputAt = null;
  let lastActiveAt = null;
  let readyAt = null;
  let endedAt = null;
  let sentSize = null;
  let lastInboundAt = null;
  let lastTickAt = null;
  let normalTicks = 0;

  function setPhase(next) {
    phase = next;
    if (handlers.onPhase) {
      handlers.onPhase(next);
    }
  }

  function stopPing() {
    if (pingTimer !== null) {
      clock.clearInterval(pingTimer);
      pingTimer = null;
    }
  }

  function closeSocket() {
    if (socket !== null && socket.readyState <= OPEN) {
      try {
        socket.close(1000, "");
      } catch {
        return;
      }
    }
  }

  function finish(cause, extra = {}) {
    if (ended) {
      return;
    }
    ended = true;
    endedAt = clock.now();
    ready = false;
    stopPing();
    closeSocket();
    phase = "ended";
    handlers.onEnd({
      cause,
      exit,
      reference: extra.reference === undefined ? reference : extra.reference,
      sessionId,
      wasReady: readyAt !== null,
      retryAfter: extra.retryAfter || null,
      limit: extra.limit || null,
      closeCode: extra.closeCode === undefined ? null : extra.closeCode,
    });
  }

  function sendText(payload) {
    if (socket !== null && socket.readyState === OPEN) {
      socket.send(JSON.stringify(payload));
    }
  }

  function sendResize(cols, rows) {
    if (!ready || ended) {
      return false;
    }
    const next = clampSize({ cols, rows });
    if (sentSize !== null && sentSize.cols === next.cols && sentSize.rows === next.rows) {
      return false;
    }
    sentSize = next;
    sendText({ t: "resize", cols: next.cols, rows: next.rows });
    return true;
  }

  function hidden() {
    return typeof hooks.isHidden === "function" && hooks.isHidden();
  }

  function tick() {
    const now = clock.now();
    const onTime = now - lastTickAt <= NORMAL_TICK_MS;
    lastTickAt = now;
    normalTicks = !hidden() && onTime ? normalTicks + 1 : 0;
    if (normalTicks >= NORMAL_TICKS_BEFORE_VERDICT && now - lastInboundAt >= DEAD_PEER_MS) {
      finish("lost");
      return;
    }
    pingSentAt = now;
    sendText({ t: "ping" });
  }

  function sendPing() {
    pingSentAt = clock.now();
    sendText({ t: "ping" });
  }

  function onReady(message) {
    if (ready || ended) {
      return;
    }
    ready = true;
    readyAt = clock.now();
    sessionId = typeof message.session_id === "string" && kind.sessionId.test(message.session_id) ? message.session_id : null;
    lastInboundAt = readyAt;
    lastTickAt = readyAt;
    normalTicks = 0;
    pingTimer = clock.setInterval(tick, PING_INTERVAL_MS);
    if (handlers.onReadyInfo) {
      handlers.onReadyInfo({ recording: RECORDING_MODES.has(message.recording) ? message.recording : null });
    }
    setPhase("ready");
    if (message.account_created === true && handlers.onAccountCreated) {
      handlers.onAccountCreated({ home: readHome(message) });
    }
    const current = size();
    if (current !== null) {
      sendResize(current.cols, current.rows);
    }
    sendPing();
  }

  function onControl(text) {
    if (text.length > MAX_CONTROL_TEXT) {
      return;
    }
    let message;
    try {
      message = JSON.parse(text);
    } catch {
      return;
    }
    if (message === null || typeof message !== "object" || Array.isArray(message)) {
      return;
    }
    if (message.t === "ready") {
      onReady(message);
    } else if (message.t === "progress") {
      if (kind.stages.has(message.stage) && !ready && !ended && handlers.onProgress) {
        handlers.onProgress(message.stage);
      }
    } else if (message.t === "idle") {
      const left = readSecondsLeft(message);
      if (left !== null && ready && !ended && handlers.onIdle) {
        handlers.onIdle(left);
      }
    } else if (message.t === "exit") {
      exit = readExit(message);
    } else if (message.t === "error") {
      if (typeof message.code === "string" && kind.errorCodes.has(message.code)) {
        errorCode = message.code;
        reference = readReference(message.ref);
      }
    } else if (message.t === "pong") {
      if (pingSentAt !== null && handlers.onLatency) {
        handlers.onLatency(Math.max(0, clock.now() - pingSentAt), readNodeMs(message));
      }
      pingSentAt = null;
    }
  }

  function onMessage(event) {
    if (ended) {
      return;
    }
    lastInboundAt = clock.now();
    if (typeof event.data === "string") {
      onControl(event.data);
    } else if (event.data instanceof ArrayBuffer) {
      handlers.onOutput(new Uint8Array(event.data));
    }
  }

  function onOpen() {
    if (ended) {
      return;
    }
    if (socket.protocol !== SUBPROTOCOL) {
      finish("protocol");
    }
  }

  function onClose(event) {
    if (ended) {
      return;
    }
    const code = event && Number.isInteger(event.code) ? event.code : 1006;
    finish(closeCause({ code, exit, errorCode, ready }), { closeCode: code });
  }

  function openSocket(ticket) {
    const wanted = clampSize(size() || { cols: 80, rows: 24 });
    sentSize = wanted;
    try {
      socket = hooks.createSocket(socketUrlFor(hooks.base(), target, { cols: wanted.cols, rows: wanted.rows }), [SUBPROTOCOL, TICKET_PREFIX + ticket]);
      socket.binaryType = "arraybuffer";
    } catch {
      finish("connect_failed");
      return;
    }
    socket.addEventListener("open", onOpen);
    socket.addEventListener("message", onMessage);
    socket.addEventListener("close", onClose);
  }

  async function start() {
    if (phase !== "idle") {
      return;
    }
    setPhase("starting");
    if (!kind.valid(target)) {
      finish("invalid");
      return;
    }
    let reply;
    try {
      reply = await api.post(kind.ticketPath, ticketBody(target));
    } catch (error) {
      const cause = ticketCause(error);
      const body = error && error.body ? error.body : null;
      finish(cause, {
        retryAfter: error && error.retryAfter,
        reference: body ? readReference(body.ref) : null,
        limit: cause === "limit" ? readLimit(body) : null,
      });
      return;
    }
    if (ended) {
      return;
    }
    if (!reply || typeof reply.ticket !== "string" || !TICKET_SHAPE.test(reply.ticket)) {
      finish("protocol");
      return;
    }
    setPhase("connecting");
    openSocket(reply.ticket);
  }

  function sendInput(data, { user = true } = {}) {
    if (!ready || ended || socket === null || socket.readyState !== OPEN) {
      return false;
    }
    const bytes = typeof data === "string" ? encoder.encode(data) : data;
    if (bytes.length === 0) {
      return true;
    }
    if (bytes.length > MAX_BUFFERED_BYTES || socket.bufferedAmount + bytes.length > MAX_BUFFERED_BYTES) {
      if (handlers.onBlocked) {
        handlers.onBlocked(bytes.length > MAX_BUFFERED_BYTES ? "too_large" : "busy");
      }
      return false;
    }
    for (let offset = 0; offset < bytes.length; offset += MAX_INPUT_FRAME) {
      socket.send(bytes.subarray(offset, offset + MAX_INPUT_FRAME));
    }
    if (user) {
      lastInputAt = clock.now();
    }
    return true;
  }

  function sendActive() {
    if (!ready || ended || socket === null || socket.readyState !== OPEN) {
      return false;
    }
    const now = clock.now();
    if (lastActiveAt !== null && now - lastActiveAt < ACTIVE_MIN_GAP_MS) {
      return false;
    }
    lastActiveAt = now;
    sendText({ t: "active" });
    return true;
  }

  return {
    start,
    sendInput,
    sendResize,
    sendActive,
    close: () => finish("user"),
    resume() {
      if (ready && !ended) {
        lastInboundAt = clock.now();
      }
    },
    phase: () => phase,
    isReady: () => ready,
    sessionId: () => sessionId,
    recentInput: () => lastInputAt !== null && clock.now() - lastInputAt < RECENT_INPUT_MS,
    elapsedMs: () => (readyAt === null ? 0 : (endedAt === null ? clock.now() : endedAt) - readyAt),
  };
}
