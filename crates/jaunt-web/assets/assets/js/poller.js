export const POLL_MS = 5000;
export const POLL_DEADLINE_MS = 15 * 60 * 1000;
const DEFAULT_BACKOFF_SECS = 60;

export function createPoller({ check, onUpdate, onStop, onTrouble, onPause, intervalMs = POLL_MS, deadlineMs = POLL_DEADLINE_MS }) {
  let timer = null;
  let running = false;
  let busy = false;
  let paused = false;
  let startedAt = 0;
  let generation = 0;

  function clear() {
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
  }

  function finish(reason, error) {
    running = false;
    paused = false;
    clear();
    onStop(reason, error || null);
  }

  function schedule(delay) {
    clear();
    if (running) {
      timer = setTimeout(tick, delay);
    }
  }

  async function tick() {
    timer = null;
    if (!running || busy) {
      return;
    }
    if (document.hidden) {
      return;
    }
    if (Date.now() - startedAt >= deadlineMs) {
      finish("deadline");
      return;
    }
    busy = true;
    const mine = generation;
    let result = null;
    let failure = null;
    try {
      result = await check();
    } catch (error) {
      failure = error;
    }
    if (mine !== generation) {
      return;
    }
    busy = false;
    if (!running) {
      return;
    }
    if (failure !== null) {
      const status = failure && typeof failure.status === "number" ? failure.status : -1;
      if (status === 401) {
        finish("unauthorized", failure);
        return;
      }
      if (status === 403 || status === 404) {
        finish("refused", failure);
        return;
      }
      const delay = status === 429 ? (failure.retryAfter || DEFAULT_BACKOFF_SECS) * 1000 : intervalMs;
      if (onTrouble) {
        onTrouble(failure, delay);
      }
      schedule(delay);
      return;
    }
    onUpdate(result);
    if (result && result.done) {
      finish("done");
      return;
    }
    schedule(intervalMs);
  }

  function onVisibility() {
    if (!running) {
      return;
    }
    if (document.hidden) {
      clear();
      paused = true;
      if (onPause) {
        onPause(true);
      }
      return;
    }
    if (paused) {
      paused = false;
      if (onPause) {
        onPause(false);
      }
      tick();
    }
  }

  document.addEventListener("visibilitychange", onVisibility);

  return {
    start() {
      clear();
      running = true;
      generation += 1;
      busy = false;
      startedAt = Date.now();
      if (document.hidden) {
        paused = true;
        if (onPause) {
          onPause(true);
        }
        return;
      }
      paused = false;
      tick();
    },
    stop() {
      running = false;
      paused = false;
      generation += 1;
      clear();
    },
    destroy() {
      running = false;
      generation += 1;
      clear();
      document.removeEventListener("visibilitychange", onVisibility);
    },
    active: () => running,
  };
}
