export function startCountdown({ clock, seconds, onTick, onDone }) {
  const deadline = clock.now() + seconds * 1000;
  let timer = null;
  let stopped = false;

  function tick() {
    timer = null;
    if (stopped) {
      return;
    }
    const left = Math.max(0, Math.ceil((deadline - clock.now()) / 1000));
    onTick(left);
    if (left <= 0) {
      stopped = true;
      onDone();
      return;
    }
    timer = clock.setTimeout(tick, 1000);
  }

  tick();

  return {
    stop() {
      stopped = true;
      if (timer !== null) {
        clock.clearTimeout(timer);
        timer = null;
      }
    },
  };
}
