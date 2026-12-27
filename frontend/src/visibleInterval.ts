// The caller owns the initial read. Missed intervals are never replayed.
export function visibleInterval(callback: () => void, delay: number) {
  let timer: number | undefined;
  function schedule() {
    window.clearInterval(timer);
    if (!document.hidden) timer = window.setInterval(callback, delay);
  }
  schedule();
  document.addEventListener("visibilitychange", schedule);
  return () => {
    document.removeEventListener("visibilitychange", schedule);
    window.clearInterval(timer);
  };
}
