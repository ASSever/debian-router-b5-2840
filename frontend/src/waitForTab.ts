import { ApiError } from "./api";

// A one-off read (including a self-scheduling poll) can become due while
// the tab is hidden. Wait without a timer or a request timeout until visible.
export function waitForTab(signal: AbortSignal) {
  return new Promise<void>((resolve, reject) => {
    if (signal.aborted) {
      reject(new ApiError("aborted"));
      return;
    }
    function check() {
      if (document.hidden && !signal.aborted) return;
      document.removeEventListener("visibilitychange", check);
      signal.removeEventListener("abort", check);
      if (signal.aborted) reject(new ApiError("aborted"));
      else resolve();
    }
    document.addEventListener("visibilitychange", check);
    signal.addEventListener("abort", check);
    check();
  });
}
