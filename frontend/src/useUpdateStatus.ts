import { useEffect, useRef, useState } from "react";
import { useApi } from "./auth";
import { jsonBody, type ApiRequest } from "./api";
import { systemSnapshot } from "./systemStatus";
import {
  samePackage,
  statusOf,
  working,
  type UpdateStatus,
} from "./updateStatus";

const path = "/api/system/update";
const unknown = "Outcome unknown. Refresh before retrying.";
type Observation = {
  status?: UpdateStatus;
  running?: string;
  error?: string;
  reading?: boolean;
};
type Follow = {
  explicit?: boolean;
  approved?: UpdateStatus;
  revision?: string;
  notice?: string;
  check?: boolean;
  until?: number;
};
// RouteRequests replaces the API client on navigation. Keep only the job in
// this login's scope, never a form or a running timer on an inactive page.
export type UpdateSession = { sessionKey: number };
const jobs = new WeakMap<UpdateSession, Follow>();
const deadline = () => performance.now() + 17 * 60 * 1000;
function denied(code: number) {
  switch (code) {
    case 403:
      return "Authentication failed.";
    case 409:
      return "Update state changed. Review it again.";
    case 429:
      return "Please wait before retrying.";
    default:
      return unknown;
  }
}

// Read the versions reported by both running processes, independent of stored metrics.
async function runningVersion(
  api: ApiRequest,
  status: UpdateStatus,
  signal: AbortSignal,
) {
  const response = await api("/api/system", { signal, timeoutMs: 20000 });
  if (response.status !== 200) throw Error();
  const live = systemSnapshot(await response.json());
  signal.throwIfAborted();
  if (
    live.api_version !== status.current ||
    live.agent_version !== status.current
  )
    return {
      error: "Package, API and agent versions differ. Check the console.",
    };
  if (status.phase === "ready" && (live.pending || live.rebooting))
    return { error: "System busy or state changed. Reload before retrying." };
  return { running: live.api_version };
}

// A POST only submits a job. Only fresh reads may enable installation or show success.
export function useUpdateStatus(session: UpdateSession) {
  const api = useApi();
  const [follow, setFollow] = useState<Follow>(() => jobs.get(session) ?? {});
  const [view, setView] = useState<Observation>({ reading: true });
  const [sending, setSending] = useState(false);
  const post = useRef<AbortController | null>(null);
  useEffect(() => () => post.current?.abort(), []);
  useEffect(() => {
    if (sending) return;
    let timer: number | undefined;
    let read: AbortController | undefined;
    let watch = !!(follow.approved || follow.check);
    let finished = false;
    const until = follow.until ?? deadline();
    function schedule(delay: number) {
      window.clearTimeout(timer);
      if (!finished && !document.hidden)
        timer = window.setTimeout(() => void observe(), delay);
    }
    function visibility() {
      if (document.hidden) {
        window.clearTimeout(timer);
        read?.abort();
      } else schedule(0);
    }
    async function observe() {
      if (document.hidden || finished) return;
      const controller = new AbortController();
      read = controller;
      const { signal } = controller;
      let next: Observation = {};
      try {
        const r = await api(path, { signal });
        if (r.status !== 200) throw Error();
        const status = statusOf(await r.json());
        signal.throwIfAborted();
        if (!status) {
          setView({
            error: "Invalid update status. Read the installed version again.",
          });
          finished = true;
          return;
        }
        next = { status };
        const busy = working(status.phase);
        const approved = follow.approved;
        const mismatch =
          approved &&
          (status.phase === "installed" || status.phase === "activating") &&
          (!samePackage(approved, status) ||
            status.revision === approved.revision ||
            (follow.revision && follow.revision !== status.revision));
        if (mismatch) {
          setView({
            status,
            error:
              "The release differs from the one you approved. Check the console.",
          });
          finished = true;
          return;
        }
        if (
          !busy &&
          (follow.explicit ||
            watch ||
            ["ready", "installed", "current", "failed", "interrupted"].includes(
              status.phase,
            ))
        ) {
          const observed = await runningVersion(api, status, signal);
          signal.throwIfAborted();
          if (observed.error) {
            setView({ status, error: observed.error });
            finished = true;
            return;
          }
          next.running = observed.running;
        }
        if (!busy) {
          jobs.delete(session);
          if (approved && status.phase === "ready")
            next.error = follow.notice ?? unknown;
          else if (follow.notice) {
            const resolved =
              approved &&
              follow.notice === unknown &&
              ["installed", "failed", "interrupted"].includes(status.phase) &&
              samePackage(approved, status) &&
              status.revision !== approved.revision;
            if (!resolved) next.error = follow.notice;
          }
          setView(next);
          finished = true;
          return;
        }
        watch = true;
        jobs.set(session, { ...follow, check: !approved, until });
      } catch {
        if (signal.aborted) return;
        next.error = watch
          ? "Panel unavailable. Reconnecting…"
          : "Cannot verify the update status. Refresh to retry.";
      }
      if (!watch || performance.now() >= until) {
        finished = true;
        if (watch)
          next.error =
            "Automatic checks stopped. Read the status before continuing.";
      } else schedule(3500);
      setView(next);
    }
    document.addEventListener("visibilitychange", visibility);
    schedule(0);
    return () => {
      finished = true;
      document.removeEventListener("visibilitychange", visibility);
      window.clearTimeout(timer);
      read?.abort();
    };
  }, [api, follow, sending, session]);

  function refresh() {
    if (post.current) return;
    setView({ reading: true });
    setFollow({ ...jobs.get(session), explicit: true });
  }
  async function submit(form?: HTMLFormElement) {
    const status = view.status;
    if (
      post.current ||
      sending ||
      !status ||
      view.reading ||
      view.error ||
      working(status.phase) ||
      status.phase === "recovery"
    )
      return;
    const action = form ? "install" : "check";
    const job: Follow = form ? { approved: status } : { check: true };
    const fields = form ? new FormData(form) : null;
    if (
      fields &&
      (status.phase !== "ready" ||
        status.current !== view.running ||
        !fields.get("password") ||
        !fields.has("confirm"))
    )
      return;
    const request = jsonBody({
      revision: status.revision,
      action,
      ...(fields ? { password: fields.get("password"), confirm: true } : {}),
    });
    form?.reset();
    const controller = new AbortController();
    post.current = controller;
    const { signal } = controller;
    setSending(true);
    setView({ reading: true });
    try {
      if (form) {
        const observed = await runningVersion(api, status, signal);
        if (observed.error) {
          job.notice = observed.error;
          return;
        }
        const response = await api(path, { signal });
        const current =
          response.status === 200 ? statusOf(await response.json()) : undefined;
        if (
          document.hidden ||
          !current ||
          current.phase !== "ready" ||
          current.current !== status.current ||
          current.revision !== status.revision ||
          !samePackage(current, status)
        ) {
          job.notice = "Update state changed. Review it again.";
          return;
        }
      }
      signal.throwIfAborted();
      job.until = deadline();
      jobs.set(session, job);
      const r = await api(path, {
        method: "POST",
        ...request,
        timeoutMs: 18000,
        signal,
      });
      if (r.status !== 202) {
        job.notice = denied(r.status);
        if (job.notice !== unknown) {
          jobs.delete(session);
          job.approved = undefined;
          job.check = false;
        }
      } else {
        const receipt = statusOf(await r.json());
        if (
          !receipt ||
          receipt.revision === status.revision ||
          receipt.current !== status.current ||
          (form
            ? receipt.phase !== "activating" || !samePackage(status, receipt)
            : receipt.phase !== "checking")
        ) {
          job.notice = unknown;
        } else job.revision = receipt.revision;
      }
    } catch {
      job.notice = unknown;
    } finally {
      post.current = null;
      if (!signal.aborted) {
        setFollow({ ...job });
        setSending(false);
      }
    }
  }
  return { view, sending, submit, refresh };
}
