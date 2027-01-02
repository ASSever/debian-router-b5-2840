import { sections } from "./sections";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { Link } from "react-router";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import {
  finished,
  OperationContext,
  readOperation,
  remember,
  remembered,
  writeOperation,
  type Operation,
  type Write,
} from "./configurationOperation";
import { remainingTime, stale, type Sample } from "./transactionClock";
import { visibleInterval } from "./visibleInterval";
import OperationBanner from "./OperationBanner";
import NetworkTransactionProvider from "./NetworkTransactionProvider";

type Reading = Sample & { op: Operation | null; now: number; received: Sample };
function left(reading: Reading) {
  const op = reading.op;
  return op?.stage === "waiting" && op.deadline
    ? remainingTime(reading, op.deadline, op.server_time, reading.now)
    : 0;
}
const lost =
  "The response was lost. Check the latest operation ID and export the settings before trying again.";

export default function ConfigurationOperationProvider({
  authorized,
  system,
  children,
}: {
  authorized: boolean;
  system: boolean;
  children: ReactNode;
}) {
  const api = useApi();
  const { t } = useLocale();
  const [reading, setReading] = useState<Reading>();
  const [state, setState] = useState<"reading" | "current" | "unavailable">(
    "reading",
  );
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [follow, setFollow] = useState(false);
  const [previous, setPrevious] = useState<Operation>();
  const pending = useRef<AbortController | null>(null);
  const sending = useRef(false);
  const mounted = useRef(false);
  const banner = useRef<HTMLElement>(null);
  const focus = useRef(false);
  const expected = useRef<string | undefined>(undefined);
  const [unresolved, setUnresolved] = useState<string>();
  const op = reading?.op;
  const active = !!op && !finished(op);
  const current = state === "current" && !!reading;
  const seconds = current ? Math.ceil(left(reading) / 1000) : 0;

  const read = useCallback(
    async (invalidate = false) => {
      if (!authorized || sending.current || (!invalidate && pending.current))
        return;
      if (invalidate) {
        pending.current?.abort();
        setState("reading");
      }
      if (document.hidden) return;
      const controller = new AbortController();
      pending.current = controller;
      const sample = { sampledAt: performance.now(), wallTime: Date.now() };
      const { signal } = controller;
      try {
        // Always ask for the latest ID, even when a historical result is saved.
        const latest = await readOperation(api, signal);
        const id = expected.current ?? remembered();
        let earlier: Operation | undefined;
        if (id && id !== latest?.id) {
          try {
            earlier = (await readOperation(api, signal, id)) ?? undefined;
          } catch {
            /* The ledger is bounded. */
          }
        }
        const now = performance.now();
        if (signal.aborted) return;
        // Charge the entire round trip against the deadline, but measure
        // UI freshness from receipt. A slow read may still leave time to cancel.
        const received = { sampledAt: now, wallTime: Date.now() };
        if (
          latest &&
          !finished(latest) &&
          Math.abs(
            received.wallTime - sample.wallTime - (now - sample.sampledAt),
          ) > 1500
        )
          throw Error("Clock changed during status read");
        if (id && id !== latest?.id) {
          setPrevious(earlier);
          setNotice(
            "The latest ID differs from the saved ID. Verify the result before continuing.",
          );
        }
        if (id || (latest && !finished(latest))) setFollow(true);
        expected.current = latest && !finished(latest) ? latest.id : undefined;
        remember(expected.current);
        setReading({ op: latest, now, received, ...sample });
        setState("current");
      } catch {
        if (!signal.aborted) setState("unavailable");
      } finally {
        if (pending.current === controller) pending.current = null;
      }
    },
    [api, authorized],
  );
  const refresh = useCallback(() => void read(true), [read]);
  useEffect(() => {
    mounted.current = true;
    const id = window.setTimeout(refresh, 0);
    const events = ["online", "offline", "pageshow", "focus"];
    for (const event of events) window.addEventListener(event, refresh);
    document.addEventListener("visibilitychange", refresh);
    document.addEventListener("resume", refresh);
    return () => {
      mounted.current = false;
      window.clearTimeout(id);
      for (const event of events) window.removeEventListener(event, refresh);
      document.removeEventListener("visibilitychange", refresh);
      document.removeEventListener("resume", refresh);
      pending.current?.abort();
    };
  }, [refresh, system]);

  useEffect(() => {
    if (
      !authorized ||
      (!active && !(system && state === "unavailable") && notice !== lost)
    )
      return;
    return visibleInterval(() => void read(), 3000);
  }, [active, authorized, read, state, notice, system]);

  useEffect(() => {
    if (!current || !seconds) return;
    const timer = window.setTimeout(
      () => {
        const now = performance.now();
        if (stale(reading.received, now)) {
          refresh();
          return;
        }
        const tick = { ...reading, now };
        setReading((last) => (last === reading ? tick : last));
        if (!left(tick)) void read();
      },
      Math.max(1, Math.ceil(left(reading) - (seconds - 1) * 1000)),
    );
    return () => window.clearTimeout(timer);
  }, [current, read, reading, refresh, seconds]);
  useEffect(() => {
    if (focus.current && banner.current) {
      focus.current = false;
      banner.current.focus();
    }
  }, [busy, state, op?.stage]);

  function submit(input: Write, password: string) {
    if (
      sending.current ||
      !current ||
      !password ||
      new TextEncoder().encode(password).length > 1024 ||
      document.hidden
    )
      return false;
    const valid = () => {
      if (!mounted.current) return false;
      if (input.action === "apply")
        return !active && performance.now() < input.expires;
      const now = performance.now();
      return (
        input.operation === op &&
        op.stage === "waiting" &&
        !stale(reading.received, now) &&
        left({ ...reading, now }) > 0 &&
        (input.action === "cancel" || (op.verified && !!op.proof))
      );
    };
    if (!valid()) {
      refresh();
      return false;
    }
    sending.current = true;
    pending.current?.abort();
    setBusy(true);
    setNotice("");
    setUnresolved(undefined);
    setPrevious(undefined);
    setFollow(true);
    setState("reading");
    focus.current = true;
    void writeOperation(api, input, password, valid)
      .then((result) => {
        if (!mounted.current) return;
        if (result.id) {
          expected.current = result.id;
          remember(result.id);
        } else setNotice(result.error ?? lost);
      })
      .catch(() => {
        if (mounted.current) {
          if (input.action === "apply") setUnresolved(op?.id);
          setNotice(lost);
        }
      })
      .finally(() => {
        sending.current = false;
        if (mounted.current) {
          setBusy(false);
          refresh();
        }
      });
    return true;
  }

  const show =
    authorized &&
    (busy ||
      active ||
      follow ||
      !!notice ||
      (system && (!!op || state === "unavailable")));
  return (
    <OperationContext.Provider
      value={{
        identity: op ? op.id + ":" + op.revision + ":" + op.stage : undefined,
        summary:
          active && op && !busy
            ? { stage: op.stage, current, seconds }
            : undefined,
        active: active || busy,
        ready: current && !active && !busy && notice !== lost,
        busy,
        submit,
        refresh,
      }}
    >
      {show && (
        <section
          className="pending-banner file-operation"
          ref={banner}
          tabIndex={-1}
          aria-label={t("Settings file operation")}
          id="file-operation"
        >
          {notice && <p role="alert">{t(notice)}</p>}
          {previous && (
            <OperationBanner
              key={"past-" + previous.id}
              op={previous}
              current={false}
              seconds={0}
              historical
            />
          )}
          {busy ? (
            <p role="status">
              {t(
                "Sending one request. Wait for the router to report the result.",
              )}
            </p>
          ) : (
            <>
              {state === "unavailable" && (
                <p role="alert">
                  {t(
                    "Cannot read the operation. Check your connection and sign in again if needed.",
                  )}
                </p>
              )}
              {state === "reading" && (
                <p role="status">{t("Checking the router…")}</p>
              )}
              {op && op.id !== unresolved && (
                <OperationBanner
                  key={[
                    op.id,
                    op.revision,
                    op.stage,
                    op.deadline,
                    op.verified,
                    !!op.proof,
                  ].join(":")}
                  op={op}
                  current={current}
                  seconds={seconds}
                />
              )}
              {current && !op && (
                <p role="status">
                  {t("No settings file operation was found.")}
                </p>
              )}
              <div className="dashboard-actions">
                <button
                  className="refresh-button"
                  type="button"
                  onClick={() => {
                    setNotice("");
                    setUnresolved(undefined);
                    setPrevious(undefined);
                    refresh();
                  }}
                >
                  {t("Refresh operation")}
                </button>
                {current &&
                  !active &&
                  (system ? (
                    <a href="#settings-file">{t("Export settings again")}</a>
                  ) : (
                    <Link to={sections.system.path}>
                      {t("Export settings again")}
                    </Link>
                  ))}
              </div>
            </>
          )}
        </section>
      )}
      <NetworkTransactionProvider authorized={authorized}>
        {children}
      </NetworkTransactionProvider>
    </OperationContext.Provider>
  );
}
