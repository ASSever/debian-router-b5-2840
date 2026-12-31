import { useOperation } from "./configurationOperation";
import { remainingTime, stale } from "./transactionClock";
import { visibleInterval } from "./visibleInterval";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import {
  isActive,
  isSnapshot,
  kinds,
  NetworkTransactionContext,
  stages,
  transactionPath,
  type Transaction,
  useNetworkTransaction,
  type Snapshot,
} from "./networkTransaction";

type Status = {
  snapshot: Snapshot | null;
  sampledAt: number;
  wallTime: number;
  now: number;
  state: "current" | "checking" | "unavailable";
};

function remaining(status: Status, now: number) {
  const snapshot = status.snapshot;
  if (snapshot?.transaction?.stage !== "pending") return 0;
  return remainingTime(
    status,
    snapshot.transaction.deadline,
    snapshot.server_time,
    now,
  );
}

export default function NetworkTransactionProvider({
  children,
  authorized,
}: {
  children: ReactNode;
  authorized: boolean;
}) {
  const api = useApi();
  const file = useOperation();
  const [status, setStatus] = useState<Status | null>(null);
  const inFlight = useRef<AbortController | null>(null);

  const readStatus = useCallback(
    async (invalidate = false) => {
      if (!authorized || (inFlight.current && !invalidate)) return;
      const retainSnapshot = (state: "checking" | "unavailable") =>
        setStatus((previous) => ({
          snapshot: previous?.snapshot ?? null,
          sampledAt: previous?.sampledAt ?? 0,
          wallTime: previous?.wallTime ?? 0,
          now: previous?.now ?? 0,
          state,
        }));
      if (document.hidden) {
        inFlight.current?.abort();
        inFlight.current = null;
        retainSnapshot("checking");
        return;
      }
      if (invalidate) {
        inFlight.current?.abort();
        retainSnapshot("checking");
      }
      const controller = new AbortController();
      inFlight.current = controller;
      const sample = { sampledAt: performance.now(), wallTime: Date.now() };
      try {
        const response = await requireOK(
          await api(transactionPath, {
            signal: controller.signal,
            timeoutMs: 5_000,
          }),
        );
        const snapshot: unknown = await response.json();
        if (!isSnapshot(snapshot)) throw new Error("Invalid transaction state");
        if (!controller.signal.aborted) {
          const now = performance.now();
          if (stale(sample, now)) retainSnapshot("unavailable");
          else setStatus({ snapshot, ...sample, now, state: "current" });
        }
      } catch {
        if (!controller.signal.aborted) retainSnapshot("unavailable");
      } finally {
        if (inFlight.current === controller) inFlight.current = null;
      }
    },
    [api, authorized],
  );

  const refresh = useCallback(() => void readStatus(true), [readStatus]);
  useEffect(() => {
    if (!authorized) return;
    const read = () => void readStatus();
    const events = ["focus", "online", "offline", "pageshow"];
    const initial = window.setTimeout(read, 0);
    const stop = visibleInterval(read, 3_000);
    for (const event of events) window.addEventListener(event, refresh);
    document.addEventListener("visibilitychange", refresh);
    document.addEventListener("resume", refresh);
    return () => {
      window.clearTimeout(initial);
      stop();
      for (const event of events) window.removeEventListener(event, refresh);
      document.removeEventListener("visibilitychange", refresh);
      document.removeEventListener("resume", refresh);
      inFlight.current?.abort();
      inFlight.current = null;
    };
  }, [authorized, readStatus, refresh]);

  const transaction = status?.snapshot?.transaction ?? null;
  const active = isActive(transaction);
  const current = authorized && status?.state === "current";
  const seconds = current ? Math.ceil(remaining(status, status.now) / 1000) : 0;

  useEffect(() => {
    if (!current || !seconds) return;
    const delay = remaining(status, performance.now()) - (seconds - 1) * 1000;
    const timer = window.setTimeout(
      () => {
        const now = performance.now();
        if (stale(status, now)) refresh();
        else {
          setStatus((previous) =>
            previous === status ? { ...status, now } : previous,
          );
          if (!remaining(status, now)) void readStatus();
        }
      },
      Math.max(1, Math.ceil(delay)),
    );
    return () => window.clearTimeout(timer);
  }, [current, seconds, status, readStatus, refresh]);

  function canAct() {
    const now = performance.now();
    if (!current || document.hidden || stale(status, now)) {
      refresh();
      return false;
    }
    return transaction?.stage === "failed" || remaining(status, now) > 0;
  }

  return (
    <NetworkTransactionContext.Provider
      value={{
        active,
        blocked:
          !authorized ||
          !!file?.active ||
          !status?.snapshot ||
          status.state !== "current" ||
          active,
        refresh,
        clock: { transaction, current, seconds, canAct },
      }}
    >
      {authorized && (
        <TransactionBanner
          key={transaction?.id ?? "none"}
          status={status}
          refresh={refresh}
        />
      )}
      {children}
    </NetworkTransactionContext.Provider>
  );
}

function transactionMessage(transaction: Transaction, expired: boolean) {
  const { kind, stage } = transaction;
  if (kind === "wan-dhcp-release") {
    if (stage === "pending")
      return "The router will reconnect WAN automatically.";
    if (stage === "rolled-back") return "The router enabled WAN DHCP again.";
  }
  if (expired)
    return "The confirmation deadline passed. Waiting for the router to report the outcome.";
  // ApplyLANDNS verifies the saved settings and services itself.
  if (kind === "lan-dns" && stage === "pending")
    return "The router checks and confirms LAN DNS automatically. Wait for the result.";
  return stages[stage];
}

function TransactionBanner({
  status,
  refresh,
}: {
  status: Status | null;
  refresh: () => void;
}) {
  const api = useApi();
  const { t } = useLocale();
  const { clock } = useNetworkTransaction();
  const [busy, setBusy] = useState(false);
  const action = useRef(false);
  const [error, setError] = useState(false);
  const snapshot = status?.snapshot;
  const current = status?.state === "current";
  const transaction = snapshot?.transaction;
  const counting = transaction?.stage === "pending";

  const seconds = clock?.seconds ?? 0;
  const expired = counting && seconds === 0;
  const path =
    transaction?.kind === "static-wan"
      ? "/api/network/wan/static"
      : transaction?.kind === "wan-line"
        ? "/api/network/wan/line"
        : transaction?.kind === "pppoe"
          ? "/api/network/wan/pppoe"
          : transaction?.kind === "roles"
            ? "/api/network/roles"
            : null;
  const canRollback =
    path !== null && (counting || transaction?.stage === "failed");
  const canConfirm = counting && !expired && snapshot?.can_confirm;

  async function finish(operation: "confirm" | "rollback") {
    if (!transaction || !path || !current || action.current) return;
    if (operation === "confirm" ? !canConfirm : !canRollback) return;
    if (!clock?.canAct()) return;
    action.current = true;
    setBusy(true);
    setError(false);
    try {
      await requireOK(
        await api(`${path}/${operation}`, {
          ...jsonBody({ transaction_id: transaction.id }),
          method: "POST",
          timeoutMs: 25_000,
        }),
      );
    } catch {
      setError(true);
    } finally {
      refresh();
      action.current = false;
      setBusy(false);
    }
  }

  if (current && !transaction) return null;
  return (
    <section
      id="network-transaction"
      tabIndex={-1}
      className="pending-banner"
      aria-label={t("Network transaction")}
    >
      <div role="status">
        {transaction && current && (
          <p>
            <strong>{t(kinds[transaction.kind])}</strong>{" "}
            {t(transactionMessage(transaction, expired))}
          </p>
        )}
        {status?.state === "unavailable" && (
          <p>
            {t("Unable to refresh the network transaction. Retrying…")}{" "}
            <button type="button" className="refresh-button" onClick={refresh}>
              {t("Retry")}
            </button>
          </p>
        )}
        {(!status || status.state === "checking") && (
          <p>{t("Checking for a network transaction…")}</p>
        )}
      </div>
      {counting && !expired && current && (
        <p>
          {t("Automatic rollback in")}{" "}
          <strong role="timer">
            {Math.floor(seconds / 60)}:{String(seconds % 60).padStart(2, "0")}
          </strong>
        </p>
      )}
      {canRollback && (
        <div className="static-wan-actions">
          {counting && (
            <button
              className="primary-button"
              type="button"
              disabled={busy || !current || !canConfirm}
              onClick={() => void finish("confirm")}
            >
              {t("Confirm settings")}
            </button>
          )}
          <button
            className="danger-button"
            type="button"
            disabled={busy || !current || expired}
            onClick={() => void finish("rollback")}
          >
            {t("Restore previous settings")}
          </button>
        </div>
      )}
      {transaction?.kind === "pppoe" && counting && !expired && !canConfirm && (
        <p>{t("Check the WAN connection before confirming.")}</p>
      )}
      {transaction?.kind === "static-wan" && canConfirm && current && (
        <p>{t("Check the WAN connection before confirming.")}</p>
      )}
      {transaction?.kind === "roles" && counting && !expired && (
        <p>
          {t(
            "Check both Ethernet connections over management before confirming.",
          )}
        </p>
      )}
      {error && isActive(transaction ?? null) && (
        <p role="alert">
          {t(
            "The request did not complete. Check the router's reported state.",
          )}
        </p>
      )}
    </section>
  );
}
