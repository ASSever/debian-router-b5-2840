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
  type Snapshot,
} from "./networkTransaction";

type Status = {
  snapshot: Snapshot | null;
  sampledAt: number;
  state: "current" | "checking" | "unavailable";
};

export default function NetworkTransactionProvider({
  children,
  authorized,
}: {
  children: ReactNode;
  authorized: boolean;
}) {
  const api = useApi();
  const [status, setStatus] = useState<Status | null>(null);
  const inFlight = useRef<AbortController | null>(null);

  const readStatus = useCallback(
    async (invalidate = false) => {
      if (!authorized || (inFlight.current && !invalidate)) return;
      const retainSnapshot = (state: "checking" | "unavailable") =>
        setStatus((previous) => ({
          snapshot: previous?.snapshot ?? null,
          sampledAt: previous?.sampledAt ?? 0,
          state,
        }));
      if (invalidate) {
        inFlight.current?.abort();
        retainSnapshot("checking");
      }
      const controller = new AbortController();
      inFlight.current = controller;
      const sampledAt = performance.now();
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
          setStatus({ snapshot, sampledAt, state: "current" });
        }
      } catch {
        if (!controller.signal.aborted) retainSnapshot("unavailable");
      } finally {
        if (inFlight.current === controller) inFlight.current = null;
      }
    },
    [api, authorized],
  );

  useEffect(() => {
    if (!authorized) return;
    const read = () => void readStatus();
    const onVisible = () => {
      if (!document.hidden) read();
    };
    const initial = window.setTimeout(read, 0);
    const timer = window.setInterval(read, 3_000);
    window.addEventListener("focus", read);
    window.addEventListener("online", read);
    document.addEventListener("visibilitychange", onVisible);
    return () => {
      window.clearTimeout(initial);
      window.clearInterval(timer);
      window.removeEventListener("focus", read);
      window.removeEventListener("online", read);
      document.removeEventListener("visibilitychange", onVisible);
      inFlight.current?.abort();
      inFlight.current = null;
    };
  }, [authorized, readStatus]);

  const transaction = status?.snapshot?.transaction ?? null;
  const active = isActive(transaction);
  const refresh = () => void readStatus(true);

  return (
    <NetworkTransactionContext.Provider
      value={{
        active,
        blocked:
          !authorized ||
          !status?.snapshot ||
          status.state !== "current" ||
          active,
        refresh,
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

function TransactionBanner({
  status,
  refresh,
}: {
  status: Status | null;
  refresh: () => void;
}) {
  const api = useApi();
  const { t } = useLocale();
  const [tick, setTick] = useState(0);
  const [busy, setBusy] = useState(false);
  const action = useRef(false);
  const [error, setError] = useState(false);
  const snapshot = status?.snapshot;
  const current = status?.state === "current";
  const transaction = snapshot?.transaction;
  const counting = transaction?.stage === "pending";
  const dhcpRelease = transaction?.kind === "wan-dhcp-release";

  useEffect(() => {
    if (!counting) return;
    const timer = window.setInterval(() => setTick(performance.now()), 1_000);
    return () => window.clearInterval(timer);
  }, [counting]);

  const seconds =
    status && snapshot && transaction
      ? Math.max(
          0,
          Math.ceil(
            (Date.parse(transaction.deadline) -
              Date.parse(snapshot.server_time) -
              Math.max(0, tick - status.sampledAt)) /
              1_000,
          ),
        )
      : 0;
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
    <section className="pending-banner" aria-label={t("Network transaction")}>
      <div role="status">
        {transaction && (
          <p>
            <strong>{t(kinds[transaction.kind])}</strong>{" "}
            {t(
              dhcpRelease && counting
                ? "The router will reconnect WAN automatically."
                : dhcpRelease && transaction.stage === "rolled-back"
                  ? "The router enabled WAN DHCP again."
                  : expired && current
                    ? "The confirmation deadline passed. Waiting for the router to report the outcome."
                    : stages[transaction.stage],
            )}
          </p>
        )}
        {status?.state === "unavailable" && (
          <p>{t("Unable to refresh the network transaction. Retrying…")}</p>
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
            disabled={busy || !current}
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
