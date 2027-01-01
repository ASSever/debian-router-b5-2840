import FirewallZones, { type Zone } from "./FirewallZones";
import PanelReadNotice from "./PanelReadNotice";
import { usePanelRead } from "./usePanelRead";
import { knownMessage, useLocale } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import {
  useFormTransaction,
  useNetworkTransaction,
} from "./networkTransaction";
import FormCountdown from "./FormCountdown";
import { Fragment, useCallback, useRef, useState } from "react";
import FirewallRulesPanel, {
  type FirewallTransaction,
} from "./FirewallRulesPanel";
import RoutingPanel from "./RoutingPanel";

const endpoint = "/api/network/firewall";
export type Status = {
  enabled: boolean;
  wan?: string;
  pending?: FirewallTransaction;
  zone_revision?: number;
  zones_active?: boolean;
  zones?: Zone[];
};

function validZones(zones: Zone[]) {
  return (
    Array.isArray(zones) &&
    zones.every(
      (zone) =>
        zone &&
        typeof zone.name === "string" &&
        Array.isArray(zone.interfaces) &&
        zone.interfaces.every((name) => typeof name === "string") &&
        typeof zone.input === "string" &&
        typeof zone.forward === "string",
    )
  );
}

async function request<T>(
  api: ApiRequest,
  path: string,
  body?: object,
): Promise<T> {
  const response = await api(endpoint + path, {
    method: "POST",
    timeoutMs: 20_000,
    ...(body && {
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    }),
  });
  const data = await response.json();
  if (!response.ok) {
    const details: Record<string, string> = {
      network_change_pending: "Finish the current network change first.",
      firewall_zone_revision_conflict:
        "Refresh the firewall status and try again.",
      firewall_unavailable:
        "Check that LAN settings are confirmed and WAN has an IPv4 route.",
      static_wan_transaction_failed:
        "The operation failed. Check LAN and WAN before retrying.",
    };
    throw new Error(
      details[data.error] ?? "Could not update firewall settings.",
    );
  }
  const finish = path === "/confirm" || path === "/rollback";
  if (
    finish
      ? response.status !== 200 ||
        data?.status !== (path === "/confirm" ? "confirmed" : "rolled_back")
      : response.status !== 202 ||
        !/^[0-9a-f]{32}$/.test(data?.transaction_id) ||
        !Number.isFinite(Date.parse(data?.expires_at))
  )
    throw new Error(
      "Check the operation and reload the firewall status before retrying.",
    );
  return data;
}

export default function FirewallPanel({
  routing = false,
}: {
  routing?: boolean;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [status, setStatus] = useState<Status>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const pending = status?.pending;
  const [routingReady, setRoutingReady] = useState(false);
  const [rulesReady, setRulesReady] = useState(false);
  const network = useNetworkTransaction();
  const writing = useRef(false);
  const clock = useFormTransaction("firewall", pending?.transaction_id);

  const receive = useCallback((value: Status) => {
    if (
      typeof value?.enabled !== "boolean" ||
      (value.wan !== undefined && typeof value.wan !== "string") ||
      (value.zone_revision !== undefined &&
        !Number.isSafeInteger(value.zone_revision)) ||
      (value.zones_active !== undefined &&
        typeof value.zones_active !== "boolean") ||
      (value.zones !== undefined && !validZones(value.zones)) ||
      (value.pending !== undefined &&
        !/^[0-9a-f]{32}$/.test(value.pending?.transaction_id))
    )
      throw new Error("Invalid firewall status");
    setStatus(value);
    setMessage("");
  }, []);
  const read = usePanelRead(endpoint, receive, {
    revision: clock.revision,
    paused: clock.changing,
  });
  const stale = read.loading || !!read.error || !!message;
  const blocked = busy || stale || network.blocked;
  const migrate =
    status?.enabled &&
    status.zone_revision === 0 &&
    status.zones_active === false &&
    !!status.zones?.length;
  const applyBlocked =
    blocked || !status?.wan || !!pending || (status.enabled && !migrate);
  const pendingKind =
    pending && network.clock?.transaction?.id === pending.transaction_id
      ? network.clock.transaction.kind
      : undefined;
  const confirmBlocked =
    busy ||
    stale ||
    !clock.canConfirm ||
    (clock.decision?.kind === "routing" && !routingReady) ||
    (clock.decision?.kind === "firewall-rules" && !rulesReady);

  function showPending(value: FirewallTransaction) {
    setStatus((previous) => ({ ...previous, enabled: true, pending: value }));
  }

  async function update(action: "apply" | "migrate" | "confirm" | "rollback") {
    if (writing.current || document.hidden) return;
    if ((action === "apply" || action === "migrate") && applyBlocked) return;
    if (action === "confirm" && confirmBlocked) return;
    if (
      (action === "confirm" || action === "rollback") &&
      (!pending || !clock.allow(action))
    )
      return;
    writing.current = true;
    setBusy(true);
    setMessage("");
    try {
      if (action === "apply" || action === "migrate") {
        showPending(
          await request<FirewallTransaction>(
            api,
            action === "migrate" ? "/zones" : "",
            action === "migrate"
              ? { zone_revision: status?.zone_revision }
              : undefined,
          ),
        );
      } else {
        if (pending) {
          await request(api, "/" + action, {
            transaction_id: pending.transaction_id,
          });
        }
      }
    } catch (error) {
      setMessage(
        knownMessage(
          error,
          "Check the operation and reload the firewall status before retrying.",
        ),
      );
    } finally {
      // A new transaction stage triggers its own read, even after a lost reply.
      // With an unchanged stage a rejected write needs an explicit status refresh.
      clock.refresh();
      writing.current = false;
      setBusy(false);
    }
  }

  return (
    <section
      id="firewall-review"
      tabIndex={-1}
      className="static-wan-form"
      aria-label={
        routing && !pending ? t("Routing settings") : t("Firewall and NAT")
      }
    >
      <PanelReadNotice
        read={read}
        loading="Loading firewall status…"
        failure="Firewall status is unavailable."
        refresh="Refresh firewall status"
        stale={!!status}
        busy={busy}
      />
      {(!routing || pending) && (
        <div>
          <h3>{t("Firewall and NAT")}</h3>
          {status && !read.denied && (
            <FirewallZones
              key={pending?.transaction_id ?? "saved"}
              status={status}
              stale={stale}
            />
          )}
          {pending ? (
            <div className="pending-banner" tabIndex={-1}>
              {clock.decision?.kind === "routing" && !routingReady && (
                <p role="status">
                  {t(
                    "Refresh routing data and verify any configured static IPv6 or backup path before confirming.",
                  )}
                </p>
              )}
              {!confirmBlocked && (
                <p role="status">
                  {t(
                    "Test a new LAN connection and a separate SSH login. Check that management is blocked from WAN.",
                  )}
                </p>
              )}
              <FormCountdown
                seconds={clock.seconds}
                canRollback={clock.canRollback}
                retry={() => {
                  read.refresh();
                  clock.refresh();
                }}
              />
              <div className="static-wan-actions">
                <button
                  type="button"
                  className="primary-button"
                  disabled={confirmBlocked}
                  onClick={() => void update("confirm")}
                >
                  {t("Confirm firewall")}
                </button>
                <button
                  type="button"
                  className="danger-button"
                  disabled={busy || !clock.canRollback}
                  onClick={() => void update("rollback")}
                >
                  {t("Restore previous firewall")}
                </button>
              </div>
            </div>
          ) : (
            status &&
            (!status.enabled || migrate) && (
              <div className="static-wan-actions">
                <button
                  type="button"
                  className="primary-button"
                  disabled={applyBlocked}
                  onClick={() => void update(migrate ? "migrate" : "apply")}
                >
                  {t(
                    migrate
                      ? "Apply firewall zones temporarily"
                      : "Apply firewall and NAT temporarily",
                  )}
                </button>
                {network.active && !busy && (
                  <p>{t("Finish the current network change first.")}</p>
                )}
              </div>
            )
          )}
        </div>
      )}
      {routing && status && !status.enabled && (
        <RoutingPanel diagnosticsOnly readOnly onPending={showPending} />
      )}
      {routing && status && !status.enabled && !read.error && !message && (
        <p>{t("Enable Firewall and NAT before editing routing.")}</p>
      )}
      {message && (
        <p className="static-wan-feedback" role="alert">
          <span aria-hidden="true">⚠ </span>
          {t(message)}
        </p>
      )}
      {status?.enabled && (
        <Fragment key={pending?.transaction_id ?? "confirmed"}>
          {(routing && pendingKind !== "firewall-rules") ||
          pendingKind === "routing" ? (
            <RoutingPanel
              onReady={setRoutingReady}
              readOnly={blocked || Boolean(pending)}
              onPending={showPending}
            />
          ) : (
            <FirewallRulesPanel
              onReady={setRulesReady}
              readOnly={blocked || Boolean(pending)}
              onPending={showPending}
            />
          )}
        </Fragment>
      )}
    </section>
  );
}
