import PanelReadNotice from "./PanelReadNotice";
import { usePanelRead } from "./usePanelRead";
import { knownMessage, useLocale } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { useFormTransaction } from "./networkTransaction";
import FormCountdown from "./FormCountdown";
import { Fragment, useCallback, useState } from "react";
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
  zones?: {
    name: string;
    interfaces: string[];
    role?: "guest" | "iot";
  }[];
};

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
  const clock = useFormTransaction("firewall", pending?.transaction_id);

  const receive = useCallback((value: Status) => {
    if (typeof value?.enabled !== "boolean")
      throw new Error("Invalid firewall status");
    setStatus(value);
  }, []);
  const read = usePanelRead(endpoint, receive, {
    revision: clock.revision,
    paused: clock.changing,
  });
  const blocked = busy || read.loading || !!read.error;

  function showPending(value: FirewallTransaction) {
    setStatus((previous) => ({ ...previous, enabled: true, pending: value }));
  }

  async function update(action: "apply" | "migrate" | "confirm" | "rollback") {
    if ((action === "apply" || action === "migrate") && blocked) return;
    if (
      (action === "confirm" || action === "rollback") &&
      (!pending || !clock.allow(action))
    )
      return;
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
        read.refresh();
      }
    } catch (error) {
      setMessage(knownMessage(error, "Could not update firewall settings."));
    } finally {
      clock.refresh();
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
      <div hidden={routing && !pending}>
        <h3>{t("Firewall and NAT")}</h3>
        {status?.wan && <p>WAN {status.wan}</p>}
        {!!status?.zones?.length && (
          <>
            <p>
              {t(
                status.zones_active
                  ? "Firewall zone policy active"
                  : status.zone_revision === 0
                    ? "Legacy firewall policy"
                    : "Firewall zone policy unavailable",
              )}
            </p>
            <ul aria-label={t("Firewall zones")}>
              {status.zones.map(({ name, interfaces, role }) => (
                <li key={name}>
                  {name === "management"
                    ? t("Management zone")
                    : name === "unknown"
                      ? t("Unknown zone")
                      : name.toUpperCase()}
                  {" · "}
                  {interfaces.join(", ") || "—"}
                  {role &&
                    ` · ${t(role === "guest" ? "Guest VLAN" : "IoT VLAN")}`}
                </li>
              ))}
            </ul>
          </>
        )}
        {pending ? (
          <div className="pending-banner" tabIndex={-1}>
            {clock.canConfirm && (
              <p role="status">
                {t("Verify traffic and management access before confirming.")}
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
                disabled={busy || !clock.canConfirm}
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
          <div className="static-wan-actions">
            {status?.enabled ? (
              status.zone_revision === 0 ? (
                <button
                  type="button"
                  className="primary-button"
                  disabled={blocked || !status.wan}
                  onClick={() => void update("migrate")}
                >
                  {t("Apply firewall zones temporarily")}
                </button>
              ) : (
                <p>{t("Firewall and IPv4 NAT are configured.")}</p>
              )
            ) : (
              <button
                type="button"
                className="primary-button"
                disabled={blocked || !status?.wan}
                onClick={() => void update("apply")}
              >
                {t("Apply firewall and NAT temporarily")}
              </button>
            )}
          </div>
        )}
      </div>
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
          {routing ? (
            <RoutingPanel
              readOnly={blocked || Boolean(pending)}
              onPending={showPending}
            />
          ) : (
            <FirewallRulesPanel
              readOnly={blocked || Boolean(pending)}
              onPending={showPending}
            />
          )}
        </Fragment>
      )}
    </section>
  );
}
