import { knownMessage, useLocale } from "./locale";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { Fragment, useEffect, useState } from "react";
import FirewallRulesPanel, {
  type FirewallTransaction,
} from "./FirewallRulesPanel";
import RoutingPanel from "./RoutingPanel";

const endpoint = "/api/network/firewall";
type Status = {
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
  path = "",
  post = false,
  body?: object,
): Promise<T> {
  const response = await api(endpoint + path, {
    method: post ? "POST" : "GET",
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
  const { t, measure } = useLocale();
  const api = useApi();
  const [status, setStatus] = useState<Status>();
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const pending = status?.pending;

  useEffect(() => {
    let active = true;
    void request<Status>(api)
      .then((value) => {
        if (active) setStatus(value);
      })
      .catch(() => {
        if (active) setMessage("Firewall status is unavailable.");
      });
    return () => {
      active = false;
    };
  }, [api]);

  useEffect(() => {
    if (!pending) return;
    let active = true;
    const interval = window.setInterval(() => {
      const remaining = Math.max(
        0,
        Math.ceil((Date.parse(pending.expires_at) - Date.now()) / 1000),
      );
      setSeconds(remaining);
      if (!remaining) {
        window.clearInterval(interval);
        void request<Status>(api)
          .then((value) => {
            if (active) setStatus(value);
          })
          .catch(() => {
            if (active)
              setMessage("Refresh firewall status to check rollback.");
          });
      }
    }, 1000);
    return () => {
      active = false;
      window.clearInterval(interval);
    };
  }, [api, pending]);

  function showPending(value: FirewallTransaction) {
    setSeconds(
      Math.max(
        0,
        Math.ceil((Date.parse(value.expires_at) - Date.now()) / 1000),
      ),
    );
    setStatus((previous) => ({ ...previous, enabled: true, pending: value }));
  }

  async function update(
    action: "apply" | "migrate" | "confirm" | "rollback" | "refresh",
  ) {
    setBusy(true);
    setMessage("");
    try {
      if (action === "apply" || action === "migrate") {
        showPending(
          await request<FirewallTransaction>(
            api,
            action === "migrate" ? "/zones" : "",
            true,
            action === "migrate"
              ? { zone_revision: status?.zone_revision }
              : undefined,
          ),
        );
      } else {
        if (action !== "refresh" && pending) {
          await request(api, "/" + action, true, {
            transaction_id: pending.transaction_id,
          });
        }
        setStatus(await request<Status>(api));
      }
    } catch (error) {
      setMessage(knownMessage(error, "Could not update firewall settings."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section
      className="static-wan-form"
      aria-label={
        routing && !pending ? t("Routing settings") : t("Firewall and NAT")
      }
    >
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
          <div className="pending-banner">
            <p role="status">
              {t(
                "Verify traffic and management access over Wi-Fi before confirming.",
              )}{" "}
              <span role="timer">
                {t("Automatic rollback in {seconds}.", {
                  seconds: measure(seconds, "s"),
                })}
              </span>
            </p>
            <div className="static-wan-actions">
              <button
                type="button"
                className="primary-button"
                disabled={busy || !seconds}
                onClick={() => void update("confirm")}
              >
                {t("Confirm firewall")}
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={busy}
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
                  disabled={busy || !status.wan}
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
                disabled={busy || !status?.wan}
                onClick={() => void update("apply")}
              >
                {t("Apply firewall and NAT temporarily")}
              </button>
            )}
            <button
              type="button"
              className="refresh-button"
              disabled={busy}
              onClick={() => void update("refresh")}
            >
              {t("Refresh firewall status")}
            </button>
          </div>
        )}
      </div>
      {routing && status && !status.enabled && (
        <RoutingPanel diagnosticsOnly readOnly onPending={showPending} />
      )}
      {routing && !status?.enabled && !message && (
        <p>{t("Enable Firewall and NAT before editing routing.")}</p>
      )}
      {message && (
        <p className="static-wan-feedback" role="alert">
          {t(message)}
        </p>
      )}
      {status?.enabled && (
        <Fragment key={pending?.transaction_id ?? "confirmed"}>
          <div hidden={routing}>
            <FirewallRulesPanel
              readOnly={busy || Boolean(pending)}
              onPending={showPending}
            />
          </div>
          <div hidden={!routing}>
            <RoutingPanel
              readOnly={busy || Boolean(pending)}
              onPending={showPending}
            />
          </div>
        </Fragment>
      )}
    </section>
  );
}
