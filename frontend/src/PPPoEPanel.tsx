import { visibleInterval } from "./visibleInterval";
import { useUnsaved } from "./drafts";
import { knownMessage, useLocale } from "./locale";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, jsonBody, requireOK, type ApiRequest } from "./api";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";
import type { WanProfile } from "./wanProfile";

type PPPoEStatus = {
  state:
    | "disconnected"
    | "connecting"
    | "connected"
    | "auth_failed"
    | "no_peer"
    | "reconnecting";
  interface: string;
  configured: boolean;
  address?: string;
  peer_address?: string;
  mtu?: number;
  mru?: number;
};

const labels: Record<PPPoEStatus["state"], string> = {
  disconnected: "Disconnected",
  connecting: "Connecting…",
  connected: "Connected",
  auth_failed: "Authentication failed. Check the PPPoE login and password.",
  no_peer: "No PPPoE server answered on the WAN cable.",
  reconnecting: "Reconnecting…",
};

function object(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function postJSON(
  api: ApiRequest,
  path: string,
  body: unknown,
): Promise<Response> {
  return api(path, { ...jsonBody(body), method: "POST", timeoutMs: 25_000 });
}

export default function PPPoEPanel({
  profile,
}: {
  profile: WanProfile | null;
}) {
  const { t } = useLocale();
  const api = useApi();
  const {
    active: transactionActive,
    blocked,
    refresh: refreshTransaction,
  } = useNetworkTransaction();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [keepPassword, setKeepPassword] = useState(false);
  const [mtu, setMTU] = useState<number | null>(null);
  const [mru, setMRU] = useState<number | null>(null);
  const [status, setStatus] = useState<PPPoEStatus | "loading" | null>(
    "loading",
  );
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState("");
  const configured =
    profile?.protocol === "pppoe" &&
    status !== null &&
    status !== "loading" &&
    status.configured;
  const useSavedPassword = configured && keepPassword;
  const savedLink =
    status && status !== "loading" && status.configured ? status : null;

  useUnsaved(
    !!username.trim() ||
      !!password ||
      keepPassword ||
      (mtu !== null && mtu !== (savedLink?.mtu ?? 0)) ||
      (mru !== null && mru !== (savedLink?.mru ?? 0)),
  );

  useEffect(() => {
    let active = true;
    const refresh = () => {
      void api("/api/network/wan/pppoe", {})
        .then(async (response) => {
          const value: unknown = await response.json();
          if (
            active &&
            response.ok &&
            object(value) &&
            typeof value.state === "string" &&
            Object.hasOwn(labels, value.state) &&
            typeof value.configured === "boolean" &&
            (value.address === undefined ||
              typeof value.address === "string") &&
            (value.peer_address === undefined ||
              typeof value.peer_address === "string")
          ) {
            setStatus(value as PPPoEStatus);
          } else if (active) {
            setStatus(null);
          }
        })
        .catch(() => {
          if (active) setStatus(null);
        });
    };
    refresh();
    const stop = visibleInterval(refresh, 3000);
    return () => {
      active = false;
      stop();
    };
  }, [api]);

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (
      blocked ||
      busy ||
      !profile?.can_switch_ipv4 ||
      profile.physical_carrier !== true
    )
      return;
    setBusy(true);
    setFeedback("");
    setPassword("");
    setKeepPassword(false);
    try {
      await requireOK(
        await postJSON(api, "/api/network/wan/pppoe", {
          username,
          revision: profile.revision,
          ...(mtu || savedLink?.mtu ? { mtu: mtu ?? savedLink?.mtu } : {}),
          ...(mru || savedLink?.mru ? { mru: mru ?? savedLink?.mru } : {}),
          ...(useSavedPassword ? { keep_password: true } : { password }),
        }),
      );
    } catch (error) {
      if (
        error instanceof ApiError &&
        error.code === "network_change_conflict"
      ) {
        setFeedback(
          "This change conflicts with the active network settings or transaction.",
        );
      } else if (error instanceof ApiError && error.status === undefined) {
        setFeedback(
          "The apply response was lost. Check the router's transaction state.",
        );
      } else if (
        error instanceof ApiError &&
        error.code === "dhcp_wan_revision_conflict"
      ) {
        setFeedback("The WAN profile changed. Review it and try again.");
      } else if (
        error instanceof ApiError &&
        error.code === "pppoe_no_saved_password"
      ) {
        setFeedback(
          "Enter a PPPoE password. The saved password is unavailable.",
        );
      } else if (
        error instanceof ApiError &&
        error.code === "invalid_pppoe_line_size"
      ) {
        setFeedback("Check PPPoE MTU and MRU against the Ethernet MTU.");
      } else if (
        error instanceof ApiError &&
        error.code === "pppoe_requires_ipv6_profile_disabled"
      ) {
        setFeedback("Disable managed routed IPv6 before switching to PPPoE.");
      } else if (
        error instanceof ApiError &&
        error.code === "dhcp_wan_management_required"
      ) {
        setFeedback("A separate management connection is required.");
      } else {
        setFeedback("PPPoE could not be applied.");
      }
    } finally {
      refreshTransaction();
      setBusy(false);
    }
  }

  async function reconnect() {
    if (!profile || !configured || blocked || busy) return;
    setBusy(true);
    setFeedback("");
    try {
      const response = await postJSON(api, "/api/network/wan/pppoe/reconnect", {
        revision: profile.revision,
      });
      if (!response.ok) throw new Error("PPPoE reconnect failed.");
      setFeedback("Reconnect requested.");
    } catch (error) {
      setFeedback(knownMessage(error, "PPPoE reconnect failed."));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="static-wan-card" aria-labelledby="pppoe-title">
      <p className="eyebrow">{t("WAN CONFIGURATION")}</p>
      <h2 id="pppoe-title">PPPoE</h2>
      <p className="port-description">
        {t("Connect the WAN port using your provider's PPPoE account.")}
      </p>
      <p className="port-feedback" role="status">
        {t("Session:") + " "}
        {t(
          status === "loading"
            ? "Reading status…"
            : status
              ? labels[status.state]
              : "PPPoE status unavailable",
        )}
        {status && status !== "loading" && status.address
          ? ` (${status.address})`
          : ""}
      </p>
      <form className="static-wan-form" onSubmit={(event) => void apply(event)}>
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("PPPoE login")}
            <input
              autoComplete="off"
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              disabled={busy || transactionActive}
              maxLength={256}
              required
            />
          </label>
          <label className="static-wan-field">
            {t("PPPoE password")}
            <input
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              disabled={busy || transactionActive || useSavedPassword}
              maxLength={256}
              required={!useSavedPassword}
            />
          </label>
          <label className="static-wan-field">
            {t("PPPoE MTU")}
            <input
              type="number"
              min="1280"
              max="1492"
              placeholder={t("Default")}
              value={(mtu ?? savedLink?.mtu) || ""}
              onChange={(event) => setMTU(Number(event.target.value))}
              disabled={busy || transactionActive}
            />
          </label>
          <label className="static-wan-field">
            {t("PPPoE MRU")}
            <input
              type="number"
              min="1280"
              max="1492"
              placeholder={t("Default")}
              value={(mru ?? savedLink?.mru) || ""}
              onChange={(event) => setMRU(Number(event.target.value))}
              disabled={busy || transactionActive}
            />
          </label>
        </div>
        {configured && (
          <label>
            <input
              type="checkbox"
              checked={keepPassword}
              disabled={busy || transactionActive}
              onChange={(event) => {
                setKeepPassword(event.target.checked);
                setPassword("");
              }}
            />{" "}
            {t("Keep the saved PPPoE password")}
          </label>
        )}
        <p className="static-wan-note">
          {t("Settings affect") + " "}
          <strong>{t("WAN port")}</strong>
          {t(
            ". A 120-second rollback timer restores the previous WAN settings unless you confirm a connected session.",
          )}
        </p>
        <div className="static-wan-actions">
          <button
            className="primary-button"
            disabled={
              busy ||
              blocked ||
              !profile?.can_switch_ipv4 ||
              profile.physical_carrier !== true
            }
          >
            {t(
              configured
                ? "Update PPPoE account temporarily"
                : "Apply temporarily",
            )}
          </button>
        </div>
      </form>
      <button
        type="button"
        className="refresh-button"
        disabled={
          busy || blocked || !configured || profile?.physical_carrier !== true
        }
        onClick={() => void reconnect()}
      >
        {t("Reconnect PPPoE")}
      </button>
      {feedback && (
        <p
          className="static-wan-feedback"
          role={
            feedback === "Reconnect requested." ||
            feedback ===
              "The apply response was lost. Check the router's transaction state."
              ? "status"
              : "alert"
          }
        >
          {t(feedback)}
        </p>
      )}
    </section>
  );
}
