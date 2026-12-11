import { knownMessage, useLocale } from "./locale";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, jsonBody, requireOK, type ApiRequest } from "./api";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";

type PPPoEStatus = {
  state:
    | "disconnected"
    | "connecting"
    | "connected"
    | "auth_failed"
    | "no_peer"
    | "reconnecting";
  interface: string;
  address: string;
  peer_address: string;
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

export default function PPPoEPanel() {
  const { t } = useLocale();
  const api = useApi();
  const {
    active: transactionActive,
    blocked,
    refresh: refreshTransaction,
  } = useNetworkTransaction();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState<PPPoEStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState("");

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
            value.state in labels &&
            typeof value.address === "string" &&
            typeof value.peer_address === "string"
          ) {
            setStatus(value as PPPoEStatus);
          }
        })
        .catch(() => undefined);
    };
    refresh();
    const timer = window.setInterval(refresh, 3000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [api]);

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (blocked || busy) return;
    setBusy(true);
    setFeedback("");
    setPassword("");
    try {
      await requireOK(
        await postJSON(api, "/api/network/wan/pppoe", { username, password }),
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
      } else {
        setFeedback("PPPoE could not be applied.");
      }
    } finally {
      refreshTransaction();
      setBusy(false);
    }
  }

  async function reconnect() {
    setBusy(true);
    setFeedback("");
    try {
      const response = await postJSON(
        api,
        "/api/network/wan/pppoe/reconnect",
        {},
      );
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
        {t(status ? labels[status.state] : "Reading status…")}
        {status?.state === "connected" ? ` (${status.address})` : ""}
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
              disabled={busy || transactionActive}
              required
            />
          </label>
        </div>
        <p className="static-wan-note">
          {t("Settings affect") + " "}
          <strong>{t("WAN port")}</strong>
          {t(
            ". A 120-second rollback timer restores the previous WAN settings unless you confirm a connected session.",
          )}
        </p>
        <div className="static-wan-actions">
          <button className="primary-button" disabled={busy || blocked}>
            {t("Apply temporarily")}
          </button>
        </div>
      </form>
      <button
        type="button"
        className="refresh-button"
        disabled={busy || blocked || status?.state === "disconnected"}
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
