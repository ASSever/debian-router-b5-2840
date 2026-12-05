import { knownMessage, useLocale } from "./locale";
import { useEffect, useState, type FormEvent } from "react";
import { jsonBody, type ApiRequest } from "./api";
import { useApi } from "./auth";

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
type Transaction = { transaction_id: string; expires_at: string };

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
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [status, setStatus] = useState<PPPoEStatus | null>(null);
  const [pending, setPending] = useState<Transaction | null>(null);
  const [remaining, setRemaining] = useState(0);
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

  useEffect(() => {
    if (!pending) return;
    const tick = () => {
      const seconds = Math.max(
        0,
        Math.ceil((Date.parse(pending.expires_at) - Date.now()) / 1000),
      );
      setRemaining(seconds);
      if (seconds === 0) {
        setPending(null);
        setFeedback(
          "Confirmation expired. The previous WAN configuration should be restored.",
        );
      }
    };
    tick();
    const timer = window.setInterval(tick, 1000);
    return () => window.clearInterval(timer);
  }, [pending]);

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setFeedback("");
    try {
      const response = await postJSON(api, "/api/network/wan/pppoe", {
        username,
        password,
      });
      const value: unknown = await response.json();
      if (
        !response.ok ||
        !object(value) ||
        typeof value.transaction_id !== "string" ||
        typeof value.expires_at !== "string"
      )
        throw new Error("PPPoE could not be applied.");
      setPassword("");
      setPending({
        transaction_id: value.transaction_id,
        expires_at: value.expires_at,
      });
      setFeedback(
        "PPPoE is temporary. Confirm only after the session connects; otherwise restore WAN.",
      );
    } catch (error) {
      setFeedback(knownMessage(error, "PPPoE could not be applied."));
    } finally {
      setBusy(false);
    }
  }

  async function finish(confirm: boolean) {
    if (!pending) return;
    setBusy(true);
    setFeedback("");
    try {
      const path = `/api/network/wan/pppoe/${confirm ? "confirm" : "rollback"}`;
      const response = await postJSON(api, path, {
        transaction_id: pending.transaction_id,
      });
      if (!response.ok)
        throw new Error(
          confirm
            ? "Could not confirm PPPoE. Automatic rollback remains armed."
            : "Could not restore WAN yet.",
        );
      setPending(null);
      setFeedback(
        confirm
          ? "PPPoE settings confirmed."
          : "Previous WAN configuration restored.",
      );
    } catch (error) {
      setFeedback(knownMessage(error, "WAN transaction failed."));
    } finally {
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
              disabled={busy || pending !== null}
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
              disabled={busy || pending !== null}
              required
            />
          </label>
        </div>
        <p className="static-wan-note">
          {t("Settings affect") + " "}
          <strong>enp1s0</strong>
          {t(
            ". A 120-second rollback timer restores the previous WAN settings unless you confirm a connected session.",
          )}
        </p>
        {pending ? (
          <div className="pending-banner">
            <p>
              {t("Automatic rollback in")}{" "}
              <strong role="timer">
                {Math.floor(remaining / 60)}:
                {String(remaining % 60).padStart(2, "0")}
              </strong>
            </p>
            <div className="static-wan-actions">
              <button
                type="button"
                className="primary-button"
                disabled={busy || status?.state !== "connected"}
                onClick={() => void finish(true)}
              >
                {t("Confirm settings")}
              </button>
              <button
                type="button"
                className="danger-button"
                disabled={busy}
                onClick={() => void finish(false)}
              >
                {t("Restore previous settings")}
              </button>
            </div>
          </div>
        ) : (
          <div className="static-wan-actions">
            <button className="primary-button" disabled={busy}>
              {t("Apply temporarily")}
            </button>
          </div>
        )}
      </form>
      <button
        type="button"
        className="refresh-button"
        disabled={busy || pending !== null || status?.state === "disconnected"}
        onClick={() => void reconnect()}
      >
        {t("Reconnect PPPoE")}
      </button>
      {feedback && (
        <p
          className="static-wan-feedback"
          role={
            feedback === "PPPoE settings confirmed." ||
            feedback === "Previous WAN configuration restored." ||
            feedback === "Reconnect requested." ||
            feedback ===
              "PPPoE is temporary. Confirm only after the session connects; otherwise restore WAN."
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
