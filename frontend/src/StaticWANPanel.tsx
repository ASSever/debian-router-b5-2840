import { knownMessage, useLocale } from "./locale";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, jsonBody, type ApiRequest } from "./api";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";

const REQUEST_TIMEOUT_MS = 25_000;

type DHCPDefaults = {
  addresses: string[];
  gateway: string;
  dns: string[];
};
function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

async function readJSON(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function errorMessage(value: unknown, fallback: string): string {
  if (!isObject(value) || typeof value.error !== "string") {
    return fallback;
  }
  const messages: Record<string, string> = {
    invalid_credentials: "The administrator password is incorrect.",
    invalid_new_password:
      "Use a different password that is at least 12 characters long.",
    invalid_static_address: "Enter a usable IPv4 address and prefix.",
    invalid_static_gateway:
      "The gateway must be a usable address in the WAN subnet.",
    invalid_static_dns: "Enter one to four unique IPv4 DNS servers.",
    static_wan_apply_failed:
      "WAN settings could not be applied. Check that the WAN port has an active link and retry.",
    network_change_conflict:
      "This change conflicts with the active network settings or transaction.",
    link_down: "The WAN port has no active link.",
    password_change_required: "Change the initial password before continuing.",
    unauthorized: "Sign in again to continue.",
  };
  return messages[value.error] ?? fallback;
}

async function postJSON(
  api: ApiRequest,
  path: string,
  body: unknown,
): Promise<Response> {
  return api(path, {
    ...jsonBody(body),
    method: "POST",
    timeoutMs: REQUEST_TIMEOUT_MS,
  });
}

export default function StaticWANPanel() {
  const { t } = useLocale();
  const api = useApi();
  const {
    active: transactionActive,
    blocked,
    refresh,
  } = useNetworkTransaction();
  const [address, setAddress] = useState("");
  const [gateway, setGateway] = useState("");
  const [dns, setDNS] = useState("");
  const [formDirty, setFormDirty] = useState(false);
  const [isBusy, setIsBusy] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [feedbackIsError, setFeedbackIsError] = useState(false);

  useEffect(() => {
    let active = true;
    void api("/api/network/dhcp?role=wan", {
      method: "GET",
      headers: { Accept: "application/json" },
    })
      .then(async (response) => {
        const value: unknown = await readJSON(response);
        if (
          !active ||
          !response.ok ||
          !isObject(value) ||
          typeof value.interface !== "string" ||
          value.interface.length === 0 ||
          !Array.isArray(value.addresses) ||
          !value.addresses.every((item) => typeof item === "string") ||
          typeof value.gateway !== "string" ||
          !Array.isArray(value.dns) ||
          !value.dns.every((item) => typeof item === "string")
        ) {
          return;
        }
        const defaults: DHCPDefaults = {
          addresses: value.addresses,
          gateway: value.gateway,
          dns: value.dns,
        };
        if (formDirty || defaults.addresses.length === 0) return;
        setAddress(defaults.addresses[0]);
        setGateway(defaults.gateway);
        setDNS(defaults.dns.join(", "));
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [api, formDirty]);

  async function handleApply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (blocked || isBusy) return;
    setIsBusy(true);
    setFeedback("");
    try {
      const response = await postJSON(api, "/api/network/wan/static", {
        address: address.trim(),
        gateway: gateway.trim(),
        dns: dns
          .split(",")
          .map((server) => server.trim())
          .filter(Boolean),
      });
      if (!response.ok) {
        const value = await readJSON(response);
        throw new Error(
          errorMessage(value, "Static WAN settings could not be applied."),
        );
      }
    } catch (error) {
      const lostResponse =
        error instanceof ApiError && error.status === undefined;
      setFeedback(
        lostResponse
          ? "The apply response was lost. Check the router's transaction state."
          : knownMessage(error, "Static WAN settings could not be applied."),
      );
      setFeedbackIsError(!lostResponse);
    } finally {
      refresh();
      setIsBusy(false);
    }
  }

  return (
    <section className="static-wan-card" aria-labelledby="static-wan-title">
      <div className="static-wan-heading">
        <div>
          <p className="eyebrow">{t("WAN CONFIGURATION")}</p>
          <h2 id="static-wan-title">{t("Static IPv4 settings")}</h2>
          <p className="port-description">
            {t(
              "Configure the WAN port with an address, gateway, and DNS servers.",
            )}
          </p>
        </div>
      </div>
      <form className="static-wan-form" onSubmit={handleApply}>
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("IPv4 address / prefix")}
            <input
              type="text"
              inputMode="text"
              autoComplete="off"
              placeholder="192.168.1.104/24"
              value={address}
              onChange={(event) => {
                setFormDirty(true);
                setAddress(event.target.value);
              }}
              disabled={isBusy || transactionActive}
              required
            />
          </label>
          <label className="static-wan-field">
            {t("Gateway")}
            <input
              type="text"
              inputMode="decimal"
              autoComplete="off"
              placeholder="192.168.1.1"
              value={gateway}
              onChange={(event) => {
                setFormDirty(true);
                setGateway(event.target.value);
              }}
              disabled={isBusy || transactionActive}
              required
            />
          </label>
          <label className="static-wan-field static-wan-field--wide">
            {t("DNS servers, separated by commas")}
            <input
              type="text"
              inputMode="decimal"
              autoComplete="off"
              placeholder="192.168.1.1, 1.1.1.1"
              value={dns}
              onChange={(event) => {
                setFormDirty(true);
                setDNS(event.target.value);
              }}
              disabled={isBusy || transactionActive}
              required
            />
          </label>
        </div>

        <p className="static-wan-note">
          {t("Settings affect") + " "}
          <strong>{t("WAN port")}</strong>
          {" " +
            t(
              "only. Applying starts a 120-second rollback window. Confirm only after checking WAN access; otherwise restore now or let the timer restore the previous configuration.",
            )}
        </p>

        <div className="static-wan-actions">
          <button
            className="primary-button"
            type="submit"
            disabled={isBusy || blocked}
          >
            {t(isBusy ? "Applying…" : "Apply temporarily")}
          </button>
        </div>
      </form>

      {feedback !== "" && (
        <p
          className={`static-wan-feedback${feedbackIsError ? " static-wan-feedback--error" : ""}`}
          role={feedbackIsError ? "alert" : "status"}
        >
          {t(feedback)}
        </p>
      )}
    </section>
  );
}
