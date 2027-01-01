import { different, useUnsaved } from "./drafts";
import { knownMessage, useLocale } from "./locale";
import { useEffect, useState, type FormEvent } from "react";
import { ApiError, jsonBody, type ApiRequest } from "./api";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";
import { pppoeDisconnectPath, type WanProfile } from "./wanProfile";

const REQUEST_TIMEOUT_MS = 25_000;

type StaticSettings = {
  address: string;
  gateway: string;
  dns: string[];
};
type Fields = { address: string; mask: string; gateway: string; dns: string };
const desiredPath = "/api/config/desired";

function draftAddress(address: string, mask: string): string {
  if (!mask) return address;
  const octets = mask.split(".");
  if (
    address.includes("/") ||
    octets.length !== 4 ||
    !octets.every(
      (octet) => /^(0|[1-9][0-9]{0,2})$/.test(octet) && Number(octet) <= 255,
    )
  ) {
    throw new Error("Enter a usable IPv4 address and prefix.");
  }
  const bits = octets
    .map((octet) => Number(octet).toString(2).padStart(8, "0"))
    .join("");
  if (!/^1+0+$/.test(bits))
    throw new Error("Enter a usable IPv4 address and prefix.");
  return address + "/" + (bits.lastIndexOf("1") + 1);
}

function draftFields(value: unknown): Fields | null {
  if (!isObject(value) || !isObject(value.wan) || value.wan.mode !== "static")
    return null;
  const settings = value.wan.static;
  if (
    !isObject(settings) ||
    typeof settings.address !== "string" ||
    typeof settings.gateway !== "string" ||
    !Array.isArray(settings.dns) ||
    !settings.dns.every((entry) => typeof entry === "string")
  )
    return null;
  return {
    address: settings.address,
    mask: "",
    gateway: settings.gateway,
    dns: settings.dns.join(", "),
  };
}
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
    static_wan_lan_overlap: "The WAN subnet overlaps the LAN subnet.",
    dhcp_wan_revision_conflict:
      "The WAN profile changed. Review it and try again.",
    dhcp_wan_management_required:
      "A separate management connection is required.",
    wan_mode_requires_managed_base: "Select a managed base WAN profile first.",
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

export default function StaticWANPanel({
  profile,
  workstation = false,
}: {
  workstation?: boolean;
  profile: WanProfile | null;
}) {
  const { t } = useLocale();
  const api = useApi();
  const {
    active: transactionActive,
    blocked,
    refresh,
  } = useNetworkTransaction();
  const [changes, setChanges] = useState<{
    fields: Fields;
    revision?: number;
  } | null>(null);
  const edited = changes?.fields;
  const stale =
    !!changes && profile !== null && changes.revision !== profile.revision;
  const [load, setLoad] = useState(0);
  const [unavailable, setUnavailable] = useState(false);
  const [draft, setDraft] = useState<{
    document: Record<string, unknown>;
    etag: string;
  } | null>(null);
  const activeIPv4 = profile?.protocol === "pppoe" ? null : profile?.ipv4;
  const saved = draftFields(draft?.document);
  const wan = draft?.document.wan;
  const mode = saved
    ? "Static IPv4"
    : isObject(wan) && wan.mode === "dhcp"
      ? "DHCP"
      : isObject(wan) && wan.mode === "pppoe"
        ? "PPPoE"
        : "Unavailable";
  const savedFields = saved ?? {
    address: activeIPv4?.addresses[0] ?? "",
    mask: "",
    gateway: activeIPv4?.gateways[0] ?? "",
    dns: activeIPv4?.dns.join(", ") ?? "",
  };
  const fields = edited ?? savedFields;
  function setEdited(value: Fields | null) {
    setChanges(
      value && different(value, savedFields)
        ? { fields: value, revision: changes?.revision ?? profile?.revision }
        : null,
    );
  }
  useUnsaved(!!edited && different(edited, savedFields));
  const [isBusy, setIsBusy] = useState(false);
  const [feedback, setFeedback] = useState("");
  const [feedbackIsError, setFeedbackIsError] = useState(false);

  useEffect(() => {
    let active = true;
    const controller = new AbortController();
    void api(desiredPath, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller.signal,
    })
      .then(async (response) => {
        const value: unknown = await readJSON(response);
        const etag = response.ok ? response.headers.get("ETag") : null;
        if (active && etag && isObject(value)) {
          const document = { ...value };
          delete document.revision;
          setDraft({ document, etag });
          setUnavailable(false);
        } else if (active) setUnavailable(true);
      })
      .catch(() => {
        if (active) setUnavailable(true);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [api, load]);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (isBusy) return;
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const save =
      submitter instanceof HTMLButtonElement && submitter.value === "draft";
    if (
      save
        ? !draft || transactionActive
        : blocked ||
          stale ||
          !profile?.can_switch_ipv4 ||
          profile.physical_carrier !== true
    )
      return;
    setIsBusy(true);
    setFeedback("");
    const config: StaticSettings = {
      address: fields.address.trim(),
      gateway: fields.gateway.trim(),
      dns: fields.dns
        .split(",")
        .map((server) => server.trim())
        .filter(Boolean),
    };
    const mask = fields.mask.trim();
    try {
      if (save && draft) {
        const document = {
          ...draft.document,
          wan: {
            mode: "static",
            static: { ...config, address: draftAddress(config.address, mask) },
          },
        };
        const body = jsonBody(document);
        const response = await api(desiredPath, {
          ...body,
          headers: { ...body.headers, "If-Match": draft.etag },
          method: "PUT",
          timeoutMs: REQUEST_TIMEOUT_MS,
        });
        if (response.status === 412) {
          setDraft(null);
          setUnavailable(true);
          throw new Error("The draft changed. Reload the page to review it.");
        }
        const etag = response.ok ? response.headers.get("ETag") : null;
        if (!etag)
          throw new Error(
            "Could not save the Static IPv4 draft. Check the address, gateway and DNS.",
          );
        setDraft({ document, etag });
        setEdited(null);
        setFeedback("Static IPv4 draft saved.");
        setFeedbackIsError(false);
        return;
      }
      const leavingPPPoE = profile?.protocol === "pppoe";
      const response = await postJSON(
        api,
        leavingPPPoE ? pppoeDisconnectPath : "/api/network/wan/static",
        {
          ...(leavingPPPoE ? { mode: "static", static: config } : config),
          ...(mask ? { mask } : {}),
          revision: profile?.revision,
        },
      );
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
          : knownMessage(
              error,
              save
                ? "Could not save the Static IPv4 draft. Check the address, gateway and DNS."
                : "Static WAN settings could not be applied.",
            ),
      );
      setFeedbackIsError(!lostResponse);
    } finally {
      if (!save) refresh();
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
      {workstation && (
        <div className="wan-draft">
          <h3>{t("Saved WAN configuration")}</h3>
          {unavailable ? (
            <div className="static-wan-actions">
              <span role="alert">
                {t("Cannot read the saved configuration.")}
              </span>
              <button
                type="button"
                className="secondary-button"
                disabled={isBusy}
                onClick={() => {
                  setUnavailable(false);
                  setLoad((n) => n + 1);
                }}
              >
                {t("Read saved WAN settings again")}
              </button>
            </div>
          ) : draft ? (
            <>
              <strong>{t(mode)}</strong>
              {saved && (
                <dl className="wan-facts">
                  <div>
                    <dt>{t("IPv4 address / prefix")}</dt>
                    <dd>{saved.address}</dd>
                  </div>
                  <div>
                    <dt>{t("Gateway")}</dt>
                    <dd>{saved.gateway}</dd>
                  </div>
                  <div>
                    <dt>DNS</dt>
                    <dd>{saved.dns}</dd>
                  </div>
                </dl>
              )}
            </>
          ) : (
            <span role="status">{t("Reading WAN profile…")}</span>
          )}
          <p className="static-wan-note">
            {t(
              "Saving a draft does not change the connection. Temporary application uses the fields below.",
            )}
          </p>
        </div>
      )}
      {stale && (
        <p role="alert">
          {t("The WAN profile changed. Review it and try again.")}
        </p>
      )}
      <form className="static-wan-form" onSubmit={handleSubmit}>
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("IPv4 address / prefix")}
            <input
              type="text"
              inputMode="text"
              autoComplete="off"
              placeholder="192.168.1.104/24"
              value={fields.address}
              onChange={(event) => {
                setEdited({ ...fields, address: event.target.value });
              }}
              disabled={isBusy || transactionActive}
              required
            />
          </label>
          <label className="static-wan-field">
            {t("Netmask (for an address without a prefix)")}
            <input
              type="text"
              inputMode="decimal"
              autoComplete="off"
              placeholder="255.255.255.0"
              value={fields.mask}
              onChange={(event) =>
                setEdited({ ...fields, mask: event.target.value })
              }
              disabled={isBusy || transactionActive}
            />
          </label>
          <label className="static-wan-field">
            {t("Gateway")}
            <input
              type="text"
              inputMode="decimal"
              autoComplete="off"
              placeholder="192.168.1.1"
              value={fields.gateway}
              onChange={(event) => {
                setEdited({ ...fields, gateway: event.target.value });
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
              value={fields.dns}
              onChange={(event) => {
                setEdited({ ...fields, dns: event.target.value });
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

        {workstation && (
          <p className="static-wan-note">
            {t(
              "Confirm Static IPv4 only after the address and gateway are active. Check DNS and outbound traffic first.",
            )}
          </p>
        )}
        <div className="static-wan-actions">
          <button
            className="primary-button"
            type="submit"
            disabled={
              isBusy ||
              blocked ||
              stale ||
              !profile?.can_switch_ipv4 ||
              profile.physical_carrier !== true
            }
          >
            {t(
              isBusy
                ? "Applying…"
                : workstation
                  ? "Apply Static IPv4 temporarily"
                  : "Apply temporarily",
            )}
          </button>
          <button
            type="submit"
            className="secondary-button"
            value="draft"
            disabled={isBusy || !draft || transactionActive}
          >
            {t("Save Static IPv4 draft")}
          </button>
          {edited && (
            <button
              type="button"
              className="secondary-button"
              disabled={isBusy || transactionActive}
              onClick={() => {
                setEdited(null);
                setFeedback("");
              }}
            >
              {t("Discard address edits")}
            </button>
          )}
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
