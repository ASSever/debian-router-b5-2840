import { useState, type FormEvent } from "react";
import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";
import type { WanProfile } from "./wanProfile";
import { pppLimit, type LineStatus } from "./useWANLine";
import { sessionLabels, sessionPath, usePPPoESession } from "./usePPPoESession";

type Draft = {
  revision?: number;
  username: string;
  password: string;
  keep: boolean;
  mtu: string;
  mru: string;
};

const messages: Record<string, string> = {
  network_change_conflict:
    "This change conflicts with the active network settings or transaction.",
  dhcp_wan_revision_conflict:
    "The WAN profile changed. Review it and try again.",
  pppoe_no_saved_password:
    "Enter a PPPoE password. The saved password is unavailable.",
  invalid_pppoe_line_size: "Check PPPoE MTU and MRU against the Ethernet MTU.",
  pppoe_requires_ipv6_profile_disabled:
    "Disable managed routed IPv6 before switching to PPPoE.",
  dhcp_wan_management_required: "A separate management connection is required.",
};

export default function PPPoEPanel({
  profile,
  line,
  refreshProfile,
}: {
  profile: WanProfile | null;
  line: LineStatus | undefined;
  refreshProfile: () => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const transaction = useNetworkTransaction();
  const [edit, setEdit] = useState<Draft>();
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState("");
  const { status, refresh } = usePPPoESession(profile?.revision, busy);
  const configured = profile?.protocol === "pppoe" && status?.configured;
  const defaults: Draft = {
    revision: profile?.revision,
    username: "",
    password: "",
    keep: false,
    mtu: status?.mtu?.toString() ?? "",
    mru: status?.mru?.toString() ?? "",
  };
  const draft = edit ?? defaults;
  const { username, password, keep, mtu, mru } = draft;
  const stale = !!edit && !!profile && edit.revision !== profile.revision;
  if (stale && (keep || password))
    setEdit({ ...edit, password: "", keep: false });
  useUnsaved(!!edit);
  const max = line && profile ? pppLimit(line, profile) : 1492;
  const invalid =
    max < 1280 ||
    [mtu, mru].some(
      (v) =>
        v !== "" &&
        (!Number.isInteger(Number(v)) || Number(v) < 1280 || Number(v) > max),
    );
  const locked =
    transaction.blocked ||
    busy ||
    !line ||
    line.revision !== profile?.revision ||
    profile.physical_carrier !== true ||
    !status ||
    status.configured !== (profile.protocol === "pppoe");
  const useSaved = !!configured && keep && !stale;
  const disabled =
    locked ||
    !line?.can_apply ||
    !profile?.can_switch_ipv4 ||
    invalid ||
    stale ||
    (keep && !useSaved);
  const editingDisabled = busy || transaction.active || stale;

  function change(patch: Partial<Draft>) {
    if (editingDisabled) return;
    const updated = { ...draft, ...patch };
    setFeedback("");
    setEdit(
      updated.username ||
        updated.password ||
        updated.keep ||
        updated.mtu !== defaults.mtu ||
        updated.mru !== defaults.mru
        ? updated
        : undefined,
    );
  }

  async function send(reconnect: boolean) {
    if (!profile || locked || (reconnect ? !configured : disabled || !edit))
      return;
    const body = reconnect
      ? { revision: profile.revision }
      : {
          username,
          revision: profile.revision,
          ...(mtu || status?.mtu ? { mtu: Number(mtu) } : {}),
          ...(mru || status?.mru ? { mru: Number(mru) } : {}),
          ...(useSaved ? { keep_password: true } : { password }),
        };
    setBusy(true);
    setFeedback("");
    if (!reconnect) setEdit({ ...draft, password: "", keep: false });
    try {
      await requireOK(
        await api(sessionPath + (reconnect ? "/reconnect" : ""), {
          ...jsonBody(body),
          method: "POST",
          timeoutMs: 25_000,
        }),
      );
      if (reconnect) setFeedback("Reconnect requested.");
      else setEdit(undefined);
    } catch (error) {
      const code = error instanceof ApiError ? error.code : "";
      setFeedback(
        error instanceof ApiError && error.status === undefined
          ? "The apply response was lost. Check the router's transaction state."
          : (messages[code ?? ""] ??
              (reconnect
                ? "PPPoE reconnect failed."
                : "PPPoE could not be applied.")),
      );
    } finally {
      transaction.refresh();
      refreshProfile();
      refresh();
      setBusy(false);
    }
  }

  function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void send(false);
  }

  return (
    <section
      className="static-wan-card wan-pppoe"
      aria-labelledby="pppoe-title"
    >
      <div className="wan-heading">
        <h2 id="pppoe-title">{t("PPPoE session")}</h2>
        <button
          type="button"
          className="refresh-button"
          disabled={busy || status === undefined}
          onClick={refresh}
        >
          {t("Refresh PPPoE")}
        </button>
      </div>
      <p className="port-feedback" role={status === null ? "alert" : "status"}>
        {t(
          status === undefined
            ? "Reading status…"
            : status
              ? sessionLabels[status.state]
              : "PPPoE status unavailable",
        )}
      </p>
      {status && (
        <dl className="dashboard-resources wan-facts">
          <div>
            <dt>{t("Interface")}</dt>
            <dd>{status.interface}</dd>
          </div>
          <div>
            <dt>{t("IP address")}</dt>
            <dd>{status.address || t("None")}</dd>
          </div>
          <div>
            <dt>{t("Peer address")}</dt>
            <dd>{status.peer_address || t("Unavailable")}</dd>
          </div>
          <div>
            <dt>MTU · MRU</dt>
            <dd>
              {status.mtu ?? t("Default")} · {status.mru ?? t("Default")}
            </dd>
          </div>
        </dl>
      )}
      <div className="static-wan-actions">
        <button
          type="button"
          className="refresh-button"
          disabled={locked || !configured}
          onClick={() => void send(true)}
        >
          {t("Reconnect PPPoE")}
        </button>
      </div>
      {configured && (
        <p className="static-wan-note">
          {t(
            "Reconnect interrupts the current session and uses only the saved account.",
          )}
        </p>
      )}
      <form className="static-wan-form wan-account" onSubmit={apply}>
        <h3>{t("PPPoE account")}</h3>
        <p className="static-wan-note">
          {t("Connect the WAN port using your provider's PPPoE account.")}
        </p>
        {stale && (
          <p role="alert">
            {t("The WAN profile changed. Review it and try again.")}
          </p>
        )}
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("PPPoE login")}
            <input
              autoComplete="off"
              value={username}
              onChange={({ target }) => change({ username: target.value })}
              disabled={editingDisabled}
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
              onChange={({ target }) =>
                change({ password: target.value, keep: false })
              }
              disabled={editingDisabled || useSaved}
              maxLength={256}
              required={!useSaved}
            />
          </label>
          {(["mtu", "mru"] as const).map((field) => (
            <label key={field} className="static-wan-field">
              {t(field === "mtu" ? "PPPoE MTU" : "PPPoE MRU")}
              <input
                type="number"
                min="1280"
                max={max}
                placeholder={t("Default")}
                value={draft[field]}
                onChange={({ target }) => change({ [field]: target.value })}
                disabled={editingDisabled}
                aria-describedby="pppoe-limit"
              />
            </label>
          ))}
        </div>
        <p
          id="pppoe-limit"
          className="static-wan-note"
          role={invalid ? "alert" : undefined}
        >
          {t(
            invalid
              ? messages.invalid_pppoe_line_size
              : "MTU and MRU must fit the current line. Maximum {max} bytes.",
            { max },
          )}
        </p>
        {configured && (
          <label className="wan-keep">
            <input
              type="checkbox"
              checked={useSaved}
              disabled={editingDisabled}
              onChange={({ target }) =>
                change({ keep: target.checked, password: "" })
              }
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
          <button type="submit" className="primary-button" disabled={disabled}>
            {t(
              configured
                ? "Update PPPoE account temporarily"
                : "Apply temporarily",
            )}
          </button>
          <button
            className="secondary-button"
            type="button"
            disabled={busy || !edit}
            onClick={() => {
              setEdit(undefined);
              setFeedback("");
            }}
          >
            {t("Discard account edits")}
          </button>
        </div>
      </form>
      {feedback && (
        <p
          className="static-wan-feedback"
          role={feedback === "Reconnect requested." ? "status" : "alert"}
        >
          {t(feedback)}
        </p>
      )}
    </section>
  );
}
