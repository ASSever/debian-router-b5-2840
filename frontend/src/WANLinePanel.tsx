import { useState, type FormEvent } from "react";
import { different, useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";
import type { WanProfile } from "./wanProfile";
import {
  lineEndpoint,
  validMAC,
  type LineSettings,
  type useWANLine,
} from "./useWANLine";
import PanelReadNotice from "./PanelReadNotice";

const messages: Record<string, string> = {
  invalid_vlan_id: "Enter a VLAN ID from 1 to 4094 or leave it blank.",
  invalid_vlan_priority: "Enter a priority from 0 to 7 with a VLAN ID.",
  invalid_wan_mtu: "Enter an MTU from 1280 to 1500 or leave it blank.",
  invalid_wan_mac: "Enter a valid unicast Ethernet MAC address.",
  dhcp_wan_revision_conflict:
    "The WAN profile changed. Review it and try again.",
  invalid_pppoe_line_size: "Check PPPoE MTU and MRU against the Ethernet MTU.",
  network_change_conflict:
    "This change conflicts with the active network settings or transaction.",
  wan_line_apply_failed: "Could not apply the WAN line settings.",
};

function fields(c?: LineSettings) {
  return {
    vlan: c?.vlan_id ? String(c.vlan_id) : "",
    priority: String(c?.priority ?? 0),
    mtu: c?.mtu ? String(c.mtu) : "",
    mac: c?.mac ?? "",
  };
}

export default function WANLinePanel({
  profile,
  line,
  refreshProfile,
}: {
  profile: WanProfile | null;
  line: ReturnType<typeof useWANLine>;
  refreshProfile: () => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const { blocked, refresh } = useNetworkTransaction();
  const [edit, setEdit] = useState<{
    revision: number;
    values: ReturnType<typeof fields>;
  }>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const { current, read, snapshot } = line;
  const saved = fields(snapshot?.config);
  const values = edit?.values ?? saved;
  const { vlan, priority, mtu, mac } = values;
  const invalid = !validMAC(mac.trim());
  const stale =
    (!!edit && !!profile && edit.revision !== profile.revision) ||
    (!!profile && !read.loading && !read.error && !current);
  const locked =
    busy ||
    blocked ||
    stale ||
    !current?.can_apply ||
    profile?.physical_carrier !== true;
  useUnsaved(!!edit);
  function change(patch: Partial<typeof values>) {
    if (locked || !current) return;
    const updated = { ...values, ...patch };
    setMessage("");
    setEdit(
      different(updated, saved)
        ? { revision: current.revision, values: updated }
        : undefined,
    );
  }

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (locked || !current || !edit || invalid) return;
    setBusy(true);
    setMessage("");
    try {
      await requireOK(
        await api(lineEndpoint, {
          method: "POST",
          timeoutMs: 22_000,
          ...jsonBody({
            vlan_id: Number(vlan),
            priority: Number(priority),
            mtu: Number(mtu),
            mac: mac.trim(),
            revision: edit.revision,
          }),
        }),
      );
      setEdit(undefined);
    } catch (error) {
      setMessage(
        error instanceof ApiError && error.status === undefined
          ? "The apply response was lost. Check the router's transaction state."
          : (messages[(error instanceof ApiError && error.code) || ""] ??
              "WAN line request failed."),
      );
    } finally {
      refresh();
      refreshProfile();
      setBusy(false);
    }
  }

  return (
    <section
      className="static-wan-card wan-line"
      aria-labelledby="wan-line-title"
    >
      <div className="wan-heading">
        <h2 id="wan-line-title">{t("WAN line settings")}</h2>
        {profile && (
          <PanelReadNotice
            read={read}
            loading="Reading status…"
            failure="WAN line status is unavailable."
            refresh="Refresh WAN line"
            stale={!!snapshot}
            busy={busy}
          />
        )}
      </div>
      {current && (
        <dl className="dashboard-resources wan-facts">
          <div>
            <dt>{t("Interface")}</dt>
            <dd>{current.interface}</dd>
          </div>
          <div>
            <dt>VLAN · PCP</dt>
            <dd>
              {current.config.vlan_id
                ? current.config.vlan_id + " · " + current.config.priority
                : t("Untagged")}
            </dd>
          </div>
          <div>
            <dt>MTU</dt>
            <dd>{current.config.mtu || t("Default")}</dd>
          </div>
          <div>
            <dt>{t("MAC clone")}</dt>
            <dd>{current.config.mac || t("Original address")}</dd>
          </div>
        </dl>
      )}
      {current && !current.can_apply && (
        <p role="status">
          {t(
            "Line and PPPoE changes are unavailable. Check the managed WAN profile and routed IPv6.",
          )}
        </p>
      )}
      {stale && (
        <p role="alert">
          {t("The WAN profile changed. Review it and try again.")}
        </p>
      )}
      <form className="static-wan-form" onSubmit={(event) => void apply(event)}>
        <p className="static-wan-note">
          {t(
            "Leave VLAN ID, MTU and MAC blank to restore the default Ethernet settings.",
          )}
        </p>
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("VLAN ID")}
            <input
              type="number"
              min="1"
              max="4094"
              placeholder={t("Untagged")}
              value={vlan}
              onChange={({ target }) =>
                change({
                  vlan: target.value,
                  priority: target.value ? priority : "0",
                })
              }
              disabled={locked}
            />
          </label>
          <label className="static-wan-field">
            {t("VLAN egress priority (PCP)")}
            <input
              type="number"
              min="0"
              max="7"
              value={priority}
              required
              onChange={({ target }) => change({ priority: target.value })}
              disabled={locked || !vlan}
            />
          </label>
          <label className="static-wan-field">
            MTU
            <input
              type="number"
              min="1280"
              max="1500"
              placeholder={t("Default")}
              value={mtu}
              onChange={({ target }) => change({ mtu: target.value })}
              disabled={locked}
            />
          </label>
          <label className="static-wan-field">
            {t("MAC clone")}
            <input
              type="text"
              autoComplete="off"
              maxLength={17}
              placeholder={t("Original address")}
              value={mac}
              onChange={({ target }) => change({ mac: target.value })}
              disabled={locked}
              aria-invalid={invalid}
              aria-describedby={invalid ? "wan-mac-error" : undefined}
            />
          </label>
        </div>
        {invalid && (
          <p id="wan-mac-error" role="alert">
            {t(messages.invalid_wan_mac)}
          </p>
        )}
        <p className="static-wan-note">
          {t(
            "Check the link and traffic before confirming. The timer restores the previous line settings.",
          )}
        </p>
        <div className="static-wan-actions">
          <button
            className="primary-button"
            type="submit"
            disabled={locked || !edit || invalid}
          >
            {t("Apply line settings temporarily")}
          </button>
          <button
            className="secondary-button"
            type="button"
            disabled={busy || !edit}
            onClick={() => {
              setEdit(undefined);
              setMessage("");
            }}
          >
            {t("Discard line edits")}
          </button>
        </div>
        {message && (
          <p className="static-wan-feedback" role="alert">
            {t(message)}
          </p>
        )}
      </form>
    </section>
  );
}
