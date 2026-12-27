import { visibleInterval } from "./visibleInterval";
import { useEffect, useState } from "react";
import WANLinePanel from "./WANLinePanel";
import WANDHCPProviderPanel from "./WANDHCPProviderPanel";
import { jsonBody } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";
import StaticWANPanel from "./StaticWANPanel";
import PPPoEPanel from "./PPPoEPanel";
import {
  readWanProfile,
  pppoeDisconnectPath,
  wanProtocols,
  wanStates,
  type WanProfile,
} from "./wanProfile";

type ProfileStatus = WanProfile | "loading" | null;
type DHCPAction = "select" | "renew" | "release";

const actionMessages: Record<string, string> = {
  leased: "DHCP lease acquired",
  waiting: "Waiting for a DHCP server. The router will keep trying.",
  link_down: "WAN link is down",
  released: "WAN temporarily disconnected",
  pending: "The WAN mode change is awaiting confirmation.",
  wan_mode_requires_managed_base: "Select a managed base WAN profile first.",
  dhcp_wan_management_required:
    "Open the management HTTPS panel through SSH to operate WAN DHCP.",
  dhcp_wan_revision_conflict:
    "The WAN profile changed. Review it and try again.",
  dhcp_wan_requires_managed_dhcp:
    "This operation requires a managed WAN DHCP profile.",
  network_change_conflict: "Finish the pending network transaction first.",
  pppoe_not_configured: "PPPoE is no longer configured.",
};

export default function WANProfilePanel() {
  const { t } = useLocale();
  const api = useApi();
  const { blocked, refresh: refreshTransaction } = useNetworkTransaction();
  const [profile, setProfile] = useState<ProfileStatus>("loading");
  const [updating, setUpdating] = useState(false);
  const [releaseRevision, setReleaseRevision] = useState<number | null>(null);
  const [feedback, setFeedback] = useState("");

  async function act(action: DHCPAction) {
    if (!profile || profile === "loading" || blocked || updating) return;
    if (action === "release" && releaseRevision !== profile.revision) return;
    setUpdating(true);
    setReleaseRevision(null);
    setFeedback("");
    try {
      const leavingPPPoE = action === "select" && profile.protocol === "pppoe";
      const response = await api(
        leavingPPPoE ? pppoeDisconnectPath : `/api/network/wan/dhcp/${action}`,
        {
          ...jsonBody({
            revision: profile.revision,
            ...(leavingPPPoE ? { mode: "dhcp" } : {}),
            ...(action === "select" && profile.protocol === "static"
              ? { switch_mode: true }
              : {}),
            ...(action === "release" ? { confirmed: true } : {}),
          }),
          method: "POST",
          timeoutMs: 19_000,
        },
      );
      const result = (await response.json()) as {
        status?: string;
        error?: string;
      };
      setFeedback(
        actionMessages[
          (response.ok
            ? leavingPPPoE
              ? "pending"
              : result.status
            : result.error) ?? ""
        ] ?? "Unable to complete the WAN DHCP operation.",
      );
    } catch {
      setFeedback("Unable to complete the WAN DHCP operation.");
    } finally {
      refreshTransaction();
      const controller = new AbortController();
      setProfile(await readWanProfile(api, controller.signal));
      setUpdating(false);
    }
  }

  useEffect(() => {
    const scope = new AbortController();
    let pending = false;
    const refresh = async () => {
      if (pending) return;
      pending = true;
      const value = await readWanProfile(api, scope.signal);
      if (!scope.signal.aborted) setProfile(value);
      pending = false;
    };
    void refresh();
    const stop = visibleInterval(() => {
      if (!document.hidden) void refresh();
    }, 10_000);
    return () => {
      scope.abort();
      stop();
    };
  }, [api, blocked]);

  const none = t("None");
  return (
    <>
      <section className="static-wan-card" aria-labelledby="wan-profile-title">
        <h2 id="wan-profile-title">{t("Current WAN profile")}</h2>
        {profile === "loading" || profile === null ? (
          <p role="status">
            {t(
              profile === "loading"
                ? "Reading WAN profile…"
                : "WAN profile unavailable",
            )}
          </p>
        ) : (
          <>
            <dl className="dashboard-resources">
              <div>
                <dt>{t("WAN mode")}</dt>
                <dd>
                  {t(wanProtocols[profile.protocol])} ·{" "}
                  {t(wanStates[profile.state])}
                </dd>
              </div>
              <div>
                <dt>{t("Physical WAN port")}</dt>
                <dd>
                  {profile.physical_device} ·{" "}
                  {t(
                    profile.physical_carrier === true
                      ? "Link detected"
                      : profile.physical_carrier === false
                        ? "No link"
                        : "Link unknown",
                  )}
                </dd>
              </div>
              <div>
                <dt>{t("Effective WAN device")}</dt>
                <dd>{profile.effective_device ?? t("Unavailable")}</dd>
              </div>
              {(["ipv4", "ipv6"] as const).map((family) => (
                <div key={family}>
                  <dt>{family.toUpperCase()}</dt>
                  <dd>{profile[family].addresses.join(", ") || none}</dd>
                  {family === "ipv4" &&
                    profile.ipv4_source === "dhcp" &&
                    profile[family].addresses.length > 0 && (
                      <dd>{t("Address from the DHCP server")}</dd>
                    )}
                  <dt>{t("Gateway")}</dt>
                  <dd>
                    {profile[family].gateways.join(", ") ||
                      (profile[family].default_route
                        ? t("Direct route")
                        : none)}
                  </dd>
                  <dt>DNS</dt>
                  <dd>{profile[family].dns.join(", ") || none}</dd>
                  {family === "ipv4" &&
                    profile.protocol === "dhcp" &&
                    profile.dns_source && (
                      <dd>
                        {t(
                          profile.dns_source === "manual"
                            ? "Manual WAN DNS"
                            : "DNS from the DHCP server",
                        )}
                      </dd>
                    )}
                </div>
              ))}
              {profile.mtu !== undefined && (
                <div>
                  <dt>MTU</dt>
                  <dd>{profile.mtu}</dd>
                </div>
              )}
              {profile.mac && (
                <div>
                  <dt>MAC</dt>
                  <dd>{profile.mac}</dd>
                </div>
              )}
              {profile.vlan && (
                <div>
                  <dt>VLAN</dt>
                  <dd>
                    {profile.vlan.id} · {t("Priority")} {profile.vlan.priority}
                  </dd>
                </div>
              )}
              {profile.dhcp_lease?.server && (
                <div>
                  <dt>{t("DHCP server")}</dt>
                  <dd>{profile.dhcp_lease.server}</dd>
                </div>
              )}
              {profile.dhcp_lease?.remaining_seconds !== undefined && (
                <div>
                  <dt>{t("DHCP lease remaining")}</dt>
                  <dd>
                    {t("{seconds} sec", {
                      seconds: profile.dhcp_lease.remaining_seconds,
                    })}
                  </dd>
                </div>
              )}
            </dl>
            {(profile.protocol === "static" || profile.protocol === "pppoe") &&
              profile.can_switch_ipv4 && (
                <button
                  type="button"
                  className="secondary-button"
                  disabled={
                    blocked || updating || profile.physical_carrier !== true
                  }
                  onClick={() => void act("select")}
                >
                  {t(
                    profile.protocol === "pppoe"
                      ? "Disconnect PPPoE and switch to DHCP"
                      : "Switch to DHCP temporarily",
                  )}
                </button>
              )}
            {profile.protocol === "dhcp" && (
              <div className="static-wan-form">
                <div className="static-wan-actions">
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={blocked || updating}
                    onClick={() => void act("select")}
                  >
                    {t("Use DHCP")}
                  </button>
                  <button
                    type="button"
                    className="secondary-button"
                    disabled={
                      blocked || updating || profile.physical_carrier !== true
                    }
                    onClick={() => void act("renew")}
                  >
                    {t("Renew DHCP lease")}
                  </button>
                  <button
                    type="button"
                    className="danger-button"
                    disabled={blocked || updating || profile.state !== "leased"}
                    onClick={() => setReleaseRevision(profile.revision)}
                  >
                    {t("Disconnect WAN temporarily")}
                  </button>
                </div>
                {releaseRevision === profile.revision && (
                  <div>
                    <p>
                      {t(
                        "The WAN connection will pause. The router will bring the WAN link back automatically.",
                      )}
                    </p>
                    <div className="static-wan-actions">
                      <button
                        type="button"
                        className="danger-button"
                        disabled={
                          blocked || updating || profile.state !== "leased"
                        }
                        onClick={() => void act("release")}
                      >
                        {t("Confirm temporary disconnect")}
                      </button>
                      <button
                        type="button"
                        className="secondary-button"
                        onClick={() => setReleaseRevision(null)}
                      >
                        {t("Cancel")}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            )}
          </>
        )}
        {feedback && <p role="status">{t(feedback)}</p>}
      </section>
      <details open>
        <summary>{t("WAN configuration draft")}</summary>
        <StaticWANPanel
          profile={typeof profile === "object" ? profile : null}
        />
        <WANLinePanel profile={typeof profile === "object" ? profile : null} />
        {profile &&
          profile !== "loading" &&
          profile.protocol === "dhcp" &&
          profile.dhcp_provider && (
            <WANDHCPProviderPanel key={profile.revision} profile={profile} />
          )}
        <PPPoEPanel profile={typeof profile === "object" ? profile : null} />
      </details>
    </>
  );
}
