import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import {
  readWanProfile,
  wanProtocols,
  wanStates,
  type WanProfile,
} from "./wanProfile";

type ProfileStatus = WanProfile | "loading" | null;

export default function WANProfilePanel() {
  const { t } = useLocale();
  const api = useApi();
  const [profile, setProfile] = useState<ProfileStatus>("loading");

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
    const timer = window.setInterval(() => {
      if (!document.hidden) void refresh();
    }, 10_000);
    return () => {
      scope.abort();
      window.clearInterval(timer);
    };
  }, [api]);

  const none = t("None");
  return (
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
              <dt>{t("Gateway")}</dt>
              <dd>
                {profile[family].gateways.join(", ") ||
                  (profile[family].default_route ? t("Direct route") : none)}
              </dd>
              <dt>DNS</dt>
              <dd>{profile[family].dns.join(", ") || none}</dd>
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
        </dl>
      )}
    </section>
  );
}
