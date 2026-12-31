import { sections } from "./sections";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import DeviceLink from "./DeviceLink";
import { AuthContext, useAuth } from "./auth";
import type { ApiRequest } from "./api";
import { useLocale } from "./locale";
import type { Device, Snapshot } from "./DeviceRegistryPanel";
import { DeviceOriginContext, confirmedAddresses } from "./deviceOriginContext";
import { loadReservations } from "./dhcpReservations";

export default function DeviceOrigin({
  id,
  children,
}: {
  id?: string;
  children: ReactNode;
}) {
  const auth = useAuth();
  const { api } = auth;
  const [changed, markChanged] = useState(false);
  const [others, setOthers] = useState<string[]>([]);
  const { t } = useLocale();
  const [item, select] = useState<Device | null>();
  useEffect(() => {
    if (!id) return;
    const c = new AbortController();
    const { signal } = c;
    async function resolve() {
      try {
        const [response, lan] = await Promise.all([
          api("/api/network/lan/devices", { signal }),
          loadReservations(api, signal),
        ]);
        if (!response.ok) throw new Error();
        const snap: Snapshot = await response.json();
        const candidate = snap.devices.find(
          (d) => d.device_id === id && d.zone === lan.zone,
        );
        if (
          !candidate ||
          snap.stale ||
          snap.truncated ||
          !confirmedAddresses(candidate).length
        )
          throw new Error();
        if (!signal.aborted) {
          setOthers(
            snap.devices
              .filter(
                (d) =>
                  d.zone === candidate.zone &&
                  d.device_id !== id &&
                  confirmedAddresses(d).length,
              )
              .map((d) => d.mac),
          );
          select(candidate);
        }
      } catch {
        if (!signal.aborted) select(null);
      }
    }
    void resolve();
    return () => c.abort();
  }, [api, id]);
  const current = item && item.device_id === id ? item : undefined;
  const scoped = useCallback<ApiRequest>(
    async (path, options = {}) => {
      const method = options.method?.toUpperCase();
      const policy =
        method === "PUT" &&
        [
          "/api/network/sqm",
          "/api/network/firewall/rules",
          "/api/network/routing",
        ].includes(path);
      const vpn =
        method === "POST" &&
        ["/api/vpn/prepare", "/api/vpn/apply"].includes(path);
      if (!current || (!policy && !vpn)) return api(path, options);
      const headers = new Headers(options.headers);
      headers.set(
        "X-Router-Device",
        [current.device_id, ...confirmedAddresses(current)].join(" "),
      );
      const result = await api(path, { ...options, headers });
      if (result.headers.get("X-Router-Device-Changed") === "1")
        markChanged(true);
      return result;
    },
    [api, current],
  );
  if (!id) return children;
  return (
    <DeviceOriginContext.Provider value={current}>
      <section className="static-wan-form" aria-label={t("Selected client")}>
        <DeviceLink to={sections.devices.path} state={{ deviceId: id }}>
          {t("Back to device card")}
        </DeviceLink>
        {current ? (
          <p>
            {t("Selected client")} · <bdi>{current.name || current.zone}</bdi> ·{" "}
            {current.mac}
          </p>
        ) : (
          <p role="status">
            {t(
              item === undefined
                ? "Loading devices…"
                : "Cannot confirm this client. Reopen its card.",
            )}
          </p>
        )}
        <p>
          {t("This is a shared editor. Check all entries before applying.")}
        </p>
        {current && (
          <details>
            <summary>{t("Other confirmed LAN clients in scope")}</summary>
            <p>{others.join(", ") || "—"}</p>
          </details>
        )}
        {changed && (
          <p role="alert">
            {t("Cannot confirm this client. Reopen its card.")}
          </p>
        )}
      </section>
      {current && (
        <AuthContext.Provider value={{ ...auth, api: scoped }}>
          {children}
        </AuthContext.Provider>
      )}
    </DeviceOriginContext.Provider>
  );
}
