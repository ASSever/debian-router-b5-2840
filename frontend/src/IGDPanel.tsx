import { portClientLink, sections } from "./sections";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { useNetworkTransaction } from "./networkTransaction";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { visibleInterval } from "./visibleInterval";
import "./igd.css";

const endpoint = "/api/network/firewall/igd";
const clients = [
  {
    id: "a",
    name: "A",
    ip: "192.0.2.10",
    mac: "02:00:00:00:00:10",
    key: "client_a",
  },
  {
    id: "b",
    name: "B",
    ip: "192.0.2.11",
    mac: "02:00:00:00:00:11",
    key: "client_b",
  },
] as const;
type Grant = {
  ID: string;
  Source: string;
  Target: string;
  Owner: string;
  Protocol: "TCP" | "UDP";
  External: number;
  Internal: number;
  Expires: string;
};
type View = {
  state: "offline" | "off" | "active" | "paused";
  revision: string;
  permissions: null | { client_a: boolean; client_b: boolean };
  now: string;
  grants: Grant[] | null;
};
type Snapshot = View & { received: number };
const actions = {
  enable: "Enable UPnP",
  disable: "Disable UPnP",
  allow: "Allow requests",
  deny: "Block new requests",
  revoke: "Revoke lease",
  reset: "Clear permissions",
} as const;
type Intent = {
  action: keyof typeof actions;
  device?: string;
  id?: string;
  label?: string;
  revision: string;
};
const statuses = {
  offline: "No isolated segment",
  off: "UPnP is off",
  active: "UPnP is on",
  paused: "UPnP is paused",
};
function verified(data: View) {
  return (
    data &&
    Object.hasOwn(statuses, data.state) &&
    (data.state === "offline" || /^[a-f0-9]{64}$/.test(data.revision)) &&
    (data.permissions === null ||
      clients.every((c) => typeof data.permissions?.[c.key] === "boolean")) &&
    Number.isFinite(Date.parse(data.now)) &&
    (data.grants === null ||
      (Array.isArray(data.grants) &&
        data.grants.length <= 8 &&
        data.grants.every(
          (g) =>
            data.state === "active" &&
            clients.some(
              (c) =>
                c.ip === g.Source &&
                c.ip === g.Target &&
                c.mac === g.Owner &&
                data.permissions?.[c.key],
            ) &&
            ["TCP", "UDP"].includes(g.Protocol) &&
            [g.External, g.Internal].every(
              (p) => Number.isInteger(p) && p >= 40000 && p <= 40009,
            ) &&
            /^[A-Z2-7]{26}$/.test(g.ID) &&
            Date.parse(g.Expires) > Date.parse(data.now),
        )))
  );
}

function useIGD() {
  const api = useApi();
  const [data, setData] = useState<Snapshot>();
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const flight = useRef<AbortController | null>(null);
  const writing = useRef(false);
  const refresh = useCallback(
    async (change?: Intent) => {
      if (writing.current || (!change && flight.current)) return;
      flight.current?.abort();
      const controller = new AbortController();
      flight.current = controller;
      const { signal } = controller;
      if (change) writing.current = true;
      try {
        if (change) {
          const { action, revision, device, id } = change;
          const saved = await api(endpoint, {
            signal,
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              action,
              revision,
              device,
              id,
              confirm: true,
            }),
            timeoutMs: 6000,
          });
          if (signal.aborted) return;
          setMessage(
            saved.ok
              ? "Change accepted. Checking the firewall…"
              : saved.status === 409
                ? "This record changed. Review the current list."
                : "Change not confirmed. Check the current permissions.",
          );
          await saved.body?.cancel();
        }
        const response = await api(endpoint, { signal, timeoutMs: 6000 });
        if (!response.ok) throw Error();
        const current: View = await response.json();
        if (!verified(current)) throw Error();
        if (signal.aborted) return;
        setData({ ...current, received: performance.now() });
        setError(false);
        setMessage((prev) =>
          prev === "Change accepted. Checking the firewall…"
            ? "Firewall status refreshed."
            : prev,
        );
      } catch {
        if (!signal.aborted) {
          setError(true);
          setMessage(
            change
              ? "Change not confirmed. Check the current permissions."
              : "",
          );
        }
      } finally {
        if (flight.current === controller) {
          flight.current = null;
          writing.current = false;
          setBusy(false);
        }
      }
    },
    [api],
  );
  useEffect(() => {
    const visible = () => {
      if (!document.hidden) void refresh();
    };
    const initial = window.setTimeout(visible, 0);
    document.addEventListener("visibilitychange", visible);
    return () => {
      window.clearTimeout(initial);
      document.removeEventListener("visibilitychange", visible);
      flight.current?.abort();
      flight.current = null;
      writing.current = false;
    };
  }, [refresh]);
  const observed = data?.state;
  useEffect(() => {
    if (!observed || observed === "offline") return;
    return visibleInterval(
      () => void refresh(),
      observed === "active" ? 3000 : 6000,
    );
  }, [observed, refresh]);
  function apply(change: Intent) {
    if (writing.current) return;
    setBusy(true);
    setMessage("");
    void refresh(change);
  }
  return { data, error, busy, message, refresh, apply };
}

export default function IGDPanel({
  devices = false,
  focus = "",
}: {
  devices?: boolean;
  focus?: string;
}) {
  const { t } = useLocale();
  const { data, error, busy, message, refresh, apply } = useIGD();
  const [intent, setIntent] = useState<Intent>();
  const [tick, setTick] = useState(0);
  const heading = useRef<HTMLHeadingElement>(null);
  const confirm = useRef<HTMLButtonElement>(null);
  const from = useRef<HTMLButtonElement | null>(null);
  const entry = useRef<HTMLElement>(null);
  const focused = useRef("");
  const state = data?.state;
  const { blocked: readOnly } = useNetworkTransaction();
  const present = !!data && state !== "offline";
  const locked = (kind: Intent["action"]) =>
    busy || !!intent || (kind !== "disable" && (error || readOnly));
  const cannotConfirm =
    busy || (intent?.action !== "disable" && (readOnly || error));
  const grants = data?.grants ?? [];
  const counting = grants.length > 0 && !error;
  useEffect(() => {
    if (counting)
      return visibleInterval(() => setTick(performance.now()), 1000);
  }, [counting]);
  useEffect(() => {
    if (intent) confirm.current?.focus();
  }, [intent]);
  useEffect(() => {
    if (present && focus && focused.current !== focus && entry.current) {
      focused.current = focus;
      entry.current.focus();
    }
  }, [present, focus]);
  function action(
    kind: Intent["action"],
    device?: string,
    id?: string,
    label?: string,
  ) {
    return (
      <button
        type="button"
        disabled={locked(kind) || !present}
        onClick={(event) => {
          if (!data || locked(kind) || !present) return;
          from.current = event.currentTarget;
          setIntent({
            action: kind,
            device,
            id,
            label,
            revision: data.revision,
          });
        }}
      >
        {t(actions[kind])}
      </button>
    );
  }
  const stale =
    !!intent &&
    (!data ||
      intent.revision !== data.revision ||
      (!!intent.id && !grants.some((g) => g.ID === intent.id)));
  return (
    <section className="igd" aria-label={t("UPnP port leases")}>
      <div className="igd-head">
        <h3 tabIndex={-1} ref={heading}>
          {t(devices ? "UPnP devices" : "UPnP port leases")}
        </h3>
        <button type="button" onClick={() => void refresh()} disabled={busy}>
          {t(error ? "Retry" : "Refresh UPnP")}
        </button>
      </div>
      {!data && !error && <p role="status">{t("Checking port leases…")}</p>}
      {error && (
        <p role="alert">
          {t("UPnP status unknown. The agent could not verify the firewall.")}
          {data && " " + t("Last known data. Only shutdown can be attempted.")}
        </p>
      )}
      {data && (
        <>
          <p className="igd-state">
            {error ? t("Verification unavailable") : t(statuses[data.state])}
            {present && " · " + t("Isolated LAN") + " · 192.0.2.0/24"}
          </p>
          {!present && (
            <p>
              {t(
                "Start the isolated segment locally before enabling UPnP. Physical LAN and WAN are excluded.",
              )}
            </p>
          )}
          {!devices && (
            <>
              <p>
                {t(
                  "Only TCP and UDP ports 40000–40009 are eligible. Reserved ports stay unavailable. Up to 2 leases per device, 8 per segment, for 30–600 seconds.",
                )}
              </p>
              <p>
                {t(
                  "These temporary openings are separate from static forwards. An upstream NAT can still prevent access from outside.",
                )}
              </p>
              {present && (
                <div className="igd-actions">
                  {state === "off" ? (
                    <>
                      {data.permissions?.client_a ||
                      data.permissions?.client_b ? (
                        action("enable")
                      ) : (
                        <span>{t("Allow a device before enabling UPnP.")}</span>
                      )}
                      {data.permissions && action("reset")}
                    </>
                  ) : (
                    action("disable")
                  )}
                </div>
              )}
            </>
          )}
          {message && <p role="status">{t(message)}</p>}
          {intent && (
            <div
              className="igd-confirm"
              role="group"
              aria-label={t("Confirm UPnP change")}
            >
              <strong>
                {t(actions[intent.action])} {intent.label}
              </strong>
              <p>
                {t(
                  {
                    enable:
                      "Allowed clients will be able to open temporary ports to the test WAN until you disable UPnP or the segment stops.",
                    disable:
                      "All temporary connections will close. Device permissions will remain saved.",
                    allow:
                      "This device may request a temporary opening for its own address when UPnP is on.",
                    deny: "This closes the device’s leases and prevents new requests.",
                    revoke:
                      "Existing traffic will stop. The client can request another lease unless you block it.",
                    reset:
                      "All saved UPnP permissions for this segment will be removed.",
                  }[intent.action],
                )}
              </p>
              {stale && (
                <p role="alert">
                  {t("This record changed. Review the current list.")}
                </p>
              )}
              <div className="igd-actions">
                <button
                  type="button"
                  ref={confirm}
                  disabled={cannotConfirm || stale}
                  onClick={() => {
                    if (!stale && !cannotConfirm) {
                      setIntent(undefined);
                      heading.current?.focus();
                      apply(intent);
                    }
                  }}
                >
                  {t("Confirm change")}
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setIntent(undefined);
                    requestAnimationFrame(() => {
                      if (from.current?.isConnected && !from.current.disabled)
                        from.current.focus();
                      else heading.current?.focus();
                    });
                  }}
                >
                  {t("Cancel")}
                </button>
              </div>
            </div>
          )}
          {(present || data.permissions) && (
            <div className="igd-clients">
              {clients.map((c) => {
                const allowed = data.permissions?.[c.key] === true;
                const rows = grants.filter((g) => g.Source === c.ip);
                return (
                  <article
                    className="igd-client"
                    key={c.id}
                    tabIndex={-1}
                    ref={c.id === focus ? entry : undefined}
                    aria-label={t("Test device {name}", { name: c.name })}
                  >
                    <h4>{t("Test device {name}", { name: c.name })}</h4>
                    <div>
                      <bdi>{c.ip}</bdi> · <bdi>{c.mac}</bdi>
                    </div>
                    <p>
                      {t(allowed ? "Requests allowed" : "New requests blocked")}
                    </p>
                    <div className="igd-actions">
                      {present &&
                        action(
                          allowed ? "deny" : "allow",
                          c.id,
                          undefined,
                          c.ip,
                        )}
                      {!devices ? (
                        <Link to={portClientLink(c.id)}>
                          {t("Open device")}
                        </Link>
                      ) : (
                        <Link to={sections.firewall.path}>
                          {t("UPnP settings")}
                        </Link>
                      )}
                    </div>
                    {!error && !rows.length && (
                      <p>{t("No temporary ports open.")}</p>
                    )}
                    {rows.map((g) => {
                      const seconds = Math.max(
                        0,
                        Math.ceil(
                          (Date.parse(g.Expires) -
                            Date.parse(data.now) -
                            Math.max(0, tick - data.received)) /
                            1000,
                        ),
                      );
                      return (
                        <div key={g.ID} className="igd-lease">
                          <strong dir="ltr">
                            {g.Protocol} · WAN {g.External} → {g.Target}:
                            {g.Internal}
                          </strong>
                          <div>{t("Requested by {ip}", { ip: g.Source })}</div>
                          <p>
                            {t(
                              error || seconds === 0
                                ? "Verification unavailable"
                                : "Kernel verified · {seconds} s left",
                              { seconds },
                            )}
                          </p>
                          {seconds > 0 &&
                            action(
                              "revoke",
                              undefined,
                              g.ID,
                              g.Protocol + " " + g.External,
                            )}
                        </div>
                      );
                    })}
                  </article>
                );
              })}
            </div>
          )}
        </>
      )}
    </section>
  );
}
