import { portClientLink, sections } from "./sections";
import { useLayoutEffect, useRef, useState } from "react";
import { Link } from "react-router";
import { useNetworkTransaction } from "./networkTransaction";
import { useLocale } from "./locale";
import useIGD from "./useIGD";
import {
  actions,
  applicable,
  clients,
  secondsLeft,
  statuses,
  type Intent,
} from "./igdPolicy";
import "./igd.css";

export default function IGDPanel({
  devices = false,
  focus = "",
}: {
  devices?: boolean;
  focus?: string;
}) {
  const { t, language } = useLocale();
  const { data, error, suspended, tick, busy, message, refresh, apply } =
    useIGD();
  const [intent, setIntent] = useState<Intent>();

  const heading = useRef<HTMLHeadingElement>(null);
  const confirm = useRef<HTMLButtonElement>(null);
  const from = useRef<HTMLButtonElement | null>(null);
  const entry = useRef<HTMLElement>(null);
  const focused = useRef("");
  const state = data?.state;
  const { blocked: readOnly } = useNetworkTransaction();
  const present = !!data && state !== "offline";
  const uncertain = error || suspended;
  const locked = (kind: Intent["action"]) =>
    busy || !!intent || (kind !== "disable" && (uncertain || readOnly));
  const cannotConfirm =
    busy || (intent?.action !== "disable" && (readOnly || uncertain));
  const grants = data?.grants ?? [];
  const returning = useRef(false);
  useLayoutEffect(() => {
    if (intent) confirm.current?.focus();
    else if (returning.current) {
      returning.current = false;
      if (from.current?.isConnected && !from.current.disabled)
        from.current.focus();
      else heading.current?.focus();
    }
  }, [intent]);
  useLayoutEffect(() => {
    if (!focus) focused.current = "";
    if (
      present &&
      !uncertain &&
      focus &&
      focused.current !== focus &&
      entry.current
    ) {
      focused.current = focus;
      entry.current.focus({ preventScroll: true });
      entry.current.scrollIntoView?.({ block: "center" });
    }
  }, [present, focus, uncertain]);
  function action(
    kind: Intent["action"],
    device?: string,
    id?: string,
    label?: string,
    expires?: string,
  ) {
    return (
      <button
        type="button"
        disabled={locked(kind) || !present}
        onClick={(event) => {
          if (!data || locked(kind) || !present || document.hidden) return;
          if (
            !applicable(
              data,
              { action: kind, device, id, expires, revision: data.revision },
              performance.now(),
            )
          ) {
            void refresh();
            return;
          }
          from.current = event.currentTarget;
          setIntent({
            action: kind,
            device,
            id,
            label,
            expires,
            revision: data.revision,
          });
        }}
      >
        {t(actions[kind])}
      </button>
    );
  }
  const stale = !!intent && (!data || !applicable(data, intent, tick));
  const allowLink = present && !uncertain && !busy && !intent;
  const expiryTime = new Intl.DateTimeFormat(language, {
    timeZone: "UTC",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  });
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
          <p
            className="igd-state"
            data-state={uncertain ? "unknown" : data.state}
          >
            {uncertain
              ? t("Verification unavailable")
              : t(statuses[data.state])}
            {present && " · " + t("Isolated LAN") + " · 192.0.2.0/24"}
          </p>
          {present && !uncertain && (
            <p className="igd-summary">
              {t("Saved permissions · {count} of 2", {
                count: clients.filter((c) => data.permissions?.[c.key]).length,
              })}
              {state === "active" && (
                <>
                  {" "}
                  ·{" "}
                  {grants.some((g) => secondsLeft(data, g, tick) === 0)
                    ? t("Checking port leases…")
                    : t("Verified leases · {count}", { count: grants.length })}
                </>
              )}
            </p>
          )}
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
          {devices && data && uncertain && (
            <div className="igd-actions">
              <Link to={sections.firewall.path}>{t("UPnP settings")}</Link>
            </div>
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
                    if (data && !document.hidden && !stale && !cannotConfirm) {
                      if (!applicable(data, intent, performance.now())) {
                        void refresh();
                        return;
                      }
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
                    returning.current = true;
                    setIntent(undefined);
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
                const rows = grants
                  .filter((g) => g.Source === c.ip)
                  .sort(
                    (a, b) =>
                      a.External - b.External ||
                      a.Protocol.localeCompare(b.Protocol),
                  );
                return (
                  <article
                    className="igd-client"
                    data-client={c.id}
                    data-selected={allowLink && c.id === focus}
                    key={c.id}
                    tabIndex={-1}
                    ref={c.id === focus ? entry : undefined}
                    aria-label={t("Test device {name}", { name: c.name })}
                  >
                    <h4>{t("Test device {name}", { name: c.name })}</h4>
                    <div className="igd-id" dir="ltr">
                      <bdi>{c.ip}</bdi> · <bdi>{c.mac}</bdi>
                    </div>
                    <p>
                      {t(
                        !present || uncertain || state !== "active"
                          ? allowed
                            ? "Permission saved"
                            : "No permission saved"
                          : allowed
                            ? "Requests allowed"
                            : "New requests blocked",
                      )}
                    </p>
                    <div className="igd-actions">
                      {present &&
                        action(
                          allowed ? "deny" : "allow",
                          c.id,
                          undefined,
                          c.ip,
                        )}
                      {allowLink &&
                        (!devices ? (
                          <Link to={portClientLink(c.id)}>
                            {t("Open device")}
                          </Link>
                        ) : (
                          <Link to={sections.firewall.path + "?igd=" + c.id}>
                            {t("UPnP settings")}
                          </Link>
                        ))}
                    </div>
                    {!uncertain && state === "active" && !rows.length && (
                      <p>{t("No temporary ports open.")}</p>
                    )}
                    {rows.map((g) => {
                      const seconds = secondsLeft(data, g, tick);
                      return (
                        <div
                          key={g.ID}
                          className="igd-lease"
                          data-current={!uncertain && seconds > 0}
                        >
                          <strong dir="ltr">
                            {g.Protocol} · WAN {g.External} → {g.Target}:
                            {g.Internal}
                          </strong>
                          <div>{t("Requested by {ip}", { ip: g.Source })}</div>
                          <time dateTime={g.Expires}>
                            {t("Expires at {time} UTC", {
                              time: expiryTime.format(Date.parse(g.Expires)),
                            })}
                          </time>
                          <p>
                            {t(
                              uncertain
                                ? "Verification unavailable"
                                : seconds === 0
                                  ? "Checking port leases…"
                                  : "Kernel verified · {seconds} s left",
                              { seconds },
                            )}
                          </p>
                          {!uncertain &&
                            seconds > 0 &&
                            action(
                              "revoke",
                              undefined,
                              g.ID,
                              g.Protocol +
                                " " +
                                g.External +
                                " → " +
                                g.Target +
                                ":" +
                                g.Internal,
                              g.Expires,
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
