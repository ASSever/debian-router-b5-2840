import { type ReactNode, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import type { Device } from "./DeviceRegistryPanel";
import { useLocale } from "./locale";
import type { usePanelDialog } from "./usePanelDialog";
import { ReviewOperation } from "./Workbench";

const destinations = {
  "client-traffic": "Device traffic",
  "client-reservation": "Device DHCP reservation",
  "client-actions": "Client actions",
} as const;
export type ClientSection = keyof typeof destinations;

type Props = {
  jump: (target: ClientSection) => void;
  host: HTMLDivElement | null | undefined;
  panel: ReturnType<typeof usePanelDialog>;
  device: Device;
  stale: boolean;
  missing: boolean;
  children: ReactNode;
};

export default function RegistryProfile({
  host,
  jump,
  panel,
  device,
  stale,
  missing,
  children,
}: Props) {
  const { t } = useLocale();
  const { active, dismiss, dialog } = panel;
  const show = active && host !== undefined;
  const inline = useRef<HTMLDivElement>(null);
  const compact = useRef<HTMLDivElement>(null);
  const title = useRef<HTMLHeadingElement>(null);
  // Move one portal container, keeping the editor, validation and draft guard mounted on rotation.
  const [container] = useState(() => document.createElement("div"));
  useLayoutEffect(() => {
    const place = show ? (host ?? compact.current) : inline.current;
    place?.appendChild(container);
    return () => container.remove();
  }, [show, host, container]);
  useLayoutEffect(() => {
    if (show) title.current?.focus();
  }, [show, host, device.zone, device.mac]);
  const presence = {
    observed: "Seen in neighbor cache",
    unknown: "Unknown",
    offline: "Likely offline",
  };
  return (
    <>
      <div ref={inline} />
      {show && !host && (
        <dialog
          ref={dialog}
          className="ui-dialog inspector-layer"
          aria-label={t("Device details")}
          onCancel={(e) => {
            e.preventDefault();
            dismiss();
          }}
        >
          <div ref={compact} />
        </dialog>
      )}
      {createPortal(
        <div
          className={
            show ? "profile-inspector object-details" : "inline-profile"
          }
          onKeyDown={(e) => {
            if (show && host && e.key === "Escape") dismiss();
          }}
        >
          {show && (
            <>
              <div className="inspector-heading">
                <button
                  type="button"
                  className="refresh-button"
                  onClick={dismiss}
                >
                  {t(host ? "Close panel" : "Back")}
                </button>
                <span>
                  {t("Inspector")} / {t("Device details")}
                </span>
                <h2 tabIndex={-1} data-initial-focus ref={title}>
                  {device.name || device.mac}
                </h2>
              </div>
              {!host && <ReviewOperation dismiss={dismiss} />}
              <div className="client-shortcuts">
                {(Object.keys(destinations) as ClientSection[]).map(
                  (target) => (
                    <button
                      type="button"
                      className="refresh-button"
                      key={target}
                      data-client-section={target}
                      aria-controls={target}
                      onClick={() => jump(target)}
                    >
                      {t(destinations[target])}
                    </button>
                  ),
                )}
              </div>
              <div className="inspector-part">
                {missing ? (
                  <p role="alert">
                    {t("Cannot confirm this client. Reopen its card.")}
                  </p>
                ) : (
                  stale && (
                    <p role="status">
                      {t("The displayed data may be out of date.")}
                    </p>
                  )
                )}
                <dl>
                  {[
                    [t("Network zone"), device.zone],
                    [t("MAC address"), device.mac],
                    [
                      t("Device presence"),
                      stale ? t("Unknown") : t(presence[device.presence]),
                    ],
                    [t("Current profile revision"), device.revision],
                  ].map(([label, value]) => (
                    <div key={label}>
                      <dt>{label}</dt>
                      <dd>{value}</dd>
                    </div>
                  ))}
                </dl>
                {device.comment && <p>{device.comment}</p>}
                <h3>{t("Addresses and sources")}</h3>
                {!device.addresses.length && <p>—</p>}
                {device.addresses.map((a) => {
                  const sources = [
                    a.leased && "DHCP leases",
                    a.reserved && "DHCP reservations",
                    a.nud && "LAN neighbors",
                    a.traffic && "Traffic",
                  ].filter((key): key is string => !!key);
                  return (
                    <div key={a.ip} className="registry-address">
                      <code>{a.ip}</code>
                      {a.hostname && <span>{a.hostname}</span>}
                      <span>
                        {sources.map((s) => t(s)).join(" · ") || t("Unknown")}
                      </span>
                      <strong
                        className={
                          a.confidence === "conflict"
                            ? "binding-warning"
                            : undefined
                        }
                      >
                        {t(
                          a.confidence === "conflict"
                            ? "Conflicting bindings"
                            : a.confidence === "observed"
                              ? "ARP/NDP confirmed"
                              : "Unconfirmed binding",
                        )}
                      </strong>
                    </div>
                  );
                })}
              </div>
            </>
          )}
          {children}
        </div>,
        container,
      )}
    </>
  );
}
