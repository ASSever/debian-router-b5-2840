import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
  type FormEvent,
} from "react";
import FieldInput from "./FieldInput";
import DraftForm from "./DraftForm";
import DialogNetworkLink from "./DialogNetworkLink";
import { useLocale } from "./locale";
import { type Panel, type Peer } from "./vpn";
import VPNExport from "./VPNExport";
import { mayIssue, serverLocked, target, type Edit } from "./vpnServerState";
import "./vpnServer.css";

type Props = {
  data: Panel;
  busy: boolean;
  children: ReactNode;
  submit: (value: Edit) => void;
  fail: (reason: string) => void;
};
type Pending = { owner: Panel; edit: Edit } | { owner: Panel; issue: Peer };

function ConfirmPeer({
  edit,
  yes,
  close,
}: {
  edit: Edit;
  yes: () => void;
  close: () => void;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const { t } = useLocale();
  useLayoutEffect(() => {
    const el = ref.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={ref}
      className="ui-dialog wg-edit"
      aria-labelledby="wg-confirm-peer"
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <h3 id="wg-confirm-peer">
        {t(
          edit.action === "configure"
            ? "Set up server"
            : edit.action === "add"
              ? "New peer"
              : "Review revocation",
        )}
      </h3>
      {edit.action === "configure" ? (
        <>
          <p>
            {t("Tunnel address")} · <bdi>{edit.server.address}</bdi>
          </p>
          <p>
            UDP · <bdi>{edit.server.endpoint}</bdi>
          </p>
          <p>{t("The router creates the key. Start the server separately.")}</p>
        </>
      ) : (
        <>
          <p>
            <bdi>{edit.peer.name}</bdi> · <bdi>{edit.peer.allowed_ip}</bdi>
          </p>
          <p>
            {edit.peer.zone.toUpperCase()} → <bdi>{edit.peer.target}/32</bdi>
          </p>
          <p>
            {t(
              edit.action === "add"
                ? "This peer may reach only the listed destination."
                : "The old file and QR code will no longer grant access after restart.",
            )}
          </p>
        </>
      )}
      <div className="vpn-actions">
        <button type="button" onClick={close}>
          {t("Cancel")}
        </button>
        <button type="button" data-confirm-peer={edit.action} onClick={yes}>
          {t(
            edit.action === "configure"
              ? "Save server"
              : edit.action === "add"
                ? "Create peer"
                : "Confirm revocation",
          )}
        </button>
      </div>
      <DialogNetworkLink cancel={close} />
    </dialog>
  );
}

function Enrollment({
  configured,
  locked,
  review,
}: {
  configured: boolean;
  locked: boolean;
  review: (edit: Edit) => void;
}) {
  const { t } = useLocale();
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (locked || document.hidden) return;
    const form = new FormData(e.currentTarget);
    const field = (k: string) => String(form.get(k) ?? "").trim();
    if (!configured)
      review({
        action: "configure",
        server: { address: field("address"), endpoint: field("endpoint") },
      });
    else
      review({
        action: "add",
        peer: {
          name: field("name"),
          allowed_ip: field("allowed_ip"),
          zone: field("zone"),
          target: field("target"),
        },
      });
  }
  return (
    <DraftForm className="wg-enroll" onSubmit={submit}>
      <fieldset disabled={locked}>
        <legend>{t(configured ? "New peer" : "Set up server")}</legend>
        {configured ? (
          <>
            <label className="static-wan-field">
              {t("Peer name")}
              <FieldInput
                name="name"
                required
                maxLength={24}
                pattern="[a-z][a-z0-9\-]{0,23}"
              />
            </label>
            <label className="static-wan-field">
              AllowedIPs
              <FieldInput
                name="allowed_ip"
                placeholder="10.73.0.2/32"
                required
                maxLength={18}
              />
            </label>
            <label className="static-wan-field">
              {t("Destination zone")}
              <select name="zone">
                <option value="lan">LAN</option>
                <option value="wan">WAN</option>
              </select>
            </label>
            <label className="static-wan-field">
              {t("Permitted destination")}
              <FieldInput
                name="target"
                required
                maxLength={15}
                placeholder="192.0.2.100"
              />
            </label>
          </>
        ) : (
          <>
            <label className="static-wan-field">
              {t("Tunnel address")}
              <FieldInput
                name="address"
                placeholder="10.73.0.1/24"
                required
                maxLength={18}
              />
            </label>
            <label className="static-wan-field">
              {t("WAN endpoint")}
              <FieldInput
                name="endpoint"
                placeholder="100.76.10.100:51820"
                required
                maxLength={21}
              />
            </label>
          </>
        )}
        <p>
          {t(
            configured
              ? "Use a unique /32 in this tunnel and one IPv4 destination in the selected zone."
              : "Use a private IPv4 address ending in .1/24 and the WAN IPv4 address with a UDP port from 1024 to 65535.",
          )}
        </p>
        <div className="vpn-actions">
          <button type="submit" data-review-peer>
            {t(configured ? "Review peer" : "Review server")}
          </button>
          <button type="reset">{t("Reset form")}</button>
        </div>
      </fieldset>
    </DraftForm>
  );
}

export default function VPNServer({
  data,
  busy,
  children,
  submit,
  fail,
}: Props) {
  const { t, language } = useLocale();
  const s = data.server;
  const [zone, setZone] = useState(""),
    [query, setQuery] = useState("");
  const [pending, setPending] = useState<Pending>();
  const close = useCallback(() => setPending(undefined), []);
  useEffect(() => {
    function hide() {
      if (document.hidden) close();
    }
    document.addEventListener("visibilitychange", hide);
    window.addEventListener("popstate", close);
    window.addEventListener("pagehide", close);
    return () => {
      document.removeEventListener("visibilitychange", hide);
      window.removeEventListener("popstate", close);
      window.removeEventListener("pagehide", close);
    };
  }, [close]);
  const locked = busy || serverLocked(data);
  const filtered = s.peers.filter(
    (p) =>
      (!zone || p.zone === zone) &&
      [p.name, p.allowed_ip, p.target].some((v) =>
        v.includes(query.trim().toLowerCase()),
      ),
  );
  const review = (edit: Edit) => {
    if (!locked && !document.hidden) setPending({ owner: data, edit });
  };
  return (
    <section id="wg-incoming" tabIndex={-1} aria-labelledby="wg-server-title">
      <h3 id="wg-server-title">
        {t(
          s.stale
            ? "Incoming connections · Needs review"
            : s.active
              ? "Incoming connections · Running"
              : "Incoming connections · Stopped",
        )}
      </h3>
      <div className="vpn-metrics">
        <p>
          {t("Tunnel address")}
          <strong>{s.server?.address || "—"}</strong>
        </p>
        <p>
          {t("WAN endpoint")}
          <strong>{s.server?.endpoint || "—"}</strong>
        </p>
        <p>
          {t("Peers")}
          <strong>{s.peers.length} / 32</strong>
        </p>
      </div>
      <p>
        {t("Kernel support")} {s.kernel ? "✓" : "—"} · wg{" "}
        {s.wireguard_tools ? "✓" : "—"} · {t("Keys hidden")} ••••
      </p>
      {(s.stale || data.client.stale) && (
        <p role="alert">
          {t("Live state differs. Check ownership from the console.")}
        </p>
      )}
      {children}
      <Enrollment
        key={s.revision}
        configured={!!s.server}
        locked={locked || s.peers.length >= 32}
        review={review}
      />
      {!s.peers.length ? (
        <p>{t("No peers yet.")}</p>
      ) : (
        <>
          <div className="wg-filters">
            <label className="static-wan-field">
              {t("Find by peer or address")}
              <input
                type="search"
                value={query}
                onChange={(e) => setQuery(e.currentTarget.value)}
                maxLength={64}
              />
            </label>
            <label className="static-wan-field">
              {t("Destination zone")}
              <select
                value={zone}
                onChange={(e) => setZone(e.currentTarget.value)}
              >
                <option value="">{t("All zones")}</option>
                <option value="lan">LAN</option>
                <option value="wan">WAN</option>
              </select>
            </label>
            <span aria-live="polite">
              {filtered.length} / {s.peers.length}
            </span>
          </div>
          {!filtered.length && <p>{t("No matching peers.")}</p>}
          <ul className="wg-list" aria-label={t("Peers")}>
            {filtered.map((p) => (
              <li key={p.name} className="vpn-peer">
                <div>
                  <h4>
                    <bdi>{p.name}</bdi>
                  </h4>
                  <p>
                    <bdi>{p.allowed_ip}</bdi> →{" "}
                    <strong>{p.zone.toUpperCase()}</strong>{" "}
                    <bdi>{p.target}/32</bdi>
                  </p>
                  <p>
                    Handshake ·{" "}
                    {p.handshake_unix
                      ? new Date(p.handshake_unix * 1000).toLocaleString(
                          language,
                        )
                      : "—"}{" "}
                    · RX {p.rx} B · TX {p.tx} B
                  </p>
                  {!p.exportable && (
                    <p>
                      {t("This peer owns its key. No file or QR is available.")}
                    </p>
                  )}
                </div>
                <div className="vpn-actions">
                  <button
                    type="button"
                    disabled={busy || !mayIssue(data, p)}
                    onClick={(e) => {
                      e.currentTarget.focus();
                      setPending({ owner: data, issue: p });
                    }}
                  >
                    {t("Export peer")}
                  </button>
                  <button
                    type="button"
                    disabled={locked}
                    onClick={(e) => {
                      e.currentTarget.focus();
                      review({ action: "revoke", peer: target(p) });
                    }}
                  >
                    {t("Revoke peer")}
                  </button>
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
      {pending?.owner === data &&
        !busy &&
        ("issue" in pending
          ? mayIssue(data, pending.issue) && (
              <VPNExport
                data={data}
                peer={pending.issue}
                close={close}
                fail={fail}
              />
            )
          : !locked && (
              <ConfirmPeer
                edit={pending.edit}
                close={close}
                yes={() => {
                  const edit = pending.edit;
                  close();
                  setQuery("");
                  setZone("");
                  submit(edit);
                }}
              />
            ))}
    </section>
  );
}
