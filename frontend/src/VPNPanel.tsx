import { validPanel } from "./vpnClient";
import FieldInput from "./FieldInput";
import DraftForm from "./DraftForm";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";

import VPNControls from "./VPNControls";
import { failure, type LinkState, type Panel } from "./vpn";

export default function VPNPanel() {
  const api = useApi();
  const { t, language } = useLocale();
  const [data, setData] = useState<Panel>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [selected, select] = useState("");
  const [remove, setRemove] = useState("");
  const [visible, show] = useState(false);
  const canvas = useRef<HTMLCanvasElement>(null);
  const password = useRef<HTMLInputElement>(null);
  const alert = useRef<HTMLParagraphElement>(null);
  useEffect(() => {
    if (error) alert.current?.focus();
  }, [error]);
  const transfer = useRef<AbortController | null>(null);
  const timer = useRef<number>(0);
  function clearSecret() {
    transfer.current?.abort();
    window.clearTimeout(timer.current);
    if (canvas.current) canvas.current.width = 480;
    if (password.current) password.current.value = "";
    show(false);
    select("");
  }
  useEffect(() => {
    const hide = () => {
      if (document.hidden) clearSecret();
    };
    window.addEventListener("pagehide", clearSecret);
    document.addEventListener("visibilitychange", hide);
    return () => {
      window.removeEventListener("pagehide", clearSecret);
      document.removeEventListener("visibilitychange", hide);
      clearSecret();
    };
  }, []);
  async function run(action = "status", values: Record<string, unknown> = {}) {
    clearSecret();
    setRemove("");
    setBusy(true);
    setError("");
    try {
      const res = await requireOK(
        await api(
          "/api/vpn/" + action,
          action === "status"
            ? {}
            : {
                method: "POST",
                ...jsonBody({ revision: data?.server.revision, ...values }),
              },
        ),
      );
      const value: Panel = await res.json();
      if (!validPanel(value)) throw new Error();
      setData(value);
    } catch (e) {
      setError(failure(e));
      setData(undefined);
    } finally {
      setBusy(false);
    }
  }
  async function deliver(format: "export" | "qr") {
    const input = password.current;
    if (!input?.value || !data || !selected || busy) return;
    const controller = new AbortController();
    transfer.current = controller;
    const signal = controller.signal;
    const body = {
      name: selected,
      revision: data.server.revision,
      confirm_secret: true,
    };
    setBusy(true);
    setError("");
    try {
      const init = jsonBody({ ...body, format, password: input.value });
      input.value = "";
      const confirm = await requireOK(
        await api("/api/vpn/confirm", { method: "POST", signal, ...init }),
      );
      const { ticket } = await confirm.json();
      const res = await requireOK(
        await api("/api/vpn/" + format, {
          method: "POST",
          signal,
          ...jsonBody({ ...body, ticket }),
        }),
      );
      const blob = await res.blob();
      if (signal.aborted || document.hidden) return;
      if (format === "qr") {
        const image = await createImageBitmap(blob);
        try {
          if (signal.aborted || document.hidden) return;
          const ctx = canvas.current?.getContext("2d");
          if (!ctx) throw new Error();
          ctx.drawImage(image, 0, 0);
          show(true);
          timer.current = window.setTimeout(clearSecret, 30000);
        } finally {
          image.close();
        }
      } else {
        const url = URL.createObjectURL(blob);
        try {
          const link = document.createElement("a");
          link.href = url;
          link.download = selected + ".conf";
          link.click();
        } finally {
          URL.revokeObjectURL(url);
        }
        clearSecret();
      }
    } catch (e) {
      if (!signal.aborted) setError(failure(e));
    } finally {
      setBusy(false);
    }
  }
  function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    if (data?.server.server) void run("add", { peer: fields });
    else void run("configure", { server: fields });
    form.reset();
  }
  const state = (v: LinkState) =>
    t(v.stale ? "Needs review" : v.active ? "Running" : "Stopped");
  const server = data?.server,
    client = data?.client;
  const locked =
    busy ||
    data?.restricted ||
    server?.active ||
    server?.stale ||
    client?.active ||
    client?.stale;
  return (
    <section className="static-wan-card vpn-panel" aria-labelledby="vpn-title">
      <h2 id="vpn-title">WireGuard</h2>
      <p>
        {t(
          "Reload to check the current state. Stop the active role before editing.",
        )}
      </p>
      <button
        type="button"
        className="refresh-button"
        disabled={busy}
        onClick={() => void run()}
      >
        {t("Reload VPN status")}
      </button>
      {busy && <p role="status">{t("Checking VPN…")}</p>}
      {error && (
        <p role="alert" ref={alert} tabIndex={-1}>
          {t(error)}
        </p>
      )}
      {server && client && (
        <>
          {data?.startup && (
            <VPNControls
              data={data}
              busy={busy}
              setBusy={setBusy}
              begin={() => {
                clearSecret();
                setRemove("");
              }}
              update={setData}
              error={setError}
            />
          )}
          <h3 id="wg-incoming" tabIndex={-1}>
            {t("Incoming connections")} · {state(server)}
          </h3>
          <p>
            {t("Kernel support")} {server.kernel ? "✓" : "—"} · wg{" "}
            {server.wireguard_tools ? "✓" : "—"} · {t("Keys hidden")} ••••
          </p>
          {(server.stale || client.stale) && (
            <p role="alert">
              {t("Live state differs. Check ownership from the console.")}
            </p>
          )}
          {server.server && (
            <p>
              {server.server.address} · UDP {server.server.endpoint}
            </p>
          )}
          <DraftForm
            className="static-wan-form"
            key={server.revision}
            onSubmit={save}
          >
            <fieldset
              className="static-wan-form proxy-fields"
              disabled={locked}
            >
              <legend>{t(server.server ? "New peer" : "Set up server")}</legend>
              {!server.server ? (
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
              ) : (
                <>
                  <label className="static-wan-field">
                    {t("Peer name")}
                    <FieldInput
                      name="name"
                      required
                      maxLength={24}
                      pattern="[a-z][a-z0-9\\-]{0,23}"
                    />
                  </label>
                  <label className="static-wan-field">
                    AllowedIPs
                    <FieldInput
                      name="allowed_ip"
                      required
                      maxLength={18}
                      placeholder="10.73.0.2/32"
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
              )}
              <button type="submit">
                {t(server.server ? "Create peer" : "Save server")}
              </button>
            </fieldset>
          </DraftForm>
          {server.peers.length === 0 && <p>{t("No peers yet.")}</p>}
          {server.peers.map((peer) => (
            <article key={peer.name} className="vpn-peer">
              <h4>{peer.name}</h4>
              <p>
                {peer.allowed_ip} → {peer.zone.toUpperCase()} {peer.target}/32
              </p>
              <p>
                Handshake ·{" "}
                {peer.handshake_unix
                  ? new Date(peer.handshake_unix * 1000).toLocaleString(
                      language,
                    )
                  : "—"}{" "}
                · RX {peer.rx} B · TX {peer.tx} B
              </p>
              <div className="vpn-actions">
                <button
                  disabled={
                    busy || data?.restricted || server.stale || !peer.exportable
                  }
                  onClick={() => {
                    clearSecret();
                    setRemove("");
                    select(peer.name);
                  }}
                >
                  {t("Export peer")}
                </button>
                <button
                  disabled={locked}
                  onClick={() => {
                    clearSecret();
                    setRemove(peer.name);
                  }}
                >
                  {t("Revoke peer")}
                </button>
                {remove === peer.name && (
                  <>
                    <button
                      disabled={locked}
                      onClick={() => void run("revoke", { name: peer.name })}
                    >
                      {t("Confirm revocation")}
                    </button>
                    <button onClick={() => setRemove("")}>{t("Cancel")}</button>
                  </>
                )}
              </div>
            </article>
          ))}
          {selected && (
            <fieldset className="static-wan-form proxy-fields">
              <legend>
                {t("Secret configuration")} · {selected}
              </legend>
              <p>
                {t(
                  "Anyone with the file or QR code can use this key. Only export on a trusted device.",
                )}
              </p>
              {!visible && (
                <>
                  <label className="static-wan-field">
                    {t("Confirm administrator password")}
                    <input
                      ref={password}
                      type="password"
                      autoComplete="off"
                      disabled={busy}
                      maxLength={1024}
                    />
                  </label>
                  <div className="vpn-actions">
                    <button
                      disabled={busy}
                      onClick={() => void deliver("export")}
                    >
                      {t("Download once")}
                    </button>
                    <button disabled={busy} onClick={() => void deliver("qr")}>
                      {t("Show QR for 30 seconds")}
                    </button>
                  </div>
                </>
              )}
              <canvas
                aria-label={t("Secret configuration")}
                ref={canvas}
                width="480"
                height="480"
                hidden={!visible}
              />
              <button onClick={clearSecret}>{t("Close export")}</button>
            </fieldset>
          )}
        </>
      )}
    </section>
  );
}
