import DraftForm from "./DraftForm";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type LinkState = { active: boolean; stale: boolean; revision: string };
type Counters = { rx: number; tx: number };
type Peer = Counters & {
  name: string;
  allowed_ip: string;
  zone: string;
  target: string;
  handshake_unix: number;
  exportable: boolean;
};
type Panel = {
  server: LinkState & {
    kernel: boolean;
    wireguard_tools: boolean;
    server?: { address: string; endpoint: string };
    peers: Peer[];
  };
  client: LinkState &
    Counters & {
      handshake_age_seconds: number | null;
      profile?: {
        endpoint: string;
        allowed_ips: string;
        dns: string;
        tunnel4: string;
        tunnel6: string;
        selected: { mac: string; ipv4: string; ipv6: string; mode: string };
      };
    };
};

function failure(e: unknown) {
  if (e instanceof ApiError) {
    if (e.status === 409) return "Profile changed. Reload VPN status.";
    if (e.status === 403) return "Authorization failed. Confirm again.";
    if (e.status === 429) return "Too many attempts. Try later.";
    if (e.status === 400) return "Check the addresses, name and profile.";
  }
  return "VPN unavailable. Reload before editing.";
}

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
      setData(await res.json());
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
    client = data?.client,
    p = client?.profile;
  const locked = busy || server?.active || server?.stale;
  return (
    <section className="static-wan-card vpn-panel" aria-labelledby="vpn-title">
      <h2 id="vpn-title">WireGuard</h2>
      <p>
        {t(
          "Activation and client import require the local console. Editing is available while stopped.",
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
      {error && <p role="alert">{t(error)}</p>}
      {server && client && (
        <>
          <h3>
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
                    <input
                      name="address"
                      placeholder="10.73.0.1/24"
                      required
                      maxLength={18}
                    />
                  </label>
                  <label className="static-wan-field">
                    {t("WAN endpoint")}
                    <input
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
                    <input
                      name="name"
                      required
                      maxLength={24}
                      pattern="[a-z][a-z0-9\\-]{0,23}"
                    />
                  </label>
                  <label className="static-wan-field">
                    AllowedIPs
                    <input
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
                    <input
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
                  disabled={busy || server.stale || !peer.exportable}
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
          <h3>
            {t("Outgoing tunnel")} · {state(client)}
          </h3>
          {!p ? (
            <p>{t("No outbound profile.")}</p>
          ) : (
            <>
              <p>
                {p.endpoint} · {p.tunnel4} · {p.tunnel6} · DNS {p.dns}
              </p>
              <p>
                PBR 24160 · {p.selected.mac} · {p.selected.ipv4} ·{" "}
                {p.selected.ipv6} → {p.allowed_ips} · {p.selected.mode}
              </p>
              <p>
                Handshake ·{" "}
                {client.handshake_age_seconds === null
                  ? "—"
                  : client.handshake_age_seconds + " s"}{" "}
                · RX {client.rx} B · TX {client.tx} B
              </p>
              <p>{t("DNS probe is a separate console action.")}</p>
            </>
          )}
        </>
      )}
    </section>
  );
}
