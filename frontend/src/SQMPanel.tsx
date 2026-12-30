import { useUnsaved } from "./drafts";
import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { useContext } from "react";
import { DeviceOriginContext } from "./deviceOriginContext";
import { useLocale } from "./locale";

type Client = {
  mac: string;
  up_kbit: number;
  down_kbit: number;
  priority: string;
};
type Profile = {
  clients?: Client[];
  mode: string;
  up_kbit: number;
  down_kbit: number;
  overhead: number;
};
export type Status = {
  device: string;
  lan?: string;
  clients_available: boolean;
  revision: string;
  available: boolean;
  active: boolean;
  profile?: Profile;
  cake: boolean;
  fq_codel: boolean;
  peak_cpu_percent: number | null;
};
const endpoint = "/api/network/sqm";
export default function SQMPanel() {
  const api = useApi();
  const { t } = useLocale();
  const client = useContext(DeviceOriginContext);
  const [status, setStatus] = useState<Status>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [clients, setClients] = useState<Client[]>([]);
  function update(i: number, value: Partial<Client>) {
    setClients((old) =>
      old.map((client, j) => (i === j ? { ...client, ...value } : client)),
    );
  }
  const [mode, setMode] = useState("");
  const [up, setUp] = useState("");
  const [down, setDown] = useState("");
  const [overhead, setOverhead] = useState("");

  useEffect(() => {
    let current = true;
    void api(endpoint, { timeoutMs: 10000 })
      .then(async (r) => {
        if (!r.ok) throw new Error();
        const value: Status = await r.json();
        if (current) setStatus(value);
      })
      .catch(() => {
        if (current) setMessage("SQM status unavailable.");
      });
    return () => {
      current = false;
    };
  }, [api]);

  async function change(profile?: Profile | null) {
    setBusy(true);
    setMessage("");
    try {
      const result = await api(endpoint, {
        timeoutMs: 20000,
        ...(profile !== undefined && {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ revision: status?.revision, profile }),
        }),
      });
      if (!result.ok) {
        setMessage(
          result.status === 409
            ? "SQM changed or the queue is busy. Refresh first."
            : "Check the SQM settings and capabilities.",
        );
        return;
      }
      setStatus(await result.json());
    } catch {
      setMessage("SQM status unavailable.");
    } finally {
      setBusy(false);
    }
  }
  const p = status?.profile;
  useUnsaved(
    !!status &&
      !p &&
      (!!mode || !!up || !!down || !!overhead || clients.length > 0),
  );
  const peak = status?.peak_cpu_percent;
  return (
    <section className="static-wan-card" aria-label="SQM">
      <h3>
        SQM ·{" "}
        {p?.clients || (!p && clients.length > 0)
          ? status?.lan
          : (status?.device ?? "WAN")}
      </h3>
      <p>
        {t(
          "Measure the link before shaping. SQM limits bandwidth and stops on agent restart.",
        )}
      </p>
      {((mode === "fq_codel" && !p) || p?.clients) && (
        <p>
          {t(
            "Client limits apply to all main LAN traffic through the router, including local services. Unknown or changed MACs share the default class. A downstream router can hide clients. Switched traffic bypasses these limits.",
          )}
        </p>
      )}
      {status && (
        <>
          <p>
            {t("Busiest CPU core (250 ms)")} · {peak == null ? "—" : peak + "%"}
          </p>
          {peak != null && peak >= 90 && (
            <p role="alert">
              {t(
                "High CPU load may limit throughput. Measure again under load.",
              )}
            </p>
          )}
          {p ? (
            <>
              <p>
                {status.active ? t("SQM active") : t("Check queue ownership")} ·{" "}
                {p.mode} · ↑ {p.up_kbit} ↓ {p.down_kbit} kbit/s · +{p.overhead}{" "}
                B
              </p>
              {p.clients?.map((c) => (
                <p key={c.mac}>
                  {c.mac} · ↑ {c.up_kbit} ↓ {c.down_kbit} kbit/s ·{" "}
                  {t(c.priority)}
                </p>
              ))}
              <button
                type="button"
                className="refresh-button"
                disabled={busy}
                onClick={() => void change(null)}
              >
                {t("Disable SQM")}
              </button>
            </>
          ) : !status.available ? (
            <p>{t("SQM unavailable or another queue is configured.")}</p>
          ) : (
            <form
              className="static-wan-form"
              onSubmit={(e) => {
                e.preventDefault();
                void change({
                  mode,
                  ...(clients.length ? { clients } : {}),
                  up_kbit: Number(up),
                  down_kbit: Number(down),
                  overhead: Number(overhead),
                });
              }}
            >
              <fieldset className="static-wan-fields" disabled={busy}>
                <label className="static-wan-field">
                  {t("Queue discipline")}
                  <select
                    required
                    value={mode}
                    onChange={(e) => setMode(e.target.value)}
                  >
                    <option value="">—</option>
                    <option
                      disabled={!status.cake || clients.length > 0}
                      value="cake"
                    >
                      CAKE
                    </option>
                    <option disabled={!status.fq_codel} value="fq_codel">
                      HTB + fq_codel
                    </option>
                  </select>
                </label>
                <label className="static-wan-field">
                  {t("Upload (kbit/s)")}
                  <input
                    type="number"
                    required
                    min={256}
                    max={2500000}
                    value={up}
                    onChange={(e) => setUp(e.target.value)}
                  />
                </label>
                <label className="static-wan-field">
                  {t("Download (kbit/s)")}
                  <input
                    type="number"
                    required
                    min={256}
                    max={2500000}
                    value={down}
                    onChange={(e) => setDown(e.target.value)}
                  />
                </label>
                <label className="static-wan-field">
                  {t("Overhead (bytes per packet)")}
                  <input
                    type="number"
                    required
                    min={0}
                    max={128}
                    value={overhead}
                    onChange={(e) => setOverhead(e.target.value)}
                  />
                </label>
              </fieldset>
              {mode === "fq_codel" && (
                <>
                  {clients.map((client, i) => (
                    <fieldset
                      key={i}
                      className="static-wan-fields"
                      disabled={busy}
                    >
                      <legend>
                        {t("Client limits")} {i + 1}
                      </legend>
                      <label className="static-wan-field">
                        MAC
                        <input
                          required
                          value={client.mac}
                          maxLength={17}
                          pattern="([0-9a-f]{2}:){5}[0-9a-f]{2}"
                          placeholder="02:00:00:00:00:01"
                          onChange={(e) =>
                            update(i, { mac: e.target.value.toLowerCase() })
                          }
                        />
                      </label>
                      {(["up_kbit", "down_kbit"] as const).map((field) => (
                        <label key={field} className="static-wan-field">
                          {t(
                            field === "up_kbit"
                              ? "Upload (kbit/s)"
                              : "Download (kbit/s)",
                          )}
                          <input
                            type="number"
                            min={128}
                            required
                            max={(field === "up_kbit" ? up : down) || 2500000}
                            value={client[field] || ""}
                            onChange={(e) =>
                              update(i, { [field]: Number(e.target.value) })
                            }
                          />
                        </label>
                      ))}
                      <label className="static-wan-field">
                        {t("Priority")}
                        <select
                          value={client.priority}
                          onChange={(e) =>
                            update(i, { priority: e.target.value })
                          }
                        >
                          {["high", "normal", "low"].map((level) => (
                            <option key={level} value={level}>
                              {t(level)}
                            </option>
                          ))}
                        </select>
                      </label>
                      <button
                        type="button"
                        className="refresh-button"
                        onClick={() =>
                          setClients((old) => old.filter((_, j) => j !== i))
                        }
                      >
                        {t("Remove limit")}
                      </button>
                    </fieldset>
                  ))}
                  {status.clients_available ? (
                    <button
                      type="button"
                      className="refresh-button"
                      disabled={busy || clients.length >= 8}
                      onClick={() =>
                        setClients((old) => [
                          ...old,
                          {
                            mac:
                              client &&
                              client.zone === status.lan &&
                              !old.some((entry) => entry.mac === client.mac)
                                ? client.mac
                                : "",
                            up_kbit: 0,
                            down_kbit: 0,
                            priority: "normal",
                          },
                        ])
                      }
                    >
                      {t("Add client limit")}
                    </button>
                  ) : (
                    <p>{t("LAN classification unavailable.")}</p>
                  )}
                </>
              )}
              <button type="submit" className="primary-button" disabled={busy}>
                {t("Enable SQM")}
              </button>
            </form>
          )}
        </>
      )}
      <button
        type="button"
        className="refresh-button"
        disabled={busy}
        onClick={() => void change()}
      >
        {t("Refresh SQM")}
      </button>
      {!status && !message && <p role="status">{t("Loading…")}</p>}
      {message && <p role="alert">{t(message)}</p>}
    </section>
  );
}
