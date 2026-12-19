import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type Profile = {
  mode: string;
  up_kbit: number;
  down_kbit: number;
  overhead: number;
};
type Status = {
  device: string;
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
  const [status, setStatus] = useState<Status>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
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
  const peak = status?.peak_cpu_percent;
  return (
    <section className="static-wan-card" aria-label="SQM">
      <h3>SQM · {status?.device ?? "WAN"}</h3>
      <p>
        {t(
          "Measure the link before shaping. SQM limits bandwidth and stops on agent restart.",
        )}
      </p>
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
                    <option disabled={!status.cake} value="cake">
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
