import { useCallback, useContext, useState } from "react";
import { jsonBody } from "./api";
import { useApi } from "./auth";
import { different, useUnsaved } from "./drafts";
import { DeviceOriginContext } from "./deviceOriginContext";
import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";
import PanelReadNotice from "./PanelReadNotice";
import { usePanelRead } from "./usePanelRead";
import {
  checkedStatus,
  clientMAC,
  validProfile,
  trafficSample,
  type Client,
  type Status,
  type Profile,
} from "./sqm";
import "./sqm.css";

const endpoint = "/api/network/sqm";
const empty = {
  mode: "",
  up: "",
  down: "",
  overhead: "",
  clients: [] as Client[],
};

function Sample({ device, lan }: { device: string; lan: boolean }) {
  const { t, measure, language } = useLocale();
  const [started, setStarted] = useState(false);
  const [sample, setSample] = useState<ReturnType<typeof trafficSample>>(null);
  const receive = useCallback(
    (history: Parameters<typeof trafficSample>[0]) => {
      setSample(trafficSample(history, device, lan));
    },
    [device, lan],
  );
  const read = usePanelRead("/api/dashboard", receive, {
    paused: !started,
    timeoutMs: 8000,
  });
  return (
    <section className="sqm-sample" aria-label={t("Measured traffic")}>
      <div>
        <h4>
          {t("Measured traffic")} · <bdi>{device}</bdi>
        </h4>
        <p>
          {t(
            "Last monitoring sample for this interface. The link capacity is unknown.",
          )}
        </p>
      </div>
      {!started ? (
        <button
          className="refresh-button"
          type="button"
          onClick={() => setStarted(true)}
        >
          {t("Read traffic sample")}
        </button>
      ) : (
        <PanelReadNotice
          read={read}
          loading="Loading…"
          failure="Traffic sample unavailable."
          refresh="Read traffic sample"
          stale={false}
        />
      )}
      {started && !read.loading && !read.error && (
        <p role="status" className="sqm-rates">
          {sample ? (
            <>
              <time dateTime={sample.at}>
                {new Date(sample.at).toLocaleString(language)}
              </time>
              <span>
                {t("Upload")} {measure(sample.up, "kbit/s")}
              </span>
              <span>
                {t("Download")} {measure(sample.down, "kbit/s")}
              </span>
            </>
          ) : (
            t("Traffic sample unavailable.")
          )}
        </p>
      )}
    </section>
  );
}

export default function SQMPanel() {
  const api = useApi();
  const { t, measure } = useLocale();
  const client = useContext(DeviceOriginContext);
  const { blocked } = useNetworkTransaction();
  const [status, setStatus] = useState<Status>();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState("");
  const [feedback, setFeedback] = useState("");
  const [draft, setDraft] = useState<{
    revision: string;
    values: typeof empty;
  }>();
  const receive = useCallback((data: Status) => {
    setStatus(checkedStatus(data));
    setFailure("");
    setFeedback("");
  }, []);
  const read = usePanelRead(endpoint, receive, { timeoutMs: 10000 });
  const values = draft?.values ?? empty;
  const { mode, up, down, overhead, clients } = values;
  const p = status?.profile;
  const stale = !!draft && draft.revision !== status?.revision;
  const current = !!status && !busy && !read.blocked && !read.error && !failure;
  const supported =
    !!status &&
    (!mode || (mode === "cake" ? status.cake : status.fq_codel)) &&
    (!clients.length || status.clients_available);
  const canEnable =
    current && !blocked && !p && !stale && !!status?.available && supported;
  const draftClients = clients.length > 0;
  const onLAN = !!p?.clients || (!p && draftClients);
  const device = onLAN ? status?.lan : status?.device;
  const peak = status?.peak_cpu_percent;
  useUnsaved(!!draft);
  function edit(patch: Partial<typeof empty>) {
    if (!status || stale || busy) return;
    const updated = { ...values, ...patch };
    setFeedback("");
    setDraft(
      different(updated, empty)
        ? { revision: status.revision, values: updated }
        : undefined,
    );
  }
  function update(i: number, value: Partial<Client>) {
    edit({
      clients: clients.map((row, j) => (i === j ? { ...row, ...value } : row)),
    });
  }
  function invalidMAC(c: Client, index: number) {
    return (
      c.mac !== "" &&
      (!clientMAC(c.mac) ||
        clients.some((other, i) => i !== index && c.mac === other.mac))
    );
  }
  async function change(profile: Profile | null) {
    if (
      !status ||
      !current ||
      (profile ? !canEnable || !validProfile(profile) : !p || !!draft)
    )
      return;
    setBusy(true);
    setFeedback("");
    try {
      const result = await api(endpoint, {
        timeoutMs: 20000,
        method: "PUT",
        ...jsonBody({ revision: status.revision, profile }),
      });
      if (!result.ok) {
        setFailure(
          result.status === 409
            ? "SQM changed or the queue is busy. Refresh first."
            : result.status === 400
              ? "Check the SQM settings and capabilities."
              : "SQM result unknown. Read the queue again before making changes.",
        );
        return;
      }
      // The agent reads back both directions before returning the new status.
      const next = checkedStatus(await result.json());
      if (next.active !== !!profile || different(next.profile ?? null, profile))
        throw new Error();
      setStatus(next);
      setDraft(undefined);
      setFeedback(
        profile
          ? "The router confirmed the SQM limits."
          : "The router confirmed SQM is off.",
      );
    } catch {
      setFailure(
        "SQM result unknown. Read the queue again before making changes.",
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="static-wan-card sqm-workspace" aria-label="SQM">
      <div className="wan-heading">
        <h3>SQM · {t("Queue management")}</h3>
        <PanelReadNotice
          read={read}
          loading="Loading…"
          failure="SQM status unavailable."
          refresh="Refresh SQM"
          busy={busy}
          stale={!!status}
        />
      </div>
      {busy && <p role="status">{t("Applying SQM…")}</p>}
      {failure && <p role="alert">{t(failure)}</p>}
      {feedback && <p role="status">{t(feedback)}</p>}
      {status && !read.denied && (
        <>
          <dl className="sqm-facts">
            <div>
              <dt>{t("Queue status")}</dt>
              <dd>
                {t(
                  read.error || failure || read.loading
                    ? "Unknown"
                    : p
                      ? status.active
                        ? "SQM active"
                        : "Check queue ownership"
                      : status.available
                        ? "Disabled"
                        : "Unavailable",
                )}
              </dd>
            </div>
            <div>
              <dt>{onLAN ? "LAN" : "WAN"}</dt>
              <dd>{device ?? t("Unavailable")}</dd>
            </div>
            <div>
              <dt>{t("Busiest CPU core (250 ms)")}</dt>
              <dd>{peak == null ? "—" : peak + "%"}</dd>
            </div>
            <div>
              <dt>{t("Revision")}</dt>
              <dd>
                <code>{status.revision.slice(0, 12)}</code>
              </dd>
            </div>
          </dl>
          {peak != null && peak >= 90 && (
            <p role="alert">
              {t(
                "High CPU load may limit throughput. Measure again under load.",
              )}
            </p>
          )}
          {device && (
            <Sample
              key={device + onLAN + status.revision}
              device={device}
              lan={onLAN}
            />
          )}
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
          {p && (
            <section className="sqm-profile">
              <h4>
                {t("Configured limits")} ·{" "}
                {p.mode === "cake" ? "CAKE" : "HTB + fq_codel"}
              </h4>
              <div className="sqm-rates">
                <span>
                  {t("Upload")} {measure(p.up_kbit, "kbit/s")}
                </span>
                <span>
                  {t("Download")} {measure(p.down_kbit, "kbit/s")}
                </span>
                <span>
                  {t("Overhead (bytes per packet)")} {p.overhead}
                </span>
              </div>
              {p.clients?.map((c) => (
                <div key={c.mac} className="sqm-rates">
                  <code>{c.mac}</code>
                  <span>
                    {t("Upload")} {measure(c.up_kbit, "kbit/s")}
                  </span>
                  <span>
                    {t("Download")} {measure(c.down_kbit, "kbit/s")}
                  </span>
                  <span>
                    {t("Priority")} · {t(c.priority)}
                  </span>
                </div>
              ))}
              <button
                type="button"
                className="refresh-button"
                disabled={!current || !!draft}
                onClick={() => void change(null)}
              >
                {t("Disable SQM")}
              </button>
            </section>
          )}
          {!p && !status.available && (
            <p>{t("SQM unavailable or another queue is configured.")}</p>
          )}
          {stale && (
            <p role="alert">
              {t(
                "The queue changed. Discard this draft before editing the new revision.",
              )}
            </p>
          )}
          {!stale && !!draft && !supported && (
            <p role="alert">{t("Check the SQM settings and capabilities.")}</p>
          )}
          {!p && blocked && (
            <p>{t("Check the network operation before enabling SQM.")}</p>
          )}
          {((status.available && !p) || draft) && (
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
              <h4>{t("Queue limits")}</h4>
              <p>
                {t(
                  "256–2,500,000 kbit/s per direction. Overhead from 0 to 128 bytes.",
                )}
              </p>
              <fieldset
                className="static-wan-fields"
                disabled={busy || stale || !!p || !status.available}
              >
                <label className="static-wan-field">
                  {t("Queue discipline")}
                  <select
                    required
                    value={mode}
                    onChange={(e) => edit({ mode: e.target.value })}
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
                    onChange={(e) => edit({ up: e.target.value })}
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
                    onChange={(e) => edit({ down: e.target.value })}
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
                    onChange={(e) => edit({ overhead: e.target.value })}
                  />
                </label>
              </fieldset>
              {mode === "fq_codel" && (
                <>
                  <p>
                    {t(
                      "Up to 8 clients. Each limit starts at 128 kbit/s and cannot exceed its direction’s total.",
                    )}
                  </p>
                  {clients.some(invalidMAC) && (
                    <p role="alert">
                      {t("Use a unique, nonzero unicast MAC for each client.")}
                    </p>
                  )}
                  {clients.map((client, i) => (
                    <fieldset
                      key={i}
                      className="static-wan-fields"
                      disabled={busy || stale || !!p || !status.available}
                    >
                      <legend>
                        {t("Client limits")} {i + 1}
                      </legend>
                      <label className="static-wan-field">
                        MAC
                        <input
                          required
                          value={client.mac}
                          aria-invalid={invalidMAC(client, i)}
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
                          edit({ clients: clients.filter((_, j) => j !== i) })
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
                      disabled={
                        busy ||
                        stale ||
                        !!p ||
                        !status.available ||
                        clients.length >= 8
                      }
                      onClick={() =>
                        edit({
                          clients: [
                            ...clients,
                            {
                              mac:
                                client &&
                                client.zone === status.lan &&
                                !clients.some(
                                  (entry) => entry.mac === client.mac,
                                )
                                  ? client.mac
                                  : "",
                              up_kbit: 0,
                              down_kbit: 0,
                              priority: "normal",
                            },
                          ],
                        })
                      }
                    >
                      {t("Add client limit")}
                    </button>
                  ) : (
                    <p>{t("LAN classification unavailable.")}</p>
                  )}
                </>
              )}
              <p>
                {t("Applies immediately. Disable SQM to remove these limits.")}
              </p>
              <button
                type="submit"
                className="primary-button"
                disabled={!canEnable || clients.some(invalidMAC)}
              >
                {t("Enable SQM")}
              </button>
            </form>
          )}
          {draft && (
            <button
              className="refresh-button"
              type="button"
              disabled={busy}
              onClick={() => setDraft(undefined)}
            >
              {t("Discard SQM draft")}
            </button>
          )}
        </>
      )}
    </section>
  );
}
