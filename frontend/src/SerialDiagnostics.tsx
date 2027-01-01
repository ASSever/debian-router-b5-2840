import { useEffect, useRef, useState } from "react";
import { CheckReturn, ReceivedAt } from "./ConnectionChecks";
import { useApi } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";

const url = "/api/diagnostics/rs232";
type Port = { name: string; state: string };
const outcomes: Record<string, string> = {
  matched: "All four bytes matched.",
  timeout: "No complete reply within one second.",
  mismatch: "Reply did not match.",
  busy: "Port unavailable or check rate exceeded. Refresh the list and try later.",
  cancelled: "Check cancelled. The frame may already have been sent.",
  unavailable: "Serial check unavailable. Verify the port before trying again.",
};

export default function SerialDiagnostics() {
  const api = useApi();
  const { t } = useLocale();
  const [ports, setPorts] = useState<Port[]>();
  const [observed, observe] = useState<Date>();
  const [completed, complete] = useState<Date>();
  const [revision, refresh] = useState(0);
  const [selected, select] = useState("");
  const [confirmed, confirm] = useState(false);
  const [notice, show] = useState("");
  const [busy, setBusy] = useState(false);
  const current = useRef<AbortController | null>(null);
  useEffect(() => {
    const c = new AbortController();
    void api(url, { signal: c.signal, retryRead: true })
      .then(requireOK)
      .then(async (r) => {
        const data = await r.json();
        // An empty inventory is encoded as {} (ports has omitempty).
        if (
          !data ||
          typeof data !== "object" ||
          Array.isArray(data) ||
          (data.ports === undefined
            ? Object.keys(data).length > 0
            : !Array.isArray(data.ports) ||
              !data.ports.every(
                (p: Port) =>
                  p &&
                  typeof p.name === "string" &&
                  /^ttyS[0-9]{1,3}$/.test(p.name) &&
                  ["ready", "busy", "inventory"].includes(p.state),
              ))
        )
          throw new Error();
        if (!c.signal.aborted) {
          setPorts(data.ports ?? []);
          observe(new Date());
        }
      })
      .catch(() => {
        if (!c.signal.aborted) show("Unable to read serial ports.");
      });
    return () => {
      c.abort();
      current.current?.abort();
      current.current = null;
    };
  }, [api, revision]);
  function reset(port = "") {
    complete(undefined);
    select(port);
    confirm(false);
    show("");
  }
  const ready = ports?.filter((p) => p.state === "ready") ?? [];
  async function run() {
    if (
      current.current ||
      !confirmed ||
      !ready.some((p) => p.name === selected)
    )
      return;
    const c = new AbortController();
    current.current = c;
    confirm(false);
    complete(undefined);
    setBusy(true);
    show("Checking loopback…");
    let outcome = "unavailable";
    try {
      const r = await api(url, {
        method: "POST",
        signal: c.signal,
        timeoutMs: 5000,
        ...jsonBody({ port: selected, confirmed: true }),
      });
      const data = await r.json();
      if (r.ok && data.result === "matched") outcome = "matched";
      else if (
        !r.ok &&
        ["timeout", "busy", "mismatch", "cancelled"].includes(data.error)
      )
        outcome = data.error;
    } catch {
      /* Never render backend errors. */
    } finally {
      if (current.current === c) {
        current.current = null;
        complete(new Date());
        setBusy(false);
        show(outcomes[c.signal.aborted ? "cancelled" : outcome]);
      }
    }
  }
  return (
    <section
      className="probe-panel check-view"
      tabIndex={-1}
      id="serial-tools"
      aria-label={t("Serial ports (RS232)")}
    >
      <h2>{t("Serial ports (RS232)")}</h2>
      <p className="check-hint">
        {t(
          "The router lists local UARTs. Reading the list does not open a port or test the cable.",
        )}
      </p>
      {ports && observed && <ReceivedAt time={observed} />}
      {ports === undefined && !notice && <p>{t("Reading service state…")}</p>}
      {ports &&
        (ports.length ? (
          <ul>
            {ports.map((p) => (
              <li key={p.name}>
                <strong>{p.name}</strong> ·{" "}
                {t(
                  p.state === "ready"
                    ? "Available for loopback"
                    : p.state === "busy"
                      ? "Busy or reserved"
                      : "Inventory only",
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p>{t("No hardware UARTs detected.")}</p>
        ))}
      <button
        type="button"
        disabled={busy}
        onClick={() => {
          reset();
          setPorts(undefined);
          refresh((n) => n + 1);
        }}
      >
        {t("Refresh ports")}
      </button>
      {ready.length > 0 && (
        <fieldset>
          <legend>{t("External loopback")}</legend>
          <p>
            {t(
              "Verify the connector and RS232 mode first. Opening a port may change control lines. One fixed 4-byte frame, 9600 8N1, no flow control, one second.",
            )}
          </p>
          <label>
            {t("Select a UART")}
            <select
              disabled={busy}
              value={selected}
              onChange={(e) => reset(e.target.value)}
            >
              <option value="">—</option>
              {ready.map((p) => (
                <option key={p.name}>{p.name}</option>
              ))}
            </select>
          </label>
          <label className="serial-consent">
            <input
              type="checkbox"
              checked={confirmed}
              disabled={!selected || busy}
              onChange={(e) => confirm(e.target.checked)}
            />
            {t(
              "I verified the selected port has only a safe external loopback attached.",
            )}
          </label>
          <div className="dashboard-actions">
            <button
              className="primary-button"
              type="button"
              disabled={busy || !selected || !confirmed}
              onClick={() => void run()}
            >
              {t("Test loopback")}
            </button>
            {busy && (
              <button type="button" onClick={() => current.current?.abort()}>
                {t("Cancel")}
              </button>
            )}
          </div>
        </fieldset>
      )}
      <p role="status">{notice && t(notice)}</p>
      {completed && <ReceivedAt time={completed} />}
      <CheckReturn />
    </section>
  );
}
