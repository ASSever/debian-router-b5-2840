import { useEffect, useRef, useState } from "react";
import { useApi } from "./auth";
import { jsonBody, requireOK } from "./api";
import { useLocale } from "./locale";

const url = "/api/diagnostics/lab";
export default function MeasurementLab({
  variant,
}: {
  variant?: "lab" | "pcap";
}) {
  const api = useApi(),
    { t } = useLocale();
  const [enabled, setEnabled] = useState<boolean>();
  const [attempt, retry] = useState(0);
  const [mode, setMode] = useState(variant === "pcap" ? "capture" : "tcp"),
    [address, setAddress] = useState("127.0.0.1");
  const [reverse, setReverse] = useState(false),
    [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState(""),
    [bytes, setBytes] = useState(0),
    [speed, setSpeed] = useState(0);
  const job = useRef<AbortController | null>(null);
  const capture = mode === "capture";
  useEffect(() => {
    const c = new AbortController();
    void api(url, { signal: c.signal })
      .then(requireOK)
      .then(async (r) => {
        const state = await r.json();
        if (typeof state?.enabled !== "boolean") throw Error();
        if (!c.signal.aborted) setEnabled(state.enabled);
      })
      .catch(() => {
        if (!c.signal.aborted)
          setNotice("Lab unavailable. Reload to check again.");
      });
    function hide() {
      if (document.hidden) cancel();
    }
    document.addEventListener("visibilitychange", hide);
    return () => {
      document.removeEventListener("visibilitychange", hide);
      c.abort();
      job.current?.abort();
      job.current = null;
    };
  }, [api, attempt]);
  useEffect(() => {
    if (!bytes) return;
    const timer = setTimeout(() => {
      setBytes(0);
      setNotice("Capture expired.");
    }, 30000);
    return () => clearTimeout(timer);
  }, [bytes]);
  function reset() {
    setBytes(0);
    setSpeed(0);
    setNotice("");
  }
  function cancel() {
    if (!job.current) return;
    job.current.abort();
    job.current = null;
    setBusy(false);
    setNotice("Measurement canceled.");
  }
  async function execute(form?: HTMLFormElement) {
    if (job.current) return;
    const c = new AbortController();
    job.current = c;
    setBusy(true);
    reset();
    try {
      if (!form) {
        const r = await api("/api/diagnostics/pcap", {
          method: "POST",
          signal: c.signal,
        });
        if (c.signal.aborted) return;
        if (!r.ok) {
          setNotice("Capture expired.");
          return;
        }
        const file = await r.blob();
        if (c.signal.aborted || job.current !== c) return;
        if (
          file.type !== "application/vnd.tcpdump.pcap" ||
          file.size !== bytes ||
          bytes < 24 ||
          bytes > 920
        ) {
          setNotice("Capture expired.");
          return;
        }
        const a = document.createElement("a");
        a.href = URL.createObjectURL(file);
        a.download = "router-loopback.pcap";
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 1000);
        setNotice("Capture downloaded. Delete the local copy after use.");
        return;
      }
      const body = jsonBody({
        operation: capture ? "capture" : "iperf",
        address,
        interface: "lo",
        protocol: capture ? "udp" : mode,
        reverse: !capture && reverse,
        confirm: true,
        password: capture ? new FormData(form).get("confirmation") : undefined,
      });
      const input = form.querySelector("input");
      if (input) input.value = "";
      const r = await api(url, {
        method: "POST",
        ...body,
        signal: c.signal,
        timeoutMs: 10000,
      });
      if (c.signal.aborted) return;
      if (!r.ok) {
        setNotice(
          r.status === 403
            ? "Confirmation failed."
            : r.status === 429 || r.status === 409
              ? "Another check is running or the rate limit was reached."
              : "Lab unavailable. Reload to check again.",
        );
        return;
      }
      const result = await r.json();
      if (c.signal.aborted || job.current !== c) return;
      if (capture) {
        if (
          !Number.isInteger(result.size) ||
          result.size < 24 ||
          result.size > 920
        )
          throw Error();
        setBytes(result.size);
      } else {
        if (!Number.isFinite(result.bps) || result.bps <= 0) throw Error();
        setSpeed(result.bps);
      }
    } catch {
      if (!c.signal.aborted)
        setNotice("Lab unavailable. Reload to check again.");
    } finally {
      if (job.current === c) {
        job.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <section
      className="probe-panel check-view"
      data-lab=""
      aria-label={t("Isolated measurements")}
    >
      <h2>
        {variant === "pcap" ? "PCAP · UDP 51299" : t("Isolated measurements")}
      </h2>
      <p>
        {t(
          "Only isolated loopback (lo). This measures the local stack and adds CPU load. It does not measure internet speed.",
        )}
      </p>
      {!notice && enabled !== true && (
        <p role="status">
          {t(
            enabled === false
              ? "The optional lab is off. Start it locally and reload."
              : "Loading…",
          )}
        </p>
      )}
      {enabled !== true && (notice || enabled === false) && (
        <button
          type="button"
          onClick={() => {
            reset();
            setEnabled(undefined);
            retry((n) => n + 1);
          }}
        >
          {t("Retry")}
        </button>
      )}
      {enabled && (
        <form
          className="probe-grid"
          onSubmit={(e) => {
            e.preventDefault();
            void execute(e.currentTarget);
          }}
        >
          <article>
            {variant !== "pcap" && (
              <label>
                {t("Operation")}
                <select
                  name="lab-mode"
                  value={mode}
                  disabled={busy}
                  onChange={(e) => {
                    reset();
                    setMode(e.target.value);
                  }}
                >
                  <option value="tcp">iPerf3 TCP</option>
                  <option value="udp">iPerf3 UDP</option>
                  {!variant && (
                    <option value="capture">PCAP · UDP 51299</option>
                  )}
                </select>
              </label>
            )}
            <label>
              {t("Test address")}
              <select
                name="lab-address"
                value={address}
                disabled={busy}
                onChange={(e) => {
                  reset();
                  setAddress(e.target.value);
                }}
              >
                <option>127.0.0.1</option>
                <option>::1</option>
              </select>
            </label>
            {!capture && (
              <label>
                {t("Direction")}
                <select
                  name="lab-direction"
                  disabled={busy}
                  value={String(reverse)}
                  onChange={(e) => {
                    reset();
                    setReverse(e.target.value === "true");
                  }}
                >
                  <option value="false">{t("Client to server")}</option>
                  <option value="true">{t("Server to client")}</option>
                </select>
              </label>
            )}
          </article>
          <article>
            {capture ? (
              <>
                <p>
                  {t(
                    "Eight synthetic packets, up to 920 bytes. Private download once within 30 seconds. Do not share the file.",
                  )}
                </p>
                <label>
                  {t("Administrator password")}
                  <input
                    type="password"
                    autoComplete="off"
                    name="confirmation"
                    disabled={busy}
                    required
                  />
                </label>
              </>
            ) : (
              <p>
                {t(
                  "One temporary server on port 5201. Target 2 Mbit/s for 2 seconds. Result is receiver throughput.",
                )}
              </p>
            )}
            {busy ? (
              <button
                type="button"
                key="stop"
                data-lab-stop=""
                onClick={cancel}
              >
                {t("Cancel")}
              </button>
            ) : (
              <button key="start" data-lab-run="" type="submit">
                {t(capture ? "Confirm capture" : "Start test")}
              </button>
            )}
          </article>
        </form>
      )}
      <div role="status">
        {notice && t(notice)}
        {speed > 0 && (
          <output data-lab-speed="">{(speed / 1e6).toFixed(3)} Mbit/s</output>
        )}
        {bytes > 0 && (
          <button type="button" onClick={() => void execute()}>
            {t("Download PCAP")} · {bytes} B
          </button>
        )}
      </div>
    </section>
  );
}
