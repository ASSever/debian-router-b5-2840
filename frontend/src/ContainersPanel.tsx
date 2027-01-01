import { useEffect, useState } from "react";
import { requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import "./containersPanel.css";

type Status = {
  engine: string;
  socket_unit: string;
  socket: string;
  profile: string;
  portainer: string;
  docker_tcp: string;
};

const maxAge = 15000;
function useContainers() {
  const api = useApi();
  const [data, setData] = useState<Status>();
  const [last, setLast] = useState<number>();
  const [busy, setBusy] = useState(true);
  const [failed, setFailed] = useState(false);
  const [revision, setRevision] = useState(0);
  function refresh() {
    setLast(undefined);
    setRevision((n) => n + 1);
  }
  useEffect(() => {
    let poll: number, expiry: number, request: AbortController | undefined;
    function stop() {
      request?.abort();
      window.clearTimeout(poll);
      window.clearTimeout(expiry);
    }
    async function read() {
      if (document.hidden) return;
      const c = new AbortController();
      request = c;
      setBusy(true);
      const started = performance.now();
      try {
        const res = await requireOK(
          await api("/api/containers", { signal: c.signal, timeoutMs: 7000 }),
        );
        const s: Status = await res.json();
        if (c.signal.aborted) return;
        if (
          !s ||
          ![
            s.engine,
            s.socket_unit,
            s.socket,
            s.profile,
            s.portainer,
            s.docker_tcp,
          ].every((v) => typeof v === "string")
        )
          throw Error("Incomplete container status");
        window.clearTimeout(expiry);
        setData(s);
        setLast(started);
        setFailed(false);
        expiry = window.setTimeout(
          () => setLast(undefined),
          Math.max(0, maxAge - (performance.now() - started)),
        );
      } catch {
        if (!c.signal.aborted) {
          setFailed(true);
          setLast(undefined);
        }
      }
      if (!c.signal.aborted) {
        setBusy(false);
        poll = window.setTimeout(read, 10000);
      }
    }
    function resume() {
      stop();
      setLast(undefined);
      void read();
    }
    document.addEventListener("visibilitychange", resume);
    void read();
    return () => {
      stop();
      document.removeEventListener("visibilitychange", resume);
    };
  }, [api, revision]);
  function current() {
    return (
      !document.hidden &&
      last !== undefined &&
      performance.now() - last < maxAge
    );
  }
  return {
    data,
    last,
    busy,
    failed,
    current,
    refresh,
    expire: () => setLast(undefined),
  };
}

export default function ContainersPanel({
  workstation = false,
}: {
  workstation?: boolean;
}) {
  const { t } = useLocale();
  const { data, last, busy, failed, current, refresh, expire } =
    useContainers();
  const link =
    last !== undefined &&
    data?.engine === "active" &&
    data.socket_unit === "active" &&
    data.socket === "present" &&
    data.profile === "project" &&
    data.portainer === "local" &&
    data.docker_tcp === "absent";
  const state = (key: string) =>
    t(
      (
        {
          review: "Check manually",
          absent: "Not detected",
          present: "Present",
          local: "Local listener",
          project: "Matches installer",
          not_loaded: "Unit not found",
        } as Record<string, string>
      )[key] ?? key,
    );
  return (
    <section
      className={
        workstation ? "probe-panel containers-workspace" : "probe-panel"
      }
      aria-label="Docker"
    >
      <div className="dashboard-heading">
        <h2>Docker · Portainer</h2>
        <button
          type="button"
          data-container-refresh=""
          aria-label={t("Refresh container status")}
          disabled={busy}
          onClick={refresh}
        >
          {t("Refresh")}
        </button>
      </div>
      {failed ? (
        <p role="alert">{t("Service status unavailable. Retrying…")}</p>
      ) : !data ? (
        <p role="status">{t("Reading service state…")}</p>
      ) : null}
      {data && last === undefined && (
        <p role="status">{t("Last known state")}</p>
      )}
      {data && (
        <div className="probe-grid">
          <article data-engine={data.engine}>
            <strong>Docker Engine</strong>
            <dl>
              {[
                ["docker.service", data.engine],
                ["docker.socket", data.socket_unit],
                ["Unix socket", data.socket],
                ["TCP 2375 / 2376", data.docker_tcp],
                ["Network profile", data.profile],
              ].map(([k, v]) => (
                <div key={k}>
                  <dt>{t(k)}</dt>
                  <dd data-check={v}>{state(v)}</dd>
                </div>
              ))}
            </dl>
            <p>
              {t(
                "The installer leaves NAT and forwarding to the router. File checks cannot verify runtime overrides.",
              )}
            </p>
          </article>
          <article data-portainer={data.portainer}>
            <strong>Portainer CE · 9443</strong>
            <p data-check={data.portainer}>{state(data.portainer)}</p>
            {link ? (
              <>
                <h3>{t("Separate sign-in")}</h3>
                <p>
                  {t(
                    "On this device, forward the port over SSH. Replace user and router with your SSH account and address. Verify the Portainer certificate before signing in.",
                  )}
                </p>
                <code className="tunnel-example">
                  ssh -N -o ExitOnForwardFailure=yes -L
                  127.0.0.1:19443:127.0.0.1:9443 user@router
                </code>
                <p>
                  {t(
                    "Only this device can use the tunnel. Keep it open while working in Portainer.",
                  )}
                </p>
                <a
                  href="https://localhost:19443/"
                  target="_blank"
                  rel="noopener noreferrer"
                  referrerPolicy="no-referrer"
                  onClick={(event) => {
                    if (!current()) {
                      event.preventDefault();
                      expire();
                    }
                  }}
                  className="primary-button"
                >
                  {t("Open Portainer")} ↗
                </a>
              </>
            ) : (
              <p>
                {t(
                  "Current status required. Check Docker, the socket, the network profile and local ports.",
                )}
              </p>
            )}
          </article>
        </div>
      )}
    </section>
  );
}
