import { useEffect, useState } from "react";
import { requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";

type Status = {
  engine: string;
  socket_unit: string;
  socket: string;
  profile: string;
  portainer: string;
  docker_tcp: string;
};

export default function ContainersPanel() {
  const api = useApi();
  const { t } = useLocale();
  const [data, setData] = useState<Status>();
  const [stale, setStale] = useState(false);
  useEffect(() => {
    const c = new AbortController();
    let timer: number;
    async function read() {
      try {
        const res = await requireOK(
          await api("/api/containers", { signal: c.signal, timeoutMs: 7000 }),
        );
        const s: Status = await res.json();
        if (!c.signal.aborted) {
          setData(s);
          setStale(false);
        }
      } catch {
        if (!c.signal.aborted) setStale(true);
      }
      if (!c.signal.aborted) timer = window.setTimeout(read, 10000);
    }
    void read();
    return () => {
      c.abort();
      window.clearTimeout(timer);
    };
  }, [api]);

  const link =
    !stale &&
    data?.engine === "active" &&
    data.profile === "project" &&
    data.socket === "present" &&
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
    <section className="probe-panel" aria-label="Docker">
      <h2>Docker · Portainer</h2>
      <p>
        {t(
          "Read only. Installation and management require a separate administrator session.",
        )}
      </p>
      {stale ? (
        <p role="alert">{t("Service status unavailable. Retrying…")}</p>
      ) : !data ? (
        <p role="status">{t("Reading service state…")}</p>
      ) : null}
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
                  <dd>{state(v)}</dd>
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
            <p>{state(data.portainer)}</p>
            {link ? (
              <>
                <p>
                  {t(
                    "Forward local port 19443 over SSH to 127.0.0.1 port 9443 on the router. Verify the certificate before signing in.",
                  )}
                </p>
                <a
                  href="https://localhost:19443/"
                  target="_blank"
                  rel="noopener noreferrer"
                  referrerPolicy="no-referrer"
                >
                  {t("Open via SSH tunnel")}
                </a>
              </>
            ) : (
              <p>
                {t(
                  "The link requires a local Portainer listener and the project profile. Check ports 8000, 9000 and 9443 for conflicts.",
                )}
              </p>
            )}
          </article>
        </div>
      )}
    </section>
  );
}
