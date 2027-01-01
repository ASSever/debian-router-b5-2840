import { visibleInterval } from "./visibleInterval";
import { knownMessage, useLocale } from "./locale";
import { useApi } from "./auth";
import { useEffect, useRef, useState } from "react";
import { CheckReturn } from "./ConnectionChecks";
import {
  isIPProfile,
  wanProtocols,
  wanStates,
  type WanProfile,
} from "./wanProfile";
import {
  internetStates,
  wanStatusRefreshMs,
  wanStatusStaleMs,
  type InternetCheck,
  type InternetState,
} from "./wanStatus";

type Status = Pick<
  WanProfile,
  | "protocol"
  | "state"
  | "physical_device"
  | "effective_device"
  | "ipv4"
  | "ipv6"
> & {
  observed_at: string;
  carrier: boolean | null;
  speed_mbps: number | null;
  ipv4_scope: string;
  public_ipv4?: string;
  public_ipv4_status: string;
  internet: InternetState;
  dhcp_lease?: {
    server?: string;
    age_seconds?: number;
    remaining_seconds?: number;
  };
  session_seconds?: number;
  last_error?: string;
};

type Report = Status & {
  gateway?: string;
  resolver?: string;
  result: string;
  checks: { name: string; status: string }[];
};

const results: Record<string, string> = {
  online: "WAN checks passed",
  link_down: "WAN link is down",
  link_unknown: "WAN link state is unavailable",
  path_unknown: "The active WAN path could not be verified",
  no_address: "WAN has no usable IPv4 address",
  gateway_failed: "WAN gateway is missing or unreachable",
  dns_failed: "WAN DNS resolution failed",
  tcp_failed: "WAN TCP connection failed",
  https_failed: "WAN HTTPS check failed",
  pppoe_auth_failed: "PPPoE authentication failed",
  pppoe_no_peer: "PPPoE access concentrator did not respond",
  pppoe_disconnected: "PPPoE session disconnected",
};

const labels: Record<string, string> = {
  link: "Link",
  address: "IPv4 address",
  gateway: "Gateway",
  dns: "DNS",
  tcp: "External TCP connectivity",
  https: "HTTPS",
};

const outcomes: Record<string, string> = {
  ok: "Passed",
  failed: "Failed",
  unverified: "Unverified",
};

const scopes: Record<string, string> = {
  private: "Private IPv4",
  cgnat: "Shared IPv4 (CGNAT)",
  public: "Public interface IPv4",
  special: "Special-use IPv4",
  mixed: "Mixed IPv4 address scopes",
};

function validStatus(status: Status) {
  return (
    typeof status?.observed_at === "string" &&
    Number.isFinite(Date.parse(status.observed_at)) &&
    typeof status.physical_device === "string" &&
    [
      status.effective_device,
      status.public_ipv4,
      status.dhcp_lease?.server,
    ].every((v) => v === undefined || typeof v === "string") &&
    Object.hasOwn(wanProtocols, status.protocol) &&
    Object.hasOwn(wanStates, status.state) &&
    Object.hasOwn(internetStates, status.internet) &&
    (status.carrier === null || typeof status.carrier === "boolean") &&
    isIPProfile(status.ipv4) &&
    isIPProfile(status.ipv6)
  );
}

function pathKey(status: Status) {
  return JSON.stringify([
    status.physical_device,
    status.effective_device,
    status.carrier,
    status.protocol,
    status.state,
    status.ipv4,
    status.ipv6,
  ]);
}

export default function WANDiagnosticPanel({
  active,
  onChecked,
}: {
  active: boolean;
  onChecked: (check: InternetCheck) => void;
}) {
  const { t, language, measure } = useLocale();
  const api = useApi();
  const [snapshot, setSnapshot] = useState<{
    status: Status;
    received: number;
  }>();
  const [statusError, setStatusError] = useState(false);
  const [report, setReport] = useState<{ data: Report; received: number }>();
  const [message, setMessage] = useState("");
  const [running, setRunning] = useState(false);
  const [publicIPv4, setPublicIPv4] = useState(false);
  const [now, setNow] = useState(Date.now);
  const request = useRef<AbortController | null>(null);
  const [revision, retry] = useState(0);
  useEffect(
    () => () => {
      request.current?.abort();
    },
    [api, active],
  );

  useEffect(() => {
    if (!active) return;
    const controller = new AbortController();
    async function refresh() {
      setNow(Date.now());
      try {
        const response = await api("/api/network/wan/status", {
          signal: controller.signal,
          timeoutMs: 6_000,
        });
        if (!response.ok) throw new Error();
        const status: Status = await response.json();
        if (controller.signal.aborted) return;
        if (!validStatus(status)) throw new Error();
        const received = Date.now();
        setNow(received);
        setSnapshot((previous) =>
          previous &&
          Date.parse(previous.status.observed_at) >
            Date.parse(status.observed_at)
            ? previous
            : { status, received },
        );
        setStatusError(false);
      } catch {
        if (!controller.signal.aborted) setStatusError(true);
      }
    }
    void refresh();
    const stop = visibleInterval(() => void refresh(), wanStatusRefreshMs);
    return () => {
      controller.abort();
      stop();
    };
  }, [active, api, revision]);

  async function run() {
    if (request.current || !active) return;
    const controller = new AbortController();
    request.current = controller;
    setMessage("");
    setReport(undefined);
    setRunning(true);
    setPublicIPv4(false);
    try {
      const response = await api(
        "/api/network/wan/diagnostic" + (publicIPv4 ? "?public_ipv4=1" : ""),
        { method: "POST", signal: controller.signal, timeoutMs: 15_000 },
      );
      if (!response.ok) {
        const message =
          response.status === 401 || response.status === 403
            ? "Sign in with an active administrator account to run WAN diagnostics."
            : response.status === 409
              ? "A WAN check is already running. Try again when it finishes."
              : "WAN diagnostics are unavailable.";
        throw new Error(message);
      }
      const data: Report = await response.json();
      if (controller.signal.aborted) return;
      if (
        !validStatus(data) ||
        !Object.hasOwn(results, data.result) ||
        !Array.isArray(data.checks) ||
        !data.checks.every(
          (c) =>
            c &&
            Object.hasOwn(labels, c.name) &&
            Object.hasOwn(outcomes, c.status),
        ) ||
        ![data.gateway, data.resolver].every(
          (v) => v === undefined || typeof v === "string",
        )
      )
        throw new Error();
      const received = Date.now();
      setNow(received);
      setReport({ data, received });
      onChecked({
        status: data.internet,
        checkedAt: new Date(received),
        publicIPv4: publicIPv4 ? data.public_ipv4 : undefined,
      });
    } catch (error) {
      if (!controller.signal.aborted)
        setMessage(knownMessage(error, "WAN diagnostics are unavailable."));
    } finally {
      if (request.current === controller) {
        request.current = null;
        setRunning(false);
      }
    }
  }

  const status = snapshot?.status;
  const snapshotStale =
    snapshot && (statusError || now - snapshot.received >= wanStatusStaleMs);
  const result = report?.data;
  // Only an observation at least as recent as the report can supersede it.
  const reportStale =
    report &&
    (snapshotStale ||
      now - report.received >= wanStatusStaleMs ||
      (status &&
        Date.parse(status.observed_at) >= Date.parse(report.data.observed_at) &&
        pathKey(status) !== pathKey(report.data)));
  const internet =
    !snapshotStale &&
    status?.internet === "down" &&
    (!result ||
      reportStale ||
      Date.parse(status.observed_at) > Date.parse(result.observed_at))
      ? "down"
      : result && !reportStale
        ? result.internet
        : "unknown";
  const unknown = t("Unknown");
  const seconds = (value?: number) =>
    value === undefined ? unknown : measure(value, "s");
  const list = (values: string[]) => values.join(", ") || t("None");
  const when = (value: string) => (
    <time dateTime={value}>{new Date(value).toLocaleTimeString(language)}</time>
  );
  const lastError = (!reportStale && result?.last_error) || status?.last_error;
  return (
    <section aria-label={t("WAN status and diagnostics")}>
      <div id="wan-observation" className="check-view" tabIndex={-1}>
        <h3>{t("WAN status and diagnostics")}</h3>
        <p className="check-hint">
          {t(
            "The router reads its WAN interface every 30 seconds. A link alone does not confirm internet access.",
          )}
        </p>
        <div aria-live="polite">
          <p>
            <strong>{t(internetStates[internet])}</strong>
          </p>
          {statusError && <p role="alert">{t("WAN status is unavailable.")}</p>}
          {!status && !statusError && <p>{t("Reading WAN status…")}</p>}
          {status && (
            <>
              <p>
                {t(snapshotStale ? "Stale WAN status" : "Status observed")}
                {" · "}
                {when(status.observed_at)}
              </p>
              <dl className="dashboard-resources">
                <div>
                  <dt>{t("WAN carrier")}</dt>
                  <dd>
                    {t(
                      status.carrier === true
                        ? "Link detected"
                        : status.carrier === false
                          ? "No link"
                          : "Link unknown",
                    )}
                    {status.speed_mbps != null &&
                      ` · ${measure(status.speed_mbps, "Mbps")}`}
                  </dd>
                </div>
                <div>
                  <dt>{t("WAN mode")}</dt>
                  <dd>
                    {t(wanProtocols[status.protocol])} ·{" "}
                    {t(wanStates[status.state])}
                  </dd>
                </div>
                <div>
                  <dt>{t("Interface")}</dt>
                  <dd>
                    {status.physical_device}
                    {status.effective_device &&
                      status.effective_device !== status.physical_device &&
                      ` → ${status.effective_device}`}
                  </dd>
                </div>
                <div>
                  <dt>WAN IPv4</dt>
                  <dd>
                    {list(status.ipv4.addresses)} ·{" "}
                    {t(scopes[status.ipv4_scope] ?? "Unknown")}
                  </dd>
                </div>
                <div>
                  <dt>WAN IPv6</dt>
                  <dd>{list(status.ipv6.addresses)}</dd>
                </div>
                <div>
                  <dt>{t("Gateway")}</dt>
                  <dd>
                    {list([...status.ipv4.gateways, ...status.ipv6.gateways])}
                  </dd>
                </div>
                <div>
                  <dt>{t("DNS")}</dt>
                  <dd>{list([...status.ipv4.dns, ...status.ipv6.dns])}</dd>
                </div>
                <div>
                  <dt>{t("Observed public IPv4")}</dt>
                  <dd>
                    {result && !reportStale && result.public_ipv4
                      ? result.public_ipv4
                      : result &&
                          !reportStale &&
                          result.public_ipv4_status === "failed"
                        ? t("Public IPv4 lookup failed")
                        : unknown}
                  </dd>
                </div>
                {status.dhcp_lease && (
                  <div>
                    <dt>{t("DHCP lease")}</dt>
                    <dd>{status.dhcp_lease.server || unknown}</dd>
                    <dt>{t("Lease age")}</dt>
                    <dd>{seconds(status.dhcp_lease.age_seconds)}</dd>
                    <dt>{t("Lease remaining")}</dt>
                    <dd>{seconds(status.dhcp_lease.remaining_seconds)}</dd>
                  </div>
                )}
                {status.protocol === "pppoe" && (
                  <div>
                    <dt>{t("PPPoE session duration")}</dt>
                    <dd>{seconds(status.session_seconds)}</dd>
                  </div>
                )}
                {lastError && (
                  <div>
                    <dt>{t("Last WAN error")}</dt>
                    <dd>{t(results[lastError] ?? "Unverified")}</dd>
                  </div>
                )}
              </dl>
            </>
          )}
        </div>
        {statusError && (
          <button
            className="refresh-button"
            type="button"
            onClick={() => retry((n) => n + 1)}
          >
            {t("Refresh WAN observation")}
          </button>
        )}
        <CheckReturn />
      </div>
      <div className="check-view" id="wan-test" tabIndex={-1}>
        <h3>{t("Manual WAN check")}</h3>
        <p className="check-hint">
          {t("IPv4 diagnostic traffic uses the active WAN interface.")}{" "}
          {t(
            "This checks the router’s path. Client connectivity must be checked separately.",
          )}
        </p>
        <label>
          <input
            type="checkbox"
            checked={publicIPv4}
            onChange={(event) => setPublicIPv4(event.target.checked)}
            disabled={running}
          />{" "}
          {t("Look up the public IPv4 for this check")}
        </label>
        <p>
          {t(
            "The optional public IPv4 lookup sends a request to Cloudflare, which can see your public address.",
          )}
        </p>
        <button
          className="refresh-button"
          type="button"
          disabled={running}
          onClick={() => void run()}
        >
          {running ? t("Checking WAN…") : t("Run WAN diagnostics")}
        </button>
        <div aria-live="polite">
          {message && <p role="alert">{t(message)}</p>}
          {result && (
            <>
              <div
                className="wan-outcome"
                data-outcome={
                  reportStale
                    ? "stale"
                    : result.internet === "down"
                      ? "failed"
                      : result.internet === "up"
                        ? "ok"
                        : "unknown"
                }
              >
                <strong>
                  {t(results[result.result] ?? "WAN checks finished")}
                </strong>
                {" · "}
                {when(result.observed_at)}
                {reportStale && ` · ${t("Stale diagnostic result")}`}
                {!reportStale && result.result === "dns_failed" && (
                  <p>
                    {t(
                      "Check the listed resolvers. A DNS failure alone does not establish a link failure.",
                    )}
                  </p>
                )}
              </div>
              <table className="ui-table" aria-label={t("WAN diagnostics")}>
                <thead>
                  <tr>
                    <th scope="col">{t("Check")}</th>
                    <th scope="col">{t("Result")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.checks.map(({ name, status }) => (
                    <tr key={name}>
                      <th scope="row" data-label={t("Check")}>
                        {t(labels[name] ?? "Unverified")}
                        {name === "gateway" &&
                          result.gateway &&
                          ` (${result.gateway})`}
                        {name === "dns" &&
                          result.resolver &&
                          ` (${result.resolver})`}
                      </th>
                      <td data-label={t("Result")}>
                        {t(outcomes[status] ?? "Unverified")}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </div>
        <CheckReturn />
      </div>
    </section>
  );
}
