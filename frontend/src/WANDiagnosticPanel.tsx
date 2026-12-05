import { knownMessage, useLocale } from "./locale";
import { useApi } from "./auth";
import { useState } from "react";

type Report = {
  interface: string;
  address?: string;
  gateway?: string;
  resolver?: string;
  result: string;
  checks: { name: string; status: string }[];
};

const results: Record<string, string> = {
  online: "WAN checks passed",
  link_down: "WAN link is down",
  link_unknown: "WAN link state is unavailable",
  no_address: "WAN has no usable IPv4 address",
  gateway_failed: "WAN gateway is missing or unreachable",
  gateway_unverified: "WAN gateway could not be verified",
  dns_failed: "WAN DNS resolution failed",
  external_failed: "External connectivity checks failed",
};

const labels: Record<string, string> = {
  link: "Link",
  address: "IPv4 address",
  gateway: "Gateway",
  dns: "DNS",
  external: "External TCP connectivity",
};

const outcomes: Record<string, string> = {
  ok: "Passed",
  failed: "Failed",
  unverified: "Unverified",
};

export type InternetCheck = { status: string; checkedAt: Date };

export default function WANDiagnosticPanel({
  onChecked,
}: {
  onChecked: (check: InternetCheck) => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [report, setReport] = useState<Report>();
  const [message, setMessage] = useState("");
  const [running, setRunning] = useState(false);

  async function run() {
    setReport(undefined);
    setMessage("");
    setRunning(true);
    try {
      const response = await api("/api/network/wan/diagnostic", {
        method: "POST",
        timeoutMs: 15_000,
      });
      if (!response.ok) {
        const message =
          response.status === 401 || response.status === 403
            ? "Sign in with an active administrator account to run WAN diagnostics."
            : response.status === 409
              ? "A WAN check is already running. Try again when it finishes."
              : "WAN diagnostics are unavailable.";
        throw new Error(message);
      }
      const report: Report = await response.json();
      setReport(report);
      onChecked({
        status:
          report.checks.find(({ name }) => name === "external")?.status ??
          "unverified",
        checkedAt: new Date(),
      });
    } catch (error) {
      setMessage(knownMessage(error, "WAN diagnostics are unavailable."));
    } finally {
      setRunning(false);
    }
  }

  return (
    <section aria-label={t("WAN diagnostics")}>
      <h3>{t("WAN diagnostics")}</h3>
      <p>{t("Checks the configured IPv4 Ethernet WAN.")}</p>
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
        {report && (
          <>
            <p>
              <strong>
                {t(results[report.result] ?? "WAN checks finished")}
              </strong>
            </p>
            <p>
              {t("Interface") + " "}
              {report.interface}
              {report.address && ` · ${report.address}`}
            </p>
            <table className="ui-table" aria-label={t("WAN diagnostics")}>
              <thead>
                <tr>
                  <th scope="col">{t("Check")}</th>
                  <th scope="col">{t("Result")}</th>
                </tr>
              </thead>
              <tbody>
                {report.checks.map(({ name, status }) => (
                  <tr key={name}>
                    <th scope="row">
                      {t(labels[name] ?? "Unverified")}
                      {name === "gateway" &&
                        report.gateway &&
                        ` (${report.gateway})`}
                      {name === "dns" &&
                        report.resolver &&
                        ` (${report.resolver})`}
                    </th>
                    <td>{t(outcomes[status] ?? "Unverified")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}
      </div>
    </section>
  );
}
