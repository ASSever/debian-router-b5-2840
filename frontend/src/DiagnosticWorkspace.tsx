import { useState } from "react";
import { useLocation } from "react-router";
import { knownService } from "./serviceRegistry";
import { FailureReport } from "./AdministrationPanels";
import { CheckSources } from "./ConnectionChecks";
import MeasurementLab from "./MeasurementLab";
import NetworkDiagnostics from "./NetworkDiagnostics";
import SerialDiagnostics from "./SerialDiagnostics";
import ServiceJournal from "./ServiceJournal";
import WANDiagnosticPanel from "./WANDiagnosticPanel";
import { useLocale } from "./locale";
import type { InternetCheck } from "./wanStatus";

const views = [
  ["connection", "Connection checks"],
  ["journal", "Service journal"],
  ["lab", "iPerf3"],
  ["pcap", "PCAP"],
  ["report", "Failure report"],
] as const;
type View = (typeof views)[number][0];

export default function DiagnosticWorkspace({
  workstation,
  onChecked,
}: {
  workstation: boolean;
  onChecked: (result: InternetCheck) => void;
}) {
  const { t } = useLocale();
  const source: unknown = useLocation().state?.journalService;
  const service = knownService(source) ? source : undefined;
  const [view, setView] = useState<View>(service ? "journal" : "connection");
  const connection = (
    <>
      <WANDiagnosticPanel active onChecked={onChecked} />
      <NetworkDiagnostics />
      <SerialDiagnostics />
    </>
  );
  if (!workstation)
    return (
      <div className="ui-page">
        {connection}
        <MeasurementLab />
        <ServiceJournal />
        <FailureReport />
      </div>
    );
  return (
    <div className="ui-page">
      <div
        role="group"
        aria-label={t("Diagnostic tools")}
        className="diagnostic-views"
      >
        {views.map(([key, label]) => (
          <button
            type="button"
            key={key}
            data-diagnostic-view={key}
            aria-pressed={key === view}
            onClick={() => setView(key)}
          >
            {t(label)}
          </button>
        ))}
      </div>
      {view === "connection" && (
        <>
          <CheckSources />
          {connection}
        </>
      )}
      {view === "journal" && <ServiceJournal service={service} />}
      {(view === "pcap" || view === "lab") && (
        <MeasurementLab key={view} variant={view} />
      )}
      {view === "report" && (
        <section className="check-view" data-failure-report="">
          <h2>{t("Failure report")}</h2>
          <p>
            {t(
              "Service states and up to 80 warnings or errors from the last 24 hours of this boot. The JSON file contains categories and revision numbers. Keep the download private.",
            )}
          </p>
          <FailureReport />
        </section>
      )}
    </div>
  );
}
