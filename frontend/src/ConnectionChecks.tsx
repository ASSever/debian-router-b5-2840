import { Link } from "react-router";
import { useLocale } from "./locale";
import { sections } from "./sections";
import "./connectionChecks.css";

const checks = [
  ["wan-observation", "WAN observation"],
  ["wan-test", "Manual WAN check"],
  ["probe-tools", "Network checks"],
  ["serial-tools", "Serial ports (RS232)"],
] as const;

function jump(id: string) {
  const node = document.getElementById(id);
  node?.focus({ preventScroll: true });
  node?.scrollIntoView({ block: "start" });
}

export function CheckSources() {
  const { t } = useLocale();
  return (
    <div
      id="check-sources"
      className="check-sources"
      tabIndex={-1}
      role="group"
      aria-label={t("Connection checks")}
    >
      {checks.map(([id, label]) => (
        <button
          type="button"
          className="refresh-button"
          key={id}
          aria-controls={id}
          onClick={() => jump(id)}
        >
          {t(label)}
        </button>
      ))}
      <Link to={sections.internet.path}>{t("Back to Internet settings")}</Link>
    </div>
  );
}

export function CheckReturn() {
  const { t } = useLocale();
  return (
    <button
      type="button"
      className="check-return refresh-button"
      onClick={() => jump("check-sources")}
    >
      {t("Back to checks")}
    </button>
  );
}

export function ReceivedAt({ time }: { time: Date }) {
  const { t, language } = useLocale();
  return (
    <p className="received-at">
      {t("Received in this browser")} ·{" "}
      <time dateTime={time.toISOString()}>{time.toLocaleString(language)}</time>
    </p>
  );
}
