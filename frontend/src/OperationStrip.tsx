import { useEffect, useRef } from "react";
import { useLocation, useNavigate } from "react-router";
import { useLocale } from "./locale";
import {
  kinds,
  stages,
  useNetworkTransaction,
  type Transaction,
} from "./networkTransaction";
import { phaseText, useOperation } from "./configurationOperation";
import { sections } from "./sections";

// Only move focus. The existing journal and its owner decide which actions exist.
function owner(kind: Transaction["kind"]) {
  switch (kind) {
    case "lan":
      return { path: sections.lan.path, target: "lan-review" };
    case "routing":
      return { path: sections.routing.path, target: "firewall-review" };
    case "firewall":
    case "firewall-rules":
      return { path: sections.firewall.path, target: "firewall-review" };
    default:
      return null;
  }
}
function reveal(element: HTMLElement) {
  element.focus({ preventScroll: true });
  element.scrollIntoView({ block: "start" });
}
function showOwner(target: string) {
  const area = document.getElementById(target);
  if (!area) return;
  const decision = () => area.querySelector<HTMLElement>(".pending-banner");
  reveal(decision() ?? area);
  if (document.activeElement !== area) return;
  // Arrival may precede the form's status read. Never take focus back from a user.
  const observer = new MutationObserver(() => {
    const next = decision();
    if (next && document.activeElement === area) reveal(next);
    if (next || document.activeElement !== area) observer.disconnect();
  });
  observer.observe(area, { childList: true, subtree: true });
  const timeout = window.setTimeout(() => observer.disconnect(), 6000);
  return () => {
    window.clearTimeout(timeout);
    observer.disconnect();
  };
}

function remaining(seconds: number) {
  return Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0");
}

export default function OperationStrip() {
  const { t } = useLocale();
  const network = useNetworkTransaction();
  const file = useOperation();
  const location = useLocation();
  const navigate = useNavigate();
  const clock = network.clock;
  const tx = clock?.transaction;
  const summary = file?.summary;
  const destination = tx && owner(tx.kind);
  const requested = useRef<string | undefined>(undefined);
  const release = useRef<(() => void) | undefined>(undefined);
  useEffect(() => {
    // Remember the requested transaction in memory only. Closing a sheet or
    // going Back must not focus the owner again for an old history entry.
    const expected = requested.current;
    requested.current = undefined;
    const area = tx?.kind && owner(tx.kind);
    const frame = requestAnimationFrame(() => {
      if (
        !network.active ||
        !expected ||
        expected !== tx?.id ||
        !location.state?.reviewOwner ||
        document.querySelector("dialog[open]")
      )
        return;
      if (area && area.path === location.pathname)
        release.current = showOwner(area.target);
    });
    return () => {
      cancelAnimationFrame(frame);
      release.current?.();
      release.current = undefined;
    };
  }, [location, network.active, tx?.id, tx?.kind]);
  if (!network.active && !file?.active) return null;

  function review() {
    if (!destination || !clock?.current || !tx) {
      const banner = document.getElementById("network-transaction");
      if (banner) reveal(banner);
    } else if (
      location.pathname === destination.path &&
      !location.state?.deviceRef
    ) {
      release.current?.();
      release.current = showOwner(destination.target);
    } else {
      requested.current = tx.id;
      void navigate(destination.path, { state: { reviewOwner: true } });
    }
  }

  return (
    <div
      className="operation-strip"
      role="group"
      aria-label={t("Active operations")}
    >
      {network.active && clock && tx && (
        <button type="button" onClick={review} data-review="network">
          <strong>{t(kinds[tx.kind])}</strong>
          <span>
            {!clock.current
              ? t("Check status")
              : tx.stage !== "pending"
                ? t(stages[tx.stage])
                : clock.seconds
                  ? remaining(clock.seconds)
                  : t("Awaiting result")}
          </span>
          <span aria-hidden="true">→</span>
        </button>
      )}
      {file?.active && (
        <button
          type="button"
          data-review="file"
          onClick={() => {
            const banner = document.querySelector<HTMLElement>(
              ".pending-banner.file-operation",
            );
            if (banner) reveal(banner);
          }}
        >
          <strong>{t("Settings file operation")}</strong>
          <span>
            {!summary?.current
              ? t("Check status")
              : summary.stage !== "waiting"
                ? t(phaseText[summary.stage])
                : summary.seconds
                  ? remaining(summary.seconds)
                  : t("Awaiting result")}
          </span>
          <span aria-hidden="true">→</span>
        </button>
      )}
    </div>
  );
}
