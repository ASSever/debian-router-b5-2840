import { useLocale } from "./locale";
import type { usePanelRead } from "./usePanelRead";

export default function PanelReadNotice({
  read,
  loading,
  failure,
  refresh,
  stale,
  busy,
}: {
  read: ReturnType<typeof usePanelRead>;
  loading: string;
  failure: string;
  refresh: string;
  stale: boolean;
  busy: boolean;
}) {
  const { t } = useLocale();
  const { error, denied, limited } = read;
  const session =
    error?.kind === "unauthorized" || error?.kind === "password-required";
  return (
    <div className="panel-read">
      {read.loading && <p role="status">{t(loading)}</p>}
      {error && (
        <div className="static-wan-feedback" role="alert">
          <span aria-hidden="true">⚠ </span>
          <span>{t(failure)}</span>{" "}
          {session
            ? t("Sign in again.")
            : denied
              ? t(
                  "You do not have permission to read these settings. Sign in with an authorized account.",
                )
              : error.kind === "rate-limited" &&
                t(
                  limited
                    ? "Too many requests. Wait before refreshing."
                    : "You can refresh now.",
                )}
          {stale && !denied && (
            <> {t("The displayed settings may be out of date.")}</>
          )}
        </div>
      )}
      {!denied && (
        <button
          type="button"
          className="refresh-button"
          disabled={busy || limited}
          aria-disabled={read.blocked || busy}
          onClick={read.refresh}
        >
          {t(refresh)}
        </button>
      )}
    </div>
  );
}
