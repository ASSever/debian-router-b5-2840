import { useLocale, type Message } from "./locale";
import type { usePanelRead } from "./usePanelRead";

type Read = ReturnType<typeof usePanelRead>;

function readState(
  read: Read,
  stale: boolean,
  partial?: Message,
  empty?: Message,
) {
  if (read.loading) return "loading";
  if (read.denied) return "denied";
  if (read.error) return stale ? "stale" : "failed";
  if (partial) return "partial";
  return empty ? "empty" : "ready";
}

function advice({ error, denied, limited }: Read) {
  if (!error) return "";
  if (error.kind === "unauthorized" || error.kind === "password-required")
    return "Sign in again.";
  if (denied)
    return "You do not have permission to read these settings. Sign in with an authorized account.";
  if (error.status === 409) return "The source changed. Read the data again.";
  if (error.kind === "rate-limited")
    return limited
      ? "Too many requests. Wait before refreshing."
      : "You can refresh now.";
  return "";
}

export default function PanelReadNotice({
  read,
  loading,
  failure,
  refresh,
  stale,
  busy = false,
  empty,
  partial,
}: {
  read: Read;
  loading: string;
  failure: string;
  refresh: string;
  stale: boolean;
  busy?: boolean;
  empty?: Message;
  partial?: Message;
}) {
  const { t, message } = useLocale();
  const { error, denied, limited } = read;
  const state = readState(read, stale, partial, empty);
  return (
    <div className="panel-read" data-read={state}>
      {read.loading && <p role="status">{t(loading)}</p>}
      {error && (
        <div className="static-wan-feedback" role="alert">
          <span aria-hidden="true">⚠ </span>
          <span>{t(failure)}</span> {t(advice(read))}
          {stale && !denied && (
            <> {t("The displayed data may be out of date.")}</>
          )}
        </div>
      )}
      {!read.loading && !error && partial && (
        <p role="status">{message(partial)}</p>
      )}
      {!read.loading && !error && empty && (
        <p role="status">{message(empty)}</p>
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
