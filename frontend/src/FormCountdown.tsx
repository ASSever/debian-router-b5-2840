import { useLocale } from "./locale";

export default function FormCountdown({
  seconds,
  canRollback,
  retry,
}: {
  seconds: number | null;
  canRollback: boolean;
  retry: () => void;
}) {
  const { t, measure } = useLocale();
  if (seconds === null) {
    return (
      <p role="status">
        {t(
          canRollback
            ? "The router could not restore the previous network settings."
            : "Waiting for matching network status.",
        )}{" "}
        <button type="button" className="refresh-button" onClick={retry}>
          {t("Retry")}
        </button>
      </p>
    );
  }
  if (!seconds)
    return (
      <p role="status">
        {t(
          "The confirmation deadline passed. Waiting for the router to report the outcome.",
        )}
      </p>
    );
  return (
    <p role="timer">
      {t("Automatic rollback in {seconds}.", {
        seconds: measure(seconds, "s"),
      })}
    </p>
  );
}
