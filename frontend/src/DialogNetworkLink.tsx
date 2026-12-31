import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";

export default function DialogNetworkLink({
  cancel,
  disabled = false,
}: {
  cancel: () => void;
  disabled?: boolean;
}) {
  const { active } = useNetworkTransaction();
  const { t } = useLocale();
  if (!active) return null;
  return (
    <button
      type="button"
      className="refresh-button dialog-network-link"
      disabled={disabled}
      onClick={(event) => {
        // The rest of the page stays inert until native dialog cancellation is complete.
        event.currentTarget.closest("dialog")?.addEventListener(
          "close",
          () => {
            requestAnimationFrame(() => {
              const banner = document.getElementById("network-transaction");
              banner?.focus({ preventScroll: true });
              banner?.scrollIntoView({ block: "start" });
            });
          },
          { once: true },
        );
        cancel();
      }}
    >
      {t("Cancel and review network change")}
    </button>
  );
}
