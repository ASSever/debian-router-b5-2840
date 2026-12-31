import { useOperation } from "./configurationOperation";
import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";

export default function DialogNetworkLink({
  cancel,
  disabled = false,
  navigation = false,
}: {
  cancel: () => void;
  disabled?: boolean;
  navigation?: boolean;
}) {
  const { active } = useNetworkTransaction();
  const file = useOperation();
  const { t } = useLocale();
  function link(label: string, selector: string) {
    return (
      <button
        type="button"
        className="refresh-button dialog-network-link"
        disabled={disabled}
        onClick={(event) => {
          // Stay in the editor and close the modal before focusing its inert parent.
          event.currentTarget.closest("dialog")?.addEventListener(
            "close",
            () => {
              requestAnimationFrame(() => {
                const banner = document.querySelector<HTMLElement>(selector);
                banner?.focus({ preventScroll: true });
                banner?.scrollIntoView({ block: "start" });
              });
            },
            { once: true },
          );
          cancel();
        }}
      >
        {t(label)}
      </button>
    );
  }
  return (
    <>
      {active &&
        link(
          navigation
            ? "Review pending network change"
            : "Cancel and review network change",
          "#network-transaction",
        )}
      {file?.active &&
        link(
          navigation
            ? "Settings file operation"
            : "Cancel and review file operation",
          ".pending-banner.file-operation",
        )}
    </>
  );
}
