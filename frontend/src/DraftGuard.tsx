import DialogNetworkLink from "./DialogNetworkLink";
import {
  useBlocker,
  useLocation,
  useNavigate,
  type BlockerFunction,
} from "react-router";
import {
  Fragment,
  useCallback,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import {
  DiscardContext,
  DraftContext,
  type Draft,
  type DraftActions,
} from "./drafts";
import { useLocale } from "./locale";

type Switch = { scope: Draft["scope"]; proceed: () => void };

// Only reinitialize sections with discarded drafts. Keep other requests and timers alive.
export function DraftSection({ children }: { children: ReactNode }) {
  const [generation, reset] = useState(0);
  const discard = useCallback(() => reset((n) => n + 1), []);
  return (
    <DiscardContext.Provider value={discard}>
      <Fragment key={generation}>{children}</Fragment>
    </DiscardContext.Provider>
  );
}

function warn(event: BeforeUnloadEvent) {
  event.preventDefault();
  event.returnValue = true;
}

export default function DraftGuard({ children }: { children: ReactNode }) {
  const { t } = useLocale();
  const location = useLocation();
  const navigate = useNavigate();
  const [entries] = useState(() => new Set<Draft>());
  const [item, setItem] = useState<Switch>();
  const [saving, setSaving] = useState(false);
  const focus = useRef<WeakRef<HTMLElement> | undefined>(undefined);
  const restoreFocus = useRef(false);
  const dialog = useRef<HTMLDialogElement>(null);

  useLayoutEffect(() => {
    function remember(event: Event) {
      const field = event.target;
      if (
        field instanceof HTMLElement &&
        field.closest("main, .profile-inspector") &&
        field.matches("input,textarea,select")
      )
        focus.current = new WeakRef(field);
    }
    document.addEventListener("input", remember, true);
    return () => document.removeEventListener("input", remember, true);
  }, []);

  const actions = useMemo<DraftActions>(
    () => ({
      register(entry) {
        entries.add(entry);
        if (entries.size === 1) window.addEventListener("beforeunload", warn);
        return () => {
          entries.delete(entry);
          if (!entries.size) window.removeEventListener("beforeunload", warn);
        };
      },
      switchItem(scope, proceed) {
        if (Array.from(entries).some((entry) => entry.scope === scope))
          setItem({ scope, proceed });
        else proceed();
      },
    }),
    [entries],
  );

  const blocker = useBlocker(
    useCallback<BlockerFunction>(
      ({ currentLocation, nextLocation }) =>
        entries.size > 0 &&
        (currentLocation.pathname !== nextLocation.pathname ||
          currentLocation.search !== nextLocation.search ||
          currentLocation.hash !== nextLocation.hash ||
          currentLocation.state?.deviceRef !== nextLocation.state?.deviceRef),
      [entries],
    ),
  );
  const navigating = blocker.state === "blocked";
  const open = navigating || !!item;
  useLayoutEffect(() => {
    if (!open) {
      if (restoreFocus.current) {
        // A search or pocket sheet owns one same-address history entry.
        // Return through it before focusing a field inside the inert page.
        const layer = document.querySelector<HTMLDialogElement>(
          "dialog[open][data-panel-dialog]",
        );
        if (
          layer &&
          layer.dataset.panelDialog === location.state?.panelDialog
        ) {
          void navigate(-1);
          return;
        }
        restoreFocus.current = false;
        const target = focus.current?.deref();
        if (target?.isConnected) target.focus();
      }
      return;
    }
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, [open, location, navigate]);

  function stay() {
    // Keep the dialog open until the router has committed its reset.
    // A second history event can arrive as soon as the field gets focus.
    restoreFocus.current = true;
    if (blocker.state === "blocked") blocker.reset();
    setItem(undefined);
  }

  function leave() {
    restoreFocus.current = false;
    setItem(undefined);
    if (blocker.state === "blocked") {
      for (const discard of new Set(
        Array.from(entries, (entry) => entry.discard),
      ))
        discard?.();
      blocker.proceed();
    } else item?.proceed();
  }

  const affected = open
    ? Array.from(entries).filter(
        (entry) => navigating || entry.scope === item?.scope,
      )
    : [];
  const save = affected.length === 1 ? affected[0].save : undefined;
  async function saveAndLeave() {
    if (!save || saving) return;
    setSaving(true);
    const success = await save();
    if (!dialog.current?.open) return;
    setSaving(false);
    if (success) leave();
    else stay();
  }
  return (
    <DraftContext.Provider value={actions}>
      {children}
      {open && (
        <dialog
          ref={dialog}
          className="ui-dialog"
          aria-labelledby="unsaved-title"
          aria-describedby="unsaved-detail"
          onCancel={(event) => {
            event.preventDefault();
            if (!saving) stay();
          }}
        >
          <h2 id="unsaved-title">{t("Unsaved changes")}</h2>
          <p id="unsaved-detail">
            {t("Forms with unsaved changes: {count}.", {
              count: affected.length,
            })}{" "}
            {t("Stay to review your changes or discard them and continue.")}
          </p>
          <div className="static-wan-actions">
            <button
              type="button"
              className="refresh-button"
              disabled={saving}
              onClick={stay}
            >
              {t("Stay on this page")}
            </button>
            {save && (
              <button
                type="button"
                className="primary-button"
                disabled={saving}
                onClick={() => void saveAndLeave()}
              >
                {t("Save device profile and continue")}
              </button>
            )}
            <button
              type="button"
              className="danger-button"
              disabled={saving}
              onClick={leave}
            >
              {t("Discard changes and continue")}
            </button>
          </div>
          <DialogNetworkLink cancel={stay} disabled={saving} />
        </dialog>
      )}
    </DraftContext.Provider>
  );
}
