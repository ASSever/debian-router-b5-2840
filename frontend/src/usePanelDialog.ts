import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { useLocation, useNavigate } from "react-router";

// The router owns the history index. Add a same-URL entry for the sheet and
// replace it on selection. A draft can still block the destination.
export function usePanelDialog(modal = true) {
  const [id] = useState(() => crypto.randomUUID());
  const dialog = useRef<HTMLDialogElement>(null);
  const location = useLocation();
  const navigate = useNavigate();
  const active = location.state?.panelDialog === id;

  const open = useCallback(
    (source?: HTMLElement | null) => {
      if (document.querySelector("dialog[open]")) return;
      source?.focus({ preventScroll: true });
      const { pathname, search, hash, state } = location;
      void navigate(
        { pathname, search, hash },
        { state: { ...state, panelDialog: id }, preventScrollReset: true },
      );
    },
    [navigate, location, id],
  );

  const dismiss = useCallback(() => {
    if (active) void navigate(-1);
  }, [active, navigate]);

  useLayoutEffect(() => {
    const element = dialog.current;
    if (!active || !modal || !element) return;
    element.dataset.panelDialog = id;
    element.showModal();
    element.querySelector<HTMLElement>("[data-initial-focus]")?.focus();
    return () => {
      delete element.dataset.panelDialog;
      element.close();
    };
  }, [active, id, modal]);
  return { dialog, open, dismiss, active };
}
