import {
  createContext,
  useContext,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

type Scope =
  | "page"
  | "device"
  | "reservation"
  | "source"
  | "batch"
  | "proxyProfile"
  | "zapret"
  | "system"
  | "sessions"
  | "certificate"
  | "update"
  | "schedule"
  | "fileApproval";
export const DiscardContext = createContext<(() => void) | null>(null);
export type Draft = {
  scope: Scope;
  discard: (() => void) | null;
  save?: () => Promise<boolean>;
};
export type DraftActions = {
  register: (draft: Draft) => () => void;
  switchItem: (scope: Scope, proceed: () => void) => void;
};
export const DraftContext = createContext<DraftActions>({
  register: () => () => {},
  switchItem: (_, proceed) => proceed(),
});

// The registry only sees a dirty flag and, for the device profile, an explicit action.
export function useUnsaved(
  changed: boolean,
  scope: Scope = "page",
  save?: Draft["save"],
) {
  const { register, switchItem } = useContext(DraftContext);
  const discard = useContext(DiscardContext);
  const action = useRef(save);
  useLayoutEffect(() => {
    action.current = save;
  });
  const canSave = !!save;
  useLayoutEffect(() => {
    if (changed)
      return register({
        scope,
        discard,
        save: canSave
          ? () => action.current?.() ?? Promise.resolve(false)
          : undefined,
      });
  }, [changed, scope, canSave, register, discard]);
  return switchItem;
}

// Use only with non-secret form fields. Row IDs are omitted by the editor.
function normalized(value: unknown): string {
  return JSON.stringify(value, (_, item: unknown) => {
    if (typeof item === "string") return item.trim();
    if (!item || typeof item !== "object" || Array.isArray(item)) return item;
    return Object.fromEntries(
      Object.entries(item).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    );
  });
}

export function different(value: unknown, saved: unknown) {
  return normalized(value) !== normalized(saved);
}

// Editors with a distinct open/close cycle take their baseline only when opened.
export function useDraftBaseline(open: boolean, value: unknown, revision = "") {
  const current = open ? normalized(value) : null;
  const [version, setVersion] = useState(revision);
  const [saved, setSaved] = useState(current);
  if (open !== (saved !== null) || version !== revision) {
    setSaved(current);
    setVersion(revision);
  }
  useUnsaved(open && saved !== null && current !== saved);
}
