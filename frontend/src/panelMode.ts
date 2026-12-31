import { useEffect, useState } from "react";

const storageKey = "debian-router.panel";
type PanelMode = "classic" | "workstation";

function initialMode(): PanelMode {
  // Recovery takes precedence even if reading the saved choice would fail.
  if (new URLSearchParams(location.search).getAll("ui").includes("classic"))
    return "classic";
  try {
    if (sessionStorage.getItem(storageKey) === "workstation")
      return "workstation";
  } catch {
    // The panel remains usable without storage.
  }
  return "classic";
}

export function usePanelMode() {
  const [mode, setMode] = useState(initialMode);
  useEffect(() => {
    try {
      if (mode === "classic") sessionStorage.removeItem(storageKey);
      else sessionStorage.setItem(storageKey, mode);
    } catch {
      // The in-memory choice lasts until the next document load.
    }
  }, [mode]);
  return [mode, setMode] as const;
}
