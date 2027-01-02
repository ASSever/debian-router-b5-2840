export const phases = {
  idle: "No update check yet.",
  checking: "Checking GitHub Releases…",
  downloading: "Downloading release files…",
  verifying: "Checking signatures and compatibility…",
  current: "This release is up to date.",
  ready: "Signature and compatibility checks passed.",
  activating: "Installing. The panel will reconnect automatically.",
  installed: "Installation verified. Reload the page for the new interface.",
  recovery: "Recovery pending. Check the console before continuing.",
  interrupted:
    "Update interrupted. Confirm the running version before retrying.",
  expired: "Staged release expired. Check again.",
  failed: "Installation failed. Verify the running version.",
  source_error: "Release source unavailable or invalid.",
  download_error: "Could not download the complete release.",
  verification_error: "Release authenticity or compatibility check failed.",
} as const;

export type UpdateStatus = {
  current: string;
  available?: string;
  phase: keyof typeof phases;
  revision: string;
  sha256?: string;
  notes?: string;
  commit?: string;
  changed: number;
};
export const working = (phase: UpdateStatus["phase"]) =>
  ["checking", "downloading", "verifying", "activating"].includes(phase);

const version =
  /^([1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})(?:-rc\.([1-9]\d{0,8}))?$/;
const older = /^0\.1\.0-step[1-9]\d{2}-\d{8}-\d{4}-r[1-9]\d{0,8}$/;
function validVersion(value: unknown): value is string {
  return (
    typeof value === "string" && (version.test(value) || older.test(value))
  );
}

// The agent decides whether to install. Never offer an RC or a downgrade.
export function newerStable(current: string, available: string) {
  const target = version.exec(available);
  if (!target || target[4]) return false;
  const from = version.exec(current);
  if (!from) return older.test(current);
  for (const index of [1, 2, 3]) {
    const difference = Number(target[index]) - Number(from[index]);
    if (difference) return difference > 0;
  }
  return !!from[4];
}

export function statusOf(value: unknown): UpdateStatus | undefined {
  if (!value || typeof value !== "object") return;
  const data = value as Partial<UpdateStatus>;
  if (
    !validVersion(data.current) ||
    typeof data.phase !== "string" ||
    !Object.hasOwn(phases, data.phase) ||
    typeof data.revision !== "string" ||
    !/^[0-9a-f]{32}$/.test(data.revision) ||
    typeof data.changed !== "number" ||
    !Number.isSafeInteger(data.changed) ||
    data.changed < 0 ||
    data.changed > 8640000000000 ||
    (data.available !== undefined && !validVersion(data.available)) ||
    (data.notes !== undefined &&
      (typeof data.notes !== "string" || [...data.notes].length > 400)) ||
    (data.commit !== undefined &&
      (typeof data.commit !== "string" ||
        !/^[0-9a-f]{40}$/.test(data.commit))) ||
    (data.sha256 !== undefined &&
      (typeof data.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(data.sha256)))
  )
    return;
  if (
    ["ready", "activating", "installed"].includes(data.phase) &&
    (!data.available || !data.commit || !data.sha256 || !data.changed)
  )
    return;
  if (
    data.phase === "ready" &&
    (!data.available || !newerStable(data.current, data.available))
  )
    return;
  if (
    data.phase === "installed" &&
    (!data.available ||
      !version.test(data.available) ||
      data.available.includes("-"))
  )
    return;
  if (
    (data.phase === "installed" || data.phase === "current") &&
    data.current !== data.available
  )
    return;
  return data as UpdateStatus;
}

export function samePackage(approved: UpdateStatus, actual: UpdateStatus) {
  return (
    approved.available === actual.available &&
    approved.commit === actual.commit &&
    approved.sha256 === actual.sha256
  );
}
