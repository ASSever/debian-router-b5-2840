export type SystemState = {
  api_version: string;
  agent_version: string;
  debian: string;
  kernel: string;
  uptime_seconds: number;
  boot_id: string;
  clock: string;
  zone: string;
  hostname: string;
  ntp: boolean;
  synchronized: boolean;
  updates: number | null;
  maintenance?: {
    available: number | null;
    installed: number | null;
    age_hours: number | null;
    interrupted: boolean | null;
    busy: boolean | null;
    low_space: boolean | null;
    reboot: boolean | null;
  };
  revision: string;
  allowed: string;
  pending: boolean;
  rebooting: boolean;
};

export const maintenanceActions = {
  hostname: "Host name",
  timezone: "Time zone",
  ntp: "NTP",
  reboot: "Reboot",
} as const;
export type SystemAction = keyof typeof maintenanceActions;

export function permitted(s: SystemState): SystemAction | null {
  return !s.pending &&
    !s.rebooting &&
    Object.hasOwn(maintenanceActions, s.allowed)
    ? (s.allowed as SystemAction)
    : null;
}

export function systemSnapshot(s: SystemState) {
  if (
    !s ||
    ![
      s.hostname,
      s.debian,
      s.kernel,
      s.agent_version,
      s.api_version,
      s.zone,
      s.clock,
    ].every((v) => typeof v === "string" && v.length > 0) ||
    !Number.isFinite(Date.parse(s.clock)) ||
    !Number.isSafeInteger(s.uptime_seconds) ||
    s.uptime_seconds < 0 ||
    typeof s.revision !== "string" ||
    !/^[0-9a-f]{64}$/.test(s.revision) ||
    typeof s.boot_id !== "string" ||
    !/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(s.boot_id) ||
    typeof s.allowed !== "string" ||
    (s.allowed !== "" && !Object.hasOwn(maintenanceActions, s.allowed)) ||
    ![s.pending, s.rebooting, s.ntp, s.synchronized].every(
      (v) => typeof v === "boolean",
    ) ||
    ![
      s.updates,
      s.maintenance?.installed,
      s.maintenance?.available,
      s.maintenance?.age_hours,
    ].every((v) => v == null || (Number.isSafeInteger(v) && v >= 0)) ||
    ![
      s.maintenance?.busy,
      s.maintenance?.interrupted,
      s.maintenance?.low_space,
      s.maintenance?.reboot,
    ].every((v) => v == null || typeof v === "boolean")
  )
    throw Error("Unable to read system status.");
  return s;
}

export function matchesSetting(
  action: SystemAction,
  value: string,
  s: SystemState,
) {
  switch (action) {
    case "hostname":
      return s.hostname === value;
    case "timezone":
      return s.zone === value;
    case "ntp":
      return (s.ntp ? "yes" : "no") === value;
    case "reboot":
      return s.rebooting;
  }
}
