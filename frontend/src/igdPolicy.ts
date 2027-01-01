export const clients = [
  {
    id: "a",
    name: "A",
    ip: "192.0.2.10",
    mac: "02:00:00:00:00:10",
    key: "client_a",
  },
  {
    id: "b",
    name: "B",
    ip: "192.0.2.11",
    mac: "02:00:00:00:00:11",
    key: "client_b",
  },
] as const;
export type Grant = {
  ID: string;
  Source: string;
  Target: string;
  Owner: string;
  Protocol: "TCP" | "UDP";
  External: number;
  Internal: number;
  Expires: string;
};
export type View = {
  state: "offline" | "off" | "active" | "paused";
  revision: string;
  permissions: null | { client_a: boolean; client_b: boolean };
  now: string;
  grants: Grant[] | null;
};
export type Snapshot = View & { received: number };
export const actions = {
  enable: "Enable UPnP",
  disable: "Disable UPnP",
  allow: "Allow requests",
  deny: "Block new requests",
  revoke: "Revoke lease",
  reset: "Clear permissions",
} as const;
export type Intent = {
  action: keyof typeof actions;
  device?: string;
  id?: string;
  label?: string;
  expires?: string;
  revision: string;
};
export const statuses = {
  offline: "No isolated segment",
  off: "UPnP is off",
  active: "UPnP is on",
  paused: "UPnP is paused",
};
export function verified(data: View) {
  const grants = data?.grants ?? [];
  return (
    data &&
    typeof data.state === "string" &&
    Object.hasOwn(statuses, data.state) &&
    (data.state === "offline" ||
      (typeof data.revision === "string" &&
        /^[a-f0-9]{64}$/.test(data.revision))) &&
    (data.permissions === null ||
      clients.every((c) => typeof data.permissions?.[c.key] === "boolean")) &&
    typeof data.now === "string" &&
    Number.isFinite(Date.parse(data.now)) &&
    (data.grants === null ||
      (Array.isArray(data.grants) &&
        grants.length <= 8 &&
        grants.every((g) => g && typeof g === "object") &&
        clients.every(
          (c) => grants.filter((g) => g.Source === c.ip).length <= 2,
        ) &&
        new Set(grants.map((g) => g.ID)).size === grants.length &&
        new Set(grants.map((g) => g.Protocol + ":" + g.External)).size ===
          grants.length &&
        data.grants.every(
          (g) =>
            data.state === "active" &&
            clients.some(
              (c) =>
                c.ip === g.Source &&
                c.ip === g.Target &&
                c.mac === g.Owner &&
                data.permissions?.[c.key],
            ) &&
            ["TCP", "UDP"].includes(g.Protocol) &&
            typeof g.ID === "string" &&
            typeof g.Expires === "string" &&
            Date.parse(g.Expires) - Date.parse(data.now) <= 600000 &&
            [g.External, g.Internal].every(
              (p) => Number.isInteger(p) && p >= 40000 && p <= 40009,
            ) &&
            /^[A-Z2-7]{26}$/.test(g.ID) &&
            Date.parse(g.Expires) > Date.parse(data.now),
        )))
  );
}

export function secondsLeft(snapshot: Snapshot, g: Grant, tick: number) {
  const elapsed = Math.max(0, tick - snapshot.received);
  return Math.max(
    0,
    Math.ceil(
      (Date.parse(g.Expires) - Date.parse(snapshot.now) - elapsed) / 1000,
    ),
  );
}

// The permission revision does not track the lease registry. A port can
// already have another owner by the time the confirmation is pressed.
export function applicable(snapshot: Snapshot, change: Intent, tick: number) {
  if (snapshot.state === "offline" || snapshot.revision !== change.revision)
    return false;
  const device = clients.find((c) => c.id === change.device);
  switch (change.action) {
    case "revoke":
      return (
        snapshot.state === "active" &&
        !!snapshot.grants?.some(
          (g) =>
            g.ID === change.id &&
            g.Expires === change.expires &&
            secondsLeft(snapshot, g, tick) > 0,
        )
      );
    case "allow":
    case "deny":
      return (
        !!device &&
        !!snapshot.permissions?.[device.key] === (change.action === "deny")
      );
    case "enable":
      return (
        snapshot.state === "off" &&
        !!(snapshot.permissions?.client_a || snapshot.permissions?.client_b)
      );
    case "disable":
      return snapshot.state !== "off";
    case "reset":
      return snapshot.state === "off" && !!snapshot.permissions;
  }
}
export function reflects(view: View, change: Intent) {
  if (view.state === "offline" || change.revision === view.revision)
    return false;
  switch (change.action) {
    case "allow":
    case "deny": {
      const device = clients.find((c) => c.id === change.device);
      return (
        !!device &&
        view.permissions?.[device.key] === (change.action === "allow")
      );
    }
    case "enable":
      return view.state === "active";
    case "disable":
      return view.state === "off";
    case "reset":
      return view.state === "off" && view.permissions === null;
    case "revoke":
      return (
        view.state === "active" && !view.grants?.some((g) => g.ID === change.id)
      );
  }
}
