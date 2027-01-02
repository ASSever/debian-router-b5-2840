import { different } from "./drafts";
import {
  direct,
  type Action,
  type Panel,
  type Profile,
  type Receipt,
  type Selection,
} from "./vpn";

type Preview = NonNullable<Receipt["preview"]>;

const text = (s: unknown) => typeof s === "string";
function profile(p: Profile) {
  const d = p?.selected;
  return (
    !!d &&
    [
      d.mac,
      d.ipv4,
      d.ipv6,
      p.endpoint,
      p.dns,
      p.tunnel4,
      p.tunnel6,
      p.allowed_ips,
    ].every(text) &&
    !!d.mac &&
    !!d.ipv4 &&
    !!p.tunnel4 &&
    !!p.endpoint &&
    (d.mode === "kill" || d.mode === "fallback") &&
    Number.isInteger(p.keepalive)
  );
}

export function checkedProfile(value: Preview, selected: Selection) {
  return (
    value?.runtime_format === true &&
    Object.keys(value).length === 4 &&
    profile(value.profile) &&
    Object.keys(value.profile).length === 7 &&
    typeof value.preshared_key_set === "boolean" &&
    value.resolver_required ===
      (!value.profile.dns && selected.mode === "kill") &&
    !different(value.profile.selected, selected)
  );
}

export function validPanel(p: Panel) {
  const c = p?.client,
    s = p?.server;
  return (
    !!c &&
    !!s &&
    Array.isArray(s.peers) &&
    s.peers.every((v) => !!v && text(v.name) && text(v.zone)) &&
    typeof p.restricted === "boolean" &&
    typeof p.revision === "string" &&
    /^[a-f0-9]{64}$/.test(p.revision) &&
    text(p.observed_at) &&
    Number.isFinite(Date.parse(p.observed_at)) &&
    !!p.startup &&
    (["once", "auto", "off"].includes(p.startup.mode) ||
      (p.restricted && p.startup.mode === "unknown")) &&
    [c.active, c.stale, s.active, s.stale, c.preshared_key_set].every(
      (v) => typeof v === "boolean",
    ) &&
    ["off", "blocked", "tunnel_only", "unknown"].includes(c.kill_switch) &&
    (c.profile === undefined || profile(c.profile)) &&
    (!c.active || !!c.profile) &&
    (c.stale ||
      ((c.kill_switch !== "tunnel_only" || c.active) &&
        (c.kill_switch !== "blocked" || !c.active)))
  );
}

export function validTicket(
  t: Receipt,
  action: Action,
  revision: string,
  checked?: Preview,
) {
  return (
    t?.action === action &&
    Object.keys(t).every((name) =>
      ["ticket", "action", "revision", "expires_seconds", "preview"].includes(
        name,
      ),
    ) &&
    t.revision === revision &&
    typeof t.ticket === "string" &&
    /^[A-Za-z0-9_-]{1,64}$/.test(t.ticket) &&
    Number.isInteger(t.expires_seconds) &&
    t.expires_seconds > 0 &&
    t.expires_seconds <= 60 &&
    (action === "client-import"
      ? !!checked && !different(t.preview, checked)
      : t.preview === undefined)
  );
}

// An accepted POST still needs an observed state consistent with its intent.
// Exact revisions can be unchanged for an idempotent device edit.
export type EditExpectation = { selected: Selection; psk: boolean };

export function sameClient(a: Panel["client"], b: Panel["client"]) {
  return (
    !different(a.profile, b.profile) &&
    a.preshared_key_set === b.preshared_key_set
  );
}

export function observedAction(
  before: Panel,
  after: Panel,
  receipt: Receipt,
  expected?: EditExpectation,
) {
  if (!validPanel(after)) return false;
  const c = after.client,
    a = receipt.action;
  if (a.startsWith("client-") && (c.stale || c.kill_switch === "unknown"))
    return false;
  if (
    a.startsWith("client-") &&
    !["client-import", "client-edit", "client-rollback"].includes(a) &&
    !sameClient(c, before.client)
  )
    return false;
  if (direct(a))
    return (
      !c.active &&
      c.kill_switch === "off" &&
      !!c.profile &&
      !different(c.profile.selected, before.client.profile?.selected)
    );
  switch (a) {
    case "client-import":
      return (
        !c.active &&
        !!receipt.preview &&
        !different(c.profile, receipt.preview.profile) &&
        c.preshared_key_set === receipt.preview.preshared_key_set
      );
    case "client-edit":
      return (
        !c.active &&
        !!expected &&
        !!before.client.profile &&
        !!c.profile &&
        c.kill_switch === before.client.kill_switch &&
        !different(c.profile, {
          ...before.client.profile,
          selected: expected.selected,
        }) &&
        c.preshared_key_set === expected.psk
      );
    case "client-rollback":
      return (
        !c.active &&
        c.kill_switch === before.client.kill_switch &&
        (c.kill_switch === "off" ||
          (!!c.profile &&
            !different(c.profile.selected, before.client.profile?.selected)))
      );
    case "client-protect":
      return !c.active && c.kill_switch === "blocked";
    case "client-enable":
      return (
        c.active &&
        !after.server.active &&
        c.kill_switch ===
          (before.client.profile?.selected.mode === "kill"
            ? "tunnel_only"
            : "off")
      );
    case "client-disable":
      return (
        !c.active &&
        (before.client.profile?.selected.mode !== "kill" ||
          c.kill_switch === "blocked")
      );
    case "client-auto":
      return (
        c.active &&
        c.kill_switch === before.client.kill_switch &&
        after.startup.mode === "auto" &&
        after.startup.role === "client"
      );
    case "server-auto":
      return (
        after.server.active &&
        after.startup.mode === "auto" &&
        after.startup.role === "server"
      );
    case "startup-cancel":
      return (
        after.startup.mode !== "auto" &&
        after.server.active === before.server.active &&
        c.active === before.client.active &&
        c.kill_switch === before.client.kill_switch &&
        sameClient(c, before.client)
      );
    case "enable":
      return after.server.active && !c.active && c.kill_switch === "off";
    case "disable":
      return !after.server.active && !after.server.stale;
    default:
      return false;
  }
}
