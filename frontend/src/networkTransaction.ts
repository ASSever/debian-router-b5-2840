import { createContext, useContext } from "react";

export const transactionPath = "/api/network/transaction";

export const kinds = {
  "static-wan": "Static IPv4 settings",
  pppoe: "PPPoE",
  "wan-line": "WAN line",
  "wan-dhcp-release": "WAN DHCP disconnect",
  lan: "LAN settings",
  "lan-dns": "LAN DNS",
  firewall: "Firewall",
  "firewall-rules": "Firewall rules",
  routing: "Routing",
  roles: "WAN and LAN assignment",
};

export const stages = {
  prepared: "Preparing the network change…",
  applying: "Applying the network change…",
  pending: "The network change is awaiting confirmation.",
  confirmed: "The router confirmed the network settings.",
  "rolling-back": "The router is restoring the previous network settings…",
  "rolled-back": "The router restored the previous network settings.",
  failed: "The router could not restore the previous network settings.",
};

export type Transaction = {
  id: string;
  kind: keyof typeof kinds;
  stage: keyof typeof stages;
  deadline: string;
};

export type Snapshot = {
  server_time: string;
  transaction: Transaction | null;
  can_confirm: boolean;
};

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function isTime(value: unknown): value is string {
  return typeof value === "string" && Number.isFinite(Date.parse(value));
}

export function isSnapshot(value: unknown): value is Snapshot {
  if (
    !record(value) ||
    !isTime(value.server_time) ||
    typeof value.can_confirm !== "boolean"
  ) {
    return false;
  }
  const { transaction } = value;
  return (
    transaction === null ||
    (record(transaction) &&
      typeof transaction.id === "string" &&
      /^[a-f0-9]{32}$/.test(transaction.id) &&
      typeof transaction.kind === "string" &&
      Object.hasOwn(kinds, transaction.kind) &&
      typeof transaction.stage === "string" &&
      Object.hasOwn(stages, transaction.stage) &&
      isTime(transaction.deadline))
  );
}

export function isActive(transaction: Transaction | null): boolean {
  return (
    transaction !== null &&
    transaction.stage !== "confirmed" &&
    transaction.stage !== "rolled-back"
  );
}

export const NetworkTransactionContext = createContext<{
  active: boolean;
  blocked: boolean;
  refresh: () => void;
}>({ active: false, blocked: true, refresh: () => undefined });

export function useNetworkTransaction() {
  return useContext(NetworkTransactionContext);
}
