import { useEffect, useState } from "react";
import { useApi } from "./auth";
import { useNetworkTransaction } from "./networkTransaction";
import { visibleInterval } from "./visibleInterval";

export type Port = {
  name: string;
  hardware?: {
    device_id?: string;
    presence: string;
    kind: string;
    physical_wan_eligible: boolean;
  };
};
type Assignment = { wan: string; lan: string; management: string };
export type Plan = {
  current: Assignment;
  candidate: Assignment;
  binding: {
    wan: string;
    lan: string;
    wan_device_id: string;
    lan_device_id: string;
  };
  revision: number;
};
type State = {
  assignment: Assignment;
  presence: Record<keyof Assignment, boolean>;
  revision: number;
  pending?: Plan;
  lan_held: boolean;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function isAssignment(value: unknown): value is Assignment {
  return (
    isRecord(value) &&
    typeof value.wan === "string" &&
    typeof value.lan === "string" &&
    typeof value.management === "string" &&
    !!value.management &&
    !!value.lan &&
    !!value.wan &&
    new Set([value.wan, value.lan, value.management]).size === 3
  );
}

export function isPlan(value: unknown): value is Plan {
  return (
    isRecord(value) &&
    isAssignment(value.current) &&
    isAssignment(value.candidate) &&
    typeof value.revision === "number" &&
    Number.isSafeInteger(value.revision) &&
    value.revision >= 0 &&
    isRecord(value.binding) &&
    typeof value.binding.wan === "string" &&
    typeof value.binding.lan === "string" &&
    typeof value.binding.wan_device_id === "string" &&
    typeof value.binding.lan_device_id === "string"
  );
}

function isRoleState(value: unknown): value is State {
  return (
    isRecord(value) &&
    isAssignment(value.assignment) &&
    typeof value.revision === "number" &&
    Number.isSafeInteger(value.revision) &&
    value.revision >= 0 &&
    typeof value.lan_held === "boolean" &&
    isRecord(value.presence) &&
    typeof value.presence.wan === "boolean" &&
    typeof value.presence.lan === "boolean" &&
    typeof value.presence.management === "boolean" &&
    (value.pending === undefined || isPlan(value.pending))
  );
}

export function matchesReview(
  plan: Plan,
  state: State,
  wan?: Port,
  lan?: Port,
) {
  const { binding, current, candidate } = plan;
  return (
    !!wan?.hardware?.device_id &&
    !!lan?.hardware?.device_id &&
    plan.revision === state.revision &&
    current.management === state.assignment.management &&
    candidate.management === current.management &&
    current.wan === state.assignment.wan &&
    current.lan === state.assignment.lan &&
    candidate.wan === current.lan &&
    candidate.lan === current.wan &&
    binding.wan === candidate.wan &&
    binding.lan === candidate.lan &&
    binding.wan === wan.name &&
    binding.lan === lan.name &&
    binding.wan_device_id === wan.hardware.device_id &&
    binding.lan_device_id === lan.hardware.device_id &&
    binding.wan_device_id !== binding.lan_device_id
  );
}

export function usePortRoles(enabled: boolean) {
  const api = useApi();
  const { active } = useNetworkTransaction();
  const [attempt, retry] = useState(0);
  const [snapshot, setSnapshot] = useState<{
    state?: State;
    active: boolean;
    attempt: number;
  }>();
  useEffect(() => {
    if (!enabled) return;
    let current: AbortController | undefined;
    async function fetchRoles() {
      if (document.hidden || current) return;
      const request = new AbortController();
      current = request;
      try {
        const response = await api("/api/network/roles", {
          timeoutMs: 5000,
          signal: request.signal,
          retryRead: false,
        });
        if (!response.ok) throw new Error("Roles unavailable");
        const value: unknown = await response.json();
        if (!isRoleState(value)) throw new Error("Invalid role state");
        if (!request.signal.aborted)
          setSnapshot({ state: value, active, attempt });
      } catch {
        if (!request.signal.aborted) setSnapshot({ active, attempt });
      } finally {
        if (current === request) current = undefined;
      }
    }
    function visibility() {
      if (document.hidden) {
        current?.abort();
        current = undefined;
        setSnapshot(undefined);
      } else void fetchRoles();
    }
    void fetchRoles();
    const stop = visibleInterval(() => void fetchRoles(), 5000);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      current?.abort();
      stop();
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [enabled, api, active, attempt]);
  const ready =
    enabled && snapshot?.active === active && snapshot.attempt === attempt;
  return {
    state: ready ? snapshot.state : undefined,
    failed: ready && !snapshot.state,
    refresh: () => retry((x) => x + 1),
  };
}
