import type { State, Transition } from "./ReservePanel";

const server = (n: number) => Number.isSafeInteger(n) && n > 0;
const clock = (n: number) => Number.isSafeInteger(n) && n >= 0;
function transitions(list: Transition[]) {
  return (
    Array.isArray(list) &&
    list.every(
      (v) =>
        v &&
        clock(v.at_ms) &&
        clock(v.seq) &&
        [v.from, v.to, v.reason].every((t) => typeof t === "string"),
    )
  );
}

export function validReserve(v: State) {
  const settings = v?.settings;
  return (
    !!settings &&
    typeof v.revision === "string" &&
    v.revision.length >= 16 &&
    v.revision.length <= 96 &&
    typeof v.group === "string" &&
    Array.isArray(v.sources) &&
    v.sources.every((s) => typeof s === "string") &&
    Array.isArray(v.order) &&
    v.order.length === 2 &&
    v.order.every(server) &&
    v.order[0] !== v.order[1] &&
    Array.isArray(v.live) &&
    new Set(v.live).size === v.live.length &&
    v.live.every((id) => v.order.includes(id)) &&
    [v.applied, v.manual].every((id) => id === 0 || v.order.includes(id)) &&
    v.order[0] === settings.first &&
    ["prefer", "sticky"].includes(settings.return) &&
    [settings.down, settings.up, settings.pause].every(server) &&
    settings.down <= 4 &&
    settings.up <= 5 &&
    settings.pause <= 120 &&
    !!v.decision &&
    typeof v.decision.status === "string" &&
    [
      v.now_ms,
      v.probed_ms,
      v.until_ms,
      v.pause_until_ms,
      v.changed_ms,
      v.decision.fresh_until_ms ?? 0,
    ].every(clock) &&
    (v.outcomes == null ||
      Object.values(v.outcomes).every(
        (out) =>
          Array.isArray(out) &&
          out.length === 4 &&
          out.every((reason) => typeof reason === "string"),
      )) &&
    transitions(v.history) &&
    (v.preview === undefined || transitions(v.preview))
  );
}

export function reserveScope(s: State) {
  // Health and the selected exit can change every round. A reviewed
  // policy belongs only to this owner, these members and these sources.
  return JSON.stringify([s.revision, s.group, s.order, s.live, s.sources]);
}
export function reserveNow(s: State, clock = performance.now()) {
  return s.now_ms + Math.max(0, clock - s.started);
}
