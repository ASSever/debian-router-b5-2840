// Rebuild exports from the public fields. Raw journal messages, cursors and
// future agent fields must never leak into a saved file by object spreading.
export const categories: Record<string, string> = {
  service_failure: "Service or process failed",
  access_failure: "Authentication or permission error",
  timeout: "Timeout",
  connection_failure: "Connection failed",
  tls_failure: "TLS or certificate error",
  unclassified: "Other event",
};
const allowedStates = new Set([
  "active",
  "inactive",
  "failed",
  "activating",
  "deactivating",
  "reloading",
  "maintenance",
  "refreshing",
  "not_loaded",
  "unavailable",
]);
function check(ok: unknown): asserts ok {
  if (!ok) throw new Error("Invalid diagnostic data");
}
function record(data: unknown): Record<string, unknown> {
  check(data && typeof data === "object" && !Array.isArray(data));
  return data as Record<string, unknown>;
}
function list(data: unknown, limit: number): unknown[] {
  check(Array.isArray(data) && data.length <= limit);
  return data;
}
function number(value: unknown) {
  check(typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
  return value;
}
function time(value: unknown) {
  check(
    typeof value === "string" &&
      /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z$/.test(value) &&
      Number.isFinite(Date.parse(value)),
  );
  return value;
}
export function serviceUnit(unit: unknown): unit is string {
  return (
    typeof unit === "string" && /^[a-zA-Z0-9_@.:-]{1,240}\.service$/.test(unit)
  );
}
function details(
  data: Record<string, unknown>,
  limit: number,
  maxPriority: number,
  selectedUnit?: string,
) {
  const { partial } = data;
  const { revision, changes, unavailable } = record(data.context);
  check(typeof partial === "boolean" && typeof unavailable === "boolean");
  return {
    generated_at: time(data.generated_at),
    partial,
    context: {
      revision: revision === null ? null : number(revision),
      unavailable,
      changes: list(changes, 8).map((change) => {
        const { at, before, after } = record(change);
        return { at: time(at), before: number(before), after: number(after) };
      }),
    },
    events: list(data.events, limit).map((event) => {
      const { at, unit, category, priority } = record(event);
      check(serviceUnit(unit) && (!selectedUnit || unit === selectedUnit));
      check(
        typeof category === "string" && Object.hasOwn(categories, category),
      );
      const level = number(priority);
      check(level <= maxPriority);
      return { at: time(at), unit, priority: level, category };
    }),
  };
}

export function journalPage(
  source: unknown,
  limit: number,
  priority: number,
  unit: string,
) {
  const data = record(source);
  const { next } = data;
  check(
    next === undefined ||
      (typeof next === "string" && /^[a-f0-9]{32}$/.test(next)),
  );
  return { ...details(data, limit, priority, unit), next };
}
export async function failureReport(response: Response) {
  check(
    response.headers.get("content-type")?.split(";")[0] === "application/json",
  );
  const data = record(await response.json());
  const { schema_version, journal_status } = data;
  check(
    schema_version === 1 &&
      (journal_status === "available" || journal_status === "unavailable"),
  );
  const services = list(data.services, 64).map((item) => {
    const { unit, state } = record(item);
    check(
      serviceUnit(unit) &&
        typeof state === "string" &&
        allowedStates.has(state),
    );
    return { unit, state };
  });
  const report = {
    schema_version,
    journal_status,
    services,
    ...details(data, 80, 4),
  };
  return new Blob([JSON.stringify(report, null, 2)], {
    type: "application/json",
  });
}
