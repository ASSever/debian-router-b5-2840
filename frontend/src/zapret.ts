export type ZapretState = {
  revision: string;
  profile: "alt11" | "alt11-tcp";
  exceptions: string[];
  lan: string;
  wan: string;
  active: boolean;
  enabled: boolean;
  compatible: boolean;
  queued: boolean;
  packets: number;
};
export type Change = "enable" | "disable" | "profile" | "exceptions";
export const actions: Record<Change, string> = {
  enable: "Enable Zapret",
  disable: "Disable Zapret",
  profile: "Apply traffic profile",
  exceptions: "Save exclusions",
};

const domain =
  /^\^?([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
function invalidName(value: string) {
  const name = value.replace(/^\^/, "");
  const ipv4 =
    /^\d+(\.\d+){3}$/.test(name) &&
    name.split(".").every((part) => Number(part) <= 255);
  return name.length > 253 || !domain.test(value) || ipv4;
}

export function parseExclusions(text: string) {
  const seen = new Set<string>();
  let bytes = 0;
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i].trim();
    if (!raw) continue;
    const item = raw.toLowerCase();
    // Normalized ASCII entries each have one LF in the agent's limit.
    bytes += item.length + 1;
    const error =
      /[^\x20-\x7E]/.test(raw) || invalidName(item)
        ? "Use a domain name in ASCII."
        : seen.has(item)
          ? "This domain is repeated."
          : seen.size >= 128
            ? "Use up to 128 domains."
            : bytes > 8192
              ? "The list exceeds 8192 bytes."
              : "";
    if (error) return { line: i + 1, error, entries: [] };
    seen.add(item);
  }
  return { line: 0, error: "", entries: [...seen] };
}

export function validStatus(data: ZapretState) {
  return (
    !!data &&
    typeof data.revision === "string" &&
    /^[\da-f]{64}$/.test(data.revision) &&
    (data.profile === "alt11" || data.profile === "alt11-tcp") &&
    [data.lan, data.wan].every((s) => typeof s === "string" && s.length > 0) &&
    [data.active, data.enabled, data.queued, data.compatible].every(
      (x) => typeof x === "boolean",
    ) &&
    Number.isSafeInteger(data.packets) &&
    data.packets >= 0 &&
    Array.isArray(data.exceptions) &&
    data.exceptions.every((s) => typeof s === "string" && !invalidName(s)) &&
    !parseExclusions(data.exceptions.join("\n")).error
  );
}

export function matches(current: ZapretState, want: ZapretState) {
  return (
    current.active === want.active &&
    current.enabled === want.enabled &&
    current.queued === want.active &&
    current.profile === want.profile &&
    current.lan === want.lan &&
    current.wan === want.wan &&
    current.exceptions.join("\n") === want.exceptions.join("\n")
  );
}
