export type Settings = {
  broker: string;
  client_id: string;
  topic_prefix: string;
  interval_seconds: number;
  ca: string;
  enabled: boolean;
  plain_lan: boolean;
  home_assistant_discovery: boolean;
};
export type Data = {
  settings: Settings;
  revision: string;
  state: string;
  tested: boolean;
  published?: string;
  manual: boolean;
  configured: boolean;
};

const states = new Set([
  "disabled",
  "connecting",
  "connection_failed",
  "online",
  "publish_failed",
  "discovery_failed",
  "disconnected",
  "restore_failed",
]);

export function validPanel(value: Data) {
  const s = value?.settings;
  return (
    !!s &&
    /^[a-f0-9]{32}$/.test(value.revision) &&
    states.has(value.state) &&
    [
      value.manual,
      value.configured,
      value.tested,
      s.enabled,
      s.plain_lan,
      s.home_assistant_discovery,
    ].every((v) => typeof v === "boolean") &&
    [s.broker, s.client_id, s.topic_prefix, s.ca].every(
      (v) => typeof v === "string",
    ) &&
    Number.isInteger(s.interval_seconds) &&
    (value.published === undefined ||
      (typeof value.published === "string" &&
        Number.isFinite(Date.parse(value.published)))) &&
    (!value.configured || !validateSettings(s)) &&
    (value.configured || (!s.broker && !s.ca)) &&
    (!s.enabled || value.configured) &&
    (value.state !== "online" || (s.enabled && !!value.published))
  );
}

export function sameProfile(a: Settings, b: Settings) {
  return (Object.keys(a) as (keyof Settings)[]).every((k) => a[k] === b[k]);
}

export function validateSettings(s: Settings) {
  const { broker, plain_lan, ca, client_id, topic_prefix, interval_seconds } =
    s;
  if (!/^[\w-]{1,23}$/.test(client_id))
    return "Use 1–23 letters A–Z, digits, hyphens or underscores for the client ID.";
  if (
    !/^[a-z0-9][\w-]*(\/[a-z0-9][\w-]*)*$/i.test(topic_prefix) ||
    topic_prefix.length > 128 ||
    topic_prefix.split("/")[0] === "homeassistant"
  )
    return "Use a topic prefix without wildcards or the reserved homeassistant root.";
  if (
    !Number.isInteger(interval_seconds) ||
    interval_seconds < 5 ||
    interval_seconds > 3600
  )
    return "Check the settings and try again.";
  if (plain_lan) {
    const ip = broker.match(
      /^mqtt:\/\/(\[[\da-f:.]+\]|[^/?#@\s:]+):1883$/i,
    )?.[1];
    if (!ip || ca || !privateIP(ip))
      return "Use a private IP on port 1883 without a CA, or choose TLS.";
  } else if (
    !/^mqtts:\/\/(?:[a-z0-9][a-z0-9.-]*|\[[\da-f:.]+\]):888[34]$/i.test(
      broker,
    ) ||
    /^mqtts:\/\/localhost:/i.test(broker)
  )
    return "Use TLS on port 8883 or 8884. A new broker or CA requires fresh credentials.";
  if (
    ca &&
    !/^-----BEGIN CERTIFICATE-----\s+[a-zA-Z0-9+/=\s]+-----END CERTIFICATE-----\s*$/.test(
      ca,
    )
  )
    return "Enter one CA certificate in PEM format without a private key.";
}

// The server also checks the resolved address and parses the certificate.
function privateIP(host: string) {
  if (host.startsWith("[")) {
    try {
      return /^\[f[cd][0-9a-f]{2}:/.test(new URL("http://" + host).hostname);
    } catch {
      return false;
    }
  }
  const parts = host.split(".");
  if (
    parts.length !== 4 ||
    !parts.every((p) => /^(0|[1-9]\d{0,2})$/.test(p) && Number(p) < 256)
  )
    return false;
  const [a, b] = parts.map(Number);
  return (
    a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  );
}
