export const endpoint = "/api/proxy/subscription";
export const reasons: Record<string, string> = {
  refresh_limited: "Wait ten seconds between refreshes.",
  server_in_use:
    "Remove this server from the active profile before replacing or deleting it.",
  proxy_profile_unavailable: "Cannot check active profile dependencies.",
  invalid_subscription:
    "Enter a list of server links or a Base64 subscription.",
  invalid_subscription_url: "Use an HTTPS subscription URL on a public host.",
  subscription_fetch_failed: "The subscription could not be downloaded.",
  subscription_too_large: "The subscription exceeds the size or entry limit.",
  subscription_import_in_progress: "Another subscription import is running.",
  subscription_storage_failed:
    "The router could not access the saved subscription.",
  unauthorized: "Sign in again to import a subscription.",
  invalid_server_uri: "Invalid server link.",
  invalid_server_port: "Invalid server port.",
  invalid_server_credentials: "Invalid or missing server credential.",
  invalid_server_options: "Invalid server options.",
  unsupported_server_options: "Unsupported server options.",
  unsupported_protocol: "Unsupported protocol.",
  line_too_long: "Server link is too long.",
  provider_options_unverified:
    "Provider-specific options require review before use.",
  subscription_changed:
    "The saved subscription changed. Reload before checking.",
  subscription_busy: "Another proxy operation is in progress.",
  server_not_found: "The selected entry is no longer available.",
  server_dns_failed: "The router could not resolve the server address.",
  nonpublic_destination: "The server must resolve to a public address.",
  unsupported_options: "The selected entry requires unsupported options.",
  worker_unavailable: "The sing-box check could not start.",
  config_rejected: "sing-box rejected the test configuration.",
  worker_start_failed: "The temporary proxy did not become ready.",
  proxy_request_failed: "The HTTPS request through this server failed.",
  unexpected_http_status: "The test destination returned an unexpected status.",
  timed_out: "The check timed out.",
  canceled: "The check was canceled.",
};

export type Report = {
  id?: string;
  imported: number;
  rejected: number;
  sources?: {
    id: string;
    name: string;
    managed?: boolean;
    internal?: boolean;
    interval_minutes?: number;
    last_refresh?: number;
    next_refresh?: number;
    failure?: string;
  }[];
  rows: {
    server_id?: number;
    source_id?: string;
    line: number;
    protocol?: string;
    error?: string;
    warning?: string;
  }[];
};

export type CheckResult = {
  status: "passed" | "failed";
  reason?: string;
  elapsed_ms: number;
};

export const protocolNames: Record<string, string> = {
  vless: "VLESS",
  hysteria2: "Hysteria2",
};

export type Batch = {
  generation: string;
  revision: string;
  target: string;
  running: boolean;
  stale: boolean;
  results: {
    line: number;
    status: string;
    reason?: string;
    elapsed_ms: number;
    checked_at?: number;
  }[];
};

export function validReport(report: Report) {
  if (
    !Array.isArray(report?.rows) ||
    report.rows.length > 256 ||
    !Array.isArray(report.sources ?? []) ||
    !Number.isInteger(report.imported) ||
    !Number.isInteger(report.rejected) ||
    report.imported < 0 ||
    report.rejected < 0 ||
    report.rows.length !== report.imported + report.rejected ||
    (report.imported > 0 && !report.id)
  )
    return false;
  const sources = new Set<string>(),
    servers = new Set<number>();
  for (const src of report.sources ?? []) {
    if (
      typeof src.id !== "string" ||
      !src.id ||
      typeof src.name !== "string" ||
      sources.has(src.id)
    )
      return false;
    sources.add(src.id);
  }
  for (const row of report.rows) {
    if (
      !Number.isSafeInteger(row?.line) ||
      row.line < 1 ||
      (row.source_id && !sources.has(row.source_id))
    )
      return false;
    if (row.error) continue;
    const id = row.server_id ?? row.line;
    if (
      !Number.isSafeInteger(id) ||
      id < 1 ||
      servers.has(id) ||
      !Object.hasOwn(protocolNames, row.protocol ?? "")
    )
      return false;
    servers.add(id);
  }
  return servers.size === report.imported;
}
