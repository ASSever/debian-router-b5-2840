import {
  FirewallPolicyEditor,
  type PolicyRule,
  type PolicyWarning,
} from "./FirewallPolicyEditor";
import { knownMessage, useLocale } from "./locale";
import {
  DeviceInternetEditor,
  type DeviceRule,
  type DeviceState,
} from "./DeviceInternetEditor";
import type { ApiRequest } from "./api";
import { useApi } from "./auth";
import { useEffect, useId, useState, type FormEvent } from "react";

const endpoint = "/api/network/firewall/rules";
const maxEntries = 32;

export type FirewallTransaction = {
  transaction_id: string;
  expires_at: string;
};
type Forward = {
  protocol: "tcp" | "udp" | "tcp+udp";
  name?: string;
  enabled?: boolean;
  wan_end?: number;
  sources?: string[];
  hairpin?: boolean;
  wan_port: number;
  lan_address: string;
  lan_port: number;
};
type RuleSettings = {
  devices?: DeviceRule[] | null;
  forwards: Forward[];
  allow: string[];
  block: string[];
  policy?: PolicyRule[] | null;
  revision?: string;
};
type Draft = {
  devices: DeviceRule[];
  forwards: (Forward & { id: number; sourceText: string })[];
  allow: string;
  block: string;
  policy: PolicyRule[];
};
type Counters = Record<string, { packets: string; bytes: string }>;
type Status = {
  device_states?: DeviceState[];
  nat_warning?: string;
  rules: RuleSettings;
  counters: Counters | null;
  warnings?: PolicyWarning[];
  policy_zones?: string[];
  policy_editable?: boolean;
  ipv6_routed?: boolean;
};

async function request<T>(
  api: ApiRequest,
  settings?: RuleSettings,
): Promise<T> {
  const response = await api(endpoint, {
    timeoutMs: 20_000,
    ...(settings && {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(settings),
    }),
  });
  const data = await response.json();
  if (response.ok) return data;
  if (data.error === "invalid_firewall_rules") {
    throw new Error(
      "Check rule zones, address families, CIDRs, MAC addresses, ports and entry limits.",
    );
  }
  if (data.error === "network_change_pending") {
    throw new Error("Finish the current network change first.");
  }
  if (data.error === "firewall_rules_revision_conflict") {
    throw new Error(
      "Firewall rules changed. Reload the page before applying again.",
    );
  }
  throw new Error("Firewall rules are unavailable.");
}

function Counter({
  counters,
  name,
}: {
  counters: Counters | null;
  name: string;
}) {
  const { t, number } = useLocale();
  const value = counters?.[name];
  const formatCounter = (raw: string) =>
    /^\d+$/.test(raw) ? number(BigInt(raw)) : "—";
  return (
    <span>
      {value
        ? t("{packets} packets · {bytes} bytes", {
            packets: formatCounter(value.packets),
            bytes: formatCounter(value.bytes),
          })
        : "—"}
    </span>
  );
}

export default function FirewallRulesPanel({
  readOnly,
  onPending,
}: {
  readOnly: boolean;
  onPending(value: FirewallTransaction): void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const [draft, setDraft] = useState<Draft>();
  const [counters, setCounters] = useState<Counters | null>(null);
  const [status, setStatus] = useState<Status>();
  const [policyEdited, setPolicyEdited] = useState(false);
  const [devicesEdited, setDevicesEdited] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const sourceListId = useId();

  useEffect(() => {
    let active = true;
    void request<Status>(api)
      .then((status) => {
        const { rules, counters } = status;
        if (!active) return;
        setDraft({
          devices: rules.devices ?? [],
          forwards: rules.forwards.map((forward, id) => ({
            ...forward,
            id,
            sourceText: (forward.sources ?? []).join("\n"),
          })),
          allow: rules.allow.join("\n"),
          block: rules.block.join("\n"),
          policy: (rules.policy ?? []).map((rule) => ({
            ...rule,
            source_cidr: rule.source_cidr ?? "",
            destination_cidr: rule.destination_cidr ?? "",
            source_mac: rule.source_mac ?? "",
            comment: rule.comment ?? "",
            first_port: rule.first_port ?? 0,
            last_port: rule.last_port ?? 0,
          })),
        });
        setStatus(status);
        setPolicyEdited(false);
        setDevicesEdited(false);
        setCounters(counters);
      })
      .catch(() => {
        if (active) {
          setDraft(undefined);
          setCounters(null);
          setMessage("Could not load firewall rules.");
        }
      });
    return () => {
      active = false;
    };
  }, [api]);

  function editForward(
    id: number,
    fields: Partial<Forward & { sourceText: string }>,
  ) {
    if (draft)
      setDraft({
        ...draft,
        forwards: draft.forwards.map((forward) =>
          forward.id === id ? { ...forward, ...fields } : forward,
        ),
      });
  }

  async function refreshCounters() {
    setBusy(true);
    setMessage("");
    try {
      const current = await request<Status>(api);
      if (current.rules.revision !== status?.rules.revision) {
        setCounters(null);
        if (status) setStatus({ ...status, device_states: undefined });
        setMessage(
          "Firewall rules changed. Reload the page before applying again.",
        );
      } else {
        setCounters(current.counters);
        setStatus(current);
      }
    } catch {
      setCounters(null);
      if (status) setStatus({ ...status, device_states: undefined });
      setMessage("Could not refresh rule counters.");
    } finally {
      setBusy(false);
    }
  }

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!draft) return;
    setBusy(true);
    setMessage("");
    try {
      const split = (list: string) => list.trim().split(/\s+/).filter(Boolean);
      onPending(
        await request<FirewallTransaction>(api, {
          forwards: draft.forwards.map((row) => ({
            protocol: row.protocol,
            wan_port: row.wan_port,
            wan_end: row.wan_end,
            lan_address: row.lan_address.trim(),
            lan_port: row.lan_port,
            name: row.name,
            enabled: row.enabled,
            hairpin: row.hairpin,
            sources: split(row.sourceText),
          })),
          allow: split(draft.allow),
          block: split(draft.block),
          revision: status?.rules.revision,
          ...(status?.policy_editable && {
            policy: draft.policy,
            devices: draft.devices,
          }),
        }),
      );
    } catch (error) {
      setMessage(knownMessage(error, "Could not apply rules."));
    } finally {
      setBusy(false);
    }
  }

  const operationDisabled = busy || readOnly;
  return (
    <section aria-label={t("Port forwarding and source lists")}>
      <h4>{t("Port forwarding")}</h4>
      {status?.nat_warning === "shared_ipv4" && (
        <p role="status">
          {t("Shared WAN IPv4. CGNAT may prevent inbound connections.")}
        </p>
      )}
      {status?.nat_warning === "private_ipv4" && (
        <p role="status">
          {t("Private WAN IPv4. Check for double NAT upstream.")}
        </p>
      )}
      <p>
        {t(
          "WAN reachability requires an external test. Ranges map in order from the LAN port. Up to 128 protocol and port pairs, including disabled rules.",
        )}
      </p>
      {!draft && !message && (
        <p role="status">{t("Loading firewall rules…")}</p>
      )}
      {draft && (
        <form onSubmit={(event) => void apply(event)}>
          {draft.forwards.map((forward, index) => (
            <fieldset disabled={operationDisabled} key={forward.id}>
              <legend>
                {t("Port forward") + " "}
                {index + 1}
              </legend>
              <div className="static-wan-fields">
                <label className="static-wan-field">
                  {t("Forward name")}
                  <input
                    maxLength={32}
                    value={forward.name ?? ""}
                    onChange={(event) =>
                      editForward(forward.id, { name: event.target.value })
                    }
                  />
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={forward.enabled ?? true}
                    onChange={(event) =>
                      editForward(forward.id, { enabled: event.target.checked })
                    }
                  />
                  {t("Enabled")}
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={forward.hairpin ?? false}
                    onChange={(event) =>
                      editForward(forward.id, { hairpin: event.target.checked })
                    }
                  />
                  {t("IPv4 hairpin for the main LAN")}
                </label>
                <label className="static-wan-field">
                  {t("Protocol")}
                  <select
                    value={forward.protocol}
                    onChange={(event) =>
                      editForward(forward.id, {
                        protocol: event.target.value as Forward["protocol"],
                      })
                    }
                  >
                    <option value="tcp">TCP</option>
                    <option value="udp">UDP</option>
                    <option value="tcp+udp">TCP + UDP</option>
                  </select>
                </label>
                <label className="static-wan-field">
                  {t("WAN port")}
                  <input
                    type="number"
                    required
                    min={1}
                    max={65535}
                    value={forward.wan_port || ""}
                    onChange={(event) =>
                      editForward(forward.id, {
                        wan_port: Number(event.target.value),
                      })
                    }
                  />
                </label>
                <label className="static-wan-field">
                  {t("Last WAN port (optional)")}
                  <input
                    type="number"
                    min={forward.wan_port || 1}
                    max={65535}
                    value={forward.wan_end || ""}
                    onChange={(event) =>
                      editForward(forward.id, {
                        wan_end: Number(event.target.value),
                      })
                    }
                  />
                </label>
                <label className="static-wan-field">
                  {t(
                    "Allowed sources including hairpin (IPv4 or CIDR, one per line)",
                  )}
                  <textarea
                    rows={2}
                    value={forward.sourceText}
                    onChange={(event) =>
                      editForward(forward.id, {
                        sourceText: event.target.value,
                      })
                    }
                  />
                </label>
                <label className="static-wan-field">
                  {t("LAN IPv4 address")}
                  <input
                    required
                    inputMode="decimal"
                    value={forward.lan_address}
                    onChange={(event) =>
                      editForward(forward.id, {
                        lan_address: event.target.value,
                      })
                    }
                  />
                </label>
                <label className="static-wan-field">
                  {t("LAN port")}
                  <input
                    type="number"
                    required
                    min={1}
                    max={65535}
                    value={forward.lan_port || ""}
                    onChange={(event) =>
                      editForward(forward.id, {
                        lan_port: Number(event.target.value),
                      })
                    }
                  />
                </label>
              </div>
              <div className="static-wan-actions">
                <Counter
                  counters={counters}
                  name={`forward_${forward.protocol.replace("+", "_")}_${forward.wan_port}`}
                />
                <button
                  type="button"
                  className="danger-button"
                  onClick={() =>
                    setDraft({
                      ...draft,
                      forwards: draft.forwards.filter(
                        (row) => row.id !== forward.id,
                      ),
                    })
                  }
                >
                  {t("Remove")}
                </button>
              </div>
            </fieldset>
          ))}
          <button
            type="button"
            className="refresh-button"
            disabled={operationDisabled || draft.forwards.length >= maxEntries}
            onClick={() =>
              setDraft({
                ...draft,
                forwards: [
                  ...draft.forwards,
                  {
                    id:
                      Math.max(-1, ...draft.forwards.map((row) => row.id)) + 1,
                    protocol: "tcp",
                    enabled: false,
                    sourceText: "",
                    wan_port: 0,
                    lan_address: "",
                    lan_port: 0,
                  },
                ],
              })
            }
          >
            {t("Add port forward")}
          </button>
          {status?.policy_editable && (
            <FirewallPolicyEditor
              rules={draft.policy}
              zones={status.policy_zones ?? ["lan", "wan"]}
              disabled={operationDisabled}
              ipv6Routed={Boolean(status.ipv6_routed)}
              warnings={policyEdited ? [] : (status.warnings ?? [])}
              counter={(position) => (
                <Counter
                  counters={policyEdited ? null : counters}
                  name={`policy_${position}`}
                />
              )}
              onChange={(policy) => {
                setDraft({ ...draft, policy });
                setPolicyEdited(true);
              }}
            />
          )}
          {status?.policy_editable && (
            <DeviceInternetEditor
              rules={draft.devices}
              states={status.device_states}
              edited={devicesEdited}
              zones={status.policy_zones ?? ["lan"]}
              disabled={operationDisabled}
              onChange={(devices) => {
                setDraft({ ...draft, devices });
                setDevicesEdited(true);
              }}
            />
          )}
          <h4>{t("WAN source address lists")}</h4>
          <p>
            {t(
              "Enter one IPv4 address or CIDR per line. Blocked sources take priority. Leaving the allow list empty permits all sources outside the block list.",
            )}
          </p>
          <div className="static-wan-fields">
            <div className="static-wan-field">
              <label htmlFor={sourceListId + "-allow"}>{t("Allow")}</label>
              <textarea
                id={sourceListId + "-allow"}
                rows={3}
                disabled={operationDisabled}
                value={draft.allow}
                onChange={(event) =>
                  setDraft({ ...draft, allow: event.target.value })
                }
              />
            </div>
            <div className="static-wan-field">
              <label htmlFor={sourceListId + "-block"}>{t("Block")}</label>
              <textarea
                id={sourceListId + "-block"}
                rows={3}
                disabled={operationDisabled}
                value={draft.block}
                onChange={(event) =>
                  setDraft({ ...draft, block: event.target.value })
                }
              />
            </div>
          </div>
          <ul>
            <li>
              {t("Matched allow list ·")}{" "}
              <Counter counters={counters} name="source_allowed" />
            </li>
            <li>
              {t("Matched block list ·")}{" "}
              <Counter counters={counters} name="source_blocked" />
            </li>
            <li>
              {t("Outside allow list ·")}{" "}
              <Counter counters={counters} name="source_not_allowed" />
            </li>
          </ul>
          <p>{t("Counters reset when the firewall table is reloaded.")}</p>
          <div className="static-wan-actions">
            <button
              type="submit"
              className="primary-button"
              disabled={operationDisabled}
            >
              {t("Apply firewall rules temporarily")}
            </button>
            <button
              type="button"
              className="refresh-button"
              disabled={busy}
              onClick={() => void refreshCounters()}
            >
              {t("Refresh counters")}
            </button>
          </div>
        </form>
      )}
      {message && (
        <p className="static-wan-feedback" role="alert">
          {t(message)}
        </p>
      )}
    </section>
  );
}
