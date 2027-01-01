import { flushSync } from "react-dom";
import RuleBook from "./RuleBook";
import { forwardLimits } from "./forwardLimits";
import { confirmedAddresses, DeviceOriginContext } from "./deviceOriginContext";
import { useNetworkTransaction } from "./networkTransaction";
import FieldInput from "./FieldInput";
import { useDraftBaseline } from "./drafts";
import PanelReadNotice from "./PanelReadNotice";
import { usePanelRead } from "./usePanelRead";
import {
  FirewallPolicyEditor,
  type PolicyRule,
  type PolicyWarning,
} from "./FirewallPolicyEditor";
import { useLocale } from "./locale";
import {
  DeviceInternetEditor,
  type DeviceRule,
  type DeviceState,
} from "./DeviceInternetEditor";
import { ApiError, requireOK, type ApiRequest } from "./api";
import { useApi } from "./auth";
import {
  useContext,
  useLayoutEffect,
  useCallback,
  useRef,
  useId,
  useState,
  type FormEvent,
} from "react";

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
  revision: string;
};
export type Draft = {
  devices: DeviceRule[];
  forwards: (Forward & { id: number; sourceText: string })[];
  allow: string;
  block: string;
  policy: PolicyRule[];
};
type Counters = Record<string, { packets: string; bytes: string }>;
export type Status = {
  device_states?: DeviceState[];
  nat_warning?: string;
  rules: RuleSettings;
  counters: Counters | null;
  warnings?: PolicyWarning[];
  policy_zones?: string[];
  policy_editable?: boolean;
  ipv6_routed?: boolean;
};

async function request(
  api: ApiRequest,
  settings: RuleSettings,
): Promise<FirewallTransaction> {
  const response = await api(endpoint, {
    timeoutMs: 20_000,
    method: "PUT",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(settings),
  });
  const data = await (await requireOK(response)).json();
  if (
    response.status !== 202 ||
    !/^[0-9a-f]{32}$/.test(data?.transaction_id) ||
    !Number.isFinite(Date.parse(data?.expires_at))
  )
    throw new Error();
  return data;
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

type Props = {
  onReady: (ready: boolean) => void;
  readOnly: boolean;
  onPending(value: FirewallTransaction): void;
};
export default function FirewallRulesPanel(props: Props) {
  const [generation, reload] = useState(0);
  return (
    <Editor key={generation} {...props} discard={() => reload((n) => n + 1)} />
  );
}

function Editor({
  readOnly,
  onReady,
  onPending,
  discard,
}: Props & { discard: () => void }) {
  const { t } = useLocale();
  const api = useApi();
  const network = useNetworkTransaction();
  const form = useRef<HTMLFormElement>(null);
  const writing = useRef(false);
  const client = useContext(DeviceOriginContext);
  const addresses = client
    ? confirmedAddresses(client).filter((ip) => !ip.includes(":"))
    : [];
  const [active, setActive] = useState("acl");
  const [locked, setLocked] = useState(false);
  const [forwardEdited, setForwardEdited] = useState(false);
  // Move focus with the commit that reveals an editor. A deferred callback
  // would take focus back from a field the user already started editing.
  const focusAfterRender = useRef<string | null>(null);
  function select(key: string, back = false) {
    const part = back ? "rule" : "editor";
    const selector = "[data-" + part + '="' + key + '"]';
    if (key === active) {
      form.current?.querySelector<HTMLElement>(selector)?.focus();
      return;
    }
    focusAfterRender.current = selector;
    setActive(key);
  }
  useLayoutEffect(() => {
    const selector = focusAfterRender.current;
    if (!selector) return;
    focusAfterRender.current = null;
    const target = form.current?.querySelector<HTMLElement>(selector);
    target?.focus();
    target?.scrollIntoView?.({ block: "nearest" });
  }, [active]);

  const [draft, setDraft] = useState<Draft>();
  const revision = useRef<string | undefined>(undefined);
  const [conflict, setConflict] = useState("");
  const [status, setStatus] = useState<Status>();
  const [policyEdited, setPolicyEdited] = useState(false);
  const [devicesEdited, setDevicesEdited] = useState(false);
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  useDraftBaseline(
    !!draft,
    draft && {
      ...draft,
      forwards: draft.forwards.map(({ id, ...fields }) => {
        void id;
        return fields;
      }),
    },
  );
  const sourceListId = useId();

  const receive = useCallback((status: Status, initial: boolean) => {
    const { rules } = status;
    if (
      !/^[a-f0-9]{64}$/.test(rules?.revision) ||
      !Array.isArray(rules.forwards) ||
      !Array.isArray(rules.allow) ||
      !Array.isArray(rules.block) ||
      !Array.isArray(rules.devices ?? []) ||
      !Array.isArray(rules.policy ?? [])
    )
      throw new Error();
    if (initial) {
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
      revision.current = rules.revision;
    }
    const changed = revision.current !== rules.revision;
    if (changed) setConflict(rules.revision);
    if (!changed) setStatus(status);
  }, []);
  const read = usePanelRead(endpoint, receive);
  const outdated = !!read.error || !!conflict || locked;
  useLayoutEffect(() => {
    onReady(Boolean(status) && !outdated && !read.loading);
    return () => onReady(false);
  }, [status, outdated, read.loading, onReady]);
  const issue = draft ? forwardLimits(draft.forwards, t) : "";
  const listsEdited =
    draft &&
    (draft.allow !== status?.rules.allow.join("\n") ||
      draft.block !== status?.rules.block.join("\n"));
  const counters = outdated ? null : (status?.counters ?? null);
  const operationDisabled = busy || readOnly || read.loading || outdated;

  function editForward(
    id: number,
    fields: Partial<Forward & { sourceText: string }>,
  ) {
    setForwardEdited(true);
    if (draft)
      setDraft({
        ...draft,
        forwards: draft.forwards.map((forward) =>
          forward.id === id ? { ...forward, ...fields } : forward,
        ),
      });
  }

  async function apply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (
      !draft ||
      !status ||
      writing.current ||
      document.hidden ||
      operationDisabled ||
      issue
    )
      return;
    // A hidden editor can have an incomplete draft. Reveal it before native validation.
    const invalid = event.currentTarget.querySelector<HTMLInputElement>(
      "input:invalid,textarea:invalid,select:invalid",
    );
    if (invalid) {
      const key = invalid.closest<HTMLElement>("[data-editor]")?.dataset.editor;
      if (key) flushSync(() => setActive(key));
      invalid.focus();
      invalid.reportValidity();
      return;
    }
    writing.current = true;
    setBusy(true);
    setMessage("");
    try {
      const split = (list: string) => list.trim().split(/\s+/).filter(Boolean);
      onPending(
        await request(api, {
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
          revision: status.rules.revision,
          ...(status?.policy_editable && {
            policy: draft.policy,
            devices: draft.devices,
          }),
        }),
      );
    } catch (error) {
      const code = error instanceof ApiError ? error.code : undefined;
      if (code === "invalid_firewall_rules") {
        setMessage(
          "Check rule zones, address families, CIDRs, MAC addresses, ports and entry limits.",
        );
      } else if (code !== "device_binding_changed") {
        setLocked(true);
        setMessage(
          code === "firewall_rules_revision_conflict"
            ? "Rules changed. Compare revisions before discarding this draft."
            : code === "network_change_pending"
              ? "Finish the current network change first."
              : "Check the operation and reload the firewall status before retrying.",
        );
        network.refresh();
        read.refresh();
      }
    } finally {
      writing.current = false;
      setBusy(false);
    }
  }

  return (
    <section
      className="rule-workspace"
      aria-label={t("Port forwarding and source lists")}
    >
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
      <PanelReadNotice
        read={read}
        loading="Loading firewall rules…"
        failure={
          draft
            ? "Could not refresh rule counters."
            : "Could not load firewall rules."
        }
        refresh={draft ? "Refresh counters" : "Reload firewall rules"}
        stale={!!draft}
        busy={busy}
      />
      {conflict && (
        <p role="alert">
          <span aria-hidden="true">⚠ </span>
          {t("Server revision")} <code>{conflict}</code>
        </p>
      )}
      {draft && !read.denied && (
        <form ref={form} noValidate onSubmit={(event) => void apply(event)}>
          <p>
            {t("Draft revision")} <code>{status?.rules.revision}</code>
          </p>
          {(locked || conflict) && (
            <button
              type="button"
              className="refresh-button"
              disabled={busy || read.blocked || readOnly}
              onClick={discard}
            >
              {t("Discard draft and reload rules")}
            </button>
          )}
          <RuleBook
            draft={draft}
            active={active}
            select={select}
            editable={!!status?.policy_editable}
          />
          {issue && <p role="alert">{issue}</p>}
          <div className="rule-editors">
            {draft.forwards.map((forward, index) => (
              <fieldset
                tabIndex={-1}
                data-editor={"forward-" + index}
                hidden={active !== "forward-" + index}
                disabled={operationDisabled}
                key={forward.id}
              >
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
                        editForward(forward.id, {
                          enabled: event.target.checked,
                        })
                      }
                    />
                    {t("Enabled")}
                  </label>
                  <label>
                    <input
                      type="checkbox"
                      checked={forward.hairpin ?? false}
                      onChange={(event) =>
                        editForward(forward.id, {
                          hairpin: event.target.checked,
                        })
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
                    <FieldInput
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
                    <FieldInput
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
                    <FieldInput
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
                  {addresses.map((ip) => (
                    <button
                      type="button"
                      className="refresh-button"
                      key={ip}
                      onClick={() =>
                        editForward(forward.id, { lan_address: ip })
                      }
                    >
                      {t("Use client address {address}", { address: ip })}
                    </button>
                  ))}
                  {client &&
                    !addresses.includes(forward.lan_address.trim()) && (
                      <p>
                        {t("This target does not match the selected client.")}
                      </p>
                    )}
                  <label className="static-wan-field">
                    {t("LAN port")}
                    <FieldInput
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
                    counters={forwardEdited || listsEdited ? null : counters}
                    name={`forward_${forward.protocol.replace("+", "_")}_${forward.wan_port}`}
                  />
                  <button
                    type="button"
                    className="danger-button"
                    onClick={() => {
                      select("acl", true);
                      setForwardEdited(true);
                      setDraft({
                        ...draft,
                        forwards: draft.forwards.filter(
                          (row) => row.id !== forward.id,
                        ),
                      });
                    }}
                  >
                    {t("Remove")}
                  </button>
                </div>
              </fieldset>
            ))}
            <button
              type="button"
              className="refresh-button"
              disabled={
                operationDisabled || draft.forwards.length >= maxEntries
              }
              onClick={() => {
                select("forward-" + draft.forwards.length);
                setForwardEdited(true);
                setDraft({
                  ...draft,
                  forwards: [
                    ...draft.forwards,
                    {
                      id:
                        Math.max(-1, ...draft.forwards.map((row) => row.id)) +
                        1,
                      protocol: "tcp",
                      enabled: false,
                      sourceText: "",
                      wan_port: 0,
                      lan_address: "",
                      lan_port: 0,
                    },
                  ],
                });
              }}
            >
              {t("Add port forward")}
            </button>
            {status?.policy_editable && (
              <FirewallPolicyEditor
                active={active}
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
                  const current = draft.policy[Number(active.split("-")[1])];
                  if (policy.length > draft.policy.length)
                    select("policy-" + (policy.length - 1));
                  else if (policy.length < draft.policy.length)
                    select("acl", true);
                  else if (current && policy.includes(current))
                    select("policy-" + policy.indexOf(current));
                  setDraft({ ...draft, policy });
                  setPolicyEdited(true);
                }}
              />
            )}
            {status?.policy_editable && (
              <DeviceInternetEditor
                active={active}
                rules={draft.devices}
                states={outdated ? undefined : status.device_states}
                edited={devicesEdited}
                zones={status.policy_zones ?? ["lan"]}
                disabled={operationDisabled}
                onChange={(devices) => {
                  if (devices.length > draft.devices.length)
                    select("device-" + (devices.length - 1));
                  else if (devices.length < draft.devices.length)
                    select("acl", true);
                  setDraft({ ...draft, devices });
                  setDevicesEdited(true);
                }}
              />
            )}
            <div hidden={active !== "acl"} tabIndex={-1} data-editor="acl">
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
                  <Counter
                    counters={listsEdited || forwardEdited ? null : counters}
                    name="source_allowed"
                  />
                </li>
                <li>
                  {t("Matched block list ·")}{" "}
                  <Counter
                    counters={listsEdited || forwardEdited ? null : counters}
                    name="source_blocked"
                  />
                </li>
                <li>
                  {t("Outside allow list ·")}{" "}
                  <Counter
                    counters={listsEdited || forwardEdited ? null : counters}
                    name="source_not_allowed"
                  />
                </li>
              </ul>
            </div>
          </div>
          <button
            type="button"
            className="refresh-button"
            onClick={() => select(active, true)}
          >
            {t("Back to selected rule")}
          </button>
          <p>{t("Counters reset when the firewall table is reloaded.")}</p>
          <div className="static-wan-actions">
            <button
              type="submit"
              className="primary-button"
              disabled={operationDisabled || !!issue}
            >
              {t("Apply firewall rules temporarily")}
            </button>
          </div>
        </form>
      )}
      {message && (
        <p className="static-wan-feedback" role="alert">
          <span aria-hidden="true">⚠ </span>
          {t(message)}
        </p>
      )}
    </section>
  );
}
