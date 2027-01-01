import { ruleAnchor, sections } from "./sections";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import DeviceLink from "./DeviceLink";
import { useLocale } from "./locale";
import { useApi } from "./auth";
import { different, useUnsaved } from "./drafts";
import { visibleInterval } from "./visibleInterval";
import ConfigurationDiff from "./ConfigurationDiff";
import {
  applies,
  affected,
  empty,
  exchange,
  invalid,
  nextId,
  pathTime,
  offline,
  preview,
  stale,
  type Policy,
  type Rule,
  type View,
} from "./pathDraft";
import "./pathEditor.css";

function Links({
  device,
  policy,
  guided = false,
}: {
  device: string;
  policy: Policy;
  guided?: boolean;
}) {
  const { t } = useLocale();
  const rules = policy.rules.filter((r) => applies(policy, r, device));
  if (!rules.length) return <span>{t("No rule for this source.")}</span>;
  return (
    <ul>
      {rules.map((r) => (
        <li key={r.id}>
          {guided ? (
            <DeviceLink
              to={sections.routing.path + "#" + ruleAnchor(r.id)}
              state={{ isolated: device }}
            >
              {r.id} · {r.destination} · {r.protocol.toUpperCase()} ·{" "}
              {r.profile}
            </DeviceLink>
          ) : (
            <a href={sections.routing.path + "#" + ruleAnchor(r.id)}>
              {r.id} · {r.destination} · {r.protocol.toUpperCase()}
            </a>
          )}
        </li>
      ))}
    </ul>
  );
}

export function IsolatedClients({ initial = "" }: { initial?: string }) {
  const api = useApi();
  const { t } = useLocale();
  const [started, begin] = useState(initial ? 1 : 0);
  const [selected, select] = useState(initial);
  const [view, setView] = useState<View | null>();
  const card = useRef<HTMLElement>(null);
  useLayoutEffect(() => {
    if (!started) return;
    const c = new AbortController();
    void exchange(api, c.signal, { mode: "read" })
      .then((next) => {
        if (!c.signal.aborted) setView(next);
      })
      .catch(() => {
        if (!c.signal.aborted) setView(null);
      });
    return () => c.abort();
  }, [api, started]);
  useEffect(() => {
    if (selected && view) card.current?.focus();
  }, [selected, view]);
  const groups =
    view?.policy.groups.filter((g) => g.members.includes(selected)) ?? [];
  const others = [...new Set(groups.flatMap((g) => g.members))].filter(
    (k) => k !== selected,
  );
  return (
    <section aria-label={t("Isolated path clients")} className="path-device">
      <button
        type="button"
        disabled={!!started && view === undefined}
        onClick={() => {
          setView(undefined);
          begin((n) => n + 1);
        }}
      >
        {t("Check isolated path clients")}
      </button>
      {view === null && <p role="alert">{t(offline)}</p>}
      {view && (
        <>
          <p>
            {t(
              "Isolated session only. LAN names, leases, VPN and limits are unavailable here.",
            )}
          </p>
          <div className="static-wan-actions">
            {view.devices.map((key) => (
              <button
                key={key}
                type="button"
                aria-pressed={key === selected}
                onClick={() => select(key)}
              >
                {key}
              </button>
            ))}
          </div>
          {selected &&
            (view.devices.includes(selected) ? (
              <section
                tabIndex={-1}
                ref={card}
                aria-label={t("Isolated client card")}
              >
                <h4>{selected}</h4>
                <p>
                  {t("Source groups")} ·{" "}
                  {groups.map((g) => g.name).join(", ") || "—"}
                </p>
                <p>
                  {t("Other group members")} · {others.join(", ") || "—"}
                </p>
                <Links policy={view.policy} device={selected} guided />
                <DeviceLink
                  to={sections.routing.path + "#path-add"}
                  state={{ isolated: selected }}
                >
                  {t("Edit rules for this client")}
                </DeviceLink>
              </section>
            ) : (
              <p role="alert">{t(stale)}</p>
            ))}
        </>
      )}
    </section>
  );
}

export function DevicePaths({ device }: { device: string }) {
  const api = useApi();
  const { t } = useLocale();
  const [view, setView] = useState<View>();
  const [failed, setFailed] = useState(false);
  const [loading, setLoading] = useState(false);
  const ref = useRef<AbortController | null>(null);
  useLayoutEffect(() => () => ref.current?.abort(), []);
  async function read() {
    const c = new AbortController();
    ref.current = c;
    setView(undefined);
    setFailed(false);
    setLoading(true);
    try {
      const next = await exchange(api, c.signal, { mode: "read" });
      if (!c.signal.aborted) setView(next);
    } catch {
      if (!c.signal.aborted) setFailed(true);
    } finally {
      if (!c.signal.aborted) setLoading(false);
    }
  }
  return (
    <div className="path-device">
      <button type="button" disabled={loading} onClick={read}>
        {t("Find isolated rules for this device")}
      </button>
      {loading && <p role="status">{t("Reading path rules…")}</p>}
      {failed && <p role="alert">{t(offline)}</p>}
      {view && <Links device={device} policy={view.policy} />}
    </div>
  );
}

function PolicyFields({
  client,
  policy,
  view,
  onChange,
}: {
  client?: string;
  policy: Policy;
  view: View;
  onChange: (p: Policy) => void;
}) {
  const { t } = useLocale();
  const [sorted, sort] = useState(false);
  const { groups, aliases, rules } = policy;
  const ordered = sorted
    ? [...rules].sort(
        (a, b) =>
          a.destination.localeCompare(b.destination) ||
          a.id.localeCompare(b.id),
      )
    : rules;
  function focus(id: string) {
    requestAnimationFrame(() => document.getElementById(id)?.focus());
  }
  function move(i: number, by: number) {
    const next = rules.slice();
    const [rule] = next.splice(i, 1);
    next.splice(i + by, 0, rule);
    onChange({ ...policy, rules: next });
    focus(ruleAnchor(rule.id));
  }
  function patch(rule: Rule, change: Partial<Rule>) {
    onChange({
      ...policy,
      rules: rules.map((x) => (x === rule ? { ...x, ...change } : x)),
    });
  }
  function addRule() {
    const id = nextId(rules, "r");
    onChange({
      ...policy,
      rules: [
        ...rules,
        {
          id,
          source: "device:" + (client || view.devices[0]),
          destination: view.destinations[0],
          protocol: "any",
          profile: "block",
        },
      ],
    });
    focus(ruleAnchor(id));
  }
  return (
    <>
      <h4>{t("Source groups")}</h4>
      <div className="path-groups">
        {groups.map((g) => (
          <fieldset key={g.id} data-group={g.id}>
            <legend>{g.id}</legend>
            <label>
              {t("Group name")}
              <input
                id={"path-" + g.id}
                value={g.name}
                maxLength={64}
                onChange={(event) =>
                  onChange({
                    ...policy,
                    groups: groups.map((x) =>
                      g === x ? { ...x, name: event.target.value } : x,
                    ),
                  })
                }
              />
            </label>
            {view.devices.map((key) => (
              <label key={key} className="path-check">
                <input
                  type="checkbox"
                  checked={g.members.includes(key)}
                  onChange={(event) =>
                    onChange({
                      ...policy,
                      groups: groups.map((x) =>
                        x !== g
                          ? x
                          : {
                              ...x,
                              members: event.target.checked
                                ? [...g.members, key]
                                : g.members.filter((k) => k !== key),
                            },
                      ),
                    })
                  }
                />
                <bdi>{key}</bdi>
              </label>
            ))}
            <button
              type="button"
              disabled={rules.some((r) => r.source === "group:" + g.id)}
              onClick={() =>
                onChange({ ...policy, groups: groups.filter((x) => x !== g) })
              }
            >
              {t("Remove group")}
            </button>
          </fieldset>
        ))}
      </div>
      <div className="static-wan-actions">
        <button
          type="button"
          data-add-group=""
          disabled={groups.length >= 8}
          onClick={() => {
            const id = nextId(groups, "g");
            onChange({
              ...policy,
              groups: [
                ...groups,
                { id, name: id, members: client ? [client] : [] },
              ],
            });
            focus("path-" + id);
          }}
        >
          {t("Add group")}
        </button>
      </div>
      <h4>{t("Available actions")}</h4>
      <p>
        {t(
          "Direct and block are available in this scope. VPN, Proxy and Zapret require other executors.",
        )}
      </p>
      <p>
        {t(
          "Named profiles below use the same direct exit. Remove their rules before deleting them.",
        )}
      </p>
      {aliases.map((alias) => (
        <p key={alias}>
          {alias} ·{" "}
          <button
            type="button"
            data-remove-profile={alias}
            disabled={rules.some((r) => r.profile === alias)}
            onClick={() =>
              onChange({
                ...policy,
                aliases: aliases.filter((x) => x !== alias),
              })
            }
          >
            {t("Delete profile")}
          </button>
        </p>
      ))}
      <button
        type="button"
        data-add-profile=""
        disabled={aliases.length >= 8}
        onClick={() =>
          onChange({
            ...policy,
            aliases: [
              ...aliases,
              nextId(
                aliases.map((id) => ({ id })),
                "direct-",
              ),
            ],
          })
        }
      >
        {t("Add direct profile")}
      </button>
      <h4>{t("Rule order")}</h4>
      <p>
        {t(
          "Block always wins. Otherwise the first matching rule wins. Unmatched traffic is blocked.",
        )}
      </p>
      <label className="path-check">
        <input
          type="checkbox"
          data-sort=""
          checked={sorted}
          onChange={(event) => sort(event.target.checked)}
        />
        {t("Sort by destination for viewing only")}
      </label>
      {sorted && (
        <p role="status">
          {t("Turn off sorting to move rules. Priorities have not changed.")}
        </p>
      )}
      {!rules.length && <p>{t("No routing policies configured.")}</p>}
      {ordered.map((rule) => {
        const i = rules.indexOf(rule);
        return (
          <fieldset
            key={rule.id}
            data-rule={rule.id}
            id={ruleAnchor(rule.id)}
            tabIndex={-1}
          >
            <legend>
              #{i + 1} · {rule.id}
            </legend>
            <div className="path-fields">
              <label>
                {t("Source")}
                <select
                  name="source"
                  value={rule.source}
                  onChange={(event) =>
                    patch(rule, { source: event.target.value })
                  }
                >
                  {groups.map((g) => (
                    <option key={g.id} value={"group:" + g.id}>
                      {g.id} · {g.name}
                    </option>
                  ))}
                  {view.devices.map((key) => (
                    <option key={key} value={"device:" + key}>
                      {key}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                {t("Destination")}
                <select
                  name="destination"
                  value={rule.destination}
                  onChange={(event) =>
                    patch(rule, { destination: event.target.value })
                  }
                >
                  <option value="*">{t("All observed targets")}</option>
                  {view.destinations.map((d) => (
                    <option key={d}>{d}</option>
                  ))}
                </select>
              </label>
              <label>
                {t("Protocol")}
                <select
                  name="protocol"
                  value={rule.protocol}
                  onChange={(event) =>
                    patch(rule, { protocol: event.target.value })
                  }
                >
                  <option value="any">TCP + UDP</option>
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </label>
              <label>
                {t("Action")}
                <select
                  name="profile"
                  value={rule.profile}
                  onChange={(event) =>
                    patch(rule, { profile: event.target.value })
                  }
                >
                  <option value="block">{t("Block traffic")}</option>
                  <option value="direct">{t("Direct route")}</option>
                  {aliases.map((a) => (
                    <option key={a}>{a}</option>
                  ))}
                </select>
              </label>
            </div>
            <div className="static-wan-actions">
              <button
                type="button"
                data-up=""
                disabled={sorted || i === 0}
                onClick={() => move(i, -1)}
              >
                {t("Move up")}
              </button>
              <button
                type="button"
                data-down=""
                disabled={sorted || i === rules.length - 1}
                onClick={() => move(i, 1)}
              >
                {t("Move down")}
              </button>
              <button
                type="button"
                onClick={() => {
                  onChange({
                    ...policy,
                    rules: rules.filter((x) => x !== rule),
                  });
                  focus("path-add");
                }}
              >
                {t("Remove rule")}
              </button>
            </div>
          </fieldset>
        );
      })}
      <button
        id="path-add"
        type="button"
        disabled={rules.length >= 24}
        onClick={addRule}
      >
        {t("Add rule")}
      </button>
    </>
  );
}

function Explanation({ view, now }: { view: View; now: number }) {
  const { t, language } = useLocale();
  const [index, select] = useState(0);
  const flow = view.forecast[index] ?? view.forecast[0];
  const expired = !flow.until || flow.until <= now;
  const shadowed = flow.matches.filter((id) => id !== flow.rule);
  const reason: Record<string, string> = {
    deny: "Explicit block",
    selected: "First applicable rule",
    no_match: "No matching rule",
    unknown_destination: "DNS unknown or expired",
    unknown_source: "Source unknown or expired",
    ambiguous_destination: "Shared IP address",
  };
  return (
    <section className="path-explanation">
      <h4>{t("Forecast for a new flow")}</h4>
      <label>
        {t("Device and destination")}
        <select
          data-flow=""
          value={index}
          onChange={(e) => select(Number(e.target.value))}
        >
          {view.forecast.map((f, i) => (
            <option key={i} value={i}>
              {f.source} · {f.packet.source} → {f.packet.destination} ·{" "}
              {f.packet.protocol.toUpperCase()}/{f.packet.port}
            </option>
          ))}
        </select>
      </label>
      <p>
        <bdi>{flow.source}</bdi> · {flow.packet.source} →{" "}
        {flow.packet.destination} · {flow.packet.protocol.toUpperCase()}/
        {flow.packet.port}
      </p>
      <p
        role="status"
        data-choice={expired ? "unknown" : (flow.rule ?? "none")}
      >
        {expired ? (
          t("Unknown. Refresh the source and DNS observations.")
        ) : (
          <>
            <strong>
              {flow.rule ?? "—"} ·{" "}
              {t(flow.path === "direct" ? "Direct route" : "Block traffic")}
            </strong>{" "}
            · {t(reason[flow.reason] ?? "Unavailable")}
          </>
        )}
      </p>
      {flow.domain && (
        <p data-dns={expired ? "expired" : flow.domain.state}>
          DNS ·{" "}
          {expired
            ? t("DNS unknown or expired")
            : flow.domain.chain?.join(" → ")}{" "}
          {flow.domain.until &&
            !expired &&
            new Date(flow.domain.until * 1000).toLocaleTimeString(language)}
        </p>
      )}
      {!expired && shadowed.length > 0 && (
        <p className="settings-risk" data-shadow="">
          {t("Overlap. These rules are shadowed for this flow")} ·{" "}
          {shadowed.join(", ")}
        </p>
      )}
      {view.forecast.some((f) => f.matches.length > 1) && (
        <p>
          {t(
            "Some flows match multiple rules. Check precedence before applying.",
          )}
        </p>
      )}
    </section>
  );
}

export default function PathEditor({ focus = "" }: { focus?: string } = {}) {
  const { t, language } = useLocale();
  const api = useApi();
  const [base, setBase] = useState<View>();
  const [draft, setDraft] = useState<Policy>(empty);
  const [review, setReview] = useState<View>();
  const [confirmed, confirm] = useState(false);
  const [shared, agree] = useState(false);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [clock, tick] = useState(() => performance.now());
  const control = useRef<AbortController | null>(null);
  const reader = useRef<HTMLButtonElement>(null);
  const alert = useRef<HTMLParagraphElement>(null);
  const report = useRef<HTMLDivElement>(null);
  const dirty = !!base && different(draft, base.policy);
  useUnsaved(dirty);
  const live = review ?? base;
  const now = live ? pathTime(live, clock) : 0;
  const sending = useRef(false);
  const focusAfter = useRef<"read" | "report" | "error" | null>(null);
  useLayoutEffect(() => {
    if (busy || !focusAfter.current) return;
    const target = focusAfter.current;
    focusAfter.current = null;
    if (document.hidden) return;
    if (target === "error") {
      alert.current?.focus();
      return;
    }
    const linked =
      target === "read" &&
      (location.hash.startsWith("#path-rule-") || location.hash === "#path-add")
        ? document.getElementById(location.hash.slice(1))
        : null;
    (linked ?? report.current)?.focus();
  });
  function fresh(at: number) {
    return !!(
      review?.receipt &&
      review.expires &&
      review.revision === base?.revision &&
      review.generation === base?.generation &&
      at < review.expires
    );
  }
  function edit(policy: Policy) {
    setDraft(policy);
    setReview(undefined);
    confirm(false);
    agree(false);
    setSaved(false);
  }
  async function request(mode: "read" | "review" | "apply") {
    if (busy || sending.current) return;
    if (mode !== "read" && (!base || document.hidden || unavailable)) return;
    if (
      mode === "apply" &&
      (!dirty ||
        !confirmed ||
        !review ||
        (review.shared && !shared) ||
        !fresh(pathTime(review)))
    ) {
      tick(performance.now());
      return;
    }
    sending.current = true;
    control.current?.abort();
    const c = new AbortController();
    control.current = c;
    setBusy(true);
    setError("");
    setSaved(false);
    try {
      const next = await exchange(
        api,
        c.signal,
        mode === "read"
          ? { mode }
          : {
              mode,
              revision: base?.revision,
              ...(focus ? { focus } : {}),
              policy: draft,
              ...(mode === "apply"
                ? {
                    confirm: confirmed,
                    receipt: review?.receipt,
                    ...(shared ? { shared: true } : {}),
                  }
                : {}),
            },
      );
      if (c.signal.aborted) return;
      tick(performance.now());
      if (mode === "review") {
        // The review describes the draft, while policy still identifies
        // the currently installed rules. Never mix different scopes.
        if (
          !base ||
          next.generation !== base.generation ||
          different(next.devices, base.devices) ||
          different(next.destinations, base.destinations) ||
          different(next.policy, base.policy) ||
          (dirty &&
            (draft.groups.length > 0 || base.policy.groups.length > 0) &&
            !next.shared)
        )
          throw new Error(stale);
        setReview(next);
        confirm(false);
        agree(false);
      } else {
        if (
          mode === "apply" &&
          (!base || next.generation !== base.generation + 1)
        )
          throw new Error(stale);
        setBase(next);
        edit(next.policy);
        setSaved(mode === "apply");
      }
      focusAfter.current = mode === "read" ? "read" : "report";
    } catch (err) {
      if (c.signal.aborted) return;
      setReview(undefined);
      confirm(false);
      agree(false);
      const msg = err instanceof Error ? err.message : "";
      setError([stale, invalid].includes(msg) ? msg : offline);
      focusAfter.current = "error";
    } finally {
      sending.current = false;
      if (!c.signal.aborted) setBusy(false);
    }
  }
  useEffect(() => {
    if (!base) return;
    function refresh() {
      tick(performance.now());
    }
    const stop = visibleInterval(refresh, 1000);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", refresh);
    };
  }, [base]);
  // Cancel a queued read in the same commit that removes the editor.
  useLayoutEffect(() => {
    const id = location.hash.slice(1);
    function readLink() {
      if (
        !document.hidden &&
        ((focus && id === "path-add") ||
          /^path-rule-[a-z][a-z0-9_-]{0,62}$/.test(id))
      ) {
        reader.current?.click();
        document.removeEventListener("visibilitychange", readLink);
      }
    }
    document.addEventListener("visibilitychange", readLink);
    const frame = requestAnimationFrame(readLink);
    return () => {
      cancelAnimationFrame(frame);
      document.removeEventListener("visibilitychange", readLink);
      control.current?.abort();
    };
  }, [focus]);
  const lost = !!(
    focus &&
    live &&
    (!live.devices.includes(focus) ||
      !live.forecast.some((f) => f.source === focus && f.until > now))
  );
  const unavailable = lost || (!!error && error !== invalid);
  const canApply = fresh(now);
  return (
    <section
      id="path-editor"
      className="static-wan-form path-editor"
      aria-label={t("Path rule editor")}
    >
      <h3>{t("Path rule editor")}</h3>
      <ol className="path-stages" aria-label={t("Rule workflow")}>
        {["Read", "Copy", "Forecast", "Apply"].map((stage, index) => (
          <li
            key={stage}
            aria-current={
              index ===
              (!base || unavailable ? 0 : !dirty ? 1 : !canApply ? 2 : 3)
                ? "step"
                : undefined
            }
          >
            <span>{index + 1}</span> {t(stage)}
          </li>
        ))}
      </ol>
      {focus && (
        <>
          <p>
            {t("Selected client")} · <bdi>{focus}</bdi>
          </p>
          <DeviceLink to={sections.devices.path} state={{ isolated: focus }}>
            {t("Back to device card")}
          </DeviceLink>
          {lost && <p role="alert">{t(stale)}</p>}
        </>
      )}
      <p>
        {t(
          "Only the isolated agent session is editable. Closing the session drops its permissions. Device settings stay unchanged.",
        )}
      </p>
      <div className="static-wan-actions">
        <button
          type="button"
          className="refresh-button"
          ref={reader}
          data-read=""
          disabled={busy || dirty}
          onClick={() => request("read")}
        >
          {t("Read path rules")}
        </button>
        {dirty && base && (
          <button
            type="button"
            data-discard=""
            disabled={busy}
            onClick={() => edit(base.policy)}
          >
            {t("Discard copy")}
          </button>
        )}
      </div>
      {busy && <p role="status">{t("Reading path rules…")}</p>}
      {error && (
        <p ref={alert} tabIndex={-1} role="alert">
          {t(error)} {dirty && t("Discard the copy to reload.")}
        </p>
      )}
      {!base && (
        <p>
          {t(
            "Start the isolated path editor on the router before reading rules.",
          )}
        </p>
      )}
      {base && live && (
        <>
          {unavailable && (
            <p>{t("Last read only. The current generation is unknown.")}</p>
          )}
          {!unavailable && (
            <section
              className="path-observed"
              data-generation={base.generation}
            >
              <h4>
                {t("Applied generation")} · {base.generation}
              </h4>
              <p>
                {t("Scope counters at the last read")} ·{" "}
                {new Date(live.at * 1000).toLocaleTimeString(language)} ·{" "}
                {t("Allowed")} {live.allowed} · {t("Blocked")} {live.denied}
              </p>
              <p>
                {t("Counters include all clients and do not prove delivery.")}
              </p>
              {base.deadline > 0 && (
                <p data-deadline={base.deadline <= now ? "expired" : "active"}>
                  {t("First permission expires")} ·{" "}
                  {new Date(base.deadline * 1000).toLocaleTimeString(language)}{" "}
                  {base.deadline <= now && t("Expired. Verify traffic again.")}
                </p>
              )}
              {saved && (
                <p role="status">
                  {t(
                    "The kernel generation was read back. Verify the receiver separately.",
                  )}
                </p>
              )}
              <details>
                <summary>{t("Device cards")}</summary>
                {base.devices.map((device) => (
                  <section key={device} data-device={device}>
                    <h5>{device}</h5>
                    <Links policy={base.policy} device={device} />
                  </section>
                ))}
              </details>
            </section>
          )}
          <fieldset className="path-copy" disabled={busy || unavailable}>
            <legend>{t("Editable copy")}</legend>
            <div className="path-summary">
              <span>
                {t("Groups")} <strong>{draft.groups.length}/8</strong>
              </span>
              <span>
                {t("Rules")} <strong>{draft.rules.length}/24</strong>
              </span>
              <span>
                {t("Direct profiles")} <strong>{draft.aliases.length}/8</strong>
              </span>
            </div>
            <PolicyFields
              client={focus}
              policy={draft}
              view={base}
              onChange={edit}
            />
            <div className="static-wan-actions">
              <button type="button" data-clear="" onClick={() => edit(empty)}>
                {t("Clear the copy")}
              </button>
              <button
                type="button"
                className="primary-button"
                data-review=""
                onClick={() => request("review")}
              >
                {t("Forecast and compare")}
              </button>
            </div>
          </fieldset>
          <div ref={report} tabIndex={-1} className="path-review">
            {dirty && <h4>{t("Impact of this copy")}</h4>}
            {review && canApply && review.expires && (
              <p className="path-remaining">
                {t("Review valid for {count} s", {
                  count: review.expires - now,
                })}
              </p>
            )}
            {dirty && (
              <p data-affected="">
                {t(focus ? "Other affected clients" : "Affected clients")} ·{" "}
                {affected(base.policy, draft, base.devices)
                  .filter((key) => key !== focus)
                  .join(", ") || "—"}
              </p>
            )}
            {!unavailable && (!dirty || review) && (
              <Explanation view={live} now={now} />
            )}
            {dirty && !review && (
              <p>{t("Review the edited copy to refresh the forecast.")}</p>
            )}
            {review && (
              <>
                <ConfigurationDiff
                  plan={preview(base.policy, draft)}
                  after="Proposed value"
                />
                {dirty && <h4>{t("Replace session settings")}</h4>}
                {dirty &&
                  (!canApply || unavailable ? (
                    <p role="alert">
                      {t(
                        "Expired or missing evidence. Read the observations and review again.",
                      )}
                    </p>
                  ) : (
                    <>
                      {review.shared && (
                        <label className="path-check">
                          <input
                            type="checkbox"
                            data-shared=""
                            disabled={busy}
                            checked={shared}
                            onChange={(e) => agree(e.target.checked)}
                          />
                          {t("I checked the impact on all group members.")}{" "}
                          {affected(base.policy, draft, base.devices).join(
                            ", ",
                          )}
                        </label>
                      )}
                      <label className="path-check">
                        <input
                          type="checkbox"
                          data-confirm=""
                          disabled={busy}
                          checked={confirmed}
                          onChange={(e) => confirm(e.target.checked)}
                        />
                        {t(
                          "Replace this session’s rules and profiles with the reviewed copy.",
                        )}
                      </label>
                      <button
                        type="button"
                        data-apply=""
                        className="primary-button"
                        disabled={
                          busy || !confirmed || (review.shared && !shared)
                        }
                        onClick={() => request("apply")}
                      >
                        {t("Apply reviewed rules")}
                      </button>
                    </>
                  ))}
              </>
            )}
          </div>
        </>
      )}
    </section>
  );
}
