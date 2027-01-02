import { useUnsaved, different } from "./drafts";
import {
  preview,
  renameGroup,
  validProfile,
  type Profile,
  type Group,
} from "./proxyProfile";

import { useLocale } from "./locale";
import { useApi } from "./auth";
import { useRef, useState, type FormEvent } from "react";

const endpoint = "/api/proxy/profile";
const errors: Record<string, string> = {
  profile_changed: "Rules changed. Reopen the profile before applying.",
  invalid_proxy_profile:
    "The profile contains invalid groups, rules, or destinations.",
  server_not_found: "A group references a server line that is unavailable.",
  subscription_changed: "Reload the subscription before applying the profile.",
  subscription_busy: "Another proxy operation is in progress.",
  proxy_config_rejected: "sing-box rejected the profile during validation.",
  proxy_apply_rolled_back:
    "Startup failed. The previous proxy profile was restored.",
  proxy_rollback_failed:
    "The previous profile could not be restarted. Recovery is pending.",
};

export default function ProxyRoutingPanel({
  subscriptionID,
  servers = [],
  batchStatus = {},
  locked = false,
  onEditing,
}: {
  subscriptionID: string;
  locked?: boolean;
  onEditing?: (editing: boolean) => void;
  batchStatus?: Record<number, string>;
  servers?: { line: number; label?: string; protocol?: string }[];
}) {
  const { t } = useLocale();
  const api = useApi();
  const [profile, setProfile] = useState<Profile | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [applied, setApplied] = useState(false);
  const [draft, setDraft] = useState<string | null>(null);
  const [etag, setEtag] = useState("");
  const [source, setSource] = useState("127.0.0.1");
  const [network, setNetwork] = useState("tcp");
  const [host, setHost] = useState("");
  const [saved, setSaved] = useState<Profile>();
  const [blocked, setBlocked] = useState(false);
  const [review, setReview] = useState(false);
  const opener = useRef<HTMLButtonElement>(null);
  const editor = useRef<HTMLHeadingElement>(null);
  const decision = useRef<HTMLButtonElement>(null);
  const submit = useRef<HTMLButtonElement>(null);
  const lines = servers.map((s) => s.line);
  function edit(p: Profile) {
    setProfile(p);
    setApplied(false);
    setError("");
    setDraft(null);
  }
  function read(value: Profile & { subscription_id?: string }) {
    const { default: target, groups, rules } = value;
    if (
      value.subscription_id &&
      groups?.length &&
      value.subscription_id !== subscriptionID
    )
      throw new Error("subscription_changed");
    const result = {
      default: target,
      groups: groups ?? [],
      rules: rules ?? [],
    };
    if (!validProfile(result, lines)) throw Error();
    return result;
  }
  function revision(response: Response) {
    const tag = response.headers.get("etag") ?? "";
    if (!/^"[a-f0-9]{64}"$/.test(tag)) throw Error();
    return tag;
  }
  function focus(ref: { current: HTMLElement | null }) {
    requestAnimationFrame(() => ref.current?.focus());
  }
  function cancel() {
    setProfile(null);
    setDraft(null);
    setError("");
    setApplied(false);
    setReview(false);
    setSaved(undefined);
    setBlocked(false);
    setEtag("");
    onEditing?.(false);
    focus(opener);
  }
  async function open() {
    if (busy || locked) return;
    onEditing?.(true);
    setBusy(true);
    setError("");
    setBlocked(false);
    setEtag("");
    try {
      const result = await api(endpoint, { cache: "no-store" });
      if (result.status === 409) {
        setEtag(revision(result));
        throw Error("subscription_changed");
      }
      if (!result.ok) throw Error();
      const tag = revision(result);
      setEtag(tag);
      const current = read(await result.json());
      setSaved(current);
      edit(current);
      focus(editor);
    } catch (e) {
      onEditing?.(false);
      setError(
        e instanceof Error && e.message === "subscription_changed"
          ? errors.subscription_changed
          : "The current proxy profile is unavailable.",
      );
    } finally {
      setBusy(false);
    }
  }
  function prepare(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy || locked || blocked || review || !etag) return;
    if (!profile || !validProfile(profile, lines) || draft !== null) {
      setError(errors.invalid_proxy_profile);
      return;
    }
    setReview(true);
    setError("");
    setApplied(false);
    focus(decision);
  }
  async function apply() {
    if (
      !review ||
      busy ||
      locked ||
      blocked ||
      !profile ||
      !etag ||
      !validProfile(profile, lines)
    )
      return;
    setBusy(true);
    try {
      const response = await api(endpoint, {
        method: "PUT",
        timeoutMs: 25000,
        headers: { "Content-Type": "application/json", "If-Match": etag },
        body: JSON.stringify({ ...profile, subscription_id: subscriptionID }),
      });
      const result = await response.json();
      if (!response.ok) {
        setError(errors[result.error] ?? "Unable to apply the proxy profile.");
        setBlocked(response.status === 409 || response.status >= 500);
        return;
      }
      const tag = revision(response);
      const actual = read(result);
      if (different(actual, profile)) throw Error();
      const check = await api(endpoint, { cache: "no-store" });
      if (
        !check.ok ||
        revision(check) !== tag ||
        different(read(await check.json()), actual)
      )
        throw Error();
      setSaved(actual);
      edit(actual);
      setEtag(tag);
      setApplied(true);
    } catch {
      setBlocked(true);
      setError(
        "Result unknown. Close and reopen the profile to verify the saved path.",
      );
    } finally {
      setReview(false);
      setBusy(false);
      focus(editor);
    }
  }
  function importDraft() {
    try {
      const value = JSON.parse(draft ?? "");
      if (!validProfile(value, lines)) throw new Error();
      edit(value);
    } catch {
      setError(errors.invalid_proxy_profile);
    }
  }
  function updateGroup(i: number, g: Group) {
    if (profile)
      edit({
        ...profile,
        groups: profile.groups.map((x, j) => (i === j ? g : x)),
      });
  }
  function move(i: number, by: number) {
    if (!profile) return;
    const rules = profile.rules.slice();
    rules.splice(i + by, 0, ...rules.splice(i, 1));
    edit({ ...profile, rules });
  }
  function destination(label: string, value: string, set: (v: string) => void) {
    return (
      <label className="static-wan-field">
        {t(label)}
        <select value={value} onChange={(e) => set(e.target.value)}>
          {[
            "direct",
            "block",
            ...(profile?.groups.map((g) => "group:" + g.name) ?? []),
          ].map((x, i) => (
            <option key={i} value={x}>
              {x}
            </option>
          ))}
        </select>
      </label>
    );
  }
  const valid = profile && validProfile(profile, lines);
  const leaveProfile = useUnsaved(
    !!profile &&
      (different(profile, saved) ||
        (draft !== null &&
          draft.trim() !== (valid ? JSON.stringify(profile, null, 2) : ""))),
    "proxyProfile",
  );
  const match = profile && preview(profile, host, source, network);
  return (
    <section className="static-wan-form" aria-labelledby="proxy-routing-title">
      <h3 id="proxy-routing-title" ref={editor} tabIndex={-1}>
        {t("Proxy rules and groups")}
      </h3>
      {!profile ? (
        <button
          type="button"
          className="refresh-button"
          ref={opener}
          disabled={busy || locked}
          onClick={() => void open()}
        >
          {t("Edit proxy profile")}
        </button>
      ) : (
        <form className="static-wan-form" autoComplete="off" onSubmit={prepare}>
          <div className="proxy-current">
            {saved && (
              <>
                <strong>
                  {t("Saved profile")} · <bdi>{saved.default}</bdi>
                </strong>
                {saved.groups.map((g) => (
                  <p key={g.name}>
                    <bdi>
                      {g.name} →{" "}
                      {servers.find((s) => s.line === g.selected)?.label ??
                        "#" + g.selected}
                    </bdi>
                  </p>
                ))}
              </>
            )}
            <p>
              {t(
                "Only clients using this explicit proxy follow these rules. Verify their exit separately.",
              )}
            </p>
          </div>
          <div hidden={review} className="proxy-draft">
            <fieldset
              className="static-wan-form proxy-fields"
              disabled={busy || locked || blocked || draft !== null}
            >
              <legend>{t("Server groups")}</legend>
              {!servers.length && (
                <p>{t("Import servers to create groups.")}</p>
              )}
              {profile.groups.map((g, i) => (
                <fieldset key={i} className="static-wan-form proxy-fields">
                  <legend>
                    {t("Server group")} {i + 1}
                    {g.members.some((id) => batchStatus[id]) && (
                      <span>
                        {" "}
                        · {t("Passed in batch")}{" "}
                        {
                          g.members.filter((id) => batchStatus[id] === "passed")
                            .length
                        }
                        /{g.members.length} · {t("Failed in batch")}{" "}
                        {
                          g.members.filter((id) => batchStatus[id] === "failed")
                            .length
                        }
                      </span>
                    )}
                  </legend>
                  <label className="static-wan-field">
                    {t("Group name")}
                    <input
                      value={g.name}
                      maxLength={24}
                      required
                      onChange={(e) =>
                        edit(renameGroup(profile, i, e.target.value))
                      }
                    />
                  </label>
                  <div className="proxy-members">
                    {servers.map((s) => (
                      <label key={s.line}>
                        <input
                          type="checkbox"
                          checked={g.members.includes(s.line)}
                          onChange={(e) => {
                            const members = e.target.checked
                              ? [...g.members, s.line]
                              : g.members.filter((n) => n !== s.line);
                            updateGroup(i, {
                              ...g,
                              members,
                              selected: members.includes(g.selected)
                                ? g.selected
                                : (members[0] ?? 0),
                            });
                          }}
                        />{" "}
                        <bdi>
                          {s.label ?? "#" + s.line} {s.protocol}
                        </bdi>
                        {batchStatus[s.line] && (
                          <small>
                            {t(
                              batchStatus[s.line] === "passed"
                                ? "HTTPS passed"
                                : batchStatus[s.line] === "failed"
                                  ? "HTTPS failed"
                                  : "Checking…",
                            )}
                          </small>
                        )}
                      </label>
                    ))}
                  </div>
                  <label className="static-wan-field">
                    {t("Active member")}
                    <select
                      value={g.selected}
                      disabled={!g.members.length}
                      onChange={(e) =>
                        updateGroup(i, {
                          ...g,
                          selected: Number(e.target.value),
                        })
                      }
                    >
                      {g.members.map((n) => (
                        <option key={n} value={n}>
                          {servers.find((s) => s.line === n)?.label ?? "#" + n}
                        </option>
                      ))}
                    </select>
                  </label>
                  <button
                    className="refresh-button"
                    type="button"
                    disabled={
                      profile.default === "group:" + g.name ||
                      profile.rules.some((r) => r.target === "group:" + g.name)
                    }
                    onClick={() =>
                      edit({
                        ...profile,
                        groups: profile.groups.filter((_, j) => j !== i),
                      })
                    }
                  >
                    {t("Remove group")}
                  </button>
                </fieldset>
              ))}
              <button
                className="refresh-button"
                type="button"
                disabled={!servers.length || profile.groups.length >= 8}
                onClick={() => {
                  let n = 1;
                  while (profile.groups.some((g) => g.name === "group-" + n))
                    n++;
                  edit({
                    ...profile,
                    groups: [
                      ...profile.groups,
                      {
                        name: "group-" + n,
                        members: [lines[0]],
                        selected: lines[0],
                      },
                    ],
                  });
                }}
              >
                {t("Add group")}
              </button>
              {destination("Default destination", profile.default, (value) =>
                edit({ ...profile, default: value }),
              )}
              <p className="static-wan-note">
                {t(
                  "First match wins. Exact matches one domain. Suffix also includes subdomains.",
                )}
              </p>
              <p className="static-wan-note">
                {t(
                  "The local proxy sees the connecting IP and the name supplied by the client. IP-only requests use CIDR rules or the default. Choose block to deny unknown destinations.",
                )}
              </p>
              {profile.rules.map((r, i) => {
                function change(patch: Partial<typeof r>) {
                  if (profile)
                    edit({
                      ...profile,
                      rules: profile.rules.map((x, j) =>
                        j === i ? { ...r, ...patch } : x,
                      ),
                    });
                }
                return (
                  <fieldset className="static-wan-form proxy-fields" key={i}>
                    <legend>
                      {t("Domain rule")} {i + 1}
                    </legend>
                    <label className="static-wan-field">
                      {t("Match type")}
                      <select
                        value={r.match}
                        onChange={(e) => change({ match: e.target.value })}
                      >
                        <option>exact</option>
                        <option>suffix</option>
                        <option>cidr</option>
                      </select>
                    </label>
                    <label className="static-wan-field">
                      {r.match === "cidr"
                        ? t("Destination CIDR")
                        : t("Domain name")}
                      <input
                        required
                        maxLength={254}
                        value={r.domain}
                        onChange={(e) => change({ domain: e.target.value })}
                      />
                    </label>
                    <label className="static-wan-field">
                      {t("Device IP or zone CIDR (optional)")}
                      <input
                        value={r.source ?? ""}
                        maxLength={50}
                        onChange={(e) =>
                          change({ source: e.target.value || undefined })
                        }
                      />
                    </label>
                    <label className="static-wan-field">
                      {t("Transport")}
                      <select
                        value={r.network ?? ""}
                        onChange={(e) =>
                          change({ network: e.target.value || undefined })
                        }
                      >
                        <option value="">TCP + UDP</option>
                        <option value="tcp">TCP</option>
                        <option value="udp">UDP</option>
                      </select>
                    </label>
                    {destination("Rule destination", r.target, (target) =>
                      change({ target }),
                    )}
                    <div className="static-wan-actions">
                      <button
                        className="refresh-button"
                        type="button"
                        disabled={!i}
                        onClick={() => move(i, -1)}
                      >
                        {t("Move up")}
                      </button>
                      <button
                        className="refresh-button"
                        type="button"
                        disabled={i + 1 === profile.rules.length}
                        onClick={() => move(i, 1)}
                      >
                        {t("Move down")}
                      </button>
                      <button
                        className="refresh-button"
                        type="button"
                        onClick={() =>
                          edit({
                            ...profile,
                            rules: profile.rules.filter((_, j) => i !== j),
                          })
                        }
                      >
                        {t("Remove rule")}
                      </button>
                    </div>
                  </fieldset>
                );
              })}
              <button
                className="refresh-button"
                type="button"
                disabled={profile.rules.length >= 32}
                onClick={() =>
                  edit({
                    ...profile,
                    rules: [
                      ...profile.rules,
                      { match: "exact", domain: "", target: "direct" },
                    ],
                  })
                }
              >
                {t("Add domain rule")}
              </button>
              <label className="static-wan-field">
                {t("Preview domain")}
                <input
                  placeholder="example.org / 2001:db8::1"
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                />
              </label>
              <label className="static-wan-field">
                {t("Preview source IP")}
                <input
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                />
              </label>
              <label className="static-wan-field">
                {t("Preview transport")}
                <select
                  value={network}
                  onChange={(e) => setNetwork(e.target.value)}
                >
                  <option value="tcp">TCP</option>
                  <option value="udp">UDP</option>
                </select>
              </label>
              {host && valid && (
                <output>
                  {match
                    ? (match.index
                        ? t("Domain rule") + " " + match.index
                        : t("Default destination")) +
                      " → " +
                      match.target
                    : t("Invalid domain")}
                </output>
              )}
              {match && valid && (
                <p className="static-wan-note">
                  {match.index
                    ? [
                        profile.rules[match.index - 1].source || "*",
                        network,
                        profile.rules[match.index - 1].match,
                        profile.rules[match.index - 1].domain,
                      ].join(" · ")
                    : t("No rule matched.")}{" "}
                  ·{" "}
                  {match.target === "block"
                    ? t("No DNS lookup")
                    : match.target === "direct"
                      ? t("Local DNS for names")
                      : t("Name sent to the proxy")}
                </p>
              )}
              {!valid && (
                <p>
                  {t(errors.invalid_proxy_profile)}{" "}
                  {t(
                    "Use unique lowercase group names, 1–16 members per group and up to 16 different servers.",
                  )}
                </p>
              )}
            </fieldset>
            <details>
              <summary>{t("Advanced JSON")}</summary>
              <label className="static-wan-field">
                {t("Proxy profile (JSON)")}
                <textarea
                  rows={10}
                  spellCheck={false}
                  disabled={busy || locked || blocked}
                  autoComplete="off"
                  value={
                    draft ?? (valid ? JSON.stringify(profile, null, 2) : "")
                  }
                  onChange={(e) => {
                    setDraft(e.target.value);
                    setApplied(false);
                    setError("");
                  }}
                />
              </label>
              {draft !== null && (
                <div className="static-wan-actions">
                  <button
                    type="button"
                    className="refresh-button"
                    disabled={busy}
                    onClick={importDraft}
                  >
                    {t("Import into form")}
                  </button>
                  <button
                    type="button"
                    className="refresh-button"
                    disabled={busy}
                    onClick={() => edit(profile)}
                  >
                    {t("Discard JSON")}
                  </button>
                </div>
              )}
            </details>
            <div className="static-wan-actions">
              <button
                className="primary-button"
                type="submit"
                ref={submit}
                disabled={
                  busy || blocked || locked || !valid || !etag || draft !== null
                }
              >
                {t("Review proxy profile")}
              </button>
              <button
                className="refresh-button"
                type="button"
                disabled={busy}
                onClick={() => leaveProfile("proxyProfile", cancel)}
              >
                {t("Cancel")}
              </button>
            </div>
          </div>
          {review && (
            <section
              className="proxy-review"
              aria-label={t("Review proxy profile")}
            >
              <h4>
                {t("Default destination")} ·{" "}
                <bdi>
                  {saved?.default ?? "—"} → {profile.default}
                </bdi>
              </h4>
              {profile.groups.map((g) => (
                <p key={g.name}>
                  <bdi>
                    {g.name} →{" "}
                    {servers.find((s) => s.line === g.selected)?.label ??
                      "#" + g.selected}
                  </bdi>{" "}
                  · {g.members.length}
                </p>
              ))}
              <ol>
                {profile.rules.map((r, index) => (
                  <li key={index}>
                    <bdi>
                      {[
                        r.source || "*",
                        r.network || "TCP + UDP",
                        r.match,
                        r.domain,
                      ].join(" · ")}{" "}
                      → {r.target}
                    </bdi>
                  </li>
                ))}
              </ol>
              <p>
                {t(
                  "The entire profile will be replaced. Existing proxy connections may drop.",
                )}
              </p>
              <div className="static-wan-actions">
                <button
                  ref={decision}
                  className="refresh-button"
                  type="button"
                  disabled={busy}
                  onClick={() => {
                    setReview(false);
                    focus(submit);
                  }}
                >
                  {t("Back to editing")}
                </button>
                <button
                  type="button"
                  className="primary-button"
                  disabled={busy || locked || blocked}
                  onClick={() => void apply()}
                >
                  {t(busy ? "Applying…" : "Apply proxy profile")}
                </button>
              </div>
            </section>
          )}
        </form>
      )}
      {error === errors.subscription_changed &&
        !profile &&
        etag &&
        !busy &&
        !locked && (
          <button
            type="button"
            className="refresh-button"
            onClick={() => {
              onEditing?.(true);
              edit({ default: "direct", groups: [], rules: [] });
              focus(editor);
            }}
          >
            {t("Start a new draft")}
          </button>
        )}
      {error && (
        <p
          className="static-wan-feedback static-wan-feedback--error"
          role="alert"
        >
          {t(error)}
        </p>
      )}
      {applied && (
        <p className="static-wan-feedback" role="status">
          {t("Proxy profile applied.")}
        </p>
      )}
    </section>
  );
}
