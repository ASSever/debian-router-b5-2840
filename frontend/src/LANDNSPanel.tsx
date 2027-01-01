import { useCallback, useRef, useState } from "react";
import { useLocale } from "./locale";
import { useApi } from "./auth";
import { different, useUnsaved } from "./drafts";
import { usePanelRead } from "./usePanelRead";
import PanelReadNotice from "./PanelReadNotice";
import { useNetworkTransaction } from "./networkTransaction";
import {
  checkDNS,
  dnsDraft,
  encrypted,
  endpoint,
  importedNames,
  modes,
  validDNS,
  validSource,
  type DNSConfig,
  type DNSDraft,
  type DNSStatus,
  type Issue,
} from "./lanDNS";
import "./lanDNS.css";

type Edit = { revision: string; fields: DNSDraft };
type Notice = { error?: boolean; text: string };
type Action = "save" | "preview" | "probe" | "clear";
const empty = dnsDraft({
  primary: "",
  backup: "",
  router_only: false,
  records: [],
});
function DNSFacts({ status }: { status: DNSStatus }) {
  const { t } = useLocale();
  const { primary, backup, resolver: r } = status.config;
  return (
    <dl className="dns-facts">
      <div>
        <dt>{t("Saved forwarding mode")}</dt>
        <dd>{r ? modes[r.transport] : t("Existing dnsmasq policy")}</dd>
      </div>
      <div>
        <dt>{t("Primary upstream IP")}</dt>
        <dd>
          <code>{primary || t("System default")}</code>
          {r?.hostname && <small>{r.hostname}</small>}
        </dd>
      </div>
      <div>
        <dt>{t("On upstream failure")}</dt>
        <dd>
          {r?.fallback === "closed" ? (
            "SERVFAIL"
          ) : backup ? (
            <>
              <code>{backup}</code>
              {r?.fallback === "plaintext" && (
                <small className="dns-risk">{t("Unencrypted fallback")}</small>
              )}
            </>
          ) : (
            t("Existing dnsmasq policy")
          )}
        </dd>
      </div>
      {r && (
        <>
          <div>
            <dt>{t("Last upstream result")}</dt>
            <dd>{t(status.health ?? "unknown")}</dd>
          </div>
          <div>
            <dt>{t("Worker counters (blocked / forwarded)")}</dt>
            <dd>
              {status.blocked} / {status.forwarded}
            </dd>
          </div>
          <div>
            <dt>
              {t("Block domains")} / {t("Allow exceptions")}
            </dt>
            <dd>
              {r.filter
                ? r.filter.block.length + " / " + (r.filter.allow?.length ?? 0)
                : "—"}
            </dd>
          </div>
        </>
      )}
    </dl>
  );
}

export default function LANDNSPanel() {
  const { t } = useLocale();
  const api = useApi();
  const network = useNetworkTransaction();
  const [status, setStatus] = useState<DNSStatus>();
  const [edit, setEdit] = useState<Edit>();
  const [notice, setNotice] = useState<Notice>();
  const [issue, setIssue] = useState<Issue>();
  const [busy, setBusy] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [probe, setProbe] = useState("");
  const [result, setResult] = useState("");
  const [url, setUrl] = useState("");
  const [digest, setDigest] = useState("");
  const [target, setTarget] = useState<"block" | "allow">("block");
  const [review, setReview] = useState<{
    target: "allow" | "block";
    names: string[];
  }>();
  const request = useRef(false);
  const confirming = useRef<DNSConfig | undefined>(undefined);
  const receive = useCallback((value: DNSStatus) => {
    if (!validDNS(value)) throw new Error();
    setStatus(value);
    setResult("");
    if (confirming.current) {
      const same =
        !different(dnsDraft(value.config), dnsDraft(confirming.current)) &&
        value.managed;
      confirming.current = undefined;
      if (same) {
        setEdit(undefined);
        setAcknowledged(false);
      }
      setNotice(
        same
          ? { text: "LAN DNS settings saved." }
          : {
              error: true,
              text: "The saved profile differs from this draft. Check the router before continuing.",
            },
      );
    }
  }, []);
  const op = network.clock?.transaction;
  const revision =
    op && (op.kind === "lan" || op.kind === "lan-dns")
      ? op.id + "/" + op.stage
      : null;
  const read = usePanelRead<DNSStatus>(endpoint, receive, {
    revision,
    timeoutMs: 8000,
  });
  const base = status ? dnsDraft(status.config) : empty;
  const d = edit?.fields ?? base;
  const secure = encrypted(d.transport);
  const droppingResolver = !d.transport && !!base.transport;
  const droppingFilter = !d.filter && base.filter && !droppingResolver;
  const losingProtection =
    droppingResolver ||
    droppingFilter ||
    (!secure && encrypted(base.transport));
  const stale = !!edit && edit.revision !== status?.revision;
  const locked = busy || !status?.managed || read.blocked || !!read.error;
  const blocked = locked || network.blocked || stale;
  const importing = !!(url || digest || review);
  useUnsaved(!!edit || importing || busy);

  function change(patch: Partial<DNSDraft>) {
    if (!status || locked) return;
    setAcknowledged(false);
    const fields = { ...d, ...patch };
    setEdit(
      !stale && !different(fields, base)
        ? undefined
        : { revision: edit?.revision ?? status.revision, fields },
    );
    setIssue(undefined);
    setNotice(undefined);
  }
  function discard() {
    confirming.current = undefined;
    setAcknowledged(false);
    setEdit(undefined);
    setIssue(undefined);
    setNotice(undefined);
    setUrl("");
    setDigest("");
    setReview(undefined);
  }
  function attrs(field: keyof DNSDraft) {
    const invalid = issue?.field === field;
    return {
      id: "dns-" + field,
      "aria-invalid": invalid || undefined,
      "aria-describedby": invalid ? "dns-error" : undefined,
    };
  }
  function problem(detail: Issue) {
    setIssue(detail);
    requestAnimationFrame(() =>
      document.getElementById("dns-" + detail.field)?.focus(),
    );
  }
  const fail = (text: string) => setNotice({ error: true, text });
  const act = async (action: Action) => {
    if (blocked || request.current || !status || document.hidden) return;
    setNotice(undefined);
    setIssue(undefined);
    let candidate: DNSConfig | undefined;
    if (action === "save") {
      if (!edit || (losingProtection && !acknowledged)) return;
      if (importing) {
        fail("Finish or cancel the list import first.");
        return;
      }
      const checked = checkDNS(d);
      if ("issue" in checked) {
        problem(checked.issue);
        return;
      }
      candidate = checked.config;
    }
    if (action === "preview" && !validSource(url.trim(), digest.trim())) {
      fail("Check the HTTPS source, SHA-256 and list format.");
      return;
    }
    if (action === "probe") setResult("");
    const endpointSuffix = {
      save: "",
      clear: "/clear-cache",
      preview: "/list-preview",
      probe: "/probe",
    };
    const body =
      action === "save"
        ? { ...candidate, revision: status.revision }
        : action === "probe"
          ? { name: probe.trim().toLowerCase(), revision: status.revision }
          : action === "preview"
            ? { url: url.trim(), sha256: digest.trim().toLowerCase() }
            : undefined;
    request.current = true;
    setBusy(true);
    try {
      const res = await api(endpoint + endpointSuffix[action], {
        method: action === "save" ? "PUT" : "POST",
        timeoutMs:
          action === "preview" ? 15000 : action === "probe" ? 10000 : 20000,
        ...(body && {
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }),
      });
      if (res.status === 409) {
        const reason = await res.json().catch(() => null);
        fail(
          reason?.error === "network_change_pending"
            ? "Finish the pending LAN or WAN change first."
            : "Refresh the changed DNS profile.",
        );
        network.refresh();
        read.refresh();
        return;
      }
      if (action === "preview") {
        if (res.status !== 200) throw new Error();
        const names: unknown = (await res.json()).names;
        if (!importedNames(names)) throw new Error();
        setReview({ target, names });
        setUrl("");
        setDigest("");
        return;
      }
      if (action === "probe") {
        if (res.status !== 200) throw new Error();
        const value = (await res.json()).validation;
        if (!["validated", "insecure", "bogus", "unknown"].includes(value))
          throw new Error();
        setResult(value);
        return;
      }
      if (res.status === 400) {
        fail(
          "Check DNS names, addresses and upstreams. Use distinct upstreams and a primary before adding a backup.",
        );
        return;
      }
      if (res.status !== 204) throw new Error();
      if (action === "clear") {
        setNotice({ text: "DNS cache cleared." });
        return;
      }
      confirming.current = candidate;
      setNotice({ text: "Reading back the saved DNS profile…" });
      network.refresh();
      read.refresh();
    } catch {
      if (action === "preview")
        fail("Check the HTTPS source, SHA-256 and list format.");
      else if (action === "probe") fail("DNSSEC check failed.");
      else {
        fail(
          "DNS result unknown. Check the saved profile and network operation. No automatic retry.",
        );
        network.refresh();
        read.refresh();
      }
    } finally {
      request.current = false;
      setBusy(false);
    }
  };
  const sourceReady = validSource(url.trim(), digest.trim());
  return (
    <section
      className="static-wan-form dns-workspace"
      id="lan-dns"
      aria-labelledby="lan-dns-title"
    >
      <div className="lan-group-title">
        <h3 id="lan-dns-title">{t("LAN DNS")}</h3>
        <PanelReadNotice
          read={read}
          loading="Loading LAN DNS…"
          failure="Could not load LAN DNS settings."
          refresh="Refresh DNS settings"
          stale={!!status}
          busy={busy}
        />
      </div>
      {status && !read.denied && (
        <>
          <DNSFacts status={status} />
          {!status.managed && (
            <p role="status">{t("Apply and confirm a LAN profile first.")}</p>
          )}
          {network.blocked && (
            <p role="status">
              {t(
                "Wait for a stable network operation before changing LAN DNS.",
              )}
            </p>
          )}
          {stale && (
            <p role="alert">
              {t(
                "DNS changed elsewhere. Your draft is preserved. Review the saved policy and discard the draft to edit it.",
              )}
            </p>
          )}
          <fieldset className="dns-group" disabled={locked || stale}>
            <legend>
              {t("Forwarding mode")}
              {edit ? " · " + t("DNS draft") : ""}
            </legend>
            <div className="dns-fields">
              <label className="static-wan-field">
                {t("Forwarding mode")}
                <select
                  value={d.transport}
                  onChange={(e) =>
                    change({
                      transport: e.target.value,
                      fallback: "closed",
                      backup: "",
                    })
                  }
                >
                  <option value="">{t("Existing dnsmasq policy")}</option>
                  {Object.entries(modes).map(([v, name]) => (
                    <option key={v} value={v}>
                      {name}
                    </option>
                  ))}
                </select>
              </label>
              <label className="static-wan-field">
                {t("Primary upstream IP")}
                <input
                  {...attrs("primary")}
                  value={d.primary}
                  placeholder={!d.transport ? t("System default") : undefined}
                  autoComplete="off"
                  onChange={(e) => change({ primary: e.target.value })}
                />
              </label>
              {secure && (
                <label className="static-wan-field">
                  {t("TLS name (SNI), primary IP for bootstrap")}
                  <input
                    {...attrs("hostname")}
                    autoComplete="off"
                    maxLength={253}
                    value={d.hostname}
                    onChange={(e) => change({ hostname: e.target.value })}
                  />
                </label>
              )}
              {d.transport && (
                <label className="static-wan-field">
                  {t("On upstream failure")}
                  <select
                    {...attrs("fallback")}
                    value={d.fallback}
                    onChange={(e) =>
                      change({
                        fallback: e.target.value as DNSDraft["fallback"],
                        backup: "",
                      })
                    }
                  >
                    <option value="closed">{t("Return SERVFAIL")}</option>
                    {secure ? (
                      <option value="plaintext">
                        {t("Allow plaintext backup")}
                      </option>
                    ) : (
                      <option value="secondary">
                        {t("Try the backup IP")}
                      </option>
                    )}
                  </select>
                </label>
              )}
              {(!d.transport || d.fallback !== "closed") && (
                <label className="static-wan-field">
                  {t("Backup upstream IP")}
                  <input
                    {...attrs("backup")}
                    autoComplete="off"
                    value={d.backup}
                    onChange={(e) => change({ backup: e.target.value })}
                  />
                </label>
              )}
            </div>
            {secure && d.fallback === "plaintext" && (
              <p className="dns-risk" role="status">
                {t(
                  "If encryption fails, this backup receives DNS queries in clear text.",
                )}
              </p>
            )}
            {d.transport && (
              <p>
                {t("Enter numeric DNS addresses. System DNS stays separate.")}
              </p>
            )}
            {droppingResolver && (
              <p className="dns-risk">
                {t(
                  "The dnsmasq policy removes resolver filters, split rules and DNSSEC from this profile.",
                )}
              </p>
            )}
            {!secure && encrypted(base.transport) && (
              <p className="dns-risk">
                {t("Saving will turn off encrypted DNS for this profile.")}
              </p>
            )}
            {d.transport && (
              <>
                <label className="static-wan-field">
                  {t(
                    "Split DNS rules (suffix, IP, client CIDR or -, TLS name for DoT/DoH)",
                  )}
                  <textarea
                    {...attrs("split")}
                    rows={3}
                    value={d.split}
                    onChange={(e) => change({ split: e.target.value })}
                    placeholder={
                      secure
                        ? "lab.internal 192.0.2.53 - dns.example.test"
                        : "lab.internal 192.0.2.53 -"
                    }
                  />
                </label>
                <label>
                  <input
                    type="checkbox"
                    checked={d.dnssec}
                    onChange={(e) => change({ dnssec: e.target.checked })}
                  />
                  {t(
                    "Validate DNSSEC with Debian trust anchors and system time",
                  )}
                </label>
              </>
            )}
          </fieldset>
          {d.transport && (
            <fieldset className="dns-group" disabled={locked || stale}>
              <legend>{t("DNS filter")}</legend>
              <label>
                <input
                  type="checkbox"
                  checked={d.filter}
                  onChange={(e) => change({ filter: e.target.checked })}
                />
                {t("Apply lists on save")}
              </label>
              {d.filter && (
                <>
                  <p>
                    {t(
                      "One domain per line, up to 4096 per list. Allow takes priority. No query history.",
                    )}
                  </p>
                  <div className="dns-fields">
                    <label className="static-wan-field">
                      {t("Block domains")}
                      <textarea
                        {...attrs("block")}
                        rows={5}
                        value={d.block}
                        onChange={(e) => change({ block: e.target.value })}
                      />
                    </label>
                    <label className="static-wan-field">
                      {t("Allow exceptions")}
                      <textarea
                        {...attrs("allow")}
                        rows={5}
                        value={d.allow}
                        onChange={(e) => change({ allow: e.target.value })}
                      />
                    </label>
                    <label className="static-wan-field">
                      {t(
                        "Source CIDRs, one per line. Empty means all LAN clients. Addresses can change.",
                      )}
                      <textarea
                        {...attrs("scopes")}
                        rows={3}
                        value={d.scopes}
                        onChange={(e) => change({ scopes: e.target.value })}
                      />
                    </label>
                  </div>
                  <details>
                    <summary>{t("Import a trusted list")}</summary>
                    <p>
                      {t(
                        "Check the SHA-256 independently. Only the selected draft list will be replaced after review.",
                      )}
                    </p>
                    {!review ? (
                      <>
                        <div className="dns-fields">
                          <label className="static-wan-field">
                            {t("HTTPS source")}
                            <input
                              value={url}
                              autoComplete="off"
                              maxLength={1024}
                              onChange={(e) => setUrl(e.target.value)}
                            />
                          </label>
                          <label className="static-wan-field">
                            SHA-256
                            <input
                              autoComplete="off"
                              value={digest}
                              maxLength={64}
                              onChange={(e) => setDigest(e.target.value)}
                            />
                          </label>
                          <label className="static-wan-field">
                            {t("Destination list")}
                            <select
                              value={target}
                              onChange={(e) =>
                                setTarget(
                                  e.target.value === "allow"
                                    ? "allow"
                                    : "block",
                                )
                              }
                            >
                              <option value="block">
                                {t("Block domains")}
                              </option>
                              <option value="allow">
                                {t("Allow exceptions")}
                              </option>
                            </select>
                          </label>
                        </div>
                        {url && digest && !sourceReady && (
                          <p role="status">
                            {t(
                              "Check the HTTPS source, SHA-256 and list format.",
                            )}
                          </p>
                        )}
                        <button
                          type="button"
                          className="refresh-button"
                          disabled={blocked || !sourceReady}
                          onClick={() => void act("preview")}
                        >
                          {t("Load for review")}
                        </button>
                      </>
                    ) : (
                      <>
                        <p role="status">
                          {t(
                            review.target === "block"
                              ? "Block domains"
                              : "Allow exceptions",
                          )}{" "}
                          · {review.names.length}
                        </p>
                        <label className="static-wan-field">
                          {t("Verified list")}
                          <textarea
                            readOnly
                            rows={4}
                            value={review.names.join("\n")}
                          />
                        </label>
                        <button
                          type="button"
                          className="refresh-button"
                          onClick={() => {
                            change({
                              [review.target]: review.names.join("\n"),
                            });
                            setReview(undefined);
                            setNotice({
                              text: "Review the imported list before saving.",
                            });
                          }}
                        >
                          {t("Replace draft list")}
                        </button>
                      </>
                    )}
                  </details>
                </>
              )}
            </fieldset>
          )}
          {importing && (
            <div className="static-wan-actions">
              <span>{t("Finish or cancel the list import first.")}</span>
              <button
                type="button"
                className="refresh-button"
                disabled={busy}
                onClick={() => {
                  setUrl("");
                  setDigest("");
                  setReview(undefined);
                  setNotice(undefined);
                }}
              >
                {t("Cancel import")}
              </button>
            </div>
          )}
          <fieldset className="dns-group" disabled={locked || stale}>
            <legend>{t("Local DNS and access")}</legend>
            <label className="static-wan-field">
              {t(
                "Local records, one DNS name and IP address per line (up to 24)",
              )}
              <textarea
                {...attrs("records")}
                rows={3}
                value={d.records}
                placeholder="nas.home.arpa 192.0.2.20"
                onChange={(e) => change({ records: e.target.value })}
              />
            </label>
            <label>
              <input
                type="checkbox"
                checked={d.routerOnly}
                onChange={(e) => change({ routerOnly: e.target.checked })}
              />
              {t("Use router DNS only for routed TCP and UDP port 53")}
            </label>
            <p>
              {t(
                "Port 53 rules do not stop external DoH or DoT. ECH can hide the server name.",
              )}
            </p>
          </fieldset>
          <p>
            {t(
              "The router checks and confirms LAN DNS automatically. Wait for the result.",
            )}
          </p>
          {losingProtection && (
            <div className="dns-risk">
              {droppingFilter && (
                <p>{t("Saving will remove the DNS filter and its lists.")}</p>
              )}
              <label>
                <input
                  type="checkbox"
                  checked={acknowledged}
                  disabled={blocked}
                  onChange={(e) => setAcknowledged(e.target.checked)}
                />
                {t("I have checked the DNS protections that will be disabled.")}
              </label>
            </div>
          )}
          {issue && (
            <p id="dns-error" className="static-wan-feedback" role="alert">
              {t(issue.message)}
            </p>
          )}
          <div className="static-wan-actions">
            <button
              className="primary-button"
              type="button"
              disabled={
                blocked ||
                importing ||
                !edit ||
                (losingProtection && !acknowledged)
              }
              onClick={() => void act("save")}
            >
              {t("Save DNS settings")}
            </button>
            {(edit || importing) && (
              <button
                type="button"
                className="refresh-button"
                disabled={busy || read.loading}
                onClick={discard}
              >
                {t("Discard DNS draft")}
              </button>
            )}
          </div>
          <fieldset className="dns-group" disabled={blocked}>
            <legend>{t("Check the saved profile")}</legend>
            {status.config.resolver?.dnssec ? (
              <div className="dns-fields">
                <label className="static-wan-field">
                  {t("Check a DNS name using the saved profile (A record)")}
                  <input
                    type="text"
                    maxLength={253}
                    value={probe}
                    autoComplete="off"
                    onChange={(e) => {
                      setProbe(e.target.value);
                      setResult("");
                    }}
                  />
                </label>
                <button
                  type="button"
                  className="refresh-button"
                  disabled={!probe.trim()}
                  onClick={() => void act("probe")}
                >
                  {t("Check DNSSEC")}
                </button>
                {result && <output>{t(result)}</output>}
              </div>
            ) : (
              <p>{t("A DNSSEC check requires DNSSEC in the saved profile.")}</p>
            )}
            <div className="static-wan-actions">
              <button
                className="refresh-button"
                type="button"
                onClick={() => void act("clear")}
              >
                {t("Clear DNS cache")}
              </button>
            </div>
          </fieldset>
          {notice && (
            <p
              className="static-wan-feedback"
              role={notice.error ? "alert" : "status"}
            >
              {t(notice.text)}
            </p>
          )}
        </>
      )}
    </section>
  );
}
