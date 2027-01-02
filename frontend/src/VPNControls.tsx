import VPNFileCheck, { ProfileDetails } from "./VPNFileCheck";
import {
  validTicket,
  validPanel,
  observedAction,
  sameClient,
  type EditExpectation,
} from "./vpnClient";
import "./vpnClient.css";
import FieldInput from "./FieldInput";
import DialogNetworkLink from "./DialogNetworkLink";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  useLayoutEffect,
  type ReactNode,
} from "react";
import { ApiError, jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import DraftForm from "./DraftForm";
import { useUnsaved } from "./drafts";
import { useLocale } from "./locale";
import {
  actions,
  direct,
  failure,
  type Action,
  type Panel,
  type Receipt,
  type Selection,
} from "./vpn";

type Props = {
  children: (tools: ReactNode) => ReactNode;
  data: Panel;
  busy: boolean;
  setBusy: (value: boolean) => void;
  begin: () => void;
  update: (value: Panel | undefined) => void;
  error: (message: string) => void;
};
type Change = {
  action: Action;
  label?: string;
  detail?: string;
  fields?: Record<string, unknown> & { selection?: Selection };
  file?: File;
  checked?: Receipt["preview"];
};
type Review = {
  receipt: Receipt;
  until: number;
  expected?: EditExpectation;
  label: string;
  detail?: string;
};
const protection: Record<string, string> = {
  blocked: "Direct traffic blocked",
  tunnel_only: "Tunnel only",
  off: "Kill Switch off",
  unknown: "Unknown protection. Isolate the client.",
};
const mode: Record<string, string> = {
  off: "Disabled",
  once: "This boot only",
  auto: "Automatic start",
};
const probe: Record<string, string> = {
  ok: "DNS answered through the tunnel",
  failed: "DNS failed. Check the peer and resolver.",
  not_configured: "No resolver selected",
  not_run: "Reachability not tested",
};
const reason: Record<string, string> = {
  client_protected:
    "Stopping the tunnel keeps the block. Start again or explicitly allow direct traffic.",
  guard_unavailable: "Unknown protection. Isolate the client.",
  wan_unavailable: "Check the WAN link and try again.",
  wan_route_unavailable: "Check the WAN route to the peer.",
  profile_or_key_unavailable: "Check the saved profile and key permissions.",
  interface_or_rules_conflict:
    "Check ownership of the interface and routing rules.",
  other_mode_active: "Stop the other role first.",
};
function device(s: Selection) {
  return [s.mac, s.ipv4, s.ipv6].filter(Boolean).join(" · ");
}
function ConfirmVPN({
  review,
  apply,
  cancel,
}: {
  review: Review;
  apply: (password: string) => void;
  cancel: () => void;
}) {
  const { t } = useLocale();
  const dialog = useRef<HTMLDialogElement>(null);
  const { receipt: r, label, detail } = review;
  const [now, tick] = useState(() => performance.now());
  const seconds = Math.max(0, Math.ceil((review.until - now) / 1000));
  useEffect(() => {
    const timer = window.setInterval(() => tick(performance.now()), 250);
    return () => window.clearInterval(timer);
  }, []);
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={dialog}
      className="ui-dialog vpn-confirm"
      aria-labelledby="vpn-confirm-title"
      onCancel={(e) => {
        e.preventDefault();
        cancel();
      }}
    >
      <h3 id="vpn-confirm-title">{t(label)}</h3>
      {detail && <p>{detail}</p>}
      {r.preview && (
        <>
          <ProfileDetails
            profile={r.preview.profile}
            psk={r.preview.preshared_key_set}
          />
          <p>
            {t(
              "Saving leaves the client stopped. Enable the block before connecting the device.",
            )}
          </p>
          {r.preview.resolver_required && (
            <p>{t("Select a DNS server before starting this profile.")}</p>
          )}
        </>
      )}
      {direct(r.action) && (
        <p className="vpn-danger">
          {t(
            "Direct access exposes traffic and DNS to the WAN. Verify the device and its isolation first.",
          )}
        </p>
      )}
      <p data-vpn-time role="timer">
        {t("Time to confirm · {seconds} s", { seconds })}
      </p>
      <form
        className="static-wan-form"
        onSubmit={(e) => {
          e.preventDefault();
          const input = e.currentTarget.elements.namedItem(
            "password",
          ) as HTMLInputElement;
          const password = input.value;
          input.value = "";
          if (direct(r.action) && !new FormData(e.currentTarget).has("direct"))
            return;
          apply(password);
        }}
      >
        {direct(r.action) && (
          <label>
            <input required type="checkbox" name="direct" />{" "}
            {t("I allow this device to use the WAN directly, including DNS.")}
          </label>
        )}
        <label className="static-wan-field">
          {t("Confirm administrator password")}
          <input
            type="password"
            name="password"
            required
            autoComplete="off"
            maxLength={1024}
          />
        </label>
        <div className="vpn-actions">
          <button type="button" onClick={cancel}>
            {t("Cancel")}
          </button>
          <button type="submit" disabled={!seconds}>
            {t("Confirm action")}
          </button>
        </div>
      </form>
      <DialogNetworkLink cancel={cancel} />
    </dialog>
  );
}

export default function VPNControls({
  data,
  busy,
  setBusy,
  begin,
  children,
  update,
  error,
}: Props) {
  const { t, language } = useLocale();
  const api = useApi();
  const { server, client: c, startup, restricted, revision } = data;
  const p = c.profile;
  const strict = p?.selected.mode === "kill";
  const blocked = c.kill_switch === "blocked";
  const locked =
    busy ||
    c.kill_switch === "unknown" ||
    c.active ||
    c.stale ||
    restricted ||
    server.active ||
    server.stale ||
    startup.mode === "auto";
  const [review, setReview] = useState<Review>();
  const task = useRef<AbortController | null>(null);
  const pending = useRef<Receipt | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const [feedback, setFeedback] = useState<{ state: Panel; message: string }>();
  const notice = feedback?.state === data ? feedback.message : "";
  const source = useRef<HTMLElement | null>(null);
  const restoreFocus = useRef(false);
  useLayoutEffect(() => {
    if (restoreFocus.current && !review && !busy) {
      restoreFocus.current = false;
      if (!document.hidden) source.current?.focus();
    }
  }, [review, busy]);
  const result = useRef<HTMLParagraphElement>(null);
  useUnsaved(!!review);
  const revoke = useCallback(
    (ticket: string) => {
      void api("/api/vpn/cancel", {
        method: "POST",
        ...jsonBody({ ticket }),
      }).catch(() => {});
    },
    [api],
  );
  const cancel = useCallback(() => {
    if (task.current) setBusy(false);
    task.current?.abort();
    task.current = null;
    if (pending.current) {
      revoke(pending.current.ticket);
      restoreFocus.current = true;
    }
    pending.current = null;
    setReview(undefined);
  }, [revoke, setBusy]);
  useEffect(() => {
    function hide() {
      const running = !!task.current;
      setFeedback(undefined);
      cancel();
      root.current
        ?.querySelectorAll<HTMLFormElement>(
          ":scope > section:not(#wg-incoming) form",
        )
        .forEach((f) => f.reset());
      if (running) update(undefined);
    }
    function visibility() {
      if (document.hidden) hide();
    }
    window.addEventListener("pagehide", hide);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      window.removeEventListener("pagehide", hide);
      document.removeEventListener("visibilitychange", visibility);
      cancel();
    };
  }, [cancel, update]);
  const expire = useCallback(() => {
    if (!pending.current) return;
    cancel();
    setFeedback({
      state: data,
      message: "Confirmation expired. Prepare the action again.",
    });
  }, [cancel, data]);
  useEffect(() => {
    if (!review) return;
    if (review.receipt.revision !== revision) {
      cancel();
      return;
    }
    const timer = window.setTimeout(
      expire,
      Math.max(0, review.until - performance.now()),
    );
    return () => window.clearTimeout(timer);
  }, [review, expire, revision, cancel]);
  useEffect(() => {
    if (notice) result.current?.focus();
  }, [notice]);
  async function perform(
    change:
      | Change
      | { action: "client-probe" }
      | { grant: Receipt; password: string },
  ) {
    if (task.current || document.hidden) return;
    if ("grant" in change) {
      if (
        !review ||
        change.grant !== pending.current ||
        review.receipt !== change.grant ||
        change.grant.revision !== revision ||
        performance.now() >= review.until
      ) {
        expire();
        return;
      }
    } else {
      if (pending.current) return;
      source.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
    }
    begin();
    setFeedback(undefined);
    error("");
    setBusy(true);
    const controller = new AbortController();
    task.current = controller;
    const { signal } = controller;
    async function post(name: string, values: unknown) {
      signal.throwIfAborted();
      const res = await requireOK(
        await api("/api/vpn/" + name, {
          method: "POST",
          signal,
          timeoutMs: 25000,
          ...jsonBody(values),
        }),
      );
      return res.json();
    }
    try {
      if ("grant" in change || change.action === "client-probe") {
        let value: Panel;
        if ("grant" in change) {
          const { action, revision, ticket } = change.grant;
          pending.current = null;
          setReview(undefined);
          value = await post("apply", {
            action,
            revision,
            ticket,
            password: change.password,
            confirm: true,
            ...(direct(action) ? { confirm_direct: true } : {}),
          });
        } else value = await post("probe", { action: change.action, revision });
        if (signal.aborted || document.hidden) return;
        if (
          !validPanel(value) ||
          ("grant" in change
            ? !observedAction(data, value, change.grant, review?.expected)
            : value.revision !== revision ||
              !value.client.active ||
              !sameClient(c, value.client) ||
              c.kill_switch !== value.client.kill_switch ||
              value.client.stale ||
              !["ok", "failed", "not_configured"].includes(value.client.probe))
        )
          throw new Error();
        update(value);
        setFeedback({
          state: value,
          message:
            "grant" in change
              ? "VPN settings updated. Check the observed state."
              : probe[value.client.probe] || probe.not_run,
        });
      } else {
        const { action, fields, file } = change;
        const values: Record<string, unknown> = { ...fields };
        if (file) {
          if (!file.size || file.size > 4096) throw new ApiError("http", 400);
          values.config = await file.text();
          signal.throwIfAborted();
          if (document.hidden) return;
        }
        // Include transport time so a delayed response cannot extend consent.
        const started = performance.now();
        const receipt: Receipt = await post("prepare", {
          ...values,
          action,
          revision,
          ...(direct(action) ? { confirm_direct: true } : {}),
        });
        const valid = validTicket(receipt, action, revision, change.checked);
        const until = started + (receipt?.expires_seconds || 0) * 1000;
        if (
          !valid ||
          signal.aborted ||
          document.hidden ||
          until <= performance.now()
        ) {
          if (
            typeof receipt?.ticket === "string" &&
            /^[A-Za-z0-9_-]{1,64}$/.test(receipt.ticket)
          )
            revoke(receipt.ticket);
          if (signal.aborted || document.hidden) return;
          if (!valid) throw new Error();
          setFeedback({
            state: data,
            message: "Confirmation expired. Prepare the action again.",
          });
          return;
        }
        pending.current = receipt;
        setReview({
          receipt,
          until,
          label: change.label || actions[action],
          detail: change.detail,
          expected:
            action === "client-edit" && p
              ? {
                  selected: fields?.selection ?? p.selected,
                  psk:
                    fields?.psk_action === "keep"
                      ? c.preshared_key_set
                      : fields?.psk_action === "set",
                }
              : undefined,
        });
      }
    } catch (e) {
      if (signal.aborted) return;
      const invalidFile =
        "file" in change &&
        change.file &&
        e instanceof ApiError &&
        e.status === 400;
      error(
        invalidFile
          ? "Check the 4096-byte limit, one peer, addresses and matching IP families."
          : failure(e),
      );
      update(undefined);
    } finally {
      if (task.current === controller) {
        task.current = null;
        setBusy(false);
      }
    }
  }
  function prepare(
    selection: Selection,
    file?: File,
    checked?: Receipt["preview"],
  ) {
    if (file && checked)
      void perform({
        action: "client-import",
        file,
        checked,
        fields: { selection },
      });
    else if (!file && p)
      void perform({
        action: "client-edit",
        fields: { selection, psk_action: "keep" },
        detail:
          device(selection) +
          " · " +
          t(
            selection.mode === "kill"
              ? "Kill Switch stays on after stop"
              : "Direct traffic allowed after stop",
          ),
      });
  }
  const button = (action: Action, disabled = false, detail?: string) => (
    <button
      type="button"
      data-action={action}
      disabled={busy || disabled}
      onClick={() => void perform({ action, detail })}
    >
      {t(actions[action])}
    </button>
  );
  const target = p && device(p.selected);
  const boot = startup.mode === "auto";
  const canStart =
    !restricted &&
    c.kill_switch !== "unknown" &&
    !server.stale &&
    !c.stale &&
    !boot &&
    !server.active &&
    !c.active;
  return (
    <div ref={root} className="vpn-controls">
      <nav className="vpn-sections" aria-label={t("WireGuard sections")}>
        {[
          ["wg-status", "Outgoing tunnel"],
          ["wg-profile", "Client profile"],
          ["wg-diagnostic", "Tunnel diagnostics"],
          ["wg-start", "Connection and protection"],
          ["wg-incoming", "Incoming connections"],
        ].map(([id, label]) => (
          <button
            type="button"
            key={id}
            disabled={!p && (id === "wg-start" || id === "wg-diagnostic")}
            onClick={() => {
              const target = document.getElementById(id);
              target?.focus({ preventScroll: true });
              target?.scrollIntoView({ block: "start" });
            }}
          >
            {t(label)}
          </button>
        ))}
      </nav>
      <section id="wg-status" tabIndex={-1}>
        <div className="vpn-metrics">
          <p>
            {t("Observed at")}{" "}
            <time dateTime={data.observed_at}>
              {new Date(data.observed_at).toLocaleString(language)}
            </time>
          </p>
          <p>
            {t("Startup")} · {t(mode[startup.mode] || "Needs review")}{" "}
            {startup.role === "client"
              ? t("Outgoing tunnel")
              : startup.role === "server"
                ? t("Incoming connections")
                : ""}
          </p>
          <p>
            <span>Kill Switch</span>{" "}
            <strong data-guard={c.kill_switch}>
              {t(protection[c.kill_switch] || "Needs review")}
            </strong>
          </p>
        </div>
        {restricted && (
          <p role="alert">
            {t(
              "Maintenance mode. Only stop and cancel automatic start are available.",
            )}
          </p>
        )}
        {data.block_reason && (
          <p>
            {t(reason[data.block_reason] || "Needs review")}{" "}
            <code>{data.block_reason}</code>
          </p>
        )}
        {boot && (
          <>
            {button("startup-cancel")}
            <p>
              {t(
                "Cancelling automatic start keeps the current session running.",
              )}
            </p>
          </>
        )}
        <h3>
          {t(
            c.stale
              ? "Outgoing tunnel · Needs review"
              : c.active
                ? "Outgoing tunnel · Running"
                : "Outgoing tunnel · Stopped",
          )}
        </h3>

        {p ? (
          <ProfileDetails profile={p} psk={c.preshared_key_set} />
        ) : (
          <p>{t("No outbound profile.")}</p>
        )}
      </section>
      <section id="wg-profile" tabIndex={-1}>
        <h4>{t("Client profile")}</h4>
        <p>
          {t(
            "Use a separate management device. Check the LAN addresses and MAC before activation.",
          )}
        </p>
        {server.active && <p>{t("Stop the other role first.")}</p>}
        {blocked && (
          <p>
            {t(
              "The block pins this device. Changing the selection requires a separate release.",
            )}
          </p>
        )}
        <VPNFileCheck
          key={revision}
          saved={p}
          locked={locked || blocked}
          prepare={prepare}
        />
        {p && (
          <DraftForm
            className="static-wan-form"
            key={c.revision}
            onSubmit={(e) => {
              e.preventDefault();
              const preshared_key = String(
                new FormData(e.currentTarget).get("psk") || "",
              );
              e.currentTarget.reset();
              void perform({
                action: "client-edit",
                label: "Set pre-shared key",
                fields: {
                  psk_action: "set",
                  preshared_key,
                  confirm_secret: true,
                },
                detail: target,
              });
            }}
          >
            <fieldset
              className="static-wan-form proxy-fields"
              disabled={locked}
            >
              <legend>PSK</legend>
              <label className="static-wan-field">
                {t("New pre-shared key")}
                <input
                  required
                  type="password"
                  autoComplete="off"
                  name="psk"
                  minLength={44}
                  maxLength={44}
                />
              </label>
              <div className="vpn-actions">
                <button>{t("Set pre-shared key")}</button>
                {c.preshared_key_set && (
                  <button
                    type="button"
                    onClick={(e) => {
                      e.currentTarget.form?.reset();
                      void perform({
                        action: "client-edit",
                        label: "Remove pre-shared key",
                        fields: { psk_action: "remove", confirm_secret: true },
                        detail: target,
                      });
                    }}
                  >
                    {t("Remove pre-shared key")}
                  </button>
                )}
              </div>
            </fieldset>
          </DraftForm>
        )}
      </section>
      {p && (
        <>
          <section id="wg-diagnostic" tabIndex={-1}>
            <h4>{t("Tunnel diagnostics")}</h4>
            <p>
              Handshake ·{" "}
              {c.handshake_age_seconds == null
                ? "—"
                : c.handshake_age_seconds + " s"}{" "}
              · RX {c.rx} B · TX {c.tx} B
            </p>
            <p>
              {t(
                c.dns_source === "profile"
                  ? "DNS from profile"
                  : c.dns_source === "selected"
                    ? "DNS selected for this session"
                    : "Session DNS",
              )}{" "}
              · {c.resolver || "—"}
            </p>
            <p>
              {t(
                c.ipv6_policy === "tunnel"
                  ? "IPv6 through the tunnel"
                  : "IPv6 blocked while protected",
              )}
              {(c.probe === "not_run" || !notice) && (
                <> · {t("Reachability not tested")}</>
              )}
            </p>
            <p>
              {t(
                "Handshake and counters do not prove reachability. Probe DNS again after a change.",
              )}
            </p>
            {c.active && (
              <div className="vpn-actions">
                <button
                  disabled={busy || c.stale}
                  data-action="client-probe"
                  onClick={() => void perform({ action: "client-probe" })}
                >
                  {t("Probe tunnel DNS")}
                </button>

                {!strict &&
                  c.probe === "failed" &&
                  button("client-fallback", restricted || c.stale, target)}
              </div>
            )}
          </section>
          <section id="wg-start" tabIndex={-1}>
            <h4>{t("Connection and protection")}</h4>
            <p>
              {t(
                strict
                  ? "Stopping keeps direct traffic blocked."
                  : "Stopping allows direct traffic.",
              )}
            </p>
            {!strict && (
              <p className="vpn-danger">
                {t(
                  "Direct access exposes traffic and DNS to the WAN. Verify the device and its isolation first.",
                )}
              </p>
            )}
            {c.active &&
              !boot &&
              button("client-auto", restricted || c.stale, target)}
            {c.active || c.stale ? (
              button(
                "client-disable",
                false,
                target +
                  " · " +
                  t(
                    strict
                      ? "Stopping keeps direct traffic blocked."
                      : "Stopping allows direct traffic.",
                  ),
              )
            ) : (
              <div className="vpn-actions">
                {strict && !blocked && button("client-protect", locked, target)}
                <DraftForm
                  className="vpn-actions"
                  onSubmit={(e) => {
                    e.preventDefault();
                    const resolver = String(
                      new FormData(e.currentTarget).get("resolver") || "",
                    ).trim();
                    void perform({
                      action: "client-enable",
                      fields: resolver ? { resolver } : {},
                      detail: [target, resolver || p.dns]
                        .filter(Boolean)
                        .join(" · "),
                    });
                  }}
                >
                  {!p.dns && (
                    <label className="static-wan-field">
                      {t("Session DNS")}
                      <FieldInput
                        name="resolver"
                        required={strict}
                        maxLength={15}
                        disabled={busy || !canStart}
                      />
                    </label>
                  )}
                  <button
                    data-action="client-enable"
                    disabled={busy || !canStart}
                  >
                    {t(actions["client-enable"])}
                  </button>
                </DraftForm>
                {blocked && button("client-unprotect", locked, target)}
                {button("client-rollback", locked, target)}
              </div>
            )}
          </section>
        </>
      )}
      {children(
        <div id="wg-server-tools" tabIndex={-1}>
          {(server.server || server.stale) && <h4>{t("Server controls")}</h4>}
          <div className="vpn-actions">
            {server.active || server.stale
              ? button("disable")
              : server.server &&
                button(
                  "enable",
                  !canStart || c.kill_switch !== "off",
                  server.server.endpoint,
                )}
            {server.active &&
              !boot &&
              button("server-auto", restricted || server.stale)}
          </div>
          {server.server &&
            !server.active &&
            (c.active || c.kill_switch !== "off") && (
              <p>
                {t(
                  "Server start conflicts with the client or its block. Keep the device isolated when changing roles.",
                )}
              </p>
            )}
        </div>,
      )}
      {review && (
        <ConfirmVPN
          review={review}
          cancel={cancel}
          apply={(password) =>
            void perform({ grant: review.receipt, password })
          }
        />
      )}
      {notice && (
        <p tabIndex={-1} ref={result} role="status">
          {t(notice)}
        </p>
      )}
    </div>
  );
}
