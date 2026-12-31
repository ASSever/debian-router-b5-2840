import FieldInput from "./FieldInput";
import DialogNetworkLink from "./DialogNetworkLink";
import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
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
  type Profile,
  type Receipt,
  type Selection,
} from "./vpn";

type Props = {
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
  fields?: Record<string, unknown>;
  file?: File;
};
type Review = { receipt: Receipt; label: string; detail?: string };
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
function ProfileDetails({
  profile: p,
  psk,
}: {
  profile: Profile;
  psk: boolean;
}) {
  const { t } = useLocale();
  return (
    <div className="vpn-summary">
      <strong>
        {p.tunnel6 ? "IPv4 + IPv6" : "IPv4"} · {p.endpoint}
      </strong>
      <span>
        {[p.tunnel4, p.tunnel6].filter(Boolean).join(" · ")} → {p.allowed_ips}
      </span>
      <span>
        DNS {p.dns || "—"} · PSK {psk ? "✓" : "—"} · Keepalive{" "}
        {p.keepalive || "—"}
      </span>
      <span>{device(p.selected)}</span>
      <span>
        {t(
          p.selected.mode === "kill"
            ? "Kill Switch stays on after stop"
            : "Direct traffic allowed after stop",
        )}
      </span>
    </div>
  );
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
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={dialog}
      className="ui-dialog"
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
      <p>{t("This confirmation expires in 60 seconds.")}</p>
      <form
        className="static-wan-form"
        onSubmit={(e) => {
          e.preventDefault();
          const input = e.currentTarget.elements.namedItem(
            "password",
          ) as HTMLInputElement;
          const password = input.value;
          input.value = "";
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
          <button type="submit">{t("Confirm action")}</button>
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
  const file = useRef<HTMLInputElement>(null);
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
    if (pending.current) revoke(pending.current.ticket);
    pending.current = null;
    setReview(undefined);
  }, [revoke, setBusy]);
  useEffect(() => {
    function hide() {
      const running = !!task.current;
      setFeedback(undefined);
      cancel();
      root.current
        ?.querySelectorAll<HTMLFormElement>("form")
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
  useEffect(() => {
    if (!review) return;
    const timer = window.setTimeout(() => {
      cancel();
      setFeedback({
        state: data,
        message: "Confirmation expired. Prepare the action again.",
      });
    }, review.receipt.expires_seconds * 1000);
    return () => window.clearTimeout(timer);
  }, [review, cancel, data]);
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
          await post("check", { ...values, action: "client-check" });
        }
        const receipt: Receipt = await post("prepare", {
          ...values,
          action,
          revision,
          ...(direct(action) ? { confirm_direct: true } : {}),
        });
        if (signal.aborted || document.hidden) {
          revoke(receipt.ticket);
          return;
        }
        if (
          receipt.action !== action ||
          receipt.revision !== revision ||
          !receipt.ticket ||
          !receipt.expires_seconds ||
          (file && !receipt.preview)
        )
          throw new Error();
        pending.current = receipt;
        setReview({
          receipt,
          label: change.label || actions[action],
          detail: change.detail,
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
  function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const values = new FormData(form);
    const selection = {
      ipv4: String(values.get("ipv4")).trim(),
      ipv6: String(values.get("ipv6")).trim(),
      mac: String(values.get("mac")).trim().toLowerCase(),
      mode: values.get("mode") as Selection["mode"],
    };
    const upload = file.current?.files?.[0];
    form.reset();
    if (upload)
      void perform({
        action: "client-import",
        file: upload,
        fields: { selection },
      });
    else if (p)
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
            {t("Cancelling automatic start keeps the current session running.")}
          </p>
        </>
      )}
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
      <h3>
        {t("Outgoing tunnel")} ·{" "}
        {t(c.stale ? "Needs review" : c.active ? "Running" : "Stopped")}
      </h3>
      <p>
        <strong>{t(protection[c.kill_switch] || "Needs review")}</strong>
      </p>
      {!p ? (
        <p>{t("No outbound profile.")}</p>
      ) : (
        <>
          <ProfileDetails profile={p} psk={c.preshared_key_set} />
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
              {!boot && button("client-auto", restricted || c.stale, target)}
              {!strict &&
                c.probe === "failed" &&
                button("client-fallback", restricted || c.stale, target)}
            </div>
          )}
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
              {blocked &&
                button("client-unprotect", restricted || boot, target)}
              {button("client-rollback", locked, target)}
            </div>
          )}
        </>
      )}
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
      <DraftForm className="static-wan-form" key={c.revision} onSubmit={submit}>
        <fieldset
          className="static-wan-form proxy-fields"
          disabled={locked || blocked}
        >
          <legend>{t("Client profile and LAN device")}</legend>
          <label className="static-wan-field">
            {t("WireGuard file (up to 4096 bytes)")}
            <input
              ref={file}
              type="file"
              required={!p}
              accept=".conf,.txt"
              name="profile"
            />
          </label>
          <label className="static-wan-field">
            MAC
            <FieldInput
              name="mac"
              maxLength={17}
              required
              defaultValue={p?.selected.mac}
              placeholder="02:00:00:00:01:02"
            />
          </label>
          <label className="static-wan-field">
            IPv4
            <FieldInput
              name="ipv4"
              maxLength={15}
              required
              defaultValue={p?.selected.ipv4}
            />
          </label>
          <label className="static-wan-field">
            {t("IPv6 (leave blank for IPv4 only)")}
            <input name="ipv6" maxLength={39} defaultValue={p?.selected.ipv6} />
          </label>
          <label className="static-wan-field">
            {t("Traffic protection")}
            <select name="mode" defaultValue={p?.selected.mode || "kill"}>
              <option value="kill">
                {t("Kill Switch stays on after stop")}
              </option>
              <option value="fallback">
                {t("Direct traffic allowed after stop")}
              </option>
            </select>
          </label>
          {p && (
            <p>
              {t(
                "Leave the file empty to update only the device and protection mode.",
              )}
            </p>
          )}
          <div className="vpn-actions">
            <button type="submit">{t("Check and preview")}</button>
            <button type="reset">{t("Cancel")}</button>
          </div>
        </fieldset>
      </DraftForm>
      {p && (
        <DraftForm
          className="static-wan-form"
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
          <fieldset className="static-wan-form proxy-fields" disabled={locked}>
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
