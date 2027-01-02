import { useEffect, useLayoutEffect, useRef, useState } from "react";
import DialogNetworkLink from "./DialogNetworkLink";
import { jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { failure, type Panel, type Peer } from "./vpn";
import { mayIssue } from "./vpnServerState";

type Props = {
  data: Panel;
  peer: Peer;
  close: () => void;
  fail: (reason: string) => void;
};
type Output = "export" | "qr";

function noStore(res: Response) {
  if (
    !res.headers
      .get("Cache-Control")
      ?.split(",")
      .some((s) => s.trim().toLowerCase() === "no-store")
  )
    throw Error();
}

// The password, grant and response live only for one request chain.
// Neither the view model nor browser navigation owns an export.
export default function VPNExport({ data, peer, close, fail }: Props) {
  const { t } = useLocale(),
    api = useApi();
  const dialog = useRef<HTMLDialogElement>(null),
    password = useRef<HTMLInputElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null),
    pending = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false),
    [seconds, setSeconds] = useState(0);
  const deadline = useRef(0);
  const dismissButton = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    const el = dialog.current!,
      bitmap = canvas.current!,
      input = password.current!;
    function wipe() {
      pending.current?.abort();
      pending.current = null;
      deadline.current = 0;
      input.value = "";
      bitmap.hidden = true;
      bitmap.width = 480;
    }
    function dismiss() {
      wipe();
      close();
    }
    function visibility() {
      if (document.hidden) dismiss();
    }
    el.showModal();
    input.focus();
    window.addEventListener("pagehide", dismiss);
    window.addEventListener("popstate", dismiss);
    document.addEventListener("visibilitychange", visibility);
    return () => {
      window.removeEventListener("pagehide", dismiss);
      window.removeEventListener("popstate", dismiss);
      document.removeEventListener("visibilitychange", visibility);
      wipe();
      el.close();
    };
  }, [close]);
  const visible = seconds > 0;
  useEffect(() => {
    if (!visible) return;
    dismissButton.current?.focus({ preventScroll: true });
    const timer = window.setInterval(() => {
      const left = Math.ceil((deadline.current - performance.now()) / 1000);
      if (left <= 0) close();
      else setSeconds(left);
    }, 200);
    return () => window.clearInterval(timer);
  }, [visible, close]);

  async function issue(format: Output) {
    const input = password.current;
    if (
      !input ||
      !input.reportValidity() ||
      pending.current ||
      document.hidden ||
      visible ||
      !mayIssue(data, peer)
    )
      return;
    const controller = new AbortController();
    pending.current = controller;
    const { signal } = controller;
    function active() {
      signal.throwIfAborted();
      if (
        document.hidden ||
        pending.current !== controller ||
        !dialog.current?.open
      )
        throw Error();
    }
    setBusy(true);
    try {
      const body = {
        name: peer.name,
        revision: data.server.revision,
        confirm_secret: true,
      };
      const init = jsonBody({ ...body, format, password: input.value });
      input.value = "";
      const started = performance.now();
      const confirm = await requireOK(
        await api("/api/vpn/confirm", { method: "POST", signal, ...init }),
      );
      noStore(confirm);
      const grant = await confirm.json();
      active();
      if (
        typeof grant?.ticket !== "string" ||
        !/^[A-Za-z0-9_-]{1,64}$/.test(grant.ticket) ||
        performance.now() - started >= 30000
      )
        throw Error();
      const res = await requireOK(
        await api("/api/vpn/" + format, {
          method: "POST",
          signal,
          ...jsonBody({ ...body, ticket: grant.ticket }),
        }),
      );
      active();
      noStore(res);
      const blob = await res.blob();
      active();
      if (
        !blob.size ||
        blob.size > 65536 ||
        blob.type !==
          (format === "qr" ? "image/png" : "application/octet-stream")
      )
        throw Error();
      if (format === "qr") {
        const image = await createImageBitmap(blob);
        try {
          active();
          const ctx = canvas.current?.getContext("2d");
          if (!ctx || image.width !== 480 || image.height !== 480)
            throw Error();
          ctx.drawImage(image, 0, 0);
          deadline.current = performance.now() + 30000;
          setSeconds(30);
        } finally {
          image.close();
        }
      } else {
        const url = URL.createObjectURL(blob);
        try {
          const link = document.createElement("a");
          link.href = url;
          link.download = peer.name + ".conf";
          link.click();
        } finally {
          URL.revokeObjectURL(url);
        }
        close();
      }
    } catch (e) {
      if (!signal.aborted) fail(failure(e));
    } finally {
      if (pending.current === controller) {
        pending.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <dialog
      className="ui-dialog wg-export"
      aria-labelledby="wg-export-heading"
      ref={dialog}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <h3 id="wg-export-heading">
        {t("Secret configuration")} · <bdi>{peer.name}</bdi>
      </h3>
      <p>
        {peer.allowed_ip} → {peer.zone.toUpperCase()} {peer.target}/32
      </p>
      <p>
        {t(
          "Anyone with the file or QR code can use this key. Only export on a trusted device.",
        )}
      </p>
      {!visible && (
        <fieldset className="proxy-fields" disabled={busy}>
          <legend>{t("One export per confirmation")}</legend>
          <label className="static-wan-field">
            {t("Confirm administrator password")}
            <input
              ref={password}
              type="password"
              autoComplete="off"
              maxLength={1024}
              required
            />
          </label>
          <div className="vpn-actions">
            <button type="button" onClick={() => void issue("export")}>
              {t("Download once")}
            </button>
            <button type="button" onClick={() => void issue("qr")}>
              {t("Show QR for 30 seconds")}
            </button>
          </div>
        </fieldset>
      )}
      {busy && <p role="status">{t("Checking VPN…")}</p>}
      <canvas
        ref={canvas}
        hidden={!visible}
        width="480"
        height="480"
        aria-label={t("Secret configuration")}
      />
      {visible && (
        <p role="timer">{t("QR closes in {seconds} s", { seconds })}</p>
      )}
      <button ref={dismissButton} type="button" onClick={close}>
        {t("Close export")}
      </button>
      <DialogNetworkLink cancel={close} />
    </dialog>
  );
}
