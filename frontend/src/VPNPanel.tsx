import { useEffect, useRef, useState } from "react";
import { jsonBody, requireOK } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import VPNControls from "./VPNControls";
import { failure, type Panel } from "./vpn";
import { validPanel } from "./vpnClient";
import { observedEdit, serverLocked, type Edit } from "./vpnServerState";
import VPNServer from "./VPNServer";

export default function VPNPanel() {
  const api = useApi(),
    { t } = useLocale();
  const [data, setData] = useState<Panel>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const feedback = useRef<HTMLParagraphElement>(null);
  const task = useRef<AbortController | null>(null);
  useEffect(() => {
    if (error || notice) feedback.current?.focus();
  }, [error, notice]);
  useEffect(() => {
    function hide() {
      if (!task.current) return;
      task.current.abort();
      task.current = null;
      setBusy(false);
      setData(undefined);
      setError("VPN unavailable. Reload before editing.");
    }
    function visibility() {
      if (document.hidden) hide();
    }
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("pagehide", hide);
    return () => {
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("pagehide", hide);
      task.current?.abort();
    };
  }, []);
  function fail(reason: string) {
    setNotice("");
    setError(reason);
    setData(undefined);
  }
  async function run(edit?: Edit) {
    if (
      task.current ||
      busy ||
      document.hidden ||
      (edit && (!data || serverLocked(data)))
    )
      return;
    const controller = new AbortController();
    task.current = controller;
    const { signal } = controller;
    setBusy(true);
    setError("");
    setNotice("");
    try {
      const action = edit?.action ?? "status";
      const fields =
        edit?.action === "configure"
          ? { server: edit.server }
          : edit?.action === "add"
            ? { peer: edit.peer }
            : edit
              ? { name: edit.peer.name }
              : undefined;
      const res = await requireOK(
        await api(
          "/api/vpn/" + action,
          edit
            ? {
                method: "POST",
                signal,
                ...jsonBody({ revision: data?.server.revision, ...fields }),
              }
            : { signal },
        ),
      );
      const value: Panel = await res.json();
      if (signal.aborted || document.hidden) return;
      if (
        !validPanel(value) ||
        (edit && (!data || !observedEdit(data, value, edit)))
      )
        throw Error();
      setData(value);
      if (edit)
        setNotice(
          edit.action === "configure"
            ? "Server saved. Still stopped."
            : edit.action === "add"
              ? "Peer added. Check the destination."
              : "Peer revoked. Check the remaining list.",
        );
    } catch (e) {
      if (!signal.aborted) fail(failure(e));
    } finally {
      if (task.current === controller) {
        task.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <section className="static-wan-card vpn-panel" aria-labelledby="vpn-title">
      <h2 id="vpn-title">WireGuard</h2>
      <p>
        {t(
          "Reload to check the current state. Stop the active role before editing.",
        )}
      </p>
      <button
        type="button"
        className="refresh-button"
        disabled={busy}
        onClick={() => void run()}
      >
        {t("Reload VPN status")}
      </button>
      {busy && <p role="status">{t("Checking VPN…")}</p>}
      {error && (
        <p ref={feedback} role="alert" tabIndex={-1}>
          {t(error)}
        </p>
      )}
      {data && (
        <VPNControls
          data={data}
          busy={busy}
          setBusy={setBusy}
          begin={() => setNotice("")}
          update={setData}
          error={setError}
        >
          {(tools) => (
            <VPNServer
              data={data}
              busy={busy}
              submit={(edit) => void run(edit)}
              fail={fail}
            >
              {tools}
              {notice && (
                <p ref={feedback} role="status" tabIndex={-1}>
                  {t(notice)}
                </p>
              )}
            </VPNServer>
          )}
        </VPNControls>
      )}
    </section>
  );
}
