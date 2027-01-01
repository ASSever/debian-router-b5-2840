import { useRef, useState } from "react";
import { jsonBody } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";
import {
  isPlan,
  matchesReview,
  type usePortRoles,
  type Plan,
  type Port,
} from "./portRoles";

const errors: Record<string, string> = {
  invalid_role_selection:
    "Only the two assigned Ethernet ports can exchange roles.",
  management_path_unavailable: "The management connection is unavailable.",
  role_management_required: "Open the panel through the management SSH tunnel.",
  role_device_changed: "A selected Ethernet device changed. Refresh the ports.",
  role_revision_conflict:
    "The network revision changed. Review the assignment again.",
  external_network_profile:
    "The Ethernet profiles cannot be changed by this wizard.",
  disconnect_wan_and_lan:
    "Disconnect both Ethernet cables before applying the assignment.",
};

export default function PortRoleChange({
  wan,
  lan,
  roles,
  reading,
  workstation,
  setWriting,
  clearSelection,
}: {
  wan?: Port;
  lan?: Port;
  roles: ReturnType<typeof usePortRoles>;
  reading: boolean;
  workstation: boolean;
  setWriting: (busy: boolean) => void;
  clearSelection: () => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const { active, blocked, refresh } = useNetworkTransaction();
  const [draft, setDraft] = useState<Plan | null>(null);
  const [busy, setBusy] = useState(false);
  const sending = useRef(false);
  const [error, setError] = useState("");
  const { state } = roles;
  if (
    draft &&
    (!state ||
      active ||
      state.pending ||
      state.lan_held ||
      !matchesReview(draft, state, wan, lan))
  )
    setDraft(null);
  if (!state)
    return workstation ? (
      roles.failed ? (
        <div className="port-help">
          <p role="alert">
            {t("Port roles are unavailable. Review the assignment again.")}
          </p>
          <button
            type="button"
            className="refresh-button"
            onClick={roles.refresh}
          >
            {t("Refresh roles")}
          </button>
        </div>
      ) : (
        <p role="status">{t("Reading port roles…")}</p>
      )
    ) : null;
  const { assignment, presence, revision } = state;
  const present = Object.values(presence).every(Boolean);
  const eligible =
    present &&
    wan?.name === assignment.lan &&
    lan?.name === assignment.wan &&
    [wan, lan].every(
      (port) =>
        port.hardware?.presence === "present" &&
        port.hardware.kind === "ethernet" &&
        !!port.hardware.device_id,
    ) &&
    wan.hardware?.physical_wan_eligible &&
    wan.hardware.device_id !== lan.hardware?.device_id;
  const allowed = eligible && !state.pending && !state.lan_held && !active;
  const plan =
    state.pending ??
    (allowed && draft && matchesReview(draft, state, wan, lan) ? draft : null);
  const disabled = busy || blocked || reading;
  async function submit(action: "preview" | "apply" | "resume") {
    if (disabled || sending.current || !state || document.hidden) return;
    if (action === "resume" ? !state.lan_held || state.pending : !allowed)
      return;
    if (action === "apply" && (!plan || !matchesReview(plan, state, wan, lan)))
      return;
    sending.current = true;
    setBusy(true);
    setWriting(true);
    setError("");
    setDraft(null);
    try {
      const body =
        action === "resume"
          ? {}
          : {
              revision,
              binding:
                action === "apply"
                  ? plan?.binding
                  : {
                      wan: wan?.name,
                      lan: lan?.name,
                      wan_device_id: wan?.hardware?.device_id,
                      lan_device_id: lan?.hardware?.device_id,
                    },
            };
      const reply = await api(`/api/network/roles/${action}`, {
        ...jsonBody(body),
        method: "POST",
        timeoutMs: 20000,
      });
      if (!reply.ok) {
        const details: unknown = await reply.json();
        const code =
          typeof details === "object" &&
          details &&
          "error" in details &&
          typeof details.error === "string"
            ? details.error
            : "";
        setError(
          Object.hasOwn(errors, code)
            ? errors[code]
            : "Unable to change the Ethernet assignment.",
        );
      } else if (action === "preview") {
        const value: unknown = await reply.json();
        if (!isPlan(value) || !matchesReview(value, state, wan, lan))
          setError("A selected Ethernet device changed. Refresh the ports.");
        else setDraft(value);
      } else {
        clearSelection();
      }
    } catch {
      setError(
        action === "preview"
          ? "Unable to change the Ethernet assignment."
          : "The result is unknown. Check the network operation and roles before trying again.",
      );
    } finally {
      if (action !== "preview") roles.refresh();
      refresh();
      sending.current = false;
      setBusy(false);
      setWriting(false);
    }
  }

  return (
    <div className="port-help">
      <p>
        {t("Current assignment")}{" "}
        <strong>
          WAN {assignment.wan} · LAN {assignment.lan} · {t("Management")}{" "}
          {assignment.management}
        </strong>
      </p>
      {Object.values(presence).some((available) => !available) && (
        <p role="status">
          {t("An assigned interface is missing. The assignment is retained.")}
        </p>
      )}
      {state.lan_held && (
        <div>
          <p>
            {t(
              "The restored LAN is isolated. Disconnect its cable before resuming LAN.",
            )}
          </p>
          <button
            type="button"
            className="refresh-button"
            disabled={disabled}
            onClick={() => void submit("resume")}
          >
            {t("Resume LAN")}
          </button>
        </div>
      )}
      {allowed && !plan && (
        <button
          className="refresh-button"
          type="button"
          disabled={disabled}
          onClick={() => void submit("preview")}
        >
          {t("Review port change")}
        </button>
      )}
      {plan && (
        <div>
          <p>
            WAN {plan.current.wan} → {plan.candidate.wan} · LAN{" "}
            {plan.current.lan} → {plan.candidate.lan}
          </p>
          <p>
            {t(
              "Keep management connected. Before applying, disconnect both Ethernet cables.",
            )}
          </p>
          <p>
            {t(
              "When the new assignment is active, connect the uplink to the new WAN and the client to the new LAN.",
            )}
          </p>
          {allowed && !state.pending && (
            <button
              className="primary-button"
              type="button"
              disabled={disabled}
              onClick={() => void submit("apply")}
            >
              {t("Apply port assignment temporarily")}
            </button>
          )}
        </div>
      )}
      {workstation &&
        wan &&
        lan &&
        wan.name !== lan.name &&
        !eligible &&
        !state.pending && (
          <p role="status">
            {t("Only the two assigned Ethernet ports can exchange roles.")}
          </p>
        )}
      {workstation && (wan || lan) && !state.pending && (
        <button
          type="button"
          className="refresh-button"
          disabled={busy}
          onClick={clearSelection}
        >
          {t("Clear port selection")}
        </button>
      )}
      {error && <p role="alert">{t(error)}</p>}
    </div>
  );
}
