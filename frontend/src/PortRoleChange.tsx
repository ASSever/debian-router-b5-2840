import { visibleInterval } from "./visibleInterval";
import { useEffect, useState } from "react";
import { jsonBody } from "./api";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { useNetworkTransaction } from "./networkTransaction";

type Port = { name: string; hardware?: { device_id?: string } };
type Assignment = { wan: string; lan: string; management: string };
type Plan = {
  current: Assignment;
  candidate: Assignment;
  binding: {
    wan: string;
    lan: string;
    wan_device_id: string;
    lan_device_id: string;
  };
  revision: number;
};
type State = {
  assignment: Assignment;
  presence: Record<keyof Assignment, boolean>;
  revision: number;
  pending?: Plan;
  lan_held: boolean;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object";
}

function isAssignment(value: unknown): value is Assignment {
  return (
    isRecord(value) &&
    typeof value.wan === "string" &&
    typeof value.lan === "string" &&
    typeof value.management === "string"
  );
}

function isPlan(value: unknown): value is Plan {
  return (
    isRecord(value) &&
    isAssignment(value.current) &&
    isAssignment(value.candidate) &&
    typeof value.revision === "number" &&
    isRecord(value.binding) &&
    typeof value.binding.wan === "string" &&
    typeof value.binding.lan === "string" &&
    typeof value.binding.wan_device_id === "string" &&
    typeof value.binding.lan_device_id === "string"
  );
}

function isRoleState(value: unknown): value is State {
  return (
    isRecord(value) &&
    isAssignment(value.assignment) &&
    typeof value.revision === "number" &&
    typeof value.lan_held === "boolean" &&
    isRecord(value.presence) &&
    typeof value.presence.wan === "boolean" &&
    typeof value.presence.lan === "boolean" &&
    typeof value.presence.management === "boolean" &&
    (value.pending === undefined || isPlan(value.pending))
  );
}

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
  onAvailable,
}: {
  wan?: Port;
  lan?: Port;
  onAvailable: (available: boolean) => void;
}) {
  const { t } = useLocale();
  const api = useApi();
  const { active, blocked, refresh } = useNetworkTransaction();
  const [state, setState] = useState<State | null>(null);
  const [draft, setDraft] = useState<Plan | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    async function read() {
      try {
        const reply = await api("/api/network/roles", { timeoutMs: 5_000 });
        if (reply.ok) {
          const value: unknown = await reply.json();
          if (current && isRoleState(value)) {
            setState(value);
            onAvailable(true);
          }
        }
      } catch {
        // The API is briefly restarted by the network worker.
      }
    }
    void read();
    const stop = visibleInterval(() => void read(), 5_000);
    return () => {
      current = false;
      stop();
    };
  }, [api, active, onAvailable]);

  if (!state) return null;
  const { assignment, presence, revision } = state;
  const eligible =
    wan?.name === assignment.lan &&
    lan?.name === assignment.wan &&
    !!wan.hardware?.device_id &&
    !!lan.hardware?.device_id;
  const plan =
    state.pending ??
    (draft?.revision === revision &&
    draft.binding.wan === wan?.name &&
    draft.binding.lan === lan?.name
      ? draft
      : null);

  async function submit(action: "preview" | "apply" | "resume") {
    if (blocked || busy) return;
    if (action !== "resume" && (!eligible || !wan || !lan)) return;
    setBusy(true);
    setError("");
    try {
      const request =
        action === "resume"
          ? {}
          : action === "apply" && plan
            ? { binding: plan.binding, revision: plan.revision }
            : {
                revision,
                binding: {
                  wan: wan?.name,
                  lan: lan?.name,
                  wan_device_id: wan?.hardware?.device_id,
                  lan_device_id: lan?.hardware?.device_id,
                },
              };
      const reply = await api(`/api/network/roles/${action}`, {
        ...jsonBody(request),
        method: "POST",
        timeoutMs: 20_000,
      });
      if (!reply.ok) {
        const details = (await reply.json()) as { error?: string };
        setError(
          errors[details.error ?? ""] ??
            "Unable to change the Ethernet assignment.",
        );
      } else if (action === "preview") {
        const value: unknown = await reply.json();
        if (!isPlan(value)) throw new Error("Invalid port plan response");
        setDraft(value);
      } else {
        setDraft(null);
      }
    } catch {
      setError("Unable to change the Ethernet assignment.");
    } finally {
      refresh();
      setBusy(false);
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
            disabled={busy || blocked}
            onClick={() => void submit("resume")}
          >
            {t("Resume LAN")}
          </button>
        </div>
      )}
      {eligible && !active && !state.lan_held && (
        <button
          className="refresh-button"
          type="button"
          disabled={busy || blocked}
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
          {!active && (
            <button
              className="primary-button"
              type="button"
              disabled={busy || blocked}
              onClick={() => void submit("apply")}
            >
              {t("Apply port assignment temporarily")}
            </button>
          )}
        </div>
      )}
      {error && <p role="alert">{t(error)}</p>}
    </div>
  );
}
