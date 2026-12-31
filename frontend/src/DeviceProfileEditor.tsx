import { useId, useRef, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { different, useUnsaved } from "./drafts";
import FieldInput from "./FieldInput";
import type { Profile } from "./DeviceRegistryPanel";

type Props = {
  current?: Profile;
  onBusy: (busy: boolean) => void;
  readBack: () => Promise<Profile | undefined>;
};
type Draft = Omit<
  Profile,
  "offline_after_minutes" | "first_seen" | "last_seen"
> & {
  offline_after_minutes: string;
};
type Phase =
  | "edit"
  | "invalid"
  | "sending"
  | "checking"
  | "rejected"
  | "conflict"
  | "uncertain";
const errors: Record<string, string> = {
  invalid_device_profile: "Check the name, comment and offline threshold.",
  device_not_found: "The router no longer has this device in the registry.",
  device_profile_limit: "The device registry has reached its profile limit.",
};
const conflict =
  "The device profile changed. Open the updated profile before editing.";
const uncertain =
  "Save not confirmed. Check the current profile before editing again.";
const threshold = "Offline threshold in minutes (0 disables estimates)";

function fields({
  zone,
  mac,
  name,
  comment,
  revision,
  offline_after_minutes,
}: Profile): Draft {
  return {
    zone,
    mac,
    name,
    comment,
    revision,
    offline_after_minutes: String(offline_after_minutes),
  };
}

function matches(item: Profile | undefined, draft: Draft) {
  return (
    item?.zone === draft.zone &&
    item.mac === draft.mac &&
    item.revision === draft.revision + 1 &&
    item.name === draft.name.trim() &&
    item.comment === draft.comment.trim() &&
    item.offline_after_minutes === Number(draft.offline_after_minutes)
  );
}

export default function DeviceProfileEditor({
  current,
  onBusy,
  readBack,
}: Props) {
  const { t } = useLocale();
  const api = useApi();
  const form = useRef<HTMLFormElement>(null);
  const busy = useRef(false);
  const [original, setOriginal] = useState<Draft>();
  const [draft, setDraft] = useState<Draft>();
  const [phase, setPhase] = useState<Phase>("edit");
  const [message, setMessage] = useState("");
  const [confirmed, setConfirmed] = useState<number>();
  const errorId = useId();
  const sending = phase === "sending" || phase === "checking";
  const changed = !!draft && different(draft, original);
  const replaced = !!draft && !!current && draft.revision !== current.revision;
  const blocked = phase === "uncertain" || phase === "conflict" || replaced;
  const canSave = !!current && !sending && !blocked;
  useUnsaved(changed, "device", canSave ? save : undefined);

  function change(values: Partial<Draft>) {
    if (!draft || busy.current || blocked) return;
    setDraft({ ...draft, ...values });
    if (phase === "rejected" || values.offline_after_minutes !== undefined) {
      setPhase("edit");
      setMessage("");
    }
  }

  function edit(profile: Profile) {
    const value = fields(profile);
    setOriginal(value);
    setDraft(value);
    setMessage("");
    setConfirmed(undefined);
    setPhase("edit");
  }

  async function save() {
    if (
      !canSave ||
      busy.current ||
      !draft ||
      !form.current?.checkValidity() ||
      !changed
    )
      return false;
    busy.current = true;
    onBusy(true);
    setPhase("sending");
    setMessage("");
    try {
      let acknowledged = false;
      let outdated = false;
      try {
        const response = await api("/api/network/lan/devices", {
          method: "PATCH",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            ...draft,
            offline_after_minutes: Number(draft.offline_after_minutes),
          }),
          timeoutMs: 5000,
        });
        if (response.ok) {
          acknowledged = matches(await response.json(), draft);
        } else if (response.status >= 400 && response.status < 500) {
          const { error } = await response.json();
          if (error === "device_revision_conflict") {
            outdated = true;
          } else {
            setPhase("rejected");
            setMessage(
              Object.hasOwn(errors, error)
                ? errors[error]
                : "Could not save the device profile.",
            );
            return false;
          }
        }
      } catch {
        // A missing response does not tell us whether the router committed.
      }
      setPhase("checking");
      const latest = await readBack();
      if (outdated || (acknowledged && latest && !matches(latest, draft))) {
        setPhase("conflict");
        return false;
      }
      if (!acknowledged || !matches(latest, draft)) {
        setPhase("uncertain");
        return false;
      }
      setConfirmed(draft.revision + 1);
      setDraft(undefined);
      setPhase("edit");
      return true;
    } finally {
      onBusy(false);
      busy.current = false;
    }
  }

  if (!draft)
    return (
      <>
        {confirmed !== undefined && confirmed === current?.revision && (
          <p role="status" className="profile-confirmed">
            {t("Profile saved and verified at revision {revision}.", {
              revision: confirmed,
            })}
          </p>
        )}
        <button
          type="button"
          disabled={!current}
          onClick={() => current && edit(current)}
        >
          {t("Edit device profile")}
        </button>
      </>
    );

  const error = sending
    ? ""
    : phase === "uncertain"
      ? uncertain
      : blocked
        ? conflict
        : message;
  const status =
    phase === "checking"
      ? "Reading the saved profile…"
      : phase === "sending"
        ? "Sending profile…"
        : changed
          ? "Unsaved changes"
          : "No changes";
  return (
    <form
      ref={form}
      onSubmit={(event) => {
        event.preventDefault();
        void save();
      }}
      className="static-wan-fields profile-editor"
      aria-label={t("Edit device profile")}
      aria-busy={sending}
    >
      <div className="profile-header static-wan-field--wide">
        <strong>{t("Edit device profile")}</strong>
        <span>
          {t("Source revision")} {draft.revision}
        </span>
        {!error && <span role="status">{t(status)}</span>}
      </div>
      {error && (
        <div
          className="profile-error static-wan-field--wide"
          role="alert"
          id={errorId}
        >
          {phase === "invalid" && !blocked && (
            <strong>{t(threshold)} · </strong>
          )}
          {t(error)}
          {phase === "invalid" && !blocked && (
            <>. {t("Enter a whole number from 0 to 10080.")}</>
          )}
          {blocked && current && (
            <p>
              {t("Current profile revision")} {current.revision}
            </p>
          )}
        </div>
      )}
      <label className="static-wan-field">
        {t("Device name")}
        <input
          maxLength={64}
          disabled={sending}
          readOnly={blocked}
          autoComplete="off"
          aria-describedby={error ? errorId : undefined}
          value={draft.name}
          onChange={(event) => change({ name: event.target.value })}
        />
      </label>
      <label className="static-wan-field">
        {t("Device comment")}
        <input
          maxLength={512}
          disabled={sending}
          readOnly={blocked}
          autoComplete="off"
          aria-describedby={error ? errorId : undefined}
          value={draft.comment}
          onChange={(event) => change({ comment: event.target.value })}
        />
      </label>
      <label className="static-wan-field static-wan-field--wide">
        {t(threshold)}
        <FieldInput
          key={draft.revision}
          type="number"
          min={0}
          max={10080}
          step={1}
          required
          aria-label={t(threshold)}
          aria-describedby={error ? errorId : undefined}
          disabled={sending}
          readOnly={blocked}
          value={draft.offline_after_minutes}
          onIssue={(issue) => {
            setPhase("invalid");
            setMessage(issue);
          }}
          onChange={(event) =>
            change({ offline_after_minutes: event.target.value })
          }
        />
      </label>
      <div className="static-wan-actions static-wan-field--wide">
        <button
          className="primary-button"
          type="submit"
          disabled={!canSave || !changed}
        >
          {t("Save device profile")}
        </button>
        <button
          className="refresh-button"
          type="button"
          disabled={sending}
          onClick={() => setDraft(undefined)}
        >
          {t("Cancel")}
        </button>
        {blocked && current && !sending && (
          <button
            className="refresh-button"
            type="button"
            onClick={() => edit(current)}
          >
            {t("Discard draft and edit current profile")}
          </button>
        )}
      </div>
    </form>
  );
}
