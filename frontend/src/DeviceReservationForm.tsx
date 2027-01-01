import FieldInput from "./FieldInput";
import { useUnsaved } from "./drafts";
import { useState, type FormEvent } from "react";
import { lookup, useReservations, type Reservation } from "./dhcpReservations";
import { useLocale } from "./locale";

type Props = {
  unavailable?: boolean;
  zone: string;
  mac: string;
  observedAddresses: string[];
};
type Draft = {
  initial: string;
  observed: string;
  address: string;
  previous?: Reservation;
};

export default function DeviceReservationForm({
  zone,
  mac,
  observedAddresses,
  unavailable = false,
}: Props) {
  const { t } = useLocale();
  const { list, busy, writing, stale, feedback, refresh, change } =
    useReservations();
  const [draft, setDraft] = useState<Draft>();
  useUnsaved(
    !!draft &&
      (draft.observed !== draft.initial ||
        draft.address.trim() !== (draft.previous?.address ?? draft.initial)),
    "device",
  );
  const active = list?.zone === zone;
  const existing = active ? lookup(list, mac) : undefined;
  const observed = draft?.observed ?? "";
  const confirmed = observedAddresses.includes(observed);
  const outdated = draft && draft.previous?.address !== existing?.address;
  const disabled = busy || stale || !active || unavailable;
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!draft || disabled || outdated || !confirmed) return;
    if (
      await change({
        previous: draft.previous,
        desired: { mac, address: draft.address.trim() },
        device: { zone, observed_address: observed },
      })
    )
      setDraft(undefined);
  }
  return (
    <section
      tabIndex={-1}
      id="client-reservation"
      aria-label={t("Device DHCP reservation")}
    >
      <h5>
        {t("Device DHCP reservation")}
        <span className="client-binding">
          {zone} · {mac}
        </span>
      </h5>
      {unavailable && (
        <p role="status">{t("Cannot confirm this client. Reopen its card.")}</p>
      )}
      {busy && !writing && (
        <p role="status">{t("Loading DHCP reservations…")}</p>
      )}
      {list?.managed === false && (
        <p>
          {t("Apply and confirm a LAN profile before managing reservations.")}
        </p>
      )}
      {list && !active && (
        <p role="status">{t("This device is outside the active LAN zone.")}</p>
      )}
      {existing && (
        <p>
          {t("Reserved IPv4 address")} · {existing.address}
        </p>
      )}
      {list?.managed && active && (
        <>
          <p>
            {t("Renew the client’s DHCP lease after changing its reservation.")}
          </p>
          {!unavailable && observedAddresses.length === 0 && (
            <p>
              {t(
                "A confirmed IPv4 address is required to add or edit a reservation.",
              )}
            </p>
          )}
          {outdated && (
            <p role="alert">
              {t(
                "This draft is out of date. Cancel it and reopen the current reservation.",
              )}
            </p>
          )}
          {draft ? (
            <form className="static-wan-fields" onSubmit={submit}>
              <label className="static-wan-field">
                {t("Confirmed client IPv4 address")}
                <select
                  required
                  value={confirmed ? observed : ""}
                  disabled={disabled || !!outdated || !observedAddresses.length}
                  onChange={(event) =>
                    setDraft({ ...draft, observed: event.target.value })
                  }
                >
                  <option value="">{t("Select an IPv4 address")}</option>
                  {observedAddresses.map((ip) => (
                    <option key={ip}>{ip}</option>
                  ))}
                </select>
              </label>
              <label className="static-wan-field">
                {t("Reserved IPv4 address")}
                <FieldInput
                  required
                  maxLength={15}
                  autoComplete="off"
                  disabled={disabled || !!outdated || !confirmed}
                  value={draft.address}
                  onChange={(event) =>
                    setDraft({ ...draft, address: event.target.value })
                  }
                />
              </label>
              <button
                type="submit"
                disabled={disabled || !!outdated || !confirmed}
              >
                {t("Save reservation")}
              </button>
              <button
                type="button"
                disabled={busy}
                onClick={() => setDraft(undefined)}
              >
                {t("Cancel")}
              </button>
            </form>
          ) : (
            <>
              <button
                type="button"
                disabled={disabled || observedAddresses.length === 0}
                onClick={() => {
                  const ip = observedAddresses[0];
                  setDraft({
                    initial: ip,
                    observed: ip,
                    address: existing?.address ?? ip,
                    previous: existing,
                  });
                }}
              >
                {t(existing ? "Edit reservation" : "Add reservation")}
              </button>
              {existing && (
                <button
                  type="button"
                  disabled={disabled}
                  onClick={() =>
                    void change({ previous: existing, device: { zone } })
                  }
                >
                  {t("Remove reservation")}
                </button>
              )}
            </>
          )}
        </>
      )}
      {(stale || (list && !active)) && (
        <button type="button" disabled={writing} onClick={refresh}>
          {t("Refresh reservations")}
        </button>
      )}
      {feedback && (feedback.error || feedback.device === mac) && (
        <p role={feedback.error ? "alert" : "status"}>{t(feedback.message)}</p>
      )}
    </section>
  );
}
