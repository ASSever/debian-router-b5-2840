import FieldInput from "./FieldInput";
import { useUnsaved, different } from "./drafts";
import { useLocale } from "./locale";
import { useState, useRef, useId, type ReactNode, type FormEvent } from "react";
import { lookup, useReservations, type Reservation } from "./dhcpReservations";

import ReservationEditor from "./ReservationEditor";

const empty = { mac: "", address: "" };

type Props = { findClient?: (mac: string) => void };
export default function DHCPReservationsPanel({ findClient }: Props) {
  const { list } = useReservations();
  return (
    <>
      <Table key={list?.zone} findClient={findClient} />
      <ReservationEditor />
    </>
  );
}

function RowActions({ mac, children }: { mac: string; children: ReactNode }) {
  const { t } = useLocale();
  const [open, setOpen] = useState(false);
  const id = useId();
  const toggle = useRef<HTMLButtonElement>(null);
  return (
    <span
      className="reservation-actions"
      onKeyDown={(event) => {
        if (open && event.key === "Escape") {
          setOpen(false);
          toggle.current?.focus();
        }
      }}
    >
      <button
        ref={toggle}
        type="button"
        aria-label={t("Actions for {mac}", { mac })}
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
      >
        {t("Actions")}
      </button>
      <span id={id}>{children}</span>
    </span>
  );
}

function Table({ findClient }: Props) {
  const { t } = useLocale();
  const { list, busy, writing, stale, feedback, refresh, change } =
    useReservations();
  const [form, setForm] = useState<Reservation>(empty);
  const [editing, setEditing] = useState<Reservation>();
  const switchItem = useUnsaved(
    different(
      { ...form, mac: form.mac.trim().toLowerCase() },
      editing ?? empty,
    ),
    "reservation",
  );
  const disabled = busy || stale || !list?.managed;
  const outdated =
    editing && lookup(list, editing.mac)?.address !== editing.address;
  function reset() {
    setForm(empty);
    setEditing(undefined);
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (disabled || outdated) return;
    if (
      await change({
        previous: editing,
        desired: { mac: form.mac.trim(), address: form.address.trim() },
      })
    )
      reset();
  }
  async function remove(entry: Reservation) {
    if ((await change({ previous: entry })) && editing?.mac === entry.mac)
      reset();
  }
  return (
    <section
      className="static-wan-form"
      id="device-reservations"
      tabIndex={findClient ? -1 : undefined}
      aria-label={t("DHCP reservations")}
    >
      <h3>{t("DHCP reservations")}</h3>
      {findClient && list && (
        <p className="reservation-zone">
          {t("Network zone")} · {list.zone} ·{" "}
          {t("DHCP reservations: {count}", { count: list.entries.length })}
        </p>
      )}
      <p className="static-wan-note">
        {list?.managed === false
          ? t("Apply and confirm a LAN profile before managing reservations.")
          : t("Renew the client’s DHCP lease after changing its reservation.")}
      </p>
      <button
        className="refresh-button"
        type="button"
        disabled={writing}
        onClick={refresh}
      >
        {t("Refresh reservations")}
      </button>
      {busy && !writing && (
        <p role="status">{t("Loading DHCP reservations…")}</p>
      )}
      {stale && list && (
        <p>{t("The displayed reservations may be out of date.")}</p>
      )}
      {list && list.entries.length === 0 && <p>{t("No reservations.")}</p>}
      {list && list.entries.length > 0 && (
        <ul className="reservation-list">
          {list.entries.map((entry) => (
            <li key={entry.mac}>
              {findClient ? (
                <button
                  type="button"
                  className="find-client"
                  aria-label={t("Find {mac} in registry", { mac: entry.mac })}
                  onClick={() => findClient(entry.mac)}
                >
                  <bdi>{entry.mac}</bdi> · {entry.address}
                </button>
              ) : (
                <span>
                  {entry.mac} · {entry.address}
                </span>
              )}
              <RowActions mac={entry.mac}>
                <button
                  type="button"
                  disabled={disabled}
                  aria-label={t("Edit {mac}", { mac: entry.mac })}
                  onClick={() => {
                    switchItem("reservation", () => {
                      setEditing(entry);
                      setForm(entry);
                    });
                  }}
                >
                  {t("Edit")}
                </button>
                <button
                  type="button"
                  disabled={disabled}
                  aria-label={t("Delete {mac}", { mac: entry.mac })}
                  onClick={() => void remove(entry)}
                >
                  {t("Delete")}
                </button>
              </RowActions>
            </li>
          ))}
        </ul>
      )}
      {outdated && (
        <p role="alert">
          {t(
            "This draft is out of date. Cancel it and reopen the current reservation.",
          )}
        </p>
      )}
      <form key={editing?.mac ?? "new"} onSubmit={submit}>
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("Client MAC address")}
            <FieldInput
              required
              autoComplete="off"
              disabled={disabled}
              maxLength={17}
              value={form.mac}
              onChange={(event) =>
                setForm({ ...form, mac: event.target.value })
              }
            />
          </label>
          <label className="static-wan-field">
            {t("Reserved IPv4 address")}
            <FieldInput
              required
              autoComplete="off"
              disabled={disabled}
              maxLength={15}
              value={form.address}
              onChange={(event) =>
                setForm({ ...form, address: event.target.value })
              }
            />
          </label>
        </div>
        <div className="static-wan-actions">
          <button
            className="primary-button"
            type="submit"
            disabled={disabled || !!outdated}
          >
            {editing ? t("Save reservation") : t("Add reservation")}
          </button>
          {editing && (
            <button type="button" disabled={busy} onClick={reset}>
              {t("Cancel edit")}
            </button>
          )}
        </div>
      </form>
      {feedback && (!feedback.device || feedback.error) && (
        <p
          className="static-wan-feedback"
          role={feedback.error ? "alert" : "status"}
        >
          {t(feedback.message)}
        </p>
      )}
    </section>
  );
}
