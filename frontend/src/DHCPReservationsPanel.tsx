import { knownMessage, useLocale } from "./locale";
import { useApi } from "./auth";
import { useEffect, useState, type FormEvent } from "react";
import {
  changeReservation,
  loadReservations,
  type Reservation,
  type ReservationList,
} from "./dhcpReservations";
const empty = { mac: "", address: "" };

export default function DHCPReservationsPanel() {
  const { t } = useLocale();
  const api = useApi();
  const [list, setList] = useState<ReservationList>();
  const [form, setForm] = useState<Reservation>(empty);
  const [editing, setEditing] = useState<Reservation>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");

  useEffect(() => {
    let active = true;
    void loadReservations(api)
      .then((value) => {
        if (active) setList(value);
      })
      .catch(() => {
        if (active) setMessage("Could not load DHCP reservations.");
      });
    return () => {
      active = false;
    };
  }, [api]);

  async function refresh() {
    setBusy(true);
    setMessage("");
    try {
      setList(await loadReservations(api));
    } catch {
      setMessage("Could not load DHCP reservations.");
    } finally {
      setBusy(false);
    }
  }

  async function change(
    method: "POST" | "PATCH" | "DELETE",
    previous?: Reservation,
  ) {
    setBusy(true);
    setMessage("");
    try {
      await changeReservation(
        api,
        method,
        previous,
        method === "DELETE"
          ? undefined
          : { mac: form.mac.trim(), address: form.address.trim() },
      );
      setForm(empty);
      setEditing(undefined);
      setList(undefined);
      setList(await loadReservations(api));
      setMessage(
        method === "DELETE" ? "Reservation removed." : "Reservation saved.",
      );
    } catch (error) {
      setMessage(knownMessage(error, "Could not update DHCP reservations."));
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void change(editing ? "PATCH" : "POST", editing);
  }

  const disabled = busy || !list?.managed;
  return (
    <section className="static-wan-form" aria-label={t("DHCP reservations")}>
      <h3>{t("DHCP reservations")}</h3>
      <p className="static-wan-note">
        {list?.managed === false
          ? t("Apply and confirm a LAN profile before managing reservations.")
          : t("Renew the client’s DHCP lease after changing its reservation.")}
      </p>
      <button
        className="refresh-button"
        type="button"
        disabled={busy}
        onClick={() => void refresh()}
      >
        {t("Refresh reservations")}
      </button>
      {list && list.entries.length === 0 && <p>{t("No reservations.")}</p>}
      {list && list.entries.length > 0 && (
        <ul>
          {list.entries.map((entry) => (
            <li key={entry.mac}>
              {entry.mac} · {entry.address}{" "}
              <button
                type="button"
                disabled={disabled}
                aria-label={t("Edit {mac}", { mac: entry.mac })}
                onClick={() => {
                  setEditing(entry);
                  setForm(entry);
                }}
              >
                {t("Edit")}
              </button>{" "}
              <button
                type="button"
                disabled={disabled}
                aria-label={t("Delete {mac}", { mac: entry.mac })}
                onClick={() => void change("DELETE", entry)}
              >
                {t("Delete")}
              </button>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={submit}>
        <div className="static-wan-fields">
          <label className="static-wan-field">
            {t("Client MAC address")}
            <input
              required
              autoComplete="off"
              disabled={disabled}
              value={form.mac}
              onChange={(event) =>
                setForm({ ...form, mac: event.target.value })
              }
            />
          </label>
          <label className="static-wan-field">
            {t("Reserved IPv4 address")}
            <input
              required
              autoComplete="off"
              disabled={disabled}
              value={form.address}
              onChange={(event) =>
                setForm({ ...form, address: event.target.value })
              }
            />
          </label>
        </div>
        <div className="static-wan-actions">
          <button className="primary-button" type="submit" disabled={disabled}>
            {editing ? t("Save reservation") : t("Add reservation")}
          </button>
          {editing && (
            <button
              type="button"
              disabled={busy}
              onClick={() => {
                setForm(empty);
                setEditing(undefined);
              }}
            >
              {t("Cancel edit")}
            </button>
          )}
        </div>
      </form>
      {message && (
        <p
          className="static-wan-feedback"
          role={
            message === "Reservation saved." ||
            message === "Reservation removed."
              ? "status"
              : "alert"
          }
        >
          {t(message)}
        </p>
      )}
    </section>
  );
}
