import { useEffect, useState, type FormEvent } from "react";
import { useApi } from "./auth";
import {
  changeReservation,
  loadReservations,
  type Reservation,
  type ReservationList,
} from "./dhcpReservations";
import { knownMessage, useLocale } from "./locale";

type Props = {
  zone: string;
  mac: string;
  observedAddresses: string[];
  onChange: () => void;
};

export default function DeviceReservationForm({
  zone,
  mac,
  observedAddresses,
  onChange,
}: Props) {
  const api = useApi();
  const { t } = useLocale();
  const [list, setList] = useState<ReservationList>();
  const [draft, setDraft] = useState<{ observed: string; address: string }>();
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [failed, setFailed] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const existing = list?.entries.find((entry) => entry.mac === mac);
  const observed = draft?.observed ?? "";
  const confirmed = observedAddresses.includes(observed);

  useEffect(() => {
    const controller = new AbortController();
    void loadReservations(api, controller.signal)
      .then((result) => {
        if (!controller.signal.aborted) setList(result);
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setFailed(true);
          setMessage("Could not load DHCP reservations.");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [api, refresh]);

  async function change(desired?: Reservation) {
    if (busy || (desired ? !confirmed : !existing)) return;
    const remove = desired === undefined;
    setBusy(true);
    setMessage("");
    setFailed(false);
    try {
      await changeReservation(
        api,
        remove ? "DELETE" : existing ? "PATCH" : "POST",
        existing,
        desired,
        { zone, observed_address: remove ? undefined : observed },
      );
      setDraft(undefined);
      setList(undefined);
      const actual = await loadReservations(api);
      setList(actual);
      if (
        actual.entries.find((entry) => entry.mac === mac)?.address !==
        desired?.address
      )
        throw new Error(
          "The reservation changed. Refresh and review it before saving.",
        );
      onChange();
      setMessage(remove ? "Reservation removed." : "Reservation saved.");
    } catch (error) {
      setMessage(knownMessage(error, "Could not update DHCP reservations."));
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (draft) void change({ mac, address: draft.address.trim() });
  }

  return (
    <section aria-label={t("Device DHCP reservation")}>
      <h5>{t("Device DHCP reservation")}</h5>
      {loading && <p role="status">{t("Loading DHCP reservations…")}</p>}
      {list?.managed === false && (
        <p>
          {t("Apply and confirm a LAN profile before managing reservations.")}
        </p>
      )}
      {existing && (
        <p>
          {t("Reserved IPv4 address")} · {existing.address}
        </p>
      )}
      {list?.managed && (
        <>
          <p>
            {t("Renew the client’s DHCP lease after changing its reservation.")}
          </p>
          {observedAddresses.length === 0 && (
            <p>
              {t(
                "A confirmed IPv4 address is required to add or edit a reservation.",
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
                  disabled={busy}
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
                <input
                  required
                  maxLength={15}
                  autoComplete="off"
                  disabled={busy}
                  value={draft.address}
                  onChange={(event) =>
                    setDraft({ ...draft, address: event.target.value })
                  }
                />
              </label>
              <button type="submit" disabled={busy || !confirmed}>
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
                disabled={busy || observedAddresses.length === 0}
                onClick={() => {
                  const ip = observedAddresses[0];
                  setDraft({ observed: ip, address: existing?.address ?? ip });
                  setMessage("");
                }}
              >
                {t(existing ? "Edit reservation" : "Add reservation")}
              </button>
              {existing && (
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => void change()}
                >
                  {t("Remove reservation")}
                </button>
              )}
            </>
          )}
        </>
      )}
      {failed && (
        <button
          type="button"
          disabled={loading || busy}
          onClick={() => {
            setDraft(undefined);
            setMessage("");
            setFailed(false);
            setLoading(true);
            setList(undefined);
            setRefresh((value) => value + 1);
          }}
        >
          {t("Refresh reservations")}
        </button>
      )}
      {message && <p role={failed ? "alert" : "status"}>{t(message)}</p>}
    </section>
  );
}
