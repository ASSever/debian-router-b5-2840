import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { useApi } from "./auth";
import { knownMessage, useLocale } from "./locale";
import { useUnsaved } from "./drafts";
import { useReservations, type Reservation } from "./dhcpReservations";
import {
  batchLimit,
  counts,
  reason,
  batchUnavailable,
  importRows,
  prepareBatch,
  reviewBatch,
  type Item,
  type Batch,
  type Operation,
} from "./reservationBatch";
import BatchLookup from "./BatchLookup";
import BatchReview from "./BatchReview";
import "./reservationEditor.css";

type Row = { number: number; item: Item };
type Notice = { text: string; error?: boolean };
const editor = "Edit multiple reservations";
const changed =
  "The list changed. Your edits are here. Review the new comparison.";
const unknown =
  "The result is unknown. Check the original operation before applying again.";
const saved =
  "Reservations verified. Renew the DHCP leases on the affected clients.";
const mark = (mac: string) => "host-" + mac.replaceAll(":", "");

export default function ReservationEditor() {
  const { t } = useLocale();
  const { list, busy, stale } = useReservations();
  const [zone, setZone] = useState<string>();
  const button = useRef<HTMLButtonElement>(null);
  if (zone)
    return (
      <Editor
        zone={zone}
        close={() => {
          setZone(undefined);
          requestAnimationFrame(() => button.current?.focus());
        }}
      />
    );
  return (
    <>
      <button
        type="button"
        className="refresh-button batch-open"
        ref={button}
        disabled={busy || stale || !list?.managed}
        onClick={() => setZone(list?.zone)}
      >
        {t(editor)}
      </button>
      <BatchLookup />
    </>
  );
}

function Editor({ zone, close }: { zone: string; close: () => void }) {
  const { t } = useLocale();
  const api = useApi();
  const { list, busy, writing, stale, refresh, batchChange } =
    useReservations();
  const [rows, setRows] = useState<Row[]>([]);
  const [removed, setRemoved] = useState<string[]>([]);
  const [selected, setSelected] = useState<string[]>([]);
  const [replace, setReplace] = useState(false);
  const [filter, setFilter] = useState("");
  const [sort, setSort] = useState(false);
  const [text, setText] = useState("");
  const [plan, setPlan] = useState<Operation>();
  const [confirmed, setConfirmed] = useState(false);
  const [pending, setPending] = useState<Operation>();
  const [message, setMessage] = useState<Notice>();
  const [working, setWorking] = useState(false);
  const next = useRef(1);
  const controller = useRef<AbortController | null>(null);
  const section = useRef<HTMLElement>(null);
  const feedback = useRef<HTMLDivElement>(null);
  const dirty = !!(
    text ||
    rows.length ||
    removed.length ||
    replace ||
    selected.length ||
    pending
  );
  const switchItem = useUnsaved(dirty, "batch");
  const disabled = working || writing;
  const blocked = busy || stale || !list?.managed || list.zone !== zone;
  const entries = list?.zone === zone ? list.entries : [];
  const result = plan && counts(plan.review);
  const confirm = !!(result && (replace || result.changes || result.deletes));
  const matches = (value: string) =>
    value.toLowerCase().includes(filter.trim().toLowerCase());
  const visible = rows.filter(({ item }) =>
    matches([item.id, item.mac, item.address].join(" ")),
  );
  if (sort)
    visible.sort((a, b) => (a.item.mac ?? "").localeCompare(b.item.mac ?? ""));
  const existing = entries.filter((entry) =>
    matches(entry.mac + " " + entry.address),
  );
  if (sort) existing.sort((a, b) => a.mac.localeCompare(b.mac));
  const selectedRows = entries.filter((e) => selected.includes(e.mac));

  useEffect(() => {
    section.current?.focus();
    return () => controller.current?.abort();
  }, [api]);

  // An import requests both the first row and a result notice. Focus only the
  // final destination in this commit, before the next keystroke can arrive.
  const [focusTarget, requestFocus] = useState<
    { row: number } | { notice: true }
  >();
  useLayoutEffect(() => {
    if (!focusTarget) return;
    if ("notice" in focusTarget) {
      feedback.current?.focus();
      return;
    }
    const row = section.current?.querySelector(
      '[data-row="' + focusTarget.row + '"]',
    );
    const input =
      row?.querySelector<HTMLInputElement>("[aria-invalid=true]") ??
      row?.querySelector<HTMLInputElement>("input");
    input?.focus();
  }, [focusTarget]);

  function notice(text: string, error = false) {
    setMessage({ text, error });
    requestFocus({ notice: true });
  }
  function invalidate() {
    setPlan(undefined);
    setConfirmed(false);
    setMessage(undefined);
  }
  function focusRow(n: number) {
    setFilter("");
    requestFocus({ row: n });
  }
  function append(items: Item[]) {
    if (items.length + rows.length > 256) {
      notice(batchLimit, true);
      return false;
    }
    invalidate();
    const additions = items.map((item) => ({ number: next.current++, item }));
    setRows([...rows, ...additions]);
    if (additions.length) focusRow(additions[0].number);
    return true;
  }
  function change(n: number, item: Item) {
    invalidate();
    setRows(rows.map((row) => (row.number === n ? { number: n, item } : row)));
  }
  function selectEdit() {
    if (append(selectedRows.map(({ mac, address }) => ({ mac, address })))) {
      setRemoved(removed.filter((id) => !selected.map(mark).includes(id)));
      setSelected([]);
    }
  }
  function toggle(entry: Reservation) {
    setSelected(
      selected.includes(entry.mac)
        ? selected.filter((v) => v !== entry.mac)
        : [...selected, entry.mac],
    );
  }
  function selectDelete() {
    invalidate();
    setRemoved([
      ...new Set([...removed, ...selectedRows.map((e) => mark(e.mac))]),
    ]);
    setSelected([]);
  }
  async function start(action: (signal: AbortSignal) => Promise<void>) {
    if (controller.current || writing) return;
    const task = new AbortController();
    controller.current = task;
    setWorking(true);
    setMessage(undefined);
    try {
      await action(task.signal);
    } catch (e) {
      if (!task.signal.aborted) notice(knownMessage(e, batchUnavailable), true);
    } finally {
      if (controller.current === task) controller.current = null;
      if (!task.signal.aborted) setWorking(false);
    }
  }
  async function load(source: File | string) {
    await start(async (signal) => {
      const data = await importRows(api, source, signal);
      if (signal.aborted) return;
      if (data.expected_zone && data.expected_zone !== zone) {
        notice("This file belongs to another LAN zone.", true);
        return;
      }
      const deletes = [...new Set([...removed, ...(data.delete ?? [])])];
      if (deletes.length > 128) {
        notice(batchLimit, true);
        return;
      }
      if (!append(data.items)) return;
      setRemoved(deletes);
      if (typeof source === "string") setText("");
      setReplace(false);
      notice(
        data.mode === "replace"
          ? "Rows imported in merge mode. Choose full replacement separately."
          : "Imported rows are ready to edit. Nothing was saved.",
      );
    });
  }
  async function review(signal: AbortSignal, conflict = false) {
    invalidate();
    const batch: Batch = {
      expected_zone: zone,
      mode: replace ? "replace" : "merge",
      items: rows.map((r) => r.item),
    };
    if (removed.length && !replace) batch.delete = removed;
    if (replace || removed.length) batch.destructive = true;
    const checked = await reviewBatch(api, batch, signal);
    if (signal.aborted) return;
    setPlan(prepareBatch(checked, batch));
    notice(
      conflict
        ? changed
        : checked.valid
          ? "Review the complete comparison."
          : "Correct the marked rows and check the whole list again.",
      conflict || !checked.valid,
    );
  }
  async function apply(op: Operation, readOnly = false) {
    if (
      !readOnly &&
      (blocked ||
        !op.review.valid ||
        !result?.total ||
        (confirm && !confirmed) ||
        pending ||
        text ||
        selected.length)
    )
      return;
    await start(async (signal) => {
      setConfirmed(false);
      const state = await batchChange(op, readOnly);
      if (signal.aborted) return;
      setPending(undefined);
      if (state === "uncertain") {
        setPending(op);
        notice(unknown, true);
        return;
      }
      invalidate();
      if (state === "changed") {
        await review(signal, true);
        return;
      }
      if (state === "verified") {
        setRows([]);
        setRemoved([]);
        setReplace(false);
        setSelected([]);
        setFilter("");
        setText("");
        notice(saved);
        return;
      }
      notice(
        state === "absent"
          ? "No decision was found. Refresh and check the full list."
          : "The batch was not applied. Check the full list again.",
        true,
      );
    });
  }

  return (
    <section
      ref={section}
      tabIndex={-1}
      aria-label={t(editor)}
      className="batch-editor"
    >
      <div className="batch-heading">
        <h3>{t(editor)}</h3>
        <button
          type="button"
          disabled={disabled || !!pending}
          onClick={() => switchItem("batch", close)}
        >
          {t("Close editor")}
        </button>
      </div>
      <p>
        {t(
          "Merge keeps unlisted reservations. Filtering only changes what you see.",
        )}
      </p>
      {list?.zone !== zone && (
        <p role="alert">
          {t("The LAN zone changed. Close this draft and reopen the editor.")}
        </p>
      )}
      {stale && (
        <button type="button" disabled={disabled} onClick={refresh}>
          {t("Refresh reservations")}
        </button>
      )}
      <fieldset disabled={disabled || !!pending} className="batch-controls">
        <legend>{t("Import or add rows")}</legend>
        <label className="static-wan-field">
          {t("Import B5 JSON or YAML")}
          <input
            type="file"
            accept=".json,.yaml,.yml"
            onChange={(event) => {
              const file = event.target.files?.[0];
              event.target.value = "";
              if (file) void load(file);
            }}
          />
        </label>
        <label className="static-wan-field">
          {t("Paste a reservation list")}
          <textarea
            rows={3}
            autoComplete="off"
            spellCheck={false}
            value={text}
            placeholder={'{"items":[{"mac":"…","address":"…"}]}'}
            onChange={(event) => {
              invalidate();
              setText(event.target.value);
            }}
          />
        </label>
        <div className="static-wan-actions">
          <button
            type="button"
            disabled={!text.trim()}
            onClick={() => void load(text)}
          >
            {t("Import pasted rows")}
          </button>
          <button
            type="button"
            disabled={rows.length >= 256}
            onClick={() => append([{}])}
          >
            {t("Add row")}
          </button>
        </div>
      </fieldset>
      <fieldset disabled={disabled || !!pending} className="batch-controls">
        <legend>{t("Prepare rows")}</legend>
        <div className="batch-tools">
          <label className="static-wan-field">
            {t("Filter addresses")}
            <input
              type="search"
              autoComplete="off"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </label>
          <label>
            <input
              type="checkbox"
              checked={sort}
              onChange={(e) => setSort(e.target.checked)}
            />
            {t("Sort by MAC")}
          </label>
        </div>
        {!!entries.length && (
          <div className="batch-saved">
            <h4>{t("Saved reservations")}</h4>
            {existing.map((entry) => (
              <label key={entry.mac}>
                <input
                  type="checkbox"
                  checked={selected.includes(entry.mac)}
                  onChange={() => toggle(entry)}
                />
                {entry.mac} · {entry.address}
              </label>
            ))}
            <div className="static-wan-actions">
              <button
                type="button"
                disabled={
                  !selected.length || selected.length !== selectedRows.length
                }
                onClick={selectEdit}
              >
                {t("Edit selected ({count})", { count: selected.length })}
              </button>
              <button
                type="button"
                disabled={
                  replace ||
                  !selected.length ||
                  selected.length !== selectedRows.length
                }
                onClick={selectDelete}
              >
                {t("Mark for removal ({count})", { count: selected.length })}
              </button>
              {!!selected.length && (
                <button type="button" onClick={() => setSelected([])}>
                  {t("Clear selection")}
                </button>
              )}
            </div>
          </div>
        )}
        {removed.map((id) => (
          <div key={id} className="batch-heading">
            <span>
              {t("Remove")} ·{" "}
              {entries.find((e) => mark(e.mac) === id)?.mac ?? id}
            </span>
            <button
              type="button"
              onClick={() => {
                invalidate();
                setRemoved(removed.filter((v) => v !== id));
              }}
            >
              {t("Keep reservation")}
            </button>
          </div>
        ))}
        <h4>{t("Draft rows ({count})", { count: rows.length })}</h4>
        {!!filter && (
          <p>
            {t("Hidden draft rows ({count})", {
              count: rows.length - visible.length,
            })}
          </p>
        )}
        {visible.map((row) => {
          const { item, number: n } = row;
          const issue = plan?.review.rows.find(
            (r) => r.source === "items" && r.index === rows.indexOf(row) + 1,
          )?.error;
          const errorID = "batch-error-" + n;
          return (
            <div key={n} className="batch-row" data-row={n}>
              <div className="batch-heading">
                <strong>{t("Row {n}", { n })}</strong>
                <button
                  type="button"
                  onClick={() => {
                    invalidate();
                    setRows(rows.filter((r) => r !== row));
                  }}
                >
                  {t("Exclude row {n}", { n })}
                </button>
              </div>
              <div className="static-wan-fields">
                {(["mac", "address", "id"] as const).map((field) => {
                  if (field === "id" && item.id === undefined) return null;
                  const invalid =
                    !!issue &&
                    (field === "id"
                      ? issue === "id_mismatch" || issue === "duplicate_id"
                      : field === "mac"
                        ? issue.endsWith("_mac")
                        : !issue.endsWith("_mac") &&
                          !["duplicate_id", "id_mismatch"].includes(issue));
                  return (
                    <label key={field} className="static-wan-field">
                      {t(
                        field === "mac"
                          ? "MAC · row {n}"
                          : field === "address"
                            ? "IPv4 · row {n}"
                            : "ID · row {n}",
                        { n },
                      )}
                      <input
                        autoComplete="off"
                        spellCheck={false}
                        aria-invalid={invalid}
                        aria-describedby={issue ? errorID : undefined}
                        value={item[field] ?? ""}
                        onChange={(e) =>
                          change(n, { ...item, [field]: e.target.value })
                        }
                      />
                    </label>
                  );
                })}
              </div>
              {issue && (
                <span id={errorID} className="batch-problem">
                  {t(reason(issue))}
                </span>
              )}
            </div>
          );
        })}
        <label>
          <input
            type="checkbox"
            checked={replace}
            disabled={!!removed.length}
            onChange={(e) => {
              invalidate();
              setReplace(e.target.checked);
            }}
          />
          {t("Replace the entire list")}
        </label>
        {replace && (
          <p className="batch-problem">
            {t("All saved entries missing from the draft will be removed.")}
          </p>
        )}
        <button
          type="button"
          className="refresh-button"
          disabled={
            blocked ||
            !!text ||
            !!selected.length ||
            (!rows.length && !removed.length && !replace)
          }
          onClick={() => void start((signal) => review(signal))}
        >
          {t("Check full list")}
        </button>
      </fieldset>
      {working && <p role="status">{t("Checking the router…")}</p>}
      <div ref={feedback} tabIndex={-1} className="batch-outcome">
        {message && (
          <p role={message.error ? "alert" : "status"}>{t(message.text)}</p>
        )}
        {pending && (
          <>
            <p>
              {t(
                "Reloading or leaving this page clears the operation ID. Keep it until the result is known.",
              )}{" "}
              <code>{pending.id}</code>
            </p>
            <button
              type="button"
              disabled={disabled || busy}
              onClick={() => void apply(pending, true)}
            >
              {t("Check original result")}
            </button>
          </>
        )}
      </div>
      {plan && result && (
        <>
          <BatchReview
            review={plan.review}
            numbers={rows.map((r) => r.number)}
            edit={focusRow}
          />
          {plan.review.valid && result.total > 0 && !pending && (
            <div className="batch-controls batch-apply">
              <h4>{t("Apply reviewed batch")}</h4>
              <p>
                {t("Keep this ID in case the connection drops.")}{" "}
                <code>{plan.id}</code>
              </p>
              <p>
                {t(
                  "Renew the client’s DHCP lease after changing its reservation.",
                )}
              </p>
              {confirm && (
                <label>
                  <input
                    type="checkbox"
                    disabled={disabled || blocked}
                    checked={confirmed}
                    onChange={(e) => setConfirmed(e.target.checked)}
                  />
                  {t("I confirm the address changes and removals shown above.")}
                </label>
              )}
              <button
                type="button"
                className={result.deletes ? "danger-button" : "primary-button"}
                disabled={
                  disabled ||
                  blocked ||
                  !!selected.length ||
                  !!text ||
                  (confirm && !confirmed)
                }
                onClick={() => void apply(plan)}
              >
                {t("Apply changes ({count})", { count: result.total })}
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}
