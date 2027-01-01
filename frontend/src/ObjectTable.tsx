import { useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useLocale } from "./locale";
import { ReviewOperation } from "./Workbench";
import { usePanelDialog } from "./usePanelDialog";

type Column<T> = { label: string; value: (item: T) => string };
type Props<T> = {
  title: string;
  search: string;
  rows: readonly T[];
  keyOf: (item: T) => string;
  columns: readonly [Column<T>, ...Column<T>[]];
  facts?: readonly Column<T>[];
  filters: readonly (Column<T> & { all: string })[];
  stale: boolean;
  host: HTMLDivElement | null;
};

// Both presentations read the same snapshot. Keep only the stable key here,
// never a row number or a second copy of the object.
export default function ObjectTable<T>({
  title,
  search,
  rows,
  keyOf,
  columns,
  facts = [],
  filters,
  stale,
  host,
}: Props<T>) {
  const { t } = useLocale();
  const [query, setQuery] = useState("");
  const [criteria, setCriteria] = useState<Record<string, string>>({});
  const [selected, select] = useState<string>();
  const field = useRef<HTMLInputElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const source = useRef<HTMLButtonElement | null>(null);
  const wasOpen = useRef(false);
  const { dialog, active, dismiss, open } = usePanelDialog(!host);
  const term = query.trim().toLowerCase();
  const visible = rows.filter(
    (row) =>
      filters.every(
        (filter) =>
          !criteria[filter.label] ||
          filter.value(row) === criteria[filter.label],
      ) &&
      (!term ||
        columns.some((col) => col.value(row).toLowerCase().includes(term))),
  );
  const current =
    selected === undefined
      ? undefined
      : visible.find((row) => keyOf(row) === selected);
  if (selected !== undefined && !current) select(undefined);

  useLayoutEffect(() => {
    if (active) {
      if (selected !== undefined) heading.current?.focus();
    } else if (wasOpen.current && !document.querySelector("dialog[open]")) {
      const target = source.current;
      if (selected !== undefined && target?.isConnected) target.focus();
      else field.current?.focus();
    }
    wasOpen.current = active;
  }, [active, selected, host]);

  function inspect(row: T, button: HTMLButtonElement) {
    source.current = button;
    select(keyOf(row));
    if (!active) open(button);
    else heading.current?.focus();
  }

  const details = active && (
    <div
      className="object-details"
      onKeyDown={(event) => {
        if (host && event.key === "Escape") dismiss();
      }}
    >
      <div className="inspector-heading">
        <button type="button" className="refresh-button" onClick={dismiss}>
          {t(host ? "Close panel" : "Back")}
        </button>
        <span>
          {t("Inspector")} / {t(title)}
        </span>
        <h2 tabIndex={-1} ref={heading}>
          {current ? columns[0].value(current) : t(title)}
        </h2>
      </div>
      {!host && <ReviewOperation dismiss={dismiss} />}
      <div className="inspector-part">
        {stale && (
          <p role="alert">{t("The displayed data may be out of date.")}</p>
        )}
        {current ? (
          <dl>
            {[...columns, ...facts].map(({ label, value }) => (
              <div key={label}>
                <dt>{t(label)}</dt>
                <dd>{value(current)}</dd>
              </div>
            ))}
          </dl>
        ) : (
          <p role="status">{t("No longer in the list. Select a row again.")}</p>
        )}
      </div>
    </div>
  );

  return (
    <div className="object-browser">
      <div className="object-filters">
        <label>
          {t(search)}
          <input
            type="search"
            autoComplete="off"
            ref={field}
            value={query}
            onChange={(event) => setQuery(event.target.value)}
          />
        </label>
        {filters.map((filter) => {
          const chosen = criteria[filter.label] ?? "";
          const choices = new Set(rows.map(filter.value));
          if (chosen) choices.add(chosen);
          return (
            <label key={filter.label}>
              <span>{t(filter.label)}</span>
              <select
                value={chosen}
                onChange={(event) =>
                  setCriteria({
                    ...criteria,
                    [filter.label]: event.target.value,
                  })
                }
              >
                <option value="">{t(filter.all)}</option>
                {Array.from(choices)
                  .sort()
                  .map((value) => (
                    <option key={value} value={value}>
                      {value === "unknown" ? t("Unknown") : value}
                    </option>
                  ))}
              </select>
            </label>
          );
        })}
        <span role="status">
          {t("Rows shown: {visible} of {total}", {
            visible: visible.length,
            total: rows.length,
          })}
        </span>
      </div>
      {visible.length > 0 ? (
        <table className="ui-table" aria-label={t(title)}>
          <thead>
            <tr>
              {columns.map(({ label }) => (
                <th key={label} scope="col">
                  {t(label)}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {visible.map((row) => {
              const key = keyOf(row);
              const chosen = active && key === selected;
              return (
                <tr
                  key={key}
                  data-selected={chosen || undefined}
                  onClick={(event) => {
                    if (
                      (event.target as Element).closest("button") ||
                      window.getSelection()?.toString()
                    )
                      return;
                    const button = event.currentTarget.querySelector("button");
                    if (button) inspect(row, button);
                  }}
                >
                  {columns.map(({ label, value }, index) => (
                    <td data-label={t(label)} key={label}>
                      {index ? (
                        value(row)
                      ) : (
                        <button
                          type="button"
                          className="inspect-row"
                          aria-expanded={chosen}
                          aria-haspopup={host ? undefined : "dialog"}
                          onClick={(event) => inspect(row, event.currentTarget)}
                        >
                          {value(row)}
                        </button>
                      )}
                    </td>
                  ))}
                </tr>
              );
            })}
          </tbody>
        </table>
      ) : (
        rows.length > 0 && <p role="status">{t("No matching entries.")}</p>
      )}
      {host ? (
        createPortal(details, host)
      ) : (
        <dialog
          className="ui-dialog inspector-layer"
          aria-label={t(title)}
          ref={dialog}
          onCancel={(event) => {
            event.preventDefault();
            dismiss();
          }}
        >
          {details}
        </dialog>
      )}
    </div>
  );
}
