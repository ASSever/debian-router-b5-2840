import type { Review, ReviewRow } from "./reservationBatch";
import { useLocale } from "./locale";

import { actions, reason, counts } from "./reservationBatch";
export default function BatchReview({
  review,
  numbers,
  edit,
}: {
  review: Review;
  numbers: number[];
  edit: (row: number) => void;
}) {
  const { t } = useLocale();
  const { adds, changes, deletes } = counts(review);
  const unchanged = review.rows.filter(
    (r) => r.action === "unchanged" && !r.warning,
  );
  const changeset = review.rows.filter(
    (r) => r.action !== "unchanged" || r.warning,
  );
  const headers = [
    "Row and action",
    "MAC or ID",
    "Before",
    "After",
    "Review notes",
  ] as const;
  function table(rows: ReviewRow[]) {
    return (
      <table aria-label={t("Reservation comparison")}>
        <thead>
          <tr>
            {headers.map((h) => (
              <th key={h} scope="col">
                {t(h)}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>{rows.map(render)}</tbody>
      </table>
    );
  }
  function render(row: ReviewRow, i: number) {
    const n =
      row.source === "items" && row.index ? numbers[row.index - 1] : undefined;
    const code = row.error ?? row.warning;
    return (
      <tr key={i} className={row.error ? "batch-problem" : undefined}>
        <th scope="row">
          {n !== undefined ? t("Row {n}", { n }) : t("Saved entry")} ·{" "}
          {t(actions[row.action])}
        </th>
        <td data-label={t("MAC or ID")}>
          {row.mac ?? row.input_id ?? row.id ?? "—"}
        </td>
        <td data-label={t("Before")}>{row.before ?? "—"}</td>
        <td data-label={t("After")}>{row.address ?? "—"}</td>
        <td data-label={t("Review notes")}>
          {code ? <span>{t(reason(code))}</span> : "—"}
          {n !== undefined && row.error && (
            <button type="button" onClick={() => edit(n)}>
              {t("Correct row {n}", { n })}
            </button>
          )}
        </td>
      </tr>
    );
  }
  return (
    <div className="batch-review">
      <strong>
        {review.valid
          ? t("Ready for review")
          : t("Resolve all conflicts before applying.")}
      </strong>
      <p>
        {t("Add {adds} · Change {changes} · Remove {deletes}", {
          adds,
          changes,
          deletes,
        })}
      </p>
      {review.mode === "replace" && (
        <p className="batch-problem">
          {t("Full replacement removes {count} saved reservations.", {
            count: deletes,
          })}
        </p>
      )}
      {!!changeset.length && table(changeset)}
      {!!unchanged.length && (
        <details>
          <summary>
            {t("Unchanged ({count})", { count: unchanged.length })}
          </summary>
          {table(unchanged)}
        </details>
      )}
    </div>
  );
}
