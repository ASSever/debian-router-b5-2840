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
  function render(row: ReviewRow, i: number) {
    const n =
      row.source === "items" && row.index ? numbers[row.index - 1] : undefined;
    const code = row.error ?? row.warning;
    return (
      <li key={i} className={row.error ? "batch-problem" : undefined}>
        <strong>
          {n !== undefined ? t("Row {n}", { n }) : t("Saved entry")} ·{" "}
          {t(actions[row.action])}
        </strong>
        <span>{row.mac ?? row.input_id ?? row.id ?? "—"}</span>
        <span>
          {t("Before")} {row.before ?? "—"} → {t("After")} {row.address ?? "—"}
        </span>
        {code && <span>{t(reason(code))}</span>}
        {n !== undefined && row.error && (
          <button type="button" onClick={() => edit(n)}>
            {t("Correct row {n}", { n })}
          </button>
        )}
      </li>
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
      <ul>
        {review.rows
          .filter((r) => r.action !== "unchanged" || r.warning)
          .map(render)}
      </ul>
      {!!unchanged.length && (
        <details>
          <summary>
            {t("Unchanged ({count})", { count: unchanged.length })}
          </summary>
          <ul>{unchanged.map(render)}</ul>
        </details>
      )}
    </div>
  );
}
