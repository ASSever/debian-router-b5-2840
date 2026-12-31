import { useState } from "react";
import { useLocale } from "./locale";

// Render the text alternative only while open. Use the same samples and units
// as the plot so that missing intervals never become zero in the table.
export default function ChartTable({
  title,
  columns,
  rows,
}: {
  title: string;
  columns: [string, string];
  rows: () => [string, string, string][];
}) {
  const { t } = useLocale();
  const [open, setOpen] = useState(false);
  const caption = t("Values for {chart}", { chart: title });
  return (
    <details
      className="chart-values"
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary>{caption}</summary>
      {open && (
        <div
          className="data-scroll"
          role="region"
          aria-label={caption}
          tabIndex={0}
        >
          <table aria-label={title}>
            <thead>
              <tr>
                <th scope="col">{t("Sample time")}</th>
                <th scope="col">{columns[0]}</th>
                <th scope="col">{columns[1]}</th>
              </tr>
            </thead>
            <tbody>
              {rows().map(([time, received, sent], index) => (
                <tr key={time + "-" + index}>
                  <th scope="row">{time}</th>
                  <td>{received}</td>
                  <td>{sent}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </details>
  );
}
