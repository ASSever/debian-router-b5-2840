import { useEffect, useRef, useState } from "react";
import { useApi } from "./auth";
import { useLocale } from "./locale";
import { lookupBatch, validBatchID } from "./reservationBatch";

const labels = {
  confirmed: "Write confirmed for this batch.",
  unchanged: "The batch did not change the list.",
  pending: "Still applying. Check this ID again.",
  absent: "No decision was found. Refresh and check the full list.",
  uncertain: "Could not verify this batch. Check this ID again.",
  reverted: "The router rolled back this batch.",
} as const;

export default function BatchLookup() {
  const { t } = useLocale();
  const [open, setOpen] = useState(false);
  return (
    <details
      className="batch-recovery"
      onToggle={(e) => setOpen(e.currentTarget.open)}
    >
      <summary>{t("Batch result by ID")}</summary>
      {open && <LookupForm />}
    </details>
  );
}

function LookupForm() {
  const { t } = useLocale();
  const api = useApi();
  const [id, setID] = useState("");
  const [result, setResult] = useState<keyof typeof labels>();
  const [busy, setBusy] = useState(false);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const valid = validBatchID(id);
  async function check() {
    if (!valid || controller.current) return;
    const request = new AbortController();
    controller.current = request;
    setBusy(true);
    setResult(undefined);
    try {
      const decision = await lookupBatch(api, id, request.signal).catch(
        () => "uncertain" as const,
      );
      if (!request.signal.aborted) setResult(decision);
    } finally {
      controller.current = null;
      if (!request.signal.aborted) setBusy(false);
    }
  }
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        void check();
      }}
    >
      <p>
        {t(
          "This checks one past operation. Refresh and compare the current reservations separately.",
        )}
      </p>
      <label className="static-wan-field">
        {t("Batch ID (48 characters, 0–9 and a–f)")}
        <input
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          readOnly={busy}
          aria-invalid={!!id && !valid}
          value={id}
          onChange={(e) => {
            setID(e.target.value.trim());
            setResult(undefined);
          }}
        />
      </label>
      <button className="refresh-button" disabled={busy || !valid}>
        {t("Look up batch")}
      </button>
      <div role="status">
        {busy ? t("Checking the router…") : result && t(labels[result])}
      </div>
    </form>
  );
}
