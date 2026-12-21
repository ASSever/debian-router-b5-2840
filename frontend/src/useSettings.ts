import { useEffect, useState } from "react";
import { ApiError, requireOK, jsonBody } from "./api";
import { useApi } from "./auth";

const errors: Record<string, string> = {
  mqtt_test_failed:
    "Connection failed. Check the broker, certificate and account.",
  settings_changed: "Settings changed. Reopen the editor.",
  service_busy: "Service operation in progress.",
  service_auth_failed: "Check the administrator password.",
  invalid_settings: "Check the settings and try again.",
  duplicate_record: "This record already exists.",
  credentials_required: "Enter new credentials for this endpoint.",
  profile_limit: "Profile limit reached.",
  service_protected: "This service is protected.",
};

export function useSettings<T extends { revision: string }>(url: string) {
  const api = useApi();
  const [data, setData] = useState<T>();
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  useEffect(() => {
    if (busy) return;
    const c = new AbortController();
    let timer: number;
    async function poll() {
      try {
        const response = await requireOK(
          await api(url, { signal: c.signal, timeoutMs: 8000 }),
        );
        const result: T = await response.json();
        if (!result.revision) throw new Error();
        if (!c.signal.aborted) {
          setData(result);
          setStale(false);
        }
      } catch {
        if (!c.signal.aborted) setStale(true);
      }
      if (!c.signal.aborted) timer = window.setTimeout(poll, 10000);
    }
    void poll();
    return () => {
      c.abort();
      window.clearTimeout(timer);
    };
  }, [api, busy, url]);
  async function apply(
    change: unknown,
    password: FormDataEntryValue | null,
    test = false,
  ) {
    if (busy || stale) return false;
    setBusy(true);
    setMessage("");
    try {
      const r = await requireOK(
        await api(url, {
          method: "PUT",
          timeoutMs: 22000,
          ...jsonBody({ change, password, confirm: true }),
        }),
      );
      const next: T = await r.json();
      if (!next.revision) throw new Error();
      setData(next);
      setMessage(
        test ? "Connection verified. No settings saved." : "Settings saved.",
      );
      return true;
    } catch (e) {
      setMessage(
        e instanceof ApiError && e.status === 429
          ? "Too many attempts. Try again later."
          : (e instanceof ApiError && e.code && errors[e.code]) ||
              "Service result unknown. Check the current state.",
      );
      return false;
    } finally {
      setBusy(false);
    }
  }
  return { data, stale, busy, message, apply, setMessage };
}
