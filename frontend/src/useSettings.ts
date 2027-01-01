import { useEffect, useState, useRef } from "react";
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

export function useSettings<T extends { revision: string }>(
  url: string,
  valid?: (value: T) => boolean,
) {
  const api = useApi();
  const [data, setData] = useState<T>();
  const [stale, setStale] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [attempt, update] = useState(0);
  const [uncertain, setUncertain] = useState(false);
  const [reading, setReading] = useState(false);
  const inFlight = useRef(false);
  const checked = useRef(false);
  const refresh = () => {
    setReading(true);
    update((n) => n + 1);
  };
  const resetResult = () => {
    setMessage("");
    setUncertain(false);
  };
  function validate(value: T) {
    if (!value?.revision || (valid && !valid(value))) throw Error();
    return value;
  }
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
        if (!result?.revision || (valid && !valid(result))) throw new Error();
        if (!c.signal.aborted && !inFlight.current) {
          setData(result);
          setStale(false);
        }
      } catch {
        if (!c.signal.aborted && !inFlight.current) setStale(true);
      }
      if (!c.signal.aborted) {
        setReading(false);
        timer = window.setTimeout(poll, 10000);
      }
    }
    if (checked.current) {
      checked.current = false;
      timer = window.setTimeout(poll, 10000);
    } else void poll();
    return () => {
      c.abort();
      window.clearTimeout(timer);
    };
  }, [api, busy, url, attempt, valid]);
  async function apply(
    change: unknown,
    password: FormDataEntryValue | null,
    test = false,
    verify?: (data: T, source: "write" | "read") => boolean,
  ) {
    if (busy || stale || inFlight.current || reading || (verify && uncertain))
      return false;
    inFlight.current = true;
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
      const next = validate(await r.json());
      if (verify) {
        if (!verify(next, "write")) throw Error();
        const response = await requireOK(await api(url, { timeoutMs: 8000 }));
        const current = validate(await response.json());
        if (current.revision !== next.revision || !verify(current, "read"))
          throw Error();
        checked.current = true;
        setData(current);
      } else setData(next);
      setMessage(
        test ? "Connection verified. No settings saved." : "Settings saved.",
      );
      return true;
    } catch (e) {
      if (
        verify &&
        (!(e instanceof ApiError) ||
          !e.status ||
          e.status >= 500 ||
          e.status === 409)
      ) {
        setUncertain(true);
        setStale(true);
      }
      setMessage(
        e instanceof ApiError && e.status === 429
          ? "Too many attempts. Try again later."
          : (e instanceof ApiError &&
              e.code &&
              Object.hasOwn(errors, e.code) &&
              errors[e.code]) ||
              "Service result unknown. Check the current state.",
      );
      return false;
    } finally {
      inFlight.current = false;
      setBusy(false);
    }
  }
  return {
    data,
    stale,
    busy,
    message,
    apply,
    setMessage,
    refresh,
    reading,
    uncertain,
    resetResult,
  };
}
