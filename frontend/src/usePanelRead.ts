import { useEffect, useMemo, useRef, useState } from "react";
import { ApiError, requireOK } from "./api";
import { useApi } from "./auth";

type Options = { revision?: string | null; paused?: boolean };
type ReadResult = { key: object; error?: ApiError; limited?: boolean };

export function usePanelRead<T>(
  path: string,
  receive: (value: T, initial: boolean) => void,
  { revision, paused = false }: Options = {},
) {
  const api = useApi();
  const [attempt, setAttempt] = useState(0);
  const [result, setResult] = useState<ReadResult>();
  const loaded = useRef(false);
  const key = useMemo(
    () => ({ api, path, revision, paused, attempt }),
    [api, path, revision, paused, attempt],
  );

  useEffect(() => {
    if (key.paused) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number | undefined;
    async function read() {
      try {
        const response = await requireOK(
          await key.api(key.path, { method: "GET", signal, timeoutMs: 20_000 }),
        );
        const data = await response.json();
        if (signal.aborted) return;
        receive(data, !loaded.current);
        loaded.current = true;
        setResult({ key });
      } catch (reason) {
        if (signal.aborted) return;
        const error =
          reason instanceof ApiError ? reason : new ApiError("unavailable");
        const delay =
          error.kind === "rate-limited"
            ? (error.retryAfterSeconds ?? 5) * 1000
            : 0;
        setResult({ key, error, limited: delay > 0 });
        // Only unlock the button. Never schedule a request on the user's behalf.
        if (delay > 0 && delay <= 2_147_483_647) {
          timer = window.setTimeout(() => {
            if (!signal.aborted) setResult({ key, error });
          }, delay);
        }
      }
    }
    void read();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [key, receive]);

  const loading = result?.key !== key;
  const error = loading ? undefined : result.error;
  const denied =
    error?.status === 403 ||
    error?.kind === "unauthorized" ||
    error?.kind === "password-required";
  const limited = !loading && result.limited === true;
  const blocked = loading || denied || limited;
  return {
    loading,
    error,
    denied,
    limited,
    blocked,
    refresh: () => {
      if (!blocked) setAttempt((value) => value + 1);
    },
  };
}
