type ErrorKind =
  | "unauthorized"
  | "password-required"
  | "rate-limited"
  | "unavailable"
  | "http"
  | "aborted";

export class ApiError extends Error {
  constructor(
    readonly kind: ErrorKind,
    readonly status?: number,
    readonly code?: string,
    readonly retryAfterSeconds?: number,
  ) {
    super(kind);
    this.name = "ApiError";
  }
}

type RequestOptions = RequestInit & {
  timeoutMs?: number;
  retryRead?: boolean;
};

export type ApiRequest = (
  path: string,
  options?: RequestOptions,
) => Promise<Response>;

const RETRYABLE_READ_STATUS = [502, 503, 504];

// Dashboard polls must not keep an unattended session alive.
let lastInteraction = Date.now();
if (typeof window !== "undefined") {
  for (const event of ["pointerdown", "keydown", "wheel", "touchstart"]) {
    window.addEventListener(
      event,
      () => {
        lastInteraction = Date.now();
      },
      { passive: true },
    );
  }
}
export const apiFetch: ApiRequest = async (path, options = {}) => {
  if (
    !path.startsWith("/") ||
    new URL(path, window.location.href).origin !== window.location.origin
  ) {
    throw new ApiError("http");
  }

  const {
    timeoutMs = 10_000,
    retryRead,
    signal: callerSignal,
    ...init
  } = options;
  const method = (init.method ?? "GET").toUpperCase();
  const canRetry = retryRead && (method === "GET" || method === "HEAD");
  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = callerSignal
    ? AbortSignal.any([callerSignal, timeout])
    : timeout;
  const send = async () => {
    try {
      signal.throwIfAborted();
      const headers = new Headers(init.headers);
      if (
        method === "GET" &&
        (document.hidden || Date.now() - lastInteraction > 15000)
      )
        headers.set("X-Router-Passive", "1");
      const response = await fetch(path, {
        ...init,
        headers,
        method,
        cache: "no-store",
        credentials: "same-origin",
        redirect: "error",
        signal,
      });
      signal.throwIfAborted();
      return response;
    } catch {
      throw new ApiError(callerSignal?.aborted ? "aborted" : "unavailable");
    }
  };
  const response = await send().catch((error: unknown) => {
    if (!canRetry || signal.aborted) throw error;
    return null;
  });
  if (
    response &&
    (!canRetry || !RETRYABLE_READ_STATUS.includes(response.status))
  ) {
    return response;
  }
  if (signal.aborted && response) return response;
  await response?.body?.cancel();
  await new Promise<void>((resolve) => {
    const timer = window.setTimeout(finish, 250);
    function finish() {
      window.clearTimeout(timer);
      signal.removeEventListener("abort", finish);
      resolve();
    }
    if (signal.aborted) finish();
    else signal.addEventListener("abort", finish, { once: true });
  });
  return send();
};

export async function readApiError(response: Response): Promise<ApiError> {
  const { status } = response;
  const payload: unknown = await response.json().catch(() => null);
  const code =
    payload &&
    typeof payload === "object" &&
    "error" in payload &&
    typeof payload.error === "string"
      ? payload.error
      : undefined;
  if (status === 401) return new ApiError("unauthorized", status, code);
  if (status === 403 && code === "password_change_required") {
    return new ApiError("password-required", status, code);
  }
  if (status === 429) {
    const header = response.headers.get("Retry-After");
    let seconds: number | undefined;
    if (header) {
      const value = /^\d+$/.test(header)
        ? Number(header)
        : Math.ceil((Date.parse(header) - Date.now()) / 1000);
      if (Number.isFinite(value)) seconds = Math.max(0, value);
    }
    return new ApiError("rate-limited", status, code, seconds);
  }
  return new ApiError(status >= 500 ? "unavailable" : "http", status, code);
}

export async function requireOK(response: Response): Promise<Response> {
  if (!response.ok) throw await readApiError(response);
  return response;
}

export function jsonBody(
  value: unknown,
): Pick<RequestInit, "headers" | "body"> {
  return {
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(value),
  };
}
