import { afterEach, expect, it, vi } from "vitest";

import { apiFetch, requireOK } from "./api";

afterEach(() => vi.unstubAllGlobals());

it("retries an opted-in read once, with a shared deadline and same-origin credentials", async () => {
  const fetcher = vi
    .fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(new Response(null, { status: 502 }));
  vi.stubGlobal("fetch", fetcher);
  expect(
    (await apiFetch("/api/auth/session", { retryRead: true })).status,
  ).toBe(502);
  expect(fetcher).toHaveBeenCalledTimes(2);
  const first = fetcher.mock.calls[0][1] as RequestInit;
  expect(first).toMatchObject({
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
    redirect: "error",
  });
  expect(fetcher.mock.calls[1][1].signal).toBe(first.signal);
});

it("keeps writes and rate-limited reads single-shot and exposes Retry-After", async () => {
  const fetcher = vi
    .fn()
    .mockResolvedValueOnce(new Response(null, { status: 503 }))
    .mockResolvedValueOnce(
      new Response('{"error":"too_many_attempts"}', {
        status: 429,
        headers: { "Retry-After": "10" },
      }),
    );
  vi.stubGlobal("fetch", fetcher);
  const write = await apiFetch("/api/auth/login", {
    method: "POST",
    retryRead: true,
  });
  await expect(requireOK(write)).rejects.toMatchObject({
    kind: "unavailable",
    status: 503,
  });
  await expect(
    requireOK(await apiFetch("/api/auth/session", { retryRead: true })),
  ).rejects.toMatchObject({
    kind: "rate-limited",
    status: 429,
    retryAfterSeconds: 10,
  });
  expect(fetcher).toHaveBeenCalledTimes(2);
});

it("cancels retries when the caller aborts and rejects cross-origin URLs", async () => {
  const controller = new AbortController();
  const fetcher = vi.fn(async () => {
    controller.abort();
    return new Response(null, { status: 503 });
  });
  vi.stubGlobal("fetch", fetcher);
  await expect(
    apiFetch("/api/auth/session", {
      signal: controller.signal,
      retryRead: true,
    }),
  ).rejects.toMatchObject({ kind: "aborted" });
  await expect(
    apiFetch("//elsewhere.test/api/auth/session"),
  ).rejects.toMatchObject({ kind: "http" });
  expect(fetcher).toHaveBeenCalledTimes(1);
});
