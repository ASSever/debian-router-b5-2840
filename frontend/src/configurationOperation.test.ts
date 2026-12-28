import { afterEach, expect, it, vi } from "vitest";
import {
  readOperation,
  remembered,
  remember,
  trustedPanel,
  writeOperation,
  type Operation,
} from "./configurationOperation";
const op: Operation & { panel: string } = {
  id: "d".repeat(32),
  revision: "17",
  stage: "waiting",
  server_time: new Date(1000).toISOString(),
  deadline: new Date(121000).toISOString(),
  verified: true,
  gateway: "192.0.2.1",
  previous_gateway: "198.51.100.1",
  proof: "a".repeat(64),
  panel: trustedPanel,
};
afterEach(() => {
  sessionStorage.clear();
});
it("never authorizes a different ID, URL, invalid time or malformed readback", async () => {
  const signal = new AbortController().signal;
  const request = async (updated: object) =>
    readOperation(
      async () => Response.json({ ...op, ...updated }),
      signal,
      op.id,
    );
  expect(await request({})).toEqual(op);
  for (const invalid of [
    { id: "f".repeat(32) },
    { stage: "unknown" },
    { panel: "https://router.invalid/" },
    { proof: "short" },
    { server_time: "?" },
    { deadline: new Date(125000).toISOString() },
    { gateway: "10.0.0.300" },
  ]) {
    await expect(request(invalid)).rejects.toThrow();
  }
  remember(op.id);
  expect(remembered()).toBe(op.id);
  remember("not-an-id");
  expect(remembered()).toBeUndefined();
});
it("cannot send an expired application or a second request after loss", async () => {
  const api = vi.fn().mockRejectedValue(new Error("lost"));
  const file = new File(["{}"], "fixture.json");
  const apply = {
    action: "apply" as const,
    format: "json" as const,
    file,
    receipt: "r",
    expires: 0,
  };
  expect((await writeOperation(api, apply, "test", () => true)).error).toMatch(
    /expired/,
  );
  expect(api).not.toHaveBeenCalled();
  await expect(
    writeOperation(
      api,
      { action: "cancel", operation: op },
      "test",
      () => true,
    ),
  ).rejects.toThrow();
  expect(api).toHaveBeenCalledTimes(1);
  const [url, options] = api.mock.calls[0];
  expect(url).toBe("/api/config/cancel");
  expect(JSON.parse(options.body)).toEqual({
    id: op.id,
    password: "test",
    confirm: true,
  });
});
