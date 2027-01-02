import { expect, type Page, type TestInfo } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { measureTargets } from "./touchAudit";

export async function auditCheck({ page }: { page: Page }, info: TestInfo) {
  const saved = {
    id: 51,
    time: "2026-12-11T00:00:00Z",
    session_id: "a".repeat(32),
    correlation_id: "Q".repeat(26),
    action: "save",
    object_type: "desired-config",
    result: "success",
    revision_before: 1,
    revision_after: 2,
    source_revision: null as number | null,
  };
  const log = Array.from({ length: 50 }, (_, i) => ({
    ...saved,
    id: 50 - i,
    session_id: "",
    correlation_id: "A".repeat(25) + String.fromCharCode(65 + (i % 26)),
    action: "schedule",
    object_type: "backup",
    revision_before: null,
    revision_after: null,
  }));
  const rows = [saved, ...log];
  rows[46] = {
    ...saved,
    id: 5,
    correlation_id: "R".repeat(26),
    revision_before: 0,
    revision_after: 1,
  };
  let revision = 2,
    mode = "",
    writes = 0,
    downloads = 0,
    wan = 0;
  let missingReceipt = false;
  const unexpected: string[] = [];
  page.on("download", () => downloads++);
  await page.route("**/api/**", (route) => {
    const r = route.request(),
      url = new URL(r.url());
    const reply = (
      json: unknown,
      status = 200,
      headers?: Record<string, string>,
    ) => route.fulfill({ json, status, headers });
    const draft = () => ({ version: 1, wan: { mode: "static" }, revision });
    if (r.method() !== "GET" && url.pathname !== "/api/config/desired/rollback")
      unexpected.push(url.pathname);
    switch (url.pathname) {
      case "/api/auth/session":
        return reply({ authenticated: true, must_change_password: false });
      case "/api/config/audit": {
        if (mode === "offline") return reply({}, 503);
        if (mode === "empty") return reply({ events: [], next: null });
        if (url.search) {
          expect(url.search).toBe("?before=2");
          return reply({ events: rows.slice(50), next: null });
        }
        return reply({
          events: rows.slice(0, 50),
          next: mode === "cursor" ? 51 : rows[49].id,
        });
      }
      case "/api/config/desired":
        if (mode === "missing-event" && missingReceipt)
          return reply({ ...draft(), revision: 3 }, 200, { ETag: '"3"' });
        return reply(draft(), 200, {
          ETag: '"' + (mode === "mismatch" ? 0 : revision) + '"',
        });
      case "/api/network/wan/profile": {
        wan++;
        const ip = {
          addresses: [],
          gateways: [],
          dns: [],
          default_route: false,
        };
        return reply({
          revision: 17,
          protocol: "dhcp",
          state: "link_down",
          physical_device: "wan",
          physical_carrier: false,
          ipv4: ip,
          ipv6: ip,
        });
      }
      case "/api/config/audit/export":
        return reply(
          {
            events:
              mode === "extra" ? [{ ...saved, secret: "unexpected" }] : rows,
          },
          200,
          { "Content-Disposition": 'attachment; filename="router-audit.json"' },
        );
      case "/api/config/desired/rollback": {
        expect(r.method()).toBe("POST");
        expect(r.headers()["if-match"]).toBe('"2"');
        expect(r.postDataJSON()).toEqual({ revision: 1 });
        writes++;
        if (mode === "lost") return route.abort();
        if (mode === "conflict")
          return reply({ error: "revision_conflict" }, 412);
        if (mode === "expired")
          return reply({ error: "revision_unavailable" }, 409);
        if (mode === "empty-reply") return reply({});
        const headers = { ETag: '"3"', "X-Correlation-ID": "B".repeat(26) };
        if (mode === "missing-event") {
          missingReceipt = true;
          return reply({ ...draft(), revision: 3 }, 200, headers);
        }
        revision++;
        rows.unshift({
          ...saved,
          id: 52,
          action: "rollback",
          revision_before: 2,
          revision_after: 3,
          source_revision: 1,
          correlation_id: headers["X-Correlation-ID"],
        });
        return reply(draft(), 200, headers);
      }
      default:
        return reply({}, 503);
    }
  });
  await page.addInitScript(() =>
    sessionStorage.setItem("debian-router.panel", "workstation"),
  );
  await page.goto("/system");
  const locale = page.locator(".locale-control select");
  await locale.selectOption("en");
  const audit = page.locator(".config-audit");
  const button = (name: string) =>
    audit.getByRole("button", { name, exact: true });
  const refresh = button("Newest events"),
    older = button("Older events"),
    newer = button("Newer events");
  const review = button("Review draft revision 1"),
    restore = button("Restore draft revision 1");
  const entries = audit.locator("li");
  await expect(entries).toHaveCount(50);
  await expect(audit.getByText(saved.correlation_id)).toBeVisible();
  await expect(newer).toBeDisabled();
  await older.click();
  await expect(entries).toHaveCount(1);
  await expect(entries).toContainText([log[49].correlation_id]);
  await expect(older).toBeDisabled();
  await newer.click();
  await expect(entries).toHaveCount(50);
  await older.click();
  await refresh.click();
  await expect(review).toBeVisible();
  expect(wan).toBe(0);
  await button("Read WAN profile").click();
  await expect(audit.locator("[data-applied]")).toHaveText(
    "DHCP · Revision 17",
  );
  await expect(audit.locator("[data-observed]")).toContainText(
    "WAN link is down",
  );
  await expect(audit.locator("[data-draft]")).toHaveText("Static IPv4");
  await review.press("Enter");
  await expect(audit.locator(".audit-review")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(review).toBeFocused();
  await expect(restore).toHaveCount(0);
  await review.click();
  for (const lang of ["ru", "en"]) {
    await locale.selectOption(lang);
    for (const width of [320, 360, 390, 768, 844, 1024, 1440]) {
      await page.setViewportSize({ width, height: width === 844 ? 390 : 900 });
      await audit.locator("button").first().focus();
      await audit.evaluate((el) =>
        el.scrollIntoView({ block: "start", behavior: "instant" }),
      );
      await expect
        .poll(() => page.evaluate(measureTargets))
        .toMatchObject({ small: 0, overlaps: 0, covered: 0, excess: 0 });
      if (
        info.project.name === "chromium" &&
        lang === "ru" &&
        [390, 1440].includes(width)
      )
        await page.screenshot({
          path: info.outputPath("audit-" + width + ".png"),
        });
    }
  }
  await button("Cancel").click();
  await button("Review draft revision 0").click();
  await expect(button("Restore draft revision 0")).toBeVisible();
  await button("Cancel").click();
  await button("Back to audit controls").click();
  await expect(audit.getByRole("heading", { level: 2 })).toBeFocused();
  expect(writes).toBe(0);
  const file = page.waitForEvent("download");
  await button("Export audit JSON").click();
  const savedFile = await file;
  expect(savedFile.suggestedFilename()).toBe("router-audit.json");
  expect(JSON.parse(await readFile(await savedFile.path(), "utf8"))).toEqual({
    events: rows,
  });
  await savedFile.delete();
  mode = "extra";
  await button("Export audit JSON").click();
  await expect(audit.getByRole("alert")).toContainText("Could not export");
  for (const [fault, error] of [
    ["expired", "no longer available"],
    ["conflict", "draft changed"],
    ["lost", "unconfirmed"],
    ["empty-reply", "unconfirmed"],
    ["missing-event", "unconfirmed"],
  ]) {
    mode = fault;
    await review.click();
    await restore.click();
    await expect(audit.getByRole("alert")).toContainText(error);
    await expect(review).toHaveCount(0);
    await expect(audit.getByRole("status")).toHaveCount(0);
    missingReceipt = false;
    await refresh.click();
    await expect(review).toBeVisible();
  }
  for (const fault of ["cursor", "offline", "mismatch", "empty"]) {
    mode = fault;
    await refresh.click();
    if (mode === "empty")
      await expect(audit).toContainText("No configuration changes recorded.");
    else
      await expect(audit.getByRole("alert")).toContainText(
        mode === "mismatch" ? "Draft unavailable" : "Could not refresh",
      );
    await expect(review).toHaveCount(0);
  }
  mode = "";
  await refresh.click();
  await review.click();
  await restore.click();
  await expect(audit.getByText("Current draft revision 3")).toBeVisible();
  await expect(
    audit.getByText("The draft was restored as a new revision."),
  ).toBeVisible();
  await expect(entries.first()).toContainText("Source revision 1");
  expect({ writes, wan, downloads, unexpected }).toEqual({
    writes: 6,
    wan: 1,
    downloads: 1,
    unexpected: [],
  });
}
