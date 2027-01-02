// The harness verifies a disposable KVM guest and issues one local permit.
// Use a second guest with boot recovery armed for the reboot case.
module.exports = async function systemUI(
  page,
  origin,
  password,
  scenario,
  ensure,
) {
  ensure(origin === "https://127.0.0.1:8081", "tunnel");
  const reboot = scenario === "reboot";
  const expired = scenario === "expired";
  const blocked = scenario === "pending";
  const restore = scenario === "restore";
  ensure(
    reboot || expired || restore || blocked || scenario === "change",
    "scenario",
  );
  const panel = page.locator("[data-system]");
  let sent = 0;
  const url = origin + "/api/system";
  page.on("request", (r) => {
    if (r.url() === url && r.method() === "POST") sent++;
  });
  const read = () =>
    page.waitForResponse(
      (r) => r.url() === url && r.request().method() === "GET" && r.ok(),
    );
  const first = read();
  await page.locator('#page-navigation a[href="/system"]').click();
  const before = await (await first).json();
  const field = panel.locator('[name="value"]');
  const action = reboot ? "reboot" : "timezone";
  const start = "Etc/UTC",
    other = "Europe/Paris";
  const expected = restore ? start : other;
  ensure(
    before.allowed === action &&
      !before.rebooting &&
      before.hostname === "b5-step96" &&
      before.zone === (restore ? other : start),
    "permit",
  );
  if (blocked) {
    await panel.getByText(/Pending operation/).waitFor();
    ensure(
      before.pending && !(await panel.locator("form").count()) && !sent,
      "active",
    );
    return;
  }
  ensure(!before.pending, "stable");
  if (reboot) await panel.getByText(/All connections including SSH/).waitFor();
  else {
    await field.fill(expected);
    await panel.getByRole("button", { name: "Refresh", exact: true }).click();
    await page.getByText("Stay on this page", { exact: true }).click();
    ensure((await field.inputValue()) === expected, "draft");
  }
  await panel.locator('[name="password"]').fill(password);
  await panel.locator('[name="confirm"]').check();
  if (expired) await new Promise((resolve) => setTimeout(resolve, 21000));
  const result = page.waitForResponse(
    (r) => r.url() === url && r.request().method() === "POST",
  );
  const checked = read();
  await panel.locator("[data-system-apply]").press("Enter");
  const response = await result;
  ensure(
    response.status() === (expired ? 409 : reboot ? 202 : 200),
    "result-" + response.status(),
  );
  const after = await (await checked).json();
  ensure(
    sent === 1 &&
      after.boot_id === before.boot_id &&
      !after.allowed &&
      !after.pending,
    "readback",
  );
  if (reboot) {
    ensure(after.rebooting, "restarting");
    await panel.getByText(/Waiting for the router to restart/).waitFor();
  } else {
    ensure(
      after.zone === (expired ? start : expected) &&
        after.revision !== before.revision,
      "zone",
    );
    await panel
      .getByText(expired ? /Permit expired/ : /Setting verified/)
      .waitFor();
  }
  ensure(!(await panel.locator('[name="password"]').count()), "cleared");
};
