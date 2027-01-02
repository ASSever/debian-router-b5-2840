// Run only with the disposable KVM harness. It rejects a restart of ALT11
// through a temporary service condition, and permits ALT11 TCP.
module.exports = async function zapretUI(page, origin, ensure) {
  const panel = page.locator(".zapret-panel");
  const button = (name) => panel.getByRole("button", { name, exact: true });
  const field = panel.locator("textarea");
  const profile = panel.locator("select");
  const url = origin + "/api/zapret/";
  const sent = [];
  let reads = 0;
  page.on("request", (r) => {
    if (!r.url().startsWith(url)) return;
    if (r.method() === "POST") sent.push(r.url().slice(url.length));
    if (r.method() === "GET") reads++;
  });
  const loaded = () =>
    page.waitForResponse((r) => r.url() === url + "status" && r.ok());
  async function save(confirm, operation, status = 200) {
    const count = sent.length;
    const reply = page.waitForResponse(
      (r) => r.url() === url + operation && r.request().method() === "POST",
    );
    const checked = loaded();
    await button(confirm).click();
    ensure((await reply).status() === status, "response-" + operation);
    const actual = await (await checked).json();
    if (status === 200)
      await panel.getByText("Zapret change verified.").waitFor();
    else await panel.getByText(/previous Zapret state was restored/).waitFor();
    ensure(sent.length === count + 1, "single-write");
    return actual;
  }
  await page.locator('#page-navigation a[href="/proxy"]').click();
  const first = loaded();
  const reload = button("Reload Zapret status");
  await reload.click();
  const before = await (await first).json();
  ensure(
    !before.active &&
      !before.enabled &&
      before.compatible &&
      before.profile === "alt11" &&
      !before.exceptions.length,
    "initial",
  );
  await field.fill("test.invalid\n\n203.0.113.1");
  await panel.getByText(/Line 3/).waitFor();
  ensure(await button("Review exclusions").isDisabled(), "ip");
  await field.fill(" ^Test.Invalid \n");
  await button("Review exclusions").click();
  const back = button("Back to editing");
  await back.click();
  ensure(!sent.length, "no-write");
  await button("Review exclusions").click();
  const list = await save("Save exclusions", "exceptions");
  ensure(
    list.exceptions.join() === "^test.invalid" && !list.active && !list.enabled,
    "persist",
  );
  await profile.selectOption("alt11-tcp");
  await button("Review traffic profile").click();
  const off = await save("Apply traffic profile", "profile");
  ensure(
    off.profile === "alt11-tcp" &&
      !off.active &&
      off.exceptions.join() === "^test.invalid",
    "retained",
  );
  await panel.getByRole("checkbox").check();
  await button("Enable Zapret").click();
  const on = await save("Confirm start", "enable");
  ensure(on.active && on.enabled && on.queued, "active");
  await field.fill("");
  await button("Review exclusions").click();
  const clear = await save("Save exclusions", "exceptions");
  ensure(
    clear.active && clear.enabled && clear.queued && !clear.exceptions.length,
    "restart",
  );
  await profile.selectOption("alt11");
  await button("Review traffic profile").click();
  const after = await save("Apply traffic profile", "profile", 503);
  ensure(
    after.revision === clear.revision &&
      after.profile === "alt11-tcp" &&
      after.active &&
      after.enabled &&
      after.queued,
    "restored",
  );
  await reload.click();
  const settled = loaded();
  await page.getByText("Discard changes and continue", { exact: true }).click();
  await settled;
  await button("Disable Zapret").click();
  const stop = await save("Confirm stop", "disable");
  ensure(!stop.enabled && !stop.active && !stop.queued, "stop");
  await profile.selectOption("alt11");
  await button("Review traffic profile").click();
  const last = await save("Apply traffic profile", "profile");
  ensure(
    !last.enabled &&
      !last.active &&
      !last.queued &&
      !last.exceptions.length &&
      last.profile === "alt11",
    "original",
  );
  ensure(
    reads === 9 &&
      sent.join() ===
        "exceptions,profile,enable,exceptions,profile,disable,profile",
    "operation-count",
  );
  console.log(
    "PASS Zapret 7 actions 9 reads active restart failure exact rollback and disabled restoration",
  );
};
