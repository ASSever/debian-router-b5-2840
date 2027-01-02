// Fixture-only UI test. The VM harness supplies server material over stdin,
// and measures the exit from a separate WAN namespace after each change.
module.exports = async function proxyProfileUI(
  page,
  origin,
  source,
  idle,
  check,
) {
  const panel = page.locator(".proxy-workspace");
  const button = (name) => panel.getByRole("button", { name, exact: true });
  const get = (path) =>
    page.evaluate(async (p) => {
      const r = await fetch(p, { cache: "no-store" });
      if (!r.ok) throw Error("read");
      return r.json();
    }, path);
  const ensure = (condition, what) => {
    if (!condition) throw Error(what);
  };
  const list = "/api/proxy/subscription",
    profile = "/api/proxy/profile";
  const sent = [];
  page.on("request", (r) => {
    if (r.url().startsWith(origin + "/api/proxy/") && r.method() !== "GET")
      sent.push(r.method() + " " + new URL(r.url()).pathname);
  });
  const clean = async () => {
    ensure(!(await get(list)).rows?.length, "catalog");
    const previous = await get(profile);
    ensure(
      previous.default === "direct" &&
        !previous.groups?.length &&
        !previous.rules?.length,
      "nonempty",
    );
  };
  await clean();
  await page.locator('#page-navigation a[href="/proxy"]').click();
  await panel.getByText("No servers imported.").waitFor();
  await check("initial");
  const field = panel.getByLabel("Subscription URL or contents");
  const label = panel.getByLabel("Source label (optional)");
  await label.fill("Disposable");
  await field.fill(source + "\nunsupported://invalid");
  await button("Import subscription").click();
  await panel.getByText("1 imported · 1 rejected").waitFor();
  ensure(!(await field.inputValue()), "input");
  const id = (await get(list)).rows[0].server_id;
  ensure(Number.isSafeInteger(id) && id > 0, "id");
  await panel.locator(".proxy-rows input").check();
  await button("Check selected servers").click();
  await panel
    .locator(".proxy-batch ol")
    .getByText(/public address/)
    .waitFor();
  await button("Edit proxy profile").click();
  const json = panel.getByLabel("Proxy profile (JSON)");
  await panel.locator("summary").getByText("Advanced JSON").click();
  ensure(await field.isDisabled(), "locked");
  const path = {
    default: "direct",
    groups: [{ name: "fixture", members: [id], selected: id }],
    rules: [
      {
        match: "cidr",
        domain: "100.76.10.1/32",
        source: "127.0.0.1/32",
        network: "tcp",
        target: "group:fixture",
      },
    ],
  };
  async function apply(data, mode) {
    await json.fill(JSON.stringify(data));
    await button("Import into form").click();
    await button("Review proxy profile").click();
    await button("Back to editing").click();
    await button("Review proxy profile").click();
    const response = page.waitForResponse(
      (r) => r.request().method() === "PUT" && r.url() === origin + profile,
    );
    await button("Apply proxy profile").click();
    const code = (await response).status();
    ensure(code === 200, "apply-" + code);
    await panel.getByText("Proxy profile applied.").waitFor();
    await check(mode);
  }
  await apply(path, "selected");
  await apply({ default: "direct", groups: [], rules: [] }, "restored");
  await button("Cancel").click();
  page.once("dialog", (d) => d.accept());
  await button("Remove server").click();
  await panel.getByText("No servers imported.").waitFor();
  await clean();
  ensure(
    sent.join("|") ===
      [
        "POST " + list,
        "POST " + list + "/batch",
        "PUT " + profile,
        "PUT " + profile,
        "POST " + list,
      ].join("|"),
    "unexpected-writes",
  );
  ensure(
    await page.evaluate(
      (text) =>
        !JSON.stringify([
          history.state,
          location.href,
          localStorage,
          sessionStorage,
          document.body.innerText,
          performance.getEntriesByType("resource").map((x) => x.name),
        ]).includes(text),
      source.split("@")[0],
    ),
    "private",
  );
  await label.fill("Inactive");
  await field.fill(idle);
  await button("Import subscription").click();
  await panel.getByText("1 imported · 0 rejected").waitFor();
  await panel.locator(".proxy-rows input").check();
  await button("Check selected servers").click();
  await button("Cancel checks").waitFor();
  const current = await get(list);
  const old = await get(list + "/batch");
  ensure(old.running && old.revision === current.id, "not-running");
  const change = await page.evaluate(
    async ({ list, id, source }) => {
      const response = await fetch(list, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "Concurrent", source, revision: id }),
      });
      return response.status;
    },
    { list, id: current.id, source },
  );
  ensure(change === 200, "other-writer");
  await panel
    .getByText("The saved subscription changed. Reload before checking.")
    .first()
    .waitFor();
  ensure(
    !(await panel.locator(".proxy-batch ol").count()) &&
      (await button("Edit proxy profile").isDisabled()),
    "stale",
  );
  await button("Check selected servers").waitFor({ timeout: 26000 });
  const done = await get(list + "/batch");
  ensure(
    done.generation === old.generation && done.stale && !done.running,
    "generation",
  );
  ensure(done.results[0].reason === "timed_out", "expected-timeout");
  await button("Reload sources").click();
  await panel.getByText("2 imported · 0 rejected").waitFor();
  for (const n of [2, 1]) {
    const next = await get(list);
    ensure(
      next.sources.length === n &&
        next.sources.every((s) => ["Concurrent", "Inactive"].includes(s.name)),
      "foreign-source",
    );
    page.once("dialog", (d) => d.accept());
    await button("Remove server").first().click();
    await panel
      .getByText(n === 2 ? "1 imported · 0 rejected" : "No servers imported.")
      .waitFor();
  }
  await clean();
  await check("restored");
  ensure(
    !(await page.evaluate(
      (text) =>
        JSON.stringify([
          history.state,
          location.href,
          localStorage,
          sessionStorage,
          document.body.innerText,
        ]).includes(text),
      idle.split("@")[0],
    )),
    "private-timeout",
  );
  console.log("PASS stale running batch real timeout and protected control");
  console.log(
    "PASS mixed source batch local refusal two profile changes controlled cleanup private",
  );
};
