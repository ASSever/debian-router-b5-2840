// Both browser contexts must have been created by this run. Read each
// inventory independently before selecting the one expendable session.
module.exports = async function accountUI(
  page,
  peer,
  origin,
  password,
  ensure,
  fixture,
) {
  const url = origin + "/api/auth/sessions";
  const list = async (p) =>
    p.evaluate(async (path) => {
      const r = await fetch(path, { cache: "no-store" });
      if (!r.ok) throw Error("list");
      return r.json();
    }, url);
  const own = await list(page),
    second = await list(peer);
  const mine = own.sessions.find((row) => row.current),
    other = second.sessions.find((row) => row.current);
  ensure(
    mine &&
      other &&
      mine.id !== other.id &&
      own.revision === second.revision &&
      own.sessions.length === 2 &&
      second.sessions.length === 2,
    "pair",
  );
  ensure(
    own.sessions.some((row) => !row.current && row.id === other.id) &&
      second.sessions.some((row) => !row.current && row.id === mine.id),
    "owners",
  );
  const area = page.locator("[data-sessions]");
  let sent = 0;
  await page.route("**/api/auth/sessions", (route) => {
    const r = route.request();
    if (r.method() === "GET") return route.continue();
    sent++;
    const d = r.postDataJSON();
    if (
      r.method() !== "POST" ||
      sent > (fixture ? 2 : 1) ||
      d.action !== "revoke" ||
      d.id !== other.id ||
      !d.confirm ||
      d.revision !== own.revision
    )
      return route.abort();
    return route.continue();
  });
  await page.locator('#page-navigation a[href="/system"]').click();
  async function send(credential, status) {
    await area.locator("[data-current=false] button").click();
    ensure(
      (await area.locator("[name=operation]").inputValue()) === other.id,
      "reference",
    );
    await area.locator("[name=password]").fill(credential);
    await area.locator("[name=confirm]").check();
    const result = page.waitForResponse(
      (r) => r.url() === url && r.request().method() === "POST",
    );
    await area.locator("[type=submit]").click();
    ensure((await result).status() === status, "refusal-" + status);
  }
  if (fixture) {
    ensure(origin === "https://127.0.0.1:8081", "test-only");
    await send("wrong-disposable-input", 403);
    await area.locator(".access-feedback[role=alert]").waitFor();
    ensure(
      !(await area.locator("[name=password]").count()) &&
        (await list(peer)).sessions.length === 2,
      "denial",
    );
    await area.locator(".access-head button").first().click();
  }
  await send(password, 200);
  await area.getByText("Session settings verified.").waitFor();
  const after = await list(page);
  ensure(
    sent === (fixture ? 2 : 1) &&
      after.sessions.length === 1 &&
      after.sessions[0].id === mine.id &&
      after.sessions[0].current &&
      after.revision !== own.revision,
    "retained",
  );
  ensure(
    (await peer.evaluate(
      async (path) => (await fetch(path, { cache: "no-store" })).status,
      url,
    )) === 401,
    "old-access",
  );
  await peer.reload();
  await peer.locator(".dashboard-login [name=password]").waitFor();
  ensure(!(await peer.locator("[data-sessions]").count()), "cleared");
};
