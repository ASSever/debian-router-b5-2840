// Usage: node tests/wireguard_ui.cjs <private launcher> [args...]
// The launcher runs wireguard_ui_lab.py via a private bidirectional pipe.
// Do not trace, log, or redirect that pipe. Outside the pipe report phases only.
const { chromium } = require("../frontend/node_modules/playwright");
const { spawn } = require("node:child_process");
const { createHash, X509Certificate } = require("node:crypto");
const net = require("node:net");
const readline = require("node:readline");
const assert = require("node:assert/strict");
const origin = "https://127.0.0.1:8081";
let phase = "init",
  browser,
  completed = false;
// Never let an unhandled browser failure print a request or its headers.
process.on("unhandledRejection", () => {
  console.error("FAIL async browser operation", phase);
  process.exit(1);
});
const [program, ...args] = process.argv.slice(2);
const worker = spawn(program, args, {
  stdio: ["pipe", "pipe", "inherit"],
  windowsHide: true,
});
const send = (data) => worker.stdin.write(JSON.stringify(data) + "\n");
const sockets = new Map();
let next = 0,
  respond;
const listener = net.createServer((sock) => {
  const id = ++next;
  sockets.set(id, sock);
  send({ id, open: true });
  sock.on("data", (chunk) => send({ id, data: chunk.toString("base64") }));
  sock.on("error", () => sock.destroy());
  sock.on("close", () => {
    sockets.delete(id);
    if (!worker.stdin.destroyed && !completed) send({ id, end: true });
  });
});
worker.stdin.on("error", () => {});
const lines = readline.createInterface({ input: worker.stdout });
const start = new Promise((resolve) => {
  lines.on("line", (line) => {
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      return;
    }
    if (msg.cert) resolve(msg);
    if (msg.passed) respond(msg.passed);
    const sock = sockets.get(msg.id);
    if (!sock) return;
    if (msg.end) sock.end();
    else sock.write(Buffer.from(msg.data, "base64"));
  });
});
const closed = new Promise((resolve) =>
  worker.once("exit", (code) => resolve(code)),
);
async function check(test, fields = {}) {
  phase = "control-" + test;
  const response = new Promise((resolve) => {
    respond = resolve;
  });
  send({ test, ...fields });
  assert.equal(await response, test);
  console.log("PASS independent", test);
}
let current, last;
async function scenario({ cert, config, password }) {
  const key = new X509Certificate(cert).publicKey.export({
    format: "der",
    type: "spki",
  });
  const pin = createHash("sha256").update(key).digest("base64");
  await new Promise((resolve, reject) =>
    listener.on("error", reject).listen(8081, "127.0.0.1", resolve),
  );
  browser = await chromium.launch({
    args: ["--ignore-certificate-errors-spki-list=" + pin, "--no-proxy-server"],
  });
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));
  const rooms = [];
  async function enter(mobile) {
    phase = "login";
    const locale = mobile ? "ru-RU" : "en-US";
    const context = await browser.newContext({
      locale,
      viewport: mobile
        ? { width: 360, height: 780 }
        : { width: 1280, height: 850 },
      isMobile: mobile,
      hasTouch: mobile,
      acceptDownloads: true,
    });
    const page = await context.newPage();
    page.setDefaultTimeout(16000);
    const v = page.locator(".vpn-panel");
    const room = { page, v, mobile, counts: {} };
    rooms.push(room);
    page.on("response", (response) => {
      const path = response.url().split("/api/vpn/")[1];
      if (!path) return;
      room.counts[path] = (room.counts[path] || 0) + 1;
      last = path + "-" + response.status();
    });
    await page.addInitScript((locale) => {
      localStorage.setItem("debian-router.locale", locale.slice(0, 2));
      sessionStorage.setItem("debian-router.panel", "workstation");
    }, locale);
    await page.goto(origin + "/vpn");
    await page.locator(".dashboard-login input[name=password]").fill(password);
    await page.locator(".dashboard-login button[type=submit]").click();
    await page.getByRole("button", { name: /^(Sign out|Выйти)$/ }).waitFor();
    if (!page.url().endsWith("/vpn")) await page.goto(origin + "/vpn");
    assert.equal(
      await page.evaluate(() => navigator.maxTouchPoints > 0),
      mobile,
    );
    current = room;
    await reload();
    await v
      .getByText(mobile ? "Исходящий туннель" : "Outgoing tunnel", {
        exact: false,
      })
      .first()
      .waitFor();
    console.log(
      "PASS",
      locale,
      mobile ? "360x780 touch" : "1280x850 keyboard",
      "/vpn",
    );
    return room;
  }
  const action = (a) => current.v.locator('[data-action="' + a + '"]');
  const txt = (en, ru) =>
    current.v.getByText(current.mobile ? ru : en, { exact: true });
  async function request(op, fn, status = 200) {
    const { page, counts } = current;
    const before = counts[op] || 0;
    const next = page.waitForResponse(
      (r) => r.url() === origin + "/api/vpn/" + op,
    );
    await fn();
    const r = await next;
    assert.equal(r.status(), status);
    await r.finished();
    await current.v
      .locator(".refresh-button:disabled")
      .waitFor({ state: "hidden" });
    assert.equal(counts[op], before + 1);
  }
  async function reload() {
    phase = "reload";
    await request("status", () => current.v.locator(".refresh-button").click());
    await current.v.locator(".vpn-controls time").waitFor();
    assert(
      await current.page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
    );
  }
  async function hidden() {
    await current.page.evaluate(() => {
      Object.defineProperty(document, "hidden", {
        value: true,
        configurable: true,
      });
      document.dispatchEvent(new Event("visibilitychange"));
    });
    await current.v
      .locator("dialog[open],canvas:not([hidden])")
      .waitFor({ state: "detached" });
    await current.page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event("visibilitychange"));
    });
  }
  async function clean() {
    const visible = await current.page.evaluate(() =>
      JSON.stringify([
        document.documentElement.outerHTML,
        localStorage,
        sessionStorage,
        location.href,
        history.state,
        [
          ...document.querySelectorAll(
            'input[type="file"],input[type="password"]',
          ),
        ].map((e) => e.value),
      ]),
    );
    assert(
      !visible.includes(password) &&
        !visible.includes("PrivateKey") &&
        !visible.includes("trial.conf"),
    );
    for (const line of config.split("\n").filter((x) => x.includes("Key = ")))
      assert(!visible.includes(line.split(" = ")[1]));
    assert(
      await current.page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth + 1,
      ),
    );
  }
  async function confirm(direct = false) {
    const dialog = current.v.locator("dialog[open]");
    await dialog.waitFor();
    assert(await dialog.evaluate((el) => el.contains(document.activeElement)));
    assert(await dialog.getByRole("heading").isVisible());
    if (direct) {
      const yes = dialog.locator("input[name=direct]");
      assert(
        await yes.evaluate(
          (input) =>
            input.required && !input.checked && !input.form.checkValidity(),
        ),
      );
      await yes.check();
    }
    await dialog.locator("input[name=password]").fill(password);
    await request("apply", () => dialog.locator('[type="submit"]').click());
    await dialog.waitFor({ state: "detached" });
    await current.v.locator(".vpn-controls [role=status]").waitFor();
    await clean();
  }
  async function apply(a) {
    phase = a;
    const button = action(a);
    await request("prepare", async () => {
      if (current.mobile) await button.tap();
      else {
        await button.focus();
        assert(await button.evaluate((e) => document.activeElement === e));
        await button.press("Enter");
      }
    });
    await confirm(a === "client-unprotect");
    console.log("PASS action", a);
  }
  async function selectFile() {
    phase = "select-file";
    await current.v.locator("[name=profile]").setInputFiles({
      name: "trial.conf",
      mimeType: "text/plain",
      buffer: Buffer.from(config),
    });
    for (const [name, value] of Object.entries({
      mac: "02:00:00:00:01:02",
      ipv4: "192.0.2.100",
    }))
      await current.v.locator('[name="' + name + '"]').fill(value);
  }
  async function preview() {
    await selectFile();
    phase = "preview";
    const count = current.counts.check || 0;
    const previous = current.counts.prepare || 0;
    await request("check", () =>
      txt("Check and preview", "Проверить и показать параметры").click(),
    );
    const prepare = current.v.locator('[data-stage="prepare"]');
    await prepare.waitFor();
    assert.equal(current.counts.check, count + 1);
    assert.equal(current.counts.prepare || 0, previous);
    assert.equal(await current.v.locator("dialog[open]").count(), 0);
    await request("prepare", () => prepare.click());
    assert.equal(current.counts.check, count + 1);
    await current.v
      .locator("dialog .vpn-summary")
      .getByText(/IPv4 · /)
      .waitFor();
    await clean();
  }
  const desktop = await enter(false);
  await selectFile();
  await current.v.locator("[name=profile]").setInputFiles([]);
  await current.v.locator(".vpn-import button[type=reset]").click();
  assert(!current.counts.check);
  await preview();
  await request("cancel", () => current.page.keyboard.press("Escape"), 204);
  await preview();
  await request("cancel", hidden, 204);
  await clean();
  await selectFile();
  phase = "navigation";
  await current.page.locator('.work-menu a[href="/"]').first().click();
  await current.page
    .getByRole("dialog")
    .getByRole("button", { name: /Discard/ })
    .click();
  await current.v.waitFor({ state: "detached" });
  await clean();
  await current.page.goto(origin + "/vpn");
  await reload();
  await check("empty");
  await preview();
  await confirm();
  await apply("client-protect");
  await check("protected");
  await apply("client-enable");
  await check("tunnel");
  // Drop only the response after the real worker committed the change.
  phase = "lost-apply-response";
  let commits = 0;
  const cdp = await current.page.context().newCDPSession(current.page);
  await cdp.send("Fetch.enable", {
    patterns: [
      { urlPattern: origin + "/api/vpn/apply", requestStage: "Response" },
    ],
  });
  cdp.on("Fetch.requestPaused", ({ requestId, responseStatusCode }) => {
    if (responseStatusCode === 200) commits++;
    void cdp
      .send("Fetch.failRequest", { requestId, errorReason: "Failed" })
      .catch(() => {});
  });
  await request("prepare", () => action("client-auto").click());
  const modal = current.v.locator("dialog[open]");
  await modal.locator("input[name=password]").fill(password);
  await modal.locator('[type="submit"]').click();
  await current.v.getByRole("alert").waitFor();
  assert.equal(commits, 1);
  assert(!(await current.v.locator(".vpn-controls").count()));
  await cdp.send("Fetch.disable");
  await cdp.detach();
  await reload();
  assert(await action("startup-cancel").isVisible());
  console.log("PASS lost apply response, one commit, fresh status");
  await apply("startup-cancel");
  async function probe(up) {
    phase = up ? "probe-up" : "probe-down";
    await request("probe", () => action("client-probe").click());
    const status = current.v.locator(".vpn-controls [role=status]");
    assert(
      (up ? /DNS answered|Получен ответ DNS/ : /DNS failed|Сбой DNS/).test(
        await status.innerText(),
      ),
    );
    assert(await status.evaluate((el) => document.activeElement === el));
    assert(
      /Handshake · \d+ s · RX [1-9]\d* B · TX [1-9]\d* B/.test(
        await current.v.innerText(),
      ),
    );
  }
  await probe(true);
  let phone = await enter(true);
  await probe(true);
  await check("outage");
  await probe(false);
  await check("repair");
  await check("tunnel");
  await probe(true);
  await apply("client-disable");
  await txt("Direct traffic blocked", "Прямой выход заблокирован").waitFor();
  await check("protected");
  const applied = current.counts.apply;
  async function releasePreview() {
    await request("prepare", () => action("client-unprotect").tap());
    const modal = current.v.locator("dialog[open]");
    await modal.locator(".vpn-danger").waitFor();
    await modal.locator("[name=direct]").check();
    await modal.locator("[name=password]").fill(password);
    return modal;
  }
  phase = "cancel-release";
  await releasePreview();
  await request("cancel", () => current.page.keyboard.press("Escape"), 204);
  await clean();
  await check("protected");
  phase = "expire-release";
  const release = await releasePreview();
  const timer = release.locator("[role=timer]");
  const initial = await timer.innerText();
  await wait(1600);
  assert.notEqual(await timer.innerText(), initial);
  await release.waitFor({ state: "detached", timeout: 64000 });
  await txt(
    "Confirmation expired. Prepare the action again.",
    "Срок подтверждения истёк. Подготовьте действие заново.",
  ).waitFor();
  assert.equal(current.counts.apply, applied);
  await clean();
  await check("protected");
  console.log("PASS cancelled and expired release keep the block");
  await apply("client-unprotect");
  await check("direct");
  await apply("client-rollback");
  await check("empty");
  current = desktop;
  await reload();
  const fill = async (values) => {
    for (const [field, value] of Object.entries(values))
      await current.v.locator('[name="' + field + '"]').fill(value);
  };
  phase = "server-setup";
  await fill({ address: "10.73.0.1/24", endpoint: "100.76.10.100:51820" });
  await txt("Review server").click();
  assert(!current.counts.configure);
  await request("configure", () => txt("Save server").click());
  await fill({
    name: "one",
    allowed_ip: "10.73.0.2/32",
    target: "192.0.2.100",
  });
  await txt("Review peer").click();
  assert(!current.counts.add);
  await request("add", () => txt("Create peer").click());
  async function exportPeer() {
    await txt("Export peer", "Экспорт клиента").click();
    const input = current.v.locator("dialog.wg-export input[type=password]");
    await input.waitFor();
    assert(await input.evaluate((e) => document.activeElement === e));
    await input.fill(password);
  }
  phase = "download";
  await exportPeer();
  const download = current.page.waitForEvent("download");
  await request("export", () => txt("Download once").click());
  const file = await download;
  const hash = createHash("sha256");
  for await (const part of await file.createReadStream()) hash.update(part);
  await file.delete();
  await check("download", { digest: hash.digest("hex") });
  current = phone;
  await reload();
  phase = "qr";
  async function showQR() {
    await exportPeer();
    await request("qr", () =>
      txt("Show QR for 30 seconds", "Показать QR на 30 секунд").click(),
    );
    await current.v.locator("canvas:not([hidden])").waitFor();
    assert.equal(await current.v.locator(".wg-export input").count(), 0);
    await clean();
  }
  await showQR();
  assert(
    await current.v.locator("canvas").evaluate((el) =>
      el
        .getContext("2d")
        .getImageData(0, 0, 480, 480)
        .data.some((x) => x > 0),
    ),
  );
  await clean();
  await hidden();
  await clean();
  await current.page.evaluate(() =>
    history.pushState(history.state, "", location.pathname + "#peer"),
  );
  await showQR();
  const old = await current.v.locator("canvas").elementHandle();
  await current.page.goBack();
  await current.v.locator(".wg-export").waitFor({ state: "detached" });
  assert(
    await old.evaluate(
      (c) =>
        !c
          .getContext("2d")
          .getImageData(0, 0, c.width, c.height)
          .data.some((x) => x),
    ),
  );
  await old.dispose();
  await clean();
  console.log("PASS Back cleared QR and bitmap");
  await showQR();
  await current.v
    .locator(".wg-export")
    .waitFor({ state: "detached", timeout: 33000 });
  await clean();
  console.log("PASS QR closed on expiry");
  await apply("enable");
  await check("server");
  for (const room of rooms) {
    current = room;
    await reload();
    assert(
      /Handshake · .+ · RX [1-9]\d* B · TX [1-9]\d* B/.test(
        await current.v.innerText(),
      ),
    );
  }
  current = phone;
  phase = "logout-qr";
  await showQR();
  const issued = await current.v.locator("canvas").elementHandle();
  assert(
    await current.page.evaluate(
      async () => (await fetch("/api/auth/session", { method: "DELETE" })).ok,
    ),
  );
  await current.page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await current.page
    .locator(".dashboard-login input[name=password]")
    .waitFor({ timeout: 22000 });
  assert(!(await current.v.count()));
  assert(
    await issued.evaluate(
      (c) =>
        !c
          .getContext("2d")
          .getImageData(0, 0, c.width, c.height)
          .data.some((x) => x),
    ),
  );
  await issued.dispose();
  await clean();
  phone = await enter(true);
  assert(!(await current.v.locator(".wg-export,canvas").count()));
  console.log("PASS logout cleared QR and bitmap, new login empty");
  current = desktop;
  await apply("server-auto");
  await apply("disable");
  await txt("Revoke peer").click();
  await current.page.keyboard.press("Escape");
  assert(!current.counts.revoke);
  await txt("Revoke peer").click();
  await request("revoke", () => txt("Confirm revocation").click());
  await txt("No peers yet.").waitFor();
  await apply("enable");
  await check("revoked");
  await apply("disable");
  await clean();
  phase = "logout";
  await current.page
    .getByRole("button", { name: "Sign out", exact: true })
    .click();
  await current.page.locator(".dashboard-login input[name=password]").waitFor();
  current = phone;
  await reload();
  await preview();
  await check("expire");
  phase = "expired-session";
  await current.page.evaluate(() => window.dispatchEvent(new Event("focus")));
  await current.page
    .locator(".dashboard-login input[name=password]")
    .waitFor({ timeout: 22000 });
  await clean();
  assert(!(await current.v.count()));
  phase = "reentry";
  const again = await enter(true);
  assert(!(await again.v.locator("dialog,canvas").count()));
  await txt("No outbound profile.", "Исходящий профиль отсутствует.").waitFor();
  await txt("No peers yet.", "Клиентов пока нет.").waitFor();
  await again.page.getByRole("button", { name: "Выйти", exact: true }).click();
  await again.page.locator(".dashboard-login input[name=password]").waitFor();
  console.log("PASS counts", ...rooms.map((u) => JSON.stringify(u.counts)));
  await browser.close();
  await wait(250);
  await check("done");
  completed = true;
  worker.stdin.end();
  assert.equal(await closed, 0);
  console.log(
    "PASS browser, independent traffic, hidden QR, expired session and cleanup",
  );
}
worker.stdin.write("private-ui-test\n");
const timeout = setTimeout(() => {
  console.error("timeout", phase);
  process.exit(1);
}, 410000);
Promise.race([
  start.then(scenario),
  closed.then((code) => {
    if (!completed || code !== 0) throw Error("worker");
    return new Promise(() => {});
  }),
])
  .catch((e) => {
    console.error(
      "FAIL",
      phase,
      last,
      e.name,
      String(e.stack)
        .match(/wireguard_ui.cjs:\d+/g)
        ?.slice(0, 2),
    );
    process.exitCode = 1;
  })
  .finally(async () => {
    clearTimeout(timeout);
    await browser?.close();
    listener.close();
    worker.stdin.end();
    for (const sock of sockets.values()) sock.destroy();
  });
