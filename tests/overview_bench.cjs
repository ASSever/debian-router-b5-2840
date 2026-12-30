// Use a clean, signed-in English Chromium profile (1280 x 850) on the
// approved device. Never record request bodies, DOM, addresses or headers.
const legacy = "/api/dashboard";
const snapshot = legacy + "/overview";
const profile = "/api/network/wan/profile";

async function measureOverview(page, repeat = 20) {
  const values = [];
  for (let i = 0; i < repeat; i++) {
    const responses = [];
    let requests = 0;
    let mutations = 0;
    const origin = new URL(page.url()).origin;
    function observe(request) {
      const url = new URL(request.url());
      if (url.origin !== origin || !(url.pathname.startsWith("/api/") || url.pathname === "/healthz")) return;
      requests++;
      if (request.method() !== "GET") mutations++;
    }
    function record(response) {
      const url = new URL(response.url());
      if (url.origin === origin && [legacy, snapshot, profile].includes(url.pathname)) {
        responses.push(response);
      }
    }
    page.on("request", observe);
    page.on("response", record);
    try {
      await page.reload({waitUntil:"domcontentloaded"});
      await page.waitForFunction(() => {
        const d = document.querySelector(".dashboard-timestamp time");
        const region = document.querySelector("#availability-heading");
        return document.visibilityState === "visible" && d?.dateTime &&
          d.getClientRects().length && region?.getClientRects().length;
      });
      const paint = await page.evaluate(() => new Promise(resolve =>
        requestAnimationFrame(() => requestAnimationFrame(() => resolve(Math.round(performance.now()))))
      ));
      const calls = requests;
      const sizes = [];
      for (const r of responses) {
        if (!r.ok()) throw Error("source-unavailable");
        sizes.push((await r.body()).length);
      }
      const paths = responses.map(r => new URL(r.url()).pathname);
      if (mutations || !(paths.length === 1 && paths[0] === snapshot ||
          paths.length === 2 && paths.includes(profile) && paths.includes(legacy))) {
        throw Error("unexpected-read-cycle");
      }
      values.push([paint, calls, sizes[paths.includes(snapshot) ? 0 : paths.indexOf(legacy)], sizes.reduce((a,b)=>a+b,0)]);
    } finally {
      page.off("request", observe);
      page.off("response", record);
    }
  }
  return ["paint_ms","requests","data_bytes","total_bytes"].map((key,i) => {
    const v = values.map(row=>row[i]).sort((a,b)=>a-b);
    const at = p => v[Math.ceil(p * repeat) - 1];
    return [key,v[0],at(.5),at(.95),v[repeat-1]];
  });
}
module.exports = measureOverview;
