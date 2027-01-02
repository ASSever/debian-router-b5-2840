// Run against an authenticated API and the co-located group fixture. Never
// record requests, credentials, browser storage, console output or traces.
const assert = require("node:assert/strict");
const endpoint = "/api/network/path/reserve";
const wait = (ms) => new Promise(resolve => setTimeout(resolve, ms));
module.exports = async function reserveTest(desktop, mobile, origin, relogin, phase) {
  const calls = { read:0, review:0, save:0, pin:0, auto:0, failures:0 };
  const observations = {};
  function watch(page) {
    page.on("response", r => {
      if(r.url()!==origin+endpoint)return;
      if(r.ok()) calls[r.request().postDataJSON().action]++;
      else calls.failures++;
    });
  }
  async function start(p) {
    await p.bringToFront();
    await p.goto(origin+"/routing");
    const s=p.locator(".reserve-panel");
    await s.locator("[data-read]").press("Enter");
    await s.locator("[data-current]").waitFor();
    await p.waitForFunction(()=>document.activeElement?.classList.contains("reserve-status"));
    await fit(s);
    return s;
  }
  async function fit(s) {
    assert.ok(await s.evaluate(el=>el.scrollWidth<=el.clientWidth+1&&el.getBoundingClientRect().right<=innerWidth+1));
  }
  async function apply(s, first, up, pause) {
    await s.locator("select[name=first]").selectOption(first);
    await s.locator("input[name=up]").fill(String(up));
    await s.locator("input[name=pause]").fill(String(pause));
    await s.locator("[data-preview]").click();
    await s.page().waitForFunction(()=>document.activeElement?.classList.contains("reserve-preview"));
    const rows=s.locator(".reserve-preview li");
    assert.equal(await rows.count(),4);
    assert.equal(await rows.last().getAttribute("data-event"),"no_confirmed_path");
    const save=s.locator("[data-save]");
    assert.ok(await save.isDisabled());
    await fit(s);
    await s.locator("[data-consent]").check();
    await save.click();
    await s.locator('[data-change="save"][data-current="0"]').waitFor();
    assert.equal(await s.locator("[data-result]").count(),0);
  }
  function status(s, id) {return s.locator('[data-current="'+id+'"]').waitFor({timeout:26000});}
  async function observed(s,id,event) {
    await status(s,id);
    const item=s.locator(".reserve-status li").first();
    assert.equal(await item.getAttribute("data-event"),event);
    const ms=Number(await item.getAttribute("data-at"));
    assert.ok(ms>0 && (await item.innerText()).includes((ms/1000).toFixed(3)));
    observations[event]=ms;
  }
  async function pin(s, id, duration) {
    assert.equal(await s.locator('select[name=pin] option[value=direct]').count(),0);
    await s.locator("select[name=pin]").selectOption(id);
    await s.locator("input[name=seconds]").fill(String(duration));
    const button=s.locator("[data-pin]");
    assert.ok(await button.isDisabled());
    await s.locator("[data-pin-confirm]").check();
    await button.click();
    await s.locator('[data-manual="'+id+'"][data-current="0"]').waitFor();
  }
  watch(desktop);watch(mobile);
  phase("read");
  let s=await start(desktop);
  const [a,b]=await s.locator("select[name=first] option").evaluateAll(options=>options.map(o=>o.value));
  assert.ok(a && b && a!==b);
  assert.ok(await s.getByText("Server failover",{exact:true}).isVisible());
  phase("preview");
  await apply(s,b,2,12);
  await observed(s,b,"confirmed");
  phase("outage");
  await observed(s,a,"failed_over");
  const pause=s.locator("[data-pause]");
  assert.ok(await s.locator('[data-result]:not([data-result="ok"])').count()>0);
  const before=Number(await pause.getAttribute("data-pause"));
  await wait(1800);
  assert.ok(Number(await pause.getAttribute("data-pause"))<before);
  await observed(s,b,"preferred_recovered");
  assert.ok(observations.preferred_recovered-observations.failed_over>=12000);
  // A preferred_recovered event alone says nothing about the test TCP
  // connection. The harness resolves this phase on the observer's receipt.
  assert.equal(await phase("fixed"),true,"wait for READY TCP exchange on 2 before pin");
  await pin(s,a,15);
  await status(s,a);
  await s.locator('[data-change="expired"][data-current="0"]').waitFor({timeout:18000});
  await status(s,b);
  await s.locator("[data-stop]").click();
  phase("relogin");
  await relogin();
  s=await start(mobile);
  assert.ok(await s.getByText("Резервирование серверов",{exact:true}).isVisible());
  await status(s,b);
  await s.locator("summary").tap();
  for(const key of ["failed_over","preferred_recovered"]){
    assert.equal(Number(await s.locator('details li[data-event="'+key+'"]').getAttribute("data-at")),observations[key]);
  }
  phase("release");
  await pin(s,a,60);
  await wait(650);
  await s.locator("[data-release]").tap();
  await s.locator('[data-change="auto"][data-current="0"]').waitFor();
  assert.equal(await s.locator("[data-result]").count(),0);
  await status(s,b);
  phase("restore");
  await apply(s,a,3,10);
  await status(s,a);
  await fit(s);
  phase("removed");
  await s.locator("[data-removed]").waitFor();
  assert.equal(await s.locator('select[name=pin] option[value="'+b+'"]').count(),0);
  assert.ok(await s.locator("[data-preview]").isDisabled());
  const rejected=await mobile.evaluate(async ([endpoint,b])=>{
    async function call(method,data){
      return fetch(endpoint,{method,headers:{"Content-Type":"application/json"},body:JSON.stringify(data),cache:"no-store"});
    }
    const r=await call("POST",{action:"read"});
    if(r.status!==200||!r.headers.get("cache-control").includes("no-store"))return [];
    const current=await r.json();
    const pin={action:"pin",member:Number(b),seconds:30,confirm:true,revision:current.revision};
    return [(await call("PUT",pin)).status,(await call("PUT",{...pin,member:"direct"})).status];
  },[endpoint,b]);
  assert.deepEqual(rejected,[409,400]);
  phase("offline");
  await s.locator('[role="alert"]').waitFor({timeout:16000});
  assert.equal(await s.locator("[data-current]").count(),0);
  assert.equal(calls.save,2);assert.equal(calls.review,2);assert.equal(calls.auto,1);assert.equal(calls.pin,2);
  assert.equal(calls.failures,3);
  return {calls,observations};
};
