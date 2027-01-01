// Use two authenticated, trusted Chromium contexts for the isolated
// path_editor_lab.py session. Do not retain traces or log page contents.
const assert = require("node:assert/strict");
const endpoint = "/api/network/path/editor";
const first = "entry.ok.lab.test", other = "notok.lab.test";
const wait = (ms) => new Promise(resolve => setTimeout(resolve, ms));
module.exports = async function editorTest(desktop, mobile, origin, relogin, phase) {
 const calls = {read:0, review:0, apply:0, conflicts:0, offline:0};
 function watch(p){
  p.on("request",r=>{
   if(r.url()===origin+endpoint) calls[r.postDataJSON().mode]++;
  });
  p.on("response",r=>{
   if(r.url()!==origin+endpoint)return;
   if(r.status()===409)calls.conflicts++;
   if(r.status()===503)calls.offline++;
  })
 }
 async function start(p,gen){
  await p.goto(origin+"/routing");
  const section=p.locator(".path-editor");
  await section.locator("[data-read]").click();
  await section.locator('[data-generation="'+gen+'"]').waitFor();
  return section;
 }
 async function review(s){
  const res=s.page().waitForResponse(r=>r.url()===origin+endpoint&&r.request().method()==="POST");
  await s.locator("[data-review]").click();
  const reply=await res;
  assert.equal(reply.status(),200);
  assert.match(reply.headers()["cache-control"],/no-store/);
  await s.locator("[data-file-row]").first().waitFor();
  await s.page().waitForFunction(()=>document.activeElement?.classList.contains("path-review"));
 }
 async function apply(s,gen,shared=false){
  const button=s.locator("[data-apply]");
  assert.ok(await button.isDisabled());
  await s.locator("[data-confirm]").check();
  if(shared){
   assert.ok(await button.isDisabled());
   await s.locator("[data-shared]").check()
  }
  await button.click();
  await s.locator('[data-generation="'+gen+'"]').waitFor();
 }
 async function fit(s){
  assert.ok(await s.evaluate(el=>el.scrollWidth<=el.clientWidth+1&&el.getBoundingClientRect().right<=innerWidth+1));
 }
 async function rule(s,idx,source,destination,profile){
  await s.locator("#path-add").click();
  const row=s.locator('[data-rule="r'+idx+'"]');
  await row.locator("select[name=source]").selectOption(source);
  await row.locator("select[name=destination]").selectOption(destination);
  await row.locator("select[name=profile]").selectOption(profile);
 }
 phase("profile");
 watch(desktop);watch(mobile);
 const a=await start(desktop,0);
 assert.ok(await a.getByText("Read path rules",{exact:true}).isVisible());
 await fit(a);
 await a.locator("[data-add-profile]").click();
 await review(a);await apply(a,1);
 phase("linked-copy");
 await rule(a,1,"device:blue/02:00:00:00:00:01",first,"direct-1");
 await review(a);
 phase("second-tab");
 const tab=await desktop.context().newPage();
 tab.setDefaultTimeout(12000);
 watch(tab);
 const b=await start(tab,1);
 await b.locator("[data-remove-profile]").click();await review(b);await apply(b,2);
 await tab.close();await desktop.bringToFront();
 phase("conflict");
 await a.locator("[data-confirm]").check();
 await a.locator("[data-apply]").click();
 await a.locator('[role="alert"]').waitFor();
 await desktop.waitForFunction(()=>document.activeElement?.getAttribute("role")==="alert");
 assert.equal(calls.conflicts,1);
 assert.equal(await a.locator("[data-apply], [data-choice]").count(),0);
 await a.locator("[data-discard]").click();
 await a.locator("[data-read]").click();
 await a.locator('[data-generation="2"]').waitFor();
 assert.equal(await a.locator("[data-remove-profile]").count(),0);
 phase("groups");
 const m=await start(mobile,2);
 assert.ok(await m.getByText("Прочитать правила",{exact:true}).isVisible());
 for(const key of ["g1","g2"]){
  await m.locator("[data-add-group]").tap();
  const group=m.locator('[data-group="'+key+'"]');
  await group.locator('input:not([type="checkbox"])').fill(key==="g1"?"Оба":"Второй");
  const members=group.locator("input[type=checkbox]");
  if(key==="g1")await members.first().check();
  await members.last().check();
 }
 await rule(m,1,"group:g1",first,"direct");
 await rule(m,2,"device:blue/02:00:00:00:00:01",first,"direct");
 await rule(m,3,"group:g2",other,"direct");
 await rule(m,4,"group:g2",first,"block");
 phase("membership");
 await review(m);
 await m.locator("[data-confirm]").check();
 await m.locator("[data-shared]").check();
 assert.ok(await m.locator("[data-apply]").isEnabled());
 const member=m.locator('[data-group="g1"] input[type=checkbox]').last();
 await member.uncheck();
 assert.equal(await m.locator("[data-apply],[data-confirm],[data-shared],[data-choice]").count(),0);
 await member.check();
 assert.equal(await m.locator("[data-apply]").count(),0);
 assert.equal(calls.apply,3);
 phase("sort");
 await m.locator('[data-rule="r2"] select[name=protocol]').selectOption("tcp");
 await m.locator("[data-sort]").check();
 assert.ok(await m.locator('[data-rule="r2"] [data-up]').isDisabled());
 await review(m);
 await m.locator('[data-choice="r1"]').waitFor();
 assert.match(await m.locator("[data-shadow]").innerText(),/r2/);
 await m.locator("[data-sort]").uncheck();
 phase("keyboard");
 const up=m.locator('[data-rule="r2"] [data-up]');
 await up.focus();await up.press("Enter");
 await mobile.waitForFunction(()=>document.activeElement?.id==="path-rule-r2");
 assert.equal(await m.locator("[data-apply]").count(),0);
 await review(m);
 await m.locator('[data-choice="r2"]').waitFor();
 assert.match(await m.locator("[data-shadow]").innerText(),/r1/);
 await m.locator("[data-flow]").selectOption("1");
 await m.locator('[data-choice="r1"]').waitFor();
 await m.locator("[data-flow]").selectOption("8");
 await m.locator('[data-choice="r4"]').waitFor();
 await m.locator("[data-flow]").selectOption("10");
 await m.locator('[data-choice="r3"]').waitFor();
 await m.locator("[data-flow]").selectOption("0");
 await fit(m);
 phase("commit");
 await apply(m,3,true);
 await m.locator('[data-deadline="active"]').waitFor();
 const applied=Date.now();
 await m.locator("summary").click();
 const link=m.locator("[data-device]").first().locator("a").first();
 assert.equal(await link.getAttribute("href"),"/routing#path-rule-r2");
 await link.tap();
 await mobile.waitForFunction(()=>document.activeElement?.id==="path-rule-r2");
 await fit(m);
 phase("relogin");
 await relogin();
 await wait(Math.max(0,applied+5400-Date.now()));
 const again=await start(desktop,3);
 const counts=await again.locator(".path-observed p").first().innerText();
 assert.match(counts,/Allowed\s+[1-9]\d*/);
 assert.match(counts,/Blocked\s+[1-9]\d*/);
 phase("expiry");
 await m.locator('[data-deadline="expired"]').waitFor({timeout:26000});
 await m.locator('[data-dns="expired"]').waitFor({timeout:14000});
 await wait(Math.max(0,applied+31400-Date.now()));
 await m.locator("[data-read]").click();
 await m.locator('[data-choice="unknown"]').waitFor();
 await m.locator("[data-clear]").click();
 phase("restore");
 await review(m);await apply(m,4,true);
 assert.equal(await m.locator("[data-rule], [data-group], [data-remove-profile]").count(),0);
 assert.equal(calls.apply,5);
 assert.equal(calls.review,7);
 await wait(4400);
 phase("offline");
 await m.locator("[data-read]").click();
 await m.locator('[role="alert"]').waitFor();
 assert.equal(await m.locator("[data-generation],[data-choice],[data-apply]").count(),0);
 assert.equal(calls.offline,1);
 return calls;
};
