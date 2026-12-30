// Run from a trusted, authenticated mobile Playwright page on the Devices
// screen, once path_editor_lab.py card prints READY. No browser storage dump.
const assert = require("node:assert/strict");
module.exports = async function checkRules(page, phase) {
  const button = (parent, name) => parent.getByRole("button", { name, exact: true });
  const a = "blue/02:00:00:00:00:01", b = "blue/02:00:00:00:00:02";
  const card = page.getByRole("region", {name:"Isolated client card", exact:true});
  const editor = page.locator(".path-editor");
  const back = editor.getByRole("link",{name:"Back to device card"});
  async function commit(generation) {
    await editor.locator("[data-review]").tap();
    const apply = editor.locator("[data-apply]");
    await apply.waitFor();
    assert.ok(await apply.isDisabled());
    await editor.locator("[data-confirm]").check();
    assert.ok(await apply.isDisabled());
    await editor.locator("[data-shared]").check();
    const [response] = await Promise.all([
      page.waitForResponse(r => r.url().endsWith("/api/network/path/editor") && r.request().method()==="PUT"),
      apply.tap(),
    ]);
    assert.equal(response.status(),200);
    assert.equal(response.request().postDataJSON().focus,a);
    await editor.locator('[data-generation="'+generation+'"]').waitFor();
    assert.ok(await editor.evaluate(el=>el.scrollWidth<=el.clientWidth+1));
    await back.tap();
    await card.waitFor();
    assert.equal(await card.locator("h4").innerText(),a);
    assert.ok(await card.evaluate(el=>document.activeElement===el));
  }
  phase("isolated");
  await button(page,"Check isolated path clients").tap();
  await button(page,a).tap();
  await card.getByRole("link",{name:"Edit rules for this client"}).tap();
  await editor.locator('[data-generation="0"]').waitFor();
  await editor.locator("[data-add-group]").tap();
  const members=editor.locator("[data-group] input[type=checkbox]");
  assert.ok(await members.first().isChecked());
  await members.last().check();
  assert.ok((await editor.locator("[data-affected]").innerText()).includes(b));
  await members.last().uncheck();
  assert.ok(!(await editor.locator("[data-affected]").innerText()).includes(b));
  await editor.locator("#path-add").tap();
  const rule=editor.locator("[data-rule]");
  assert.equal(await rule.locator("select[name=source]").inputValue(),"device:"+a);
  await rule.locator("select[name=source]").selectOption("group:g1");
  await rule.locator("select[name=destination]").selectOption("entry.ok.lab.test");
  await rule.locator("select[name=profile]").selectOption("direct");
  phase("apply-group");
  await commit(1);
  const link=card.getByRole("link",{name:/r1 .*direct/});
  await link.waitFor();
  // Allow the independent traffic witness to complete both sets of probes.
  await new Promise(resolve=>setTimeout(resolve,9000));
  phase("back-rule");
  await link.tap();
  await editor.locator('[data-generation="1"]').waitFor();
  await page.waitForFunction(()=>document.activeElement?.id==="path-rule-r1");
  await editor.locator("[data-clear]").tap();
  phase("clear-group");
  await commit(2);
  await card.getByText("No rule for this source.").waitFor();
};
