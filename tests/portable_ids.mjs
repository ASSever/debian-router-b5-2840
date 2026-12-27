// No device data. Check both numeric references and decimal-looking strings.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";

const root = new URL("../backend/internal/portable/testdata/", import.meta.url);
const fixture = (ext) =>
  readFileSync(new URL("paired-v1." + ext, root), "utf8").replaceAll("\r\n", "\n");
const canonical = fixture("json");

function check(text) {
  const d = JSON.parse(text);
  const transport = d.sections.services.transport;
  const server = transport.servers[0].id;
  const group = transport.routing.groups[0];
  assert.ok(Number.isSafeInteger(server));
  assert.equal(server, Number.MAX_SAFE_INTEGER);
  assert.equal(group.selected, server);
  assert.deepEqual(group.members, [server]);
  assert.equal(d.sections.devices.items[0].id, "9007199254740993");
  assert.equal(d.sections.devices.items[0].name, "001");
  assert.equal(d.sections.devices.items[1].name, "2026-02-03");
  assert.equal(JSON.stringify(d, null, 2) + "\n", canonical);
}

check(canonical);
if (process.argv[2]) {
  const run = (action, input) => {
    const child = spawnSync(process.argv[2], ["config-document", action], {
      input,
      encoding: "utf8",
      timeout: 10000,
    });
    assert.equal(child.status, 0);
    assert.equal(child.stderr, "");
    return child.stdout;
  };
  const yaml = run("to-yaml", JSON.stringify(JSON.parse(canonical)));
  assert.equal(yaml, fixture("yaml"));
  check(run("from-yaml", yaml));
}
console.log("PASS exact JavaScript IDs, leading zeros and dates");
