import { it, expect } from "vitest";
import { validPanel, validateSettings, sameProfile } from "./mqttProfile";
const settings = {
  broker: "mqtts://telemetry.example.test:8884",
  client_id: "sample-1",
  topic_prefix: "lab/monitor",
  interval_seconds: 5,
  ca: "",
  plain_lan: false,
  enabled: true,
  home_assistant_discovery: false,
};
it("allows only explicit LAN plaintext with a private address", () => {
  for (const host of [
    "10.1.1.2",
    "172.31.0.4",
    "192.168.239.85",
    "[fd12::a]",
  ]) {
    const broker = "mqtt://" + host + ":1883";
    expect(validateSettings({ ...settings, broker })).toBeTruthy();
    expect(
      validateSettings({ ...settings, broker, plain_lan: true }),
    ).toBeUndefined();
  }
  for (const host of [
    "192.0.2.1",
    "172.32.0.1",
    "[::1]",
    "broker.example.test",
    "10.1.0.400",
    "[fe80::a]",
  ])
    expect(
      validateSettings({
        ...settings,
        broker: "mqtt://" + host + ":1883",
        plain_lan: true,
      }),
    ).toBeTruthy();
});
it("keeps the profile independent of connection and publication state", () => {
  const panel = {
    settings,
    state: "online",
    tested: false,
    revision: "1".repeat(32),
    configured: true,
    manual: false,
  };
  expect(validPanel(panel)).toBe(false);
  expect(validPanel({ ...panel, published: "2026-10-11T00:00:00Z" })).toBe(
    true,
  );
  expect(validPanel({ ...panel, state: "disconnected" })).toBe(true);
  expect(sameProfile(settings, { ...settings, enabled: false })).toBe(false);
  expect(validateSettings({ ...settings, ca: "invalid" })).toBeTruthy();
  expect(validateSettings({ ...settings, topic_prefix: "lab/+" })).toBeTruthy();
});
