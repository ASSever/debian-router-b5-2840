import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./e2e",
  workers: 1,
  retries: 0,
  use: {
    baseURL: "https://127.0.0.1:8081",
    browserName: "chromium",
    screenshot: "off",
    video: "off",
    launchOptions: {
      executablePath: process.env.B5_E2E_CHROMIUM,
      args: [
        `--ignore-certificate-errors-spki-list=${process.env.B5_E2E_SPKI}`,
      ],
    },
  },
  projects: [
    {
      name: "mock",
      testMatch: "mock.spec.ts",
      use: { trace: "retain-on-failure" },
    },
    { name: "real", testMatch: "real.spec.ts", use: { trace: "off" } },
  ],
});
