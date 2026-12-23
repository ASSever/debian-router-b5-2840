import { defineConfig } from "@playwright/test";

// Serve the build from memory in the test. No ports, live API or credentials.
export default defineConfig({
  testDir: "./e2e",
  testMatch: "review.spec.ts",
  use: { baseURL: "https://router.test", trace: "off" },
  projects: [
    { name: "chromium", use: { browserName: "chromium" } },
    { name: "firefox", use: { browserName: "firefox" } },
    { name: "webkit", use: { browserName: "webkit" } },
  ],
});
