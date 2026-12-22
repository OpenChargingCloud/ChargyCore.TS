import { defineConfig } from "vitest/config";
import { playwright } from "@vitest/browser-playwright";

const config: ReturnType<typeof defineConfig> = defineConfig({
  cacheDir: (process.env["CHARGY_CONSUMER_DIR"] ?? "node_modules") + "/.vite",
  test: {
    name: "browser",
    attachmentsDir: "artifacts/browser-attachments",
    globals: false,
    include: [
      (process.env["CHARGY_CONSUMER_DIR"] ?? ".") + "/tests/browser/**/*.test.js"
    ],
    // Only the packed consumer supplies Node results and checks the signed replies.
    exclude: process.env["CHARGY_CONSUMER_DIR"] === undefined ? ["**/report-parity.test.js"] : [],
    browser: {
      enabled: true,
      provider: playwright({}),
      instances: [
        {
          browser: "chromium"
        }
      ],
      headless: true
    }
  }
});

export default config;
