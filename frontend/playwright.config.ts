import { defineConfig } from "@playwright/test";
import { PORT } from "./e2e/helpers";

const python = process.env.SENTINEL_PYTHON ?? (process.platform === "win32" ? "..\\.venv\\Scripts\\python.exe" : "../.venv/bin/python");

export default defineConfig({
  testDir: "./e2e",
  workers: 2,
  timeout: 30_000,
  expect: { timeout: 7_000 },
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    channel: "chromium",
    viewport: { width: 1440, height: 900 },
  },
  // A gateway of its own: separate database, random passwords, synthetic traffic. Build the dashboard before.
  webServer: {
    command: `"${python}" ../scripts/e2e_server.py --port ${PORT}`,
    url: `http://127.0.0.1:${PORT}/api/v1/health`,
    env: { PYTHONUTF8: "1" },
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
