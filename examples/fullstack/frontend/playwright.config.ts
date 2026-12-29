import { tmpdir } from "node:os";
import { join } from "node:path";

import { defineConfig } from "@playwright/test";

// Set E2E_URL to test a stack that is already running, such as the Docker one.
const running = process.env.E2E_URL;
const port = 8100;
const url = running ?? `http://localhost:${port}`;
const database = join(tmpdir(), `fullauth-e2e-${Date.now()}.db`).replaceAll("\\", "/");

export default defineConfig({
  testDir: "e2e",
  // The tests share one server, and its rate limits.
  workers: 1,
  reporter: "list",
  use: {
    baseURL: url,
    trace: "retain-on-failure",
    // PW_CHANNEL=chrome uses the installed Chrome instead of a downloaded one.
    channel: process.env.PW_CHANNEL,
  },
  webServer: running ? undefined : {
    command: "uv run python -m app.demo",
    cwd: "../backend",
    url: `${url}/api/health`,
    env: {
      PORT: String(port),
      APP_PUBLIC_URL: url,
      APP_DATABASE_URL: `sqlite+aiosqlite:///${database}`,
      // Always ask for the password, so the tests need not wait for a session to age.
      APP_REAUTH_MAX_AGE_SECONDS: "0",
    },
  },
});
