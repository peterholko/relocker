import { join } from "node:path";

import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

/** How many databases each test file may use. One costs nothing until it is used. */
const DATABASES = 100;

export default defineConfig(async () => ({
  test: {
    projects: [
      {
        // The server's tests run inside workerd, Cloudflare's own runtime, on local D1 databases,
        // with the compatibility date and bindings of the real configuration.
        plugins: [
          cloudflareTest({
            wrangler: { configPath: "./wrangler.jsonc" },
            miniflare: {
              d1Databases: Object.fromEntries(Array.from({ length: DATABASES }, (_, n) => [`TEST_DB_${n}`, `test-${n}`])),
              bindings: { MIGRATIONS: await readD1Migrations(join(import.meta.dirname, "migrations")) }
            }
          })
        ],
        test: { name: "worker", include: ["test/**/*.test.ts"], exclude: ["test/live.smoke.test.ts"] }
      },
      {
        // Talks to a server that is already running, so it stays in Node.
        test: { name: "live", include: ["test/live.smoke.test.ts"], environment: "node" }
      }
    ]
  }
}));
