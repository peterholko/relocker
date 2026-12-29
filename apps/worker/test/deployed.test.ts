import { applyD1Migrations, createScheduledController, type D1Migration } from "cloudflare:test";
import { env, exports } from "cloudflare:workers";
import { beforeAll, describe, expect, it } from "vitest";

import worker from "../src/index.js";
import type { Env } from "../src/env.js";

declare global {
  namespace Cloudflare {
    interface GlobalProps {
      mainModule: typeof import("../src/index.js");
    }
  }
}

/**
 * The Worker as wrangler.jsonc describes it: its own DB binding and settings, and the handlers
 * Cloudflare calls. The other tests hand the server an environment of their own.
 */
const bindings = env as unknown as Env & { DB: D1Database; MIGRATIONS: D1Migration[] };

beforeAll(async () => {
  await applyD1Migrations(bindings.DB, bindings.MIGRATIONS);
});

describe("the Worker with the settings in wrangler.jsonc", () => {
  it("answers requests from the database it is bound to", async () => {
    const response = await exports.default.fetch(new URL("/api/auth/params", bindings.APP_ORIGIN));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ configured: false });
  });

  it("removes what has expired when the daily trigger fires", async () => {
    const add = bindings.DB.prepare("INSERT INTO auth_throttle (bucket, failures, expires_at) VALUES (?, 1, ?)");
    await bindings.DB.batch([
      add.bind("expired", new Date(Date.now() - 60_000).toISOString()),
      add.bind("current", new Date(Date.now() + 60_000).toISOString())
    ]);
    await worker.scheduled(createScheduledController({ cron: "17 3 * * *" }), bindings);
    const { results } = await bindings.DB.prepare("SELECT bucket FROM auth_throttle").all();
    expect(results).toEqual([{ bucket: "current" }]);
  });
});
