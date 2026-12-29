import { join } from "node:path";

import { readD1Migrations } from "@cloudflare/vitest-plugin";
import { Miniflare, convertV4MiniflareOptions } from "miniflare";
import { afterAll } from "vitest";

import type { Database } from "../../src/store.js";
import { contextOn, type Overrides, type TestContext } from "./helpers.js";

export * from "./helpers.js";

/**
 * For tests that need Node (a browser, a Swift program) and a server to talk to: the server's code
 * runs in the test's own process, on a real local D1 database in workerd. The Worker's own tests
 * run inside workerd altogether (../harness.ts).
 */
const DATABASES = 100;

const migrations = await readD1Migrations(join(import.meta.dirname, "../../migrations"));

/** One for each test file, started when the file first needs it. */
let workerd: Miniflare | undefined;
let used = 0;

afterAll(async () => {
  await workerd?.dispose();
  workerd = undefined;
});

/** The server on a D1 database of its own, empty but for the real migrations. */
export async function createContext(overrides: Overrides = {}): Promise<TestContext> {
  workerd ??= new Miniflare(convertV4MiniflareOptions({
    modules: true,
    script: "export default { fetch: () => new Response(null, { status: 404 }) }",
    // The one in wrangler.jsonc. Only the database runs in here, so a gap between them does little.
    compatibilityDate: "2026-10-01",
    d1Databases: Object.fromEntries(Array.from({ length: DATABASES }, (_, n) => [`DB_${n}`, `test-${n}`]))
  }));
  if (used === DATABASES) {
    throw new Error(`This test file needs more than ${DATABASES} databases: raise DATABASES in apps/worker/test/support/node.ts.`);
  }
  const database = await workerd.getD1Database(`DB_${used}`);
  used += 1;
  await database.batch(migrations.flatMap(({ queries }) => queries).map((query) => database.prepare(query)));
  return contextOn(database as unknown as Database, overrides);
}
