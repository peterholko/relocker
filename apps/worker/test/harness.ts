import { applyD1Migrations, type D1Migration } from "cloudflare:test";
import { env } from "cloudflare:workers";

import { contextOn, type Overrides, type TestContext } from "./support/helpers.js";

export * from "./support/helpers.js";

/** What vitest.config.ts adds to the bindings in wrangler.jsonc. */
interface TestBindings {
  MIGRATIONS: D1Migration[];
  [database: `TEST_DB_${number}`]: D1Database;
}

let used = 0;

/**
 * The server on a D1 database of its own, empty but for the real migrations. Each test file has a
 * supply of databases to itself (vitest.config.ts), so no test sees another's rows.
 */
export async function createContext(overrides: Overrides = {}): Promise<TestContext> {
  const bindings = env as unknown as TestBindings;
  const database = bindings[`TEST_DB_${used}`];
  if (!database) {
    throw new Error(`This test file needs more than ${used} databases: raise DATABASES in vitest.config.ts.`);
  }
  used += 1;
  await applyD1Migrations(database, bindings.MIGRATIONS);
  return contextOn(database, overrides);
}

/** The statements of one of the real migrations. */
export function migration(name: string): string[] {
  const found = (env as unknown as TestBindings).MIGRATIONS.find((one) => one.name === name);
  if (!found) {
    throw new Error(`There is no migration ${name}.`);
  }
  return found.queries;
}
