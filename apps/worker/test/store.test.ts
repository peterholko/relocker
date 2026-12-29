import { beforeEach, describe, expect, it } from "vitest";

import type { Database } from "../src/store.js";
import { createContext, type TestContext } from "./harness.js";

/** What src/store.ts says the server relies on, checked on D1 itself. */
describe("what the server relies on from D1", () => {
  let ctx: TestContext;
  let db: Database;
  const add = (bucket: string) =>
    db.prepare("INSERT INTO auth_throttle (bucket, failures, expires_at) VALUES (?, 1, '2030-01-01T00:00:00.000Z')").bind(bucket);
  const buckets = async () => (await ctx.sql.all<{ bucket: string }>("SELECT bucket FROM auth_throttle ORDER BY bucket")).map((row) => row.bucket);

  beforeEach(async () => {
    ctx = await createContext();
    db = ctx.env.DB;
  });

  it("does all of a batch or none of it, and each statement sees the ones before it", async () => {
    await expect(db.batch([add("a"), add("b"), add("a")])).rejects.toThrow(/UNIQUE/u);
    expect(await buckets()).toEqual([]);
    const [, , counted] = await db.batch([add("a"), add("b"), db.prepare("SELECT COUNT(*) AS n FROM auth_throttle")]);
    expect(counted!.results).toEqual([{ n: 2 }]);
  });

  it("counts the rows a write changed, with and without RETURNING", async () => {
    await db.batch([add("a"), add("b"), add("c")]);
    const change = (sql: string, ...values: unknown[]) => db.prepare(sql).bind(...values).run();
    expect((await change("UPDATE auth_throttle SET failures = 2 WHERE bucket IN (?, ?)", "a", "b")).meta.changes).toBe(2);
    expect((await change("UPDATE auth_throttle SET failures = 3 WHERE bucket = ?", "nothing")).meta.changes).toBe(0);
    const returned = await change("UPDATE auth_throttle SET failures = 4 WHERE bucket != ? RETURNING bucket", "a");
    expect([returned.meta.changes, returned.results.length]).toEqual([2, 2]);
    expect((await change("DELETE FROM auth_throttle WHERE bucket = ? RETURNING bucket", "nothing")).meta.changes).toBe(0);
  });

  it("refuses a row that points at nothing", async () => {
    const orphan = db.prepare("INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier) VALUES (?, 'logins', 'x', 'x')");
    await expect(orphan.bind(crypto.randomUUID()).run()).rejects.toThrow(/FOREIGN KEY/u);
  });
});
