import { generateCollectionKey, wrapCollectionKey, writeVerifier } from "@relocker/crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { createContext, errorCode, itemBody, setUpVault, useClock, type TestContext, type TestVault } from "./harness.js";

let clock: ReturnType<typeof useClock>;
let ctx: TestContext;
let vault: TestVault;

beforeEach(async () => {
  clock = useClock();
  ctx = await createContext();
  vault = await setUpVault(ctx.env);
});

afterEach(() => {
  vi.useRealTimers();
});

describe("backups", () => {
  it("hand a fresh web session every wrapped key and every live item, the agent's included", async () => {
    const kept = await itemBody(vault, {});
    await vault.browser.post("/api/items", kept);
    const removed = await itemBody(vault, {});
    await vault.browser.post("/api/items", removed);
    await vault.browser.delete(`/api/items/${removed.id}`, {
      collection: "logins",
      keysetId: vault.keysetId,
      expectedRowVersion: 1,
      writeProof: removed.writeProof
    });
    const agentKey = generateCollectionKey();
    await ctx.sql.run("INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier) VALUES (?, 'agent', ?, ?)", vault.keysetId, await wrapCollectionKey({ muk: vault.muk, keysetId: vault.keysetId, collection: "agent", collectionKey: agentKey }), await writeVerifier(agentKey));
    vault.collectionKeys.agent = agentKey;
    const agentItem = await itemBody(vault, {
      collection: "agent",
      payload: { v: 1, type: "github_app", title: "App", favorite: false, archived: false, appId: "1", installationId: "2", privateKeyPem: "PEM", repositories: ["owner/repo"], permissions: { contents: "write" } }
    });
    await ctx.sql.run(`INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
         SELECT ?, id, ?, 'agent', 1, 99, ?, '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z' FROM accounts`, agentItem.id, vault.keysetId, agentItem.ciphertext);

    const response = await vault.browser.get("/api/backup");
    expect(response.status).toBe(200);
    const backup = await response.json<any>();
    expect(backup.keysetId).toBe(vault.keysetId);
    expect(Object.keys(backup.collections).sort()).toEqual(["agent", "logins", "passkeys", "vault"]);
    expect(backup.items.map((item: { id: string }) => item.id).sort()).toEqual([kept.id, agentItem.id].sort());
    expect(backup.items.find((item: { id: string }) => item.id === kept.id)).toMatchObject({ collection: "logins", rowVersion: 1, ciphertext: kept.ciphertext });
    const { events } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(events[0].event).toBe("vault.backed_up");
  });

  it("need a fresh authenticator code and a web session", async () => {
    clock.advanceMinutes(11);
    expect(await errorCode(await vault.browser.get("/api/backup"))).toBe("FRESH_TOTP_REQUIRED");
    expect(await errorCode(await vault.browser.post("/api/export", { format: "json" }))).toBe("FRESH_TOTP_REQUIRED");
  });

  it("rejects a vault over the bounded response size without loading or auditing it", async () => {
    // One character over 16 MiB, in rows of at most 1 MiB: D1 takes no row over 2 MB.
    for (const [index, length] of [...Array<number>(16).fill(1024 * 1024), 1].entries()) {
      await ctx.sql.run(
        `INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
         SELECT ?, id, ?, 'logins', 1, ?, ?, ?, ? FROM accounts`,
        crypto.randomUUID(), vault.keysetId, index + 1, "A".repeat(length), new Date().toISOString(), new Date().toISOString()
      );
    }
    const response = await vault.browser.get("/api/backup");
    expect(response.status).toBe(413);
    const { error } = await response.json<any>();
    expect(error.code).toBe("BACKUP_TOO_LARGE");
    expect(error.message).toContain("17 items of at most 10000");
    const status = await (await vault.browser.get("/api/backup/status")).json<any>();
    expect(status.bytes).toBeGreaterThan(status.limits.bytes);
    expect(status).toMatchObject({ items: 17, counts: { logins: 17 }, preparedAt: null });
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM audit_events WHERE event = 'vault.backed_up'")).toEqual({ n: 0 });
  });

  it("count live items and tell a download handed out from a file read back", async () => {
    const status = async () => (await vault.browser.get("/api/backup/status")).json<any>();
    expect(await status()).toMatchObject({ keysetId: vault.keysetId, counts: {}, items: 0, bytes: 0, preparedAt: null, verifiedAt: null });
    const kept = await itemBody(vault, {});
    await vault.browser.post("/api/items", kept);
    const removed = await itemBody(vault, {});
    await vault.browser.post("/api/items", removed);
    await vault.browser.delete(`/api/items/${removed.id}`, {
      collection: "logins",
      keysetId: vault.keysetId,
      expectedRowVersion: 1,
      writeProof: removed.writeProof
    });
    expect(await status()).toMatchObject({ counts: { logins: 1 }, items: 1, bytes: kept.ciphertext.length });

    expect((await vault.browser.get("/api/backup")).status).toBe(200);
    const prepared = await status();
    expect(prepared.preparedAt).not.toBeNull();
    expect(prepared.verifiedAt).toBeNull();

    // Only a backup of the keys the vault has now counts.
    expect(await errorCode(await vault.browser.post("/api/backup/verified", { keysetId: crypto.randomUUID() }))).toBe("KEYSET_CHANGED");
    expect((await status()).verifiedAt).toBeNull();
    clock.advanceMinutes(1);
    expect((await vault.browser.post("/api/backup/verified", { keysetId: vault.keysetId })).status).toBe(201);
    const verified = await status();
    expect(Date.parse(verified.verifiedAt)).toBeGreaterThan(Date.parse(verified.preparedAt));
    const { events } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(events[0].event).toBe("vault.backup_verified");

    // A session left signed in can't say a backup was checked, without a code.
    clock.advanceMinutes(11);
    expect(await errorCode(await vault.browser.post("/api/backup/verified", { keysetId: vault.keysetId }))).toBe("FRESH_TOTP_REQUIRED");
    expect((await status()).verifiedAt).toBe(verified.verifiedAt);
  });

  it("tell their status to a signed-in browser only", async () => {
    const stranger = await ctx.sql.run("UPDATE web_sessions SET revoked_at = created_at");
    expect(stranger).toBeGreaterThan(0);
    expect((await vault.browser.get("/api/backup/status")).status).toBe(401);
    expect((await vault.browser.post("/api/backup/verified", { keysetId: vault.keysetId })).status).toBe(401);
  });

  it("record an unencrypted export, in JSON or CSV only", async () => {
    expect((await vault.browser.post("/api/export", { format: "xml" })).status).toBe(400);
    expect((await vault.browser.post("/api/export", { format: "csv" })).status).toBe(200);
    const { events } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(events[0].event).toBe("vault.exported");
  });
});
