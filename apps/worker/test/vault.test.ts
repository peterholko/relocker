import {
  CORE_COLLECTIONS,
  decryptItem,
  generateCollectionKey,
  encryptItem,
  unwrapCollectionKey,
  wrapCollectionKey,
  writeProof,
  writeVerifier,
  type Collection
} from "@relocker/crypto";
import { bytesToBase64Url, randomBytes } from "@relocker/crypto/encoding";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import worker from "../src/index.js";
import { hashToken, newDeviceToken } from "../src/auth.js";

import {
  TestClient,
  beforeNextBatch,
  createContext,
  currentCode,
  errorCode,
  itemBody,
  login,
  loginPayload,
  recordBatchRows,
  setUpVault,
  useClock,
  type CollectionKeys,
  type TestContext,
  type TestVault
} from "./harness.js";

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

async function sync(client: TestClient, since = 0, query = "") {
  const response = await client.get(`/api/sync?since=${since}${query}`);
  expect(response.status).toBe(200);
  return (await response.json<any>()) as {
    keysetId: string;
    hasMore: boolean;
    cursor: number;
    items: { id: string; collection: string; rowVersion: number; changeSeq: number; ciphertext: string | null; deletedAt: string | null }[];
  };
}

describe("keyset", () => {
  it("returns the core wrapped keys to the web app, and they unwrap with muk", async () => {
    const response = await vault.browser.get("/api/keyset");
    const keyset = await response.json<any>();
    expect(keyset.version).toBe(1);
    expect(Object.keys(keyset.collections).sort()).toEqual([...CORE_COLLECTIONS].sort());
    for (const collection of CORE_COLLECTIONS) {
      const key = await unwrapCollectionKey({
        muk: vault.muk,
        keysetId: vault.keysetId,
        collection,
        wrappedKey: keyset.collections[collection].wrappedKey
      });
      expect(key).toEqual(vault.collectionKeys[collection]);
      expect(keyset.collections[collection].writeVerifier).toBe(await writeVerifier(key));
    }
  });

  it("stores nothing the server could open", async () => {
    const body = await itemBody(vault, { payload: loginPayload("Very Secret Bank") });
    await vault.browser.post("/api/items", body);
    const dump = JSON.stringify(
      await Promise.all(
        ["accounts", "keysets", "keyset_collections", "items", "audit_events"].map((table) => ctx.sql.all(`SELECT * FROM ${table}`))
      )
    );
    expect(dump).not.toContain("Very Secret Bank");
    expect(dump).not.toContain("example.com");
    expect(dump).not.toContain(bytesToBase64Url(vault.muk));
    expect(dump).not.toContain(bytesToBase64Url(vault.authKey));
    for (const collection of CORE_COLLECTIONS) {
      expect(dump).not.toContain(bytesToBase64Url(vault.collectionKeys[collection]));
    }
  });
});

describe("items and sync", () => {
  it("creates, syncs, updates and deletes an item with compare-and-swap", async () => {
    const created = await vault.browser.post("/api/items", await itemBody(vault, { payload: loginPayload("One") }));
    expect(created.status).toBe(201);
    const { id, rowVersion } = await created.json<any>();
    expect(rowVersion).toBe(1);

    let page = await sync(vault.browser);
    expect(page.items).toHaveLength(1);
    const synced = page.items[0]!;
    await expect(
      decryptItem({
        keysetId: vault.keysetId,
        collection: "logins",
        itemId: id,
        rowVersion: synced.rowVersion,
        collectionKey: vault.collectionKeys.logins,
        ciphertext: synced.ciphertext!
      })
    ).resolves.toMatchObject({ title: "One" });

    // Update: sealed for version 2, conditional on version 1.
    const update = await itemBody(vault, { id, rowVersion: 2, payload: loginPayload("Two") });
    const stale = await vault.browser.put(`/api/items/${id}`, { ...update, expectedRowVersion: 2 });
    expect(stale.status).toBe(409);
    expect(await errorCode(stale)).toBe("VERSION_CONFLICT");
    const updated = await vault.browser.put(`/api/items/${id}`, { ...update, expectedRowVersion: 1 });
    expect(updated.status).toBe(200);
    expect((await updated.json<any>()).rowVersion).toBe(2);

    page = await sync(vault.browser, page.cursor);
    expect(page.items).toHaveLength(1);
    expect(page.items[0]).toMatchObject({ id, rowVersion: 2 });
    await expect(
      decryptItem({
        keysetId: vault.keysetId,
        collection: "logins",
        itemId: id,
        rowVersion: 2,
        collectionKey: vault.collectionKeys.logins,
        ciphertext: page.items[0]!.ciphertext!
      })
    ).resolves.toMatchObject({ title: "Two" });

    // Delete leaves a tombstone with no ciphertext.
    const removed = await vault.browser.delete(`/api/items/${id}`, {
      collection: "logins",
      keysetId: vault.keysetId,
      expectedRowVersion: 2,
      writeProof: update.writeProof
    });
    expect(removed.status).toBe(200);
    page = await sync(vault.browser, page.cursor);
    expect(page.items[0]).toMatchObject({ id, rowVersion: 3, ciphertext: null, deletedAt: expect.any(String) });
    const row = (await ctx.sql.get<{ ciphertext: string | null }>("SELECT ciphertext FROM items WHERE id = ?", id))!;
    expect(row.ciphertext).toBeNull();
  });

  it("refuses a replayed old ciphertext, because the version is in its associated data", async () => {
    const first = await itemBody(vault, { payload: loginPayload("Old password") });
    await vault.browser.post("/api/items", first);
    // A server replaying version 1's ciphertext as version 2 fails decryption.
    await expect(
      decryptItem({
        keysetId: vault.keysetId,
        collection: "logins",
        itemId: first.id,
        rowVersion: 2,
        collectionKey: vault.collectionKeys.logins,
        ciphertext: first.ciphertext
      })
    ).rejects.toThrow();
  });

  it("refuses a duplicate ID, a wrong write proof, a stale keyset and unpadded ciphertext", async () => {
    const body = await itemBody(vault, {});
    expect((await vault.browser.post("/api/items", body)).status).toBe(201);
    expect(await errorCode(await vault.browser.post("/api/items", body))).toBe("ITEM_EXISTS");

    const other = await itemBody(vault, {});
    const wrongProof = await vault.browser.post("/api/items", {
      ...other,
      writeProof: bytesToBase64Url(await writeProof(vault.collectionKeys.vault))
    });
    expect(wrongProof.status).toBe(403);
    expect(await errorCode(wrongProof)).toBe("INVALID_WRITE_PROOF");

    const staleKeyset = await vault.browser.post("/api/items", { ...other, keysetId: crypto.randomUUID() });
    expect(await errorCode(staleKeyset)).toBe("KEYSET_CHANGED");

    const unpadded = await vault.browser.post("/api/items", {
      ...other,
      ciphertext: bytesToBase64Url(randomBytes(12 + 100 + 16))
    });
    expect(unpadded.status).toBe(400);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM items")).toEqual({ n: 1 });
  });

  it("never lets an update move an item to another collection", async () => {
    const body = await itemBody(vault, {});
    await vault.browser.post("/api/items", body);
    const moved = await itemBody(vault, { id: body.id, collection: "vault", rowVersion: 2, payload: {
      v: 1, type: "note", title: "x", favorite: false, archived: false
    } });
    const response = await vault.browser.put(`/api/items/${body.id}`, { ...moved, expectedRowVersion: 1 });
    expect(response.status).toBe(404);
  });

  it("needs a fresh TOTP to delete", async () => {
    const body = await itemBody(vault, {});
    await vault.browser.post("/api/items", body);
    clock.advanceMinutes(11);
    const request = { collection: "logins", keysetId: vault.keysetId, expectedRowVersion: 1, writeProof: body.writeProof };
    expect(await errorCode(await vault.browser.delete(`/api/items/${body.id}`, request))).toBe("FRESH_TOTP_REQUIRED");
    await vault.browser.post("/api/auth/reauth", { totpCode: await currentCode(vault.totpSeed) });
    expect((await vault.browser.delete(`/api/items/${body.id}`, request)).status).toBe(200);
  });

  it("pages through changes in order and reports only newer ones", async () => {
    const ids: string[] = [];
    for (let index = 0; index < 205; index += 1) {
      const body = await itemBody(vault, {});
      ids.push(body.id);
      expect((await vault.browser.post("/api/items", body)).status).toBe(201);
    }
    const first = await sync(vault.browser);
    expect(first.items).toHaveLength(200);
    expect(first.hasMore).toBe(true);
    const second = await sync(vault.browser, first.cursor);
    expect(second.items).toHaveLength(5);
    expect(second.hasMore).toBe(false);
    expect([...first.items, ...second.items].map((item) => item.id)).toEqual(ids);
    const seqs = [...first.items, ...second.items].map((item) => item.changeSeq);
    expect(seqs).toEqual([...seqs].sort((left, right) => left - right));

    const idle = await sync(vault.browser, second.cursor);
    expect(idle.items).toHaveLength(0);
    expect(idle.cursor).toBe(second.cursor);
  });

  it("reads ciphertext only for the rows a page holds, so large items can't fill the server's memory", async () => {
    // Thirty items of 400,000 characters each: twelve megabytes, more than one page's 8 MiB.
    const account = (await ctx.sql.get<{ id: string }>("SELECT id FROM accounts"))!;
    const ids: string[] = [];
    for (let index = 1; index <= 30; index += 1) {
      const id = crypto.randomUUID();
      ids.push(id);
      await ctx.sql.run(
        `INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
         VALUES (?, ?, ?, 'logins', 1, ?, ?, 'now', 'now')`,
        id, account.id, vault.keysetId, index, String.fromCharCode(65 + (index % 26)).repeat(400_000)
      );
    }
    await ctx.sql.run("UPDATE accounts SET change_seq = 30");

    // How much ciphertext each sync's database read handed to the server.
    const read = recordBatchRows(ctx, /\bFROM items\b/u);
    const first = await sync(vault.browser);
    const second = await sync(vault.browser, first.cursor);

    expect(first.items).toHaveLength(20);
    expect(first.hasMore).toBe(true);
    expect(second.items).toHaveLength(10);
    expect(second.hasMore).toBe(false);
    expect([...first.items, ...second.items].map((item) => item.id)).toEqual(ids);
    const sizes = read.map((rows) => rows.reduce((sum, row) => sum + String(row.ciphertext ?? "").length, 0));
    expect(sizes).toEqual([20 * 400_000, 10 * 400_000]);
  });

  it("leaves only a harmless gap in the counter when a write loses its compare-and-swap", async () => {
    const body = await itemBody(vault, {});
    await vault.browser.post("/api/items", body);
    const before = await sync(vault.browser);
    await vault.browser.put(`/api/items/${body.id}`, { ...(await itemBody(vault, { id: body.id, rowVersion: 2 })), expectedRowVersion: 7 });
    const after = await sync(vault.browser, before.cursor);
    expect(after.items).toHaveLength(0);
    expect(after.cursor).toBeGreaterThanOrEqual(before.cursor);
  });
});

describe("changing the master password", () => {
  /** Re-wraps every collection the test vault holds; `proofs` swaps in other keys' write proofs. */
  async function rewrap(newMuk: Uint8Array, proofs: CollectionKeys = vault.collectionKeys) {
    const collections: Record<string, { wrappedKey: string; writeProof: string }> = {};
    for (const [collection, collectionKey] of Object.entries(vault.collectionKeys) as [Collection, Uint8Array][]) {
      collections[collection] = {
        wrappedKey: await wrapCollectionKey({ muk: newMuk, keysetId: vault.keysetId, collection, collectionKey }),
        writeProof: bytesToBase64Url(await writeProof(proofs[collection]!))
      };
    }
    return collections;
  }

  /** Adds the agent collection as the Mac service would (devices.test.ts covers that route). */
  async function addAgentCollection() {
    const key = generateCollectionKey();
    await ctx.sql.run("INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier) VALUES (?, 'agent', ?, ?)", vault.keysetId,
        await wrapCollectionKey({ muk: vault.muk, keysetId: vault.keysetId, collection: "agent", collectionKey: key }),
        await writeVerifier(key));
    await ctx.sql.run("UPDATE keysets SET version = version + 1");
    vault.collectionKeys.agent = key;
  }

  async function changeBody(overrides: Record<string, unknown> = {}) {
    const { authVerifier } = await import("@relocker/crypto");
    return {
      keysetId: vault.keysetId,
      expectedVersion: 1,
      kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: bytesToBase64Url(randomBytes(16)) },
      authVerifier: await authVerifier(randomBytes(32)),
      collections: await rewrap(randomBytes(32)),
      ...overrides
    };
  }

  it("re-wraps the keys, swaps the verifier and signs other browsers out", async () => {
    clock.advanceSeconds(30);
    const otherBrowser = await login(ctx.env, vault);
    const newAuthKey = randomBytes(32);
    const newMuk = randomBytes(32);
    const { authVerifier } = await import("@relocker/crypto");
    const response = await vault.browser.put("/api/keyset", {
      keysetId: vault.keysetId,
      expectedVersion: 1,
      kdf: { algorithm: "pbkdf2-sha256", iterations: 1_000_000, salt: bytesToBase64Url(randomBytes(16)) },
      authVerifier: await authVerifier(newAuthKey),
      collections: await rewrap(newMuk)
    });
    expect(response.status).toBe(200);
    expect(await response.json<any>()).toMatchObject({ ok: true, version: 2 });
    expect(await (await otherBrowser.get("/api/session")).json<any>()).toEqual({ authenticated: false });
    expect(await (await vault.browser.get("/api/session")).json<any>()).toMatchObject({ authenticated: true });

    const keyset = await (await vault.browser.get("/api/keyset")).json<any>();
    expect(keyset.kdf.iterations).toBe(1_000_000);
    const unwrapped = await unwrapCollectionKey({
      muk: newMuk,
      keysetId: vault.keysetId,
      collection: "vault",
      wrappedKey: keyset.collections.vault.wrappedKey
    });
    expect(unwrapped).toEqual(vault.collectionKeys.vault);

    clock.advanceSeconds(30);
    const oldKey = await new TestClient(ctx.env).post("/api/auth/login", {
      authKey: bytesToBase64Url(vault.authKey),
      totpCode: await currentCode(vault.totpSeed)
    });
    expect(oldKey.status).toBe(401);
    await login(ctx.env, { ...vault, authKey: newAuthKey });
  });

  it("refuses without every collection's write proof, or with the old salt", async () => {
    const { authVerifier } = await import("@relocker/crypto");
    const keyset = await (await vault.browser.get("/api/keyset")).json<any>();
    const base = {
      keysetId: vault.keysetId,
      expectedVersion: 1,
      kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: bytesToBase64Url(randomBytes(16)) },
      authVerifier: await authVerifier(randomBytes(32))
    };
    const wrongProofs = await vault.browser.put("/api/keyset", {
      ...base,
      collections: await rewrap(randomBytes(32), { ...vault.collectionKeys, passkeys: vault.collectionKeys.logins })
    });
    expect(await errorCode(wrongProofs)).toBe("INVALID_WRITE_PROOF");
    const sameSalt = await vault.browser.put("/api/keyset", {
      ...base,
      kdf: keyset.kdf,
      collections: await rewrap(randomBytes(32))
    });
    expect(sameSalt.status).toBe(400);
  });

  it("refuses a stale keyset version and changes nothing", async () => {
    const before = await ctx.sql.get("SELECT * FROM keysets");
    const wrapped = await ctx.sql.all("SELECT * FROM keyset_collections ORDER BY collection");
    const response = await vault.browser.put("/api/keyset", await changeBody({ expectedVersion: 2 }));
    expect(response.status).toBe(409);
    expect(await errorCode(response)).toBe("KEYSET_VERSION_CONFLICT");
    expect(await ctx.sql.get("SELECT * FROM keysets")).toEqual(before);
    expect(await ctx.sql.all("SELECT * FROM keyset_collections ORDER BY collection")).toEqual(wrapped);
  });

  it("needs exactly the stored collections, so the agent key can't be left under the old password", async () => {
    const coreOnly = await rewrap(randomBytes(32));
    await addAgentCollection();
    const missing = await vault.browser.put("/api/keyset", await changeBody({ expectedVersion: 2, collections: coreOnly }));
    expect(missing.status).toBe(400);

    const all = await vault.browser.put("/api/keyset", await changeBody({ expectedVersion: 2 }));
    expect(all.status).toBe(200);
    expect(await all.json<any>()).toMatchObject({ version: 3 });
  });

  it("answers a stale version with a conflict, even when the collections changed too", async () => {
    const before = await rewrap(randomBytes(32));
    await addAgentCollection();
    const response = await vault.browser.put("/api/keyset", await changeBody({ expectedVersion: 1, collections: before }));
    expect(response.status).toBe(409);
    expect(await errorCode(response)).toBe("KEYSET_VERSION_CONFLICT");
  });

  it("records each time every key is handed over for re-wrapping", async () => {
    await vault.browser.get("/api/keyset/rewrap");
    const { events } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(events[0].event).toBe("keyset.rewrap_read");
  });

  it("refuses a collection the keyset doesn't have", async () => {
    const collections = await rewrap(randomBytes(32));
    const response = await vault.browser.put(
      "/api/keyset",
      await changeBody({ collections: { ...collections, agent: collections.logins } })
    );
    expect(response.status).toBe(400);
  });

  it("hands every key, the agent's included, to a fresh web session for re-wrapping only", async () => {
    await addAgentCollection();
    const normal = await (await vault.browser.get("/api/keyset")).json<any>();
    expect(Object.keys(normal.collections)).not.toContain("agent");

    const all = await (await vault.browser.get("/api/keyset/rewrap")).json<any>();
    expect(all.version).toBe(2);
    expect(Object.keys(all.collections).sort()).toEqual(["agent", "logins", "passkeys", "vault"]);
    const agentKey = await unwrapCollectionKey({
      muk: vault.muk,
      keysetId: vault.keysetId,
      collection: "agent",
      wrappedKey: all.collections.agent.wrappedKey
    });
    expect(agentKey).toEqual(vault.collectionKeys.agent);

    clock.advanceMinutes(11);
    expect(await errorCode(await vault.browser.get("/api/keyset/rewrap"))).toBe("FRESH_TOTP_REQUIRED");
  });

  it("doesn't let the web app add a collection", async () => {
    const response = await vault.browser.post("/api/keyset/collections", {
      keysetId: vault.keysetId,
      expectedVersion: 1,
      collection: "agent",
      wrappedKey: bytesToBase64Url(randomBytes(60)),
      writeVerifier: bytesToBase64Url(randomBytes(32))
    });
    expect(await errorCode(response)).toBe("COLLECTION_NOT_ALLOWED");
  });

  it("needs a fresh TOTP", async () => {
    clock.advanceMinutes(11);
    const response = await vault.browser.put("/api/keyset", {});
    expect(await errorCode(response)).toBe("FRESH_TOTP_REQUIRED");
  });
});

describe("item encryption helpers used by the tests", () => {
  it("produce ciphertexts the server accepts for every collection", async () => {
    for (const [collection, payload] of [
      ["logins", loginPayload("x")],
      ["passkeys", {
        v: 1, type: "passkey", title: "p", favorite: false, archived: false, rpId: "example.com",
        credentialId: "AA", userHandle: "AQ", userName: "u", userDisplayName: "U", publicKeyCose: "Ag",
        privateKeyPkcs8: "Aw", algorithm: "ES256"
      }],
      ["vault", { v: 1, type: "api_key", title: "k", favorite: false, archived: false, service: "s", secretValue: "v" }]
    ] as const) {
      const id = crypto.randomUUID();
      const response = await vault.browser.post("/api/items", {
        id,
        keysetId: vault.keysetId,
        collection,
        ciphertext: await encryptItem({
          keysetId: vault.keysetId,
          collection,
          itemId: id,
          rowVersion: 1,
          collectionKey: vault.collectionKeys[collection],
          payload
        }),
        writeProof: bytesToBase64Url(await writeProof(vault.collectionKeys[collection]))
      });
      expect(response.status).toBe(201);
    }
  });
});

describe("mutating SQL rechecks live actor state", () => {
  async function insertDevice(clientType: "ios" | "agent"): Promise<{ id: string; token: string; client: TestClient }> {
    const id = crypto.randomUUID();
    const token = newDeviceToken();
    const now = new Date().toISOString();
    const expires = new Date(Date.now() + 86_400_000).toISOString();
    const account = (await ctx.sql.get<{ id: string }>("SELECT id FROM accounts LIMIT 1"))!;
    await ctx.sql.run(`INSERT INTO devices (id, account_id, token_hash, client_type, label, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`, id, account.id, await hashToken(token), clientType, `test-${clientType}`, now, expires);
    const client = new TestClient(ctx.env);
    return { id, token, client };
  }

  it("refuses item create, update and delete if the web session signs out before the write commits", async () => {
    const existingId = crypto.randomUUID();
    const created = await vault.browser.post(
      "/api/items",
      await itemBody(vault, { id: existingId, collection: "logins", rowVersion: 1, payload: loginPayload("initial") })
    );
    expect(created.status).toBe(201);

    // Create raced by sign-out
    const newId = crypto.randomUUID();
    const createPayload = await itemBody(vault, { id: newId, collection: "logins", rowVersion: 1, payload: loginPayload("raced") });
    beforeNextBatch(ctx, () =>
      ctx.sql.run("UPDATE web_sessions SET revoked_at = ?", new Date().toISOString())
    );
    const createRes = await vault.browser.post("/api/items", createPayload);
    expect(createRes.status).toBe(401);
    expect(await errorCode(createRes)).toBe("AUTH_REQUIRED");
    expect(await ctx.sql.get("SELECT id FROM items WHERE id = ?", newId)).toBeNull();

    // Fresh sign-in, then update raced by sign-out
    clock.advanceSeconds(31);
    const second = await login(ctx.env, vault);
    const updatePayload = await itemBody(vault, { id: existingId, collection: "logins", rowVersion: 2, payload: loginPayload("changed") });
    beforeNextBatch(ctx, () =>
      ctx.sql.run("UPDATE web_sessions SET revoked_at = ?", new Date().toISOString())
    );
    const updateRes = await second.put(`/api/items/${existingId}`, { ...updatePayload, expectedRowVersion: 1 });
    expect(updateRes.status).toBe(401);
    expect(await errorCode(updateRes)).toBe("AUTH_REQUIRED");
    expect((await ctx.sql.get<{ row_version: number }>("SELECT row_version FROM items WHERE id = ?", existingId))!.row_version).toBe(1);

    // Fresh sign-in, then delete raced by sign-out
    clock.advanceSeconds(31);
    const third = await login(ctx.env, vault);
    beforeNextBatch(ctx, () =>
      ctx.sql.run("UPDATE web_sessions SET revoked_at = ?", new Date().toISOString())
    );
    const deleteRes = await third.delete(`/api/items/${existingId}`, {
      collection: "logins",
      keysetId: vault.keysetId,
      expectedRowVersion: 1,
      writeProof: bytesToBase64Url(await writeProof(vault.collectionKeys.logins))
    });
    expect(deleteRes.status).toBe(401);
    expect(await errorCode(deleteRes)).toBe("AUTH_REQUIRED");
    expect((await ctx.sql.get<{ deleted_at: string | null }>("SELECT deleted_at FROM items WHERE id = ?", existingId))!.deleted_at).toBeNull();
  });

  it("refuses item delete if the web session's fresh TOTP window expires before commit", async () => {
    const id = crypto.randomUUID();
    const created = await vault.browser.post(
      "/api/items",
      await itemBody(vault, { id, collection: "logins", rowVersion: 1, payload: loginPayload("fresh-delete") })
    );
    expect(created.status).toBe(201);

    beforeNextBatch(ctx, () =>
      ctx.sql.run("UPDATE web_sessions SET totp_verified_at = ?", new Date(Date.now() - 15 * 60_000).toISOString())
    );
    const res = await vault.browser.delete(`/api/items/${id}`, {
      collection: "logins",
      keysetId: vault.keysetId,
      expectedRowVersion: 1,
      writeProof: bytesToBase64Url(await writeProof(vault.collectionKeys.logins))
    });
    expect(res.status).toBe(403);
    expect(await errorCode(res)).toBe("FRESH_TOTP_REQUIRED");
    expect((await ctx.sql.get<{ deleted_at: string | null }>("SELECT deleted_at FROM items WHERE id = ?", id))!.deleted_at).toBeNull();
  });

  it("refuses item create, update and delete if a device is revoked before commit", async () => {
    // Enable agent collection so an agent device can test create, update, and delete.
    const agentKey = generateCollectionKey();
    const agent = await insertDevice("agent");
    await ctx.sql.run("INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier) VALUES (?, 'agent', ?, ?)", vault.keysetId,
        await wrapCollectionKey({ muk: vault.muk, keysetId: vault.keysetId, collection: "agent", collectionKey: agentKey }),
        await writeVerifier(agentKey));
    const agentProof = bytesToBase64Url(await writeProof(agentKey));

    const sshPayload = (title: string) => ({
      v: 1 as const,
      type: "ssh_key" as const,
      title,
      favorite: false,
      archived: false,
      algorithm: "ecdsa-p384" as const,
      role: "agent" as const,
      storage: "secure_enclave" as const,
      deviceId: agent.id,
      seKeyHandle: "AAAA",
      publicKey: "ecdsa-sha2-nistp384 AAAA",
      fingerprint: `SHA256:${"A".repeat(43)}`,
      purposes: ["git_signing" as const],
      hosts: [],
      allowForwarding: false
    });

    // Seed one item while the agent is live.
    const existingId = crypto.randomUUID();
    const seedRes = await agent.client.post(
      "/api/items",
      {
        id: existingId,
        keysetId: vault.keysetId,
        collection: "agent",
        ciphertext: await encryptItem({
          keysetId: vault.keysetId,
          collection: "agent",
          itemId: existingId,
          rowVersion: 1,
          collectionKey: agentKey,
          payload: sshPayload("seed")
        }),
        writeProof: agentProof
      },
      { bearer: agent.token }
    );
    expect(seedRes.status).toBe(201);

    // Revoked before create commits
    const ios = await insertDevice("ios");
    const racedCreateId = crypto.randomUUID();
    const createBody = await itemBody(vault, { id: racedCreateId, collection: "logins", rowVersion: 1, payload: loginPayload("raced-ios") });
    beforeNextBatch(ctx, () =>
      ctx.sql.run("UPDATE devices SET revoked_at = ? WHERE id = ?", new Date().toISOString(), ios.id)
    );
    const iosCreate = await ios.client.post("/api/items", createBody, { bearer: ios.token });
    expect(iosCreate.status).toBe(401);
    expect(await errorCode(iosCreate)).toBe("DEVICE_REVOKED");
    expect(await ctx.sql.get("SELECT id FROM items WHERE id = ?", racedCreateId)).toBeNull();

    // Revoked before update commits
    const secondIos = await insertDevice("ios");
    const loginId = crypto.randomUUID();
    expect((await vault.browser.post("/api/items", await itemBody(vault, { id: loginId, collection: "logins", rowVersion: 1, payload: loginPayload("v1") }))).status).toBe(201);
    const updateBody = await itemBody(vault, { id: loginId, collection: "logins", rowVersion: 2, payload: loginPayload("v2") });
    beforeNextBatch(ctx, () =>
      ctx.sql.run("UPDATE devices SET revoked_at = ? WHERE id = ?", new Date().toISOString(), secondIos.id)
    );
    const iosUpdate = await secondIos.client.put(`/api/items/${loginId}`, { ...updateBody, expectedRowVersion: 1 }, { bearer: secondIos.token });
    expect(iosUpdate.status).toBe(401);
    expect(await errorCode(iosUpdate)).toBe("DEVICE_REVOKED");
    expect((await ctx.sql.get<{ row_version: number }>("SELECT row_version FROM items WHERE id = ?", loginId))!.row_version).toBe(1);

    // Revoked before delete commits
    beforeNextBatch(ctx, () =>
      ctx.sql.run("UPDATE devices SET revoked_at = ? WHERE id = ?", new Date().toISOString(), agent.id)
    );
    const agentDelete = await agent.client.delete(
      `/api/items/${existingId}`,
      {
        collection: "agent",
        keysetId: vault.keysetId,
        expectedRowVersion: 1,
        writeProof: agentProof
      },
      { bearer: agent.token }
    );
    expect(agentDelete.status).toBe(401);
    expect(await errorCode(agentDelete)).toBe("DEVICE_REVOKED");
    expect((await ctx.sql.get<{ deleted_at: string | null }>("SELECT deleted_at FROM items WHERE id = ?", existingId))!.deleted_at).toBeNull();
  });
});

describe("scheduled housekeeping", () => {
  it("prunes audit events older than 90 days without a web sign-in", async () => {
    const account = (await ctx.sql.get<{ id: string }>("SELECT id FROM accounts LIMIT 1"))!;
    const oldId = crypto.randomUUID();
    const recentId = crypto.randomUUID();
    const ninetyOneDaysAgo = new Date(Date.now() - 91 * 86_400_000).toISOString();
    const tenDaysAgo = new Date(Date.now() - 10 * 86_400_000).toISOString();
    await ctx.sql.run(`INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
         VALUES (?, ?, 'item.created', 'system', NULL, NULL, NULL, ?)`, oldId, account.id, ninetyOneDaysAgo);
    await ctx.sql.run(`INSERT INTO audit_events (id, account_id, event, actor_type, actor_id, client_type, item_id, created_at)
         VALUES (?, ?, 'item.created', 'system', NULL, NULL, NULL, ?)`, recentId, account.id, tenDaysAgo);

    await worker.scheduled({ scheduledTime: Date.now(), cron: "17 3 * * *" }, ctx.env);

    expect(await ctx.sql.get("SELECT id FROM audit_events WHERE id = ?", oldId)).toBeNull();
    expect(await ctx.sql.get("SELECT id FROM audit_events WHERE id = ?", recentId)).toEqual({ id: recentId });
  });
});
