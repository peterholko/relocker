import {
  DEFAULT_KDF_ITERATIONS,
  backupKdf,
  deriveAccountKeys,
  formatSecretKey,
  generateCollectionKey,
  generatePassphrase,
  generateSecretKey,
  openBackup,
  sealBackup,
  unwrapCollectionKey,
  wrapCollectionKey,
  writeVerifier,
  type ItemPayload,
  type LoginPayload
} from "@relocker/crypto";
import { base64UrlToBytes, bytesToBase64Url, randomBytes, timingSafeEqual, utf8 } from "@relocker/crypto/encoding";
import { aesGcmSeal, hkdfSha256 } from "@relocker/crypto/primitives";
import { totpCode, totpStep } from "@relocker/crypto/totp";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// Not exported by the package: used only to seal items the way older versions could.
import { deriveItemKey, encodeItemPlaintext, itemAad } from "../../../packages/crypto/src/items.js";
import { app } from "../../worker/src/index.js";
import { ORIGIN, SETUP_TOKEN, createContext, useClock, type TestContext } from "../../worker/test/support/node.js";
import { Api, isApiError, type Fetcher } from "../src/lib/api.js";
import { openBackupFile, wipeBackupKeys } from "../src/lib/backup.js";
import { AgentKeyError, VaultClient, VaultLockedError, WrongCredentialsError } from "../src/lib/vault-client.js";

/** A fetch that behaves like one browser tab on the vault's origin: same-origin cookies, Origin header. */
function browser(
  ctx: TestContext,
  beforeRequest?: (method: string, path: string) => unknown,
  afterResponse?: (method: string, path: string) => void | Promise<void>
): VaultClient {
  const cookies = new Map<string, string>();
  const fetcher: Fetcher = async (url, init) => {
    await beforeRequest?.(init.method ?? "GET", new URL(url, ORIGIN).pathname);
    try {
      return await send(url, init);
    } finally {
      await afterResponse?.(init.method ?? "GET", new URL(url, ORIGIN).pathname);
    }
  };
  const send: Fetcher = async (url, init) => {
    const headers = new Headers(init.headers);
    headers.set("origin", ORIGIN);
    if (cookies.size > 0) {
      headers.set("cookie", [...cookies].map(([name, value]) => `${name}=${value}`).join("; "));
    }
    const response = await app.request(new URL(url, ORIGIN).toString(), { ...init, headers }, ctx.env);
    for (const cookie of (response.headers as unknown as { getSetCookie(): string[] }).getSetCookie()) {
      const [pair] = cookie.split(";");
      const [name, ...value] = pair!.split("=");
      if (value.join("=") === "" || /max-age=0/iu.test(cookie)) {
        cookies.delete(name!);
      } else {
        cookies.set(name!, value.join("="));
      }
    }
    return response;
  };
  return new VaultClient(new Api(fetcher));
}

const MIN_ITERATIONS = 600_000;

let clock: ReturnType<typeof useClock>;
let ctx: TestContext;
let owner: VaultClient;
let masterPassword: string;
let secretKey: Uint8Array;
let totpSeed: Uint8Array;

const code = (offset = 0) => totpCode(totpSeed, totpStep(Date.now()) + offset);

function login(title: string): LoginPayload {
  return {
    v: 1,
    type: "login",
    title,
    favorite: false,
    archived: false,
    hosts: [{ host: "example.com", match: "domain" }],
    username: "owner@example.com",
    password: "correct-horse-battery-staple"
  };
}

function titles(client: VaultClient): string[] {
  const snapshot = client.getSnapshot();
  return snapshot.status === "unlocked" ? snapshot.items.map((item) => item.payload?.title ?? "?").sort() : [];
}

beforeEach(async () => {
  clock = useClock();
  ctx = await createContext();
  owner = browser(ctx);
  masterPassword = generatePassphrase();
  secretKey = generateSecretKey();
  totpSeed = randomBytes(20);
  await owner.setup({
    setupToken: SETUP_TOKEN,
    masterPassword,
    secretKey,
    totpSeed,
    totpCode: await code(),
    iterations: MIN_ITERATIONS
  });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("the web vault client", () => {
  it("stores every item type, locks, and unlocks with the master password alone", async () => {
    const payloads: ItemPayload[] = [
      login("Bank"),
      { v: 1, type: "api_key", title: "Cloudflare", favorite: true, archived: false, service: "cf", secretValue: "s3cret" },
      { v: 1, type: "certificate", title: "TLS", favorite: false, archived: false, certificatePem: "-----BEGIN CERTIFICATE-----" },
      { v: 1, type: "note", title: "Note", favorite: false, archived: false, notes: "hello" }
    ];
    for (const payload of payloads) {
      await owner.createItem(payload);
    }
    expect(titles(owner)).toEqual(["Bank", "Cloudflare", "Note", "TLS"]);

    owner.lock();
    expect(owner.getSnapshot()).toEqual({ status: "locked" });
    await owner.unlock({ masterPassword });
    expect(titles(owner)).toEqual(["Bank", "Cloudflare", "Note", "TLS"]);
  });

  it("refuses a wrong master password and stays locked", async () => {
    owner.lock();
    await expect(owner.unlock({ masterPassword: `${masterPassword} extra` })).rejects.toBeInstanceOf(WrongCredentialsError);
    await expect(owner.unlock({ masterPassword, secretKey: generateSecretKey() })).rejects.toBeInstanceOf(WrongCredentialsError);
    expect(owner.getSnapshot().status).toBe("locked");
  });

  it("locks immediately on sign-out even while cleanup is stalled", async () => {
    let release!: () => void;
    const stalled = new Promise<void>((resolve) => { release = resolve; });
    owner.beforeSignOut(() => stalled);
    const pending = owner.signOut();
    expect(owner.getSnapshot().status).toBe("locked");
    expect(owner.hasSecretKey()).toBe(false);
    await pending;
    release();
  });

  it("reports a failed server logout while keeping this tab locked", async () => {
    const client = browser(ctx, (method, path) => {
      if (method === "POST" && path === "/api/auth/logout") throw new TypeError("Network unavailable");
    });
    clock.advanceSeconds(30);
    await client.login({ masterPassword, secretKey, totpCode: await code(1) });
    await expect(client.signOut()).rejects.toThrow("Network unavailable");
    expect(client.getSnapshot().status).toBe("locked");
    expect(client.hasSecretKey()).toBe(false);
  });

  it("does not reopen after a lock arrives during an unlock request", async () => {
    let hold = false;
    let release!: () => void;
    let reached!: () => void;
    const stalled = new Promise<void>((resolve) => { release = resolve; });
    const intercepted = new Promise<void>((resolve) => { reached = resolve; });
    const client = browser(ctx, undefined, async (method, path) => {
      if (hold && method === "GET" && path === "/api/keyset") {
        reached();
        await stalled;
      }
    });
    clock.advanceSeconds(30);
    await client.login({ masterPassword, secretKey, totpCode: await code(1) });
    client.lock();
    hold = true;
    const pending = client.unlock({ masterPassword });
    await intercepted;
    client.lock();
    release();
    await expect(pending).rejects.toBeInstanceOf(VaultLockedError);
    expect(client.getSnapshot().status).toBe("locked");
  });

  it("signs a second browser in with the master password, Secret Key and a TOTP code", async () => {
    await owner.createItem(login("Shared"));
    const laptop = browser(ctx);
    await expect(
      laptop.login({ masterPassword: `${masterPassword}x`, secretKey, totpCode: await code(1) })
    ).rejects.toSatisfy((error) => isApiError(error, "INVALID_CREDENTIALS"));
    await laptop.login({ masterPassword, secretKey, totpCode: await code(1) });
    expect(titles(laptop)).toEqual(["Shared"]);
  });

  it("refuses a stale edit and shows the newer version after syncing", async () => {
    const item = await owner.createItem(login("v1"));
    const laptop = browser(ctx);
    await laptop.login({ masterPassword, secretKey, totpCode: await code(1) });

    await owner.updateItem(item.id, login("from owner"));
    await expect(laptop.updateItem(item.id, login("from laptop"))).rejects.toSatisfy((error) =>
      isApiError(error, "VERSION_CONFLICT")
    );
    expect(titles(laptop)).toEqual(["from owner"]);
    await laptop.updateItem(item.id, login("from laptop"));
    await owner.sync();
    expect(titles(owner)).toEqual(["from laptop"]);
  });

  it("deletes with a fresh TOTP and the delete reaches other browsers", async () => {
    const item = await owner.createItem(login("Doomed"));
    const laptop = browser(ctx);
    await laptop.login({ masterPassword, secretKey, totpCode: await code(1) });
    clock.advanceMinutes(11);
    await expect(owner.deleteItem(item.id)).rejects.toSatisfy((error) => isApiError(error, "FRESH_TOTP_REQUIRED"));
    await owner.reauth(await code());
    await owner.deleteItem(item.id);
    await laptop.sync();
    expect(titles(laptop)).toEqual([]);
  });

  it("ignores a replayed older ciphertext and warns", async () => {
    const item = await owner.createItem(login("Old password"));
    const old = (await ctx.sql.get<{ ciphertext: string }>("SELECT ciphertext FROM items WHERE id = ?", item.id))!;
    await owner.updateItem(item.id, login("New password"));
    await owner.sync();

    // A malicious server serves version 1 again as the newest change.
    await ctx.sql.run("UPDATE items SET ciphertext = ?, row_version = 1, change_seq = change_seq + 100 WHERE id = ?", old.ciphertext, item.id);
    await ctx.sql.run("UPDATE accounts SET change_seq = change_seq + 100");
    await owner.sync();
    expect(titles(owner)).toEqual(["New password"]);
    const snapshot = owner.getSnapshot();
    expect(snapshot.status === "unlocked" && snapshot.warnings.join(" ")).toMatch(/older copy/u);
  });

  it("can't be fooled into accepting the old ciphertext under the new version number", async () => {
    const item = await owner.createItem(login("Old password"));
    const old = (await ctx.sql.get<{ ciphertext: string }>("SELECT ciphertext FROM items WHERE id = ?", item.id))!;
    await owner.updateItem(item.id, login("New password"));
    await ctx.sql.run("UPDATE items SET ciphertext = ?, row_version = 3, change_seq = change_seq + 100 WHERE id = ?", old.ciphertext, item.id);
    await ctx.sql.run("UPDATE accounts SET change_seq = change_seq + 100");
    await owner.sync();
    const snapshot = owner.getSnapshot();
    const shown = snapshot.status === "unlocked" ? snapshot.items.find((entry) => entry.id === item.id) : undefined;
    expect(shown?.payload?.title).toBe("New password");
    expect(shown?.rowVersion).toBe(2);
    expect(snapshot.status === "unlocked" && snapshot.warnings.join(" ")).toMatch(/doesn't decrypt/u);
  });

  it("notices a server whose change counter went backwards", async () => {
    await owner.createItem(login("One"));
    await owner.sync();
    await ctx.sql.run("UPDATE accounts SET change_seq = 0");
    await owner.sync();
    const snapshot = owner.getSnapshot();
    expect(snapshot.status === "unlocked" && snapshot.warnings.join(" ")).toMatch(/went backwards/u);
  });

  it("changes the master password and Secret Key without re-encrypting items", async () => {
    await owner.createItem(login("Kept"));
    const newPassword = generatePassphrase();
    const newSecretKey = generateSecretKey();
    await expect(
      owner.changeCredentials({ currentPassword: "wrong wrong wrong wrong wrong", newPassword })
    ).rejects.toBeInstanceOf(WrongCredentialsError);
    await owner.changeCredentials({ currentPassword: masterPassword, newPassword, newSecretKey, iterations: MIN_ITERATIONS });

    owner.lock();
    await expect(owner.unlock({ masterPassword })).rejects.toBeInstanceOf(WrongCredentialsError);
    await owner.unlock({ masterPassword: newPassword });
    expect(titles(owner)).toEqual(["Kept"]);

    const laptop = browser(ctx);
    await expect(
      laptop.login({ masterPassword: newPassword, secretKey, totpCode: await code(1) })
    ).rejects.toSatisfy((error) => isApiError(error, "INVALID_CREDENTIALS"));
    clock.advanceSeconds(30);
    await laptop.login({ masterPassword: newPassword, secretKey: newSecretKey, totpCode: await code(1) });
    expect(titles(laptop)).toEqual(["Kept"]);
  });

  it("creates only the core collections at setup", async () => {
    const rows = await ctx.sql.all<{ collection: string }>("SELECT collection FROM keyset_collections ORDER BY collection");
    expect(rows.map((row) => row.collection)).toEqual(["logins", "passkeys", "vault"]);
  });

  /** Adds the agent collection as the Mac service would, wrapped under the current credentials. */
  async function addAgentCollection(): Promise<{ keysetId: string; key: Uint8Array }> {
    const keyset = (await ctx.sql.get<{
      id: string;
      kdf_algorithm: "pbkdf2-sha256";
      kdf_iterations: number;
      kdf_salt: string;
    }>("SELECT id, kdf_algorithm, kdf_iterations, kdf_salt FROM keysets"))!;
    const { muk } = await deriveAccountKeys({
      masterPassword,
      secretKey,
      keysetId: keyset.id,
      kdf: { algorithm: keyset.kdf_algorithm, iterations: keyset.kdf_iterations, salt: base64UrlToBytes(keyset.kdf_salt) }
    });
    const key = generateCollectionKey();
    const wrappedKey = await wrapCollectionKey({ muk, keysetId: keyset.id, collection: "agent", collectionKey: key });
    await ctx.sql.run("INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier) VALUES (?, 'agent', ?, ?)", keyset.id, wrappedKey, await writeVerifier(key));
    await ctx.sql.run("UPDATE keysets SET version = version + 1");
    return { keysetId: keyset.id, key };
  }

  it("re-wraps the agent collection it never otherwise sees when the credentials change", async () => {
    const agent = await addAgentCollection();
    owner.lock();
    await owner.unlock({ masterPassword });
    const newPassword = generatePassphrase();
    await owner.changeCredentials({ currentPassword: masterPassword, newPassword, iterations: MIN_ITERATIONS });

    const keyset = (await ctx.sql.get<{
      kdf_algorithm: "pbkdf2-sha256";
      kdf_iterations: number;
      kdf_salt: string;
      version: number;
    }>("SELECT kdf_algorithm, kdf_iterations, kdf_salt, version FROM keysets"))!;
    expect(keyset.version).toBe(3);
    const { muk } = await deriveAccountKeys({
      masterPassword: newPassword,
      secretKey,
      keysetId: agent.keysetId,
      kdf: { algorithm: keyset.kdf_algorithm, iterations: keyset.kdf_iterations, salt: base64UrlToBytes(keyset.kdf_salt) }
    });
    const row = (await ctx.sql.get<{
      wrapped_key: string;
    }>("SELECT wrapped_key FROM keyset_collections WHERE collection = 'agent'"))!;
    const reopened = await unwrapCollectionKey({ muk, keysetId: agent.keysetId, collection: "agent", wrappedKey: row.wrapped_key });
    expect(timingSafeEqual(reopened, agent.key)).toBe(true);
  });

  it("refuses a credentials change that raced a new collection", async () => {
    let raced = false;
    const racing = browser(ctx, (method, path) => {
      if (method === "PUT" && path === "/api/keyset" && !raced) {
        raced = true;
        return ctx.sql.run("UPDATE keysets SET version = version + 1");
      }
    });
    clock.advanceSeconds(30);
    await racing.login({ masterPassword, secretKey, totpCode: await code(1) });
    const before = await ctx.sql.get("SELECT kdf_salt FROM keysets");
    await expect(
      racing.changeCredentials({ currentPassword: masterPassword, newPassword: generatePassphrase(), iterations: MIN_ITERATIONS })
    ).rejects.toSatisfy((error) => isApiError(error, "KEYSET_VERSION_CONFLICT"));
    expect(await ctx.sql.get("SELECT kdf_salt FROM keysets")).toEqual(before);
    // Nothing changed, so the current password still opens the vault.
    racing.lock();
    await racing.unlock({ masterPassword });
  });

  it("backs up everything, opens the backup, and restores it onto an empty server", async () => {
    await owner.createItem(login("Kept login"));
    await owner.createItem({ v: 1, type: "note", title: "Kept note", favorite: false, archived: false, notes: "secret note" });
    await owner.createItem({
      v: 1, type: "passkey", title: "site", favorite: false, archived: false, rpId: "example.com", credentialId: "AQID",
      userHandle: "BAUG", userName: "me", userDisplayName: "Me", publicKeyCose: "pQE", privateKeyPkcs8: "MIGH", algorithm: "ES256"
    });
    // A Mac service item: the web app can't read it, but the backup keeps it.
    const agent = await addAgentCollection();
    const agentItemId = crypto.randomUUID();
    await ctx.sql.run(`INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
         SELECT ?, id, ?, 'agent', 1, 999, 'opaque-agent-ciphertext', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z' FROM accounts`, agentItemId, agent.keysetId);

    await expect(owner.createBackup("wrong wrong wrong wrong")).rejects.toBeInstanceOf(WrongCredentialsError);
    const { file, counts, unreadable } = await owner.createBackup(masterPassword);
    expect(counts).toEqual({ logins: 1, passkeys: 1, vault: 1, agent: 1 });
    // The agent item's ciphertext is junk: it's kept, and reported.
    expect(unreadable).toEqual([agentItemId]);
    const text = JSON.stringify(file);
    expect(text).not.toContain("Kept login");
    expect(text).not.toContain("opaque-agent-ciphertext");

    const checked = await openBackupFile(text, masterPassword, await formatSecretKey(secretKey));
    expect(checked.summary).toMatchObject({ keysetId: agent.keysetId, total: 4, counts: { logins: 1, vault: 1, passkeys: 1, agent: 1 }, unreadable: [agentItemId] });
    await expect(openBackupFile(text, "wrong wrong wrong wrong", await formatSecretKey(secretKey))).rejects.toThrow(/don't open this backup/u);

    // A new, empty server.
    const fresh = await createContext();
    const restored = browser(fresh);
    const newSeed = randomBytes(20);
    const result = await restored.restoreFromBackup({
      setupToken: SETUP_TOKEN,
      file,
      masterPassword,
      secretKey,
      totpSeed: newSeed,
      totpCode: await totpCode(newSeed, totpStep(Date.now()))
    });
    expect(result).toEqual({ restored: 3, agentItems: 1, unreadable: [] });
    expect(titles(restored)).toEqual(["Kept login", "Kept note", "site"]);
    // The new server holds as many of each kind as the old one did, less the Mac service's.
    const held = async (client: VaultClient) => (await client.api.get<{ counts: Record<string, number> }>("/api/backup/status")).counts;
    const { agent: agentItems, ...core } = await held(owner);
    expect(agentItems).toBe(1);
    expect(core).toEqual({ logins: 1, passkeys: 1, vault: 1 });
    expect(await held(restored)).toEqual(core);
    const ids = (client: VaultClient) => {
      const snapshot = client.getSnapshot();
      return snapshot.status === "unlocked" ? snapshot.items.map((item) => item.id).sort() : [];
    };
    expect(ids(restored)).toEqual(ids(owner));
    // A new keyset: nothing from the old server's ciphertext can be replayed into it.
    const restoredSnapshot = restored.getSnapshot();
    expect(restoredSnapshot.status === "unlocked" && restoredSnapshot.keysetId).not.toBe(agent.keysetId);
    expect(restored.holdsKeys(checked.keys)).toBe(true);

    // Running the item upload again skips what's there.
    expect(await restored.restoreItems(checked.contents, file.keysetId)).toEqual({ restored: 0, agentItems: 1, unreadable: [] });

    // The same master password and Secret Key sign in to the restored vault, with the new authenticator.
    clock.advanceSeconds(30);
    const laptop = browser(fresh);
    await laptop.login({ masterPassword, secretKey, totpCode: await totpCode(newSeed, totpStep(Date.now())) });
    expect(titles(laptop)).toEqual(["Kept login", "Kept note", "site"]);
  });

  it("rejects backups missing an empty core collection before creation or verification", async () => {
    const valid = (await owner.createBackup(masterPassword)).file;
    const opened = await openBackup(valid, { masterPassword, secretKey });
    delete opened.contents.collections.passkeys;
    // sealBackup itself refuses to produce a backup missing a core collection (M13).
    await expect(
      sealBackup({
        muk: opened.keys.muk,
        keysetId: valid.keysetId,
        kdf: backupKdf(valid),
        contents: opened.contents
      })
    ).rejects.toThrow(/missing its passkeys collection key/u);

    // Forge a raw backup file missing `passkeys` to verify openBackupFile also rejects it on open.
    const backupKey = await hkdfSha256(opened.keys.muk, new Uint8Array(0), utf8(`relocker/v1/backup/${valid.keysetId}`));
    const backupId = crypto.randomUUID();
    const rawSealed = await aesGcmSeal(
      backupKey,
      utf8(JSON.stringify(opened.contents)),
      utf8(`relocker/v1/backup/${valid.keysetId}/${backupId}`)
    );
    const damaged = { ...valid, backupId, ciphertext: bytesToBase64Url(rawSealed) };
    opened.keys.muk.fill(0);
    opened.keys.authKey.fill(0);
    await expect(openBackupFile(JSON.stringify(damaged), masterPassword, await formatSecretKey(secretKey)))
      .rejects.toThrow(/missing its passkeys collection key/u);

    await ctx.sql.run("DELETE FROM keyset_collections WHERE collection = 'passkeys'");
    await expect(owner.createBackup(masterPassword)).rejects.toThrow(/missing its passkeys collection key/u);
  });

  it("says how new its copy is, and only a sync that reached the end makes it newer", async () => {
    const syncedAt = () => {
      const snapshot = owner.getSnapshot();
      return snapshot.status === "unlocked" ? snapshot.syncedAt : undefined;
    };
    const before = syncedAt();
    const laptop = browser(ctx);
    clock.advanceSeconds(30);
    await laptop.login({ masterPassword, secretKey, totpCode: await code() });
    await laptop.createItem(login("Saved elsewhere"));
    expect(titles(owner)).not.toContain("Saved elsewhere");
    await owner.sync();
    expect(titles(owner)).toContain("Saved elsewhere");
    const after = syncedAt();
    expect(Date.parse(after!)).toBeGreaterThan(Date.parse(before ?? "2000-01-01T00:00:00Z"));

    // An answer that isn't used doesn't count as having looked.
    clock.advanceSeconds(30);
    const get = vi.spyOn(owner.api, "get").mockResolvedValue({ keysetId: "another", items: [], hasMore: false, cursor: 0 });
    await owner.sync();
    expect(syncedAt()).toBe(after);
    get.mockRejectedValue(new Error("offline"));
    await expect(owner.sync()).rejects.toThrow("offline");
    expect(syncedAt()).toBe(after);
    get.mockRestore();
  });

  it("refuses to save over a version saved elsewhere since the edit began", async () => {
    const item = await owner.createItem(login("Shared"));
    const opened = item.rowVersion;
    const phone = browser(ctx);
    clock.advanceSeconds(30);
    await phone.login({ masterPassword, secretKey, totpCode: await code(1) });
    await phone.updateItem(item.id, login("Changed on the phone"));
    await owner.sync();
    // The editor opened version 1; the latest is 2. Saving against 1 is refused, every time.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      await expect(owner.updateItem(item.id, login("Stale edit"), opened)).rejects.toSatisfy((error) => isApiError(error, "VERSION_CONFLICT"));
    }
    expect(titles(owner)).toEqual(["Changed on the phone"]);
  });

  it("doesn't call it tampering when a sync answered before this browser's own write lands", async () => {
    let racing: VaultClient | null = null;
    let itemId = "";
    let once = false;
    racing = browser(ctx, undefined, async (method, path) => {
      // The server has answered this sync with version 1; the write to version 2 lands before it's applied.
      if (once && itemId && method === "GET" && path === "/api/sync") {
        once = false;
        await racing!.updateItem(itemId, login("Written meanwhile"));
      }
    });
    clock.advanceSeconds(30);
    await racing.login({ masterPassword, secretKey, totpCode: await code(1) });
    // The create doesn't move the cursor, so the next sync returns the item at version 1.
    itemId = (await racing.createItem(login("Before"))).id;
    once = true;
    await racing.sync();
    const snapshot = racing.getSnapshot();
    expect(snapshot.status === "unlocked" && snapshot.warnings).toEqual([]);
    expect(titles(racing)).toEqual(["Written meanwhile"]);
  });

  it("runs one sync at a time, and one more for everyone who asked meanwhile", async () => {
    let inFlight = 0;
    let most = 0;
    let total = 0;
    const isSync = (method: string, path: string) => method === "GET" && path === "/api/sync";
    const tab = browser(
      ctx,
      (method, path) => {
        if (isSync(method, path)) {
          inFlight += 1;
          total += 1;
          most = Math.max(most, inFlight);
        }
      },
      (method, path) => {
        if (isSync(method, path)) inFlight -= 1;
      }
    );
    clock.advanceSeconds(30);
    await tab.login({ masterPassword, secretKey, totpCode: await code(1) });
    await owner.createItem(login("From the other browser"));
    total = 0;
    await Promise.all([tab.sync(), tab.sync(), tab.sync()]);
    expect(most).toBe(1);
    expect(total).toBe(2);
    const snapshot = tab.getSnapshot();
    expect(snapshot.status === "unlocked" && snapshot.warnings).toEqual([]);
    expect(titles(tab)).toContain("From the other browser");
  });

  it("treats a credentials change the server took as done, even when its answer is lost", async () => {
    let drop = false;
    const flaky = browser(ctx, undefined, (method, path) => {
      if (drop && method === "PUT" && path === "/api/keyset") {
        drop = false;
        throw new TypeError("Failed to fetch");
      }
    });
    clock.advanceSeconds(30);
    await flaky.login({ masterPassword, secretKey, totpCode: await code(1) });
    const newPassword = generatePassphrase();
    drop = true;
    await flaky.changeCredentials({ currentPassword: masterPassword, newPassword, iterations: MIN_ITERATIONS });
    flaky.lock();
    await flaky.unlock({ masterPassword: newPassword });
  });

  it("wipes the keys again when the first sync after unlocking fails", async () => {
    let failSync = false;
    const client = browser(ctx, (method, path) => {
      if (failSync && path === "/api/sync") throw new TypeError("Failed to fetch");
    });
    clock.advanceSeconds(30);
    await client.login({ masterPassword, secretKey, totpCode: await code(1) });
    client.lock();
    failSync = true;
    await expect(client.unlock({ masterPassword })).rejects.toThrow();
    expect(client.getSnapshot().status).toBe("locked");
    expect(() => client.item("anything")).not.toThrow();
    failSync = false;
    await client.unlock({ masterPassword });
    expect(client.getSnapshot().status).toBe("unlocked");
  });

  it("names a Mac service key that doesn't open, and lets it be removed so the change can go ahead", async () => {
    // An agent collection whose key isn't wrapped under this vault's muk.
    const keyset = (await ctx.sql.get<{ id: string }>("SELECT id FROM keysets"))!;
    const bogus = generateCollectionKey();
    await ctx.sql.run("INSERT INTO keyset_collections (keyset_id, collection, wrapped_key, write_verifier) VALUES (?, 'agent', ?, ?)", keyset.id, await wrapCollectionKey({ muk: randomBytes(32), keysetId: keyset.id, collection: "agent", collectionKey: bogus }), await writeVerifier(bogus));
    await ctx.sql.run("UPDATE keysets SET version = version + 1");
    const newPassword = generatePassphrase();
    await expect(owner.changeCredentials({ currentPassword: masterPassword, newPassword, iterations: MIN_ITERATIONS })).rejects.toBeInstanceOf(AgentKeyError);
    await owner.removeAgentCollection();
    await owner.changeCredentials({ currentPassword: masterPassword, newPassword, iterations: MIN_ITERATIONS });
  });

  it("won't make a backup when the server's copy is missing changes this browser has", async () => {
    const item = await owner.createItem(login("Seen here"));
    await ctx.sql.run("DELETE FROM items WHERE id = ?", item.id);
    await expect(owner.createBackup(masterPassword)).rejects.toThrow(/missing changes/u);
  });

  it("restores items deleted since the backup under new IDs, and only once", async () => {
    await owner.createItem(login("Kept"));
    const deleted = [await owner.createItem(login("Deleted later")), await owner.createItem(login("Also deleted"))];
    const { file } = await owner.createBackup(masterPassword);
    for (const item of deleted) await owner.deleteItem(item.id);
    expect(titles(owner)).toEqual(["Kept"]);

    const opened = await openBackupFile(JSON.stringify(file), masterPassword, await formatSecretKey(secretKey));
    expect(await owner.restoreItems(opened.contents, file.keysetId)).toMatchObject({ restored: 2, unreadable: [] });
    expect(titles(owner)).toEqual(["Also deleted", "Deleted later", "Kept"]);
    const snapshot = owner.getSnapshot();
    const ids = snapshot.status === "unlocked" ? snapshot.items.map((item) => item.id) : [];
    for (const item of deleted) expect(ids).not.toContain(item.id);

    // Running it again finds the copies it made, and another browser sees them too.
    expect(await owner.restoreItems(opened.contents, file.keysetId)).toMatchObject({ restored: 0 });
    const laptop = browser(ctx);
    await laptop.login({ masterPassword, secretKey, totpCode: await code(1) });
    expect(titles(laptop)).toEqual(["Also deleted", "Deleted later", "Kept"]);
  });

  it("won't make a backup that couldn't be opened, when the server sends a malformed row", async () => {
    const item = await owner.createItem(login("Real"));
    await ctx.sql.run(`INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at, deleted_at)
         SELECT 'not-a-uuid', account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at, deleted_at FROM items WHERE id = ?`, item.id);
    await expect(owner.createBackup(masterPassword)).rejects.toThrow(/malformed/u);
  });

  it("doesn't call it tampering when a sync answered before this browser's own delete lands", async () => {
    let racing: VaultClient | null = null;
    let itemId = "";
    let once = false;
    racing = browser(ctx, undefined, async (method, path) => {
      if (once && itemId && method === "GET" && path === "/api/sync") {
        once = false;
        await racing!.deleteItem(itemId);
      }
    });
    clock.advanceSeconds(30);
    await racing.login({ masterPassword, secretKey, totpCode: await code(1) });
    itemId = (await racing.createItem(login("Deleted meanwhile"))).id;
    once = true;
    await racing.sync();
    const snapshot = racing.getSnapshot();
    expect(snapshot.status === "unlocked" && snapshot.warnings).toEqual([]);
    expect(titles(racing)).toEqual([]);
  });

  it("resumes a restore that stopped partway", async () => {
    for (const title of ["One", "Two", "Three"]) await owner.createItem(login(title));
    const { file } = await owner.createBackup(masterPassword);
    const fresh = await createContext();
    let uploads = 0;
    const restored = browser(fresh, (method, path) => {
      if (method === "POST" && path === "/api/items" && ++uploads === 2) throw new TypeError("Failed to fetch");
    });
    const seed = randomBytes(20);
    await expect(
      restored.restoreFromBackup({ setupToken: SETUP_TOKEN, file, masterPassword, secretKey, totpSeed: seed, totpCode: await totpCode(seed, totpStep(Date.now())) })
    ).rejects.toThrow();
    expect(restored.getSnapshot().status).toBe("unlocked");
    const opened = await openBackupFile(JSON.stringify(file), masterPassword, await formatSecretKey(secretKey));
    expect(await restored.restoreItems(opened.contents, file.keysetId)).toMatchObject({ restored: 2, unreadable: [] });
    expect(titles(restored)).toEqual(["One", "Three", "Two"]);
  });

  it("rotates TOTP with the master password", async () => {
    const newSeed = randomBytes(20);
    await owner.rotateTotp({ masterPassword, seed: newSeed, code: await totpCode(newSeed, totpStep(Date.now())) });
    totpSeed = newSeed;
    const laptop = browser(ctx);
    await laptop.login({ masterPassword, secretKey, totpCode: await code(1) });
  });

  it("recovers from a lost authenticator with the recovery token and authKey", async () => {
    await owner.createItem(login("Survives"));
    ctx.env.RECOVERY_TOKEN = "recovery-token-for-tests-0123456789";
    const newSeed = randomBytes(20);
    const laptop = browser(ctx);
    await expect(
      laptop.recover({
        recoveryToken: "wrong",
        masterPassword,
        secretKey,
        totpSeed: newSeed,
        totpCode: await totpCode(newSeed, totpStep(Date.now()))
      })
    ).rejects.toSatisfy((error) => isApiError(error, "INVALID_TOKEN"));
    await laptop.recover({
      recoveryToken: "recovery-token-for-tests-0123456789",
      masterPassword,
      secretKey,
      totpSeed: newSeed,
      totpCode: await totpCode(newSeed, totpStep(Date.now()))
    });
    expect(titles(laptop)).toEqual(["Survives"]);
    // The owner's old session was signed out by the recovery.
    await expect(owner.sync()).rejects.toSatisfy((error) => isApiError(error, "AUTH_REQUIRED"));
  });

  it("shows a tampered item as undecryptable instead of failing the whole vault", async () => {
    const item = await owner.createItem(login("Tampered"));
    await owner.createItem(login("Fine"));
    const row = (await ctx.sql.get<{ ciphertext: string }>("SELECT ciphertext FROM items WHERE id = ?", item.id))!;
    const bytes = Buffer.from(row.ciphertext, "base64url");
    bytes[40]! ^= 1;
    await ctx.sql.run("UPDATE items SET ciphertext = ? WHERE id = ?", bytes.toString("base64url"), item.id);
    owner.lock();
    await owner.unlock({ masterPassword });
    const snapshot = owner.getSnapshot();
    const items = snapshot.status === "unlocked" ? snapshot.items : [];
    expect(items.find((entry) => entry.id === item.id)?.payload).toBeNull();
    expect(items.filter((entry) => entry.payload).map((entry) => entry.payload!.title)).toEqual(["Fine"]);
  });

  it("wipes keys on lock", async () => {
    const keys = (owner as unknown as { unlocked: { keys: Map<string, Uint8Array> } }).unlocked.keys;
    const logins = keys.get("logins")!;
    owner.lock();
    expect([...logins].every((byte) => byte === 0)).toBe(true);
  });

  it("won't finish an action that needs a fresh code once the vault has locked while the code was asked for", async () => {
    clock.advanceMinutes(11);
    let runs = 0;
    const exportNow = () => {
      runs += 1;
      return owner.api.post("/api/export", { format: "json" });
    };
    // The owner walks away with the code prompt up; the vault locks; someone types a current code.
    const typed = await code();
    await expect(
      owner.withFreshCode(exportNow, async () => {
        owner.lock();
        return typed;
      })
    ).rejects.toBeInstanceOf(VaultLockedError);
    expect(runs).toBe(1);
    // The code wasn't even sent: the session is no fresher than it was.
    expect(await ctx.sql.get("SELECT COUNT(*) AS count FROM audit_events WHERE event IN ('auth.reauth', 'vault.exported')")).toEqual({ count: 0 });

    // The same with the vault still open: the code is taken, and the action runs once more.
    await owner.unlock({ masterPassword });
    runs = 0;
    await owner.withFreshCode(exportNow, async () => typed);
    expect(runs).toBe(2);
    expect(await ctx.sql.get("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'vault.exported'")).toEqual({ count: 1 });
  });

  it("forgets the Secret Key, and locks, when the server says the session is gone", async () => {
    await owner.createItem(login("Kept"));
    await ctx.sql.run("UPDATE web_sessions SET revoked_at = ?", new Date().toISOString());
    await expect(owner.sync()).rejects.toSatisfy((error) => isApiError(error, "AUTH_REQUIRED"));
    expect(owner.getSnapshot()).toEqual({ status: "locked" });
    expect(owner.hasSecretKey()).toBe(false);
    expect(owner.currentSecretKey()).toBeNull();
  });

  it("starts link-code cleanup without delaying logout or leaving keys in memory", async () => {
    const order: string[] = [];
    const tab = browser(ctx, (method, path) => order.push(`${method} ${path}`));
    await tab.login({ masterPassword, secretKey, totpCode: await code(1) });
    const made = await tab.api.post<{ code: string }>("/api/devices/link-code", { client: "ios", codeChallenge: "A".repeat(43) });
    tab.beforeSignOut(async () => {
      await tab.api.post("/api/devices/link-code/cancel", { code: made.code });
    });
    order.length = 0;
    await tab.signOut();
    expect(order).toEqual(["POST /api/devices/link-code/cancel", "POST /api/auth/logout"]);
    expect(await ctx.sql.get("SELECT COUNT(*) AS count FROM web_sessions WHERE revoked_at IS NOT NULL")).toEqual({ count: 1 });
    expect(tab.getSnapshot().status).toBe("locked");
    expect(tab.hasSecretKey()).toBe(false);
  });

  it("won't back up a deleted item's old ciphertext that the server slips back in", async () => {
    await owner.createItem(login("Kept"));
    const removed = await owner.createItem(login("Deleted on purpose"));
    const old = (await ctx.sql.get<{ ciphertext: string }>("SELECT ciphertext FROM items WHERE id = ?", removed.id))!;
    await owner.deleteItem(removed.id);
    // The server answers GET /api/backup with the deleted item's version 1 as if it were live.
    await ctx.sql.run("UPDATE items SET ciphertext = ?, row_version = 1, deleted_at = NULL WHERE id = ?", old.ciphertext, removed.id);
    await expect(owner.createBackup(masterPassword)).rejects.toThrow(/older copy of an item than this browser has seen, or one that was deleted/u);

    // An item rolled back to an older version is refused the same way.
    await ctx.sql.run("DELETE FROM items WHERE id = ?", removed.id);
    const edited = await owner.createItem(login("Edited"));
    const first = (await ctx.sql.get<{ ciphertext: string }>("SELECT ciphertext FROM items WHERE id = ?", edited.id))!;
    await owner.updateItem(edited.id, login("Edited again"));
    await ctx.sql.run("UPDATE items SET ciphertext = ?, row_version = 1 WHERE id = ?", first.ciphertext, edited.id);
    await expect(owner.createBackup(masterPassword)).rejects.toThrow(/older copy|missing changes/u);
  });

  it("checks the Mac service's items in a backup, but hands back only the core keys", async () => {
    await addAgentCollection();
    const agentItemId = crypto.randomUUID();
    await ctx.sql.run(`INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
         SELECT ?, id, (SELECT id FROM keysets), 'agent', 1, 999, 'opaque-agent-ciphertext', '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z' FROM accounts`, agentItemId);
    owner.lock();
    await owner.unlock({ masterPassword });
    const { file } = await owner.createBackup(masterPassword);
    const opened = await openBackupFile(JSON.stringify(file), masterPassword, await formatSecretKey(secretKey));
    expect([...opened.keys.keys()].sort()).toEqual(["logins", "passkeys", "vault"]);
    expect(opened.summary.counts).toMatchObject({ agent: 1 });
    expect(opened.summary.unreadable).toEqual([agentItemId]);
    expect(owner.holdsKeys(opened.keys)).toBe(true);
    const kept = [...opened.keys.values()];
    wipeBackupKeys(opened);
    expect(opened.keys.size).toBe(0);
    expect(kept.every((key) => key.every((byte) => byte === 0))).toBe(true);
  });

  it("stops a restore the vault locks partway, rather than calling the rest unreadable", async () => {
    for (const title of ["One", "Two", "Three"]) await owner.createItem(login(title));
    const { file } = await owner.createBackup(masterPassword);
    const fresh = await createContext();
    const restored = browser(fresh);
    const seed = randomBytes(20);
    await expect(
      restored.restoreFromBackup({
        setupToken: SETUP_TOKEN,
        file,
        masterPassword,
        secretKey,
        totpSeed: seed,
        totpCode: await totpCode(seed, totpStep(Date.now())),
        // The idle lock, after the first item.
        onProgress: (done) => {
          if (done === 1) restored.lock();
        }
      })
    ).rejects.toBeInstanceOf(VaultLockedError);
    expect(await fresh.sql.get("SELECT COUNT(*) AS count FROM items")).toEqual({ count: 1 });
  });

  it("restores an old item holding half a surrogate pair, made well-formed, and skips one too deep to seal", async () => {
    // Items saved before sealing refused them: the crypto package won't make these any more, so
    // they're sealed here the way it used to.
    const keysetId = (await ctx.sql.get<{ id: string }>("SELECT id FROM keysets"))!.id;
    const loginsKey = (owner as unknown as { unlocked: { keys: Map<string, Uint8Array> } }).unlocked.keys.get("logins")!;
    const sealOld = async (id: string, payload: unknown) => {
      const locator = { keysetId, collection: "logins" as const, itemId: id, rowVersion: 1 };
      const sealed = await aesGcmSeal(await deriveItemKey(loginsKey, locator), encodeItemPlaintext(payload as ItemPayload), itemAad(locator));
      await ctx.sql.run(`INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
           SELECT ?, id, ?, 'logins', 1, 900, ?, '2026-11-26T00:00:00Z', '2026-11-26T00:00:00Z' FROM accounts`, id, keysetId, bytesToBase64Url(sealed));
    };
    const half = crypto.randomUUID();
    const deep = crypto.randomUUID();
    await sealOld(half, { ...login("Half an emoji \uD83E"), notes: "cut \uD83E here" });
    let nested: unknown = "bottom";
    for (let level = 0; level < 70; level += 1) nested = [nested];
    await sealOld(deep, { ...login("Nested"), extra: nested });
    await owner.createItem(login("Plain"));
    const { file } = await owner.createBackup(masterPassword);

    const fresh = await createContext();
    const restored = browser(fresh);
    const seed = randomBytes(20);
    const result = await restored.restoreFromBackup({
      setupToken: SETUP_TOKEN,
      file,
      masterPassword,
      secretKey,
      totpSeed: seed,
      totpCode: await totpCode(seed, totpStep(Date.now()))
    });
    expect(result).toEqual({ restored: 2, agentItems: 0, unreadable: [deep] });
    const snapshot = restored.getSnapshot();
    const fixed = snapshot.status === "unlocked" ? snapshot.items.find((item) => item.id === half)?.payload : undefined;
    expect(fixed).toMatchObject({ title: "Half an emoji �", notes: "cut � here" });
    // Running it again finds nothing left to do, rather than stopping at the same item.
    const opened = await openBackupFile(JSON.stringify(file), masterPassword, await formatSecretKey(secretKey));
    expect(await restored.restoreItems(opened.contents, file.keysetId)).toEqual({ restored: 0, agentItems: 0, unreadable: [deep] });
  });

  it("keeps the vault open when the server refuses activity reports past its daily limit", async () => {
    const item = await owner.createItem(login("Shown often"));
    const batch = { events: Array.from({ length: 100 }, () => ({ event: "secret.revealed", itemId: item.id })) };
    let refused: unknown = null;
    for (let upload = 0; upload < 25 && !refused; upload += 1) {
      refused = await owner.api.post("/api/audit", batch).then(() => null, (error: unknown) => error);
    }
    // A 429, which the pages drop like any other failed report; not a session that ended.
    expect(isApiError(refused, "TOO_MANY_EVENTS")).toBe(true);
    expect(owner.getSnapshot().status).toBe("unlocked");
    expect(owner.hasSecretKey()).toBe(true);
  });

  it("wraps keys again with at least the current default iteration count", async () => {
    const iterations = async (context: TestContext) => (await context.sql.get<{ kdf_iterations: number }>("SELECT kdf_iterations FROM keysets"))!.kdf_iterations;
    // This vault was made with the minimum, as an older default might have been.
    expect(await iterations(ctx)).toBe(MIN_ITERATIONS);
    const { file } = await owner.createBackup(masterPassword);
    const newPassword = generatePassphrase();
    await owner.changeCredentials({ currentPassword: masterPassword, newPassword });
    expect(await iterations(ctx)).toBe(DEFAULT_KDF_ITERATIONS);

    const fresh = await createContext();
    const seed = randomBytes(20);
    await browser(fresh).restoreFromBackup({
      setupToken: SETUP_TOKEN,
      file,
      masterPassword,
      secretKey,
      totpSeed: seed,
      totpCode: await totpCode(seed, totpStep(Date.now()))
    });
    expect(file.kdf.iterations).toBe(MIN_ITERATIONS);
    expect(await iterations(fresh)).toBe(DEFAULT_KDF_ITERATIONS);
  });

  it("does not clobber a valid item or poison versions when sync returns unauthenticated ciphertext", async () => {
    const created = await owner.createItem(login("Kept"));
    await ctx.sql.run("UPDATE items SET row_version = 999999, ciphertext = 'not-valid-ciphertext', change_seq = change_seq + 1 WHERE id = ?", created.id);
    await ctx.sql.run("UPDATE accounts SET change_seq = change_seq + 1");
    await owner.sync();
    const snap = owner.getSnapshot();
    expect(snap.status).toBe("unlocked");
    if (snap.status === "unlocked") {
      const kept = snap.items.find((item) => item.id === created.id);
      expect(kept?.payload?.title).toBe("Kept");
      expect(kept?.rowVersion).toBe(1);
      expect(snap.warnings.join(" ")).toMatch(/doesn't decrypt/u);
    }
  });

  it("does not re-populate secretKey if sign-out happens during changeCredentials", async () => {
    const replacementKey = generateSecretKey();
    const newPassword = generatePassphrase();
    const inFlight = owner
      .changeCredentials({
        currentPassword: masterPassword,
        newPassword,
        newSecretKey: replacementKey,
        iterations: MIN_ITERATIONS
      })
      .catch((error: unknown) => error);
    await owner.signOut();
    await inFlight;
    expect(owner.getSnapshot().status).toBe("locked");
    expect(owner.hasSecretKey()).toBe(false);
  });

  it("forgets the replaced Secret Key when the vault locks while the change is answered, so the new one can be typed", async () => {
    let lockOnAnswer = false;
    const tab: VaultClient = browser(ctx, undefined, (method, path) => {
      if (lockOnAnswer && method === "PUT" && path === "/api/keyset") {
        lockOnAnswer = false;
        tab.lock();
      }
    });
    clock.advanceSeconds(30);
    await tab.login({ masterPassword, secretKey, totpCode: await code(1) });
    const newPassword = generatePassphrase();
    const replacementKey = generateSecretKey();
    lockOnAnswer = true;
    await tab.changeCredentials({ currentPassword: masterPassword, newPassword, newSecretKey: replacementKey, iterations: MIN_ITERATIONS });
    expect(tab.getSnapshot().status).toBe("locked");
    expect(tab.hasSecretKey()).toBe(false);
    await tab.unlock({ masterPassword: newPassword, secretKey: replacementKey });
    expect(tab.getSnapshot().status).toBe("unlocked");

    // Only a change of the Secret Key does that: after a new master password alone, the key still held is right.
    lockOnAnswer = true;
    const anotherPassword = generatePassphrase();
    await tab.changeCredentials({ currentPassword: newPassword, newPassword: anotherPassword, iterations: MIN_ITERATIONS });
    expect(tab.hasSecretKey()).toBe(true);
    await tab.unlock({ masterPassword: anotherPassword });
  });

  it("blocks tombstone version stepping across rows/pages and oversized sync pages", async () => {
    const created = await owner.createItem(login("Target"));
    const keysetId = (await ctx.sql.get<{ id: string }>("SELECT id FROM keysets"))!.id;
    const mkTombstone = (id: string, rowVersion: number) => ({
      id,
      keysetId,
      collection: "logins",
      rowVersion,
      changeSeq: rowVersion,
      ciphertext: null,
      createdAt: "2026-12-08T00:00:00.000Z",
      updatedAt: "2026-12-08T00:00:00.000Z",
      deletedAt: "2026-12-08T00:00:00.000Z"
    });
    const scriptedPages = [
      // Same-page stepping attempt (+1000, +2000) and multi-page stepping target.
      { keysetId, cursor: 100, hasMore: true, items: [mkTombstone(created.id, 1_001), mkTombstone(created.id, 2_001)] },
      // Second page tries to step the same item even higher.
      { keysetId, cursor: 101, hasMore: false, items: [mkTombstone(created.id, 3_001)] }
    ];
    let syncCall = 0;
    const origGet = owner.api.get.bind(owner.api);
    owner.api.get = (async <T>(path: string): Promise<T> => {
      if (path.startsWith("/api/sync?")) {
        const page = scriptedPages[Math.min(syncCall, scriptedPages.length - 1)]!;
        syncCall += 1;
        return page as T;
      }
      return origGet<T>(path);
    }) as typeof owner.api.get;

    try {
      await owner.sync();
      const versions = (owner as unknown as { unlocked: { versions: Map<string, number> } }).unlocked.versions;
      expect(versions.get(created.id)).toBe(1_001);
      const snap = owner.getSnapshot();
      expect(snap.status).toBe("unlocked");
      if (snap.status === "unlocked") {
        expect(snap.warnings.join(" ")).toMatch(/same item twice/u);
        expect(snap.warnings.join(" ")).toMatch(/conflicting deletes/u);
      }

      // Repeated extreme tombstone across pages for an unseen item stays clamped at 1.
      const unseenId = crypto.randomUUID();
      const hugePages = [
        { keysetId, cursor: 102, hasMore: true, items: [mkTombstone(unseenId, Number.MAX_SAFE_INTEGER)] },
        { keysetId, cursor: 103, hasMore: false, items: [mkTombstone(unseenId, Number.MAX_SAFE_INTEGER)] }
      ];
      syncCall = 0;
      scriptedPages.splice(0, scriptedPages.length, ...hugePages);
      await owner.sync();
      expect(versions.get(unseenId)).toBe(1);

      // Oversized page (> 1,000 rows) is refused without applying its rows.
      const oversizedId = crypto.randomUUID();
      const oversizedItems = [mkTombstone(oversizedId, 1), ...Array.from({ length: 1_000 }, () => mkTombstone(crypto.randomUUID(), 1))];
      syncCall = 0;
      scriptedPages.splice(0, scriptedPages.length, { keysetId, cursor: 200, hasMore: false, items: oversizedItems });
      await owner.sync();
      expect(versions.has(oversizedId)).toBe(false);
      const afterOversized = owner.getSnapshot();
      if (afterOversized.status === "unlocked") {
        expect(afterOversized.warnings.join(" ")).toMatch(/more items in one sync page/u);
      }
    } finally {
      owner.api.get = origGet;
    }
  });

  it("refuses createBackup and item mutations if the vault locks mid-flight", async () => {
    const existing = await owner.createItem(login("Existing"));

    // Lock while GET /api/backup is in flight: createBackup must fail closed with VaultLockedError.
    const origGet = owner.api.get.bind(owner.api);
    owner.api.get = (async <T>(path: string): Promise<T> => {
      const response = await origGet<T>(path);
      if (path === "/api/backup") {
        owner.lock();
      }
      return response;
    }) as typeof owner.api.get;
    try {
      await expect(owner.createBackup(masterPassword)).rejects.toBeInstanceOf(VaultLockedError);
    } finally {
      owner.api.get = origGet;
    }
    expect(owner.getSnapshot().status).toBe("locked");

    // Re-unlock and verify locking mid-createItem / updateItem / deleteItem throws VaultLockedError
    // and never mutates snapshot back to unlocked.
    await owner.unlock({ masterPassword });
    const origPost = owner.api.post.bind(owner.api);
    owner.api.post = (async <T>(path: string, body?: unknown): Promise<T> => {
      const response = await origPost<T>(path, body);
      if (path === "/api/items") owner.lock();
      return response;
    }) as typeof owner.api.post;
    try {
      await expect(owner.createItem(login("RaceCreate"))).rejects.toBeInstanceOf(VaultLockedError);
    } finally {
      owner.api.post = origPost;
    }
    expect(owner.getSnapshot().status).toBe("locked");

    await owner.unlock({ masterPassword });
    const origPut = owner.api.put.bind(owner.api);
    owner.api.put = (async <T>(path: string, body?: unknown): Promise<T> => {
      const response = await origPut<T>(path, body);
      if (path === `/api/items/${existing.id}`) owner.lock();
      return response;
    }) as typeof owner.api.put;
    try {
      await expect(owner.updateItem(existing.id, login("RaceUpdate"))).rejects.toBeInstanceOf(VaultLockedError);
    } finally {
      owner.api.put = origPut;
    }
    expect(owner.getSnapshot().status).toBe("locked");

    await owner.unlock({ masterPassword });
    const origDelete = owner.api.delete.bind(owner.api);
    owner.api.delete = (async <T>(path: string, body?: unknown): Promise<T> => {
      const response = await origDelete<T>(path, body);
      if (path === `/api/items/${existing.id}`) owner.lock();
      return response;
    }) as typeof owner.api.delete;
    try {
      await expect(owner.deleteItem(existing.id)).rejects.toBeInstanceOf(VaultLockedError);
    } finally {
      owner.api.delete = origDelete;
    }
    expect(owner.getSnapshot().status).toBe("locked");
  });
});
