import {
  CORE_COLLECTIONS,
  authVerifier,
  decryptItem,
  encryptItem,
  generateCollectionKey,
  unwrapCollectionKey,
  wrapCollectionKey,
  writeProof,
  writeVerifier,
  type Collection,
  type CoreCollection
} from "@relocker/crypto";
import { base32Encode, bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { describe, expect, it } from "vitest";

import { totpCode, totpStep } from "@relocker/crypto/totp";

import { setCookies } from "./support/helpers.js";

/**
 * Runs over HTTP against a Worker that is already running (wrangler dev), as a client would:
 *
 *   npm run d1:migrate:local && npm run dev -- --var MAC_SERVICE:on        (with .dev.vars set)
 *   RELOCKER_LIVE_URL=http://localhost:8787 RELOCKER_SETUP_TOKEN=... npx vitest run test/live.smoke.test.ts
 *
 * It sets the vault up, so point it only at a fresh local database. It links the Mac service too,
 * which is off unless MAC_SERVICE is on.
 */
const LIVE_URL = process.env.RELOCKER_LIVE_URL;
const SETUP_TOKEN = process.env.RELOCKER_SETUP_TOKEN;

describe.skipIf(!LIVE_URL || !SETUP_TOKEN)("live Worker smoke test", () => {
  it("sets up, signs in, stores and syncs an encrypted item", async () => {
    const origin = new URL(LIVE_URL!).origin;
    let cookie = "";
    const call = async (method: string, path: string, body?: unknown) => {
      const headers: Record<string, string> = { origin };
      if (cookie) headers.cookie = cookie;
      if (body !== undefined) headers["content-type"] = "application/json";
      const response = await fetch(new URL(path, origin), {
        method,
        headers,
        ...(body === undefined ? {} : { body: JSON.stringify(body) })
      });
      const setCookie = setCookies(response)[0];
      if (setCookie) cookie = setCookie.split(";")[0]!;
      return response;
    };

    expect(await (await call("GET", "/api/auth/params")).json()).toEqual({ configured: false });

    const keysetId = crypto.randomUUID();
    const authKey = randomBytes(32);
    const muk = randomBytes(32);
    const seed = randomBytes(20);
    const keys = Object.fromEntries(CORE_COLLECTIONS.map((name) => [name, generateCollectionKey()])) as Record<
      CoreCollection,
      Uint8Array
    >;
    const collections: Record<string, unknown> = {};
    for (const name of CORE_COLLECTIONS) {
      collections[name] = {
        wrappedKey: await wrapCollectionKey({ muk, keysetId, collection: name, collectionKey: keys[name] }),
        writeVerifier: await writeVerifier(keys[name])
      };
    }
    const setup = await call("POST", "/api/setup", {
      setupToken: SETUP_TOKEN,
      keyset: {
        id: keysetId,
        kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: bytesToBase64Url(randomBytes(16)) },
        authVerifier: await authVerifier(authKey),
        collections
      },
      totp: { seed: base32Encode(seed), code: await totpCode(seed, totpStep(Date.now())) }
    });
    expect(setup.status).toBe(201);
    expect(cookie).toMatch(/^__Host-relocker_session=/u);

    // Sign in again in a clean jar, with the next step's code (the current one is spent).
    cookie = "";
    const login = await call("POST", "/api/auth/login", {
      authKey: bytesToBase64Url(authKey),
      totpCode: await totpCode(seed, totpStep(Date.now()) + 1)
    });
    expect(login.status).toBe(200);

    const keyset = await (await call("GET", "/api/keyset")).json<any>();
    const loginsKey = await unwrapCollectionKey({
      muk,
      keysetId,
      collection: "logins",
      wrappedKey: keyset.collections.logins.wrappedKey
    });
    expect(loginsKey).toEqual(keys.logins);

    const id = crypto.randomUUID();
    const payload = {
      v: 1 as const,
      type: "login" as const,
      title: "Live",
      favorite: false,
      archived: false,
      hosts: [{ host: "example.com", match: "domain" as const }],
      username: "u",
      password: "p"
    };
    const created = await call("POST", "/api/items", {
      id,
      keysetId,
      collection: "logins",
      ciphertext: await encryptItem({ keysetId, collection: "logins", itemId: id, rowVersion: 1, collectionKey: loginsKey, payload }),
      writeProof: bytesToBase64Url(await writeProof(loginsKey))
    });
    expect(created.status).toBe(201);
    expect(await call("POST", "/api/items", { id, keysetId, collection: "logins", ciphertext: "x", writeProof: "y" })).toHaveProperty(
      "status",
      400
    );

    const page = await (await call("GET", "/api/sync?since=0")).json<any>();
    expect(page.items).toHaveLength(1);
    await expect(
      decryptItem({
        keysetId,
        collection: "logins",
        itemId: id,
        rowVersion: page.items[0].rowVersion,
        collectionKey: loginsKey,
        ciphertext: page.items[0].ciphertext
      })
    ).resolves.toEqual(payload);

    const conflict = await call("PUT", `/api/items/${id}`, {
      keysetId,
      collection: "logins",
      expectedRowVersion: 5,
      ciphertext: page.items[0].ciphertext,
      writeProof: bytesToBase64Url(await writeProof(loginsKey))
    });
    expect(conflict.status).toBe(409);
    expect((await (await call("GET", `/api/sync?since=${page.cursor}`)).json<any>()).items).toHaveLength(0);

    // Link the Mac service through its loopback redirect and add its collection:
    // the keyset version compare-and-swap and the conditional insert run on real D1.
    const verifier = bytesToBase64Url(randomBytes(32));
    const challenge = bytesToBase64Url(await sha256(utf8(verifier)));
    const redirectUri = "http://127.0.0.1:60123/callback";
    const authorize = new URLSearchParams({
      client: "agent",
      redirect_uri: redirectUri,
      response_type: "code",
      state: bytesToBase64Url(randomBytes(32)),
      code_challenge: challenge,
      code_challenge_method: "S256",
      label: "Smoke test agent"
    });
    const approval = await call("GET", `/api/auth/authorize?${authorize}`);
    expect(approval.status).toBe(200);
    expect(approval.headers.get("content-security-policy")).toContain("form-action 'self' http://127.0.0.1:60123");
    const requestToken = /name="request_token" value="([^"]+)"/u.exec(await approval.text())![1]!;
    const decided = await fetch(new URL("/api/auth/authorize", origin), {
      method: "POST",
      redirect: "manual",
      headers: { origin, cookie, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ request_token: requestToken, decision: "approve" }).toString()
    });
    expect(decided.status).toBe(303);
    const callback = new URL(decided.headers.get("location")!);
    expect(callback.origin).toBe("http://127.0.0.1:60123");
    const exchanged = await call("POST", "/api/auth/token", {
      client: "agent",
      code: callback.searchParams.get("code"),
      redirect_uri: redirectUri,
      code_verifier: verifier
    });
    expect(exchanged.status).toBe(200);
    const agentToken = (await exchanged.json<any>()).access_token as string;
    const asAgent = (method: string, path: string, body?: unknown) =>
      fetch(new URL(path, origin), {
        method,
        headers: { authorization: `Bearer ${agentToken}`, ...(body === undefined ? {} : { "content-type": "application/json" }) },
        ...(body === undefined ? {} : { body: JSON.stringify(body) })
      });

    const agentKey = generateCollectionKey();
    const addAgent = (expectedVersion: number) =>
      (async () =>
        asAgent("POST", "/api/keyset/collections", {
          keysetId,
          expectedVersion,
          collection: "agent",
          wrappedKey: await wrapCollectionKey({ muk, keysetId, collection: "agent", collectionKey: agentKey }),
          writeVerifier: await writeVerifier(agentKey),
          authKey: bytesToBase64Url(authKey)
        }))();
    expect((await addAgent(7)).status).toBe(409);
    const added = await addAgent(1);
    expect(added.status).toBe(201);
    expect(await added.json<any>()).toEqual({ ok: true, version: 2 });
    expect((await (await addAgent(2)).json<any>()).error.code).toBe("COLLECTION_EXISTS");

    // Change the master password: every collection, the agent's included, at version 2.
    const stored = await (await call("GET", "/api/keyset/rewrap")).json<any>();
    expect(Object.keys(stored.collections).sort()).toEqual(["agent", "logins", "passkeys", "vault"]);
    const newMuk = randomBytes(32);
    const allKeys = { ...keys, agent: agentKey };
    const rewrapped: Record<string, unknown> = {};
    for (const [name, collectionKey] of Object.entries(allKeys) as [Collection, Uint8Array][]) {
      rewrapped[name] = {
        wrappedKey: await wrapCollectionKey({ muk: newMuk, keysetId, collection: name, collectionKey }),
        writeProof: bytesToBase64Url(await writeProof(collectionKey))
      };
    }
    const change = (expectedVersion: number) =>
      call("PUT", "/api/keyset", {
        keysetId,
        expectedVersion,
        kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: bytesToBase64Url(randomBytes(16)) },
        authVerifier: bytesToBase64Url(randomBytes(32)),
        collections: rewrapped
      });
    expect((await (await change(1)).json<any>()).error.code).toBe("KEYSET_VERSION_CONFLICT");
    const changed = await change(stored.version);
    expect(changed.status).toBe(200);
    expect(await changed.json<any>()).toMatchObject({ ok: true, version: 3 });
    const after = await (await asAgent("GET", "/api/keyset")).json<any>();
    await expect(
      unwrapCollectionKey({ muk: newMuk, keysetId, collection: "agent", wrappedKey: after.collections.agent.wrappedKey })
    ).resolves.toEqual(agentKey);

    // The agent writes into its collection, with the write proof checked inside the write itself.
    const agentItem = crypto.randomUUID();
    const agentWrite = await asAgent("POST", "/api/items", {
      id: agentItem,
      keysetId,
      collection: "agent",
      ciphertext: await encryptItem({
        keysetId,
        collection: "agent",
        itemId: agentItem,
        rowVersion: 1,
        collectionKey: agentKey,
        payload: {
          v: 1,
          type: "ssh_key",
          title: "Smoke test agent key",
          favorite: false,
          archived: false,
          algorithm: "ecdsa-p384",
          publicKey: "ecdsa-sha2-nistp384 AAAA relocker agent",
          fingerprint: `SHA256:${"A".repeat(43)}`,
          role: "agent",
          storage: "secure_enclave",
          deviceId: crypto.randomUUID(),
          keychainTag: "dev.relocker.agent-key.1",
          purposes: ["git_signing"]
        }
      }),
      writeProof: bytesToBase64Url(await writeProof(agentKey))
    });
    expect(agentWrite.status).toBe(201);
    const agentPage = await (await asAgent("GET", "/api/sync?since=0")).json<any>();
    expect(agentPage.items.map((item: { id: string }) => item.id)).toEqual([agentItem]);

    // Its events go in as one counted batch, and only events about its own collection.
    const reported = await asAgent("POST", "/api/audit", { events: [{ event: "ssh.signed" }, { event: "lease.ended" }] });
    expect(reported.status).toBe(201);
    expect((await asAgent("POST", "/api/audit", { event: "login.filled" })).status).toBe(400);
    const log = await (await call("GET", "/api/audit")).json<any>();
    expect(log.events.slice(0, 2).map((event: { event: string }) => event.event).sort()).toEqual(["lease.ended", "ssh.signed"]);

    // An approval code ends with the session that approved it, even unused and unexpired.
    const heldVerifier = bytesToBase64Url(randomBytes(32));
    authorize.set("code_challenge", bytesToBase64Url(await sha256(utf8(heldVerifier))));
    authorize.set("state", bytesToBase64Url(randomBytes(32)));
    const heldPage = await call("GET", `/api/auth/authorize?${authorize}`);
    const heldToken = /name="request_token" value="([^"]+)"/u.exec(await heldPage.text())![1]!;
    const heldDecision = await fetch(new URL("/api/auth/authorize", origin), {
      method: "POST",
      redirect: "manual",
      headers: { origin, cookie, "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({ request_token: heldToken, decision: "approve" }).toString()
    });
    const heldCode = new URL(heldDecision.headers.get("location")!).searchParams.get("code");
    expect((await call("POST", "/api/auth/logout")).status).toBe(200);
    const late = await call("POST", "/api/auth/token", { client: "agent", code: heldCode, redirect_uri: redirectUri, code_verifier: heldVerifier });
    expect((await late.json<any>()).error.code).toBe("INVALID_GRANT");
  });
});
