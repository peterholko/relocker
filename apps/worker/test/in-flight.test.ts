import { generateCollectionKey, wrapCollectionKey, writeProof, writeVerifier } from "@relocker/crypto";
import { base32Encode, bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  ORIGIN,
  TestClient,
  createContext,
  currentCode,
  errorCode,
  itemBody,
  justBefore,
  login,
  setUpVault,
  useClock,
  type TestContext,
  type TestVault
} from "./harness.js";

/**
 * A request passes the check at the door, and then the session or device behind it ends just before
 * the server writes. Each write must check again, as part of itself: these tests end it at that
 * moment and expect the refusal and an unchanged database.
 *
 * A route that writes for a session or device belongs in the table below.
 */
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

const REDIRECTS = { agent: "http://127.0.0.1:51234/callback", ios: `${ORIGIN}/auth/ios/callback` };
const S256 = "A".repeat(43);

interface Linked {
  id: string;
  send(method: string, path: string, json?: unknown): Promise<Response>;
}

async function approvalToken(client: "agent" | "ios", challenge: string): Promise<string> {
  const query = new URLSearchParams({
    client,
    redirect_uri: REDIRECTS[client],
    response_type: "code",
    state: "S".repeat(43),
    code_challenge: challenge,
    code_challenge_method: "S256"
  });
  const page = await vault.browser.get(`/api/auth/authorize?${query}`);
  return /name="request_token" value="([^"]+)"/u.exec(await page.text())![1]!;
}

const approve = (token: string) =>
  vault.browser.request("POST", "/api/auth/authorize", { form: { request_token: token, decision: "approve" } });

async function link(client: "agent" | "ios"): Promise<Linked> {
  const verifier = bytesToBase64Url(randomBytes(32));
  const approved = await approve(await approvalToken(client, bytesToBase64Url(await sha256(utf8(verifier)))));
  const code = new URL(approved.headers.get("location")!).searchParams.get("code");
  const device = new TestClient(ctx.env);
  const response = await device.post(
    "/api/auth/token",
    { client, code, redirect_uri: REDIRECTS[client], code_verifier: verifier },
    { origin: null }
  );
  expect(response.status).toBe(200);
  const { device_id: id, access_token: bearer } = await response.json<any>();
  return { id, send: (method, path, json) => device.request(method, path, { json, bearer, origin: null }) };
}

const agentCollection = async () => {
  const collectionKey = generateCollectionKey();
  return {
    keysetId: vault.keysetId,
    expectedVersion: 1,
    collection: "agent",
    wrappedKey: await wrapCollectionKey({ muk: vault.muk, keysetId: vault.keysetId, collection: "agent", collectionKey }),
    writeVerifier: await writeVerifier(collectionKey),
    authKey: bytesToBase64Url(vault.authKey)
  };
};

async function linkCode(): Promise<string> {
  const response = await vault.browser.post("/api/devices/link-code", { client: "ios", codeChallenge: S256 });
  expect(response.status).toBe(200);
  return (await response.json<any>()).code;
}

async function storedItem(): Promise<string> {
  const body = await itemBody(vault, {});
  expect((await vault.browser.post("/api/items", body)).status).toBe(201);
  return body.id;
}

/** A request from the Mac, waiting for the iPhone. */
async function leaseRequest(mac: Linked, phone: Linked): Promise<string> {
  const id = crypto.randomUUID();
  const sent = await mac.send("PUT", "/api/lease-relay/request", { id, device: phone.id, sealed: bytesToBase64Url(randomBytes(2620)) });
  expect(sent.status).toBe(200);
  return id;
}

async function rotation() {
  const seed = randomBytes(20);
  return { authKey: bytesToBase64Url(vault.authKey), totp: { seed: base32Encode(seed), code: await currentCode(seed) } };
}

async function newMasterPassword() {
  const { collections } = await (await vault.browser.get("/api/keyset/rewrap")).json<any>();
  const rewrapped: Record<string, unknown> = {};
  for (const [name, { wrappedKey }] of Object.entries<{ wrappedKey: string }>(collections)) {
    const key = vault.collectionKeys[name as keyof TestVault["collectionKeys"]]!;
    rewrapped[name] = { wrappedKey, writeProof: bytesToBase64Url(await writeProof(key)) };
  }
  return {
    keysetId: vault.keysetId,
    expectedVersion: 1,
    kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: bytesToBase64Url(randomBytes(16)) },
    authVerifier: bytesToBase64Url(randomBytes(32)),
    collections: rewrapped
  };
}

interface InFlight {
  name: string;
  /** The statement it is stopped in front of. */
  before: RegExp;
  /** Needs a code typed in the last ten minutes, so that running out must stop it too. */
  fresh?: true;
  /** What an ended session gets, where it isn't the usual answer. */
  refusal?: [number, string];
  /** Gets everything ready, and returns the request and who sends it (this browser if not given). */
  ready(): Promise<{ send(): Promise<Response>; device?: Linked }>;
}

const browser = (method: string, path: string, json?: unknown) => ({ send: () => vault.browser.request(method, path, { json }) });
const from = (device: Linked, method: string, path: string, json?: unknown) => ({ device, send: () => device.send(method, path, json) });

const REQUESTS: InFlight[] = [
  {
    name: "taking up an approval",
    before: /^UPDATE authorization_requests/u,
    fresh: true,
    async ready() {
      const token = await approvalToken("ios", S256);
      return { send: () => approve(token) };
    }
  },
  {
    name: "making the approved device's code",
    before: /INTO authorization_codes/u,
    fresh: true,
    async ready() {
      const token = await approvalToken("ios", S256);
      return { send: () => approve(token) };
    }
  },
  {
    name: "making a link code to scan",
    before: /INTO authorization_codes/u,
    fresh: true,
    ready: async () => browser("POST", "/api/devices/link-code", { client: "ios", codeChallenge: S256 })
  },
  {
    name: "cancelling a link code",
    before: /^UPDATE authorization_codes/u,
    ready: async () => browser("POST", "/api/devices/link-code/cancel", { code: await linkCode() })
  },
  {
    name: "removing a device",
    before: /^UPDATE devices SET revoked_at/u,
    fresh: true,
    async ready() {
      const phone = await link("ios");
      await leaseRequest(await link("agent"), phone);
      return browser("DELETE", `/api/devices/${phone.id}`);
    }
  },
  {
    name: "signing another browser out",
    before: /^UPDATE web_sessions SET revoked_at/u,
    fresh: true,
    async ready() {
      clock.advanceSeconds(30);
      await login(ctx.env, vault);
      const other = await ctx.sql.get<{ id: string }>("SELECT id FROM web_sessions ORDER BY created_at DESC LIMIT 1");
      return browser("DELETE", `/api/sessions/${other!.id}`);
    }
  },
  {
    name: "recording an export",
    before: /INTO audit_events/u,
    fresh: true,
    ready: async () => browser("POST", "/api/export", { format: "json" })
  },
  {
    name: "noting that a backup was checked",
    before: /INTO audit_events/u,
    fresh: true,
    ready: async () => browser("POST", "/api/backup/verified", { keysetId: vault.keysetId })
  },
  {
    name: "reporting events from a browser",
    before: /INTO audit_events/u,
    ready: async () => browser("POST", "/api/audit", { events: [{ event: "login.copied" }, { event: "login.copied" }] })
  },
  {
    name: "reporting events from a device",
    before: /INTO audit_events/u,
    ready: async () => from(await link("ios"), "POST", "/api/audit", { event: "login.copied" })
  },
  {
    // A wrong code: a session that is over mustn't be able to use up the authenticator's attempts.
    name: "checking a code to continue",
    before: /INTO auth_throttle/u,
    ready: async () => browser("POST", "/api/auth/reauth", { totpCode: "000000" })
  },
  {
    // A wrong master password: it mustn't get as far as finding that out.
    name: "checking the master password to change the authenticator",
    before: /INTO auth_throttle/u,
    fresh: true,
    ready: async () =>
      browser("POST", "/api/auth/totp/rotate", { ...(await rotation()), authKey: bytesToBase64Url(randomBytes(32)) })
  },
  {
    name: "changing the authenticator",
    before: /^UPDATE totp_factors/u,
    fresh: true,
    refusal: [409, "CREDENTIALS_CHANGED"],
    ready: async () => browser("POST", "/api/auth/totp/rotate", await rotation())
  },
  {
    name: "changing the master password",
    before: /^UPDATE keysets/u,
    fresh: true,
    ready: async () => browser("PUT", "/api/keyset", await newMasterPassword())
  },
  {
    name: "adding the Mac service's collection",
    before: /^UPDATE keysets/u,
    ready: async () => from(await link("agent"), "POST", "/api/keyset/collections", await agentCollection())
  },
  {
    name: "removing the Mac service's collection",
    before: /^UPDATE keysets/u,
    fresh: true,
    async ready() {
      const added = await (await link("agent")).send("POST", "/api/keyset/collections", await agentCollection());
      expect(added.status).toBe(201);
      return browser("DELETE", "/api/keyset/collections/agent", { expectedVersion: 2 });
    }
  },
  {
    name: "saving a new item",
    before: /^UPDATE accounts SET change_seq/u,
    ready: async () => browser("POST", "/api/items", await itemBody(vault, {}))
  },
  {
    name: "changing an item",
    before: /^UPDATE accounts SET change_seq/u,
    async ready() {
      const id = await storedItem();
      return browser("PUT", `/api/items/${id}`, { ...(await itemBody(vault, { id, rowVersion: 2 })), expectedRowVersion: 1 });
    }
  },
  {
    name: "deleting an item",
    before: /^UPDATE accounts SET change_seq/u,
    fresh: true,
    async ready() {
      const id = await storedItem();
      const { ciphertext: _, ...rest } = await itemBody(vault, { id });
      return browser("DELETE", `/api/items/${id}`, { ...rest, expectedRowVersion: 1 });
    }
  },
  {
    name: "offering the iPhone's keys",
    before: /INTO lease_relay/u,
    ready: async () =>
      from(await link("ios"), "PUT", "/api/lease-relay/phone-key", { keys: bytesToBase64Url(randomBytes(4160)) })
  },
  {
    name: "asking the iPhone for a lease",
    before: /INTO lease_relay/u,
    async ready() {
      const phone = await link("ios");
      const body = { id: crypto.randomUUID(), device: phone.id, sealed: bytesToBase64Url(randomBytes(2620)) };
      return from(await link("agent"), "PUT", "/api/lease-relay/request", body);
    }
  },
  {
    name: "answering a lease request",
    before: /^UPDATE lease_relay SET answer/u,
    async ready() {
      const phone = await link("ios");
      const id = await leaseRequest(await link("agent"), phone);
      return from(phone, "PUT", `/api/lease-relay/request/${id}/answer`, { answer: bytesToBase64Url(randomBytes(4672)) });
    }
  },
  {
    name: "withdrawing a lease request",
    before: /^DELETE FROM lease_relay/u,
    async ready() {
      const mac = await link("agent");
      return from(mac, "DELETE", `/api/lease-relay/request/${await leaseRequest(mac, await link("ios"))}`);
    }
  },
  {
    name: "reporting a lease request's result",
    before: /^UPDATE lease_relay SET result/u,
    async ready() {
      const mac = await link("agent");
      const id = await leaseRequest(mac, await link("ios"));
      return from(mac, "PUT", `/api/lease-relay/request/${id}/result`, { result: "started" });
    }
  }
];

/** Every row the server keeps, but for the attempt counts, which are kept whoever is asking. */
async function everything(): Promise<Record<string, unknown[]>> {
  const tables = await ctx.sql.all<{ name: string }>(
    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite%' AND name NOT LIKE '\\_cf%' ESCAPE '\\' ORDER BY name"
  );
  const kept = tables.map(({ name }) => name).filter((name) => name !== "auth_throttle");
  expect(kept).toEqual(expect.arrayContaining(["accounts", "audit_events", "items", "keysets", "totp_factors", "web_sessions"]));
  return Object.fromEntries(await Promise.all(kept.map(async (name) => [name, await ctx.sql.all(`SELECT * FROM ${name}`)])));
}

/** Sends the request, does `end` right before its write, and expects a refusal and no trace of it. */
async function expectRefused(request: InFlight, end: (device?: Linked) => Promise<number>, usual: (device?: Linked) => [number, string]) {
  const { send, device } = await request.ready();
  let then: Record<string, unknown[]> | undefined;
  justBefore(ctx, request.before, async () => {
    expect(await end(device)).toBe(1);
    then = await everything();
  });
  const response = await send();
  expect(then, "it was never stopped").toBeDefined();
  expect([response.status, await errorCode(response)]).toEqual(request.refusal ?? usual(device));
  expect(await everything()).toEqual(then);
}

/** The browser that ran setup, not one a test signs in later. */
const FIRST_SESSION = "id = (SELECT id FROM web_sessions ORDER BY created_at LIMIT 1)";

describe("a request whose sender ends just before the server writes", () => {
  it.each(REQUESTS)("is refused, and leaves nothing behind: $name", async (request) => {
    const now = () => new Date().toISOString();
    const end = (device?: Linked) =>
      device
        ? ctx.sql.run("UPDATE devices SET revoked_at = ? WHERE id = ?", now(), device.id)
        : ctx.sql.run(`UPDATE web_sessions SET revoked_at = ? WHERE ${FIRST_SESSION}`, now());
    await expectRefused(request, end, (device) => [401, device ? "DEVICE_REVOKED" : "AUTH_REQUIRED"]);
  });

  it.each(REQUESTS.filter(({ fresh }) => fresh))("needs the code to be fresh still: $name", async (request) => {
    const stale = () =>
      ctx.sql.run(`UPDATE web_sessions SET totp_verified_at = ? WHERE ${FIRST_SESSION}`, new Date(Date.now() - 10 * 60_000).toISOString());
    await expectRefused(request, stale, () => [403, "FRESH_TOTP_REQUIRED"]);
  });
});
