import { generateCollectionKey, wrapCollectionKey, writeProof, writeVerifier, type ItemPayload } from "@relocker/crypto";
import { bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { DeviceClientType } from "../src/env.js";
import {
  CHROME_REDIRECT,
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

let clock: ReturnType<typeof useClock>;
let ctx: TestContext;
let vault: TestVault;

beforeEach(async () => {
  clock = useClock();
  ctx = await createContext();
  vault = await setUpVault(ctx.env);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const REDIRECTS: Record<DeviceClientType, string> = {
  chrome: CHROME_REDIRECT,
  ios: `${ORIGIN}/auth/ios/callback`,
  macos: `${ORIGIN}/auth/macos/callback`,
  agent: "http://127.0.0.1:51234/callback"
};

async function pkce() {
  const verifier = bytesToBase64Url(randomBytes(32));
  return { verifier, challenge: bytesToBase64Url(await sha256(utf8(verifier))) };
}

function authorizeUrl(client: DeviceClientType, challenge: string, state: string, extra: Record<string, string> = {}) {
  const params = new URLSearchParams({
    client,
    redirect_uri: extra.redirect_uri ?? REDIRECTS[client],
    response_type: "code",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    label: "Work laptop",
    ...extra
  });
  return `/api/auth/authorize?${params}`;
}

/** Runs the approval page and returns the redirect it sends the device to. */
async function approve(client: DeviceClientType, challenge: string, decision = "approve") {
  const state = bytesToBase64Url(randomBytes(32));
  const page = await vault.browser.get(authorizeUrl(client, challenge, state));
  expect(page.status).toBe(200);
  expect(page.headers.get("cache-control")).toBe("no-store, no-transform");
  const html = await page.text();
  const requestToken = /name="request_token" value="([^"]+)"/u.exec(html)![1]!;
  const decided = await vault.browser.request("POST", "/api/auth/authorize", {
    form: { request_token: requestToken, decision }
  });
  expect(decided.status).toBe(303);
  return { location: new URL(decided.headers.get("location")!), state, requestToken, page };
}

async function linkDevice(
  client: DeviceClientType,
  extra: Record<string, string> = {}
): Promise<{ token: string; deviceId: string; expiresIn: number }> {
  const { verifier, challenge } = await pkce();
  const { location } = await approve(client, challenge);
  const response = await new TestClient(ctx.env).post(
    "/api/auth/token",
    { client, code: location.searchParams.get("code"), redirect_uri: REDIRECTS[client], code_verifier: verifier, ...extra },
    { origin: "chrome-extension://whatever" }
  );
  expect(response.status).toBe(200);
  const body = await response.json<any>();
  expect(body).toMatchObject({ token_type: "Bearer", access_token: expect.stringMatching(/^rlkd_/u) });
  return { token: body.access_token, deviceId: body.device_id, expiresIn: body.expires_in };
}

async function link(client: DeviceClientType): Promise<string> {
  return (await linkDevice(client)).token;
}

describe("device linking", () => {
  it("sends a browser without a session to sign in, and a stale one to reauth", async () => {
    const { challenge } = await pkce();
    const anonymous = await new TestClient(ctx.env).get(authorizeUrl("chrome", challenge, "S".repeat(43)));
    expect(anonymous.status).toBe(302);
    expect(anonymous.headers.get("location")).toMatch(/^\/login\?next=%2Fapi%2Fauth%2Fauthorize/u);

    clock.advanceMinutes(11);
    const stale = await vault.browser.get(authorizeUrl("chrome", challenge, "S".repeat(43)));
    expect(stale.headers.get("location")).toMatch(/^\/reauth\?next=/u);
  });

  it.each([
    ["an unregistered redirect", { redirect_uri: "https://evil.test/" }],
    ["a plain challenge method", { code_challenge_method: "plain" }],
    ["a short state", { state: "short" }]
  ])("refuses %s", async (_, extra) => {
    const { challenge } = await pkce();
    const response = await vault.browser.get(authorizeUrl("chrome", challenge, "S".repeat(43), extra));
    expect(response.status).toBe(400);
  });

  it("lets the approval form redirect only to registered callbacks", async () => {
    const { challenge } = await pkce();
    const { page } = await approve("chrome", challenge);
    const csp = page.headers.get("content-security-policy")!;
    expect(csp).toContain(`form-action 'self' https://${new URL(CHROME_REDIRECT).host}`);
    expect(csp).toContain("script-src 'self'");
    // no-referrer would make browsers post the form with Origin: null, which the origin check refuses.
    expect(page.headers.get("referrer-policy")).toBe("same-origin");
    const api = await vault.browser.get("/api/session");
    expect(api.headers.get("referrer-policy")).toBe("no-referrer");
  });

  it("links Chrome with PKCE and returns the state unchanged", async () => {
    const { challenge } = await pkce();
    const { location, state } = await approve("chrome", challenge);
    expect(`${location.origin}/`).toBe(CHROME_REDIRECT);
    expect(location.searchParams.get("state")).toBe(state);
    expect(location.searchParams.get("code")).toMatch(/^[A-Za-z0-9_-]{43}$/u);
    await link("chrome");
  });

  it("burns a code that fails PKCE, so the right verifier can't follow", async () => {
    const { verifier, challenge } = await pkce();
    const { location } = await approve("chrome", challenge);
    const code = location.searchParams.get("code");
    const exchange = (codeVerifier: string) =>
      new TestClient(ctx.env).post("/api/auth/token", {
        client: "chrome",
        code,
        redirect_uri: CHROME_REDIRECT,
        code_verifier: codeVerifier
      });
    const wrong = await exchange(bytesToBase64Url(randomBytes(32)));
    expect(await errorCode(wrong)).toBe("INVALID_GRANT");
    expect(await errorCode(await exchange(verifier))).toBe("INVALID_GRANT");
  });

  it("expires codes after five minutes", async () => {
    const { verifier, challenge } = await pkce();
    const { location } = await approve("chrome", challenge);
    clock.advanceMinutes(6);
    const response = await new TestClient(ctx.env).post("/api/auth/token", {
      client: "chrome",
      code: location.searchParams.get("code"),
      redirect_uri: CHROME_REDIRECT,
      code_verifier: verifier
    });
    expect(await errorCode(response)).toBe("INVALID_GRANT");
  });

  it("uses each approval form once", async () => {
    const { challenge } = await pkce();
    const { requestToken } = await approve("chrome", challenge);
    const again = await vault.browser.request("POST", "/api/auth/authorize", {
      form: { request_token: requestToken, decision: "approve" }
    });
    expect(again.status).toBe(400);
  });

  it("reports a denial to the device", async () => {
    const { challenge } = await pkce();
    const { location, state } = await approve("chrome", challenge, "deny");
    expect(location.searchParams.get("error")).toBe("access_denied");
    expect(location.searchParams.get("state")).toBe(state);
    expect(location.searchParams.get("code")).toBeNull();
  });

  it("can't be approved from another origin", async () => {
    const { challenge } = await pkce();
    const state = bytesToBase64Url(randomBytes(32));
    const html = await (await vault.browser.get(authorizeUrl("chrome", challenge, state))).text();
    const requestToken = /name="request_token" value="([^"]+)"/u.exec(html)![1]!;
    const forged = await vault.browser.request("POST", "/api/auth/authorize", {
      form: { request_token: requestToken, decision: "approve" },
      origin: "https://evil.test"
    });
    expect(forged.status).toBe(403);
  });
});

describe("linking by scanning a code from the web app", () => {
  async function linkCode(challenge: string, client = "ios", browser = vault.browser) {
    return browser.post("/api/devices/link-code", { client, codeChallenge: challenge });
  }

  async function exchange(code: string, verifier: string) {
    return new TestClient(ctx.env).post("/api/auth/token", { client: "ios", code, redirect_uri: REDIRECTS.ios, code_verifier: verifier });
  }

  it("links an iPhone with the code and verifier the page shows, once", async () => {
    const { verifier, challenge } = await pkce();
    const created = await linkCode(challenge);
    expect(created.status).toBe(200);
    expect(created.headers.get("cache-control")).toBe("no-store");
    const { code, redirectUri, expiresAt } = await created.json<any>();
    expect(redirectUri).toBe(REDIRECTS.ios);
    expect(Date.parse(expiresAt) - Date.now()).toBe(5 * 60 * 1000);

    const linked = await exchange(code, verifier);
    expect(linked.status).toBe(200);
    const { access_token: token, device_id: deviceId } = await linked.json<any>();
    expect(token).toMatch(/^rlkd_/u);
    const devices = await (await vault.browser.get("/api/devices")).json<any>();
    expect(devices.devices).toEqual(expect.arrayContaining([expect.objectContaining({ id: deviceId, clientType: "ios", label: "iPhone" })]));

    expect(await errorCode(await exchange(code, verifier))).toBe("INVALID_GRANT");
    const events = await ctx.env.DB.prepare("SELECT event FROM audit_events ORDER BY created_at, rowid").all<{ event: string }>();
    expect(events.results.map((row) => row.event)).toEqual(expect.arrayContaining(["device.link_code", "device.linked"]));
  });

  it("needs a fresh session, and no session at all is refused", async () => {
    const { challenge } = await pkce();
    expect((await linkCode(challenge, "ios", new TestClient(ctx.env))).status).toBe(401);
    clock.advanceMinutes(11);
    expect(await errorCode(await linkCode(challenge))).toBe("FRESH_TOTP_REQUIRED");
  });

  it("refuses devices that can't scan, and a malformed challenge", async () => {
    const { challenge } = await pkce();
    for (const client of ["chrome", "macos", "agent", "tv"]) {
      expect(await errorCode(await linkCode(challenge, client))).toBe("INVALID_REQUEST");
    }
    expect(await errorCode(await linkCode("short"))).toBe("INVALID_REQUEST");
  });

  it("burns a code whose verifier is wrong, and expires after five minutes", async () => {
    const first = await pkce();
    const second = await pkce();
    const { code: burned } = await (await linkCode(first.challenge)).json<any>();
    const { code: late } = await (await linkCode(second.challenge)).json<any>();

    expect(await errorCode(await exchange(burned, second.verifier))).toBe("INVALID_GRANT");
    expect(await errorCode(await exchange(burned, first.verifier))).toBe("INVALID_GRANT");

    clock.advanceMinutes(6);
    expect(await errorCode(await exchange(late, second.verifier))).toBe("INVALID_GRANT");
  });

  it("follows the server's SCAN_LINKING setting, and treats an unknown value as off", async () => {
    const { challenge } = await pkce();
    expect((await (await vault.browser.get("/api/devices")).json<any>()).scanLinking).toBe("on");

    const cases: [string, string][] = [
      ["off", "off"],
      ["no-secret-key", "no-secret-key"],
      ["On ", "on"],
      ["yes", "off"]
    ];
    for (const [setting, expected] of cases) {
      ctx.env.SCAN_LINKING = setting;
      expect((await (await vault.browser.get("/api/devices")).json<any>()).scanLinking).toBe(expected);
      const created = await linkCode(challenge);
      if (expected === "off") {
        expect(created.status).toBe(403);
        expect(await errorCode(created)).toBe("FEATURE_DISABLED");
      } else {
        expect(created.status).toBe(200);
      }
    }
  });

  it("stops a code the page takes back, without a fresh authenticator code", async () => {
    const cancel = (code: unknown, browser = vault.browser) => browser.post("/api/devices/link-code/cancel", { code });
    // Six minutes in, the session is still fresh enough to make a code; when it's hidden, it no longer is.
    clock.advanceMinutes(6);
    const { verifier, challenge } = await pkce();
    const created = await (await linkCode(challenge)).json<any>();
    expect(created.expiresIn).toBe(5 * 60);
    clock.advanceMinutes(4.5);
    expect(await errorCode(await linkCode(challenge))).toBe("FRESH_TOTP_REQUIRED");

    expect((await cancel(created.code, new TestClient(ctx.env))).status).toBe(401);
    expect(await errorCode(await cancel("short"))).toBe("INVALID_REQUEST");
    expect(await errorCode(await cancel(undefined))).toBe("INVALID_REQUEST");
    expect(await (await cancel(created.code)).json<any>()).toEqual({ cancelled: true });
    expect(await errorCode(await exchange(created.code, verifier))).toBe("INVALID_GRANT");
    expect(await (await cancel(created.code)).json<any>()).toEqual({ cancelled: false });

    const events = await ctx.env.DB.prepare("SELECT event FROM audit_events WHERE event = 'device.link_code_cancelled'").all<{ event: string }>();
    expect(events.results).toHaveLength(1);
    expect((await (await vault.browser.get("/api/devices")).json<any>()).devices).toEqual([]);
  });

  it("leaves a code that was already used alone, and says so", async () => {
    const { verifier, challenge } = await pkce();
    const { code } = await (await linkCode(challenge)).json<any>();
    const linked = await (await exchange(code, verifier)).json<any>();

    const cancelled = await vault.browser.post("/api/devices/link-code/cancel", { code });
    expect(await cancelled.json<any>()).toEqual({ cancelled: false });
    expect((await new TestClient(ctx.env).get("/api/keyset", { bearer: linked.access_token })).status).toBe(200);
  });

  it("links only the kind of device it was made for", async () => {
    const { verifier, challenge } = await pkce();
    const { code } = await (await linkCode(challenge)).json<any>();
    const asMac = await new TestClient(ctx.env).post("/api/auth/token", {
      client: "macos",
      code,
      redirect_uri: REDIRECTS.macos,
      code_verifier: verifier
    });
    expect(await errorCode(asMac)).toBe("INVALID_GRANT");
  });
});

describe("codes and the session that made them", () => {
  /** A second browser, signed in and fresh, as a hijacked session would be. */
  async function otherBrowser(): Promise<TestClient> {
    clock.advanceSeconds(30);
    const { login } = await import("./harness.js");
    return login(ctx.env, vault, new TestClient(ctx.env, "198.51.100.77"));
  }

  /** An approval code and a link code made by `browser`, held back rather than traded. */
  async function heldCodes(browser: TestClient) {
    const approval = await pkce();
    const state = bytesToBase64Url(randomBytes(32));
    const page = await (await browser.get(authorizeUrl("ios", approval.challenge, state))).text();
    const requestToken = /name="request_token" value="([^"]+)"/u.exec(page)![1]!;
    const decided = await browser.request("POST", "/api/auth/authorize", { form: { request_token: requestToken, decision: "approve" } });
    const scan = await pkce();
    const shown = await (await browser.post("/api/devices/link-code", { client: "ios", codeChallenge: scan.challenge })).json<any>();
    return {
      approval: { code: new URL(decided.headers.get("location")!).searchParams.get("code")!, verifier: approval.verifier },
      link: { code: shown.code as string, verifier: scan.verifier }
    };
  }

  async function trade(held: { code: string; verifier: string }): Promise<Response> {
    return new TestClient(ctx.env).post("/api/auth/token", { client: "ios", code: held.code, redirect_uri: REDIRECTS.ios, code_verifier: held.verifier });
  }

  async function expectDead(codes: Awaited<ReturnType<typeof heldCodes>>) {
    expect(await errorCode(await trade(codes.approval))).toBe("INVALID_GRANT");
    expect(await errorCode(await trade(codes.link))).toBe("INVALID_GRANT");
  }

  it("ends a browser's codes when it signs out", async () => {
    const other = await otherBrowser();
    const codes = await heldCodes(other);
    expect((await other.post("/api/auth/logout")).status).toBe(200);
    await expectDead(codes);
    expect((await (await vault.browser.get("/api/devices")).json<any>()).devices).toEqual([]);
  });

  it("ends both kinds of code when the approving session expires", async () => {
    const codes = await heldCodes(vault.browser);
    await ctx.sql.run("UPDATE web_sessions SET expires_at = ?", new Date(Date.now() - 1000).toISOString());
    await expectDead(codes);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM devices")).toEqual({ n: 0 });
  });

  it("does not issue a device token when approval is revoked during code exchange", async () => {
    const codes = await heldCodes(vault.browser);
    const revoked = justBefore(ctx, /INSERT INTO devices/u, () =>
      ctx.sql.run("UPDATE web_sessions SET revoked_at = ?", new Date().toISOString())
    );
    expect(await errorCode(await trade(codes.approval))).toBe("INVALID_GRANT");
    expect(revoked()).toBe(true);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM devices")).toEqual({ n: 0 });
  });

  it("ends the codes of a browser signed out from another, and leaves the remaining browser's working", async () => {
    const other = await otherBrowser();
    const theirs = await heldCodes(other);
    const mine = await heldCodes(vault.browser);
    const sessions = (await (await vault.browser.get("/api/devices")).json<any>()).sessions;
    const target = sessions.find((session: { current: boolean }) => !session.current);
    expect((await vault.browser.delete(`/api/sessions/${target.id}`)).status).toBe(200);
    await expectDead(theirs);
    expect((await trade(mine.approval)).status).toBe(200);
    expect((await trade(mine.link)).status).toBe(200);
  });

  async function rotate(authKey = vault.authKey): Promise<Response> {
    const { base32Encode } = await import("@relocker/crypto/encoding");
    const seed = randomBytes(20);
    return vault.browser.post("/api/auth/totp/rotate", {
      authKey: bytesToBase64Url(authKey),
      totp: { seed: base32Encode(seed), code: await currentCode(seed) }
    });
  }

  async function changePassword(expectedVersion = 1): Promise<Response> {
    const { collections } = await (await vault.browser.get("/api/keyset/rewrap")).json<any>();
    const rewrapped: Record<string, unknown> = {};
    for (const [name, { wrappedKey }] of Object.entries<{ wrappedKey: string }>(collections)) {
      const key = vault.collectionKeys[name as keyof TestVault["collectionKeys"]]!;
      rewrapped[name] = { wrappedKey, writeProof: bytesToBase64Url(await writeProof(key)) };
    }
    return vault.browser.put("/api/keyset", {
      keysetId: vault.keysetId,
      expectedVersion,
      kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: bytesToBase64Url(randomBytes(16)) },
      authVerifier: bytesToBase64Url(randomBytes(32)),
      collections: rewrapped
    });
  }

  // Either step says something may have leaked, so no code from before it links a device: not
  // another browser's, and not one from the browser that took the step, which stays signed in.
  it.each([
    ["the authenticator is replaced", () => rotate()],
    ["the master password changes", () => changePassword()]
  ])("ends every browser's codes when %s", async (_, step) => {
    const theirs = await heldCodes(await otherBrowser());
    const mine = await heldCodes(vault.browser);
    expect((await step()).status).toBe(200);
    await expectDead(theirs);
    await expectDead(mine);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM devices")).toEqual({ n: 0 });
    // The browser that stayed can make new ones.
    expect((await trade((await heldCodes(vault.browser)).link)).status).toBe(200);
  });

  it("ends a code that is being traded as the authenticator is replaced", async () => {
    const mine = await heldCodes(vault.browser);
    const rotated = justBefore(ctx, /INSERT INTO devices/u, async () => expect((await rotate()).status).toBe(200));
    expect(await errorCode(await trade(mine.link))).toBe("INVALID_GRANT");
    expect(rotated()).toBe(true);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM devices")).toEqual({ n: 0 });
  });

  it("leaves codes alone when a change is refused", async () => {
    const mine = await heldCodes(vault.browser);
    expect((await rotate(randomBytes(32))).status).toBe(401);
    expect(await errorCode(await changePassword(2))).toBe("KEYSET_VERSION_CONFLICT");
    expect((await trade(mine.approval)).status).toBe(200);
    expect((await trade(mine.link)).status).toBe(200);
  });

  it("ends every code when the authenticator is recovered", async () => {
    const other = await otherBrowser();
    const theirs = await heldCodes(other);
    const mine = await heldCodes(vault.browser);
    ctx.env.RECOVERY_TOKEN = "recovery-token-for-tests-0123456789";
    const { base32Encode } = await import("@relocker/crypto/encoding");
    const seed = randomBytes(20);
    const recovered = await new TestClient(ctx.env).post("/api/auth/recover", {
      recoveryToken: ctx.env.RECOVERY_TOKEN,
      authKey: bytesToBase64Url(vault.authKey),
      totp: { seed: base32Encode(seed), code: await currentCode(seed) }
    });
    expect(recovered.status).toBe(200);
    await expectDead(theirs);
    await expectDead(mine);
  });

  it("still signs in while a signed-out session's link code is waiting to expire", async () => {
    const other = await otherBrowser();
    const { challenge } = await pkce();
    expect((await other.post("/api/devices/link-code", { client: "ios", codeChallenge: challenge })).status).toBe(200);
    await other.post("/api/auth/logout");
    // Signing in clears revoked sessions; one that a waiting code names must not stop it.
    clock.advanceSeconds(30);
    const { login } = await import("./harness.js");
    await login(ctx.env, vault);
    clock.advanceMinutes(6);
    clock.advanceSeconds(30);
    await login(ctx.env, vault);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM authorization_codes")).toEqual({ n: 0 });
  });
});

describe("device capabilities", () => {
  it("gives Chrome only the logins key and logins ciphertext, read-only", async () => {
    const token = await link("chrome");
    await vault.browser.post("/api/items", await itemBody(vault, { collection: "logins" }));
    await vault.browser.post(
      "/api/items",
      await itemBody(vault, {
        collection: "vault",
        payload: { v: 1, type: "note", title: "n", favorite: false, archived: false }
      })
    );
    const device = new TestClient(ctx.env, "198.51.100.20");

    const keyset = await (await device.get("/api/keyset", { bearer: token })).json<any>();
    expect(Object.keys(keyset.collections)).toEqual(["logins"]);

    const page = await (await device.get("/api/sync", { bearer: token })).json<any>();
    expect(page.items.map((item: { collection: string }) => item.collection)).toEqual(["logins"]);
    expect((await device.get("/api/sync?collections=vault", { bearer: token })).status).toBe(403);

    const write = await device.post("/api/items", await itemBody(vault, {}), { bearer: token, origin: null });
    expect(await errorCode(write)).toBe("COLLECTION_NOT_ALLOWED");
  });

  it("records a device's key fetch once per set of keys, not on every sync", async () => {
    const token = await link("ios");
    const device = new TestClient(ctx.env, "198.51.100.22");
    const reads = async () =>
      (await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM audit_events WHERE event = 'keyset.read'"))!.n;
    for (let i = 0; i < 3; i++) {
      clock.advanceSeconds(5);
      expect((await device.get("/api/keyset", { bearer: token })).status).toBe(200);
    }
    expect(await reads()).toBe(1);
    // A new password or Secret Key changes the keyset: the next fetch is worth recording again.
    clock.advanceSeconds(5);
    await ctx.sql.run("UPDATE keysets SET version = version + 1, updated_at = ?", new Date().toISOString());
    clock.advanceSeconds(5);
    await device.get("/api/keyset", { bearer: token });
    await device.get("/api/keyset", { bearer: token });
    expect(await reads()).toBe(2);
  });

  it("lets the Apple apps write logins and passkeys but not the vault collection", async () => {
    const token = await link("ios");
    const device = new TestClient(ctx.env, "198.51.100.21");
    const login = await device.post("/api/items", await itemBody(vault, { collection: "logins" }), { bearer: token, origin: null });
    expect(login.status).toBe(201);
    const secret = await device.post(
      "/api/items",
      await itemBody(vault, { collection: "vault", payload: { v: 1, type: "note", title: "n", favorite: false, archived: false } }),
      { bearer: token, origin: null }
    );
    expect(await errorCode(secret)).toBe("COLLECTION_NOT_ALLOWED");
    expect(await errorCode(await device.get("/api/devices", { bearer: token }))).toBe("WEB_SESSION_REQUIRED");
  });

  it("never falls back from a bad bearer token to the session cookie", async () => {
    const response = await vault.browser.get("/api/keyset", { bearer: `rlkd_${"A".repeat(43)}` });
    expect(response.status).toBe(401);
    expect(await errorCode(response)).toBe("TOKEN_UNKNOWN");
  });

  it("stops a revoked token at once", async () => {
    const token = await link("macos");
    const devices = await (await vault.browser.get("/api/devices")).json<any>();
    const id = devices.devices[0].id;
    expect(devices.devices[0]).toMatchObject({ clientType: "macos", label: "Work laptop" });
    expect((await vault.browser.delete(`/api/devices/${id}`)).status).toBe(200);
    const after = await new TestClient(ctx.env).get("/api/keyset", { bearer: token });
    expect(after.status).toBe(401);
    expect(await errorCode(after)).toBe("DEVICE_REVOKED");
  });

  it.each([
    ["chrome", 30],
    ["macos", 90]
  ] as const)("expires %s tokens after %i days, however often they're used", async (client, days) => {
    const token = await link(client);
    clock.advanceMinutes((days - 1) * 24 * 60);
    expect((await new TestClient(ctx.env).get("/api/keyset", { bearer: token })).status).toBe(200);
    clock.advanceMinutes(24 * 60 + 1);
    const expired = await new TestClient(ctx.env).get("/api/keyset", { bearer: token });
    expect(expired.status).toBe(401);
    expect(await errorCode(expired)).toBe("TOKEN_EXPIRED");
  });

  it("keeps expired devices visible and lets the owner revoke their cached vaults", async () => {
    const { token, deviceId } = await linkDevice("chrome");
    clock.advanceMinutes(31 * 24 * 60);
    const owner = await login(ctx.env, vault);
    const listed = await (await owner.get("/api/devices")).json<any>();
    expect(listed.devices.map((device: { id: string }) => device.id)).toContain(deviceId);
    expect(Date.parse(listed.devices[0].expiresAt)).toBeLessThan(Date.now());
    expect(await errorCode(await new TestClient(ctx.env).get("/api/keyset", { bearer: token }))).toBe("TOKEN_EXPIRED");
    expect((await owner.delete(`/api/devices/${deviceId}`)).status).toBe(200);
    expect(await errorCode(await new TestClient(ctx.env).get("/api/keyset", { bearer: token }))).toBe("DEVICE_REVOKED");
  });
});

/** The Mac service's own keys: what it would hold after adding its collection. */
async function agentWithCollection() {
  const { token, deviceId } = await linkDevice("agent");
  const agentKey = generateCollectionKey();
  const device = new TestClient(ctx.env, "198.51.100.30");
  const added = await device.post(
    "/api/keyset/collections",
    {
      keysetId: vault.keysetId,
      expectedVersion: 1,
      collection: "agent",
      wrappedKey: await wrapCollectionKey({ muk: vault.muk, keysetId: vault.keysetId, collection: "agent", collectionKey: agentKey }),
      writeVerifier: await writeVerifier(agentKey),
      authKey: bytesToBase64Url(vault.authKey)
    },
    { bearer: token, origin: null }
  );
  expect(added.status).toBe(201);
  expect(await added.json<any>()).toEqual({ ok: true, version: 2 });
  vault.collectionKeys.agent = agentKey;
  return { token, deviceId, agentKey, device };
}

function sshKeyPayload(): ItemPayload {
  return {
    v: 1,
    type: "ssh_key",
    title: "Mac mini – agents",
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
  };
}

describe("the Mac service", () => {
  it("is optional: it can't link unless the server turns it on", async () => {
    const { verifier, challenge } = await pkce();
    for (const setting of [undefined, "", "off", "yes", "true", "1"]) {
      if (setting === undefined) {
        delete ctx.env.MAC_SERVICE;
      } else {
        ctx.env.MAC_SERVICE = setting;
      }
      const page = await vault.browser.get(authorizeUrl("agent", challenge, "S".repeat(43)));
      expect(page.status).toBe(400);
      expect(await page.text()).toContain("The Mac service is turned off on this server");
      // The other clients link as before.
      expect((await vault.browser.get(authorizeUrl("chrome", challenge, "S".repeat(43)))).status).toBe(200);
    }

    // A link approved while it was on can't be finished once it is off.
    ctx.env.MAC_SERVICE = " On ";
    const { location } = await approve("agent", challenge);
    ctx.env.MAC_SERVICE = "off";
    const exchange = () =>
      new TestClient(ctx.env).post(
        "/api/auth/token",
        { client: "agent", code: location.searchParams.get("code"), redirect_uri: REDIRECTS.agent, code_verifier: verifier },
        { origin: null }
      );
    expect(await errorCode(await exchange())).toBe("INVALID_REQUEST");
    ctx.env.MAC_SERVICE = "on";
    expect((await exchange()).status).toBe(200);
  });

  it("is refused, not revoked, while the server has it turned off", async () => {
    const { token } = await agentWithCollection();
    const chrome = await link("chrome");
    const mac = new TestClient(ctx.env);
    expect((await mac.get("/api/keyset", { bearer: token })).status).toBe(200);

    delete ctx.env.MAC_SERVICE;
    for (const path of ["/api/keyset", "/api/sync"]) {
      const refused = await mac.get(path, { bearer: token });
      expect(refused.status).toBe(403);
      // Not DEVICE_REVOKED: that answer makes the Mac wipe its keys.
      expect(await errorCode(refused)).toBe("MAC_SERVICE_OFF");
    }
    expect((await mac.get("/api/keyset", { bearer: chrome })).status).toBe(200);
    // The web vault is unaffected, and still lists the Mac among its devices.
    const devices = await (await vault.browser.get("/api/devices")).json<any>();
    expect(devices.devices.map((device: any) => device.clientType).sort()).toEqual(["agent", "chrome"]);

    ctx.env.MAC_SERVICE = "on";
    expect((await mac.get("/api/keyset", { bearer: token })).status).toBe(200);
  });

  it("leaves a vault that never used it with nothing of its own", async () => {
    delete ctx.env.MAC_SERVICE;
    const keyset = await (await vault.browser.get("/api/keyset")).json<any>();
    expect(Object.keys(keyset.collections).sort()).toEqual(["logins", "passkeys", "vault"]);
    // The web vault can't add the collection itself, with the service on or off.
    const added = await vault.browser.post("/api/keyset/collections", { collection: "agent" });
    expect(await errorCode(added)).toBe("COLLECTION_NOT_ALLOWED");
    ctx.env.MAC_SERVICE = "on";
    expect(await errorCode(await vault.browser.post("/api/keyset/collections", { collection: "agent" }))).toBe("COLLECTION_NOT_ALLOWED");
  });

  it("links through a loopback redirect on any high port, and only the agent may", async () => {
    const { challenge } = await pkce();
    const port = "http://127.0.0.1:60123/callback";
    const { page, location } = await (async () => {
      const state = bytesToBase64Url(randomBytes(32));
      const page = await vault.browser.get(authorizeUrl("agent", challenge, state, { redirect_uri: port }));
      expect(page.status).toBe(200);
      const html = await page.clone().text();
      const requestToken = /name="request_token" value="([^"]+)"/u.exec(html)![1]!;
      const decided = await vault.browser.request("POST", "/api/auth/authorize", {
        form: { request_token: requestToken, decision: "approve" }
      });
      return { page, location: new URL(decided.headers.get("location")!) };
    })();
    expect(location.origin).toBe("http://127.0.0.1:60123");
    expect(location.pathname).toBe("/callback");
    // The form may post back only to this request's loopback port.
    const csp = page.headers.get("content-security-policy")!;
    expect(csp).toContain("form-action 'self' http://127.0.0.1:60123");
    expect(csp).not.toContain("chromiumapp.org");
    const html = await page.text();
    expect(html).toContain("the Relocker Mac service");
    expect(html).toContain("not your logins or passkeys");
    expect(html).toContain("<details><summary>Help</summary><p>What it gets is encrypted, and is unlocked only on the device.</p></details>");

    for (const redirect of [
      "http://localhost:60123/callback",
      "https://127.0.0.1:60123/callback",
      "http://127.0.0.1:80/callback",
      "http://127.0.0.1:60123/other",
      "http://127.0.0.1:99999/callback"
    ]) {
      const refused = await vault.browser.get(authorizeUrl("agent", challenge, "S".repeat(43), { redirect_uri: redirect }));
      expect(refused.status, redirect).toBe(400);
    }
    const chrome = await vault.browser.get(authorizeUrl("chrome", challenge, "S".repeat(43), { redirect_uri: port }));
    expect(chrome.status).toBe(400);
  });

  it("starts with no keys, and adds its own collection once, at the current keyset version", async () => {
    const { token } = await linkDevice("agent");
    const device = new TestClient(ctx.env, "198.51.100.30");
    const empty = await (await device.get("/api/keyset", { bearer: token })).json<any>();
    expect(empty.collections).toEqual({});

    const agentKey = generateCollectionKey();
    const body = async (overrides: Record<string, unknown> = {}) => ({
      keysetId: vault.keysetId,
      expectedVersion: 1,
      collection: "agent",
      wrappedKey: await wrapCollectionKey({ muk: vault.muk, keysetId: vault.keysetId, collection: "agent", collectionKey: agentKey }),
      writeVerifier: await writeVerifier(agentKey),
      authKey: bytesToBase64Url(vault.authKey),
      ...overrides
    });
    const post = async (json: unknown) => device.post("/api/keyset/collections", json, { bearer: token, origin: null });

    // An approved link alone can't add the collection: it must prove the master password and Secret Key.
    expect(await errorCode(await post(await body({ authKey: bytesToBase64Url(randomBytes(32)) })))).toBe("INVALID_CREDENTIALS");
    expect(await errorCode(await post(await body({ authKey: undefined })))).toBe("INVALID_CREDENTIALS");
    expect(await errorCode(await post(await body({ expectedVersion: 5 })))).toBe("KEYSET_VERSION_CONFLICT");
    expect((await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM keyset_collections"))!.n).toBe(3);
    expect((await post(await body({ collection: "vault" }))).status).toBe(400);

    expect((await post(await body())).status).toBe(201);
    const keyset = await (await device.get("/api/keyset", { bearer: token })).json<any>();
    expect(Object.keys(keyset.collections)).toEqual(["agent"]);
    expect(keyset.version).toBe(2);
    expect(await errorCode(await post(await body({ expectedVersion: 2 })))).toBe("COLLECTION_EXISTS");

    // The web app's keyset is unchanged, and it never sees the agent key there.
    const web = await (await vault.browser.get("/api/keyset")).json<any>();
    expect(Object.keys(web.collections).sort()).toEqual(["logins", "passkeys", "vault"]);
    const { events } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(events.map((event: { event: string }) => event.event)).toContain("keyset.collection_added");
  });

  it("reads, writes and deletes only the agent collection, and the web app can't touch it", async () => {
    const { token, device } = await agentWithCollection();
    await vault.browser.post("/api/items", await itemBody(vault, { collection: "logins" }));

    const item = await itemBody(vault, { collection: "agent", payload: sshKeyPayload() });
    const created = await device.post("/api/items", item, { bearer: token, origin: null });
    expect(created.status).toBe(201);

    const page = await (await device.get("/api/sync", { bearer: token })).json<any>();
    expect(page.items.map((row: { collection: string }) => row.collection)).toEqual(["agent"]);
    expect((await device.get("/api/sync?collections=logins", { bearer: token })).status).toBe(403);
    const login = await device.post("/api/items", await itemBody(vault, { collection: "logins" }), { bearer: token, origin: null });
    expect(await errorCode(login)).toBe("COLLECTION_NOT_ALLOWED");

    const webPage = await (await vault.browser.get("/api/sync")).json<any>();
    expect(webPage.items.map((row: { collection: string }) => row.collection)).toEqual(["logins"]);
    const webDelete = await vault.browser.delete(`/api/items/${item.id}`, {
      collection: "agent",
      keysetId: vault.keysetId,
      expectedRowVersion: 1,
      writeProof: item.writeProof
    });
    expect(await errorCode(webDelete)).toBe("COLLECTION_NOT_ALLOWED");

    // No fresh TOTP for the agent: the write proof is its gate.
    clock.advanceMinutes(60);
    const wrongProof = await device.delete(
      `/api/items/${item.id}`,
      { collection: "agent", keysetId: vault.keysetId, expectedRowVersion: 1, writeProof: bytesToBase64Url(randomBytes(32)) },
      { bearer: token, origin: null }
    );
    expect(wrongProof.status).toBe(403);
    const removed = await device.delete(
      `/api/items/${item.id}`,
      { collection: "agent", keysetId: vault.keysetId, expectedRowVersion: 1, writeProof: item.writeProof },
      { bearer: token, origin: null }
    );
    expect(removed.status).toBe(200);
  });

  it.each(["agent", "ios"] as const)("keeps %s's token alive while it's in use, with no hard limit, but expires an idle one after 90 days", async (client) => {
    const { token, expiresIn } = await linkDevice(client);
    expect(expiresIn).toBe(90 * 24 * 60 * 60);
    const use = () => new TestClient(ctx.env).get("/api/keyset", { bearer: token });
    for (let month = 0; month < 6; month += 1) {
      clock.advanceMinutes(80 * 24 * 60);
      expect((await use()).status).toBe(200);
    }
    clock.advanceMinutes(90 * 24 * 60 + 1);
    const idle = await use();
    expect(idle.status).toBe(401);
    expect(await errorCode(idle)).toBe("TOKEN_EXPIRED");
  });

  it("revokes the previous agent device when it re-links with that device's token, and only that", async () => {
    const first = await linkDevice("agent");
    const chrome = await linkDevice("chrome");
    clock.advanceSeconds(30);
    // Only the agent may name a previous device, and only by a well-formed token.
    for (const [client, previous] of [
      ["chrome", chrome.token],
      ["agent", first.deviceId]
    ] as const) {
      const { verifier, challenge } = await pkce();
      const { location } = await approve(client, challenge);
      const refused = await new TestClient(ctx.env).post("/api/auth/token", {
        client,
        code: location.searchParams.get("code"),
        redirect_uri: REDIRECTS[client],
        code_verifier: verifier,
        previous_device_token: previous
      });
      expect(refused.status).toBe(400);
    }

    // Naming a Chrome token revokes nothing: the previous device must be an agent.
    const second = await linkDevice("agent", { previous_device_token: chrome.token });
    expect((await new TestClient(ctx.env).get("/api/keyset", { bearer: chrome.token })).status).toBe(200);
    expect((await new TestClient(ctx.env).get("/api/keyset", { bearer: first.token })).status).toBe(200);

    const third = await linkDevice("agent", { previous_device_token: first.token });
    const old = await new TestClient(ctx.env).get("/api/keyset", { bearer: first.token });
    expect(await errorCode(old)).toBe("DEVICE_REVOKED");
    expect((await new TestClient(ctx.env).get("/api/keyset", { bearer: second.token })).status).toBe(200);
    expect((await new TestClient(ctx.env).get("/api/keyset", { bearer: third.token })).status).toBe(200);
  });

  it("lets a fresh web session remove an empty agent collection, and only an empty one", async () => {
    const { token, device } = await agentWithCollection();
    const remove = (expectedVersion: number) => vault.browser.delete("/api/keyset/collections/agent", { expectedVersion });
    expect(await errorCode(await remove(1))).toBe("KEYSET_VERSION_CONFLICT");

    const item = await itemBody(vault, { collection: "agent", payload: sshKeyPayload() });
    await device.post("/api/items", item, { bearer: token, origin: null });
    expect(await errorCode(await remove(2))).toBe("COLLECTION_NOT_EMPTY");
    await device.delete(
      `/api/items/${item.id}`,
      { collection: "agent", keysetId: vault.keysetId, expectedRowVersion: 1, writeProof: item.writeProof },
      { bearer: token, origin: null }
    );

    const removed = await remove(2);
    expect(removed.status).toBe(200);
    expect(await removed.json<any>()).toEqual({ ok: true, version: 3 });
    const all = await (await vault.browser.get("/api/keyset/rewrap")).json<any>();
    expect(Object.keys(all.collections)).not.toContain("agent");
    expect(await errorCode(await remove(3))).toBe("COLLECTION_NOT_FOUND");
    // Asking again moves nothing: a version bump here would fail a master password change under way.
    expect((await (await vault.browser.get("/api/keyset")).json<any>()).version).toBe(3);
    clock.advanceMinutes(11);
    expect(await errorCode(await remove(4))).toBe("FRESH_TOTP_REQUIRED");
  });

  /** Runs `meanwhile` just before the next batch that writes items, as if it committed while the request was in flight. */
  const ITEM_WRITE = /\b(INSERT INTO|UPDATE) items\b/u;

  it("never writes an item into an agent collection removed while the write was in flight", async () => {
    const { token, device } = await agentWithCollection();
    const item = await itemBody(vault, { collection: "agent", payload: sshKeyPayload() });
    let removal: Response | undefined;
    justBefore(ctx, ITEM_WRITE, async () => {
      removal = await vault.browser.delete("/api/keyset/collections/agent", { expectedVersion: 2 });
    });
    const created = await device.post("/api/items", item, { bearer: token, origin: null });

    expect(removal?.status).toBe(200);
    expect(await errorCode(created)).toBe("INVALID_WRITE_PROOF");
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM items WHERE collection = 'agent' AND deleted_at IS NULL")).toEqual({ n: 0 });
    // Nothing is stranded: the collection is simply gone, and the agent can add it again.
    expect(await errorCode(await vault.browser.delete("/api/keyset/collections/agent", { expectedVersion: 3 }))).toBe("COLLECTION_NOT_FOUND");
  });

  it("makes the write proof part of every item write, so a verifier that changes in flight stops it", async () => {
    const item = await itemBody(vault, {});
    expect((await vault.browser.post("/api/items", item)).status).toBe(201);
    const replaceVerifier = () =>
      ctx.sql.run("UPDATE keyset_collections SET write_verifier = ? WHERE collection = 'logins'", bytesToBase64Url(randomBytes(32)));
    const stored = () => ctx.sql.get("SELECT row_version, ciphertext IS NULL AS deleted FROM items WHERE id = ?", item.id);
    const before = await stored();

    const update = await itemBody(vault, { id: item.id, rowVersion: 2 });
    const changedOnUpdate = justBefore(ctx, ITEM_WRITE, replaceVerifier);
    const updated = await vault.browser.put(`/api/items/${item.id}`, { ...update, expectedRowVersion: 1 });
    expect(changedOnUpdate()).toBe(true);
    expect(await errorCode(updated)).toBe("INVALID_WRITE_PROOF");
    expect(await stored()).toEqual(before);

    await ctx.sql.run("UPDATE keyset_collections SET write_verifier = ? WHERE collection = 'logins'", await writeVerifier(vault.collectionKeys.logins));
    const changedOnDelete = justBefore(ctx, ITEM_WRITE, replaceVerifier);
    const deleted = await vault.browser.delete(`/api/items/${item.id}`, {
      collection: "logins",
      keysetId: vault.keysetId,
      expectedRowVersion: 1,
      writeProof: item.writeProof
    });
    expect(changedOnDelete()).toBe(true);
    expect(await errorCode(deleted)).toBe("INVALID_WRITE_PROOF");
    expect(await stored()).toEqual(before);
  });

  it("keeps answering DEVICE_REVOKED after the revoked device's expiry and a clean-up", async () => {
    const chrome = await linkDevice("chrome");
    const devices = await (await vault.browser.get("/api/devices")).json<any>();
    await vault.browser.delete(`/api/devices/${devices.devices[0].id}`);
    clock.advanceMinutes(31 * 24 * 60);
    // Signing in prunes expired rows.
    const { login } = await import("./harness.js");
    await login(ctx.env, vault);
    const answer = await new TestClient(ctx.env).get("/api/keyset", { bearer: chrome.token });
    expect(await errorCode(answer)).toBe("DEVICE_REVOKED");
  });

  it("uploads its audit events in batches, all or nothing", async () => {
    const { token } = await linkDevice("agent");
    const post = (json: unknown) => new TestClient(ctx.env).post("/api/audit", json, { bearer: token, origin: null });
    const events = ["lease.started", "ssh.signed", "github.token_minted", "ssh.refused", "lease.ended", "agent.wiped"].map(
      (event) => ({ event })
    );
    const batch = await post({ events });
    expect(batch.status).toBe(201);
    expect(await batch.json<any>()).toEqual({ ok: true, recorded: 6 });

    const count = async () => (await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM audit_events"))!.n;
    const before = await count();
    expect((await post({ events: [{ event: "ssh.signed" }, { event: "nope" }] })).status).toBe(400);
    expect((await post({ events: [] })).status).toBe(400);
    expect((await post({ events: Array.from({ length: 101 }, () => ({ event: "ssh.signed" })) })).status).toBe(400);
    expect(await count()).toBe(before);

    const { events: listed } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(listed.filter((event: { clientType: string }) => event.clientType === "agent").map((event: { event: string }) => event.event)).toEqual(
      expect.arrayContaining(events.map((event) => event.event))
    );
  });
});

describe("audit", () => {
  it("records client events without site metadata and lists them to the web app", async () => {
    const token = await link("chrome");
    const itemId = crypto.randomUUID();
    const reported = await new TestClient(ctx.env).post(
      "/api/audit",
      { event: "login.filled", itemId },
      { bearer: token, origin: null }
    );
    expect(reported.status).toBe(201);
    expect(
      (await new TestClient(ctx.env).post("/api/audit", { event: "anything.else" }, { bearer: token, origin: null })).status
    ).toBe(400);

    const { events } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(events[0]).toMatchObject({ event: "login.filled", clientType: "chrome", itemId, actorType: "device" });
    expect(Object.keys(events[0]).sort()).toEqual(
      ["actorId", "actorType", "clientType", "createdAt", "event", "id", "itemId"].sort()
    );
    expect(events.map((event: { event: string }) => event.event)).toContain("device.linked");
    expect(events.map((event: { event: string }) => event.event)).toContain("account.created");
  });

  it("pages through events written in the same millisecond without skipping any", async () => {
    const token = await link("chrome");
    for (let index = 0; index < 150; index += 1) {
      await new TestClient(ctx.env).post("/api/audit", { event: "login.copied" }, { bearer: token, origin: null });
    }
    const total = (await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM audit_events"))!.n;
    const seen: string[] = [];
    let before: string | null = null;
    do {
      const page: { events: { id: string }[]; before: string | null } = await (
        await vault.browser.get(`/api/audit${before ? `?before=${before}` : ""}`)
      ).json<any>();
      seen.push(...page.events.map((event) => event.id));
      before = page.before;
    } while (before);
    expect(seen).toHaveLength(total);
    expect(new Set(seen).size).toBe(total);
  });

  it("limits the events one device reports in a day, all or nothing, and says so once in the log", async () => {
    const token = await link("chrome");
    const device = new TestClient(ctx.env, "198.51.100.50");
    const post = (count: number) =>
      device.post("/api/audit", { events: Array.from({ length: count }, () => ({ event: "login.copied" })) }, { bearer: token, origin: null });
    const reported = async () =>
      (await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM audit_events WHERE actor_type = 'device' AND event = 'login.copied'"))!.n;
    const markers = async () =>
      (await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM audit_events WHERE event = 'audit.limit_reached'"))!.n;

    for (let batch = 0; batch < 19; batch += 1) {
      expect((await post(100)).status).toBe(201);
    }
    expect((await post(50)).status).toBe(201);
    // A batch that would cross the limit is refused whole.
    const over = await post(100);
    expect(over.status).toBe(429);
    expect(await errorCode(over)).toBe("TOO_MANY_EVENTS");
    expect(Number(over.headers.get("retry-after"))).toBeGreaterThan(0);
    expect(await reported()).toBe(1950);
    expect((await post(50)).status).toBe(201);
    expect(await errorCode(await post(1))).toBe("TOO_MANY_EVENTS");
    expect(await reported()).toBe(2000);
    // The owner sees that it happened, once, attributed to that device.
    expect(await markers()).toBe(1);
    const { events } = await (await vault.browser.get("/api/audit")).json<any>();
    expect(events.find((event: { event: string }) => event.event === "audit.limit_reached")).toMatchObject({ clientType: "chrome", actorType: "device" });

    // Other devices and the web app keep their own allowance.
    const other = await link("chrome");
    expect((await new TestClient(ctx.env).post("/api/audit", { event: "login.filled" }, { bearer: other, origin: null })).status).toBe(201);
    expect((await vault.browser.post("/api/audit", { event: "secret.revealed" })).status).toBe(201);
    // The next day, the device can report again.
    clock.advanceMinutes(24 * 60);
    expect((await post(100)).status).toBe(201);
  });

  it("holds the daily limit when batches arrive at once", async () => {
    const token = await link("chrome");
    const batch = { events: Array.from({ length: 100 }, () => ({ event: "login.filled" })) };
    const answers = await Promise.all(
      Array.from({ length: 25 }, () => new TestClient(ctx.env).post("/api/audit", batch, { bearer: token, origin: null }))
    );
    expect(answers.filter((answer) => answer.status === 201)).toHaveLength(20);
    expect(answers.filter((answer) => answer.status === 429)).toHaveLength(5);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM audit_events WHERE event = 'login.filled'")).toEqual({ n: 2000 });
  });

  it("takes an event only from a client that can read what it is about", async () => {
    const chrome = await link("chrome");
    const agent = await link("agent");
    const report = (event: string, bearer?: string) =>
      bearer ? new TestClient(ctx.env).post("/api/audit", { event }, { bearer, origin: null }) : vault.browser.post("/api/audit", { event });
    // Chrome reads logins only: no agent events, no passkeys.
    for (const event of ["agent.wiped", "ssh.signed", "passkey.used"]) {
      expect(await errorCode(await report(event, chrome)), event).toBe("INVALID_REQUEST");
    }
    expect(await errorCode(await report("login.filled", agent))).toBe("INVALID_REQUEST");
    expect(await errorCode(await report("ssh.signed"))).toBe("INVALID_REQUEST");
    // A batch with one such event is refused whole.
    const mixed = await new TestClient(ctx.env).post("/api/audit", { events: [{ event: "login.filled" }, { event: "agent.wiped" }] }, { bearer: chrome, origin: null });
    expect(mixed.status).toBe(400);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM audit_events WHERE event IN ('agent.wiped', 'ssh.signed', 'passkey.used')")).toEqual({ n: 0 });

    for (const [event, bearer] of [["login.filled", chrome], ["totp.copied", chrome], ["agent.wiped", agent], ["secret.copied", undefined], ["passkey.used", undefined]] as const) {
      expect((await report(event, bearer)).status, event).toBe(201);
    }
  });

  it("keeps the reauth code usable for reauth only once", async () => {
    clock.advanceSeconds(30);
    const code = await currentCode(vault.totpSeed);
    expect((await vault.browser.post("/api/auth/reauth", { totpCode: code })).status).toBe(200);
    expect((await vault.browser.post("/api/auth/reauth", { totpCode: code })).status).toBe(400);
  });
});
