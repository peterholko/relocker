import { generateCollectionKey } from "@relocker/crypto";
import { base32Encode, base64UrlToBytes, bytesToBase64Url, randomBytes } from "@relocker/crypto/encoding";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { app } from "../src/index.js";

import {
  ORIGIN,
  SETUP_TOKEN,
  TestClient,
  createContext,
  currentCode,
  errorCode,
  justBefore,
  login,
  recordQueries,
  setCookies,
  setUpVault,
  setupBody,
  useClock,
  type TestContext
} from "./harness.js";

let clock: ReturnType<typeof useClock>;
let ctx: TestContext;

beforeEach(async () => {
  clock = useClock();
  ctx = await createContext();
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
});

function freshVaultInput() {
  return {
    keysetId: crypto.randomUUID(),
    authKey: randomBytes(32),
    muk: randomBytes(32),
    collectionKeys: { logins: generateCollectionKey(), passkeys: generateCollectionKey(), vault: generateCollectionKey() },
    totpSeed: randomBytes(20)
  };
}

async function totpRow() {
  return (await ctx.sql.get<{
    failed_count: number;
    lockout_count: number;
    locked_until: string | null;
  }>("SELECT failed_count, lockout_count, locked_until FROM totp_factors"))!;
}

describe("setup", () => {
  it("is disabled without a SETUP_TOKEN secret", async () => {
    ctx = await createContext({ SETUP_TOKEN: undefined });
    const response = await new TestClient(ctx.env).post("/api/setup", await setupBody(freshVaultInput()));
    expect(response.status).toBe(404);
  });

  it("creates the account, a fresh __Host- session and public KDF parameters", async () => {
    const input = freshVaultInput();
    const browser = new TestClient(ctx.env);
    const response = await browser.post("/api/setup", await setupBody(input));
    expect(response.status).toBe(201);
    expect(setCookies(response)[0]).toMatch(/^__Host-relocker_session=.+; .*HttpOnly.*; Secure.*SameSite=Lax/iu);

    const session = await (await browser.get("/api/session")).json<any>();
    expect(session).toMatchObject({ authenticated: true, clientType: "web" });
    expect(session.freshUntil).toBeTruthy();

    const params = await (await new TestClient(ctx.env).get("/api/auth/params")).json<any>();
    expect(params).toEqual({
      configured: true,
      keysetId: input.keysetId,
      kdf: { algorithm: "pbkdf2-sha256", iterations: 600_000, salt: expect.any(String) }
    });
  });

  it("stores no plaintext TOTP seed", async () => {
    const input = freshVaultInput();
    await new TestClient(ctx.env).post("/api/setup", await setupBody(input));
    const row = (await ctx.sql.get<{ seed_ciphertext: string }>("SELECT seed_ciphertext FROM totp_factors"))!;
    expect(row.seed_ciphertext).not.toContain(base32Encode(input.totpSeed));
    const hex = (bytes: Uint8Array) => Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(" ");
    expect(hex(base64UrlToBytes(row.seed_ciphertext))).not.toContain(hex(input.totpSeed));
  });

  it("works once: a second setup is refused, even with the same token", async () => {
    await new TestClient(ctx.env).post("/api/setup", await setupBody(freshVaultInput()));
    const again = await new TestClient(ctx.env).post("/api/setup", await setupBody(freshVaultInput()));
    expect(again.status).toBe(403);
    expect(await errorCode(again)).toBe("TOKEN_ALREADY_USED");
  });

  it("refuses a wrong code and writes nothing", async () => {
    const body = await setupBody(freshVaultInput());
    body.totp.code = body.totp.code === "000000" ? "111111" : "000000";
    const response = await new TestClient(ctx.env).post("/api/setup", body);
    expect(response.status).toBe(400);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM accounts")).toEqual({ n: 0 });
  });

  it.each([
    ["iterations under the floor", (body: any) => (body.keyset.kdf.iterations = 599_999)],
    ["a missing collection", (body: any) => delete body.keyset.collections.vault],
    ["an unknown collection", (body: any) => (body.keyset.collections.extra = body.keyset.collections.vault)],
    ["an uppercase keyset ID", (body: any) => (body.keyset.id = body.keyset.id.toUpperCase())],
    ["a short wrapped key", (body: any) => (body.keyset.collections.logins.wrappedKey = "AAAA")]
  ])("refuses %s", async (_, mutate) => {
    const body = await setupBody(freshVaultInput());
    mutate(body);
    const response = await new TestClient(ctx.env).post("/api/setup", body);
    expect(response.status).toBe(400);
  });

  it("throttles wrong setup tokens per network", async () => {
    const attacker = new TestClient(ctx.env, "198.51.100.66");
    const body = await setupBody({ ...freshVaultInput(), setupToken: "wrong" });
    for (let attempt = 0; attempt < 5; attempt += 1) {
      expect((await attacker.post("/api/setup", body)).status).toBe(403);
    }
    expect((await attacker.post("/api/setup", body)).status).toBe(429);
    // The owner, elsewhere, is unaffected.
    expect((await new TestClient(ctx.env).post("/api/setup", await setupBody(freshVaultInput()))).status).toBe(201);
  });
});

describe("sign-in", () => {
  it("signs in with authKey and a TOTP code", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const browser = await login(ctx.env, vault);
    expect(await (await browser.get("/api/session")).json<any>()).toMatchObject({ authenticated: true });
  });

  it("does not issue a session if the keyset changes after credentials were checked", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const sessionsBefore = (await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM web_sessions"))!.n;
    const changed = justBefore(ctx, /INSERT INTO web_sessions/u, () =>
      ctx.sql.run("UPDATE keysets SET version = version + 1 WHERE id = ?", vault.keysetId)
    );
    const response = await new TestClient(ctx.env).post("/api/auth/login", {
      authKey: bytesToBase64Url(vault.authKey),
      totpCode: await currentCode(vault.totpSeed)
    });
    expect(changed()).toBe(true);
    expect(await errorCode(response)).toBe("CREDENTIALS_CHANGED");
    expect(setCookies(response)).toEqual([]);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM web_sessions")).toEqual({ n: sessionsBefore });
  });

  it("does not consume an old authenticator code after its seed changes", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const { sealTotpSeed } = await import("../src/server-keys.js");
    const account = (await ctx.sql.get<{ id: string }>("SELECT id FROM accounts"))!;
    const replacement = await sealTotpSeed(ctx.env, account.id, randomBytes(20));
    const changed = justBefore(ctx, /UPDATE totp_factors SET last_used_step/u, () =>
      ctx.sql.run("UPDATE totp_factors SET seed_ciphertext = ?", replacement)
    );
    const response = await new TestClient(ctx.env).post("/api/auth/login", {
      authKey: bytesToBase64Url(vault.authKey),
      totpCode: await currentCode(vault.totpSeed)
    });
    expect(changed()).toBe(true);
    expect(await errorCode(response)).toBe("INVALID_CREDENTIALS");
    expect(await totpRow()).toEqual({ failed_count: 0, lockout_count: 0, locked_until: null });
  });

  it("never touches the TOTP factor for a wrong authKey, so strangers can't lock the owner out", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    for (let attempt = 0; attempt < 9; attempt += 1) {
      const stranger = new TestClient(ctx.env, "198.51.100.66");
      const response = await stranger.post("/api/auth/login", {
        authKey: bytesToBase64Url(randomBytes(32)),
        totpCode: "123456"
      });
      expect(response.status).toBe(401);
      expect(await errorCode(response)).toBe("INVALID_CREDENTIALS");
    }
    expect(await totpRow()).toEqual({ failed_count: 0, lockout_count: 0, locked_until: null });
    await login(ctx.env, vault);
  });

  it("throttles a network after ten wrong authKeys, without affecting others", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const attacker = new TestClient(ctx.env, "198.51.100.66");
    const guess = { authKey: bytesToBase64Url(randomBytes(32)), totpCode: "123456" };
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect((await attacker.post("/api/auth/login", guess)).status).toBe(401);
    }
    const throttled = await attacker.post("/api/auth/login", guess);
    expect(throttled.status).toBe(429);
    expect(Number(throttled.headers.get("retry-after"))).toBeGreaterThan(0);
    await login(ctx.env, vault);
  });

  it("locks TOTP after five wrong codes behind a correct authKey", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const right = await currentCode(vault.totpSeed);
    const wrong = right === "000000" ? "111111" : "000000";
    const client = new TestClient(ctx.env);
    for (let attempt = 0; attempt < 4; attempt += 1) {
      const response = await client.post("/api/auth/login", { authKey: bytesToBase64Url(vault.authKey), totpCode: wrong });
      expect(response.status).toBe(401);
    }
    const locked = await client.post("/api/auth/login", { authKey: bytesToBase64Url(vault.authKey), totpCode: wrong });
    expect(locked.status).toBe(429);
    expect(await errorCode(locked)).toBe("TOTP_LOCKED");
    expect(Number(locked.headers.get("retry-after"))).toBe(15 * 60);

    // Even the right code is refused until the lock ends, then works.
    const during = await client.post("/api/auth/login", { authKey: bytesToBase64Url(vault.authKey), totpCode: right });
    expect(during.status).toBe(429);
    clock.advanceMinutes(15);
    await login(ctx.env, vault);
    expect(await totpRow()).toEqual({ failed_count: 0, lockout_count: 0, locked_until: null });
  });

  it("doubles the lockout after consecutive lockouts", async () => {
    const vault = await setUpVault(ctx.env);
    const client = new TestClient(ctx.env);
    const wrongLogin = async () =>
      client.post("/api/auth/login", { authKey: bytesToBase64Url(vault.authKey), totpCode: "000000" });
    for (let attempt = 0; attempt < 5; attempt += 1) {
      await wrongLogin();
    }
    clock.advanceMinutes(15);
    for (let attempt = 0; attempt < 4; attempt += 1) {
      await wrongLogin();
    }
    const second = await wrongLogin();
    expect(Number(second.headers.get("retry-after"))).toBe(30 * 60);
  });

  it("refuses a replayed code", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const code = await currentCode(vault.totpSeed);
    const first = await new TestClient(ctx.env).post("/api/auth/login", { authKey: bytesToBase64Url(vault.authKey), totpCode: code });
    expect(first.status).toBe(200);
    const replay = await new TestClient(ctx.env).post("/api/auth/login", { authKey: bytesToBase64Url(vault.authKey), totpCode: code });
    expect(replay.status).toBe(401);
  });

  it("requires the vault's exact origin for cookie and sign-in requests", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const body = { authKey: bytesToBase64Url(vault.authKey), totpCode: await currentCode(vault.totpSeed) };
    for (const origin of [null, "https://evil.test", "https://sub.relocker.test", "http://relocker.test"]) {
      const response = await new TestClient(ctx.env).post("/api/auth/login", body, { origin });
      expect(response.status).toBe(403);
      expect(await errorCode(response)).toBe("INVALID_ORIGIN");
    }
  });

  it("ends a session after 30 idle minutes, and after 12 hours however active", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceMinutes(31);
    expect(await (await vault.browser.get("/api/session")).json<any>()).toEqual({ authenticated: false });

    const browser = await login(ctx.env, vault);
    for (let elapsed = 0; elapsed < 12 * 60; elapsed += 25) {
      clock.advanceMinutes(25);
      const session = await (await browser.get("/api/session")).json<any>();
      expect(session.authenticated).toBe(elapsed + 25 < 12 * 60);
    }
  });

  it("logs out by revoking the session", async () => {
    const vault = await setUpVault(ctx.env);
    expect((await vault.browser.post("/api/auth/logout")).status).toBe(200);
    expect(vault.browser.cookies.size).toBe(0);
    expect(await (await vault.browser.get("/api/session")).json<any>()).toEqual({ authenticated: false });
  });
});

describe("fresh TOTP", () => {
  it("goes stale after ten minutes and comes back with reauth", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceMinutes(11);
    const stale = await vault.browser.delete(`/api/devices/${crypto.randomUUID()}`);
    expect(await errorCode(stale)).toBe("FRESH_TOTP_REQUIRED");

    const reauth = await vault.browser.post("/api/auth/reauth", { totpCode: await currentCode(vault.totpSeed) });
    expect(reauth.status).toBe(200);
    const fresh = await vault.browser.delete(`/api/devices/${crypto.randomUUID()}`);
    expect(await errorCode(fresh)).toBe("DEVICE_NOT_FOUND");
  });
});

describe("TOTP rotation and recovery", () => {
  it("rotates the seed with authKey and a code from the new seed", async () => {
    const vault = await setUpVault(ctx.env);
    const newSeed = randomBytes(20);
    const response = await vault.browser.post("/api/auth/totp/rotate", {
      authKey: bytesToBase64Url(vault.authKey),
      totp: { seed: base32Encode(newSeed), code: await currentCode(newSeed) }
    });
    expect(response.status).toBe(200);
    clock.advanceSeconds(30);
    await login(ctx.env, { ...vault, totpSeed: newSeed });
  });

  it("is disabled without a RECOVERY_TOKEN secret", async () => {
    await setUpVault(ctx.env);
    const response = await new TestClient(ctx.env).post("/api/auth/recover", {});
    expect(response.status).toBe(404);
  });

  it("replaces a lost authenticator only with the recovery token and authKey, once", async () => {
    const vault = await setUpVault(ctx.env);
    ctx.env.RECOVERY_TOKEN = "recovery-token-for-tests-0123456";
    const newSeed = randomBytes(20);
    const recover = (overrides: Record<string, unknown>) =>
      currentCode(newSeed).then((code) =>
        new TestClient(ctx.env).post("/api/auth/recover", {
          recoveryToken: "recovery-token-for-tests-0123456",
          authKey: bytesToBase64Url(vault.authKey),
          totp: { seed: base32Encode(newSeed), code },
          ...overrides
        })
      );

    expect((await recover({ recoveryToken: "wrong" })).status).toBe(403);
    expect((await recover({ authKey: bytesToBase64Url(randomBytes(32)) })).status).toBe(401);
    // A right token doesn't give the attempt back while authKey is wrong: guesses stay counted.
    const statuses: number[] = [];
    for (let i = 0; i < 4; i++) statuses.push((await recover({ authKey: bytesToBase64Url(randomBytes(32)) })).status);
    expect(statuses).toEqual([401, 401, 401, 429]);
    clock.advanceMinutes(16);
    const recovered = await recover({});
    expect(recovered.status).toBe(200);

    // Every earlier session is gone, the old seed no longer works, the new one does.
    expect(await (await vault.browser.get("/api/session")).json<any>()).toEqual({ authenticated: false });
    clock.advanceSeconds(30);
    const oldSeed = await new TestClient(ctx.env).post("/api/auth/login", {
      authKey: bytesToBase64Url(vault.authKey),
      totpCode: await currentCode(vault.totpSeed)
    });
    expect(oldSeed.status).toBe(401);
    await login(ctx.env, { ...vault, totpSeed: newSeed });

    const reuse = await recover({});
    expect(await errorCode(reuse)).toBe("TOKEN_ALREADY_USED");
  });
});

describe("headers", () => {
  it("sends a strict CSP and no-store on API responses", async () => {
    const response = await new TestClient(ctx.env).get("/api/health");
    expect(response.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(response.headers.get("content-security-policy")).toContain("frame-ancestors 'none'");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("strict-transport-security")).toBeNull();
  });

  it("lets no script register a Trusted Types policy, and allows images from the vault only", async () => {
    const csp = (await new TestClient(ctx.env).get("/api/health")).headers.get("content-security-policy")!.split("; ");
    // require-trusted-types-for alone still lets any script make a policy, a default one included.
    expect(csp).toContain("require-trusted-types-for 'script'");
    expect(csp).toContain("trusted-types 'none'");
    expect(csp.filter((directive) => directive.startsWith("img-src"))).toEqual(["img-src 'self'"]);
  });

  it("marks every HTML page no-transform, so the edge can't add scripts to it", async () => {
    const html = (body: string) => new Response(body, { headers: { "content-type": "text/html; charset=utf-8" } });
    ctx = await createContext({
      ASSETS: { fetch: async (request: Request) => new URL(request.url).pathname.startsWith("/assets/")
        ? new Response("console.log(1)", { headers: { "content-type": "text/javascript" } })
        : html("<!doctype html><title>Relocker</title>") } as unknown as Fetcher
    });
    const client = new TestClient(ctx.env);
    const page = await client.get("/setup");
    expect(page.headers.get("cache-control")).toBe("no-cache, no-transform");
    expect(page.headers.get("content-security-policy")).toContain("script-src 'self'");
    expect(page.headers.get("content-security-policy")).toContain("manifest-src 'self'");
    const script = await client.get("/assets/index.js");
    expect(script.headers.get("cache-control")).toBeNull();
    const api = await client.get("/api/health");
    expect(api.headers.get("cache-control")).toBe("no-store");
  });

  it("redirects plain HTTP to the canonical origin in production, with HSTS", async () => {
    ctx = await createContext({ APP_ENV: "production" });
    const redirect = await app.request("http://relocker.test/api/session?x=1", {}, ctx.env);
    expect(redirect.status).toBe(308);
    expect(redirect.headers.get("location")).toBe(`${ORIGIN}/api/session?x=1`);
    const response = await app.request(`${ORIGIN}/api/health`, {}, ctx.env);
    expect(response.headers.get("strict-transport-security")).toContain("preload");
  });

  it("refuses non-JSON bodies and oversized ones", async () => {
    const client = new TestClient(ctx.env);
    const text = await client.request("POST", "/api/auth/login", {
      headers: { "content-type": "text/plain" }
    });
    expect(text.status).toBe(415);
    const big = await client.post("/api/auth/login", { authKey: "A".repeat(5000) });
    expect(big.status).toBe(413);
    expect(SETUP_TOKEN).toBeTruthy();
  });
});

describe("review fixes", () => {
  it("counts sign-in attempts before checking them, so a burst can't outrun the limit", async () => {
    const vault = await setUpVault(ctx.env);
    const attempts = await Promise.all(
      Array.from({ length: 30 }, () =>
        new TestClient(ctx.env, "198.51.100.77").post("/api/auth/login", { authKey: bytesToBase64Url(randomBytes(32)), totpCode: "000000" })
      )
    );
    const codes = await Promise.all(attempts.map((response) => errorCode(response)));
    expect(codes.filter((code) => code === "INVALID_CREDENTIALS").length).toBeLessThanOrEqual(10);
    expect(codes.filter((code) => code === "TOO_MANY_ATTEMPTS").length).toBeGreaterThanOrEqual(20);
    // A successful sign-in from another network isn't affected, and successes don't use up the limit.
    for (let index = 0; index < 12; index += 1) {
      clock.advanceSeconds(30);
      await login(ctx.env, vault, new TestClient(ctx.env, "203.0.113.50"));
    }
  });

  it("keeps each IPv4 client in its own bucket when a proxy writes it inside IPv6 or with a port", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const guess = { authKey: bytesToBase64Url(randomBytes(32)), totpCode: "123456" };
    const stranger = new TestClient(ctx.env, "::ffff:198.51.100.23");
    for (let attempt = 0; attempt < 10; attempt += 1) {
      expect(await errorCode(await stranger.post("/api/auth/login", guess))).toBe("INVALID_CREDENTIALS");
    }
    expect(await errorCode(await stranger.post("/api/auth/login", guess))).toBe("TOO_MANY_ATTEMPTS");
    // The same client written another way is the same client.
    expect(await errorCode(await new TestClient(ctx.env, "198.51.100.23:4711").post("/api/auth/login", guess))).toBe("TOO_MANY_ATTEMPTS");
    // Everyone else, written either way, is unaffected.
    await login(ctx.env, vault, new TestClient(ctx.env, "::ffff:203.0.113.7"));
    clock.advanceSeconds(30);
    await login(ctx.env, vault, new TestClient(ctx.env, "203.0.113.9:4711"));
    // So is a client whose address doesn't parse: it isn't in a bucket shared with every other one.
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await new TestClient(ctx.env, "unparseable-a").post("/api/auth/login", guess);
    }
    clock.advanceSeconds(30);
    await login(ctx.env, vault, new TestClient(ctx.env, "unparseable-b"));
  });

  it("refuses attempts over the limit without writing anything", async () => {
    await setUpVault(ctx.env);
    const stranger = new TestClient(ctx.env, "198.51.100.66");
    const guess = { authKey: bytesToBase64Url(randomBytes(32)), totpCode: "123456" };
    for (let attempt = 0; attempt < 10; attempt += 1) {
      await stranger.post("/api/auth/login", guess);
    }
    const queries = recordQueries(ctx);
    for (let attempt = 0; attempt < 20; attempt += 1) {
      expect(await errorCode(await stranger.post("/api/auth/login", guess))).toBe("TOO_MANY_ATTEMPTS");
    }
    expect(queries.length).toBeGreaterThanOrEqual(20);
    expect(queries.filter((sql) => !/^\s*SELECT\b/iu.test(sql))).toEqual([]);
    expect(await ctx.sql.get("SELECT SUM(failures) AS failures FROM auth_throttle")).toEqual({ failures: 10 });
  });

  it("doesn't let an Authorization header that authenticates nothing skip the Origin check", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const credentials = async () => ({ authKey: bytesToBase64Url(vault.authKey), totpCode: await currentCode(vault.totpSeed) });
    for (const authorization of ["junk", "Bearer nonsense", `Bearer rlkd_${"A".repeat(43)}`]) {
      for (const origin of ["https://evil.example", null]) {
        const signIn = await new TestClient(ctx.env).post("/api/auth/login", await credentials(), { origin, headers: { authorization } });
        expect(signIn.status, `${authorization} from ${origin}`).toBe(401);
        expect(await errorCode(signIn)).toBe("TOKEN_UNKNOWN");
        expect(setCookies(signIn)).toEqual([]);
      }
    }
    // Recovery and setup the same.
    ctx.env.RECOVERY_TOKEN = "recovery-token-for-tests-0123456789";
    const recover = await new TestClient(ctx.env).post("/api/auth/recover", { recoveryToken: ctx.env.RECOVERY_TOKEN }, { origin: "https://evil.example", headers: { authorization: "junk" } });
    expect(await errorCode(recover)).toBe("TOKEN_UNKNOWN");
    // From the vault's own origin the header changes nothing.
    const own = await new TestClient(ctx.env).post("/api/auth/login", await credentials(), { headers: { authorization: "junk" } });
    expect(own.status).toBe(200);
  });

  it("signs every other browser out when the authenticator is rotated", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const other = await login(ctx.env, vault);
    const seed = randomBytes(20);
    const rotated = await vault.browser.post("/api/auth/totp/rotate", {
      authKey: bytesToBase64Url(vault.authKey),
      totp: { seed: base32Encode(seed), code: await currentCode(seed) }
    });
    expect(rotated.status).toBe(200);
    expect(await (await other.get("/api/session")).json<any>()).toEqual({ authenticated: false });
    expect(await (await vault.browser.get("/api/session")).json<any>()).toMatchObject({ authenticated: true });
  });

  it("keeps the HTTP-to-HTTPS redirect on the vault's own host", async () => {
    const production = await createContext({ APP_ENV: "production", APP_ORIGIN: "https://relocker.test" });
    for (const path of ["//evil.example/phish", "/\\evil.example/phish", "/login?next=%2F"]) {
      const response = await app.request(`http://relocker.test${path}`, {}, production.env);
      expect(response.status).toBe(308);
      const location = new URL(response.headers.get("location")!);
      expect(location.origin).toBe("https://relocker.test");
    }
  });

  it("suppresses repeated reauth audit rows while TOTP is already locked and throttles reauth", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceMinutes(11);
    for (let i = 0; i < 5; i += 1) {
      await vault.browser.post("/api/auth/reauth", { totpCode: "000000" });
    }
    const countFailed = async () =>
      (await ctx.sql.get<{ n: number }>("SELECT COUNT(*) AS n FROM audit_events WHERE event = 'auth.reauth_failed'"))!.n;
    const afterLock = await countFailed();
    expect(afterLock).toBe(5);
    // Repeated attempts while locked must not flood audit_events.
    for (let i = 0; i < 3; i += 1) {
      const locked = await vault.browser.post("/api/auth/reauth", { totpCode: "000000" });
      expect(await errorCode(locked)).toBe("TOTP_LOCKED");
    }
    expect(await countFailed()).toBe(afterLock);
  });

  it("refuses cross-site Sec-Fetch-Site requests on GET /api/backup and GET /api/keyset/rewrap", async () => {
    const vault = await setUpVault(ctx.env);
    const backup = await vault.browser.get("/api/backup", { headers: { "sec-fetch-site": "cross-site" } });
    expect(backup.status).toBe(403);
    const rewrap = await vault.browser.get("/api/keyset/rewrap", { headers: { "sec-fetch-site": "cross-site" } });
    expect(rewrap.status).toBe(403);
  });

  it("throttles and audits failed authKey guesses on POST /api/auth/totp/rotate (M2)", async () => {
    const vault = await setUpVault(ctx.env);
    const seed = randomBytes(20);
    const wrong = async () =>
      vault.browser.post("/api/auth/totp/rotate", {
        authKey: bytesToBase64Url(randomBytes(32)),
        totp: { seed: base32Encode(seed), code: await currentCode(seed) }
      });
    const statuses: number[] = [];
    for (let i = 0; i < 6; i += 1) {
      statuses.push((await wrong()).status);
    }
    expect(statuses).toEqual([401, 401, 401, 401, 401, 429]);
    expect(await ctx.sql.get("SELECT COUNT(*) AS n FROM audit_events WHERE event = 'auth.totp_rotate_failed'")).toEqual({ n: 5 });
  });

  it("tells the web app whether the last code is still fresh", async () => {
    const vault = await setUpVault(ctx.env);
    clock.advanceSeconds(30);
    const freshBrowser = await login(ctx.env, vault);
    expect(await (await freshBrowser.get("/api/session")).json<any>()).toMatchObject({ authenticated: true, fresh: true });
    clock.advanceMinutes(11);
    expect(await (await freshBrowser.get("/api/session")).json<any>()).toMatchObject({ authenticated: true, fresh: false });
  });
});
