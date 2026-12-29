import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { app } from "../src/index.js";
import { inNetworks, parseAddress, parseNetwork, parseNetworks } from "../src/networks.js";
import { ORIGIN, TestClient, createContext, errorCode, recordQueries, setUpVault, useClock, type TestContext } from "./harness.js";

describe("reading addresses and networks", () => {
  it("reads IPv4 and IPv6 addresses, and tells an IPv4 address inside IPv6 for what it is", () => {
    expect(parseAddress("203.0.113.7")).toEqual({ version: 4, value: 0xcb007107n });
    expect(parseAddress(" 2001:db8::1 ")).toEqual({ version: 6, value: 0x20010db8000000000000000000000001n });
    expect(parseAddress("[2001:DB8:0:0:0:0:0:1]")).toEqual(parseAddress("2001:db8::1"));
    expect(parseAddress("::")).toEqual({ version: 6, value: 0n });
    expect(parseAddress("::ffff:203.0.113.7")).toEqual({ version: 4, value: 0xcb007107n });
    expect(parseAddress("64:ff9b::203.0.113.7")).toEqual({ version: 6, value: 0x0064ff9b0000000000000000cb007107n });
  });

  it("refuses anything that isn't an address", () => {
    for (const text of ["", "203.0.113", "203.0.113.256", "203.0.113.07", "203.0.113.7.1", "1.2.3.4 ; x", "example.com",
      "2001:db8::1::2", "2001:db8:1", "1:2:3:4:5:6:7:8:9", "2001:db8::g", "12345::", "fe80::1%en0", "::ffff:1.2.3"]) {
      expect(parseAddress(text), text).toBeNull();
    }
  });

  it("reads ranges, cut to their prefix, and refuses impossible ones", () => {
    expect(parseNetwork("203.0.113.77/24")).toEqual({ version: 4, base: 0xcb007100n, bits: 24 });
    expect(parseNetwork("203.0.113.7")).toEqual({ version: 4, base: 0xcb007107n, bits: 32 });
    expect(parseNetwork("2001:db8:1:2:3:4:5:6/64")).toEqual({ version: 6, base: 0x20010db8000100020000000000000000n, bits: 64 });
    for (const text of ["203.0.113.0/33", "2001:db8::/129", "203.0.113.0/", "203.0.113.0/24/8", "203.0.113.0/-1", "/24", "203.0.113.0/08"]) {
      expect(parseNetwork(text), text).toBeNull();
    }
  });

  it("matches an address only against networks of its own kind", () => {
    const home = parseNetworks(" 203.0.113.7 , 2001:db8:abcd:12::/64, not-an-address ,");
    expect(home).toHaveLength(2);
    expect(inNetworks(home, "203.0.113.7")).toBe(true);
    expect(inNetworks(home, "::ffff:203.0.113.7")).toBe(true);
    expect(inNetworks(home, "203.0.113.8")).toBe(false);
    expect(inNetworks(home, "2001:db8:abcd:12:1:2:3:4")).toBe(true);
    expect(inNetworks(home, "2001:db8:abcd:13::1")).toBe(false);
    expect(inNetworks(home, undefined)).toBe(false);
    expect(inNetworks(home, "nonsense")).toBe(false);
    expect(inNetworks(parseNetworks("0.0.0.0/0"), "198.51.100.1")).toBe(true);
    expect(inNetworks(parseNetworks("0.0.0.0/0"), "2001:db8::1")).toBe(false);
  });
});

describe("a vault kept to its own network", () => {
  let ctx: TestContext;
  const HOME = "203.0.113.7";
  const AWAY = "198.51.100.23";

  beforeEach(async () => {
    useClock();
    ctx = await createContext({ APPLE_APP_IDS: "ABCDE12345.dev.relocker.ios" });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("answers everyone when the setting is absent or empty", async () => {
    expect((await new TestClient(ctx.env, AWAY).get("/api/auth/params")).status).toBe(200);
    ctx.env.ALLOWED_NETWORKS = "  ";
    expect((await new TestClient(ctx.env, AWAY).get("/api/auth/params")).status).toBe(200);
  });

  it("refuses every route from outside, before sign-in or the throttle are reached", async () => {
    const vault = await setUpVault(ctx.env);
    ctx.env.ALLOWED_NETWORKS = `${HOME}, 2001:db8:abcd:12::/64`;
    const away = new TestClient(ctx.env, AWAY);

    for (const path of ["/api/auth/params", "/api/session", "/api/sync?since=0", "/api/devices"]) {
      const answer = await away.get(path);
      expect(answer.status, path).toBe(403);
      expect(await errorCode(answer), path).toBe("NETWORK_NOT_ALLOWED");
    }
    const page = await away.get("/");
    expect(page.status).toBe(403);
    expect(page.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(page.headers.get("cache-control")).toContain("no-store");
    expect(page.headers.get("content-security-policy")).toContain("default-src 'none'");

    // Wrong sign-ins from outside are turned away without being counted against anyone.
    const counted = () => ctx.sql.get("SELECT COUNT(*) AS buckets, COALESCE(SUM(failures), 0) AS failures FROM auth_throttle");
    const before = await counted();
    for (let attempt = 0; attempt < 30; attempt += 1) {
      expect(await errorCode(await away.post("/api/auth/login", { authKey: "x".repeat(43), totpCode: "000000" }))).toBe("NETWORK_NOT_ALLOWED");
    }
    expect(await counted()).toEqual(before);

    // A session that was made at home is no use from outside, and still works at home.
    expect(await errorCode(await vault.browser.request("GET", "/api/session", { headers: { "cf-connecting-ip": AWAY } }))).toBe("NETWORK_NOT_ALLOWED");
    expect((await vault.browser.get("/api/devices")).status).toBe(200);
    expect((await new TestClient(ctx.env, "2001:db8:abcd:12:aaaa:bbbb:cccc:dddd").get("/api/auth/params")).status).toBe(200);
  });

  it("refuses a request whose address the host didn't report", async () => {
    ctx.env.ALLOWED_NETWORKS = HOME;
    const answer = await new TestClient(ctx.env).request("GET", "/api/auth/params", { headers: { "cf-connecting-ip": "" } });
    expect(answer.status).toBe(403);
  });

  it("refuses everyone when nothing in the setting is a network", async () => {
    ctx.env.ALLOWED_NETWORKS = "home";
    expect((await new TestClient(ctx.env, HOME).get("/api/auth/params")).status).toBe(403);
  });

  it("still serves Apple's servers the app-site-association file, and nothing else", async () => {
    ctx.env.ALLOWED_NETWORKS = HOME;
    const apple = new TestClient(ctx.env, "17.58.0.1");
    const association = await apple.get("/.well-known/apple-app-site-association");
    expect(association.status).toBe(200);
    expect(JSON.stringify(await association.json())).toContain("ABCDE12345.dev.relocker.ios");
    expect((await apple.get("/.well-known/other")).status).toBe(403);
    expect((await apple.get("/auth/ios/callback")).status).toBe(403);
  });

  it("reads the address from Cloudflare's header and no other, whatever is configured", async () => {
    ctx.env.ALLOWED_NETWORKS = HOME;
    // A setting of this name once chose the header. It must have no effect any more.
    (ctx.env as unknown as Record<string, unknown>).CLIENT_IP_HEADER = "x-relocker-client-ip";
    const client = new TestClient(ctx.env, AWAY);
    for (const header of ["x-relocker-client-ip", "x-forwarded-for", "x-real-ip", "true-client-ip", "forwarded"]) {
      expect((await client.get("/api/auth/params", { headers: { [header]: HOME } })).status, header).toBe(403);
      // Nor does another header fill in when Cloudflare's is missing.
      expect((await client.get("/api/auth/params", { headers: { [header]: HOME, "cf-connecting-ip": "" } })).status, header).toBe(403);
      expect((await app.request(`${ORIGIN}/api/auth/params`, { headers: { [header]: HOME } }, ctx.env)).status, header).toBe(403);
    }
    expect((await client.get("/api/auth/params", { headers: { "x-relocker-client-ip": AWAY, "cf-connecting-ip": HOME } })).status).toBe(200);
  });

  it("answers the health check from anywhere, without reading a session or token", async () => {
    const vault = await setUpVault(ctx.env);
    ctx.env.ALLOWED_NETWORKS = HOME;
    const away = new TestClient(ctx.env, AWAY);
    expect(await (await away.get("/api/health")).json()).toEqual({ ok: true });
    expect((await away.request("HEAD", "/api/health")).status).toBe(200);
    // Only GET and HEAD, and only that exact path.
    expect(await errorCode(await away.post("/api/health", {}))).toBe("NETWORK_NOT_ALLOWED");
    for (const path of ["/api/health/", "/api/healthz", "/api//health", "/api/health/../session"]) {
      expect((await away.get(path)).status, path).toBe(403);
    }
    // A cookie or token sent with it isn't looked at: nothing is read or touched for an outsider.
    const queries = recordQueries(ctx);
    const withSession = await vault.browser.request("GET", "/api/health", { headers: { "cf-connecting-ip": AWAY } });
    const withToken = await away.get("/api/health", { bearer: `rlkd_${"A".repeat(43)}` });
    expect([withSession.status, withToken.status]).toEqual([200, 200]);
    expect(queries).toEqual([]);
  });

  it("turns an outsider away before redirecting plain HTTP, so they don't even learn the origin", async () => {
    ctx = await createContext({ APP_ENV: "production", ALLOWED_NETWORKS: HOME });
    const away = await app.request("http://relocker.test/login", { headers: { "cf-connecting-ip": AWAY } }, ctx.env);
    expect(away.status).toBe(403);
    expect(away.headers.get("location")).toBeNull();
    const home = await app.request("http://relocker.test/login", { headers: { "cf-connecting-ip": HOME } }, ctx.env);
    expect(home.status).toBe(308);
  });

  it("matches port-bearing proxy addresses (IPv4, IPv6, and IPv4-mapped IPv6) under ALLOWED_NETWORKS (M3)", async () => {
    ctx.env.ALLOWED_NETWORKS = `${HOME}, 2001:db8:abcd:12::/64`;
    for (const addr of [
      `${HOME}:4711`,
      `[::ffff:${HOME}]:443`,
      `[2001:db8:abcd:12::7]:8443`,
      `[2001:db8:abcd:12::7]`
    ]) {
      const ok = await new TestClient(ctx.env, addr).get("/api/auth/params");
      expect(ok.status, addr).toBe(200);
    }
    for (const addr of [`${AWAY}:4711`, `[2001:db8:ffff::1]:443`]) {
      const blocked = await new TestClient(ctx.env, addr).get("/api/auth/params");
      expect(blocked.status, addr).toBe(403);
    }
    // CIDR config entries themselves still reject ports.
    ctx.env.ALLOWED_NETWORKS = `${HOME}:443`;
    expect((await new TestClient(ctx.env, HOME).get("/api/auth/params")).status).toBe(403);
  });
});
