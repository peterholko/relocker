import {
  deriveAccountKeys,
  encryptItem,
  formatSecretKey,
  generateCollectionKey,
  generatePassphrase,
  generateSecretKey,
  wrapCollectionKey,
  writeVerifier,
  type LoginPayload
} from "@relocker/crypto";
import { bytesToBase64Url, randomBytes } from "@relocker/crypto/encoding";
import { totpCode, totpStep } from "@relocker/crypto/totp";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { Api, type Fetcher } from "../../web/src/lib/api.js";
import { VaultClient } from "../../web/src/lib/vault-client.js";
import { app } from "../../worker/src/index.js";
import { CHROME_REDIRECT, ORIGIN, SETUP_TOKEN, createContext, useClock, type TestContext } from "../../worker/test/support/node.js";
import { DeviceApiError, GarbledAnswerError, OfflineError, apiCall } from "../src/core/api.js";
import { canAskAbout, matchHosts, ownDestinations, pageAddress, quickFillLogin, siteOf } from "../src/core/hosts.js";
import { describeLastSync, fillsOfflineUntil } from "../src/core/last-sync.js";
import { MemoryStore } from "../src/core/storage.js";
import { ExtensionVault, LockedError, MAX_SYNC_PAGE_ITEMS, MAX_SYNC_PAGES, TOMBSTONE_JUMP_LIMIT, WrongPasswordError } from "../src/core/vault.js";

const MIN_ITERATIONS = 600_000;

/** One browser tab on the vault's origin: keeps cookies, sends Origin. */
function browserFetcher(ctx: TestContext): Fetcher {
  const cookies = new Map<string, string>();
  return async (url, init) => {
    const headers = new Headers(init.headers);
    headers.set("origin", ORIGIN);
    if (cookies.size > 0) {
      headers.set("cookie", [...cookies].map(([name, value]) => `${name}=${value}`).join("; "));
    }
    const response = await app.request(new URL(url, ORIGIN).toString(), { ...init, headers }, ctx.env);
    for (const cookie of (response.headers as unknown as { getSetCookie(): string[] }).getSetCookie()) {
      const [pair] = cookie.split(";");
      const [name, ...value] = pair!.split("=");
      if (value.join("=") === "" || /max-age=0/iu.test(cookie)) cookies.delete(name!);
      else cookies.set(name!, value.join("="));
    }
    return response;
  };
}

let clock: ReturnType<typeof useClock>;
let ctx: TestContext;
let web: Fetcher;
let owner: VaultClient;
let masterPassword: string;
let secretKey: Uint8Array;
let totpSeed: Uint8Array;
let online: boolean;
let extension: ExtensionVault;
let local: MemoryStore;
let session: MemoryStore;

const code = (offset = 0) => totpCode(totpSeed, totpStep(Date.now()) + offset);

function login(title: string, hosts: LoginPayload["hosts"], extra: Partial<LoginPayload> = {}): LoginPayload {
  return { v: 1, type: "login", title, favorite: false, archived: false, hosts, username: `${title}-user`, password: `${title}-password`, ...extra };
}

/** The extension's network: no cookies, its own Origin, and a switch to go offline. */
const extensionFetcher: Fetcher = async (url, init) => {
  if (!online) throw new TypeError("Failed to fetch");
  expect((init as { credentials?: string }).credentials).toBe("omit");
  const headers = new Headers(init.headers);
  headers.set("origin", "chrome-extension://abcdefghijklmnopabcdefghijklmnop");
  return app.request(url, { ...init, headers }, ctx.env);
};

/** Runs the approval page in the owner's browser, as launchWebAuthFlow would show it. */
async function approve(authorizeUrl: string): Promise<string> {
  const page = await web(authorizeUrl, { method: "GET" });
  expect(page.status).toBe(200);
  const requestToken = /name="request_token" value="([^"]+)"/u.exec(await page.text())![1]!;
  const decided = await web(`${ORIGIN}/api/auth/authorize`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ request_token: requestToken, decision: "approve" }).toString(),
    redirect: "manual"
  });
  expect(decided.status).toBe(303);
  return decided.headers.get("location")!;
}

async function link(): Promise<void> {
  await extension.completeLink(await approve(await extension.beginLink(CHROME_REDIRECT, "Test Chrome")));
}

/** Something to hold a request or a write on until the test opens it. */
function gate(): { wait: Promise<void>; open: () => void } {
  let open: () => void = () => undefined;
  const wait = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { wait, open };
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

/** Revokes every Chrome device under Devices, as the owner would on the web. */
async function revokeChrome(): Promise<void> {
  const devices = (await (await web(`${ORIGIN}/api/devices`, { method: "GET" })).json()) as { devices: { id: string; clientType: string; revokedAt: string | null }[] };
  for (const device of devices.devices.filter((entry) => entry.clientType === "chrome" && !entry.revokedAt)) {
    expect((await web(`${ORIGIN}/api/devices/${device.id}`, { method: "DELETE" })).status).toBe(200);
  }
}

async function itemRow(id: string): Promise<{ keyset_id: string; row_version: number; ciphertext: string }> {
  return (await ctx.sql.get<{
    keyset_id: string;
    row_version: number;
    ciphertext: string;
  }>("SELECT keyset_id, row_version, ciphertext FROM items WHERE id = ?", id))!;
}

beforeEach(async () => {
  clock = useClock();
  ctx = await createContext();
  web = browserFetcher(ctx);
  owner = new VaultClient(new Api(web));
  masterPassword = generatePassphrase();
  secretKey = generateSecretKey();
  totpSeed = randomBytes(20);
  await owner.setup({ setupToken: SETUP_TOKEN, masterPassword, secretKey, totpSeed, totpCode: await code(), iterations: MIN_ITERATIONS });
  online = true;
  local = new MemoryStore();
  session = new MemoryStore();
  extension = new ExtensionVault(local, session, extensionFetcher, ORIGIN);
});

afterEach(() => {
  vi.useRealTimers();
});

describe("host matching", () => {
  it("matches exact hosts and, for domain rules, subdomains only", () => {
    const rules = [{ host: "example.com", match: "domain" as const }, { host: "login.other.net", match: "exact" as const }];
    expect(matchHosts("example.com", rules)).toBe("exact");
    expect(matchHosts("accounts.example.com", rules)).toBe("domain");
    expect(matchHosts("badexample.com", rules)).toBeNull();
    expect(matchHosts("example.com.evil.net", rules)).toBeNull();
    expect(matchHosts("login.other.net", rules)).toBe("exact");
    expect(matchHosts("x.login.other.net", rules)).toBeNull();
  });

  it("keeps exact host rules on their own hostname, including www", () => {
    const bare = [{ host: "power.example", match: "exact" as const }];
    expect(matchHosts("www.power.example", bare)).toBeNull();
    expect(matchHosts("power.example", bare)).toBe("exact");
    expect(matchHosts("accounts.power.example", bare)).toBeNull();
    expect(matchHosts("www.accounts.power.example", bare)).toBeNull();
    expect(matchHosts("www.www.power.example", bare)).toBeNull();
    expect(matchHosts("wwwpower.example", bare)).toBeNull();
    expect(matchHosts("www.power.example.evil.net", bare)).toBeNull();

    const withWww = [{ host: "WWW.Example.org.", match: "exact" as const }];
    expect(matchHosts("example.org", withWww)).toBeNull();
    expect(matchHosts("www.example.org", withWww)).toBe("exact");
    expect(matchHosts("mail.example.org", withWww)).toBeNull();

    // A domain rule on www covers www's subdomains, but not the parent host.
    const wwwDomain = [{ host: "www.example.org", match: "domain" as const }];
    expect(matchHosts("example.org", wwwDomain)).toBeNull();
    expect(matchHosts("www.example.org", wwwDomain)).toBe("exact");
    expect(matchHosts("a.www.example.org", wwwDomain)).toBe("domain");
    expect(matchHosts("mail.example.org", wwwDomain)).toBeNull();

    // On a shared host, one site's exact rule reaches neither its neighbour nor its www name.
    const shared = [{ host: "alice.github.io", match: "exact" as const }];
    expect(matchHosts("www.alice.github.io", shared)).toBeNull();
    expect(matchHosts("evil.github.io", shared)).toBeNull();
    expect(matchHosts("com", [{ host: "www.com", match: "exact" as const }])).toBeNull();
  });

  it("does not fill across tenant sites named by public suffix rules", () => {
    for (const unsafe of ["readthedocs.io", "tenant.kawasaki.jp", "amazonaws.com", "github.io"]) {
      expect(matchHosts(`other.${unsafe}`, [{ host: unsafe, match: "domain" }])).toBeNull();
    }
    expect(matchHosts("readthedocs.io", [{ host: "readthedocs.io", match: "domain" }])).toBeNull();
    expect(matchHosts("readthedocs.io", [{ host: "readthedocs.io", match: "exact" }])).toBe("exact");
    expect(matchHosts("login.alice.readthedocs.io", [{ host: "alice.readthedocs.io", match: "domain" }])).toBe("domain");
    expect(matchHosts("evil.readthedocs.io", [{ host: "alice.readthedocs.io", match: "domain" }])).toBeNull();
    expect(matchHosts("a..example.com", [{ host: "example.com", match: "domain" }])).toBeNull();
  });

  it("reads only ordinary web pages", () => {
    expect(pageAddress("https://Example.COM/login?x=1")).toEqual({ origin: "https://example.com", host: "example.com", secure: true, defaultPort: true });
    // The host drops a trailing dot for matching; the origin stays the page's own, for the fill check.
    expect(pageAddress("https://example.com./")).toEqual({ origin: "https://example.com.", host: "example.com", secure: true, defaultPort: true });
    expect(pageAddress("https://example.com:8443/")?.defaultPort).toBe(false);
    expect(pageAddress("https://example.com:443/")?.defaultPort).toBe(true);
    expect(pageAddress("http://example.com/")?.secure).toBe(false);
    for (const url of ["chrome://settings", "file:///etc/passwd", "https://user:pw@example.com/", "not a url", undefined]) {
      expect(pageAddress(url)).toBeNull();
    }
  });
});

describe("where a page's form may send a fill without asking", () => {
  it("knows which website a host belongs to, and never joins two owners' hosts", () => {
    for (const [host, site] of [
      ["www.example.com", "example.com"],
      ["a.b.example.co.uk", "example.co.uk"],
      ["example.com", "example.com"],
      ["alice.github.io", "alice.github.io"],
      ["deep.alice.github.io", "alice.github.io"],
      ["alice.neocities.org", "alice.neocities.org"],
      ["localhost", "localhost"],
      ["127.0.0.1", "127.0.0.1"],
      ["[::1]", "[::1]"]
    ] as const) {
      expect(siteOf(host), host).toBe(site);
    }
  });

  it("allows the page's own website and the ones the login is saved for", () => {
    expect(ownDestinations("www.example.com")).toEqual(["www.example.com", "example.com", ".example.com"]);
    expect(ownDestinations("127.0.0.1")).toEqual(["127.0.0.1"]);
    expect(ownDestinations("www.example.com", [
      { host: "example.com", match: "domain" },
      { host: "sso.partner.example", match: "exact" },
      { host: "company.example", match: "domain" },
      { host: "github.io", match: "domain" } // Everyone's: a domain rule on it matches nothing.
    ])).toEqual(["www.example.com", "example.com", ".example.com", "sso.partner.example", "company.example", ".company.example"]);
  });

  it("asks about a few other websites by whole name, and about nothing else", () => {
    expect(canAskAbout(["a.example"])).toBe(true);
    expect(canAskAbout(["a.example", "b.example", "c.example"])).toBe(true);
    expect(canAskAbout(["a.example", "b.example", "c.example", "d.example"])).toBe(false);
    expect(canAskAbout([".example"])).toBe(false);
    expect(canAskAbout(["a.example", ".example"])).toBe(false);
    expect(canAskAbout([])).toBe(false);
  });
});

describe("the Chrome extension against the Worker", () => {
  it("links with PKCE, unlocks once with the Secret Key, then with the password alone", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }], { totpSeed: "JBSWY3DPEHPK3PXP" }));
    await owner.createItem(login("Elsewhere", [{ host: "elsewhere.org", match: "exact" }]));
    await owner.createItem(login("Old", [{ host: "example.com", match: "exact" }], { archived: true }));
    await link();
    expect(await extension.status()).toMatchObject({ linked: true, hasSecretKey: false, unlocked: false });

    await expect(extension.unlock(masterPassword)).rejects.toThrow(/Secret Key/u);
    await expect(extension.unlock("wrong wrong wrong", await formatSecretKey(secretKey))).rejects.toBeInstanceOf(WrongPasswordError);
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    expect(await extension.status()).toMatchObject({ unlocked: true, hasSecretKey: true, itemCount: 3 });

    const matches = await extension.matches("https://accounts.example.com/sign-in");
    expect(matches.map((item) => [item.title, item.match])).toEqual([["Example", "domain"]]);
    expect(matches[0]).not.toHaveProperty("password");
    const fill = await extension.fillFor(matches[0]!.id, "https://accounts.example.com/sign-in");
    expect(fill).toMatchObject({ username: "Example-user", password: "Example-password", origin: "https://accounts.example.com", secure: true });
    await expect(extension.fillFor(matches[0]!.id, "https://elsewhere.org/")).rejects.toThrow(/isn't for this site/u);
    expect((await extension.secret(matches[0]!.id, "totp")).value).toMatch(/^\d{6}$/u);
    expect((await extension.logins()).map((item) => item.title)).toEqual(["Elsewhere", "Example"]);

    await extension.lock();
    await expect(extension.logins()).rejects.toThrow(/locked/u);
    await extension.unlock(masterPassword);
    expect(await extension.status()).toMatchObject({ unlocked: true });

    // Nothing the extension stores is a plaintext secret.
    const stored = JSON.stringify([...local.data, ...session.data]);
    expect(stored).not.toContain("Example-password");
    expect(stored).not.toContain(masterPassword);
  });

  it("receives only the logins collection", async () => {
    await owner.createItem({ v: 1, type: "note", title: "Secret note", favorite: false, archived: false, notes: "vault only" });
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    expect((await extension.logins()).map((item) => item.title)).toEqual(["Example"]);
    expect(JSON.stringify([...local.data])).not.toContain('"vault"');
  });

  it("syncs edits and deletes, and refuses a replayed older copy", async () => {
    const item = await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const oldRow = (await ctx.sql.get<{
      row_version: number;
      ciphertext: string;
    }>("SELECT row_version, ciphertext FROM items WHERE id = ?", item.id))!;

    await owner.updateItem(item.id, login("Example renamed", [{ host: "example.com", match: "domain" }]));
    await extension.sync();
    expect((await extension.logins()).map((login) => login.title)).toEqual(["Example renamed"]);

    // A compromised server replays the first version as a new change.
    await ctx.sql.run("UPDATE items SET row_version = ?, ciphertext = ?, change_seq = change_seq + 100 WHERE id = ?", oldRow.row_version, oldRow.ciphertext, item.id);
    await ctx.sql.run("UPDATE accounts SET change_seq = change_seq + 100");
    await extension.sync();
    expect((await extension.logins()).map((login) => login.title)).toEqual(["Example renamed"]);
    expect((await extension.status()).warnings.join(" ")).toMatch(/older copy/u);
  });

  it("keeps working offline, and refuses a different key after a password change", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    await extension.lock();

    online = false;
    await extension.unlock(masterPassword);
    expect((await extension.logins()).map((item) => item.title)).toEqual(["Example"]);
    await extension.lock();
    online = true;

    // The owner changes the master password on the web: the same key, re-wrapped.
    const newPassword = generatePassphrase();
    await owner.changeCredentials({ currentPassword: masterPassword, newPassword, iterations: MIN_ITERATIONS });
    // With the server reachable, only its keyset counts: the old password stops working here too.
    await expect(extension.unlock(masterPassword)).rejects.toBeInstanceOf(WrongPasswordError);
    await extension.unlock(newPassword);
    expect(await extension.status()).toMatchObject({ unlocked: true });
    await extension.lock();

    // A server that swaps in another key under the new password is refused.
    const pinned = await local.get<{ checkValue: string }>("keyset");
    await local.set({ keyset: { ...pinned, checkValue: "A".repeat(43) } });
    await expect(extension.unlock(newPassword)).rejects.toThrow(/different logins key/u);
  });

  it("keeps the copy when the link expires, and wipes it when the device is revoked", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));

    clock.advanceMinutes(30 * 24 * 60 + 1);
    await expect(extension.sync()).rejects.toBeInstanceOf(DeviceApiError);
    expect(await extension.status()).toMatchObject({ linked: true, problem: "expired", itemCount: 1 });
    await extension.lock();
    await extension.unlock(masterPassword);
    expect((await extension.logins()).map((item) => item.title)).toEqual(["Example"]);

    // Linking again clears the problem and keeps the copy.
    clock.advanceSeconds(30);
    await owner.login({ masterPassword, secretKey, totpCode: await code(1) });
    await link();
    await extension.sync();
    expect(await extension.status()).toMatchObject({ problem: null, itemCount: 1 });

    // Revoked on the web: the next call wipes everything secret. Only the replay protection stays.
    await revokeChrome();
    await expect(extension.sync()).rejects.toBeInstanceOf(DeviceApiError);
    const status = await extension.status();
    expect(status).toMatchObject({ linked: false, hasSecretKey: false, unlocked: false, itemCount: 0 });
    expect(status.notice).toMatch(/unlinked/u);
    expect([...local.data.keys()]).toEqual(["retained"]);
  });

  it("stays locked when it locks while an unlock is still running", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const slow = new ExtensionVault(local, session, async (url, init) => {
      if (new URL(url).pathname === "/api/keyset") await gate;
      return extensionFetcher(url, init);
    }, ORIGIN);
    const unlocking = slow.unlock(masterPassword, await formatSecretKey(secretKey));
    await new Promise((resolve) => setTimeout(resolve, 20));
    await slow.lock();
    release();
    await expect(unlocking).rejects.toThrow(/locked while it was unlocking/u);
    expect(await slow.status()).toMatchObject({ unlocked: false });
    await slow.unlock(masterPassword, await formatSecretKey(secretKey));
    expect(await slow.status()).toMatchObject({ unlocked: true });
  });

  it("stays locked when it locks while the unlocked key is being stored", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let reached: () => void = () => undefined;
    const storing = new Promise<void>((resolve) => {
      reached = resolve;
    });
    // Holds the unlock between its lock check and storing the key: the window a lock can land in.
    const slowLocal = new (class extends MemoryStore {
      override async set(values: Record<string, unknown>): Promise<void> {
        if (Object.keys(values).some((key) => key.toLowerCase().includes("secret"))) {
          reached();
          await gate;
        }
        await super.set(values);
      }
    })();
    for (const [key, value] of local.data) slowLocal.data.set(key, value);
    const vault = new ExtensionVault(slowLocal, session, extensionFetcher, ORIGIN);
    const unlocking = vault.unlock(masterPassword, await formatSecretKey(secretKey));
    await storing;
    await vault.lock();
    release();
    await expect(unlocking).rejects.toThrow(/locked while it was unlocking/u);
    expect(await vault.status()).toMatchObject({ unlocked: false });
  });

  it("gives up on a server that never answers, and treats it as offline", async () => {
    const hanging: Fetcher = (_url, init) =>
      new Promise((_resolve, reject) => {
        init.signal?.addEventListener("abort", () => reject(new DOMException("timed out", "TimeoutError")));
      });
    await expect(apiCall(hanging, ORIGIN, "GET", "/api/keyset", { timeoutMs: 50 })).rejects.toBeInstanceOf(OfflineError);
  });

  it("treats a vault kept to its own network as offline from outside it, and other refusals as refusals", async () => {
    const refusing = (status: number, code: string): Fetcher => async () =>
      new Response(JSON.stringify({ error: { code, message: "Refused." } }), { status, headers: { "content-type": "application/json" } });
    await expect(apiCall(refusing(403, "NETWORK_NOT_ALLOWED"), ORIGIN, "GET", "/api/keyset")).rejects.toBeInstanceOf(OfflineError);
    // A firewall in front of the vault blocks with a page of its own, not the server's JSON.
    const firewall: Fetcher = async () => new Response("<!doctype html><title>Access denied</title>", { status: 403, headers: { "content-type": "text/html" } });
    await expect(apiCall(firewall, ORIGIN, "GET", "/api/keyset")).rejects.toBeInstanceOf(OfflineError);
    await expect(apiCall(refusing(403, "FRESH_TOTP_REQUIRED"), ORIGIN, "GET", "/api/keyset")).rejects.toBeInstanceOf(DeviceApiError);
    await expect(apiCall(refusing(401, "NETWORK_NOT_ALLOWED"), ORIGIN, "GET", "/api/keyset")).rejects.toBeInstanceOf(DeviceApiError);
  });

  it("refuses a link response that doesn't match the request", async () => {
    const url = await extension.beginLink(CHROME_REDIRECT, "Test Chrome");
    const location = await approve(url);
    const forged = location.replace(/state=[^&]+/u, "state=forged");
    await expect(extension.completeLink(forged)).rejects.toThrow(/didn't finish/u);
    // The pending request is spent, so the real response can't be replayed either.
    await expect(extension.completeLink(location)).rejects.toThrow(/didn't finish/u);
    expect(await extension.status()).toMatchObject({ linked: false });
  });

  it("gives an authenticator code only for a matching site", async () => {
    const item = await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }], { totpSeed: "JBSWY3DPEHPK3PXP" }));
    const plain = await owner.createItem(login("No code", [{ host: "example.com", match: "exact" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const code = await extension.codeFor(item.id, "https://login.example.com/2fa");
    expect(code).toMatchObject({ origin: "https://login.example.com", secure: true });
    expect(code.code).toMatch(/^\d{6}$/u);
    await expect(extension.codeFor(item.id, "https://elsewhere.org/")).rejects.toThrow(/isn't for this site/u);
    await expect(extension.codeFor(plain.id, "https://example.com/")).rejects.toThrow(/no authenticator code/u);
  });

  it("keeps generated passwords only while unlocked, newest first, and forgets them on lock", async () => {
    await extension.rememberGenerated("before unlock");
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    expect(await extension.generatedHistory()).toEqual([]);
    for (let index = 0; index < 12; index += 1) {
      await extension.rememberGenerated(`generated ${index}`);
    }
    await extension.rememberGenerated("generated 5");
    const history = (await extension.generatedHistory()).map((entry) => entry.value);
    expect(history).toHaveLength(10);
    expect(history[0]).toBe("generated 5");
    expect(history.filter((value) => value === "generated 5")).toHaveLength(1);
    await extension.lock();
    expect(await extension.generatedHistory()).toEqual([]);
    expect(JSON.stringify([...session.data])).not.toContain("generated 11");
  });

  it("records fills and copies with the item ID only", async () => {
    const item = await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    await extension.record("login.filled", item.id);
    const { events } = (await (await web(`${ORIGIN}/api/audit`, { method: "GET" })).json()) as {
      events: { event: string; itemId: string | null; clientType: string }[];
    };
    expect(events[0]).toMatchObject({ event: "login.filled", itemId: item.id, clientType: "chrome" });
  });
});

describe("shared suffixes and right-click fill", () => {
  const domain = (host: string) => [{ host, match: "domain" as const }];

  it("matches nothing with a domain rule on a bare or shared suffix", () => {
    for (const [page, rule] of [
      ["anything.com", "com"],
      ["anything.com", "COM."],
      ["anything.co.uk", "co.uk"],
      ["co.uk", "co.uk"],
      ["shop.example.com.au", "com.au"],
      ["someone-else.github.io", "github.io"],
      ["attacker.neocities.org", "neocities.org"]
    ] as const) {
      expect(matchHosts(page, domain(rule))).toBeNull();
    }
    // A real site under those suffixes still works, as a domain rule or exactly.
    expect(matchHosts("login.example.co.uk", domain("example.co.uk"))).toBe("domain");
    expect(matchHosts("alice.github.io", [{ host: "alice.github.io", match: "exact" }])).toBe("exact");
    expect(matchHosts("docs.alice.github.io", domain("alice.github.io"))).toBe("domain");
    // An exact rule never reaches past its own host, so it isn't refused.
    expect(matchHosts("co.uk", [{ host: "co.uk", match: "exact" }])).toBe("exact");
  });

  it("fills from the right-click menu only on one exact match, over HTTPS on the default port", () => {
    const page = (matches: { id: string; match: "exact" | "domain" }[], secure = true, defaultPort = true) => ({ secure, defaultPort, matches });
    expect(quickFillLogin(page([{ id: "a", match: "exact" }]))).toBe("a");
    // A domain match may be a subdomain someone else runs: the popup shows the host first.
    expect(quickFillLogin(page([{ id: "a", match: "domain" }]))).toBeNull();
    expect(quickFillLogin(page([{ id: "a", match: "exact" }, { id: "b", match: "domain" }]))).toBeNull();
    expect(quickFillLogin(page([]))).toBeNull();
    expect(quickFillLogin(page([{ id: "a", match: "exact" }], false))).toBeNull();
    expect(quickFillLogin(page([{ id: "a", match: "exact" }], true, false))).toBeNull();
  });
});

describe("sync", () => {
  it("runs one at a time, so a request the server holds open can't put back an old copy", async () => {
    const hosts = [{ host: "example.com", match: "exact" as const }];
    const item = await owner.createItem(login("Example", hosts, { password: "OLD-password" }));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const oldRow = await itemRow(item.id);
    const oldCursor = (await local.get<number>("cursor"))!;
    await owner.updateItem(item.id, login("Example", hosts, { password: "NEW-password" }));

    // The server holds the first sync open until a second one has been answered (honestly,
    // with the new password), then answers the first with the old copy at its old version.
    let requests = 0;
    const firstArrived = gate();
    const secondAnswered = gate();
    const hostile: Fetcher = async (url, init) => {
      if (new URL(url).pathname !== "/api/sync") return extensionFetcher(url, init);
      requests += 1;
      if (requests === 1) {
        firstArrived.open();
        await Promise.race([secondAnswered.wait, new Promise((resolve) => setTimeout(resolve, 100))]);
        return json({
          keysetId: oldRow.keyset_id,
          hasMore: false,
          cursor: oldCursor,
          items: [{ id: item.id, keysetId: oldRow.keyset_id, collection: "logins", rowVersion: oldRow.row_version, ciphertext: oldRow.ciphertext, deletedAt: null }]
        });
      }
      const response = await extensionFetcher(url, init);
      secondAnswered.open();
      return response;
    };
    const vault = new ExtensionVault(local, session, hostile, ORIGIN);
    const first = vault.sync(); // the popup opens: a background sync
    await firstArrived.wait;
    const second = vault.sync(); // the popup opens again a moment later
    await Promise.all([first, second]);

    expect((await vault.secret(item.id, "password")).value).toBe("NEW-password");
    expect((await local.get<Record<string, number>>("marks"))![item.id]).toBe(2);
  });

  it("gives a call made during a run one more run after it, shared with every caller waiting", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    let requests = 0;
    const held = gate();
    const arrived = gate();
    const slow = new ExtensionVault(local, session, async (url, init) => {
      if (new URL(url).pathname === "/api/sync") {
        requests += 1;
        arrived.open();
        await held.wait;
      }
      return extensionFetcher(url, init);
    }, ORIGIN);
    const first = slow.sync();
    await arrived.wait;
    const second = slow.sync();
    const third = slow.sync();
    expect(third).toBe(second);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(requests).toBe(1);
    held.open();
    await Promise.all([first, second, third]);
    expect(requests).toBe(2);
  });

  it("stops after a bounded number of pages, keeping what arrived, so a server that never stops paging can't hold it", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const keysetId = (await local.get<{ keysetId: string }>("keyset"))!.keysetId;
    const start = (await local.get<number>("cursor"))!;
    let pages = 0;
    const endless = new ExtensionVault(local, session, async (url, init) => {
      if (new URL(url).pathname !== "/api/sync") return extensionFetcher(url, init);
      pages += 1;
      // Gives up long after the bound, so a sync without one fails here instead of hanging.
      return json({ keysetId, hasMore: pages < MAX_SYNC_PAGES * 10, cursor: start + pages, items: [] });
    }, ORIGIN);
    await endless.sync();
    expect(pages).toBe(MAX_SYNC_PAGES);
    expect(await local.get<number>("cursor")).toBe(start + MAX_SYNC_PAGES);
    // The next sync carries on from there.
    await endless.sync();
    expect(pages).toBe(MAX_SYNC_PAGES * 2);

    // Unlocking waits for its sync, which now ends too.
    await endless.lock();
    await endless.unlock(masterPassword);
    expect(pages).toBe(MAX_SYNC_PAGES * 3);
    expect(await endless.status()).toMatchObject({ unlocked: true });
  });
});

describe("forgetting this browser, or locking it, wins over work in flight", () => {
  it("an unlock still running when the browser is forgotten stores nothing", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    const held = gate();
    const slow = new ExtensionVault(local, session, async (url, init) => {
      if (new URL(url).pathname === "/api/keyset") await held.wait;
      return extensionFetcher(url, init);
    }, ORIGIN);
    const unlocking = slow.unlock(masterPassword, await formatSecretKey(secretKey));
    await new Promise((resolve) => setTimeout(resolve, 20));
    await slow.forget();
    held.open();
    await expect(unlocking).rejects.toBeInstanceOf(LockedError);
    expect(await slow.status()).toMatchObject({ linked: false, hasSecretKey: false, unlocked: false });
    expect(local.data.size).toBe(0);
    expect([...session.data.keys()].sort()).toEqual(["lockCount", "wipeCount"]);
  });

  it("the same with a lock in between: forgetting raises the lock count instead of resetting it", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    const held = gate();
    const slow = new ExtensionVault(local, session, async (url, init) => {
      if (new URL(url).pathname === "/api/keyset") await held.wait;
      return extensionFetcher(url, init);
    }, ORIGIN);
    const unlocking = slow.unlock(masterPassword, await formatSecretKey(secretKey));
    await new Promise((resolve) => setTimeout(resolve, 20));
    await slow.lock();
    await slow.forget();
    held.open();
    await expect(unlocking).rejects.toBeInstanceOf(LockedError);
    expect(await slow.status()).toMatchObject({ linked: false, hasSecretKey: false, unlocked: false });
    expect(local.data.size).toBe(0);
  });

  it("an unlock forgotten while it stores the key takes back everything it stored", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    const held = gate();
    const reached = gate();
    // Holds the unlock's write of the Secret Key, the window a forget can land in.
    const slowLocal = new (class extends MemoryStore {
      override async set(values: Record<string, unknown>): Promise<void> {
        if ("secretKey" in values) {
          reached.open();
          await held.wait;
        }
        await super.set(values);
      }
    })();
    for (const [key, value] of local.data) slowLocal.data.set(key, value);
    const vault = new ExtensionVault(slowLocal, session, extensionFetcher, ORIGIN);
    const unlocking = vault.unlock(masterPassword, await formatSecretKey(secretKey));
    await reached.wait;
    await vault.forget();
    held.open();
    await expect(unlocking).rejects.toThrow(/deleted while it was unlocking/u);
    expect(slowLocal.data.size).toBe(0);
    expect(await vault.status()).toMatchObject({ linked: false, hasSecretKey: false, unlocked: false });
  });

  it("a sync still running when the browser is forgotten writes nothing back", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    await owner.createItem(login("Second", [{ host: "second.example", match: "domain" }]));
    const held = gate();
    const arrived = gate();
    const slow = new ExtensionVault(local, session, async (url, init) => {
      const response = await extensionFetcher(url, init);
      if (new URL(url).pathname === "/api/sync") {
        arrived.open();
        await held.wait;
      }
      return response;
    }, ORIGIN);
    const syncing = slow.sync();
    await arrived.wait;
    await slow.forget();
    held.open();
    await syncing;
    expect(local.data.size).toBe(0);
    expect(await slow.status()).toMatchObject({ linked: false, itemCount: 0 });
  });

  it("a sync still running when another call finds the browser revoked writes no ciphertext back", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    await owner.createItem(login("Second", [{ host: "second.example", match: "domain" }]));
    const held = gate();
    const arrived = gate();
    const slow = new ExtensionVault(local, session, async (url, init) => {
      const response = await extensionFetcher(url, init);
      if (new URL(url).pathname === "/api/sync") {
        arrived.open();
        await held.wait;
      }
      return response;
    }, ORIGIN);
    const syncing = slow.sync();
    await arrived.wait;
    await revokeChrome();
    await extension.lock();
    await expect(extension.unlock(masterPassword)).rejects.toBeInstanceOf(DeviceApiError);
    held.open();
    await syncing;
    expect([...local.data.keys()]).toEqual(["retained"]);
    expect(await slow.status()).toMatchObject({ linked: false, itemCount: 0 });
  });

  it("a lock or a forget during a fill or a copy wins: no password or code comes out", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "exact" }], { totpSeed: "JBSWY3DPEHPK3PXP" }));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const id = (await extension.logins())[0]!.id;
    const url = "https://example.com/login";
    let hold: ReturnType<typeof gate> | null = null;
    let reached: () => void = () => undefined;
    // Holds the read of the encrypted copy, which comes after the key was taken from memory.
    const slowLocal = new (class extends MemoryStore {
      override async get<T>(key: string): Promise<T | undefined> {
        if (key === "rows" && hold) {
          reached();
          await hold.wait;
        }
        return super.get<T>(key);
      }
    })();
    for (const [key, value] of local.data) slowLocal.data.set(key, value);
    const vault = new ExtensionVault(slowLocal, session, extensionFetcher, ORIGIN);
    const releases = {
      fill: () => vault.fillFor(id, url),
      "fill code": () => vault.codeFor(id, url),
      "copy password": () => vault.secret(id, "password"),
      "copy code": () => vault.secret(id, "totp"),
      list: () => vault.logins()
    };
    for (const [name, release] of Object.entries(releases)) {
      await vault.unlock(masterPassword, await formatSecretKey(secretKey));
      expect(await release(), name).toBeTruthy();
      const held = gate();
      const started = new Promise<void>((resolve) => {
        reached = resolve;
      });
      hold = held;
      const releasing = release();
      await started;
      await vault.lock();
      hold = null;
      held.open();
      await expect(releasing, name).rejects.toBeInstanceOf(LockedError);
    }

    await vault.unlock(masterPassword, await formatSecretKey(secretKey));
    const held = gate();
    const started = new Promise<void>((resolve) => {
      reached = resolve;
    });
    hold = held;
    const releasing = vault.fillFor(id, url);
    await started;
    // The rows were already on their way out when the browser was forgotten.
    const rows = slowLocal.data.get("rows");
    await vault.forget();
    if (rows !== undefined) slowLocal.data.set("rows", rows);
    hold = null;
    held.open();
    await expect(releasing).rejects.toBeInstanceOf(LockedError);
  });

  it("a generated password being remembered as the lock lands is gone after it", async () => {
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const held = gate();
    const reached = gate();
    const slowSession = new (class extends MemoryStore {
      override async get<T>(key: string): Promise<T | undefined> {
        const value = await super.get<T>(key);
        if (key === "generated") {
          reached.open();
          await held.wait;
        }
        return value;
      }
    })();
    for (const [key, value] of session.data) slowSession.data.set(key, value);
    const vault = new ExtensionVault(local, slowSession, extensionFetcher, ORIGIN);
    const remembering = vault.rememberGenerated("generated-just-before-lock");
    await reached.wait;
    await vault.lock();
    held.open();
    await remembering;
    expect(JSON.stringify([...slowSession.data])).not.toContain("generated-just-before-lock");
    await vault.unlock(masterPassword);
    expect(await vault.generatedHistory()).toEqual([]);
  });
});

describe("unlocking from the cached keyset", () => {
  it("happens only when the server can't say what's current: offline, failing, or with a lapsed link", async () => {
    await owner.createItem(login("Example", [{ host: "example.com", match: "domain" }]));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    await extension.lock();
    // The owner changes the master password: from here on only the server's keyset may open with the old one.
    await owner.changeCredentials({ currentPassword: masterPassword, newPassword: generatePassphrase(), iterations: MIN_ITERATIONS });
    const answering = (status: number, code: string): Fetcher => async () => json({ error: { code, message: "No." } }, status);

    for (const [status, code] of [[404, "NOT_FOUND"], [429, "RATE_LIMITED"], [400, "INVALID_REQUEST"], [403, "FRESH_TOTP_REQUIRED"]] as const) {
      const refusing = new ExtensionVault(local, session, answering(status, code), ORIGIN);
      await expect(refusing.unlock(masterPassword)).rejects.toBeInstanceOf(DeviceApiError);
      expect(await refusing.status()).toMatchObject({ unlocked: false });
    }
    for (const [status, code] of [[500, "INTERNAL_ERROR"], [503, "HTTP_ERROR"], [401, "TOKEN_EXPIRED"], [401, "TOKEN_UNKNOWN"]] as const) {
      const cantSay = new ExtensionVault(local, session, answering(status, code), ORIGIN);
      await cantSay.unlock(masterPassword);
      expect(await cantSay.status()).toMatchObject({ unlocked: true });
      await cantSay.lock();
    }
    online = false;
    await extension.unlock(masterPassword);
    expect(await extension.status()).toMatchObject({ unlocked: true });
  });
});

/**
 * A scripted server: the keyset and the sync page it answers are whatever the test sets,
 * and it can claim the device was revoked. The keys are real, so the extension unlocks.
 */
async function scriptedServer(keysetId = crypto.randomUUID()) {
  const password = "correct horse battery staple";
  const kdf = { algorithm: "pbkdf2-sha256" as const, iterations: MIN_ITERATIONS, salt: new Uint8Array(16).fill(2) };
  const { muk } = await deriveAccountKeys({ masterPassword: password, secretKey, keysetId, kdf });
  const collectionKey = generateCollectionKey();
  const wrappedKey = await wrapCollectionKey({ muk, keysetId, collection: "logins", collectionKey });
  const itemId = crypto.randomUUID();
  const seal = (rowVersion: number, itemPassword: string) =>
    encryptItem({ keysetId, collection: "logins", itemId, rowVersion, collectionKey, payload: login("Bank", [{ host: "bank.example", match: "exact" }], { password: itemPassword }) });
  const server = {
    password,
    keysetId,
    itemId,
    seal,
    keyset: { keysetId, kdf: { algorithm: kdf.algorithm, iterations: kdf.iterations, salt: bytesToBase64Url(kdf.salt) }, collections: { logins: { wrappedKey, writeVerifier: await writeVerifier(collectionKey) } } },
    page: { keysetId, hasMore: false, cursor: 0, items: [] as unknown[] },
    revoked: false,
    row: (rowVersion: number, ciphertext: string | null) => ({ id: itemId, keysetId, collection: "logins", rowVersion, ciphertext, deletedAt: ciphertext ? null : "2026-11-26T12:00:00.000Z" }),
    fetcher: (async (url: string) => {
      const path = new URL(url).pathname;
      if (path === "/api/auth/token") return json({ access_token: `token-${crypto.randomUUID()}`, device_id: crypto.randomUUID(), expires_in: 86_400 });
      if (server.revoked) return json({ error: { code: "DEVICE_REVOKED", message: "Revoked." } }, 401);
      if (path === "/api/keyset") return json(server.keyset);
      if (path === "/api/sync") return json(server.page);
      return json({ ok: true });
    }) as Fetcher
  };
  return server;
}

async function linkTo(vault: ExtensionVault): Promise<void> {
  const state = new URL(await vault.beginLink(CHROME_REDIRECT, "Test Chrome")).searchParams.get("state");
  await vault.completeLink(`${CHROME_REDIRECT}?code=code&state=${state}`);
}

describe("a revocation keeps the replay protection, and nothing secret", () => {
  it("refuses, after a new link to the same keyset, the old copy and the old cursor it refused before", async () => {
    const server = await scriptedServer();
    const vault = new ExtensionVault(local, session, server.fetcher, ORIGIN);
    const secretKeyText = await formatSecretKey(secretKey);
    const v1 = await server.seal(1, "OLD-password");
    const v2 = await server.seal(2, "NEW-password");
    await linkTo(vault);
    server.page = { ...server.page, cursor: 2, items: [server.row(2, v2)] };
    await vault.unlock(server.password, secretKeyText);
    expect((await vault.secret(server.itemId, "password")).value).toBe("NEW-password");

    // The server says this browser was revoked: everything secret goes.
    server.revoked = true;
    await expect(vault.sync()).rejects.toBeInstanceOf(DeviceApiError);
    expect(await vault.status()).toMatchObject({ linked: false, hasSecretKey: false, unlocked: false, itemCount: 0 });
    expect([...local.data.keys()]).toEqual(["retained"]);
    expect(await local.get("retained")).toEqual({ origin: ORIGIN, keysetId: server.keysetId, checkValue: server.keyset.collections.logins.writeVerifier, cursor: 2, marks: { [server.itemId]: 2 } });
    const left = JSON.stringify([...local.data, ...session.data]);
    for (const secret of [server.keyset.collections.logins.wrappedKey, v2, bytesToBase64Url(secretKey)]) {
      expect(left).not.toContain(secret);
    }
    expect(left).not.toContain("token-");

    // Linked again, the server serves the old copy behind a rewound cursor: both are caught.
    server.revoked = false;
    await linkTo(vault);
    server.page = { ...server.page, cursor: 1, items: [server.row(1, v1)] };
    await vault.unlock(server.password, secretKeyText);
    await expect(vault.secret(server.itemId, "password")).rejects.toThrow(/isn't in this browser's copy/u);
    const warnings = (await vault.status()).warnings.join(" ");
    expect(warnings).toMatch(/older copy/u);
    expect(warnings).toMatch(/went backwards/u);

    // An honest server brings the current copy back, and the floor is done with.
    server.page = { ...server.page, cursor: 3, items: [server.row(2, v2)] };
    await vault.sync();
    expect((await vault.secret(server.itemId, "password")).value).toBe("NEW-password");
    expect(await local.get("cursorFloor")).toBeUndefined();
  });

  it("refuses a different key under the same keyset after a new link", async () => {
    const server = await scriptedServer();
    const vault = new ExtensionVault(local, session, server.fetcher, ORIGIN);
    const secretKeyText = await formatSecretKey(secretKey);
    await linkTo(vault);
    await vault.unlock(server.password, secretKeyText);
    server.revoked = true;
    await vault.sync().catch(() => undefined);
    server.revoked = false;
    // What this browser pinned no longer matches the key the server now sends.
    const retained = (await local.get<Record<string, unknown>>("retained"))!;
    await local.set({ retained: { ...retained, checkValue: "A".repeat(43) } });
    await linkTo(vault);
    await expect(vault.unlock(server.password, secretKeyText)).rejects.toThrow(/different logins key/u);
    expect(await vault.status()).toMatchObject({ unlocked: false, hasSecretKey: false });
  });

  it("starts afresh when the new link is to another keyset", async () => {
    const before = await scriptedServer();
    const vault = new ExtensionVault(local, session, (url, init) => current.fetcher(url, init), ORIGIN);
    let current = before;
    const secretKeyText = await formatSecretKey(secretKey);
    await linkTo(vault);
    before.page = { ...before.page, cursor: 9, items: [before.row(5, await before.seal(5, "first vault"))] };
    await vault.unlock(before.password, secretKeyText);
    before.revoked = true;
    await vault.sync().catch(() => undefined);
    expect(await local.get("retained")).toMatchObject({ keysetId: before.keysetId, cursor: 9 });

    // The owner restored into a new keyset, and links this browser to it.
    const after = await scriptedServer();
    current = after;
    await linkTo(vault);
    after.page = { ...after.page, cursor: 1, items: [after.row(1, await after.seal(1, "restored vault"))] };
    await vault.unlock(after.password, secretKeyText);
    expect((await vault.secret(after.itemId, "password")).value).toBe("restored vault");
    expect((await vault.status()).warnings).toEqual([]);
    expect(await local.get("cursorFloor")).toBeUndefined();
    expect(await local.get<Record<string, number>>("marks")).toEqual({ [after.itemId]: 1 });
  });

  it("forgetting the browser keeps nothing", async () => {
    const server = await scriptedServer();
    const vault = new ExtensionVault(local, session, server.fetcher, ORIGIN);
    await linkTo(vault);
    await vault.unlock(server.password, await formatSecretKey(secretKey));
    server.revoked = true;
    await vault.sync().catch(() => undefined);
    expect([...local.data.keys()]).toEqual(["retained"]);
    await vault.forget();
    expect(local.data.size).toBe(0);
  });
});

describe("how the popup says when it last synced", () => {
  const now = Date.parse("2026-11-26T12:00:00.000Z");
  const ago = (ms: number) => new Date(now - ms).toISOString();

  it("says how long ago, and warns once the copy is a day old", () => {
    expect(describeLastSync(null, now)).toMatchObject({ stale: true, text: expect.stringMatching(/^Not synced yet/u) });
    expect(describeLastSync(ago(20_000), now)).toEqual({ text: "Synced just now.", stale: false });
    expect(describeLastSync(ago(60_000), now)).toEqual({ text: "Synced 1 minute ago.", stale: false });
    expect(describeLastSync(ago(5 * 60_000), now)).toEqual({ text: "Synced 5 minutes ago.", stale: false });
    expect(describeLastSync(ago(3 * 3_600_000), now)).toEqual({ text: "Synced 3 hours ago.", stale: false });
    expect(describeLastSync(ago(3 * 86_400_000), now)).toEqual({ text: "Last synced 3 days ago: this browser may be missing recent changes.", stale: true });
    expect(describeLastSync("garbage", now).stale).toBe(true);
  });

  it("says until when the copy may be filled from without the server: seven days after the last full sync", () => {
    const week = 7 * 86_400_000;
    expect(fillsOfflineUntil(ago(0), now)).toEqual(new Date(now + week));
    expect(fillsOfflineUntil(ago(6 * 86_400_000), now)).toEqual(new Date(now + 86_400_000));
    expect(fillsOfflineUntil(ago(week), now)).toEqual(new Date(now));
    for (const over of [ago(week + 1), ago(-60_000), null, "garbage"]) expect(fillsOfflineUntil(over, now)).toBeNull();
  });
});

describe("checking current permissions before releasing a login", () => {
  const example = [{ host: "example.com", match: "exact" as const }];

  it("fetches an owner's changed site rule before the old site can be filled", async () => {
    const item = await owner.createItem(login("Example", example));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    expect(await extension.requireFreshForRelease()).toBeUndefined();
    expect(await extension.fillFor(item.id, "https://example.com/")).toMatchObject({ password: "Example-password" });

    await owner.updateItem(item.id, login("Example", [{ host: "other.example", match: "exact" }]));
    await extension.requireFreshForRelease();
    await expect(extension.fillFor(item.id, "https://example.com/")).rejects.toThrow(/isn't for this site/u);
    expect(await extension.fillFor(item.id, "https://other.example/")).toMatchObject({ password: "Example-password" });
  });

  it("requires one explicit offline approval and refuses an old checked copy", async () => {
    await owner.createItem(login("Example", example));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const checkedAt = (await extension.status()).lastSyncAt;
    expect(checkedAt).toBeTruthy();

    online = false;
    await expect(extension.requireFreshForRelease()).rejects.toMatchObject({ code: "OFFLINE_FILL_CONFIRM" });
    await expect(extension.requireFreshForRelease(true)).resolves.toBeUndefined();
    clock.advanceMinutes(7 * 24 * 60 + 1);
    await expect(extension.requireFreshForRelease(true)).rejects.toMatchObject({ code: "OFFLINE_COPY_TOO_OLD" });
    expect((await extension.status()).lastSyncAt).toBe(checkedAt);
  });

  it("blocks both online and offline release after a bounded but unfinished sync", async () => {
    await owner.createItem(login("Example", example));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const checkedAt = (await extension.status()).lastSyncAt;
    const keysetId = (await local.get<{ keysetId: string }>("keyset"))!.keysetId;
    let cursor = (await local.get<number>("cursor"))!;
    let reachable = true;
    const partial = new ExtensionVault(local, session, async (url, init) => {
      if (!reachable) throw new TypeError("offline");
      if (new URL(url).pathname !== "/api/sync") return extensionFetcher(url, init);
      return json({ keysetId, hasMore: true, cursor: ++cursor, items: [] });
    }, ORIGIN);

    await expect(partial.requireFreshForRelease()).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
    expect((await partial.status()).lastSyncAt).toBe(checkedAt);
    reachable = false;
    await expect(partial.requireFreshForRelease(true)).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
  });

  it("does not treat a failed later page as a clean offline check", async () => {
    await owner.createItem(login("Example", example));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const checkedAt = (await extension.status()).lastSyncAt;
    const keysetId = (await local.get<{ keysetId: string }>("keyset"))!.keysetId;
    let pageCount = 0;
    const interrupted = new ExtensionVault(local, session, async (url, init) => {
      if (new URL(url).pathname !== "/api/sync") return extensionFetcher(url, init);
      pageCount += 1;
      if (pageCount > 1) throw new TypeError("offline after one page");
      return json({ keysetId, hasMore: true, cursor: ((await local.get<number>("cursor")) ?? 0) + 1, items: [] });
    }, ORIGIN);

    await expect(interrupted.requireFreshForRelease(true)).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
    expect(pageCount).toBe(2);
    expect((await interrupted.status()).lastSyncAt).toBe(checkedAt);
    expect((await interrupted.status()).syncIncomplete).toBe(true);
    await expect(interrupted.requireFreshForRelease(true)).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
  });

  it("blocks release after a garbled or cut-short answer instead of calling it offline, and recovers", async () => {
    await owner.createItem(login("Example", example));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    let body: string | null = null;
    let type = "application/json";
    const garbling = new ExtensionVault(local, session, async (url, init) =>
      body !== null && new URL(url).pathname === "/api/sync" ? new Response(body, { status: 200, headers: { "content-type": type } }) : extensionFetcher(url, init), ORIGIN);
    for (const garbled of ["{", '{"keysetId":"', "", "<!doctype html>"]) {
      body = garbled;
      await expect(garbling.requireFreshForRelease(true), JSON.stringify(garbled)).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
      expect(await garbling.status()).toMatchObject({ syncIncomplete: true, warnings: [expect.stringMatching(/malformed sync page/u)] });
      // Nor does going offline afterwards turn the copy into one that was checked.
      online = false;
      body = null;
      await expect(garbling.requireFreshForRelease(true)).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
      online = true;
      await garbling.requireFreshForRelease();
      expect(await garbling.status()).toMatchObject({ syncIncomplete: false, warnings: [] });
    }
    // A page that isn't the vault's server at all still counts as offline.
    body = "<!doctype html><title>Hotel Wi-Fi</title>";
    type = "text/html";
    await expect(garbling.requireFreshForRelease()).rejects.toMatchObject({ code: "OFFLINE_FILL_CONFIRM" });
    await expect(garbling.requireFreshForRelease(true)).resolves.toBeUndefined();
  });

  it("counts a connection that drops partway through an answer as offline, and still unlocks past a garbled one", async () => {
    const dropping: Fetcher = async () =>
      new Response(new ReadableStream({ start: (controller) => { controller.enqueue(new TextEncoder().encode('{"keys')); controller.error(new TypeError("network error")); } }), { headers: { "content-type": "application/json" } });
    await expect(apiCall(dropping, ORIGIN, "GET", "/api/sync?since=0")).rejects.toBeInstanceOf(OfflineError);
    const garbled: Fetcher = async () => new Response("{", { headers: { "content-type": "application/json" } });
    await expect(apiCall(garbled, ORIGIN, "GET", "/api/sync?since=0")).rejects.toBeInstanceOf(GarbledAnswerError);

    await owner.createItem(login("Example", example));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    await extension.lock();
    const broken = new ExtensionVault(local, session, garbled, ORIGIN);
    await broken.unlock(masterPassword);
    expect(await broken.status()).toMatchObject({ unlocked: true });
    await expect(broken.requireFreshForRelease(true)).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
  });

  it("blocks a malformed page even when the server says there are no more pages", async () => {
    await owner.createItem(login("Example", example));
    await link();
    await extension.unlock(masterPassword, await formatSecretKey(secretKey));
    const keysetId = (await local.get<{ keysetId: string }>("keyset"))!.keysetId;
    const cursor = (await local.get<number>("cursor"))!;
    const malformed = new ExtensionVault(local, session, async (url, init) =>
      new URL(url).pathname === "/api/sync"
        ? json({ keysetId, hasMore: false, cursor, items: [{ collection: "vault", keysetId, id: crypto.randomUUID(), rowVersion: 1, ciphertext: "bad", deletedAt: null }] })
        : extensionFetcher(url, init), ORIGIN);
    await expect(malformed.requireFreshForRelease()).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
    expect((await malformed.status()).warnings.join(" ")).toMatch(/malformed login row/u);
  });
});

describe("a server can't freeze sync", () => {
  async function unlockedOn(server: Awaited<ReturnType<typeof scriptedServer>>, firstPassword: string) {
    const vault = new ExtensionVault(local, session, server.fetcher, ORIGIN);
    await linkTo(vault);
    server.page = { ...server.page, cursor: 1, items: [server.row(1, await server.seal(1, firstPassword))] };
    await vault.unlock(server.password, await formatSecretKey(secretKey));
    expect((await vault.secret(server.itemId, "password")).value).toBe(firstPassword);
    return vault;
  }

  it("with a cursor of 2^53-1 sent once: the next answer reads as going backwards, and everything is fetched again", async () => {
    const server = await scriptedServer();
    const vault = await unlockedOn(server, "OLD-password");
    server.page = { ...server.page, cursor: Number.MAX_SAFE_INTEGER, items: [] };
    await vault.sync();

    server.page = { ...server.page, cursor: 3, items: [server.row(2, await server.seal(2, "NEW-password"))] };
    await vault.sync();
    expect((await vault.secret(server.itemId, "password")).value).toBe("NEW-password");
    expect((await vault.status()).warnings.join(" ")).toMatch(/went backwards/u);
    expect(await local.get<number>("cursor")).toBe(3);

    // Free again: the next change arrives as usual.
    server.page = { ...server.page, cursor: 4, items: [server.row(3, await server.seal(3, "NEWER-password"))] };
    await vault.sync();
    expect((await vault.secret(server.itemId, "password")).value).toBe("NEWER-password");
  });

  it("with a delete far beyond the version held: applied, but the mark rises by one only", async () => {
    const server = await scriptedServer();
    const vault = await unlockedOn(server, "OLD-password");
    server.page = { ...server.page, cursor: 2, items: [server.row(Number.MAX_SAFE_INTEGER, null)] };
    await vault.sync();
    await expect(vault.secret(server.itemId, "password")).rejects.toThrow(/isn't in this browser's copy/u);
    expect((await vault.status()).warnings.join(" ")).toMatch(/deleted a login at a version far beyond/u);
    expect((await local.get<Record<string, number>>("marks"))![server.itemId]).toBe(2);

    // The login's real next version is still taken.
    server.page = { ...server.page, cursor: 3, items: [server.row(2, await server.seal(2, "NEW-password"))] };
    await vault.sync();
    expect((await vault.secret(server.itemId, "password")).value).toBe("NEW-password");

    // A delete up to the limit past the version held is taken at its word, without a warning.
    const before = (await vault.status()).warnings.length;
    server.page = { ...server.page, cursor: 4, items: [server.row(2 + TOMBSTONE_JUMP_LIMIT, null)] };
    await vault.sync();
    expect((await local.get<Record<string, number>>("marks"))![server.itemId]).toBe(2 + TOMBSTONE_JUMP_LIMIT);
    expect((await vault.status()).warnings).toHaveLength(before);
  });

  it("with garbage at a huge version: refused while unlocked, so the login keeps its copy and its real versions", async () => {
    const server = await scriptedServer();
    const vault = await unlockedOn(server, "OLD-password");
    const forged = (await server.seal(1, "OLD-password")).replace(/^./u, (first) => (first === "A" ? "B" : "A"));
    server.page = { ...server.page, cursor: 2, items: [server.row(Number.MAX_SAFE_INTEGER, forged), server.row(9, await server.seal(1, "replayed under another version"))] };
    await vault.sync();
    expect((await vault.secret(server.itemId, "password")).value).toBe("OLD-password");
    expect((await vault.status()).warnings.join(" ")).toMatch(/doesn't decrypt/u);
    expect((await local.get<Record<string, number>>("marks"))![server.itemId]).toBe(1);

    server.page = { ...server.page, cursor: 3, items: [server.row(2, await server.seal(2, "NEW-password"))] };
    await vault.sync();
    expect((await vault.secret(server.itemId, "password")).value).toBe("NEW-password");
  });

  it("with more pages that never move on: stops at once", async () => {
    const server = await scriptedServer();
    const vault = await unlockedOn(server, "OLD-password");
    let requests = 0;
    const stuck = new ExtensionVault(local, session, async (url, init) => {
      if (new URL(url).pathname === "/api/sync") requests += 1;
      return server.fetcher(url, init);
    }, ORIGIN);
    server.page = { ...server.page, hasMore: true, cursor: 1, items: [] };
    await stuck.sync();
    expect(requests).toBe(1);
    expect((await vault.status()).warnings.join(" ")).toMatch(/without moving on/u);
  });

  it("never quick-fills a www alias from a different saved hostname", () => {
    for (const suffix of ["readthedocs.io", "github.io", "pages.dev", "glitch.me", "co.uk", "s3.amazonaws.com"]) {
      expect(matchHosts(`www.${suffix}`, [{ host: suffix, match: "exact" }]), `www.${suffix} vs ${suffix}`).toBeNull();
      expect(matchHosts(suffix, [{ host: `www.${suffix}`, match: "exact" }]), `${suffix} vs www.${suffix}`).toBeNull();
    }
    expect(matchHosts("www.example.com", [{ host: "example.com", match: "exact" }])).toBeNull();
    expect(matchHosts("example.com", [{ host: "www.example.com", match: "exact" }])).toBeNull();
    const match = matchHosts("www.example.com", [{ host: "example.com", match: "domain" }]);
    expect(match).toBe("domain");
    expect(quickFillLogin({ secure: true, defaultPort: true, matches: match ? [{ id: "saved", match }] : [] })).toBeNull();
  });

  it("clamps a huge tombstone version for an unseen item so its real v1 still syncs", async () => {
    const server = await scriptedServer();
    const vault = await unlockedOn(server, "OLD-password");
    const unseenId = crypto.randomUUID();
    server.page = {
      ...server.page,
      cursor: 2,
      items: [{
        id: unseenId,
        keysetId: server.keysetId,
        collection: "logins",
        rowVersion: Number.MAX_SAFE_INTEGER,
        changeSeq: 2,
        ciphertext: null,
        createdAt: "2026-11-26T00:00:00.000Z",
        updatedAt: "2026-11-26T00:00:00.000Z",
        deletedAt: "2026-11-26T00:00:00.000Z"
      }]
    };
    await vault.sync();
    expect((await local.get<Record<string, number>>("marks"))![unseenId]).toBe(1);
    expect((await vault.status()).warnings.join(" ")).toMatch(/deleted a login at a version far beyond/u);
  });

  it("never sends an existing device token to a different server origin, and clears mismatched cached state", async () => {
    const server = await scriptedServer();
    const original = await unlockedOn(server, "SECRET-password");
    expect((await original.status()).linked).toBe(true);

    const seenAuth: string[] = [];
    const otherOrigin = "https://other-vault.example";
    const rebuilt = new ExtensionVault(
      local,
      session,
      async (url, init) => {
        const auth = new Headers(init.headers).get("authorization");
        if (auth) seenAuth.push(`${url} ${auth}`);
        return server.fetcher(url, init);
      },
      otherOrigin
    );

    // Calling sync/record/unlock/status on the rebuilt extension must never send the old bearer token.
    await expect(rebuilt.sync()).rejects.toThrow(/isn't linked/u);
    await rebuilt.record("login.filled", server.itemId);
    expect(seenAuth).toEqual([]);
    const state = await rebuilt.status();
    expect(state).toMatchObject({ linked: false, unlocked: false, itemCount: 0, hasSecretKey: false });
    expect(state.notice).toMatch(/another server|older version/u);
    expect(await local.get("device")).toBeUndefined();
    expect(await local.get("retained")).toBeUndefined();
  });

  it("requires a fresh link for a legacy device record with no saved origin", async () => {
    await local.set({
      device: { token: "rlkd_legacy_token_should_never_be_sent", deviceId: crypto.randomUUID(), expiresAt: new Date(Date.now() + 86_400_000).toISOString() }
    });
    const sent: string[] = [];
    const vault = new ExtensionVault(
      local,
      session,
      async (url, init) => {
        sent.push(`${url} ${new Headers(init.headers).get("authorization") ?? ""}`);
        return json({ ok: true });
      },
      ORIGIN
    );

    await expect(vault.unlock("anything", await formatSecretKey(secretKey))).rejects.toThrow(/isn't linked/u);
    expect(sent).toEqual([]);
    expect(await vault.status()).toMatchObject({ linked: false, unlocked: false });
  });

  it("does not let a late revocation or expiry response erase or taint a newer device link", async () => {
    const server = await scriptedServer();
    let heldToken: string | null = null;
    const hold = gate();
    const dispatched = gate();
    let holdNextSync = false;

    const fetcher: Fetcher = async (url, init) => {
      const path = new URL(url).pathname;
      const auth = new Headers(init.headers).get("authorization") ?? "";
      if (path === "/api/sync" && holdNextSync) {
        holdNextSync = false;
        heldToken = auth;
        dispatched.open();
        await hold.wait;
        return json({ error: { code: "DEVICE_REVOKED", message: "Old link revoked." } }, 401);
      }
      if (heldToken && auth === heldToken) {
        return json({ error: { code: "DEVICE_REVOKED", message: "Old link revoked." } }, 401);
      }
      return server.fetcher(url, init);
    };

    const vault = new ExtensionVault(local, session, fetcher, ORIGIN);
    await linkTo(vault);
    const oldDevice = await local.get<{ token: string; deviceId: string; origin: string }>("device");
    expect(oldDevice?.origin).toBe(ORIGIN);
    server.page = { ...server.page, cursor: 1, items: [server.row(1, await server.seal(1, "pw"))] };
    await vault.unlock(server.password, await formatSecretKey(secretKey));

    // Start a sync under the old link; hold its response in flight.
    holdNextSync = true;
    const lateSync = vault.sync();
    await dispatched.wait;

    // Re-link while the old sync is still in flight.
    await linkTo(vault);
    const newDevice = await local.get<{ token: string; deviceId: string; origin: string }>("device");
    expect(newDevice?.token).not.toBe(oldDevice?.token);

    // Release the old link's late DEVICE_REVOKED response.
    hold.open();
    await expect(lateSync).rejects.toBeInstanceOf(DeviceApiError);

    // The newer link and its cached vault must remain intact, with no link problem set.
    expect(await local.get("device")).toEqual(newDevice);
    expect(await vault.status()).toMatchObject({ linked: true, unlocked: true, problem: null, itemCount: 1 });
  });

  it("blocks tombstone version stepping within a page, across pages, via repeated huge deletes, and on oversized pages", async () => {
    const server = await scriptedServer();
    const vault = await unlockedOn(server, "OLD-password");

    // 1. Same-page stepping ladder (+1000 per row) stops at the first tombstone and emits a warning.
    server.page = {
      ...server.page,
      cursor: 2,
      items: [server.row(1 + TOMBSTONE_JUMP_LIMIT, null), server.row(1 + TOMBSTONE_JUMP_LIMIT * 2, null), server.row(1 + TOMBSTONE_JUMP_LIMIT * 3, null)]
    };
    const samePage = await vault.sync();
    expect(samePage.complete).toBe(false);
    expect((await local.get<Record<string, number>>("marks"))![server.itemId]).toBe(1 + TOMBSTONE_JUMP_LIMIT);
    expect((await vault.status()).warnings.join(" ")).toMatch(/same login twice/u);

    // 2. Multi-page stepping ladder (+1000 per page) and repeated huge deletes cannot climb past the first mark.
    const multiId = crypto.randomUUID();
    const mkTombstone = (id: string, rowVersion: number) => ({
      id,
      keysetId: server.keysetId,
      collection: "logins",
      rowVersion,
      changeSeq: rowVersion,
      ciphertext: null,
      createdAt: "2026-12-08T00:00:00.000Z",
      updatedAt: "2026-12-08T00:00:00.000Z",
      deletedAt: "2026-12-08T00:00:00.000Z"
    });
    const scriptedPages = [
      { keysetId: server.keysetId, cursor: 10, hasMore: true, items: [mkTombstone(multiId, TOMBSTONE_JUMP_LIMIT)] },
      { keysetId: server.keysetId, cursor: 11, hasMore: true, items: [mkTombstone(multiId, TOMBSTONE_JUMP_LIMIT * 2)] },
      { keysetId: server.keysetId, cursor: 12, hasMore: false, items: [mkTombstone(multiId, TOMBSTONE_JUMP_LIMIT * 3)] }
    ];
    let idx = 0;
    const pagedVault = new ExtensionVault(
      local,
      session,
      async (url, init) => {
        if (new URL(url).pathname === "/api/sync") {
          const page = scriptedPages[Math.min(idx, scriptedPages.length - 1)]!;
          idx += 1;
          return json(page);
        }
        return server.fetcher(url, init);
      },
      ORIGIN
    );
    const multi = await pagedVault.sync();
    expect(multi.complete).toBe(false);
    expect((await local.get<Record<string, number>>("marks"))![multiId]).toBe(TOMBSTONE_JUMP_LIMIT);
    expect((await pagedVault.status()).warnings.join(" ")).toMatch(/conflicting deletes/u);

    // 3. Repeated huge tombstone across pages stays clamped at base + 1 (1 for unseen item).
    const hugeId = crypto.randomUUID();
    const hugePages = [
      { keysetId: server.keysetId, cursor: 20, hasMore: true, items: [mkTombstone(hugeId, Number.MAX_SAFE_INTEGER)] },
      { keysetId: server.keysetId, cursor: 21, hasMore: false, items: [mkTombstone(hugeId, Number.MAX_SAFE_INTEGER)] }
    ];
    let hugeIdx = 0;
    const hugeVault = new ExtensionVault(
      local,
      session,
      async (url, init) => {
        if (new URL(url).pathname === "/api/sync") {
          const page = hugePages[Math.min(hugeIdx, hugePages.length - 1)]!;
          hugeIdx += 1;
          return json(page);
        }
        return server.fetcher(url, init);
      },
      ORIGIN
    );
    await hugeVault.sync();
    expect((await local.get<Record<string, number>>("marks"))![hugeId]).toBe(1);

    // 4. Oversized page is refused without mutating marks.
    const beforeMarks = { ...(await local.get<Record<string, number>>("marks"))! };
    const oversizedItems = Array.from({ length: MAX_SYNC_PAGE_ITEMS + 1 }, () => mkTombstone(crypto.randomUUID(), 1));
    const oversizedVault = new ExtensionVault(
      local,
      session,
      async (url, init) => {
        if (new URL(url).pathname === "/api/sync") {
          return json({ keysetId: server.keysetId, cursor: 99, hasMore: false, items: oversizedItems });
        }
        return server.fetcher(url, init);
      },
      ORIGIN
    );
    const oversized = await oversizedVault.sync();
    expect(oversized.complete).toBe(false);
    expect(await local.get<Record<string, number>>("marks")).toEqual(beforeMarks);
    expect((await oversizedVault.status()).warnings.join(" ")).toMatch(/more items in one sync page/u);
  });

  it("treats captive-portal 200 HTML as offline and clears transient sync-page warnings on a clean sync", async () => {
    const portal: Fetcher = async () =>
      new Response("<!doctype html><title>Hotel Wi-Fi Login</title>", {
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" }
      });
    await expect(apiCall(portal, ORIGIN, "GET", "/api/sync?since=0")).rejects.toBeInstanceOf(OfflineError);

    const server = await scriptedServer();
    const vault = await unlockedOn(server, "OLD-password");

    // Captive portal during sync must be treated as offline, leaving zero warnings and cached fill intact.
    const portalVault = new ExtensionVault(
      local,
      session,
      async (url, init) => (new URL(url).pathname === "/api/sync" ? portal(url, init) : server.fetcher(url, init)),
      ORIGIN
    );
    await expect(portalVault.sync()).rejects.toBeInstanceOf(OfflineError);
    expect((await portalVault.status()).warnings).toEqual([]);
    await expect(portalVault.requireFreshForRelease(true)).resolves.toBeUndefined();

    // A transient malformed JSON page blocks release while broken, then recovers cleanly once valid sync returns.
    let broken = true;
    const flakyVault = new ExtensionVault(
      local,
      session,
      async (url, init) => {
        if (new URL(url).pathname === "/api/sync" && broken) {
          return json({ bad: true });
        }
        return server.fetcher(url, init);
      },
      ORIGIN
    );
    await expect(flakyVault.requireFreshForRelease()).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
    expect((await flakyVault.status()).warnings.join(" ")).toMatch(/malformed sync page/u);

    broken = false;
    await expect(flakyVault.requireFreshForRelease()).resolves.toBeUndefined();
    expect((await flakyVault.status()).warnings).toEqual([]);
    expect((await flakyVault.status()).syncIncomplete).toBe(false);

    // By contrast, a genuine integrity alert (bad ciphertext) persists even after a clean empty delta sync.
    const forged = (await server.seal(1, "OLD-password")).replace(/^./u, (first) => (first === "A" ? "B" : "A"));
    server.page = { ...server.page, cursor: 2, items: [server.row(2, forged)] };
    await expect(vault.requireFreshForRelease()).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
    expect((await vault.status()).warnings.join(" ")).toMatch(/doesn't decrypt/u);

    server.page = { ...server.page, cursor: 2, items: [] };
    await expect(vault.requireFreshForRelease()).rejects.toMatchObject({ code: "FILL_SYNC_INCOMPLETE" });
    expect((await vault.status()).warnings.join(" ")).toMatch(/doesn't decrypt/u);
  });

  it("rejects near-zero CSS filter opacity() bypasses across all three page-fill functions", async () => {
    const pageFunctionsPath: string = "../src/page-functions.js";
    const { fillLogin, fillNewPassword, fillOneTimeCode } = (await import(/* @vite-ignore */ pageFunctionsPath)) as {
      fillLogin(origin: string, token: string, username: string, password: string, allowed: string[]): { ok: boolean; usernameFilled: boolean; passwordFilled: boolean; reason?: string };
      fillNewPassword(origin: string, token: string, password: string, allowed: string[]): { ok: boolean; filled: number; reason?: string };
      fillOneTimeCode(origin: string, token: string, code: string, allowed: string[]): { ok: boolean; filled: number; reason?: string };
    };
    for (const [name, fn] of [
      ["fillLogin", fillLogin],
      ["fillNewPassword", fillNewPassword],
      ["fillOneTimeCode", fillOneTimeCode]
    ] as const) {
      const source = fn.toString();
      // Verify the old literal-zero regex is gone and general opacity() filter parsing is self-contained.
      expect(source, name).not.toContain("opacity\\(\\s*0");
      expect(source, name).toContain("opacity\\s*\\(");
    }

    // Exercise the parsed filter check logic directly under a mocked DOM for all three functions.
    const runWithFilter = (filterValue: string, parentFilter = "none") => {
      const token = "tok-filter";
      const origin = "https://example.com";
      const setValues: string[] = [];
      const parentEl = { parentElement: null, __filter: parentFilter, __opacity: "1" };
      const inputEl: Record<string, unknown> = {
        disabled: false,
        readOnly: false,
        type: "password",
        autocomplete: "new-password",
        name: "code",
        id: "otp",
        value: "",
        labels: [],
        parentElement: parentEl,
        form: null,
        __filter: filterValue,
        __opacity: "1",
        checkVisibility: () => true,
        getBoundingClientRect: () => ({ left: 10, top: 10, width: 200, height: 30 }),
        getRootNode: () => fakeDoc,
        focus: () => undefined,
        dispatchEvent: () => true
      };
      const fakeDoc = {
        querySelectorAll: () => [inputEl],
        elementFromPoint: () => inputEl
      };
      const origGlobal = globalThis as unknown as Record<PropertyKey, unknown>;
      const saved = {
        doc: origGlobal.document,
        loc: origGlobal.location,
        self: origGlobal.self,
        getComputedStyle: origGlobal.getComputedStyle,
        Document: origGlobal.Document,
        Element: origGlobal.Element,
        HTMLInputElement: origGlobal.HTMLInputElement,
        HTMLButtonElement: origGlobal.HTMLButtonElement,
        HTMLFormElement: origGlobal.HTMLFormElement,
        Node: origGlobal.Node,
        ShadowRoot: origGlobal.ShadowRoot,
        Event: origGlobal.Event,
        marker: origGlobal[Symbol.for("relocker.document")]
      };
      try {
        origGlobal[Symbol.for("relocker.document")] = token;
        origGlobal.document = fakeDoc;
        origGlobal.location = { origin, protocol: "http:", href: `${origin}/` };
        origGlobal.self = { origin };
        origGlobal.getComputedStyle = (el: { __filter?: string; __opacity?: string }) => ({
          opacity: el.__opacity ?? "1",
          filter: el.__filter ?? "none"
        });
        origGlobal.Document = function Document() {} as unknown;
        (origGlobal.Document as { prototype: Record<string, unknown> }).prototype = {
          querySelectorAll: () => [inputEl],
          elementFromPoint: () => inputEl
        };
        origGlobal.Element = function Element() {} as unknown;
        (origGlobal.Element as { prototype: Record<string, unknown> }).prototype = {
          getAttribute: () => null,
          hasAttribute: () => false
        };
        origGlobal.HTMLInputElement = function HTMLInputElement() {} as unknown;
        (origGlobal.HTMLInputElement as { prototype: Record<string, unknown> }).prototype = {};
        Object.defineProperty((origGlobal.HTMLInputElement as { prototype: object }).prototype, "value", {
          set(v: string) {
            setValues.push(v);
          },
          configurable: true
        });
        origGlobal.HTMLButtonElement = function HTMLButtonElement() {} as unknown;
        (origGlobal.HTMLButtonElement as { prototype: object }).prototype = {};
        origGlobal.HTMLFormElement = function HTMLFormElement() {} as unknown;
        (origGlobal.HTMLFormElement as { prototype: object }).prototype = {};
        origGlobal.Node = function Node() {} as unknown;
        (origGlobal.Node as { prototype: object }).prototype = {};
        origGlobal.ShadowRoot = function ShadowRoot() {} as unknown;
        (origGlobal.ShadowRoot as { prototype: object }).prototype = {};
        const loginRes = fillLogin(origin, token, "u", "p", []);
        const pwRes = fillNewPassword(origin, token, "Generated-1!", []);
        inputEl.type = "text";
        inputEl.autocomplete = "one-time-code";
        const otpRes = fillOneTimeCode(origin, token, "123456", []);
        return { loginRes, pwRes, otpRes, setValues };
      } finally {
        origGlobal.document = saved.doc;
        origGlobal.location = saved.loc;
        origGlobal.self = saved.self;
        origGlobal.getComputedStyle = saved.getComputedStyle;
        origGlobal.Document = saved.Document;
        origGlobal.Element = saved.Element;
        origGlobal.HTMLInputElement = saved.HTMLInputElement;
        origGlobal.HTMLButtonElement = saved.HTMLButtonElement;
        origGlobal.HTMLFormElement = saved.HTMLFormElement;
        origGlobal.Node = saved.Node;
        origGlobal.ShadowRoot = saved.ShadowRoot;
        origGlobal.Event = saved.Event;
        if (saved.marker === undefined) delete origGlobal[Symbol.for("relocker.document")];
        else origGlobal[Symbol.for("relocker.document")] = saved.marker;
      }
    };

    for (const [filter, parentFilter] of [
      ["opacity(0.01)", "none"],
      ["opacity(1%)", "none"],
      ["opacity(.0)", "none"],
      ["opacity(0.3) opacity(0.3)", "none"],
      ["opacity(0.3)", "opacity(0.3)"],
      ["opacity(calc(1%))", "none"]
    ] as const) {
      const res = runWithFilter(filter, parentFilter);
      expect(res.loginRes.ok, `login ${filter}/${parentFilter}`).toBe(false);
      expect(res.pwRes.ok, `pw ${filter}/${parentFilter}`).toBe(false);
      expect(res.otpRes.ok, `otp ${filter}/${parentFilter}`).toBe(false);
      expect(res.setValues).toEqual([]);
    }

    // Visible filters still fill normally.
    const visible = runWithFilter("drop-shadow(0 0 2px black) opacity(0.8)");
    expect(visible.loginRes.ok).toBe(true);
    expect(visible.pwRes.ok).toBe(true);
    expect(visible.otpRes.ok).toBe(true);
  });
});
