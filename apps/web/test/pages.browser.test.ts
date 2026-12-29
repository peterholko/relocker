import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { formatSecretKey, generatePassphrase, generateSecretKey, parseSecretKey, type ItemPayload } from "@relocker/crypto";
import { bytesToBase64Url, randomBytes, utf8 } from "@relocker/crypto/encoding";
import { sha256 } from "@relocker/crypto/primitives";
import { parseTotpSeed, totpCode, totpSecondsRemaining, totpStep } from "@relocker/crypto/totp";
import { chromium, type Browser, type BrowserContext, type Page } from "playwright-core";
import { build } from "vite";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { app as workerApp } from "../../worker/src/index.js";
import { ORIGIN, SETUP_TOKEN, createContext, type TestContext } from "../../worker/test/support/node.js";
import { Api, isApiError, type Fetcher } from "../src/lib/api.js";
import { VaultClient } from "../src/lib/vault-client.js";
import { staticAssets, type StaticAssets } from "./support/static-assets.js";

/**
 * The pages in a real browser, against the server in process: what the client tests can't reach,
 * because it lives in the pages' own markup and effects. One of these bugs was a form inside a
 * form, which made Chrome reload the page instead of confirming a new Secret Key.
 *
 * Runs when a Chromium is at hand: CHROME_PATH, Playwright's own download, or Google Chrome.
 * It builds the web app into a temporary folder first, so it never reads a stale dist/. Every
 * request the browser makes, pages and scripts included, is answered by the server's own code
 * with that folder standing in for its ASSETS binding: so the pages run under the real
 * security headers, CSP and Trusted Types included, and a violation fails the test. The browser
 * is given the test origin by answering its requests here, so the pages run on https (a secure
 * context, and what the iPhone's link codes need) without a listening server or a certificate.
 */
const CHROME = [
  process.env.CHROME_PATH,
  chromium.executablePath(),
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
].find((path): path is string => Boolean(path) && existsSync(path!));

const WEB_ROOT = join(import.meta.dirname, "..");
const MIN_ITERATIONS = 600_000;
/** Set to a folder to save a screenshot of each state the tests reach. */
const SCREENSHOTS = process.env.RELOCKER_BROWSER_SCREENSHOTS;
/** Set to a folder (docs/assets) to redraw the README's screenshot from made-up items. */
const README_SHOTS = process.env.RELOCKER_README_SHOTS;

const PASSWORD_A = "alpha-password-not-shown-yet";
const PASSWORD_B = "bravo-password-not-shown-yet";

async function snap(page: Page, name: string): Promise<void> {
  if (SCREENSHOTS) {
    await page.screenshot({ path: join(SCREENSHOTS, `${name}.png`), fullPage: true });
  }
}

function login(title: string, password: string, notes?: string): ItemPayload {
  return {
    v: 1,
    type: "login",
    title,
    favorite: false,
    archived: false,
    hosts: [{ host: "example.com", match: "domain" }],
    username: `${title.toLowerCase()}@example.com`,
    password,
    ...(notes ? { notes } : {})
  };
}

interface Served {
  method: string;
  path: string;
  /** Everything of the address the server sees. */
  url: string;
  status: number;
  type: string;
  csp: string | null;
  nosniff: string | null;
}

describe.skipIf(!CHROME)("the pages in a browser", () => {
  let dist: string;
  let assets: StaticAssets;
  let browser: Browser;
  let ctx: TestContext;
  let context: BrowserContext;
  let page: Page;
  let problems: string[];
  let violations: string[];
  let served: Served[];
  let masterPassword: string;
  let secretKey: Uint8Array;
  let totpSeed: Uint8Array;
  let owner: VaultClient;

  // The server takes each authenticator step once and allows one step either side, so a test's
  // three sign-ins use the step before (setup), the current one (the page) and the next.
  const code = (offset: number) => totpCode(totpSeed, totpStep(Date.now()) + offset);
  const count = async (sql: string, ...params: string[]) => (await ctx.sql.get<{ count: number }>(sql, ...params))!.count;

  /** A second browser's worth of cookies, for a client that runs in this process. */
  function inProcess(): VaultClient {
    let cookie = "";
    const fetcher: Fetcher = async (url, init) => {
      const headers = new Headers(init.headers);
      headers.set("origin", ORIGIN);
      if (cookie) headers.set("cookie", cookie);
      const response = await workerApp.request(new URL(url, ORIGIN).toString(), { ...init, headers }, ctx.env);
      const set = (response.headers as unknown as { getSetCookie(): string[] }).getSetCookie()[0];
      if (set) cookie = set.split(";")[0]!;
      return response;
    };
    return new VaultClient(new Api(fetcher));
  }

  /** Watches a page for anything the CSP refused, and for script errors. */
  function watch(target: Page): Page {
    target.on("pageerror", (error) => problems.push(error.message));
    target.on("console", (message) => {
      if (message.type() === "error" && /Content Security Policy|Trusted ?Type/iu.test(message.text())) {
        violations.push(message.text());
      }
    });
    return target;
  }

  async function signIn(path = "/login"): Promise<void> {
    await page.goto(`${ORIGIN}${path}`);
    await page.getByLabel("Master password").fill(masterPassword);
    await page.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
    await page.getByLabel("Authenticator code").fill(await code(0));
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("link", { name: "Settings" }).waitFor();
  }

  beforeAll(async () => {
    dist = mkdtempSync(join(tmpdir(), "relocker-web-"));
    await build({ root: WEB_ROOT, logLevel: "silent", build: { outDir: dist, emptyOutDir: true } });
    assets = staticAssets(dist);
    browser = await chromium.launch({ executablePath: CHROME!, headless: true });
  }, 120_000);

  afterAll(async () => {
    await browser?.close();
    if (dist) rmSync(dist, { recursive: true, force: true });
    // Chrome sometimes takes longer than the usual ten seconds to close.
  }, 60_000);

  /** A new vault, and a browser with no session yet. */
  beforeEach(async () => {
    ctx = await createContext();
    masterPassword = generatePassphrase();
    secretKey = generateSecretKey();
    totpSeed = randomBytes(20);
    owner = inProcess();
    // Setup derives its keys after the code is made: too near the end of a step, the step
    // before would be two behind by the time the server checks it.
    const left = totpSecondsRemaining(Date.now());
    if (left < 5) await new Promise((resolve) => setTimeout(resolve, left * 1000 + 200));
    await owner.setup({ setupToken: SETUP_TOKEN, masterPassword, secretKey, totpSeed, totpCode: await code(-1), iterations: MIN_ITERATIONS });

    problems = [];
    violations = [];
    served = [];
    context = await browser.newContext({ viewport: { width: 1280, height: 800 }, deviceScaleFactor: 2, acceptDownloads: true });
    await context.grantPermissions(["clipboard-read", "clipboard-write"], { origin: ORIGIN });
    // `ctx` is read on each request, so a test can move the browser to a new server.
    await context.route(`${ORIGIN}/**`, async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const body = request.postDataBuffer();
      const headers = await request.allHeaders();
      // Each test's browser is new; a revalidation answered 304 would only get in the way here.
      delete headers["if-none-match"];
      delete headers["if-modified-since"];
      const answer = await workerApp.request(
        url.toString(),
        { method: request.method(), headers, ...(body ? { body } : {}) },
        { ...ctx.env, ASSETS: assets }
      );
      const replyHeaders: Record<string, string> = Object.fromEntries(answer.headers);
      const cookies = (answer.headers as unknown as { getSetCookie(): string[] }).getSetCookie();
      if (cookies.length > 0) replyHeaders["set-cookie"] = cookies.join("\n");
      served.push({
        method: request.method(),
        path: url.pathname,
        url: url.toString(),
        status: answer.status,
        type: answer.headers.get("content-type") ?? "",
        csp: answer.headers.get("content-security-policy"),
        nosniff: answer.headers.get("x-content-type-options")
      });
      await route.fulfill({ status: answer.status, headers: replyHeaders, body: Buffer.from(await answer.arrayBuffer()) });
    });
    await context.exposeFunction("reportCspViolation", (text: string) => violations.push(text));
    // In-page code is given as text: this project's types are the server's, not the DOM's.
    await context.addInitScript({
      content: `document.addEventListener("securitypolicyviolation", (event) =>
        window.reportCspViolation(event.violatedDirective + " | " + event.blockedURI + " | " + event.sourceFile + ":" + event.lineNumber));`
    });
    page = watch(await context.newPage());
  }, 60_000);

  afterEach(async () => {
    try {
      // Whatever a test did, the pages did it under the real policy, without tripping it.
      expect(violations).toEqual([]);
      expect(problems).toEqual([]);
    } finally {
      await context?.close();
    }
  });

  it("serves every page and script with the server's headers, and the app runs under its CSP", { timeout: 180_000 }, async () => {
    await signIn();

    // A new login through the editor, shown and copied.
    await page.locator("label.new-item select").selectOption("login");
    await page.getByLabel("Title").fill("<img src=x onerror=window.__pwned=1>");
    await page.getByLabel("Username").fill("=HYPERLINK(\"https://evil.example\")");
    await page.getByRole("button", { name: "Generate" }).click();
    await page.getByRole("textbox", { name: "Website 1" }).fill("example.com");
    await page.getByLabel("Notes").fill("<svg onload=window.__pwned=1>");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("button", { name: "Show" }).first().click();
    await page.getByRole("button", { name: "Copy" }).first().click();

    await page.getByRole("link", { name: "Generator" }).click();
    await page.getByRole("heading", { name: "Generator" }).waitFor();

    await page.getByRole("link", { name: "Devices" }).click();
    await page.getByRole("button", { name: "Show a link code" }).click();
    await page.getByRole("img", { name: "iPhone link code" }).waitFor();
    await page.getByRole("button", { name: "Cancel the code" }).click();
    await page.getByRole("button", { name: "Show a link code" }).waitFor();

    await page.getByRole("link", { name: "Settings" }).click();
    // Which build this is. The commit is missing only from a copy without git.
    await page.getByText(/^Web app version \d+\.\d+\.\d+( \([0-9a-f]{7}(, with changes)?\))?, built \w+ \d+, \d{4}/u).waitFor();
    await page.getByRole("button", { name: "Show Emergency Kit" }).click();
    await page.getByRole("img", { name: "Secret Key as a QR code" }).waitFor();

    await page.getByRole("link", { name: "Back up or export" }).click();
    await page.getByLabel("I understand the file isn't encrypted").check();
    const [json] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export readable items (JSON)" }).click()]);
    expect(readFileSync((await json.path())!, "utf8")).toContain("<img src=x onerror=window.__pwned=1>");
    const [csv] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export logins (CSV)" }).click()]);
    // The username a spreadsheet would run is written as text.
    expect(readFileSync((await csv.path())!, "utf8")).toContain(`'=HYPERLINK(""https://evil.example"")`);

    await page.getByRole("link", { name: "Activity" }).click();
    await page.getByText("Unencrypted export requested").first().waitFor();

    // The page and its script came from the server's code, with its headers.
    const html = served.find((entry) => entry.type.startsWith("text/html"));
    const script = served.find((entry) => entry.path.startsWith("/assets/") && entry.path.endsWith(".js"));
    expect(html?.csp).toContain("script-src 'self'");
    expect(html?.csp).toContain("require-trusted-types-for 'script'");
    expect(script?.csp).toContain("script-src 'self'");
    expect(served.every((entry) => entry.nosniff === "nosniff")).toBe(true);
    expect(await page.evaluate("window.__pwned")).toBeUndefined();
    expect(violations).toEqual([]);

    // And the browser applies it: a plain string into an HTML sink is refused, and reported,
    // which shows the reporting above works too.
    const sink = await page.evaluate(`(() => {
      try {
        document.createElement("div").innerHTML = "<b>x</b>";
        return "allowed";
      } catch (error) {
        return String(error);
      }
    })()`);
    expect(sink).toMatch(/TrustedHTML/u);
    await expect.poll(() => violations.join("\n")).toMatch(/require-trusted-types-for/u);
    violations.length = 0;
  });

  it("asks for a fresh code before showing a stale session's Emergency Kit", { timeout: 120_000 }, async () => {
    await signIn();
    await ctx.sql.run("UPDATE web_sessions SET totp_verified_at = NULL");
    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByRole("button", { name: "Show Emergency Kit" }).click();

    const dialog = page.getByRole("dialog");
    await dialog.getByText("Show your Emergency Kit").waitFor();
    expect(await page.getByRole("img", { name: "Secret Key as a QR code" }).count()).toBe(0);

    await dialog.getByLabel("Authenticator code").fill(await code(1));
    await dialog.getByRole("button", { name: "Confirm" }).click();
    await page.getByRole("img", { name: "Secret Key as a QR code" }).waitFor();
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'secret.revealed'")).toBe(1);
  });

  it("replaces the Secret Key once the new kit is typed back, without reloading the page", { timeout: 180_000 }, async () => {
    await signIn();
    // A second tab that opened the vault and was locked before the change: it still has the old key.
    const second = watch(await context.newPage());
    await second.goto(`${ORIGIN}/`);
    await second.getByLabel("Master password").fill(masterPassword);
    await second.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
    await second.getByRole("button", { name: "Unlock" }).click();
    await second.getByRole("button", { name: "Lock" }).click();
    await page.getByLabel("Master password").fill(masterPassword);
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByLabel("Current master password").fill(masterPassword);
    const newPassword = (await page.locator(".passphrase").textContent())!.trim();
    await page.getByLabel("Type it again").fill(newPassword);
    await page.getByLabel(/Also replace my Secret Key/u).check();
    const newKeyText = (await page.locator(".kit .secret-key").textContent())!.trim();
    const change = page.getByRole("button", { name: "Change", exact: true });
    await expect.poll(() => change.isDisabled()).toBe(true);

    // The page is loaded. Any load from here on means a form was submitted the browser's own way.
    let loads = 0;
    page.on("load", () => (loads += 1));
    const kitField = page.getByLabel("Type the Secret Key from your saved kit");

    // A wrong key, confirmed with the button: refused in place.
    await kitField.fill(await formatSecretKey(generateSecretKey()));
    await page.getByRole("button", { name: "Confirm", exact: true }).click();
    await page.getByText("That's a valid Secret Key, but not this one.").waitFor();
    await snap(page, "settings-wrong-kit");
    await expect.poll(() => change.isDisabled()).toBe(true);

    // The right key, confirmed with Enter: that must not submit the form around it.
    await kitField.fill(newKeyText);
    await kitField.press("Enter");
    await page.getByText("New Secret Key confirmed.").waitFor();
    await snap(page, "settings-kit-confirmed");
    expect(new URL(page.url()).pathname + new URL(page.url()).search).toBe("/settings");
    await page.getByLabel("Current master password").waitFor();

    await change.click();
    await page.getByText(/^Changed\. Other browsers were signed out\./u).waitFor();
    expect(loads).toBe(0);

    // The server now opens for the new password with the new Secret Key, and not with the old key.
    const newKey = await parseSecretKey(newKeyText);
    const withOldKey = await inProcess()
      .login({ masterPassword: newPassword, secretKey, totpCode: await code(1) })
      .then(() => null, (error: unknown) => error);
    expect(isApiError(withOldKey, "INVALID_CREDENTIALS")).toBe(true);
    const after = inProcess();
    await after.login({ masterPassword: newPassword, secretKey: newKey, totpCode: await code(1) });
    expect(after.getSnapshot().status).toBe("unlocked");

    // The locked tab can't open with the key it has, and takes the new one without a reload.
    await second.getByLabel("Master password").fill(newPassword);
    expect(await second.getByPlaceholder("RLSK-…").count()).toBe(0);
    await second.getByRole("button", { name: "Unlock" }).click();
    await second.getByText("That master password or Secret Key is wrong.").waitFor({ timeout: 30_000 });
    await snap(second, "unlock-old-secret-key");
    await second.getByRole("button", { name: "Type the new Secret Key" }).click();
    await second.getByPlaceholder("RLSK-…").fill(newKeyText);
    await second.getByRole("button", { name: "Unlock" }).click();
    await second.getByRole("link", { name: "Settings" }).waitFor({ timeout: 30_000 });
  });

  it.skipIf(!README_SHOTS)("draws the README's screenshot from made-up items", { timeout: 120_000 }, async () => {
    await signIn();
    const demo = inProcess();
    await demo.login({ masterPassword, secretKey, totpCode: await code(1) });
    const base = { v: 1 as const, favorite: false, archived: false };
    const soon = new Date(Date.now() + 20 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    const github = await demo.createItem({
      ...base,
      type: "login",
      title: "GitHub",
      favorite: true,
      hosts: [{ host: "github.com", match: "domain" }],
      username: "octo-dev",
      password: "correct-horse-battery-staple",
      totpSeed: "JBSWY3DPEHPK3PXP"
    });
    await demo.createItem({ ...base, type: "login", title: "Example Bank", hosts: [{ host: "login.bank.example", match: "exact" }], username: "sam@example.com", password: "x".repeat(24) });
    await demo.createItem({ ...base, type: "login", title: "Cloud Console", hosts: [{ host: "console.example.com", match: "domain" }], username: "sam@example.com", password: "x".repeat(24), totpSeed: "KRSXG5CTMVRXEZLU" });
    await demo.createItem({ ...base, type: "login", title: "Mail", hosts: [{ host: "mail.example.org", match: "domain" }], username: "sam", password: "x".repeat(24) });
    await demo.createItem({ ...base, type: "api_key", title: "Deploy token", service: "ci.example.com", secretValue: "demo-token-not-real", expiresAt: soon });
    await demo.createItem({ ...base, type: "note", title: "Home Wi-Fi", notes: "Network: Example\nRouter admin page: 192.0.2.1" });

    // The page picks the new items up when it unlocks again.
    await page.getByRole("button", { name: "Lock" }).click();
    await page.getByLabel("Master password").fill(masterPassword);
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByText("Example Bank").waitFor();
    await page.getByRole("link", { name: /GitHub/u }).first().click();
    await page.waitForURL(`${ORIGIN}/items/${github.id}`);
    await page.screenshot({ path: join(README_SHOTS!, "web-vault.png"), clip: { x: 0, y: 0, width: 1280, height: 560 } });
  });

  it("asks about the Secret Key before showing a link code, and cancels a code taken off the screen", { timeout: 120_000 }, async () => {
    await signIn();
    const codes = () => ctx.sql.all<{ consumed_at: string | null }>("SELECT consumed_at FROM authorization_codes ORDER BY expires_at, rowid");
    const cancelled = async () => (await ctx.sql.get<{ count: number }>("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'device.link_code_cancelled'"))!;
    const show = page.getByRole("button", { name: "Show a link code" });
    const includeKey = page.getByLabel(/Include my Secret Key/u);

    await page.getByRole("link", { name: "Devices" }).click();
    await show.waitFor();
    // The choice comes first, off by default, and no code exists until it's asked for.
    expect(await includeKey.isChecked()).toBe(false);
    expect(await codes()).toEqual([]);
    await snap(page, "devices-before-code");
    // What the iPhone will ask for is in the help.
    const help = page.getByRole("button", { name: "Help" }).nth(1);
    await help.click();
    await page.getByText("If the code includes your Secret Key, it asks only for the master password.").waitFor();
    await help.click();

    // Without the Secret Key: the code that's drawn never carried it.
    await show.click();
    await page.getByRole("img", { name: "iPhone link code" }).waitFor();
    await page.getByText(/Anyone who scans it first can link their own device/u).waitFor();
    expect(await page.getByText(/has your Secret Key/u).count()).toBe(0);
    expect(await codes()).toEqual([{ consumed_at: null }]);

    // Taking it off the screen stops it on the server.
    await page.getByRole("button", { name: "Cancel the code" }).click();
    await show.waitFor();
    await expect.poll(async () => (await codes()).every((row) => row.consumed_at !== null)).toBe(true);
    expect((await cancelled()).count).toBe(1);

    // With the Secret Key, and left by going to another page: stopped as well.
    await includeKey.check();
    await show.click();
    await page.getByText(/and has your Secret Key/u).waitFor();
    await snap(page, "devices-code-with-key");
    expect((await codes()).filter((row) => row.consumed_at === null)).toHaveLength(1);
    await page.getByRole("link", { name: "Activity" }).click();
    await expect.poll(async () => (await codes()).every((row) => row.consumed_at !== null)).toBe(true);
    expect((await cancelled()).count).toBe(2);

    // An iPhone that appears while a code is up: the page says so, and stops the code it was showing.
    await page.getByRole("link", { name: "Devices" }).click();
    await show.click();
    await page.getByRole("img", { name: "iPhone link code" }).waitFor();
    const other = inProcess();
    await other.login({ masterPassword, secretKey, totpCode: await code(1) });
    const verifier = bytesToBase64Url(randomBytes(32));
    const made = await other.api.post<{ code: string; redirectUri: string }>("/api/devices/link-code", {
      client: "ios",
      codeChallenge: bytesToBase64Url(await sha256(utf8(verifier)))
    });
    await other.api.post("/api/auth/token", { client: "ios", code: made.code, redirect_uri: made.redirectUri, code_verifier: verifier });
    await page.getByText(/^Linked: iPhone, .*If that wasn't you, unlink it below\.$/u).waitFor({ timeout: 15_000 });
    await snap(page, "devices-linked");
    expect(await page.getByRole("img", { name: "iPhone link code" }).count()).toBe(0);
    await expect.poll(async () => (await codes()).every((row) => row.consumed_at !== null)).toBe(true);
  });

  it("signing out with a link code on screen immediately makes the code unusable", { timeout: 120_000 }, async () => {
    await signIn();
    await page.getByRole("link", { name: "Devices" }).click();
    await page.getByLabel(/Include my Secret Key/u).check();
    await page.getByRole("button", { name: "Show a link code" }).click();
    await page.getByText(/and has your Secret Key/u).waitFor();
    const live = () => count("SELECT COUNT(*) AS count FROM authorization_codes WHERE consumed_at IS NULL");
    expect(await live()).toBe(1);

    // The owner notices the code was on a screen share and signs out.
    await page.getByRole("banner").getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    // Cleanup and logout run together. The code may still be stored, but its
    // issuing session is revoked, and /api/auth/token rejects that code.
    expect(served.some((entry) => entry.path === "/api/auth/logout" && entry.status === 200)).toBe(true);
    expect(await count("SELECT COUNT(*) AS count FROM authorization_codes c JOIN web_sessions s ON s.id = c.session_id WHERE c.consumed_at IS NULL AND s.revoked_at IS NULL")).toBe(0);
  });

  it("a lock cancels a code prompt that is waiting, and the export it was for never happens", { timeout: 180_000 }, async () => {
    await owner.createItem(login("Bank", PASSWORD_A, "the safe combination is 12-34-56"));
    await page.clock.install();
    await signIn();
    await page.getByText("Bank").first().waitFor();

    // More than ten minutes since the last code: sensitive actions ask for a new one.
    await ctx.sql.run("UPDATE web_sessions SET totp_verified_at = NULL");
    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByRole("link", { name: "Back up or export" }).click();
    await page.getByLabel("I understand the file isn't encrypted").check();
    await page.getByRole("button", { name: "Export readable items (JSON)" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Confirm it's you").waitFor();
    // The prompt says what the code is for.
    await dialog.getByText("Export readable items, unencrypted").waitFor();

    let downloads = 0;
    page.on("download", () => (downloads += 1));
    // The owner walks away. The idle lock fires, and takes the prompt with it.
    await page.clock.fastForward("16:00");
    await page.getByRole("heading", { name: "Unlock" }).waitFor({ timeout: 10_000 });
    await expect.poll(() => dialog.count()).toBe(0);
    await page.waitForTimeout(1000);
    expect(downloads).toBe(0);
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'vault.exported'")).toBe(0);
  });

  it("claims of a backup or an export only what it has, and what it checked", { timeout: 180_000 }, async () => {
    await owner.createItem(login("Bank", PASSWORD_A));
    await owner.createItem({
      v: 1, type: "passkey", title: "site", favorite: false, archived: false, rpId: "example.com", credentialId: "AQID",
      userHandle: "BAUG", userName: "me", userDisplayName: "Me", publicKeyCose: "pQE", privateKeyPkcs8: "MIGH", algorithm: "ES256"
    });
    await signIn();
    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByRole("link", { name: "Back up or export" }).click();
    await page.getByText("No backup checked in the last 90 days.").waitFor();
    expect(await page.getByText("Mac service").count()).toBe(0);

    // The explanation waits behind the "?", which opens and closes it without sending the form.
    const explained = page.getByText("One file with every item the server holds for this vault, still encrypted.");
    const help = page.locator("section", { has: page.getByRole("heading", { name: "Encrypted backup" }) }).getByRole("button", { name: "Help" });
    expect(await explained.count()).toBe(0);
    await help.click();
    await explained.waitFor();
    expect(await help.getAttribute("aria-expanded")).toBe("true");
    await help.click();
    expect(await explained.count()).toBe(0);

    // A backup: the page says what it asked for, not that it was saved.
    const create = page.locator("section", { has: page.getByRole("heading", { name: "Encrypted backup" }) });
    await create.getByLabel("Master password").fill(masterPassword);
    const [download] = await Promise.all([page.waitForEvent("download"), create.getByRole("button", { name: "Download encrypted backup" }).click()]);
    await create.getByText(/Your browser was asked to save relocker-backup-.*, with 1 login, 1 passkey as of/u).waitFor();
    const file = readFileSync((await download.path())!);
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'vault.backup_verified'")).toBe(0);

    // Read back in full, it counts as checked.
    const check = page.locator("section", { has: page.getByRole("heading", { name: "Check a backup" }) });
    const readBack = async () => {
      await check.locator('input[type="file"]').setInputFiles({ name: "relocker-backup.json", mimeType: "application/json", buffer: file });
      await check.getByLabel("Master password").fill(masterPassword);
      await check.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
      await check.getByRole("button", { name: "Check backup" }).click();
      await check.getByText("Every key and item checked out.").waitFor({ timeout: 30_000 });
    };
    await readBack();
    await create.getByText(/Last checked/u).waitFor();
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'vault.backup_verified'")).toBe(1);

    // Without a recent code the server won't take the note, so the page asks. The check stands either way.
    await ctx.sql.run("UPDATE web_sessions SET totp_verified_at = ?", new Date(Date.now() - 11 * 60_000).toISOString());
    const asked = page.getByRole("dialog").filter({ hasText: "Note that this backup was checked" });
    await readBack();
    await asked.getByRole("button", { name: "Cancel" }).click();
    await check.getByText("Every key and item checked out.").waitFor();
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'vault.backup_verified'")).toBe(1);
    await readBack();
    await asked.getByLabel("Authenticator code").fill(await code(1));
    await asked.getByRole("button", { name: "Confirm" }).click();
    await expect.poll(() => count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'vault.backup_verified'")).toBe(2);

    // Two changes this tab hasn't seen: a login saved elsewhere, and a row damaged on the server.
    await owner.createItem(login("Saved elsewhere", PASSWORD_A));
    await ctx.sql.run(`INSERT INTO items (id, account_id, keyset_id, collection, row_version, change_seq, ciphertext, created_at, updated_at)
         SELECT ?, account_id, keyset_id, 'vault', 1, (SELECT MAX(change_seq) FROM items), 'damaged', created_at, updated_at FROM items LIMIT 1`, crypto.randomUUID());
    await page.getByLabel("I understand the file isn't encrypted").check();
    const [json] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export readable items (JSON)" }).click()]);
    const exported = JSON.parse(readFileSync((await json.path())!, "utf8"));
    expect(exported.items.map((item: { title: string }) => item.title).sort()).toEqual(["Bank", "Saved elsewhere", "site"]);
    expect(exported.omitted).toEqual({ passkeyPrivateKeys: 1, unreadableItems: 1 });
    await page.getByText(/Your browser was asked to save relocker-export-.*, with 2 logins, 1 passkey as of/u).waitFor();
    await page.getByText("Not in it: 1 passkey's private key, 1 item that couldn't be read.").waitFor();
    await snap(page, "backup-and-export");

    // The file checked before is now behind, and the page says by how much.
    await check.getByText(/2 items were added or changed since it was made/u).waitFor();

    // The export goes ahead when the sync can't, and says what that means.
    await page.route(`${ORIGIN}/api/sync**`, (route) => route.abort());
    await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Export logins (CSV)" }).click()]);
    await page.getByText("Relocker couldn't sync first").waitFor();
    await page.getByText("Not in it: 1 passkey, 1 item that couldn't be read.").waitFor();
    await page.unroute(`${ORIGIN}/api/sync**`);
  });

  it("warns before a vault outgrows what one backup can hold, and says so once it has", { timeout: 120_000 }, async () => {
    let items = 7_999;
    await page.route(`${ORIGIN}/api/backup/status`, (route) =>
      route.fulfill({
        json: { keysetId: crypto.randomUUID(), counts: { logins: items, agent: 2 }, items, bytes: 1024, limits: { items: 10_000, bytes: 16 * 1024 * 1024 }, preparedAt: null, verifiedAt: null }
      })
    );
    const open = async () => {
      await page.getByRole("link", { name: "Settings" }).click();
      await page.getByRole("link", { name: "Back up or export" }).click();
      await page.getByText("No backup checked").waitFor();
    };
    await signIn();
    await open();
    expect(await page.getByText("of one encrypted backup").count()).toBe(0);
    // This vault has the Mac service's items, so the table says what happens to them.
    await page.getByText("What each file holds").click();
    await page.getByRole("row", { name: /The Mac service's items/u }).waitFor();
    items = 8_765;
    await open();
    await page.getByText("This vault fills 87% of one encrypted backup.").waitFor();
    await snap(page, "backup-nearly-full");
    items = 10_001;
    await open();
    await page.getByText("This vault is too large for one encrypted backup, so none can be made.").waitFor();
  });

  it("locks after 15 idle minutes on the restore's last screen, outside the app's layout", { timeout: 180_000 }, async () => {
    await owner.createItem(login("Bank", PASSWORD_A, "restore-note"));
    const { file } = await owner.createBackup(masterPassword);

    // A new, empty server.
    ctx = await createContext();
    await page.clock.install();
    await page.goto(`${ORIGIN}/`);
    await page.getByRole("button", { name: "Restore from a backup instead" }).click();
    await page.getByLabel("Setup token").fill(SETUP_TOKEN);
    await page.locator('input[type="file"]').setInputFiles({ name: "relocker-backup.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(file)) });
    await page.getByLabel("Master password").fill(masterPassword);
    await page.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
    await page.getByRole("button", { name: "Open backup" }).click();
    await page.getByRole("heading", { name: "Add your authenticator" }).waitFor({ timeout: 30_000 });
    await page.getByRole("button", { name: "Help" }).click();
    await page.getByText("A backup doesn't hold your authenticator").waitFor();
    const newSeed = parseTotpSeed((await page.locator(".enroll .mono.small-text").textContent())!)!;
    await page.getByLabel("Code from the app").fill(await totpCode(newSeed, totpStep(Date.now())));
    await page.getByRole("button", { name: "Restore vault" }).click();
    await page.getByRole("heading", { name: "Restored" }).waitFor({ timeout: 60_000 });
    // Help left open on one step doesn't carry over to the next.
    expect(await page.getByRole("button", { name: "Help" }).getAttribute("aria-expanded")).toBe("false");

    // The owner leaves it there, to go and re-link their devices.
    await page.clock.fastForward("16:00");
    await page.waitForTimeout(500);
    await page.getByRole("button", { name: "Open the vault" }).click();
    await page.getByRole("heading", { name: "Unlock" }).waitFor({ timeout: 10_000 });
    expect(await page.getByText("restore-note").count()).toBe(0);
  });

  it("locks after 15 idle minutes on /reauth, and never goes there after unlocking", { timeout: 180_000 }, async () => {
    await owner.createItem(login("Bank", PASSWORD_A));
    await page.clock.install();

    // A crafted link: unlock, then on to /reauth. The page goes to the vault instead.
    await signIn();
    await page.goto(`${ORIGIN}/unlock?next=%2Freauth`);
    await page.getByLabel("Master password").fill(masterPassword);
    await page.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByRole("link", { name: /Bank/u }).waitFor();
    expect(new URL(page.url()).pathname).toBe("/");

    // On /reauth with the vault open, however it got there, the idle lock still runs.
    await page.evaluate(`history.pushState(null, "", "/reauth"); window.dispatchEvent(new PopStateEvent("popstate"));`);
    await page.getByRole("heading", { name: "Confirm it's you" }).waitFor();
    await page.clock.fastForward("16:00");
    await page.waitForTimeout(500);
    // A code alone now leads to the unlock page, not to the vault.
    await page.getByLabel("Authenticator code").fill(await code(1));
    await page.getByRole("button", { name: "Continue" }).click();
    await page.getByRole("heading", { name: "Unlock" }).waitFor({ timeout: 10_000 });
    expect(await page.getByRole("link", { name: /Bank/u }).count()).toBe(0);
  });

  it("locks on the first key press after sleeping past the idle time, before any timer has run", { timeout: 120_000 }, async () => {
    await owner.createItem(login("Bank", PASSWORD_A));
    await page.clock.install();
    await signIn();
    await page.getByRole("link", { name: /Bank/u }).waitFor();
    // The clock moves on without its timers running, as over a sleep. Fourteen minutes is no reason to lock.
    await page.clock.setSystemTime(Date.now() + 14 * 60_000);
    await page.keyboard.press("Shift");
    expect(await page.getByRole("link", { name: /Bank/u }).count()).toBe(1);
    // Whatever on the page handles the key first, the lock comes before it.
    await page.evaluate('document.body.addEventListener("keydown", (event) => event.stopPropagation())');
    await page.clock.setSystemTime(Date.now() + 30 * 60_000);
    await page.keyboard.press("Shift");
    await page.getByRole("heading", { name: "Unlock" }).waitFor({ timeout: 5_000 });
    expect(await page.getByRole("link", { name: /Bank/u }).count()).toBe(0);
  });

  it("Lock and Sign out in one tab reach every open tab", { timeout: 180_000 }, async () => {
    await owner.createItem(login("Bank", PASSWORD_A));
    await signIn();
    const unlock = async (tab: Page) => {
      await tab.getByLabel("Master password").fill(masterPassword);
      const keyField = tab.getByPlaceholder("RLSK-…");
      if (await keyField.count()) await keyField.fill(await formatSecretKey(secretKey));
      await tab.getByRole("button", { name: "Unlock" }).click();
      await tab.getByRole("link", { name: /Bank/u }).waitFor();
    };

    // A second tab of the same browser, unlocked with the master password: the session is shared.
    const second = watch(await context.newPage());
    await second.goto(`${ORIGIN}/`);
    await unlock(second);

    await page.getByRole("button", { name: "Lock" }).click();
    await page.getByRole("heading", { name: "Unlock" }).waitFor();
    await second.getByRole("heading", { name: "Unlock" }).waitFor({ timeout: 5_000 });

    await unlock(second);
    await unlock(page);
    await page.getByRole("banner").getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    await second.getByRole("heading", { name: "Sign in" }).waitFor({ timeout: 5_000 });
    expect(await second.getByRole("link", { name: /Bank/u }).count()).toBe(0);
  });

  it("doesn't show a sign-out the server never heard as done", { timeout: 120_000 }, async () => {
    await signIn();
    await page.route(`${ORIGIN}/api/auth/logout`, (route) => route.abort("internetdisconnected"));
    await page.getByRole("banner").getByRole("button", { name: "Sign out" }).click();
    // Locked, keys gone, and the page says the session is still signed in.
    await page.getByRole("heading", { name: "Unlock" }).waitFor();
    await page.getByText(/Signing out didn't reach the server, so this browser is still signed in/u).waitFor();
    expect(await count("SELECT COUNT(*) AS count FROM web_sessions WHERE revoked_at IS NULL")).toBe(2);
    // It needs the Secret Key again: the copy in the page went with the keys.
    await page.getByPlaceholder("RLSK-…").waitFor();

    // Once the server can be reached, signing out works from here.
    await page.unroute(`${ORIGIN}/api/auth/logout`);
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    expect(await count("SELECT COUNT(*) AS count FROM web_sessions WHERE revoked_at IS NULL")).toBe(1);
  });

  it("shows a secret only on the item it was asked for, and records every reveal, the editor's too", { timeout: 120_000 }, async () => {
    const alpha = await owner.createItem(login("Alpha", PASSWORD_A));
    const bravo = await owner.createItem(login("Bravo", PASSWORD_B));
    const certificate = await owner.createItem({
      v: 1,
      type: "certificate",
      title: "TLS",
      favorite: false,
      archived: false,
      certificatePem: "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----",
      privateKeyPem: "-----BEGIN TEST KEY-----\nAA\n-----END TEST KEY-----"
    });
    const reveals = (id: string) => count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'secret.revealed' AND item_id = ?", id);
    await signIn();

    await page.getByRole("link", { name: /Alpha/u }).click();
    await page.getByRole("button", { name: "Show" }).click();
    await page.getByText(PASSWORD_A).waitFor();
    await expect.poll(() => reveals(alpha.id)).toBe(1);

    // Another item: masked until its own Show.
    await page.getByRole("link", { name: /Bravo/u }).click();
    await page.getByRole("heading", { name: "Bravo" }).waitFor();
    expect(await page.getByText(PASSWORD_B).count()).toBe(0);
    expect(await page.getByRole("button", { name: "Hide" }).count()).toBe(0);

    // The editor's Show is a reveal too.
    await page.getByRole("link", { name: "Edit" }).click();
    // The login's password field (its label holds its buttons too, so it has no plain name).
    const field = page.locator("main.editor input.mono.grow");
    expect(await field.getAttribute("type")).toBe("password");
    await page.getByRole("button", { name: "Show" }).click();
    expect(await field.getAttribute("type")).toBe("text");
    await expect.poll(() => reveals(bravo.id)).toBe(1);
    await page.getByRole("link", { name: "Cancel" }).click();

    // So is opening a certificate's editor, which shows its private key as text.
    await page.getByRole("link", { name: /TLS/u }).click();
    await page.getByRole("link", { name: "Edit" }).click();
    await page.getByLabel("Private key (PEM, optional)").waitFor();
    await expect.poll(() => reveals(certificate.id)).toBe(1);
  });

  it("won't save an \"and subdomains\" website rule the extension would never fill", { timeout: 120_000 }, async () => {
    await signIn();
    await page.locator("label.new-item select").selectOption("login");
    await page.getByLabel("Title").fill("My pages");
    await page.getByRole("textbox", { name: "Website 1" }).fill("github.io");
    const warning = page.getByText(/Many unrelated sites end in "github\.io"/u);
    // Said as soon as it's typed, beside the rule...
    const inline = page.locator("fieldset small.error").filter({ hasText: /Many unrelated sites/u });
    await inline.waitFor();
    // ...and again on Save, which is refused: still the editor, and nothing reached the server.
    await page.getByRole("button", { name: "Save" }).click();
    await expect.poll(() => warning.count()).toBe(2);
    expect(await count("SELECT COUNT(*) AS count FROM items")).toBe(0);

    await page.getByLabel("How website 1 matches").selectOption("exact");
    expect(await inline.count()).toBe(0);
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("heading", { name: "My pages" }).waitFor();
    expect(await count("SELECT COUNT(*) AS count FROM items")).toBe(1);

    // Coming from the extension for such a host, the rule starts as "exactly". An extension built
    // before the host moved behind the # sends it as a query.
    const unlock = async () => {
      await page.getByLabel("Master password").fill(masterPassword);
      await page.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
      await page.getByRole("button", { name: "Unlock" }).click();
      await page.getByRole("textbox", { name: "Website 1" }).waitFor();
    };
    for (const address of ["/new/login?host=localhost", "/new/login#host=localhost"]) {
      await page.goto("about:blank");
      await page.goto(`${ORIGIN}${address}`);
      await unlock();
      expect(await page.getByRole("textbox", { name: "Website 1" }).inputValue()).toBe("localhost");
      expect(await page.getByLabel("How website 1 matches").inputValue()).toBe("exact");
    }
  });

  it("keeps a field it doesn't know when an item is edited", { timeout: 120_000 }, async () => {
    // Items can hold fields no form shows: from a newer client, or a feature since removed.
    const extra = { elsewhere: "0b8c2f4e" };
    const alpha = await owner.createItem({ ...login("Alpha", PASSWORD_A), ...extra });
    await signIn();
    await page.getByRole("link", { name: /Alpha/u }).click();
    await page.getByRole("link", { name: "Edit" }).click();
    await page.getByLabel("Title").fill("Renamed");
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByRole("heading", { name: "Renamed" }).waitFor();

    await owner.sync();
    const snapshot = owner.getSnapshot();
    const saved = snapshot.status === "unlocked" ? snapshot.items.find((item) => item.id === alpha.id)?.payload : undefined;
    expect(saved).toEqual({ ...login("Renamed", PASSWORD_A), username: "alpha@example.com", ...extra });
  });

  it("never tells the server which site a new login from the extension is for", { timeout: 120_000 }, async () => {
    const site = "private-clinic.example";
    // Signed out first, then only locked, and reloaded on the way through both.
    await page.goto(`${ORIGIN}/new/login#host=${site}`);
    await page.getByRole("heading", { name: "Sign in" }).waitFor();
    await page.reload();
    await page.getByLabel("Master password").fill(masterPassword);
    await page.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
    await page.getByLabel("Authenticator code").fill(await code(0));
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByRole("textbox", { name: "Website 1" }).waitFor();
    expect(await page.getByRole("textbox", { name: "Website 1" }).inputValue()).toBe(site);
    // The notes box, where a recovery code may go, isn't sent to a browser's online spelling check.
    expect(await page.getByLabel("Notes").getAttribute("spellcheck")).toBe("false");
    await page.reload();
    await page.getByRole("heading", { name: "Unlock" }).waitFor();
    await page.reload();
    await page.getByLabel("Master password").fill(masterPassword);
    await page.getByPlaceholder("RLSK-…").fill(await formatSecretKey(secretKey));
    await page.getByRole("button", { name: "Unlock" }).click();
    await page.getByRole("textbox", { name: "Website 1" }).waitFor();
    expect(await page.getByRole("textbox", { name: "Website 1" }).inputValue()).toBe(site);
    expect(served.length).toBeGreaterThan(5);
    expect(served.filter(({ url }) => decodeURIComponent(decodeURIComponent(url)).includes(site))).toEqual([]);
  });

  it("names the server's own events on the Activity page, a device over its daily report limit included", { timeout: 120_000 }, async () => {
    const item = await owner.createItem(login("Shown often", PASSWORD_A));
    const batch = { events: Array.from({ length: 100 }, () => ({ event: "secret.revealed", itemId: item.id })) };
    for (let upload = 0; upload < 21; upload += 1) {
      await owner.api.post("/api/audit", batch).catch(() => undefined);
    }
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'audit.limit_reached'")).toBe(1);
    await signIn();
    await page.getByRole("link", { name: "Activity" }).click();
    await page.getByText("A device reported too many events today, so the rest weren't recorded").waitFor();
    expect(await page.getByText("audit.limit_reached").count()).toBe(0);
  });

  it("says beside the Mac service and an iPhone that may approve for it what unlinking doesn't do", { timeout: 120_000 }, async () => {
    const accountId = (await ctx.sql.get<{ id: string }>("SELECT id FROM accounts LIMIT 1"))!.id;
    const now = new Date().toISOString();
    const later = new Date(Date.now() + 24 * 60 * 60_000).toISOString();
    for (const [label, client] of [["Mac mini", "agent"], ["My iPhone", "ios"]] as const) {
      await ctx.sql.run("INSERT INTO devices (id, account_id, client_type, label, token_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)", crypto.randomUUID(), accountId, client, label, crypto.randomUUID(), now, later);
    }
    await signIn();
    await page.getByRole("link", { name: "Devices" }).click();
    const reminder = /also remove its SSH keys from your servers and GitHub, and replace the GitHub App's private key/u;
    const mac = page.locator("li", { hasText: "Mac mini" });
    await mac.getByText(reminder).waitFor();
    await mac.getByRole("button", { name: "Unlink" }).waitFor();
    await page.locator("li", { hasText: "My iPhone" }).waitFor();
    expect(await page.getByText(reminder).count()).toBe(1);
    // The Mac keeps trusting an iPhone it enrolled, so the iPhone's entry says what to do there.
    const phone = page.locator("li", { hasText: "My iPhone" });
    await phone.getByText("relocker phone rm").waitFor();
    expect(await page.getByText("relocker phone rm").count()).toBe(1);
    await snap(page, "devices-mac-service");

    // With no Mac service, the iPhone's entry says nothing about one.
    await ctx.sql.run("DELETE FROM devices WHERE client_type = 'agent'");
    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByRole("link", { name: "Devices" }).click();
    await phone.waitFor();
    expect(await page.getByText("relocker phone rm").count()).toBe(0);
  });

  it("goes on to the page ?next= names after signing in", { timeout: 120_000 }, async () => {
    await signIn("/login?next=%2Fgenerator");
    await page.getByRole("heading", { name: "Generator" }).waitFor();
    await page.waitForTimeout(500);
    expect(new URL(page.url()).pathname).toBe("/generator");
  });

  it("doesn't ask the browser to save the master password", { timeout: 120_000 }, async () => {
    await page.goto(`${ORIGIN}/login`);
    await page.getByLabel("Master password").waitFor();
    const marks = await Promise.all((await page.locator('input[type="password"]').all()).map((input) => input.getAttribute("autocomplete")));
    expect(marks.length).toBeGreaterThan(0);
    expect(marks.every((mark) => mark === "off")).toBe(true);
  });

  it("requires a fresh code to remember the Secret Key, cancels link codes on tab hide, and labels Mac service events (M5, M6, M8)", { timeout: 120_000 }, async () => {
    await signIn();
    // M5: Remembering the Secret Key on a stale session must prompt for a fresh TOTP code and log secret.revealed.
    await ctx.sql.run("UPDATE web_sessions SET totp_verified_at = NULL");
    await page.getByRole("link", { name: "Settings" }).click();
    await page.getByRole("button", { name: "Remember it on this browser" }).click();
    const dialog = page.getByRole("dialog");
    await dialog.getByText("Remember your Secret Key on this browser").waitFor();
    expect(await page.evaluate(`localStorage.getItem("relocker.secretKey")`)).toBeNull();
    await dialog.getByLabel("Authenticator code").fill(await code(1));
    await dialog.getByRole("button", { name: "Confirm" }).click();
    await page.getByRole("button", { name: "Forget it on this browser" }).waitFor();
    expect(await page.evaluate(`localStorage.getItem("relocker.secretKey")`)).toMatch(/^RLSK-/u);
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'secret.revealed'")).toBe(1);

    // M6: Backgrounding the Devices tab cancels an active link code on the server instead of claiming unreachable.
    await page.getByRole("link", { name: "Devices" }).click();
    await page.getByRole("button", { name: "Show a link code" }).click();
    await page.getByRole("img", { name: "iPhone link code" }).waitFor();
    expect(await count("SELECT COUNT(*) AS count FROM authorization_codes WHERE consumed_at IS NULL")).toBe(1);
    await page.evaluate(`(() => {
      Object.defineProperty(document, "hidden", { value: true, configurable: true });
      document.dispatchEvent(new Event("visibilitychange"));
      Object.defineProperty(document, "hidden", { value: false, configurable: true });
    })()`);
    await expect.poll(() => count("SELECT COUNT(*) AS count FROM authorization_codes WHERE consumed_at IS NULL")).toBe(0);
    expect(await count("SELECT COUNT(*) AS count FROM audit_events WHERE event = 'device.link_code_cancelled'")).toBe(1);
    expect(await page.getByText(/couldn't be reached to cancel the code/u).count()).toBe(0);

    // M8: Activity log attributes agent events to "Mac service" and renders new labels.
    const accountId = (await ctx.sql.get<{ id: string }>("SELECT id FROM accounts LIMIT 1"))!.id;
    await ctx.sql.run("INSERT INTO audit_events (id, account_id, event, actor_type, client_type, created_at) VALUES (?, ?, ?, ?, ?, ?)", crypto.randomUUID(), accountId, "ssh.signed", "device", "agent", new Date().toISOString());
    await ctx.sql.run("INSERT INTO audit_events (id, account_id, event, actor_type, client_type, created_at) VALUES (?, ?, ?, ?, ?, ?)", crypto.randomUUID(), accountId, "auth.totp_rotate_failed", "web_session", "web", new Date().toISOString());
    await page.getByRole("link", { name: "Activity" }).click();
    await page.getByText("Commit signed by an agent").waitFor();
    const agentRow = page.locator("li", { hasText: "Commit signed by an agent" });
    await agentRow.getByText(/Mac service/u).waitFor();
    expect(await agentRow.getByText(/· Web/u).count()).toBe(0);
    await page.getByText("Wrong master password when replacing authenticator").waitFor();
  });
});
