import { createServer, type Server } from "node:http";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { extname, join } from "node:path";

import {
  formatSecretKey,
  generatePassphrase,
  generateSecretKey
} from "@relocker/crypto";
import { base32Decode, randomBytes } from "@relocker/crypto/encoding";
import { parseSiteTotpSeed, totpCode, totpStep } from "@relocker/crypto/totp";
import { chromium, type BrowserContext, type Page } from "playwright-core";
import { afterAll, describe, expect, it } from "vitest";

import { Api, type Fetcher } from "../../web/src/lib/api.js";
import { VaultClient } from "../../web/src/lib/vault-client.js";
import { app as workerApp } from "../../worker/src/index.js";
import { SETUP_TOKEN as IN_PROCESS_SETUP_TOKEN, createContext } from "../../worker/test/support/node.js";

/**
 * The real extension in Chrome for Testing, against a real Worker:
 *
 *   1. Start a fresh local Worker whose CHROME_EXTENSION_IDS lists the test key's ID.
 *   2. Build the extension into test-build/dist: RELOCKER_ORIGIN=<worker> RELOCKER_EXTENSION_KEY=<key>
 *      RELOCKER_ORIGIN=http://localhost:8787 RELOCKER_TEST_HOSTS=http://127.0.0.1:8793 npm run build -- --test
 *   3. RELOCKER_E2E_URL=<worker> RELOCKER_SETUP_TOKEN=... RELOCKER_EXTENSION_ID=<id>
 *      CHROME_PATH=<Chrome for Testing> npx vitest run test/browser.e2e.test.ts
 *
 * It sets the vault up, so point it only at a fresh local database. Branded
 * Chrome no longer loads unpacked extensions from the command line. Run it
 * with the screen unlocked: the extension locks itself when the screen locks.
 */
const LIVE_URL = process.env.RELOCKER_E2E_URL;
const SETUP_TOKEN = process.env.RELOCKER_SETUP_TOKEN;
const EXTENSION_ID = process.env.RELOCKER_EXTENSION_ID;
const CHROME_PATH = process.env.CHROME_PATH;
const DIST = join(import.meta.dirname, "..", "test-build", "dist");
const LOGIN_PAGE_PORT = 8793;
/**
 * A second, empty server for the restore: the Worker in process, plus the built web app. It gets its
 * own host name, because cookies ignore the port and its session would replace the first server's.
 */
const RESTORE_PORT = 8794;
const RESTORE_ORIGIN = `http://restore.localhost:${RESTORE_PORT}`;
const WEB_DIST = join(import.meta.dirname, "..", "..", "web", "dist");
const TYPES: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png" };
/** Set to a folder to save screenshots of each popup screen. */
const SCREENSHOTS = process.env.RELOCKER_E2E_SCREENSHOTS;

async function snap(page: Page, name: string): Promise<void> {
  if (SCREENSHOTS) {
    const size = page.viewportSize();
    await page.setViewportSize({ width: 360, height: 560 });
    await page.screenshot({ path: join(SCREENSHOTS, `${name}.png`), fullPage: true });
    if (size) await page.setViewportSize(size);
  }
}

const LOGIN_PAGE = `<!doctype html>
<html><head><title>Example sign-in</title></head><body>
<form id="form">
  <input id="decoy" type="text" style="display:none" name="hidden-field">
  <label>Email <input id="user" type="email" name="email"></label>
  <label>Password <input id="pass" type="password" name="password"></label>
  <button>Sign in</button>
</form>
<p id="events"></p>
<script>
  // Like a framework-controlled form: count the input events it receives.
  let seen = 0;
  for (const id of ["user", "pass"]) document.getElementById(id).addEventListener("input", () => { seen += 1; document.getElementById("events").textContent = String(seen); });
</script>
</body></html>`;

const TWO_FACTOR_PAGE = `<!doctype html>
<html><head><title>Example 2FA</title></head><body>
<form><label>Code <input id="otp" type="text" inputmode="numeric" autocomplete="one-time-code"></label><button>Verify</button></form>
</body></html>`;

/** A form on the login's own site that sends to someone else's. The address is never opened: nothing here submits it. */
const OTHER_SITE_PAGE = `<!doctype html>
<html><head><title>Example elsewhere</title></head><body>
<form action="https://collector.example/session">
  <label>Email <input id="user" type="email" name="email"></label>
  <label>Password <input id="pass" type="password" name="password"></label>
  <button>Sign in</button>
</form>
</body></html>`;

/** The same OpenSSL-made certificate apps/web/test/certificates.test.ts reads. */
const EXAMPLE_CERTIFICATE = `-----BEGIN CERTIFICATE-----
MIIBuzCCAWGgAwIBAgIUTK+kIMfcX9CKBa8ZxzBC7GTArsYwCgYIKoZIzj0EAwIw
LDEUMBIGA1UECgwLRXhhbXBsZSBPcmcxFDASBgNVBAMMC2V4YW1wbGUuY29tMB4X
DTI2MTEyNjIzMTE1MloXDTI3MTIyODIzMTE1MlowLDEUMBIGA1UECgwLRXhhbXBs
ZSBPcmcxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEEO0M0QIKKbMbyudMl/pXQzVSb5VZ68l9fQALFi6H6GA7980wPSGGNdM1
vmOnKZ2SM8Kb0SistioCGJvh2jyw+KNhMF8wHQYDVR0OBBYEFJ6TF9z3LsR1GZVE
KUwVVNC6M0lYMA8GA1UdEwEB/wQFMAMBAf8wLQYDVR0RBCYwJIILZXhhbXBsZS5j
b22CD3d3dy5leGFtcGxlLmNvbYcEfwAAATAKBggqhkjOPQQDAgNIADBFAiEA4C+J
yftEaNmUbWgQ+y3wEn3sGsI0zl1O0b+n2NDu7GwCIGGY7xMwTJLuNQrRONY1wMI9
pVfXOQao6bhleFHhQoql
-----END CERTIFICATE-----`;

const SIGN_UP_PAGE = `<!doctype html>
<html><head><title>Example sign-up</title></head><body>
<form>
  <label>Email <input id="email" type="email"></label>
  <label>Password <input id="new" type="password" autocomplete="new-password"></label>
  <label>Confirm <input id="confirm" type="password" autocomplete="new-password"></label>
</form>
</body></html>`;

function vaultFetcher(origin: string): Fetcher {
  let cookie = "";
  return async (url, init) => {
    const headers = new Headers(init.headers);
    headers.set("origin", origin);
    if (cookie) headers.set("cookie", cookie);
    const response = await fetch(new URL(url, origin), { ...init, headers });
    const set = (response.headers as unknown as { getSetCookie(): string[] }).getSetCookie()[0];
    if (set) cookie = set.split(";")[0]!;
    return response;
  };
}

describe.skipIf(!LIVE_URL || !SETUP_TOKEN || !EXTENSION_ID || !CHROME_PATH)("the extension in Chrome", () => {
  let server: Server | undefined;
  let restoreServer: Server | undefined;
  let context: BrowserContext | undefined;
  const profile = mkdtempSync(join(tmpdir(), "relocker-e2e-"));
  const problems: string[] = [];

  afterAll(async () => {
    await context?.close();
    await new Promise((resolve) => (server ? server.close(resolve) : resolve(null)));
    await new Promise((resolve) => (restoreServer ? restoreServer.close(resolve) : resolve(null)));
    rmSync(profile, { recursive: true, force: true });
  });

  function watch(page: Page): void {
    page.on("console", (message) => {
      if (message.type() === "error") problems.push(`${page.url()}: ${message.text()}`);
    });
    page.on("pageerror", (error) => problems.push(`${page.url()}: ${error.message}`));
  }

  /** On failure: what every open page shows, and the errors seen, so a CI log says what broke. */
  async function diagnose(error: unknown): Promise<never> {
    const pages = await Promise.all(
      (context?.pages() ?? []).map(async (page) => `--- ${page.url()}\n${await page.locator("body").innerText().catch(() => "?")}`)
    );
    throw new Error(`${error instanceof Error ? error.message : String(error)}\n${pages.join("\n")}\nErrors:\n${problems.join("\n")}`);
  }

  it("links, unlocks, fills the matching login and locks", { timeout: 120_000 }, () => run().catch(diagnose));

  async function run(): Promise<void> {
    const origin = new URL(LIVE_URL!).origin;
    server = createServer((request, response) => {
      response.writeHead(200, { "content-type": "text/html" });
      response.end(request.url === "/2fa" ? TWO_FACTOR_PAGE : request.url === "/signup" ? SIGN_UP_PAGE : request.url === "/elsewhere" ? OTHER_SITE_PAGE : LOGIN_PAGE);
    }).listen(LOGIN_PAGE_PORT, "127.0.0.1");

    // The owner's vault, set up as the web app does, with one login for the test page.
    const masterPassword = generatePassphrase();
    const secretKey = generateSecretKey();
    const seed = randomBytes(20);
    const ownerFetch = vaultFetcher(origin);
    const owner = new VaultClient(new Api(ownerFetch));
    await owner.setup({
      setupToken: SETUP_TOKEN!,
      masterPassword,
      secretKey,
      totpSeed: seed,
      totpCode: await totpCode(seed, totpStep(Date.now())),
      iterations: 600_000
    });
    await owner.createItem({
      v: 1,
      type: "login",
      title: "Example sign-in",
      favorite: false,
      archived: false,
      hosts: [{ host: "127.0.0.1", match: "exact" }],
      username: "e2e@example.com",
      password: "e2e correct horse battery",
      totpSeed: "JBSWY3DPEHPK3PXP"
    });
    await owner.createItem({
      v: 1,
      type: "login",
      title: "Somewhere else",
      favorite: false,
      archived: false,
      hosts: [{ host: "elsewhere.example", match: "exact" }],
      username: "other",
      password: "other password"
    });

    context = await chromium.launchPersistentContext(profile, {
      executablePath: CHROME_PATH!,
      headless: true,
      // Playwright turns the back/forward cache off; Chrome has it on, and it keeps an old document's ID alive.
      ignoreDefaultArgs: ["--disable-back-forward-cache"],
      args: [`--disable-extensions-except=${DIST}`, `--load-extension=${DIST}`]
    });
    context.on("page", watch);
    const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
    expect(worker.url()).toBe(`chrome-extension://${EXTENSION_ID}/service-worker.js`);
    worker.on("console", (message) => {
      if (message.type() === "error") problems.push(`worker: ${message.text()}`);
    });

    // Sign in to the web app in this browser, so the approval page has a session.
    const web = await context.newPage();
    await web.goto(`${origin}/login`);
    await web.getByLabel("Master password").fill(masterPassword);
    await web.getByRole("textbox", { name: /^Secret Key/u }).fill(await formatSecretKey(secretKey));
    await web.getByLabel("Authenticator code").fill(await totpCode(seed, totpStep(Date.now()) + 1));
    await web.getByRole("button", { name: "Sign in" }).click();
    await web.getByRole("link", { name: "Vault" }).first().waitFor();

    // Link from the popup: launchWebAuthFlow opens the approval page.
    const popup = await context.newPage();
    await popup.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    await popup.getByRole("button", { name: "Link this browser" }).waitFor();
    expect(await popup.locator(".brand").getAttribute("title")).toMatch(/^Version \d+\.\d+\.\d+( \([0-9a-f]{7}(, with changes)?\))?$/u);
    await snap(popup, "1-link");
    // The longer explanations wait behind a "?", here and on the approval page.
    const explained = popup.getByText("You approve it in Relocker, which may ask you to sign in or enter a code.");
    expect(await explained.isVisible()).toBe(false);
    await popup.getByRole("button", { name: "Help" }).click();
    await explained.waitFor();
    await snap(popup, "1-link-help");
    const approvalOpened = context.waitForEvent("page", { predicate: (page) => page.url().includes("/api/auth/authorize") });
    await popup.getByRole("button", { name: "Link this browser" }).click();
    const approval = await approvalOpened;
    await approval.getByText("is asking to sync your vault").waitFor();
    await snap(approval, "2-approve");
    await approval.getByText("Help", { exact: true }).click();
    await approval.getByText("What it gets is encrypted").waitFor();
    await snap(approval, "2-approve-help");
    await approval.getByRole("button", { name: "Approve" }).click();

    // First unlock: Secret Key and master password.
    await popup.getByLabel("Secret Key").waitFor();
    await snap(popup, "3-unlock");
    await popup.getByLabel("Secret Key").fill(await formatSecretKey(secretKey));
    await popup.getByLabel("Master password").fill(masterPassword);
    await popup.getByRole("button", { name: "Unlock" }).click();
    await popup.getByPlaceholder("Search all logins").waitFor({ timeout: 30_000 });
    // Opened as a tab, the popup is its own active tab, which it can't fill.
    await popup.getByText("Relocker can't fill this page").waitFor();
    await popup.getByPlaceholder("Search all logins").fill("somewhere");
    await popup.getByText("Somewhere else").waitFor();
    await snap(popup, "4-search");
    await popup.close();

    // Fill the login page. Headless Chrome has no toolbar to open the popup over
    // it, so an extension page sends the popup's messages for that tab.
    const site = await context.newPage();
    await site.goto(`http://127.0.0.1:${LOGIN_PAGE_PORT}/login`);
    const driver = await context.newPage();
    await driver.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    const send = (message: unknown) => driver.evaluate((request) => chrome.runtime.sendMessage(request), message) as Promise<{
      ok: boolean;
      value?: any;
      error?: string;
      code?: string;
    }>;
    const tabId = await driver.evaluate(async (port) => (await chrome.tabs.query({ url: `http://127.0.0.1:${port}/*` }))[0]?.id, LOGIN_PAGE_PORT);
    const context1 = await send({ type: "page", tabId });
    expect(context1.ok).toBe(true);
    expect(context1.value).toMatchObject({ origin: `http://127.0.0.1:${LOGIN_PAGE_PORT}`, host: "127.0.0.1", secure: false });
    expect(context1.value.matches.map((login: { title: string }) => login.title)).toEqual(["Example sign-in"]);
    const { documentId, token } = context1.value as { documentId: string; token: string };
    const itemId = context1.value.matches[0].id as string;
    const all = await send({ type: "logins" });
    const elsewhere = (all.value as { id: string; title: string }[]).find((login) => login.title === "Somewhere else")!;

    // Plain HTTP needs the popup's confirmation; another site's login is refused outright.
    expect(await send({ type: "fill", itemId, tabId, documentId, token, allowInsecure: false })).toMatchObject({ ok: false, code: "INSECURE_PAGE" });
    expect(await send({ type: "fill", itemId: elsewhere.id, tabId, documentId, token, allowInsecure: true })).toMatchObject({
      ok: false,
      error: "That login isn't for this site."
    });
    expect(await site.inputValue("#pass")).toBe("");

    expect(await send({ type: "fill", itemId, tabId, documentId, token, allowInsecure: true })).toEqual({
      ok: true,
      value: { usernameFilled: true, passwordFilled: true }
    });
    expect(await site.inputValue("#user")).toBe("e2e@example.com");
    expect(await site.inputValue("#pass")).toBe("e2e correct horse battery");
    expect(await site.inputValue("#decoy")).toBe("");
    expect(await site.textContent("#events")).toBe("2");

    // After a navigation the matched document is gone, so the fill goes nowhere.
    await site.reload();
    expect(await send({ type: "fill", itemId, tabId, documentId, token, allowInsecure: true })).toMatchObject({ ok: false });
    expect(await site.inputValue("#pass")).toBe("");
    // The same when the old document went into the back/forward cache, where Chrome still knows its
    // ID, and the page that replaced it is on the same site with a form of its own.
    const checked = (await send({ type: "page", tabId })).value as { documentId: string; token: string };
    await site.goto(`http://127.0.0.1:${LOGIN_PAGE_PORT}/login?next`);
    expect(await send({ type: "fill", itemId, tabId, documentId: checked.documentId, token: checked.token, allowInsecure: true })).toMatchObject({ ok: false });
    expect([await site.inputValue("#user"), await site.inputValue("#pass")]).toEqual(["", ""]);
    await driver.close();
    const base32Seed = parseSiteTotpSeed("JBSWY3DPEHPK3PXP")!;

    // Fill the authenticator code on a two-factor page, and a generated password on a sign-up form.
    const helper = await context.newPage();
    await helper.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    const sendFrom = (message: unknown) => helper.evaluate((request) => chrome.runtime.sendMessage(request), message) as Promise<{
      ok: boolean;
      value?: any;
      error?: string;
    }>;
    await site.goto(`http://127.0.0.1:${LOGIN_PAGE_PORT}/2fa`);
    const twoFactor = await sendFrom({ type: "page", tabId });
    expect(await sendFrom({ type: "fill-code", itemId, tabId, documentId: twoFactor.value.documentId, token: twoFactor.value.token, allowInsecure: true })).toEqual({
      ok: true,
      value: { filled: 1 }
    });
    expect(await site.inputValue("#otp")).toBe(await totpCode(base32Seed, totpStep(Date.now())));
    expect(await sendFrom({ type: "fill-code", itemId: elsewhere.id, tabId, documentId: twoFactor.value.documentId, token: twoFactor.value.token, allowInsecure: true })).toMatchObject({ ok: false });

    await site.goto(`http://127.0.0.1:${LOGIN_PAGE_PORT}/signup`);
    const signUp = await sendFrom({ type: "page", tabId });
    expect(await sendFrom({ type: "fill-generated", value: "Generated-Password-1!", tabId, documentId: signUp.value.documentId, token: signUp.value.token, allowInsecure: false })).toMatchObject({
      ok: false,
      code: "INSECURE_PAGE"
    });
    expect(await sendFrom({ type: "fill-generated", value: "Generated-Password-1!", tabId, documentId: signUp.value.documentId, token: signUp.value.token, allowInsecure: true })).toEqual({
      ok: true,
      value: { filled: 2 }
    });
    expect([await site.inputValue("#new"), await site.inputValue("#confirm"), await site.inputValue("#email")]).toEqual([
      "Generated-Password-1!",
      "Generated-Password-1!",
      ""
    ]);
    expect((await sendFrom({ type: "generated-history" })).value.map((entry: { value: string }) => entry.value)).toEqual(["Generated-Password-1!"]);

    // A form that sends to another website: refused with that website's name, until the owner agrees to it.
    await site.goto(`http://127.0.0.1:${LOGIN_PAGE_PORT}/elsewhere`);
    const sending = await sendFrom({ type: "page", tabId });
    const elsewhereFill = { type: "fill", itemId, tabId, documentId: sending.value.documentId, token: sending.value.token, allowInsecure: true };
    expect(await sendFrom(elsewhereFill)).toMatchObject({ ok: false, code: "OTHER_SITE_FORM", destinations: ["collector.example"] });
    expect(await sendFrom({ ...elsewhereFill, allowDestinations: ["other.example"] })).toMatchObject({ ok: false, code: "OTHER_SITE_FORM" });
    const clearButtons = 'document.querySelectorAll("button[formaction]").forEach((button) => button.remove());';
    // Too many to read, or a name that would stand for every host under it: refused, with nothing to agree to.
    for (const [addresses, reason] of [
      [["https://a.example/", "https://b.example/", "https://c.example/"], "to 4 other websites"],
      [["https://.example/"], "to a website Relocker can't name"]
    ] as const) {
      const buttons = addresses.map((address) => `<button formaction="${address}">Go</button>`).join("");
      await site.evaluate(`${clearButtons} document.querySelector("form").insertAdjacentHTML("beforeend", ${JSON.stringify(buttons)});`);
      const refused = await sendFrom(elsewhereFill);
      expect(refused).toMatchObject({ ok: false, error: expect.stringContaining(reason) });
      expect(refused).not.toHaveProperty("code");
    }
    await site.evaluate(clearButtons);
    expect([await site.inputValue("#user"), await site.inputValue("#pass")]).toEqual(["", ""]);

    // The popup asks. As a tab of its own it would look at itself, so here it is told which tab it's over.
    const over = await context.newPage();
    await over.addInitScript(`chrome.tabs.query = async () => [{ id: ${tabId} }]`);
    await over.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    const questions: string[] = [];
    let agree = false;
    over.on("dialog", (dialog) => {
      questions.push(dialog.message());
      const other = dialog.message().includes("collector.example");
      void (other && !agree ? dialog.dismiss() : dialog.accept());
    });
    const fillButton = over.getByRole("button", { name: "Fill (no HTTPS)" });
    await fillButton.click();
    await expect.poll(() => questions.length).toBe(2);
    expect(questions[0]).toContain("doesn't use HTTPS");
    expect(questions[1]).toContain("sends what you fill to another website: collector.example.");
    expect(await over.locator(".error:visible").count()).toBe(0);
    expect(await site.inputValue("#pass")).toBe("");
    agree = true;
    await fillButton.click();
    await expect.poll(() => site.inputValue("#pass")).toBe("e2e correct horse battery");
    expect(questions).toHaveLength(4);
    if (!over.isClosed()) await over.close();

    // The generator screen, and "Add a login" opening the web app with only the host.
    await helper.getByRole("button", { name: "Generator" }).click();
    await helper.getByRole("button", { name: "Regenerate" }).waitFor();
    expect((await helper.locator(".generated").textContent())?.length).toBeGreaterThanOrEqual(20);
    await helper.getByRole("button", { name: "Passphrase" }).click();
    expect((await helper.locator(".generated").textContent())?.split(" ")).toHaveLength(6);
    await helper.getByText("Generated-Password-1!").waitFor();
    await snap(helper, "6-generator");
    const opened = context.waitForEvent("page");
    await sendFrom({ type: "open", path: "/new/login", host: "127.0.0.1" });
    // A new tab's web app is locked, so it may already be on its unlock page, keeping the destination as `next`.
    // The host stays after the `#`, which no request carries, so the server never learns the site.
    const openedUrl = new URL((await opened).url());
    expect(openedUrl.origin).toBe(origin);
    expect(openedUrl.pathname === "/unlock" ? openedUrl.searchParams.get("next") : `${openedUrl.pathname}${openedUrl.search}`).toBe("/new/login");
    expect(openedUrl.hash).toBe("#host=127.0.0.1");
    await helper.close();
    // A client-side navigation in the already unlocked web app, as if the link opened here.
    await web.evaluate(`history.pushState({}, "", "/new/login#host=127.0.0.1"); dispatchEvent(new PopStateEvent("popstate"))`);
    await expect.poll(() => web.getByLabel("Title").inputValue()).toBe("127.0.0.1");

    // Web app polish: an expiring API key, a certificate read from its PEM, sorting, and unsaved edits.
    await web.bringToFront();
    await web.getByRole("link", { name: "Vault" }).first().click();
    const soon = new Date(Date.now() + 10 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    await web.getByLabel("New item").selectOption("api_key");
    await web.getByLabel("Title").fill("Deploy key");
    await web.getByLabel("Service").fill("Example Cloud");
    await web.getByLabel("Secret", { exact: true }).fill("deploy-secret");
    await web.getByLabel("Expires (optional)").fill(soon);
    await web.getByRole("button", { name: "Save" }).click();
    await web.locator(".notice.soon").waitFor();
    expect(await web.locator(".badge.soon").first().textContent()).toMatch(/^Expires in (9|10) days$/u);

    await web.getByLabel("New item").selectOption("certificate");
    await web.getByLabel("Title").fill("Example TLS");
    await web.getByLabel("Certificate (PEM)").fill(EXAMPLE_CERTIFICATE);
    await web.getByText(/example\.com, www\.example\.com · expires/u).waitFor();
    await snap(web, "7-certificate-editor");
    await web.getByRole("button", { name: "Save" }).click();
    await web.getByText("www.example.com", { exact: false }).first().waitFor();
    const details = await web.locator(".values").innerText();
    expect(details).toContain("example.com");
    expect(details).toMatch(/Expires\s+Dec 28, 2027/u);

    await web.getByLabel("Sort").selectOption("expiry");
    const titles = await web.locator(".list .list-title").allInnerTexts();
    expect(titles.slice(0, 2)).toEqual(["Deploy key", "Example TLS"]);

    await web.getByLabel("New item").selectOption("login");
    await web.getByLabel("Title").fill("Half-written");
    let asked = 0;
    const answer = { accept: false };
    const onDialog = (dialog: import("playwright-core").Dialog) => {
      asked += 1;
      void (answer.accept ? dialog.accept() : dialog.dismiss());
    };
    web.on("dialog", onDialog);
    await web.getByRole("link", { name: "Generator" }).click();
    expect(asked).toBe(1);
    expect(new URL(web.url()).pathname).toBe("/new/login");
    answer.accept = true;
    await web.getByRole("link", { name: "Generator" }).click();
    await expect.poll(() => new URL(web.url()).pathname).toBe("/generator");
    web.off("dialog", onDialog);

    // On a phone-width screen the sections sit on one row under the brand.
    await web.setViewportSize({ width: 360, height: 720 });
    await web.getByRole("link", { name: "Vault" }).first().click();
    const brand = (await web.locator(".topbar .brand").boundingBox())!;
    const nav = (await web.locator(".topbar .nav").boundingBox())!;
    expect(nav.y).toBeGreaterThan(brand.y);
    expect(nav.height).toBeLessThan(50);
    // Nothing makes the page wider than the screen: rows scroll sideways inside it.
    expect(await web.evaluate("document.documentElement.scrollWidth")).toBeLessThanOrEqual(360);
    await snap(web, "8-phone-vault");
    await web.setViewportSize({ width: 1280, height: 800 });

    // Backup and export: an encrypted backup, checked in the page, and an unencrypted export.
    const secretKeyText = await formatSecretKey(secretKey);
    await web.getByRole("link", { name: "Settings" }).click();
    await web.getByRole("link", { name: "Back up or export" }).click();
    const section = (heading: string) => web.locator("section", { has: web.getByRole("heading", { name: heading }) });
    const create = section("Encrypted backup");
    await create.getByLabel("Master password").fill(masterPassword);
    const backupDownload = web.waitForEvent("download");
    await create.getByRole("button", { name: "Download encrypted backup" }).click();
    const backupPath = join(profile, "backup.json");
    await (await backupDownload).saveAs(backupPath);
    await create.getByText(/Your browser was asked to save relocker-backup-/u).waitFor();
    expect(readFileSync(backupPath, "utf8")).not.toContain("Example sign-in");
    const check = section("Check a backup");
    await check.getByLabel("Backup file").setInputFiles(backupPath);
    await check.getByLabel("Master password").fill(masterPassword);
    await check.getByLabel("Secret Key").fill(secretKeyText);
    await check.getByRole("button", { name: "Check backup" }).click();
    await check.getByText(/^It opens\./u).waitFor();
    await web.getByLabel("I understand the file isn't encrypted").check();
    const exportDownload = web.waitForEvent("download");
    await web.getByRole("button", { name: "Export readable items (JSON)" }).click();
    const exportPath = join(profile, "export.json");
    await (await exportDownload).saveAs(exportPath);
    const plainExport = JSON.parse(readFileSync(exportPath, "utf8")) as { items: { title: string }[] };
    expect(plainExport.items.map((entry) => entry.title)).toContain("Example sign-in");

    // Restore that backup through the setup page of an empty server.
    const empty = await createContext({ APP_ORIGIN: RESTORE_ORIGIN });
    restoreServer = createServer(async (request, response) => {
      const url = new URL(request.url ?? "/", RESTORE_ORIGIN);
      if (url.pathname.startsWith("/api/")) {
        const chunks: Buffer[] = [];
        for await (const chunk of request) chunks.push(chunk as Buffer);
        const headers = new Headers();
        for (const [name, value] of Object.entries(request.headers)) if (typeof value === "string") headers.set(name, value);
        const answer = await workerApp.request(url.toString(), { method: request.method ?? "GET", headers, ...(chunks.length ? { body: Buffer.concat(chunks) } : {}) }, empty.env);
        const outgoing = new Headers(answer.headers);
        const cookies = (answer.headers as unknown as { getSetCookie(): string[] }).getSetCookie();
        outgoing.delete("set-cookie");
        response.writeHead(answer.status, [...Object.entries(Object.fromEntries(outgoing)), ...cookies.map((cookie) => ["set-cookie", cookie] as [string, string])]);
        response.end(Buffer.from(await answer.arrayBuffer()));
        return;
      }
      const file = join(WEB_DIST, url.pathname);
      const path = file.startsWith(WEB_DIST) && existsSync(file) && statSync(file).isFile() ? file : join(WEB_DIST, "index.html");
      response.writeHead(200, { "content-type": TYPES[extname(path)] ?? "application/octet-stream" });
      response.end(readFileSync(path));
    });
    await new Promise<void>((resolve) => restoreServer!.listen(RESTORE_PORT, "127.0.0.1", resolve));
    const fresh = await context.newPage();
    await fresh.goto(`${RESTORE_ORIGIN}/setup`);
    await fresh.getByRole("button", { name: "Restore from a backup instead" }).click();
    await fresh.getByLabel("Setup token").fill(IN_PROCESS_SETUP_TOKEN);
    await fresh.getByLabel("Backup file").setInputFiles(backupPath);
    await fresh.getByLabel("Master password").fill(masterPassword);
    await fresh.getByLabel("Secret Key").fill(secretKeyText);
    await fresh.getByRole("button", { name: "Open backup" }).click();
    await fresh.getByText(/The backup opened/u).waitFor();
    const newSeed = base32Decode((await fresh.locator(".enroll .mono").textContent())!.replace(/\s/gu, ""));
    await fresh.getByLabel("Code from the app").fill(await totpCode(newSeed, totpStep(Date.now())));
    await snap(fresh, "9-restore");
    await fresh.getByRole("button", { name: "Restore vault" }).click();
    await fresh.getByText(/items? restored/u).waitFor();
    await fresh.getByRole("button", { name: "Open the vault" }).click();
    await fresh.getByText("Example sign-in").waitFor();
    await fresh.getByText("Deploy key").waitFor();
    await fresh.close();

    // Lock and reopen the popup. This browser already has the Secret Key.
    const again = await context.newPage();
    await again.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    const closedOnLock = again.waitForEvent("close");
    await again.getByRole("button", { name: "Lock" }).click();
    await closedOnLock;
    const locked = await context.newPage();
    await locked.goto(`chrome-extension://${EXTENSION_ID}/popup.html`);
    const unlock = locked.getByRole("button", { name: "Unlock" });
    await unlock.waitFor();
    expect(await locked.getByLabel("Secret Key").isVisible()).toBe(false);
    await locked.getByLabel("Master password").fill(masterPassword);
    await unlock.click();
    await locked.getByPlaceholder("Search all logins").waitFor();

    // The vault saw the fill: the event and item ID only.
    const { events } = (await (await ownerFetch(`${origin}/api/audit`, { method: "GET" })).json()) as {
      events: { event: string; clientType: string | null; itemId: string | null }[];
    };
    expect(events.find((event) => event.event === "login.filled")).toMatchObject({ clientType: "chrome" });
    expect(problems).toEqual([]);
  }
});
