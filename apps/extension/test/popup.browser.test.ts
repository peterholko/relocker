import { readFileSync } from "node:fs";
import { extname, join } from "node:path";

import { build } from "esbuild";
import { chromium, type Browser, type Page } from "playwright-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import type { LoginSummary } from "../src/core/vault.js";
import type { PageContext, Request, Responses } from "../src/messages.js";

/**
 * The popup's screens in a real Chrome, with a stand-in for the service worker, so each can be put
 * in a state that's hard to reach otherwise: many logins, a failing lookup, a sync that lands late.
 *
 *   CHROME_PATH=<Chrome for Testing> npx vitest run test/popup.browser.test.ts
 *
 * What the worker itself allows is tested in vault.test.ts and browser.e2e.test.ts.
 */
const CHROME_PATH = process.env.CHROME_PATH;
const ROOT = join(import.meta.dirname, "..");
const TYPES: Record<string, string> = { ".html": "text/html", ".css": "text/css", ".js": "text/javascript" };

const login = (id: string, title: string, username: string, ...hosts: string[]): LoginSummary => ({
  id,
  title,
  username,
  hosts: hosts.map((host) => ({ host, match: "exact" as const })),
  favorite: false,
  hasTotp: true
});
const LOGINS = [
  login("bank", "Bank of Examples", "alexw", "bank.example.com", "cards.example.com"),
  login("work", "GitHub (work)", "alex.w@company.example", "github.example"),
  login("home", "GitHub", "alex@example.com", "github.example"),
  ...Array.from({ length: 40 }, (_, index) => login(`shop${index}`, `Shop ${index}`, "alex@example.com", `shop${index}.example.net`))
];

interface Scene {
  status?: Partial<Responses["status"]>;
  /** The logins that match the page the popup is over. None given: a page Relocker can't fill. */
  matching?: string[];
  /** What the worker answers, by request type, instead of the usual. */
  refuse?: Partial<Record<Request["type"], { error: string; code?: string }>>;
  /** A sync that finishes this much later. It brings another login, and renames the one titled "GitHub". */
  lateSync?: number;
  /** How long the worker takes over each check of the page, in turn. */
  slowPage?: number[];
  /** The server can't be reached: a fill or copy needs the owner's yes. */
  offline?: boolean;
  /** The first sync finds that the link has expired. */
  expiresAtSync?: boolean;
  http?: boolean;
}

describe.skipIf(!CHROME_PATH)("the popup", { timeout: 20_000 }, () => {
  let browser: Browser;
  let popupScript: string;
  const errors: string[] = [];

  beforeAll(async () => {
    const built = await build({ absWorkingDir: ROOT, bundle: true, entryPoints: ["src/popup.ts"], format: "esm", platform: "browser", target: "chrome120", write: false });
    popupScript = built.outputFiles[0]!.text;
    browser = await chromium.launch({ executablePath: CHROME_PATH!, headless: true });
  });
  afterAll(async () => {
    await browser?.close();
    expect(errors).toEqual([]);
  });

  /** Opens the popup at the size Chrome gives it at most, and records what it asks the worker. */
  async function open(scene: Scene): Promise<{ page: Page; sent: () => Promise<Request[]> }> {
    const context = await browser.newContext({ viewport: { width: 360, height: 600 }, locale: "en-US" });
    const page = await context.newPage();
    page.setDefaultTimeout(5_000);
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/*", async (route) => {
      const path = new URL(route.request().url()).pathname;
      if (path.endsWith(".png")) return route.fulfill({ status: 204 });
      const body = path === "/popup.js" ? popupScript : readFileSync(join(ROOT, "public", path));
      return route.fulfill({ body, contentType: TYPES[extname(path)]! });
    });
    const status: Responses["status"] = {
      origin: "https://vault.example.com",
      linked: true,
      unlocked: true,
      hasSecretKey: true,
      itemCount: LOGINS.length,
      warnings: [],
      notice: null,
      problem: null,
      syncIncomplete: false,
      lastSyncAt: new Date().toISOString(),
      ...scene.status
    } as Responses["status"];
    const over: PageContext | null = scene.matching
      ? {
          tabId: 1,
          documentId: "document",
          token: "token",
          origin: `${scene.http ? "http" : "https"}://github.example`,
          host: "github.example",
          secure: !scene.http,
          defaultPort: true,
          matches: scene.matching.map((id) => ({ ...LOGINS.find((entry) => entry.id === id)!, match: "exact" as const }))
        }
      : null;
    await page.addInitScript(`{
      const { status, over, logins, refuse, lateSync, slowPage, offline, expiresAtSync } = ${JSON.stringify({ status, over, logins: LOGINS, refuse: scene.refuse ?? {}, lateSync: scene.lateSync ?? 0, slowPage: scene.slowPage ?? [], offline: scene.offline ?? false, expiresAtSync: scene.expiresAtSync ?? false })};
      window.sent = [];
      window.close = () => { window.popupClosed = true; };
      const generated = [];
      const answers = {
        status: () => ({ ...status }),
        page: async () => {
          await new Promise((resolve) => setTimeout(resolve, slowPage.shift() ?? 0));
          return over;
        },
        logins: () => logins.map((login) => (window.synced && login.title === "GitHub" ? { ...login, title: "GitHub (renamed)" } : login)),
        sync: async () => {
          if (!lateSync) return null;
          await new Promise((resolve) => setTimeout(resolve, lateSync));
          status.itemCount += 1;
          window.synced = true;
          return null;
        },
        secret: ({ field }) => (field === "username" ? { value: "a username" } : { value: "a secret", copy: "copy" }),
        "copy-generated": () => ({ copy: "copy" }),
        generated: ({ value }) => { if (status.unlocked) generated.unshift({ value, at: "" }); return null; },
        "generated-history": () => [...generated]
      };
      Object.defineProperty(navigator, "clipboard", { value: { writeText: async (text) => { window.clipboardText = text; } } });
      window.chrome = {
        runtime: {
          getManifest: () => ({ version_name: "0.0.0" }),
          sendMessage: async (request) => {
            window.sent.push(request);
            if (expiresAtSync && request.type === "sync") status.problem = "expired";
            if (refuse[request.type]) return { ok: false, ...refuse[request.type] };
            if (offline && ["fill", "secret"].includes(request.type) && request.field !== "username" && !request.allowOffline) {
              return { ok: false, error: "Relocker can't check with its server.", code: "OFFLINE_FILL_CONFIRM" };
            }
            return { ok: true, value: (await answers[request.type]?.(request)) ?? null };
          }
        },
        storage: { onChanged: { addListener: (listener) => { window.storageChanged = listener; } } },
        tabs: { query: async () => [{ id: 1 }] }
      };
    }`);
    await page.goto("http://popup.invalid/popup.html");
    await page.locator("header").waitFor();
    return { page, sent: () => page.evaluate("window.sent") as Promise<Request[]> };
  }

  const titles = (page: Page) => page.locator(".login:visible .title").allInnerTexts();
  const searchBox = (page: Page) => page.getByPlaceholder("Search all logins");

  it("opens at the top with search first, however many logins the site has", async () => {
    const { page } = await open({ matching: LOGINS.slice(0, 10).map((entry) => entry.id), status: { warnings: ["Something about the server."] } });
    await searchBox(page).waitFor();
    expect(await page.evaluate("[document.documentElement.scrollHeight > innerHeight, scrollY]")).toEqual([true, 0]);
    expect(await page.evaluate("document.activeElement.type")).toBe("search");
    const search = (await searchBox(page).boundingBox())!;
    expect(search.y).toBeGreaterThan((await page.getByText("Something about the server.").boundingBox())!.y);
    expect(search.y).toBeLessThan((await page.locator(".login").first().boundingBox())!.y);
    // From the search box, one Tab reaches the first Fill.
    await page.keyboard.press("Tab");
    expect(await page.evaluate("document.activeElement.textContent")).toBe("Fill");
    await page.context().close();
  });

  it("finds a login by words in any order, and says when there are more or none", async () => {
    const { page } = await open({});
    await searchBox(page).fill("alex.w github");
    await expect.poll(() => titles(page)).toEqual(["GitHub (work)"]);
    await searchBox(page).fill("SHOP example.net");
    await page.getByText("First 30 of 40.").waitFor();
    expect(await titles(page)).toHaveLength(30);
    await searchBox(page).fill("stripe key");
    await page.getByText("No logins match.").waitFor();
    expect(await titles(page)).toEqual([]);
    await searchBox(page).fill("");
    await page.getByText("Relocker can't fill this page.").waitFor();
    await page.context().close();
  });

  it("offers Fill in the results only for a login that matched the page", async () => {
    const { page, sent } = await open({ matching: ["home"] });
    await searchBox(page).fill("example");
    await expect.poll(async () => (await titles(page))[0]).toBe("GitHub");
    expect((await titles(page)).filter((title) => title === "GitHub")).toHaveLength(1);
    // Above the Fill button is the page it would fill; the rest are under a heading of their own.
    expect(await page.locator("h2:visible").allInnerTexts()).toEqual(["On github.example", "Other logins"]);
    expect(await page.locator("h2:visible").first().evaluate((heading: any) => heading.nextElementSibling.innerText)).toMatch(/^GitHub\n/u);
    expect(await page.getByRole("button", { name: /^Fill/u }).evaluateAll((buttons: any[]) => buttons.map((button) => button.title))).toEqual(["Fill GitHub", "Fill code for GitHub"]);
    // The others say which website they're for.
    await page.getByText("alexw · bank.example.com +1").waitFor();
    await page.getByRole("button", { name: "Fill GitHub" }).click();
    expect((await sent()).find((request) => request.type === "fill")).toMatchObject({ itemId: "home", documentId: "document", token: "token" });
    await page.context().close();
  });

  it("keeps saying that the page isn't HTTPS while a search offers to fill it", async () => {
    const { page } = await open({ matching: ["home"], http: true });
    await searchBox(page).fill("github");
    await page.getByRole("button", { name: "Fill (no HTTPS): GitHub" }).waitFor();
    expect(await page.getByText("This page doesn't use HTTPS.").filter({ visible: true }).count()).toBe(1);
    // With nothing to fill in the results, there's no page to name.
    await searchBox(page).fill("bank");
    await expect.poll(() => titles(page)).toEqual(["Bank of Examples"]);
    expect(await page.locator("h2:visible").count()).toBe(0);
    await page.context().close();
  });

  it("says when a lookup failed, instead of that nothing matches", async () => {
    const { page } = await open({ refuse: { logins: { error: "Relocker is locked.", code: "LOCKED" } } });
    await searchBox(page).fill("github");
    await page.getByRole("alert").getByText("Relocker is locked.").waitFor();
    expect(await page.getByText("No logins match.").count()).toBe(0);
    await page.context().close();
  });

  it("redraws when a sync brings something, but never over the generator", async () => {
    const main = await open({ matching: ["home"], lateSync: 300 });
    await main.page.waitForFunction("window.synced && window.sent.filter((request) => request.type === 'page').length === 2");
    await main.page.context().close();

    const { page } = await open({ matching: ["home"], lateSync: 300 });
    await page.getByRole("button", { name: "Generator" }).click();
    const password = await page.locator(".generated").innerText();
    await page.waitForFunction("window.synced");
    await page.waitForTimeout(200);
    expect(await page.locator(".generated").innerText()).toBe(password);
    await page.context().close();

    // Pressed just before the sync lands, while the generator still waits for the page check.
    const close = await open({ matching: ["home"], lateSync: 700, slowPage: [500, 500] });
    await close.page.waitForFunction("window.sent.some((request) => request.type === 'sync')");
    await close.page.waitForTimeout(400);
    await close.page.getByRole("button", { name: "Generator" }).click();
    await close.page.waitForFunction("window.synced");
    await close.page.locator(".generated").waitFor();
    await close.page.waitForTimeout(700);
    expect(await close.page.locator(".generated").isVisible()).toBe(true);
    await close.page.context().close();

    // Pressed while the redraw a sync asked for still waits for the page check, which then comes back last.
    const crossed = await open({ matching: ["home"], lateSync: 200, slowPage: [0, 800, 0] });
    await crossed.page.waitForFunction("window.sent.filter((request) => request.type === 'page').length === 2");
    await crossed.page.getByRole("button", { name: "Generator" }).click();
    await crossed.page.locator(".generated").waitFor();
    await crossed.page.waitForTimeout(1_000);
    expect(await crossed.page.locator(".generated").isVisible()).toBe(true);
    await crossed.page.context().close();
  });

  it("brings a sync's changes into a search, but not under the keyboard or a pressed button", async () => {
    const { page } = await open({ matching: ["home"], lateSync: 500 });
    await searchBox(page).fill("github");
    await expect.poll(() => titles(page)).toEqual(["GitHub", "GitHub (work)"]);
    await expect.poll(() => titles(page)).toEqual(["GitHub (renamed)", "GitHub (work)"]);
    await page.getByRole("button", { name: "Fill GitHub (renamed)" }).waitFor();
    await page.context().close();

    const typing = await open({ matching: ["home"], lateSync: 500 });
    await searchBox(typing.page).fill("github");
    await typing.page.getByRole("button", { name: "Copy password for GitHub", exact: true }).focus();
    await typing.page.waitForFunction("window.synced");
    await typing.page.waitForTimeout(200);
    await typing.page.keyboard.press("Enter");
    await expect.poll(async () => (await typing.sent()).filter((request) => request.type === "secret")).toHaveLength(1);
    await typing.page.context().close();

    // On the page's own list: the button still says so, and nothing has been redrawn.
    const pressing = await open({ matching: ["home"], lateSync: 500 });
    await pressing.page.getByRole("button", { name: "Copy password for GitHub" }).click();
    await pressing.page.waitForFunction("window.synced");
    await pressing.page.waitForTimeout(200);
    expect(await pressing.page.getByRole("button", { name: "Copy password for GitHub" }).innerText()).toBe("Copied");
    expect((await pressing.sent()).filter((request) => request.type === "page")).toHaveLength(1);
    await pressing.page.context().close();
  });

  it("asks before using the saved copy, once for each use, and takes no for an answer", async () => {
    const { page, sent } = await open({ matching: ["home"], offline: true });
    const questions: string[] = [];
    let agree = false;
    page.on("dialog", (dialog) => {
      questions.push(dialog.message());
      void (agree ? dialog.accept() : dialog.dismiss());
    });
    const secrets = async () => (await sent()).filter((request) => request.type === "secret");
    await page.getByRole("button", { name: "Copy password for GitHub" }).click();
    await expect.poll(() => questions).toEqual(["Relocker can't check with its server.\n\nUse the saved copy once?"]);
    expect(await secrets()).toHaveLength(1);
    expect(await page.evaluate("window.clipboardText ?? null")).toBeNull();
    agree = true;
    await page.getByRole("button", { name: "Copy password for GitHub" }).click();
    await page.getByText("Password copied.").waitFor();
    expect((await secrets()).slice(1)).toEqual([
      { type: "secret", itemId: "home", field: "password" },
      { type: "secret", itemId: "home", field: "password", allowOffline: true }
    ]);
    await page.context().close();
  });

  it("empties itself and closes when Relocker locks", async () => {
    const { page } = await open({ matching: ["home"] });
    await searchBox(page).fill("bank");
    await expect.poll(() => titles(page)).toEqual(["Bank of Examples"]);
    await page.evaluate("window.storageChanged({ loginsKey: { oldValue: 'key' } }, 'session')");
    expect(await page.evaluate("[document.getElementById('app').children.length, window.popupClosed]")).toEqual([0, true]);
    await page.context().close();
  });

  it("copies without moving the buttons, and says when the clipboard clears", async () => {
    const { page } = await open({ matching: ["home"] });
    const row = page.locator(".login").first();
    const places = () => row.locator("button").evaluateAll((buttons: any[]) =>
        buttons.map((button) => {
          const { x, y, width } = button.getBoundingClientRect();
          return [x, y, width].map(Math.round);
        })
      );
    const before = await places();
    expect(before).toHaveLength(5);
    for (const [name, note] of [
      ["Copy username for GitHub", "Username copied."],
      ["Copy code for GitHub", "Code copied. The clipboard clears in a minute."],
      ["Copy password for GitHub", "Password copied. The clipboard clears in a minute."]
    ] as const) {
      const button = page.getByRole("button", { name });
      const label = await button.innerText();
      await button.click();
      await page.getByText(note, { exact: true }).waitFor();
      expect(await button.innerText()).toBe("Copied");
      expect(await button.evaluate((element: any) => element.scrollWidth <= element.clientWidth)).toBe(true);
      expect(await places()).toEqual(before);
      // Pressed again while it still says so: it goes back to its own label, not to "Copied".
      await button.click();
      await expect.poll(() => button.innerText(), { timeout: 4_000 }).toBe(label);
    }
    await page.context().close();
  });

  it("takes a generated password to a new login by the clipboard only", async () => {
    const { page, sent } = await open({ matching: ["home"] });
    await page.getByRole("button", { name: "Generator" }).click();
    expect(await page.getByRole("heading", { name: "Recent" }).isVisible()).toBe(false);
    const password = await page.locator(".generated").innerText();
    await page.getByRole("button", { name: "Copy and add a login for github.example" }).click();
    await page.waitForFunction("window.popupClosed");
    expect(await page.evaluate("window.clipboardText")).toBe(password);
    await page.getByRole("heading", { name: "Recent" }).waitFor();
    // Clearing is armed first, and the address the web app opens at carries only the site.
    const requests = (await sent()).filter((request) => ["copy-generated", "copied-generated", "generated", "open"].includes(request.type));
    expect(requests).toEqual([
      { type: "copy-generated" },
      { type: "copied-generated", copy: "copy" },
      { type: "generated", value: password },
      { type: "open", path: "/new/login", host: "github.example" }
    ]);
    await page.context().close();
  });

  it("warns that a password made while locked isn't kept, and keeps the keyboard's place", async () => {
    const { page } = await open({ status: { unlocked: false } });
    await page.getByRole("button", { name: "Generator" }).click();
    await page.getByText("Relocker is locked, so passwords made here aren't kept.").waitFor();
    // The web app would open locked too, and nothing here would still have the password after a minute.
    expect(await page.getByRole("button", { name: /add a login/u }).count()).toBe(0);
    await page.getByRole("button", { name: "Copy", exact: true }).click();
    expect(await page.getByRole("heading", { name: "Recent" }).isVisible()).toBe(false);
    await page.getByRole("button", { name: "Passphrase" }).press("Enter");
    await page.getByLabel("Words").waitFor();
    expect(await page.evaluate("document.activeElement.textContent")).toBe("Passphrase");
    await page.context().close();
  });

  it("doesn't ask for a new Secret Key as if it were needed after a mistyped password", async () => {
    const { page, sent } = await open({ status: { unlocked: false }, refuse: { unlock: { error: "The master password or Secret Key is wrong.", code: "WRONG_PASSWORD" } } });
    expect(await page.getByLabel("Secret Key").isVisible()).toBe(false);
    await page.getByLabel("Master password").fill("a typo");
    await page.keyboard.press("Enter");
    await page.getByText("The master password is wrong, or your Secret Key changed.").waitFor();
    await page.getByText("Secret Key (only if it changed)").waitFor();
    // Left empty, only the password is sent.
    await page.getByLabel("Master password").fill("another try");
    await page.keyboard.press("Enter");
    await expect.poll(async () => (await sent()).filter((request) => request.type === "unlock")).toEqual([
      { type: "unlock", masterPassword: "a typo" },
      { type: "unlock", masterPassword: "another try" }
    ]);
    await page.context().close();
  });

  it("says until when a browser without a working link can still fill, or that it can't", async () => {
    const day = 86_400_000;
    const expired = async (status: Scene["status"]) => {
      const texts: string[] = [];
      for (const unlocked of [false, true]) {
        const { page } = await open({ status: { problem: "expired", unlocked, ...status } });
        texts.push(await page.locator(".notice p").innerText());
        await page.getByRole("button", { name: "Link again" }).waitFor();
        await page.context().close();
      }
      expect(texts[0]).toBe(texts[1]);
      return texts[0];
    };
    const synced = (days: number) => new Date(Date.now() - days * day).toISOString();
    const until = new Date(Date.now() + 5 * day).toLocaleDateString("en-US", { month: "long", day: "numeric" });
    expect(await expired({ lastSyncAt: synced(2) })).toBe(`This browser's link expired, so it gets no new changes. It can still fill and copy until ${until}, asking each time.`);
    expect(await expired({ problem: "unknown", lastSyncAt: synced(2) })).toMatch(/^Relocker no longer recognizes this browser, so it gets no new changes\. /u);
    // Too long since the last full sync, never one, or one that found a problem.
    for (const status of [{ lastSyncAt: synced(8) }, { lastSyncAt: null }, { syncIncomplete: true }]) {
      expect(await expired(status)).toBe("This browser's link expired. Link it again to fill and copy.");
    }
    // Linking again wouldn't end a warning, so it isn't promised.
    expect(await expired({ syncIncomplete: true, warnings: ["Something about the server."] })).toBe("This browser's link expired. It gets no new changes.");

    // Found out by the sync the popup itself starts: said now, not the next time it opens.
    const { page } = await open({ refuse: { sync: { error: "This browser's link to Relocker expired. Link it again.", code: "TOKEN_EXPIRED" } }, expiresAtSync: true });
    await page.getByText("This browser's link expired, so it gets no new changes.").waitFor();
    await page.context().close();
  });

  it("says what filling waits for: a full sync, or an end to the problem it found", async () => {
    const waiting = await open({ status: { syncIncomplete: true } });
    await waiting.page.getByText("Filling and copying are paused until a full sync finishes.").waitFor();
    await waiting.page.context().close();
    const { page } = await open({ status: { syncIncomplete: true, warnings: ["The server's data went backwards."] } });
    expect(await page.locator(".warning").first().innerText()).toMatch(/^The server's data went backwards\.\s+Filling and copying are paused until this is resolved\.$/u);
    await page.context().close();
  });
});
