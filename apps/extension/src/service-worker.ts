import { isRelockerCryptoError } from "@relocker/crypto";

import { DeviceApiError, OfflineError } from "./core/api.js";
import { ClipboardGuard } from "./core/clipboard.js";
import { canAskAbout, ownDestinations, pageAddress, quickFillLogin } from "./core/hosts.js";
import type { Store } from "./core/storage.js";
import { ExtensionVault, LockedError, WrongPasswordError } from "./core/vault.js";
import type { OffscreenMessage, PageContext, Reply, Request, Responses } from "./messages.js";
import { fillLogin, fillNewPassword, fillOneTimeCode, probePage, type FillResult, type ProbeResult, type TextFillResult } from "./page-functions.js";

declare const __RELOCKER_ORIGIN__: string;

const IDLE_LOCK_MINUTES = 15;
const CLIPBOARD_CLEAR_MINUTES = 1;
const ALARMS = { idleLock: "idle-lock", clearClipboard: "clear-clipboard" } as const;

class ChromeStore implements Store {
  constructor(private readonly area: chrome.storage.StorageArea) {}

  async get<T>(key: string): Promise<T | undefined> {
    const values = await this.area.get(key);
    return values[key] as T | undefined;
  }

  set(values: Record<string, unknown>): Promise<void> {
    return this.area.set(values);
  }

  remove(keys: string[]): Promise<void> {
    return this.area.remove(keys);
  }

  clear(): Promise<void> {
    return this.area.clear();
  }
}

// Only the extension's own pages may read either area. There is no content
// script, but injected functions run as content scripts, so close the door.
// Restricting `local` needs Chrome 140, the manifest's minimum: a failure here is worth seeing.
for (const area of [chrome.storage.local, chrome.storage.session]) {
  area.setAccessLevel({ accessLevel: chrome.storage.AccessLevel.TRUSTED_CONTEXTS }).catch((error: unknown) => {
    console.warn("Relocker couldn't restrict a storage area to its own pages.", error);
  });
}

const vault = new ExtensionVault(
  new ChromeStore(chrome.storage.local),
  new ChromeStore(chrome.storage.session),
  (url, init) => fetch(url, init),
  __RELOCKER_ORIGIN__
);

// --- The clipboard ----------------------------------------------------------------

const clipboard = new ClipboardGuard({
  store: new ChromeStore(chrome.storage.session),
  arm: () => chrome.alarms.create(ALARMS.clearClipboard, { delayInMinutes: CLIPBOARD_CLEAR_MINUTES }),
  disarm: () => chrome.alarms.clear(ALARMS.clearClipboard),
  armed: async () => (await chrome.alarms.get(ALARMS.clearClipboard)) !== undefined,
  clear: clearClipboard
});

// --- Locking --------------------------------------------------------------------

function touch(): void {
  void chrome.alarms.create(ALARMS.idleLock, { delayInMinutes: IDLE_LOCK_MINUTES });
}

// design.md: lock after idle (the alarm above, reset by each use) and when
// the screen locks. System-wide "idle" isn't used: the alarm already covers
// inactivity, and the state can read "idle" while the owner is reading a page.
chrome.idle.onStateChanged.addListener((state) => {
  if (state === "locked") {
    void lock();
  }
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === ALARMS.idleLock) {
    void lock();
  } else if (alarm.name === ALARMS.clearClipboard) {
    void clipboard.due();
  }
});

/** Locks, and clears a copied password or code now rather than when its minute is up. */
async function lock(): Promise<void> {
  await vault.lock();
  await clipboard.locked();
}

/** An offscreen document is the only place a worker can write the clipboard. Says whether it did. */
async function clearClipboard(): Promise<boolean> {
  try {
    if (!(await chrome.offscreen.hasDocument())) {
      await chrome.offscreen.createDocument({
        url: "offscreen.html",
        reasons: [chrome.offscreen.Reason.CLIPBOARD],
        justification: "Clears a copied password or code after a minute."
      });
    }
    const message: OffscreenMessage = { target: "offscreen", type: "clear-clipboard" };
    const cleared = (await chrome.runtime.sendMessage(message).catch(() => false)) as boolean;
    if (!cleared) console.warn("Relocker couldn't clear the clipboard.");
    await chrome.offscreen.closeDocument().catch(() => undefined);
    return cleared === true;
  } catch {
    return false;
  }
}

// --- Pages --------------------------------------------------------------------------

/**
 * Checks the page the popup was opened on: its tab URL and the address the
 * page itself reports must agree, and the document found here is the only
 * one a fill may go to.
 */
async function pageContext(tabId: number): Promise<PageContext | null> {
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  const address = pageAddress(tab?.url);
  if (!tab?.url || !address) {
    return null;
  }
  let probe: chrome.scripting.InjectionResult<ProbeResult> | undefined;
  try {
    [probe] = await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, func: probePage, args: [crypto.randomUUID()] });
  } catch {
    return null; // A page Chrome doesn't let extensions touch.
  }
  const result = probe?.result;
  const probed = pageAddress(typeof result?.href === "string" ? result.href : undefined);
  // The document's own origin must be the site's too. A site that serves untrusted files
  // sandboxes them (CSP sandbox) so they don't run as the site: their origin is "null".
  if (!probe?.documentId || !probed || probed.origin !== address.origin || result?.origin !== address.origin || typeof result.token !== "string") {
    return null;
  }
  const status = await vault.status();
  return {
    tabId,
    documentId: probe.documentId,
    token: result.token,
    origin: address.origin,
    host: address.host,
    secure: address.secure,
    defaultPort: address.defaultPort,
    matches: status.unlocked ? await vault.matches(tab.url) : []
  };
}

const PAGE_CHANGED = "The page changed since Relocker opened. Open it again to fill.";

/** The page's form sends what's filled to another website: the owner is asked first, by name. */
class OtherSiteError extends Error {
  readonly code = "OTHER_SITE_FORM";
  constructor(readonly destinations: string[]) {
    super(`This page's form sends what you fill to another website: ${destinations.join(", ")}.`);
  }
}

/** The question to put to the owner, or a plain refusal when it can't be asked fairly. */
function otherSite(destinations: string[] = []): Error {
  if (canAskAbout(destinations)) return new OtherSiteError(destinations);
  const where = destinations.length > 3 ? `${destinations.length} other websites` : "a website Relocker can't name";
  return new Error(`This page's form sends what you fill to ${where}, so Relocker won't fill it. If you're sure of the page, copy it instead.`);
}

/**
 * Runs one fill function in the exact document the popup was opened on, and nowhere else: the
 * function itself also checks the document's mark, since Chrome may run it in the page that
 * replaced that document.
 */
async function injectText(
  target: { tabId: number; documentId: string; token: string },
  func: (origin: string, token: string, value: string, allowed: string[]) => TextFillResult,
  origin: string,
  value: string,
  allowed: string[],
  missing: string
): Promise<number> {
  let results: chrome.scripting.InjectionResult<TextFillResult>[];
  try {
    results = await chrome.scripting.executeScript({
      target: { tabId: target.tabId, documentIds: [target.documentId] },
      func,
      args: [origin, target.token, value, allowed]
    });
  } catch {
    throw new Error(PAGE_CHANGED);
  }
  const result = results[0]?.result;
  if (result?.reason === "other_site") throw otherSite(result.destinations);
  if (!result?.ok) {
    throw new Error(result?.reason === "page_changed" ? PAGE_CHANGED : missing);
  }
  return result.filled;
}

function insecurePage(): Error {
  return Object.assign(new Error("This page doesn't use HTTPS. Confirm to fill it anyway."), { code: "INSECURE_PAGE" });
}

async function fillCode(request: Extract<Request, { type: "fill-code" }>): Promise<Responses["fill-code"]> {
  await vault.requireFreshForRelease(request.allowOffline === true);
  const tab = await chrome.tabs.get(request.tabId);
  const login = await vault.codeFor(request.itemId, tab.url ?? "");
  if (!login.secure && !request.allowInsecure) throw insecurePage();
  const filled = await injectText(request, fillOneTimeCode, login.origin, login.code, [...login.destinations, ...(request.allowDestinations ?? [])], "Relocker didn't find a code field on this page. Copy the code instead.");
  void vault.record("totp.filled", request.itemId);
  return { filled };
}

async function fillGenerated(request: Extract<Request, { type: "fill-generated" }>): Promise<Responses["fill-generated"]> {
  const tab = await chrome.tabs.get(request.tabId);
  const page = pageAddress(tab.url);
  if (!page) throw new Error("Relocker can't fill this page.");
  if (!page.secure && !request.allowInsecure) throw insecurePage();
  const filled = await injectText(request, fillNewPassword, page.origin, request.value, [...ownDestinations(page.host), ...(request.allowDestinations ?? [])], "Relocker didn't find a password field to fill. Copy the password instead.");
  await vault.rememberGenerated(request.value);
  return { filled };
}

/**
 * Opens the web app: the vault, or a new login with only this site's host filled in. The host
 * goes after the `#`, which the browser keeps to itself: the server never learns the site.
 */
async function openWebApp(request: Extract<Request, { type: "open" }>): Promise<null> {
  let url = vault.origin;
  if (request.path === "/new/login") {
    const host = request.host ? pageAddress(`https://${request.host}/`)?.host : undefined;
    url = `${vault.origin}/new/login${host ? `#host=${encodeURIComponent(host)}` : ""}`;
  }
  await chrome.tabs.create({ url });
  return null;
}

async function fill(request: Extract<Request, { type: "fill" }>, alreadyVerified = false): Promise<Responses["fill"]> {
  if (!alreadyVerified) await vault.requireFreshForRelease(request.allowOffline === true);
  const tab = await chrome.tabs.get(request.tabId);
  // The match is decided here from the tab's URL, never from what the popup says.
  const login = await vault.fillFor(request.itemId, tab.url ?? "");
  if (!login.secure && !request.allowInsecure) {
    throw Object.assign(new Error("This page doesn't use HTTPS. Confirm to fill it anyway."), { code: "INSECURE_PAGE" });
  }
  let results: chrome.scripting.InjectionResult<FillResult>[];
  try {
    results = await chrome.scripting.executeScript({
      target: { tabId: request.tabId, documentIds: [request.documentId] },
      func: fillLogin,
      args: [login.origin, request.token, login.username, login.password, [...login.destinations, ...(request.allowDestinations ?? [])]]
    });
  } catch {
    throw new Error("The page changed since Relocker opened. Open it again to fill.");
  }
  const result = results[0]?.result;
  if (result?.reason === "other_site") throw otherSite(result.destinations);
  if (!result?.ok) {
    throw new Error(
      result?.reason === "page_changed"
        ? "The page changed since Relocker opened. Open it again to fill."
        : "Relocker didn't find a login form on this page. Copy the password instead."
    );
  }
  void vault.record("login.filled", request.itemId);
  return { usernameFilled: result.usernameFilled, passwordFilled: result.passwordFilled };
}

// --- Messages -------------------------------------------------------------------

function deviceLabel(): string {
  const platform = (navigator as Navigator & { userAgentData?: { platform?: string } }).userAgentData?.platform;
  return platform ? `Chrome on ${platform}` : "Chrome";
}

async function handle(request: Request): Promise<unknown> {
  switch (request.type) {
    case "status":
      return { ...(await vault.status()), origin: vault.origin };
    case "dismiss-notice":
      await vault.dismissNotice();
      return null;
    case "link": {
      const url = await vault.beginLink(chrome.identity.getRedirectURL(), deviceLabel());
      const responseUrl = await chrome.identity.launchWebAuthFlow({ url, interactive: true });
      if (!responseUrl) {
        throw new Error("Linking was cancelled.");
      }
      await vault.completeLink(responseUrl);
      return null;
    }
    case "forget":
      await vault.forget();
      await clipboard.locked();
      return null;
    case "unlock":
      // Armed before the key is stored, not after: unlocking waits for a sync, which a slow or
      // hostile server can draw out, and the key must never sit there without the idle lock.
      touch();
      await vault.unlock(request.masterPassword, request.secretKey);
      // Unlocking from behind a locked screen isn't the owner at the keyboard.
      if ((await chrome.idle.queryState(IDLE_LOCK_MINUTES * 60)) === "locked") {
        await lock();
        throw new LockedError("The screen is locked.");
      }
      touch();
      return null;
    case "lock":
      await lock();
      return null;
    case "sync":
      await vault.sync();
      touch();
      return null;
    case "page":
      touch();
      return pageContext(request.tabId);
    case "logins":
      touch();
      return vault.logins();
    case "fill":
      touch();
      return fill(request);
    case "secret": {
      touch();
      if (request.field !== "username") await vault.requireFreshForRelease(request.allowOffline === true);
      if (request.field === "username") return vault.secret(request.itemId, request.field);
      // Armed before the popup has the secret, not when it reports the copy: it may close first.
      // And before the secret is read, so nothing is left to wait for between reading and answering.
      const copy = await clipboard.begin();
      try {
        return { ...(await vault.secret(request.itemId, request.field)), copy };
      } catch (error) {
        await clipboard.refused(copy);
        throw error;
      }
    }
    case "copied":
      if (request.field === "username") {
        // A username isn't a secret, and it has just replaced whatever was copied before, so
        // there's nothing left to clear.
        await clipboard.replaced();
      } else {
        await clipboard.written(request.copy ?? "");
      }
      await vault.record(request.field === "totp" ? "totp.copied" : "login.copied", request.itemId);
      return null;
    case "fill-code":
      touch();
      return fillCode(request);
    case "fill-generated":
      touch();
      return fillGenerated(request);
    case "generated":
      await vault.rememberGenerated(request.value);
      return null;
    case "generated-history":
      return vault.generatedHistory();
    case "copy-generated":
      return { copy: await clipboard.begin() };
    case "copied-generated":
      await clipboard.written(request.copy);
      return null;
    case "copy-refused":
      await clipboard.refused(request.copy);
      return null;
    case "open":
      return openWebApp(request);
  }
}

function describe(error: unknown): { error: string; code?: string; destinations?: string[] } {
  if (error instanceof OtherSiteError) return { error: error.message, code: error.code, destinations: error.destinations };
  if (error instanceof WrongPasswordError) return { error: error.message, code: "WRONG_PASSWORD" };
  if (error instanceof LockedError) return { error: error.message, code: "LOCKED" };
  if (error instanceof OfflineError) return { error: error.message, code: "OFFLINE" };
  if (error instanceof DeviceApiError) {
    const messages: Record<string, string> = {
      TOKEN_EXPIRED: "This browser's link to Relocker expired. Link it again.",
      TOKEN_UNKNOWN: "Relocker doesn't recognize this browser any more. Link it again.",
      DEVICE_REVOKED: "This browser was unlinked."
    };
    return { error: messages[error.code] ?? error.message, code: error.code };
  }
  if (isRelockerCryptoError(error, "invalid_format")) return { error: error.message, code: "INVALID_SECRET_KEY" };
  const code = (error as { code?: unknown } | null)?.code;
  return { error: error instanceof Error ? error.message : "Something went wrong.", ...(typeof code === "string" ? { code } : {}) };
}

// --- Right-click "Fill with Relocker" ---------------------------------------------

const MENU_FILL = "relocker-fill";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: MENU_FILL, title: "Fill with Relocker", contexts: ["editable", "page"] });
});

/**
 * The click grants activeTab for the tab, like opening the popup. Fills at
 * once only when that is unambiguous: unlocked, the top-level page, HTTPS,
 * exactly one login, saved for this exact host (see quickFillLogin), and a
 * form that sends to this website. Otherwise the popup opens to choose.
 */
async function quickFill(tab: chrome.tabs.Tab, frameId: number | undefined, pageUrl: string | undefined): Promise<void> {
  const openPopup = () => chrome.action.openPopup().catch(() => undefined);
  if (!tab.id || (frameId !== undefined && frameId !== 0)) {
    await openPopup();
    return;
  }
  const clicked = pageAddress(pageUrl);
  const current = pageAddress(tab.url);
  if (!clicked || !current || clicked.origin !== current.origin) {
    await openPopup();
    return;
  }
  // Bind to the clicked document BEFORE waiting on the network sync, so a navigation
  // during the sync round-trip can never receive a silent fill.
  const page = await pageContext(tab.id).catch(() => null);
  if (!page || page.origin !== clicked.origin) {
    await openPopup();
    return;
  }
  // Direct fill has no confirmation surface. If a complete checked sync cannot finish, open
  // the popup instead, where the owner can approve one recent offline use.
  try {
    await vault.requireFreshForRelease();
  } catch {
    await openPopup();
    return;
  }
  const matches = await vault.matches(page.origin).catch(() => null);
  const itemId = matches ? quickFillLogin({ secure: page.secure, defaultPort: page.defaultPort, matches }) : null;
  if (!itemId) {
    await openPopup();
    return;
  }
  await fill({ type: "fill", itemId, tabId: tab.id, documentId: page.documentId, token: page.token, allowInsecure: false }, true).catch(openPopup);
}

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (info.menuItemId === MENU_FILL && tab) {
    touch();
    void quickFill(tab, info.frameId, info.pageUrl);
  }
});

chrome.runtime.onMessage.addListener((message: Request, sender, sendResponse) => {
  // Only the popup talks to the worker; messages meant for the offscreen document pass by.
  if ((message as unknown as OffscreenMessage).target === "offscreen") {
    return false;
  }
  if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL("popup.html"))) {
    return false;
  }
  handle(message).then(
    (value) => sendResponse({ ok: true, value } satisfies Reply<unknown>),
    (error: unknown) => sendResponse({ ok: false, ...describe(error) } satisfies Reply<unknown>)
  );
  return true;
});
