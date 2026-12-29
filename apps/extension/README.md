# Relocker for Chrome

A Manifest V3 extension that fills logins from your Relocker vault. It is a linked device like any other: it receives only the `logins` collection's ciphertext and wrapped key, and decrypts on this computer. The rules it follows are in [design.md](../../docs/design.md#chrome-extension-rules).

## What it does, and doesn't

- **Permissions:** `host_permissions` is only your Relocker origin, compiled in at build time. It is the whole origin: Chrome ignores the path in a host permission (`/api/*` is granted as `/*`), and the API calls need it because the server sends no CORS headers. There is no content script. On a click in the popup it injects one function, into the exact document it checked, using `activeTab` and `chrome.scripting`.
- **Matching:** the service worker matches a login's hosts against the tab's URL, and checks that the page reports the same origin. An `exact` rule matches only the named hostname; `example.com` and `www.example.com` are separate. A `domain` rule matches the named host and its subdomains. The popup never decides what matches.
  - A `domain` rule on a public or private suffix matches nothing. Chrome, the web editor and the Apple apps use the same pinned Public Suffix List snapshot, including wildcard and exception rules. A parent of delegated tenant sites is also refused. Use an `exact` rule when a site gives other people subdomains.
- **Filling:** only the top-level document, never frames. Plain HTTP pages need a confirmation.
  - The check leaves a random mark in that document, in the extension's own world where the page can't see it, and every fill must find it. If the page navigated since the popup opened, the fill goes nowhere, even when Chrome keeps the old page in its back/forward cache.
  - A document the site sandboxes (`Content-Security-Policy: sandbox`, as sites do for untrusted uploads) has no origin of its own, whatever its address says, and is never filled.
  - Only fields the person can see: not hidden or transparent (nor inside something that is), at least 8 pixels each way, on the screen, and not covered. A form below the fold is filled once it's scrolled into view. The username goes only in the password field's own form.
  - A form that sends to another website isn't filled until you agree: the popup names the website it sends to. Not asked about: the page's own site (`login.example.com` for a page on `www.example.com`) and the sites the login is saved for, so adding one to the login stops the question. The answer counts for that one fill. A form that sends to more than three other websites, or to one that can't be named exactly, is refused without a question. A form on an HTTPS page that sends over plain HTTP is never filled. The extension reads the form's address and its buttons'; it can't tell what the page's scripts do with a filled field.
- **Keys:**
  - The Secret Key is in `chrome.storage.local`, after the first unlock.
  - The logins key, unwrapped, is in `chrome.storage.session`, which Chrome keeps in memory only. `muk` is discarded straight after unwrapping.
  - Both storage areas are limited to the extension's own pages.
- **Locking:** after 15 minutes without using the popup, when the screen locks, when you press Lock, and when Chrome quits. A lock wins over an unlock, a fill or a copy that's still running. The idle timer starts as the unlock starts, not after its first sync.
- **Unlocking:** with the server reachable, only its keyset counts, so after a master password or Secret Key change only the new ones work (the popup asks for the new Secret Key). The encrypted copy unlocks on its own only when the server can't say what's current: it can't be reached, it fails (5xx, or an answer that can't be read), or the link lapsed. Any other answer, such as a refusal or a rate limit, is an error.
- **Requires Chrome 140** or later, the first version that can limit `chrome.storage.local` to the extension's own pages.
- **Rollback protection:** it keeps a version mark per login and the sync cursor, and ignores older copies a server sends. It pins the logins key's check value: a password change on the web is accepted only if it unwraps the same key.
  - Syncs run one at a time, so a request the server holds open can't put back marks a later sync raised. One sync fetches at most 50 pages; the next carries on.
  - A server can't freeze it, as on the Apple apps. A cursor that goes backwards is reported, then everything is fetched again from 0 with the marks kept, so one absurd cursor (2^53-1, say) doesn't make every later answer look like a rollback. While unlocked, a row raises its mark only if it decrypts at that version. A delete more than 1,000 versions past the one held is applied but raises the mark by one only, so the login's real later versions still count. A server that says there's more without moving on is stopped.
- **Before release:** filling a login or code, or copying a password or code, first fetches every pending sync page. An incomplete page, an answer that says it's JSON and can't be read, a key mismatch, or an integrity warning blocks release. A remembered login is checked again against the page after sync, so an old site rule cannot authorize a fill while the server is reachable.
- **Offline:** it can unlock from its encrypted copy when the server cannot be reached or its link has lapsed. Releasing a cached password or code then needs an explicit confirmation in the popup and a fully checked sync from the past seven days. A partial or suspicious sync never renews that time. Right-click quick fill opens the popup when it cannot check freshness. The popup warns once its last fully checked copy is more than a day old.
- **Revocation:** if you revoke the browser under Devices, the next call deletes the link, the Secret Key, the wrapped key and the encrypted copy. It keeps only what refuses a replay, none of it secret: the keyset ID, the key check value, the cursor and the version marks. Linked again to the same vault, it fetches everything again but still refuses older copies, a different key, and a server behind where it was; linked to a different vault, it drops them. A server can answer "revoked" itself, so without this it could reset the protection. **Forget this browser** deletes those too.
- **Forgetting:** **Forget this browser** wins over an unlock or a sync still running: neither writes anything back.
- **Clipboard:** a copied password, code or generated password is cleared after a minute, or as soon as Relocker locks, through an offscreen document. A copied username isn't cleared.
  - **Armed first:** the alarm is set before the popup writes, so closing the popup, or Chrome stopping the worker, doesn't leave the secret behind. A copy that a lock overtakes is cleared as soon as it lands. A clear that fails is tried again, three times in all.
  - **Best effort:** it clears whatever the clipboard holds by then, including something you copied since, because the extension has no permission to read the clipboard and won't ask for it. A clipboard manager, or a device that shares your clipboard, may have kept a copy. If Chrome quits within the minute, nothing clears it.
- **Network:** every request uses `credentials: "omit"`, `redirect: "error"` and no cache.

## Features

- **Fill a login** on the site it's saved for, or copy its username, password or authenticator code.
- **Search:** the box at the top finds any login by the words in its title, username or websites, in any order. A result can be filled only if it's saved for the page you're on, whose host is shown above it; the rest can be copied. Only logins are here: API keys, notes and other items are in the web app.
- **Fill code:** the login's current authenticator code goes into the page's code field. Like a login fill, it is checked against the site in the service worker.
- **Generator:** passwords (8 to 64 characters, chosen character sets) or passphrases (4 to 10 words).
  - Copy one, or fill it as a new password into a sign-up form: the new-password field and its confirmation.
  - **Copy and add a login** copies it and opens the web app's editor, where you paste it. The password never goes in the address. The web app opens locked; if unlocking it takes longer than the minute the clipboard keeps the password, copy it again from the generator's recent list. That list needs an unlocked Relocker, so the button does too.
  - It works while locked. While unlocked, the last ten you copied or filled are listed; they are kept in memory only and forgotten when Relocker locks.
- **Add a login for this site:** opens the web app's editor with only the site's host filled in. The host goes after the `#` of the address, which Chrome never sends, so your server doesn't learn the site. The extension never writes to your vault, so saving happens there.
- **Right-click "Fill with Relocker":** first completes a checked sync, then fills at once when Relocker is unlocked, the page is the top-level page on HTTPS on its default port, its form sends to this website, and exactly one login matches, saved for this exact host. Otherwise, a `domain` match included (the page may be a subdomain someone else runs), it opens the popup, which shows the host.
- **Keyboard shortcut:** Ctrl+Shift+L (Command+Shift+L on a Mac) opens the popup. Change it at `chrome://extensions/shortcuts`.

## Building

```bash
RELOCKER_ORIGIN=https://vault.example.com npm run build --workspace @relocker/extension
```

To avoid typing the address each time, put it on a line of its own in `apps/extension/origin.local`, which git ignores. With neither, the build stops and asks for one. For the local development server, build with `RELOCKER_ORIGIN=http://localhost:8787`. The result is in `dist/`. Its card in `chrome://extensions` shows the version and the commit it was built from, so you can see which build Chrome has loaded.

## Installing and linking

1. Open `chrome://extensions`, turn on Developer mode, choose **Load unpacked** and select `apps/extension/dist`.
2. Copy the extension's ID from that page into `CHROME_EXTENSION_IDS` in `apps/worker/wrangler.local.jsonc` (your copy of `wrangler.jsonc`), and deploy the Worker. The ID of an unpacked extension depends on its folder. To keep it fixed, build with `RELOCKER_EXTENSION_KEY` set to a base64 public key; the manifest then carries it as `key`.
3. Open the extension and choose **Link this browser**. A window shows Relocker's approval page, which needs a current authenticator code. Approve it.
4. Unlock with your Secret Key (the first time only) and master password.

Linking again after the link expires keeps the encrypted copy. **Forget this browser** deletes it; revoke the device under Devices too.

## Tests

```bash
npm test --workspace @relocker/extension
```

- **Default suite:** `test/vault.test.ts` runs the extension's core against the real Worker, in process. It covers linking with PKCE, the first and later unlocks, matching, sync, refusing a replayed copy, a changed site rule before fill, checked offline release, incomplete sync, garbled answers, a password change, expiry, revocation and a forged link response. It also covers the races: overlapping syncs, a lock or a forget landing during an unlock, a sync, a fill or a copy, and what a revocation keeps.
- **Page functions:** `test/page-functions.browser.test.ts` runs the functions the extension injects in Chrome for Testing, against pages with hidden, transparent, off-screen and covered fields, forms that send to another website, a sandboxed page and a page that replaced the checked one. It runs when `CHROME_PATH` is set.
- **Popup:** `test/popup.browser.test.ts` opens the popup in Chrome for Testing with a stand-in for the service worker, to check its layout, search, generator and messages. It runs when `CHROME_PATH` is set.
- **Browser test:** `test/browser.e2e.test.ts` loads the built extension into Chrome for Testing (branded Chrome no longer loads unpacked extensions from the command line), with the back/forward cache on, against a local `wrangler dev` with a fresh database. The steps are in the file's header. It:
  - links through the real approval page and unlocks;
  - fills a login page, a two-factor code and a generated password on a sign-up form, and refuses a fill meant for a page that's since been replaced;
  - meets a form that sends to another website, and checks the popup names it and fills only after a yes;
  - drives the generator and the "Add a login" handoff.

  The right-click menu and the shortcut need real browser UI, so they aren't automated; they use the same checked fill path.
  - It needs a test build: `RELOCKER_ORIGIN=http://localhost:8787 RELOCKER_TEST_HOSTS=http://127.0.0.1:8793 npm run build --workspace @relocker/extension -- --test`. That adds a host permission for the test's own login page, because automation can't click the toolbar button that grants `activeTab`. A test build goes to `test-build/dist`, never `dist/`, and a real build refuses to run while `RELOCKER_TEST_HOSTS` is set. Never load a test build for real.
  - Run it with the screen unlocked: the extension locks itself when the screen locks.
