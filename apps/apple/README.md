# Relocker for iPhone and Mac

The iPhone and Mac apps, and their AutoFill extensions for passwords and passkeys. Each is a linked device like the Chrome extension: it receives only the `logins` and `passkeys` collections, and decrypts them on the device. The design is in [design.md](../../docs/design.md).

Also here: [Relocker OTP](#relocker-otp), a separate offline iPhone app for sign-in codes, including the one Relocker itself asks for.

## Status

- **Checked:**
  - `RelockerKit`'s crypto, sync and passkey code reproduces the shared test vectors byte for byte, and passes its own checks (210 in all, Relocker OTP's, the app model's, the lease approval's and the logo's included), with `relocker-checks`.
  - The Swift client works against the real Worker over HTTP, with the TypeScript web client on the other side ([apple.interop.test.ts](../web/test/apple.interop.test.ts)).
  - All five targets build with Xcode 27.2 for iPhone, the iOS Simulator and the Mac, in Debug and Release, with no warnings, and Xcode's analyzer finds nothing.
  - In the iOS 27.2 Simulator, the signed iPhone app launches to its link screen, opens its App Group container and Keychain group without errors, and the system registers its AutoFill extension.
  - Relocker OTP passes its UI test in the iOS 27.2 Simulator, from a fresh install: add, copy, rename, backup key, export, delete, restore, replace the key, lock and unlock. That simulator's Keychain hands over the key without asking, so the test doesn't show the Face ID prompt for unlocking; the ones for exporting and replacing the key do show.
  - The lease approval screens pass theirs (`scripts/lease-ui-test.sh`), in an app that plays the server and the Mac: enrolling, a request that shows by itself and over an open sheet, approving, declining, a newer request arriving while one is read, and copy and paste.
  - Relocker OTP, installed from Xcode, unlocks with Face ID on an iPhone (iOS 27.3.1). That check found that a real device refuses a Face ID approval obtained separately and then handed to the Keychain (errSecAuthFailed, which the simulator never shows). Both apps now let the Keychain ask for Face ID, Touch ID or the passcode itself.
  - The iPhone app, installed from Xcode on an iPhone 16 Pro Max (iOS 27.2.1), links to the deployed server by scanning the code on the web app's Devices page, unlocks, shows the vault's logins, locks when you switch to another app, and opens again with Face ID (15 December 2026). It made its approval key in the Secure Enclave and approved a pasted request, with one Face ID prompt for the approval (16 December 2026).
- **Not checked yet:** AutoFill on a device, the rest of the iPhone's checks, and linking and unlocking in the Mac app. They need signed builds and the deployed Worker; the list is under [Checks for the first device build](#checks-for-the-first-device-build). Nor has a request come to a real iPhone through the server: see [Approving leases for a Mac](#approving-leases-for-a-mac).

## Layout

- `RelockerKit/`: a Swift package with all of the logic.
  - `RelockerCore`: platform-neutral, on Foundation, CryptoKit and CommonCrypto, plus the Security framework for RSA passkeys. It covers:
    - the key schedule, collection keys and items, ported from `packages/crypto`;
    - JSON written exactly as `JSON.stringify` writes it;
    - TOTP and host matching;
    - the device API, linking with PKCE, and sync with rollback protection;
    - WebAuthn for passkeys.
  - `RelockerApple`:
    - the Keychain (keys behind user presence);
    - the sealed cache;
    - AutoFill credential identities;
    - linking through `ASWebAuthenticationSession`;
    - `RelockerDevice`, which ties them together.
  - `RelockerUI`:
    - the SwiftUI screens both apps share;
    - the AutoFill provider (`RelockerCredentialProviderViewController`), which each extension subclasses.
  - `RelockerLeases`: the lease request and approval format, how both are sealed for the server to carry, and the iPhone's calls for that. The optional Mac service builds from it too.
  - `RelockerLeasesUI`: the iPhone's approval keys, the model behind the approval screens, and the screens. Only the Relocker iPhone app links it.
  - `AuthenticatorCore`: Relocker OTP's accounts, setup links, sealed store and backups. It uses `RelockerCore`'s TOTP and crypto, and nothing that talks to the server.
  - `RelockerChecks` and `relocker-checks`: every check, run with only the Command Line Tools. There's no XCTest target, on purpose: to find tests, XCTest sets up every class in its process, and with AuthenticationServices linked that opens the Contacts database, which can make macOS ask whoever ran the tests for Contacts access.
- `project.yml`: the XcodeGen spec for five targets, and the UI tests'. `Relocker` and `RelockerAutoFill` are for the iPhone; `RelockerMac` and `RelockerMacAutoFill` for the Mac; `RelockerAuthenticator` is Relocker OTP. Choose `Relocker` to run on your iPhone: with `RelockerMac` selected, Xcode calls an iPhone a mismatched platform.
- `LeaseTestHost/` and `LeaseUITests/`: the lease approval screens' UI test, and the app it drives. The app is for the simulator only, and no part of Relocker.
- `Authenticator/`: Relocker OTP's SwiftUI screens, Keychain keys and icon. The icon is there twice, in `AppIcon` and in `Logo`, which the opening and locked screens show. Change both together; a check compares them.
- `iOS/` and `macOS/` contain each target's entry point and app icon. Both icons are the web app's gear and keyhole (`apps/web/public/relocker.svg`), drawn by the same code as the logo inside the app. To draw them again, run `swift run relocker-checks render-icons --apps ..` from `RelockerKit`. It writes the Mac's ten sizes and the iPhone's single 1024-pixel icon, which has no alpha channel because iOS rounds the corners itself.
- `Config/Relocker.xcconfig`: the bundle ID prefix, the server, the App Group and the Keychain group, with placeholder values. `Local.xcconfig` (ignored by git) holds your own: your team, your prefix and your server's domain.

### Which build is on a device

Each app shows its version, the commit it was built from and when: on the iPhone under **Settings**, on the Mac under **Settings > About**, and in Relocker OTP under **Backups**. `0.1.0 (2150339)` is version 0.1.0 at commit `2150339`; `with changes` means files were changed since that commit. Compare the commit with `git log -1`. The web app's Settings page and the extension's card in `chrome://extensions` show theirs too. The schemes run `scripts/stamp-build.sh` before every build, so it's never left over from an earlier one.

Each app has a version number of its own, at the top of `project.yml`; the web app, the extension and the server have theirs in their own `package.json`. Raise only the number of the one that changed. The commit is what they have in common: the whole of Relocker is one repository.

## How it keeps your vault

- **Unlocking:**
  - **First unlock after linking:** the master password and Secret Key open the logins and passkeys keys once. Neither is stored, and the form is emptied before it closes, so the system has no password to offer to save.
  - **The master password's bytes:** standard NFKD (ICU's, as JavaScript's `normalize` uses), then UTF-8. Foundation's own decomposition skips a reordering step, so a password the web app accepted could fail here.
  - **The keys:** they go into the data protection Keychain, in the group the app and its extension share. They're readable only after Face ID, Touch ID, the passcode or Mac password, or an Apple Watch, only on this device, and only while a passcode is set.
  - **Every later unlock** is that one system prompt. While it's up, the app or AutoFill asks the server whether this device is still linked; a device revoked on the web wipes itself and opens nothing. With no answer within five seconds (offline, or outside the vault's network), it opens from its copy.
- **The cache:**
  - It holds the ciphertext, the per-item version marks, the sync cursor and the pinned key check values.
  - It is sealed with AES-GCM under a key derived from the logins key and a random value of this device's own, kept in the Keychain. Without unlocking, it can't be read, and a copy from the owner's other device doesn't open here.
  - Each save raises a generation number that is also kept in the Keychain, out of reach of whatever can change the app's files. An older copy put back in its place is refused, and a deleted copy is noticed; either way the app warns and fetches the vault again with the Keychain's trusted item versions, including deletion marks. The generation is updated in place, a save whose generation can't be recorded fails, and one that can't be read counts as a problem, never as "none". The app and AutoFill extension serialize writes through a shared file lock and reject a save whose item versions are older than the Keychain's.
  - On iPhone it also has complete file protection. It is left out of backups, since it opens only on this device.
- **Syncing:**
  - Sync refuses older copies of an item, a cursor that goes backwards, and a server that describes keys this device didn't pin.
  - It also bounds what one answer can do. An item's version mark moves only for a row that decrypts at that version, and a delete far beyond the version held moves it by one. A cursor beyond any real server's is refused; a cursor that goes backwards is reported, then everything is fetched again (the marks still refuse every older copy), so a too-high cursor can't stick. One sync reads at most 1,000 pages, and a page that says there's more must move on.
  - A revoked device deletes its keys, its link and its copy. What is to go is noted first, where the app and its extension both see it: if a deletion is refused or cut short, nothing that is left is used, the owner is told, and each later opening tries again. The device can't be linked again until it has finished. A removal the server announces just as the iPhone locks, when the Keychain can't be read, is noted too: that link isn't used again, and is wiped at the next opening. It keeps only what lets it refuse replayed data: the pinned check values, the cursor and each item's version, in the Keychain. Linked again to the same vault, it carries on from them (the old check values stay the pins, and a server whose position ends below the old cursor is reported); linked to another vault, it starts afresh. **Forget this device** deletes those too, and wins over a sync or first unlock still under way.
  - An expired link keeps the cache. AutoFill can offer that copy only if it was fully verified within the last seven days, and asks before using it for one request; link again to receive changes.
- **AutoFill:**
  - It never fills without you: requests that skip the interface are declined, so the keys stay behind the system prompt.
  - Before releasing a password or passkey online, AutoFill fetches all pending changes and checks the keyset, item versions and cursor. A partial or inconsistent sync blocks the fill and does not renew the verified-copy timestamp. If the server cannot answer within five seconds, returns a server failure, or the link has lapsed, AutoFill offers a copy verified within seven days only after **Use saved copy once**. An answer that can't be trusted withdraws that offer and closes the open copy, so the next try starts with Face ID. Registration still requires the server. An offline copy can contain permissions changed since its last sync; revocation cannot erase a device kept offline.
  - Password QuickType suggestions are disabled. A direct password identity request does not identify the requesting page, so Relocker refuses it even if an older build published that identity. On the next unlock or sync, the system identity store is replaced with passkey identities only. Those identities contain a passkey's site and account name, never a key.
  - Passwords are available from Relocker's manual AutoFill list. It requires a valid requesting service host, including for a searched login saved for another site. Without one, no password can be released. A login saved for another site needs a confirmation.
  - A web page on plain HTTP or a non-default HTTPS port requires a confirmation before every password fill; a custom port can serve another application.
  - A native app has no page address: iOS gives only the domains the app is associated with. The panel says that an app is asking, and names each of its websites that brings up a login, without a confirmation. iOS passes on only a domain whose own file, fetched over HTTPS, lists the app. Checked in the iOS 27.2 Simulator: of two domains an app claimed, the one that didn't list it was left out, and with no other the list was empty, so nothing could be filled. iOS doesn't say how an app talks to its server.
  - Relocker checks a bundled Public Suffix List, including private hosting domains, plus known shared hosts omitted from that list; broad rules on such hosts are suppressed.
  - A passkey identity the system picks is checked again against the current vault: it must still be live with the same site and credential.
  - **Saving passwords (iPhone, iOS 26.2 or later):**
    - After you type a new password on a site or in an app and tap Save on iOS's own question, Relocker opens, asks for Face ID, and shows what it will save and where. Nothing is saved until you tap **Save Login** or **Update Password**. The same goes for a strong password that iOS suggests. The Mac has no such request.
    - It offers to update a login only if that login is for the site and its username is the same, or missing on one side. An update changes the password and keeps the rest: codes, notes, websites and anything a newer version added. It replaces the old password, which isn't kept.
    - It needs the server. Offline nothing is saved or queued: the sheet says so, and can show you the password to write down. A login that changed elsewhere in the meantime is never overwritten, and a try whose answer was lost is looked up before it is tried again, so it isn't saved twice.
    - It never saves Relocker's own master password: requests from the vault's address or from Relocker's own apps end with nothing saved. Saved as a login, it would reach every device that syncs logins, Chrome included.
    - An app that names no website chooses its own name, so its password can only become a new login, with no website. The sheet shows its App ID beside the name.
    - iOS asks twice about a strong password: when it's filled, and once the form is sent. A keyed digest of the last one saved stays in the extension's memory for up to five minutes, so the second time needs no Face ID.
  - An open AutoFill panel locks itself after 15 minutes, when the Mac's screen locks, and on iPhone when the app it's filling for leaves the screen.
- **Passkeys:**
  - They have "none" attestation and an all-zero AAGUID, and are flagged as synced.
  - **Key type:** ES384 (P-384) where the site accepts it, and RS256 (RSA, 3072 bits) otherwise. Most sites accept ES256 and RS256, so most new passkeys are RSA. No ES256 (P-256) passkey is made: a site that accepts nothing else gets none. A passkey's details show its key type, and say how to replace an ES256 one made before.
  - An existing passkey keeps the key it was made with. To move one to a stronger type, create a new passkey at the site and delete the old one.
  - A new passkey is saved to your vault before the site is told it exists, so a site can never register a passkey the vault doesn't have.
- **Linking:** an OAuth code with PKCE, approved in the web app with a current authenticator code. It comes back through a claimed HTTPS callback, which the Worker's `/.well-known/apple-app-site-association` lists. A scanned link code that isn't well-formed is refused, never a crash.
- **On the screen:**
  - On iPhone, a cover hides the app whenever it isn't in front (the app switcher, system prompts) and while the screen is recorded or mirrored, in a window above sheets. Opening the app keeps the same picture up until Face ID is answered and the app is in front: no locked page in between, unless Face ID is cancelled or fails.
  - Both iPhone apps refuse other companies' keyboards: the Secret Key, a site's setup key and the Authenticator's backup key are typed in plain fields, which those keyboards could otherwise read.
  - Copied passwords stay on the device (no Universal Clipboard) and go after a minute. Lock clears one sooner if the clipboard still holds it, and so does quitting the Mac app.
  - Messages from the server are never shown as written: the app uses its own words for each error code.

## Checks

```bash
apps/apple/scripts/check.sh
```

With only the Command Line Tools it builds `RelockerKit`, runs its checks and type-checks the Mac entry points. With Xcode selected (by `xcode-select`, or `DEVELOPER_DIR=/path/to/Xcode.app/Contents/Developer` for a copy that isn't), it also builds every target unsigned, into `apps/apple/DerivedData`.

The interop test runs the Swift client against the real Worker. Run it from the top of the repository, after `check.sh`; without a full path to that program, the test is skipped:

```bash
RELOCKER_CHECKS_BIN="$PWD/apps/apple/RelockerKit/.build/debug/relocker-checks" npm test --workspace @relocker/web
```

To look at the Mac app's screens without a signed build, draw them into PNGs, in light and dark, from a sample vault on the checks' in-memory device. No window appears, and nothing touches the Keychain or the clipboard. From `RelockerKit`:

```bash
swift run relocker-checks render-ui --out /tmp/relocker-screens
```

`RelockerKit/.build` and `DerivedData` can be deleted whenever you like.

## Building with Xcode

You need:
- **Xcode 26.2 or later,** and an iPhone on iOS 17.4 or later, or a Mac on macOS 14.4 or later. Saving passwords needs iOS 26.2, and approving leases iOS 26.
- **A paid Apple Developer membership** for the vault apps: a free account can't sign the associated domain they link through. Relocker OTP builds with a free one, and then stops opening after a week.
- **Developer Mode** turned on on the iPhone, under **Settings > Privacy & Security**.

1. Install Xcode and `xcodegen` (`brew install xcodegen`). The iOS Simulator is a separate download: `xcodebuild -downloadPlatform iOS`.
2. Copy `Config/Local.xcconfig.example` to `Config/Local.xcconfig`, set `DEVELOPMENT_TEAM` to your team ID (ten letters and digits, under **Membership details** on developer.apple.com), set `RELOCKER_BUNDLE_PREFIX` to a reverse-DNS name you own, and set `RELOCKER_DOMAIN` to your server's domain. Bundle IDs are permanent once registered.
3. From `apps/apple`, run `xcodegen generate` and open `Relocker.xcodeproj`. Automatic signing registers the App IDs, the iPhone's App Group and the associated domain. The Mac's App Group begins with your team ID (`TEAMID.PREFIX`), which macOS allows without registering it.
4. Run `scripts/check.sh` from `apps/apple`: it runs `RelockerKit`'s checks and builds every target unsigned.
5. Put the two app IDs (`TEAMID.PREFIX` and `TEAMID.PREFIX.mac`) in the Worker's `APPLE_APP_IDS`, and deploy it, so the association file lists them.
6. Build and run the `Relocker` scheme on your iPhone and the `RelockerMac` scheme on your Mac. In the simulator, run a signed build too: an unsigned one, like the builds `check.sh` makes, carries no entitlements, so the Keychain answers -34018 and the App Group is refused. Link, then unlock once with your master password and Secret Key.
7. Turn on Relocker under AutoFill & Passwords in Settings (iPhone) or System Settings (Mac).

## The Mac app

The vault window has three columns:
- **The sidebar:** the vault's groups (All Items, Favorites, Logins, Passkeys, Codes), and when it last synced.
- **The list:** the group's items, A to Z.
- **The details:** the chosen item, with a Copy button for each field.

The app only reads your vault. **Edit in Relocker on the web** opens the web app.

After the first unlock, a **Set up this Mac** card sits above the list. It ticks Linked and Unlocked, ticks Turn on AutoFill once AutoFill is on, and suggests a first sign-in in Safari. It stays until you close it, and comes back if you forget this Mac and link it again.

| Keys | What they do |
|---|---|
| ⌘F | Search |
| ⌘1 to ⌘5 | Choose a group in the sidebar |
| ↑ and ↓ | Move through the list |
| ⇧⌘C | Copy the password |
| ⌥⌘C | Copy the username |
| ⌃⌘C | Copy the code |
| ⌘O | Open the website |
| ⌘R | Sync now |
| ⌃⌘L | Lock |
| ⌘, | Settings |

A copied value stays on this Mac, and the clipboard clears it after a minute. The window counts the minute down.

**Settings** (Relocker → Settings…) has three tabs:
- **General:** whether AutoFill is on, with a button to the right System Settings pane when it isn't, and how Relocker locks.
- **Account:** the server, the last sync, Sync Now, and Forget this device.
- **About:** the version, and a link to the web app.

While Relocker is locked, the Settings window shows only an Unlock button.

## Checks for the first device build

- Linking returns to the app through the claimed callback, on both devices.
- On the iPhone, **Scan a code from your computer** links from the QR code on the web app's Devices page, with no sign-in on the phone. With the Secret Key included, the first unlock asks only for the master password; the scanned key is kept in memory until then, for at most ten minutes. **Scan it from your Emergency Kit** reads the kit's Secret Key QR code. A server with `SCAN_LINKING` set to `off` shows no link codes; **Sign in on this iPhone instead** still links.
- Face ID, Touch ID, the passcode and an Apple Watch each unlock the keys, with one prompt, in the app and in AutoFill.
- Relocker's manual AutoFill list offers matching logins in Safari and in apps, with no HTTPS warning on ordinary sites or in apps, and declines when it would need to fill without you. Confirm that a missing or malformed requesting service identifier cannot fill a searched password.
- On iOS 26.2 or later, a password typed on a sign-up page is saved after Face ID and appears in the web app. A changed one updates its login and keeps the login's codes. Signing in with a login Relocker filled doesn't ask to save it. A strong password from iOS asks for Face ID once, not again when the form is sent. An app's password shows the app's name and App ID. (The simulator has shown iOS's side of all these, with a stand-in vault; Face ID needs a real iPhone.)
- Saving the master password from the web vault's sign-in page, in Safari on the iPhone, saves nothing.
- A passkey created on a site reaches the vault (it appears in the web app) and signs in again from the other device.
- Locking: on iPhone, the app locks when it goes to the background; on the Mac, when the screen locks (with or without a window open), after 15 idle minutes, or with Control-Command-L. Face ID offers itself on opening the app and on coming back to it, never right after Lock, and a lock during a sync stays locked when the sync finishes.
- Revoking the device on the web wipes it, while it's online: at the next unlock in the app or in AutoFill (nothing is filled), when the locked app comes to the front, or at its next sync. Linked again, a login whose password changed in between shows the new one.
- **Before enabling password QuickType in a future build:** prove on signed devices how iOS matches a `domain` identity for `team.example.com` when visiting `other.example.com`, and whether a direct credential request exposes the actual page host. Password QuickType stays disabled without that evidence. Check too what an app's own web view sends to the manual list: a page address, or the app's domains.
- On iPhone, the app switcher shows the cover, never items or a typed Secret Key, including with a sheet open. The cover doesn't hide the sign-in sheet while linking, or the Face ID prompt.
- No "Save Password?" offer follows the first unlock, on iPhone or Mac.
- A third-party keyboard isn't offered in either app (install one, with Full Access, to check).
- On the Mac, a copied password doesn't reach the owner's iPhone through Universal Clipboard, and is gone after Lock and after quitting. An open AutoFill panel locks when the screen locks.

## Approving leases for a Mac

The iPhone's side of [Approving from your iPhone](../../docs/ssh-and-agent-credentials.md#approving-from-your-iphone), under **Approve Leases for a Mac** in the iPhone app's settings. It is optional: nothing is made until you tap Set Up. Its format code is a module of its own (`RelockerLeases`), its screens are another (`RelockerLeasesUI`), and only the iPhone app links them, not its AutoFill extension and not the Mac app. The Mac's side (`relocker phone add`, `relocker lease renew`, `relocker lease wait` and `relocker lease approve`) belongs to the Mac service.

Your server carries the request and the answer, sealed so that it can read neither. It has to be up to date, with `MAC_SERVICE` on. Copy and paste works without it.

- **The key:** **Set Up** makes an ML-DSA-87 key in the Secure Enclave, which needs iOS 26 or later. It never leaves the iPhone and signs only after Face ID, with the faces enrolled when it was made: once a face is added it no longer signs, and it doesn't move to a new iPhone. The Keychain has no item type for such a key, so the app keeps the Secure Enclave's handle for it as a Keychain password that stays on the device. The key itself asks for Face ID as it signs; the app never asks beforehand. It is kept in a Keychain group of the app's own, which the AutoFill extension can't open, and has nothing to do with the keys that open the vault. The simulator has no Secure Enclave, so there, and only there, it is a software key that asks for nothing.
- **The second key:** Set Up also makes an ML-KEM-1024 key, in software, kept in the same Keychain item. The Mac seals requests to it. It asks for nothing and approves nothing. A key set up before 16 December 2026 gets one the next time the app opens; the Mac has to enroll this iPhone again to use it.
- **Enrolling:** the app leaves both public keys at your server for 10 minutes and shows their fingerprint, 20 letters and digits. Run `relocker phone add` on the Mac and type it. The Mac refuses keys that don't have that fingerprint, which is what stops a server from putting its own in.
- **A request shows by itself:** once there is a key, the app asks the server whenever it comes to the front, every 3 seconds for two minutes, and for as long as a request is on the screen. An iPhone with no approval key asks nothing. The request has a window of its own, over any open sheet, and shows whether or not the vault is unlocked, once the vault's own Face ID prompt is answered. There is no notification: open the app.
- **Reading and approving:** the app shows everything in the request. Whatever the last lease this key approved didn't have comes first and is marked: a repository, a server (told apart by its host key, the account the agent signs in as and the agent's key, not by its name), a longer run. Each server shows as `account@name`, with both fingerprints. A request from a Mac running an older Relocker, which names no account, is refused with a note to update the Mac. A renewal of the same lease says so in one line. **Approve with Face ID** signs exactly the request that was read and shown, and sends the approval to the Mac. **Decline** sends a no, with no Face ID. The server can't tell the two apart. What the Mac made of it is then shown as the server's word, since nothing proves it.
- **The request on the screen never changes.** If a newer one arrives, the app says so and turns Approve off, and you open the new one yourself. One that ran out, or was answered elsewhere, can't be approved either.
- **Leaving the app** while Face ID is up approves nothing. Once Face ID has said yes, the approval is still sent. One that can't be sent is kept on the screen to send again, with no second Face ID.
- **Copy and paste:** under **Copy and Paste Instead**. The Mac prints a request as one line (`relocker lease renew --paste`), the app gives the approval as another, for `relocker lease approve`. Enrolling works the same way, with the key as a line for `relocker phone add`. The key's line is about 3,500 characters long and an approval about 6,200, so the screen shows the start and end of each.
- **An old request:** one made more than 10 minutes ago can still be approved, with a warning. The Mac decides whether it's too late, since the iPhone's clock may be the wrong one.
- **What it remembers:** the last request approved, in the Keychain beside the key, on this iPhone only. An approval is handed out only once its request is saved there. A new key starts with nothing approved, so its first request shows everything as new.
- **It ends with the link:** the key's record names the link to your vault it was made under. Once that link is gone or replaced, the key is blocked and deleted: at launch, whenever the app comes to the front, and before each use. That holds when the AutoFill extension was the one to learn of the removal, with the app not running. Linking the iPhone again means setting this up again.
- **The Mac has to be told separately:** it trusts the enrolled key until `relocker phone rm`. Do that first for a lost iPhone, which may never hear that it was unlinked.
- **Removing the key:** **Remove Key** deletes it, after asking. Leases then can't be approved from this iPhone until it's set up and enrolled again at the Mac.

`scripts/lease-ui-test.sh` runs the screens' UI test in a simulator. A test can't link to a real vault, and Relocker has no switch for testing, so it drives a small app of its own (`LeaseTestHost`) that shows the same screens and plays the server and the Mac in memory.

### Checks on a real iPhone

The simulator can't show these, because its key is software and asks for no Face ID. Done on 16 December 2026: Set Up makes the key with no prompt, and approving a pasted request raises one Face ID prompt.

- **Enrolling through the server:** `relocker phone add` accepts the fingerprint on the screen, and refuses one typed wrong.
- **A request shows by itself** after `relocker lease renew`, over the open vault and over a cancelled Face ID, and the lease starts within seconds of approving. Time the round trip over a mobile network.
- **The request stays in view** under the approval's Face ID prompt. The app switcher shows the cover, or at most the request, and never the vault.
- **Going straight back to another app** after Face ID still gets the approval to the Mac.
- **Cancelling Face ID,** and a face that doesn't match, each say so and approve nothing. The messages are written for the error codes the system is expected to give; note the codes it really gives.
- **No passcode fallback** for this key: after Face ID fails, iOS doesn't offer the passcode.
- **After a face is added** in Settings, the key no longer signs, and the message says to remove it and set up again. Note the error code.
- **With the passcode turned off,** or with no face enrolled, **Set Up** says why it can't make the key.
- **Copy and paste:** the key line and an approval survive the trip to the Mac whole, by Universal Clipboard, AirDrop and a chat, and the Paste button reads a request with no permission prompt.

## Not in this version

- Editing items in the iPhone or Mac app, including adding a scanned authenticator code. AutoFill is the only part that writes to your vault: it creates passkeys, and on iPhone it saves new passwords and updates changed ones.
- iPad-specific layouts: it runs as an iPhone app.
- The Mac service for SSH and GitHub credentials ([its design](../../docs/ssh-and-agent-credentials.md)). It is a separate device and program.

## Relocker OTP

A separate iPhone app for time-based sign-in codes (TOTP), the one Relocker itself asks for included. It has its own bundle ID (`PREFIX.authenticator`) and its own Keychain group, shares nothing with Relocker, and makes no network requests.

- **Why it's a separate app:**
  - **Out of the vault:** the code that guards your vault can't be an item in it. You would need the vault open to sign in to it, and every device that syncs the item would hold the code.
  - **Out of the Relocker app:** Relocker for iPhone receives only the `logins` and `passkeys` collections, and it sees your master password and Secret Key once, at the first unlock. The code is what it lacks to sign in as the web app does. So a compromised Relocker app is capped at logins and passkeys. One app can't keep a part of itself apart like that; two apps can.
  - **Not a second device:** both apps are on the same iPhone, behind the same Face ID and passcode, and a lost or stolen phone takes both. What the separation guards against is a fault in the Relocker app.
  - **Any authenticator app works:** Relocker asks for a standard code (SHA-1, 6 digits, 30 seconds). Relocker OTP is the one that comes with it, not a requirement. To keep the code on a second device, use an authenticator on one.

- **Adding accounts:** scan a site's setup QR code, paste its `otpauth://` link, or type its setup key. SHA-1, SHA-256 and SHA-512, 6 to 8 digits and periods from 10 to 300 seconds are kept as the site sets them. Counter-based (HOTP) codes and other apps' export QR codes are refused. An account is saved the moment it's scanned or typed, before its code is shown: a site accepts the code straight away, so an account that was only previewed would be lost. Its names can still be changed on the next screen.
- **Using codes:** tap an account to copy its code. The copy stays on this iPhone (no Universal Clipboard) and expires after a minute. **Lock** also clears it.
- **Groups:** sort the accounts into groups, and switch between them at the top of the list. **Personal** and **Work** are there to start with; the folder button adds, renames, fills and deletes groups. An account is in one group or in none, and **All** shows every account.
  - **New accounts** go in the group that's showing. Change an account's group by swiping it and choosing **Edit**, or by holding it and choosing **Move to Group**.
  - **Searching** looks in every group.
  - **Not a lock:** groups only sort the list. They're all in one file, and one Face ID opens them all.
  - **In backups:** a backup holds each account's group, but not a group with no accounts. Restoring makes any group that's missing. An account that's already on the phone stays in the group it's in. Backups made before there were groups still open.
- **Typing keys:** other companies' keyboards are refused throughout the app, so a site's setup key and the backup key are only ever typed on Apple's.
- **Storage:** one file, sealed with AES-256-GCM under a random key. The key is in the Keychain behind Face ID or the passcode, on this iPhone only, and only while it has a passcode. The file is excluded from iCloud and device backups.
- **Locking:** the app locks when it goes to the background, and covers the codes in the app switcher and while the screen is recorded or mirrored. The cover is a window of its own, so it also covers the sheets that show the backup key and a new account's code. Face ID offers itself on opening and on coming back, never right after **Lock**. The cover's picture stays up until it's answered: the locked screen shows only if Face ID is cancelled or fails, or after **Lock**.
- **Backups:** the only way to move the accounts to a new iPhone.
  - **Backup key:** under **Backups**, create a backup key (`RLAB-` and 58 characters, with a checksum). Print it or write it down, then type it back to confirm. It's kept inside the sealed file, and showing or replacing it asks for Face ID again. Don't store it in Relocker, since you'd need these codes to sign in there.
  - **Exporting:** **Export Encrypted Backup** asks for Face ID, then writes a `.rlauth` file, named with the date and time, (AES-256-GCM; the names are encrypted too) wherever you choose: iCloud Drive, a USB drive or your Mac. Export again after adding accounts; the list shows a reminder until you do.
  - **Restoring:** **Restore from a Backup** opens a file with its key, shows what's in it and adds only the accounts that aren't already there. On a new iPhone, the backup's key becomes the app's key, so your written copy keeps working.
- **If the passcode is turned off:** iOS erases the key, and the accounts can't be opened. **Start Over** renames the old file (it's never deleted) and starts empty; restore from your latest backup.
- **If the accounts file can't be read:** the app stays locked and says so. It never treats a file it couldn't read as "no accounts", which would let the next change overwrite it.
- **Builds from Xcode expire:** a build installed from Xcode stops opening when its provisioning profile expires. That's a year with a paid developer account, a week without one. **Backups** shows the date, and the list warns 30 days ahead. Install a fresh build over the old one; the accounts stay.
  - **Relocker too:** it expires the same way. Installed together, the two apps stop opening together: AutoFill and your sign-in codes go on the same day. Renew both before the date.
- **If the phone is lost:** the codes go with it, Relocker's own included.
  - **Recover first, then revoke:** revoking the phone on the web app's Devices page needs a fresh code. So replace the authenticator through [recovery](../../docs/design.md#rotating-totp-and-break-glass) first, with your master password, your Secret Key and control of the server. Recovery signs you in, and the phone can be revoked straight away.
  - **Restoring a backup comes later:** it needs Relocker OTP on another iPhone, which means a new build from Xcode.
  - **Recovery starts from the host:** keep the host account's password and second factor (the Cloudflare account) where you can reach them without Relocker and without this phone.

To run it, build the `RelockerAuthenticator` scheme. As with Relocker, a simulator build must be signed, or the Keychain refuses it. The simulator has no camera, so add accounts there by pasting a link or typing a key. In Xcode 27 the simulator's window is in **DeviceHub**, inside Xcode.app (Contents/Applications).

`scripts/authenticator-ui-test.sh` runs its UI test in a simulator from a fresh install. The test adds an account by its setup key, checks the cover is up over that sheet in the app switcher, and checks the account survives leaving the app before Done, then checks its code. It copies the code and renames the account. It puts the account in a group, moves it to a new one, and deletes that group. It makes and confirms a backup key. Then it exports a backup through the file picker, deletes the account, restores it into its group from that file, replaces the backup key, locks, and unlocks with the button. A test can't answer Face ID, so the script enrolls the simulator's Face ID and answers each prompt with a matching face. It holds those answers back while the test checks that exporting and replacing the key wait for one.

### Checks for the first device build

- Opening the app, cold and from another app: its icon, then Face ID, then the accounts, with no locked screen in between. Checked only in the simulator, with a copy of the app changed to ask for Face ID.
- Scanning a real site's QR code, and the code it shows being accepted by that site.
- The passcode fallback, and cancelling, at launch and after coming back from another app. Face ID unlocking is done.
- Export to iCloud Drive and restore on a second iPhone, or on the same one after deleting and reinstalling the app.
- A third-party keyboard isn't offered for the setup key or the backup key.
- The build's expiry date appears under **Backups**.
