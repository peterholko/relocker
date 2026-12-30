<div align="center">

<img src="docs/assets/relocker-banner.svg" alt="Relocker" width="900">

### A password vault you host yourself, on a server that can't read it.

Your passwords are encrypted on your own devices and synced through your own server.<br>
The server stores encrypted vault data, a sign-in verifier, and an encrypted authenticator seed.

![End-to-end encrypted](docs/assets/badges/encryption.svg)
![Runs on Cloudflare Workers](docs/assets/badges/server.svg)
![Web, Chrome, iOS and macOS](docs/assets/badges/clients.svg)
![No third-party crypto libraries](docs/assets/badges/crypto.svg)
![Early and unaudited](docs/assets/badges/status.svg)
[![MIT license](docs/assets/badges/license.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [What's in the box](#whats-in-the-box) · [Quick start](#quick-start) · [Security](#security) · [FAQ](#faq) · [Docs](#documentation)

<br>

<img src="docs/assets/web-vault.png" alt="The Relocker web vault, showing a list of logins and one login's username, hidden password and live one-time code" width="900">

</div>

---

Relocker is a password manager for one person. You run the server yourself, in your own Cloudflare account: a Worker with a D1 database, which fits in Cloudflare's free plan. Item keys are derived on your devices from your master password and a Secret Key. A passive copy of the database or server logs cannot open an item. A compromised host can serve altered web code and capture secrets when you next use the web app; see [Security](#security).

It comes with a web app, a Chrome extension, iPhone and Mac apps with AutoFill, and a separate offline authenticator app for sign-in codes.

> [!WARNING]
> Relocker is an early personal project with no independent security audit. Use test data until the [open checks](SECURITY.md#before-you-trust-it-with-real-secrets) and an external assessment are complete. Read the [threat model](docs/design.md#threat-model) before trusting it with passwords.

## Features

- **Client-side encryption.** Titles, websites, usernames, notes and item secrets are encrypted before they leave your device.
- **Three things to sign in.** A master password, a Secret Key from your printed Emergency Kit, and a code from your authenticator. A stolen database alone cannot verify password guesses without your Secret Key.
- **Everything in one vault.** Logins with their one-time codes, passkeys, API keys and certificates with their expiry dates, and secure notes.
- **Fills where you sign in.** A click in Chrome, or AutoFill on iPhone and Mac. Chrome fills only a login saved for the site you're on. On iPhone and Mac, one saved for another site takes a search and a confirmation. On iPhone, iOS can hand Relocker a new or changed password to save.
- **Each device gets only what it needs.** Chrome receives the key for logins and nothing else, so it can't open your API keys or passkeys.
- **Devices you approve.** Every device is linked through an approval that needs a fresh authenticator code. An iPhone links by scanning a one-time QR code.
- **Backups you can check.** Download an encrypted backup, verify that it opens, and restore it onto an empty server. An unencrypted export is there if you ever want to leave.
- **A record of what happened.** Sign-ins, new devices, exports and item changes are listed in an activity log.
- **Kept to your network, if you like.** One setting makes the server refuse every address but your own. Away from home, the apps can fill from the copy they hold for up to seven days after their last full sync, and ask each time.
- **Nothing extra.** No email, no analytics, no third-party crypto libraries: WebCrypto in TypeScript, and Apple's own CryptoKit, CommonCrypto and Security frameworks in Swift.

## How it works

![Your device derives separate sign-in and unlock keys. The server runs on Cloudflare Workers, checks the sign-in key and one-time code, and syncs encrypted items with Cloudflare D1. The unlock key stays on your device.](docs/assets/key-flow.svg)

1. **On your device**, Relocker stretches your master password with PBKDF2 and combines it with your Secret Key using HKDF. It derives two separate keys. One unlocks the vault and the other signs you in.
2. **On Cloudflare**, a Worker checks your sign-in key and one-time code, then returns encrypted items and wrapped collection keys from D1. D1 also stores a hash of the sign-in key, an authenticator seed encrypted with the Worker's key, and device and activity metadata.
3. **Back on your device**, the unlock key opens a key for each collection, and each item is sealed under its own key with AES-256-GCM. The item's ID and version are bound into the encryption, so one item's ciphertext can't be passed off as another's, or as a different version.

The full design, including every format and label, is in [docs/design.md](docs/design.md).

## What's in the box

| Piece | What it does | Where |
| --- | --- | --- |
| **Web app** | The whole vault: every item type, the generator, devices, backups and the activity log | [`apps/web`](apps/web) |
| **Server** | Stores and syncs ciphertext, checks sign-in, links devices, and serves the web app. A Cloudflare Worker with a D1 database | [`apps/worker`](apps/worker/README.md) |
| **Chrome extension** | Fills logins and one-time codes on a click. Manifest V3, with no always-on content script | [`apps/extension`](apps/extension/README.md) |
| **iPhone and Mac apps** | AutoFill for passwords and passkeys, unlocked with Face ID, Touch ID or your passcode, or an Apple Watch on the Mac. New passkeys use ES384 or RSA keys, so a site that accepts only ES256 can't use one | [`apps/apple`](apps/apple/README.md) |
| **Relocker OTP** | An offline iPhone app for sign-in codes, with encrypted backups. It keeps the code that guards your vault out of the vault and out of the Relocker app. Any authenticator app works in its place | [`apps/apple`](apps/apple/README.md#relocker-otp) |
| **Mac service** *(experimental, opt-in)* | Not for keys you rely on yet: it has [known problems](SECURITY.md#known-problems-in-the-mac-service). An SSH agent and short-lived GitHub token service for AI coding agents; disabled on servers unless `MAC_SERVICE=on` | [`apps/service`](apps/service/README.md) |
| **Crypto core** | One implementation in TypeScript and one in Swift, held to the same test vectors byte for byte | [`packages/crypto`](packages/crypto) |

## Quick start

You need [Node.js](https://nodejs.org) 26.15.1 or later (Node 26 LTS, recommended), or Node 24 from 24.24.0. Earlier Node 26 releases have a critical flaw in `JSON.parse` ([CVE-2026-143945](https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability)).

### Try it locally

```bash
git clone https://github.com/peterholko/relocker.git
cd relocker
npm install
RELOCKER_ORIGIN=http://localhost:8787 npm run build
```

Then give the server a key and a one-time setup token, make a local database, and start it. Skip the second line if you already have a `.dev.vars`: a new key can't open the authenticator of a vault made with the old one.

```bash
cd apps/worker
(umask 077; node -e 'const r = require("crypto").randomBytes; console.log(`SERVER_KEY_B64=${r(32).toString("base64")}\nSETUP_TOKEN=${r(24).toString("base64url")}`)' > .dev.vars)
npm run d1:migrate:local
npm run dev
```

Open http://localhost:8787 and create a vault with the `SETUP_TOKEN` in `apps/worker/.dev.vars`. Everything runs on your machine, in Cloudflare's own local runtime; no Cloudflare account is needed.

### Host your own

It runs in a Cloudflare account you own: a Worker for the server, a D1 database for the vault, and HTTPS from Cloudflare. It fits the free plan. You also need a domain in that account. [Deploying](apps/worker/README.md#deploying) has the steps.

Then open your domain, create the vault, and print your Emergency Kit. The [extension](apps/extension/README.md) and the [Apple apps](apps/apple/README.md) are built from source and pointed at your server.

## Security

| The server stores | The server never sees |
| --- | --- |
| Ciphertext, one row per item | Your master password or Secret Key |
| A hash of your sign-in key | Any key that opens an item |
| Your authenticator seed, encrypted under a server key | Titles, websites, usernames or notes |
| How many items each collection holds, their rough sizes and timestamps | What any item contains |
| Your devices and browsers, and a log of sign-ins and of when items were used or changed | |

What that means in practice:

- **A stolen database** gives an attacker ciphertext. Without the Secret Key they can't begin to guess the master password.
- **A compromised server** could serve a tampered web app and capture your master password the next time you sign in on the web. That is true of every web-based vault. The extension and the Apple apps don't load code from the server, and they notice replayed or rolled-back data, so use them day to day.
- **Nobody can reset your master password.** There is no server-side recovery. Your Emergency Kit is the recovery plan.
- **Don't let your browser save your master password.** The sign-in fields ask it not to, but browsers may offer anyway. Decline, so the master password never sits in the browser profile beside a remembered Secret Key.

The [threat model](docs/design.md#threat-model) lists what each kind of compromise gives an attacker. To report a vulnerability, see [SECURITY.md](SECURITY.md) or open a private security advisory on GitHub.

## FAQ

<details>
<summary><strong>What happens if I forget my master password?</strong></summary>

The vault can't be opened. Nothing on the server can decrypt it, by design. Write the master password on your printed Emergency Kit, or keep it somewhere equally safe.

</details>

<details>
<summary><strong>What if I lose my phone or my authenticator?</strong></summary>

You can replace a lost authenticator with your master password, your Secret Key and proof that you control the server: the Cloudflare account it runs in. The steps are in the [design](docs/design.md#rotating-totp-and-break-glass).

If the lost phone held your authenticator, do that first. Revoking a device needs a fresh code, and the code was on the phone. Once the authenticator is replaced, revoke the phone on the web app's Devices page.

Recovery starts from the host, so keep the host account's password and second factor where you can reach them without Relocker and without your phone. Otherwise recovery depends on the things you just lost.

</details>

<details>
<summary><strong>Why is Relocker OTP a separate app?</strong></summary>

The code that guards your vault can't be kept in the vault: you would need the vault open to sign in to it. It is kept out of the Relocker app too. The iPhone app receives only your logins and passkeys, but it sees your master password and Secret Key when you first unlock it. The code is what a compromised one would still need to sign in and open everything else, unless it also had a copy of your server's data.

It is still the same phone, behind the same Face ID and passcode, so it is not a second device. Any authenticator app works in its place. To keep the code on a second device, use an authenticator on one.

</details>

<details>
<summary><strong>Can a family or team share a vault?</strong></summary>

No. Relocker is built for one person. It has no sharing, roles or organisations.

</details>

<details>
<summary><strong>Do I have to use Cloudflare?</strong></summary>

Today, yes. The server is a Worker with a D1 database in your own Cloudflare account, on a domain you own: there is no machine to patch, and the free plan covers a personal vault. It stores encrypted vault data, a sign-in verifier and an encrypted authenticator seed. A separate server for your own machine, written in Rust, is in development. It has no release date yet.

An active host compromise can replace the web app and capture your master password when you next sign in through it.

</details>

<details>
<summary><strong>Are the apps in the App Store or the Chrome Web Store?</strong></summary>

No. You build the extension and the Apple apps from source. A build installed from Xcode with a paid Apple developer account has to be reinstalled once a year.

Relocker and Relocker OTP on the iPhone are both installed this way. Built around the same time, they stop opening around the same time, and then the phone gives you neither AutoFill nor a sign-in code. Relocker OTP shows its date under **Backups**; install fresh builds before it.

</details>

<details>
<summary><strong>Can I move my passwords out again?</strong></summary>

Yes, except passkeys. The web app exports what it can read as JSON, or logins alone as CSV, unencrypted. A passkey's private key is never exported, so make a new passkey at each site before you leave. Items it can't decrypt and the Mac service's items are left out too, and the page says how many.

For a copy to come back to, use the encrypted backup instead. [What each kind of copy covers](docs/design.md#what-each-copy-covers)

</details>

## Roadmap

- Fixing the optional Mac service's [known problems](SECURITY.md#known-problems-in-the-mac-service), then expanding and signing it ([`apps/service`](apps/service/README.md), experimental and disabled on servers unless `MAC_SERVICE=on`), designed in [docs/ssh-and-agent-credentials.md](docs/ssh-and-agent-credentials.md). Relocker works without it.
- A signed, notarized Mac app.
- A server for your own machine, written in Rust, as an alternative to Cloudflare.

## Development

```bash
npm run typecheck   # every workspace
npm test            # server, web app, extension and crypto core
npm run build       # the web app, and the extension for the server in RELOCKER_ORIGIN
```

The Apple apps have their own checks in [`apps/apple`](apps/apple/README.md). The crypto core is specified by [`packages/crypto/test-vectors/relocker-v1.json`](packages/crypto/test-vectors/relocker-v1.json), which an independent reference implementation generates (`npm run vectors`). The TypeScript and Swift implementations must both reproduce it byte for byte.

`.npmrc` sets `legacy-peer-deps`, because npm 11.4's peer-dependency resolver crashes on this workspace.

## Documentation

- [Design](docs/design.md): goals, threat model, key schedule, formats, flows, and [SSH / Secure Enclave architecture](docs/design.md#ssh-keys-and-the-secure-enclave).
- [Worker](apps/worker/README.md): the API, local development and deployment on Cloudflare.
- [Chrome extension](apps/extension/README.md): how it matches and fills, and how to build it.
- [Apple apps](apps/apple/README.md): the iPhone and Mac apps, AutoFill and Relocker OTP.
- [Mac service](apps/service/README.md) and [its design](docs/ssh-and-agent-credentials.md): optional Secure Enclave SSH keys and agent leases. Experimental.

## Contributing

Issues and pull requests are welcome. For anything that touches the crypto or a wire format, please open an issue first: a format change has to land in every implementation at once.

## License

Relocker's own code is [MIT licensed](LICENSE). The bundled Public Suffix List data and its generated rule table are [MPL 2.0 licensed](packages/crypto/data/LICENSE-MPL-2.0.txt).

Passphrases are made from the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, used under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/). The copy in [`eff-large-wordlist.ts`](packages/crypto/src/eff-large-wordlist.ts) leaves out the dice numbers and changes nothing else.
