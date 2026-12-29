# Relocker design (v1)

Status: v1 architecture specification. Relocker is a single-user password vault with end-to-end encryption built in from the start. It deploys as a standalone Cloudflare Worker with a D1 database, on its own domain.

## Goals

1. **Zero knowledge.** Cloudflare (the Worker, D1, logs, backups and Time Travel) never holds a key that decrypts an item or its metadata: titles, hosts, usernames, notes, every secret field, and the item type.
2. **No email in sign-in.** No magic links, no Resend, no Gmail.
3. **Symmetric primitives only** for vault confidentiality and sign-in: PBKDF2-HMAC-SHA256, HKDF-SHA256, SHA-256 and AES-256-GCM. A passkey stored in the vault is a signing key by nature (P-384 or RSA, as its site accepts; P-256 only in one made before 5 December 2026); that is the credential itself, not what protects the vault.
4. **No WebAuthn requirement.** Daily unlock uses the Mac login password or Apple Watch, Face ID, or the master password in Chrome.
5. **No third-party crypto libraries:** WebCrypto in TypeScript; CryptoKit and CommonCrypto in Swift, plus Apple's Security framework for RSA passkeys, which CryptoKit doesn't do.

## Threat model

| If this is compromised | The attacker gets |
| --- | --- |
| A D1 dump, export, backup or Time Travel copy | Ciphertext, the number of items per collection, bucketed sizes and timestamps. Without the Secret Key they can't even start guessing the master password. |
| The Worker or the Cloudflare account, actively | All of the above. They can also serve modified web-app JavaScript to capture the master password at the next web sign-in, withhold items, replay old ciphertext, or deny service. The extension and the Apple apps detect replayed ciphertext; the web app does only within one unlocked session, because it keeps nothing between them. |
| A device token (Chrome, the Apple apps or the Mac service) | Ciphertext of the collections that client may sync, plus their wrapped keys. Guessing the master password offline still needs the Secret Key. |
| A Chrome profile or Mac disk | The Secret Key, cached login ciphertext and the wrapped login key. That allows offline guessing of the master password at PBKDF2 cost, which is why setup enforces a strong passphrase. |
| The master password alone | Nothing, without the Secret Key and the TOTP code. |
| The master password and the Secret Key | Vault contents, but only with ciphertext too: a D1 dump, a device token, or a web session, which needs the TOTP code. |
| An unlocked device running malware | Whatever is unlocked there. This is true of every password manager. |

Not goals: hiding traffic patterns or item counts; protecting the web app from a compromised Worker (use the extension and the Apple apps day to day, and the web app occasionally); server-side recovery.

## Hosts and stores

The server is a Cloudflare Worker, and this document says Cloudflare, Worker and D1 throughout.

| | |
| --- | --- |
| Entry point | `apps/worker` |
| Database | D1 |
| Web app files | The assets binding |
| Client address, for the throttle and `ALLOWED_NETWORKS` | `cf-connecting-ip`, and no other header |
| Setup and recovery tokens, server key | Worker secrets |

- **The database calls** the server may make are listed in `apps/worker/src/store.ts`: SQLite's SQL with `?` placeholders, a `batch` that is one transaction, and a count of changed rows. Every compare-and-swap in this document, and the throttle, rely on the transaction.
- **A second server, for your own machine, is in development.** It is a separate project written in Rust, held to a written specification of this server's behaviour and to one set of tests that runs against both. Until it ships, Cloudflare is the only host.
- **Keeping it to one network:** `ALLOWED_NETWORKS` lists the only addresses the server answers (addresses or CIDR ranges, IPv4 and IPv6). Everyone else gets 403 `NETWORK_NOT_ALLOWED` before any other code runs, the redirect to HTTPS included, so nothing outside that network can reach sign-in, the throttle or any route. Two paths stay open, for GET and HEAD only: `/.well-known/apple-app-site-association`, which Apple's servers fetch and which lists app IDs only, and `/api/health`, which says only that the server is up. It narrows who can reach the server and replaces none of the checks behind it. Clients treat the refusal as being offline: they keep their copies and their links.
  - **On Cloudflare, a firewall rule goes in front as well,** blocking the same addresses at the edge before the Worker runs. That layer doesn't depend on this code, which is the point of having it. Its block page is a 403 with none of the server's error codes, and clients treat that as being offline too.

## What the owner holds

- **Master password.**
  - Normalized to Unicode NFKD and encoded as UTF-8. Never trimmed.
  - Setup and a master password change reject leading or trailing whitespace, control characters, unpaired surrogates, code points unassigned in the running Unicode version, characters added after Unicode 15.1 (what iOS 17.4 and macOS 14.4 know) other than emoji, and characters whose compatibility decomposition yields a combining mark, or starts with one (spacing accents such as ´ and ΅, halfwidth ﾞ and ﾟ, Tibetan ཱི). Unicode implementations order those marks differently, so the same password could derive different keys on different clients. Unlocking applies none of this, so an existing password always keeps working.
  - Every client normalizes with ICU's NFKD: JavaScript's `normalize("NFKD")`, and `Any-NFKD` on the Apple apps (Foundation's own compatibility decomposition differs from it).
  - Setup offers a generated six-word EFF passphrase (about 77 bits) and accepts a custom one only if it has at least 20 characters.
  - It is never sent to the server.
- **Secret Key.**
  - 32 random bytes from the system CSPRNG, never sent to the server.
  - Text form: `RLSK-` followed by RFC 4648 Base32 (no padding) of `secretKey || checksum`, in groups of five. That is 58 characters after the prefix.
  - `checksum = SHA-256(utf8("relocker/secret-key/v1") || secretKey)[0..4]`.
  - The prefix and the domain-separated checksum keep it distinct from Relocker OTP's `RLAB-` backup key, which otherwise has the same shape.
  - Entered or scanned once per new device.
  - Parsers accept ASCII only: any case, with spaces and hyphens anywhere. Any other character, a Unicode space or hyphen included, makes the key invalid, so every client reads the same text the same way.
- **The TOTP seed for Relocker**, kept in an authenticator app and never in Relocker itself.
  - **Not in the vault:** a web session needs the code, so the code can't depend on one. A seed stored as an item would also reach every client that syncs its collection. Each of those clients is given the master password and Secret Key to unlock, so it would then hold everything a web sign-in needs, and the split into collections would no longer limit it.
  - **Not in the Relocker app:** the Apple apps receive `logins` and `passkeys`, and see the master password and Secret Key at their first unlock. The code is all they lack for a web session. With the seed in another app, a compromised Relocker app is capped at those two collections.
  - **Relocker OTP** (`apps/apple/Authenticator`) is the separate offline app that comes with Relocker for this. Any authenticator app works in its place: the seed is a standard one (SHA-1, 6 digits, 30 seconds).
  - **Its limit:** on the same iPhone as Relocker, it sits behind the same Face ID and passcode. It is not a second device, and a lost or stolen phone takes both. Both are installed from Xcode, so installed together they also stop opening together when the builds expire.

### Emergency Kit

- **Contents:** the vault URL, the Secret Key as text and QR code, a blank line for the master password, where the TOTP seed lives, and the break-glass steps below.
- **Confirmation:** setup doesn't finish until the Secret Key is retyped or scanned back from the printed or saved kit.
- **Separation:** Relocker OTP's `RLAB-` backup key is stored separately from the kit.

## Key schedule

```text
pw        = utf8(NFKD(masterPassword))
stretched = PBKDF2-HMAC-SHA256(pw, kdfSalt (16 bytes), iterations, 32 bytes)
rootKey   = HKDF-SHA256(ikm = stretched || secretKey, salt = utf8(keysetId), info = "relocker/v1/root")
muk       = HKDF-SHA256(ikm = rootKey, salt = empty, info = "relocker/v1/muk")
authKey   = HKDF-SHA256(ikm = rootKey, salt = empty, info = "relocker/v1/auth")

authVerifier = SHA-256(authKey)   (the server stores only this)
```

- **HKDF output:** every HKDF output is 32 bytes.
- **Iterations:** new keysets use 1,000,000 iterations. Clients refuse fewer than 600,000 or more than 10,000,000, whatever the server says. A password change or a restore wraps the keys with at least the current default count, so a vault made under an older default catches up.
- **`keysetId`:** a lowercase UUID v4.
- **Constant labels:** labels never include the origin. An origin label gave no phishing protection, because attacker JavaScript can hard-code the real origin, and it broke a locally served web app.
- **Sibling keys:** `muk` and `authKey` are sibling HKDF outputs. Seeing `authKey` at sign-in reveals nothing about `muk`. A D1 dump can't be replayed to sign in, because only `SHA-256(authKey)` is stored.
- **`muk`'s two uses:** `muk` is both the AES-256-GCM key that wraps the collection keys and the HKDF input for the backup key. The two share no primitive and no attack is known, so this stays as is: giving wrapping its own key (`HKDF(muk, "relocker/v1/wrap")`) would change every wrapped key and the backup format, so it waits for a new format version.

## Collections and keys

Items are split into four collections. Each has its own random 32-byte key.

| Collection | Item types | Clients that receive it |
| --- | --- | --- |
| `logins` | `login` | web, chrome, ios, macos |
| `passkeys` | `passkey` | web, ios, macos |
| `vault` | `api_key`, `certificate`, `note` | web |
| `agent` | `ssh_key`, `github_app` | agent (the web app only to re-wrap it; see "Changing the master password") |

- **Core and lazy collections:** setup creates the three core collections. `agent` is added later by the optional Mac service, the first time it links, which a server allows only with `MAC_SERVICE` set to `on` (`POST /api/keyset/collections`, agent devices only); the server refuses it if the collection already exists. See [ssh-and-agent-credentials.md](ssh-and-agent-credentials.md#data-model-s0).
- **Keyset version:** the keyset has a `version` that goes up with every change to it. Adding a collection and changing the master password both send the version they started from, and fail with `KEYSET_VERSION_CONFLICT` if it moved, so the two can never race into an `agent` key wrapped under a password nobody can derive.

```text
wrappedKey(c)    = nonce(12) || AES-256-GCM(muk, nonce, collectionKey(c),
                     aad = "relocker/v1/collection-key/" + keysetId + "/" + c) || tag(16)
writeProof(c)    = HKDF-SHA256(collectionKey(c), salt = empty, info = "relocker/v1/write-proof")
writeVerifier(c) = SHA-256(writeProof(c))   (stored by the server)
itemKey(c, id)   = HKDF-SHA256(collectionKey(c), salt = empty,
                     info = "relocker/v1/item-key/" + keysetId + "/" + c + "/" + id)
```

- **What each client gets:** the server sends a client only the wrapped keys for its collections. The client keeps only the collection keys it needs and discards `muk` after unwrapping. While unlocked, Chrome holds only the login key, so a compromise of its memory can't open API keys, certificates or passkeys.
- **Write proof:** item writes in a collection must include its write proof. It stops a stolen device token from overwriting items with garbage. It is a static bearer secret, never logged, that changes only when the collection key rotates. It is checked again inside the write's own statement, so a collection removed between the check and the write leaves nothing written. Confidentiality and integrity come from AES-GCM, not from the proof.
- **Key check value:** `writeVerifier(c)` doubles as a key check value. Clients pin it, and when the KDF parameters change (after a master password change) they accept the new ones only if the keys they unwrap still match.

## Items

The server row holds `id` (a client-generated lowercase UUID v4), `collection`, `rowVersion`, `changeSeq`, `ciphertext`, `createdAt`, `updatedAt` and `deletedAt`. Everything else, including the type, title, hosts and the archived flag, is inside the ciphertext.

```text
plaintext  = utf8(JSON.stringify(payload)), padded with ASCII spaces to its bucket
aad        = "relocker/v1/item/" + keysetId + "/" + c + "/" + id + "/" + rowVersion
ciphertext = nonce(12) || AES-256-GCM(itemKey(c, id), nonce, plaintext, aad) || tag(16)
```

- **Padding:** the buckets are 512 bytes, 1 KiB, 2 KiB and 4 KiB, then the next multiple of 4 KiB, up to 256 KiB. Larger items are refused. Trailing spaces are valid JSON whitespace, so decoders need no unpadding step.
- **Row version in the AAD:** the client encrypts with the version its write will create (the expected version plus one), and the server's compare-and-swap stores exactly that number.
  - A server that replays an old ciphertext has to present it with its old version.
  - The extension and the Apple apps keep a per-item high-water mark and reject anything lower. The web app keeps marks only for the session.
- **Payload, schema version 1 (`v: 1`).**
  - Common fields: `type`, `title`, `favorite`, `archived`, and optional `notes`.
  - `login`: `hosts` (`[{ host, match: "exact" | "domain" }]`), `username`, `password`, optional `totpSeed`. An `exact` rule matches only its named host, including any `www.` label. A `domain` rule also matches subdomains of its named host; it does not match parent domains.
  - `passkey`: `rpId`, `credentialId`, `userHandle`, `userName`, `userDisplayName`, `publicKeyCose`, `privateKeyPkcs8`, `algorithm`.
    - `algorithm` is the key type by its WebAuthn name: `ES384` (ECDSA on P-384), `RS256` (RSA with PKCS#1 v1.5 and SHA-256) or `ES256` (ECDSA on P-256). `privateKeyPkcs8` is PKCS#8 for all three.
    - **The site decides, among the two the apps make.** A registration lists the types the site accepts, and the Apple apps make `ES384` if it is listed and `RS256` otherwise, whatever order the site lists them in. Most sites list `ES256` and `RS256`, and few list `ES384`, so most new passkeys are RSA.
    - **No `ES256` passkey is made** (since 5 December 2026): P-256 is a 256-bit curve. A site that lists only `ES256` gets no passkey, and the app says so. One made before still signs in, and its details say how to replace it.
    - **RSA keys are 3072 bits.** The apps make that size and refuse to sign with a smaller one.
    - **A passkey's key type never changes.** To move one to a stronger type, create a new passkey at the site and delete the old one. The apps and the web app show each passkey's key type.
    - **Every client reads all three,** `ES256` included, so a passkey one device makes is never unreadable on another. A client from before `ES384` and `RS256` reads only `ES256`, so the web app and both Apple apps must be updated before any of them makes the new types.
  - `api_key`: `service`, `secretValue`, optional `keyId`, `endpoint`, `scopes` and `expiresAt` (an ISO 8601 date or date-time).
  - `certificate`: `certificatePem`, optional `commonName`, `chainPem`, `privateKeyPem`, `passphrase` and `expiresAt`. The web app reads the common name and expiry from the PEM when it saves one (its own small DER reader; nothing is verified).
  - `note`: `title` and `notes` only.
  - `ssh_key`: `algorithm` (`ecdsa-p256`, `ecdsa-p384`, `ed25519` or `rsa`; an RSA public key must be at least 3072 bits), `publicKey` (one `authorized_keys` line), `fingerprint` (`SHA256:…`, as `ssh-keygen -l` prints it), optional `comment`, `role` (`personal` or `agent`; the agent key has `purposes: ["git_signing"]` only), `purposes` (`login` and/or `git_signing`), optional `hosts` (pinned host-key fingerprints) and `allowForwarding`. `storage` is `secure_enclave` (P-384 only, with `deviceId` and exactly one of `keychainTag` or `seKeyHandle`, and never a private key) or `vault` (with `privateKeyOpenSsh`). See [SSH keys and the Secure Enclave](#ssh-keys-and-the-secure-enclave).
  - `github_app`: `appId`, `installationId`, `privateKeyPem`, `repositories` (`owner/name`, the allow-list every lease must fall within) and `permissions` (`read` or `write` per permission).
- **Decryption invariants:**
  - The tag must verify with the exact AAD.
  - `v` must be 1, and `type` must belong to the row's collection. Anything else is rejected.
  - Clients never send or accept plaintext items.
- **Portable JSON:** clients refuse to encrypt an item with a string or field name holding half of a surrogate pair, or a value nested 64 levels deep (the item object is level 0), because the Swift parser refuses both. Decryption doesn't apply this, so an older item stays readable in the web app, where it can be fixed. The Apple apps write numbers as `JSON.stringify` does.
- **Archive:** archiving is a field inside the payload, so archiving an item means re-encrypting it. The server can't tell which items are archived, so it can't hide items by flipping a flag. Clients filter locally.
- **Delete:** in the web app a delete needs a fresh TOTP. The Mac service isn't a web session, so it deletes in the `agent` collection with the write proof alone. The server drops the ciphertext and keeps a tombstone (`id`, `collection`, `rowVersion`, `changeSeq`, `deletedAt`) for sync.

## Sync

- **Change counter:** each account has a change counter. An item write is one D1 batch:
  1. Increment the counter.
  2. Write the row with the counter's new value, as a compare-and-swap on `rowVersion` (`UPDATE ... WHERE id = ? AND row_version = ?`, or an insert that fails on an existing id).
  3. Read the result. Zero changed rows means `409 VERSION_CONFLICT`.
- **No dependent statements:** nothing in the batch depends on the CAS succeeding, so a lost race leaves only a harmless gap in the counter. No later statement deletes or rewrites other rows.
- **Fetching:** `GET /api/sync?since=<changeSeq>` returns every row and tombstone with a higher `changeSeq`, limited to the client's collections, plus the new high-water value as `cursor`. Sync never uses timestamps.
- **Paging:** a page holds at most 200 rows or about 8 MB of ciphertext; `hasMore` says to fetch again from `cursor`.
- **Rollback signal:** a `cursor` lower than the one a client already holds means the server's data went backwards (a restore, or tampering). The extension and the Apple apps warn, then fetch everything again from the start with their version marks kept, so older versions are still refused and a cursor once sent too high can't freeze a device. A row raises its item's version mark only if it decrypts at that version, and a delete far beyond the version a client holds raises the mark by one only. That limit is counted per sync, so a hostile server that sends one false delete after another can still push a mark past an item's real versions. The item is then missing on that device, never shown as an older copy; forgetting the device and linking it again brings it back.
  - **Its limit:** a client that syncs only after new writes have carried the counter past its cursor again sees no warning. It never fetches the changes the restore undid, and keeps rows the restore removed. So after any D1 Time Travel restore, revoke every device on the Devices page and link each one again. (A restore from a Relocker backup makes a new keyset, which every device notices.)
  - **Through a revocation:** a revoked device deletes every secret (its link, its keys, the Secret Key, its copy of the vault) but keeps its pins: the keyset ID, the key check values, the cursor and the version marks, none of them secret. Linked again to the same keyset, it carries on from them: the old check values stay the pins, the marks refuse older versions, and the old cursor is a floor, so a server whose sync ends below it is reported. Linked to another keyset, it starts afresh. "Forget this device" deletes the pins too; it is the way back after a restore.

## Sign-in

### Setup (once)

1. Generate a random setup token and set it as the Worker secret `SETUP_TOKEN`. The setup page asks for it. Setup is refused without the token, and refused forever once an account exists.
2. In the browser, the setup page:
   1. takes or generates the master password;
   2. generates the Secret Key, `keysetId`, KDF salt, the three core collection keys and a TOTP seed;
   3. shows the Emergency Kit and requires the Secret Key back;
   4. shows the TOTP QR code for the authenticator app and asks for a current code.
3. The page sends `POST /api/setup` with the setup token, the keyset (KDF parameters, `authVerifier`, wrapped keys and write verifiers), the TOTP seed and the code.
4. The server checks the code and stores the TOTP seed encrypted under a key derived from `SERVER_KEY_B64`. The TOTP seed is an access factor, not vault confidentiality, so a server key is fine. It then records the setup token's hash as used and creates a session.
5. Delete the `SETUP_TOKEN` secret.

### Signing in on the web

1. `GET /api/auth/params` is public and returns only `keysetId` and the KDF parameters.
2. The client derives `authKey` and `muk`, then sends `POST /api/auth/login` with `{ authKey, totpCode }`. The request needs the exact origin and a body of at most 4 KiB.
3. On the server:
   1. Check the failure throttle: 10 failures per 15 minutes per client network (an IPv4 address, also when written inside IPv6 or with a port, or an IPv6 /64; an address that doesn't parse counts on its own, never in a shared bucket). Once a network is over its limit, further attempts are refused without being written. It never locks the account. There is deliberately no global limit, because anyone could use it up and lock the owner out; a Cloudflare WAF rule adds a coarser one.
   2. Compare `SHA-256(authKey)` with `authVerifier` in constant time. On a mismatch, record a throttle failure and return `401 INVALID_CREDENTIALS`.
   3. Only after a match, verify the TOTP code: the step can't be replayed, and 5 failures lock it for 15 minutes, doubling up to 24 hours. A wrong code returns the same `401 INVALID_CREDENTIALS`; a locked factor returns `429 TOTP_LOCKED`, which only someone holding `authKey` can ever see.
   4. On success, create the session.
4. `GET /api/keyset` returns the wrapped keys. The client unwraps them in memory.

Checking `authKey` first means a stranger can't lock the owner out by burning TOTP attempts: `authKey` depends on the 256-bit Secret Key. It does tell someone who already holds the Secret Key whether a master password guess was right, which is why `authKey` failures are throttled too.

### Sessions and devices

- **Web sessions:**
  - The cookie is `__Host-relocker_session`: HttpOnly, Secure, SameSite=Lax.
  - Sessions last at most 12 hours, and expire after 30 minutes idle on the server. The web app doesn't poll, so idle time is real.
  - The web app locks itself after 15 minutes idle, on any screen where the vault is open, or on demand. Lock and Sign out reach every open tab. A lock cancels a pending "Confirm it's you" prompt, and an action that started while unlocked is never finished after a lock. A session the server ends takes the in-memory Secret Key with it. It unlocks again with the master password alone while the session is alive.
- **Fresh TOTP:** these actions need a TOTP code entered in the last 10 minutes:
  - approving a device;
  - revoking a session or device;
  - changing the master password or Secret Key;
  - rotating TOTP;
  - exporting, and downloading a backup or noting that one was checked;
  - deleting an item.
- **Linking a device:** only an OAuth authorization code with PKCE (S256), approved on a page that needs a fresh TOTP. No endpoint mints device tokens directly.
  - **By scanning (iPhone):** the web app's Devices page can approve in advance. With a fresh TOTP it asks for a one-time code bound to the iPhone's callback and a PKCE challenge, and shows the code and its verifier as a QR code (`relocker-link:1?o=ORIGIN&c=CODE&v=VERIFIER`). The iPhone app scans it and trades it at the same token endpoint, so the phone never signs in to the website.
  - **The Secret Key in the code:** the owner can add their Secret Key (`&k=`, not ticked at first), so the phone asks only for the master password. While it's on screen, the code is as good as approving: whoever scans it first within 5 minutes links their device, and with the Secret Key could start guessing the master password offline. So it works once, needs a fresh TOTP, is shown only on request, and the page reports the device that used it. The owner chooses whether to include the Secret Key before the code is made, so a code without it never shows one first.
  - **Taking it back:** cancelling the code, leaving the Devices page, or closing or reloading the tab tells the Worker to burn it (`POST /api/devices/link-code/cancel`), so a code caught on a screen share stops working at once. If the Worker can't be reached, the page says the code is still out and keeps watching until it expires. The countdown runs from the code's lifetime, not the server's clock time, so a wrong clock on the computer doesn't change it.
  - **On the iPhone:** a scanned Secret Key stays in memory only until the first unlock has stored the device's keys, and for at most ten minutes: a timer clears it, and it is refused if used later.
  - **Codes end with their session:** a code, from the approval page or a link code, works only while the web session that made it isn't revoked. Signing that browser out, signing other browsers out, rotating TOTP, a master password change and recovery end its unused codes. Rotating TOTP and a master password change also end the unused codes of the browser that made the change, though its session carries on.
  - **Turning it off:** the Worker's `SCAN_LINKING` variable is `on` (the default), `no-secret-key` (codes never carry the Secret Key) or `off` (no link codes at all; any unknown value counts as `off`). It's set at deploy time, so a web session can't change it.
  - The approval form token is a random, single-use value recorded in D1.
  - A code is burned as soon as its hash matches, before PKCE is checked.
  - Tokens last 30 days for Chrome and 90 days for the Mac app, however much they are used.
  - The iPhone's token lasts 90 days from its last use: each use renews it, with no hard limit. Linking an iPhone again ends its key for approving leases, and needs the Secret Key, so a link in use doesn't run out. A stolen copy of the token works until the iPhone is removed, and yields only what the threat table lists for a device token.
  - The Mac service's token lasts 90 days from its last use: each use renews it, with no hard limit. Re-linking can name the Mac's previous agent device by that device's token (only that Mac holds it), which is then revoked.
  - Device records stay after expiry so the owner can still revoke an old cached vault. An expired token answers `TOKEN_EXPIRED`; once revoked, it answers `DEVICE_REVOKED` and the device wipes itself when it reconnects, however long it was away.
  - Rotating the authenticator signs every other browser out.
  - The Mac service links through a loopback redirect (RFC 8252): `http://127.0.0.1:<port>/callback`, port 1024 or above, for `client=agent` only. Every other client keeps exact-match redirect URIs.
  - A rejected token gets one of three answers, so a client can tell them apart: `TOKEN_EXPIRED`, `DEVICE_REVOKED` (only an explicit revocation), or `TOKEN_UNKNOWN` (no such token, for example after a database restore). Clients treat unknown like expired, never like revoked.
- **Bearer and cookie rules:** a request with an `Authorization` header is authenticated by that token alone and never falls back to the cookie. Unsafe requests need the exact `Origin` unless a device token authenticates them; a token that doesn't resolve exempts nothing.
- **Revocation on the Apple apps:** the Apple apps and their AutoFill extensions ask the server (`GET /api/session`) whether the device is still linked each time they unlock, and the locked app whenever it comes to the front. A revoked device that is online wipes itself before anything opens. Offline, or outside `ALLOWED_NETWORKS`, the app may open from its copy; AutoFill requires a copy fully verified within seven days and explicit approval for one fill. Revocation cannot reach a device kept offline. If the answer arrives just as the iPhone locks, when the Keychain can't be read, the removal is noted: that link isn't used again, and is wiped at the next opening, with or without the server.

| Client | May call |
| --- | --- |
| `web` | everything in the core collections. It sees the wrapped `agent` key only through `GET /api/keyset/rewrap`, with a fresh TOTP, to re-wrap it |
| `chrome` | keyset (logins only), sync (logins only), client audit events |
| `ios`, `macos` | keyset (logins and passkeys), sync (logins and passkeys), item writes in both, client audit events. `ios` also: offering its approval keys to the Mac, and reading and answering the lease request sent to that iPhone |
| `agent` | adding the `agent` collection, keyset (`agent` only), sync, item writes and deletes in `agent`, client audit events, and sending one lease request to an iPhone (`/api/lease-relay`, sealed so that the server can't read it) |

### Rotating TOTP, and break-glass

- **Rotate:** needs a fresh session, `authKey` entered again, a new seed and a valid code from it.
- **Lost authenticator:**
  1. Set the Worker secret `RECOVERY_TOKEN` with wrangler. This proves control of the Cloudflare account.
  2. Call `POST /api/auth/recover` with the recovery token, `authKey`, the new TOTP seed and a code from it.

  Both factors are required, so someone holding the Cloudflare account alone can't use it, and each token works once. Delete the secret afterwards.
- **Lost phone:** when the phone held the authenticator, recover first, then revoke. Revoking a device needs a fresh TOTP, and so does every web sign-in, so the Devices page is out of reach until the authenticator is replaced. Recovery ends every web session and starts one that is already fresh, so the phone can be revoked straight away.
- **What recovery depends on:** control of the host, which is the Cloudflare account. Its password and second factor must be reachable without Relocker and without the phone. If the second factor is an authenticator on that phone and the password is only in the vault, break-glass can need what was just lost.

### Changing the master password or the Secret Key

`PUT /api/keyset`, with a fresh session:

1. The client fetches every wrapped key, `agent` included, and the keyset `version` from `GET /api/keyset/rewrap`, and unwraps them all with the current master password, checking each against its write verifier.
2. It picks a new KDF salt, and a new Secret Key if one is being replaced.
3. It derives the new `muk` and `authKey`, re-wraps every collection key, and unwraps them again to check that they match.
4. It sends the new KDF parameters, `authVerifier`, the wrapped keys with their write proofs, and the `version` it started from.
5. The server accepts exactly the set of collections the keyset has, and only if the version hasn't moved; otherwise it answers `KEYSET_VERSION_CONFLICT` and changes nothing. It replaces the wrapped keys and keeps no copy of the old ones.

The web app holds the `agent` key only for the length of this change, then wipes it.

A master password change does not cut off someone who already holds a collection key. Rotating a collection key (re-encrypt everything under a new keyset, then swap) is designed for but out of scope for v1.

## Backups

The server can't decrypt anything, so nobody can rebuild a vault for you from what it holds without your master password and Secret Key. The web app makes the copies that matter (Settings → Backup and export).

### What each copy covers

These are three different things, and none replaces another.

| | Encrypted backup | Unencrypted export | A copy of the server's database |
| --- | --- | --- | --- |
| **Made by** | The web app, from the server's ciphertext at that moment | The web app, from what that tab can read, after one more sync | Cloudflare's D1 Time Travel |
| **Logins** | Yes | JSON: yes. CSV: yes, with one website each | Yes, as ciphertext |
| **API keys, certificates and notes** | Yes | JSON only | Yes, as ciphertext |
| **Passkeys** | Yes, private keys included | JSON without the private keys, so they can't sign in. CSV: none | Yes, as ciphertext |
| **The Mac service's items** | Kept, but the web app doesn't restore them | No | Yes, as ciphertext |
| **Items that don't decrypt** | Kept as found, and counted | No, and counted | As they are |
| **Devices, sessions, the authenticator, activity** | No | No | Yes, as they were then |
| **Opens with** | The master password and Secret Key of the day it was made | Anyone who has the file | The server key, then your master password and Secret Key |
| **Limit** | 10,000 items or 16 MiB of encoded ciphertext. Past either, none can be made | What one tab holds | Time Travel goes back [7 days on Cloudflare's free plan and 30 on Workers Paid](https://developers.cloudflare.com/d1/platform/limits/). |

- **How old it is:** a backup is as new as the server was. An export is as new as the tab's last complete sync, which the page and the JSON file (`syncedAt`) both give. The tab syncs first; if that fails the export still goes ahead, and says so.
- **Asked for is not saved.** A page can't see whether a download reached the disk, or was cancelled. So the page says what it asked the browser to save, and the server's `vault.backed_up` means only that it handed over the ciphertext. Checking a backup file is what proves it: when every key and item in a file of this vault's current keys opens, the web app reports `vault.backup_verified`. That is the browser's word, since the server never sees the file.
- **The limit is announced.** `GET /api/backup/status` gives the counts, the size and the limits. The page warns from 80%.
- **An older database brings back more than items.** Devices and sessions revoked since then are valid again until they expire, an authenticator replaced since then is the old one, and the activity list ends at that moment. So after restoring one, revoke every device and browser session and link again, as described under "Rollback signal". Without the server key it was used with, nobody can sign in until the authenticator is replaced through recovery.
- **Try a restore before you need it:** start an empty server, restore the encrypted backup there, and compare the counts with the old vault's. The web client's tests do the same.

### How they work

- **Encrypted backup:**
  - `GET /api/backup` hands a fresh web session every wrapped key, the `agent` collection's included, and every live item's ciphertext. The server records `vault.backed_up`: handed over, not saved.
  - The web app re-derives `muk` from the master password, checks that it opens this keyset's logins key, and seals everything in one more layer ([`backup.ts`](../packages/crypto/src/backup.ts), pinned by the `backup` test vector):

    ```text
    backupKey  = HKDF-SHA256(muk, salt = empty, info = "relocker/v1/backup/" + keysetId)
    aad        = "relocker/v1/backup/" + keysetId + "/" + backupId
    plaintext  = utf8(JSON { createdAt, keysetVersion, collections, items }), padded with spaces to a multiple of 4 KiB
    file       = { format: "relocker-backup", version: 1, keysetId, kdf, backupId, ciphertext: nonce(12) || AES-256-GCM || tag(16) }
    ```

  - The outer layer hides which items and collections the file holds, and refuses a file with items removed or swapped. Its size still gives a rough item count: padding is to 4 KiB and an ordinary login adds about 900 bytes, so the count shows to within about five (item counts are a stated non-goal).
  - Only the master password and Secret Key in use when it was made open it. After changing either, make a new one.
- **Making a backup** checks it first: every collection key must open under the re-derived `muk` and match its check value, every item must be on the server at the version this browser has seen or newer, and every item is decrypted. Items that don't decrypt are kept in the backup as found, and reported.
- **Checking a backup:** opens it in the page and checks all of it the same way: every key, and every item decrypted and dropped. Nothing is written. It unwraps the `agent` collection's key only to check that collection's items, then wipes it; the page keeps no backup keys. If the backup holds this vault's keys, items it has that the vault lacks can be restored from here. A deleted item's ID stays taken by its tombstone, so it comes back under a new ID; running the restore again skips an item whose exact contents are already here.
- **Restoring:**
  - Restoring happens on the setup page of a server that isn't set up yet.
  - It creates a **new keyset**: a new ID and KDF salt, the same collection keys wrapped under the new `muk`, and a new authenticator. The master password and Secret Key are the ones in use when the backup was made.
  - Every core item is decrypted under the backup's keyset and re-encrypted under the new one, keeping its ID, at row version 1. A new keyset means nothing from the old server, such as an old D1 copy, can be replayed into the restored vault: its ciphertext no longer authenticates.
  - If uploading stops partway, the setup page resumes it, and so does checking the backup later. Items already present are skipped.
  - An item that no longer passes the sealing checks is made well-formed (lone surrogates become U+FFFD), or skipped and reported if it still can't be sealed.
  - The `agent` collection's items stay in the backup for the Mac service.
  - Linked devices must forget their copies and link again: they see a replaced vault.
- **Unencrypted export:**
  - `POST /api/export` needs a fresh TOTP and records `vault.exported`. The server can't stop a browser that holds the keys; this makes the export deliberate and visible.
  - The web app then syncs once more and writes either JSON (the core items it can read, in Relocker's format, with a count of what it left out) or a CSV of logins (`name, url, username, password, totp, note`) for other managers. In the CSV, a cell starting with `=`, `+`, `-`, `@`, a tab or a carriage return gets a leading apostrophe, so a spreadsheet treats it as text.
  - It reads the items when it writes the file, and refuses if the vault locked while it waited for the authenticator code.
  - Passkey private keys are never exported.

## Client storage

| Client | Secret Key | Collection keys | Daily unlock | Pins |
| --- | --- | --- | --- | --- |
| Web app | Memory. Optional "remember on this browser" saves it in `localStorage`; off by default | Memory only | Master password | For the session only |
| Chrome extension | `chrome.storage.local`, restricted to trusted contexts | The logins key only, raw in `chrome.storage.session`, restricted to trusted contexts. `muk` is discarded | Master password in the popup. Locks after idle (alarm), when the screen locks (`chrome.idle`), and on demand | `keysetId`, the logins key check value, per-item version marks, sync cursor, and time of the last complete verified sync |
| Apple apps and AutoFill | Not kept after unlock | Logins and passkeys keys in the shared Keychain access group, using the data protection keychain with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` and `.userPresence` | Face ID, Mac login password or Apple Watch | Same as Chrome, in the local cache, which is sealed (AES-GCM) under a key derived from the logins key and a per-device random salt kept in the Keychain. Each save raises a generation number also kept in the Keychain, so an older copy put back, or the copy deleted, is refused and reported. A failed write or read of that number fails closed. Password QuickType identities are disabled because direct requests do not identify the page; the identity store publishes passkey sites and account names only. Manual password AutoFill requires a parsed service host, with confirmation for a page on HTTP or a custom port. A native app's request names only domains that list the app themselves, which iOS checks, and needs none |
| Mac service | Asked for once when linking, not kept | The `agent` key only. Full mode: a keychain item usable only by your team's apps, behind your Mac password or Watch. Limited mode: wrapped by a Secure Enclave `ML-KEM-1024` key plus a login-keychain binding secret | One system prompt to unlock and per lease ([SSH keys and the Secure Enclave](#ssh-keys-and-the-secure-enclave)) | Same as Chrome, in its local ciphertext cache |

**Saving a password from iPhone AutoFill** (iOS 26.2 or later) goes through the same item writes as the apps: a new `logins` item, or an update that names the version it read, which the server refuses if the item has moved on. It always takes the system prompt and a tap, never happens offline, and refuses the vault's own host and Relocker's own apps, so the master password can't end up in `logins`, the collection Chrome can open.

## Chrome extension rules

- **Permissions:** `host_permissions` covers only the Relocker origin. There is no always-on content script: the extension injects on a user action (`activeTab` and `chrome.scripting`) into the exact `documentId` it matched.
- **Matching:** hosts are matched against `tab.url` in the service worker, never against what a page or content script reports. The tab's origin is checked again right before filling. Only the top-level document is filled in v1, never frames. Filling on plain HTTP needs a confirmation. A `domain` rule on a public suffix, a private suffix or an ancestor of delegated tenant sites matches nothing. The web editor, Chrome and Apple apps use the same pinned Public Suffix List snapshot, including wildcard and exception rules.
- **Filling:** into the exact `documentId` it matched, and only if that document still carries the random mark the check left in the extension's isolated world. Never into a document whose real origin differs from its URL's, such as one the site sandboxes. Only into fields the person can see. A form can send to an address of its own: one that an HTTPS page would send over plain HTTP is never filled. One that sends to another website is filled only after the popup names that website and the owner agrees, unless it's part of the page's own site (the same registrable domain) or one the login is saved for. More than three other websites, or a name that can't be shown exactly, is refused without a question. This covers where the form says it sends, not what the page's scripts do with a filled field.
- **Before releasing a password or code:** fetch every pending sync page and accept only a complete result with no integrity warning, then check the saved rule against the page again. An incomplete or malformed result blocks release, and so does an answer that says it's JSON and can't be read; a page that isn't the server's, such as a Wi-Fi sign-in page, counts as the server not being reached. If the server cannot be reached or the link expired, an explicit popup confirmation allows one use of a cached copy only if its last complete verified sync was within seven days and no partial or suspect sync followed. An offline right-click fill opens the popup for that choice.
- **Network:** every fetch uses `credentials: "omit"`.
- **Locking:** after 15 minutes without using the popup (an alarm), when the screen locks (`chrome.idle`), on demand, and when Chrome quits. A lock wins over a fill or a copy that is still under way.
- **Unlocking:** when the server can be reached, only its keyset counts, so a changed master password or Secret Key stops the old one working at once. The cached copy unlocks only when the server can't say what's current: it can't be reached, it fails (5xx, or an answer that can't be read), or the link lapsed. A lock that happens while an unlock is still running wins.
- **Minimum version:** Chrome 140, the first that can limit `chrome.storage.local` to the extension's own pages.
- **Read-only:** Chrome never writes to the vault. "Add a login for this site" opens the web app with only the host filled in. The host travels after the `#` of the address, which a browser never sends, and the web app keeps it there while it asks for a sign-in or an unlock, so the server doesn't learn the site.
- **Generated passwords:** they are kept only in session storage, and only while unlocked; locking forgets them.
- **Right-click fill:** after a complete verified sync it fills at once only when that is unambiguous: unlocked, the top-level page, HTTPS on the default port, exactly one `exact` match, and a form that sends to this website. A `domain` match, an offline check, or anything else opens the popup.
- **Clipboard:** copied secrets, generated passwords included, are cleared after 60 seconds or when Relocker locks. The clearing is armed before the popup writes, so it doesn't depend on the popup or the worker staying alive. It stays best effort: it replaces whatever is there by then, reads nothing, can't reach copies a clipboard manager or a shared clipboard made, and doesn't happen if Chrome quits first.

## SSH keys and the Secure Enclave

The optional Mac service (`apps/service`) manages SSH keys directly inside the Mac's Secure Enclave so private key material never exists in software memory or in files under `~/.ssh`. It requires macOS 26 or later on Apple Silicon (for Secure Enclave `ML-KEM-1024`, `ML-DSA-87`, and `P-384` support). Full agent-lease design rationale lives in [ssh-and-agent-credentials.md](ssh-and-agent-credentials.md); this section specifies the concrete cryptographic, hardware, and protocol design implemented in `ServiceKit`.

![Proposed Full mode. The Relocker Mac Service uses SSH key references from its team’s Keychain access group. The Secure Enclave holds the private keys and signs for SSH and Git.](assets/ssh-key-storage.svg)

### Secure Enclave key types and creation invariants

Nothing generated by the Mac service uses a 256-bit elliptic curve:

- **SSH signing keys (`EnclaveKey`, ECDSA P-384):** Created through the Security framework (`SecKeyCreateRandomKey` with `kSecAttrKeyTypeECSECPrimeRandom`, `kSecAttrKeySizeInBits: 384`, `kSecAttrTokenIDSecureEnclave`, `kSecAttrIsPermanent: false`), because CryptoKit exposes no Secure Enclave P-384 type. Each key is created under an `LAContext` with `interactionNotAllowed = true` (creation never prompts) and retained by its opaque token handle (`kSecAttrTokenOID` / `"toid"`), which only the originating Mac's Secure Enclave can resolve. Because Apple's public Secure Enclave documentation names only P-256, `EnclaveKey.checked` verifies every new key before accepting it:
  1. `kSecAttrTokenID == kSecAttrTokenIDSecureEnclave`
  2. `kSecAttrKeySizeInBits == 384` and a non-empty opaque handle
  3. `SecKeyCopyExternalRepresentation(key, nil) == nil` (proving the private half is non-exportable)
  4. `SecKeyCopyPublicKey` exports a valid 97-byte uncompressed P-384 point (`P384.Signing.PublicKey`)

  Signing invokes `SecKeyCreateSignature(..., .ecdsaSignatureMessageX962SHA384, ...)`, converts the ASN.1 DER signature to 96-byte raw `r || s`, verifies the signature against the key's stored public point, and encodes it as an OpenSSH `ecdsa-sha2-nistp384` signature blob (`mpint r || mpint s`).
- **Approval keys (`EnclaveApprovalKey`, ML-DSA-87):** Two `SecureEnclave.MLDSA87.PrivateKey` keys (2,592-byte public keys, 4,627-byte signatures) stored by `dataRepresentation` handle. One requires `.userPresence` (Mac password or Apple Watch, used for leases up to 24 hours); the other requires `.devicePasscode` (Mac login password only, used for longer leases, enrolling/removing an iPhone, and every key, host, or GitHub App change).
- **Local unlock key (`LocalUnlock`, ML-KEM-1024):** One `SecureEnclave.MLKEM1024.PrivateKey` created with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `.userPresence | .privateKeyUsage`. It never signs; it only decapsulates the wrapping secret that opens the service's local state.

### Key kinds and hardware-enforced access control

Every SSH key has an immutable `KeyKind` and `SecAccessControlCreateFlags` set at creation time in the Secure Enclave. `KeyRecord.validate()` enforces these rules on creation and again on every load from disk, and `HardwareKeys.sign` verifies both the public key blob and the expected `KeyAccess` for the key's kind before calling the chip:

| Kind | Allowed purposes | Secure Enclave access flags | Prompt & runtime gate |
| --- | --- | --- | --- |
| `personal` | `login`, `git_signing` | `.userPresence \| .privateKeyUsage` | Fresh single-use `LAContext` per signature (60 s timeout); always raises a macOS system prompt showing the action, verification code, and caller. Never covered by a lease. |
| `agentSSH` (`agent-ssh`) | `login` only | `.applicationPassword \| .privateKeyUsage` | Always runs with `interactionNotAllowed = true` and requires the runtime `applicationPassword` derived from the unlocked `serviceKey`. Usable only during an active lease covering the target server's pinned host key. `allowForwarding` and `allowUnbound` are forbidden. |
| `agentSigning` (`agent-signing`) | `git_signing` only | `.applicationPassword \| .privateKeyUsage` | Always runs with `interactionNotAllowed = true` and requires `applicationPassword`. Usable only during an active lease covering at least one repository. `allowForwarding`, `allowUnbound`, and pinned `hosts` are forbidden. |

Each signature creates a brand-new `LAContext` and never reuses an authenticated context across operations, so one owner prompt yields at most one signature.

### Sealing, unlocking, and state rollback protection

In **Limited mode** (current unsigned/personal build), private key handles and service configuration are sealed on disk under a random 32-byte `serviceKey` generated once by `relocker setup`:

```text
serviceKey          = 32 random bytes (CSPRNG, generated at `relocker setup`)
bindingSecret       = 32 random bytes stored in the login keychain (build-scoped, no dialogs)

-- Unlock envelope (unlock.json, version 2) --
(shared, encap)     = ML-KEM-1024.Encapsulate(enclaveUnlockPub)
unlockWrapKey       = HKDF-SHA512(ikm = shared, salt = bindingSecret,
                        info = "relocker-local-unlock-v2" || enclaveUnlockPub || encap, 32 bytes)
sealedKey           = AES-256-GCM(unlockWrapKey, serviceKey, aad = "relocker-local-unlock-v2")

-- Sealed service state (state.sealed) --
stateKey            = HKDF-SHA256(ikm = serviceKey, salt = empty,
                        info = "relocker-service-state-v1", 32 bytes)
state.sealed        = AES-256-GCM(stateKey, JSON(ServiceState), aad = "relocker-service-state-v1")

-- Agent key application password (derived in memory only while unlocked) --
applicationPassword = HKDF-SHA256(ikm = serviceKey, salt = empty,
                        info = "relocker-application-password-v1", 32 bytes)
```

- **Two-part unlock gate:** Opening `unlock.json` requires both the Secure Enclave (`ML-KEM-1024` decapsulation behind a `.userPresence` system prompt while the Mac screen is unlocked) and `bindingSecret` from the login keychain. The service disables keychain UI (`SecKeychainSetUserInteractionAllowed(false)`), so another binary or unsigned build trying to read `bindingSecret` fails silently instead of raising a keychain prompt.
- **Locked means unusable agent keys:** While locked (or after `relocker lock`, screen lock when no lease overrides it, or revocation), the service wipes `serviceKey`, `link.agentKey`, and runtime handles from memory. Without `serviceKey`, `applicationPassword` cannot be derived, so agent Secure Enclave handles cannot sign even if read from memory or disk.
- **Monotonic state generation anchor (`StateStore`):** `state.sealed` holds the Secure Enclave handles (`StoredKey`), `KeyRecord` rules, approval key handles, enrolled iPhone public key, server entries, optional GitHub App credentials, and the vault link. Every save increments `state.generation`, writes atomically (`0600` temp file + `rename`), and records the new generation externally in the login keychain (`GenerationAnchor`). Loading refuses any file whose generation is older than the anchor, refuses a missing file when an anchor exists, and refuses a missing anchor when a file exists. If persisting a security-sensitive revocation (removing a phone, key, server, GitHub App, or server-revoked agent state) fails, the service advances the external anchor past the stale generation and locks, failing closed on restart rather than reloading revoked authority.
- **Full mode vs. Limited mode:** Limited mode stores opaque Secure Enclave handles inside `state.sealed` protected by `bindingSecret`. The planned Full mode (requiring a paid Apple Developer team signature and provisioning profile) would store the same Secure Enclave keys as items in the macOS data protection keychain scoped to the owner's team access group.

### SSH agent protocol and signing policy (`signing.sock`)

The service exposes an SSH agent on a private Unix domain socket (`signing.sock`) inside a `0700` user-owned socket directory separated from the state directory (so sandboxed coding agents can reach `signing.sock` without accessing `state.sealed` or `unlock.json`).

- **Minimal protocol surface:** `SSHAgentRequest.parse` accepts only three message types: `SSH_AGENTC_REQUEST_IDENTITIES` (11), `SSH_AGENTC_SIGN_REQUEST` (13), and the `session-bind@openssh.com` extension (27). Adding/removing keys, locking, and all other message types or extensions return `SSH_AGENT_FAILURE`.
- **Lease-scoped visibility:** `REQUEST_IDENTITIES` lists `personal` keys always, `agentSigning` keys only while an active lease includes at least one repository, and `agentSSH` keys only while an active lease includes a host pinned on that key.
- **Strict payload classification (`SignPayload.classify`):** Arbitrary data is never signed, and any non-zero RSA signature `flags` are refused. Only two exact wire formats are accepted:
  1. **SSH sign-in (`SSH_MSG_USERAUTH_REQUEST`, service `ssh-connection`):**
     - The requested `keyBlob` and `algorithm` (`ecdsa-sha2-nistp384`) must match the key being asked to sign.
     - The socket connection must first present a valid `session-bind@openssh.com` binding (at most 16 per connection, unique 20–64 byte `sessionID`) whose server host-key signature verifies under `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`, `rsa-sha2-256`, or `rsa-sha2-512` (SHA-1 `ssh-rsa` and 256-bit curves `ssh-ed25519` / `ecdsa-sha2-nistp256` are refused). Only a `personal` key with explicit `allowUnbound` may sign without a verified binding.
     - Connections marked `isForwarding` (agent forwarding via `ssh -A`) are always refused for agent keys and refused by default for personal keys.
     - For `agentSSH` keys, the sign-in request must use `publickey-hostbound-v00@openssh.com` with `hostKey == bind.hostKey` (preventing a compromised leased host from acting as a `session-bind` signing oracle for an unleased server), and that host key's `SHA256:` fingerprint must match both a pinned host on the key and the active lease.
  2. **Git commit or tag signature (`SSHSIG`):**
     - Must match the exact `PROTOCOL.sshsig` structure with `namespace == "git"`, empty `reserved` field, and full-length `sha256` (32 bytes) or `sha512` (64 bytes) hash.
     - Allowed for `personal` keys (behind a system prompt) and for `agentSigning` keys only during an active lease covering at least one repository.
- **Re-authorization before returning a signature:** Because a personal-key prompt or Secure Enclave call runs off the core serialization queue, `ServiceCore.sign` captures `authorizationEpoch` before calling the chip and re-verifies unlocked state, epoch equality, and `Policy.decide` after signing. A lock, revocation, or policy change while a prompt is open causes the signature to be discarded.

### Generated OpenSSH client configuration

Relocker never edits `~/.ssh/config`. Instead, `SSHSettings` atomically writes `ssh_config`, `known_hosts`, and `keys/*.pub` (`0600`) inside the service socket directory for use with `relocker ssh` (or `ssh -F <socket-dir>/ssh_config`). Every host block enforces:

- `StrictHostKeyChecking yes`, `HostKeyAlias <name>`, and `UserKnownHostsFile` pointing only at Relocker's pinned `known_hosts`.
- `IdentityAgent <socket-dir>/signing.sock`, `IdentitiesOnly yes`, `PreferredAuthentications publickey`, `ForwardAgent no`, and `ControlPath none` (preventing a multiplexed SSH connection from outliving a lease).
- `PubkeyAcceptedAlgorithms ecdsa-sha2-nistp384`, `HostKeyAlgorithms ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256`, and `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512`.

### Separation from the vault and revocation behavior

Secure Enclave SSH private keys are bound to the Mac's hardware and never enter the Relocker server or encrypted vault backups. In the `agent` collection, an `ssh_key` item with `storage: "secure_enclave"` stores only public metadata (`algorithm: "ecdsa-p384"`, `publicKey`, `fingerprint`, `role`, `purposes`, pinned `hosts`), `deviceId`, and the local handle/tag reference.

The vault schema also supports `storage: "vault"` for an imported OpenSSH private key encrypted in an item. [Implementation status](ssh-and-agent-credentials.md#what-is-built)

When the owner revokes the Mac device from the web vault (`DEVICE_REVOKED`), the service atomically strips all agent keys, repositories, server entries, GitHub App credentials, and the vault link from `state.sealed` and locks. **Personal Secure Enclave keys, approval keys, and iPhone enrollment are deliberately preserved** so a compromised or lying vault server cannot destroy unrecoverable personal hardware keys. If the wiped state cannot be saved to disk, the service advances the external generation anchor and locks so revoked agent keys cannot reload on restart.

## Server hardening

- **Headers:**
  - CSP: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; manifest-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'`. The device-approval page adds that request's exact redirect origin to `form-action`, never a wildcard.
  - `Referrer-Policy: no-referrer`, except on the device-approval page, which uses `same-origin`: under `no-referrer` browsers post a form with `Origin: null`, which the origin check refuses.
  - HSTS with preload.
  - No third-party scripts. Every HTML response carries `Cache-Control: no-transform`, so Cloudflare's edge doesn't add any, such as the Web Analytics beacon a zone setting injects.
- **No signed cookies or payloads:** the only Worker secrets are `SERVER_KEY_B64` (it encrypts TOTP seeds and keys the throttle buckets, so the throttle table holds no IP addresses), plus `SETUP_TOKEN` and `RECOVERY_TOKEN` while they're needed. `wrangler.jsonc` has no `secrets` block, because that block binds only the secrets it lists and would silently drop the optional ones.
- **Logs:** request bodies and query strings are never logged, and invocation logs are off.
- **Throttling:** each sign-in, setup, recovery or agent-collection attempt is counted before it is checked, in one atomic statement, so concurrent requests can't outrun the limit; a successful attempt gives its count back.
- **Audit events:** the event type, actor, client type, item ID and time. No titles, hosts, repositories or other metadata. Clients may upload up to 100 events in one `POST /api/audit` batch, stamped with the upload time. Each event must be about a collection the reporting client can read. Each device or browser session may report 2,000 client events per UTC day; a batch past that is refused whole (429 `TOO_MANY_EVENTS`), and `audit.limit_reached` is recorded once that day. Kept for 90 days; pruning runs once a day by a Cloudflare Cron Trigger, and after each web sign-in.
- **Zone settings:** minimum TLS 1.2, TLS 1.3 on, Always Use HTTPS, and a WAF rate limit on `/api/auth/*`.

## Phases

0. **Repository and crypto core:** the TypeScript crypto package and shared test vectors.
1. **Worker and D1 schema**, with tests.
2. **Web app:** setup, sign-in, lock and unlock, items, TOTP codes, generator, devices, and master password change.
3. **Chrome extension.**
4. **Apple apps and AutoFill extensions** (needs Xcode, and an Apple Developer account to sign and side-load them). The Swift crypto core passes the same test vectors first. Building without Xcode applies only to the Mac service's command-line tool. The code is in [apps/apple](../apps/apple/README.md):
   - **Done:** the Swift core passes the vectors and works against the Worker; every target builds cleanly, and the signed iPhone app runs on an iPhone, linked to the deployed server.
   - **Still to do:** the rest of the [on-device checks](../apps/apple/README.md#checks-for-the-first-device-build), AutoFill among them, and signed Mac distribution.

**Full functionality and security require Full mode:** the Mac components installed system-wide (root-owned files, your admin password) and an Apple Developer account to sign and side-load the apps. Owners without these get **Limited mode**, which works but with stated limitations; [ssh-and-agent-credentials.md](ssh-and-agent-credentials.md#full-mode-and-limited-mode) lists them.

SSH keys and credentials for AI coding agents have a document of their own, [ssh-and-agent-credentials.md](ssh-and-agent-credentials.md). The `agent` collection, its item types, the `agent` device type described above and the Mac service itself are built; [What is built](ssh-and-agent-credentials.md#what-is-built) says what is still missing.

## Test vectors

[`packages/crypto/test-vectors/relocker-v1.json`](../packages/crypto/test-vectors/relocker-v1.json) is generated by [`packages/crypto/scripts/generate-vectors.mjs`](../packages/crypto/scripts/generate-vectors.mjs), a reference implementation that uses only `node:crypto`. The TypeScript package uses WebCrypto and must reproduce it byte for byte, and so must the Swift implementation later. The vectors cover:

- NFKD edge cases;
- Secret Key encoding and its rejection cases;
- the full key schedule;
- wrapped collection keys and write verifiers;
- item ciphertexts, including an `ssh_key` and a `github_app` in the `agent` collection, and a passkey of each key type;
- OpenSSH public-key lines and `SHA256:` fingerprints for Ed25519, P-256, P-384 and RSA 3072, which the crypto tests also check against the real `ssh-keygen`;
- a passkey of each key type: its PKCS#8 private key, the COSE public key every client must derive from it, and an assertion signature every client must verify. The RSA signature must also be reproduced exactly, since PKCS#1 v1.5 has no randomness. ECDSA signatures differ each time, so those two are fixed in the generator, which checks them against their keys;
- cases that must fail: wrong row version, item ID, collection or keyset, a changed byte, and a key from another collection.
