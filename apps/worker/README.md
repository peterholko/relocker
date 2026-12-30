# Relocker Worker

The server, as a Cloudflare Worker, and its schema. It stores and syncs ciphertext, verifies sign-in, and links devices. It never sees the master password, the Secret Key, `muk` or any collection key. The design is in [docs/design.md](../../docs/design.md).

## API

Every response is JSON except the device-approval page. Errors look like `{ "error": { "code", "message" } }`.

| Route | Who | What |
| --- | --- | --- |
| `GET /api/health` | anyone, from any network | Liveness; reads nothing, not even a session or token |
| `POST /api/setup` | needs `SETUP_TOKEN` | Creates the account, keyset, collection keys and TOTP factor, once |
| `GET /api/auth/params` | anyone | `configured`, `keysetId` and the KDF parameters |
| `POST /api/auth/login` | anyone | `{ authKey, totpCode }`; checks `authKey` before TOTP |
| `GET /api/session` | anyone | Who is signed in, their collections and `freshUntil` |
| `POST /api/auth/logout` | web or device | Revokes the current session or device token. A device's lease requests waiting for the iPhone go with it |
| `POST /api/auth/reauth` | web | `{ totpCode }`; makes the session fresh for 10 minutes |
| `POST /api/auth/totp/rotate` | fresh web | `{ authKey, totp: { seed, code } }`. Signs out every other browser and ends every unused linking code |
| `POST /api/auth/recover` | needs `RECOVERY_TOKEN` | `{ recoveryToken, authKey, totp: { seed, code } }`; replaces a lost authenticator |
| `GET /api/keyset` | web or device | Wrapped keys for the caller's collections, and the keyset `version` |
| `GET /api/keyset/rewrap` | fresh web | Every wrapped key, `agent` included, for a master password change |
| `PUT /api/keyset` | fresh web | New KDF parameters, `authVerifier` and exactly the stored collections' wrapped keys, with every write proof and `expectedVersion`. Ends every unused linking code |
| `POST /api/keyset/collections` | Mac agent | Adds the `agent` collection once, at `expectedVersion`, proving `authKey` |
| `DELETE /api/keyset/collections/agent` | fresh web | Removes an `agent` collection with no live items, at `expectedVersion` |
| `GET /api/sync?since=&collections=` | web or device | Rows and tombstones after `since`, paged |
| `POST /api/items` | web, Apple | Create: `{ id, keysetId, collection, ciphertext, writeProof }` |
| `PUT /api/items/:id` | web, Apple | Update, with `expectedRowVersion`; sealed for `expectedRowVersion + 1` |
| `DELETE /api/items/:id` | fresh web, Mac agent (`agent` only) | Leaves a tombstone |
| `GET /api/auth/authorize` | fresh web | Device approval page (OAuth code + PKCE S256) |
| `POST /api/auth/authorize` | fresh web | Approve or deny; redirects to the device's callback |
| `POST /api/auth/token` | anyone | `{ client, code, redirect_uri, code_verifier }` for a device token; the agent may add `previous_device_token`. A code works only while its approving web session is live, unexpired and not idle |
| `GET /.well-known/apple-app-site-association` | anyone | The apps in `APPLE_APP_IDS`, for the sign-in callbacks and credentials; 404 until set |
| `GET /auth/ios/callback`, `GET /auth/macos/callback` | anyone | A plain "return to the app" page, for a browser the app didn't intercept |
| `GET /api/backup` | fresh web | Every wrapped key and live item's ciphertext, for an encrypted backup; refuses more than 16 MiB of ciphertext or 10,000 items with `BACKUP_TOO_LARGE` |
| `POST /api/backup/verified` | fresh web | Records that a backup file was checked in the web app, which is the browser's word |
| `POST /api/export` | fresh web | `{ format: "json" \| "csv" }`; records an unencrypted export before the web app builds it |
| `POST /api/devices/link-code` | fresh web | `{ client: "ios", codeChallenge }`: a one-time code (5 minutes, `expiresIn` seconds) the web app shows as a QR code; the iPhone trades it at `/api/auth/token`. 403 when `SCAN_LINKING` is `off` |
| `POST /api/devices/link-code/cancel` | web | `{ code }`: burns a link code that hasn't been used; answers `{ cancelled }`, false when it already was |
| `GET /api/devices` | web | Live sessions and all unrevoked devices, including expired ones that the owner can still revoke; also the `scanLinking` setting |
| `DELETE /api/devices/:id`, `DELETE /api/sessions/:id` | fresh web | Revoke |
| `POST /api/audit` | web or device | A client event (`login.filled`, `totp.copied`, …), or `{ events: [...] }` with up to 100. Each event must be about a collection the client reads. Each device or browser session may report 2,000 a day (UTC); a batch past that is refused whole with 429 `TOO_MANY_EVENTS`, and `audit.limit_reached` is recorded once that day |
| `GET /api/audit?before=` | web | Events, newest first |

Rules every route follows:
- **Bearer tokens:** a request with an `Authorization` header is judged by that device token alone, with no fallback to the cookie. A rejected token answers `TOKEN_EXPIRED`, `DEVICE_REVOKED` or `TOKEN_UNKNOWN`.
- **Origin:** unsafe requests need the exact `Origin` of `APP_ORIGIN`, unless a device token authenticates them. A token that doesn't resolve exempts nothing: such a request from another origin gets the token's own 401. The PKCE exchange is the only exception.
- **Network:** when `ALLOWED_NETWORKS` is set, a request from any other address gets 403 `NETWORK_NOT_ALLOWED` before anything else runs, the redirect to HTTPS, sign-in and the throttle included. Only `GET` (and `HEAD`) of `/.well-known/apple-app-site-association`, because Apple's servers fetch it, and of `/api/health`, which says only that the server is up, are still answered. The apps and the extension treat the refusal as being offline and carry on from their copies.
- **Sign-in throttle:** counted per IPv4 address or IPv6 `/64`, read as the network lock reads addresses, so `::ffff:203.0.113.7` and `203.0.113.7:4711` are `203.0.113.7`. An address that doesn't parse counts on its own, never in a bucket shared with others. Once a network is over its limit, further attempts are refused without a write.
- **Collections:** Chrome reads `logins` only. The Apple apps read and write `logins` and `passkeys`. Only the web app touches `vault`. The Mac agent reads, writes and deletes only `agent`, which the web app sees only to re-wrap it.
- **Device approval page:** its `form-action` allows only that request's callback origin, and it is served with `Referrer-Policy: same-origin` (every other response uses `no-referrer`), because browsers post a form with `Origin: null` under `no-referrer`.

## Local development

Create `.dev.vars` (gitignored; see `.dev.vars.example`) with a random `SERVER_KEY_B64`, plus a `SETUP_TOKEN` if you will set up a local vault. Keep the one you have if there is a local vault already: a new key can't open its authenticator.

```bash
umask 077
node -e 'console.log("SERVER_KEY_B64=" + require("crypto").randomBytes(32).toString("base64"))' > .dev.vars
```

```bash
npm run d1:migrate:local
```

Build the web app (from the repository root), then start the Worker. It serves the app and the API on http://localhost:8787 with the production CSP:

```bash
(cd ../.. && npm run build --workspace @relocker/web)
```

```bash
npm run dev
```

Rebuild the web app after changing it; a running `wrangler dev` picks up the new files.

## Tests

```bash
npm test
```

- **Default suite:** runs inside `workerd`, Cloudflare's own runtime, with [`@cloudflare/vitest-plugin`](https://developers.cloudflare.com/workers/testing/vitest-integration/). Each test gets a local D1 database of its own with the real migrations, and does the client side with the real crypto package. Nothing in it touches your Cloudflare account. The web app's and the extension's tests run in Node, with this Worker's code on the same kind of database (`test/support/node.ts`).
- **Live smoke test:** `test/live.smoke.test.ts` runs only when pointed at a running `wrangler dev` with a fresh local database. It makes the requests over HTTP, as a client would. It links the Mac service as well, so start the Worker with `npm run dev -- --var MAC_SERVICE:on`, then:

```bash
RELOCKER_LIVE_URL=http://localhost:8787 RELOCKER_SETUP_TOKEN=<the token in .dev.vars> npx vitest run test/live.smoke.test.ts
```

## Deploying

`wrangler.jsonc` is a template: its production block names an example domain and no database. Copy it to `wrangler.local.jsonc`, which git ignores, and put your own values there. `npm run deploy`, `npm run deploy:dry` and `npm run d1:migrate:production` use that copy when it exists. For any other wrangler command that needs your database or domain, add `--config wrangler.local.jsonc`.

You need a Cloudflare account with a domain in it (the free plan is enough), and [Node.js](../../README.md#quick-start). From a clone of this repository, run `npm install`, then from `apps/worker` sign in with `npx wrangler login` and copy the template: `cp wrangler.jsonc wrangler.local.jsonc`.

These steps act on your Cloudflare account. Run them from `apps/worker`:

1. Create the D1 database (`npx wrangler d1 create relocker`) and put its ID in the production `database_id` in `wrangler.local.jsonc`, along with your domain in `routes` and `APP_ORIGIN`. The top-level `database_id` stays a placeholder for local development, so a command without `--env production` can't reach production.
2. Apply the migrations with `npm run d1:migrate:production`. Do it again, just before deploying, whenever an update adds a file to `migrations/`: the new code needs the new schema.
3. Make the two secrets, and set each with `npx wrangler secret put <name> --env production --config wrangler.local.jsonc`, which asks for the value:
   - **`SERVER_KEY_B64`** is 32 random bytes in base64. It encrypts your authenticator's seed in the database, so keep it: with a new one, the authenticator has to be replaced. Make it with `node -p 'require("crypto").randomBytes(32).toString("base64")'`.
   - **`SETUP_TOKEN`** is a one-time password that lets you, and nobody else, create the vault. Make it with `node -p 'require("crypto").randomBytes(24).toString("base64url")'`.

   Or put both in a file and pass it to the first deploy with `npm run deploy -- --secrets-file <file>`, so the Worker never runs without them. Delete the file afterwards.
4. Put the Chrome extension's ID in `CHROME_EXTENSION_IDS`, and the Apple app IDs in `APPLE_APP_IDS`, in `wrangler.local.jsonc` (see the [extension](../extension/README.md) and [Apple](../apple/README.md) READMEs). Choose `SCAN_LINKING` there too (below).
5. Deploy with `npm run deploy`. It builds the web app first, so the two always go together, and attaches your domain as a custom domain. The web app's Settings page then shows the version and commit you deployed.
6. In the zone settings: minimum TLS 1.2, TLS 1.3 on, Always Use HTTPS, and a rate-limiting rule on `/api/auth/*`. The Worker's own throttle, kept in D1, is the authoritative limit either way.
7. Open your domain, create the vault with the setup token, and print your Emergency Kit. Then delete the token: `npx wrangler secret delete SETUP_TOKEN --env production --config wrangler.local.jsonc`.

Replacing a lost authenticator starts here too, with a `RECOVERY_TOKEN` secret ([design](../../docs/design.md#rotating-totp-and-break-glass)). So keep the Cloudflare account's password and second factor where you can reach them without Relocker and without your phone.

The Apple apps' sign-in callbacks work once `APPLE_APP_IDS` lists them: the association file is served from it.

`SCAN_LINKING` decides whether the Devices page can link an iPhone with a one-time QR code, so the phone never signs in to the website:

| Value | What the Devices page offers |
|---|---|
| `on` (the default when unset) | A link code, with a checkbox (not ticked at first) to include the Secret Key, so the phone asks only for the master password |
| `no-secret-key` | A link code that never carries the Secret Key |
| `off` | No link codes: `POST /api/devices/link-code` answers 403, and devices link only through the approval page |

`MAC_SERVICE` turns on the optional [Mac service](../../docs/ssh-and-agent-credentials.md) (SSH keys and agent leases). The service is experimental and has [known problems](../../SECURITY.md#known-problems-in-the-mac-service), so leave this off unless you are trying it out. It is off unless the value is `on`:

| Value | What the server does |
|---|---|
| `on` | The Mac service can link (`client=agent`) and sync its own `agent` collection |
| anything else, or unset | It can't link. A Mac linked earlier is answered 403 `MAC_SERVICE_OFF`, which doesn't revoke it: set `on` again and it works as before. A vault that never used the service has nothing of it: no collection, no device, no events |

Any other value counts as `off`. A deployment that turns it off can't have it turned back on from a web session.

### Keeping it to your own network

`ALLOWED_NETWORKS` makes the server answer only the addresses you list: a home or office connection, say. It takes addresses and CIDR ranges, IPv4 and IPv6, separated by commas. Set it as a secret, so your address isn't in the repository:

```bash
npx wrangler secret put ALLOWED_NETWORKS --env production
```

- **What to enter:** your public IPv4 address, and your IPv6 prefix as a `/64` if your connection has one (each device has its own IPv6 address inside it). `https://<your vault>/cdn-cgi/trace` shows the address Cloudflare sees you at.
- **Away from that network:** the website can't be opened. The iPhone and Mac apps and the extension can fill from the copy they hold for up to seven days after their last full sync, and ask each time. After that they need to reach the server again. They can't save a password or make a passkey meanwhile.
- **If your address changes,** you are locked out until you set the secret again. That goes through Cloudflare's API, not the vault, so it works from anywhere. Deleting the secret opens the vault to every network again.
- **A setting with nothing valid in it refuses everyone,** so a typing mistake can't quietly open the vault.

On Cloudflare, add a firewall rule in front as well. It stops other addresses at Cloudflare's edge, before the Worker runs at all, so it doesn't depend on this code:

1. In the Cloudflare dashboard, open your domain, then **Security → Security rules** (older dashboards: **Security → WAF → Custom rules**).
2. Create a custom rule and choose **Edit expression**.
3. Enter this, with your vault's host name and your own address (use `not ip.src in {203.0.113.7 2001:db8:1:2::/64}` for more than one):
   ```text
   (http.host eq "vault.example.com" and ip.src ne 203.0.113.7 and http.request.uri.path ne "/.well-known/apple-app-site-association")
   ```
4. Choose the action **Block**, and deploy the rule.

Keep both. The rule is the outer wall, and `ALLOWED_NETWORKS` still holds if the rule is ever edited or switched off. If your address changes, update both. The apps and the extension treat Cloudflare's block page the same way as the server's own refusal: as being offline.
