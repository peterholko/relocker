# SSH keys and agent credentials plan

> [!WARNING]
> The Mac service this plan describes is experimental. It has [known security problems](../SECURITY.md#known-problems-in-the-mac-service), and some of the protections below don't hold until they are fixed.

Status: revised after design and security reviews. **S0 (the groundwork in Relocker's crypto package, Worker and web app) is built and tested. S1 verification is largely complete. Of S2–S4, the core rules, leases, sockets, GitHub App token minter, vault linking and iPhone approval format are built and tested; Full mode is ready for the owner to sign, with its binding secret in the team's keychain group, while its other keychain items remain unbuilt (see "What is built").** It extends [design.md](design.md), which now includes the S0 changes. The [review log](#review-log) at the end shows where each design and security review finding was addressed.

## Goals

1. **SSH keys without key files.** No private key ever sits on disk.
2. **Agents get capabilities, not secrets.** AI coding agents never use your SSH key. They push to GitHub over HTTPS with one-hour, single-repository tokens, sign commits through Relocker, and reach your servers with a separate key that works only during a lease. They never receive a private key or anything long-lived.
3. **Agents keep working while you're away.** They can sign, push and open pull requests during an **agent lease** you approved, with no per-use prompts.
4. **Nothing software can click.** Every approval of signing, leases and key changes goes through macOS's own authentication prompt: your password or an Apple Watch double-click. Relocker never draws an "Approve" button.
   - Two exceptions. One is approving a new device link in the web app, a button behind a fresh authenticator code; the device token it produces is useless on its own (see "The service's token").
   - The other is approving a lease on your iPhone (see "Approving from your iPhone"). Its button leads only to Face ID, which the phone's Secure Enclave requires before the key signs, and nothing on the Mac can press it.
5. **The service targets macOS first.** An enrolled iPhone approves leases and does nothing else here. Linux comes later.

**Full functionality and security need two things:** Relocker installed system-wide (root-owned files, your admin password), and an **Apple Developer account** to sign the apps and, later, to side-load the iPhone apps. The signing identity must also be kept out of your daily account's reach. Without these, Relocker runs in **Limited mode**: it works, but with the limitations listed under "Full mode and Limited mode".

**The premise: anything running as you can do what you can.** An AI coding agent running under your macOS user can read `~/.ssh`, use any `ssh-agent` you have loaded, run any program you can, and use any signing identity your keychain hands out freely. That holds even inside Claude Code's sandbox unless reads are explicitly denied. So Relocker leaves nothing usable on disk, exposes keys only through its own sockets, and is honest about what a process running as you can still do (see the threat model).

**Relocker never edits your settings.** It doesn't touch your shell, SSH, git, keychain or agent configuration, and it never deletes your key files. It reports what it finds and prints what to change. It writes nothing outside its own folders: the `ssh` settings for your servers, their known host keys and the public key files all live in the service's folder, and `ssh -F` (or `relocker ssh`) points at them.

## An optional part of Relocker

Everything in this plan is an add-on. Relocker is a password vault without it, and stays one for owners who never want SSH keys or agent leases. These are the guarantees, and what holds each one:

- **Nothing else needs it.** The server, the web app, the browser extension and the iPhone and Mac apps build and run without `apps/service` ever being built. It depends on them, never the other way round.
- **A server refuses it unless you turn it on.** The server's `MAC_SERVICE` setting is off unless it says `on`.
  - While it is off, the Mac service can't link, so no `agent` collection, device or event of its own can come to exist.
  - Turning it off later refuses a linked Mac with its own answer (`MAC_SERVICE_OFF`), not "revoked", so the Mac doesn't wipe its keys. Turning it on again restores it.
  - The server's tests cover all of this, including a vault that never used the service.
- **The web app shows nothing about it** until a vault holds the service's items: they are counted in a backup, and named when a master password change meets them. A vault without them never sees the words.
- **Its code is kept apart.**
  - `apps/service` is its own Swift package.
  - The lease format the iPhone signs is its own module, `RelockerLeases`. The vault's own Apple code (`RelockerCore`, `RelockerApple`, `RelockerUI`) doesn't import it, and neither do the Mac app or the AutoFill extensions. The iPhone app adds its screens (`RelockerLeasesUI`) from one place.
- **On the iPhone it is one menu item.** The Relocker app has "Approve Leases for a Mac" in its settings. Nothing is made until you tap Set Up there, and Remove takes the key away again.
- **What the core does carry:** the names. The data model knows an `agent` collection and its two item types, and the server knows an `agent` kind of device. They do nothing in a vault that never turned the service on.
- **Taking it out again:** revoke the Mac's device in the web app, remove the Mac service's keys there once its items are gone, and set `MAC_SERVICE` back to off.

## At a glance

| Who | Signs in to hosts with | Signs commits with | Pushes over | Approval |
| --- | --- | --- | --- | --- |
| **You** | Your personal Secure Enclave key, over SSH | Your personal key | SSH or HTTPS | Every use: your password, or your Watch if S1 confirms it works for this key |
| **AI agents** | The **agent SSH key**, only on the servers a lease names, and never GitHub | The signing-only **agent key** | HTTPS, with one-hour GitHub App tokens | An **agent lease**: one system prompt, then no prompts until it ends |

Signing and pushing are separate steps. A commit is signed on the Mac before anything is sent, so an HTTPS push carries signed commits just as SSH does. GitHub shows "Verified" when the signing key is registered as a signing key on your account.

## Full mode and Limited mode

Relocker is open source and self-hosted, so each owner builds and signs the apps with **their own** Apple Developer account. The build takes their team ID and bundle identifier as settings, and the keychain access group belongs to their team. How it's signed and installed decides how well it can protect its keys.

| | **Full mode** (required for full security) | **Limited mode** (the alternative) |
| --- | --- | --- |
| **Requires** | An Apple Developer account; the system-wide, root-owned install; and the signing identity kept out of reach (below) | None of these; for owners without a developer account or who won't install system-wide |
| **Signed with** | Your **Developer ID**, with the keychain-access-group entitlement from a Developer ID provisioning profile. Notarizing is optional for builds you make yourself, and only needed to distribute builds to others. | An ad hoc signature |
| **Ships as** | `Relocker Service.app`, with the `relocker` command inside and linked into your `PATH` | The same layout |
| **Secure Enclave keys** | Opaque handles, as in Limited mode, inside the sealed state that only your team's builds can open. | Opaque handles kept only in the service's sealed state and its memory. On this Mac, any program holding a handle can use that key. |
| **Local unlock** | Secure Enclave wrapping, plus the **binding secret** in your team's keychain group, which only builds signed by your team can read. | Secure Enclave wrapping, plus a **binding secret** in the login keychain that only this exact build can read. |
| **Updates** | Stable identity (team and app ID), so no extra prompts | One system prompt per update: the old build hands the binding secret to the new one only after you approve |
| **Replacing the app** | Impossible without your admin password | Possible if installed under your home folder; it shows up as a keychain prompt for the binding secret |
| **iPhone apps** (later) | Side-loaded with your account, like the Mac app | Not available in a lasting way: installs signed with a free Apple ID expire after 7 days |

**Keeping the signing identity out of reach** is part of Full mode. Keychain access is granted to **your team**, not to Relocker specifically. If your Developer ID or Apple Development signing identity sits unlocked in your login keychain, with `codesign` allowed to use it freely, then anything running as you could sign its own app as your team. It could copy Relocker's provisioning profile, which isn't secret, and then use Relocker's keys.
- Keep signing identities in a **separate keychain with its own password**. Unlock it only to build, lock it straight after, and never click "Always Allow" for `codesign`.
- Move any existing signing identities there, including any Apple Development identity in the login keychain.
- Don't store `notarytool` credentials in the login keychain.
- `relocker doctor` reports any signing identity for your team that sits in your keychain search list unlocked, and any stored `notarytool` credentials.
- **A developer account stored in Xcode can make a new identity.** `xcodebuild -allowProvisioningUpdates` creates certificates, App IDs and profiles through any account added in Xcode's settings, and asks for no password. A separate keychain doesn't stop that. Remove the account from Xcode when you aren't building, or build under a different macOS user. `relocker doctor` reports a stored account, and any App Store Connect API key files it finds.
- **Signing as your team is not enough on its own** (if S1 confirms macOS allows the combination). The agent key also requires an **application password**, which the service derives from its own random key, sealed in its state. A program that signs itself as your team still needs that key, and opening it needs the Secure Enclave's unlock key, behind a system prompt that names whoever is asking.

**Limited mode's limitations, as the installer states them:**
- **Copied state can be attacked.** A program running as you can copy Relocker's state and raise unlock prompts. It still has to get past a keychain dialog that names it and needs your login password, but approving two prompts, one of them unusual, loses.
- **Keys aren't tied to Relocker.** Secure Enclave keys are bound to this Mac, not to Relocker. Their handles must never leak from memory, which is why the sandbox's read-deny on the state folder is essential.
- **The app can be replaced** if it isn't installed system-wide. Updates each need a system prompt.
- **Wipe-on-revoke waits until the service is unlocked:** a locked service doesn't check in. Full mode has the same limit.
- **No lasting iPhone or AutoFill apps.**
- **The file-based login keychain is being phased out by Apple,** so Limited mode may stop working in a future macOS.

A bare command-line program can't carry the provisioning profile that Full mode's keychain permissions require, which is why Relocker always ships as an app bundle.
- When the native Mac app (Phase 5) becomes the bundle's main program, the `relocker` command becomes a helper with its own nested bundle and profile.
- The Mac app and the service stay **separate devices** with separate tokens and keys: a service unlocked for days never holds your logins or passkeys keys.

## Where the keys live

| Key | Where the private half lives | Who can use it |
| --- | --- | --- |
| **Your personal SSH key** | Inside the Mac's **Secure Enclave**, as a P-384 key (all three SSH keys are), created with a presence requirement in its access control. | Only after your Mac password, Touch ID, or Apple Watch, for every single use. |
| **The agent key** (signing only) | Inside the Secure Enclave, created **without** a presence requirement, so it can sign during a lease without prompts. Usable after the Mac's first unlock, on this device only, so it keeps working with the screen locked. | Relocker's service, during a lease. In Full mode, only your team's signed apps can use it at all, and only with the application password derived from the service's own key, which opens only with your Mac password or Watch (see "Keeping the signing identity out of reach"). |
| **The agent SSH key** (your servers only) | Inside the Secure Enclave, created without a presence requirement, like the agent key. Registered only on the servers agents may reach, never at GitHub. | Relocker's service, during a lease, and only for the hosts that lease names: the service checks the server's host key before signing and refuses forwarded sign-ins. Full mode's protections are the same as the agent key's. |
| **The approval keys** | Two Secure Enclave keys on the Mac, used only to sign lease approvals: one accepts your Watch or password, the other **your password only**. A third lives in your iPhone's Secure Enclave, behind Face ID, once you enroll the phone. All three are ML-DSA-87 keys, not P-256 (see "Decisions taken"). | The service, to verify that you approved a lease (see Agent leases). |
| **SSH keys you must import** (the exception) | Encrypted in the vault's `agent` collection, decrypted on the Mac only to sign. | The service while unlocked. |
| **The GitHub App private key** | Sealed in the service's state on this Mac, in both modes. S1 found that an imported RSA key in the keychain can still be exported by a process with access, so a keychain item would add little. It isn't stored in the vault, because a lost one is replaced at GitHub in a minute. GitHub issues it as RSA with 2048 bits, its choice, which the Secure Enclave can't hold. | The service, only to mint one-hour tokens. |

- **Agent secrets are not readable on Cloudflare.** The Worker and D1 see agent item ciphertext, collection names, sizes, timestamps and access-control metadata. The specific item type is inside the encryption.
- **Secure Enclave keys can't be exported or backed up.** If the Mac dies, you generate new ones and register them again, which takes minutes.
- **"Enforced by the Secure Enclave" means** the key's own access control is checked by macOS and the chip together. An Apple Watch approval is mediated by macOS, not by the chip alone.
- **The web app and the `agent` collection:**
  - The web app doesn't use, display or normally receive the `agent` key.
  - It does unwrap and re-wrap the key briefly when you change your master password or Secret Key, because every collection key must be re-wrapped under the new `muk` (see S0).
  - So this keeps the key away from everyday web exposure, such as a stolen web session. It doesn't protect against a compromised Worker serving tampered JavaScript while you unlock in the browser. Secure Enclave keys are out of reach either way.

## Agent leases

A lease is how agents work without prompts, including while you're away.

- **What it grants:**
  - signing commits with the agent key;
  - minting one-hour tokens for **named repositories**, with the permissions in the GitHub App item;
  - signing in to **named servers** with the agent SSH key, **as the account named for each**. A lease names a server by its host key, the account and the agent SSH key's fingerprint (`deploy@vps`), and a sign-in that differs in any of the three is refused: an agent leased `deploy@vps` gets no signature for `admin@vps`, even where both accounts accept the same key (since 11 December 2026). On the server the agent has an open shell, so it can do whatever that account there can.
- **What it never grants:**
  - your personal key;
  - any server the lease doesn't name;
  - any repository outside the GitHub App item's `repositories` list. The lease's repositories must be a subset of it.
- **Starting one:**
  1. Run `relocker lease start --repos owner/a,owner/b`, with an optional `--hosts` and an optional `--until` or `--for`, on the Mac. Servers appear in the prompt as `account@name`, and the prompt says that agents keep working while the screen is locked.
  2. The command passes the request to the background service over a **management socket**. That socket is not in any sandbox's allow-list, and the signing and credentials sockets refuse management requests.
  3. **The service itself** builds the prompt text from the request (the repositories, the servers, the end time and the number of days) and asks for approval.
     - It gives the command a **short code**, and puts the same code and the caller's name in the prompt. Approve only a prompt whose code matches the one your terminal shows: any program running as you can ask for a lease, and this is how you tell its prompt from yours.
  4. Approval is cryptographic: the service asks an **approval key** in the Secure Enclave to sign the exact lease parameters, and the key's access control raises the system prompt. The service starts the lease only with a valid signature, so faking the prompt's result gets nothing.
  5. Leases up to 24 hours use the approval key that accepts your Watch or password. **Longer leases use the password-only key**, so you read the details on screen rather than double-clicking a Watch that may not show them.
  6. Prompts time out after about 60 seconds, and only one can be pending at a time. After three refused or timed-out prompts within ten minutes, the service raises no more for ten minutes, so a program can't wear you down with them.
  7. Every lease start posts a macOS notification (what it covers, until when, and whether the Mac or the iPhone approved it) and a log entry, and is reported to the server at once, not in the next batch, so the web app's activity list shows it. The server gets only the event's name, `lease.started`: never the repositories, servers or approver. macOS asks once whether Relocker may send notifications; refusing changes nothing else.
  8. It can't be started over Remote Control alone: an approval needs you at the Mac, or your enrolled iPhone (see "Approving from your iPhone").
- **Length:**
  - The **default is one hour**, at the Mac and for an iPhone request, and the **cap is 7 days** (since 11 December 2026; it was 24 hours). The shortest is a minute at the Mac and 15 minutes from the iPhone.
  - Anything longer than an hour is asked for in so many words: `--for 8h`, `--for 7d` or `--until`. The prompt shows the date it works out to.
  - **Over 24 hours, the terminal, the Mac's prompt and the iPhone's request carry a warning,** and the lease starts only if the Mac is linked and reached your server in the last 15 minutes. Without that, removing the Mac in the web app might never reach it.
  - **The intended routine is a lease per task:** one hour for the server or the repository the task needs, approved at the Mac or from an enrolled iPhone. Longer leases stay possible for longer stretches away.
  - The lease is timed on a clock that keeps counting through sleep (`ContinuousClock`). It ends at the **earlier** of that deadline and the wall-clock time shown in the prompt, so changing the Mac's clock can't extend it.
- **The check-in deadline for long leases:** a lease over 24 hours ends if the service hasn't reached the Worker for **6 hours**. That makes revoking from your phone a reliable stop. The cost is that a Worker outage longer than that ends long leases.
- **Repository check at `lease start`:**
  - Relocker uses a token **limited to metadata**, minted just for this and revoked straight after.
  - It reads the rules the App can see on each repository's **default branch**: pull requests required, at least one approval, stale approvals dismissed, approval of the latest push required, force pushes and deletions blocked.
  - Your terminal and the prompt name any repository that falls short. The check informs and never refuses: you decide.
  - They also say when a lease **mixes private and public repositories**: an agent could copy from a private one into a public one, and `github.com` is an allowed destination.
  - It reads rulesets only, so a branch protected the older way looks unprotected. A lease asked of your iPhone isn't checked: the service doesn't ask GitHub for an iPhone request, so its warnings say only whether the lease is over 24 hours. The request has room for up to eight warnings, which the phone signs with the rest.
  - Settings the App can't read are checked by `relocker doctor` through your own `gh`: classic branch protection, whether Actions may approve pull requests, whether the default workflow token is read-only, and whether the tag ruleset applies to Actions too.
- **While it runs:**
  - no prompts;
  - the service stays unlocked even when the screen locks;
  - every use is written to the local log;
  - `relocker lease status` shows what's active and how the link to your server stands (`--json` for scripts), and `relocker unlock` reminds you "lease active until …".
- **What ends a lease:**
  - it expires;
  - you run `relocker lease end` or `relocker lock`;
  - the service restarts or the Mac reboots;
  - the check-in deadline passes;
  - you revoke the Mac's device from the web app (see "The service's token").

  When it ends, the service revokes the tokens it minted and clears its token cache.
- **What doesn't end a lease:**
  - **idle time:** you may start it in the morning and agents first use it in the afternoon;
  - **a refused or failed request:** otherwise a prompt-injected agent could strand you by asking for the wrong repository;
  - **you coming back and unlocking.**
- **Outside a lease:** agent requests **fail immediately** with a clear message, such as "Relocker: no active agent lease. Run `relocker lease start` on the Mac." Nothing hangs waiting for a prompt nobody will see. The commands print a refusal as `relocker: <reason>: …` and exit with 77; the reason is `locked`, `lease_required` or `scope_denied`, or `service_unavailable` (exit 69) when the service doesn't answer.
- **New repositories:** a request for a repository not in the lease is refused. Adding one means a new `lease start` and a new approval.
- **While you're away:**
  - You can renew a lease from your iPhone, or start the next one within 7 days of the last one ending, as long as the Mac and the service haven't restarted.
  - You can **end** one remotely by revoking the device from the web app. For leases over 24 hours that's reliable, thanks to the check-in deadline. For shorter ones it's best-effort: if the Worker is unreachable, the lease runs to its end.
- **Reboots:** a reboot while you're away ends the lease, with no way to restart it remotely. `relocker doctor` flags automatic restarts for updates.

Leases replace the earlier `per_app` and `while_unlocked` policies. Agent access then never depends on recognizing which app is asking. The caller's identity is still recorded and shown, but only as information.

## Approving from your iPhone

Added on 3 December 2026. You drive agents from your phone, so a lease has to be renewable without the Mac's keyboard. With that in place a lease can be short: the routine was 24 hours, and since 11 December 2026 a request is one hour unless it says otherwise. It was built the same day; the end of this section says what has been checked and what hasn't.

- **What it is:** your iPhone holds a third approval key, in its own Secure Enclave, behind Face ID. The Mac service accepts a lease signed by that key as it accepts one signed by the Mac's approval keys. Nothing on the Mac can produce that signature, so software there still can't approve itself.
- **What the iPhone can approve:** starting, renewing or changing a lease, up to the 7-day cap, over repositories and servers that were already set up at the Mac.
- **What it can't:**
  - unlocking the service;
  - creating or changing keys, adding servers or GitHub Apps, or enrolling another phone;
  - anything after the Mac or the service has restarted.

  Those need you at the Mac.
- **Who can use it:** owners who can keep an app on their iPhone, which in practice means a developer account. An install signed with a free Apple ID expires after 7 days.
- **Which app:** the Relocker iPhone app. The first design, and this document until 12 December 2026, said Relocker OTP; the code has been in the Relocker app since it was first committed (7 December). Two things follow:
  - the approval key is in a Keychain group of the app's own. The AutoFill extension shares another group with the app and can't reach this one;
  - the key belongs to the iPhone's link to your vault (see "When the iPhone is removed").

**Enrolling the phone (once, at the Mac)**
1. In the Relocker app, "Approve Leases for a Mac" creates an ML-DSA-87 key in the iPhone's Secure Enclave, which needs iOS 26 or later. Its access control requires Face ID as currently enrolled (`.biometryCurrentSet`), on this device only. Once a face is added it no longer signs, and it doesn't move to another phone. Beside it the app makes a second key, in software, that requests are sealed to. That one approves nothing.
2. The app leaves both public keys at your server for 10 minutes, and shows their fingerprint: 20 letters and digits.
3. `relocker phone add` asks for the fingerprint, and you type it from the iPhone's screen. The service fetches the keys and refuses them unless the fingerprint is theirs, so a server can't put its own in. Then it raises a system prompt that shows the fingerprint again, and a code, which you compare with your terminal. Both come before the phone's name, the one thing in the prompt that whoever asked could choose. A name may hold letters, digits, spaces and a few marks, up to 32 characters, so it can't pass for part of the prompt. It uses the **password-only** approval key.
4. The service keeps the phone's public keys in a record signed by that approval key, and checks the signature every time it reads the record. Swapping in another phone's keys therefore needs your Mac password.

**Without the server,** the app gives the approval key as one line of about 3,500 characters, to carry to the Mac however is convenient. `relocker phone add <line>` enrolls it, and the fingerprint is then compared by eye. An iPhone enrolled this way approves by copy and paste only.

One phone at a time. `relocker phone rm` removes it, behind the same approval key's prompt. `relocker phone list` shows it.

**When the iPhone is removed, forgotten or lost**

There are two halves, and each needs its own step:
- **At the Mac, run `relocker phone rm`.** The Mac trusts the enrolled key until then. Unlinking the iPhone in the web app doesn't change that, because the Mac isn't told.
- **In the web app, unlink the iPhone.** It deletes its vault copy and its approval key the next time it hears from the server. An iPhone kept offline hears nothing, which is why the step at the Mac comes first.

On the iPhone, the key lasts exactly as long as the link it was made under:
- The key's own record names that link, with a random name the iPhone makes each time it is linked.
- Either the app or its AutoFill extension can learn of the removal first. The extension wipes the link but can't reach the key. So the app compares the two at every launch, each time it comes to the front, before Face ID and again before it hands out an approval. A key whose link is gone or replaced isn't used, and is deleted.
- Linking the iPhone again, for whatever reason, means setting up approvals again: `relocker phone rm` at the Mac, then enroll the new key.
- If iOS refuses to delete the key, it stays blocked, the screen says so, and each later opening tries again. The same goes for the vault's copy: a wipe that couldn't finish is noted before it starts, nothing it left is used, and the iPhone can't be linked again until it has finished.
- A key made before this was recorded (12 December 2026) names no link, so it is deleted too.

**Renewing a lease from the phone**
1. You ask Claude to renew, or run `relocker lease renew` yourself. With no options it asks for the current lease's repositories and servers for another hour. `--repos`, `--hosts`, `--for` and `--until` ask for something different. The command prints the whole request first, and marks what it carried forward from the last lease rather than what you named.
2. The service creates a **request**. It holds a random 128-bit number, the repositories, the servers (each with its host-key fingerprint, the account the agent signs in as, and the agent SSH key's fingerprint), the start and end times, the Mac's name, and the Mac's warnings: today, only that the lease is over 24 hours. A request lasts 10 minutes, and a new one replaces the old. Asking again for the same thing sends nothing new. A lease started at the Mac also drops a waiting request, which was made against the lease it replaces.
3. The service seals the request to the iPhone's second key and sends it through your server.
4. You open Relocker on the iPhone, and the request shows by itself. The app shows everything in it, and marks whatever the last lease approved on this phone didn't have: a new repository, a new server, a server with another account or agent key, a longer lease. There is no notification: the agent says in its chat that it is waiting.
5. "Approve" makes the Secure Enclave key sign the request. The key's own access control raises Face ID at that moment, so the app can't sign without it. "Decline" sends a no. The answer goes back sealed, and the two are the same length, so the server can't tell them apart.
6. The service checks the signature against the request it is holding, with the enrolled phone's key. If it matches and the request hasn't expired, the lease starts or is extended. An approval works once. `relocker lease wait` tells the agent how it ended.

**Copy and paste** does the same with no server in between. `relocker lease renew --paste` prints the request as one line. You paste it into the app, and it gives the approval as a line of about 6,200 characters for `relocker lease approve <line>`. `lease renew` prints the line, with the reason, whenever it can't send. The line is found inside whatever you paste, so words copied along with it from a chat don't matter; two request lines at once are refused.

**What a request can't do to you:**
- **It can't change while you read it.** If a newer one arrives, the app keeps the one on the screen, turns Approve off and says so.
- **It can't flood you.** The Mac sends at most 5 in 10 minutes, and none for 10 minutes after 3 in a row are declined or go unanswered. Pasting still works.
- **It can't be trusted for where it came from.** A hostile server could make one up. Approving it starts nothing, because your Mac isn't holding it.

- **The server, or the chat, is only the carrier.** The request and the approval can pass through your server, Claude, Remote Control or a clipboard without trusting any of them.
  - The phone signs exactly what it showed.
  - The service compares against its own copy of the request, so a request altered on the way to the phone produces a signature the Mac refuses.
- **Neither pasted line is a secret.** The request reveals repository and server names. The approval is useless after one use or 10 minutes.
- **A fourth socket, `approvals.sock`,** takes two messages and nothing else: "make a request" and "here is an approval".
  - It is allowed into the sandbox, because Claude has to reach it while you're away.
  - That is safe because a request does nothing until your face approves it, and an approval is checked against the enrolled key.
  - `management.sock` stays out of the sandbox.
- **Any program can make a request,** as any program can ask for a lease at the Mac. What stops it is the phone's screen: **read it, and approve only a request you asked for.** A renewal identical to the last lease says so in one line; anything else is spelled out.
- **What is signed:** the bytes `relocker-lease-approval-v3`, a zero byte, and the SHA-512 of the request in Relocker's canonical JSON, with ML-DSA-87 (FIPS 204) and no context string. The format and its test vectors live in `RelockerLeases`, a module that both the service and the Relocker iPhone app build from.
  - **Version 2 of the request** (11 December 2026) names each server's account and agent key. The Mac and the iPhone changed together: a request of the older form is refused on the iPhone with "update Relocker on the Mac", and an approval of it never verifies, since its label was v2. The Mac's own approval keys sign `relocker-lease-mac-v2`, which names the same fields.
- **Every phone approval is recorded** as a lease start at the Mac is: a notification and the local log say it was approved on the iPhone, and the server gets the bare `lease.started` event at once.

**Renew before the lease ends, or within 7 days after**
- A phone approval needs the service running and unlocked, because unlocking takes the Mac's own prompt.
- So when a lease ends because its time is up, or because the check-in deadline passed, the service **stays unlocked for 7 days and serves nothing**: no signatures and no tokens. In that window a phone approval starts the next lease. After it the service locks, and the next lease starts at the Mac.
- **Why 7 days:** with 24-hour leases, a one-day window would lock you out for the rest of a trip after two days without renewing. The window lets nothing act, since every lease in it still needs your face, so its cost is the `agent` key staying in the service's memory for longer.
- There is no window after `relocker lease end`, `relocker lock`, a revocation or a restart. Those lock at once.
- In a lease's last 2 hours, the credential helper and `relocker lease status` say how long is left, so the agent you're working with can tell you. After it ends, a refused request says that `relocker lease renew` starts the next one.

**What it doesn't solve**
- **A restart.** After the Mac or the service restarts, the service is locked and the phone can't help.
- **A lost phone.** Nobody can approve with it without your face. Until you remove it at the Mac, leases can't be renewed remotely.
- **Fatigue.** Face ID is quick, and a request you didn't read is a request approved. The marked differences are there to make the dangerous ones look different.

**Built.** The key, the screens and copy and paste since 3 December 2026; carrying requests through your server since 16 December 2026.
- **On a real iPhone:** the Relocker app made its key in the Secure Enclave and approved a pasted request, with one Face ID prompt. A real iPhone had refused an approval obtained beforehand and handed to the Keychain, so the key asks for itself.
- **Not yet on a real iPhone:** a request that comes through the server, and how long the round trip takes. The app's README lists [the checks](../apps/apple/README.md#checks-on-a-real-iphone).

## The service's token

When you link the Mac tool, the server issues it a device token: its login to your Relocker server. It uses the token to sync encrypted `agent` items, upload activity events, and check in for revocation. The token can't unlock anything; your keys come from your master password, Secret Key and the Secure Enclave.

- **Where it's stored:**
  - In both modes it's encrypted with the rest of the local state, so check-ins, renewal and revocation work only while the service is unlocked.
  - Full mode was to keep it as its own keychain item, readable while the service is locked. That was dropped on 12 December 2026: any program signed by your team could have read it without your Mac password.
- **It renews on use, with no hard limit.** Each use extends it to 90 days from that moment; you chose this over a suggested one-year cap.
  - In practice it never lapses on a Mac that's running. You re-link only if you revoke it, the Mac goes 90 days without running Relocker, or you set Relocker up again.
  - The iPhone's token renews the same way, since 13 December 2026. Chrome's 30 days and the Mac app's 90 days stay fixed.
- **Expiry never stops work.** If the token lapses, signing, leases and GitHub tokens keep working. Syncing pauses, and activity events queue up (up to a limit) until you re-link.
- **Three distinct answers from the Worker:**
  - **Expired:** keep working and say "re-link when convenient".
  - **Unknown token** (no such row, for example after a database restore or reset): treated like expired, **never** like revoked.
  - **Revoked:** only an explicit revocation on the device's row. The service ends the lease, revokes minted tokens, locks and **wipes**.
- **What a wipe deletes, and what it keeps:**
  - **Deletes:** the agent key, the `agent` collection key, the device token, the ciphertext cache, the GitHub App credentials held in memory, and any queued activity events. Queued events are lost, and the wipe itself is recorded in the local log.
  - **Only the current state file, as built.** The service's key and `unlock.json` stay, so an older copy of the state still holds the wiped handles for whoever can unlock it, and they still sign on this Mac. The service refuses an older copy; a program made to read one, on this Mac and with your Mac password, would not. A secret whose deletion would close this was dropped on 12 December 2026.
  - **Keeps:** **your personal SSH key**, because a compromised Worker faking "revoked" must not destroy a key you can't recover. Responding to a stolen Mac means unregistering its public key at GitHub and your servers.
  - **Afterwards:** re-link, and register a new agent signing key.
- **Re-linking revokes the Mac service's previous device,** so an old token doesn't live on for 90 days. The service names it by its old token, never a bare device ID, so another link can't revoke the real service.
- **Why a long life is acceptable:**
  - A stolen token yields only `agent` ciphertext and the wrapped key, which are useless without your master password and Secret Key.
  - It can't write or delete anything, because those need the collection's write proof.
  - The device list shows when each device was last used, so you'd spot a token in use somewhere it shouldn't be.

## Data model (S0)

- **A fourth collection, `agent`, created lazily.** It isn't part of setup.
  - `relocker link` creates it on first unlock, through a new endpoint that adds a collection to the active keyset. It sends the wrapped key, the write verifier and `authKey`, which proves the master password and Secret Key, so one approved link alone can't plant a collection nobody can open. The server refuses if the collection already exists.
  - A fresh web session can remove an `agent` collection that holds no live items (`DELETE /api/keyset/collections/agent`). That's the way out of one whose key doesn't open with the master password, which would otherwise block every master password change; the web app offers it when that happens.
  - Setup keeps requiring the three core collections.
- **Keyset version (compare-and-swap):**
  - The keyset gets a `version` that increases with every change.
  - Both `PUT /api/keyset` and the add-collection endpoint must send the version they started from, and fail with a conflict if it moved.
  - `PUT /api/keyset` must also send exactly the set of collections the keyset has, checked in the same batch. A master password change and a new `agent` collection can then never race into an `agent` key wrapped under a password nobody can derive.
- **Server permissions:**
  - The new `agent` device type reads and writes only the `agent` collection, and may delete items in it with the write proof. It isn't a web session, so the web app's fresh-TOTP rule for deletes can't apply to it.
  - The web app's readable collections become `logins`, `passkeys` and `vault`. The master-password-change flow fetches the wrapped `agent` key separately, and only with a fresh TOTP.
- **Item types** (these live in `packages/crypto/src/collections.ts`, not in the schema):
  - `ssh_key`:
    - `title` and `comment`
    - `algorithm`: `ecdsa-p384` for Secure Enclave keys, or `ecdsa-p256`/`ecdsa-p384`/`ed25519`/`rsa` for vault-held ones, which are keys you import: the service makes none of those. An RSA public key must be at least 3072 bits
    - `publicKey` and `fingerprint`
    - `role`: `personal` or `agent`
    - `storage`: `secure_enclave` (with `deviceId`, plus a keychain tag in Full mode or `seKeyHandle` in Limited mode) or `vault` (with `privateKeyOpenSsh`)
    - `purposes`: `login` and/or `git_signing`; the agent key is `git_signing` only
    - `hosts`: pinned host-key fingerprints
    - `allowForwarding`, default false
  - `github_app`:
    - `appId` and `installationId`
    - `privateKeyPem`
    - `repositories`, the allow-list that every lease must fall within
    - `permissions`
  - Leases are not stored anywhere. They live in the service's memory, so restarting the service ends them.
- **Schema `CHECK` lists to change:**
  - `keyset_collections.collection` and `items.collection` gain `agent`;
  - `devices.client_type`, `authorization_requests.client_type` and `authorization_codes.client_type` gain `agent`.
- **Worker code that lists clients:**
  - `ClientType` and `DeviceClientType`, `deviceClient`, `CLIENT_NAMES`, `sanitizeLabel`'s fallback label, and `DEVICE_TOKEN_DAYS`;
  - the capability tables.
- **Audit events:**
  - New client audit events: `ssh.signed`, `ssh.refused`, `github.token_minted`, `lease.started`, `lease.ended` and `agent.wiped`.
  - `POST /api/audit` accepts a batch of events, not one per call.
- **Tokens** (`apps/worker/src/auth.ts`):
  - `resolveDevice` extends an `agent` or `ios` token's expiry to 90 days from now on use, with no hard limit.
  - Separate answers for expired, unknown and revoked, as above.
  - Linking accepts the Mac service's previous device token and revokes that device.
- **Linking with a loopback redirect** (RFC 8252):
  - For `client=agent` only, `redirect_uri` may be `http://127.0.0.1:<any port>/callback`. Every other client keeps exact-match URIs.
  - The approval page's `form-action` gets that request's exact origin, not a wildcard. Today it's set per path, so it needs to become per request.
  - The page states what the Mac service's device receives: only the `agent` collection.
- **Rollback protection, as for the other clients:**
  - The service keeps a local ciphertext cache with per-item version marks and the sync cursor.
  - It refuses older versions, and a cursor that goes backwards, so a compromised Worker can't replay a laxer key setting or hide a delete.
  - Signing works offline from the cache. Minting tokens needs GitHub, not the Worker.
- **`design.md` updates:**
  - "three collections" becomes four;
  - the token lifetime list, the capability matrix and the client storage table gain `agent`;
  - Phase 5 notes that avoiding Xcode applies only to the Mac command-line tool.

### Model changes planned for S2

These come from the 3 December review. None is built: S0's code still has the model above, and nothing writes `agent` items yet, so changing it costs nothing now. Each waits on the S1 check named.

- **`ssh_key.storage` gains `keychain`:** an `ecdsa-p384` key held in the Mac's keychain, with `deviceId` and a keychain tag, Full mode only. Today a P-384 key can only be `vault`, which syncs it and leaves the prompt to Relocker's own code. (S1: a keychain-held P-384 key behind a presence requirement.)
- **`ssh_key.allowUnbound`,** default false: whether sign-ins from clients that send no `session-bind` are accepted (see Requests).
- **`github_app.privateKeyPem` becomes optional:** in Full mode the item carries a keychain tag instead, and the key isn't in the vault. (S1: importing an RSA key that can't be exported.)

## Requests: what the service accepts (fail closed)

- **Four sockets, each with one job:**
  - `signing.sock` serves the SSH agent protocol;
  - `credentials.sock` serves the git credential helper;
  - `approvals.sock` makes lease requests for your iPhone to approve, and takes the approvals back;
  - `management.sock` handles everything else that changes state.

  Only the first three are ever allowed into a sandbox. Each refuses the others' requests.
- **Listing keys:** returns only the public keys allowed for the current operation kind.
- **Signing in to a host** (SSH user authentication), personal key only. Accepted only when **all** of these hold:
  - it follows a `session-bind@openssh.com` message whose host-key signature verifies;
  - the session ID inside the request matches;
  - the connection didn't come through another server, unless the key has `allowForwarding`. When `ssh -A` passes an SSH agent on, it first marks the connection with the server it passes through; any request on a connection carrying that mark is refused, sign-ins and git signatures alike. Agent keys can never allow it;
  - the key has `login` among its purposes.
- **Signing in to a host with the agent SSH key**, during a lease. All of the above, and also:
  - the request uses `publickey-hostbound-v00@openssh.com`, naming the same host key the connection was bound to;
  - the key knows that server by its host key, **with an account**, and the user name in the request is that account. OpenSSH puts the user name inside the bytes it asks the agent to sign ([RFC 4252, section 7](https://www.rfc-editor.org/rfc/rfc4252.html#section-7)), so this is checked on what is signed, not on what the client says elsewhere;
  - the lease names that host key, that account and this key's fingerprint, all three.

  A server an agent SSH key learned before Relocker kept the account (before 11 December 2026) has none, so it can't be leased until it is added again with `relocker host rm` and `relocker host add <name> <user>@<address>`. `relocker ssh list` marks such servers. Whether a request is still allowed is checked again after the Secure Enclave signs and before the signature leaves the service.
- **Hosts:**
  - Hosts are identified by **host-key fingerprint**. A name is shown only from GitHub's built-in published keys or from the key's pinned `hosts`.
  - Names from `known_hosts` are shown as unverified hints, because anything running as you can edit that file.
  - Clients that send no `session-bind` (libssh2, Go's ssh package, paramiko) **are refused**, unless the key has `allowUnbound` set. It is off by default, and changing it is a management action. With it set, the prompt says "unknown host".
  - The prompt shows the **user name** in the request as well as the host, and the caller.
- **Signing a commit:** an `SSHSIG` request in the `git` namespace, from a key with `git_signing`. The agent key requires an active lease.
- **Everything else is refused:**
  - requests it can't parse;
  - other `SSHSIG` namespaces;
  - host-based authentication;
  - certificate signing;
  - RSA signatures without the SHA-2 flags (that is, SHA-1);
  - adding, removing or locking identities.
- **Management**, on `management.sock` only, always approved through an approval key's system prompt raised by the service:
  - creating or removing keys;
  - changing purposes, hosts or forwarding;
  - importing a GitHub App or changing its repositories;
  - enrolling or removing the iPhone that may approve leases;
  - starting a lease.

  Each prompt shows the old and new values. The service also turns these away, and unlocking with them, when it can see that a known AI agent's program is behind the command; that check is advisory, since a process can shed its parentage, and the approval key is the real gate. Ending a lease and locking are never turned away.

## GitHub credentials for agents

- **Interim, until S3:** a fine-grained personal access token.
  - Scoped to the repositories agents work in, with Contents read/write and Metadata read. Add Pull requests write only if needed.
  - Expires in 30 days.
  - Stored in the Keychain and handed over through `gh`.
  - **It has no merge barrier:** pull requests it opens are authored by you, so requiring an approval would block you as well.
  - `gh auth token` will print it to any program running as you.
- **The goal (S3): GitHub App tokens.**
  - **App setup:** a private GitHub App with Contents read/write, Metadata read and Pull requests write. No Workflows, Administration or Issues. Installed only on the chosen repositories.
  - **Rulesets on each repository** (`relocker doctor` and the lease check verify them):
    - On the default branch:
      - pull requests required, with **at least one approval**;
      - **dismiss stale approvals when new commits are pushed**;
      - **require approval of the most recent reviewable push**;
      - no force pushes, no deletion.
    - A **tag ruleset** blocking tag creation, update and deletion by the App.
    - The repository setting **"Allow GitHub Actions to create and approve pull requests" turned off**, so no workflow can approve an agent's own pull request.

    Together these mean the App can open a pull request, and can even turn on auto-merge, but nothing merges until you approve the latest push.
  - **The credential helper:**
    - `relocker sandbox-config git` prints the lines, using absolute paths.
    - First an **empty helper line**, which stops Apple's system-wide `osxkeychain` helper from storing and replaying the tokens. Then Relocker's helper and `useHttpPath`.
    - The helper returns the username `x-access-token` and ignores `store` and `erase`.
    - It is a thin client that asks the running service over `credentials.sock`. Only the service holds the App key.
  - **Minting tokens:**
    - During a lease, and only for leased repositories. The one exception is the metadata-only token used by the lease check.
    - Each token is limited to the one repository git asked about, with the item's permissions.
    - Tokens are cached per repository for the lease, never across leases.
    - They are revoked when the lease ends, or on lock, **while the service is running**. After a crash or reboot, or a token already handed to git or to an `exec` child, it stays valid until it expires (up to an hour). Revocation is the only control over copies.
  - **For `gh` commands:** `relocker exec --github --repo owner/name -- gh pr create …` runs one command with a token minted for that repository.
  - **The limits, stated plainly:**
    - git's helper can't tell a fetch from a push.
    - Contents write also covers other branches and releases. Tags are blocked only by the tag ruleset.
    - A minted token can do anything its permissions allow, for up to an hour. A read-only App installation can be added for repositories agents only need to fetch.
- **Whose name is on agent commits:** the agent key is registered on your account, so GitHub shows its commits as verified by you. A signature isn't tied to a repository: during a lease the agent key signs any commit it is handed. Registering the key on a separate bot account instead is an open question.
- **Other automation runs agent code:**
  - Keep any GitHub Actions secrets in deployment environments that require approval.
  - **Any build system that builds pushed branches or tags runs code an agent wrote,** with whatever secrets that system holds. Cloudflare Workers Builds and Pages preview deployments are examples. Keep secrets out of preview builds of leased repositories.
  - **GitHub Actions is one of them.** An agent's branch is in the same repository, so its workflow runs get the repository's secrets and workflow token, unlike a fork's. Keep the default workflow token read-only, make the tag ruleset apply to Actions too, and don't let a workflow on a non-default branch publish or deploy through OIDC.

## Sandboxes and containers

The goal: inside an agent's sandbox, Relocker's signing and credentials sockets are the only credential paths.

**Claude Code's sandbox**, as documented on 26 November 2026:
- It's off by default.
- When on, it restricts writes, but reads cover most of the machine, `~/.ssh` included.
- It covers shell commands only. Hooks, MCP servers, `!` commands and computer use run outside it.
- It falls back to running commands unsandboxed unless `sandbox.failIfUnavailable` is set.
- Retries outside the sandbox are allowed unless `sandbox.allowUnsandboxedCommands` is `false`.
- Network access goes through a proxy, so plain `ssh` can't connect out. That's one more reason agents use HTTPS for GitHub.
  - `ssh` does get out when its `ProxyCommand` tunnels through that proxy, and then only to hosts in `allowedDomains` (see "Platform verification summary"). That is how agents reach your servers without `ssh` being excluded from the sandbox.

`relocker sandbox-config claude` prints (never applies) a snippet like this, with this Mac's paths. `management.sock` is deliberately absent.

```json
{
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "filesystem": {
      "denyRead": ["~/.ssh", "~/.aws", "~/.gnupg", "~/Library/Application Support/Relocker/state"]
    },
    "network": {
      "allowedDomains": ["github.com", "api.github.com"],
      "allowUnixSockets": [
        "/Users/<you>/Library/Application Support/Relocker/service/signing.sock",
        "/Users/<you>/Library/Application Support/Relocker/service/credentials.sock",
        "/Users/<you>/Library/Application Support/Relocker/service/approvals.sock"
      ]
    }
  },
  "permissions": {
    "deny": ["Read(~/.ssh/**)", "Edit(~/.ssh/**)", "Read(~/.aws/**)", "Read(~/.gnupg/**)", "Read(~/Library/Application Support/Relocker/state/**)"]
  }
}
```

- **The read-deny on Relocker's state folder:** it is essential in Limited mode, and still good practice in Full mode. The folder holds the ciphertext cache and, in Limited mode, the locally wrapped `agent` key and the device token.
- **Two kinds of deny rule:** the `Read`/`Edit` rules govern Claude's own file tools and are also merged into the sandbox. `denyRead` governs the commands the sandbox runs.
- **The sockets get their own folder** (`Relocker/service/`), separate from `Relocker/state/`.

**Containers and VMs:**
- Never mount `~/.ssh`, and never forward the system `ssh-agent`.
- The credentials and management sockets are never forwarded, so containers can't mint tokens or change anything.
- The best pattern is for the agent to commit in the container and for you (or a host-side agent with a lease) to push.
- If a container must sign commits, forward only the signing socket. It's still bound by the lease.

## Installation

**First, turn it on at your server:** set `MAC_SERVICE` to `on` and deploy. Until then the server refuses the Mac service (see "An optional part of Relocker").

The installer offers two locations; the running app then works out which mode it's in:

| Install | Where | Cost |
| --- | --- | --- |
| **System-wide** (part of Full mode) | `Relocker Service.app` in `/Library/Relocker`, the launch file in `/Library/LaunchAgents`, and `/usr/local/bin/relocker`, all owned by root | Your admin password now and for each update |
| **Just for me** (Limited mode) | `~/Applications/Relocker Service.app` and `~/Library/LaunchAgents` | No admin password |

- **The running binary decides its mode,** not the installer. It is in Full mode only when all of these hold:
  - it is signed by your team;
  - its keychain entitlement works, proven by writing and reading back a test keychain item;
  - **every** folder above its program and its launch file is owned by root and can be changed by nobody else, and the launch file starts that program. A folder whose owner or access control list can't be read doesn't count as locked.
- **Not in `/Applications`.** On an ordinary Mac its group, `admin`, can write there, so a program running as an administrator could swap the app without a password. The installer uses `/Library/Relocker` and never changes the permissions of a system folder.
- **The link in `/usr/local/bin` is a convenience.** The launch file names the program itself. Where others can change that folder, the installer makes no link.
- **Before a Limited mode install completes,** the installer lists Limited mode's limitations and asks you to confirm them. It names which requirement is missing.
- **`relocker doctor`** repeats which mode you're in, and why. It's a point-in-time check: a shell alias or `PATH` entry could make `relocker` mean something else, and a shadowed `doctor` could lie. So it also tells you the absolute path to run it by.
- **Either way, Relocker runs as you, never as root.** Root only owns the installed files, so programs running as you can't replace them.
- **Signing:**
  - Full mode is signed with your Developer ID, using the hardened runtime and the keychain-access-group entitlement from your Developer ID provisioning profile. Notarizing is optional.
  - Limited mode is signed ad hoc, with the hardened runtime.
  - **No build that holds real keys carries the debugging entitlement** (`get-task-allow`). It would let any program running as you read the service's memory, and development builds get it by default. `relocker doctor` checks its own entitlements.
- **Absolute paths:** the launch file and the printed git and SSH lines use the binary's absolute path.
- **Moving to Full mode later:** run the installer with `--system`. A Limited setup can't be opened by a build your team signs, so the installer moves it aside with its build, and you set up again with new keys.
- **The toolchain:**
  - Building and running tests require a current Xcode toolchain (Swift 6+ with Swift Testing) along with `codesign`, `pkgbuild`, `productbuild` and `notarytool`.
  - The App ID and the Developer ID provisioning profile are created on Apple's developer portal.
  - The aim is no Xcode project requirement for the Mac tool; S1 checks that assembling and signing the bundle works from the command line. The iPhone apps (Phase 5) require Xcode regardless.

## The Mac tool

A SwiftPM package, `apps/service`, whose binary is assembled into `Relocker Service.app`:

| Command | What it does |
| --- | --- |
| `relocker link https://<server>` | Links this Mac (PKCE with a loopback redirect), revokes this Mac's previous link if there was one, and creates the `agent` collection if needed. Asks for the Secret Key and master password, which aren't kept. `relocker link` alone says how the link stands. |
| `relocker unlock` / `lock` | Unlock is one system prompt, with a code. Lock revokes tokens and ends any lease. |
| `relocker lease start` / `status` / `end` | Agent leases, over `management.sock` (above). |
| `relocker lease renew` / `wait` / `approve` | Sends a request to your iPhone through your server, waits for the answer, and takes a pasted approval, over `approvals.sock`. `renew --paste` prints the request as a line instead. |
| `relocker phone add` / `list` / `rm` | Enrolls or removes the iPhone that may approve leases, over `management.sock`. |
| `relocker service` | The background service, with its four sockets. |
| `relocker service launch-file` | Prints the file that has macOS start the service when you log in. The installer puts it in place. |
| `relocker setup` | Once: makes the service's key and the approval keys. It raises no prompt. |
| `relocker ssh new` / `list` / `rm` / `pub` | Creates Secure Enclave keys (personal, agent SSH or agent signing). The public halves are written to `keys/` in the service's folder. |
| `relocker host add` / `rm` / `list` | The servers an agent SSH key may sign in to: a name, the server's host key and its address. The service then writes `ssh_config` and `known_hosts` in its own folder. |
| `relocker ssh <server> [command]` | `ssh -F` with those settings, and nothing more, so `rsync -e` and `scp -S` can use it too. |
| `relocker github-app import` | Stores a GitHub App's credentials. |
| `relocker git-credential` | git's credential helper, a thin client. |
| `relocker exec --github --repo owner/name -- …` | Runs one command with a token minted for that repository. |
| `relocker sandbox-connect %h %p` | An `ssh` ProxyCommand that goes through Claude Code's sandbox proxy, so `ssh` reaches only the servers the sandbox allows. Outside a sandbox it connects directly. |
| `relocker sandbox-config claude` / `git` / `ssh` | Prints the Claude Code snippet, the git helper and signing lines, and the `~/.ssh/config` lines. |
| `relocker doctor` | A read-only health check (below). |

- **Why Swift:** the Secure Enclave, the keychain, the system prompt and peer identification are native APIs. The Swift crypto core the Apple apps need gets built and checked against `relocker-v1.json` now.
- **Where the master password and Secret Key go:**
  - `relocker link` derives the keys inside the command you ran. It puts the `agent` key straight into the service's sealed state, in both modes, and the background service reads it from there. `relocker unlock` asks for neither.
  - **Nothing secret crosses a socket,** so a program that replaces a socket file learns nothing.
  - Run these two commands by their absolute path, which `relocker doctor` prints. A shell alias named `relocker` could otherwise collect both secrets, and those two open your logins too.
- **The command checks who it is talking to.** Before any management request it reads the listener's audit token and checks its code signature: your team and Relocker's identifier in Full mode, the same build as itself in Limited mode.
- **Local state:**
  - **Full mode, as built:** the same sealed state and Secure Enclave handles as Limited mode, but the binding secret and the generation number are in your team's keychain group, readable only by builds signed by your team. The device token stays in the sealed state (see "The service's token"). The SSH keys stay handles: keeping them as keychain items was the original design, and was dropped on 11 December 2026 (see "Decisions taken").
  - **Limited mode:** the service's own key is wrapped by a Secure Enclave key (ML-KEM-1024), combined with the login-keychain binding secret. The `agent` collection key and the device token are in `Relocker/state/` with everything else, encrypted under the service's key (see "What is built" for why it isn't the `agent` key itself).
  - **Old copies are refused.** Each save of `Relocker/state/` raises a generation number kept in the keychain, as the Apple apps do. A copy put back from earlier, or deleted, is refused and reported, so that a program running as you can't undo a key's settings by restoring yesterday's folder. **This has a gap today:** such a program can get around it by changing `unlock.json` first ([known problems](../SECURITY.md#known-problems-in-the-mac-service)).
- **Prompts from a background service:** the service runs as a launch agent with no window, so it raises system prompts on your desktop session. S1 confirms how they look and time out.
- **The caller's identity:**
  - The service reads the peer's audit token (`LOCAL_PEERTOKEN`, not just its PID).
  - It walks up to the **nearest** known agent, such as `claude` or the Claude app, before falling back to the outermost app.
  - The result appears in logs and prompts. It isn't used to decide access.
- **SSH and git setup lines:**
  - **SSH:** the service writes the settings itself, in its own folder, one `Host` per server: its address, the host key Relocker was given for it (checked strictly, under the server's name), `IdentityAgent` pointing at the signing socket, the public key file with `IdentitiesOnly yes`, no agent forwarding, no shared connection, and the `ProxyCommand` that goes through the sandbox's proxy. Use them with `ssh -F`, or `Include` the file from your own `~/.ssh/config`.
  - **git:** `gpg.format ssh`, plus `user.signingkey` set to the agent key's or your key's public key, given literally with `key::`, so git asks the service.
- **Audit:**
  - Events are batched and sent every few minutes, with the item ID and device only, so the server doesn't learn the timing of each signature.
  - A detailed local log keeps operation, caller, host fingerprint and repository.
- **`relocker doctor`** reports and prints fixes, but changes nothing. It checks:
  - **mode and install:**
    - the mode (Full or Limited) and which requirement is missing;
    - the ownership of every folder on the app's path, and what `relocker` resolves to in your shell;
  - **signing identities:** any signing identity for your team in your keychain search list that is unlocked or freely usable by `codesign`, any stored `notarytool` credentials, a developer account stored in Xcode, and App Store Connect API key files;
  - **its own build:** hardened runtime on, and no debugging entitlement;
  - **leftover SSH exposure:**
    - private key files readable on disk, each with a retire-after-replacing checklist;
    - keys loaded in the system `ssh-agent`;
    - where `SSH_AUTH_SOCK` points;
  - **sandbox and git:**
    - Claude Code's sandbox settings against the snippet;
    - whether the `osxkeychain` reset line is in place;
  - **GitHub, through your own `gh`, for each leased repository:** the rulesets above, classic branch protection, and the "Actions may approve pull requests" setting;
  - **this Mac:**
    - `ControlMaster` in `~/.ssh/config`;
    - FileVault on, automatic login off, and automatic restarts for updates;
    - Remote Login, and `authorized_keys` entries Relocker doesn't recognize;
  - **the link:** when the Mac was linked, and when its token was last renewed.

## Threat model additions

| If this is compromised | The attacker gets |
| --- | --- |
| Cloudflare, the Worker or D1 | Ciphertext of `agent` items. Rolled-back or withheld items are caught by the service's version marks and cursor. A faked "revoked" answer wipes the service's data (not your personal key); you recover by re-linking and registering a new agent signing key. A withheld answer delays a remote stop until the check-in deadline. |
| A compromised Worker serving tampered JavaScript while you unlock in the browser or change your master password | Vault-held `agent` items: imported SSH keys and the GitHub App key. Not Secure Enclave keys. |
| The `agent` device token | Ciphertext plus the wrapped `agent` key, which is useless without the master password and Secret Key. A copy that keeps being used stays valid until you revoke it, since there is no hard limit; the device list's "last used" shows it. |
| An AI agent in Claude Code's sandbox, configured as recommended, **no lease** | Nothing: its requests fail immediately, and it can't reach `management.sock` to start a lease. It can make a lease request for your iPhone, which does nothing until you approve it there. |
| The same agent **during a lease** | Signatures from the agent key, and one-hour tokens for the leased repositories, until the lease ends (at most 7 days). With those it can push branches, create releases, open pull requests, turn on auto-merge, and trigger preview builds that run its code. It can sign in to the leased servers as the account the lease names, and do there whatever that account can, including leaving a process or a key behind that outlives the lease. It **can't** merge without your approval of its latest push, create or move tags, sign in as another account, use your personal key, or read Relocker's state. A signature from the agent key isn't tied to a repository: during a repository lease it signs any git payload it is handed. |
| An AI agent or malware **without a sandbox**, no lease, **Full mode** | Any leftover key files and keys loaded in the system `ssh-agent` (`relocker doctor` finds them). It can't use Relocker's keychain items **unless it can sign code as your team**, which is why Full mode requires the signing identity locked away. It could still try to get you to type your master password into a fake, or ask the service for a lease, which raises an approval prompt it can't satisfy. |
| The same, **Limited mode** | It can copy Relocker's state and raise a Secure Enclave prompt, but it also needs the binding secret, which raises a keychain dialog that names the requester and needs your login password. Approving two prompts, one of them unusual, still loses. **Approve an unlock or update prompt only right after running `relocker` yourself.** |
| The same, **during a lease** | Everything a lease grants, as long as it lasts. |
| A signing identity for your team left usable in your login keychain, **or a developer account left stored in Xcode** | Most of Full mode's protection: a program can sign itself as your team and reach Relocker's keychain items. With the application password in place it still needs the service's own key, which needs your Mac password or Watch at a system prompt naming it. `relocker doctor` reports both. |
| A program running as you that **asks for your personal key** | A genuine system prompt, for the real host, that looks the same as one you caused. Approving it gives that program one signed-in session: at GitHub, that is your whole account over SSH. **Approve a personal-key prompt only right after running `ssh` or `git` yourself,** and check the caller it names. |
| Your **Mac password**, typed into a lookalike prompt | Everything the Mac itself protects: `sudo`, the login keychain, and the ability to answer prompts while sitting at the Mac. This holds with or without Relocker; the personal key adds more moments at which you type it. S1 counts them. |
| A lease that **mixes private and public repositories** | A path from the private ones to the public ones, since the agent can read one and push to the other. The lease prompt says so. |
| Replacing the Relocker app | Not possible without your admin password in Full mode. In a Limited mode "Just for me" install, possible; the replacement shows up as a keychain prompt, and updates need a system prompt. In either mode, a lookalike could ask you to type your master password: Relocker never asks for it except during `relocker link`. |
| A container with the signing socket forwarded | Commit signatures during a lease. No tokens and no management, because those sockets aren't forwarded. |
| Someone who knows your Mac password | Whatever the Mac itself protects: they can unlock the keychain and approve prompts. Relocker can't defend against this; FileVault and a strong Mac password matter. |
| A program on the Mac, sandboxed or not, that **makes a lease request** for your iPhone | A line of text that does nothing by itself. If you approve it on the phone, it gets the lease the phone showed you. **Approve only a request you asked for,** and read what the phone marks as new. |
| The chat, clipboard or service that **carries a request and its approval** | The names of the repositories and servers in the request. It can't change what is approved, and an approval works once, within 10 minutes. |
| Your **iPhone**, stolen, even with its passcode known | No approvals: the phone's key needs your face, and once another face is enrolled the key no longer signs. Remove the phone with `relocker phone rm` when you're back at the Mac; until then no lease can be renewed remotely. |
| Someone who wants to **enroll their own phone** as the approver | Nothing without your Mac password: the enrollment record is signed by the password-only approval key. |
| A stolen Mac, locked or powered off, with FileVault on | Nothing without your Mac password. **Your response:** revoke the device on the web, which wipes the service's data the next time the Mac checks in. It checks in only while the service is unlocked, in either mode. Unregister its SSH public keys at GitHub and your servers, rotate the GitHub App private key, and replace any vault-held SSH keys. The steps in order: [If the Mac is lost or compromised](#if-the-mac-is-lost-or-compromised). A thief who keeps the Mac offline never sees the revocation, and your personal key is never wiped. Unregistering it is what protects you. |

### If the Mac is lost or compromised

Unlinking is not enough by itself. In either mode, in this order:

1. **On each server,** remove the agent's public key from `~/.ssh/authorized_keys` of the account it uses (such as `deploy`), and your personal key wherever it is.
2. **At GitHub,** remove the agent signing key and your personal key.
3. **At GitHub,** generate a new private key for the GitHub App and delete the old one.
4. **On each server,** end the sessions that are still open, for example with `sudo pkill -u deploy`. Check what ran there.
5. **In the web app,** unlink the Mac on the Devices page.

**What unlinking doesn't cover:**
- **A Mac that can't reach your Relocker server never hears it.** Someone with the Mac and your Mac password can block the server and go on approving leases. A lease of 24 hours or less needs no check-in, and runs until it ends.
- **The check-in after an unlock doesn't hold the unlock up,** so the keys work before the answer arrives.
- **Older copies of the state keep the deleted keys' handles.** The service refuses such a copy, but a build made to read it, with your Mac password on this Mac, would not.
- **Your personal key is never deleted,** so that a server that lies about a removal can't destroy it.
- **Nothing is removed from your servers or GitHub,** and open sessions stay open.

## Phases

- **S0, groundwork (before the first deploy):**
  - the `agent` collection, created lazily, with the keyset **version** checked by both the add-collection endpoint and the keyset change;
  - the web app's readable collections, and the service's delete rule;
  - every place the Worker lists clients, the schema `CHECK` lists, and the new audit events, with batched `POST /api/audit`;
  - renewal on use for `agent` tokens; separate expired, unknown and revoked answers; revoking the previous device when re-linking;
  - the loopback redirect, with a per-request exact-origin `form-action` and the approval page's wording;
  - the `ssh_key` and `github_app` item types, and OpenSSH public-key encoding checked against `ssh-keygen`;
  - test vectors, and the `design.md` updates listed in the data model.
- **S1, macOS platform verification (go/no-go):**
  - **Prerequisites:** macOS 26 or later (for Secure Enclave ML-DSA-87 / ML-KEM-1024 support and updated keychain behavior), a current Xcode toolchain, an App ID and Developer ID provisioning profile from Apple's developer portal, and signing identities moved into a separate locked keychain. Initial keychain checks can run with an Apple Development identity and a Mac development profile before provisioning a Developer ID certificate.
  - **Building and signing:** `Relocker Service.app` can be assembled with the profile and signed with the keychain-access-group entitlement without Xcode. The profile is honored when the app is started through the `/usr/local/bin` link and by launchd. Find out whether notarization is needed for a locally built app.
  - **Keychain items:**
    - The signed app can create Secure Enclave keys as keychain items restricted to its access group: personal (presence), agent (none), and the two approval keys (Watch or password; password only).
    - It can keep the `agent` collection key behind presence, and the token without it.
  - **Access from other programs:**
    - Another program, and `/usr/bin/security`, cannot use those items.
    - **A second bundle signed by the same team can.** Confirm that with the signing identity in a separate locked keychain, such a bundle can't be signed without its password.
  - **Your Watch:** whether it can approve the **personal key** through its access control (`.userPresence` alone, or combined with `.companion`). If not, the personal key prompts for your password every time.
  - **Prompts:** confirm they work when raised by a launch agent with no window, the 60-second timeout, and what the Watch shows for a lease approval.
  - **Screen locked:** the agent key signs with the screen locked for over an hour, and after sleep and wake.
  - **Limited mode:**
    - the login keychain still works for an unentitled binary on the updated macOS;
    - the binding-secret dialog appears for other programs and can't be clicked by software;
    - the update handoff raises exactly one system prompt;
    - the genuine binary has no option or environment variable that would make it reveal a secret when another program runs it.
  - **Tooling:** `swift test` and `LOCAL_PEERTOKEN` work.
  - **Inside Claude Code's sandbox:**
    - `ssh-keygen -Y sign` reaches the signing socket, and the credential helper reaches its socket;
    - `management.sock` is unreachable;
    - all of that holds while the state folder is read-denied and `allowedDomains` is set.
  - **Added by the 3 December review:**
    - an application password can be combined with a Secure Enclave key, and the key refuses to sign without it;
    - a P-384 key can live in the keychain behind a presence requirement, and whether the app that made it can export it;
    - an RSA key can be imported so that it can't be exported, and still signs;
    - the command can check the listener's code signature from its audit token;
    - how many prompts a normal day of git work raises with the personal key (a minimal signing socket is enough to count them), and whether a Watch can answer them;
    - whether `relocker doctor` can see a developer account stored in Xcode.
- **S2, the service:**
  - linking, unlocking, and the four sockets;
  - leases: approval keys, the default and cap, the continuous clock, the check-in deadline, the end rules and the repository check;
  - fail-closed request handling, and your personal key's SSH logins through system prompts;
  - the agent SSH key, servers in leases, and the `ProxyCommand` helper that takes `ssh` through the sandbox's proxy;
  - the Mac's half of iPhone approvals: `approvals.sock`, requests, checking approvals, phone enrollment, and the 7-day window after a lease ends;
  - Secure Enclave key creation in both modes;
  - revocation check-ins and the wipe, with its defined scope;
  - the printed setup lines, `relocker doctor` and `sandbox-config`;
  - the installer, and mode detection by the running binary;
  - the local cache and version marks;
  - batched audit events, with lease starts reported at once;
  - from the 3 December review: the prompt code and back-off, refusing sign-ins without `session-bind`, secrets kept off the sockets, the command's check of the service's signature, the generation number, and the three model changes;
  - **a fuzzer and a corpus of hostile requests for the SSH agent parser.** S2 isn't done until both run clean.
- **S3, GitHub:**
  - App import;
  - the credentials socket and helper (the `osxkeychain` reset, `x-access-token`);
  - per-repository tokens during a lease, revoked when it ends;
  - `relocker exec --repo`;
  - the ruleset and repository-setting guidance, and its checks in `relocker doctor`.
- **S4, approving from the iPhone:**
  - the request and approval format in `RelockerLeases`, with test vectors (built);
  - the approval key, the request screen with its marked differences, and paste in and out, in the Relocker app (built, and tried on a real iPhone on 16 December 2026);
  - approving without copy and paste, through your server (built 16 December 2026, not deployed);
  - the checks on a real iPhone listed under "Approving from your iPhone" (copy and paste is done; the route through your server is not).
- **Later:**
  - the Mac app growing out of `Relocker Service.app`, as a separate device (Phase 5). The owner's preferred end state is one app for the vault and the service; a read-only window listing the service's keys comes first;
  - Linux;
  - importing passphrase-protected keys;
  - SSH certificates;
  - a notification on the iPhone when a request is waiting;
  - sandbox snippets for other coding agents.

## Platform verification summary

Summary of macOS platform checks run against unsigned, ad hoc, and team-signed builds of `apps/service` (reproducible with `relocker-spike report` and `scripts/spike-git.sh <path to relocker-spike>`).

**Confirmed platform behavior**
- **Tooling:** the Swift package builds cleanly with the Xcode toolchain. Running Swift Testing with Command Line Tools alone requires pointing the compiler/linker at the installed Testing framework or using Xcode's toolchain.
- **Unattended Secure Enclave keys:** a Secure Enclave key with no presence requirement signs in ~15 ms with no prompt and reloads from its handle alone, in both bare binaries and ad hoc bundles.
- **Application passwords on Secure Enclave keys:** combining an application password with a Secure Enclave key causes the key to sign silently with the right secret and fail when the secret is missing or wrong (confirming the P1 mitigation).
- **Bidirectional peer identification:** both the service and the CLI verify each other's code signature via Unix-socket audit tokens (`LOCAL_PEERTOKEN`). Once a caller exits, its token matches nothing.
- **Bundle signing and hardened runtime:** release ad hoc bundles carry the hardened runtime without `get-task-allow` and preserve their code identity through symlinks. Only release builds should be assembled, as debug builds include `get-task-allow`.
- **OpenSSH and git interoperability:** OpenSSH `ssh`, `ssh-keygen`, and `git` verify signatures produced by Secure Enclave keys over `signing.sock`, and OpenSSH sends `session-bind@openssh.com` for host-bound authentication, so refusing unbound sign-ins by default works out of the box with OpenSSH.
- **Personal-key prompt frequency:** one prompt per signed commit or tag and one per SSH connection (e.g., 1 per commit, N for an N-commit rebase, 1 per push/fetch/pull/clone).
- **Provisioning and signing-key isolation:**
  - A developer account left signed into Xcode lets any local process invoke `xcodebuild -allowProvisioningUpdates` to register the Mac and create wildcard team provisioning profiles without prompting. Remove developer accounts from Xcode on hosts holding production keys.
  - A signing identity left unlocked in the login keychain lets any local process sign a bundle with the same team and provisioning profile and read the service's keychain access group. Moving signing identities to a separate password-protected keychain excluded from the default search list (with auto-lock on sleep and short idle timeout) blocks silent signing; with the screen locked, `codesign` fails immediately (`errSecInternalComponent`).
  - Team-signed builds with a valid provisioning profile pass all keychain-group checks (including via symlinks and under `launchd`), while unsigned, ad hoc, and unprofiled team builds are denied access.
  - Even if a same-team binary gains access to the keychain group, a Secure Enclave key requiring an application password refuses to sign without the secret, which the service derives from its own key.
  - Because any local process can still trigger the signing-keychain password dialog (which does not display what is being signed), operators should only enter that password for builds they explicitly initiated.
- **Exportability of non-SE keychain keys:** P-384 and imported RSA keys stored as regular keychain items (rather than in the Secure Enclave) can still be exported by a process holding access even when marked non-extractable, whereas Secure Enclave keys never leave the chip.
- **Limited mode login keychain isolation:** an ad hoc build can store and read its binding secret in the login keychain, while a different ad hoc build is denied when interactive prompts are disallowed (`errSecAuthFailed`). Because `/usr/bin/security` can list item labels/accounts without prompting, labels and accounts must never contain sensitive data.
- **Agent sandbox and SSH proxy behavior:**
  - Under the recommended Claude Code sandbox configuration, `ssh-add -L`, `ssh-keygen -Y sign`, and `credentials.sock` work via `allowUnixSockets`, while `management.sock` is rejected (`EPERM`), `Relocker/state` is unreadable, disallowed domains fail, and out-of-workspace writes are blocked. Because Unix socket paths are limited to 104 bytes on macOS, the service directory path must stay short.
  - Plain `ssh` cannot resolve hosts inside the sandbox, but tunneling `CONNECT host:22` through `HTTPS_PROXY` via `relocker sandbox-connect` reaches only hosts in `allowedDomains` while blocking unlisted hosts and raw IP addresses (`403`), keeping `ssh` inside the sandbox.
- **Presence-protected keys and prompt fatigue:**
  - Keys configured with `.userPresence` or `.devicePasscode` reject immediately (`LAError.notInteractive`, -1004) when `interactionNotAllowed = true` and require interactive owner authentication otherwise. `EnclaveKey.sign` requires an explicit `LAContext` parameter so callers cannot accidentally raise interactive prompts.
  - Prompt fatigue is a real operational risk: unexpected password dialogs are easily approved out of habit. Therefore prompts must be rare, clearly explain the action and confirmation code, and leave routine renewals to the enrolled iPhone where diffs are highlighted explicitly.
- **Locked-screen signing:** agent keys created with after-first-unlock accessibility and an application password continue signing while the screen is locked, whereas unlock keys tied to an unlocked screen (`WhenUnlockedThisDeviceOnly`) refuse operations while locked (`errSecInteractionNotAllowed`, -25308).

**Remaining hardware verification**
- Building and testing Full mode with a Developer ID certificate and locked signing keychain.
- Verifying non-extractable keychain-key behavior behind an interactive presence prompt.
- Interactive end-to-end checks under `launchd` (prompt appearance and 60-second timeout from a windowless agent, Apple Watch approval where paired, extended locked/sleep runs, and Limited-mode update handoff dialogs).

## What is built

Run local verification with `swift test`, `scripts/check-service.sh`, and `scripts/check-launchd.sh` in `apps/service`, and `swift run relocker-checks` in `apps/apple/RelockerKit`. Automated tests exercise the Mac's Secure Enclave for non-interactive operations and use software test doubles where interactive prompts would otherwise appear.

- **Portable and hardware tests are separate** (11 December 2026). The tests that need a Secure Enclave run only where one really makes a key; GitHub's Mac runners claim one and refuse, so CI, which is off for now, would run the rest. On a real Mac, `RELOCKER_REQUIRE_HARDWARE=1 swift test` fails if any were skipped.
- **The integration harness pairs its builds.** `scripts/check-service.sh` runs `relocker-harness`, one program that is both the demo service and the `relocker` command, because a command talks only to a listener that is its own exact build. Before, the demo was a separate program, the commands refused to talk to it, and 12 of 31 checks failed in a cascade; now all 36 pass.

**Built and tested**
- **The lease request and approval format** shared by the Mac and the iPhone (`RelockerLeases/LeaseApproval.swift`). Its checks include a request, a key and a signature made outside Swift, with Python and OpenSSL 3.6. An approval is an ML-DSA-87 signature, so the checks that need one are left out on systems before macOS 26 and iOS 26.
- **Host keys:** fingerprints, and checking a server's signature for ECDSA (P-384, P-521) and RSA with SHA-2. A host key on a 256-bit curve (Ed25519, P-256) is refused: `relocker host add` doesn't take one, and a signature from one is never checked. Tested against keys and signatures that `ssh-keygen` makes during the test run.
- **The request rules** (`Policy`): what each kind of key signs, for whom, and when.
- **Leases** (`LeaseBook`): starting at the Mac with an approval key's signature, the two clocks, the check-in deadline, the 7-day window, requests and approvals from the iPhone, phone enrollment, and the prompt back-off.
- **The four sockets** and their services, with one job each: `signing.sock`, `credentials.sock`, `approvals.sock`, `management.sock`.
- **Commands:** `relocker lease status` (with `--json`), `renew`, `wait`, `approve`, `start` and `end`; `relocker lock`; `relocker phone add`, `list` and `rm`; `relocker sandbox-connect`; `relocker agent-instructions`; `--help` for each command. Refusals carry a reason word (`locked`, `lease_required`, `scope_denied`, `service_unavailable`) and exit with 77, or 69 when the service doesn't answer; `relocker ssh` checks the lease before it runs `ssh`.
- **Agent sign-ins bound to account, server and key** (11 December 2026): the lease, the Mac's signed terms (`relocker-lease-mac-v2`) and the iPhone's request (version 2, approved under `relocker-lease-approval-v3`) name each server's host key, account and agent key, and the rules check all three on the bytes being signed. Leases default to one hour; over 24 hours they need a healthy link and carry a warning everywhere.
- **Full mode, ready for the owner to sign** (11 December 2026): the binding secret and the state's generation number in the team's keychain group (`TeamKeychain`), chosen at setup only after a test item went in and came back out, recorded in `unlock.json`, and never dropped for the login keychain; the service reports Full mode only after it has used the group and its program's and launch file's paths are known to be root's alone; `assemble.sh` checks the profile before signing, and the signer and exact entitlements after; `install.sh --system` checks a root-owned copy before it replaces anything, and puts the old install back if the new one doesn't answer (`scripts/check-install.sh`). Tested with stand-ins: no team-signed build has run it yet.
- **A macOS notification when a lease starts,** posted by the real service only. Its words are tested; that macOS shows it for an ad hoc–signed app under launchd hasn't been checked.
- **`relocker doctor` also looks for** other SSH agents in `~/.ssh/config`, saved git passwords, signed-in `gh` and Wrangler sessions, credentials in the environment, a launch file that starts another program, and a stale check-in, and marks what it couldn't check apart from what is fine. It shows names, never values.
- **A mutation fuzzer and a corpus of hostile messages** for the SSH agent protocol, host keys and lease lines: 110,000 mutated inputs per run, repeatable, with no crash and nothing forged accepted. It is not coverage-guided; a libFuzzer run needs a toolchain Xcode doesn't ship.
- **The iPhone's side, in the Relocker app:** the approval key, enrolling, reading a request, marking what is new, approving, removing the key, and ending it with the link it was made under. Its logic has checks on the Mac, and a UI test drives the screens in the iOS Simulator and verifies the approvals they produce. The simulator has no Secure Enclave and no Face ID, so there the key is a software one. The Secure Enclave key has signed behind Face ID in this app on a real iPhone (16 December 2026). The Keychain has no item type for an ML-DSA key, so on an iPhone the app keeps the Secure Enclave's handle for the key as a Keychain password that stays on the device.
- **An end-to-end check with real OpenSSH** (`scripts/check-service.sh`): two local `sshd` servers, `ssh`, `ssh-keygen -Y sign`, the commands, and a stand-in iPhone built on OpenSSL. The stand-in needs OpenSSL 3.5 or later for ML-DSA-87; macOS's own is LibreSSL, which has none, so the script looks for Homebrew's. 31 checks, among them:
  - `ssh` signs in to the leased server, and is refused before a lease, after it, and at a server the lease doesn't name;
  - through `ssh -A`, the leased server gets nothing: no sign-in onward, none back to itself, no commit signature;
  - a lease is renewed with a request line and an approval line, an altered approval is refused, and an approval works once.

- **The server's switch,** `MAC_SERVICE`, off by default, with tests (see "An optional part of Relocker"). It is in the source only: the deployed server doesn't have it until the next deploy.

- **Real keys, by handle (Limited mode).** Tested with the Mac Secure Enclave under non-interactive test fixtures:
  - agent keys that sign silently, and only with a password derived from the unlocked service's key;
  - the unlock envelope (a Secure Enclave ML-KEM-1024 key plus the binding secret) and the sealed state file, which refuses an older copy;
  - the two approval keys, as ML-DSA-87 keys in the Secure Enclave: they sign and verify with no access requirement, and with the presence or password requirement they refuse when no prompt is allowed;
  - the runtime: `relocker setup`, `relocker service`, `relocker unlock`, and making and removing keys and servers, each change behind the password-only approval key;
  - a lease, a server sign-in and a restart, end to end, with an agent key held in the Secure Enclave.
  - **Interactive verification pending:** interactive prompts for `relocker setup`, `relocker unlock`, personal keys, and approval keys still require manual verification on a host desktop session. The service's key is a random one of its own, linked or not (see "Linking to your server" below).

- **`ssh` to your servers, as agents will use it** (4 December 2026):
  - a server has a name, a host key and an address, and the service writes `ssh_config`, `known_hosts` and the public key files into its own folder;
  - `relocker ssh` and `relocker sandbox-config`, which prints the Claude Code settings with your servers' addresses and changes nothing;
  - a test with nothing stood in: OpenSSH's `ssh`, using those settings, signs in to a real `sshd` with an agent key held in the Secure Enclave, and is refused before the lease and after it;
  - from inside a sandboxed Claude Code session, `ssh` with the same kind of settings reached `github.com` through `relocker sandbox-connect`, verified the host key from the service's folder, and was refused only because GitHub doesn't know the test key. `~/.ssh` was unreadable there, `relocker lease status` worked, and `relocker lease end` was blocked.

- **GitHub tokens for agents** (4 December 2026), tested against a stand-in for GitHub and never against GitHub itself:
  - `relocker github-app import` takes the App's numbers, the key file GitHub gave (the service reads the file itself, so the key never crosses a socket) and the repositories. The key is sealed with the service's state.
  - `credentials.sock`, the fourth socket, and `relocker git-credential`: git gets a one-hour token for the one repository it asked about, only during a lease that names it. Outside one it fails at once and says why.
  - Tokens are kept for the lease, replaced when under five minutes from expiry, and revoked at GitHub when the lease ends, is replaced or the service locks.
  - `relocker exec --github --repo owner/name -- command`, for tools like `gh`.
  - `relocker sandbox-config` prints the git settings, with the empty helper line first.

- **A time limit on every Secure Enclave call** (4 December 2026). Once, in a test run with the screen locked, two unlocks waited ten minutes on the system's Secure Enclave helper (`ctkd`) and never returned; a single key worked again as soon as that run was stopped.
  - Every call to the chip now runs under a limit: 15 seconds for a call that shows nothing, and 15 seconds past a prompt's own 60 for one that does.
  - A call that runs out of time is given up on, and its prompt is taken off the screen. macOS offers no way to stop the call itself, so it keeps one thread until the helper answers.
  - Past four such calls still out, new ones are refused at once, so a program asking in a loop can't use the service up. `relocker doctor` reports them.
  - The cause of the hang is still unknown, and the limit was tested with a stand-in for a stuck helper, not with a real one.

- **The repository check when a lease starts** (4 December 2026), tested against a stand-in for GitHub:
  - a token that can read metadata and nothing else is made for the check and revoked straight after;
  - for each repository it reads the default branch and the active rules on it, and says what falls short: pull requests, an approval, stale approvals dismissed, approval of the latest push, force pushes, deletion;
  - it says when a lease mixes private and public repositories;
  - what it finds is printed in your terminal before the prompt, and repeated in the prompt after its code;
  - **it never stops a lease.** GitHub out of reach is one of the things it says.
  - It reads rulesets only: a branch protected the older way looks unprotected to it. It can't see who may bypass a ruleset. A lease approved on the iPhone isn't checked.

- **Two rules from the 3 December review** (4 December 2026):
  - **The command checks who is listening** before any management request: the running program on the other end of the socket must be the same build as the command, by its code signature. Another program listening there gets nothing sent to it. After an update, the old service fails this check until it is restarted.
  - **Changes that come through an AI agent are turned away.** The service follows the chain of programs behind a request. If a known agent's command-line program is in it (`claude`, `codex` and a few more), it refuses to unlock, start a lease at the Mac, or change keys, servers, the GitHub App or the iPhone, and raises no prompt. Ending a lease, locking, and asking for the iPhone's approval stay open to agents. Run on this Mac, the real service turned away `relocker unlock` and `relocker lease start` from Claude Code.
    - It is advice, not a wall: a program can hide where it came from, and the approval keys are the real gate. Its use is that an agent can't put a prompt in front of you by simply asking.
    - An app with your own terminal in it, such as an editor or the Claude app, is not counted as an agent: a command you type there is yours.
  - **The unlock prompt now carries a code** too, like every other prompt.
  - **Prompts and the log name who ran the command,** not just `relocker`: the agent if there is one, otherwise the terminal or app it was run from.

- **`relocker doctor`:** reads, reports, and changes nothing.
  - **This build:** Full or Limited mode and what is missing, the hardened runtime, the debugging entitlement, and what `relocker` means on your `PATH`.
  - **The service:** set up, running, locked, a lease, starting at login, and Secure Enclave calls that never came back.
  - **Signing as you:** identities in the keychain search list, stored notarization credentials, a developer account stored in Xcode, App Store Connect key files. It reports numbers, never names.
  - **SSH keys outside Relocker:** private key files in `~/.ssh` and whether each has a passphrase, keys loaded in the system's `ssh-agent`, where `SSH_AUTH_SOCK` points, and shared connections in `~/.ssh/config`.
  - **Claude Code's sandbox and git:** the user settings file against what `relocker sandbox-config` prints, and git's helper lines.
  - **GitHub, through your own `gh`,** for each of the App's repositories: the rules, whether Actions may approve pull requests, whether the default workflow token can write, and whether a ruleset protects tags. Tested with a stand-in for `gh` only: no App is imported yet.
  - **This Mac:** FileVault, automatic login, automatic updates, Remote Login, and keys in `authorized_keys` that Relocker doesn't hold.
  - **Not in it yet:** project-level Claude Code settings, the test of the keychain entitlement that Full mode needs, and the link to the vault.

- **Running under launchd, and an installer for Limited mode** (4 December 2026):
  - `relocker service launch-file` prints the launch file: the program by its full path, started at login in your desktop session, started again if it stops, with a log in `~/Library/Logs/Relocker`.
  - `scripts/install.sh` puts the app in `~/Applications`, writes the launch file and loads it, after listing Limited mode's limits and asking you to confirm them. It touches nothing it hasn't identified as the service's. `--remove` takes both away, and keeps a setup with the build that opens it. An earlier version made the trial install on the development Mac; this one has run only in `scripts/check-install.sh`.
  - `scripts/check-launchd.sh` runs a copy of the service under launchd with a job name and folders of its own: 12 checks, among them that launchd starts it, that it starts locked, and that it comes back locked after it stops.
  - **An update loses the keys, for now.** In Limited mode the service's key opens only for the exact build that sealed it, and handing it from the old build to the new one is not built. The installer refuses to replace a build that is set up unless you pass `--replace`. It then keeps the old build and its state together, and `--restore` puts them back.

- **Linking to your server.** Tested against a stand-in and end to end against the Worker's own code (`apps/web/test/service.interop.test.ts`): linking, the `agent` collection, check-ins, the activity list, linking a second time, and the wipe after the Mac is removed in the web app. Requires `MAC_SERVICE=on` on the target server.
  - **`relocker link https://<server>`** does everything secret in the command you typed:
    1. it opens the service's key, behind one system prompt with a code;
    2. it sends your browser to approve the Mac, and listens on this Mac alone for the browser coming back;
    3. it trades what came back for this Mac's token, and saves that at once;
    4. it asks for your Secret Key and master password, without showing them, and unwraps the vault's `agent` key, or makes the `agent` collection if your vault has none.
  - The service must be locked meanwhile, and reads the link from its sealed state at the next unlock. Nothing secret crosses a socket.
  - It refuses to run when an AI agent started it, and while a lease is running.
  - Linking again replaces this Mac's earlier link at the same server. If that step is cut short, the Mac says to link again and wipes nothing. A link that stopped before the keys is finished without a second trip through the browser, as long as the server still honours it.
  - **Check-ins:** the unlocked service asks the server whether the Mac is still welcome, at unlock and every five minutes. A lease over 24 hours now lives on those, and ends after six hours without one.
  - **Only an explicit "revoked" wipes.** A token that ran out, a server that forgot the Mac, the Mac service turned off, a server out of reach: work goes on, and `relocker link` with no address says which it is.
  - **The wipe** removes the agent keys, the servers, the GitHub App and the link from the sealed state, ends the lease, revokes its tokens and locks. Your personal keys, the approval keys and the iPhone's enrollment stay.
  - **Activity:** lease starts are sent at once; signatures, refusals, tokens and lease ends go with the next check-in, as names only, at most twenty of a kind per batch.
  - **Where it differs from the plan above:**
    - **The service keeps a key of its own.** The plan had the vault's `agent` key become the service's key. An agent key's application password is fixed when the key is made, so swapping the service's key would have orphaned every key made before linking. The `agent` key is kept inside the sealed state instead. Unlocking never needs the server, the master password or the Secret Key.
    - **Linking raises the unlock prompt itself,** in the command, where the plan had the command write a keychain item for the service to read.
    - **Nothing is synced yet.** No `ssh_key` or `github_app` item is written to the vault, so the `agent` key encrypts nothing so far, and there is no ciphertext cache.
    - **Events that couldn't be sent are kept in memory only,** up to a hundred, and are lost when the service locks.
    - **The wipe's own event isn't sent:** the server refuses a revoked token.

**Not built**
- **Syncing `ssh_key` and `github_app` items** with the vault, and the local cache with its version marks.
- **Full mode in use:** the binding secret and generation number in the team's group, the root-owned install and mode detection are built, but no signed build has been installed yet. The SSH keys and the device token stay in the sealed state, by decision.
- **Handing the service's key to a new build** in Limited mode (the one system prompt per update).
- **Manual desktop verification still needed:** interactive `relocker setup` and `relocker unlock`, presence-protected keys, prompts raised under `launchd`, overnight locked runs, a live GitHub App import and push, sandboxed SSH sign-in to a remote server, and `relocker link` against a deployed server with `MAC_SERVICE=on`.

## Decisions taken

- **macOS only** for now.
- **Agents can push and open pull requests while you're away,** through leases, with no per-use prompts.
- **Leases:**
  - 24 hours by default (12 until 3 December 2026), 7 days at most; over 24 hours needs an explicit end date **and your password** (not the Watch);
  - a lease over 24 hours ends after 6 hours without a check-in;
  - approved by a Secure Enclave approval key, with the prompt raised by the service on `management.sock`.
- **Every approval of signing, leases and key changes uses macOS's system prompt.** Relocker draws no approve buttons on the Mac. A lease can also be approved on your enrolled iPhone, behind Face ID.
- **Relocker draws a window beside the system prompt that explains it** (5 December 2026). It has no buttons and no text fields, and never takes the keyboard. A separate, short-lived program draws it: the service starts it for each prompt and closes it when the prompt ends, so the service that holds the keys has no window code. Anything Relocker draws can be imitated, so the system prompt is still the one to trust, and the window says so on itself.
- **Agents never use your personal key, and never SSH to GitHub.** They push over HTTPS with one-hour GitHub App tokens and sign commits with a signing-only agent key.
- **Agents reach your servers with a separate agent SSH key, inside a lease.** Agents that deploy to remote servers over SSH need an open shell there; the key works only for the servers a lease names. This replaces the earlier decision that agents don't use SSH logins at all.
- **The routine is a one-hour lease per task, approved at the Mac or from your iPhone** (since 11 December 2026). Before that it was a 24-hour lease renewed from the iPhone, and before phone renewal a 7-day default. Seven days remains the cap.
- **Leases can be renewed from your iPhone** (3 December 2026): the iPhone holds an approval key behind Face ID, and the request and approval travel as two lines of text. Everything else still needs the Mac.
- **The service's key is its own, not the vault's** (4 December 2026). Linking stores the vault's `agent` key inside the service's sealed state and leaves the key that seals it alone, so keys made before linking keep working and unlocking never depends on the server.
- **Your personal key** prompts on every use, and is never part of a lease or a wipe.
- **Merging needs your approval of the latest push.** Stale approvals are dismissed, tags are blocked, and Actions may not approve pull requests.
- **Full functionality and security require Full mode:**
  - an Apple Developer account to sign (and later side-load) the apps with your own Developer ID;
  - the system-wide, root-owned install;
  - **signing identities kept in a separate, locked keychain**, never "Always Allow".

  Notarizing is optional for your own builds.
- **Limited mode is the alternative** for owners without those. It falls back to the login-keychain binding secret, gates updates behind a system prompt, and the installer states its limitations and asks you to confirm them. Relocker always runs as you, in either mode.
- **The service's token renews on use with no hard limit.** It is sealed with the rest of the state in both modes, so it is readable only while the service is unlocked. Expiry never stops work, an unknown token is never treated as revoked, and **revoking wipes the service's data** but not your personal key.
- **The service and the future Mac app are separate devices,** with separate tokens and keys.
  - **One app is the goal** (10 December 2026). The owner finds one app for the vault and the service the best experience, which Phase 5 gives: one bundle, still two devices. Until then the service gets a window of its own that only shows its keys, servers and lease.
- **For solo developers, through the CLI** (11 December 2026). One macOS login, one VPS and ordinary OpenSSH on it, with a limited account (such as `deploy`) for automation; the same `relocker` command for people and agents; no MCP server, agent plugin, VM or extra macOS user. Taken from that plan:
  - **leases default to one hour,** at the Mac and from the iPhone, and longer ones are asked for explicitly;
  - **a lease names each server's account and agent key** in the signed bytes, and a sign-in as any other account is refused;
  - **a lease over 24 hours needs a healthy link** (a check-in within 15 minutes), so remote revocation can reach it, and carries a warning;
  - **scripts get `lease status --json` and refusal reasons** with fixed exit statuses, and nothing secret is ever in either;
  - **what a lease can't do is said plainly:** an open shell, a running job or a change made during a lease outlives it, and what the agent can do after signing in is whatever the account on the server can. No remote session controller or SSH certificate authority is planned.
- **Full mode keeps SSH keys as handles** (11 December 2026). Keeping each SSH key as a keychain item in your team's group was the original design, and is dropped:
  - **At rest it adds little.** A handle in the sealed state already needs a build signed by your team and the Secure Enclave's unlock with your Mac password, and an agent key's application password comes from that same unlock.
  - **It wouldn't make "nothing to copy" true.** The unlock key and the approval keys stay handles, and a process signed by your team can probably read a keychain-held key's blob (inferred, not tested).
  - **It costs** two code paths, testing that only you can do, and leftover keychain items.
  - **The larger exposure is elsewhere:** for a solo developer it is an agent using the service during a lease, which none of this changes. Removing the agent's public keys from your servers is still the real revocation.
- **Removing the Mac in the web app stays a wipe at the next unlocked check-in** (12 December 2026). Reaching a locked service and reaching older copies of the state were both designed, reviewed and dropped on 12 December 2026. Whoever they would stop already has the Mac and its password, and can use the keys before the removal or keep the Mac from hearing it. Taking the keys off your servers and GitHub is what works whatever state the Mac is in: [If the Mac is lost or compromised](#if-the-mac-is-lost-or-compromised). The Devices page says so beside **Unlink**.
- **New keys, not imported ones.** Import only what can't be replaced.
- **The web app doesn't use the `agent` collection.** It only re-wraps it during a credentials change.
- **Relocker prints settings and never edits them.**
- **No tmux, SSH connection sharing or Screen Sharing** today; `relocker doctor` watches for connection sharing.
- **Keep Actions secrets in approval-gated environments** and out of preview builds of leased repositories.
- **Hardware security keys (YubiKey) are out of scope.**
- **From the pre-build security review:**
  - **The master password and Secret Key never cross a socket,** and the command checks the service's signature before talking to it.
  - **Prompts carry a code** that matches the one in your terminal, and back off after three refusals.
  - **Sign-ins without `session-bind` are refused** unless a key opts in.
  - **In Full mode the GitHub App key lives only in the keychain,** not in the vault. Changed on 11 December 2026: it stays sealed in the service's state, and still never in the vault. S1 found that a keychain RSA key can be exported by a process with access, so a keychain item would add little.
  - **SSH keys are in the Secure Enclave.** Code running under the same macOS user is the primary threat model, so keys that cannot be exported matter most. They use P-384 keys in the Secure Enclave.
  - **The personal key's prompts are counted before anything is changed.** On desktop Macs without Touch ID, each prompt requires the Mac login password; background fetches use HTTPS, so prompts only follow explicit user actions.
- **P-256 is out of everything that is Relocker's at both ends** (4 December 2026):
  - **Why:** you want to move away from P-256. NIST and NSA both advise leaving every classical public-key algorithm for post-quantum ones: NIST's IR 8547 deprecates them after 2030 and disallows them after 2035, and NSA's CNSA 2.0 names ML-KEM-1024 and ML-DSA-87. That advice covers P-384, RSA and Ed25519 as much as P-256, so another curve wouldn't have followed it. No break of P-256 has been published.
  - **The approval keys,** the Mac's two and the iPhone's, are ML-DSA-87 keys in the Secure Enclave.
  - **The key that seals the service's key** is an ML-KEM-1024 key in the Secure Enclave. The binding secret from the login keychain is mixed in as before, so opening the seal never rested on the Secure Enclave key alone.
  - **No P-256 alongside them.** A hybrid would keep the new keys from being the only protection while they are young, but it would also keep the curve this decision removes.
  - **SSH keys stayed P-256 that day,** on the belief that the chip signs with P-256 or ML-DSA only. That was wrong: it makes P-384 keys too. See the next decision.
  - **The hashes beside them are SHA-512:** the one an approval is made over, and the one that derives the key wrapping the service's key. A signature is no stronger than the hash under it. The fingerprint you compare by eye is still 80 bits of SHA-256, and the vault's own SHA-256 is untouched.
- **No 256-bit curve in anything Relocker makes** (5 December 2026):
  - **Why:** you want no P-256, Ed25519 or Curve25519 keys. What prompted it, read second-hand on 5 December and not from the agencies' own pages:
    - On 2 December the NSA advised an immediate move to post-quantum cryptography. A joint statement from ONCD, NSA and CISA said AI companies had disclosed findings that affect cryptography in use, and named no algorithm.
    - On 3 December Chrome said it will stop trusting certificate authorities' P-256 keys on 15 March 2027, and pointed to CNSA 1.0, which has P-384 and RSA of 3072 bits and more.
    - Mozilla is reported to describe "a significant advance in classical cryptanalysis" of a widely used public-key system it doesn't name.
    - Nobody has said what the advance is. P-384 and large RSA are named as stopgaps, with post-quantum keys as the destination.
    - Read: [Chrome's announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/), [Ryan Hurst's account of it](https://unmitigatedrisk.com/2026/12/why-your-ca-is-about-to-have-a-busy-december/), and [Seth Larson on finding and replacing such SSH keys](https://sethmlarson.dev/how-to-find-and-upgrade-256-bit-curve-keys).
  - **SSH keys are P-384 keys in the Secure Enclave.** All three kinds: your personal key, the agent signing key and the agent SSH key.
    - **The chip makes them,** verified on Apple Silicon macOS 26+. It refuses P-521 and RSA of any size.
    - **Apple doesn't promise it in its Secure Enclave guide,** which names P-256 only, and CryptoKit has no type for it. Apple's ACME payload page does show a hardware-bound 384-bit key as its example. So the service goes through the Security framework, and holds each key by its handle (the `toid` attribute, which the public headers leave out).
    - **Nothing is taken on the system's word.** A new key is refused unless it is on the Secure Enclave's token, is 384 bits, has a P-384 public key and won't give its private half out. Every signature is checked against the key's public half before it is used.
    - **The protections are the same as before:** an agent key needs the application password, and your personal key raises the system prompt. Checked with prompts forbidden. Neither has been behind a real prompt yet.
    - **GitHub and every OpenSSH server take the type,** `ecdsa-sha2-nistp384`.
  - **Not the post-quantum SSH key type,** `ssh-mldsa44-ed25519@openssh.com`: GitHub refuses it, the chip can't hold it, and CryptoKit has no ML-DSA-44. See "Open questions".
  - **A server is known by an RSA, P-384 or P-521 host key only.** `relocker host add` refuses an Ed25519 or P-256 host key and says to give the server's RSA key, which a default `sshd` has.
  - **`ssh` is told the same** in the settings the service writes, for the server's key, the sign-in and the key exchange. The key exchange list starts with `mlkem768x25519-sha256` and `sntrup761x25519-sha512`. Each pairs X25519 with a post-quantum exchange and holds while either half does, so X25519 is never the only protection. P-384, P-521 and the large classic groups follow.
  - **Passkeys:** the Apple apps make ES384, then RS256 on 3072 bits, and no ES256. A site that offers only ES256 gets no passkey. An ES256 passkey made before still signs in, and its details say how to replace it.
  - **The item format:** an `ssh_key` with `storage: secure_enclave` is `ecdsa-p384`.
  - **Where a 256-bit curve remains:**
    - **Passkeys you already have** that are ES256, until each is made again at its site.
    - **SSH keys you import into the vault:** `ecdsa-p256` and `ed25519` are still read, so that nothing already saved becomes unreadable.
    - **The S1 spike commands,** which make throwaway P-256 keys to answer questions about the keychain. They hold no real keys.
    - **Cloudflare's certificate for the vault:** a P-256 key under a P-256 authority today, with an RSA one for clients that ask. Chrome's deadline forces that chain to change. The TLS key exchange is already `X25519MLKEM768`.
    - **Apple's and GitHub's own keys,** and any site that takes only ES256.
  - **`relocker doctor` finds the keys from before:** a section, "Keys on a 256-bit curve", lists Ed25519 and P-256 keys among your key files in `~/.ssh` and in the system's `ssh-agent`, counts them in `authorized_keys` and `known_hosts`, notes an RSA key under 3072 bits, and says how to replace a key. A post-quantum pair that has Ed25519 as one half isn't counted.
  - **Not done:** a real prompt on a P-384 key; looking for such keys anywhere but SSH (PGP keys, for one); the same passkey rule in anything but the Apple apps, which are the only clients that make passkeys.
  - **Full mode** was to keep the approval keys as keychain keys. The keychain has no item type for ML-DSA, so they stay handles in the sealed state, in both modes, as SSH keys do.
  - **What it costs:** the service needs macOS 26, and approving from the iPhone needs iOS 26. The key line grows from about 100 characters to about 3,500, and an approval to about 6,200.
  - **Tried:** on Apple Silicon macOS 26+, the Secure Enclave generates and uses both ML-DSA-87 and ML-KEM-1024 keys in under 30 ms. **Not tried:** either kind behind a real interactive prompt on macOS or iOS.

## Open questions

**Unattended leases with SSH to remote servers still need these settled.** Only the sandbox's handling of `ssh` has been tested so far.
- **A real sign-in to a remote server from inside the sandbox.** Everything up to it is shown (see "What is built"): outside the sandbox, `ssh` signs in to a real `sshd` with a key in the Secure Enclave; inside it, `ssh` with the same kind of settings reaches the server, checks its host key and asks the service. What is left is an end-to-end login to an external server from inside the sandbox, including servers addressed by IP rather than hostname.
- **A longer locked run.** Overnight runs with the display asleep and across system sleep cycles still need end-to-end validation under `launchd`.
- **Network allowlists (`ALLOWED_NETWORKS`) and the Mac's check-ins.** When a deployment restricts access to a private or home network:
  - **The 24-hour routine never meets the check-in deadline,** which applies only to leases over 24 hours. The rule stays as it is.
  - **A longer lease does meet it.** If the Mac's egress IP changes outside `ALLOWED_NETWORKS` during one, check-ins are refused and the lease ends 6 hours later. Starting a new long lease from the phone ends the same way while the server stays out of reach. `relocker link`, with no address, says what the last check-in found; `relocker lease status` doesn't yet.
  - **An unlinked Mac never checks in,** so on one a lease over 24 hours ends after 6. Until a Mac is linked, the 24-hour routine is the only one that works. `relocker doctor` says so.
  - **Revoking from a phone away from the allowed network** requires routing through that network (for example, a VPN). Otherwise, stop a lease by running `relocker lease end`, removing the key on the server, or suspending the GitHub App.
  - **A stolen Mac checking in from outside `ALLOWED_NETWORKS`** won't reach the server to receive a revocation wipe; the lease still ends on restart. Unregistering public keys and rotating the GitHub App key remains the primary response.
- **Restarts.** A reboot or a service restart ends the lease. While you're away for days, an automatic restart for an update is likely enough to matter, and the phone can't recover from one; `relocker doctor` already flags it.
- **What the key can't limit.** With an open shell, an agent can do anything its user on the server can for as long as it is connected. That includes adding a key of its own to `authorized_keys`, or leaving a process behind. Relocker controls which servers, when, and that the key can't be copied; the server's own user and `sudo` setup controls the rest. Ending a lease stops new sign-ins, not connections already open.
- **A post-quantum SSH key.** P-384 is a stopgap by the agencies' own account. The next step for your own servers is OpenSSH's `ssh-mldsa44-ed25519@openssh.com`, once a server of yours runs an OpenSSH that takes it. The chip can't hold that type. So it would be a software key sealed in the service's state, or a second key beside the P-384 one: `sshd` can require both (`AuthenticationMethods publickey,publickey`).

S1 decides two more things:
- **If the Developer ID bundle can't be built and signed without Xcode,** install Xcode or run in Limited mode for now.
- **If your Watch can't approve the personal key,** SSH logins and personal signing prompt for your password every time.

The 3 December review left three more, none of which S1 or S2 waits on:
- **Whether AI agents should run as a separate macOS user.** It is the one boundary macOS itself enforces, where Full mode approximates one with code signing. It would change how you work with them every day.
- **Whether the agent key belongs on a separate bot account at GitHub,** so that agent commits aren't shown as verified by you.
- **What to do if the personal key prompts too often:** a Watch, a keyboard with Touch ID, or a short window in which personal signing doesn't prompt again.

## Review log

External design and security reviews checked the plan and implementation at each milestone.

**First review**

| Finding | Where it's addressed |
| --- | --- |
| B1: the web app needs every collection key for setup, master password change and deletes | Data model: lazy `agent` collection, keyset rules and version, web readable collections, agent deletes; "The web app and the `agent` collection" |
| B2: doesn't work while you're away | Agent leases; failing fast; staying unlocked during a lease |
| B3: software-drawn prompts can be clicked; management was unprotected | Goal 4; `management.sock`; approval keys; leases replace prompts for agents |
| B4: copied local state; replaceable binary | Full mode and Limited mode, including keeping the signing identity out of reach; Installation; threat model |
| I1: no SSH out of the sandbox; HTTPS blocked without allowed domains | Agents use HTTPS; `allowedDomains` in the snippet; S1 checks |
| I2: "can't merge" was wrong | The full set of rulesets and repository settings; checked at `lease start` and by `doctor`; threat row lists what a lease can do |
| I3: the `osxkeychain` helper captures tokens | Empty-helper reset line; `x-access-token`; `store`/`erase` ignored |
| I4: one token approval covers every operation | Tokens only during a lease, for named repositories; revoked when it ends; the limits stated |
| I5: unknown or poisoned hosts | Host-key fingerprints, pinned `hosts`, `known_hosts` names as hints |
| I6: mislabelled callers | Nearest-agent identification; identity no longer decides access |
| I7: linking needs more than `form-action` | Worker client lists, per-request exact-origin `form-action`, loopback limited to `agent` |
| I8: no rollback or offline story | Local cache, version marks, offline signing, `design.md` updates |
| I9: incomplete stolen-Mac response | Wipe-on-revoke while locked (Full mode; dropped on 12 December 2026), defined wipe scope, rotate the App key |
| I10: request parsing must fail closed | Requests section |
| I11: containers could mint tokens | Separate sockets; only the signing socket may ever be forwarded |

**Open questions**

| Question | Where it's addressed |
| --- | --- |
| A: lease length | 12-hour default, 7-day cap, continuous clock, check-in deadline, end rules, repository check |
| B: binding the unlock to the binary | Full mode keychain items; the signing identity kept locked away; Limited mode binding secret |
| C: the service's token | Renews on use with no hard limit (you chose this over a one-year cap); expired, unknown and revoked kept distinct; defined wipe |

**Final review**

| Finding | Where it's addressed |
| --- | --- |
| 1: a same-team signing identity in your keychain defeats Full mode | "Keeping the signing identity out of reach"; `doctor` check; S1 same-team test; threat row |
| 2: who raises the lease prompt and how the service trusts it | `management.sock`; the service raises the prompt; approval keys; password-only over 24 hours; timeout and notification; lease repositories within the App's list |
| 3: a locked service can't check in | Token as its own keychain item in Full mode; Limited mode limitation stated |
| 4: the wipe's scope, unknown versus revoked, re-linking, best-effort stop | Defined wipe (keeps the personal key); unknown never revoked; re-linking revokes the old device; check-in deadline |
| 5: merging, tags, Actions approvals, other build systems | Rulesets and settings; default branch; metadata-only check token; `doctor` via `gh`; threat row |
| 6: the keyset change races with the new collection | Keyset `version`, and the full collection set required, in the same batch |
| 7: signing with the screen locked | Agent key and token usable after first unlock; S1 locked-screen test |
| 8: Limited mode's silent update handoff | The handoff is gated by a system prompt |
| 9: the lease clock | Continuous clock; the earlier of the two deadlines |
| 10: token revocation limits | Stated under "Minting tokens"; `exec` needs `--repo` |
| 11: the installer's mode detection | The running binary decides; path ownership; `doctor`'s limits |
| 12: gaps between documents | `design.md` updates in S0; Mac app as a separate device; Watch wording; `lease.ended` and `agent.wiped` events; batched audit; the link-approval exception in Goal 4 |

**Pre-build security review**

A pre-build security review checked the plan against S0's code and macOS code-signing behavior.

| Finding | Where it's addressed |
| --- | --- |
| P1: a developer account stored in Xcode can make a team signing identity, so "only your team's apps" doesn't hold | "Keeping the signing identity out of reach"; the application password on the agent key; `doctor`; threat row; S1 checks; the separate-user open question |
| P2: the master password and Secret Key are typed on the Mac where agents run, and the plan didn't say how they reach the service | "Where the master password and Secret Key go"; "The command checks who it is talking to"; S1 check |
| P3: without Touch ID the personal key means the Mac password on every use | Decision to measure first; background fetches over HTTPS; threat row; open question |
| P4: nothing ties a prompt to the command you ran | The code in the terminal and the prompt; the caller in the prompt; the back-off; threat row |
| P5: the Secure Enclave holds only P-256, and the model had no P-384 key that stays on the Mac | "Where the keys live"; `storage: keychain` under "Model changes planned for S2"; the decision on the default; S1 check |
| P6: `session-bind` was both required and optional | Requests: refused unless the key has `allowUnbound` |
| P7: the GitHub App key was in the vault, though it is replaceable | "Where the keys live"; the optional `privateKeyPem`; S1 check |
| P8: agent branches run CI with the repository's secrets | "GitHub Actions is one of them"; the `doctor` checks; the mixed-visibility warning and threat row |
| P9: the state folder could be put back from an older copy | "Old copies are refused" |
| P10: agent commits show as verified by you, for any repository | "Whose name is on agent commits"; open question |
| P11: smaller items | No debugging entitlement in real builds; lease starts reported at once; the fuzzer as an S2 exit condition; the user name in prompts |

**Code review of linking and revocation wipe**

An independent static code review audited the linking and wipe implementation (excluding `Lease.swift`, the login keychain adapter, and the test helper). It found no deadlocks, no secrets in logs/errors/socket replies, and no protocol mismatches.

| Finding | What was done |
| --- | --- |
| C1: linking again revoked the old link at the server before the new one was saved here. A lost answer left the Mac holding a "revoked" link, and the next check-in would have wiped the agent keys though nobody removed the Mac | The state notes that the link is being replaced before the server is asked. While the note stands, "revoked" means "link again" and nothing is wiped. A check-in that succeeds, or a refusal from the server, drops the note. Tested |
| C2: the wipe decided what to keep from memory, and an unlock under way at that instant could have made it keep nothing, personal keys included | The wipe reads what to keep from the sealed file, and wipes only if the link the server called revoked is still the one in place |
| C3: a link that stopped before the keys could never be replaced once the server forgot it | An unfinished link is finished only if the server still honours it; otherwise linking starts over. Tested |
| C4: a program sending the listener a byte now and then could hold the browser's turn up past the link's time limit | One connection gets three seconds in all, and the listener never waits in `accept`. Tested |
| C5: the link command read any failure to ask the service as "not running", and the service could later write its older state over the link | Only a socket nobody answers on counts as not running. Separately, the state file now refuses a save from a copy of Relocker that read it before someone else's save. Tested |
| C6: the address to approve, with its one-time state, was in a command's arguments, where any program on the Mac can read it | The browser is opened through the system, not through a command |
| C7: a program's file name went into prompts and the log as it was, so a file could be named to read like part of the prompt | Names are shown only if they are plain; others appear as "a-program". Tested |
| C8: the repository check ran before the prompt's back-off, so a program asking for leases in a loop made a GitHub token per try | The check sits behind the same back-off as the prompt, and its token is given up on a thread of its own. Tested |
| C9: three keys were "wiped" by wiping a copy | They are wiped in place |
| Noted in passing: an agent installed as a link to a file named for its version wouldn't have been recognised | An agent is now known by what it was started as, too (e.g., symlinked CLIs). Tested with a real symlink |

**Code review of the move off P-256**

An independent static code review audited the post-quantum migration (excluding the S1 spike commands and full socket/fuzz suites). It found no way to have an approval accepted without a valid ML-DSA-87 signature by the right key, and no way to open or downgrade the unlock envelope by altering a field. Interactive prompt behavior still requires runtime testing.

| Finding | What was done |
| --- | --- |
| R1: the iPhone's name went into the enrolment prompt almost unchecked, ahead of nothing but the fingerprint, and the prompt had no code. A name could show another fingerprint first and redraw the real one. Older than this change | A name is limited to letters, digits, spaces and a few marks, 32 characters at most. The prompt carries a code, and the fingerprint and the code come before the name. Tested, in the end-to-end check too |
| R2: making an SSH key used a context that allowed prompts, and one function defaulted to no context at all. Tests went through both. Three other defaults allowed prompts if an argument was forgotten | Every key is made under a context that forbids prompts. Whether prompts are allowed no longer has a default anywhere: each caller says |
| R3: the end-to-end check kept going after a failed build, and would have passed on the last good build | A failed build stops it. The stand-in iPhone's key and signature are each checked for being there |
| R4: the calls the iPhone makes to the Secure Enclave ran nowhere, and two stored records left the app's screen with no way forward | A check makes and uses such a key on the Mac's Secure Enclave, with prompts forbidden. A record the build can't use counts as no key, so Set Up replaces it. Errors report every code the system gave |
| R5: the messages for an older or newer setup file were muddled, didn't say that starting over loses the keys, and `relocker setup` called an unusable setup "already set up" | Each case has its own message, the older one says what is lost, and `relocker setup` reports an unusable setup as an error. Tested |
| R6: secrets held as `Data` aren't wiped (the binding secret, copies of the service's key) | Not changed. It was so before this change, and Swift gives no reliable way to wipe them |
| R7: this document still said the iPhone's removal took a prompt (it didn't), that the list showed its last approval (it doesn't), that Full mode kept approval keys as keychain keys, and that the approval section wasn't built | Removing the iPhone now goes through the password-only approval key, as designed. The other three are corrected here |
| R8: tests and comments left from P-256: a "no signature" case that only tested a length, an old label in the fuzz tests, checks dropped silently on older systems | A zero signature of the right length and a P-256 approval key are both tried and refused. Checks a system can't run are named in the report |
| R9: the approval was made over a SHA-256 hash, weaker than the signature | SHA-512, there and in the unlock key's derivation |
| Noted and left: approving doesn't check the stored record of a key's protection, as signing with an SSH key does | Left. The record is a label in the sealed state, not the key's real protection, so checking it would catch a mix-up but stop no one who can write that state |

## Sources

- [GitHub Docs: managing personal access tokens](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens)
- [GitHub Docs: keeping API credentials secure](https://docs.github.com/en/rest/authentication/keeping-your-api-credentials-secure)
- [GitHub Docs: installation access tokens](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app)
- [gh auth login](https://cli.github.com/manual/gh_auth_login) and [gh environment](https://cli.github.com/manual/gh_help_environment)
- [OpenSSH agent protocol extensions (PROTOCOL.agent)](https://raw.githubusercontent.com/openssh/openssh-portable/master/PROTOCOL.agent)
- [Apple TN3137: On Mac keychain APIs and implementations](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains)
- [Apple TN3125: Inside Code Signing: Provisioning Profiles](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [Apple: Signing a daemon with a restricted entitlement](https://developer.apple.com/documentation/xcode/signing-a-daemon-with-a-restricted-entitlement)
- [Apple: Protecting keys with the Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave)
- [Apple: LAPolicy.deviceOwnerAuthentication](https://developer.apple.com/documentation/localauthentication/lapolicy/deviceownerauthentication)
- [1Password SSH agent security](https://www.1password.dev/ssh/agent/security/) and [the per-application authorization request](https://www.1password.community/developers-69/feature-request-per-application-authorization-policy-for-the-ssh-agent-25530)
- [The Hacker News: GitLost](https://thehackernews.com/2026/07/public-github-issue-could-trick-github.html)
- [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing.md) and [permissions](https://code.claude.com/docs/en/permissions.md)
