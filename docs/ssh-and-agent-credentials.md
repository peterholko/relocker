# SSH keys and agent credentials

> [!WARNING]
> The Mac service described here is experimental. It has [known security problems](../SECURITY.md#known-problems-in-the-mac-service), and some of the protections below don't hold until they are fixed. It has been reviewed with AI models, never independently.

How the optional Mac service works, and why. [apps/service](../apps/service/README.md) has the code and the steps to install it, [design.md](design.md) covers the vault it adds to, and [Not built yet](#not-built-yet) says what is missing.

## Goals

1. **SSH keys without key files.** No private key ever sits on disk.
2. **Agents get capabilities, not secrets.** AI coding agents get no use of your personal SSH key unless you approve it at a prompt (an agent can raise that prompt today: [known problems](../SECURITY.md#known-problems-in-the-mac-service)). They push to GitHub over HTTPS with one-hour, single-repository tokens, sign commits through Relocker, and reach your servers with a separate key that works only during a lease. They never receive a private key or anything long-lived.
3. **Agents keep working while you're away.** They can sign, push and open pull requests during an **agent lease** you approved, with no per-use prompts.
4. **Nothing software can click.** Every approval of signing, leases and key changes goes through macOS's own authentication prompt: your password or an Apple Watch double-click. Relocker never draws an "Approve" button.
   - Two exceptions. One is approving a new device link in the web app, a button behind a fresh authenticator code; the device token it produces is useless on its own (see "The service's token").
   - The other is approving a lease on your iPhone (see "Approving from your iPhone"). Its button leads only to Face ID, which the phone's Secure Enclave requires before the key signs, and nothing on the Mac can press it.
5. **The service targets macOS first.** An enrolled iPhone approves leases and does nothing else here. Linux comes later.

**Full functionality and security need two things:** Relocker installed system-wide (root-owned files, your admin password), and an **Apple Developer account** to sign the apps. The signing identity must also be kept out of your daily account's reach. Without these, Relocker runs in **Limited mode**: it works, but with the limitations listed under "Full mode and Limited mode".

**The premise: anything running as you can do what you can.** An AI coding agent running under your macOS user can read `~/.ssh`, use any `ssh-agent` you have loaded, run any program you can, and use any signing identity your keychain hands out freely. That holds even inside Claude Code's sandbox unless reads are explicitly denied. So Relocker leaves nothing usable on disk, exposes keys only through its own sockets, and is honest about what a process running as you can still do (see the threat model).

**Relocker never edits your settings.** It doesn't touch your shell, SSH, git, keychain or agent configuration, and it never deletes your key files. It reports what it finds and prints what to change. It writes nothing outside its own folders: the `ssh` settings for your servers, their known host keys and the public key files all live in the service's folder, and `ssh -F` (or `relocker ssh`) points at them.

## An optional part of Relocker

Everything here is an add-on. Relocker is a password vault without it, and stays one for owners who never want SSH keys or agent leases. These are the guarantees, and what holds each one:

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
| **You** | Your personal Secure Enclave key, over SSH | Your personal key | SSH or HTTPS | Every use: your password, or your Watch where macOS offers it |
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
| **Updates** | Stable identity (team and app ID), so no extra prompts | A new build can't open the old one's setup, so an update means setting up again with new keys. The installer keeps the old build and its setup together, and can put them back |
| **Replacing the app** | Impossible without your admin password | Possible if installed under your home folder; it shows up as a keychain prompt for the binding secret |
| **iPhone apps** | Installed with your account | Not available in a lasting way: installs signed with a free Apple ID expire after 7 days |

**Keeping the signing identity out of reach** is part of Full mode. Keychain access is granted to **your team**, not to Relocker specifically. If your Developer ID or Apple Development signing identity sits unlocked in your login keychain, with `codesign` allowed to use it freely, then anything running as you could sign its own app as your team. It could copy Relocker's provisioning profile, which isn't secret, and then use Relocker's keys.
- Keep signing identities in a **separate keychain with its own password**. Unlock it only to build, lock it straight after, and never click "Always Allow" for `codesign`.
- Move any existing signing identities there, including any Apple Development identity in the login keychain.
- Don't store `notarytool` credentials in the login keychain.
- `relocker doctor` reports any signing identity for your team that sits in your keychain search list unlocked, and any stored `notarytool` credentials.
- **A developer account stored in Xcode can make a new identity.** `xcodebuild -allowProvisioningUpdates` creates certificates, App IDs and profiles through any account added in Xcode's settings, and asks for no password. A separate keychain doesn't stop that. Remove the account from Xcode when you aren't building, or build under a different macOS user. `relocker doctor` reports a stored account, and any App Store Connect API key files it finds.
- **Signing as your team is not enough on its own.** The agent key also requires an **application password**, which the service derives from its own random key, sealed in its state. A program that signs itself as your team still needs that key, and opening it needs the Secure Enclave's unlock key, behind a system prompt that names whoever is asking.

**Limited mode's limitations, as the installer states them:**
- **Copied state can be attacked.** A program running as you can copy Relocker's state and raise unlock prompts. It still has to get past a keychain dialog that names it and needs your login password, but approving two prompts, one of them unusual, loses.
- **Keys aren't tied to Relocker.** Secure Enclave keys are bound to this Mac, not to Relocker. Their handles must never leak from memory, which is why the sandbox's read-deny on the state folder is essential.
- **The app can be replaced,** since it isn't installed system-wide.
- **Wipe-on-revoke waits until the service is unlocked:** a locked service doesn't check in. Full mode has the same limit.
- **No lasting iPhone or AutoFill apps.**
- **The file-based login keychain is being phased out by Apple,** so Limited mode may stop working in a future macOS.

A bare command-line program can't carry the provisioning profile that Full mode's keychain permissions require, which is why Relocker always ships as an app bundle. The vault's Mac app and the service are **separate devices** with separate tokens and keys: a service unlocked for days never holds your logins or passkeys keys.

## Where the keys live

| Key | Where the private half lives | Who can use it |
| --- | --- | --- |
| **Your personal SSH key** | Inside the Mac's **Secure Enclave**, as a P-384 key (all three SSH keys are), created with a presence requirement in its access control. | Only after your Mac password, Touch ID, or Apple Watch, for every single use. |
| **The agent key** (signing only) | Inside the Secure Enclave, created **without** a presence requirement, so it can sign during a lease without prompts. Usable after the Mac's first unlock, on this device only, so it keeps working with the screen locked. | Relocker's service, during a lease. In Full mode, only your team's signed apps can use it at all, and only with the application password derived from the service's own key, which opens only with your Mac password or Watch (see "Keeping the signing identity out of reach"). |
| **The agent SSH key** (your servers only) | Inside the Secure Enclave, created without a presence requirement, like the agent key. Registered only on the servers agents may reach, never at GitHub. | Relocker's service, during a lease, and only for the hosts that lease names: the service checks the server's host key before signing and refuses forwarded sign-ins. Full mode's protections are the same as the agent key's. |
| **The approval keys** | Two Secure Enclave keys on the Mac, used only to sign lease approvals: one accepts your Watch or password, the other **your password only**. A third lives in your iPhone's Secure Enclave, behind Face ID, once you enroll the phone. All three are ML-DSA-87 keys (see "Why it works this way"). | The service, to verify that you approved a lease (see Agent leases). |
| **The GitHub App private key** | Sealed in the service's state on this Mac, in both modes. An imported RSA key in the keychain can still be exported by a process with access, so a keychain item would add little. It isn't stored in the vault, because a lost one is replaced at GitHub in a minute. GitHub issues it as RSA with 2048 bits, its choice, which the Secure Enclave can't hold. | The service, only to mint one-hour tokens. |

- **No key reaches Cloudflare.** The server holds the wrapped `agent` collection key, the Mac's device record and its activity events, by name only. The service writes no items to the vault yet.
- **Secure Enclave keys can't be exported or backed up.** If the Mac dies, you generate new ones and register them again, which takes minutes.
- **"Enforced by the Secure Enclave" means** the key's own access control is checked by macOS and the chip together. An Apple Watch approval is mediated by macOS, not by the chip alone.
- **The web app and the `agent` collection:**
  - The web app doesn't use, display or normally receive the `agent` key.
  - It does unwrap and re-wrap the key briefly when you change your master password or Secret Key, because every collection key must be re-wrapped under the new `muk`.
  - So this keeps the key away from everyday web exposure, such as a stolen web session. It doesn't protect against a compromised Worker serving tampered JavaScript while you unlock in the browser. Secure Enclave keys are out of reach either way.

## Agent leases

A lease is how agents work without prompts, including while you're away.

- **What it grants:**
  - signing commits with the agent key;
  - minting one-hour tokens for **named repositories**, with the permissions in the GitHub App item;
  - signing in to **named servers** with the agent SSH key, **as the account named for each**. A lease names a server by its host key, the account and the agent SSH key's fingerprint (`deploy@vps`), and a sign-in that differs in any of the three is refused: an agent leased `deploy@vps` gets no signature for `admin@vps`, even where both accounts accept the same key. On the server the agent has an open shell, so it can do whatever that account there can.
- **What it never grants:**
  - your personal key, which asks you each time instead;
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
  - The **default is one hour**, at the Mac and for an iPhone request, and the **cap is 7 days**. The shortest is a minute at the Mac and 15 minutes from the iPhone.
  - Anything longer than an hour is asked for in so many words: `--for 8h`, `--for 7d` or `--until`. The prompt shows the date it works out to.
  - **Over 24 hours, the terminal, the Mac's prompt and the iPhone's request carry a warning,** and the lease starts only if the Mac is linked and reached your server in the last 15 minutes. Without that, removing the Mac in the web app might never reach it.
  - **The intended routine is a lease per task:** one hour for the server or the repository the task needs, approved at the Mac or from an enrolled iPhone. Longer leases stay possible for longer stretches away.
  - The lease is timed on a clock that keeps counting through sleep (`ContinuousClock`). It ends at the **earlier** of that deadline and the wall-clock time shown in the prompt, so changing the Mac's clock can't extend a lease approved at the Mac. One approved on the iPhone can be lengthened that way today ([known problems](../SECURITY.md#known-problems-in-the-mac-service)).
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

  When it ends, the service revokes the tokens it minted and clears its token cache. A token can be missed today ([known problems](../SECURITY.md#known-problems-in-the-mac-service)).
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

Agent access never depends on recognizing which app is asking. The caller's identity is still recorded and shown, but only as information.

## Approving from your iPhone

You may be driving agents from your phone, so a lease can be renewed without the Mac's keyboard. That also lets a lease be short: a request is for one hour unless it says otherwise. The end of this section says what has been checked and what hasn't.

- **What it is:** your iPhone holds a third approval key, in its own Secure Enclave, behind Face ID. The Mac service accepts a lease signed by that key as it accepts one signed by the Mac's approval keys. Nothing on the Mac can produce that signature, so software there still can't approve itself.
- **What the iPhone can approve:** starting, renewing or changing a lease, up to the 7-day cap, over repositories and servers that were already set up at the Mac.
- **What it can't:**
  - unlocking the service;
  - creating or changing keys, adding servers or GitHub Apps, or enrolling another phone;
  - anything after the Mac or the service has restarted.

  Those need you at the Mac.
- **Who can use it:** owners who can keep an app on their iPhone, which in practice means a developer account. An install signed with a free Apple ID expires after 7 days.
- **Which app:** the Relocker iPhone app. Two things follow:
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
  - The request names each server's account and agent key. One in an older form is refused on the iPhone with "update Relocker on the Mac". The Mac's own approval keys sign `relocker-lease-mac-v2`, which names the same fields.
- **Every phone approval is recorded** as a lease start at the Mac is: a notification and the local log say it was approved on the iPhone, and the server gets the bare `lease.started` event at once.

**Renew before the lease ends, or within 7 days after**
- A phone approval needs the service running and unlocked, because unlocking takes the Mac's own prompt.
- So when a lease ends because its time is up, or because the check-in deadline passed, the service **stays unlocked for 7 days and serves nothing**: no signatures and no tokens. In that window a phone approval starts the next lease. After it the service locks, and the next lease starts at the Mac.
- **Why 7 days:** a one-day window would lock you out for the rest of a trip after a day or two without renewing. The window lets nothing act, since every lease in it still needs your face, so its cost is the `agent` key staying in the service's memory for longer.
- There is no window after `relocker lease end`, `relocker lock`, a revocation or a restart. Those lock at once.
- In a lease's last 2 hours, the credential helper and `relocker lease status` say how long is left, so the agent you're working with can tell you. After it ends, a refused request says that `relocker lease renew` starts the next one.

**What it doesn't solve**
- **A restart.** After the Mac or the service restarts, the service is locked and the phone can't help.
- **A lost phone.** Nobody can approve with it without your face. Until you remove it at the Mac, leases can't be renewed remotely.
- **Fatigue.** Face ID is quick, and a request you didn't read is a request approved. The marked differences are there to make the dangerous ones look different.

**What has been checked**
- **On a real iPhone** (16 December 2026): the Relocker app made its key in the Secure Enclave and approved a pasted request, with one Face ID prompt.
- **Not yet on a real iPhone:** a request that comes through the server, and how long the round trip takes. The app's README lists [the checks](../apps/apple/README.md#checks-on-a-real-iphone).

## The service's token

When you link the Mac tool, the server issues it a device token: its login to your Relocker server. It uses the token to add the `agent` collection, upload activity events, and check in for revocation. The token can't unlock anything; your keys come from your master password, Secret Key and the Secure Enclave.

- **Where it's stored:** in both modes it's encrypted with the rest of the local state, so check-ins, renewal and revocation work only while the service is unlocked. A keychain item readable while the service is locked would also be readable, without your Mac password, by any program signed by your team.
- **It renews on use, with no hard limit.** Each use extends it to 90 days from that moment.
  - In practice it never lapses on a Mac that's running. You re-link only if you revoke it, the Mac goes 90 days without running Relocker, or you set Relocker up again.
  - The iPhone's token renews the same way. Chrome's 30 days and the Mac app's 90 days stay fixed.
- **Expiry never stops work.** If the token lapses, signing, leases of up to 24 hours and GitHub tokens keep working. Activity events wait in memory, up to a hundred, until you re-link; they are lost if the service locks first.
- **Three distinct answers from the Worker:**
  - **Expired:** keep working and say "re-link when convenient".
  - **Unknown token** (no such row, for example after a database restore or reset): treated like expired, **never** like revoked.
  - **Revoked:** only an explicit revocation on the device's row. The service ends the lease, revokes minted tokens, locks and **wipes**.
- **What a wipe deletes, and what it keeps:**
  - **Deletes:** the agent keys, the servers, the GitHub App, the link with its token and the `agent` collection key, and any activity events still waiting. The wipe itself is recorded only in the local log: the server refuses a revoked token.
  - **Only the current state file, as built.** The service's key and `unlock.json` stay, so an older copy of the state still holds the wiped handles for whoever can unlock it, and they still sign on this Mac. The service refuses an older copy, though that can be got round today ([known problems](../SECURITY.md#known-problems-in-the-mac-service)); a program made to read one, on this Mac and with your Mac password, would not refuse it.
  - **Keeps:** **your personal SSH key**, because a compromised Worker faking "revoked" must not destroy a key you can't recover. Responding to a stolen Mac means unregistering its public key at GitHub and your servers.
  - **Afterwards:** re-link, and register a new agent signing key.
- **Re-linking revokes the Mac service's previous device,** so an old token doesn't live on for 90 days. The service names it by its old token, never a bare device ID, so another link can't revoke the real service.
- **Why a long life is acceptable:**
  - A stolen token yields only the wrapped `agent` key, and any `agent` items, which are useless without your master password and Secret Key.
  - It can't write or delete anything, because those need the collection's write proof.
  - The device list shows when each device was last used, so you'd spot a token in use somewhere it shouldn't be.

## Data model

- **A fourth collection, `agent`, created lazily.** Setup makes only the other three.
  - `relocker link` adds it to the active keyset. It sends the wrapped key, the write verifier and `authKey`, which proves the master password and Secret Key, so one approved link alone can't plant a collection nobody can open. The server refuses if the collection already exists.
  - A fresh web session can remove an `agent` collection that holds no live items (`DELETE /api/keyset/collections/agent`). That's the way out of one whose key doesn't open with the master password, which would otherwise block every master password change; the web app offers it when that happens.
- **Keyset version (compare-and-swap):**
  - The keyset has a `version` that increases with every change. Both `PUT /api/keyset` and the add-collection endpoint send the version they started from, and fail with a conflict if it moved.
  - `PUT /api/keyset` also sends exactly the set of collections the keyset has, checked in the same batch. A master password change and a new `agent` collection can then never race into an `agent` key wrapped under a password nobody can derive.
- **Server permissions:**
  - The `agent` device type reads and writes only the `agent` collection, and may delete items in it with the write proof. It isn't a web session, so the web app's fresh-code rule for deletes can't apply to it.
  - The web app reads `logins`, `passkeys` and `vault`. A master password change fetches the wrapped `agent` key separately, and only with a fresh authenticator code.
- **Item types,** in `packages/crypto/src/collections.ts`: `ssh_key` (a key's public half, purposes and pinned hosts, and either a Secure Enclave reference or an imported private key) and `github_app` (its IDs, private key, repositories and permissions). The service writes neither yet.
- **Leases are not stored anywhere.** They live in the service's memory, so restarting the service ends them.
- **Tokens:** a use extends an `agent` token to 90 days from then, with no hard limit. The server answers differently for expired, unknown and revoked, as above. Linking again revokes the device named by the Mac's previous token.
- **Linking with a loopback redirect** (RFC 8252): for `client=agent` only, `redirect_uri` may be `http://127.0.0.1:<any port>/callback`. Every other client keeps exact-match addresses. The approval page's `form-action` gets that request's exact origin, not a wildcard, and the page says that the Mac service's device receives only the `agent` collection.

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

  A server an agent SSH key learned before Relocker kept the account has none, so it can't be leased until it is added again with `relocker host rm` and `relocker host add <name> <user>@<address>`. `relocker ssh list` marks such servers. Whether a request is still allowed is checked again after the Secure Enclave signs and before the signature leaves the service.
- **Hosts:**
  - Hosts are identified by **host-key fingerprint**. A name is shown only from GitHub's built-in published keys or from the key's pinned `hosts`.
  - Names from `known_hosts` are shown as unverified hints, because anything running as you can edit that file.
  - Clients that send no `session-bind` (libssh2, Go's ssh package, paramiko) **are refused**, unless the key has `allowUnbound` set. It is off by default, and so is `allowForwarding`; no command turns either on yet.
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
  - adding or removing servers;
  - importing a GitHub App, with the repositories it may be used for;
  - enrolling or removing the iPhone that may approve leases;
  - starting a lease.

  The service also turns these away, and unlocking with them, when it can see that a known AI agent's program is behind the command; that check is advisory, since a process can shed its parentage, and the approval key is the real gate. Ending a lease and locking are never turned away.

## GitHub credentials for agents

Agents get GitHub App tokens, not a personal access token: a pull request opened with your own token counts as yours, so requiring an approval would block you as well.

- **GitHub App tokens:**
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
    - `relocker sandbox-config` prints the lines, using absolute paths.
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
- **Whose name is on agent commits:** the agent key is registered on your account, so GitHub shows its commits as verified by you. A signature isn't tied to a repository: during a lease the agent key signs any commit it is handed. Registering the key on a separate bot account instead would avoid that.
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
  - `ssh` does get out when its `ProxyCommand` tunnels through that proxy, and then only to hosts in `allowedDomains`. That is how agents reach your servers without `ssh` being excluded from the sandbox.

`relocker sandbox-config` prints (never applies) a snippet like this, with this Mac's paths and your servers' addresses. `management.sock` is deliberately absent.

```json
{
  "env": { "SSH_AUTH_SOCK": "/Users/<you>/Library/Application Support/Relocker/service/signing.sock" },
  "sandbox": {
    "enabled": true,
    "failIfUnavailable": true,
    "allowUnsandboxedCommands": false,
    "filesystem": {
      "denyRead": ["~/.ssh", "~/.aws", "~/.gnupg", "~/.git-credentials", "~/.config/gh", "~/.wrangler", "~/Library/Preferences/.wrangler",
        "/Users/<you>/Library/Application Support/Relocker/state", "/Users/<you>/Library/Application Support/Relocker/replaced"]
    },
    "network": {
      "allowedDomains": ["github.com", "api.github.com", "vps.example.com"],
      "allowUnixSockets": [
        "/Users/<you>/Library/Application Support/Relocker/service/signing.sock",
        "/Users/<you>/Library/Application Support/Relocker/service/approvals.sock",
        "/Users/<you>/Library/Application Support/Relocker/service/credentials.sock"
      ]
    }
  },
  "permissions": {
    "deny": ["Edit(~/.ssh/**)", "Read(~/.ssh/**)", "Read(~/.aws/**)", "… and Read for each of the other folders above"]
  }
}
```

- **What it doesn't stop yet:** an agent started in your home folder can change Relocker's own files there, and an agent anywhere can raise your personal key's prompt through `signing.sock` ([known problems](../SECURITY.md#known-problems-in-the-mac-service)).
- **The read-deny on Relocker's state folder:** it is essential in Limited mode, and still good practice in Full mode. The folder holds the sealed state: the key handles, the link's token and the GitHub App's key.
- **Two kinds of deny rule:** the `Read`/`Edit` rules govern Claude's own file tools and are also merged into the sandbox. `denyRead` governs the commands the sandbox runs.
- **The sockets get their own folder** (`Relocker/service/`), separate from `Relocker/state/`.

**Containers and VMs:**
- Never mount `~/.ssh`, and never forward the system `ssh-agent`.
- The credentials and management sockets are never forwarded, so containers can't mint tokens or change anything.
- The best pattern is for the agent to commit in the container and for you (or a host-side agent with a lease) to push.
- If a container must sign commits, forward only the signing socket. The agent key is still bound by the lease, but the container could also raise your personal key's prompt.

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
- **The toolchain:** building and testing need a current Xcode, with Swift 6 and Swift Testing. There is no Xcode project: `scripts/assemble.sh` builds the bundle and signs it from the command line. The App ID and the provisioning profile are made on Apple's developer portal.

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
| `relocker sandbox-config` | Prints the Claude Code settings, and git's helper and signing lines. |
| `relocker agent-instructions` | Prints four lines for a coding agent's own instructions. |
| `relocker doctor` | A read-only health check (below). |

- **Why Swift:** the Secure Enclave, the keychain, the system prompt and peer identification are native APIs. It shares the Apple apps' Swift crypto core.
- **Where the master password and Secret Key go:**
  - `relocker link` derives the keys inside the command you ran. It puts the `agent` key straight into the service's sealed state, in both modes, and the background service reads it from there. `relocker unlock` asks for neither.
  - **Neither of them crosses a socket, and no private key does,** so a program that replaces a socket file doesn't learn them. The one-hour GitHub tokens do cross `credentials.sock`, to the program that asked.
  - Run these two commands by their absolute path, which `relocker doctor` prints. A shell alias named `relocker` could otherwise collect both secrets, and those two open your logins too.
- **The command checks who it is talking to.** Before any management request it reads the listener's audit token and checks its code signature: it must be the same build as the command. After an update, the old service fails this check until it is restarted.
- **Local state:**
  - **Full mode:** the same sealed state and Secure Enclave handles as Limited mode, but the binding secret and the generation number are in your team's keychain group, readable only by builds signed by your team.
  - **Limited mode:** the service's own key is wrapped by a Secure Enclave key (ML-KEM-1024), combined with the login-keychain binding secret. The `agent` collection key and the device token are in `Relocker/state/` with everything else, encrypted under the service's key (see "Why it works this way" for why it isn't the `agent` key itself).
  - **Old copies are refused.** Each save of `Relocker/state/` raises a generation number kept in the keychain, as the Apple apps do. A copy put back from earlier, or deleted, is refused and reported, so that a program running as you can't undo a key's settings by restoring yesterday's folder. **This has a gap today:** such a program can get around it by changing `unlock.json` first ([known problems](../SECURITY.md#known-problems-in-the-mac-service)).
- **Prompts from a background service:** the service runs as a launch agent with no window, so it raises system prompts on your desktop session. A prompt gives up after 60 seconds.
- **The caller's identity:**
  - The service reads the peer's audit token (`LOCAL_PEERTOKEN`, not just its PID).
  - It walks up to the **nearest** known agent, such as `claude` or the Claude app, before falling back to the outermost app.
  - The result appears in logs and prompts. It isn't used to decide access.
- **SSH and git setup lines:**
  - **SSH:** the service writes the settings itself, in its own folder, one `Host` per server: its address, the host key Relocker was given for it (checked strictly, under the server's name), `IdentityAgent` pointing at the signing socket, the public key file with `IdentitiesOnly yes`, no agent forwarding, no shared connection, and the `ProxyCommand` that goes through the sandbox's proxy. Use them with `ssh -F`, or `Include` the file from your own `~/.ssh/config`.
  - **git:** `gpg.format ssh`, plus `user.signingkey` set to the agent key's or your key's public key, given literally with `key::`, so git asks the service.
- **Audit:**
  - Lease starts are sent at once. Signatures, refusals, tokens and lease ends go with the next check-in, every five minutes, as names only and at most twenty of a kind, so the server doesn't learn the timing of each signature.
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
  - **GitHub, through your own `gh`, for each of the App's repositories:** the rulesets above, classic branch protection, and the "Actions may approve pull requests" setting;
  - **this Mac:**
    - `ControlMaster` in `~/.ssh/config`;
    - FileVault on, automatic login off, and automatic restarts for updates;
    - Remote Login, and `authorized_keys` entries Relocker doesn't recognize;
  - **the link:** a check-in that is overdue.

  It can say "ok" about a few things it couldn't check ([known problems](../SECURITY.md#known-problems-in-the-mac-service)), and it doesn't look at project-level Claude Code settings.

## Threat model additions

| If this is compromised | The attacker gets |
| --- | --- |
| Cloudflare, the Worker or D1 | The wrapped `agent` key and the names of activity events. A faked "revoked" answer wipes the service's data (not your personal key); you recover by re-linking and registering a new agent signing key. A withheld answer delays a remote stop until the check-in deadline. |
| A compromised Worker serving tampered JavaScript while you unlock in the browser or change your master password | The `agent` collection key, which protects no items yet. Not the Secure Enclave keys, and not the GitHub App key, which stays on the Mac. |
| The `agent` device token | The wrapped `agent` key, which is useless without the master password and Secret Key. A copy that keeps being used stays valid until you revoke it, since there is no hard limit; the device list's "last used" shows it. |
| An AI agent in Claude Code's sandbox, configured as recommended, **no lease** | Nothing without you: requests for the agent keys and for tokens fail immediately, and it can't reach `management.sock` to start a lease. It can make a lease request for your iPhone, which does nothing until you approve it there. It can also raise your personal key's prompt, which names it as an AI agent; approving that signs it in as you ([known problems](../SECURITY.md#known-problems-in-the-mac-service)). |
| The same agent **during a lease** | Signatures from the agent key, and one-hour tokens for the leased repositories, until the lease ends (at most 7 days). With those it can push branches, create releases, open pull requests, turn on auto-merge, and trigger preview builds that run its code. It can sign in to the leased servers as the account the lease names, and do there whatever that account can, including leaving a process or a key behind that outlives the lease. It **can't** merge without your approval of its latest push, create or move tags, sign in as another account, use your personal key without your approval, or read Relocker's state. A signature from the agent key isn't tied to a repository: during a repository lease it signs any git payload it is handed. |
| An AI agent or malware **without a sandbox**, no lease, **Full mode** | Any leftover key files and keys loaded in the system `ssh-agent` (`relocker doctor` finds them). It can't use Relocker's keychain items **unless it can sign code as your team**, which is why Full mode requires the signing identity locked away. It could still try to get you to type your master password into a fake, or ask the service for a lease, which raises an approval prompt it can't satisfy. |
| The same, **Limited mode** | It can copy Relocker's state and raise a Secure Enclave prompt, but it also needs the binding secret, which raises a keychain dialog that names the requester and needs your login password. Approving two prompts, one of them unusual, still loses. **Approve an unlock or update prompt only right after running `relocker` yourself.** |
| The same, **during a lease** | Everything a lease grants, as long as it lasts. |
| A signing identity for your team left usable in your login keychain, **or a developer account left stored in Xcode** | Most of Full mode's protection: a program can sign itself as your team and reach Relocker's keychain items. With the application password in place it still needs the service's own key, which needs your Mac password or Watch at a system prompt naming it. `relocker doctor` reports both. |
| A program running as you that **asks for your personal key** | A genuine system prompt, for the real host, that looks the same as one you caused. Approving it gives that program one signed-in session: at GitHub, that is your whole account over SSH. **Approve a personal-key prompt only right after running `ssh` or `git` yourself,** and check the caller it names. |
| Your **Mac password**, typed into a lookalike prompt | Everything the Mac itself protects: `sudo`, the login keychain, and the ability to answer prompts while sitting at the Mac. This holds with or without Relocker; the personal key adds more moments at which you type it: one for each signed commit, and one for each SSH connection. |
| A lease that **mixes private and public repositories** | A path from the private ones to the public ones, since the agent can read one and push to the other. The lease prompt says so. |
| Replacing the Relocker app | Not possible without your admin password in Full mode. In a Limited mode "Just for me" install, possible; the replacement shows up as a keychain prompt. In either mode, a lookalike could ask you to type your master password: Relocker never asks for it except during `relocker link`. |
| A container with the signing socket forwarded | Commit signatures during a lease, and a way to raise your personal key's prompt. No tokens and no management, because those sockets aren't forwarded. |
| Someone who knows your Mac password | Whatever the Mac itself protects: they can unlock the keychain and approve prompts. Relocker can't defend against this; FileVault and a strong Mac password matter. |
| A program on the Mac, sandboxed or not, that **makes a lease request** for your iPhone | A line of text that does nothing by itself. If you approve it on the phone, it gets the lease the phone showed you. **Approve only a request you asked for,** and read what the phone marks as new. |
| The chat, clipboard or service that **carries a request and its approval** | The names of the repositories and servers in the request. It can't change what is approved, and an approval works once, within 10 minutes. |
| Your **iPhone**, stolen, even with its passcode known | No approvals: the phone's key needs your face, and once another face is enrolled the key no longer signs. Remove the phone with `relocker phone rm` when you're back at the Mac; until then no lease can be renewed remotely. |
| Someone who wants to **enroll their own phone** as the approver | Nothing without your Mac password: the enrollment record is signed by the password-only approval key. |
| A stolen Mac, locked or powered off, with FileVault on | Nothing without your Mac password. **Your response:** revoke the device on the web, which wipes the service's data the next time the Mac checks in. It checks in only while the service is unlocked, in either mode. Unregister its SSH public keys at GitHub and your servers, and rotate the GitHub App private key. The steps in order: [If the Mac is lost or compromised](#if-the-mac-is-lost-or-compromised). A thief who keeps the Mac offline never sees the revocation, and your personal key is never wiped. Unregistering it is what protects you. |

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

## Why it works this way

- **Your personal key** prompts on every use, and is never part of a lease or a wipe.
- **SSH keys are P-384 keys in the Secure Enclave.** The main threat is code running as the same macOS user, so keys that can't be exported matter most. The chip makes P-384 keys, though Apple's guide names only P-256, and CryptoKit has no type for them. So the service uses the Security framework, checks that each new key is the kind it asked for, and checks every signature against the key's public half.
- **The approval keys are ML-DSA-87 and the unlock key is ML-KEM-1024.** NIST and NSA advise moving from every classical public-key algorithm to post-quantum ones, and these two never have to work with anyone else's software. SSH keys do: GitHub and OpenSSH servers take `ecdsa-sha2-nistp384`, while the post-quantum type `ssh-mldsa44-ed25519@openssh.com` is refused by GitHub and can't be held by the chip.
- **Nothing the service makes is on a 256-bit curve,** and a server is known only by an RSA, P-384 or P-521 host key. In the key exchange, X25519 appears only paired with a post-quantum one.
- **SSH keys are handles in the sealed state, in both modes.** As keychain items in Full mode they would be little safer: opening the state already needs a build signed by your team and your Mac password, and the unlock and approval keys have to be handles anyway, because the keychain has no type for them.
- **The service's key is its own, not the vault's `agent` key.** An agent key's application password is fixed when the key is made, so swapping the service's key at linking would orphan every key made before. It also means that unlocking never needs the server, the master password or the Secret Key.
- **Unlinking the Mac wipes it at its next check-in while unlocked, and no sooner.** Whoever a faster wipe would stop already has the Mac and its password. Taking the keys off your servers and GitHub works whatever state the Mac is in: [If the Mac is lost or compromised](#if-the-mac-is-lost-or-compromised).
- **Relocker draws a window beside the system prompt that explains it.** It has no buttons and no text fields, and a separate, short-lived program draws it, so the service that holds the keys has no window code. Anything Relocker draws can be imitated, so the system prompt is the one to trust, and the window says so.
- **Every Secure Enclave call has a time limit:** 15 seconds, or 15 more than a prompt's own 60. macOS can't stop such a call, so past four that never came back, new ones are refused, and `relocker doctor` reports them.
- **Prompts are rare on purpose.** Unexpected password boxes get approved out of habit, so routine renewals go to the iPhone, where what's new is marked.
- **It is made for one person working from the command line:** one macOS login, ordinary OpenSSH on the servers, and the same `relocker` command for people and agents.

## Not built yet

- **Fixes for the known problems:** [SECURITY.md](../SECURITY.md#known-problems-in-the-mac-service) lists them.
- **Syncing `ssh_key` and `github_app` items** with the vault, and importing SSH keys you already have.
- **Handing a Limited mode setup to a new build.** An update means setting up again.
- **Linux,** SSH certificates, a notification on the iPhone when a request is waiting, and sandbox settings for coding agents other than Claude Code.

**Built, but not tried for real:**
- **Full mode.** No signed build has been installed. Its parts are tested with stand-ins.
- **GitHub.** Importing an App, minting tokens and pushing are tested against a stand-in.
- **`relocker link`** against a deployed server, and a lease request that reaches a real iPhone through one.
- **An agent signing in to a remote server from inside the sandbox.** Each half works: outside it, `ssh` signs in to a real `sshd` with a Secure Enclave key; inside it, `ssh` reaches a server and checks its host key.
- **Prompts raised by the installed service,** approving with an Apple Watch, and runs overnight with the screen locked or the Mac asleep.

## Limits to know about

- **An agent with an open shell can do whatever its account on the server can,** for as long as it is connected. That includes adding a key of its own to `authorized_keys`, or leaving a process behind. Relocker controls which servers, when, and that the key can't be copied. Ending a lease stops new sign-ins, not connections already open.
- **A restart ends the lease,** and the phone can't recover from one. An automatic restart for an update is likely enough to matter on a long trip; `relocker doctor` flags the setting.
- **`ALLOWED_NETWORKS` and check-ins:** if your server answers only one network, a Mac or a phone elsewhere can't reach it.
  - A lease over 24 hours then ends after 6 hours. Shorter ones need no check-in.
  - Unlinking the Mac from a phone elsewhere needs a way into that network, such as a VPN. Otherwise run `relocker lease end`, remove the key on the server, or suspend the GitHub App.
  - A stolen Mac outside that network never hears the wipe.
- **An unlinked Mac never checks in,** so on one a lease can't be longer than 24 hours.
- **P-384 is a stopgap,** by the agencies' own account. A post-quantum SSH key would have to be a software key sealed in the service's state, or a second key beside the P-384 one.
- **A separate macOS user for AI agents** is the one boundary macOS itself enforces. Relocker doesn't set one up, but nothing stops you.

## Sources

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
- [Claude Code sandboxing](https://code.claude.com/docs/en/sandboxing.md) and [permissions](https://code.claude.com/docs/en/permissions.md)
