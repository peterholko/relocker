# Security Policy

Relocker is an early personal project with **no independent third-party security audit yet**. Before trusting it with real secrets, read the [threat model](docs/design.md#threat-model) and the list below.

## Before you trust it with real secrets

Still open:

- **Checks on real devices:** password AutoFill, passkeys, and what a removed device does, on signed iPhone and Mac apps ([the list](apps/apple/README.md#checks-for-the-first-device-build)).
- **The tests that run only by hand,** before each release: the Chrome extension in a real browser, the Swift programs against the server, and the live smoke test.
- **An independent review** of the cryptography, the server, the AutoFill extensions and the Mac service.

Limits that stay:

- A server that has been taken over can serve altered web code, which captures the master password and Secret Key the next time you use the web app.
- A device that is offline can't be wiped until it reconnects.
- The list of shared web hosts that AutoFill checks sites against is a snapshot, and needs refreshing for each release.
- The web app can't back up more than 10,000 items or 16 MiB of encrypted items.

Internal reviews in December 2026, done with AI models, led to many fixes. They don't replace an independent review.

## Known problems in the Mac service

**The [Mac service](apps/service/README.md) is experimental. Don't give it keys you rely on.** The vault, the web app, the Chrome extension and the Apple apps work without it, and none of these problems is in them. A server refuses the service unless `MAC_SERVICE` is `on`, but these problems are on the Mac, whatever the server's setting.

Found in December 2026 and not fixed yet:

- **An agent can raise your personal key's prompt.** The suggested sandbox settings let an agent reach the signing socket, which lists your personal SSH key and asks you before each use. The prompt says that an AI agent is asking, but approving it by mistake signs the agent in as you. After three refusals in ten minutes no prompt appears for the next ten, your own included. Approve that prompt only right after you run `ssh` or `git` yourself.
- **Something you removed can come back.** While the service is unlocked, a program running as you, outside a sandbox, can change `unlock.json` so that a removal isn't recorded. Putting the older files back then returns the removed SSH key, server, iPhone or GitHub App at the next unlock. It still works only in a lease you approve. The same trick undoes the wipe that follows unlinking the Mac in the web app, until the Mac next reaches your server. This affects Limited and Full mode. Taking a key off your servers and GitHub always works.
- **A GitHub token can outlive its lease.** If a request to start a lease, or an approval, arrives just as the last lease ends and is refused, the service doesn't revoke that lease's token. GitHub then accepts it until it expires, within the hour. An agent can make this happen on purpose, by sending approvals that aren't valid as its lease runs out. If it happens as the 7 days after a lease run out, the service says it is locked but keeps its keys in memory, and `relocker unlock` does nothing until the service restarts.
- **The Full mode installer trusts your checkout.** `scripts/install-system.sh` runs commands as root once you type your admin password, and both it and the build are in a folder you can write to. So a program running as you, an agent working in that folder included, can change the script and run anything as root. It can also swap the build for a link just before the copy is made, and so make files only root can read readable to everyone on the Mac. Install from a fresh checkout that nothing else has worked in.
- **Too many open connections stop it answering.** After its limit of open files is reached, a socket stops taking connections until the service restarts, and `relocker lock` then hangs. Stopping the service locks it.
- **Setting the Mac's clock back lengthens a lease approved on the iPhone,** even past the 7-day limit.
- **The suggested sandbox settings stop reads, not writes.** An agent whose working folder is your home folder can change the service's saved state and its `ssh_config`. `ssh` settings can name programs to run, so the next `relocker ssh` you type would run the agent's choice outside the sandbox. Start agents in a project's own folder.
- **`relocker doctor` can say "ok" without having checked.** It does when it can't list your signing identities or reach the `ssh-agent`, when the sandbox may use every socket, and when someone may bypass a GitHub repository's rules.
- **Long lists are hard to check in a prompt.** With more than three repositories or servers, the macOS prompt gives their number first and the names last, and Relocker's window cuts each list at 200 characters.
- **Smaller ones:**
  - `relocker link` doesn't check that the terminal really stopped showing what you type.
  - `relocker host add` counts a host key marked `@revoked` in `known_hosts` as known.
  - Two changes approved at the same instant can undo one another.
  - A GitHub App key in use when the service locks can stay in its memory.
  - Repository names such as `owner/..` and key handles that aren't text are accepted in the service's own vault items.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities in public GitHub issues or discussions.

Instead, report them through [GitHub Private Security Advisories](https://github.com/peterholko/relocker/security/advisories/new). Include as much detail as you can:

- Affected component (`packages/crypto`, `apps/worker`, `apps/web`, `apps/extension`, `apps/apple`, or `apps/service`).
- Root cause, impact, and steps or conditions needed to reproduce.
- Any suggested remediation.

Reports are reviewed on a best-effort basis by the maintainer. Please allow time for a fix before public disclosure.

## Scope & Threat Model

All code in this repository is in scope, including:

- Cryptographic primitives, key schedule, and format parsers (`packages/crypto`, `RelockerCore`).
- Server authentication, authorization, session/device lifecycle, and sync (`apps/worker`).
- Web vault, Chrome extension autofill, Apple apps, AutoFill extensions, and Relocker OTP (`apps/web`, `apps/extension`, `apps/apple`).
- The experimental, opt-in Mac SSH/GitHub credential service (`apps/service`). Its [known problems](#known-problems-in-the-mac-service) are listed above.

See [docs/design.md](docs/design.md#threat-model) for what the architecture explicitly protects against and what is outside its threat model (for example, an actively compromised host serving tampered web JavaScript, or malware running inside an already-unlocked user session).
