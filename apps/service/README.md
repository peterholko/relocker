# Relocker's Mac service

> [!WARNING]
> **Experimental. Don't give it keys you rely on.** It has [known security problems](../../SECURITY.md#known-problems-in-the-mac-service) that aren't fixed yet, it hasn't been used for real, and nobody independent has reviewed it.

The Mac service gives you SSH keys with no key files, and leases that let AI coding agents sign commits, push, and sign in to your servers without ever holding a key. How it works, and why, is in [docs/ssh-and-agent-credentials.md](../../docs/ssh-and-agent-credentials.md).

**It is optional.** Relocker is a password vault without it: nothing else in the repository depends on this package, and a server refuses the service unless its `MAC_SERVICE` setting is `on`.

**It needs macOS 26 or later,** on a Mac with a Secure Enclave. The key that seals its own key (ML-KEM-1024) and its approval keys (ML-DSA-87) are post-quantum keys in the Secure Enclave, which older systems can't make. SSH keys are P-384 keys in the Secure Enclave: nothing the service makes is on a 256-bit curve. Apple's Secure Enclave guide names only P-256, so the service checks every new key is the kind it asked for, and refuses to go on with a Mac that makes anything else.

For the full technical specification of the Secure Enclave key hierarchy, sealing envelope, `signing.sock` SSH agent policy, and generated OpenSSH settings, see [docs/design.md#ssh-keys-and-the-secure-enclave](../../docs/design.md#ssh-keys-and-the-secure-enclave).

## Status

**The service is experimental: it is built, and has not been used for real yet.** It holds keys in the Secure Enclave, signs agents in to your servers and mints GitHub tokens during leases, runs under launchd, links to a Relocker server, and wipes its agent keys when you remove the Mac in the web app. Only an early build has been installed, with no keys or servers, and `relocker link` has never been run against a deployed server: everything is tested with prompts forbidden, and against stand-ins for GitHub. [Not built yet](../../docs/ssh-and-agent-credentials.md#not-built-yet) says what is missing.

- `Sources/ServiceKit`: the SSH wire format and the SSH agent protocol, host key checks, the request rules (`Policy`), leases and iPhone approvals (`LeaseBook`), the service's core and its sockets, the Secure Enclave keys and the sealed state, GitHub tokens, the link to the vault's server, and `relocker doctor`.
- `Sources/RelockerCommands`: the commands, the `sandbox-connect` helper for `ssh` inside Claude Code's sandbox, the window beside each prompt (`relocker prompt-window`), and the notification a lease's start posts. `Sources/relocker` is only its entry point.
- `Sources/relocker-harness`: the integration harness's demo service and the same commands, in one program, for `scripts/check-service.sh`. `Sources/relocker-spike` holds small programs for checking what macOS allows; `scripts/spike-git.sh` uses it to count the prompts git raises. Neither is bundled into Relocker Service.app.
- `Sources/relocker-link-check`: a check that links the service to a real server with prompts forbidden. It is never put in `Relocker Service.app`.
- The lease request and approval format lives in `../apple/RelockerKit/Sources/RelockerLeases`, a module of its own, because the Relocker iPhone app builds from it too. The Mac app and the AutoFill extensions don't use it.

## Checks

Xcode's toolchain is needed; the Command Line Tools alone can't run the tests. None of these raises a prompt, touches your keychain, or reads or changes your SSH and git settings.

```bash
swift test
```

runs the unit tests, the socket tests, a fuzzer over the parsers and a corpus of hostile messages. Tests that need a key use this Mac's Secure Enclave with throwaway keys. Some run `ssh-keygen`, `ssh` and a local `sshd`.

**Portable tests and hardware tests.** The tests that need a Secure Enclave run only where one really makes keys: each run asks the chip once, with a throwaway key made under a context that forbids prompts. Some Macs, such as GitHub's hosted Mac runners, say they have a Secure Enclave and then refuse to make a key; there, only the portable tests run. On a real Mac, run both, and make sure none was skipped:

```bash
RELOCKER_REQUIRE_HARDWARE=1 swift test --no-parallel
```

One at a time, because macOS caps how many authentication contexts exist at once and takes them from the process that holds the most. Run in parallel, the tests reach that cap, and a few then fail with `LAContext.externalizedContext failed`. The service makes one per use and never comes near it.

```bash
scripts/check-service.sh
```

runs real `ssh`, two local `sshd` servers and `ssh-keygen` against the service's sockets, with a stand-in for the iPhone built on OpenSSL (`scripts/fake-phone.py`). The stand-in needs OpenSSL 3.5 or later, for ML-DSA-87: macOS's own is LibreSSL, which has none, so it looks for Homebrew's (`brew install openssl`) or the one named in `$OPENSSL`. It uses `relocker-harness serve-demo`: the real sockets and rules, with throwaway software keys. That demo approves its own prompts, so it protects nothing and must never be given a real key. The harness program is also the `relocker` command the checks run, because a command sends nothing to a listener that isn't its own exact build; that check stays on.

```bash
scripts/check-launchd.sh
```

runs a copy of the service under launchd, with a job name and folders of its own in `/tmp`, and removes it again.

```bash
scripts/check-install.sh
```

runs both installers as they are, in a made-up home and system folder, with stand-ins for `launchctl`, `sudo`, `codesign` and the build. It covers what they must refuse (the vault's app, links, missing metadata, folders others can change, wrong signers and entitlements, a build changed on the way), and that a failed or interrupted install puts the old one back. It builds, signs and starts nothing, and can't reach a real install. What it can't show is a real signature or a real `sudo`: those need a signed build on your own Mac.

The link to the server is tested against the Worker's own code, from `apps/web`:

```bash
RELOCKER_LINK_CHECK_BIN="$(cd ../service && swift build --show-bin-path)/relocker-link-check" npx vitest run test/service.interop.test.ts
```

## Installing

Start here: from `apps/service`, run `scripts/install.sh`. It builds the service, signs it on your Mac, and installs it for you alone, in Limited mode: `~/Applications/Relocker Service.app`, and a launch file so that macOS starts it when you log in. It lists Limited mode's limits and asks before it does anything. It sets nothing up: `relocker setup`, `relocker unlock` and `relocker link` are yours to run afterwards, in your own terminal. The service turns away changes that an AI agent asks for.

- **Nothing is touched before it is identified.** The vault's Mac app is called `Relocker.app`, as an early build of the service was, and may be in `~/Applications` too. The installer stops, moves or deletes something only if its bundle ID, program and owner are the service's, with no links in the path. Anything it can't tell is refused.
- **A setup is never stranded.** In Limited mode only the build that made a setup can open it. `--replace` moves the two together into `~/Library/Application Support/Relocker/replaced`, and so does `--remove`; `--restore` puts them back. The new setup has keychain items of its own, so it can't overwrite the old one's. Delete a replaced setup yourself, once the new keys work everywhere.
- **It all happens or none of it does.** The new copy is checked beside its place first. If the new service doesn't start and answer, the old one goes back and is started again.

**Full mode** needs a build signed by you, and no signed build has been installed yet: `scripts/install.sh --system --identity <identity> --profile <file> --bundle-id <yours> [--keychain <file>]` builds with your team's signature, checks the profile before signing and the result after, and installs the app in `/Library/Relocker`, the launch file and the command, owned by root. It isn't in `/Applications`, which every administrator's programs can change on an ordinary Mac. Before anything is stopped, it checks every folder above those places, makes a copy that only root can change, and checks that copy's signer, entitlements and launch file. An update keeps the build before it, and `--system --restore` puts that back. The service's secrets then go in your team's keychain group, so an update keeps your keys. The installer doesn't announce Full mode: the service reports it, only once it has really used that group and can see that its program and launch file are root's alone, and a build that isn't signed for it refuses to run against a Full mode setup.

What Full mode needs from Apple:

- **An Apple Developer Program membership.**
- **A bundle ID of your own** for the service, such as `dev.<you>.relocker.service`, registered as a macOS App ID with an explicit bundle ID. `com.example.*` is refused.
- **A certificate,** kept in a separate, locked keychain outside your search list: Developer ID Application for any of your Macs, or Apple Development for this Mac only.
- **A provisioning profile** for that App ID and certificate, as a `.provisionprofile` file. It must grant the keychain group `<team ID>.*`; `assemble.sh` checks, and says so if it doesn't.

Afterwards, lock that keychain and remove the developer account from Xcode's settings. While the account is there, any program running as you can make new signing identities.

`relocker doctor` looks over the Mac for what would weaken the service, and changes nothing. One of its sections, "Keys on a 256-bit curve", lists the Ed25519 and P-256 SSH keys from before Relocker (in `~/.ssh`, the system's `ssh-agent`, `authorized_keys` and `known_hosts`) and says how to replace one.

### The first run

Each of these is yours to type, in your own terminal, by the full path the installer prints. Steps marked with a prompt ask for your Mac password; approve a prompt only when it shows the code your terminal just printed.

1. `relocker setup` makes the service's key and the approval keys. No prompt.
2. `relocker unlock` opens the service's key. One prompt.
3. `relocker ssh new deploy --kind agent-ssh` makes the key agents sign in to your servers with. One prompt. Put the public key it prints in the server's `authorized_keys`.
4. `relocker host add vps deploy@<its address>` names a server, and the account agents sign in as there. One prompt. Use a limited account (not one with unrestricted `sudo` or the Docker socket), and keep your own administrator key and the provider's console as ways back in.
   - **The agent SSH key signs in as that account and no other.** A lease names `deploy@vps`, and a sign-in to the same server as `admin` is refused, even if that account accepts the same key.
   - **Relocker fetches the server's host key** and holds it against what your own `ssh` already knows that server by, in `~/.ssh/known_hosts`. A match is said so. A different key of the same kind is refused. With nothing to compare, it says how to check the fingerprint on the server before you approve.
   - **It takes the server's P-384, P-521 or RSA host key,** in that order. An Ed25519 or P-256 host key is passed over, and a server with nothing else is refused.
   - **The prompt shows the address and the key's fingerprint.** The command then prints the one line that puts the key's public half on the server, using the access you have today.
   - **To give the host key yourself,** taken from the server: `relocker host add vps <the key line, or a file> --address <its address> --user deploy`.
   - **A server added before Relocker kept the account** can't be leased: remove it with `relocker host rm vps` and add it again.
5. `relocker lease start --hosts vps --for 1h` starts a lease. One prompt. A lease is one hour unless you say otherwise; one over 24 hours needs your password, and a Mac that is linked to your server and has checked in within the last 15 minutes.
6. `relocker ssh vps` signs in, from your terminal or from an agent's sandbox.
7. `relocker sandbox-config` prints what to put in Claude Code's settings and git's.

For pushing to GitHub with one-hour tokens:

1. On GitHub, under **Settings > Developer settings > GitHub Apps**, make a private App with these repository permissions: Contents read and write, Pull requests read and write, Metadata read. It needs no webhook.
2. Install it on the repositories agents may work in, and no others. The installation ID is the number at the end of the page's address.
3. Generate a private key on the App's page. GitHub downloads it as a `.pem` file.
4. `relocker github-app import --app-id <n> --installation-id <n> --key <the .pem file> --repos owner/project`. One prompt. Then delete the file.
5. Protect each repository's default branch, so that nothing merges without your approval. [GitHub credentials for agents](../../docs/ssh-and-agent-credentials.md#github-credentials-for-agents) lists the rules.

Then start a lease that names the repository: `relocker lease start --repos owner/project --for 1h`. Keep one lease at a time: a new one replaces the last. When a task needs a server and a repository, name both in one lease. To have the web app's activity list and its device list reach this Mac, link it with `relocker link https://<your server>`, after turning `MAC_SERVICE` on there.

To approve leases from your iPhone while away, link the Mac first, then run `relocker phone add` and type the fingerprint the iPhone shows under **Settings > Approve Leases for a Mac**. After that, `relocker lease renew --hosts vps` sends a request to the iPhone, which shows it when you open Relocker, and `relocker lease wait` waits up to 90 seconds for your answer. It exits with 0 once the lease has started, 75 when there is no answer yet, and 77 when you declined. Run it again after a 75. `relocker lease renew --paste` prints the request as a line to copy instead.

### For scripts and coding agents

The same `relocker` command serves people and agents.

- `relocker lease status --json` prints one object: `state` is `locked`, `no_lease` or `active`, with the lease's repositories, servers (name, account, host key, agent key), end time and seconds left, who approved it, and the link's health (`link.healthy`, `link.secondsSinceCheckIn`). A successful query exits 0 whatever it finds. Nothing secret is in it: no token, no approval line.
- **A refused operation** prints `relocker: <reason>: …` on standard error and exits with 77, where the reason is `locked`, `lease_required` or `scope_denied`. If the service doesn't answer, or another build does, the reason is `service_unavailable` and the exit status 69. A command that actually ran (`relocker ssh`, `relocker exec`) keeps its own exit status.
- `relocker ssh <server>` checks the lease before it runs `ssh`, so a refusal says why instead of ssh's "signing failed".
- `relocker exec --github` says which command gets the token. The token is real: a copy works until it expires, within the hour, if revoking it fails; `relocker lease status` says when GitHub didn't confirm a revocation.
- `relocker agent-instructions` prints four lines for a coding agent's own instructions. `relocker <command> --help` explains one command, with examples.

Each lease start posts a macOS notification ("Agent lease started", with what it covers and who approved it). macOS asks once whether Relocker may send notifications; if you refuse, the service's log still records every lease.

## What a prompt looks like

Every approval is macOS's own password box. Its size, padlock and buttons are macOS's; Relocker writes only the sentence in the middle, which macOS puts between "Relocker Service is trying to" and a full stop. The sentence gives what you are approving, then the code, then who asked, and only then anything long or anything the asker chose, so nothing can push the code out of view:

> Relocker Service is trying to unlock itself. Code 434 771. Asked from iTerm2.

Your terminal prints the code the same way, in two groups of three digits.

Beside the box, to the left of the screen's centre so as not to cover it, the service shows a window of Relocker's own: its icon, a title, what you are approving in plain words, the details in two columns, the code in large digits, who asked (in the warning colour, with a warning sign, when an AI agent is behind it), and anything to check first. It has no buttons and no text fields, never takes the keyboard, and goes when the prompt does. Its last line says the macOS box is the one that counts: anything running as you could draw a window like this one, but only the system's box releases a key.

The window is drawn by a separate, short-lived program, `relocker prompt-window`, which the service starts for each prompt and stops when the prompt ends. The service that holds your keys has no window code in it, and a window that can't be shown changes nothing: the prompt goes ahead without it. `relocker link` raises its prompt from the command itself, not the service, and shows the new sentence with no window.

To see the window without raising a prompt (neither of these touches a key):

```bash
relocker prompt-window --preview lease --long
```

shows the real window with sample content for twenty seconds.

```bash
relocker prompt-window --render lease --out lease.png --dark --long
```

draws it into a PNG, with no window at all. The kinds are `unlock`, `link`, `change`, `lease`, `phone` and `keyUse`; `--dark` and `--long` are optional, and `--long` gives the hard cases (many repositories and notes, a long address, a request from an AI agent). Run either from inside `Relocker Service.app` to see Relocker's icon in it.

## Building the app bundle

`scripts/assemble.sh` assembles `Relocker Service.app` around the tool and signs it; its header explains the options. The app carries Relocker's icon (the web app's `icon-512.png`, or the PNG named in `RELOCKER_SERVICE_ICON`), which macOS shows beside the prompts the service raises and in Login Items. An icon proves nothing about who is asking: the code a prompt shows is the check. Full mode's keychain rules need the bundle, a team signature and a provisioning profile.
