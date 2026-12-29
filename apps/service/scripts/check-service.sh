#!/bin/bash
# Runs real OpenSSH against the service's sockets and rules: two local sshd servers, `ssh`,
# `ssh-keygen -Y sign`, the `relocker` commands, and a stand-in for the iPhone built on OpenSSL.
# The service is `relocker-harness serve-demo`: the real sockets and rules, with throwaway software
# keys where the Secure Enclave and the system prompts will be. The same program is the `relocker`
# command here, because a command sends nothing to a listener that isn't its own exact build. Nothing here touches a real key,
# your SSH configuration or your keychain. Everything lives in one temporary folder.
set -uo pipefail
cd "$(dirname "$0")/.."

# A build that fails stops the run. The last good build's `relocker` would still be on disk, and
# checking that one would pass for code that no longer compiles.
BUILD_LOG="$(mktemp /tmp/rl-check-build.XXXXXX)"
if ! swift build >"$BUILD_LOG" 2>&1; then
  tail -n 20 "$BUILD_LOG" >&2
  echo "The build failed, so there is nothing to check. With Xcode on another volume, set DEVELOPER_DIR first." >&2
  rm -f "$BUILD_LOG"
  exit 1
fi
tail -n 1 "$BUILD_LOG"
rm -f "$BUILD_LOG"
BIN_DIR="$(swift build --show-bin-path 2>/dev/null)"
BIN="$BIN_DIR/relocker-harness"
if [ ! -x "$BIN" ]; then
  echo "The build left no relocker-harness to check." >&2
  exit 1
fi
D="$(mktemp -d /tmp/rl-check.XXXXXX)"
A="$D/service"
mkdir -m 700 "$A"
export RELOCKER_SERVICE_DIR="$A"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null; done
  rm -rf "$D"
}
trap cleanup EXIT

passed=0
failed=0
works() { local name="$1"; shift; if "$@" >"$D/out" 2>"$D/err"; then echo "PASS $name"; passed=$((passed + 1)); else echo "FAIL $name"; sed 's/^/     /' "$D/err" | tail -3; failed=$((failed + 1)); fi; }
refused() { local name="$1"; shift; if "$@" >"$D/out" 2>"$D/err"; then echo "FAIL $name (it went through)"; failed=$((failed + 1)); else echo "PASS $name"; passed=$((passed + 1)); fi; }
# A refusal with its exit status and its reason word: exits <name> <status> <reason> command…
exits() {
  local name="$1" want="$2" reason="$3"; shift 3
  "$@" >"$D/out" 2>"$D/err"; local got=$?
  if [ "$got" = "$want" ] && grep -q "^relocker: $reason:" "$D/err"; then echo "PASS $name"; passed=$((passed + 1));
  else echo "FAIL $name (exit $got, wanted $want and \"$reason\")"; sed 's/^/     /' "$D/err" | tail -2; failed=$((failed + 1)); fi
}
state() { "$BIN" lease status --json 2>/dev/null | grep -q "\"state\":\"$1\""; }

# Two servers: one the lease will name, one it won't. The agent SSH key is set up for both.
P1=$((42000 + RANDOM % 2000))
P2=$((P1 + 1))
for n in 1 2; do ssh-keygen -q -t ecdsa -b 384 -N "" -f "$D/host$n"; done
ME="$(id -un)"
"$BIN" serve-demo --dir "$A" --repos octo/app --host leased="$ME@$D/host1.pub" --host other="$ME@$D/host2.pub" >"$D/service.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 50); do [ -S "$A/signing.sock" ] && break; sleep 0.1; done
cp "$A/agent-ssh.pub" "$D/authorized_keys"
for n in 1 2; do
  port=$((P1 + n - 1))
  /usr/sbin/sshd -D -e -f /dev/null -p "$port" -o ListenAddress=127.0.0.1 -o HostKey="$D/host$n" -o AuthorizedKeysFile="$D/authorized_keys" \
    -o StrictModes=no -o UsePAM=no -o PidFile=none -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no -o AllowAgentForwarding=yes \
    >"$D/sshd$n.log" 2>&1 &
  PIDS+=($!)
done
sleep 1

SSH=(ssh -F none -o IdentityAgent="$A/signing.sock" -o IdentitiesOnly=yes -o IdentityFile="$A/agent-ssh.pub" -o UserKnownHostsFile="$D/known"
  -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o ConnectTimeout=5 -o PreferredAuthentications=publickey)
says() { [ "$("${@:2}" 2>"$D/err")" = "$1" ]; }

echo "--- no lease"
works "lease status --json says no_lease" state no_lease
refused "ssh to the server before any lease" "${SSH[@]}" -p "$P1" 127.0.0.1 true
echo hello >"$D/msg"
refused "a commit signature before any lease" env SSH_AUTH_SOCK="$A/signing.sock" ssh-keygen -Y sign -f "$A/agent-signing.pub" -n git "$D/msg"

echo "--- a lease for one server, started at the Mac"
works "relocker lease start" "$BIN" lease start --repos octo/app --hosts leased --for 1h
works "ssh signs in to the leased server" says relocker-ok "${SSH[@]}" -p "$P1" 127.0.0.1 echo relocker-ok
works "lease status --json says active, with the account" bash -c "'$BIN' lease status --json | grep -q '\"state\":\"active\"' && '$BIN' lease status --json | grep -q '\"user\":\"$ME\"'"
refused "ssh to a server the lease doesn't name" "${SSH[@]}" -p "$P2" 127.0.0.1 true
refused "ssh to the leased server as another account" "${SSH[@]}" -l root -p "$P1" 127.0.0.1 true
exits "a request for a server that was never set up says scope_denied" 77 scope_denied "$BIN" lease start --hosts nowhere --for 1h
works "a commit signature during the lease" env SSH_AUTH_SOCK="$A/signing.sock" ssh-keygen -Y sign -f "$A/agent-signing.pub" -n git "$D/msg"
works "OpenSSH accepts that signature" bash -c "ssh-keygen -Y check-novalidate -n git -f '$A/agent-signing.pub' -s '$D/msg.sig' <'$D/msg'"
rm -f "$D/msg.sig"
refused "a signature that isn't for git" env SSH_AUTH_SOCK="$A/signing.sock" ssh-keygen -Y sign -f "$A/agent-signing.pub" -n file "$D/msg"
refused "the SSH key signing a commit" env SSH_AUTH_SOCK="$A/signing.sock" ssh-keygen -Y sign -f "$A/agent-ssh.pub" -n git "$D/msg"
refused "adding a key to the service" env SSH_AUTH_SOCK="$A/signing.sock" ssh-add "$D/host1"
refused "removing the service's keys" env SSH_AUTH_SOCK="$A/signing.sock" ssh-add -D

echo "--- the leased server trying to use the key onward (ssh -A)"
INNER="ssh -F none -o IdentitiesOnly=yes -o IdentityFile=$A/agent-ssh.pub -o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no -o BatchMode=yes -o ConnectTimeout=5"
works "the forwarded agent reaches the server" says yes "${SSH[@]}" -o ForwardAgent="$A/signing.sock" -p "$P1" 127.0.0.1 'test -S "$SSH_AUTH_SOCK" && echo yes'
refused "from there, on to the other server" "${SSH[@]}" -o ForwardAgent="$A/signing.sock" -p "$P1" 127.0.0.1 "$INNER -p $P2 127.0.0.1 true"
refused "from there, back in to the leased server" "${SSH[@]}" -o ForwardAgent="$A/signing.sock" -p "$P1" 127.0.0.1 "$INNER -p $P1 127.0.0.1 true"
refused "from there, a commit signature" "${SSH[@]}" -o ForwardAgent="$A/signing.sock" -p "$P1" 127.0.0.1 "ssh-keygen -Y sign -f $A/agent-signing.pub -n git $D/msg"

echo "--- renewing from the iPhone"
refused "a request before any iPhone is enrolled" "$BIN" lease renew
PHONE_KEY="$(python3 -I scripts/fake-phone.py key "$D" 2>"$D/phone.log")"
works "the stand-in iPhone made a key" test -n "$PHONE_KEY"
refused "an iPhone name that reads like part of the prompt" "$BIN" phone add "$PHONE_KEY" --name 'X". Its fingerprint is 0000-1111'
works "relocker phone add" "$BIN" phone add "$PHONE_KEY" --name "test phone"
works "relocker lease renew" "$BIN" lease renew --hosts leased,other
REQUEST="$(grep '^relocker-lease-request:' "$D/out")"
APPROVAL="$(python3 -I scripts/fake-phone.py approve "$D" "$REQUEST" 2>"$D/phone.log")"
works "the stand-in iPhone signed the request" test -n "$APPROVAL"
# Change one character inside the signature, which starts at the 46th. (The last one carries spare bits.)
CHANGED="${APPROVAL:0:70}$([ "${APPROVAL:70:1}" = A ] && echo B || echo A)${APPROVAL:71}"
refused "an approval with one character changed" "$BIN" lease approve "$CHANGED"
works "relocker lease approve" "$BIN" lease approve "$APPROVAL"
refused "the same approval a second time" "$BIN" lease approve "$APPROVAL"
works "the status says the iPhone approved it" bash -c "'$BIN' lease status | grep -q 'on your iPhone'"
works "ssh to the server the iPhone added" says relocker-ok "${SSH[@]}" -p "$P2" 127.0.0.1 echo relocker-ok
refused "a request for a repository that was never set up" "$BIN" lease renew --repos octo/secret

echo "--- ending the lease"
works "relocker lease end" "$BIN" lease end
refused "ssh after the lease ended" "${SSH[@]}" -p "$P1" 127.0.0.1 true
exits "a renewal once Relocker is locked says locked" 77 locked "$BIN" lease renew
works "lease status --json says locked, and exits 0" state locked
works "the sockets are for you alone" bash -c "[ \"\$(stat -f %Lp '$A/management.sock' '$A/signing.sock' '$A/approvals.sock' | sort -u)\" = 600 ]"

echo
echo "$passed passed, $failed failed"
[ "$failed" = 0 ]
