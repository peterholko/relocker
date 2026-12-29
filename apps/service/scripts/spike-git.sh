#!/bin/bash
# S1 spike: do ssh, ssh-keygen and git on this Mac work with a Secure Enclave key served over an
# agent socket, and how many signatures does ordinary work ask for? Each signature would be one
# system prompt for the personal key.
#
#   scripts/spike-git.sh <path to the relocker-spike binary>
#
# Everything happens in a temporary folder with a throwaway key: a scratch repository, and an
# sshd run as you on 127.0.0.1 for the few seconds the measurement takes. Your own git and ssh
# settings are neither read nor changed.
set -euo pipefail

BIN="${1:?usage: spike-git.sh <path to the relocker-spike binary>}"
# Unix socket paths are limited to 103 bytes, so the folder name is kept short.
D=$(mktemp -d "${TMPDIR:-/tmp}/rsg.XXXXXX")
AGENT_PID=""
SSHD_PID=""
cleanup() {
  for pid in "$AGENT_PID" "$SSHD_PID"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null || true
  done
  rm -rf "$D"
}
trap cleanup EXIT

# Nothing from your own configuration takes part.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_TERMINAL_PROMPT=0

"$BIN" signing-socket --dir "$D/a" > "$D/agent.out" 2>&1 &
AGENT_PID=$!
for _ in $(seq 100); do [ -S "$D/a/signing.sock" ] && break; sleep 0.05; done
[ -S "$D/a/signing.sock" ] || { echo "The signing socket didn't start:"; cat "$D/agent.out"; exit 1; }

export SSH_AUTH_SOCK="$D/a/signing.sock"
PUB="$D/a/key.pub"
LOG="$D/a/requests.log"
KEY=$(cut -d' ' -f1,2 "$PUB")

signatures() { grep -c '^sign ' "$LOG" 2>/dev/null || true; }
step() {
  local name="$1" before status
  shift
  before=$(signatures)
  if "$@" > "$D/step.out" 2>&1; then status="ok"; else status="FAILED: $(tail -1 "$D/step.out")"; fi
  printf '%-52s %2d signature(s)   %s\n' "$name" "$(( $(signatures) - before ))" "$status"
}

echo "== The key, as ssh sees it"
step "ssh-add -L lists the key" bash -c "ssh-add -L | grep -qF '$KEY'"

echo "== Signing files and commits"
echo "hello" > "$D/file"
echo "spike@example.invalid $KEY" > "$D/allowed"
step "ssh-keygen -Y sign" ssh-keygen -Y sign -f "$PUB" -n git "$D/file"
step "ssh-keygen -Y verify accepts it" bash -c "ssh-keygen -Y verify -f '$D/allowed' -I spike@example.invalid -n git -s '$D/file.sig' < '$D/file'"

git init -q -b main "$D/repo"
cd "$D/repo"
git config user.name "Relocker Spike"
git config user.email "spike@example.invalid"
git config gpg.format ssh
git config user.signingkey "key::$KEY"
git config gpg.ssh.allowedSignersFile "$D/allowed"
echo one > f && git add f
step "git commit -S" git commit -q -S -m one
step "git verify-commit accepts it" git verify-commit HEAD
for n in 2 3 4 5 6; do echo "$n" > f; git commit -q -am "$n"; done
step "git rebase of 5 commits, signing each" git -c commit.gpgsign=true rebase -q --force-rebase HEAD~5
step "git commit --amend -S" git commit -q --amend -S --no-edit
step "git tag -s" git tag -s -m v1 v1

echo "== Signing in to a server (sshd on 127.0.0.1, as you, for this test only)"
PORT=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
ssh-keygen -q -t ecdsa -b 384 -N "" -f "$D/hostkey"
cp "$PUB" "$D/authorized_keys"
cat > "$D/sshd_config" <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $D/hostkey
PidFile $D/sshd.pid
AuthorizedKeysFile $D/authorized_keys
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
EOF
/usr/sbin/sshd -D -e -f "$D/sshd_config" > "$D/sshd.out" 2>&1 &
SSHD_PID=$!
for _ in $(seq 100); do nc -z 127.0.0.1 "$PORT" 2>/dev/null && break; sleep 0.05; done

SSH="ssh -F /dev/null -p $PORT -o IdentityAgent=$SSH_AUTH_SOCK -o IdentitiesOnly=yes -o IdentityFile=$PUB -o UserKnownHostsFile=$D/known_hosts -o StrictHostKeyChecking=accept-new -o BatchMode=yes -o PreferredAuthentications=publickey"
export GIT_SSH_COMMAND="$SSH"
git init -q --bare -b main "$D/remote.git"
REMOTE="ssh://127.0.0.1$D/remote.git"

step "ssh to the server, one command" $SSH 127.0.0.1 true
if grep -q '^sign userauth' "$LOG"; then
  step "git push" git push -q "$REMOTE" HEAD:refs/heads/main
  step "git fetch" git fetch -q "$REMOTE" main
  step "git pull" git pull -q --no-rebase "$REMOTE" main
  step "git clone" git clone -q "$REMOTE" "$D/clone"
  step "git ls-remote" git ls-remote "$REMOTE"
else
  echo "The sign-in didn't reach the key; sshd said:"
  tail -5 "$D/sshd.out"
fi

echo "== What the service saw"
echo "session-bind messages: $(grep -c '^session-bind' "$LOG" || true)"
echo "sign-ins:  $(grep '^sign userauth' "$LOG" | sed -E 's/ from .*//; s/user=[^ ]+/user=<you>/' | sort | uniq -c | sed 's/^ *//' | head -5)"
echo "signatures: $(grep '^sign sshsig' "$LOG" | sed -E 's/ from .*//' | sort | uniq -c | sed 's/^ *//' | head -5)"
echo "refused:    $(grep -c '^refused' "$LOG" || true) request(s)$(grep '^refused' "$LOG" | sed -E 's/ from .*//' | sort | uniq -c | sed 's/^ */; /' | head -5 | tr '\n' ' ')"
echo "callers:    $(grep -oE 'from [^ ]+' "$LOG" | sort | uniq -c | sed 's/^ *//' | tr '\n' ';')"
