#!/bin/bash
# Checks that the service runs under launchd: started by it, answering on its sockets, locked,
# started again after it stops, and gone once the job is removed. It uses a job name and folders
# of its own, in /tmp, and leaves nothing behind. It sets nothing up, so nothing can prompt.
#
# This is not the install: scripts/install.sh is. Nothing here touches ~/Library or a real key.
set -uo pipefail
cd "$(dirname "$0")/.."

scripts/assemble.sh >/dev/null || { echo "The build failed. Is DEVELOPER_DIR set for this shell?" >&2; exit 1; }
TOOL="$(pwd)/.build/app/Relocker Service.app/Contents/MacOS/relocker"
LABEL="dev.relocker.check-$$"
DOMAIN="gui/$(id -u)"
D="$(mktemp -d /tmp/rl-XXXXXX)"
PASS=0
FAIL=0
cleanup() {
  launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null
  rm -rf "$D"
}
trap cleanup EXIT

check() { # name, command…
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then PASS=$((PASS + 1)); echo "ok    $name"; else FAIL=$((FAIL + 1)); echo "FAIL  $name"; fi
}
pid_of() { launchctl print "$DOMAIN/$LABEL" 2>/dev/null | sed -n 's/^[[:space:]]*pid = //p' | head -1; }
status() { RELOCKER_SERVICE_DIR="$D/s" RELOCKER_STATE_DIR="$D/state" "$TOOL" lease status 2>&1; }
wait_for() { # seconds, command…
  local tries=$(( $1 * 5 )); shift
  for _ in $(seq "$tries"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done
  return 1
}

swift build --product relocker-spike >/dev/null || { echo "The relocker-spike build failed." >&2; exit 1; }
SPIKE_TOOL="$(swift build --show-bin-path)/relocker-spike"
"$SPIKE_TOOL" launch-file --program "$TOOL" --label "$LABEL" --dir "$D/s" --state "$D/state" --log "$D/service.log" > "$D/job.plist"
check "the launch file is a property list" plutil -lint "$D/job.plist"
check "launchd takes the job" launchctl bootstrap "$DOMAIN" "$D/job.plist"
check "the service answers on its sockets" wait_for 15 status
check "it starts locked" bash -c "RELOCKER_SERVICE_DIR='$D/s' RELOCKER_STATE_DIR='$D/state' '$TOOL' lease status 2>&1 | grep -q 'Relocker is locked'"
FIRST="$(pid_of)"
check "launchd started it (its parent is launchd)" test "$(ps -o ppid= -p "${FIRST:-0}" | tr -d ' ')" = "1"
check "it runs the installed program, by its full path" bash -c "ps -o command= -p '${FIRST:-0}' | grep -q '^$TOOL service'"
check "its log is where the launch file says" grep -q "Relocker's service is running, locked" "$D/service.log"
check "its sockets are yours alone" bash -c "[ \"\$(stat -f %Lp '$D/s')\" = 700 ] && [ \"\$(stat -f %Lp '$D/s/management.sock')\" = 600 ]"

# Nothing is set up in these folders, so a change is refused before any prompt: as an AI agent's
# when an agent runs this script, and as a locked service's when you do.
OUT="$(RELOCKER_SERVICE_DIR="$D/s" RELOCKER_STATE_DIR="$D/state" "$TOOL" lease start --hosts none 2>&1)"
check "a change is refused, with no prompt" bash -c "echo \"\$1\" | grep -Eq 'AI agent|locked'" _ "$OUT"

# Stopped, it comes back by itself, as another process, and locked again.
kill "$FIRST" 2>/dev/null
restarted() { local now; now="$(pid_of)"; [ -n "$now" ] && [ "$now" != "$FIRST" ] && status | grep -q "Relocker is locked"; }
check "launchd starts it again after it stops" wait_for 30 restarted

launchctl bootout "$DOMAIN/$LABEL" 2>/dev/null
gone() { ! launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; }
check "removing the job stops it for good" wait_for 10 gone
check "nothing answers afterwards" bash -c "! RELOCKER_SERVICE_DIR='$D/s' '$TOOL' lease status >/dev/null 2>&1"

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
