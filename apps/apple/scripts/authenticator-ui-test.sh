#!/bin/zsh
# Runs the Authenticator's UI test in an iPhone simulator, from a fresh install.
# A test can't look at Face ID, so this enrolls the simulator's Face ID and keeps
# answering its prompts with a matching face while the test runs. The test can
# hold the answers back, to see that something waits for one, with the file FACE_HOLD names.
#   DEVELOPER_DIR=/path/to/Xcode.app/Contents/Developer scripts/authenticator-ui-test.sh [simulator-id]
set -euo pipefail
cd "$(dirname "$0")/.."
DEVICE=${1:-$(xcrun simctl list devices available | grep -m1 -E "iPhone .*\(([0-9A-F-]{36})\)" | grep -oE "[0-9A-F-]{36}")}
DERIVED=${DERIVED_DATA:-DerivedData-uitest}
xcrun simctl boot "$DEVICE" 2>/dev/null || true
xcrun simctl bootstatus "$DEVICE" -b >/dev/null
# In one command: set on its own, the state is forgotten before anything reads it. Just after a
# boot it can still be forgotten, so it's set until it stays.
FACE_ID=com.apple.BiometricKit.enrollmentChanged
enrolled=
for attempt in {1..10}; do
  xcrun simctl spawn "$DEVICE" notifyutil -s $FACE_ID 1 -p $FACE_ID
  sleep 2
  if [[ $(xcrun simctl spawn "$DEVICE" notifyutil -g $FACE_ID) == *" 1" ]]; then enrolled=1; break; fi
done
if [[ -z $enrolled ]]; then
  echo "Face ID couldn't be enrolled in the simulator, so its prompts would ask for a passcode."
  exit 1
fi
PREFIX=$(sed -n 's/^RELOCKER_BUNDLE_PREFIX *= *//p' Config/Local.xcconfig 2>/dev/null | tail -n 1 || true)
xcrun simctl uninstall "$DEVICE" "${PREFIX:-dev.relocker}.authenticator" 2>/dev/null || true
# Backups earlier runs exported (each with its own key) would crowd the restore picker.
find "$HOME/Library/Developer/CoreSimulator/Devices/$DEVICE/data" -name "Relocker OTP *.rlauth" -delete 2>/dev/null || true
command -v xcodegen >/dev/null && xcodegen generate --quiet

HOLD=$(mktemp -u)
( while true; do
    [ -e "$HOLD" ] || xcrun simctl spawn "$DEVICE" notifyutil -p com.apple.BiometricKit_Sim.pearl.match >/dev/null 2>&1 || true
    sleep 2
  done ) &
FACE=$!
trap 'kill $FACE 2>/dev/null; rm -f "$HOLD"' EXIT

log=$(mktemp)
if TEST_RUNNER_FACE_HOLD="$HOLD" xcodebuild -project Relocker.xcodeproj -scheme RelockerAuthenticator -destination "platform=iOS Simulator,id=$DEVICE" \
    -derivedDataPath "$DERIVED" test >"$log" 2>&1; then
  grep -E "Test Case .* passed|Executed" "$log" | tail -n 2
else
  grep -E "error: |failed|XCTAssert" "$log" | sort -u | head -n 20
  echo "the UI test failed: the full log is $log"
  exit 1
fi
