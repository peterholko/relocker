#!/bin/zsh
# Runs the lease approval UI test in an iPhone simulator: Relocker's own approval screens, in an
# app that plays the server and the Mac (LeaseTestHost).
#   DEVELOPER_DIR=/path/to/Xcode.app/Contents/Developer scripts/lease-ui-test.sh [simulator-id]
set -euo pipefail
cd "$(dirname "$0")/.."
DEVICE=${1:-$(xcrun simctl list devices available | grep -m1 -E "iPhone .*\(([0-9A-F-]{36})\)" | grep -oE "[0-9A-F-]{36}")}
DERIVED=${DERIVED_DATA:-DerivedData-uitest}
xcrun simctl boot "$DEVICE" 2>/dev/null || true
xcrun simctl bootstatus "$DEVICE" -b >/dev/null
PREFIX=$(sed -n 's/^RELOCKER_BUNDLE_PREFIX *= *//p' Config/Local.xcconfig 2>/dev/null | tail -n 1)
xcrun simctl uninstall "$DEVICE" "${PREFIX:-dev.relocker}.leasetest" 2>/dev/null || true
command -v xcodegen >/dev/null && xcodegen generate --quiet

log=$(mktemp)
if xcodebuild -project Relocker.xcodeproj -scheme LeaseUITests -destination "platform=iOS Simulator,id=$DEVICE" \
    -derivedDataPath "$DERIVED" ${RESULTS:+-resultBundlePath "$RESULTS"} test >"$log" 2>&1; then
  grep -E "Test Case .* passed|Executed" "$log" | tail -n 3
else
  grep -E "error: |failed|XCTAssert" "$log" | sort -u | head -n 20
  echo "the UI test failed: the full log is $log"
  exit 1
fi
