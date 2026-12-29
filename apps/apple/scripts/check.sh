#!/bin/zsh
# Checks for the Apple apps. Always, with just the Command Line Tools: build
# RelockerKit, run its checks (the shared test vectors, sync, passkeys), and
# type-check the Mac entry points. With Xcode (selected with xcode-select, or
# named by DEVELOPER_DIR), also build all the targets unsigned for iPhone, the
# iOS Simulator and the Mac. Nothing here runs XCTest: see RelockerKit's Package.swift.
set -euo pipefail
cd "$(dirname "$0")/../RelockerKit"
quiet() { grep -v -e PlatformPath -e 'XCTest paths' -e 'show-sdk-platform-path' || true; }

swift build 2>&1 | quiet
swift run -q relocker-checks 2>&1 | quiet | tail -n 20
SDK=$(xcrun --sdk macosx --show-sdk-path 2>/dev/null)
for file in ../macOS/App/RelockerMacApp.swift ../macOS/AutoFill/CredentialProviderViewController.swift; do
  swiftc -typecheck -parse-as-library -target arm64-apple-macos14.4 -sdk "$SDK" -I .build/debug "$file"
  echo "type-checked ${file#../}"
done

if ! xcodebuild -version >/dev/null 2>&1; then
  echo "Xcode isn't selected: set DEVELOPER_DIR to Xcode.app/Contents/Developer to build the apps too."
  exit 0
fi

cd ..
if command -v xcodegen >/dev/null; then
  xcodegen generate --quiet
fi
# apps/apple/DerivedData, which git ignores; delete it whenever you like.
DERIVED=${DERIVED_DATA:-DerivedData}
build() {
  local scheme=$1 destination=$2 log
  log=$(mktemp)
  if xcodebuild -project Relocker.xcodeproj -scheme "$scheme" -configuration Debug -destination "$destination" \
      -derivedDataPath "$DERIVED" CODE_SIGNING_ALLOWED=NO build >"$log" 2>&1; then
    echo "built $scheme for $destination"
    grep -E "(warning|error): " "$log" | grep -v appintentsmetadataprocessor | sort -u || true
  else
    grep -E "error: |BUILD FAILED" "$log" | sort -u
    echo "the $scheme build failed: the full log is $log"
    return 1
  fi
}
build Relocker "generic/platform=iOS"
build Relocker "generic/platform=iOS Simulator"
build RelockerMac "generic/platform=macOS"
build RelockerAuthenticator "generic/platform=iOS"
build RelockerAuthenticator "generic/platform=iOS Simulator"
