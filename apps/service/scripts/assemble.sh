#!/bin/bash
# Assembles Relocker Service.app around the `relocker` tool and signs it. A bare binary can't carry the
# provisioning profile that the keychain rules need, so the tool always ships inside a bundle.
#
#   scripts/assemble.sh
#       An ad hoc signature: Limited mode. No developer account is involved.
#
#   scripts/assemble.sh --identity "<signing identity>" --profile <file.provisionprofile> --bundle-id <id>
#       Signed by your team, with the keychain access group the profile allows: what Full mode
#       needs. The identity is a name or hash from `security find-identity -v -p codesigning`.
#       The profile must cover the bundle ID, this Mac (for a development profile) and that identity.
#       Add --keychain <file> when the identity is kept in a keychain of its own, outside the
#       search list. macOS then asks for that keychain's password: choose Allow, never Always Allow.
#       A team signature carries a secure timestamp from Apple, which needs the network; add
#       --no-timestamp to sign offline.
#
#       Before it signs, it checks the profile: your team, an App ID that covers --bundle-id, the
#       keychain group, an expiry date still ahead, this Mac (for a development profile) and the
#       identity's certificate. After it signs, it checks the result: Apple vouches for your team's
#       signature, the hardened runtime is on, and the entitlements are exactly the three it asked
#       for, which leaves out every debugging one. Anything wrong stops it.
#
# The result is .build/app/Relocker Service.app. Nothing is installed.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/install-common.sh

IDENTITY="-"
PROFILE=""
KEYCHAIN=""
TIMESTAMP="--timestamp"
BUNDLE_ID="$SERVICE_BUNDLE_ID"
while [ $# -gt 0 ]; do
  case "$1" in
    --identity) IDENTITY="$2"; shift 2 ;;
    --profile) PROFILE="$2"; shift 2 ;;
    --keychain) KEYCHAIN="$2"; shift 2 ;;
    --bundle-id) BUNDLE_ID="$2"; shift 2 ;;
    --no-timestamp) TIMESTAMP="--timestamp=none"; shift ;;
    *) echo "Unknown option: $1" >&2; exit 64 ;;
  esac
done
if [ "$IDENTITY" != "-" ] && [ -z "$PROFILE" ]; then
  echo "A team signature needs --profile: without one macOS refuses the keychain entitlement." >&2
  exit 64
fi
if [[ ! "$BUNDLE_ID" =~ ^[A-Za-z0-9.-]+$ ]]; then
  echo "Invalid bundle identifier: $BUNDLE_ID" >&2
  exit 64
fi
if [ "$IDENTITY" != "-" ] && [[ "$BUNDLE_ID" == com.example.* ]]; then
  echo "A team signature needs your own bundle ID, the one your App ID and profile are for: --bundle-id <yours>." >&2
  exit 64
fi

# What a provisioning profile grants, read without touching any keychain.
profile_value() { security cms -D -i "$PROFILE" 2>/dev/null | plutil -extract "$1" raw -o - - 2>/dev/null; }

# Checks the profile against this build before anything is signed. Each failure says what to fix.
check_profile() {
  local problems=() team app_id expires devices udid groups
  [ -f "$PROFILE" ] || { echo "No profile at $PROFILE." >&2; exit 1; }
  team="$(profile_value TeamIdentifier.0)"
  [ -n "$team" ] || { echo "$PROFILE isn't a provisioning profile that macOS can read." >&2; exit 1; }
  app_id="$(profile_value Entitlements.com\\.apple\\.application-identifier)"
  [ -n "$app_id" ] || app_id="$(profile_value Entitlements.application-identifier)"
  if [ "$app_id" != "$team.$BUNDLE_ID" ] && [ "$app_id" != "$team.*" ]; then
    problems+=("its App ID is $app_id, which doesn't cover $team.$BUNDLE_ID")
  fi
  groups="$(security cms -D -i "$PROFILE" 2>/dev/null | plutil -extract Entitlements.keychain-access-groups xml1 -o - - 2>/dev/null || true)"
  if ! grep -q "<string>$team\.$BUNDLE_ID</string>\|<string>$team\.\*</string>" <<<"$groups"; then
    problems+=("it doesn't grant the keychain group $team.$BUNDLE_ID")
  fi
  expires="$(profile_value ExpirationDate)"
  if [ -n "$expires" ] && [ "$(TZ=UTC date -j -f '%Y-%m-%dT%H:%M:%SZ' "$expires" +%s 2>/dev/null || echo 0)" -le "$(date +%s)" ]; then
    problems+=("it expired on $expires")
  fi
  devices="$(security cms -D -i "$PROFILE" 2>/dev/null | plutil -extract ProvisionedDevices xml1 -o - - 2>/dev/null || true)"
  if [ -n "$devices" ]; then
    udid="$(system_profiler SPHardwareDataType 2>/dev/null | sed -n 's/.*Provisioning UDID: //p')"
    if [ -z "$udid" ] || ! grep -q "<string>$udid</string>" <<<"$devices"; then
      problems+=("it is a development profile that doesn't list this Mac (${udid:-its UDID could not be read})")
    fi
  fi
  # The identity, if given by its SHA-1, must be one of the profile's certificates.
  if [[ "$IDENTITY" =~ ^[0-9A-Fa-f]{40}$ ]]; then
    local found="" index=0 cert
    while cert="$(profile_value "DeveloperCertificates.$index")" && [ -n "$cert" ]; do
      if [ "$(base64 -D <<<"$cert" | shasum -a 1 | cut -d' ' -f1 | tr a-f A-F)" = "$(tr a-f A-F <<<"$IDENTITY")" ]; then found=yes; fi
      index=$((index + 1))
    done
    [ -n "$found" ] || problems+=("the identity $IDENTITY isn't one of its certificates")
  fi
  if [ ${#problems[@]} -gt 0 ]; then
    echo "The profile $PROFILE won't do for this build:" >&2
    printf '  - %s\n' "${problems[@]}" >&2
    exit 1
  fi
  echo "Profile: team $team, App ID $app_id, keychain group $team.$BUNDLE_ID${expires:+, valid until $expires}."
}
if [ -n "$PROFILE" ]; then check_profile; fi

swift build -c release --product relocker 2>&1 | tail -1
BIN="$(swift build -c release --show-bin-path)/relocker"

APP=".build/app/$APP_NAME"
WORK=""
ENTITLEMENTS=""
cleanup() {
  [ -n "$WORK" ] && rm -rf "$WORK"
  [ -n "$ENTITLEMENTS" ] && rm -f "$ENTITLEMENTS"
}
trap cleanup EXIT
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
cp "$BIN" "$APP/Contents/MacOS/relocker"

# The icon macOS shows for the app: beside the prompts the service raises, and in Login Items.
# It is Relocker's own, from the web app's folder when this checkout has it, or the PNG named in
# RELOCKER_SERVICE_ICON. Without one the app has a blank icon and nothing else changes.
ICON="${RELOCKER_SERVICE_ICON:-../web/public/icon-512.png}"
ICON_KEYS=""
if [ -f "$ICON" ]; then
  WORK="$(mktemp -d)"
  mkdir -p "$WORK/Relocker.iconset" "$APP/Contents/Resources"
  for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$ICON" --out "$WORK/Relocker.iconset/icon_${size}x${size}.png" >/dev/null
    sips -z "$((size * 2))" "$((size * 2))" "$ICON" --out "$WORK/Relocker.iconset/icon_${size}x${size}@2x.png" >/dev/null
  done
  iconutil -c icns "$WORK/Relocker.iconset" -o "$APP/Contents/Resources/Relocker.icns"
  rm -rf "$WORK"
  ICON_KEYS="  <key>CFBundleIconFile</key><string>Relocker</string>"
else
  echo "No icon at $ICON: the app is built without one."
fi
cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleName</key><string>Relocker Service</string>
  <key>CFBundleDisplayName</key><string>Relocker Service</string>
$ICON_KEYS
  <key>CFBundleExecutable</key><string>relocker</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>26.0</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF

# An ad hoc signature can't carry a timestamp; a team signature carries Apple's unless told not to.
if [ "$IDENTITY" = "-" ]; then TIMESTAMP="--timestamp=none"; fi
SIGN=(codesign --force --options runtime "$TIMESTAMP" --sign "$IDENTITY")
if [ -n "$KEYCHAIN" ]; then SIGN+=(--keychain "$KEYCHAIN"); fi
if [ -n "$PROFILE" ]; then
  TEAM=$(security cms -D -i "$PROFILE" 2>/dev/null | plutil -extract TeamIdentifier.0 raw -)
  cp "$PROFILE" "$APP/Contents/embedded.provisionprofile"
  ENTITLEMENTS="$(mktemp)"
  # No get-task-allow, even for a development signature: it would let any program running as
  # you read the service's memory.
  entitlements "$TEAM" "$BUNDLE_ID" > "$ENTITLEMENTS"
  SIGN+=(--entitlements "$ENTITLEMENTS")
fi
"${SIGN[@]}" "$APP"

# What was signed, checked rather than assumed.
FAILED="$(signature_problems "$APP" "$BUNDLE_ID" "${TEAM:-}")"
if [ -n "$FAILED" ]; then
  echo "The signed build isn't right:" >&2
  sed 's/^/  - /' <<<"$FAILED" >&2
  exit 1
fi
if [ "$IDENTITY" != "-" ]; then
  echo "Signed by team $TEAM, hardened runtime on, keychain group $TEAM.$BUNDLE_ID, no other entitlement."
fi
echo "Assembled $(pwd)/$APP"
