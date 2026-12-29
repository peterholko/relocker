# Shared by install.sh, install-system.sh and assemble.sh. Sourced, never run.
#
# The rule here: nothing is stopped, moved or deleted until it has been identified. The vault's
# Mac app is also called Relocker.app, so a path or a name proves nothing. Whatever can't be told
# for sure counts as someone else's, and stops the install.

LABEL="dev.relocker.service"
APP_NAME="Relocker Service.app"
# What the app was called before it had a name of its own.
OLD_APP_NAME="Relocker.app"
SERVICE_BUNDLE_ID="${RELOCKER_SERVICE_BUNDLE_ID:-com.example.relocker.service}"
DOMAIN="gui/$(id -u)"

# Says why, and stops. Everything that calls it runs before anything has changed.
refuse() {
  printf '%s\n' "$@" >&2
  echo "Nothing was changed." >&2
  exit 1
}

there() { [ -e "$1" ] || [ -L "$1" ]; }
owner_of() { stat -f '%u' "$1" 2>/dev/null; }
plist_value() { plutil -extract "$2" raw -o - "$1" 2>/dev/null || true; }
bundle_id_of() { plist_value "$1/Contents/Info.plist" CFBundleIdentifier; }
build_of() { codesign -dvvv "$1" 2>&1 | sed -n 's/^CDHash=//p'; }

# Why the bundle at a path isn't the service's, or nothing if it is. It must be a real folder of
# the owner given, with the service's bundle ID and its program, and no links among them.
#   not_the_service <path> <bundle ID> <owner's uid>
not_the_service() {
  local app="$1" id="$2" uid="$3" part found
  if [ -L "$app" ]; then echo "it is a link, to $(readlink "$app")"; return; fi
  if [ ! -d "$app" ]; then echo "it isn't an app"; return; fi
  for part in "$app/Contents" "$app/Contents/MacOS" "$app/Contents/Info.plist" "$app/Contents/MacOS/relocker"; do
    if [ -L "$part" ]; then echo "$part is a link"; return; fi
  done
  if [ ! -f "$app/Contents/Info.plist" ]; then echo "it has no Info.plist, so what it is can't be told"; return; fi
  found="$(bundle_id_of "$app")"
  if [ "$found" != "$id" ]; then echo "its bundle ID is ${found:-missing}, not $id"; return; fi
  if [ "$(plist_value "$app/Contents/Info.plist" CFBundleExecutable)" != "relocker" ]; then echo "its program isn't relocker"; return; fi
  if [ ! -f "$app/Contents/MacOS/relocker" ] || [ ! -x "$app/Contents/MacOS/relocker" ]; then echo "it has no relocker program inside"; return; fi
  for part in "$app" "$app/Contents" "$app/Contents/MacOS" "$app/Contents/MacOS/relocker"; do
    found="$(owner_of "$part")"
    if [ "$found" != "$uid" ]; then echo "$part belongs to user ${found:-unknown}, not $uid"; return; fi
  done
}

# Why a launch file isn't the service's, or nothing if it is: a plain file of the owner given,
# with the service's label, that starts one of the programs given.
#   not_our_launch_file <file> <owner's uid> <program>…
not_our_launch_file() {
  local file="$1" uid="$2" found program
  shift 2
  if [ -L "$file" ]; then echo "it is a link, to $(readlink "$file")"; return; fi
  if [ ! -f "$file" ]; then echo "it isn't a file"; return; fi
  found="$(owner_of "$file")"
  if [ "$found" != "$uid" ]; then echo "it belongs to user ${found:-unknown}, not $uid"; return; fi
  if ! plutil -lint -s "$file" >/dev/null 2>&1; then echo "it can't be read as a property list"; return; fi
  found="$(plist_value "$file" Label)"
  if [ "$found" != "$LABEL" ]; then echo "its label is ${found:-missing}, not $LABEL"; return; fi
  if [ -n "$(plist_value "$file" Program)" ]; then echo "it names a program of its own, $(plist_value "$file" Program)"; return; fi
  found="$(plist_value "$file" ProgramArguments.0)"
  for program in "$@"; do
    if [ "$found" = "$program" ]; then return; fi
  done
  echo "it starts ${found:-nothing}"
}

# Why a launch file about to be installed isn't exactly the one wanted, or nothing if it is. Its
# keys are compared as a whole, so an extra one (a user, an environment, a socket) is a refusal.
#   not_the_launch_file_wanted <file> <program> <log>
not_the_launch_file_wanted() {
  local file="$1" wanted
  wanted="$(plutil -convert xml1 -o - - <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array><string>$(xml_escaped "$2")</string><string>service</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
  <key>Umask</key><integer>63</integer>
  <key>StandardOutPath</key><string>$(xml_escaped "$3")</string>
  <key>StandardErrorPath</key><string>$(xml_escaped "$3")</string>
</dict></plist>
EOF
)"
  if [ -z "$wanted" ] || [ "$(plutil -convert xml1 -o - "$file" 2>/dev/null)" != "$wanted" ]; then
    echo "it isn't the launch file this installer expects for $2"
  fi
}

xml_escaped() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' <<<"$1"; }

# The entitlements a Full mode build carries: these and no others. assemble.sh signs with them.
#   entitlements <team> <bundle ID>
entitlements() {
  cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.application-identifier</key><string>$1.$2</string>
  <key>com.apple.developer.team-identifier</key><string>$1</string>
  <key>keychain-access-groups</key><array><string>$1.$2</string></array>
</dict>
</plist>
EOF
}

# What is wrong with a bundle's signature, one line each, or nothing. For a team's build: Apple
# vouches for the signer and it is that team, the hardened runtime is on, and the entitlements are
# exactly the ones above, compared as a whole. The application identifier has the same value as
# the keychain group, so finding that text somewhere in them would prove nothing.
#   signature_problems <app> <bundle ID> [<team>]      without a team: an ad hoc build
signature_problems() {
  local app="$1" id="$2" team="${3:-}" signed held wanted
  if ! codesign --verify --strict "$app" >/dev/null 2>&1; then echo "its signature doesn't hold"; return; fi
  signed="$(codesign -dvvv "$app" 2>&1)" || { echo "its signature couldn't be read"; return; }
  grep -q "^Identifier=$id\$" <<<"$signed" || echo "it isn't signed as $id"
  grep -q 'flags=[^ ]*(\([^)]*,\)\{0,1\}runtime[,)]' <<<"$signed" || echo "the hardened runtime is off"
  held="$(codesign -d --entitlements - --xml "$app" 2>/dev/null)" || { echo "its entitlements couldn't be read"; return; }
  if [ -z "$team" ]; then
    grep -q 'flags=[^ ]*(\([^)]*,\)\{0,1\}adhoc[,)]' <<<"$signed" || echo "it isn't signed ad hoc"
    [ -z "$held" ] || echo "it carries entitlements, which a Limited mode build has none of"
    return
  fi
  codesign --verify --strict -R="anchor apple generic and identifier \"$id\" and certificate leaf[subject.OU] = \"$team\"" "$app" >/dev/null 2>&1 \
    || echo "Apple doesn't vouch for it as $id, signed by team $team"
  held="$(plutil -convert xml1 -o - - <<<"$held" 2>/dev/null || true)"
  wanted="$(entitlements "$team" "$id" | plutil -convert xml1 -o - -)"
  [ -n "$held" ] && [ "$held" = "$wanted" ] || echo "its entitlements aren't exactly the application identifier, the team and the keychain group $team.$id"
}

# Stops the service and waits until launchd has let go of it: it ends its lease and revokes tokens
# first, which can take a few seconds.
stop_service() {
  launchctl bootout "$DOMAIN/$LABEL" >/dev/null 2>&1 || true
  local tries=0
  while launchctl print "$DOMAIN/$LABEL" >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 100 ] || return 1
    sleep 0.2
  done
}

# The same, before anything has been replaced.
stop_or_refuse() {
  if ! stop_service; then
    echo "The service is taking too long to stop: it may still be revoking tokens. Run this again in a minute." >&2
    refuse "If you don't, it starts again when you next log in."
  fi
}

# Starts the service from a launch file, and waits until this very program gets an answer from it:
# the command refuses to talk to any other build.
#   start_service <launch file> <program>
start_service() {
  launchctl bootstrap "$DOMAIN" "$1" || return 1
  local tries=0
  until "$2" lease status --json >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 75 ] || return 1
    sleep 0.2
  done
}

# ---- The install in your home folder (Limited mode) ----

USER_APPS="${HOME:?}/Applications"
USER_APP="$USER_APPS/$APP_NAME"
USER_OLD_APP="$USER_APPS/$OLD_APP_NAME"
USER_AGENTS="$HOME/Library/LaunchAgents"
USER_PLIST="$USER_AGENTS/$LABEL.plist"
LOGS="$HOME/Library/Logs/Relocker"
SUPPORT="$HOME/Library/Application Support/Relocker"
STATE="$SUPPORT/state"
# Installs that were replaced or removed: each folder holds the build, its state and its launch
# file, because in Limited mode only that build can open that state.
REPLACED="$SUPPORT/replaced"

program_in() { echo "$1/Contents/MacOS/relocker"; }
is_set_up() { [ -e "$STATE/unlock.json" ]; }

# Finds the install in your home folder and sets CURRENT_APP to it, or to nothing. Refuses when
# what is there can't be told for sure. Another app called Relocker.app, such as the vault's, is
# left alone, unless the service's launch file claims it.
find_user_install() {
  local folder problem launched="" me
  me="$(id -u)"
  CURRENT_APP=""
  for folder in "$USER_APPS" "$HOME/Library" "$USER_AGENTS" "$HOME/Library/Application Support" "$SUPPORT" "$STATE" "$REPLACED" "$LOGS"; do
    there "$folder" || continue
    if [ -L "$folder" ]; then refuse "$folder is a link, to $(readlink "$folder"). The installer works only in folders that are really there."; fi
    if [ ! -d "$folder" ]; then refuse "$folder isn't a folder."; fi
    if [ "$(owner_of "$folder")" != "$me" ]; then refuse "$folder isn't yours."; fi
  done
  if there "$USER_PLIST"; then
    problem="$(not_our_launch_file "$USER_PLIST" "$me" "$(program_in "$USER_APP")" "$(program_in "$USER_OLD_APP")")"
    if [ -n "$problem" ]; then refuse "$USER_PLIST isn't a launch file this installer made: $problem."; fi
    launched="$(plist_value "$USER_PLIST" ProgramArguments.0)"
  fi
  if there "$USER_APP"; then
    problem="$(not_the_service "$USER_APP" "$SERVICE_BUNDLE_ID" "$me")"
    if [ -n "$problem" ]; then
      refuse "$USER_APP isn't Relocker's service: $problem." "Move it away first. If you built the service with a bundle ID of your own, set RELOCKER_SERVICE_BUNDLE_ID to it."
    fi
    CURRENT_APP="$USER_APP"
  fi
  if there "$USER_OLD_APP"; then
    problem="$(not_the_service "$USER_OLD_APP" "$SERVICE_BUNDLE_ID" "$me")"
    if [ -z "$problem" ]; then
      if [ -n "$CURRENT_APP" ]; then refuse "Two copies of the service are installed: $USER_APP and $USER_OLD_APP. Move away the one you don't use."; fi
      CURRENT_APP="$USER_OLD_APP"
    elif [ "$launched" = "$(program_in "$USER_OLD_APP")" ]; then
      refuse "The service's launch file starts $USER_OLD_APP, but that isn't Relocker's service: $problem."
    else
      echo "Leaving $USER_OLD_APP alone: it isn't Relocker's service ($problem)."
    fi
  fi
  if [ -n "$CURRENT_APP" ] && [ -n "$launched" ] && [ "$launched" != "$(program_in "$CURRENT_APP")" ]; then
    refuse "The service's launch file starts $launched, but the service installed here is $CURRENT_APP."
  fi
}

# Moves the install in your home folder aside: the build, its launch file and, with "state", what
# only that build can open. Nothing is deleted. Sets KEPT to the folder. Everything moves within
# your home folder, so each step is a rename. The order matters if it is interrupted: the launch
# file goes first, so that nothing starts half an install at login.
#   keep_user_install [state]
keep_user_install() {
  mkdir -p "$REPLACED" && chmod 700 "$REPLACED" || return 1
  KEPT="$REPLACED/$(date +%Y%m%d-%H%M%S)"
  while there "$KEPT"; do KEPT="$KEPT-again"; done
  mkdir -m 700 "$KEPT" || return 1
  if [ -n "$CURRENT_APP" ]; then echo "$CURRENT_APP" > "$KEPT/app-path" || return 1; fi
  if there "$USER_PLIST"; then mv "$USER_PLIST" "$KEPT/launch.plist" || return 1; fi
  if [ -n "$CURRENT_APP" ]; then mv "$CURRENT_APP" "$KEPT/app" || return 1; fi
  if [ "${1:-}" = "state" ] && there "$STATE"; then mv "$STATE" "$KEPT/state" || return 1; fi
}

# Why a kept install can't be put back, or nothing if it can. The install there now, CURRENT_APP,
# and its state move aside first, so only something else in its place counts.
not_restorable() {
  local kept="$1" path problem
  if [ -L "$kept" ] || [ ! -d "$kept" ]; then echo "there is nothing at $kept"; return; fi
  path="$(cat "$kept/app-path" 2>/dev/null || true)"
  if [ "$path" != "$USER_APP" ] && [ "$path" != "$USER_OLD_APP" ]; then echo "it doesn't say which app it was"; return; fi
  problem="$(not_the_service "$kept/app" "$SERVICE_BUNDLE_ID" "$(id -u)")"
  if [ -n "$problem" ]; then echo "its build isn't Relocker's service: $problem"; return; fi
  if [ ! -f "$kept/launch.plist" ]; then echo "its launch file is missing"; return; fi
  if [ "$path" != "$CURRENT_APP" ] && there "$path"; then echo "another app is at $path, where it has to go"; return; fi
}

# Moves a kept install back to where it was. Whatever is in its places must have moved first.
#   put_back <kept folder>
put_back() {
  local kept="$1" path
  path="$(cat "$kept/app-path" 2>/dev/null || true)"
  if there "$kept/state"; then
    if there "$STATE"; then return 1; fi
    mv "$kept/state" "$STATE" || return 1
  fi
  if there "$kept/app"; then
    if [ -z "$path" ] || there "$path"; then return 1; fi
    mv "$kept/app" "$path" || return 1
  fi
  if there "$kept/launch.plist"; then mv -f "$kept/launch.plist" "$USER_PLIST" || return 1; fi
  rm -f "$kept/app-path"
  rmdir "$kept" 2>/dev/null || true
}
