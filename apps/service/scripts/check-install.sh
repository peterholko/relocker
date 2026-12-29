#!/bin/bash
# Checks both installers, scripts/install.sh and scripts/install-system.sh, as they are, in a home
# folder and a system folder made up for it in a temporary place. What would touch this Mac or ask
# you for something is replaced by a stand-in: launchctl, sudo, codesign, the profile reader and the
# build itself. Nothing is built, signed or started, and no password is asked for.
#
# The real install can't be reached even if a stand-in were missed: the copies of the scripts used
# here name another launchd job and other system folders, and that is checked before they run.
# Every removal names its folder as ${D:?}, which stops the script if it were ever empty.
set -uo pipefail
cd "$(dirname "$0")" || exit 1
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

D="$(mktemp -d "${TMPDIR:-/tmp}/relocker-install-XXXXXX")" || exit 1
D="$(cd "${D:?}" && pwd -P)" || exit 1
case "$D" in */relocker-install-??????) ;; *) echo "No temporary folder could be made." >&2; exit 1 ;; esac
trap 'chmod -R -N "${D:?}" 2>/dev/null; rm -rf "${D:?}"' EXIT
export D
JOB="dev.relocker.check-install"
ID="com.example.relocker.service"
TEAM="TEAM123456"
PASS=0
FAIL=0

mkdir -p "$D/service/scripts"
cp install.sh install-system.sh install-common.sh "$D/service/scripts/"
sed -i '' "s|^LABEL=.*|LABEL=\"$JOB\"|" "$D/service/scripts/install-common.sh"
sed -i '' -e "s|^SYSTEM_LIBRARY=.*|SYSTEM_LIBRARY=\"$D/root/Library\"|" -e "s|^SYSTEM_COMMANDS=.*|SYSTEM_COMMANDS=\"$D/root/usr/local/bin\"|" "$D/service/scripts/install-system.sh"
sed -i '' "s|\"/Library/LaunchAgents/|\"$D/root/Library/LaunchAgents/|" "$D/service/scripts/install.sh"
if [ "$(grep -h "^LABEL=" "$D"/service/scripts/*.sh)" != "LABEL=\"$JOB\"" ] \
  || grep -hv '^#' "$D"/service/scripts/*.sh | grep -q 'dev\.relocker\.service\|"/Library\|"/usr/local'; then
  echo "The copies of the installers still name the real install, so they weren't run." >&2
  exit 1
fi

# The build: a folder prepared by `build`, put where assemble.sh leaves its own.
cat > "$D/service/scripts/assemble.sh" <<'EOF'
#!/bin/bash
echo built >> "${D:?}/built"
[ ! -e "${D:?}/fail-build" ] || exit 1
rm -rf "${D:?}/service/.build"
mkdir -p "${D:?}/service/.build/app" && cp -R "${D:?}/next" "${D:?}/service/.build/app/Relocker Service.app"
EOF
chmod +x "$D/service/scripts/assemble.sh"

# ---- The stand-ins ----

launchctl() {
  case "$1" in
    bootstrap)
      if [ -e "$D/interrupt" ]; then rm "${D:?}/interrupt"; kill -TERM $$; return 1; fi
      plutil -extract ProgramArguments.0 raw -o "$D/running" "$3" ;;
    bootout) [ -e "$D/never-stops" ] || rm -f "${D:?}/running" ;;
    print) [ -e "$D/running" ] ;;
  esac
}
sleep() { :; }
codesign() {
  local app="${!#}" signature
  signature="$app/Contents/_CodeSignature"
  case "$*" in
    *"-R="*) grep -q "^vouched$" "$signature/about" && [[ "$*" == *"\"$(sed -n 's/^Identifier=//p' "$signature/about")\""*"\"$(sed -n 's/^TeamIdentifier=//p' "$signature/about")\""* ]] ;;
    --verify*) [ -e "$signature/held" ] && [ "$(cat "$signature/held")" = "$(shasum "$app/Contents/Info.plist" "$app/Contents/MacOS/relocker" | cut -d' ' -f1)" ] ;;
    -dvvv*) cat "$signature/about" >&2 && echo "CDHash=$(shasum "$app/Contents/MacOS/relocker" | cut -d' ' -f1)" >&2 ;;
    *--entitlements*) cat "$signature/entitlements" ;;
  esac
}
security() { cat "$4"; }
ditto() {
  [ ! -e "$D/fail-copy" ] || return 1
  local from="${@: -2:1}" to="${!#}"
  cp -R "$from" "$to"
  if [ -e "$D/tamper" ]; then echo "# changed on the way" >> "$to/Contents/MacOS/relocker"; fi
}
# Root owns everything under the made-up system folder, except what not-root names. The folders
# above it stand for the real "/", and what not-mine names belongs to someone else.
stat() {
  local path="${!#}" mode uid
  [ "$path" != "$(cat "$D/unreadable" 2>/dev/null)" ] || return 1
  case "$path" in
    "$D/root"/*)
      uid=0
      if [ "$path" = "$(cat "$D/not-root" 2>/dev/null)" ]; then uid=501; fi ;;
    "$D"/home* | "$D"/service*)
      uid="$(/usr/bin/stat -f %u "$path")" || return 1
      if [ "$path" = "$(cat "$D/not-mine" 2>/dev/null)" ]; then uid=502; fi ;;
    /*) echo "$2" | sed -e 's/%u/0/' -e 's/%Lp/755/'; return ;;
    *) uid="$(/usr/bin/stat -f %u "$path")" || return 1 ;;
  esac
  mode="$(/usr/bin/stat -f %Lp "$path")" || return 1
  echo "$2" | sed -e "s/%u/$uid/" -e "s/%Lp/$mode/"
}
sudo() {
  echo "$*" >> "$D/as-root"
  if [ -e "$D/fail-sudo" ] && [[ "$*" == $(cat "$D/fail-sudo") ]]; then return 1; fi
  case "$1" in
    chown) ;;
    install) mkdir -p "${!#}" && chmod 755 "${!#}" ;;
    *) "$@" ;;
  esac
}
export -f launchctl sleep codesign security ditto stat sudo

# ---- Making builds and homes ----

seal() { shasum "$1/Contents/Info.plist" "$1/Contents/MacOS/relocker" | cut -d' ' -f1 > "$1/Contents/_CodeSignature/held"; }
# Takes something of this check's own away. It refuses any path outside the temporary folder.
drop() {
  local path
  for path in "$@"; do
    case "$path" in "${D:?}"/?*) rm -rf "${path:?}" ;; *) echo "Not this check's to remove: $path" >&2; exit 1 ;; esac
  done
}
# A bundle that looks like the service's: build <folder> <what makes this build different>
build() {
  local app="$1" id="${BUILD_ID:-$ID}"
  drop "$app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/_CodeSignature"
  cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>$id</string><key>CFBundleExecutable</key><string>relocker</string></dict></plist>
EOF
  cat > "$app/Contents/MacOS/relocker" <<EOF
#!/bin/bash
# build $2
case "\$1 \$2" in
  "service launch-file")
    sed -e "s|PROGRAM|\$4|" -e "s|HOME|\$HOME|g" "$D/launch-template" ;;
  "lease status") [ "\$(cat "$D/running" 2>/dev/null)" = "\$0" ] && [ ! -e "$D/broken-$2" ] ;;
esac
EOF
  chmod +x "$app/Contents/MacOS/relocker"
  if [ -n "${BUILD_TEAM:-}" ]; then
    printf 'Identifier=%s\nCodeDirectory v=20500 size=1 flags=0x10000(runtime) hashes=1\nTeamIdentifier=%s\nvouched\n' "$id" "$BUILD_TEAM" > "$app/Contents/_CodeSignature/about"
    (. "$D/service/scripts/install-common.sh"; entitlements "$BUILD_TEAM" "$id") > "$app/Contents/_CodeSignature/entitlements"
    cp "$D/profile" "$app/Contents/embedded.provisionprofile"
  else
    printf 'Identifier=%s\nCodeDirectory v=20500 size=1 flags=0x10002(adhoc,runtime) hashes=1\nTeamIdentifier=not set\n' "$id" > "$app/Contents/_CodeSignature/about"
    : > "$app/Contents/_CodeSignature/entitlements"
  fi
  seal "$app"
}
cat > "$D/profile" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>TeamIdentifier</key><array><string>$TEAM</string></array></dict></plist>
EOF
template() { # anything extra to put in the launch file
  cat > "$D/launch-template" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>$JOB</string>
<key>ProgramArguments</key><array><string>PROGRAM</string><string>service</string></array>${1:-}
<key>RunAtLoad</key><true/><key>KeepAlive</key><true/><key>LimitLoadToSessionType</key><string>Aqua</string>
<key>ProcessType</key><string>Interactive</string><key>Umask</key><integer>63</integer>
<key>StandardOutPath</key><string>HOME/Library/Logs/Relocker/service.log</string>
<key>StandardErrorPath</key><string>HOME/Library/Logs/Relocker/service.log</string></dict></plist>
EOF
}

H="$D/home"
NEW_APP="$H/Applications/Relocker Service.app"
OLD_APP="$H/Applications/Relocker.app"
USER_FILE="$H/Library/LaunchAgents/$JOB.plist"
SUPPORT="$H/Library/Application Support/Relocker"
SYS="$D/root/Library/Relocker"
SYS_APP="$SYS/Relocker Service.app"
SYS_FILE="$D/root/Library/LaunchAgents/$JOB.plist"
SYS_LINK="$D/root/usr/local/bin/relocker"

# An empty home and system folder, and a build named "one" ready to install.
start_over() { # name of the section
  echo "== $1"
  chmod -R -N "$D/root" 2>/dev/null
  drop "$H" "$D/root" "$D/service/.build"
  local name
  for name in running tamper interrupt built as-root not-root not-mine unreadable never-stops fail-copy fail-build fail-sudo broken-one broken-two broken-three; do
    drop "$D/$name"
  done
  mkdir -p "$H/Library/Application Support" "$H/Library/LaunchAgents" "$D/root/Library/LaunchAgents" "$D/root/usr/local/bin"
  template
  build "$D/next" one
}
# The vault's Mac app, which has the service's old name.
put_vault_app() { BUILD_ID="com.example.relocker.mac" build "$OLD_APP" vault; sed -i '' 's/>relocker</>Relocker</' "$OLD_APP/Contents/Info.plist"; }
# A setup, as `relocker setup` would leave it: made_setup <whose> [<storage>]
made_setup() {
  mkdir -p "$SUPPORT/state"
  echo "{\"version\":2,\"storage\":\"${2:-login-keychain}\",\"of\":\"$1\"}" > "$SUPPORT/state/unlock.json"
  echo "sealed by $1" > "$SUPPORT/state/state.sealed"
}
# The trial install: the service under its old name, set up and running.
put_old_install() {
  build "$OLD_APP" old
  sed -e "s|PROGRAM|$OLD_APP/Contents/MacOS/relocker|" -e "s|HOME|$H|g" "$D/launch-template" > "$USER_FILE"
  echo "$OLD_APP/Contents/MacOS/relocker" > "$D/running"
  made_setup old
}

run() { # what to type, options…
  local typed="$1"; shift
  OUT="$(printf "$typed" | HOME="$H" "$D/service/scripts/install.sh" "$@" 2>&1)"
  CODE=$?
}
full() { local typed="$1"; shift; run "$typed" --system --identity X --profile "$D/profile" --bundle-id "$ID" "$@"; }
check() { # name, command…
  local name="$1" why; shift
  if why="$("$@" 2>&1)"; then
    PASS=$((PASS + 1)); echo "ok    $name"
  else
    FAIL=$((FAIL + 1)); echo "FAIL  $name"
    { echo "$why"; echo "exit $CODE"; echo "$OUT"; } | tail -15 | sed 's/^/        | /'
  fi
}
all() { local line; while IFS= read -r line; do [ -z "$line" ] || eval "$line" || { echo "not so: $line"; return 1; }; done <<<"$1"; }
# Everything there is, by path and content, to show that nothing changed.
picture() {
  cd "${D:?}" || exit 1
  find home root -not -path 'home/Library/Logs*' \( -type l -exec readlink {} \; -o -type f -exec shasum {} \; -o -type d -print \) | sort
  echo "running: $(cat running 2>/dev/null)"
}
is_build() { grep -q "^# build $2\$" "$1/Contents/MacOS/relocker"; }
running() { [ "$(cat "$D/running" 2>/dev/null)" = "$1/Contents/MacOS/relocker" ]; }
says() { grep -qF -- "$1" <<<"$OUT"; }
refused() {
  [ "$CODE" -ne 0 ] || { echo "it went ahead"; return 1; }
  diff <(echo "$BEFORE") <(picture)
}
kept() { ls -d "$SUPPORT"/replaced/*/ 2>/dev/null | wc -l | tr -d ' '; }
same_vault_app() { [ "$(shasum "$OLD_APP/Contents/Info.plist" "$OLD_APP/Contents/MacOS/relocker")" = "$VAULT" ]; }

# ---- The install in your home folder ----

start_over "A first install"
run 'yes\n'
check "installs under its own name, and starts" all '[ $CODE = 0 ]
is_build "$NEW_APP" one
running "$NEW_APP"
[ ! -e "$OLD_APP" ]
[ "$(/usr/bin/stat -f %Lp "$USER_FILE")" = 600 ]
[ ! -e "$H/Applications/.relocker-service-installing" ]
[ "$(kept)" = 0 ]'
run '' --remove
check "removing it takes the app and the launch file away" all '[ $CODE = 0 ]
[ ! -e "$NEW_APP" ]
[ ! -e "$USER_FILE" ]
[ ! -e "$D/running" ]'
BEFORE="$(picture)"; run '' --remove
check "removing it again finds nothing to do" all '[ $CODE = 0 ]
says "nothing to remove"
[ "$(picture)" = "$BEFORE" ]'

start_over "The vault's app, which is also called Relocker.app"
put_vault_app; VAULT="$(shasum "$OLD_APP/Contents/Info.plist" "$OLD_APP/Contents/MacOS/relocker")"
BEFORE="$(picture)"; run '' --remove
check "removing a service that isn't installed leaves it alone" all '[ $CODE = 0 ]
[ "$(picture)" = "$BEFORE" ]'
run 'yes\n'
check "installing the service leaves it alone" all '[ $CODE = 0 ]
is_build "$NEW_APP" one
same_vault_app
says "Leaving"'
run '' --remove
check "so does removing the service" all '[ $CODE = 0 ]
[ ! -e "$NEW_APP" ]
same_vault_app'

start_over "What can't be told for sure is refused"
for wrong in "another bundle ID" "no Info.plist" "a link" "someone else's app" "no program" "a linked program"; do
  drop "$H/Applications" "$D/not-mine"
  build "$NEW_APP" mine
  case "$wrong" in
    "another bundle ID") BUILD_ID=com.example.other build "$NEW_APP" other ;;
    "no Info.plist") drop "$NEW_APP/Contents/Info.plist" ;;
    "a link") mv "$NEW_APP" "$H/elsewhere.app"; ln -s "$H/elsewhere.app" "$NEW_APP" ;;
    "someone else's app") echo "$NEW_APP" > "$D/not-mine" ;;
    "no program") drop "$NEW_APP/Contents/MacOS/relocker" ;;
    "a linked program") mv "$NEW_APP/Contents/MacOS/relocker" "$H/program"; ln -s "$H/program" "$NEW_APP/Contents/MacOS/relocker" ;;
  esac
  BEFORE="$(picture)"; run '' --remove
  check "removing, with $wrong in the way" refused
  run 'yes\nnew keys\n' --replace
  check "replacing, with $wrong in the way" refused
  drop "$H/elsewhere.app" "$H/program"
done

start_over "Folders and launch files that aren't what they seem"
mkdir -p "$H/real"; ln -s "$H/real" "$H/Applications"
BEFORE="$(picture)"; run 'yes\n'
check "a linked Applications folder" refused
drop "$H/Applications"
echo "not a property list" > "$USER_FILE"; BEFORE="$(picture)"; run 'yes\n'
check "a damaged launch file" refused
sed -e "s|PROGRAM|/somewhere/else|" "$D/launch-template" > "$USER_FILE"; BEFORE="$(picture)"; run '' --remove
check "a launch file that starts something else" refused
put_vault_app; sed -e "s|PROGRAM|$OLD_APP/Contents/MacOS/relocker|" "$D/launch-template" > "$USER_FILE"; BEFORE="$(picture)"; run '' --remove
check "a launch file that claims the vault's app" refused

start_over "Two copies of the service"
put_old_install; build "$NEW_APP" two; BEFORE="$(picture)"; run 'yes\nnew keys\n' --replace
check "are refused, not guessed between" refused

start_over "A build that isn't right"
mkdir -p "$H/Applications"
sed -i '' 's/adhoc,runtime/adhoc/' "$D/next/Contents/_CodeSignature/about"; BEFORE="$(picture)"; run 'yes\n'
check "without the hardened runtime" refused
build "$D/next" one; echo "# later" >> "$D/next/Contents/MacOS/relocker"; run 'yes\n'
check "changed after it was signed" refused
mkdir -p "$SUPPORT"; BEFORE="$(picture)"
build "$D/next" one; template '<key>EnvironmentVariables</key><dict><key>RELOCKER_STATE_DIR</key><string>/tmp</string></dict>'; run 'yes\n'
check "whose launch file sets more than it should" refused
template; : > "$D/fail-build"; run 'yes\n'
check "or no build at all" refused

start_over "Over a setup that another build made"
put_old_install; BEFORE="$(picture)"; run 'yes\n'
check "is refused without --replace" all 'refused
says "--replace"'
run 'no\n' --replace
check "or without a yes" refused
run 'yes\nyes\n' --replace
check "or without \"new keys\"" refused
: > "$D/fail-copy"; run 'yes\nnew keys\n' --replace
check "a copy that fails changes nothing" refused
drop "$D/fail-copy"; : > "$D/tamper"; run 'yes\nnew keys\n' --replace
check "a copy that differs changes nothing" refused
drop "$D/tamper"; : > "$D/never-stops"; run 'yes\nnew keys\n' --replace
check "a service that won't stop is left in place" refused
drop "$D/never-stops"; mkdir -p "$SUPPORT/replaced"; BEFORE="$(picture)"; : > "$D/broken-one"; run 'yes\nnew keys\n' --replace
check "a new service that doesn't answer: the old one comes back with its state, running" all 'refused
says "back and running"'
drop "$D/broken-one"; : > "$D/interrupt"; run 'yes\nnew keys\n' --replace
check "stopped in the middle: the old one comes back with its state, running" all 'refused
says "back and running"'
run 'yes\nnew keys\n' --replace
check "goes ahead with both answers, and keeps the old build with its state" all '[ $CODE = 0 ]
is_build "$NEW_APP" one
running "$NEW_APP"
[ ! -e "$OLD_APP" ]
[ "$(kept)" = 1 ]
is_build "$SUPPORT"/replaced/*/app old
grep -q "sealed by old" "$SUPPORT"/replaced/*/state/state.sealed
[ "$(/usr/bin/stat -f %Lp "$SUPPORT/replaced")" = 700 ]'
check "setup can then run: nothing of the old setup is in its way" test ! -e "$SUPPORT/state/unlock.json"
made_setup one
run '' --restore
check "--restore puts the old build and state back, and keeps the new pair" all '[ $CODE = 0 ]
is_build "$OLD_APP" old
running "$OLD_APP"
grep -q "sealed by old" "$SUPPORT/state/state.sealed"
[ ! -e "$NEW_APP" ]
[ "$(kept)" = 1 ]
is_build "$SUPPORT"/replaced/*/app one
grep -q "sealed by one" "$SUPPORT"/replaced/*/state/state.sealed'
: > "$D/broken-one"; run '' --restore
check "a kept build that doesn't start: what was running comes back, and it stays kept" all '[ $CODE != 0 ]
is_build "$OLD_APP" old
running "$OLD_APP"
grep -q "sealed by old" "$SUPPORT/state/state.sealed"
[ "$(kept)" = 1 ]
is_build "$SUPPORT"/replaced/*/app one
grep -q "sealed by one" "$SUPPORT"/replaced/*/state/state.sealed'
drop "$D/broken-one"; BEFORE="$(picture)"; run '' --restore ../state
check "--restore takes only the name of a kept folder" refused

start_over "Removing a setup"
put_old_install; run '' --remove
check "keeps its keys with the only build that opens them" all '[ $CODE = 0 ]
[ ! -e "$OLD_APP" ]
[ ! -e "$USER_FILE" ]
is_build "$SUPPORT"/replaced/*/app old
grep -q "sealed by old" "$SUPPORT"/replaced/*/state/state.sealed'
put_vault_app; BEFORE="$(picture)"; run '' --restore
check "--restore won't replace the vault's app to bring it back" refused
drop "$OLD_APP"; run '' --restore
check "and --restore brings it back" all '[ $CODE = 0 ]
running "$OLD_APP"
grep -q "sealed by old" "$SUPPORT/state/state.sealed"'

start_over "The same build again"
run 'yes\n'; made_setup one; run 'yes\n'
check "keeps the setup where it is, and keeps no second copy" all '[ $CODE = 0 ]
running "$NEW_APP"
grep -q "sealed by one" "$SUPPORT/state/state.sealed"
[ "$(kept)" = 0 ]'

# ---- The system-wide install ----

signed() { BUILD_TEAM="$TEAM" build "$D/next" "$1"; }
no_root() { refused && [ ! -e "$D/as-root" ]; }
unbuilt() { no_root && [ ! -e "$D/built" ]; }

start_over "Full mode, a first install"
signed one; full 'yes\n'
check "installs root's files, starts, and doesn't claim Full mode yet" all '[ $CODE = 0 ]
is_build "$SYS_APP" one
running "$SYS_APP"
[ -e "$SYS_FILE" ]
[ "$(readlink "$SYS_LINK")" = "$SYS_APP/Contents/MacOS/relocker" ]
[ ! -e "$SYS/Installing" ]
says "in Full mode yet"
! says "Installed in Full mode"'
made_setup one team-keychain
signed two; full 'yes\n'
check "an update keeps the setup, and the build before it" all '[ $CODE = 0 ]
is_build "$SYS_APP" two
is_build "$SYS/Previous/Relocker Service.app" one
grep -q "sealed by one" "$SUPPORT/state/state.sealed"
[ ! -e "$SYS/Replacing" ]'
BEFORE="$(picture)"; signed three; : > "$D/broken-three"; full 'yes\n'
check "an update that doesn't answer: the one before comes back, running" all 'refused
says "back and running"'
drop "$D/broken-three"; : > "$D/interrupt"; full 'yes\n'
check "an update stopped in the middle: the same" all 'refused
says "back and running"'
echo 'mv*Installing/launch.plist*' > "$D/fail-sudo"; full 'yes\n'
check "an update whose launch file can't be put in place: the same" all 'refused
says "back and running"'
drop "$D/fail-sudo"; run '' --system --restore
check "--restore goes back one build, and keeps the other" all '[ $CODE = 0 ]
is_build "$SYS_APP" one
running "$SYS_APP"
is_build "$SYS/Previous/Relocker Service.app" two'
: > "$D/broken-two"; BEFORE="$(picture)"; run '' --system --restore
check "--restore of a build that doesn't start changes nothing" all 'refused
says "back and running"'
drop "$D/broken-two"
mkdir "$SYS/Replacing"; mv "$SYS_APP" "$SYS/Replacing/"; full 'yes\n'
check "after a power failure in the middle, the next install finds the build it was replacing" all '[ $CODE = 0 ]
is_build "$SYS_APP" three
is_build "$SYS/Previous/Relocker Service.app" one'
run '' --system --remove
check "removing it leaves the setup" all '[ $CODE = 0 ]
[ ! -e "$SYS" ]
[ ! -e "$SYS_FILE" ]
[ ! -L "$SYS_LINK" ]
[ ! -e "$D/running" ]
grep -q "sealed by one" "$SUPPORT/state/state.sealed"'
drop "$D/as-root"; BEFORE="$(picture)"; run '' --system --remove
check "removing it again needs no password" all '[ $CODE = 0 ]
[ ! -e "$D/as-root" ]
[ "$(picture)" = "$BEFORE" ]'

start_over "Folders that aren't root's alone"
signed one
chmod 775 "$D/root/Library"; BEFORE="$(picture)"; full 'yes\n'
check "one its group can write to, above the install" unbuilt
chmod 755 "$D/root/Library"; echo "$D/root/Library/LaunchAgents" > "$D/not-root"; full 'yes\n'
check "one that belongs to someone else" unbuilt
drop "$D/not-root"; echo "$D/root/Library" > "$D/unreadable"; full 'yes\n'
check "one that can't be looked at" unbuilt
drop "$D/unreadable"; chmod +a "everyone allow add_file" "$D/root/Library/LaunchAgents"; full 'yes\n'
check "one whose access control list lets others write" unbuilt
chmod -N "$D/root/Library/LaunchAgents"; chmod +a "everyone deny delete" "$D/root/Library/LaunchAgents"; chmod 775 "$D/root/usr/local/bin"; full 'yes\n'
check "a commands folder others can write to costs only the link" all '[ $CODE = 0 ]
running "$SYS_APP"
[ ! -L "$SYS_LINK" ]
says "full path"'

start_over "Something else in the way"
signed one
BUILD_ID=com.example.other build "$SYS_APP" other; BEFORE="$(picture)"; full 'yes\n'
check "another app" no_root
run '' --system --remove --bundle-id "$ID"
check "another app, when removing" no_root
drop "$SYS"; ln -s /bin/ls "$SYS_LINK"; BEFORE="$(picture)"; full 'yes\n'
check "another command called relocker" no_root
drop "$SYS_LINK"; sed -e "s|PROGRAM|/bin/ls|" "$D/launch-template" > "$SYS_FILE"; BEFORE="$(picture)"; full 'yes\n'
check "a launch file that starts something else" no_root
run '' --system --remove
check "the same, when removing" no_root

start_over "A signature that isn't right"
BEFORE="$(picture)"; signed one
echo '<plist version="1.0"><dict/></plist>' > "$D/empty"; run 'yes\n' --system --identity X --profile "$D/empty" --bundle-id "$ID"
check "a profile that names no team" no_root
BUILD_TEAM=OTHERTEAM1 build "$D/next" one; full 'yes\n'
check "another team's" no_root
signed one; sed -i '' '/vouched/d' "$D/next/Contents/_CodeSignature/about"; full 'yes\n'
check "one that only says it is your team's" no_root
signed one; sed -i '' '/keychain-access-groups/d' "$D/next/Contents/_CodeSignature/entitlements"; full 'yes\n'
check "no keychain group, though the application identifier reads the same" all 'no_root
says "entitlements"'
signed one; sed -i '' 's|<dict>|<dict><key>com.apple.security.get-task-allow</key><true/>|' "$D/next/Contents/_CodeSignature/entitlements"; full 'yes\n'
check "a debugging entitlement besides" all 'no_root
says "entitlements"'
signed one; : > "$D/tamper"; full 'yes\n'
check "a build changed between signing and root's copy" all 'refused
says "copy made for root"'
drop "$D/tamper"; template '<key>UserName</key><string>root</string>'; full 'yes\n'
check "a launch file that names another user" all 'refused
says "launch file"'

start_over "From Limited mode to Full mode, and back"
put_old_install; mkdir -p "$SUPPORT/replaced"; BEFORE="$(picture)"; signed one; full 'yes\nyes\n'
check "asks for \"new keys\" first" refused
: > "$D/broken-one"; full 'yes\nnew keys\n'
check "a build that doesn't answer: the Limited install comes back, running" all 'refused
says "back and running"'
drop "$D/broken-one"; full 'yes\nnew keys\n'
check "moves the Limited install aside with its state" all '[ $CODE = 0 ]
running "$SYS_APP"
[ ! -e "$OLD_APP" ]
[ ! -e "$USER_FILE" ]
grep -q "sealed by old" "$SUPPORT"/replaced/*/state/state.sealed'
BEFORE="$(picture)"; run 'yes\n'
check "the Limited installer then stays out of it" refused
run '' --system --remove; run '' --restore
check "and it can be put back" all '[ $CODE = 0 ]
running "$OLD_APP"
grep -q "sealed by old" "$SUPPORT/state/state.sealed"'

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
