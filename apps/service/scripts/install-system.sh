#!/bin/bash
# Full mode's install: a build signed by your team, owned by root, so that no program running as
# you can replace it. Run it through scripts/install.sh --system, which passes the options on.
#
#   /Library/Relocker/Relocker Service.app        the app, with the `relocker` command inside
#   /Library/Relocker/Previous/                   the build before it, for --restore
#   /Library/LaunchAgents/dev.relocker.service.plist
#                                                 starts the service when you log in, as you
#   /usr/local/bin/relocker                       a link to the command, where that folder is root's
#
# It isn't in /Applications, because on an ordinary Mac every administrator's programs can change
# what is there without a password. Every folder above these belongs to root alone, which is
# checked, never changed: this loosens or tightens no folder of the system's.
#
# The service always runs as you, never as root: root only owns the files. The launch file is in
# the folder for every user's agents, and names your log file, because this is a Mac with one
# person using it.
#
# Nothing is stopped or replaced until the new build has been copied to a folder of root's and
# checked there: what was checked is then what is installed, whatever happens to the build folder
# meanwhile. If any later step fails, the old install goes back.
#
# Nothing here signs anything by itself: scripts/assemble.sh does, with your identity, and macOS
# asks you for the signing keychain's password. Nothing here sets the service up or unlocks it.
set -euo pipefail
cd "$(dirname "$0")/.."
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
. scripts/install-common.sh

MODE="$1"
BUNDLE_ID="$2"
shift 2
SIGNING=("$@")

SYSTEM_LIBRARY="/Library"
SYSTEM_COMMANDS="/usr/local/bin"
SYSTEM_HOME="$SYSTEM_LIBRARY/Relocker"
SYSTEM_APP="$SYSTEM_HOME/$APP_NAME"
SYSTEM_TOOL="$(program_in "$SYSTEM_APP")"
PREVIOUS="$SYSTEM_HOME/Previous"
# Where the installed build waits while another takes its place. It goes to Previous once the new
# one has answered, or back if it doesn't. Found by a later run, it means one was cut short.
REPLACING="$SYSTEM_HOME/Replacing"
SYSTEM_STAGE="$SYSTEM_HOME/Installing"
SYSTEM_PLIST="$SYSTEM_LIBRARY/LaunchAgents/$LABEL.plist"
SYSTEM_LINK="$SYSTEM_COMMANDS/relocker"

if [ "$(id -u)" = 0 ]; then refuse "Run this as yourself, not as root: the service runs as you. It asks for your admin password when it needs it."; fi

# Why a path can't be called root's alone, or nothing if it can: it, or a folder above it, is a
# link, belongs to someone else, can be written by its group or everyone, or has an access control
# list that lets someone change it. A part that can't be read counts too. Parts that don't exist
# yet are passed over.
loose_path() {
  local here="$1" found list loose=""
  while ! there "$here"; do here="$(dirname "$here")"; done
  while [ "$here" != "/" ]; do
    if [ -L "$here" ]; then
      loose="$here is a link"
    elif ! found="$(stat -f '%u %Lp' "$here" 2>/dev/null)" || [ -z "$found" ] || ! list="$(ls -lde "$here" 2>/dev/null)"; then
      loose="who can change $here couldn't be read"
    elif [ "${found%% *}" != 0 ] || [ $((0${found#* } & 022)) -ne 0 ]; then
      loose="$here can be changed by someone other than root"
    elif grep -Eq '^ *[0-9]+: .* allow .*(write|add_|append|delete|chown)' <<<"$list"; then
      loose="the access control list on $here lets someone change it"
    fi
    here="$(dirname "$here")"
  done
  if [ -n "$loose" ]; then echo "$loose"; fi
}

# The same for everything inside a bundle, where no link belongs either.
loose_inside() {
  local part found count=0
  while IFS= read -r -d '' part; do
    count=$((count + 1))
    found="$(stat -f '%u %Lp' "$part" 2>/dev/null || true)"
    if [ -L "$part" ]; then echo "$part is a link"; return; fi
    if [ "${found%% *}" != 0 ] || [ $((0${found#* } & 022)) -ne 0 ]; then echo "$part isn't root's alone to change"; return; fi
  done < <(find "$1" -print0)
  if [ "$count" -eq 0 ]; then echo "$1 couldn't be read"; fi
}

# ---- What is here now, all of it looked at before anything else ----

for folder in "$SYSTEM_HOME" "$SYSTEM_LIBRARY/LaunchAgents"; do
  PROBLEM="$(loose_path "$folder")"
  if [ -n "$PROBLEM" ]; then
    refuse "Full mode needs folders that only root can change, and $PROBLEM." \
      "That isn't how macOS sets it up. Find out what changed it: this installer doesn't alter the system's folders."
  fi
done
# Each place a build can be in must hold the service's, root's own, or nothing.
for app in "$SYSTEM_APP" "$PREVIOUS/$APP_NAME" "$REPLACING/$APP_NAME"; do
  there "$app" || continue
  PROBLEM="$(not_the_service "$app" "${BUNDLE_ID:-$(bundle_id_of "$app")}" 0)"
  if [ -n "$PROBLEM" ]; then refuse "$app isn't the service you named: $PROBLEM."; fi
done
if there "$SYSTEM_PLIST"; then
  PROBLEM="$(not_our_launch_file "$SYSTEM_PLIST" 0 "$SYSTEM_TOOL")"
  if [ -n "$PROBLEM" ]; then refuse "$SYSTEM_PLIST isn't a launch file this installer made: $PROBLEM."; fi
fi
# The link is a convenience: the launch file names the program itself. So a commands folder that
# others can change costs only the link, which they could then point at a program of their own.
LINKING="yes"
if there "$SYSTEM_LINK"; then
  if [ ! -L "$SYSTEM_LINK" ] || [ "$(readlink "$SYSTEM_LINK")" != "$SYSTEM_TOOL" ]; then
    refuse "$SYSTEM_LINK is something else, not a link to Relocker's service. Move it first."
  fi
fi
LINK_PROBLEM="$(loose_path "$SYSTEM_COMMANDS")"
if [ -n "$LINK_PROBLEM" ]; then LINKING=""; fi

KEPT=""
CURRENT_APP=""
CHANGING=""
STAGED=""
# Where the build now in place came from, so that undoing sends it back there.
PLACED_FROM=""
PLACED_PLIST=""
PLACED_LINK=""
# Runs however the script ends. If it ends part of the way, the old install goes back.
finish() {
  local status=$? back="yes"
  trap - EXIT INT TERM HUP
  if [ -n "$CHANGING" ]; then
    echo "That didn't finish. Putting back what was there before." >&2
    stop_service || true
    if [ -n "$PLACED_LINK" ]; then sudo rm -f "$SYSTEM_LINK" || back=""; fi
    if [ -n "$PLACED_PLIST" ]; then sudo rm -f "$SYSTEM_PLIST" || back=""; fi
    if there "$SYSTEM_STAGE/old.plist"; then sudo mv -f "$SYSTEM_STAGE/old.plist" "$SYSTEM_PLIST" || back=""; fi
    if [ -n "$PLACED_FROM" ] && there "$SYSTEM_APP"; then sudo mv "$SYSTEM_APP" "$PLACED_FROM" || back=""; fi
    if there "$REPLACING/$APP_NAME"; then
      if there "$SYSTEM_APP"; then back=""; else sudo mv "$REPLACING/$APP_NAME" "$SYSTEM_APP" || back=""; fi
    fi
    sudo rmdir "$REPLACING" 2>/dev/null || true
    if [ -n "$KEPT" ] && [ -d "$KEPT" ]; then put_back "$KEPT" || back=""; fi
    if [ -z "$back" ]; then
      echo "Some of it couldn't be put back. Nothing was deleted: look in $SYSTEM_HOME and $REPLACED." >&2
      STAGED=""
    elif there "$SYSTEM_PLIST" && there "$SYSTEM_APP"; then
      report_return "$SYSTEM_PLIST" "$SYSTEM_TOOL"
    elif there "$USER_PLIST" && [ -n "$CURRENT_APP" ]; then
      report_return "$USER_PLIST" "$(program_in "$CURRENT_APP")"
    fi
    [ "$status" -ne 0 ] || status=1
  fi
  if [ -n "$STAGED" ]; then
    sudo rm -rf "${SYSTEM_STAGE:?}" || true
    sudo rmdir "$SYSTEM_HOME" 2>/dev/null || true
  fi
  exit "$status"
}
report_return() {
  if start_service "$1" "$2"; then
    echo "The install you had is back and running, locked." >&2
  else
    echo "The install you had is back, but it didn't start. It starts when you next log in." >&2
  fi
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

# An empty folder of root's, for what is about to be installed.
make_stage() {
  echo "Your admin password is for the files that root will own."
  sudo install -d -o root -g wheel -m 755 "$SYSTEM_HOME"
  STAGED="yes"
  sudo rm -rf "${SYSTEM_STAGE:?}"
  sudo install -d -o root -g wheel -m 755 "$SYSTEM_STAGE"
  if there "$REPLACING/$APP_NAME"; then
    echo "An earlier install was cut short. The build it was replacing is kept."
    if there "$SYSTEM_APP"; then retire_replaced; else sudo mv "$REPLACING/$APP_NAME" "$SYSTEM_APP"; sudo rmdir "$REPLACING"; fi
  fi
}

# Takes the installed build out of its place, and puts the one at a path given into it.
#   change_builds <path of the new one> <where to send it if this is undone>
change_builds() {
  if there "$SYSTEM_APP"; then
    sudo install -d -o root -g wheel -m 755 "$REPLACING"
    sudo mv "$SYSTEM_APP" "$REPLACING/$APP_NAME"
  fi
  PLACED_FROM="$2"
  sudo mv "$1" "$SYSTEM_APP"
}

# The build that was replaced becomes the one --restore puts back. The one before it goes.
retire_replaced() {
  there "$REPLACING/$APP_NAME" || return 0
  sudo rm -rf "${PREVIOUS:?}"
  sudo mv "$REPLACING" "$PREVIOUS"
}

# Writes the launch file a program asks for into the stage, as root's, and checks that copy.
stage_launch_file() {
  local problem
  "$1" service launch-file --program "$SYSTEM_TOOL" | sudo tee "$SYSTEM_STAGE/launch.plist" >/dev/null
  sudo chown root:wheel "$SYSTEM_STAGE/launch.plist"
  sudo chmod 644 "$SYSTEM_STAGE/launch.plist"
  problem="$(not_the_launch_file_wanted "$SYSTEM_STAGE/launch.plist" "$SYSTEM_TOOL" "$LOGS/service.log"; loose_path "$SYSTEM_STAGE/launch.plist")"
  if [ -n "$problem" ]; then refuse "The new launch file isn't right, so nothing was installed:" "$problem"; fi
}

if [ "$MODE" = "remove" ]; then
  if ! there "$SYSTEM_HOME" && ! there "$SYSTEM_PLIST" && ! there "$SYSTEM_LINK"; then
    echo "Relocker's service isn't installed system-wide, so there is nothing to remove."
    exit 0
  fi
  stop_or_refuse
  echo "Your admin password removes the files root owns."
  sudo rm -f "$SYSTEM_PLIST"
  if there "$SYSTEM_LINK"; then sudo rm -f "$SYSTEM_LINK"; fi
  for place in "$SYSTEM_APP" "$PREVIOUS" "$REPLACING" "$SYSTEM_STAGE"; do
    if there "$place"; then sudo rm -rf "${place:?}"; fi
  done
  if there "$SYSTEM_HOME"; then sudo rmdir "$SYSTEM_HOME" || echo "Something else is in $SYSTEM_HOME, so it was left there."; fi
  echo "Removed the system-wide install. The service has stopped, which ended any lease."
  echo "Your keys and state are still in: $STATE, and its secrets in your team's keychain group."
  echo "Any build your team signs with the same bundle ID opens them."
  exit 0
fi

if [ "$MODE" = "restore" ]; then
  if ! there "$PREVIOUS/$APP_NAME"; then refuse "No earlier build is kept in $PREVIOUS."; fi
  mkdir -p -m 700 "$LOGS"
  make_stage
  stage_launch_file "$(program_in "$PREVIOUS/$APP_NAME")"
  stop_or_refuse
  if there "$SYSTEM_PLIST"; then sudo cp -p "$SYSTEM_PLIST" "$SYSTEM_STAGE/old.plist"; fi
  CHANGING="yes"
  change_builds "$PREVIOUS/$APP_NAME" "$PREVIOUS/$APP_NAME"
  PLACED_PLIST="yes"
  sudo mv -f "$SYSTEM_STAGE/launch.plist" "$SYSTEM_PLIST"
  if ! start_service "$SYSTEM_PLIST" "$SYSTEM_TOOL"; then
    echo "The earlier build didn't start, or didn't answer. Its log is $LOGS/service.log" >&2
    exit 1
  fi
  CHANGING=""
  retire_replaced
  echo "The earlier build is back, running and locked. The one it replaced is kept in its place, in $PREVIOUS."
  echo "It opens the same setup: your keys are as they were."
  exit 0
fi

if [ -z "$BUNDLE_ID" ] || [ ${#SIGNING[@]} -lt 6 ]; then
  echo "Full mode needs your signing identity, profile and bundle ID:" >&2
  echo "  scripts/install.sh --system --identity <identity> --profile <file.provisionprofile> --bundle-id <id> [--keychain <file>]" >&2
  echo "apps/service/README.md says where each comes from, under Installing." >&2
  exit 64
fi
PROFILE=""
for ((i = 0; i < ${#SIGNING[@]}; i++)); do
  if [ "${SIGNING[$i]}" = "--profile" ]; then PROFILE="${SIGNING[$((i + 1))]}"; fi
done
TEAM="$(security cms -D -i "$PROFILE" 2>/dev/null | plutil -extract TeamIdentifier.0 raw -o - - 2>/dev/null || true)"
if [[ ! "$TEAM" =~ ^[A-Z0-9]{10}$ ]]; then refuse "${PROFILE:-The profile} isn't a provisioning profile that names a team."; fi

# The install in your home folder, if there is one, moves aside. It must be the service's too.
find_user_install
# What happens to an existing setup. A Full mode setup keeps its keys. A Limited mode setup can't
# be opened by a build signed by your team: its secret is in the login keychain, readable only by
# the build that made it. Moving to Full mode means setting up again with new keys.
SETUP="none"
if is_set_up; then
  if ! plutil -convert xml1 -o /dev/null "$STATE/unlock.json" >/dev/null 2>&1; then refuse "$STATE/unlock.json is damaged, so which mode the service was set up in can't be told."; fi
  if [ "$(plist_value "$STATE/unlock.json" storage)" = "team-keychain" ]; then SETUP="full"; else SETUP="limited"; fi
fi

echo "Building and signing with your team. macOS asks for the signing keychain's password: choose Allow, never Always Allow."
scripts/assemble.sh "${SIGNING[@]}" || refuse "The signed build failed, so nothing was installed."
NEW=".build/app/$APP_NAME"
PROBLEM="$(not_the_service "$NEW" "$BUNDLE_ID" "$(id -u)"; signature_problems "$NEW" "$BUNDLE_ID" "$TEAM")"
if [ -n "$PROBLEM" ]; then refuse "The build isn't right, so it wasn't installed:" "$PROBLEM"; fi
NEW_BUILD="$(build_of "$NEW")"

cat <<TEXT

This installs Relocker's service for Full mode:
  - the app in $SYSTEM_APP and the launch file
    $SYSTEM_PLIST, owned by root. Changing them needs your admin password;
  - signed by your team ($TEAM), so its secrets go in your team's keychain group, which only apps
    your team signs can read, and an update keeps your keys.
TEXT
if [ -n "$LINKING" ]; then
  echo "  - the command at $SYSTEM_LINK, a link into the app."
else
  echo "  - no command in $SYSTEM_COMMANDS, because $LINK_PROBLEM. Run the program by its full path."
fi
if there "$SYSTEM_APP"; then echo "  - the build installed now is kept in $PREVIOUS, for --system --restore."; fi
if [ -n "$CURRENT_APP" ]; then
  echo "  - the Limited mode install in your home folder is stopped and moved to $REPLACED."
fi
case "$SETUP" in
  full) echo "  - the service's current setup is a Full mode one: its keys stay." ;;
  limited)
    cat <<TEXT
  - the current setup is a Limited mode one, which this build can't open. It moves aside with
    its build, not deleted, and you set up again: new SSH keys and approval keys. Put the new
    public keys on your servers and GitHub, remove the old ones there, and enroll your iPhone
    again. To go back: scripts/install.sh --system --remove, then scripts/install.sh --restore.
TEXT
    ;;
esac
echo
read -r -p "Install for Full mode? Type yes: " ANSWER
if [ "$ANSWER" != "yes" ]; then echo "Nothing was installed."; exit 1; fi
if [ "$SETUP" = "limited" ]; then
  read -r -p "Your Limited mode keys stop working until you restore them. Type new keys: " ANSWER
  if [ "$ANSWER" != "new keys" ]; then echo "Nothing was installed."; exit 1; fi
fi

mkdir -p -m 700 "$LOGS"
chmod 700 "$LOGS"
make_stage
sudo ditto --noacl --noqtn "$NEW" "$SYSTEM_STAGE/$APP_NAME"
sudo chown -R root:wheel "$SYSTEM_STAGE/$APP_NAME"
sudo chmod -R u+rwX,go+rX,go-w "$SYSTEM_STAGE/$APP_NAME"
# From here on only root can change the copy, so what is checked now is what gets installed.
PROBLEM="$(
  not_the_service "$SYSTEM_STAGE/$APP_NAME" "$BUNDLE_ID" 0
  signature_problems "$SYSTEM_STAGE/$APP_NAME" "$BUNDLE_ID" "$TEAM"
  loose_path "$(program_in "$SYSTEM_STAGE/$APP_NAME")"
  loose_inside "$SYSTEM_STAGE/$APP_NAME"
  cmp -s "$PROFILE" "$SYSTEM_STAGE/$APP_NAME/Contents/embedded.provisionprofile" || echo "the provisioning profile inside isn't the one you gave"
  [ "$(build_of "$SYSTEM_STAGE/$APP_NAME")" = "$NEW_BUILD" ] || echo "it isn't the build that was just signed"
)"
if [ -n "$PROBLEM" ]; then refuse "The copy made for root isn't right, so it wasn't installed:" "$PROBLEM"; fi
stage_launch_file "$(program_in "$SYSTEM_STAGE/$APP_NAME")"

stop_or_refuse
if there "$SYSTEM_PLIST"; then sudo cp -p "$SYSTEM_PLIST" "$SYSTEM_STAGE/old.plist"; fi
CHANGING="yes"
if [ -n "$CURRENT_APP" ] || [ "$SETUP" = "limited" ] || there "$USER_PLIST"; then
  if [ "$SETUP" = "limited" ]; then keep_user_install state; else keep_user_install; fi
fi
change_builds "$SYSTEM_STAGE/$APP_NAME" "$SYSTEM_STAGE/refused"
PLACED_PLIST="yes"
sudo mv -f "$SYSTEM_STAGE/launch.plist" "$SYSTEM_PLIST"
if [ -n "$LINKING" ] && ! there "$SYSTEM_LINK"; then
  if ! there "$SYSTEM_COMMANDS"; then sudo install -d -o root -g wheel -m 755 "$SYSTEM_COMMANDS"; fi
  PLACED_LINK="yes"
  sudo ln -s "$SYSTEM_TOOL" "$SYSTEM_LINK"
fi
# Everything again where it now is, before the service starts.
PROBLEM="$(
  signature_problems "$SYSTEM_APP" "$BUNDLE_ID" "$TEAM"
  loose_path "$SYSTEM_TOOL"
  loose_path "$SYSTEM_PLIST"
  not_the_launch_file_wanted "$SYSTEM_PLIST" "$SYSTEM_TOOL" "$LOGS/service.log"
)"
if [ -n "$PROBLEM" ]; then
  echo "What was installed isn't right:" >&2
  echo "$PROBLEM" >&2
  exit 1
fi
if ! start_service "$SYSTEM_PLIST" "$SYSTEM_TOOL"; then
  echo "The new service didn't start, or didn't answer. Its log is $LOGS/service.log" >&2
  exit 1
fi
CHANGING=""
retire_replaced

COMMAND="$SYSTEM_LINK"
if [ -z "$LINKING" ]; then COMMAND="\"$SYSTEM_TOOL\""; fi
cat <<TEXT

Installed, running and locked. macOS will start it when you log in.
It isn't in Full mode yet: that is proven only once it has used your team's keychain group.

Next, yourself, in your own terminal:
TEXT
case "$SETUP" in
  full) echo "  $COMMAND unlock     asks for your Mac password; your keys are as they were" ;;
  *)
    echo "  $COMMAND setup      once: makes the service's key and approval keys in your team's keychain group"
    echo "  $COMMAND unlock     asks for your Mac password"
    ;;
esac
cat <<TEXT
  $COMMAND doctor     says "The service runs in Full mode", or what is still missing

Its log is $LOGS/service.log
TEXT
if [ -n "$KEPT" ]; then
  echo "The Limited mode install you had is in: $KEPT"
  echo "Once the new keys work everywhere, delete that folder yourself. Its keys are then gone for good."
fi
