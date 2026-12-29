#!/bin/bash
# Installs Relocker's service for you alone: the app in ~/Applications, and a launch file so that
# macOS starts the service when you log in and starts it again if it stops. This is Limited mode.
# It asks for no admin password. It sets nothing up and unlocks nothing: `relocker setup` and
# `relocker unlock` are yours to run afterwards.
#
#   scripts/install.sh              install, after you confirm Limited mode's limits
#   scripts/install.sh --replace    install over a build that is already set up (see below)
#   scripts/install.sh --restore [<name>]
#                                   put back the install that was replaced or removed last, or the one
#                                   named. What is installed now is kept in its turn
#   scripts/install.sh --remove     stop the service, and take the app and the launch file away. If the
#                                   service is set up, its keys and state are kept with the build that
#                                   opens them, for --restore
#
#   scripts/install.sh --system --identity <identity> --profile <file> --bundle-id <id> [--keychain <file>] [--no-timestamp]
#                                   Full mode: builds and signs with your team (scripts/assemble.sh
#                                   checks the profile first), then installs the app in /Library/Relocker,
#                                   the launch file in /Library/LaunchAgents and the command in
#                                   /usr/local/bin, all owned by root. Asks for your admin password.
#                                   Run it again to update: the keys stay, because every build you sign
#                                   reads your team's keychain group.
#   scripts/install.sh --system --restore
#                                   put back the signed build that was installed before this one
#   scripts/install.sh --system --remove
#                                   stop the service and remove the system-wide install. Your keys,
#                                   state and keychain items stay.
#
# In Limited mode the service's key is tied to the exact build that sealed it. A new build can't
# open it, and the step that hands it over from the old build isn't built yet. So installing a
# new build over one that is set up means setting up again and making new keys: --replace says
# you know that. The old build and its state are kept together, in
# ~/Library/Application Support/Relocker/replaced, until you delete them.
#
# Nothing is stopped, moved or deleted before it has been identified as the service's. The vault's
# Mac app is called Relocker.app, and may be in ~/Applications too: it is never touched.
set -euo pipefail
cd "$(dirname "$0")/.."
# macOS's own tools, whatever else is on your PATH.
PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH
. scripts/install-common.sh

MODE="install"
SYSTEM=""
SIGNING=()
BUNDLE_ID=""
RESTORE=""
while [ $# -gt 0 ]; do
  case "$1" in
    --replace) MODE="replace"; shift ;;
    --remove) MODE="remove"; shift ;;
    --restore) MODE="restore"; shift; if [ $# -gt 0 ] && [[ "$1" != --* ]]; then RESTORE="$1"; shift; fi ;;
    --system) SYSTEM="yes"; shift ;;
    --identity|--profile|--keychain|--bundle-id)
      if [ $# -lt 2 ]; then echo "$1 needs a value." >&2; exit 64; fi
      if [ "$1" = "--bundle-id" ]; then BUNDLE_ID="$2"; fi
      SIGNING+=("$1" "$2"); shift 2 ;;
    --no-timestamp) SIGNING+=("$1"); shift ;;
    *) echo "Unknown option: $1" >&2; exit 64 ;;
  esac
done

if [ -n "$SYSTEM" ]; then
  exec scripts/install-system.sh "$MODE" "$BUNDLE_ID" ${SIGNING[@]+"${SIGNING[@]}"}
fi
if [ ${#SIGNING[@]} -gt 0 ]; then
  echo "Signing options go with --system: a Limited mode install is signed ad hoc." >&2
  exit 64
fi
if [ "$(id -u)" = 0 ]; then refuse "Run this as yourself, not as root: the service runs as you."; fi
if there "/Library/LaunchAgents/$LABEL.plist"; then
  refuse "Relocker is installed system-wide, in Full mode. Use scripts/install.sh --system (or --system --remove) instead."
fi

KEPT=""
STAGE=""
CHANGING=""
PLACED_APP=""
PLACED_PLIST=""
# Runs however the script ends. If it ends part of the way, everything goes back to where it was.
finish() {
  local status=$?
  trap - EXIT INT TERM HUP
  if [ -n "$CHANGING" ]; then
    echo "That didn't finish. Putting back what was there before." >&2
    stop_service || true
    if [ -n "$PLACED_PLIST" ]; then rm -f "$USER_PLIST"; fi
    if [ -n "$PLACED_APP" ]; then rm -rf "${USER_APP:?}"; fi
    rmdir "$STATE" 2>/dev/null || true
    if [ -n "$KEPT" ] && [ -d "$KEPT" ] && ! put_back "$KEPT"; then
      echo "Some of it couldn't be put back. Nothing was deleted: the rest is in $KEPT." >&2
    elif [ -f "$USER_PLIST" ] && [ -n "$CURRENT_APP" ]; then
      if start_service "$USER_PLIST" "$(program_in "$CURRENT_APP")"; then
        echo "The install you had is back and running, locked." >&2
      else
        echo "The install you had is back, but it didn't start. It starts when you next log in." >&2
      fi
    fi
    [ "$status" -ne 0 ] || status=1
  fi
  if [ -n "$STAGE" ]; then rm -rf "${STAGE:?}"; fi
  exit "$status"
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

find_user_install

if [ "$MODE" = "remove" ]; then
  if [ -z "$CURRENT_APP" ] && ! there "$USER_PLIST"; then
    echo "Relocker's service isn't installed for you alone, so there is nothing to remove."
    exit 0
  fi
  stop_or_refuse
  if [ -n "$CURRENT_APP" ] && is_set_up; then
    CHANGING="yes"
    keep_user_install state
    CHANGING=""
    echo "The service has stopped, which ended any lease, and it no longer starts when you log in."
    echo "Its keys and state are kept with the build that opens them, in: $KEPT"
    echo "scripts/install.sh --restore puts them back."
  else
    rm -f "$USER_PLIST"
    if [ -n "$CURRENT_APP" ]; then rm -rf "${CURRENT_APP:?}"; fi
    echo "Removed the app and the launch file. The service has stopped. It wasn't set up with a build installed here, so no keys were lost."
    if is_set_up; then echo "A setup whose build isn't installed is still in: $STATE"; fi
  fi
  exit 0
fi

if [ "$MODE" = "restore" ]; then
  CHOSEN=""
  if [ -n "$RESTORE" ]; then
    if [[ "$RESTORE" == */* ]] || [[ "$RESTORE" == .* ]]; then refuse "Name one of the folders in $REPLACED."; fi
    CHOSEN="$REPLACED/$RESTORE"
  else
    for folder in "$REPLACED"/*/; do
      if [ -d "${folder%/}/app" ]; then CHOSEN="${folder%/}"; fi
    done
    if [ -z "$CHOSEN" ]; then refuse "No replaced install is kept in $REPLACED."; fi
  fi
  PROBLEM="$(not_restorable "$CHOSEN")"
  if [ -n "$PROBLEM" ]; then refuse "$CHOSEN can't be put back: $PROBLEM."; fi
  RESTORED_APP="$(cat "$CHOSEN/app-path")"
  if [ -z "$CURRENT_APP" ] && is_set_up && there "$CHOSEN/state"; then
    echo "A setup whose build isn't installed is in $STATE. It is moved aside too, into $REPLACED."
  fi
  stop_or_refuse
  CHANGING="yes"
  # A kept build without a state goes with the one still in place: that is what an install cut
  # short by a power failure leaves.
  if [ -n "$CURRENT_APP" ] || there "$CHOSEN/state"; then keep_user_install state; else keep_user_install; fi
  put_back "$CHOSEN"
  PLACED_PLIST=""
  if ! start_service "$USER_PLIST" "$(program_in "$RESTORED_APP")"; then
    # Back to how it was before --restore: the chosen install is kept again, and the other returns.
    stop_service || true
    NOW="$KEPT" WAS="$CURRENT_APP"
    CURRENT_APP="$RESTORED_APP"
    keep_user_install state
    echo "The restored build didn't start. It is kept again, in $KEPT." >&2
    KEPT="$NOW" CURRENT_APP="$WAS"
    exit 1
  fi
  CHANGING=""
  echo "Restored $RESTORED_APP with the setup it had. The service is running, locked."
  if [ -d "$KEPT" ] && ! rmdir "$KEPT" 2>/dev/null; then echo "What was installed until now is kept in: $KEPT"; fi
  exit 0
fi

scripts/assemble.sh || refuse "The build failed, so nothing was installed. Building needs Xcode's toolchain (DEVELOPER_DIR, if Xcode isn't in /Applications)."
NEW=".build/app/$APP_NAME"
PROBLEM="$(not_the_service "$NEW" "$SERVICE_BUNDLE_ID" "$(id -u)"; signature_problems "$NEW" "$SERVICE_BUNDLE_ID")"
if [ -n "$PROBLEM" ]; then refuse "The build isn't right, so it wasn't installed:" "$PROBLEM"; fi
NEW_BUILD="$(build_of "$NEW")"

# Whether the setup on this Mac is one this build can't open. Then it moves aside with its build.
OUTGROWN=""
if is_set_up && { [ -z "$CURRENT_APP" ] || [ "$(build_of "$CURRENT_APP")" != "$NEW_BUILD" ]; }; then
  OUTGROWN="yes"
  if [ "$MODE" != "replace" ]; then
    refuse "Relocker is already set up${CURRENT_APP:+ with the build installed in $CURRENT_APP}." \
      "A new build can't open what that build sealed, and handing it over isn't built yet." \
      "Installing this build means running \`relocker setup\` again and making new keys." \
      "To go ahead anyway: scripts/install.sh --replace" \
      "To put back an install that was replaced, removed or cut short: scripts/install.sh --restore"
  fi
fi

cat <<TEXT

This installs Relocker's service in Limited mode: signed ad hoc, under your home folder.
Full mode needs a build signed by your developer team and a root-owned install.

Limited mode's limits:
  - Copied state can be attacked. A program running as you can copy Relocker's state and raise
    unlock prompts. It still has to get past a keychain dialog that names it and needs your login
    password, but approving two prompts, one of them unusual, loses.
  - Keys aren't tied to Relocker. Secure Enclave keys are bound to this Mac, not to Relocker.
    Their handles must never leak from memory, so keep the state folder out of every sandbox.
  - The app can be replaced by a program running as you, because it is under your home folder.
  - Updating means setting up again with new keys, until handing over between builds is built.
  - The file-based login keychain is being phased out by Apple, so Limited mode may stop
    working in a future macOS.

TEXT
if [ -n "$OUTGROWN" ]; then
  cat <<TEXT
The setup on this Mac belongs to another build. It isn't deleted: the build and its state move
together to $REPLACED, and scripts/install.sh --restore puts them back.
Until then its SSH keys, approval keys and iPhone enrollment don't work, and the new setup starts
with none. Put the new public keys on your servers and GitHub before you remove the old ones.

TEXT
fi
read -r -p "Install in Limited mode? Type yes: " ANSWER
if [ "$ANSWER" != "yes" ]; then echo "Nothing was installed."; exit 1; fi
if [ -n "$OUTGROWN" ]; then
  read -r -p "Your current keys stop working until you restore them. Type new keys: " ANSWER
  if [ "$ANSWER" != "new keys" ]; then echo "Nothing was installed."; exit 1; fi
fi

# The new install is made ready beside its place and checked there, while the old one still runs.
mkdir -p "$USER_APPS" "$USER_AGENTS" "$SUPPORT"
mkdir -p -m 700 "$LOGS"
chmod 700 "$LOGS"
STAGE="$USER_APPS/.relocker-service-installing"
rm -rf "${STAGE:?}"
mkdir -m 700 "$STAGE"
ditto "$NEW" "$STAGE/$APP_NAME"
PROBLEM="$(not_the_service "$STAGE/$APP_NAME" "$SERVICE_BUNDLE_ID" "$(id -u)"; signature_problems "$STAGE/$APP_NAME" "$SERVICE_BUNDLE_ID")"
if [ -z "$PROBLEM" ] && [ "$(build_of "$STAGE/$APP_NAME")" != "$NEW_BUILD" ]; then PROBLEM="it isn't the build that was just made"; fi
if [ -n "$PROBLEM" ]; then refuse "The copy of the build isn't right, so it wasn't installed:" "$PROBLEM"; fi
(umask 077 && "$(program_in "$STAGE/$APP_NAME")" service launch-file --program "$(program_in "$USER_APP")" > "$STAGE/launch.plist")
PROBLEM="$(not_the_launch_file_wanted "$STAGE/launch.plist" "$(program_in "$USER_APP")" "$LOGS/service.log")"
if [ -n "$PROBLEM" ]; then refuse "The new launch file isn't right, so nothing was installed: $PROBLEM."; fi

stop_or_refuse
CHANGING="yes"
if [ -n "$CURRENT_APP" ] || [ -n "$OUTGROWN" ] || there "$USER_PLIST"; then
  keep_user_install ${OUTGROWN:+state}
fi
PLACED_APP="yes"
mv "$STAGE/$APP_NAME" "$USER_APP"
PLACED_PLIST="yes"
mv "$STAGE/launch.plist" "$USER_PLIST"
if ! start_service "$USER_PLIST" "$(program_in "$USER_APP")"; then
  echo "The new service didn't start, or didn't answer. Its log is $LOGS/service.log" >&2
  exit 1
fi
CHANGING=""
# Only a build that holds a setup is worth keeping. One that held none is of no more use.
if [ -n "$KEPT" ] && [ -z "$OUTGROWN" ]; then rm -rf "${KEPT:?}"; fi

TOOL="$(program_in "$USER_APP")"
cat <<TEXT

Installed. The service is running, locked, and macOS will start it when you log in.
macOS may show a notice that a background item was added: that is this.

Run Relocker by its full path:
  $TOOL

To type just \`relocker\` in your own terminal, add this line to ~/.zshrc yourself:
  alias relocker="'$TOOL'"

Next, yourself, in your own terminal:
  "$TOOL" setup      once: makes the service's key and approval keys (no prompt)
  "$TOOL" unlock     asks for your Mac password
  "$TOOL" doctor     looks over this Mac and changes nothing

Its log is $LOGS/service.log
TEXT
if [ -n "$OUTGROWN" ]; then
  cat <<TEXT

The setup you had is in: $KEPT
  - scripts/install.sh --restore puts it back, with its build.
  - Once the new keys work everywhere, delete that folder yourself. Its keys are then gone for good.
  - Keep it out of every sandbox: \`relocker doctor\` checks that Claude Code's can't read it.
TEXT
fi
