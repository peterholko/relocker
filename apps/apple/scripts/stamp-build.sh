#!/bin/sh
# Writes Config/RelockerBuild.plist: the commit this build is made from, whether the checkout had
# changes of its own, and the time. The apps show it, so the owner can tell which build is on a
# device. The schemes run this before every build, and XcodeGen before it makes the project, so
# the file is there. git ignores it. A copy without git gets the time alone.
cd "$(dirname "$0")/.." || exit 0
commit=$(git --no-optional-locks rev-parse HEAD 2>/dev/null | cut -c1-7)
changed=false
if [ -n "$commit" ] && [ -n "$(git --no-optional-locks -c core.fsmonitor=false status --porcelain --untracked-files=no 2>/dev/null)" ]; then
  changed=true
fi
cat >Config/RelockerBuild.plist.new <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Commit</key>
	<string>$commit</string>
	<key>Changed</key>
	<$changed/>
	<key>Built</key>
	<date>$(date -u +%Y-%m-%dT%H:%M:%SZ)</date>
</dict>
</plist>
PLIST
mv Config/RelockerBuild.plist.new Config/RelockerBuild.plist
