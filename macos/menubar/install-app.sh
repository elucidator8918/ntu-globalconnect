#!/bin/bash
# Build the menu bar app into /Applications (so Spotlight, Launchpad and Finder find it),
# add it to Login Items and (re)start it. Safe to re-run after editing applet.js.
set -euo pipefail
cd "$(dirname "$0")"
APP="/Applications/NTU VPN.app"
P="$APP/Contents/Info.plist"
pset() { /usr/libexec/PlistBuddy -c "Set :$1 $3" "$P" 2>/dev/null || /usr/libexec/PlistBuddy -c "Add :$1 $2 $3" "$P"; }

pkill -f "NTU VPN.app/Contents/MacOS" 2>/dev/null || true
rm -rf "$APP"
osacompile -l JavaScript -o "$APP" applet.js
pset LSUIElement bool true                       # menu bar only, no Dock icon
pset OSAAppletStayOpen bool true                 # keep running after the script's top level ends
pset CFBundleIdentifier string com.ntu-vpn.menubar  # keeps the saved menu bar position/visibility
codesign --force -s - "$APP" 2>/dev/null

osascript >/dev/null <<'OSA'
tell application "System Events"
  if exists login item "NTU VPN" then delete login item "NTU VPN"
  make login item at end with properties {path:"/Applications/NTU VPN.app", hidden:true}
end tell
OSA
open "$APP"
echo "Installed $APP (starts at login). Open it any time from Spotlight: NTU VPN"
