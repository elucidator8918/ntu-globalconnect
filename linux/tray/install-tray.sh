#!/usr/bin/env bash
# Installs the tray app into ~/.config/autostart (no sudo).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
tray="$here/ntu-vpn-tray.py"
dest_dir="${XDG_CONFIG_HOME:-$HOME/.config}/autostart"
dest="$dest_dir/ntu-vpn-tray.desktop"
case "$tray" in *[[:space:]\"\'\\\`\$%\|\&]*)
  echo "Path contains characters unsafe for a .desktop Exec line: $tray" >&2; exit 1;; esac
if ! /usr/bin/python3 -c 'import gi; gi.require_version("Gtk","3.0"); gi.require_version("AyatanaAppIndicator3","0.1"); from gi.repository import Gtk, AyatanaAppIndicator3' 2>/dev/null; then
  echo "Missing packages. Run:" >&2
  echo "  sudo apt install python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1 libnotify-bin gnome-shell-extension-appindicator" >&2
  exit 1
fi
chmod +x "$tray"
mkdir -p "$dest_dir"
sed "s|@TRAY_PATH@|$tray|" "$here/ntu-vpn-tray.desktop" > "$dest.tmp"
mv "$dest.tmp" "$dest"
echo "Installed $dest"
if [[ "${1:-}" != "--no-start" ]]; then
  setsid /usr/bin/python3 "$tray" >/dev/null 2>&1 < /dev/null &
  echo "Tray started."
fi
