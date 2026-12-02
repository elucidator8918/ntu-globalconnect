# auto-login — NTU VPN, hands-free

## Use
- Menu bar shield icon (`menubar/NTU VPN.app`, starts at login):
  Connect / Cancel / Disconnect, Show Log, and Terminal / VS Code shortcuts for
  lab-1 (10.0.0.1) and lab-2 (10.0.0.2).
- Terminal: `./ntu-vpn.sh on | off | status | log`

## Files
- `ntu-vpn.sh` — the VPN script (gpclient + headless browser login; credentials in Keychain).
- `./ntu-vpn.sh harden` — installs a root-owned copy of gpclient and a pinned sudo rule.
  **Re-run after every GP Connect update** (otherwise connecting shows "Setup needed").
- `menubar/applet.js` — menu bar app source. Rebuild:
  `cd menubar && osacompile -l JavaScript -o "NTU VPN.app" applet.js && codesign --force -s - "NTU VPN.app"`
  (then make sure Info.plist still has `LSUIElement = true`).
- State lives in `~/.ntu-vpn/` (log, browser cookies, Python venv).

## Still open (optional)
- Add passphrases to SSH keys (stored in Keychain, so no prompts):
  `ssh-keygen -p -f ~/.ssh/id_ed25519 && ssh-add --apple-use-keychain ~/.ssh/id_ed25519`
  (same for `~/.ssh/id_rsa`, or delete it if unused).
- Update Command Line Tools when there's disk space (fixes brew build errors and swiftc).
- Consider changing your NTU password (it was briefly visible in process lists before the fixes).
