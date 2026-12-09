# ntu-globalconnect: A simpler GlobalProtect alternative for NTU

I got tired of repeatedly authenticating through Microsoft MFA every time the NTU VPN disconnected. Picking up my phone, entering the authenticator code, signing in, and reconnecting became a frustrating routine.

So I built NTU GlobalConnect: a one-click alternative to GlobalProtect that automates Microsoft sign-in, MFA and VPN connection, with automatic reconnection. Less authentication fatigue, fewer interruptions, and no more reaching for my phone every time the VPN drops.

## Platforms

One-click NTU student VPN: Microsoft sign-in, password and the 6-digit authenticator code are handled
automatically. No GlobalProtect app, no phone.

![How a connect works](docs/flow.svg)

| Platform | Status | Folder |
|---|---|---|
| macOS (Apple silicon) | Working: CLI + menu bar app | [`macos/`](macos/) — setup and usage in [macos/README.md](macos/README.md) |
| Ubuntu / Linux | Written, not yet tested on real Ubuntu: CLI + tray app | [`linux/`](linux/) — setup, usage and test checklist in [linux/README.md](linux/README.md) |
| Windows 10/11 | Tested on Windows 11 (auto-reconnect and reboot not verified yet): CLI + tray app | [`windows/`](windows/) — setup and usage in [windows/README.md](windows/README.md) |

## Layout

```
macos/     ntu-vpn.sh (setup | harden | on | off | status | log) and menubar/ (menu bar app)
linux/     ntu-vpn.sh (same commands) and tray/ (Ubuntu top-bar app)
windows/   ntu-vpn.cmd (same commands; OpenConnect + elevated helper) and tray.py (tray app)
docs/      diagrams and the Windows porting guide (shared)
```

No secrets live in this repo: credentials stay in the OS keychain/credential store, session state in a
per-user folder outside the repo.

## Maintainers

Siddhant Dutta (siddhant010@e.ntu.edu.sg) (Mac and Linux)

Soumick Sarker (soumick001@e.ntu.edu.sg) (Windows)
