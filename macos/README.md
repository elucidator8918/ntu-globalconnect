# auto-ntu-login — macOS

Connect to the NTU student VPN on a Mac with one click: no GlobalProtect app, no phone, no typing codes.
A menu bar shield shows whether you're connected and has shortcuts to the lab servers.

![How a connect works](../docs/flow.svg)

## How it works

NTU's VPN (GlobalProtect, `vpngate-student.ntu.edu.sg`) signs you in through Microsoft with
**email + password + a 6-digit authenticator code**. This project does each of those steps for you:

| Step | What does it | Notes |
|---|---|---|
| VPN client | [`gpclient`](https://github.com/yuezk/GlobalProtect-openconnect) (open-source GlobalProtect client) | Run in "manual browser" mode: it prints a login URL and waits for the result. |
| Login page | Headless Chromium driven by Playwright | Fills email and password, picks "use a verification code" instead of phone approval, ticks "stay signed in". |
| 6-digit code | `oathtool` | Generates the same code your Authenticator app would, from the saved secret key. |
| Secrets | macOS Keychain (service `ntu-vpn`) | Email, password and authenticator secret. Never stored in files, logs or process arguments. |
| Hand-back | A named pipe | The browser catches the `globalprotectcallback:` URL and passes it to gpclient, which brings the tunnel up. |
| Admin rights | A narrow sudo rule | Only a root-owned copy of gpclient, pinned by checksum, with the exact connect/disconnect arguments, runs without a password. |

## How the authenticator code works on the Mac

Microsoft's authenticator codes are standard **TOTP** codes: a secret key plus the current time gives a new
6-digit code every 30 seconds. Any app that knows the secret produces the same codes as Microsoft Authenticator.
So instead of a phone, the Mac holds the secret:

1. **Get the secret key from Microsoft.** Sign in at <https://mysignins.microsoft.com/security-info> →
   **Add sign-in method** → **Authenticator app** → **I want to use a different authenticator app** → **Next** →
   **Can't scan image?** Microsoft shows a **Secret key** (letters and digits). Copy it.
   Keep that page open; you'll need it in step 3.
2. **Save it in the Keychain.** `./ntu-vpn.sh setup` asks for it (hidden input) and stores it with `security`
   under service `ntu-vpn`, account `totp`. The key is sent to `security` on stdin, so it never appears in `ps`.
3. **Prove it works.** Setup prints the current 6-digit code. Type it into the Microsoft page from step 1 and
   finish. Microsoft now accepts codes from the Mac.
4. **At every login**, the script reads the secret from the Keychain and pipes it to `oathtool --totp -b -`,
   which prints the current code. The browser types it into Microsoft's "Enter code" box.

To check a code by hand at any time:

```sh
security find-generic-password -s ntu-vpn -a totp -w | oathtool --totp -b -
```

> The secret key is as powerful as your phone's authenticator. It lives only in your login Keychain,
> which is locked when you're logged out. Don't paste it anywhere else.

## Setup (once)

![Setup steps](../docs/setup.svg)

Requirements: Apple silicon Mac, macOS 13+, [Homebrew](https://brew.sh), Python 3.

```sh
git clone https://github.com/<you>/auto-ntu-login.git ~/auto-login
cd ~/auto-login/macos
./ntu-vpn.sh setup
```

`setup` will:

1. Install GP Connect (provides `gpclient`) and `oath-toolkit` with Homebrew.
2. Create a Python environment in `~/.ntu-vpn/venv` with Playwright and Chromium.
3. Ask for your NTU email, password (macOS `security` prompts twice) and the authenticator secret (see above),
   then print a test code.
4. Run `harden`: copy gpclient to `/usr/local/libexec/ntu-vpn/` (owned by root) and install the sudo rule in
   `/etc/sudoers.d/ntu-vpn`. This asks for your Mac admin password.

Then build the menu bar app, install it in `/Applications`, add it to Login Items and start it:

```sh
menubar/install-app.sh
```

Re-run it after editing `applet.js`. Once installed you can reopen the app any time from Spotlight
(⌘Space → "NTU VPN"), Launchpad or Finder → Applications.

> The menu app calls `~/auto-login/macos/ntu-vpn.sh`. If you clone somewhere else, change `SCRIPT` at the top of
> `menubar/applet.js` and rebuild.

## Daily use

**Menu bar** (the shield icon):

| Icon | Meaning | Menu |
|---|---|---|
| Shield with a slash | Not connected | **Connect** |
| Half-filled shield + "…" | Connecting (about 15 s) | **Cancel** |
| Half-filled shield + "…" | Reconnecting (tunnel dropped, client retrying) | **Disconnect** |
| Filled lock-shield + "NTU" | Connected | time connected, **Disconnect** |

Every state also has **Show Log**, server shortcuts (from `~/.ntu-vpn/servers.json`, opened in Terminal or VS Code,
enabled while connected) and **Quit**. A failed connect shows **Last connect failed — Show Log** and a notification.

**Auto-reconnect:** NTU ends every VPN session after **5 hours** (and after about 60 minutes idle); the gateway
doesn't allow extending it. As long as the menu app is running, it reconnects by itself, usually within about
15 seconds, and posts a notification. It only does this while you *want* the VPN: `on`/**Connect** creates
`~/.ntu-vpn/want-up`, and `off`/**Disconnect** deletes it, so a disconnect you asked for is never undone.
Failed reconnects back off (retry after 30 s, then 2 min) and pause after 3 failures in a row, so wrong
credentials can't hammer Microsoft's login; click **Connect** to try again.

**Flaky Wi-Fi:** when the connection drops, the VPN client often keeps running and retries internally, so it
used to look "Connected" while nothing got through. Status now watches the client's own transport state: if
the tunnel has been down for 15 s or more it shows **Reconnecting…** (with how long it's been down). If it is
still stuck after 2.5 minutes, the app restarts the connection itself. If Wi-Fi is fully gone, connect attempts
fail with "No network" and the app keeps retrying every 15 s until it's back; these never count toward the
3-failure pause, because no login was attempted.

**Server shortcuts** are optional. Create `~/.ntu-vpn/servers.json` (it stays out of the repo):

```json
[{"name": "lab-1", "host": "10.0.0.5", "user": "me"}]
```

**Terminal:**

```sh
./ntu-vpn.sh on       # connect (returns when the tunnel is up)
./ntu-vpn.sh off      # disconnect, or cancel a connect in progress
./ntu-vpn.sh status   # Connected. / Connecting. or Reconnecting. / Not connected.  (exit 0 / 2 / 1)
./ntu-vpn.sh log      # last 40 log lines
HEADFUL=1 ./ntu-vpn.sh on   # show the browser to watch the login
```

## Maintenance

- **After a GP Connect update** (Homebrew or its own updater), run `./ntu-vpn.sh harden` again. Until you do,
  the checksum pin doesn't match and connecting fails with "Setup needed".
- **Changed your NTU password or authenticator?** Run `./ntu-vpn.sh setup --reset`.
- **Login stuck?** Run `./ntu-vpn.sh log`. A screenshot of the last page is saved as `~/.ntu-vpn/login-failed.png`.
- **Icon missing from the menu bar?** On a full menu bar macOS hides extra icons. Remove one, or check
  System Settings → Menu Bar.

## Files

```
ntu-vpn.sh          setup | harden | on | off | status | log
menubar/applet.js   menu bar app (JavaScript for Automation)
menubar/install-app.sh  builds it into /Applications/NTU VPN.app + Login Items
../docs/            diagrams (shared with the Windows version)
~/.ntu-vpn/         log, Microsoft cookies (browser-state.json), Python venv — never commit this
```

## Security notes

- No secrets are in this repo. Everything sensitive is in the Keychain or `~/.ntu-vpn/` (mode 700).
- The passwordless sudo rule only allows a root-owned gpclient matching a pinned SHA-256, with fixed arguments.
- Only one connect can run at a time (a lock in `~/.ntu-vpn/run.lock`).
- Auto-reconnect pauses after 3 failed tries in a row, so a wrong password can't trigger an account lockout.
- Connection status comes from gpclient's own lock file (`/var/run/gpclient.lock`), not from the log.
