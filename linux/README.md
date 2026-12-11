# auto-ntu-login — Ubuntu (Linux)

Connect to the NTU student VPN on Ubuntu with one click: no GlobalProtect app, no phone, no typing codes.
A tray icon shows whether you're connected and has shortcuts to your servers.

> **Untested on real Ubuntu so far.** This port has only been checked statically (`bash -n`, `py_compile`,
> helper functions run on fake inputs). Go through the [test checklist](#untested-on-real-ubuntu-yet--test-checklist)
> before you rely on it.

Supported: Ubuntu 22.04 / 24.04, GNOME, x86_64 or arm64.

## How it works

| Step | What does it | Notes |
|---|---|---|
| VPN client | [`gpclient`](https://github.com/yuezk/GlobalProtect-openconnect) from the `ppa:yuezk/globalprotect-openconnect` PPA (`/usr/bin/gpclient`) | Run in "manual browser" mode: it prints a login URL and waits for the result. |
| Login page | Headless Chromium driven by Playwright | Fills email and password, picks "use a verification code", ticks "stay signed in". |
| 6-digit code | `oathtool` | Generates the same code your Authenticator app would, from the saved secret key. |
| Secrets | GNOME keyring via libsecret (`secret-tool`, `service=ntu-vpn`, `account=email/password/totp`) | Never stored in files, logs, environment variables or process arguments. |
| Hand-back | A named pipe | The browser catches the `globalprotectcallback:` URL and passes it to gpclient. |
| Admin rights | A narrow sudo rule | Only the root-owned `/usr/bin/gpclient`, pinned by SHA-256, with the exact connect/disconnect arguments. |

## Requirements

- Ubuntu 22.04 or 24.04 with a GNOME desktop session (the keyring must be unlocked: log in graphically).
- An account that can use `sudo` (setup and `harden` only).
- Python 3.10+ (stock on both releases).

`setup` installs the rest: `globalprotect-openconnect` (adds the PPA if needed), `oathtool`, `libsecret-tools`,
`python3-venv`, and Playwright's Chromium with its system libraries.

## The authenticator secret

Microsoft's authenticator codes are standard **TOTP** codes: a secret key plus the current time gives a new
6-digit code every 30 seconds. So instead of a phone, your Ubuntu login keyring holds the secret:

1. **Get the secret key from Microsoft.** Sign in at <https://mysignins.microsoft.com/security-info> →
   **Add sign-in method** → **Authenticator app** → **I want to use a different authenticator app** → **Next** →
   **Can't scan image?** Microsoft shows a **Secret key**. Copy it. Keep that page open for step 3.
2. **Save it in the keyring.** `./ntu-vpn.sh setup` asks for it (hidden input) and stores it with
   `secret-tool store` under `service=ntu-vpn account=totp`. The key is sent on stdin, so it never appears in `ps`.
3. **Prove it works.** Setup prints the current 6-digit code. Type it into the Microsoft page from step 1 and
   finish.
4. **At every login**, the script reads the secret from the keyring and pipes it to `oathtool --totp -b -`.

To check a code by hand:

```sh
secret-tool lookup service ntu-vpn account totp | oathtool --totp -b -
```

> The secret key is as powerful as your phone's authenticator. It lives only in your login keyring. Don't paste
> it anywhere else.

## Setup (once)

```sh
git clone <repo-url> ~/auto-login
cd ~/auto-login/linux
./ntu-vpn.sh setup
```

`setup` will:

1. Add the PPA if missing and `apt install` the packages above (asks for your sudo password).
2. Create `~/.ntu-vpn/venv` with Playwright, then `playwright install --with-deps chromium` (uses sudo for libraries).
3. Ask for your NTU email, password (twice) and authenticator secret, then print a test code.
4. Run `harden`: check that `/usr/bin/gpclient`, its parent folders and every library it loads are root-owned and
   not writable by others, then install `/etc/sudoers.d/ntu-vpn` (validated with `visudo`, mode 440).

### Tray icon

```sh
sudo apt install python3-gi gir1.2-gtk-3.0 gir1.2-ayatanaappindicator3-0.1 libnotify-bin gnome-shell-extension-appindicator
./tray/install-tray.sh          # adds ~/.config/autostart/ntu-vpn-tray.desktop and starts the tray
```

**GNOME note:** stock GNOME has no tray. Ubuntu ships the **Ubuntu AppIndicators** extension enabled; on other
GNOME setups enable it with `gnome-extensions enable ubuntu-appindicators@ubuntu.com` (log out and back in if
the icon doesn't appear). The "NTU" text label next to the icon is only drawn by some shells.

The install path must not contain spaces or shell-special characters (the `.desktop` file can't quote them).

## Daily use

**Tray** (shield icon): **Connect** → **Cancel** while connecting → **Disconnect** with time connected. Every state
has server shortcuts (enabled while connected), **Show Log** and **Quit**. A failed connect shows
**Last connect failed — Show Log** plus a notification; exit code 3 shows **Setup needed**.

**Terminal:**

| Command | Does | Output / exit code |
|---|---|---|
| `./ntu-vpn.sh on` | connect, returns when the tunnel is up | `Connected to NTU VPN.` 0 · `Already connected.`/`Already connecting.` 0 · `Run: … harden` 3 · no network 4 · failure 1 |
| `./ntu-vpn.sh off` | disconnect, or cancel a connect in progress | `Disconnected.` 0 |
| `./ntu-vpn.sh status` | current state | `Connected.` + `since=<epoch>` 0 · `Connecting.` / `Reconnecting.` + `down=<s>` 2 · `Not connected.` 1 |
| `./ntu-vpn.sh log` | last 40 log lines | 0 |
| `./ntu-vpn.sh setup [--reset]` | first-time setup; `--reset` re-asks credentials | 0 |
| `./ntu-vpn.sh harden` | re-pin the sudo rule | 0 |
| `HEADFUL=1 ./ntu-vpn.sh on` | show the browser to watch the login | |

**Auto-reconnect:** NTU ends every VPN session after **5 hours** (and after about 60 minutes idle); the gateway
doesn't allow extending it. As long as the tray app is running, it reconnects by itself, usually within about
15 seconds, and posts a notification. It only does this while you *want* the VPN: `on`/**Connect** creates
`~/.ntu-vpn/want-up`, and `off`/**Disconnect** deletes it, so a disconnect you asked for is never undone.
Failed reconnects back off (retry after 30 s, then 2 min) and pause after 3 failures in a row, so wrong
credentials can't hammer Microsoft's login; click **Connect** to try again.

**Flaky Wi-Fi:** when the connection drops, the VPN client often keeps running and retries internally, so it
used to look "Connected" while nothing got through. Status now watches the client's own transport state: if
the tunnel has been down for 15 s or more it shows **Reconnecting…** (with how long it's been down). If it is
still stuck after 2.5 minutes, the tray app restarts the connection itself. If Wi-Fi is fully gone, connect attempts
fail with "No network" and the tray app keeps retrying every 15 s until it's back; these never count toward the
3-failure pause, because no login was attempted.

**Server shortcuts** are optional. Create `~/.ntu-vpn/servers.json` (it stays out of the repo):

```json
[{"name": "lab-1", "host": "server.example.edu", "user": "your-username"}]
```

"Open in Terminal" runs `ssh user@host` in gnome-terminal; "Open in VS Code" opens
`vscode://vscode-remote/ssh-remote+<host>/home/<user>`. Entries with unusual characters are ignored.

## Maintenance

- **After a `globalprotect-openconnect` upgrade** (any `apt upgrade`), run `./ntu-vpn.sh harden` again. Until you
  do, `on` exits 3 with "Run: … harden" because the SHA-256 pin no longer matches.
- **Changed your NTU password or authenticator?** `./ntu-vpn.sh setup --reset`.
- **Login stuck?** `./ntu-vpn.sh log`; a screenshot of the last page is saved as `~/.ntu-vpn/login-failed.png`.
- **"No saved login" from an SSH session?** The keyring needs your desktop session's D-Bus; run from a desktop terminal.

## Files

```
ntu-vpn.sh                 setup | harden | on | off | status | log
tray/ntu-vpn-tray.py       tray app (PyGObject + AyatanaAppIndicator3)
tray/install-tray.sh       installs the autostart entry (no sudo)
tray/ntu-vpn-tray.desktop  autostart template
~/.ntu-vpn/                log, browser-state.json (Microsoft cookies), venv, servers.json — never commit this
```

## Security notes

- No secrets in this repo. Credentials are in the GNOME keyring; `~/.ntu-vpn/` is mode 700, cookies file 600.
- `secret-tool store` always reads the secret from stdin; the login step reads the keyring itself, so nothing secret
  is in argv or the environment that Chromium inherits.
- The sudo rule allows only `/usr/bin/gpclient` matching a pinned SHA-256, with fixed arguments. `harden` refuses if
  the binary, a parent folder or a loaded library is not root-owned or is group/other-writable.
- One connect at a time (`~/.ntu-vpn/run.lock`, with stale-lock takeover).
- Auto-reconnect pauses after 3 failed tries in a row, so a wrong password can't trigger an account lockout.
- Status comes from gpclient's lock file (`/var/run/gpclient.lock`) and a live pid, not from old log lines.

## Untested on real Ubuntu yet — test checklist

Run all of these on 22.04 and 24.04 (x86_64, and arm64 if you can):

- [ ] `setup` on a fresh machine: PPA added, packages installed, `playwright install --with-deps chromium` works
      (arm64 too), credentials saved (`secret-tool lookup service ntu-vpn account email` prints it), test code accepted.
- [ ] `harden` passes on a stock install (ldd library check) and `sudo -l` lists only gpclient connect/disconnect.
- [ ] gpclient prints `auth server started at:` in `--browser manual` mode and accepts `--cookie-cache`.
- [ ] `sudo gpclient connect` runs the tunnel itself (no gpservice/pkexec hand-off).
- [ ] gpclient writes `/var/run/gpclient.lock` with its pid when up.
- [ ] `status` with no VPN prints `Not connected.`, exit 1, no stray processes.
- [ ] `on`, then poll `status`: `Connecting.` (exit 2) until really up, then `Connected.` plus `since=`.
- [ ] a second `on` while connecting prints `Already connecting.` and starts no second client.
- [ ] auto-reconnect: with the tray running, `sudo -n /usr/bin/gpclient disconnect` (drops the tunnel but keeps `want-up`) → tray reconnects within ~15 s with a notification; `./ntu-vpn.sh off` → stays disconnected
- [ ] `off` while connecting cancels: no gpclient, sudo, Chromium, worker or `run.lock` left; `Not connected.`
- [ ] a real connect reaches an NTU-internal host you use (e.g. `nc -vz <host> 22`).
- [ ] `off` when connected takes about 1 s and the `tun` interface goes away (`ip link`).
- [ ] a wrong password or secret produces a visible failure, `login-failed.png`, the tray "Last connect failed"
      item and a notification.
- [ ] elevation: editing or replacing gpclient (or using other arguments) makes `sudo -n` refuse; `on` exits 3.
- [ ] secrets: during a connect, `ps -eo args` and `~/.ntu-vpn/vpn.log` contain no password, TOTP secret or code;
      `cat /proc/<chromium pid>/environ` has no secrets.
- [ ] the tray shows on GNOME, its state matches `status`, menu updates while open, Connect/Cancel/Disconnect,
      server shortcuts, Show Log and Quit work, a second tray instance exits, and it autostarts after a reboot.
- [ ] after a gpclient upgrade, connecting says "Setup needed" until `harden` is re-run.
