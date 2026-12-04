# auto-ntu-login: Windows developer notes

For people changing the Windows port. To install and use it, see [README.md](README.md).

## Design decisions (answers to the porting guide's open questions)

- **VPN client: [OpenConnect](https://www.infradead.org/openconnect/) for Windows** (the official command-line
  build, which bundles the Wintun driver). The macOS `gpclient` has no Windows CLI: on Windows, yuezk's GP Connect
  is a commercial GUI only. gpclient is itself built on OpenConnect, so OpenConnect already works with NTU's
  gateway. OpenProtect (`opc`, a newer Rust GlobalProtect client with a gpclient-like CLI) was considered and
  not chosen, because it is a young project and it would run with admin rights. OpenConnect has no "manual
  browser" mode, so we do gpclient's part ourselves:
  1. ask the portal for its SAML request (the same `prelogin.esp` request gp-saml-gui sends),
  2. sign in to Microsoft in headless Chromium (the macOS `browser_login` logic),
  3. take `saml-username` + `prelogin-cookie` from the portal's answer (response headers, an HTML comment,
     or a `globalprotectcallback:` URL),
  4. run `openconnect --authenticate` **as the user** to log in to portal and gateway and get the gateway's
     session cookie. NTU's gateway (`GPGW-STUDENT`, same host as the portal) runs its own SAML sign-in and
     refuses the portal's cookie, so steps 1 to 3 run again for the gateway and
     `--usergroup=gateway:prelogin-cookie` logs in there. The second sign-in reuses Microsoft's session from the
     first, and never re-types a code it already used.

  Only the tunnel itself needs admin rights.
- **"Tunnel is up" signal:** the Wintun adapter `ntu-vpn` (created by `openconnect --interface=ntu-vpn`) exists,
  is up and has an IPv4 address, and `openconnect.exe` is running. The adapter exists only while openconnect
  runs and gets its address only once the server's configuration is applied. Nothing is read from logs.
  `since=` comes from `up.json`, which the worker writes when it first sees the tunnel up.
- **Elevation: two scheduled tasks, not a service.** `harden` installs a small C# helper, compiled on the PC by
  the .NET Framework's own `csc.exe`, into `C:\Program Files\auto-ntu-login\` together with a copy of the
  OpenConnect folder, and registers `\auto-ntu-login\Connect` and `\auto-ntu-login\Disconnect`. They run that
  helper as the user, with highest privileges and fixed arguments, and the user's account may start them without
  a UAC prompt. The helper takes the cookie over a named pipe that only that account can open. Simpler to secure
  than a service: no listening endpoint while disconnected, and nothing to keep running.
- **Tray: Python + pystray** (Pillow draws the icons). Python is already needed for Playwright.

## How it works

| Step | What does it | Notes |
|---|---|---|
| Login page | Headless Chromium driven by Playwright (`gp_login.py`) | Fills email and password, picks "use a verification code" instead of phone approval, ticks "stay signed in". |
| 6-digit code | `pyotp`, inside the same Python process | Same code the Authenticator app would show, from the saved secret key. |
| Secrets | Windows Credential Manager via `keyring` (service `ntu-vpn`, accounts `email`, `password`, `totp`) | Read inside Python. Never in files, logs, command lines or environment variables. |
| VPN auth | `openconnect --authenticate`, run as the user | SAML cookie in on stdin; gateway session cookie out on stdout. Prompts answered automatically. |
| Tunnel | `C:\Program Files\auto-ntu-login\openconnect\openconnect.exe`, started by the helper task | Admin-only copy, pinned by SHA-256. Cookie on stdin. Fixed arguments; the only variable part, the gateway host, must be `vpngate-student.ntu.edu.sg` or end in `.ntu.edu.sg`. |
| Hand-off | Named pipe `\\.\pipe\auto-ntu-login-<user SID>` | Replaces the macOS FIFO. When the worker ends (Disconnect, Cancel, crash), the helper sees the pipe close and stops openconnect with Ctrl+C, so it logs out and removes its routes and DNS. |

## Command contract

Same commands, outputs and exit codes as macOS (section 8 of the
[porting guide](../docs/windows-porting-guide.md)), run as `.\ntu-vpn.cmd <command>`:

| Command | Does | Output / exit code |
|---|---|---|
| `on` | connect, returns when the tunnel is up | `Connected to NTU VPN.` 0 · `Already connected.`/`Already connecting.` 0 · setup needed 3 · failure 1 |
| `off` | disconnect, or cancel a connect in progress | `Disconnected.` 0 |
| `status` | current state | `Connected.` + `since=<epoch>` 0 · `Connecting.` 2 · `Not connected.` 1 |
| `log` | last 40 log lines | 0 |
| `code` | current 6-digit authenticator code | 0 |
| `setkey` | replace only the saved authenticator key, then wait while it is entered on Microsoft's page | 0 |
| `setup [--reset]` | venv, credentials (`--reset` re-asks them), then `harden` and the tray prompt | 0 |
| `harden` | reinstall the protected copy and tasks (one UAC prompt) | 0 |
| `tray` / `tray-install` / `tray-uninstall` | start the tray / also at login (`HKCU\...\Run`, value `NTU VPN`) / not at login | 0 |

`on`/**Connect** creates `%LOCALAPPDATA%\ntu-vpn\want-up` and `off`/**Disconnect** deletes it. The tray
reconnects only while `want-up` exists, retrying after 0 s, 30 s and 2 min, and pauses after 3 failures in a row
or at once on exit code 3 ("Setup needed"): retrying credentials Microsoft refused only risks a lockout.

Optional settings:

- `%LOCALAPPDATA%\ntu-vpn\config.json`: `{"gateway": "<name>"}` picks a gateway when the portal offers several
  (by default the first is used).
- `NTU_VPN_OPENCONNECT_DIR`: the folder holding `openconnect.exe`, when it isn't in `C:\Program Files\OpenConnect`.
- `HEADFUL=1`: show the browser while it signs in.

## Differences from macOS

- `openconnect --authenticate` plus the elevated helper replace `gpclient --browser manual`. A named pipe replaces
  the FIFO.
- The headless browser does not disguise itself: the macOS script's `--disable-blink-features=AutomationControlled`
  flag and its user-agent rewrite (`HeadlessChrome` → `Chrome`) were left out on purpose.
- A wrong password or unknown email stops the login at once (Microsoft's error is detected), and the login gives
  up after Microsoft rejects 2 different codes. These exit with code 3, so the tray shows "Setup needed" and does
  not retry.
- After an OpenConnect update, connecting keeps working with the protected older copy (with a warning) instead of
  failing with "Setup needed"; macOS fails because its sudo rule pins the vendor binary.
- `setup` and `setkey` wait while the code is typed on Microsoft's enrollment page.

## Files

```
ntu-vpn.cmd                entry point (creates the venv on first setup)
ntu_vpn.py                 setup | harden | on | off | status | log | code | setkey | tray (+ the background worker)
gp_login.py                prelogin, Microsoft sign-in (Playwright), openconnect --authenticate
tray.py                    tray app (pystray); TrayModel holds the reconnect logic
harden.ps1                 admin step: protected copy, helper build, scheduled tasks
helper/ntu_vpn_helper.cs   the elevated helper (compiled on the PC by harden)
requirements.txt           Python packages
tests/                     developer tests (no Windows needed)
%LOCALAPPDATA%\ntu-vpn\    venv, vpn.log, harden.log, browser-state.json (Microsoft cookies), want-up, up.json,
                           run.lock, servers.json, config.json, login-failed.png: never commit this
C:\Program Files\auto-ntu-login\   helper, helper.ini (user SID, pin), openconnect\ (admin-only)
```

## Security model

- No secrets in this repo. Credentials are in Credential Manager; `%LOCALAPPDATA%\ntu-vpn` is readable only by
  the user, SYSTEM and Administrators (inherited).
- Nothing secret on a command line: the SAML cookie goes to `openconnect --authenticate` on stdin, the session
  cookie goes to the helper over the pipe and to `openconnect.exe` on stdin. Nothing secret in environment
  variables (Chromium inherits nothing). Cookies are redacted from relayed openconnect output.
- The elevated side runs only `C:\Program Files\auto-ntu-login\ntu-vpn-helper.exe` with a fixed argument. It runs
  only the copied `openconnect.exe`, after checking its SHA-256 pin, from an admin-only folder that also holds
  every DLL it loads. `harden` refuses to finish if any non-admin account can write there. The helper takes no
  `--resolve`/`--servercert` from the user side, so openconnect resolves DNS itself and verifies the server's TLS
  certificate. Anything running as the user can still start or stop the VPN, as on macOS.
- One connect at a time (`run.lock` with stale-lock takeover on the user side; a global mutex in the helper).
- Auto-reconnect pauses after 3 failed tries in a row, so a wrong password can't trigger an account lockout.
- `harden` runs `harden.ps1` from this folder with admin rights, so only approve that UAC prompt when you
  started it.

## Test checklist

Items marked [x] were verified on Windows 11 in December 2026.

- [x] `.\ntu-vpn.cmd setup` on a fresh PC: venv and Chromium installed, credentials saved (Credential Manager →
      Windows Credentials shows `ntu-vpn`), test code accepted by Microsoft, one UAC prompt, `harden` ends with
      "Helper tasks registered (S4U)" (or Interactive) and "test-started", then
      "ok: task started, pipe opened, helper answered".
- [x] `.\ntu-vpn.cmd on` connects through both Microsoft sign-ins (portal and gateway) and prints
      `Connected to NTU VPN.`
- [ ] `status` with no VPN prints `Not connected.`, exit 1 (`$LASTEXITCODE`), no stray processes.
- [ ] `on`, then poll `status`: `Connecting.` (exit 2) until really up, then `Connected.` plus `since=`.
- [ ] a second `on` while connecting prints `Already connecting.` and starts no second worker or helper.
- [ ] `off` while connecting cancels: no worker (`python*` running `ntu_vpn.py _run`), Chromium,
      `openconnect.exe` or `run.lock` left; `Not connected.`
- [ ] a real connect reaches an NTU host (`Test-NetConnection <an NTU-internal host> -Port 22`).
- [ ] `off` when connected takes about 1 to 3 s, and the `ntu-vpn` adapter goes away (`Get-NetAdapter`);
      `route print` shows no leftover route to the VPN gateway.
- [ ] a wrong password (`setup --reset`) produces "rejected the password" in the log, `login-failed.png`, the
      tray "Last connect failed" item and a notification.
- [ ] elevation: `icacls "C:\Program Files\auto-ntu-login"` shows no write rights for Users; editing
      `helper.ini` or replacing `openconnect.exe` there needs admin rights; a changed `openconnect.exe` makes
      `on` exit 3.
- [ ] secrets: during a connect, `Get-CimInstance Win32_Process | Select-Object Name, CommandLine` and `vpn.log`
      show no password, TOTP secret, code or cookie.
- [ ] the tray survives a reboot (autostart), and the icon state matches `status`.
- [ ] auto-reconnect: with the tray running, end the tunnel without `off` (run the `\auto-ntu-login\Disconnect`
      task in Task Scheduler) → it reconnects within ~30 s and notifies; after `off` it stays down; with a wrong
      password it stops at once with "Setup needed".
- [ ] the real 5-hour session limit: the tray reconnects by itself.
- [ ] sleep/resume and switching Wi-Fi: the tunnel recovers or the tray reconnects.

## Running the tests

No Windows needed:

```sh
python -m unittest discover -s windows/tests -v       # needs playwright (+ chromium), pyotp, psutil, pillow
mcs -langversion:5 -r:System.Core.dll -out:/tmp/hc.exe windows/helper/ntu_vpn_helper.cs \
    windows/tests/helper_checks.cs -main:HelperChecks && mono /tmp/hc.exe
```

`tests/test_browser_login.py` drives the real sign-in code against a local mock of Microsoft's pages;
`tests/fake_openconnect.py` stands in for `openconnect --authenticate` (including NTU's two-sign-in gateway).
