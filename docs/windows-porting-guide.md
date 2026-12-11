# Windows porting guide (handoff for Claude / a developer)

This is the complete brief for building the Windows version of auto-ntu-login. It assumes you have not seen the
macOS work. Read it top to bottom before writing code. The macOS implementation in [`../macos/`](../macos/) is the
reference: when this guide and the code disagree, the code wins, and please fix this guide.

**Goal:** one click (tray icon) or one command connects a Windows PC to the NTU student VPN, with Microsoft
sign-in, password and 6-digit authenticator code all handled automatically. No phone, no typing, no GlobalProtect
popups. A tray icon shows the state and has Connect / Cancel / Disconnect.

**Where to work:** everything Windows-specific goes in [`../windows/`](../windows/). Don't modify `macos/`.
Shared docs go in `docs/`. Code that ends up identical on both platforms (most likely the Playwright login) can
move to a `shared/` folder later, but only in agreement with the macOS owner. Copy it into `windows/` first.

---

## 1. What the user experiences (acceptance criteria)

1. **First-time setup:** one command (e.g. `ntu-vpn.ps1 setup`) installs dependencies, asks once for NTU email,
   password and the authenticator secret key, prints the current 6-digit code so they can confirm it on
   Microsoft's page, and sets up whatever is needed so later connects need **no admin prompt**.
2. **Connect:** about 15 seconds, fully headless. The tray icon goes from "off" to "connecting" to "connected".
3. **Status** is truthful: "Connected" only once the tunnel is really up, never based on old log lines.
4. **Cancel** while connecting really stops everything (VPN client, browser, worker).
5. **Disconnect** is fast and leaves no stray processes, locks or pipes behind.
6. **Failures are visible:** the tray shows "Last connect failed — Show Log", plus a toast notification. A missing
   setup or privilege shows "Setup needed".
7. **Secrets** never appear in files, logs, command lines or child-process environments (details in §6).
8. The tray app starts at login and survives the VPN client being updated (or tells the user what to re-run).
9. **Auto-reconnect:** when the session ends (5 h limit, idle timeout, network change) and the user still wants
   the VPN, the tray reconnects by itself (about 15 s gap) with a notification. An explicit Disconnect is never
   undone. Failed retries back off (0 s, 30 s, 2 min) and pause after 3 failures in a row (exit code 3 pauses at
   once), so wrong credentials can't lock the account. A manual Connect resets the counter.

## 2. How NTU's VPN login works (platform-independent facts)

- Portal: **`vpngate-student.ntu.edu.sg`**, Palo Alto **GlobalProtect**, with **SAML** sign-in through Microsoft
  Entra ID (login.microsoftonline.com).
- The user's NTU email looks like `abc123@e.ntu.edu.sg`. MFA is **Microsoft Authenticator**, but Microsoft lets
  you add a standard **TOTP** authenticator instead (see §4). That is what makes headless login possible.
- When SAML finishes, the portal sends the browser to a **`globalprotectcallback:...`** URL. That URL is the
  credential the VPN client needs. Capturing it and handing it to the client is the core of the whole trick.
- Gateway sessions last about **5 hours** (`allow_extend_session=false`, so they can't be extended), with an idle
  timeout of about **60 minutes**. Both macOS and Linux therefore **auto-reconnect** (see §1 item 9 and §8).

## 3. The macOS architecture you are porting

```
tray/menu app ──(runs)──> ntu-vpn script  on | off | status | log | setup | harden
                              │
                              ├─ takes a connect lock (one connect at a time)
                              ├─ starts a background worker (_run) and returns once status = Connected
                              │
worker:  sudo gpclient connect vpngate-student.ntu.edu.sg --browser manual --auto-gateway --cookie-cache
            │  stdout: "... auth server started at: http://<ip>:<port>/<uuid>"
            ▼
         headless Chromium (Python Playwright) opens that URL → Microsoft login
            │  fills email → password → picks "verification code" → types TOTP → "stay signed in"
            │  catches the globalprotectcallback:... URL (from a request or from page/response HTML)
            ▼
         writes the callback URL + "\n" to gpclient's STDIN (through a FIFO on macOS)
            ▼
         gpclient finishes auth, openconnect brings the tunnel up, gpclient writes /var/run/gpclient.lock
```

Key components and their roles:

| macOS piece | Role | Windows candidate (verify each!) |
|---|---|---|
| `gpclient` 3.7.x from yuezk [GlobalProtect-openconnect](https://github.com/yuezk/GlobalProtect-openconnect) (installed via the "GP Connect" cask) | GlobalProtect client with a CLI "manual browser" mode | **First research task.** Check whether a current yuezk release ships a Windows `gpclient`. If not: `openconnect --protocol=gp` (Windows builds exist, e.g. via openconnect-gui / MSYS2) with SAML handled by our browser step, or another GP client with a CLI. The official GlobalProtect app is a last resort (hard to automate). |
| Python `playwright` + Chromium (in `~/.ntu-vpn/venv`) | Headless Microsoft login | Same: Python + Playwright works on Windows unchanged. |
| `oathtool --totp -b -` | 6-digit TOTP from the secret | `pyotp` in the same Python process (simplest), or `oathtool` via MSYS2. |
| macOS Keychain via `security` (service `ntu-vpn`, accounts `email`, `password`, `totp`) | Secret storage | **Windows Credential Manager**: Python `keyring` (uses Credential Manager), or the PowerShell `CredentialManager` module / `cmdkey`. Keep the same service and account names. |
| FIFO `~/.ntu-vpn/gp.in` held open on fd 3 | Feed the callback URL to gpclient's stdin | Launch the client with `subprocess.Popen(stdin=PIPE)` and write to `proc.stdin`. Much simpler; no FIFO needed. |
| Passwordless `sudo` rule for a **root-owned** gpclient copy, pinned by sha256 | Run the VPN client elevated without prompts | A **Windows service** or a **Scheduled Task** (run with highest privileges, triggered on demand) that runs only a fixed, admin-owned copy of the client with fixed arguments. The client binary and its DLLs must sit in a folder normal users **cannot write** (e.g. `C:\Program Files\auto-ntu-login\`). See §6.1. |
| `/var/run/gpclient.lock` (pid; exists only while the tunnel is up) | Source of truth for "connected" | Check what the Windows client offers: a lock or pid file, a named pipe, or a TAP/Wintun adapter that is up with an NTU route (`Get-NetAdapter`, `Get-NetRoute`). Do **not** parse logs to decide the state (§7, bug 2). |
| `~/.ntu-vpn/run.lock` (mkdir lock + pid file) | One connect at a time | A named mutex (`Global\ntu-vpn-connect`) or a lock file opened with exclusive share mode, plus stale-pid takeover. |
| JXA menu bar app (`macos/menubar/applet.js`) polling `status` every 3 s | UI | System tray app: Python `pystray`, or PowerShell + `System.Windows.Forms.NotifyIcon`, or a small C#/.NET app. Polling a cheap status call every 3 s is fine. **Never block the UI thread** on `on` or `off`. |
| Login Items | Autostart | A shortcut in `shell:startup`, or the `HKCU\...\Run` registry key. |
| `~/.ntu-vpn/` (mode 700): `vpn.log`, `browser-state.json` (Microsoft cookies), `venv` | State | `%LOCALAPPDATA%\ntu-vpn\` with an ACL restricted to the user. |

## 4. The authenticator secret (how "no phone" works)

Microsoft's codes are RFC 6238 **TOTP** codes (30 s, 6 digits, SHA-1). Whoever holds the secret key generates
the same codes as the Authenticator app.

1. The user signs in at `https://mysignins.microsoft.com/security-info` → **Add sign-in method** →
   **Authenticator app** → **I want to use a different authenticator app** → **Next** → **Can't scan image?**
   Microsoft shows a **secret key**. (Menu wording may drift; describe it loosely in user docs.)
2. Setup asks for it with hidden input. **Normalize it:** strip spaces, tabs and `-`, uppercase it, and keep only
   base32 characters `A-Z2-7=`. Microsoft shows it lowercase with spaces. Store it in Credential Manager.
3. Setup prints the current code; the user types it into Microsoft's page to finish enrolling.
4. At login: read the secret, compute the code **in-process** (pyotp) or pass it to a tool **on stdin**. If the
   code doesn't change between attempts, wait for the next 30 s window (the macOS loop re-types only when the
   code changes).

## 5. The Microsoft login automation (copy this logic)

From `macos/ntu-vpn.sh`, function `browser_login` (embedded Python). It loops for up to **120 s**, every
1.2–2.5 s (randomized):

| If visible | Do |
|---|---|
| `input[name="loginfmt"]` (once) | fill email, click `#idSIButton9` |
| `input[name="passwd"]` (once) | fill password, click `#idSIButton9` |
| `input[name="otc"]` | fill the current TOTP (only if it changed since the last try), click `#idSubmit_SAOTCC_Continue` |
| `#signInAnotherWay` | click it (skips the phone push approval) |
| `[data-value="PhoneAppOTP"]` | click it (chooses "use a verification code") |
| `#KmsiCheckboxField` or `#idBtn_Back` | click `#idSIButton9` ("Stay signed in? Yes") |

Callback capture, which must cover all three ways it can arrive:
- a request whose URL starts with `globalprotectcallback:` (`context.on("request")`)
- the regex `globalprotectcallback:[^"'<>\s]+` in any non-Microsoft response body (`context.on("response")`)
- the same regex in `page.content()` on each loop pass

Browser settings that matter:
- `chromium.launch(headless=True, args=["--disable-blink-features=AutomationControlled"])`
- User agent: the real one with `HeadlessChrome` replaced by `Chrome`
- `locale="en-SG"`, `timezone_id="Asia/Singapore"`
- `storage_state` loaded from and saved to `browser-state.json` (chmod 600 / user-only ACL). This keeps
  Microsoft's "stay signed in" cookies, so later logins often skip steps.
- On failure: save a screenshot `login-failed.png` in the state dir, log the last URL, exit non-zero.
- `HEADFUL=1` (environment variable) shows the browser for debugging. Keep that switch.

The callback URL is printed to stdout by the Python step; the worker writes it plus a newline to the client's
stdin. If the client prints a new auth URL (a retry), run the login again for the new URL only.

## 6. Security requirements (learned the hard way: a review found these on macOS)

1. **Elevation must not be hijackable.** On macOS the first version allowed passwordless sudo on a gpclient that
   the user could overwrite, which meant any malware running as the user could become root. Fixed by copying the
   client **and its libraries** into a root-owned folder and pinning its sha256 in the sudo rule.

   Windows equivalent:
   - The elevated service or task must run only a binary, **and every DLL it loads**, from an admin-only folder.
   - It must use fixed arguments, and verify the binary's hash if feasible.
   - Watch for DLL search-order hijacking: don't run it from a user-writable working directory.
   - Don't let the user-level script pass arbitrary arguments to the elevated side.
   - Beware: copying only the `.exe` broke the macOS client, because it loads its libraries from a relative path.
     Copy the whole runtime folder and **test that the copy actually starts** before switching to it.
2. **No secrets on command lines.** Process command lines are visible to other processes (on Windows via WMI /
   Task Manager). The macOS fixes:
   - the TOTP secret goes to `oathtool` on stdin
   - `security` prompts for the password itself
   - the secret is sent to `security -i` on stdin

   On Windows: compute TOTP in-process, and read and write Credential Manager through an API, not `cmdkey /pass:...`.
3. **No secrets in child environments.** The Python step deletes `GP_PASS`, `GP_TOTP` and `GP_EMAIL` from
   `os.environ` *before* starting Playwright, so Chromium never inherits them. Better still: fetch them from
   Credential Manager inside Python with `keyring`, and pass nothing through the environment.
4. **Logs:** the client's own log masks its sensitive parameters. Never log the callback URL, cookies, codes or
   the password. Check the log after a real run.
5. **State folder** readable only by the user (`browser-state.json` is effectively a Microsoft session).
6. **Never commit** the state folder, credentials, `.env` files or real secrets. The repo is private, but treat
   it as shareable.

## 7. Bugs we hit on macOS: avoid them up front

1. **Stale "Connected".** Status grepped the last 200 log lines, which still held the *previous* session's
   success lines, so it said "Connected" 2 s into a new connect. The regex `connected to` also matched
   "Connected to HTTPS". **Rule:** decide state from a live signal (client pid/lock, adapter up), not from logs.
   If you must read logs, only read after the latest "connecting" marker and match an exact line.
2. **Cancel did nothing.** `disconnect` only works once the tunnel exists. **Rule:** cancel must also kill the
   worker, the browser and the pending client process (the whole process tree; Windows Job Objects make this
   easy, and `taskkill /T` works too).
3. **Concurrent connects** clobbered each other's pipe. **Rule:** a mutex or lock, with stale-lock takeover.
4. **Cleanup on failure.** Make sure every exit path releases the lock and kills children (`try/finally`, Job Object).
5. **Fixed sleeps** after disconnect gave wrong "Still up" messages. **Rule:** poll for up to about 8 s.
6. **UI froze** while running `off` synchronously. **Rule:** run on/off asynchronously from the tray.
7. **Shell strings.** Build process arguments as arrays, never as concatenated shell or `cmd /c` strings.
8. **Editing a script while it runs** confused a running bash worker on macOS (not an issue for PowerShell or Python,
   but don't hot-edit a running worker).
9. **"Connected" while the tunnel was dead.** On flaky Wi-Fi, gpclient/openconnect stays running and retries
   internally (`ESP detected dead peer` → `VPN transport: Unavailable`), keeping its pid/lock for minutes, so a
   pid-based status said "Connected" while nothing got through. Then, once it gave up, three quick DNS failures
   paused auto-reconnect, leaving the user offline. **Rules:** status must also check the *tunnel* is passing
   traffic (macOS/Linux read the client's latest transport state for the current session and report
   `Reconnecting.` after 15 s down; on Windows watch OpenConnect's reconnect/"dead peer" output or the adapter's
   traffic). Restart a tunnel stuck for ~2.5 min. Classify "no network" failures separately (exit 4) and retry
   them indefinitely; only login failures count toward the 3-strike pause.
10. The macOS menu icon was "invisible" twice: hidden by a full menu bar, then saved as hidden by the OS. The
   Windows analogue is tray overflow; tell users to pin the icon (Settings → Personalization → Taskbar → Other
   system tray icons).

## 8. Interface contract (keep identical across platforms)

| Command | Output (first line) | Exit code |
|---|---|---|
| `status` | `Connected.` plus a 2nd line `since=<unix epoch>` | 0 |
| | `Connecting.` (connect in progress) | 2 |
| | `Reconnecting.` plus `down=<seconds>`: client running but tunnel down ≥ 15 s | 2 |
| | `Not connected.` | 1 |
| `on` | `Connected to NTU VPN.` when up; `Already connected.` / `Already connecting.` | 0 |
| | setup or privilege missing (`Run: ... harden`) | 3 |
| | no network: failed before any login was attempted (DNS/unreachable) | 4 |
| | other failure (prints the last log lines) | 1 |
| `off` | `Disconnected.` (also cancels a connect in progress) | 0 |
| `log` | last 40 log lines | 0 |
| `setup [--reset]` | interactive first-time setup; `--reset` re-asks for credentials | 0 |
| `harden` | (re)installs the protected client copy and elevation rule; re-run after client updates | 0 |

The tray app relies only on this contract:
- `since=` gives the connected duration
- exit code 3 means "Setup needed"
- exit code 4 means "No network": retry every ~15 s, never counts toward the pause
- `Reconnecting.` + `down=` ≥ 150 s means the tunnel is stuck: restart it without clearing `want-up`
- any other non-zero exit from `on` means "Last connect failed"

Credential names: service `ntu-vpn`, accounts `email`, `password`, `totp`.

**Intent marker (auto-reconnect):** `on` creates `<state dir>/want-up` before doing anything else; `off` deletes it
first. The tray reconnects only when the marker exists, status is `Not connected.`, and no on/off is running.
Keeping the intent in the script (not the tray) means a disconnect from the terminal is respected too.
Reference: `want-up` handling in `macos/ntu-vpn.sh` and the `BACKOFF_MS` block in `macos/menubar/applet.js`.

Tray menu (mirror the macOS one):
- a state header (with duration when connected)
- Connect / Cancel / Disconnect
- server shortcuts (enabled only when connected), read from a user config file (name, host, username):
  each opens `ssh <user>@<host>` in Windows Terminal, or the URL
  `vscode://vscode-remote/ssh-remote+<host>/home/<user>`. Don't hardcode any servers.
- Show Log
- Quit

## 9. Suggested Windows layout

```
windows/
  CLAUDE.md          points Claude here (already present)
  README.md          user-facing setup and usage (write when it works)
  ntu-vpn.ps1        or ntu_vpn.py: setup | harden | on | off | status | log
  login.py           Playwright login (port of browser_login), reads creds via keyring, TOTP via pyotp
  tray.py            pystray app (or tray.ps1 / a C# project)
  install-service.ps1  admin-only: protected client copy + service/task (the "harden" step)
```

A Python-first design (one `ntu_vpn.py` CLI, plus `login.py` and `tray.py`) is probably the least friction:
Playwright, keyring, pyotp and pystray are all pip packages, and subprocess pipes replace the FIFO.

## 10. Test checklist (run all before calling it done)

- [ ] `status` with no VPN prints `Not connected.`, exit 1, with no stray processes
- [ ] `on`, then poll `status`: `Connecting.` (exit 2) until really up, then `Connected.` plus `since=`
- [ ] a second `on` while connecting prints `Already connecting.` and starts no second client
- [ ] `off` while connecting cancels: no client, browser, worker or lock left; `Not connected.`
- [ ] a real connect reaches an NTU host (e.g. `Test-NetConnection <an NTU-internal host you use> -Port 22`)
- [ ] `off` when connected takes about 1 s, and the adapter or route goes away
- [ ] a wrong password or secret produces a visible failure, a screenshot, the tray "Last connect failed" item and a toast
- [ ] elevation: the user-level process cannot make the elevated side run a different binary or arguments; the
      client folder is not user-writable (`icacls`)
- [ ] secrets: during a connect, check process command lines (`Get-CimInstance Win32_Process | select CommandLine`)
      and the log for the password, TOTP secret and codes. None should appear.
- [ ] the tray survives a reboot (autostart), and the icon state matches `status`
- [ ] auto-reconnect: with the tray running, drop the tunnel without `off` (stop the client directly) → it
      reconnects within ~15 s and notifies; after `off` it stays down; with a wrong password it pauses after 3 tries
- [ ] after a client update, connecting says "Setup needed" (or still works if you designed it to)

## 11. Open questions for the Windows developer

1. Which GlobalProtect-capable client has a usable CLI on Windows (§3, first row)? Everything else depends on it.
2. What tells us reliably that the tunnel is up on that client?
3. Service or Scheduled Task for elevation: which is simpler to secure for this client?
4. Python with pystray, or a native C# tray app?

Record answers in `windows/README.md` as you go.

**Answered (Windows port):** see [windows/DEVELOPING.md](../windows/DEVELOPING.md#design-decisions-answers-to-the-porting-guides-open-questions).
In short: (1) OpenConnect's official Windows CLI, with our own prelogin + Playwright SAML step and
`openconnect --authenticate` run as the user, since gpclient has no Windows CLI; (2) the Wintun adapter `ntu-vpn`
is up with an IPv4 address and `openconnect.exe` runs; (3) two scheduled tasks (run as SYSTEM, fixed
arguments) that run a C# helper compiled into an admin-only `C:\Program Files\auto-ntu-login`;
(4) Python + pystray.
