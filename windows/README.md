# ntu-globalconnect: Windows

Connect to the NTU student VPN on Windows with one click: no GlobalProtect app, no phone, no typing codes.
A tray icon shows whether you're connected and reconnects by itself when NTU ends the session.

> **Status:** tested on Windows 11. Setup and connecting work. Not verified yet: auto-reconnect after NTU's
> 5-hour limit, starting at login after a reboot, and sleep or Wi-Fi changes
> ([test checklist](DEVELOPING.md#test-checklist)).

## What you need

- A Windows 10 or 11 PC (64-bit) where you can approve an administrator prompt. It is needed once, during setup.
- Your NTU account: email, password, and access to its Microsoft sign-in settings.
- About 15 minutes. Setup downloads Python packages and a headless Chromium (a few hundred MB).

## Install (once)

### 1. Install Python

Download Python 3.10 or newer from <https://www.python.org/downloads/> and run the installer. On its first
screen, tick **Add python.exe to PATH**, then click **Install Now**.

### 2. Install OpenConnect (the VPN client)

1. Download the official Windows build of OpenConnect 9.21, a ZIP file from the OpenConnect project on GitLab:
   <https://gitlab.com/openconnect/openconnect/-/jobs/artifacts/v9.21/download?job=MinGW64%2FGnuTLS>
2. Extract the ZIP and run `openconnect-installer-MinGW64-GnuTLS-v9.21.exe`. If Windows SmartScreen says the
   app is unrecognized, click **More info** → **Run anyway**. Keep the default folder, `C:\Program Files\OpenConnect`.

Use exactly this build: setup checks every installed file against the official 9.21 checksums and refuses
anything else. OpenConnect-GUI won't work either: it doesn't include the `openconnect.exe` command this tool
needs.

### 3. Download this repository

On GitHub, click **Code** → **Download ZIP** and extract it, or `git clone` the repository. Put the folder
somewhere permanent, such as Documents: the tray icon runs from it, so keep it after setup.

### 4. Open a terminal in the `windows` folder

In File Explorer, open the `windows` folder inside the repository, right-click an empty spot and choose
**Open in Terminal**. (Windows 10: hold Shift while you right-click, then choose **Open PowerShell window here**.)
Type all commands below in this window.

### 5. Start adding an authenticator key on Microsoft's site

NTU's sign-in asks for a 6-digit code from an authenticator app. The codes come from a secret key, so this tool
stores a copy of the key and makes the codes itself. You add it as an extra sign-in method; your phone keeps
working as before.

1. In your browser, go to <https://mysignins.microsoft.com/security-info> and sign in with your NTU account.
2. Click **Add sign-in method** → **Microsoft Authenticator** (on some pages: **Authenticator app**).
3. Click the link **I want to use a different authenticator app** → **Next** → **Can't scan image?**
4. Copy the **Secret key** that Microsoft shows. Leave this page open: you finish it in the next step.

### 6. Run setup

```powershell
.\ntu-vpn.cmd setup
```

Setup will:

1. Install the Python packages and a headless Chromium (first run only; a few minutes).
2. Ask for your NTU email, your password (twice) and the secret key (paste it with a right-click or Ctrl+V).
   The password and key stay invisible while you type or paste them; that's normal.
3. Show a 6-digit code. On Microsoft's page, click **Next**, type the code and finish. Then press Enter in the
   terminal. If the code expired, type `r` and press Enter for a fresh one.
4. Ask for administrator rights once: click **Yes** on the Windows prompt. This installs a protected copy of
   OpenConnect and a small helper in `C:\Program Files\auto-ntu-login`, plus a task that runs the helper as
   SYSTEM, so connecting never needs the prompt again.
5. Offer to start the tray icon now and at every login. Press Enter for yes.

Setup ends with `Done.`

### 7. Connect

Click the shield icon in the notification area of the taskbar (bottom right; it may be hidden under the **^**
arrow) and choose **Connect**, or run:

```powershell
.\ntu-vpn.cmd on
```

Connecting takes 15 to 30 seconds. Your phone may get a sign-in request meanwhile. Ignore it (don't tap Deny):
the tool answers with a code instead.

## Everyday use

### The tray icon

| Icon | Meaning | Menu |
|---|---|---|
| Grey shield with a slash | Not connected | **Connect** |
| Amber, half-filled shield | Connecting or disconnecting | **Cancel** |
| Green shield with a tick | Connected | **Disconnect**; the top line shows how long you've been connected |

Every menu also has **Show Log**, **Quit** and, if you set them up, **Servers**. To keep the icon visible:
Settings → Personalization → Taskbar → **Other system tray icons** → turn on **NTU VPN**.

### Commands

Run these in the `windows` folder. In Command Prompt you can leave out the `.\`.

| Command | What it does |
|---|---|
| `.\ntu-vpn.cmd on` | Connect (returns once connected) |
| `.\ntu-vpn.cmd off` | Disconnect, or cancel a connect in progress |
| `.\ntu-vpn.cmd status` | Show `Connected.`, `Connecting.` or `Not connected.` |
| `.\ntu-vpn.cmd log` | Show the last 40 lines of the log |
| `.\ntu-vpn.cmd tray` | Start the tray icon again after you quit it |
| `.\ntu-vpn.cmd code` | Show the current 6-digit code |
| `.\ntu-vpn.cmd setup --reset` | Re-enter your email, password and secret key |
| `.\ntu-vpn.cmd setkey` | Replace only the secret key |
| `.\ntu-vpn.cmd harden` | Reinstall the protected OpenConnect copy and helper (asks for admin rights) |
| `.\ntu-vpn.cmd tray-install` | Start the tray icon at every login (`tray-uninstall` stops that) |

### Staying connected

NTU ends every VPN session after 5 hours, and after about an hour without traffic; the session can't be
extended. While the tray icon is running, it reconnects by itself, usually within 30 seconds, and shows a
notification.

- It reconnects only after you connected with **Connect** or `on`. **Disconnect** or `off` stops it until you
  connect again.
- After 3 failed reconnects in a row it stops trying, so a wrong password can't lock your account. Check
  `.\ntu-vpn.cmd log`, then click **Connect**.
- Without the tray icon nothing reconnects: `on` alone connects once.
- A reconnect still breaks open SSH sessions, so run long jobs on servers inside `tmux` or `screen`.

### Server shortcuts (optional)

For a **Servers** menu with **Open in Terminal** (SSH) and **Open in VS Code** for each of your servers, paste
`%LOCALAPPDATA%\ntu-vpn` into the address bar of File Explorer and create a file `servers.json` there:

```json
[{"name": "lab-1", "host": "server.example.edu", "user": "your-username"}]
```

The shortcuts work while you're connected. **Open in VS Code** needs VS Code's Remote - SSH extension.

## Troubleshooting

Start with `.\ntu-vpn.cmd log`: it says what went wrong.

- **"Setup needed — see log", and the log says Microsoft rejected the password or the email.** Changed your NTU
  password? Run `.\ntu-vpn.cmd setup --reset` and enter your details again.
- **The log says Microsoft rejected 2 authenticator codes.** The saved key isn't the one Microsoft registered,
  usually because step 5 wasn't finished. On the Security info page, delete any half-added authenticator and redo
  step 5. Then run `.\ntu-vpn.cmd setkey`, paste the new key, and finish on Microsoft's page with the code it
  shows. Also check the PC clock: Settings → Time & language → Date & time → **Sync now**.
- **A message says to run `.\ntu-vpn.cmd harden`, that the helper did not answer, or that it was installed by
  an older version.** Run `.\ntu-vpn.cmd harden` and click **Yes** on the admin prompt.
- **Harden says a file "is not the official OpenConnect 9.21 file".** Your OpenConnect installation is a
  different version or was changed. Reinstall it from the link in step 2, then run `.\ntu-vpn.cmd harden`.
- **The log says the helper's pipe "is owned by" someone other than SYSTEM.** Another program created the
  helper's pipe first, so the login was not sent to it. Restart the PC and run `.\ntu-vpn.cmd harden`; if it
  happens again, check the PC for unwanted software.
- **Setup says OpenConnect is not installed.** Do step 2. If you installed it in another folder, set
  `NTU_VPN_OPENCONNECT_DIR` to that folder first (`$env:NTU_VPN_OPENCONNECT_DIR = "D:\Apps\OpenConnect"`).
- **`on` warns that OpenConnect was updated.** Run `.\ntu-vpn.cmd off`, then `.\ntu-vpn.cmd harden`.
- **Connecting fails or hangs.** A screenshot of the last sign-in page is saved as
  `%LOCALAPPDATA%\ntu-vpn\login-failed.png`. To watch the sign-in, run `$env:HEADFUL = 1` and then
  `.\ntu-vpn.cmd on` in the same window.
- **No tray icon after a restart, or you moved the folder.** Run `.\ntu-vpn.cmd tray-install`.
- **The official GlobalProtect app is installed.** It can stay, but disconnect it before you connect with this
  tool: two VPNs don't mix.

## Updating

Quit the tray icon (right-click → **Quit**), replace the folder with the new version (or `git pull`), then run
`.\ntu-vpn.cmd setup` again. Your saved login is kept; Windows asks for admin rights once more. Until you do,
an update that changes the helper makes `on` and the tray report "Setup needed".

## Uninstalling

1. Run `.\ntu-vpn.cmd off` and `.\ntu-vpn.cmd tray-uninstall`, then quit the tray icon.
2. Open Task Scheduler. Under Task Scheduler Library → `auto-ntu-login`, delete the `Connect` and `Disconnect`
   tasks, then the `auto-ntu-login` folder.
3. Delete the folders `C:\Program Files\auto-ntu-login` and `C:\Program Files\auto-ntu-login.stage` (both need
   admin rights) and `%LOCALAPPDATA%\ntu-vpn`.
4. In Control Panel → Credential Manager → Windows Credentials, remove the entries with `ntu-vpn` in their name.
5. Optional: delete the authenticator you added at <https://mysignins.microsoft.com/security-info>, and
   uninstall OpenConnect and Python in Settings → Apps.

## How it works

The same steps as the macOS version: a headless Chromium (Playwright) signs in to Microsoft with your email,
password and a 6-digit code computed from the saved key. The VPN client is OpenConnect's official Windows
command-line build, because the client the macOS version uses (gpclient) has no Windows command-line version.
`openconnect --authenticate`, run as you, turns the sign-in into a VPN session cookie. A scheduled task that
setup installed then runs a small helper as SYSTEM, which starts OpenConnect to bring the tunnel up.

Design decisions, the security model, the command contract and the test checklist are in
[DEVELOPING.md](DEVELOPING.md).

## Your data

- Your email, password and secret key are stored only in Windows Credential Manager, under your Windows
  account. They never go into this folder, the log or a command line.
- The secret key is as powerful as your phone's authenticator: together with your password, it can sign in as
  you. Don't share it, and protect your Windows account with a password or PIN.
- The log and Microsoft's sign-in cookies stay in `%LOCALAPPDATA%\ntu-vpn` on your PC, outside the repository.
  Setup limits that folder to your account and SYSTEM.
- Approve the admin prompt only when you started `setup` or `harden` yourself, and run them only from a copy of
  this repository you trust: they install what's in it with admin rights.
