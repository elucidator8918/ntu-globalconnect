#!/usr/bin/env python3
"""ntu_vpn.py — hands-free NTU VPN on Windows (no GlobalProtect app, no phone).

Run it through ntu-vpn.cmd in this folder (in PowerShell: .\\ntu-vpn.cmd <command>):

  setup [--reset]   one-time: Python packages, your login in Credential Manager, then harden
  harden            protected OpenConnect copy + elevated helper tasks (one UAC prompt;
                    re-run after updating OpenConnect if you want the new version)
  on                connect in the background (returns when connected)
  off               disconnect (also cancels a connect in progress)
  status            Connected. (+ since=<epoch>) / Connecting. / Not connected.  (exit 0/2/1)
  log               last 40 log lines
  code              current 6-digit authenticator code (e.g. to finish Microsoft's enrollment)
  setkey            replace only the saved authenticator key (re-enrolling on Microsoft's page)
  tray              start the tray icon
  tray-install      start the tray icon now and at every login (tray-uninstall removes it)

Debug: set HEADFUL=1 before "ntu-vpn.cmd on" to watch the browser sign in.

How it works: a headless Chromium (Playwright) signs in to Microsoft with your email, password and
6-digit code (computed from your authenticator key by pyotp). "openconnect --authenticate", run as
you, turns that into a gateway session cookie. A scheduled task that harden installed then runs the
helper (C:\\Program Files\\auto-ntu-login) as SYSTEM; it takes the cookie over a named pipe that
only you can open and starts the protected openconnect.exe, which brings the tunnel up.
Same command contract as ../macos/ntu-vpn.sh (see ../docs/windows-porting-guide.md, section 8).
"""

import ctypes
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time

IS_WIN = os.name == "nt"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

PORTAL = "vpngate-student.ntu.edu.sg"
KC = "ntu-vpn"
STATE = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ntu-vpn")
LOG = os.path.join(STATE, "vpn.log")
WANT = os.path.join(STATE, "want-up")            # exists = you want the VPN up (tray auto-reconnects)
RUNLOCK = os.path.join(STATE, "run.lock")        # our connect lock (mkdir is atomic) + pid file
UPFILE = os.path.join(STATE, "up.json")          # {"since": epoch}, written when the tunnel is up
BROWSER_STATE = os.path.join(STATE, "browser-state.json")  # Microsoft "stay signed in" cookies
CONFIG = os.path.join(STATE, "config.json")      # optional: {"gateway": "<name>"}
FAILSHOT = os.path.join(STATE, "login-failed.png")          # last failed sign-in page (gp_login)
ACL_MARK = os.path.join(STATE, ".acl-protected")            # protect_state_dir() has run

SYSROOT = os.environ.get("SystemRoot", r"C:\Windows")
PROGRAM_FILES = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files"
INSTALL_DIR = os.path.join(PROGRAM_FILES, "auto-ntu-login")    # admin-only (written by harden)
STAGE_DIR = INSTALL_DIR + ".stage"     # admin-only: harden's sources are copied and checked here
HARDEN_LOG = os.path.join(STAGE_DIR, "harden.log")   # written by the elevated side; you can only read it
HELPER_LAYOUT = "2"                    # helper.ini "layout" written by this version's harden.ps1
HELPER_NAME = "ntu-vpn-helper.exe"
PROT_OC = os.path.join(INSTALL_DIR, "openconnect", "openconnect.exe")
HELPER_EXE = os.path.join(INSTALL_DIR, "ntu-vpn-helper.exe")
HELPER_INI = os.path.join(INSTALL_DIR, "helper.ini")
TASK_CONNECT = r"\auto-ntu-login\Connect"
TASK_DISCONNECT = r"\auto-ntu-login\Disconnect"
ADAPTER = "ntu-vpn"                               # Wintun adapter name (--interface)
SCHTASKS = os.path.join(SYSROOT, "System32", "schtasks.exe")
WHOAMI = os.path.join(SYSROOT, "System32", "whoami.exe")
POWERSHELL = os.path.join(SYSROOT, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
ICACLS = os.path.join(SYSROOT, "System32", "icacls.exe")
TRUSTED_PIPE_OWNERS = ("S-1-5-18", "S-1-5-32-544")   # SYSTEM, Administrators
ON_WAIT_S = 15 * 60    # `on` waits this long at most; the worker's own timeouts end it well before
# Official OpenConnect 9.21 Windows build (GitLab CI artifacts of tag v9.21): a ZIP holding
# openconnect-installer-MinGW64-GnuTLS-v9.21.exe. The README's "master" link 404s; OpenConnect-GUI
# does not ship openconnect.exe.
OPENCONNECT_DOWNLOAD = "https://gitlab.com/openconnect/openconnect/-/jobs/artifacts/v9.21/download?job=MinGW64%2FGnuTLS"
OPENCONNECT_HOWTO = ("Download the ZIP, extract it and run openconnect-installer-MinGW64-GnuTLS-v9.21.exe "
                     "(default folder C:\\Program Files\\OpenConnect). OpenConnect-GUI will not do: it has no openconnect.exe.")

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
NOWIN = CREATE_NO_WINDOW if IS_WIN else 0


# ---------------------------------------------------------------- small helpers

def eprint(*a):
    print(*a, file=sys.stderr, flush=True)


def die(msg, code=1):
    eprint("ERROR: " + msg)
    sys.exit(code)


def ensure_state():
    os.makedirs(STATE, exist_ok=True)   # protect_state_dir() then limits it to you and SYSTEM


def protect_state_dir(sid=None):
    """Limit %LOCALAPPDATA%\\ntu-vpn (Microsoft's sign-in cookies, the log, failure screenshots) to
    you and SYSTEM instead of relying on what it inherits. Runs once, from setup and harden. The
    two grants come first and inheritance is removed only after they worked, so the folder is
    never left without access for you."""
    if not IS_WIN or os.path.exists(ACL_MARK):
        return True
    sid = sid or user_sid()
    if not sid:
        return False
    print("==> Limiting %s to your account and SYSTEM (once)" % STATE, flush=True)
    try:
        r = run([ICACLS, STATE, "/grant:r", "*%s:(OI)(CI)F" % sid, "*S-1-5-18:(OI)(CI)F", "/Q"],
                timeout=120)
        if r.returncode == 0:
            r = run([ICACLS, STATE, "/inheritance:r", "/Q"], timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        eprint("WARNING: could not restrict %s to your account: %s" % (STATE, e))
        return False
    if r.returncode != 0:
        eprint("WARNING: could not restrict %s to your account (icacls exit %s)" % (STATE, r.returncode))
        return False
    touch(ACL_MARK)
    return True


def file_is_from(path, since):
    """path exists and was written at or after `since` (epoch seconds)."""
    try:
        return os.path.getmtime(path) >= since - 2
    except OSError:
        return False


def tail(path, n):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - 256 * 1024))
            lines = f.read().decode("utf-8", "replace").splitlines()
        return "\n".join(lines[-n:])
    except OSError:
        return ""


def trim_log(max_bytes=2_000_000):
    try:
        if os.path.getsize(LOG) > max_bytes:
            keep = tail(LOG, 5000)
            with open(LOG, "w", encoding="utf-8") as f:
                f.write(keep + "\n")
    except OSError:
        pass


def now_str():
    return time.strftime("%a %d %b %Y %H:%M:%S %Z")


def sha256_file(path):
    h = hashlib.sha256()
    try:
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def read_ini(path):
    out = {}
    try:
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def load_config():
    try:
        with open(CONFIG, encoding="utf-8") as f:
            cfg = json.load(f)
        return cfg if isinstance(cfg, dict) else {}
    except (OSError, ValueError):
        return {}


def run(argv, **kw):
    kw.setdefault("capture_output", True)
    kw.setdefault("text", True)
    kw.setdefault("creationflags", NOWIN)
    kw.setdefault("stdin", subprocess.DEVNULL)
    return subprocess.run(argv, **kw)


def user_sid():
    try:
        out = run([WHOAMI, "/user", "/fo", "csv", "/nh"], timeout=15).stdout
    except (OSError, subprocess.TimeoutExpired):
        return None
    m = re.search(r'"(S-1-[0-9-]+)"', out or "")
    return m.group(1) if m else None


def pipe_name(sid):
    return r"\\.\pipe\auto-ntu-login-" + sid


def venv_pythonw():
    d = os.path.dirname(sys.executable)
    w = os.path.join(d, "pythonw.exe")
    return w if os.path.exists(w) else sys.executable


def venv_python():
    d = os.path.dirname(sys.executable)
    p = os.path.join(d, "python.exe")
    return p if os.path.exists(p) else sys.executable


# ---------------------------------------------------------------- live state (never from logs)

def adapter_up():
    """The Wintun adapter only exists while openconnect runs, and only has an IPv4 address once
    the server's configuration has been applied: a live signal, not a log line. A link-local
    169.254.x.x address (what Windows assigns when nothing else did) doesn't count."""
    import socket
    import psutil
    addrs = psutil.net_if_addrs()
    names = [n for n in addrs if n == ADAPTER or n.startswith(ADAPTER + " ")]
    for n in names:
        st = psutil.net_if_stats().get(n)
        if st is not None and not st.isup:
            continue
        if any(a.family == socket.AF_INET and not (a.address or "").startswith("169.254.")
               for a in addrs[n]):
            return True
    return False


def oc_running():
    """Our tunnel's openconnect: the one the helper started. Not the --authenticate run the worker
    starts as you, and not another VPN client's openconnect."""
    import psutil
    prot = os.path.normcase(PROT_OC)
    for p in psutil.process_iter(["name", "ppid"]):
        if (p.info.get("name") or "").lower() != "openconnect.exe":
            continue
        try:
            parent = psutil.Process(p.info["ppid"]).name().lower()
        except psutil.AccessDenied:
            parent = HELPER_NAME   # an elevated parent we may not inspect: count it, as before
        except (psutil.Error, TypeError, ValueError):
            continue               # no parent any more: not a running tunnel
        if parent != HELPER_NAME:
            continue
        try:
            exe = p.exe()
        except psutil.Error:
            exe = None        # not readable: the parent check has to do
        if exe and os.path.normcase(exe) != prot:
            continue
        return True
    return False


def vpn_up():
    try:
        return adapter_up() and oc_running()
    except Exception:
        return False


def pid_alive(pid):
    if not pid:
        return False
    try:
        import psutil
        return psutil.pid_exists(pid)
    except Exception:
        return False


def is_ours(pid):
    """pid is a python running this script (on or _run)."""
    try:
        import psutil
        cl = [a.lower() for a in psutil.Process(pid).cmdline()]
    except Exception:
        return False
    return any(os.path.basename(a) == "ntu_vpn.py" for a in cl) and ("_run" in cl or "on" in cl)


def _lock_pid_in(path):
    try:
        with open(os.path.join(path, "pid"), encoding="ascii") as f:
            m = re.search(r"\d+", f.read())
        return int(m.group(0)) if m else None
    except OSError:
        return None


def runlock_pid():
    return _lock_pid_in(RUNLOCK)


def runlock_age():
    try:
        return time.time() - os.path.getmtime(RUNLOCK)
    except OSError:
        return 1e9


def write_runlock_pid(pid):
    try:
        with open(os.path.join(RUNLOCK, "pid"), "w", encoding="ascii") as f:
            f.write(str(pid))
    except OSError:
        pass


def _remove_lockdir(path):
    try:
        os.remove(os.path.join(path, "pid"))
    except OSError:
        pass
    try:
        os.rmdir(path)
    except OSError:
        pass


def release_runlock(only_if_pid=None):
    pid = runlock_pid()
    if only_if_pid is not None and pid not in (None, only_if_pid) and pid_alive(pid) and is_ours(pid):
        return
    _remove_lockdir(RUNLOCK)


def remove_stale_runlock(stale_pid):
    """Remove the lock only if it is still the one judged stale (its pid file says stale_pid).

    It is first renamed aside, which is atomic: of two processes taking over the same stale lock,
    only one gets it, and a lock that someone took in the meantime is put back, not deleted."""
    aside = "%s.stale-%d-%d" % (RUNLOCK, os.getpid(), int(time.time() * 1000))
    try:
        os.rename(RUNLOCK, aside)
    except OSError:
        return False                    # already gone: someone else took over
    if _lock_pid_in(aside) != stale_pid:
        try:
            os.rename(aside, RUNLOCK)   # not the lock we judged: put it back
        except OSError:
            pass
        return False
    _remove_lockdir(aside)
    return True


def acquire_runlock():
    """Take the connect lock; False if another live connect holds it."""
    for _ in range(5):
        try:
            os.mkdir(RUNLOCK)
            write_runlock_pid(os.getpid())
            return True
        except FileExistsError:
            pass
        pid = runlock_pid()
        if pid_alive(pid) and is_ours(pid):
            return False
        if pid is None and runlock_age() < 10:
            time.sleep(1)               # just created, pid not written yet
            continue
        remove_stale_runlock(pid)       # stale (only if it still is), then try again
    return False


def vpn_connecting():
    if not os.path.isdir(RUNLOCK):
        return False
    pid = runlock_pid()
    if pid is None:
        return runlock_age() < 10
    return pid_alive(pid) and is_ours(pid) and not vpn_up()


def read_since():
    try:
        with open(UPFILE, encoding="utf-8") as f:
            v = int(json.load(f).get("since"))
        return v if v > 0 else None
    except (OSError, ValueError, TypeError, AttributeError):
        return None


# ---------------------------------------------------------------- setup checks

def creds_saved():
    try:
        import keyring
        return all(keyring.get_password(KC, a) for a in ("email", "password", "totp"))
    except Exception:
        return False


def harden_problem():
    """None when the protected copy and helper tasks are in place for this Windows user."""
    if not (os.path.isfile(HELPER_EXE) and os.path.isfile(HELPER_INI) and os.path.isfile(PROT_OC)):
        return "the protected OpenConnect copy and helper are not installed"
    ini = read_ini(HELPER_INI)
    if ini.get("layout") != HELPER_LAYOUT:
        return "the helper was installed by an older version"
    sid = user_sid()
    if not sid or ini.get("user_sid") != sid:
        return "the helper is installed for a different Windows user"
    if not ini.get("openconnect_sha256") or sha256_file(PROT_OC) != ini.get("openconnect_sha256"):
        return "the protected openconnect.exe does not match its pinned checksum"
    try:
        if run([SCHTASKS, "/Query", "/TN", TASK_CONNECT], timeout=15).returncode != 0:
            return "the helper's scheduled task is missing"
    except (OSError, subprocess.TimeoutExpired):
        return "cannot query scheduled tasks"
    return None


def find_openconnect_source():
    cands = []
    env = os.environ.get("NTU_VPN_OPENCONNECT_DIR")
    if env:
        cands.append(env)
    cands += [os.path.join(PROGRAM_FILES, "OpenConnect"),
              os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"), "OpenConnect")]
    for d in cands:
        if os.path.isfile(os.path.join(d, "openconnect.exe")):
            return d
    return None


# ---------------------------------------------------------------- elevation (harden)

def ps_quote(text):
    """A PowerShell single-quoted string literal."""
    return "'" + str(text).replace("'", "''") + "'"


def harden_bootstrap(sid, oc_dir):
    """The one-line PowerShell command the UAC prompt runs (readable under "Show more details"). It
    copies harden.ps1 and the helper source into the admin-only STAGE_DIR, checks the copies against
    the SHA-256 computed here, before the prompt, and only then runs the copy. A file swapped while
    the prompt is open is refused, not run. Strings are single-quoted (ps_quote), so the command
    holds no double quotes for the command line to mangle."""
    files = [(os.path.join(HERE, "harden.ps1"), "harden.ps1"),
             (os.path.join(HERE, "helper", "ntu_vpn_helper.cs"), "helper\\ntu_vpn_helper.cs")]
    head = ["$ErrorActionPreference = 'Stop'",
            "$stage = " + ps_quote(STAGE_DIR),
            "$log = Join-Path $stage 'harden.log'",
            "$code = 1"]
    body = ["if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }",
            "New-Item -ItemType Directory -Path (Join-Path $stage 'helper') -Force | Out-Null"]
    for path, rel in files:
        digest = sha256_file(path)
        if not digest:
            raise OSError("cannot read %s" % path)
        body += ["$to = Join-Path $stage " + ps_quote(rel),
                 "Copy-Item -LiteralPath %s -Destination $to" % ps_quote(path),
                 "if ((Get-FileHash -Algorithm SHA256 -LiteralPath $to).Hash -ne %s) { throw %s }"
                 % (ps_quote(digest), ps_quote(path + " changed after harden was started; nothing was installed."))]
    body += ["& (Join-Path $stage 'harden.ps1') -UserSid %s -RepoDir $stage -OpenConnectDir %s -LogFile $log"
             % (ps_quote(sid), ps_quote(oc_dir)),
             "$code = $LASTEXITCODE"]
    handler = ["$msg = 'ERROR: ' + $_.Exception.Message",
               "Write-Host $msg -ForegroundColor Red",
               "try { Add-Content -LiteralPath $log -Value $msg } catch { }",
               "Read-Host 'Press Enter to close this window' | Out-Null"]
    # No ";" may separate "}" from "catch": that would end the try statement.
    command = ("; ".join(head) + "; try { " + "; ".join(body) + " } catch { " + "; ".join(handler)
               + " }; exit $code")
    assert '"' not in command and "\n" not in command
    return command


def run_elevated(exe, params):
    """ShellExecuteEx 'runas' (UAC prompt), wait, return the exit code; 1223 = user said no."""
    from ctypes import wintypes

    class SHELLEXECUTEINFOW(ctypes.Structure):
        _fields_ = [("cbSize", wintypes.DWORD), ("fMask", wintypes.ULONG), ("hwnd", wintypes.HWND),
                    ("lpVerb", wintypes.LPCWSTR), ("lpFile", wintypes.LPCWSTR),
                    ("lpParameters", wintypes.LPCWSTR), ("lpDirectory", wintypes.LPCWSTR),
                    ("nShow", ctypes.c_int), ("hInstApp", wintypes.HINSTANCE),
                    ("lpIDList", ctypes.c_void_p), ("lpClass", wintypes.LPCWSTR),
                    ("hkeyClass", wintypes.HKEY), ("dwHotKey", wintypes.DWORD),
                    ("hIconOrMonitor", wintypes.HANDLE), ("hProcess", wintypes.HANDLE)]

    SEE_MASK_NOCLOSEPROCESS, SEE_MASK_NOASYNC = 0x40, 0x100
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(sei)
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC
    sei.lpVerb, sei.lpFile, sei.lpParameters, sei.nShow = "runas", exe, params, 1
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        return ctypes.get_last_error() or 1
    if not sei.hProcess:
        return 1
    kernel32.WaitForSingleObject(sei.hProcess, 0xFFFFFFFF)
    code = wintypes.DWORD(1)
    kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
    kernel32.CloseHandle(sei.hProcess)
    return code.value


def cmd_harden(src=None):
    if not IS_WIN:
        die("harden only runs on Windows.")
    ensure_state()
    src = src or find_openconnect_source()
    if not src:
        eprint("OpenConnect (openconnect.exe) is not installed. Get the official Windows build:")
        eprint("  " + OPENCONNECT_DOWNLOAD)
        eprint(OPENCONNECT_HOWTO)
        eprint("Then run this again (or set NTU_VPN_OPENCONNECT_DIR to its folder).")
        return 1
    if vpn_up() or vpn_connecting():
        eprint("Disconnect first (.\\ntu-vpn.cmd off), then run .\\ntu-vpn.cmd harden again.")
        return 1
    sid = user_sid()
    if not sid:
        die("could not read your Windows user SID (whoami /user).")
    protect_state_dir(sid)
    try:
        script = harden_bootstrap(sid, src)
    except OSError as e:
        eprint("ERROR: %s" % e)
        return 1
    params = subprocess.list2cmdline(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
    print("==> Windows will ask for admin rights once (installs C:\\Program Files\\auto-ntu-login "
          "and two scheduled tasks)")
    started = time.time()
    rc = run_elevated(POWERSHELL, params)
    out = tail(HARDEN_LOG, 60) if file_is_from(HARDEN_LOG, started) else ""
    if out:
        keep = [l for l in out.splitlines() if l.strip() and not l.startswith("*****")
                and not re.match(r"^(Windows PowerShell transcript|Start time|End time|Username|"
                                 r"RunAs User|Configuration Name|Machine|Host Application|Process ID|"
                                 r"PSVersion|PSEdition|PSCompatibleVersions|BuildVersion|CLRVersion|"
                                 r"WSManStackVersion|PSRemotingProtocolVersion|"
                                 r"SerializationVersion|Transcript started)", l)]
        print("\n".join(keep))
    if rc == 1223:
        eprint("Cancelled at the admin prompt; nothing changed.")
        return 1
    if rc != 0:
        eprint("harden failed (exit %s). Details: %s" % (rc, HARDEN_LOG))
        return 1
    problem = harden_problem()
    if problem:
        eprint("harden finished but " + problem + ".")
        return 1
    print("Protected copy: %s" % os.path.dirname(PROT_OC))
    print("==> Checking that your account can start the helper without admin rights")
    problem = check_helper_start(sid)
    if problem:
        eprint("ERROR: " + problem)
        eprint("Look at Task Scheduler -> auto-ntu-login -> Connect (History / Last Run Result).")
        return 1
    print("    ok: task started, pipe opened, helper answered")
    return 0


def check_helper_start(sid):
    """Start the Connect task as you (no elevation), open its pipe, send an empty request.

    The helper refuses it (no host) and exits without running openconnect. This proves the
    task can be started by your account, that the pipe is the real helper's (owned by SYSTEM)
    and that it works both ways."""
    f, problem, _ = start_helper(sid, timeout=30)
    if f is None:
        return problem
    code, said = None, ""
    try:
        f.write(b"end\n")
        for line in _pipe_lines(f):
            if line.startswith("HELPER "):
                said = line[7:]
            if line.startswith("EXIT "):
                code = line[5:].strip()
                break
    except OSError as e:
        return "pipe error: %s" % e
    finally:
        try:
            f.close()
        except OSError:
            pass
    if code is None:
        return "the helper did not answer over the pipe"
    if code != "5":   # 5 = request refused, which is what an empty request should get
        return "the helper answered exit %s: %s" % (code, said)
    return None


# ---------------------------------------------------------------- setup

def confirm_enrollment(key, ask=input):
    """Show the current code and wait while the user types it on Microsoft's Security info page."""
    from gp_login import totp_now
    print("Current 6-digit code: %s" % totp_now(key))
    print("If Microsoft's page is waiting for a code: click Next there, type this code and finish.")
    while True:
        try:
            ans = ask("Then press Enter here (or type r and Enter for a fresh code): ")
        except EOFError:
            print()
            return
        if ans.strip().lower() != "r":
            return
        print("Current 6-digit code: %s" % totp_now(key))


def cmd_setup(reset=False):
    if not IS_WIN:
        die("This is the Windows version; on a Mac use ../macos/ntu-vpn.sh.")
    ensure_state()
    from gp_login import normalize_totp, totp_now
    import keyring
    print("==> Storing your NTU login in Windows Credential Manager (service 'ntu-vpn')")
    if not reset and creds_saved():
        print("    already saved (to re-enter it: .\\ntu-vpn.cmd setup --reset)")
    else:
        email = input("NTU email (e.g. abc123@e.ntu.edu.sg): ").strip()
        if not email:
            die("Email was empty.")
        pw = getpass.getpass("NTU password (hidden): ")
        pw2 = getpass.getpass("NTU password again: ")
        if pw != pw2:
            die("Passwords did not match.")
        if not pw:
            die("Password was empty.")
        key = normalize_totp(getpass.getpass("Authenticator secret key (hidden; paste it, then Enter): "))
        if not key:
            die("Secret key was empty.")
        try:
            totp_now(key)
        except Exception:
            die("That secret key is not valid base32.")
        keyring.set_password(KC, "email", email)
        keyring.set_password(KC, "password", pw)
        keyring.set_password(KC, "totp", key)
        del pw, pw2
        confirm_enrollment(key)
        del key

    print("==> Checking OpenConnect")
    src = find_openconnect_source()
    if not src:
        print("OpenConnect for Windows (openconnect.exe) is not installed yet. Get the official build:")
        print("  " + OPENCONNECT_DOWNLOAD)
        print(OPENCONNECT_HOWTO)
        print("Then run: .\\ntu-vpn.cmd setup   (your login is already saved)")
        return 1
    print("    found " + src)
    print("==> Installing the protected OpenConnect copy and helper tasks")
    rc = cmd_harden(src)
    if rc != 0:
        return rc
    try:
        ans = input("Start the tray icon now and at every login? [Y/n] ").strip().lower()
    except EOFError:
        ans = "n"
    if ans in ("", "y", "yes"):
        tray_install()
    print("Done. Connect with the tray icon, or run: .\\ntu-vpn.cmd on")
    return 0


# ---------------------------------------------------------------- tray autostart

RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE = "NTU VPN"


def tray_cmdline():
    return [venv_pythonw(), os.path.join(HERE, "tray.py")]


def start_tray():
    subprocess.Popen(tray_cmdline(), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL, close_fds=True,
                     creationflags=DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)


def tray_install():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, RUN_VALUE, 0, winreg.REG_SZ, subprocess.list2cmdline(tray_cmdline()))
    start_tray()
    print("Tray icon started; it also starts at every login. If you can't see it, pin it: Settings ->"
          " Personalization -> Taskbar -> Other system tray icons -> NTU VPN.")
    return 0


def tray_uninstall():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.DeleteValue(k, RUN_VALUE)
    except OSError:
        pass
    print("The tray icon no longer starts at login (Quit it from its menu).")
    return 0


# ---------------------------------------------------------------- status / on / off

def cmd_status():
    if vpn_up():
        print("Connected.")
        since = read_since()
        if since:
            print("since=%d" % since)
        return 0
    if vpn_connecting():
        print("Connecting.")
        return 2
    print("Not connected.")
    return 1


def cmd_code():
    """Print the current 6-digit code, like an authenticator app would show it."""
    from gp_login import SetupError, load_creds, totp_now
    try:
        creds = load_creds()
    except SetupError as e:
        eprint("ERROR: %s" % e)
        return 3
    print(totp_now(creds.totp))
    return 0


def cmd_setkey():
    """Replace only the authenticator key, then print the code Microsoft's enrollment page asks for."""
    if not IS_WIN:
        die("This is the Windows version.")
    from gp_login import normalize_totp, totp_now
    import keyring
    key = normalize_totp(getpass.getpass("New authenticator secret key (hidden; paste it, then Enter): "))
    if not key:
        die("Secret key was empty.")
    try:
        totp_now(key)
    except Exception:
        die("That secret key is not valid base32.")
    keyring.set_password(KC, "totp", key)
    print("Saved.")
    confirm_enrollment(key)
    del key
    return 0


def touch(path):
    with open(path, "a", encoding="ascii"):
        pass
    os.utime(path, None)


def spawn_worker():
    ensure_state()
    trim_log()
    logf = open(LOG, "ab")
    argv = [venv_pythonw(), os.path.abspath(__file__), "_run"]
    base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    try:
        try:   # survive the terminal (or tray) that started us
            return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=logf, stderr=logf,
                                    close_fds=True, creationflags=base | CREATE_BREAKAWAY_FROM_JOB)
        except OSError:
            return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=logf, stderr=logf,
                                    close_fds=True, creationflags=base)
    finally:
        logf.close()


def cmd_on():
    if not IS_WIN:
        die("This is the Windows version.")
    ensure_state()
    touch(WANT)   # before anything else: the tray reconnects only while this exists
    if not creds_saved():
        eprint("ERROR: No saved login in Credential Manager. Run: .\\ntu-vpn.cmd setup")
        return 3
    problem = harden_problem()
    if problem:
        eprint("ERROR: %s. Run: .\\ntu-vpn.cmd harden" % problem)
        return 3
    src = find_openconnect_source()
    if src:
        src_oc = os.path.join(src, "openconnect.exe")
        h = sha256_file(src_oc)
        if h and h != read_ini(HELPER_INI).get("openconnect_sha256"):
            eprint("WARNING: %s differs from the protected copy, which keeps being used (harden only "
                   "installs the pinned official OpenConnect build)." % src_oc)
    if vpn_up():
        print("Already connected.")
        return 0
    if not acquire_runlock():
        print("Already connected." if vpn_up() else "Already connecting.")
        return 0
    try:
        proc = spawn_worker()
    except OSError as e:
        release_runlock()
        die("cannot start the connect worker: %s" % e)
    write_runlock_pid(proc.pid)
    print("Connecting (log: %s)…" % LOG, flush=True)
    return wait_for_worker(proc)


def wait_for_worker(proc, wait_s=ON_WAIT_S, poll_s=2):
    """Wait as long as the worker lives (two Microsoft sign-ins can take a few minutes) and fail
    only once it has exited. Exit codes as for `on`."""
    deadline = time.time() + wait_s
    while True:
        if vpn_up():
            print("Connected to NTU VPN.")
            return 0
        rc = proc.poll()
        if rc is not None:
            break
        if time.time() > deadline:
            eprint("Still connecting after %d minutes; see: .\\ntu-vpn.cmd log" % (wait_s // 60))
            return 1
        time.sleep(poll_s)
    if vpn_up():
        print("Connected to NTU VPN.")
        return 0
    if not os.path.exists(WANT):   # `off` (or Disconnect / Cancel in the tray) ended it
        eprint("Cancelled.")
        return 1
    if rc == 3:
        eprint("ERROR: setup needed (the tray will not retry). Last log lines:")
        eprint(tail(LOG, 12))
        return 3
    eprint("Failed to connect. Last log lines:")
    eprint(tail(LOG, 25))
    return 1


def our_worker_pids():
    import psutil
    me = os.getpid()
    out = []
    for p in psutil.process_iter(["pid", "name"]):
        name = (p.info.get("name") or "").lower()
        if p.info["pid"] != me and name.startswith("python"):
            try:
                cl = [a.lower() for a in p.cmdline()]
            except Exception:
                continue
            if any(os.path.basename(a) == "ntu_vpn.py" for a in cl) and "_run" in cl:
                out.append(p.info["pid"])
    return out


def kill_tree(pid, timeout=3):
    import psutil
    try:
        parent = psutil.Process(pid)
        procs = parent.children(recursive=True) + [parent]
    except psutil.Error:
        return
    for p in procs:
        try:
            p.terminate()
        except psutil.Error:
            pass
    _, alive = psutil.wait_procs(procs, timeout=timeout)
    for p in alive:                     # still running: force it
        try:
            p.kill()
        except psutil.Error:
            pass
    if alive:
        psutil.wait_procs(alive, timeout=timeout)


def cmd_off():
    if not IS_WIN:
        die("This is the Windows version.")
    try:
        os.remove(WANT)   # explicit disconnect: stop auto-reconnect
    except OSError:
        pass
    killed = False
    # The elevated helper keeps openconnect running only while our worker holds its pipe. Ending
    # the worker (and its Chromium) makes the helper stop the tunnel cleanly (Ctrl+C to openconnect).
    pids = set(our_worker_pids())
    lp = runlock_pid()
    if lp and pid_alive(lp) and is_ours(lp) and lp != os.getpid():
        pids.add(lp)
    for pid in pids:
        kill_tree(pid)
        killed = True
    asked_task = False
    for i in range(16):
        up = vpn_up()
        if not up and not vpn_connecting():
            break
        if up and not asked_task and (not killed or i >= 6):
            run([SCHTASKS, "/Run", "/TN", TASK_DISCONNECT], timeout=15)
            asked_task = True
        time.sleep(0.5)
    holder = runlock_pid()
    if not (holder and pid_alive(holder) and is_ours(holder)) and not (holder is None and runlock_age() < 10):
        remove_stale_runlock(holder)
    if not vpn_up():
        try:
            os.remove(UPFILE)
        except OSError:
            pass
    if vpn_up() or vpn_connecting():
        eprint("Still up — check: .\\ntu-vpn.cmd log")
        return 1
    print("Disconnected.")
    return 0


# ---------------------------------------------------------------- the background worker

class _Log:
    """sys.stdout/stderr for the console-less worker: everything goes to vpn.log, flushed."""
    encoding, errors, closed = "utf-8", "replace", False

    def __init__(self, path):
        self.f = open(path, "a", encoding="utf-8", errors="replace")

    def write(self, s):
        self.f.write(s)
        self.f.flush()
        return len(s)

    def flush(self):
        self.f.flush()

    def isatty(self):
        return False

    def fileno(self):
        return self.f.fileno()


def log(msg):
    print(msg, flush=True)


def _pipe_lines(f):
    buf = b""
    while True:
        try:
            chunk = f.read(4096)
        except OSError:
            break
        if not chunk:
            break
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            yield line.decode("utf-8", "replace").rstrip("\r")
    if buf:
        yield buf.decode("utf-8", "replace")


def open_helper_pipe(sid, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        try:
            return open(pipe_name(sid), "r+b", buffering=0)
        except FileNotFoundError:
            pass
        except OSError:      # ERROR_PIPE_BUSY: the helper is between instances
            pass
        time.sleep(0.3)
    return None


def pipe_owner_sid(f):
    """The owner of the pipe behind file object f, as a string SID (Windows only)."""
    import msvcrt
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_info = advapi32.GetSecurityInfo
    get_info.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD] + [ctypes.POINTER(ctypes.c_void_p)] * 5
    get_info.restype = wintypes.DWORD
    sid_to_text = advapi32.ConvertSidToStringSidW
    sid_to_text.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    sid_to_text.restype = wintypes.BOOL
    local_free = kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p
    se_kernel_object, owner_security_information = 6, 1
    owner, sd = ctypes.c_void_p(), ctypes.c_void_p()
    err = get_info(msvcrt.get_osfhandle(f.fileno()), se_kernel_object, owner_security_information,
                   ctypes.byref(owner), None, None, None, ctypes.byref(sd))
    if err:
        raise OSError(err, "GetSecurityInfo failed")
    try:
        text = ctypes.c_void_p()
        if not sid_to_text(owner, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(text.value)
        finally:
            local_free(text)
    finally:
        local_free(sd)


def pipe_server_problem(f):
    """None if the pipe behind f is owned by SYSTEM or Administrators, else what is wrong.

    Pipe names are machine-wide and the SID in ours is no secret, so another account could create
    a pipe with that name first. It would own that pipe itself, and it cannot make SYSTEM the owner."""
    try:
        owner = pipe_owner_sid(f)
    except (OSError, ImportError, AttributeError) as e:
        return "cannot check who owns the helper's pipe (%s)" % e
    if owner in TRUSTED_PIPE_OWNERS:
        return None
    return ("the helper's pipe is owned by %s, not SYSTEM: refusing to send the session cookie. "
            "Another program may be posing as the helper; if this persists, run .\\ntu-vpn.cmd harden" % owner)


def start_helper(sid, timeout=45):
    """Start the Connect task and open the helper's pipe -> (pipe, None, 0) or (None, problem, rc).

    The tasks use IgnoreNew, and Task Scheduler silently drops a /Run while the previous helper is
    still stopping (up to ~13 s after a disconnect), so /Run is repeated until the pipe opens.
    Nothing is sent before the pipe is known to be the helper's (pipe_server_problem)."""
    end = time.time() + timeout
    while True:
        try:
            r = run([SCHTASKS, "/Run", "/TN", TASK_CONNECT], timeout=15)
        except (OSError, subprocess.TimeoutExpired) as e:
            return None, "cannot run schtasks: %s" % e, 3
        if r.returncode != 0:
            return None, "your account cannot start the helper task: %s" % (r.stderr or r.stdout).strip(), 3
        f = open_helper_pipe(sid, timeout=max(0.5, min(5.0, end - time.time())))
        if f is not None:
            problem = pipe_server_problem(f)
            if problem is None:
                return f, None, 0
            try:
                f.close()
            except OSError:
                pass
            return None, problem, 3
        if time.time() >= end:
            return None, ("the helper task started but its pipe never appeared "
                          "(is the task enabled? try: .\\ntu-vpn.cmd harden)"), 1


def contain_children():
    """Put this worker in a Job Object that kills whatever is still in it when the worker ends
    (normally, crashed, or killed by `off`), so no Playwright driver, Chromium or openconnect
    --authenticate outlives it. Returns the job handle (keep it: it closes when the process exits)."""
    if not IS_WIN:
        return None
    from ctypes import wintypes

    class IoCounters(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class BasicLimits(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong), ("PerJobUserTimeLimit", ctypes.c_longlong),
                    ("LimitFlags", wintypes.DWORD), ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t), ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class ExtendedLimits(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", BasicLimits), ("IoInfo", IoCounters),
                    ("ProcessMemoryLimit", ctypes.c_size_t), ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.SetInformationJobObject.restype = wintypes.BOOL
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.AssignProcessToJobObject.restype = wintypes.BOOL
    k32.GetCurrentProcess.argtypes = []
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    job = k32.CreateJobObjectW(None, None)
    if not job:
        return None
    info = ExtendedLimits()
    info.BasicLimitInformation.LimitFlags = 0x2000      # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):  # ExtendedLimitInformation
        return None
    if not k32.AssignProcessToJobObject(job, k32.GetCurrentProcess()):
        return None
    return job


_URL_TAIL = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*:(?://)?[^\s?#'\"<>]*)[?#][^\s'\"<>]*")
_SECRET_KV = re.compile(r"(?i)((?:prelogin-cookie|portal-userauthcookie|authcookie|cookie|token|saml\w*)"
                        r"\s*[=:]\s*)[^\s&;,'\"]+")
_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/_=-]{40,}")


def describe_exc(e):
    """An exception for the log: its type and message, without query strings, fragments, cookie
    values or long tokens (a urllib or Playwright error can quote a whole SAML or callback URL)."""
    msg = " ".join(str(e).split())
    msg = _URL_TAIL.sub(r"\1?<redacted>", msg)
    msg = _SECRET_KV.sub(r"\1<redacted>", msg)
    msg = _LONG_TOKEN.sub("<redacted>", msg)
    if len(msg) > 300:
        msg = msg[:300] + "..."
    return "%s: %s" % (type(e).__name__, msg) if msg else type(e).__name__


def drop_old_screenshot(max_age_s=7 * 86400):
    """login-failed.png shows the last failed sign-in page; don't keep it around for long."""
    try:
        if time.time() - os.path.getmtime(FAILSHOT) > max_age_s:
            os.remove(FAILSHOT)
    except OSError:
        pass


def watch_up(stop):
    was = False
    while not stop.is_set():
        up = vpn_up()
        if up and not was:
            try:
                with open(UPFILE, "w", encoding="utf-8") as f:
                    json.dump({"since": int(time.time())}, f)
            except OSError:
                pass
            try:
                os.remove(FAILSHOT)     # the sign-in worked: the old failure screenshot is moot
            except OSError:
                pass
            log("[ntu-vpn] tunnel is up (adapter %s)" % ADAPTER)
        if was and not up:
            try:
                os.remove(UPFILE)
            except OSError:
                pass
        was = up
        stop.wait(1)


def run_connect():
    import gp_login
    try:
        creds = gp_login.load_creds()
    except gp_login.SetupError as e:
        log("[ntu-vpn] " + str(e))
        return 3
    problem = harden_problem()
    if problem:
        log("[ntu-vpn] %s. Run: .\\ntu-vpn.cmd harden" % problem)
        return 3
    sid = user_sid()
    cfg = load_config()
    try:
        host, cookie = gp_login.login_for_tunnel(
            PORTAL, [PROT_OC], creds, BROWSER_STATE, STATE, log,
            headful=os.environ.get("HEADFUL") == "1", gateway_pref=cfg.get("gateway"))
    except gp_login.SetupError as e:
        log("[ntu-vpn] setup needed: " + str(e))
        return 3
    except gp_login.LoginError as e:
        log("[ntu-vpn] login automation failed: %s" % e)
        return 1
    finally:
        creds = None
    log("[ntu-vpn] got session for %s, starting the tunnel via the helper task" % host)
    pipe, problem, prc = start_helper(sid)
    if pipe is None:
        log("[ntu-vpn] " + problem)
        return prc
    rc = None
    stop = threading.Event()
    try:
        pipe.write(("host=%s\ncookie=%s\nend\n" % (host, cookie)).encode("utf-8"))
        cookie = None
        threading.Thread(target=watch_up, args=(stop,), daemon=True).start()
        for line in _pipe_lines(pipe):
            if line.startswith("EXIT "):
                try:
                    rc = int(line[5:].strip())
                except ValueError:
                    rc = 1
            elif line.startswith("OC "):
                log(line[3:])
            elif line.startswith("HELPER "):
                log("[helper] " + line[7:])
            elif line:
                log("[helper] " + line)
    finally:
        stop.set()
        try:
            pipe.close()
        except OSError:
            pass
    if rc is None:
        log("[ntu-vpn] helper closed the pipe without an exit code")
        return 1
    log("[ntu-vpn] openconnect exited rc=%s" % rc)
    return 3 if rc == 3 else (0 if rc == 0 else 1)


def cmd_run():
    ensure_state()
    sys.stdout = sys.stderr = _Log(LOG)
    if os.path.isdir(RUNLOCK):
        write_runlock_pid(os.getpid())
    log("=== %s connecting to %s" % (now_str(), PORTAL))   # marker, like macOS
    global _JOB
    _JOB = contain_children()
    if IS_WIN and not _JOB:
        log("[ntu-vpn] note: no job object; if this worker is killed, its browser may outlive it")
    drop_old_screenshot()
    rc = 1
    try:
        rc = run_connect()
    except KeyboardInterrupt:
        rc = 130
    except Exception as e:   # never leave the lock behind
        log("[ntu-vpn] unexpected error: %s" % describe_exc(e))
        rc = 1
    finally:
        try:
            os.remove(UPFILE)
        except OSError:
            pass
        release_runlock(only_if_pid=os.getpid())
        log("=== %s worker exited rc=%s" % (now_str(), rc))
    return rc


# ---------------------------------------------------------------- main

_JOB = None   # the worker's job object handle (cmd_run)


def main(argv):
    for stream in (sys.stdout, sys.stderr):   # "…", "—" or a non-Latin user name in a path must
        try:                                  # never crash a redirected cp1252 stdout
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    cmd = argv[1] if len(argv) > 1 else "on"
    if cmd == "setup":
        return cmd_setup(reset="--reset" in argv[2:])
    if cmd == "harden":
        return cmd_harden()
    if cmd == "on":
        return cmd_on()
    if cmd == "off":
        return cmd_off()
    if cmd == "status":
        return cmd_status()
    if cmd == "log":
        print(tail(LOG, 40))
        return 0
    if cmd == "code":
        return cmd_code()
    if cmd == "setkey":
        return cmd_setkey()
    if cmd == "_run":
        return cmd_run()
    if cmd == "tray":
        start_tray()
        return 0
    if cmd == "tray-install":
        return tray_install()
    if cmd == "tray-uninstall":
        return tray_uninstall()
    eprint("Usage: .\\ntu-vpn.cmd {setup [--reset]|harden|on|off|status|log|code|setkey|tray|tray-install|tray-uninstall}")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except KeyboardInterrupt:
        eprint("\nCancelled.")
        sys.exit(130)
