#!/usr/bin/env python3
"""NTU VPN tray icon for Windows (pystray).

Talks only to ntu_vpn.py through the interface contract (../docs/windows-porting-guide.md, §8):
  status -> 0 Connected (+ 'since=<epoch>'), 2 Connecting, 1 Not connected
  on     -> 0 ok, 3 setup needed, other non-zero failed
  off    -> disconnect / cancel
Server shortcuts come from %LOCALAPPDATA%\\ntu-vpn\\servers.json:
  [{"name": "...", "host": "...", "user": "..."}]

Auto-reconnect: NTU ends every session after 5 h (and after ~60 min idle). While the
want-up marker exists (created by 'on', removed by 'off') and the VPN is down, the tray reconnects.
Failed tries back off (0 s, 30 s, 2 min) and pause after 3 in a row, so a wrong password can't
hammer Microsoft's login. Exit code 3 pauses at once. A manual Connect resets the counter.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "ntu_vpn.py")
STATE = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "ntu-vpn")
LOG = os.path.join(STATE, "vpn.log")
SERVERS = os.path.join(STATE, "servers.json")
WANT = os.path.join(STATE, "want-up")
BACKOFF_S = [0, 30, 120]
POLL_S = 3
STATUS_TIMEOUT_S = 8
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_CONSOLE = 0x00000010
SETUP_HINT = "Setup needed — see log"   # exit code 3: missing setup, or credentials Microsoft refused

# Conservative: host is a hostname/IPv4/IPv6, user a POSIX-ish login. Neither may start with '-'.
HOST_RE = re.compile(r"^[A-Za-z0-9_.:\[\]][A-Za-z0-9_.:\[\]-]*$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")


def parse_status(rc, out):
    """-> (state, since_epoch|None); state in up/connecting/down."""
    since = None
    for line in (out or "").splitlines():
        m = re.match(r"^since=(\d+)\s*$", line.strip())
        if m:
            since = int(m.group(1))
    if rc == 0:
        return "up", since
    if rc == 2:
        return "connecting", None
    return "down", None


def poll_status(run=None):
    """One `status` call -> (state, since), or None when it failed or took too long. A slow or failed
    call says nothing about the tunnel: treating it as "down" would flash the wrong icon and start
    a needless auto-reconnect."""
    try:
        r = (run or run_cli)("status", wait=True)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return parse_status(r.returncode, r.stdout)


def fmt_duration(since, now=None):
    if not since:
        return " (just now)"
    mins = max(0, int(((now or time.time()) - since) // 60))
    if mins < 1:
        return " (just now)"
    return " (%dh %dm)" % (mins // 60, mins % 60)


def load_servers(path=SERVERS):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return []
    out = []
    if not isinstance(data, list):
        return out
    for s in data:
        if not isinstance(s, dict):
            continue
        host = str(s.get("host") or "")
        user = str(s.get("user") or "")
        if not HOST_RE.match(host) or (user and not USER_RE.match(user)):
            continue
        out.append((str(s.get("name") or host), host, user))
    return out


def vscode_url(host, user):
    return "vscode://vscode-remote/ssh-remote+%s" % host + ("/home/%s" % user if user else "")


class TrayModel:
    """The tray's state machine, without any UI (unit-tested on its own).

    spawn(arg) starts 'ntu_vpn.py <arg>' and returns an object with poll()/returncode, or None.
    notify(msg) shows a toast. want_up() tells whether the want-up marker exists.
    """

    def __init__(self, spawn, notify, want_up, clock=time.time):
        self.spawn, self.notify, self.want_up, self.clock = spawn, notify, want_up, clock
        self.on_proc = self.off_proc = None
        self.user_cancelled = False
        self.last_failed = None  # None | 'fail' | 'setup'
        self.state, self.since, self.local_since = "down", None, None
        self.auto_fails, self.next_auto_at = 0, 0.0
        self.auto_attempt = self.auto_paused = self.was_up = False

    # ---- user actions
    def connect(self):
        if self.on_proc or self.off_proc:
            return
        self.last_failed, self.user_cancelled = None, False
        self.auto_paused, self.auto_fails, self.auto_attempt = False, 0, False
        self.on_proc = self.spawn("on")
        if not self.on_proc:
            self.last_failed = "fail"
            self.notify("Cannot run %s" % SCRIPT)

    def disconnect(self):
        if self.off_proc:
            return
        if self.on_proc:
            self.user_cancelled = True
        self.off_proc = self.spawn("off")

    def action(self):
        if self.state == "up" or self.connecting():
            self.disconnect()
        else:
            self.connect()

    # ---- derived state
    def connecting(self):
        return self.state != "up" and (self.on_proc is not None or self.state == "connecting")

    def disconnecting(self):
        return self.off_proc is not None

    # ---- one poll result
    def apply_status(self, state, since):
        self.state, self.since = state, since
        up = state == "up"
        if self.off_proc and self.off_proc.poll() is not None:
            self.off_proc = None
        if self.on_proc and self.on_proc.poll() is not None:
            rc = self.on_proc.returncode
            if rc != 0 and not self.user_cancelled and not up:
                self.last_failed = "setup" if rc == 3 else "fail"
                if self.auto_attempt:
                    self.auto_fails += 1
                    if rc == 3 or self.auto_fails >= len(BACKOFF_S):
                        self.auto_paused = True
                        self.notify(SETUP_HINT if rc == 3 else
                                    "Auto-reconnect paused after %d failed tries — see log" % self.auto_fails)
                    else:
                        self.next_auto_at = self.clock() + BACKOFF_S[self.auto_fails]
                else:
                    self.notify(SETUP_HINT if rc == 3 else "Connect failed — see log")
            self.on_proc, self.user_cancelled, self.auto_attempt = None, False, False
        if up:
            self.auto_fails, self.auto_paused, self.last_failed = 0, False, None
        if (not up and state != "connecting" and not self.on_proc and not self.off_proc
                and not self.auto_paused and self.want_up() and self.clock() >= self.next_auto_at):
            proc = self.spawn("on")
            if proc:
                if self.auto_fails == 0:
                    self.notify("VPN dropped (session limit or network) — reconnecting…" if self.was_up
                                else "Reconnecting NTU VPN…")
                self.on_proc, self.auto_attempt, self.last_failed = proc, True, None
        self.was_up = up
        if up and not self.local_since:
            self.local_since = self.clock()
        if not up:
            self.local_since = None

    # ---- what the menu shows
    def header(self):
        if self.disconnecting():
            return "NTU VPN — Disconnecting…"
        if self.state == "up":
            return "NTU VPN — Connected" + fmt_duration(self.since or self.local_since, self.clock())
        if self.connecting():
            return "NTU VPN — Connecting…"
        return "NTU VPN — Not connected"

    def notice(self):
        if self.disconnecting() or self.state == "up" or self.connecting():
            return None
        if self.last_failed == "fail":
            return "Last connect failed — Show Log"
        if self.last_failed == "setup":
            return SETUP_HINT
        return None

    def action_label(self):
        if self.disconnecting():
            return None
        if self.state == "up":
            return "Disconnect"
        if self.connecting():
            return "Cancel"
        return "Connect"

    def icon_kind(self):
        if self.state == "up":
            return "up"
        if self.connecting() or self.disconnecting():
            return "busy"
        return "down"


# ---------------------------------------------------------------- Windows UI

def _python_for_cli():
    d = os.path.dirname(sys.executable)
    p = os.path.join(d, "python.exe")
    return p if os.path.exists(p) else sys.executable


def run_cli(arg, wait=False):
    argv = [_python_for_cli(), SCRIPT, arg]
    if wait:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
                              timeout=STATUS_TIMEOUT_S, creationflags=CREATE_NO_WINDOW)
    try:
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
    except OSError:
        return None


def make_icon(kind, size=64):
    """A shield drawn with Pillow: green = connected, amber = busy, grey with a slash = off."""
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    s = size / 64.0
    pts = [(32, 4), (56, 12), (56, 30), (50, 46), (32, 60), (14, 46), (8, 30), (8, 12)]
    pts = [(x * s, y * s) for x, y in pts]
    colors = {"up": (34, 139, 84, 255), "busy": (214, 150, 20, 255), "down": (120, 120, 120, 255)}
    c = colors[kind]
    if kind == "down":
        d.polygon(pts, outline=c, fill=(255, 255, 255, 40), width=int(5 * s))
        d.line([(14 * s, 54 * s), (52 * s, 8 * s)], fill=c, width=int(6 * s))
    elif kind == "busy":
        d.polygon(pts, outline=c, fill=(255, 255, 255, 40), width=int(5 * s))
        d.polygon([(32 * s, 4 * s), (32 * s, 60 * s), (14 * s, 46 * s), (8 * s, 30 * s), (8 * s, 12 * s)],
                  fill=c)
    else:
        d.polygon(pts, fill=c)
        d.line([(20 * s, 32 * s), (29 * s, 41 * s), (45 * s, 22 * s)], fill=(255, 255, 255, 255),
               width=int(6 * s))
    return img


class TrayApp:
    def __init__(self):
        import pystray
        self.pystray = pystray
        self.lock = threading.RLock()
        self.stop_evt = threading.Event()
        self.servers = []
        self.icons = {k: make_icon(k) for k in ("up", "busy", "down")}
        self.model = TrayModel(self._spawn, self._notify, lambda: os.path.exists(WANT))
        self.icon = pystray.Icon("ntu-vpn", self.icons["down"], "NTU VPN", menu=self._menu())

    # ---- plumbing
    def _spawn(self, arg):
        return run_cli(arg)

    def _notify(self, msg):
        try:
            self.icon.notify(msg, "NTU VPN")
        except Exception:
            pass

    def _menu(self):
        P = self.pystray
        m = self.model

        def server_menu(host, user):
            target = "%s@%s" % (user, host) if user else host
            return P.Menu(
                P.MenuItem("Open in Terminal", lambda *_: self._open_ssh(target),
                           enabled=lambda item: m.state == "up"),
                P.MenuItem("Open in VS Code", lambda *_: self._open_url(vscode_url(host, user)),
                           enabled=lambda item: m.state == "up"))

        def servers():
            for name, host, user in self.servers:
                yield P.MenuItem("%s  (%s)" % (name, host), server_menu(host, user))

        return P.Menu(
            P.MenuItem(lambda item: m.header(), None, enabled=False),
            P.MenuItem(lambda item: m.notice() or "-", self._show_log,
                       visible=lambda item: m.notice() is not None),
            P.Menu.SEPARATOR,
            P.MenuItem(lambda item: m.action_label() or "-", self._on_action,
                       visible=lambda item: m.action_label() is not None),
            P.Menu.SEPARATOR,
            P.MenuItem("Servers", P.Menu(servers), visible=lambda item: bool(self.servers)),
            P.MenuItem("Show Log", self._show_log),
            P.Menu.SEPARATOR,
            P.MenuItem("Quit", self._quit))

    def _render(self):
        m = self.model
        try:
            self.icon.icon = self.icons[m.icon_kind()]
            self.icon.title = m.header()[:120]
            self.icon.update_menu()
        except Exception:
            pass

    # ---- actions (never block the UI thread)
    def _on_action(self, *_):
        with self.lock:
            self.model.action()
        self._render()

    def _show_log(self, *_):
        try:
            os.startfile(LOG)  # noqa: S606 (fixed path)
        except OSError:
            self._notify("No log yet: " + LOG)

    def _open_url(self, url):
        try:
            os.startfile(url)
        except OSError:
            self._notify("Cannot open " + url.split("+")[0])

    def _open_ssh(self, target):
        wt = shutil.which("wt.exe")
        try:
            if wt:
                subprocess.Popen([wt, "new-tab", "ssh", target])
            else:
                subprocess.Popen(["ssh", target], creationflags=CREATE_NEW_CONSOLE)
        except OSError:
            self._notify("ssh not found (install Windows' OpenSSH client)")

    def _quit(self, *_):
        self.stop_evt.set()
        self.icon.stop()

    # ---- polling
    def _poll_loop(self):
        while not self.stop_evt.is_set():
            st = poll_status()
            with self.lock:
                if st is not None:          # unknown this round: keep the last state
                    self.model.apply_status(*st)
                self.servers = load_servers()
            self._render()
            self.stop_evt.wait(POLL_S)

    def run(self):
        def setup(icon):
            icon.visible = True
            threading.Thread(target=self._poll_loop, daemon=True).start()
        self.icon.run(setup=setup)


def single_instance():
    import ctypes
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateMutexW.restype = ctypes.c_void_p
    h = k32.CreateMutexW(None, False, "Local\\auto-ntu-login-tray")
    if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
        sys.exit(0)
    return h  # keep the handle for the process lifetime


_MUTEX = None  # held for the process lifetime: one tray per user session


def main():
    global _MUTEX
    os.makedirs(STATE, exist_ok=True)
    _MUTEX = single_instance()
    TrayApp().run()


if __name__ == "__main__":
    main()
