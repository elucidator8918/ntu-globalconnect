#!/usr/bin/env python3
"""NTU VPN tray icon for Ubuntu (GNOME + AppIndicator).

Talks only to ../ntu-vpn.sh via the interface contract:
  status -> 0 Connected (+ 'since=<epoch>'), 2 Connecting, 1 Not connected
  on     -> 0 ok, 3 setup needed, other non-zero failed
  off    -> disconnect / cancel
Server shortcuts come from ~/.ntu-vpn/servers.json:
  [{"name": "...", "host": "...", "user": "..."}]
"""
import fcntl
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time

APT_HINT = ("sudo apt install python3-gi gir1.2-gtk-3.0 "
            "gir1.2-ayatanaappindicator3-0.1 libnotify-bin\n"
            "On GNOME also enable the 'Ubuntu AppIndicators' extension "
            "(gnome-shell-extension-appindicator).")

try:
    import gi
    gi.require_version("Gtk", "3.0")
    gi.require_version("AyatanaAppIndicator3", "0.1")
    from gi.repository import AyatanaAppIndicator3 as AppIndicator, GLib, Gtk
except (ImportError, ValueError) as e:  # ValueError: typelib missing
    sys.stderr.write(f"ntu-vpn-tray: missing GTK/AppIndicator bindings ({e}).\n"
                     f"Install with:\n  {APT_HINT}\n")
    sys.exit(1)

HERE = os.path.dirname(os.path.realpath(__file__))
SCRIPT = os.path.normpath(os.path.join(HERE, "..", "ntu-vpn.sh"))
STATE = os.path.expanduser("~/.ntu-vpn")
LOG = os.path.join(STATE, "vpn.log")
SERVERS = os.path.join(STATE, "servers.json")
WANT = os.path.join(STATE, "want-up")  # created by 'on', removed by 'off'
# Auto-reconnect: NTU ends every session after 5 h (and ~60 min idle). If want-up exists and the
# VPN is down, reconnect; back off after failures and pause after 3 in a row (never hammer the login).
BACKOFF_S = [0, 30, 120]
# Flaky Wi-Fi: gpclient keeps running while its tunnel is down (status "Reconnecting."). If that lasts
# KICK_AFTER_S, drop the stuck tunnel (want-up stays) so a fresh connect follows. A connect that fails
# with no network (exit 4) is retried every NET_RETRY_S and never counts toward the pause.
KICK_AFTER_S, NET_RETRY_S = 150, 15
POLL_S = 3
STATUS_TIMEOUT_S = 5

ICON_UP = "network-vpn-symbolic"
ICON_BUSY = "network-vpn-acquiring-symbolic"
ICON_DOWN = "network-vpn-disconnected-symbolic"

# Conservative: host is a hostname/IPv4/IPv6, user a POSIX-ish login.
# Neither may start with '-' (would be parsed as an ssh option).
HOST_RE = re.compile(r"^[A-Za-z0-9_.:\[\]][A-Za-z0-9_.:\[\]-]*$")
USER_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")


def run_script(arg):
    # Argument list, no shell.
    return ["/bin/bash", SCRIPT, arg]


def parse_status(rc, out):
    """-> (state, since_epoch|None); state in up/connecting/down."""
    since = None
    for line in out.splitlines():
        m = re.match(r"^since=(\d+)\s*$", line.strip())
        if m:
            since = int(m.group(1))
    if rc == 0:
        return "up", since
    if rc == 2:
        if out.startswith("Reconnecting."):
            m = re.search(r"^down=(\d+)", out, re.M)
            return "reconnecting", int(m.group(1)) if m else 0
        return "connecting", None
    return "down", None


def fmt_duration(since, now=None):
    if not since:
        return " (just now)"
    mins = max(0, int(((now or time.time()) - since) // 60))
    if mins < 1:
        return " (just now)"
    return f" ({mins // 60}h {mins % 60}m)"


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
        name = str(s.get("name") or host)
        out.append((name, host, user))
    return out


def terminal_cmd(host, user):
    target = f"{user}@{host}" if user else host
    ssh = ["ssh", "--", target]
    if shutil.which("gnome-terminal"):
        return ["gnome-terminal", "--"] + ssh
    if shutil.which("x-terminal-emulator"):
        return ["x-terminal-emulator", "-e"] + ssh
    return None


def vscode_url(host, user):
    return f"vscode://vscode-remote/ssh-remote+{host}" + (f"/home/{user}" if user else "")


def spawn(argv):
    try:
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                start_new_session=True)
    except OSError:
        return None


def notify(msg):
    if shutil.which("notify-send"):
        spawn(["notify-send", "-a", "NTU VPN", "-i", ICON_DOWN, "NTU VPN", msg])


def single_instance():
    os.makedirs(STATE, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(STATE, "tray.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        sys.stderr.write("ntu-vpn-tray: already running.\n")
        sys.exit(0)
    return fd  # keep open for process lifetime


class Tray:
    def __init__(self):
        self.on_proc = None
        self.off_proc = None
        self.user_cancelled = False
        self.last_failed = None  # None | 'fail' | 'setup'
        self.state, self.since, self.local_since = "down", None, None
        self._down_s = 0
        self.polling = False
        self.servers_key = None
        self.auto_fails, self.next_auto_at = 0, 0.0
        self.auto_attempt, self.auto_paused, self.was_up = False, False, False
        self.kick_proc, self.kicked, self.net_waiting, self.net_notified = None, False, False, False

        self.ind = AppIndicator.Indicator.new(
            "ntu-vpn", ICON_DOWN, AppIndicator.IndicatorCategory.SYSTEM_SERVICES)
        self.ind.set_status(AppIndicator.IndicatorStatus.ACTIVE)
        self.ind.set_title("NTU VPN")
        self._build_menu()
        self._render()
        self._poll()
        GLib.timeout_add_seconds(POLL_S, self._poll)

    # ---- menu (built once; servers part rebuilt only when the file changes)
    def _item(self, label, cb=None):
        it = Gtk.MenuItem(label=label)
        if cb:
            it.connect("activate", lambda *_: cb())
        else:
            it.set_sensitive(False)
        return it

    def _build_menu(self):
        m = Gtk.Menu()
        self.header = self._item("NTU VPN")
        self.notice = self._item("", self._show_log)
        self.act = self._item("Connect", self._on_action)
        self.act.set_sensitive(True)
        for w in (self.header, self.notice, Gtk.SeparatorMenuItem(), self.act,
                  Gtk.SeparatorMenuItem()):
            m.append(w)
        self.servers_anchor = len(m.get_children())
        self.server_items = []
        self.server_sep = Gtk.SeparatorMenuItem()
        m.append(self.server_sep)
        m.append(self._item("Show Log", self._show_log))
        m.append(Gtk.SeparatorMenuItem())
        m.append(self._item("Quit", Gtk.main_quit))
        m.show_all()
        self.menu = m
        self.ind.set_menu(m)

    def _sync_servers(self):
        servers = load_servers()
        if servers == self.servers_key:
            return
        self.servers_key = servers
        for w in self.server_items:
            self.menu.remove(w)
        self.server_items = []
        for i, (name, host, user) in enumerate(servers):
            parent = Gtk.MenuItem(label=f"{name}  ({host})")
            sub = Gtk.Menu()
            sub.append(self._item("Open in Terminal",
                                  lambda h=host, u=user: self._open_term(h, u)))
            sub.append(self._item("Open in VS Code",
                                  lambda h=host, u=user: spawn(["xdg-open", vscode_url(h, u)])))
            parent.set_submenu(sub)
            self.menu.insert(parent, self.servers_anchor + i)
            self.server_items.append(parent)
        self.menu.show_all()
        self.server_sep.set_visible(bool(servers))  # after show_all, which would re-show it

    def _open_term(self, host, user):
        argv = terminal_cmd(host, user)
        if not argv or not spawn(argv):
            notify("No terminal found (install gnome-terminal).")

    def _show_log(self):
        spawn(["xdg-open", LOG])

    # ---- actions (all async)
    def _on_action(self):
        if self.state == "up" or self._connecting():
            self._disconnect()
        else:
            self._connect()

    def _connect(self):
        if self.on_proc or self.off_proc:
            return
        self.last_failed, self.user_cancelled = None, False
        self.auto_paused, self.auto_fails, self.auto_attempt = False, 0, False
        self.net_waiting = self.net_notified = False
        self.on_proc = spawn(run_script("on"))
        if not self.on_proc:
            self.last_failed = "fail"
            notify(f"Cannot run {SCRIPT}")
        self._render()

    def _disconnect(self):
        if self.off_proc:
            return
        if self.on_proc:
            self.user_cancelled = True
        self.net_waiting = self.net_notified = False
        self.off_proc = spawn(run_script("off"))
        self._render()

    def _connecting(self):
        return self.state != "up" and (self.on_proc is not None or self.kick_proc is not None
                                       or self.state in ("connecting", "reconnecting"))

    # ---- polling: status runs in a worker thread; results applied on main loop
    def _poll(self):
        if not self.polling:
            self.polling = True
            threading.Thread(target=self._status_worker, daemon=True).start()
        return True

    def _status_worker(self):
        try:
            r = subprocess.run(run_script("status"), stdin=subprocess.DEVNULL,
                               capture_output=True, text=True, timeout=STATUS_TIMEOUT_S)
            res = parse_status(r.returncode, r.stdout)
        except (OSError, subprocess.TimeoutExpired):
            res = ("down", None)
        GLib.idle_add(self._apply_status, res)

    def _apply_status(self, res):
        self.polling = False
        self.state, self.since = res
        up = self.state == "up"
        self._down_s = self.since if self.state == "reconnecting" else 0
        down_s = self.since if self.state == "reconnecting" else 0
        if self.state == "reconnecting":
            self.since = None
        if self.off_proc and self.off_proc.poll() is not None:
            self.off_proc = None
        if self.on_proc and self.on_proc.poll() is not None:
            rc = self.on_proc.returncode
            if rc == 4 and not self.user_cancelled and not up:
                self.net_waiting, self.last_failed = True, None
                self.next_auto_at = time.time() + NET_RETRY_S
                if not self.net_notified:
                    notify("No network — will reconnect when Wi-Fi is back")
                    self.net_notified = True
            elif rc != 0 and not self.user_cancelled and not up:
                self.last_failed = "setup" if rc == 3 else "fail"
                if self.auto_attempt:
                    self.auto_fails += 1
                    if rc == 3 or self.auto_fails >= len(BACKOFF_S):
                        self.auto_paused = True
                        notify("Setup needed — run: ntu-vpn.sh harden" if rc == 3 else
                               f"Auto-reconnect paused after {self.auto_fails} failed tries — see log")
                    else:
                        self.next_auto_at = time.time() + BACKOFF_S[self.auto_fails]
                else:
                    notify("Setup needed — run: ntu-vpn.sh harden" if rc == 3
                           else "Connect failed — see log")
            self.on_proc, self.user_cancelled, self.auto_attempt = None, False, False
        if self.kick_proc and self.kick_proc.poll() is not None:
            self.kick_proc = None
        if up or (self.state != "reconnecting" and not self.net_waiting):
            self.kicked = False
        if up:
            self.auto_fails, self.auto_paused, self.last_failed = 0, False, None
            self.net_waiting = self.net_notified = False
        if (self.state == "reconnecting" and down_s >= KICK_AFTER_S and not self.kicked
                and not self.kick_proc and not self.off_proc and os.path.exists(WANT)):
            notify(f"VPN tunnel stuck for {round(down_s / 60)} min — restarting the connection")
            self.kicked, self.kick_proc = True, spawn(run_script("_kick"))
        if (not up and self.state not in ("connecting", "reconnecting") and not self.on_proc
                and not self.off_proc and not self.kick_proc
                and not self.auto_paused and os.path.exists(WANT) and time.time() >= self.next_auto_at):
            proc = spawn(run_script("on"))
            if proc:
                if self.auto_fails == 0 and not self.net_waiting:
                    notify("VPN dropped (session limit or network) — reconnecting…" if self.was_up
                           else "Reconnecting NTU VPN…")
                self.on_proc, self.auto_attempt, self.last_failed = proc, True, None
        self.was_up = up
        if up and not self.local_since:
            self.local_since = time.time()
        if not up:
            self.local_since = None
        self._sync_servers()
        self._render()
        return False

    def _render(self):
        up = self.state == "up"
        connecting = self._connecting()
        disc = self.off_proc is not None
        self.ind.set_icon_full(ICON_UP if up else ICON_BUSY if (connecting or disc) else ICON_DOWN,
                               "NTU VPN")
        self.ind.set_label("NTU" if up else "…" if (connecting or disc) else "", "NTU")
        self.notice.hide()
        if disc:
            self.header.set_label("NTU VPN — Disconnecting…")
            self.act.hide()
        elif up:
            self.header.set_label("NTU VPN — Connected" + fmt_duration(self.since or self.local_since))
            self.act.set_label("Disconnect"); self.act.show()
        elif self.state == "reconnecting":
            self.header.set_label(f"NTU VPN — Reconnecting… (tunnel down {self._down_s} s)")
            self.act.set_label("Disconnect"); self.act.show()
        elif connecting:
            self.header.set_label("NTU VPN — Waiting for network…" if self.net_waiting
                                  else "NTU VPN — Connecting…")
            self.act.set_label("Cancel"); self.act.show()
        else:
            self.header.set_label("NTU VPN — Not connected")
            self.act.set_label("Connect"); self.act.show()
            if self.last_failed == "fail":
                self.notice.set_label("Last connect failed — Show Log"); self.notice.show()
            elif self.last_failed == "setup":
                self.notice.set_label("Setup needed — run: ntu-vpn.sh harden"); self.notice.show()
        for p in self.server_items:
            for it in p.get_submenu().get_children():
                it.set_sensitive(up)


def main():
    _lock = single_instance()  # noqa: F841
    if not os.path.isfile(SCRIPT):
        sys.stderr.write(f"ntu-vpn-tray: {SCRIPT} not found.\n")
    Tray()
    Gtk.main()


if __name__ == "__main__":
    main()
