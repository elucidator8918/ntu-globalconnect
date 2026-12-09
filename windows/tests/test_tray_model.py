"""TrayModel: the auto-reconnect state machine, without any UI."""
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import tray  # noqa: E402  (pystray is only imported when the UI starts)


class FakeProc:
    def __init__(self, arg):
        self.arg, self.returncode = arg, None

    def poll(self):
        return self.returncode

    def finish(self, rc):
        self.returncode = rc


class Harness:
    def __init__(self, want=True):
        self.t = 1000.0
        self.want = want
        self.spawned, self.notes = [], []
        self.m = tray.TrayModel(self.spawn, self.notes.append, lambda: self.want, clock=lambda: self.t)

    def spawn(self, arg):
        p = FakeProc(arg)
        self.spawned.append(p)
        return p

    def last(self, arg):
        return [p for p in self.spawned if p.arg == arg][-1]


class TrayModelTests(unittest.TestCase):
    def test_no_reconnect_without_want_up(self):
        h = Harness(want=False)
        h.m.apply_status("down", None)
        self.assertEqual(h.spawned, [])
        self.assertEqual(h.m.action_label(), "Connect")

    def test_reconnects_when_dropped(self):
        h = Harness()
        h.m.apply_status("up", 999)
        self.assertEqual(h.m.icon_kind(), "up")
        h.m.apply_status("down", None)                    # 5 h limit hit
        self.assertEqual([p.arg for p in h.spawned], ["on"])
        self.assertIn("dropped", h.notes[-1])
        self.assertEqual(h.m.action_label(), "Cancel")
        h.last("on").finish(0)
        h.m.apply_status("up", 1001)
        self.assertTrue(h.m.header().startswith("NTU VPN — Connected ("), h.m.header())

    def test_backoff_then_pause_after_three(self):
        h = Harness()
        h.m.apply_status("down", None)                     # attempt 1 at t=1000
        h.last("on").finish(1)
        h.m.apply_status("down", None)                     # fail 1 -> retry after 30 s
        self.assertEqual(len(h.spawned), 1)
        h.t += 29
        h.m.apply_status("down", None)
        self.assertEqual(len(h.spawned), 1)
        h.t += 2
        h.m.apply_status("down", None)                     # attempt 2
        self.assertEqual(len(h.spawned), 2)
        h.last("on").finish(1)
        h.m.apply_status("down", None)                     # fail 2 -> retry after 120 s
        h.t += 121
        h.m.apply_status("down", None)                     # attempt 3
        self.assertEqual(len(h.spawned), 3)
        h.last("on").finish(1)
        h.m.apply_status("down", None)                     # fail 3 -> paused
        self.assertTrue(h.m.auto_paused)
        self.assertIn("paused after 3", h.notes[-1])
        h.t += 10_000
        h.m.apply_status("down", None)
        self.assertEqual(len(h.spawned), 3)
        self.assertEqual(h.m.notice(), "Last connect failed — Show Log")
        h.m.connect()                                       # manual Connect resets everything
        self.assertEqual(len(h.spawned), 4)
        self.assertFalse(h.m.auto_paused)
        self.assertEqual(h.m.auto_fails, 0)

    def test_exit_3_pauses_at_once(self):
        h = Harness()
        h.m.apply_status("down", None)
        h.last("on").finish(3)
        h.m.apply_status("down", None)
        self.assertTrue(h.m.auto_paused)
        self.assertEqual(h.m.notice(), tray.SETUP_HINT)
        self.assertEqual(h.notes[-1], tray.SETUP_HINT)

    def test_cancel_is_not_a_failure(self):
        h = Harness(want=False)
        h.m.connect()
        h.m.apply_status("connecting", None)
        self.assertEqual(h.m.action_label(), "Cancel")
        h.m.action()                                        # Cancel -> off
        self.assertEqual(h.spawned[-1].arg, "off")
        self.assertEqual(h.m.header(), "NTU VPN — Disconnecting…")
        h.last("on").finish(1)
        h.last("off").finish(0)
        h.m.apply_status("down", None)
        self.assertIsNone(h.m.last_failed)
        self.assertEqual(h.notes, [])

    def test_explicit_off_is_never_undone(self):
        h = Harness()
        h.m.apply_status("up", 999)
        h.m.action()                                        # Disconnect
        h.want = False                                      # 'off' removed want-up
        h.last("off").finish(0)
        h.m.apply_status("down", None)
        self.assertEqual([p.arg for p in h.spawned], ["off"])

    def test_no_double_connect(self):
        h = Harness()
        h.m.connect()
        h.m.connect()
        self.assertEqual(len(h.spawned), 1)
        h.m.apply_status("connecting", None)               # script says connecting: don't start another
        self.assertEqual(len(h.spawned), 1)

    def test_success_resets_counters(self):
        h = Harness()
        h.m.apply_status("down", None)
        h.last("on").finish(1)
        h.m.apply_status("down", None)
        self.assertEqual(h.m.auto_fails, 1)
        h.t += 31
        h.m.apply_status("down", None)
        h.last("on").finish(0)
        h.m.apply_status("up", 1031)
        self.assertEqual(h.m.auto_fails, 0)
        self.assertIsNone(h.m.notice())


class Helpers(unittest.TestCase):
    def test_parse_status(self):
        self.assertEqual(tray.parse_status(0, "Connected.\nsince=123\n"), ("up", 123))
        self.assertEqual(tray.parse_status(2, "Connecting.\n"), ("connecting", None))
        self.assertEqual(tray.parse_status(1, "Not connected.\n"), ("down", None))

    def test_duration(self):
        self.assertEqual(tray.fmt_duration(None), " (just now)")
        self.assertEqual(tray.fmt_duration(0 + 1, now=1 + 3 * 3600 + 7 * 60), " (3h 7m)")

    def test_servers_validation(self):
        import json
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump([{"name": "lab", "host": "10.0.0.5", "user": "me"},
                       {"host": "-oProxyCommand=calc", "user": "x"},
                       {"host": "ok.example.edu", "user": "a b"},
                       {"host": "gpu.example.edu"}], f)
        try:
            self.assertEqual(tray.load_servers(f.name),
                             [("lab", "10.0.0.5", "me"), ("gpu.example.edu", "gpu.example.edu", "")])
        finally:
            os.unlink(f.name)

    def test_vscode_url(self):
        self.assertEqual(tray.vscode_url("10.0.0.5", "me"), "vscode://vscode-remote/ssh-remote+10.0.0.5/home/me")

    def test_icons_draw(self):
        try:
            import PIL  # noqa: F401
        except ImportError:
            self.skipTest("Pillow not installed")
        for k in ("up", "busy", "down"):
            self.assertEqual(tray.make_icon(k).size, (64, 64))


class PollStatus(unittest.TestCase):
    """Issue #1, low 6: a slow or failed `status` call leaves the tray's state alone."""

    def test_timeout_and_error_are_unknown(self):
        def slow(arg, wait=False):
            raise subprocess.TimeoutExpired("status", 8)

        def broken(arg, wait=False):
            raise OSError("python missing")
        self.assertIsNone(tray.poll_status(slow))
        self.assertIsNone(tray.poll_status(broken))

    def test_result_parsed(self):
        class R:
            returncode, stdout = 0, "Connected.\nsince=1764800000\n"
        self.assertEqual(tray.poll_status(lambda arg, wait=False: R()), ("up", 1764800000))

    def test_unknown_round_does_not_trigger_a_reconnect(self):
        h = Harness(want=True)
        h.m.apply_status("up", 1)
        st = tray.poll_status(lambda arg, wait=False: (_ for _ in ()).throw(subprocess.TimeoutExpired("s", 8)))
        if st is not None:                       # what the poll loop does
            h.m.apply_status(*st)
        self.assertEqual(h.m.state, "up")
        self.assertEqual(h.spawned, [])


if __name__ == "__main__":
    unittest.main()
