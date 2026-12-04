"""ntu_vpn.py: the output/exit-code contract and the connect lock (OS-independent parts)."""
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import ntu_vpn as nv  # noqa: E402


class TempState(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.saved = {k: getattr(nv, k) for k in ("STATE", "RUNLOCK", "UPFILE", "LOG", "WANT")}
        nv.STATE = self.dir
        nv.RUNLOCK = os.path.join(self.dir, "run.lock")
        nv.UPFILE = os.path.join(self.dir, "up.json")
        nv.LOG = os.path.join(self.dir, "vpn.log")
        nv.WANT = os.path.join(self.dir, "want-up")

    def tearDown(self):
        for k, v in self.saved.items():
            setattr(nv, k, v)
        shutil.rmtree(self.dir, ignore_errors=True)


class StatusContract(TempState):
    def status(self, up, connecting):
        nv.vpn_up, saved_up = (lambda: up), nv.vpn_up
        nv.vpn_connecting, saved_c = (lambda: connecting), nv.vpn_connecting
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out):
                rc = nv.cmd_status()
        finally:
            nv.vpn_up, nv.vpn_connecting = saved_up, saved_c
        return rc, out.getvalue()

    def test_connected_with_since(self):
        with open(nv.UPFILE, "w") as f:
            json.dump({"since": 1764800000}, f)
        self.assertEqual(self.status(True, False), (0, "Connected.\nsince=1764800000\n"))

    def test_connected_without_since(self):
        self.assertEqual(self.status(True, False), (0, "Connected.\n"))

    def test_connecting(self):
        self.assertEqual(self.status(False, True), (2, "Connecting.\n"))

    def test_not_connected(self):
        self.assertEqual(self.status(False, False), (1, "Not connected.\n"))


class RunLock(TempState):
    def test_acquire_release(self):
        self.assertTrue(nv.acquire_runlock())
        self.assertEqual(nv.runlock_pid(), os.getpid())
        nv.release_runlock()
        self.assertFalse(os.path.exists(nv.RUNLOCK))

    def test_stale_lock_is_taken_over(self):
        os.mkdir(nv.RUNLOCK)
        nv.write_runlock_pid(999999)          # no such process
        self.assertTrue(nv.acquire_runlock())
        self.assertEqual(nv.runlock_pid(), os.getpid())

    def test_live_foreign_lock_blocks(self):
        os.mkdir(nv.RUNLOCK)
        nv.write_runlock_pid(12345)
        saved = nv.pid_alive, nv.is_ours
        nv.pid_alive, nv.is_ours = (lambda p: True), (lambda p: True)
        try:
            self.assertFalse(nv.acquire_runlock())
        finally:
            nv.pid_alive, nv.is_ours = saved

    def test_fresh_lock_without_pid_counts_as_connecting(self):
        os.mkdir(nv.RUNLOCK)
        self.assertTrue(nv.vpn_connecting())

    def test_old_lock_without_pid_is_stale(self):
        os.mkdir(nv.RUNLOCK)
        old = time.time() - 60
        os.utime(nv.RUNLOCK, (old, old))
        self.assertFalse(nv.vpn_connecting())

    def test_release_keeps_another_live_owner(self):
        os.mkdir(nv.RUNLOCK)
        nv.write_runlock_pid(4242)
        saved = nv.pid_alive, nv.is_ours
        nv.pid_alive, nv.is_ours = (lambda p: True), (lambda p: True)
        try:
            nv.release_runlock(only_if_pid=os.getpid())
            self.assertTrue(os.path.isdir(nv.RUNLOCK))
        finally:
            nv.pid_alive, nv.is_ours = saved


class Misc(TempState):
    def test_read_ini(self):
        p = os.path.join(self.dir, "h.ini")
        with open(p, "w", encoding="utf-8") as f:
            f.write("# c\nuser_sid=S-1-5-21-1-2-3-1001\nopenconnect_sha256 = ab\n\nnoise\n")
        self.assertEqual(nv.read_ini(p), {"user_sid": "S-1-5-21-1-2-3-1001", "openconnect_sha256": "ab"})

    def test_tail(self):
        with open(nv.LOG, "w") as f:
            f.write("\n".join("line %d" % i for i in range(100)))
        self.assertEqual(nv.tail(nv.LOG, 3), "line 97\nline 98\nline 99")
        self.assertEqual(nv.tail(os.path.join(self.dir, "missing"), 3), "")

    def test_pipe_lines(self):
        class F:
            def __init__(self, chunks):
                self.chunks = list(chunks)

            def read(self, n):
                return self.chunks.pop(0) if self.chunks else b""
        lines = list(nv._pipe_lines(F([b"OC hel", b"lo\nHELPER x\r\nEX", b"IT 0\n"])))
        self.assertEqual(lines, ["OC hello", "HELPER x", "EXIT 0"])

    def test_usage(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(nv.main(["ntu_vpn.py", "bogus"]), 1)
        self.assertIn("Usage", err.getvalue())

    def test_pipe_name(self):
        self.assertEqual(nv.pipe_name("S-1-5-21-1-2-3-1001"), r"\\.\pipe\auto-ntu-login-S-1-5-21-1-2-3-1001")


class HelperStartCheck(unittest.TestCase):
    """check_helper_start(): the post-harden check that your account can start the helper task."""

    class Ok:
        returncode, stdout, stderr = 0, "SUCCESS: Attempted to run the scheduled task", ""

    class Denied:
        returncode, stdout, stderr = 1, "", "ERROR: Access is denied."

    class Pipe:
        def __init__(self, data):
            self.chunks, self.written = [data], b""

        def write(self, b):
            self.written += b

        def read(self, n):
            return self.chunks.pop(0) if self.chunks else b""

        def close(self):
            pass

    def setUp(self):
        self.saved = nv.run, nv.open_helper_pipe

    def tearDown(self):
        nv.run, nv.open_helper_pipe = self.saved

    def check(self, run_result, pipe):
        nv.run = lambda *a, **k: run_result
        nv.open_helper_pipe = lambda sid, timeout=30: pipe
        return nv.check_helper_start("S-1-5-21-1-2-3-1001")

    def test_ok(self):
        p = self.Pipe(b"HELPER refusing gateway host ''\nEXIT 5\n")
        self.assertIsNone(self.check(self.Ok(), p))
        self.assertEqual(p.written, b"end\n")          # an empty request: never a real connect

    def test_setup_problem_reported(self):
        msg = self.check(self.Ok(), self.Pipe(b"HELPER setup needed: pin mismatch\nEXIT 3\n"))
        self.assertIn("exit 3", msg)
        self.assertIn("pin mismatch", msg)

    def test_no_pipe(self):
        self.assertIn("never appeared", self.check(self.Ok(), None))

    def test_task_denied(self):
        self.assertIn("Access is denied", self.check(self.Denied(), None))

    def test_silent_helper(self):
        self.assertIn("did not answer", self.check(self.Ok(), self.Pipe(b"")))


class ConfirmEnrollment(unittest.TestCase):
    """setup/setkey show the code and wait while the user types it on Microsoft's page."""
    KEY = "JBSWY3DPEHPK3PXP"

    def run_with(self, answers):
        it = iter(answers)

        def ask(prompt):
            a = next(it)
            if isinstance(a, BaseException):
                raise a
            return a
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            nv.confirm_enrollment(self.KEY, ask=ask)
        return out.getvalue()

    def test_enter_continues(self):
        out = self.run_with([""])
        self.assertEqual(out.count("Current 6-digit code: "), 1)
        self.assertRegex(out, r"Current 6-digit code: \d{6}\n")

    def test_r_prints_a_fresh_code(self):
        self.assertEqual(self.run_with(["r", " R ", ""]).count("Current 6-digit code: "), 3)

    def test_no_terminal_input_continues(self):
        self.assertEqual(self.run_with([EOFError()]).count("Current 6-digit code: "), 1)


if __name__ == "__main__":
    unittest.main()
