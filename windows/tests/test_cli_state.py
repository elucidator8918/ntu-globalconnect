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
        self.saved = nv.run, nv.open_helper_pipe, nv.pipe_owner_sid
        nv.pipe_owner_sid = lambda f: "S-1-5-18"      # the real helper runs as SYSTEM

    def tearDown(self):
        nv.run, nv.open_helper_pipe, nv.pipe_owner_sid = self.saved

    def check(self, run_result, pipe, timeout_s=0):
        nv.run = lambda *a, **k: run_result
        nv.open_helper_pipe = lambda sid, timeout=30: pipe
        saved = nv.start_helper
        nv.start_helper = lambda sid, timeout=30: saved(sid, timeout=timeout_s)
        try:
            return nv.check_helper_start("S-1-5-21-1-2-3-1001")
        finally:
            nv.start_helper = saved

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

    def test_pipe_of_another_account_gets_nothing(self):
        """Issue #1, item 4: anyone can create the pipe name first; its owner gives it away."""
        nv.pipe_owner_sid = lambda f: "S-1-5-21-9-9-9-1234"
        p = self.Pipe(b"EXIT 5\n")
        msg = self.check(self.Ok(), p)
        self.assertIn("refusing to send", msg)
        self.assertIn("S-1-5-21-9-9-9-1234", msg)
        self.assertEqual(p.written, b"")               # not even the empty request

    def test_administrators_owner_accepted(self):
        nv.pipe_owner_sid = lambda f: "S-1-5-32-544"
        self.assertIsNone(self.check(self.Ok(), self.Pipe(b"EXIT 5\n")))


class StartHelperRetry(unittest.TestCase):
    """Issue #1, item 8: Task Scheduler drops /Run while the previous helper is still stopping."""

    class Ok:
        returncode, stdout, stderr = 0, "SUCCESS", ""

    def setUp(self):
        self.saved = nv.run, nv.open_helper_pipe, nv.pipe_owner_sid
        nv.pipe_owner_sid = lambda f: "S-1-5-18"
        self.runs = 0

    def tearDown(self):
        nv.run, nv.open_helper_pipe, nv.pipe_owner_sid = self.saved

    def fake_run(self, *a, **k):
        self.runs += 1
        return self.Ok()

    def test_run_is_repeated_until_the_pipe_opens(self):
        pipes = [None, None, "PIPE"]                   # dropped twice, then the new helper starts
        nv.run = self.fake_run
        nv.open_helper_pipe = lambda sid, timeout=30: pipes.pop(0)
        f, problem, rc = nv.start_helper("S-1-5-21-1-2-3-1001", timeout=60)
        self.assertEqual((f, problem, rc), ("PIPE", None, 0))
        self.assertEqual(self.runs, 3)

    def test_gives_up_after_the_timeout(self):
        nv.run = self.fake_run
        nv.open_helper_pipe = lambda sid, timeout=30: None
        f, problem, rc = nv.start_helper("S-1-5-21-1-2-3-1001", timeout=0)
        self.assertIsNone(f)
        self.assertIn("never appeared", problem)
        self.assertEqual(rc, 1)                        # transient: the tray may retry


class StaleLockTakeover(TempState):
    """Issue #1, item 6: taking over a stale lock must never delete a live one."""

    def lock_with(self, pid):
        os.mkdir(nv.RUNLOCK)
        with open(os.path.join(nv.RUNLOCK, "pid"), "w") as f:
            f.write(str(pid))

    def test_stale_lock_is_taken_over(self):
        self.lock_with(999999999)                      # no such process
        self.assertTrue(nv.acquire_runlock())
        self.assertEqual(nv.runlock_pid(), os.getpid())

    def test_lock_replaced_in_the_meantime_is_put_back(self):
        self.lock_with(4242)                           # someone else took over after we judged
        self.assertFalse(nv.remove_stale_runlock(999999999))
        self.assertEqual(nv.runlock_pid(), 4242)
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith("run.lock")], ["run.lock"])

    def test_still_stale_lock_is_removed(self):
        self.lock_with(999999999)
        self.assertTrue(nv.remove_stale_runlock(999999999))
        self.assertFalse(os.path.exists(nv.RUNLOCK))

    def test_gone_lock(self):
        self.assertFalse(nv.remove_stale_runlock(999999999))


class WaitForWorker(TempState):
    """Issue #1, item 7 and low 3: `on` waits for a live worker and says when it was cancelled."""

    class Proc:
        def __init__(self, alive_polls, rc):
            self.alive_polls, self.rc = alive_polls, rc

        def poll(self):
            if self.alive_polls > 0:
                self.alive_polls -= 1
                return None
            return self.rc

    def setUp(self):
        super().setUp()
        self.saved_w = nv.vpn_up, nv.time
        self.now = [1000.0]

        class Clock:
            time = staticmethod(lambda: self.now[0])
            sleep = staticmethod(lambda s: self.now.__setitem__(0, self.now[0] + s))
        nv.time = Clock

    def tearDown(self):
        nv.vpn_up, nv.time = self.saved_w
        super().tearDown()

    def wait(self, proc, up_after=None, want=True):
        if want:
            nv.touch(nv.WANT)
        nv.vpn_up = lambda: up_after is not None and self.now[0] - 1000.0 >= up_after
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = nv.wait_for_worker(proc)
        return rc, out.getvalue() + err.getvalue()

    def test_slow_login_still_connects(self):
        rc, out = self.wait(self.Proc(alive_polls=1000, rc=0), up_after=300)   # 5 min: two sign-ins
        self.assertEqual(rc, 0)
        self.assertIn("Connected to NTU VPN.", out)

    def test_cancelled(self):
        rc, out = self.wait(self.Proc(alive_polls=3, rc=1), want=False)
        self.assertEqual(rc, 1)
        self.assertIn("Cancelled.", out)
        self.assertNotIn("Failed to connect", out)

    def test_failure_and_setup_needed(self):
        self.assertIn("Failed to connect", self.wait(self.Proc(alive_polls=2, rc=1))[1])
        self.assertEqual(self.wait(self.Proc(alive_polls=2, rc=3))[0], 3)

    def test_gives_up_only_after_the_cap(self):
        rc, out = self.wait(self.Proc(alive_polls=10 ** 6, rc=0))
        self.assertEqual(rc, 1)
        self.assertIn("Still connecting", out)
        self.assertGreaterEqual(self.now[0] - 1000.0, nv.ON_WAIT_S)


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


class FakePsutil:
    """Just enough of psutil for oc_running / adapter_up / kill_tree."""
    Error = type("Error", (Exception,), {})
    AccessDenied = type("AccessDenied", (Error,), {})

    def __init__(self, procs=(), addrs=None, stats=None):
        self.procs = {p.pid: p for p in procs}
        self.addrs, self.stats = addrs or {}, stats or {}

    def process_iter(self, attrs=None):
        for p in self.procs.values():
            p.info = {"name": p._name, "ppid": p._ppid, "pid": p.pid}
            yield p

    def Process(self, pid):
        if pid not in self.procs:
            raise self.Error("no such process")
        if getattr(self.procs[pid], "denied", False):
            raise self.AccessDenied("access denied")
        return self.procs[pid]

    def net_if_addrs(self):
        return self.addrs

    def net_if_stats(self):
        return self.stats

    def wait_procs(self, procs, timeout=None):
        alive = [p for p in procs if p.alive]
        return [p for p in procs if not p.alive], alive


class FakeProcess:
    def __init__(self, pid, name, ppid=None, exe=None, stubborn=False):
        self.pid, self._name, self._ppid, self._exe = pid, name, ppid, exe
        self.alive, self.stubborn, self.killed = True, stubborn, False

    def name(self):
        return self._name

    def exe(self):
        return self._exe

    def children(self, recursive=False):
        return []

    def terminate(self):
        if not self.stubborn:
            self.alive = False

    def kill(self):
        self.killed, self.alive = True, False


class LiveState(unittest.TestCase):
    """Issue #1, low 2: status must not trust any openconnect.exe or an APIPA address."""

    def with_psutil(self, fake, fn):
        saved = sys.modules.get("psutil")
        sys.modules["psutil"] = fake
        try:
            return fn()
        finally:
            if saved is None:
                del sys.modules["psutil"]
            else:
                sys.modules["psutil"] = saved

    def test_only_the_helpers_openconnect_counts(self):
        helper = FakeProcess(10, "ntu-vpn-helper.exe")
        worker = FakeProcess(20, "python.exe")
        auth = FakeProcess(21, "openconnect.exe", ppid=20, exe=nv.PROT_OC)          # --authenticate run
        other = FakeProcess(30, "openconnect.exe", ppid=31)                         # another VPN client
        gui = FakeProcess(31, "openconnect-gui.exe")
        self.assertFalse(self.with_psutil(FakePsutil([helper, worker, auth, other, gui]), nv.oc_running))
        tunnel = FakeProcess(11, "openconnect.exe", ppid=10, exe=nv.PROT_OC)
        self.assertTrue(self.with_psutil(FakePsutil([helper, worker, auth, tunnel]), nv.oc_running))
        elsewhere = FakeProcess(12, "openconnect.exe", ppid=10, exe=r"C:\Users\x\openconnect.exe")
        self.assertFalse(self.with_psutil(FakePsutil([helper, elsewhere]), nv.oc_running))
        helper.denied = True        # an elevated parent we may not inspect still counts
        self.assertTrue(self.with_psutil(FakePsutil([helper, tunnel]), nv.oc_running))
        orphan = FakeProcess(13, "openconnect.exe", ppid=99, exe=nv.PROT_OC)   # parent gone
        self.assertFalse(self.with_psutil(FakePsutil([orphan]), nv.oc_running))

    def test_apipa_address_is_not_up(self):
        import socket

        class A:
            def __init__(self, addr):
                self.family, self.address = socket.AF_INET, addr

        class St:
            isup = True
        apipa = FakePsutil(addrs={"ntu-vpn": [A("169.254.12.7")]}, stats={"ntu-vpn": St()})
        self.assertFalse(self.with_psutil(apipa, nv.adapter_up))
        real = FakePsutil(addrs={"ntu-vpn": [A("169.254.12.7"), A("10.96.4.20")]}, stats={"ntu-vpn": St()})
        self.assertTrue(self.with_psutil(real, nv.adapter_up))

    def test_kill_tree_forces_what_terminate_left(self):
        stubborn = FakeProcess(40, "pythonw.exe", stubborn=True)
        self.with_psutil(FakePsutil([stubborn]), lambda: nv.kill_tree(40, timeout=0))
        self.assertTrue(stubborn.killed)


class Scrubbing(unittest.TestCase):
    """Issue #1, low 7: unexpected exceptions are logged without URLs' secrets."""

    def test_describe_exc(self):
        e = RuntimeError("GET https://login.microsoftonline.com/t/saml2?SAMLRequest=abc&RelayState=x#f failed; "
                         "prelogin-cookie=SECRET123 authcookie: S3CR3T globalprotectcallback:" + "QUJD" * 20)
        text = nv.describe_exc(e)
        self.assertTrue(text.startswith("RuntimeError: GET https://login.microsoftonline.com/t/saml2?<redacted>"))
        for secret in ("SAMLRequest", "RelayState", "SECRET123", "S3CR3T", "QUJDQUJD"):
            self.assertNotIn(secret, text)
        self.assertEqual(nv.describe_exc(ValueError()), "ValueError")
        self.assertLessEqual(len(nv.describe_exc(OSError("x" * 2000 + " y"))), 330)


class HardenBootstrap(unittest.TestCase):
    """Issue #1, item 2: the UAC prompt runs a bootstrap that checks the staged sources' SHA-256."""

    def test_bootstrap(self):
        script = nv.harden_bootstrap("S-1-5-21-1-2-3-1001", r"C:\Program Files\O'Connect")
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for rel in ("harden.ps1", os.path.join("helper", "ntu_vpn_helper.cs")):
            self.assertIn(nv.sha256_file(os.path.join(here, rel)), script)
        self.assertIn(nv.ps_quote(nv.STAGE_DIR), script)
        self.assertIn("-RepoDir $stage", script)                  # runs the checked copy, not the repo
        self.assertIn("'C:\\Program Files\\O''Connect'", script)  # quotes doubled, not breaking out
        self.assertLess(script.index("Get-FileHash"), script.index("& (Join-Path $stage 'harden.ps1')"))
        self.assertNotIn('"', script)                              # nothing for the command line to mangle
        self.assertNotIn("\n", script)
        self.assertLess(len(script), 30000)                         # fits a Windows command line
        params = __import__("subprocess").list2cmdline(["-Command", script])
        self.assertEqual(params, '-Command "%s"' % script)          # one argument, passed through as is

    def test_unreadable_source(self):
        saved = nv.sha256_file
        nv.sha256_file = lambda p: None
        try:
            with self.assertRaises(OSError):
                nv.harden_bootstrap("S-1-5-21-1-2-3-1001", r"C:\Program Files\OpenConnect")
        finally:
            nv.sha256_file = saved


class StateFolderAcl(TempState):
    """Issue #1, low 8: %LOCALAPPDATA%\ntu-vpn gets an explicit you + SYSTEM ACL, grants first."""

    class R:
        def __init__(self, rc):
            self.returncode, self.stdout, self.stderr = rc, "", ""

    def setUp(self):
        super().setUp()
        self.saved_acl = nv.IS_WIN, nv.run, nv.ACL_MARK
        nv.IS_WIN, nv.ACL_MARK = True, os.path.join(self.dir, ".acl-protected")
        self.calls = []

    def tearDown(self):
        nv.IS_WIN, nv.run, nv.ACL_MARK = self.saved_acl
        super().tearDown()

    def protect(self, rcs):
        rcs = list(rcs)

        def fake_run(argv, **kw):
            self.calls.append(argv[2:])
            return self.R(rcs.pop(0))
        nv.run = fake_run
        out = io.StringIO()
        with contextlib.redirect_stderr(out), contextlib.redirect_stdout(out):
            return nv.protect_state_dir("S-1-5-21-1-2-3-1001")

    def test_grants_then_removes_inheritance_once(self):
        self.assertTrue(self.protect([0, 0]))
        self.assertEqual(self.calls[0][:3], ["/grant:r", "*S-1-5-21-1-2-3-1001:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"])
        self.assertEqual(self.calls[1][0], "/inheritance:r")
        self.assertTrue(self.protect([]))             # marker written: not again
        self.assertEqual(len(self.calls), 2)

    def test_failed_grant_keeps_inheritance(self):
        self.assertFalse(self.protect([5]))
        self.assertEqual(len(self.calls), 1)           # never removes inheritance without the grants
        self.assertFalse(os.path.exists(nv.ACL_MARK))


class OldInstall(TempState):
    """An install made by an older harden (helper running as the user) must be redone."""

    def test_layout_checked(self):
        saved = nv.HELPER_EXE, nv.HELPER_INI, nv.PROT_OC, nv.user_sid
        try:
            for name in ("HELPER_EXE", "HELPER_INI", "PROT_OC"):
                path = os.path.join(self.dir, name)
                open(path, "w").close()
                setattr(nv, name, path)
            nv.user_sid = lambda: "S-1-5-21-1-2-3-1001"
            with open(nv.HELPER_INI, "w") as f:
                f.write("user_sid=S-1-5-21-1-2-3-1001\nopenconnect_sha256=%s\n" % nv.sha256_file(nv.PROT_OC))
            self.assertIn("older version", nv.harden_problem())
        finally:
            nv.HELPER_EXE, nv.HELPER_INI, nv.PROT_OC, nv.user_sid = saved


if __name__ == "__main__":
    unittest.main()
