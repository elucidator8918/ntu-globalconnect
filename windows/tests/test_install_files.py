"""Static checks on the files the install steps run: harden.ps1, the helper, requirements, ntu-vpn.cmd."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
WIN = os.path.dirname(HERE)
sys.path.insert(0, WIN)

import ntu_vpn as nv  # noqa: E402


def read(rel, mode="r"):
    with open(os.path.join(WIN, rel), "rb") as f:
        data = f.read()
    return data if mode == "rb" else data.decode("utf-8")


class HardenScript(unittest.TestCase):
    def setUp(self):
        self.raw = read("harden.ps1", "rb")
        self.text = self.raw.decode("ascii").replace("\r\n", "\n")

    def test_ascii_crlf(self):
        # Windows PowerShell 5.1 reads BOM-less scripts in the ANSI code page; .gitattributes wants CRLF.
        self.raw.decode("ascii")
        self.assertNotIn(b"\n", self.raw.replace(b"\r\n", b""))

    def pinned(self):
        block = re.search(r"\$OpenConnectFiles = \[ordered\]@\{\n(.*?)\n\}", self.text, re.S).group(1)
        return dict(re.findall(r"^\s+'([^']+)' = '([^']*)'$", block, re.M))

    def test_official_openconnect_files_pinned(self):
        """Issue #1, items 2 and 3: only the official build's files, each with its SHA-256."""
        files = self.pinned()
        self.assertEqual(len(files), 17)
        for name in ("openconnect.exe", "libopenconnect-5.dll", "libgnutls-30.dll", "wintun.dll",
                     "vpnc-script-win.js"):
            self.assertIn(name, files)
        for name, digest in files.items():
            self.assertRegex(digest, r"^[0-9a-f]{64}$", name)
        self.assertNotIn("Uninstall OpenConnect.exe", files)
        self.assertIn("foreach ($name in $OpenConnectFiles.Keys)", self.text)   # copies only these
        self.assertNotIn("Copy-Item -Path (Join-Path $OpenConnectDir '*')", self.text)

    def test_tasks_run_as_system(self):
        """Issue #1, item 1."""
        self.assertIn("SecurityIdentifier('S-1-5-18')", self.text)
        self.assertIn("-LogonType ServiceAccount", self.text)
        self.assertNotIn("'S4U'", self.text)
        self.assertNotIn("-UserId $Account", self.text)

    def test_helper_ini_matches_helper_and_cli(self):
        keys = re.findall(r'^\s+"(\w+)=', self.text, re.M)
        self.assertEqual(keys, ["layout", "user_sid", "openconnect_sha256", "portal", "allowed_hosts", "adapter"])
        self.assertIn("$Layout = '%s'" % nv.HELPER_LAYOUT, self.text)
        cs = read(os.path.join("helper", "ntu_vpn_helper.cs"))
        for key in keys[1:]:
            self.assertIn('Get("%s")' % key, cs)
        self.assertNotIn("host_suffix", self.text + cs)

    def test_allowed_hosts_explicit(self):
        """Issue #1, low 9: an explicit list, no wildcard or suffix."""
        hosts = re.search(r"\$AllowedHosts = @\(([^)]*)\)", self.text).group(1)
        self.assertEqual(re.findall(r"'([^']+)'", hosts), ["vpngate-student.ntu.edu.sg"])

    def test_temp_folder_inside_install(self):
        self.assertIn("New-Item -ItemType Directory -Path (Join-Path $new 'tmp')", self.text)


class Requirements(unittest.TestCase):
    """Issue #1, item 5: exact versions with hashes, installed with --require-hashes."""

    def test_pinned_with_hashes(self):
        text = read("requirements.txt")
        blocks = re.split(r"\n(?=[a-z0-9])", text.split("\n\n", 1)[-1] if text.startswith("#") else text)
        reqs = [b for b in blocks if re.match(r"^[a-z0-9]", b)]
        names = set()
        for b in reqs:
            head = b.splitlines()[0]
            self.assertRegex(head, r"^[a-z0-9._-]+==[0-9][^ ]* ", head)
            self.assertIn("--hash=sha256:", b, head)
            names.add(head.split("==")[0])
        for top in ("playwright", "keyring", "pyotp", "psutil", "pystray", "pillow", "greenlet",
                    "pywin32-ctypes"):
            self.assertIn(top, names)

    def test_bootstrap_requires_hashes(self):
        raw = read("ntu-vpn.cmd", "rb")
        self.assertNotIn(b"\n", raw.replace(b"\r\n", b""))     # cmd.exe needs CRLF
        text = raw.decode("ascii")
        self.assertIn("--require-hashes -r", text)
        self.assertNotIn("--upgrade pip", text)


if __name__ == "__main__":
    unittest.main()
