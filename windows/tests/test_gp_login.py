"""Unit tests for gp_login.py that run on any OS:  python -m unittest discover -s windows/tests"""
import base64
import io
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import gp_login as g  # noqa: E402

FAKE_OC = [sys.executable, os.path.join(HERE, "fake_openconnect.py")]


def b64(s):
    return base64.b64encode(s.encode()).decode()


class Totp(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(g.normalize_totp("abcd efgh-ijkl 2345\t"), "ABCDEFGHIJKL2345")
        self.assertEqual(g.normalize_totp("ab1c0"), "ABC")       # 0, 1 are not base32
        self.assertEqual(g.normalize_totp(None), "")

    def test_code(self):
        # RFC 6238 SHA-1 test vector: secret "12345678901234567890", T=59 -> 94287082 (8 digits);
        # 6-digit code is the last six digits.
        secret = base64.b32encode(b"12345678901234567890").decode()
        self.assertEqual(g.totp_now(secret, at=59), "287082")

    def test_creds_repr_hides_secrets(self):
        r = repr(g.Creds("a@e.ntu.edu.sg", "hunter2", "JBSWY3DP"))
        self.assertNotIn("hunter2", r)
        self.assertNotIn("JBSWY3DP", r)


class Prelogin(unittest.TestCase):
    def test_redirect(self):
        xml = ("<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>"
               "<saml-request>%s</saml-request></prelogin-response>" % b64("https://login.microsoftonline.com/x/saml2?SAMLRequest=abc"))
        self.assertEqual(g.parse_prelogin(xml.encode()),
                         {"method": "REDIRECT", "url": "https://login.microsoftonline.com/x/saml2?SAMLRequest=abc"})

    def test_post(self):
        html = "<form method=post action='https://login.microsoftonline.com/x/saml2'></form>"
        xml = ("<prelogin-response><status>Success</status><saml-auth-method>POST</saml-auth-method>"
               "<saml-request>%s</saml-request></prelogin-response>" % b64(html))
        self.assertEqual(g.parse_prelogin(xml.encode()), {"method": "POST", "html": html})

    def test_no_saml(self):
        xml = "<prelogin-response><status>Success</status></prelogin-response>"
        with self.assertRaises(g.LoginError):
            g.parse_prelogin(xml.encode())

    def test_error_status(self):
        xml = "<prelogin-response><status>Error</status><msg>Portal down</msg></prelogin-response>"
        with self.assertRaisesRegex(g.LoginError, "Portal down"):
            g.parse_prelogin(xml.encode())

    def test_redirect_must_be_https(self):
        xml = ("<prelogin-response><status>Success</status><saml-auth-method>REDIRECT</saml-auth-method>"
               "<saml-request>%s</saml-request></prelogin-response>" % b64("javascript:alert(1)"))
        with self.assertRaises(g.LoginError):
            g.parse_prelogin(xml.encode())

    def test_url(self):
        self.assertEqual(g.prelogin_url("h", "portal"),
                         "https://h/global-protect/prelogin.esp?tmp=tmp&clientVer=4100&clientos=Windows")
        self.assertIn("/ssl-vpn/prelogin.esp", g.prelogin_url("h", "gateway"))


class SamlResult(unittest.TestCase):
    TAGS = ("<saml-auth-status>1</saml-auth-status><prelogin-cookie>PC123</prelogin-cookie>"
            "<saml-username>abc123@e.ntu.edu.sg</saml-username><saml-slo>no</saml-slo>")

    def test_headers(self):
        f = g.fields_from_headers({"Saml-Username": "u@x", "prelogin-cookie": "PC", "Content-Type": "text/html"})
        self.assertEqual(f, {"saml-username": "u@x", "prelogin-cookie": "PC"})
        self.assertEqual(g.result_from_fields(f), ("u@x", "prelogin-cookie", "PC"))

    def test_html_comment(self):
        f = g.fields_from_html("<html><body>Login done<!-- %s --></body></html>" % self.TAGS)
        self.assertEqual(g.result_from_fields(f), ("abc123@e.ntu.edu.sg", "prelogin-cookie", "PC123"))

    def test_comment_only(self):
        # The same tags outside a comment are page text, not the portal's answer.
        self.assertEqual(g.fields_from_html("<p>%s</p>" % self.TAGS), {})

    def test_callback_base64(self):
        url = "globalprotectcallback:" + b64("<html><!-- %s --></html>" % self.TAGS)
        f = g.fields_from_callback(url)
        self.assertEqual(g.result_from_fields(f), ("abc123@e.ntu.edu.sg", "prelogin-cookie", "PC123"))

    def test_callback_cas(self):
        with self.assertRaisesRegex(g.LoginError, "Cloud Authentication"):
            g.fields_from_callback("globalprotectcallback:cas-as=1&un=abc&token=eyJ")

    def test_portal_userauthcookie(self):
        f = {"saml-username": "u", "portal-userauthcookie": "PUA"}
        self.assertEqual(g.result_from_fields(f), ("u", "portal-userauthcookie", "PUA"))

    def test_failed_status(self):
        f = {"saml-username": "u", "prelogin-cookie": "x", "saml-auth-status": "-1"}
        self.assertTrue(g.saml_failed(f))
        with self.assertRaises(g.LoginError):
            g.result_from_fields(f)

    def test_incomplete(self):
        self.assertFalse(g.result_complete({"saml-username": "u"}))
        self.assertFalse(g.result_complete({"prelogin-cookie": "c"}))

    def test_ms_hosts(self):
        self.assertTrue(g._is_ms_host("https://login.microsoftonline.com/x"))
        self.assertTrue(g._is_ms_host("https://aadcdn.msauth.net/a.js"))
        self.assertFalse(g._is_ms_host("https://vpngate-student.ntu.edu.sg/SAML20/SP/ACS"))
        self.assertFalse(g._is_ms_host("https://evilmicrosoftonline.com.example/"))

    def test_strip_query(self):
        self.assertEqual(g._strip_query("https://a/b?code=secret#x"), "https://a/b")


class AuthenticateOutput(unittest.TestCase):
    def test_parse(self):
        out = ("COOKIE='authcookie=a&user=b'\nHOST='1.2.3.4'\nCONNECT_URL='https://gw.ntu.edu.sg'\n"
               "FINGERPRINT=pin-sha256:xyz\nRESOLVE='gw.ntu.edu.sg:1.2.3.4'\nnoise\n")
        v = g.parse_authenticate(out)
        self.assertEqual(v["COOKIE"], "authcookie=a&user=b")
        self.assertEqual(v["CONNECT_URL"], "https://gw.ntu.edu.sg")
        self.assertEqual(v["FINGERPRINT"], "pin-sha256:xyz")

    def test_unquote(self):
        self.assertEqual(g.shell_unquote("'it'\\''s'"), "it's")
        self.assertEqual(g.shell_unquote("plain"), "plain")

    def test_choose_gateway(self):
        self.assertEqual(g.choose_gateway("North|South"), "North")
        self.assertEqual(g.choose_gateway("North|South", "South"), "South")
        self.assertEqual(g.choose_gateway("North|South", "West"), "North")


class OcAuthenticate(unittest.TestCase):
    def run_oc(self, scenario, **kw):
        os.environ["FAKE_OC_SCENARIO"] = scenario
        os.environ["FAKE_OC_COOKIE"] = "c00kie"
        logs = []
        try:
            res = g.oc_authenticate(FAKE_OC, "vpngate-student.ntu.edu.sg", "abc123", "prelogin-cookie",
                                    "c00kie", log=logs.append, **kw)
        finally:
            os.environ.pop("FAKE_OC_WANT_GW", None)
        return res, logs

    def test_single_gateway(self):
        res, logs = self.run_oc("single")
        self.assertEqual(res.host, "gw1.ntu.edu.sg")
        self.assertTrue(res.cookie.startswith("authcookie="))
        self.assertIsNone(res.saml_gateway)
        self.assertFalse(any("authcookie=0123" in l for l in logs), "cookie leaked into the log")

    def test_multi_gateway_and_second_prompt(self):
        res, _ = self.run_oc("multi")
        self.assertEqual(res.host, "n.ntu.edu.sg")

    def test_preferred_gateway(self):
        os.environ["FAKE_OC_WANT_GW"] = "South"
        os.environ["FAKE_OC_SCENARIO"] = "multi"
        os.environ["FAKE_OC_COOKIE"] = "c00kie"
        res = g.oc_authenticate(FAKE_OC, "vpngate-student.ntu.edu.sg", "abc123", "prelogin-cookie",
                                "c00kie", log=lambda m: None, gateway_pref="South")
        os.environ.pop("FAKE_OC_WANT_GW", None)
        self.assertEqual(res.host, "s.ntu.edu.sg")

    def test_gateway_wants_saml(self):
        res, _ = self.run_oc("gwsaml")
        self.assertEqual(res.saml_gateway, "gw1.ntu.edu.sg")
        self.assertIsNone(res.cookie)

    def test_ntu_gateway_wants_its_own_saml(self):
        logs = []
        os.environ["FAKE_OC_SCENARIO"] = "ntu"
        os.environ["FAKE_OC_COOKIE"] = "c00kie"
        res = g.oc_authenticate(FAKE_OC, "vpngate-student.ntu.edu.sg", "abc123", "prelogin-cookie",
                                "c00kie", log=logs.append)
        self.assertEqual(res.saml_gateway, "vpngate-student.ntu.edu.sg")
        self.assertIsNone(res.cookie)
        self.assertFalse(any("512" in l for l in logs), "the portal cookie was sent to the gateway")

    def test_login_for_tunnel_does_second_sign_in_for_gateway(self):
        os.environ["FAKE_OC_SCENARIO"] = "ntu"
        os.environ["FAKE_OC_COOKIE"] = "c00kie"
        calls = []
        saved = g.prelogin, g.browser_login

        def fake_prelogin(host, interface="portal", timeout=20):
            calls.append(("prelogin", host, interface))
            return {"method": "REDIRECT", "url": "https://login.microsoftonline.com/x"}

        def fake_browser_login(saml, creds, state_path, fail_dir, log, headful=False, timeout=120,
                               totp_fn=None, used_codes=None):
            calls.append(("browser", used_codes is not None))
            used_codes.add("123456")
            return {"saml-username": "abc123", "prelogin-cookie": "c00kie", "saml-auth-status": "1"}

        g.prelogin, g.browser_login = fake_prelogin, fake_browser_login
        try:
            host, cookie = g.login_for_tunnel("vpngate-student.ntu.edu.sg", FAKE_OC,
                                              g.Creds("abc123@e.ntu.edu.sg", "pw", "JBSWY3DPEHPK3PXP"),
                                              None, "/tmp", lambda m: None)
        finally:
            g.prelogin, g.browser_login = saved
        self.assertEqual(host, "vpngate-student.ntu.edu.sg")
        self.assertTrue(cookie.startswith("authcookie="))
        self.assertEqual(calls, [("prelogin", "vpngate-student.ntu.edu.sg", "portal"), ("browser", True),
                                 ("prelogin", "vpngate-student.ntu.edu.sg", "gateway"), ("browser", True)])

    def test_gateway_direct(self):
        os.environ["FAKE_OC_SCENARIO"] = "gateway-direct"
        os.environ["FAKE_OC_COOKIE"] = "c00kie"
        res = g.oc_authenticate(FAKE_OC, "gw1.ntu.edu.sg", "abc123", "prelogin-cookie", "c00kie",
                                interface="gateway", log=lambda m: None)
        self.assertEqual(res.host, "gw1.ntu.edu.sg")

    def test_refused_cookie_stops(self):
        with self.assertRaisesRegex(g.LoginError, "keeps asking"):
            self.run_oc("refused")

    def test_failure_is_redacted(self):
        with self.assertRaises(g.LoginError) as cm:
            self.run_oc("fail")
        self.assertNotIn("SHOULD-BE-REDACTED", str(cm.exception))

    def test_failure_log_redacted(self):
        logs = []
        os.environ["FAKE_OC_SCENARIO"] = "fail"
        os.environ["FAKE_OC_COOKIE"] = "c00kie"
        with self.assertRaises(g.LoginError):
            g.oc_authenticate(FAKE_OC, "h.ntu.edu.sg", "u", "prelogin-cookie", "c00kie", log=logs.append)
        self.assertTrue(logs)
        self.assertFalse(any("SHOULD-BE-REDACTED" in l for l in logs))

    def test_unknown_prompt_times_out(self):
        os.environ["FAKE_OC_SCENARIO"] = "hang"
        os.environ["FAKE_OC_COOKIE"] = "c00kie"
        with self.assertRaisesRegex(g.LoginError, "timed out"):
            g.oc_authenticate(FAKE_OC, "h.ntu.edu.sg", "u", "prelogin-cookie", "c00kie",
                              log=lambda m: None, timeout=3)

    def test_wrong_first_line(self):
        os.environ["FAKE_OC_SCENARIO"] = "single"
        os.environ["FAKE_OC_COOKIE"] = "something-else"
        with self.assertRaises(g.LoginError):
            g.oc_authenticate(FAKE_OC, "h.ntu.edu.sg", "u", "prelogin-cookie", "c00kie", log=lambda m: None)


class LingeringOpenconnect(unittest.TestCase):
    """Issue #1, low 5: openconnect closing its output without exiting is a LoginError (the worker
    logs it as a failed login), not a TimeoutExpired ("unexpected error")."""

    def test_linger(self):
        class P:
            def __init__(self, *a, **k):
                self.stdin, self.stdout, self.stderr = io.BytesIO(), io.BytesIO(), io.BytesIO()
                self.returncode, self.killed = None, False

            def wait(self, timeout=None):
                if not self.killed:
                    raise subprocess.TimeoutExpired("openconnect", timeout)
                self.returncode = -9
                return self.returncode

            def poll(self):
                return self.returncode

            def kill(self):
                self.killed = True
        saved = g.subprocess.Popen
        g.subprocess.Popen = P
        try:
            with self.assertRaisesRegex(g.LoginError, "did not exit"):
                g.oc_authenticate(["openconnect"], "vpngate-student.ntu.edu.sg", "u", "prelogin-cookie", "c",
                                  log=lambda m: None)
        finally:
            g.subprocess.Popen = saved


if __name__ == "__main__":
    unittest.main()
