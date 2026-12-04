"""browser_login() against a local mock of Microsoft's sign-in pages and the portal's ACS.

Uses the same element ids/names as login.microsoftonline.com (loginfmt, passwd, otc, idSIButton9,
signInAnotherWay, PhoneAppOTP, KmsiCheckboxField, ...). Needs Playwright's Chromium; skipped otherwise.
"""
import base64
import os
import sys
import tempfile
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gp_login as g  # noqa: E402

EMAIL, PASSWORD, SECRET = "abc123@e.ntu.edu.sg", "correct horse", "JBSWY3DPEHPK3PXP"
TAGS = ("<saml-auth-status>1</saml-auth-status><prelogin-cookie>PRELOGIN-OK</prelogin-cookie>"
        "<saml-username>%s</saml-username>" % EMAIL)


def page(body):
    return ("<!doctype html><html><head><title>Sign in</title></head><body>%s</body></html>" % body).encode()


class IdP(BaseHTTPRequestHandler):
    scenario = "headers"
    scenario_start = ""      # "", "reauth" or "hidden-pw": what Microsoft shows first
    pw_page_extra = ""       # HTML added to the password page (tests for Microsoft's error boxes)
    reject_codes = set()
    seen_codes = []

    def log_message(self, *a):
        pass

    def send_page(self, body, headers=None):
        data = page(body)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}

    EMAIL_PAGE = ('<form method="post" action="/pw"><input name="loginfmt" type="email">'
                  '<input type="submit" id="idSIButton9" value="Next"></form>')
    PW_PAGE = ('<form method="post" action="/after-pw"><input name="passwd" type="password">'
               '<input type="submit" id="idSIButton9" value="Sign in"></form>')
    OTC_PAGE = ('<form method="post" action="/otc-check"><input name="otc" autocomplete="off">'
                '<input type="submit" id="idSubmit_SAOTCC_Continue" value="Verify"></form>')

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        if path == "/saml" and IdP.scenario_start == "reauth":
            # Microsoft's "sign in again" page: the account is remembered; the email field is still in
            # the page but moved off-screen. Clicking Sign in with an empty password shows an error.
            self.send_page('<div>abc123@e.ntu.edu.sg</div><h1>Enter password</h1>'
                           '<input name="loginfmt" type="email" class="moveOffScreen" '
                           'style="position:absolute;left:-10000px" value="%s">' % EMAIL
                           + '<form method="post" action="/after-pw" onsubmit="if (!this.passwd.value) {'
                           ' document.getElementById(\'passwordError\').textContent ='
                           ' \'Please enter your password.\'; return false; }">'
                           '<div id="passwordError"></div><input name="passwd" type="password">'
                           '<input type="submit" id="idSIButton9" value="Sign in"></form>')
        elif path == "/saml" and IdP.scenario_start == "hidden-pw":
            # An email page that also carries an off-screen password field for password managers.
            self.send_page('<input name="passwd" type="password" class="moveOffScreen" '
                           'style="position:absolute;left:-10000px">' + self.EMAIL_PAGE)
        elif path == "/saml":
            self.send_page(self.EMAIL_PAGE)
        elif path == "/proofs":
            self.send_page('<div data-value="PhoneAppOTP" onclick="location.href=\'/otc\'">'
                           'Use a verification code</div>')
        elif path == "/otc":
            self.send_page(self.OTC_PAGE)
        else:
            self.send_error(404)

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        f = self.form()
        if path == "/pw":
            if f.get("loginfmt") != EMAIL:
                self.send_page('<div id="usernameError">We couldn\'t find an account</div>' + self.EMAIL_PAGE)
            else:
                self.send_page(IdP.pw_page_extra + self.PW_PAGE)
        elif path == "/after-pw":
            if f.get("passwd") != PASSWORD:
                self.send_page('<div id="passwordError">Your account or password is incorrect.</div>'
                               + self.PW_PAGE)
            else:
                self.send_page('<div>Approve sign in request</div>'
                               '<a id="signInAnotherWay" href="/proofs">I can\'t use my app right now</a>')
        elif path == "/otc-check":
            code = f.get("otc", "")
            IdP.seen_codes.append(code)
            import pyotp
            t = pyotp.TOTP(SECRET)
            if code in IdP.reject_codes or not t.verify(code, valid_window=1):
                self.send_page('<div id="idSpan_SAOTCC_Error_OTC">That code didn\'t work.</div>' + self.OTC_PAGE)
            else:
                self.send_page('<form method="post" action="/acs">Stay signed in?'
                               '<input type="checkbox" id="KmsiCheckboxField">'
                               '<input type="button" id="idBtn_Back" value="No">'
                               '<input type="submit" id="idSIButton9" value="Yes"></form>')
        elif path == "/acs":
            sc = IdP.scenario
            if sc == "headers":
                self.send_page("Login Successful", {"saml-username": EMAIL, "prelogin-cookie": "PRELOGIN-OK",
                                                    "saml-auth-status": "1"})
            elif sc == "comment":
                self.send_page("Login Successful<!-- %s -->" % TAGS)
            elif sc == "callback":
                cb = "globalprotectcallback:" + base64.b64encode(("<html><!-- %s --></html>" % TAGS).encode()).decode()
                self.send_page('<script>window.location.href=%r;</script>' % cb)
            elif sc == "fail-status":
                self.send_page("Login failed", {"saml-auth-status": "-1"})
        else:
            self.send_error(404)


def chromium_available():
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as p:
            p.chromium.launch(headless=True).close()
        return True
    except Exception:
        return False


@unittest.skipUnless(chromium_available(), "Playwright Chromium not available")
class BrowserLogin(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), IdP)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d" % cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.state = os.path.join(self.tmp, "browser-state.json")
        IdP.reject_codes, IdP.seen_codes, IdP.pw_page_extra, IdP.scenario_start = set(), [], "", ""
        self.logs = []

    def login(self, scenario, creds=None, saml=None, **kw):
        IdP.scenario = scenario
        creds = creds or g.Creds(EMAIL, PASSWORD, SECRET)
        saml = saml or {"method": "REDIRECT", "url": self.base + "/saml"}
        return g.browser_login(saml, creds, self.state, self.tmp, self.logs.append, timeout=60, **kw)

    def test_full_flow_headers(self):
        f = self.login("headers")
        self.assertEqual(g.result_from_fields(f), (EMAIL, "prelogin-cookie", "PRELOGIN-OK"))
        steps = [l for l in self.logs if l.startswith("[login] ")]
        for s in ("email", "password", "skip phone approval", "choose verification code",
                  "verification code", "stay signed in"):
            self.assertTrue(any(s in l for l in steps), (s, steps))
        self.assertTrue(os.path.exists(self.state), "Microsoft cookies were not saved")
        self.assertFalse(any(PASSWORD in l or SECRET in l for l in self.logs))

    def test_html_comment(self):
        f = self.login("comment")
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")

    def test_callback_url(self):
        f = self.login("callback")
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")

    def test_post_binding(self):
        form = ('<form method="get" action="%s/saml"><input type="hidden" name="SAMLRequest" value="x"></form>'
                '<script>document.forms[0].submit()</script>' % self.base)
        f = self.login("headers", saml={"method": "POST", "html": form})
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")

    def test_wrong_password_stops_at_once(self):
        with self.assertRaisesRegex(g.SetupError, "rejected the password"):   # exit 3: tray won't retry
            self.login("headers", creds=g.Creds(EMAIL, "wrong", SECRET))

    def test_wrong_password_quotes_microsoft(self):
        with self.assertRaises(g.SetupError) as cm:
            self.login("headers", creds=g.Creds(EMAIL, "wrong", SECRET))
        self.assertIn("Your account or password is incorrect.", str(cm.exception))
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "login-failed.png")))
        self.assertTrue(any("[login] last page:" in l for l in self.logs))

    def test_empty_error_box_is_not_an_error(self):
        # A visible but empty #passwordError (as a page layout might have) must not stop the login.
        IdP.pw_page_extra = '<div id="passwordError" style="min-height:24px;min-width:50px"></div>'
        f = self.login("headers")
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")

    def test_sign_in_again_page(self):
        # What NTU's tenant showed on 2026-12-04 once Microsoft remembered the account.
        IdP.scenario_start = "reauth"
        f = self.login("headers")
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")
        self.assertNotIn("[login] email", self.logs)       # the off-screen email field is left alone
        self.assertIn("[login] password", self.logs)

    def test_email_page_with_hidden_password_field(self):
        IdP.scenario_start = "hidden-pw"
        f = self.login("headers")
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")
        steps = [l for l in self.logs if l in ("[login] email", "[login] password")]
        self.assertEqual(steps, ["[login] email", "[login] password"])

    def test_error_box_before_typing_is_not_a_rejection(self):
        IdP.pw_page_extra = '<div id="passwordError">Please enter your password.</div>'
        f = self.login("headers")
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")

    def test_unknown_email(self):
        with self.assertRaisesRegex(g.SetupError, "email"):
            self.login("headers", creds=g.Creds("nobody@e.ntu.edu.sg", PASSWORD, SECRET))

    def test_rejected_code_then_next_code(self):
        import pyotp
        codes = iter(["000000"] + [pyotp.TOTP(SECRET).now()] * 50)
        IdP.reject_codes = {"000000"}
        f = self.login("headers", totp_fn=lambda: next(codes))
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")
        self.assertEqual(IdP.seen_codes[0], "000000")

    def test_two_rejected_codes_give_up(self):
        codes = iter(["000001", "000002", "000003", "000004", "000005"])
        IdP.reject_codes = {"000001", "000002", "000003", "000004", "000005"}
        with self.assertRaisesRegex(g.SetupError, "rejected 2"):   # exit 3: tray won't retry
            self.login("headers", totp_fn=lambda: next(codes))
        self.assertEqual(IdP.seen_codes, ["000001", "000002"])

    def test_used_code_is_skipped(self):
        import time
        import pyotp
        t = pyotp.TOTP(SECRET)
        now_code, next_code = t.now(), t.at(time.time() + 30)
        if now_code == next_code:
            self.skipTest("same code in both windows")
        seq = iter([now_code] * 3 + [next_code] * 50)
        used = {now_code}                      # typed by the portal's sign-in moments ago
        f = self.login("headers", totp_fn=lambda: next(seq), used_codes=used)
        self.assertEqual(g.result_from_fields(f)[2], "PRELOGIN-OK")
        self.assertEqual(IdP.seen_codes, [next_code])
        self.assertIn(next_code, used)

    def test_one_code_is_not_retyped(self):
        IdP.reject_codes = {"111111"}
        with self.assertRaises(g.LoginError):
            g.browser_login({"method": "REDIRECT", "url": self.base + "/saml"}, g.Creds(EMAIL, PASSWORD, SECRET),
                            self.state, self.tmp, self.logs.append, timeout=12, totp_fn=lambda: "111111")
        self.assertEqual(IdP.seen_codes, ["111111"])   # same 30 s code: typed once, not hammered
        self.assertTrue(os.path.exists(os.path.join(self.tmp, "login-failed.png")))

    def test_failed_saml_status(self):
        with self.assertRaises(g.LoginError):
            self.login("fail-status")


if __name__ == "__main__":
    unittest.main()
