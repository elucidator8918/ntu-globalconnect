"""GlobalProtect + Microsoft sign-in for the NTU VPN (Windows port).

This is the Windows counterpart of browser_login in ../macos/ntu-vpn.sh. On macOS, gpclient
prints a login URL and takes the globalprotectcallback URL back. There is no gpclient CLI for
Windows, so this module does gpclient's job with OpenConnect:

  1. prelogin()          asks the portal for its SAML request (same request gp-saml-gui sends)
  2. browser_login()     headless Chromium (Playwright) signs in to Microsoft: email, password,
                         "use a verification code", 6-digit TOTP code (pyotp), "stay signed in"
  3. result_from_fields  takes saml-username + prelogin-cookie (or portal-userauthcookie) from the
                         portal's answer: response headers, HTML comments, or a
                         globalprotectcallback: URL
  4. oc_authenticate()   runs "openconnect --authenticate" as the normal user. It logs in to the
                         portal and gateway and prints the gateway session cookie. Only the tunnel
                         itself needs admin rights (see helper/ntu_vpn_helper.cs).

Secrets: credentials come from Windows Credential Manager (keyring) inside this process. Nothing
secret goes into a command line, an environment variable or the log.
"""

import base64
import html as html_mod
import os
import queue
import random
import re
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

KC = "ntu-vpn"  # Credential Manager service name, accounts: email, password, totp
UA_GP = "PAN GlobalProtect"
COOKIE_FIELDS = ("prelogin-cookie", "portal-userauthcookie")
CB_RE = re.compile(r"globalprotectcallback:[^\"'<>\s]+")
TAG_RE = re.compile(r"<(saml-[a-z0-9-]+|prelogin-cookie|portal-userauthcookie)>([^<]*)</\1>", re.I)
MS_HOST_SUFFIXES = (
    "microsoftonline.com", "microsoftonline-p.com", "microsoft.com", "live.com", "msauth.net",
    "msftauth.net", "msauthimages.net", "office.com", "office.net", "msidentity.com", "azureedge.net",
)
CREATE_NO_WINDOW = 0x08000000


class LoginError(Exception):
    """The sign-in or authentication failed (exit code 1)."""


class SetupError(LoginError):
    """Something only setup can fix, such as missing credentials (exit code 3)."""


# ---------------------------------------------------------------- credentials

def normalize_totp(secret):
    """Microsoft shows the key lowercase with spaces; keep uppercase base32 only."""
    s = (secret or "").replace(" ", "").replace("\t", "").replace("-", "").upper()
    return re.sub(r"[^A-Z2-7=]", "", s)


class Creds:
    __slots__ = ("email", "password", "totp")

    def __init__(self, email, password, totp):
        self.email, self.password, self.totp = email, password, totp

    def __repr__(self):  # never print secrets by accident
        return "Creds(email=%r, password=***, totp=***)" % (self.email,)


def load_creds():
    import keyring
    email = keyring.get_password(KC, "email")
    pw = keyring.get_password(KC, "password")
    key = keyring.get_password(KC, "totp")
    if not (email and pw and key):
        raise SetupError("No saved login in Credential Manager. Run: .\\ntu-vpn.cmd setup")
    key = normalize_totp(key)
    if not key:
        raise SetupError("Saved authenticator key is empty. Run: .\\ntu-vpn.cmd setup --reset")
    return Creds(email, pw, key)


def totp_now(secret, at=None):
    import warnings
    import pyotp
    with warnings.catch_warnings():
        # Microsoft's authenticator keys are 16 base32 characters (80 bits); newer pyotp warns
        # about anything under 128 bits. That is Microsoft's choice, so keep the log clean.
        warnings.simplefilter("ignore")
        t = pyotp.TOTP(secret)
        return t.at(at) if at is not None else t.now()


# ---------------------------------------------------------------- prelogin

def prelogin_url(host, interface="portal"):
    path = "global-protect/prelogin.esp" if interface == "portal" else "ssl-vpn/prelogin.esp"
    return "https://%s/%s?tmp=tmp&clientVer=4100&clientos=Windows" % (host, path)


def parse_prelogin(body):
    """-> {'method': 'REDIRECT', 'url': ...} or {'method': 'POST', 'html': ...}"""
    try:
        root = ET.fromstring(body)
    except ET.ParseError as e:
        raise LoginError("portal prelogin answer is not XML (%s)" % e)
    status = (root.findtext("status") or "").strip()
    if status and status.lower() != "success":
        msg = (root.findtext("msg") or "").strip()
        raise LoginError("portal prelogin failed: %s %s" % (status, msg))
    method = (root.findtext("saml-auth-method") or "").strip().upper()
    req = (root.findtext("saml-request") or "").strip()
    if not method or not req:
        raise LoginError("portal prelogin has no SAML request (has NTU changed the login?)")
    try:
        decoded = base64.b64decode(req + "=" * (-len(req) % 4)).decode("utf-8", "replace")
    except (ValueError, base64.binascii.Error):
        raise LoginError("portal SAML request is not valid base64")
    if method == "REDIRECT":
        if not re.match(r"^https://", decoded):
            raise LoginError("unexpected SAML redirect target")
        return {"method": "REDIRECT", "url": decoded}
    if method == "POST":
        return {"method": "POST", "html": decoded}
    raise LoginError("unknown saml-auth-method %r" % method)


def prelogin(host, interface="portal", timeout=20):
    data = urllib.parse.urlencode({
        "tmp": "tmp", "kerberos-support": "yes", "ipv6-support": "yes",
        "clientVer": "4100", "clientos": "Windows",
    }).encode()
    req = urllib.request.Request(prelogin_url(host, interface), data=data,
                                 headers={"User-Agent": UA_GP})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(1_000_000)
    except OSError as e:
        raise LoginError("cannot reach %s (%s). Are you online?" % (host, e))
    return parse_prelogin(body)


# ---------------------------------------------------------------- SAML result

class _Comments(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.comments = []

    def handle_comment(self, data):
        self.comments.append(data)


def _tags(text):
    return {m.group(1).lower(): html_mod.unescape(m.group(2).strip()) for m in TAG_RE.finditer(text)}


def fields_from_headers(headers):
    out = {}
    for k, v in (headers or {}).items():
        k = k.lower()
        if k.startswith("saml-") or k in COOKIE_FIELDS:
            out[k] = v.strip()
    return out


def fields_from_html(text):
    """The portal also puts the result in an HTML comment: <!-- <saml-auth-status>1</...> -->"""
    out = {}
    p = _Comments()
    try:
        p.feed(text or "")
    except Exception:
        pass
    for c in p.comments:
        out.update(_tags(c))
    return out


def fields_from_callback(url):
    """globalprotectcallback:<base64 of the same tags>, as used by the 'default browser' flow."""
    data = url.split(":", 1)[1] if ":" in url else ""
    data = data.lstrip("/")
    if data.startswith("cas-as=") or ("token=" in data and "un=" in data):
        raise LoginError("NTU's portal answered with a Cloud Authentication Service token, "
                         "which OpenConnect cannot use. Please report this.")
    data = urllib.parse.unquote(data)
    try:
        text = base64.b64decode(data + "=" * (-len(data) % 4)).decode("utf-8", "replace")
    except (ValueError, base64.binascii.Error):
        text = data
    return _tags(text)


def saml_failed(fields):
    st = fields.get("saml-auth-status")
    return st is not None and st.strip() not in ("", "1")


def result_complete(fields):
    return bool(fields.get("saml-username")) and any(fields.get(c) for c in COOKIE_FIELDS)


def result_from_fields(fields):
    """-> (username, cookie_name, cookie_value)"""
    if saml_failed(fields):
        raise LoginError("portal reported a failed SAML login (saml-auth-status=%s)"
                         % fields.get("saml-auth-status"))
    if not result_complete(fields):
        raise LoginError("portal answer had no username/cookie")
    for name in COOKIE_FIELDS:
        if fields.get(name):
            return fields["saml-username"], name, fields[name]
    raise LoginError("portal answer had no cookie")  # unreachable


# ---------------------------------------------------------------- browser login

def _strip_query(url):
    try:
        u = urllib.parse.urlsplit(url)
        return urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, "", ""))
    except Exception:
        return "?"


def _is_ms_host(url):
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return any(host == s or host.endswith("." + s) for s in MS_HOST_SUFFIXES)


def browser_login(saml, creds, state_path, fail_dir, log, headful=False, timeout=120,
                  totp_fn=None, used_codes=None):
    """Drive Microsoft's sign-in pages until the portal hands back the SAML result.

    Returns the dict of saml-*/cookie fields. Same steps and selectors as the macOS script.
    used_codes: codes already typed in this connect (Microsoft rejects a code used twice), shared
    between the portal's and the gateway's sign-in; updated in place.
    """
    used = used_codes if used_codes is not None else set()
    from playwright.sync_api import sync_playwright

    totp_fn = totp_fn or (lambda: totp_now(creds.totp))
    fields = {}
    pending = []
    with sync_playwright() as p:
        b = p.chromium.launch(headless=not headful)
        try:
            ctx = b.new_context(
                storage_state=state_path if (state_path and os.path.exists(state_path)) else None,
                locale="en-SG", timezone_id="Asia/Singapore")

            def on_req(r):
                if r.url.startswith("globalprotectcallback:"):
                    pending.append(("cb", r.url))

            def on_resp(r):
                if not _is_ms_host(r.url):
                    pending.append(("resp", r))

            ctx.on("request", on_req)
            ctx.on("response", on_resp)
            page = ctx.new_page()

            def absorb():
                while pending:
                    kind, item = pending.pop(0)
                    try:
                        if kind == "cb":
                            fields.update(fields_from_callback(item))
                            continue
                        fields.update(fields_from_headers(item.all_headers()))
                        ctype = (item.headers or {}).get("content-type", "")
                        if "html" in ctype or "xml" in ctype or not ctype:
                            text = item.text()
                            m = CB_RE.search(text)
                            if m:
                                fields.update(fields_from_callback(m.group(0)))
                            fields.update(fields_from_html(text))
                    except LoginError:
                        raise
                    except Exception:
                        pass  # redirects and navigated-away pages have no body

            try:
                if saml["method"] == "REDIRECT":
                    page.goto(saml["url"], wait_until="domcontentloaded")
                else:
                    page.set_content(saml["html"], wait_until="domcontentloaded")
                    page.wait_for_timeout(1500)
                    # Most SAML POST pages submit themselves; submit if this one did not.
                    page.evaluate("() => { const f = document.forms[0];"
                                  " if (f && location.href === 'about:blank') f.submit(); }")
            except Exception as e:
                log("[login] open: %s" % str(e).splitlines()[0])

            last_code, done, rejected, counted = None, set(), 0, None

            def vis(sel):
                """Visible to a person. Playwright also counts fields that Microsoft moves off-screen
                (class moveOffScreen, e.g. the hidden email field on its "sign in again" password
                page) as visible, and typing into those submits the wrong form."""
                try:
                    loc = page.locator(sel).first
                    if not loc.is_visible():
                        return False
                    box = loc.bounding_box()
                    if not box or box["width"] < 2 or box["height"] < 2:
                        return False
                    if box["x"] + box["width"] <= 0 or box["y"] + box["height"] <= 0:
                        return False
                    vp = page.viewport_size or {"width": 1280, "height": 720}
                    if box["x"] >= vp["width"]:
                        return False
                    if (loc.get_attribute("aria-hidden") or "") == "true":
                        return False
                    return "moveOffScreen" not in (loc.get_attribute("class") or "")
                except Exception:
                    return False

            def err_text(sel):
                """Microsoft's visible error message in sel, or "" (an empty box is no error)."""
                try:
                    loc = page.locator(sel).first
                    if loc.is_visible():
                        return " ".join(loc.inner_text().split())[:200]
                except Exception:
                    pass
                return ""

            def screenshot():
                shot = os.path.join(fail_dir, "login-failed.png")
                try:
                    page.screenshot(path=shot)
                except Exception:
                    pass
                return shot

            end = time.time() + timeout
            while time.time() < end:
                try:
                    absorb()
                    if result_complete(fields) or saml_failed(fields):
                        break
                    content = page.content()
                    m = CB_RE.search(content)
                    if m:
                        fields.update(fields_from_callback(m.group(0)))
                    fields.update(fields_from_html(content))
                    if result_complete(fields) or saml_failed(fields):
                        break
                    # Credential problems raise SetupError (exit code 3): the tray then pauses at
                    # once instead of retrying, since retries would only risk a lockout. Quote
                    # Microsoft's own words: "locked", "blocked" and "incorrect" need different fixes.
                    # Only after we typed something can an error be about it (a "please enter your
                    # password" box shown before that is not a rejection).
                    msg = err_text("#usernameError")
                    if msg and "email" in done:
                        raise SetupError('Microsoft did not accept the email address: "%s". '
                                         'Check it, then run: .\\ntu-vpn.cmd setup --reset' % msg)
                    msg = err_text("#passwordError")
                    if msg and "pw" in done:
                        raise SetupError('Microsoft rejected the password: "%s". '
                                         'If it is wrong, run: .\\ntu-vpn.cmd setup --reset' % msg)
                    if vis('input[name="loginfmt"]') and "email" not in done:
                        log("[login] email")
                        page.fill('input[name="loginfmt"]', creds.email)
                        page.click("#idSIButton9")
                        done.add("email")
                    elif vis('input[name="passwd"]') and "pw" not in done:
                        log("[login] password")
                        page.fill('input[name="passwd"]', creds.password)
                        page.click("#idSIButton9")
                        done.add("pw")
                    elif vis('input[name="otc"]'):
                        # Count each typed code once, however long Microsoft's error stays visible.
                        if last_code not in (None, counted) and err_text("#idSpan_SAOTCC_Error_OTC"):
                            counted = last_code
                            rejected += 1
                            if rejected >= 2:   # one retry covers a code typed at a window's edge
                                raise SetupError(
                                    "Microsoft rejected 2 authenticator codes in a row. The saved key is "
                                    "probably not the one Microsoft registered: re-enroll and save the new "
                                    "key with '.\\ntu-vpn.cmd setkey' (or check the PC clock).")
                        code = totp_fn()
                        # Only type a code once: wait for the next 30 s window otherwise.
                        if code != last_code and code not in used:
                            log("[login] verification code")
                            page.fill('input[name="otc"]', code)
                            page.click("#idSubmit_SAOTCC_Continue")
                            last_code = code
                            used.add(code)
                    elif vis("#signInAnotherWay"):
                        log("[login] skip phone approval -> sign in another way")
                        page.click("#signInAnotherWay")
                    elif vis('[data-value="PhoneAppOTP"]'):
                        log("[login] choose verification code")
                        page.click('[data-value="PhoneAppOTP"]')
                    elif vis("#KmsiCheckboxField") or vis("#idBtn_Back"):
                        log("[login] stay signed in -> yes")
                        page.click("#idSIButton9")
                except LoginError:
                    log("[login] last page: %s (screenshot: %s)" % (_strip_query(page.url), screenshot()))
                    try:
                        if state_path:
                            ctx.storage_state(path=state_path)
                    except Exception:
                        pass
                    raise
                except Exception as e:
                    msg = str(e).splitlines()[0] if str(e) else repr(e)
                    if "navigating" not in msg:   # a page still loading: normal, retried next pass
                        log("[login] step: %s" % msg)
                page.wait_for_timeout(random.randint(1200, 2500))
            absorb()

            try:
                if state_path:
                    ctx.storage_state(path=state_path)
            except Exception:
                pass
            if saml_failed(fields) or not result_complete(fields):
                raise LoginError("no SAML result; last page: %s (screenshot: %s)"
                                 % (_strip_query(page.url), screenshot()))
            return fields
        finally:
            try:
                b.close()
            except Exception:
                pass


# ---------------------------------------------------------------- openconnect --authenticate

AUTH_VARS = ("COOKIE", "HOST", "CONNECT_URL", "FINGERPRINT", "RESOLVE")
GATEWAY_PROMPT = re.compile(r"GATEWAY: \[([^\]]*)\]:\s*$")
SECRET_PROMPT = re.compile(r"(prelogin-cookie|portal-userauthcookie|[Pp]assword|[Cc]ookie)\s*:\s*$")
USER_PROMPT = re.compile(r"[Uu]sername\s*:\s*$")
SAML_REQUIRED = re.compile(r"SAML (REDIRECT|POST) authentication is required")
PRELOGIN_POST = re.compile(r"POST https://([^/\s]+)/(global-protect|ssl-vpn)/prelogin\.esp")
REDACT = re.compile(r"(?i)((?:prelogin-cookie|portal-userauthcookie|authcookie|cookie)\s*[=:]\s*)\S+")


def shell_unquote(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("'\\''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        return v[1:-1]
    return v


def parse_authenticate(text):
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"^\s*(%s)=(.*)$" % "|".join(AUTH_VARS), line)
        if m:
            out[m.group(1)] = shell_unquote(m.group(2))
    return out


def choose_gateway(options_text, preferred=None):
    opts = [o.strip() for o in options_text.split("|") if o.strip()]
    if preferred and preferred in opts:
        return preferred
    return opts[0] if opts else ""


class AuthResult:
    def __init__(self):
        self.cookie = None
        self.host = None
        self.saml_gateway = None  # gateway host that wants its own SAML login
        self.rc = None

    def __repr__(self):
        return "AuthResult(host=%r, cookie=%s, saml_gateway=%r, rc=%r)" % (
            self.host, "***" if self.cookie else None, self.saml_gateway, self.rc)


def oc_authenticate(oc_cmd, host, user, cookie_name, cookie, interface="portal",
                    gateway_pref=None, log=print, timeout=60):
    """Run `openconnect --authenticate` (no admin rights needed) and answer its prompts.

    oc_cmd is the argv prefix for openconnect, e.g. [r"C:\\...\\openconnect.exe"].
    The SAML cookie goes in on stdin (never argv). Returns AuthResult with the gateway session
    cookie and host, or saml_gateway set if the gateway asks for its own SAML login.
    """
    args = list(oc_cmd) + [
        "--protocol=gp", "--authenticate", "--os=win",
        "--usergroup=%s:%s" % (interface, cookie_name),
        "--user=%s" % user, "--passwd-on-stdin",
    ]
    if gateway_pref and interface == "portal":
        args.append("--authgroup=%s" % gateway_pref)
    args.append(host)
    flags = CREATE_NO_WINDOW if os.name == "nt" else 0
    proc = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, creationflags=flags)
    res = AuthResult()
    out_chunks = []
    q = queue.Queue()

    def pump(stream, tag):
        try:
            while True:
                b = stream.read1(4096) if hasattr(stream, "read1") else stream.read(1)
                if not b:
                    break
                q.put((tag, b))
        except (OSError, ValueError):
            pass
        finally:
            q.put((tag, None))

    threading.Thread(target=pump, args=(proc.stdout, "out"), daemon=True).start()
    threading.Thread(target=pump, args=(proc.stderr, "err"), daemon=True).start()

    def send(text):
        try:
            proc.stdin.write((text + "\n").encode())
            proc.stdin.flush()
        except OSError:
            pass

    send(cookie)  # --passwd-on-stdin reads the first line at start
    secrets_sent, open_streams = 1, 2
    err_buf, line_buf, last_post_host = "", "", None
    answered_at = -1
    quiet_since = time.time()
    deadline = time.time() + timeout
    try:
        while open_streams:
            if time.time() > deadline:
                proc.kill()
                raise LoginError("openconnect --authenticate timed out")
            try:
                tag, b = q.get(timeout=0.25)
            except queue.Empty:
                tag, b = None, None
            if tag == "out":
                if b is None:
                    open_streams -= 1
                else:
                    out_chunks.append(b)
                continue
            if tag == "err":
                if b is None:
                    open_streams -= 1
                    continue
                text = b.decode("utf-8", "replace").replace("\r", "")
                err_buf += text
                line_buf += text
                while "\n" in line_buf:
                    line, line_buf = line_buf.split("\n", 1)
                    m = PRELOGIN_POST.search(line)
                    if m:
                        last_post_host = (m.group(1), m.group(2))
                    if SAML_REQUIRED.search(line) and last_post_host and last_post_host[1] == "ssl-vpn":
                        res.saml_gateway = last_post_host[0]
                    if line.strip():
                        log("[openconnect] " + REDACT.sub(r"\1<redacted>", line.strip()))
                quiet_since = time.time()
                continue
            # No new output for a moment: is openconnect waiting at a prompt?
            if proc.poll() is not None or not line_buf or len(err_buf) == answered_at:
                continue
            if time.time() - quiet_since < 0.3:
                continue
            tail = line_buf
            m = GATEWAY_PROMPT.search(tail)
            if m:
                choice = choose_gateway(m.group(1), gateway_pref)
                log("[ntu-vpn] choosing gateway %s" % choice)
                send(choice)
            elif SECRET_PROMPT.search(tail):
                if interface == "portal" and last_post_host and last_post_host[1] == "ssl-vpn":
                    # The gateway asks for *its* prelogin-cookie: it runs its own SAML sign-in
                    # (NTU's GPGW-STUDENT does), and the portal's cookie would only be refused (512).
                    res.saml_gateway = last_post_host[0]
                    log("[ntu-vpn] gateway %s wants its own sign-in" % res.saml_gateway)
                    proc.kill()
                    break
                if secrets_sent >= 2:
                    proc.kill()
                    raise LoginError("openconnect keeps asking for a password; the cookie was refused")
                send(cookie)
                secrets_sent += 1
            elif USER_PROMPT.search(tail):
                send(user)
            else:
                continue
            answered_at = len(err_buf)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            raise LoginError("openconnect --authenticate closed its output but did not exit")
    finally:
        try:
            proc.stdin.close()
        except OSError:
            pass
        if proc.poll() is None:
            proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        for s in (proc.stdout, proc.stderr):
            try:
                s.close()
            except OSError:
                pass
    res.rc = proc.returncode
    vals = parse_authenticate(b"".join(out_chunks).decode("utf-8", "replace"))
    if vals.get("COOKIE") and res.rc == 0:
        res.cookie = vals["COOKIE"]
        url = vals.get("CONNECT_URL") or ""
        res.host = (urllib.parse.urlsplit(url).hostname if url else None) or vals.get("HOST")
        res.saml_gateway = None
    elif res.saml_gateway is None:
        tail = [l for l in err_buf.strip().splitlines() if l.strip()][-1:] or ["no output"]
        raise LoginError("openconnect --authenticate failed (rc=%s): %s"
                         % (res.rc, REDACT.sub(r"\1<redacted>", tail[0])))
    return res


# ---------------------------------------------------------------- the whole login

def login_for_tunnel(portal, oc_cmd, creds, state_path, fail_dir, log, headful=False,
                     gateway_pref=None):
    """Microsoft sign-in -> OpenConnect auth. Returns (gateway_host, session_cookie)."""
    used = set()   # 6-digit codes already typed in this connect
    saml = prelogin(portal, "portal")
    log("[ntu-vpn] got login URL, signing in…")
    fields = browser_login(saml, creds, state_path, fail_dir, log, headful=headful, used_codes=used)
    user, cname, cval = result_from_fields(fields)
    log("[ntu-vpn] signed in, authenticating to the VPN")
    res = oc_authenticate(oc_cmd, portal, user, cname, cval, "portal", gateway_pref, log)
    if res.saml_gateway:
        gw = res.saml_gateway
        log("[ntu-vpn] signing in to gateway %s (Microsoft usually remembers the first sign-in)…" % gw)
        saml = prelogin(gw, "gateway")
        fields = browser_login(saml, creds, state_path, fail_dir, log, headful=headful, used_codes=used)
        user, cname, cval = result_from_fields(fields)
        res = oc_authenticate(oc_cmd, gw, user, cname, cval, "gateway", None, log)
    if not res.cookie or not res.host:
        raise LoginError("openconnect returned no session cookie")
    return res.host, res.cookie
