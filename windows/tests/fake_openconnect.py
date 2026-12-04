"""A stand-in for `openconnect --authenticate` used by test_gp_login.py.

Scenario from FAKE_OC_SCENARIO; the cookie it expects on stdin from FAKE_OC_COOKIE.
Prompts are written to stderr without a newline, the way openconnect does.
"""
import os
import sys

scenario = os.environ.get("FAKE_OC_SCENARIO", "single")
expect = os.environ.get("FAKE_OC_COOKIE", "c00kie")
err = sys.stderr


def say(s):
    err.write(s + "\n")
    err.flush()


def prompt(s):
    err.write(s)
    err.flush()
    return sys.stdin.readline().rstrip("\n")


def auth_ok(host="gw1.ntu.edu.sg"):
    print("COOKIE='authcookie=0123456789abcdef&portal=NTU&user=abc123&domain=&computer=PC'")
    print("HOST='203.0.113.7'")
    print("CONNECT_URL='https://%s'" % host)
    print("FINGERPRINT='pin-sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='")
    print("RESOLVE='%s:203.0.113.7'" % host)
    sys.stdout.flush()


args = sys.argv[1:]
assert "--authenticate" in args and "--passwd-on-stdin" in args, args
first = sys.stdin.readline().rstrip("\n")   # --passwd-on-stdin
if first != expect:
    say("Login failed: wrong cookie %r" % first)
    sys.exit(2)
say("POST https://vpngate-student.ntu.edu.sg/global-protect/prelogin.esp?tmp=tmp&clientVer=4100&clientos=Windows")
say("POST https://vpngate-student.ntu.edu.sg/global-protect/getconfig.esp")

if scenario == "single":
    say("1 gateway servers available:")
    say("  GW1 (gw1.ntu.edu.sg)")
    say("Please select GlobalProtect gateway.")
    say("GATEWAY: [GW1]:GW1")
    say("POST https://gw1.ntu.edu.sg/ssl-vpn/login.esp")
    auth_ok()
    sys.exit(0)

if scenario == "multi":
    say("2 gateway servers available:")
    say("  North (n.ntu.edu.sg)")
    say("  South (s.ntu.edu.sg)")
    say("Please select GlobalProtect gateway.")
    choice = prompt("GATEWAY: [North|South]:")
    want = os.environ.get("FAKE_OC_WANT_GW", "North")
    if choice != want:
        say("Invalid gateway choice %r" % choice)
        sys.exit(3)
    say("POST https://%s.ntu.edu.sg/ssl-vpn/login.esp" % ("n" if choice == "North" else "s"))
    second = prompt("prelogin-cookie: ")
    if second != expect:
        say("Login failed")
        sys.exit(4)
    auth_ok("%s.ntu.edu.sg" % ("n" if choice == "North" else "s"))
    sys.exit(0)

if scenario == "gwsaml":
    say("1 gateway servers available:")
    say("  GW1 (gw1.ntu.edu.sg)")
    say("GATEWAY: [GW1]:GW1")
    say("POST https://gw1.ntu.edu.sg/ssl-vpn/prelogin.esp?tmp=tmp&clientVer=4100&clientos=Windows")
    say("SAML REDIRECT authentication is required via https://login.microsoftonline.com/abc/saml2")
    say("When SAML authentication is complete, specify destination form field by appending :field_name to login URL.")
    say("Failed to complete authentication")
    sys.exit(1)

if scenario == "gateway-direct":
    assert any(a.startswith("--usergroup=gateway:") for a in args), args
    say("POST https://gw1.ntu.edu.sg/ssl-vpn/login.esp")
    auth_ok()
    sys.exit(0)

if scenario == "refused":
    say("POST https://vpngate-student.ntu.edu.sg/ssl-vpn/login.esp")
    prompt("prelogin-cookie: ")
    prompt("prelogin-cookie: ")
    say("Login failed")
    sys.exit(1)

if scenario == "ntu":
    # What vpngate-student.ntu.edu.sg did on 2026-12-04: portal SAML cookie accepted, then the
    # gateway runs its own SAML sign-in and refuses the portal's cookie with HTTP 512.
    if any(a.startswith("--usergroup=gateway:") for a in args):
        say("POST https://vpngate-student.ntu.edu.sg/ssl-vpn/login.esp")
        auth_ok("vpngate-student.ntu.edu.sg")
        sys.exit(0)
    say("Portal reports GlobalProtect version 6.2.8-1084; we will report the same client version.")
    say("1 gateway servers available:")
    say("  GPGW-STUDENT (vpngate-student.ntu.edu.sg) [priority 1]")
    say("Please select GlobalProtect gateway.")
    say("GATEWAY: [GPGW-STUDENT]:GPGW-STUDENT")
    say("POST https://vpngate-student.ntu.edu.sg/ssl-vpn/prelogin.esp?tmp=tmp&clientVer=4100&clientos=Windows")
    say("Enter login credentials")
    got = prompt("prelogin-cookie: ")
    say("Got HTTP response: HTTP/1.1 512 status code 512 (fed %r)" % got)
    say("Unexpected 512 result from server")
    sys.exit(1)

if scenario == "fail":
    say("Got HTTP response: HTTP/1.1 512 Custom error  prelogin-cookie=SHOULD-BE-REDACTED")
    say("Failed to complete authentication")
    sys.exit(1)

if scenario == "hang":
    prompt("Something odd: ")
    sys.exit(0)
