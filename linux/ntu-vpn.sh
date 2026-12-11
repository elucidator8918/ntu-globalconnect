#!/usr/bin/env bash
# ntu-vpn.sh — hands-free NTU VPN on Ubuntu (22.04/24.04, GNOME; x86_64 or arm64).
#
#   ntu-vpn.sh setup [--reset]  one-time: apt packages, Playwright, stores your login
#                               in the GNOME keyring (libsecret), then runs harden
#   ntu-vpn.sh harden   pinned passwordless sudo rule for gpclient connect/disconnect
#                       (re-run after every globalprotect-openconnect upgrade)
#   ntu-vpn.sh on       connect in the background (returns when connected)
#   ntu-vpn.sh off      disconnect (also cancels a connect in progress)
#   ntu-vpn.sh status   connected or not (exit 0 connected, 2 connecting, 1 not)
#   ntu-vpn.sh log      show the last lines of the log
#
# Debug: HEADFUL=1 ntu-vpn.sh on   (shows the browser so you can watch the login)
#
# How it works: gpclient (yuezk/GlobalProtect-openconnect) prints a login URL in
# "manual" browser mode; a headless Chromium (Playwright) signs in to Microsoft
# with your email + password + 6-digit code (oathtool, key on stdin), grabs the
# globalprotectcallback URL and writes it to gpclient's stdin through a FIFO.
# Secrets are read from libsecret by the Python step itself: never in argv/env/logs.
#
# Requires bash 4+.

set -euo pipefail

PORTAL="vpngate-student.ntu.edu.sg"
KC="ntu-vpn"                          # libsecret attribute service=ntu-vpn
DIR="$HOME/.ntu-vpn"
LOG="$DIR/vpn.log"
VENV="$DIR/venv"
STATE="$DIR/browser-state.json"       # Microsoft cookies ("Stay signed in")
PINFILE="$DIR/gpclient.sha256"        # digest pinned by the last harden
GP_BIN="/usr/bin/gpclient"            # from the globalprotect-openconnect package
SUDOERS="/etc/sudoers.d/ntu-vpn"
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
mkdir -p "$DIR"; chmod 700 "$DIR"

# ---------- helpers ----------
die() { echo "ERROR: $*" >&2; exit 1; }
# root-owned (uid 0) and not group/other-writable
root_safe() {
  local st uid mode; st="$(stat -c '%u %a' "$1" 2>/dev/null)" || return 1
  uid="${st%% *}"; mode="${st##* }"
  [ "$uid" = "0" ] && [ $(( 8#$mode & 8#022 )) -eq 0 ]
}
# $1 and every parent directory up to / are root-owned and not group/other-writable
path_root_safe() {
  local p="$1"
  while :; do
    root_safe "$p" || return 1
    [ "$p" = "/" ] && return 0
    p="$(dirname "$p")"
  done
}
gp_ok() {
  [ -x "$GP_BIN" ] && [ -f "$GP_BIN" ] && [ ! -L "$GP_BIN" ] && path_root_safe "$GP_BIN"
}
find_gpclient() { if gp_ok; then echo "$GP_BIN"; return 0; fi; return 1; }
gp_sha() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }
kc_get() { secret-tool lookup service "$KC" account "$1" 2>/dev/null; }
kc_has() { [ -n "$(kc_get "$1")" ]; }
# store a secret read from STDIN (never argv)
kc_put() { secret-tool store --label="ntu-vpn $1" service "$KC" account "$1"; }
# Microsoft shows the key lowercase with spaces; oathtool wants uppercase base32
norm_totp() { tr -d ' \t\r\n-' | tr '[:lower:]' '[:upper:]' | tr -cd 'A-Z2-7='; }

GPLOCK="/var/run/gpclient.lock"           # written by gpclient once the tunnel is up
RUNLOCK="$DIR/run.lock"                   # our own connect lock (mkdir = atomic)
WANT="$DIR/want-up"                       # exists = user wants the VPN up (tray auto-reconnects)
pid_alive() { case "${1:-}" in ''|*[!0-9]*) return 1;; esac; ps -p "$1" >/dev/null 2>&1; }
vpn_up() {
  pgrep -f "gpclient connect" >/dev/null 2>&1 || return 1
  if [ -r "$GPLOCK" ]; then
    local pid; pid="$(grep -oE '[0-9]+' "$GPLOCK" 2>/dev/null | head -n 1)"
    pid_alive "$pid"; return
  fi
  [ -e "$GPLOCK" ] && [ -f "$LOG" ] || return 1
  # lock unreadable: only trust log lines after the last "=== ... connecting" marker
  awk '/^=== .* connecting/{buf=""; next} {buf=buf $0 "\n"} END{printf "%s", buf}' "$LOG" \
    | grep -q 'Connected to VPN'
}
runlock_pid() { cat "$RUNLOCK/pid" 2>/dev/null | grep -oE '[0-9]+' | head -n 1; }
# Seconds the tunnel has been down *inside* a running gpclient (it reconnects internally and
# keeps its lock while the transport is "Unavailable", e.g. on flaky Wi-Fi). Prints nothing if up.
# Only the current session's log (after the last "=== ... connecting" marker) is considered.
transport_down_secs() {
  [ -f "$LOG" ] || return 0
  local last ts now t
  last="$(tail -n 3000 "$LOG" | awk '/^=== .* connecting/{l=""} /VPN transport:/{l=$0} END{print l}')"
  case "$last" in *"VPN transport: Unavailable"*) ;; *) return 0 ;; esac
  ts="$(printf '%s' "$last" | sed -nE 's/^\[([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})Z.*/\1/p')"
  [ -n "$ts" ] || return 0
  t="$(date -u -d "${ts}Z" +%s 2>/dev/null)" || return 0
  now="$(date +%s)"
  echo $(( now - t ))
}
# The last connect attempt failed before any login was tried, because the network/DNS was down.
last_attempt_was_network_error() {
  [ -f "$LOG" ] || return 1
  tail -n 400 "$LOG" | awk '/^=== .* connecting/{buf=""} {buf=buf $0 "\n"} END{printf "%s", buf}' > "$DIR/.lastrun" 2>/dev/null || return 1
  local rc=1
  if grep -qiE 'dns error|error sending request|Network is unreachable|Network error|Could not resolve' "$DIR/.lastrun" \
     && ! grep -q '^\[login\]' "$DIR/.lastrun"; then rc=0; fi
  rm -f "$DIR/.lastrun"; return $rc
}
vpn_connecting() {
  [ -d "$RUNLOCK" ] && pid_alive "$(runlock_pid)" && ! vpn_up
}
cmd_status() {
  if vpn_up; then
    local down; down="$(transport_down_secs)"
    if [ -n "$down" ] && [ "$down" -ge 15 ]; then
      echo "Reconnecting."; echo "down=$down"; return 2   # gpclient alive but tunnel dead
    fi
    echo "Connected."
    local m; m="$(stat -c %Y "$GPLOCK" 2>/dev/null)" && echo "since=$m"
    return 0
  elif vpn_connecting; then echo "Connecting."; return 2
  else echo "Not connected."; return 1; fi
}
# take the connect lock; returns 1 if another live connect holds it
acquire_runlock() {
  local try pid age
  for try in 1 2 3; do
    if mkdir "$RUNLOCK" 2>/dev/null; then echo $$ >"$RUNLOCK/pid"; return 0; fi
    pid="$(runlock_pid)"
    if pid_alive "$pid"; then return 1; fi
    if [ -z "$pid" ]; then
      age=$(( $(date +%s) - $(stat -c %Y "$RUNLOCK" 2>/dev/null || echo 0) ))
      if [ "$age" -lt 10 ]; then sleep 1; continue; fi   # just created, pid not written yet
    fi
    rm -rf "$RUNLOCK"                   # stale
  done
  return 1
}

# ---------- setup ----------
cmd_setup() {
  [ -r /etc/os-release ] && . /etc/os-release
  [ "${ID:-}" = "ubuntu" ] || [[ "${ID_LIKE:-}" == *ubuntu* ]] || echo "WARNING: not Ubuntu; continuing anyway." >&2

  echo "==> Installing gpclient, oathtool, secret-tool, python3-venv (asks for your password)"
  local pkgs=()
  [ -x "$GP_BIN" ] || pkgs+=(globalprotect-openconnect)
  command -v oathtool >/dev/null || pkgs+=(oathtool)
  command -v secret-tool >/dev/null || pkgs+=(libsecret-tools)
  python3 -c 'import ensurepip, venv' 2>/dev/null || pkgs+=(python3-venv)
  if [ "${#pkgs[@]}" -gt 0 ]; then
    if [[ " ${pkgs[*]} " == *" globalprotect-openconnect "* ]] && \
       ! grep -rqs 'yuezk/globalprotect-openconnect' /etc/apt/sources.list /etc/apt/sources.list.d/; then
      sudo apt-get install -y software-properties-common
      sudo add-apt-repository -y ppa:yuezk/globalprotect-openconnect
    fi
    sudo apt-get update
    sudo apt-get install -y "${pkgs[@]}"
  fi
  [ -x "$GP_BIN" ] || die "gpclient not found at $GP_BIN after install."

  echo "==> Setting up headless browser (Playwright + Chromium)"
  [ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
  "$VENV/bin/pip" install -q --upgrade pip playwright
  # --with-deps installs Chromium's system libraries via sudo apt
  "$VENV/bin/python" -m playwright install --with-deps chromium

  echo "==> Storing your NTU login in the GNOME keyring (libsecret)"
  if [ "${1:-}" != "--reset" ] && kc_has email && kc_has password && kc_has totp; then
    echo "    already saved (use: setup --reset to re-enter)"
  else
    local email pw pw2 key code
    read -r -p "NTU email (e.g. abc123@e.ntu.edu.sg): " email
    [ -n "$email" ] || die "Email was empty."
    printf '%s' "$email" | kc_put email || die "Saving email failed (is gnome-keyring running?)."
    read -r -s -p "NTU password (hidden): " pw; echo
    read -r -s -p "NTU password again: " pw2; echo
    [ "$pw" = "$pw2" ] || { unset pw pw2; die "Passwords did not match."; }
    [ -n "$pw" ] || die "Password was empty."
    printf '%s' "$pw" | kc_put password || { unset pw pw2; die "Saving password failed."; }
    unset pw pw2
    read -r -s -p "Authenticator secret key (hidden — paste it, then Enter): " key; echo
    key="$(printf '%s' "$key" | norm_totp)"
    [ -n "$key" ] || die "Secret key was empty."
    printf '%s' "$key" | kc_put totp || { unset key; die "Saving secret key failed."; }
    unset key
    # sanity check the key (goes to oathtool on stdin, not argv)
    code="$(kc_get totp | norm_totp | { IFS= read -r k || true; printf '%s\n' "$k"; } | oathtool --totp -b -)" \
      || die "That secret key is not valid base32."
    echo "Current 6-digit code: $code  (enter this on Microsoft's page if it's asking)"
  fi

  echo "==> Installing pinned sudoers rule (asks for your password)"
  cmd_harden

  echo "Done. Run: $SELF on"
}

# ---------- browser login (prints callback URL on stdout) ----------
# Credentials are fetched from libsecret inside Python; nothing secret in env/argv.
browser_login() {
  GP_URL="$1" GP_STATE="$STATE" GP_DIR="$DIR" GP_KC="$KC" \
  "$VENV/bin/python" -I - <<'PY'
import os, re, random, subprocess, sys, time

url, state, d, kc = (os.environ[k] for k in ("GP_URL","GP_STATE","GP_DIR","GP_KC"))
for k in ("GP_URL",): os.environ.pop(k, None)
def log(m): print(f"[login] {m}", file=sys.stderr, flush=True)
def kc_get(acct):
    r = subprocess.run(["secret-tool","lookup","service",kc,"account",acct],
                       capture_output=True, text=True)
    if r.returncode != 0 or not r.stdout:
        log(f"no '{acct}' in keyring (run setup)"); sys.exit(1)
    return r.stdout.rstrip("\n")
email, pw = kc_get("email"), kc_get("password")
secret = re.sub(r"[^A-Z2-7=]", "", kc_get("totp").upper())
from playwright.sync_api import sync_playwright
CB = re.compile(r"globalprotectcallback:[^\"'<>\s]+")
found = {}
def totp(): return subprocess.run(["oathtool","--totp","-b","-"], input=secret+"\n", capture_output=True, text=True, check=True).stdout.strip()

with sync_playwright() as p:
    b = p.chromium.launch(headless=os.environ.get("HEADFUL") != "1",
                          args=["--disable-blink-features=AutomationControlled"])
    ua = b.new_page().evaluate("navigator.userAgent").replace("HeadlessChrome", "Chrome")
    ctx = b.new_context(storage_state=state if os.path.exists(state) else None,
                        user_agent=ua, locale="en-SG", timezone_id="Asia/Singapore")
    def on_req(r):
        if r.url.startswith("globalprotectcallback:"): found["cb"] = r.url
    def on_resp(r):
        if "cb" in found or "microsoft" in r.url: return
        try:
            m = CB.search(r.text())
            if m: found["cb"] = m.group(0)
        except Exception: pass
    ctx.on("request", on_req); ctx.on("response", on_resp)
    page = ctx.new_page()
    try: page.goto(url, wait_until="domcontentloaded")
    except Exception as e: log(f"goto: {e}")

    last_code, done = None, set()
    vis = lambda s: page.locator(s).first.is_visible()
    end = time.time() + 120
    while time.time() < end and "cb" not in found:
        try:
            m = CB.search(page.content())
            if m: found["cb"] = m.group(0); break
            if vis('input[name="loginfmt"]') and "email" not in done:
                log("email"); page.fill('input[name="loginfmt"]', email); page.click("#idSIButton9"); done.add("email")
            elif vis('input[name="passwd"]') and "pw" not in done:
                log("password"); page.fill('input[name="passwd"]', pw); page.click("#idSIButton9"); done.add("pw")
            elif vis('input[name="otc"]'):
                code = totp()
                if code != last_code:
                    log("verification code"); page.fill('input[name="otc"]', code)
                    page.click("#idSubmit_SAOTCC_Continue"); last_code = code
            elif vis("#signInAnotherWay"):
                log("skip phone approval -> sign in another way"); page.click("#signInAnotherWay")
            elif vis('[data-value="PhoneAppOTP"]'):
                log("choose verification code"); page.click('[data-value="PhoneAppOTP"]')
            elif vis("#KmsiCheckboxField") or vis("#idBtn_Back"):
                log("stay signed in -> yes"); page.click("#idSIButton9")
        except Exception as e:
            log(f"step: {e}")
        page.wait_for_timeout(random.randint(1200, 2500))

    try: ctx.storage_state(path=state); os.chmod(state, 0o600)
    except Exception: pass
    if "cb" not in found:
        try: page.screenshot(path=os.path.join(d, "login-failed.png"))
        except Exception: pass
        log(f"no callback found; last page: {page.url} (screenshot in {d}/login-failed.png)")
        b.close(); sys.exit(1)
    b.close()
    print(found["cb"])
PY
}

# ---------- background worker ----------
RUN_RC=1
kill_tree() {   # TERM all descendants of $1
  local c
  for c in $(pgrep -P "$1" 2>/dev/null); do
    kill_tree "$c"; kill -TERM "$c" 2>/dev/null || true
  done
}
kill_run_children() {
  kill_tree $$
  pkill -TERM -u "$(id -u)" -f "$VENV/bin/python -I -" >/dev/null 2>&1 || true
}
run_cleanup() {
  trap - EXIT INT TERM
  kill_run_children
  exec 3>&- || true
  rm -f "$DIR/gp.in"
  if [ "$(runlock_pid)" = "$$" ] || ! pid_alive "$(runlock_pid)"; then rm -rf "$RUNLOCK"; fi
  echo "=== $(date) gpclient exited rc=$RUN_RC"
}
cmd_run() {
  local gp fifo; gp="$(find_gpclient)" || die "gpclient missing or not root-owned — run setup."
  fifo="$DIR/gp.in"
  [ -d "$RUNLOCK" ] && echo $$ >"$RUNLOCK/pid"
  trap run_cleanup EXIT
  trap 'RUN_RC=130; exit 130' INT
  trap 'RUN_RC=143; exit 143' TERM
  echo "=== $(date) connecting to $PORTAL"   # marker used by vpn_up()
  rm -f "$fifo"; mkfifo -m 600 "$fifo"
  exec 3<>"$fifo"                      # keep the pipe open both ways
  local re='auth server started at: (https?://[^[:space:]]+)'
  set +e
  run_pipeline "$gp" "$re" &           # background + wait so TERM is handled at once
  wait $!; RUN_RC=$?
  set -e
  exit "$RUN_RC"
}
run_pipeline() {
  local gp="$1" re="$2"
  sudo -n "$gp" connect "$PORTAL" --browser manual --auto-gateway --cookie-cache <&3 2>&1 | {
    last=""; failed=0
    while IFS= read -r line; do
      echo "$line"
      if [ "$failed" = 0 ] && [[ "$line" =~ $re ]] && [ "${BASH_REMATCH[1]}" != "$last" ]; then
        last="${BASH_REMATCH[1]}"
        echo "[ntu-vpn] got login URL, signing in…"
        if cb="$(browser_login "$last")"; then
          echo "[ntu-vpn] got callback, handing to gpclient"
          printf '%s\n' "$cb" >&3
        else
          echo "[ntu-vpn] login automation failed"
          failed=1
          # gpclient waits on the fifo forever: stop it (sudo relays TERM)
          me="$BASHPID"   # this { } subshell (must be read outside $(...), which is its own subshell)
          pp="$(ps -o ppid= -p "$me" | tr -d ' ')"   # run_pipeline shell = sudo's parent
          pkill -TERM -P "$pp" -f 'gpclient connect' >/dev/null 2>&1 || true
          sudo -n "$gp" disconnect >/dev/null 2>&1 || true
        fi
      fi
    done
    [ "$failed" = 0 ]
  }
  local st=("${PIPESTATUS[@]}")
  [ "${st[1]:-0}" = 0 ] || return 1
  return "${st[0]}"
}

# ---------- harden (needs your admin password) ----------
# On Ubuntu the packaged /usr/bin/gpclient is already root-owned in a root-owned dir,
# so no copy is needed: verify that (and its shared library dirs), then install a
# sudoers rule pinned by sha256 with the exact connect/disconnect arguments.
cmd_harden() {
  local USER_NAME="${USER:-$(id -un)}" digest="" tmp="" lib libdir bad=0
  [ -x "$GP_BIN" ] || die "gpclient not found at $GP_BIN (run setup / install globalprotect-openconnect)."
  [ ! -L "$GP_BIN" ] && [ -f "$GP_BIN" ] || die "$GP_BIN is not a regular file; refusing."
  path_root_safe "$GP_BIN" || die "$GP_BIN or a parent dir is not root-owned / is group- or other-writable; refusing."
  # every shared library it loads must live in a root-owned, non-user-writable path
  while read -r lib; do
    [ -n "$lib" ] || continue
    libdir="$(dirname "$(readlink -f "$lib")")"
    if ! path_root_safe "$(readlink -f "$lib")" || ! path_root_safe "$libdir"; then
      echo "    unsafe library path: $lib" >&2; bad=1
    fi
  done < <(ldd "$GP_BIN" 2>/dev/null | grep -oE '/[^ ]+' | sort -u)
  [ "$bad" = 0 ] || die "gpclient loads libraries from a user-writable location; refusing."
  if [ -n "${LD_LIBRARY_PATH:-}${LD_PRELOAD:-}" ]; then
    echo "    note: LD_LIBRARY_PATH/LD_PRELOAD are set in your shell; sudo strips them (env_reset)."
  fi

  digest="$(gp_sha "$GP_BIN")"
  [ -n "$digest" ] || die "could not hash $GP_BIN"
  echo "==> gpclient: $GP_BIN"
  echo "    sha256: $digest"

  case "$USER_NAME" in *[!A-Za-z0-9._-]*|'') die "unexpected user name: $USER_NAME";; esac
  tmp="$(mktemp)"
  cat >"$tmp" <<EOF
# Managed by ~/auto-login/linux/ntu-vpn.sh harden — re-run it after globalprotect-openconnect upgrades.
$USER_NAME ALL=(root) NOPASSWD: sha256:$digest $GP_BIN connect $PORTAL --browser manual --auto-gateway --cookie-cache
$USER_NAME ALL=(root) NOPASSWD: sha256:$digest $GP_BIN disconnect
EOF

  echo "==> Validating and installing $SUDOERS"
  sudo visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "sudoers check failed; nothing installed."; }
  sudo install -m 440 -o root -g root "$tmp" "$SUDOERS" || { rm -f "$tmp"; die "install failed."; }
  rm -f "$tmp"
  printf '%s\n' "$digest" >"$PINFILE"; chmod 600 "$PINFILE"

  echo "Done. Verify with: sudo -l   (should list only $GP_BIN connect/disconnect)"
  echo "NOTE: re-run 'ntu-vpn.sh harden' after every globalprotect-openconnect upgrade (the sha256 pin will stop matching)."
}

# ---------- commands ----------
cmd_on() {
  touch "$WANT"
  [ -x "$VENV/bin/python" ] || die "Browser env missing. Run: $SELF setup"
  command -v secret-tool >/dev/null || die "secret-tool missing. Run: $SELF setup"
  kc_has email || die "No saved login in the keyring. Run: $SELF setup"
  local gp; gp="$(find_gpclient)" || {
    echo "ERROR: $GP_BIN missing or not root-owned/safe. Run: $SELF harden" >&2; exit 3; }
  # gpclient upgraded since the last harden -> sudo digest no longer matches
  if [ ! -r "$PINFILE" ] || [ "$(cat "$PINFILE")" != "$(gp_sha "$gp")" ]; then
    echo "ERROR: gpclient changed since the sudo rule was pinned (package upgrade?). Run: $SELF harden" >&2
    exit 3
  fi
  if ! sudo -n -l "$gp" connect "$PORTAL" --browser manual --auto-gateway --cookie-cache >/dev/null 2>&1; then
    echo "ERROR: No passwordless sudo for $gp (or outdated rule). Run: $SELF harden" >&2
    exit 3
  fi
  if vpn_up; then echo "Already connected."; return 0; fi
  if ! acquire_runlock; then
    if vpn_up; then echo "Already connected."; else echo "Already connecting."; fi
    return 0
  fi
  nohup "$SELF" _run >>"$LOG" 2>&1 &
  local wpid=$!
  echo "$wpid" >"$RUNLOCK/pid"
  chmod 600 "$LOG" 2>/dev/null || true
  echo "Connecting (log: $LOG)…"
  local i
  for i in $(seq 1 90); do
    sleep 2
    if vpn_up; then echo "Connected to NTU VPN."; return 0; fi
    if ! kill -0 "$wpid" 2>/dev/null; then break; fi
  done
  if last_attempt_was_network_error; then
    echo "No network: could not reach the VPN portal (check Wi-Fi)." >&2; return 4
  fi
  { echo "Failed to connect. Last log lines:"; tail -n 25 "$LOG"; } >&2; return 1
}
cmd_off() {
  rm -f "$WANT"   # explicit disconnect: stop auto-reconnect
  local gp pid cmd p i; gp="$(find_gpclient)" || true
  # (a) tear down an established tunnel
  if [ -n "${gp:-}" ] && { [ -e "$GPLOCK" ] || vpn_up; }; then
    sudo -n "$gp" disconnect >/dev/null 2>&1 || true
  fi
  # (b) cancel an in-progress connect: sudo wrapper, Playwright, then the worker
  pid="$(runlock_pid)"
  if pid_alive "$pid"; then
    cmd="$(ps -o args= -p "$pid" 2>/dev/null || true)"
    case "$cmd" in
      *"ntu-vpn.sh _run"*)
        for p in $(pgrep -P "$pid" -f 'gpclient connect' 2>/dev/null); do kill -TERM "$p" 2>/dev/null || true; done
        ;;
      *) pid="" ;;
    esac
  else pid=""; fi
  # sudo runs setuid (euid 0) but keeps our real uid, so match on real uid (-U), not -u
  pkill -TERM -U "$(id -u)" -f 'sudo -n .*gpclient connect' >/dev/null 2>&1 || true
  pkill -TERM -u "$(id -u)" -f "$VENV/bin/python -I -" >/dev/null 2>&1 || true
  [ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null || true
  # (c) poll up to ~8 s
  for i in $(seq 1 16); do
    if ! vpn_up && ! vpn_connecting; then break; fi
    sleep 0.5
  done
  if pid_alive "$(runlock_pid)"; then :; else rm -rf "$RUNLOCK"; rm -f "$DIR/gp.in"; fi
  if vpn_up || vpn_connecting; then echo "Still up — check: $SELF log"; return 1; fi
  echo "Disconnected."
}

# Only dispatch when executed, so helpers can be sourced for testing.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  case "${1:-on}" in
    setup)  cmd_setup "${2:-}" ;;
    harden) cmd_harden ;;
    on)     cmd_on ;;
    off)    cmd_off ;;
    status) cmd_status ;;
    log)    tail -n 40 "$LOG" ;;
    _run)   cmd_run ;;
    _kick)  gp="$(find_gpclient)" && sudo -n "$gp" disconnect >/dev/null 2>&1; echo "Kicked." ;;
    *)      echo "Usage: $0 {setup [--reset]|harden|on|off|status|log}" >&2; exit 1 ;;
  esac
fi
