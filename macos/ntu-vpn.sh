#!/usr/bin/env bash
# ntu-vpn.sh — hands-free NTU VPN on macOS (no Palo Alto app, no phone).
#
#   ntu-vpn.sh setup    one-time: installs tools, stores your login in Keychain,
#                       allows the VPN client to run without a sudo password
#   ntu-vpn.sh harden   root-owned gpclient copy + pinned sudo rule (re-run after
#                       every GP Connect upgrade; asks for your admin password)
#   ntu-vpn.sh on       connect in the background (returns when connected)
#   ntu-vpn.sh off      disconnect
#   ntu-vpn.sh status   connected or not
#   ntu-vpn.sh log      show the last lines of the log
#
# Debug: HEADFUL=1 ntu-vpn.sh on   (shows the browser so you can watch the login)
#
# How it works: gpclient (open-source GlobalProtect client) prints a login URL in
# "manual" mode; a headless Chromium (Playwright) signs in to Microsoft with your
# email + password + 6-digit code (generated from your TOTP key by oathtool),
# grabs the globalprotectcallback URL and hands it back to gpclient.
#
# Works with macOS's stock bash 3.2. Requires Apple silicon, macOS 13+, Homebrew.

set -euo pipefail

PORTAL="vpngate-student.ntu.edu.sg"
KC="ntu-vpn"                         # Keychain service name
DIR="$HOME/.ntu-vpn"
LOG="$DIR/vpn.log"
VENV="$DIR/venv"
STATE="$DIR/browser-state.json"      # Microsoft cookies ("Stay signed in")
ROOT_GP="/usr/local/libexec/ntu-vpn/Helpers/gpclient"  # root-owned copy (see cmd_harden)
SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
mkdir -p "$DIR"; chmod 700 "$DIR"

# ---------- helpers ----------
root_gp_ok() {
  # root-owned (uid 0) and not group/other-writable
  [ -x "$ROOT_GP" ] && [ ! -L "$ROOT_GP" ] || return 1
  local st uid mode; st="$(stat -f '%u %Lp' "$ROOT_GP" 2>/dev/null)" || return 1
  uid="${st%% *}"; mode="${st##* }"
  [ "$uid" = "0" ] || return 1
  [ $(( 8#$mode & 8#022 )) -eq 0 ]
}
# vendor gpclient (user-owned install) — source for the root copy
src_gpclient() {
  local p
  for p in /opt/homebrew/bin/gpclient "/Applications/GP Connect.app/Contents/Helpers/gpclient" \
           "/Applications/GP Connect.app/Contents/MacOS/gpclient"; do
    if [ -x "$p" ]; then echo "$p"; return 0; fi
  done
  return 1
}
find_gpclient() {
  if root_gp_ok; then echo "$ROOT_GP"; return 0; fi
  local p
  for p in "$(command -v gpclient 2>/dev/null || true)" /opt/homebrew/bin/gpclient \
           "/Applications/GP Connect.app/Contents/MacOS/gpclient"; do
    if [ -n "$p" ] && [ -x "$p" ]; then echo "$p"; return 0; fi
  done
  return 1
}
kc_get() { security find-generic-password -s "$KC" -a "$1" -w 2>/dev/null; }
# Microsoft shows the key lowercase with spaces; oathtool wants uppercase base32
totp_key() { kc_get totp | tr -d ' -' | tr '[:lower:]' '[:upper:]'; }
GPLOCK="/var/run/gpclient.lock"          # written by gpclient once the tunnel is up
RUNLOCK="$DIR/run.lock"                  # our own connect lock (mkdir = atomic)
WANT="$DIR/want-up"                      # exists = user wants the VPN up (menu app auto-reconnects)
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
  t="$(date -j -u -f '%Y-%m-%dT%H:%M:%S' "$ts" +%s 2>/dev/null)" || return 0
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
    local m; m="$(stat -f %m "$GPLOCK" 2>/dev/null)" && echo "since=$m"
    return 0
  elif vpn_connecting; then echo "Connecting."; return 2
  else echo "Not connected."; return 1; fi
}
# take the connect lock; returns 1 if another live connect holds it
acquire_runlock() {
  local try
  for try in 1 2 3; do
    if mkdir "$RUNLOCK" 2>/dev/null; then echo $$ >"$RUNLOCK/pid"; return 0; fi
    local pid; pid="$(runlock_pid)"
    if pid_alive "$pid"; then return 1; fi
    if [ -z "$pid" ] && [ -n "$(find "$RUNLOCK" -maxdepth 0 -mtime -10s 2>/dev/null)" ]; then
      sleep 1; continue                 # just created, pid not written yet
    fi
    rm -rf "$RUNLOCK"                   # stale
  done
  return 1
}
die() { echo "ERROR: $*" >&2; exit 1; }

# ---------- setup ----------
cmd_setup() {
  [ "$(uname -m)" = "arm64" ] || die "gpclient needs an Apple silicon Mac."
  command -v brew >/dev/null || die "Install Homebrew first: https://brew.sh"

  echo "==> Installing gpclient and oathtool"
  find_gpclient >/dev/null || brew install --cask yuezk/gp-connect/gp-connect
  command -v oathtool >/dev/null || brew install oath-toolkit
  local gp; gp="$(find_gpclient)" || die "gpclient not found after install."

  echo "==> Setting up headless browser (Playwright + Chromium)"
  [ -x "$VENV/bin/python" ] || python3 -m venv "$VENV"
  "$VENV/bin/pip" install -q --upgrade pip playwright
  "$VENV/bin/python" -m playwright install chromium

  echo "==> Storing your NTU login in the macOS Keychain"
  if [ "${1:-}" != "--reset" ] && kc_get email >/dev/null && kc_get password >/dev/null && kc_get totp >/dev/null; then
    echo "    already saved (use: setup --reset to re-enter)"
  else
  local email
  read -r -p "NTU email (e.g. abc123@e.ntu.edu.sg): " email
  security add-generic-password -U -s "$KC" -a email -w "$email"
  local key
  # -w LAST with no value: security prompts for the password itself, so it never
  # appears in argv (visible to every user via ps).
  echo "NTU password (hidden; security will ask twice):"
  security add-generic-password -U -s "$KC" -a password -w || die "Saving password failed."
  read -r -s -p "Authenticator secret key (hidden — paste it, then Enter): " key; echo
  # Normalize (uppercase base32, no spaces) and keep only base32 chars so the value
  # is safe inside the security -i command line; sent on stdin, not argv.
  key="$(printf '%s' "$key" | tr -d ' \t-' | tr 'a-z' 'A-Z' | tr -cd 'A-Z2-7=')"
  [ -n "$key" ] || die "Secret key was empty."
  printf 'add-generic-password -U -s "%s" -a totp -w "%s"\n' "$KC" "$key" | security -i >/dev/null \
    || die "Saving secret key failed."; unset key
  # sanity check the key (key goes to oathtool on stdin, not argv)
  local code; code="$(printf '%s\n' "$(totp_key)" | oathtool --totp -b -)" || die "That secret key is not valid base32."
  echo "Current 6-digit code: $code  (enter this on Microsoft's page if it's asking)"
  fi

  echo "==> Installing root-owned gpclient + sudoers rule (asks for your password)"
  cmd_harden

  echo "Done. Run: $SELF on"
}

# ---------- browser login (prints callback URL on stdout) ----------
browser_login() {
  GP_URL="$1" GP_EMAIL="$(kc_get email)" GP_PASS="$(kc_get password)" \
  GP_TOTP="$(totp_key)" GP_STATE="$STATE" GP_DIR="$DIR" \
  "$VENV/bin/python" -I - <<'PY'
import os, re, random, subprocess, sys, time

url, email, pw, secret = (os.environ[k] for k in ("GP_URL","GP_EMAIL","GP_PASS","GP_TOTP"))
state, d = os.environ["GP_STATE"], os.environ["GP_DIR"]
# Do not let Chromium/oathtool inherit the secrets.
for k in ("GP_PASS","GP_TOTP","GP_EMAIL"): os.environ.pop(k, None)
from playwright.sync_api import sync_playwright
CB = re.compile(r"globalprotectcallback:[^\"'<>\s]+")
found = {}
def log(m): print(f"[login] {m}", file=sys.stderr, flush=True)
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
# kill our own children (sudo gpclient wrapper, login subshell) and the Playwright python
kill_tree() {   # TERM all descendants of $1 (children first listed, then recurse)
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
  # only release the lock if it is ours
  if [ "$(runlock_pid)" = "$$" ] || ! pid_alive "$(runlock_pid)"; then rm -rf "$RUNLOCK"; fi
  echo "=== $(date) gpclient exited rc=$RUN_RC"
}
cmd_run() {
  local gp fifo; gp="$(find_gpclient)" || die "gpclient missing — run setup."
  fifo="$DIR/gp.in"
  [ -d "$RUNLOCK" ] && echo $$ >"$RUNLOCK/pid"
  trap run_cleanup EXIT
  trap 'RUN_RC=130; exit 130' INT
  trap 'RUN_RC=143; exit 143' TERM
  echo "=== $(date) connecting to $PORTAL"   # marker used by vpn_up()
  rm -f "$fifo"; mkfifo "$fifo"; chmod 600 "$fifo"
  exec 3<>"$fifo"                      # keep the pipe open both ways
  local re='auth server started at: (https?://[^[:space:]]+)'
  set +e
  # run in the background + wait, so a TERM/INT from "off" is handled at once
  # (bash defers traps while a foreground pipeline runs)
  run_pipeline "$gp" "$re" &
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
          me="$(sh -c 'echo $PPID')"; pp="$(ps -o ppid= -p "$me" | tr -d ' ')"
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
# Installs a root-owned copy of GP Connect's Helpers/ + Frameworks/ at /usr/local/libexec/ntu-vpn/
# (gpclient loads its libraries from ../Frameworks) and a sudoers rule that only allows that copy,
# pinned by sha256, with the exact connect/disconnect arguments. Re-run after every GP Connect upgrade.
cmd_harden() {
  local ROOT_DIR="/usr/local/libexec/ntu-vpn" SUDOERS="/etc/sudoers.d/ntu-vpn" USER_NAME="${USER:-$(id -un)}"
  local src="" l="" c="" real="" C="" digest="" tmp=""

  # Resolve the real (vendor) gpclient binary, never our root copy.
  src=""
  if [ -L /opt/homebrew/bin/gpclient ] || [ -e /opt/homebrew/bin/gpclient ]; then
    l="$(readlink /opt/homebrew/bin/gpclient 2>/dev/null || true)"
    case "$l" in
      "") src="/opt/homebrew/bin/gpclient" ;;
      /*) src="$l" ;;
      *)  src="/opt/homebrew/bin/$l" ;;
    esac
  fi
  if [ -z "$src" ] || [ ! -x "$src" ]; then
    for c in "/Applications/GP Connect.app/Contents/Helpers/gpclient" \
             "/Applications/GP Connect.app/Contents/MacOS/gpclient"; do
      if [ -x "$c" ]; then src="$c"; break; fi
    done
  fi
  [ -n "$src" ] && [ -x "$src" ] && [ -f "$src" ] || die "gpclient not found (install GP Connect first)."
  echo "==> Source gpclient: $src"

  # resolve symlinks fully to find the app's Contents dir (…/Contents/Helpers/gpclient)
  real="$(cd "$(dirname "$src")" && pwd -P)/$(basename "$src")"
  C="$(dirname "$(dirname "$real")")"
  [ -d "$C/Helpers" ] && [ -d "$C/Frameworks" ] || die "unexpected GP Connect layout under $C"
  echo "==> Installing root-owned copy of $C/{Helpers,Frameworks} to $ROOT_DIR"
  sudo install -d -o root -g wheel -m 755 /usr/local/libexec
  sudo rm -rf "$ROOT_DIR.new"
  sudo install -d -o root -g wheel -m 755 "$ROOT_DIR.new"
  sudo ditto "$C/Helpers" "$ROOT_DIR.new/Helpers"
  sudo ditto "$C/Frameworks" "$ROOT_DIR.new/Frameworks"
  sudo chown -R root:wheel "$ROOT_DIR.new"
  sudo chmod -R go-w "$ROOT_DIR.new"
  sudo "$ROOT_DIR.new/Helpers/gpclient" --version >/dev/null 2>&1 || die "copied gpclient does not run; nothing changed."
  sudo rm -rf "$ROOT_DIR"
  sudo mv "$ROOT_DIR.new" "$ROOT_DIR"

  digest="$(shasum -a 256 "$ROOT_GP" | awk '{print $1}')"
  [ -n "$digest" ] || die "could not hash $ROOT_GP"
  echo "    sha256: $digest"

  tmp="$(mktemp)"
  cat >"$tmp" <<EOF
# Managed by ~/auto-login/macos/ntu-vpn.sh harden — re-run it after GP Connect upgrades.
$USER_NAME ALL=(root) NOPASSWD: sha256:$digest $ROOT_GP connect $PORTAL --browser manual --auto-gateway --cookie-cache
$USER_NAME ALL=(root) NOPASSWD: sha256:$digest $ROOT_GP disconnect
EOF

  echo "==> Validating and installing $SUDOERS"
  sudo visudo -cf "$tmp" >/dev/null || { rm -f "$tmp"; die "sudoers check failed; nothing installed."; }
  sudo install -m 440 -o root -g wheel "$tmp" "$SUDOERS" || { rm -f "$tmp"; die "install failed."; }
  rm -f "$tmp"

  echo "Done. Verify with: sudo -l   (should list only $ROOT_GP)"
  echo "NOTE: re-run 'ntu-vpn.sh harden' after every GP Connect upgrade (the sha256 pin will stop matching)."
}

# ---------- commands ----------
cmd_on() {
  touch "$WANT"
  [ -x "$VENV/bin/python" ] || die "Browser env missing. Run: $SELF setup"
  kc_get email >/dev/null || die "No saved login in Keychain. Run: $SELF setup"
  local gp; gp="$(find_gpclient)" || die "gpclient missing. Run: $SELF setup"
  if ! sudo -n -l "$gp" connect "$PORTAL" --browser manual --auto-gateway --cookie-cache >/dev/null 2>&1; then
    echo "ERROR: No passwordless sudo for $gp (or outdated rule). Run: ~/auto-login/macos/ntu-vpn.sh harden" >&2
    exit 3
  fi
  if [ "$gp" = "$ROOT_GP" ]; then
    local src; src="$(src_gpclient)" || true
    if [ -n "${src:-}" ] && [ "$(shasum -a 256 "$ROOT_GP" | awk '{print $1}')" != "$(shasum -a 256 "$src" | awk '{print $1}')" ]; then
      echo "WARNING: gpclient upgraded; re-run: ntu-vpn.sh harden" >&2
    fi
  fi
  if vpn_up; then echo "Already connected."; return 0; fi
  if ! acquire_runlock; then
    if vpn_up; then echo "Already connected."; else echo "Already connecting."; fi
    return 0
  fi
  nohup "$SELF" _run >>"$LOG" 2>&1 &
  echo $! >"$RUNLOCK/pid"
  echo "Connecting (log: $LOG)…"
  local i
  for i in $(seq 1 90); do
    sleep 2
    if vpn_up; then echo "Connected to NTU VPN."; return 0; fi
    if ! kill -0 $! 2>/dev/null; then break; fi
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
    cmd="$(ps -o command= -p "$pid" 2>/dev/null || true)"
    case "$cmd" in
      *"ntu-vpn.sh _run"*)
        for p in $(pgrep -P "$pid" -f 'gpclient connect' 2>/dev/null); do kill -TERM "$p" 2>/dev/null || true; done
        ;;
      *) pid="" ;;
    esac
  else pid=""; fi
  pkill -TERM -f 'sudo -n .*gpclient connect' >/dev/null 2>&1 || true   # EPERM is fine
  pkill -TERM -u "$(id -u)" -f "$VENV/bin/python -I -" >/dev/null 2>&1 || true
  [ -n "$pid" ] && kill -TERM "$pid" 2>/dev/null || true
  # (c) wait for it to go away
  for i in $(seq 1 16); do
    if ! vpn_up && ! vpn_connecting; then break; fi
    sleep 0.5
  done
  if pid_alive "$(runlock_pid)"; then :; else rm -rf "$RUNLOCK"; rm -f "$DIR/gp.in"; fi
  if vpn_up || vpn_connecting; then echo "Still up — check: $SELF log"; return 1; fi
  echo "Disconnected."
}

case "${1:-on}" in
  setup)  cmd_setup "${2:-}" ;;
  harden) cmd_harden ;;
  on)     cmd_on ;;
  off)    cmd_off ;;
  status) cmd_status ;;
  log)    tail -n 40 "$LOG" ;;
  _run)   cmd_run ;;
  _kick)  gp="$(find_gpclient)" && sudo -n "$gp" disconnect >/dev/null 2>&1; echo "Kicked." ;;
  *)      echo "Usage: $0 {setup|harden|on|off|status|log}" >&2; exit 1 ;;
esac