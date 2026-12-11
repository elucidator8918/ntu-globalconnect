ObjC.import('Cocoa');
const HOME = $.NSHomeDirectory().js;
const SCRIPT = HOME + '/auto-login/macos/ntu-vpn.sh';
const LOG = HOME + '/.ntu-vpn/vpn.log';
const ENV = { PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin', HOME: HOME };
// No shell: bash runs SCRIPT directly with a fixed argument.
function mkTask(arg) {
  const t = $.NSTask.alloc.init;
  t.launchPath = '/bin/bash';
  t.arguments = $([SCRIPT, arg]);
  t.environment = $(ENV);
  return t;
}
function sh(arg) { // synchronous; only used for the quick 'status'
  const t = mkTask(arg), p = $.NSPipe.pipe;
  t.standardOutput = p; t.standardError = $.NSFileHandle.fileHandleWithNullDevice;
  try { t.launch; } catch (e) { return ''; }
  const d = p.fileHandleForReading.readDataToEndOfFile; t.waitUntilExit;
  return $.NSString.alloc.initWithDataEncoding(d, $.NSUTF8StringEncoding).js || '';
}
function bg(arg) {
  const t = mkTask(arg);
  t.standardOutput = $.NSFileHandle.fileHandleWithNullDevice;
  t.standardError = $.NSFileHandle.fileHandleWithNullDevice;
  try { t.launch; } catch (e) { return null; }
  return t;
}
function notify(msg) {
  try {
    const sa = Application.currentApplication(); sa.includeStandardAdditions = true;
    sa.displayNotification(msg, { withTitle: 'NTU VPN' });
  } catch (e) {}
}
const app = $.NSApplication.sharedApplication;
const item = $.NSStatusBar.systemStatusBar.statusItemWithLength(-1);
item.autosaveName = 'ntuvpn';
item.visible = true;
const img = $.NSImage.imageWithSystemSymbolNameAccessibilityDescription('lock.shield.fill', 'NTU VPN');
img.template = true;
item.button.image = img;
item.button.imagePosition = $.NSImageLeading;
item.button.title = ' NTU';
// Server shortcuts come from ~/.ntu-vpn/servers.json (kept out of the repo), e.g.
//   [{"name": "lab-1", "host": "10.0.0.5", "user": "me"}]
function loadServers() {
  try {
    const raw = $.NSString.stringWithContentsOfFileEncodingError(HOME + '/.ntu-vpn/servers.json', $.NSUTF8StringEncoding, null);
    if (raw.isNil()) return [];
    const list = JSON.parse(raw.js);
    return Array.isArray(list) ? list.filter(s => s && s.host).map(s => [s.name || s.host, s.host, s.user || '']) : [];
  } catch (e) { return []; }
}
const WANT = HOME + '/.ntu-vpn/want-up';
function wantUp() { return $.NSFileManager.defaultManager.fileExistsAtPath(WANT); }
// Auto-reconnect: NTU ends every session after 5 h (and ~60 min idle). If the user still wants the VPN
// (want-up exists, removed only by 'off') and it dropped, reconnect. Back off after failures and pause
// after 3 in a row so wrong credentials never hammer Microsoft's login.
const BACKOFF_MS = [0, 30000, 120000];
let autoFails = 0, nextAutoAt = 0, autoAttempt = false, autoPaused = false, wasUp = false;
// Flaky Wi-Fi: gpclient keeps running while its tunnel is down ('Reconnecting.' from status).
// If that lasts KICK_AFTER_S, drop the stuck tunnel (want-up stays) so a fresh connect follows.
// A connect that fails because there is no network (exit 4) never counts toward the pause.
const KICK_AFTER_S = 150, NET_RETRY_MS = 15000;
let kickTask = null, kicked = false, netWaiting = false, netNotified = false;
let localSince = null, onTask = null, offTask = null, userCancelled = false, lastFailed = null; // null | 'fail' | 'setup'
function setIcon(name){ const i=$.NSImage.imageWithSystemSymbolNameAccessibilityDescription(name,'NTU VPN'); i.template=true; item.button.image=i; }

ObjC.registerSubclass({
  name: 'VPNBarCtl',
  methods: {
    'tick:': { types: ['void', ['id']], implementation: function () { refresh(); } },
    'connect:': { types: ['void', ['id']], implementation: function () {
      if (onTask || offTask) return;
      lastFailed = null; userCancelled = false; autoPaused = false; autoFails = 0; autoAttempt = false; netWaiting = false; netNotified = false;
      onTask = bg('on'); refresh(); } },
    'disconnect:': { types: ['void', ['id']], implementation: function () {
      if (offTask) return;
      if (onTask) userCancelled = true;
      netWaiting = false; netNotified = false;
      offTask = bg('off'); refresh(); } },
    'showLog:': { types: ['void', ['id']], implementation: function () {
      $.NSWorkspace.sharedWorkspace.openFile($(LOG)); } },
    'openURL:': { types: ['void', ['id']], implementation: function (sender) {
      $.NSWorkspace.sharedWorkspace.openURL($.NSURL.URLWithString(sender.representedObject)); } },
    'quit:': { types: ['void', ['id']], implementation: function () { app.terminate(null); } },
  }
});
const ctl = $.VPNBarCtl.alloc.init;
function add(m, title, sel, key) {
  const i = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(title, sel, key || '');
  if (sel) i.target = ctl; else i.enabled = false;
  m.addItem(i);
}
function refresh() {
  const lines = sh('status').split('\n');
  const first = lines[0] || '';
  const up = first.indexOf('Connected.') === 0;
  const scriptConnecting = first.indexOf('Connecting.') === 0;
  const reconnecting = first.indexOf('Reconnecting.') === 0;
  let downS = 0;
  lines.forEach(l => { const dm = /^down=(\d+)/.exec(l); if (dm) downS = parseInt(dm[1], 10); });
  let sinceMs = null;
  lines.forEach(l => { const mm = /^since=(\d+)/.exec(l); if (mm) sinceMs = parseInt(mm[1], 10) * 1000; });

  if (offTask && !offTask.isRunning) offTask = null;
  if (onTask && !onTask.isRunning) {
    const rc = onTask.terminationStatus;
    if (rc === 4 && !userCancelled && !up) {
      // no network: keep retrying quietly; not a login failure, so never pauses
      netWaiting = true; lastFailed = null; nextAutoAt = Date.now() + NET_RETRY_MS;
      if (!netNotified) { notify('No network — will reconnect when Wi-Fi is back'); netNotified = true; }
    } else if (rc !== 0 && !userCancelled && !up) {
      lastFailed = rc === 3 ? 'setup' : 'fail';
      if (autoAttempt) {
        autoFails++;
        if (rc === 3 || autoFails >= BACKOFF_MS.length) {
          autoPaused = true;
          notify(rc === 3 ? 'Setup needed — run: ntu-vpn.sh harden' : 'Auto-reconnect paused after ' + autoFails + ' failed tries — see log');
        } else nextAutoAt = Date.now() + BACKOFF_MS[autoFails];
      } else {
        notify(rc === 3 ? 'Setup needed — run: ntu-vpn.sh harden' : 'Connect failed — see log');
      }
    }
    onTask = null; userCancelled = false; autoAttempt = false;
  }
  if (kickTask && !kickTask.isRunning) kickTask = null;
  if (up || (!reconnecting && !netWaiting)) kicked = false;
  if (up) { autoFails = 0; autoPaused = false; lastFailed = null; netWaiting = false; netNotified = false; }
  if (reconnecting && downS >= KICK_AFTER_S && !kicked && !kickTask && !offTask && wantUp()) {
    notify('VPN tunnel stuck for ' + Math.round(downS / 60) + ' min — restarting the connection');
    kicked = true; kickTask = bg('_kick');
  }
  if (!up && !scriptConnecting && !reconnecting && !onTask && !offTask && !kickTask && !autoPaused && wantUp() && Date.now() >= nextAutoAt) {
    if (autoFails === 0 && !netWaiting) notify(wasUp ? 'VPN dropped (session limit or network) — reconnecting…' : 'Reconnecting NTU VPN…');
    autoAttempt = true; lastFailed = null; onTask = bg('on');
  }
  wasUp = up;
  const connecting = !up && (onTask !== null || scriptConnecting || reconnecting || kickTask !== null);
  const disconnecting = offTask !== null;

  if (up && !localSince) localSince = Date.now();
  if (!up) localSince = null;
  const since = sinceMs || localSince;

  setIcon(up ? 'lock.shield.fill' : (connecting || disconnecting) ? 'shield.lefthalf.filled' : 'shield.slash');
  item.button.title = up ? ' NTU' : (connecting || disconnecting) ? ' …' : '';
  const m = $.NSMenu.alloc.init;
  m.autoenablesItems = false;
  if (disconnecting) {
    add(m, 'NTU VPN — Disconnecting…', null);
  } else if (up) {
    const mins = Math.max(0, Math.floor((Date.now() - since) / 60000));
    add(m, 'NTU VPN — Connected' + (mins < 1 ? ' (just now)' : ` (${Math.floor(mins/60)}h ${mins%60}m)`), null);
    m.addItem($.NSMenuItem.separatorItem);
    add(m, 'Disconnect', 'disconnect:', 'd');
  } else if (reconnecting) {
    add(m, 'NTU VPN — Reconnecting… (tunnel down ' + downS + ' s)', null);
    m.addItem($.NSMenuItem.separatorItem);
    add(m, 'Disconnect', 'disconnect:', 'd');
  } else if (connecting) {
    add(m, netWaiting ? 'NTU VPN — Waiting for network…' : 'NTU VPN — Connecting…', null);
    m.addItem($.NSMenuItem.separatorItem);
    add(m, 'Cancel', 'disconnect:', 'd');
  } else {
    add(m, netWaiting && wantUp() ? 'NTU VPN — Waiting for network…' : 'NTU VPN — Not connected', null);
    if (lastFailed === 'fail') add(m, 'Last connect failed — Show Log', 'showLog:');
    else if (lastFailed === 'setup') add(m, 'Setup needed — run: ntu-vpn.sh harden', 'showLog:');
    m.addItem($.NSMenuItem.separatorItem);
    add(m, 'Connect', 'connect:', 'c');
  }
  m.addItem($.NSMenuItem.separatorItem);
  const SERVERS = loadServers();
  SERVERS.forEach(([name, ip, user]) => {
    const parent = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(name + '  (' + ip + ')', null, '');
    const img = $.NSImage.imageWithSystemSymbolNameAccessibilityDescription('server.rack', name);
    if (!img.isNil()) parent.image = img;
    const sub = $.NSMenu.alloc.init; sub.autoenablesItems = false;
    [['Open in Terminal', 'ssh://' + (user ? user + '@' : '') + ip], ['Open in VS Code', 'vscode://vscode-remote/ssh-remote+' + ip + (user ? '/home/' + user : '')]].forEach(([t, u]) => {
      const i = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(t, 'openURL:', '');
      i.target = ctl; i.representedObject = $(u); i.enabled = up; sub.addItem(i);
    });
    parent.submenu = sub; m.addItem(parent);
  });
  m.addItem($.NSMenuItem.separatorItem);
  add(m, 'Show Log', 'showLog:', 'l');
  m.addItem($.NSMenuItem.separatorItem);
  add(m, 'Quit Menu Icon', 'quit:', 'q');
  item.menu = m;
}
refresh();
$.NSTimer.scheduledTimerWithTimeIntervalTargetSelectorUserInfoRepeats(3, ctl, 'tick:', null, true);
