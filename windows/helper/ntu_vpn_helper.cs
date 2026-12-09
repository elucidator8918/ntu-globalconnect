// ntu_vpn_helper.cs - the only part of auto-ntu-login (Windows) that runs with admin rights.
//
// harden.ps1 copies this file into C:\Program Files\auto-ntu-login\ (admin-only), compiles it there
// with the .NET Framework's own csc.exe (C# 5), and registers two scheduled tasks that run it with
// fixed arguments, as SYSTEM:
//
//   ntu-vpn-helper.exe connect     Create the named pipe \\.\pipe\auto-ntu-login-<your SID> (only
//                                  your account may open it), read "host=" and "cookie=" from the
//                                  worker, check them, and run the protected openconnect.exe with
//                                  the cookie on stdin. Relays openconnect's output back over the
//                                  pipe. Stops openconnect cleanly (Ctrl+C) when the worker goes
//                                  away (ntu-vpn.cmd off, or the worker dying), or on a disconnect
//                                  request. Exits with openconnect's exit code.
//   ntu-vpn-helper.exe disconnect  Ask a running connect helper to stop; kill leftovers after 10 s.
//   ntu-vpn-helper.exe selftest    Exit 0 if helper.ini is valid and openconnect.exe matches its pin.
//
// Security (docs/windows-porting-guide.md section 6): the helper runs as SYSTEM, so nothing from the
// user's environment (HKCU\Environment) or registry reaches it; the helper and openconnect.exe with all
// its DLLs live in an admin-only folder; openconnect.exe is pinned by SHA-256 in helper.ini;
// openconnect gets a fixed environment, not an inherited one; arguments are fixed except the gateway
// host, which must be the portal or one of allowed_hosts in helper.ini; no --resolve or --servercert
// from the user side, so openconnect resolves DNS and verifies the TLS certificate itself; the cookie
// never appears on a command line.

using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

static class NtuVpnHelper
{
    const int ExitUsage = 64, ExitSetup = 3, ExitNoClient = 4, ExitBadRequest = 5, ExitBusy = 75, ExitError = 70;
    const string PipePrefix = "auto-ntu-login-";

    static string Dir;
    static Dictionary<string, string> Cfg;
    static StreamWriter PipeOut;
    static readonly object PipeLock = new object();
    static readonly ManualResetEvent ClientGone = new ManualResetEvent(false);

    [DllImport("kernel32.dll", SetLastError = true)] static extern bool AttachConsole(uint dwProcessId);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool FreeConsole();
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint processGroupId);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool SetDllDirectory(string path);

    static int Main(string[] args)
    {
        SetDllDirectory("");   // take the current directory out of the DLL search path
        Dir = Path.GetDirectoryName(Path.GetFullPath(System.Reflection.Assembly.GetExecutingAssembly().Location));
        string mode = args.Length == 1 ? args[0] : "";
        try
        {
            if (mode == "selftest") return SelfTest();
            if (mode == "connect") return Connect();
            if (mode == "disconnect") return Disconnect();
            return ExitUsage;
        }
        catch (Exception e)
        {
            Send("HELPER error: " + Clean(e.Message));
            Send("EXIT " + ExitError);
            return ExitError;
        }
    }

    // ------------------------------------------------------------------ config

    static Dictionary<string, string> LoadConfig()
    {
        var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string raw in File.ReadAllLines(Path.Combine(Dir, "helper.ini")))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#")) continue;
            int eq = line.IndexOf('=');
            if (eq > 0) d[line.Substring(0, eq).Trim()] = line.Substring(eq + 1).Trim();
        }
        return d;
    }

    static string Get(string key)
    {
        string v;
        return Cfg != null && Cfg.TryGetValue(key, out v) ? v : "";
    }

    static string ConfigProblem()
    {
        try { Cfg = LoadConfig(); }
        catch (Exception e) { return "cannot read helper.ini: " + e.Message; }
        if (!Regex.IsMatch(Get("user_sid"), @"^S-1-5-21-\d+-\d+-\d+-\d+$")) return "helper.ini: bad user_sid";
        if (!Regex.IsMatch(Get("openconnect_sha256"), "^[0-9a-f]{64}$")) return "helper.ini: bad openconnect_sha256";
        if (!IsHostName(Get("portal"))) return "helper.ini: bad portal";
        if (AllowedHosts() == null) return "helper.ini: bad allowed_hosts";
        if (!Regex.IsMatch(Get("adapter"), "^[A-Za-z0-9-]{1,32}$")) return "helper.ini: bad adapter";
        string oc = OpenconnectPath();
        if (!File.Exists(oc)) return "missing " + oc;
        if (Sha256(oc) != Get("openconnect_sha256")) return "openconnect.exe does not match its pinned SHA-256";
        return null;
    }

    static string OpenconnectPath() { return Path.Combine(Path.Combine(Dir, "openconnect"), "openconnect.exe"); }

    static string Sha256(string path)
    {
        using (var sha = SHA256.Create())
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var sb = new StringBuilder();
            foreach (byte b in sha.ComputeHash(fs)) sb.Append(b.ToString("x2"));
            return sb.ToString();
        }
    }

    static int SelfTest()
    {
        return ConfigProblem() == null ? 0 : ExitSetup;
    }

    // ------------------------------------------------------------------ validation

    static bool IsHostName(string h)
    {
        if (string.IsNullOrEmpty(h) || h.Length > 253) return false;
        return Regex.IsMatch(h, @"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$");
    }

    // allowed_hosts=a.example,b.example in helper.ini: the exact gateway hosts openconnect may be
    // pointed at (besides the portal). null if the entry is missing or holds anything but host names.
    static List<string> AllowedHosts()
    {
        var hosts = new List<string>();
        foreach (string raw in Get("allowed_hosts").Split(','))
        {
            string h = raw.Trim().ToLowerInvariant();
            if (!IsHostName(h)) return null;
            hosts.Add(h);
        }
        return hosts;
    }

    static bool AllowedHost(string h)
    {
        if (h == null) return false;
        h = h.ToLowerInvariant();
        if (!IsHostName(h)) return false;
        if (h == Get("portal").ToLowerInvariant()) return true;
        List<string> hosts = AllowedHosts();
        return hosts != null && hosts.Contains(h);
    }

    static bool ValidCookie(string c)
    {
        // A GlobalProtect gateway cookie: authcookie=...&portal=...&user=...  Printable ASCII, no spaces.
        return c != null && c.Length >= 8 && c.Length <= 8192 && Regex.IsMatch(c, @"^[\x21-\x7e]+$");
    }

    // ------------------------------------------------------------------ pipe

    static void Send(string line)
    {
        lock (PipeLock)
        {
            if (PipeOut == null) return;
            try { PipeOut.Write(line + "\n"); PipeOut.Flush(); }
            catch (Exception) { PipeOut = null; ClientGone.Set(); }
        }
    }

    static string Clean(string s)
    {
        if (s == null) return "";
        var sb = new StringBuilder();
        foreach (char ch in s) sb.Append(ch < 0x20 || ch == 0x7f ? ' ' : ch);
        string r = Regex.Replace(sb.ToString(), @"(?i)((?:prelogin-cookie|portal-userauthcookie|authcookie|cookie)\s*[=:]\s*)\S+", "$1<redacted>");
        return r.Length > 500 ? r.Substring(0, 500) : r;
    }

    static NamedPipeServerStream CreatePipe(string sid)
    {
        var ps = new PipeSecurity();
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid),
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        ps.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        // maxNumberOfServerInstances = 1 makes .NET Framework pass FILE_FLAG_FIRST_PIPE_INSTANCE, so
        // creation fails if anyone already owns this pipe name. The worker also checks that the pipe it
        // opens is owned by SYSTEM or Administrators before sending the cookie (ntu_vpn.py).
        return new NamedPipeServerStream(PipePrefix + sid, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 4096, 4096, ps);
    }

    static string ReadLimited(StreamReader r)
    {
        string line = r.ReadLine();
        if (line != null && line.Length > 8192) throw new InvalidDataException("line too long");
        return line;
    }

    // ------------------------------------------------------------------ connect

    static int Connect()
    {
        string sidRaw;
        try { Cfg = LoadConfig(); sidRaw = Get("user_sid"); }
        catch (Exception) { return ExitSetup; }
        if (!Regex.IsMatch(sidRaw, @"^S-1-5-21-\d+-\d+-\d+-\d+$")) return ExitSetup;

        bool created;
        using (var mutex = new Mutex(true, "Global\\auto-ntu-login-connect", out created))
        {
            if (!created) return ExitBusy;   // another connect helper is already running
            var stopEvent = new EventWaitHandle(false, EventResetMode.ManualReset, "Global\\auto-ntu-login-stop-" + sidRaw);
            stopEvent.Reset();
            using (var pipe = CreatePipe(sidRaw))
            {
                IAsyncResult ar = pipe.BeginWaitForConnection(null, null);
                if (!ar.AsyncWaitHandle.WaitOne(60000)) return ExitNoClient;
                pipe.EndWaitForConnection(ar);

                var reader = new StreamReader(pipe, new UTF8Encoding(false));
                lock (PipeLock) { PipeOut = new StreamWriter(pipe, new UTF8Encoding(false)); }

                string problem = ConfigProblem();
                if (problem != null)
                {
                    Send("HELPER setup needed: " + problem + " (run: .\\ntu-vpn.cmd harden)");
                    Send("EXIT " + ExitSetup);
                    return ExitSetup;
                }

                string host = null, cookie = null;
                for (int i = 0; i < 8; i++)
                {
                    string line = ReadLimited(reader);
                    if (line == null) return ExitNoClient;
                    if (line == "end") break;
                    int eq = line.IndexOf('=');
                    if (eq <= 0) continue;
                    string k = line.Substring(0, eq), v = line.Substring(eq + 1);
                    if (k == "host") host = v.Trim().ToLowerInvariant();
                    else if (k == "cookie") cookie = v.Trim();
                }
                if (!AllowedHost(host))
                {
                    Send("HELPER refusing gateway host '" + Clean(host) + "' (allowed: " + Get("portal") + ", "
                         + Get("allowed_hosts") + ")");
                    Send("EXIT " + ExitBadRequest);
                    return ExitBadRequest;
                }
                if (!ValidCookie(cookie))
                {
                    Send("HELPER refusing malformed session cookie");
                    Send("EXIT " + ExitBadRequest);
                    return ExitBadRequest;
                }

                // Watch the worker's end of the pipe: EOF (or anything) means stop.
                var watcher = new Thread(delegate ()
                {
                    try { while (reader.ReadLine() != null) { } } catch (Exception) { }
                    ClientGone.Set();
                });
                watcher.IsBackground = true;
                watcher.Start();

                int rc = RunOpenconnect(host, cookie, stopEvent);
                Send("EXIT " + rc);
                return rc;
            }
        }
    }

    static int RunOpenconnect(string host, string cookie, EventWaitHandle stopEvent)
    {
        string oc = OpenconnectPath();
        var psi = new ProcessStartInfo(oc);
        // Fixed arguments; only the validated host varies. No shell involved.
        psi.Arguments = "--protocol=gp --cookie-on-stdin --non-inter --os=win --interface=" + Get("adapter")
                        + " \"https://" + host + "/\"";
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;          // openconnect gets a hidden console (needed for Ctrl+C)
        psi.RedirectStandardInput = true;
        psi.RedirectStandardOutput = true;
        psi.RedirectStandardError = true;
        psi.WorkingDirectory = Path.GetDirectoryName(oc);
        string temp = Path.Combine(Dir, "tmp");
        Directory.CreateDirectory(temp);   // inside the admin-only folder; harden creates it too
        FixedEnvironment(psi.EnvironmentVariables, Path.GetDirectoryName(oc), temp);

        var p = new Process();
        p.StartInfo = psi;
        p.EnableRaisingEvents = true;
        var exited = new ManualResetEvent(false);
        p.Exited += delegate (object s, EventArgs e) { exited.Set(); };
        p.OutputDataReceived += delegate (object s, DataReceivedEventArgs e) { if (e.Data != null) Send("OC " + Clean(e.Data)); };
        p.ErrorDataReceived += delegate (object s, DataReceivedEventArgs e) { if (e.Data != null) Send("OC " + Clean(e.Data)); };
        Send("HELPER starting openconnect for " + host);
        p.Start();
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        p.StandardInput.WriteLine(cookie);
        p.StandardInput.Flush();
        p.StandardInput.Close();

        int which = WaitHandle.WaitAny(new WaitHandle[] { exited, ClientGone, stopEvent });
        if (which != 0)
        {
            Send(which == 1 ? "HELPER worker went away; disconnecting" : "HELPER disconnect requested");
            StopGracefully(p);
        }
        p.WaitForExit();   // also drains the async output readers
        return p.ExitCode;
    }

    // openconnect and the vpnc-script it runs (cscript, then netsh and route through %ComSpec%) get a
    // fixed environment built from known system folders, not the one the helper inherited: nothing
    // like SSLKEYLOGFILE, GNUTLS_* / P11_KIT_* / OPENSSL_*, COR_PROFILER or a different PATH.
    static void FixedEnvironment(StringDictionary env, string ocDir, string tempDir)
    {
        string windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string system32 = Environment.SystemDirectory;
        env.Clear();
        env["SystemRoot"] = windows;
        env["windir"] = windows;
        env["SystemDrive"] = windows.Length >= 2 ? windows.Substring(0, 2) : "";   // "C:"
        env["ComSpec"] = Path.Combine(system32, "cmd.exe");   // vpnc-script-win.js runs every command with it
        env["PATHEXT"] = ".COM;.EXE;.BAT;.CMD";
        env["PATH"] = ocDir + ";" + system32 + ";" + windows + ";" + Path.Combine(system32, "Wbem");
        env["TEMP"] = tempDir;
        env["TMP"] = tempDir;
        env["ProgramData"] = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
    }

    // Ctrl+C makes openconnect log out and run vpnc-script's disconnect (routes, DNS) before exiting.
    static void StopGracefully(Process p)
    {
        bool sent = false;
        try
        {
            FreeConsole();
            if (AttachConsole((uint)p.Id))
            {
                SetConsoleCtrlHandler(IntPtr.Zero, true);   // we ignore the Ctrl+C ourselves
                sent = GenerateConsoleCtrlEvent(0 /* CTRL_C_EVENT */, 0);
                Thread.Sleep(200);
                FreeConsole();
            }
        }
        catch (Exception) { }
        try
        {
            if (!p.WaitForExit(sent ? 8000 : 0)) { p.Kill(); p.WaitForExit(5000); }
        }
        catch (Exception) { }
    }

    // ------------------------------------------------------------------ disconnect

    static List<Process> OurOpenconnects()
    {
        var list = new List<Process>();
        string mine = OpenconnectPath();
        foreach (Process p in Process.GetProcessesByName("openconnect"))
        {
            try
            {
                if (string.Equals(p.MainModule.FileName, mine, StringComparison.OrdinalIgnoreCase)) list.Add(p);
            }
            catch (Exception) { }
        }
        return list;
    }

    static int Disconnect()
    {
        try { Cfg = LoadConfig(); } catch (Exception) { return ExitSetup; }
        string sid = Get("user_sid");
        if (!Regex.IsMatch(sid, @"^S-1-5-21-\d+-\d+-\d+-\d+$")) return ExitSetup;
        EventWaitHandle ev;
        if (EventWaitHandle.TryOpenExisting("Global\\auto-ntu-login-stop-" + sid, out ev)) ev.Set();
        DateTime end = DateTime.UtcNow.AddSeconds(10);
        while (DateTime.UtcNow < end)
        {
            if (OurOpenconnects().Count == 0) return 0;
            Thread.Sleep(300);
        }
        foreach (Process p in OurOpenconnects()) StopGracefully(p);
        return OurOpenconnects().Count == 0 ? 0 : 1;
    }
}
