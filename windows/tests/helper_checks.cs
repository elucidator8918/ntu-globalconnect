// Checks the elevated helper's input validation without Windows. Build and run with Mono:
//   mcs -langversion:5 -r:System.Core.dll -out:/tmp/hc.exe windows/helper/ntu_vpn_helper.cs windows/tests/helper_checks.cs -main:HelperChecks
//   mono /tmp/hc.exe
using System;
using System.Collections.Generic;
using System.Collections.Specialized;
using System.Reflection;

static class HelperChecks
{
    static int failures = 0;
    static Type T = typeof(NtuVpnHelper);

    static object Call(string name, params object[] args)
    {
        return T.GetMethod(name, BindingFlags.NonPublic | BindingFlags.Static).Invoke(null, args);
    }

    static void Expect(bool cond, string what)
    {
        Console.WriteLine((cond ? "ok   " : "FAIL ") + what);
        if (!cond) failures++;
    }

    static int Main()
    {
        var cfg = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        cfg["portal"] = "vpngate-student.ntu.edu.sg";
        cfg["allowed_hosts"] = "vpngate-student.ntu.edu.sg, gw2.vpn.ntu.edu.sg";
        T.GetField("Cfg", BindingFlags.NonPublic | BindingFlags.Static).SetValue(null, cfg);

        Expect((bool)Call("AllowedHost", "vpngate-student.ntu.edu.sg"), "portal host allowed");
        Expect((bool)Call("AllowedHost", "VPNGATE-STUDENT.NTU.EDU.SG"), "case-insensitive");
        Expect((bool)Call("AllowedHost", "gw2.vpn.ntu.edu.sg"), "listed gateway host allowed");
        Expect(!(bool)Call("AllowedHost", "gw3.vpn.ntu.edu.sg"), "unlisted ntu.edu.sg host refused");
        Expect(!(bool)Call("AllowedHost", "evil-ntu.edu.sg"), "lookalike domain refused");
        Expect(!(bool)Call("AllowedHost", "ntu.edu.sg.evil.com"), "suffix trick refused");
        Expect(!(bool)Call("AllowedHost", "vpngate-student.ntu.edu.sg/x"), "path refused");
        Expect(!(bool)Call("AllowedHost", "vpngate-student.ntu.edu.sg --script=calc"), "argument injection refused");
        Expect(!(bool)Call("AllowedHost", "\"vpngate-student.ntu.edu.sg"), "quote refused");
        Expect(!(bool)Call("AllowedHost", "203.0.113.7"), "bare IP refused");
        Expect(!(bool)Call("AllowedHost", (string)null), "null refused");
        Expect(!(bool)Call("AllowedHost", ""), "empty refused");
        cfg["allowed_hosts"] = "vpngate-student.ntu.edu.sg,*.ntu.edu.sg";
        Expect(Call("AllowedHosts") == null, "wildcard in allowed_hosts is a config error");
        cfg["allowed_hosts"] = "";
        Expect(Call("AllowedHosts") == null, "empty allowed_hosts is a config error");
        Expect((bool)Call("AllowedHost", "vpngate-student.ntu.edu.sg"), "portal still allowed");
        Expect(!(bool)Call("AllowedHost", "gw2.vpn.ntu.edu.sg"), "nothing else without a valid list");

        var env = new StringDictionary();
        env["SSLKEYLOGFILE"] = @"C:\Users\x\keys.log";
        env["COR_ENABLE_PROFILING"] = "1";
        env["GNUTLS_SYSTEM_PRIORITY_FILE"] = @"C:\Users\x\prio";
        env["PATH"] = @"C:\Users\x\evil";
        string ocDir = @"C:\Program Files\auto-ntu-login\openconnect", tmp = @"C:\Program Files\auto-ntu-login\tmp";
        Call("FixedEnvironment", env, ocDir, tmp);
        Expect(!env.ContainsKey("SSLKEYLOGFILE") && !env.ContainsKey("COR_ENABLE_PROFILING")
               && !env.ContainsKey("GNUTLS_SYSTEM_PRIORITY_FILE"), "inherited variables dropped");
        Expect(env["PATH"].StartsWith(ocDir + ";") && !env["PATH"].Contains("evil"), "PATH is fixed: " + env["PATH"]);
        Expect(env["TEMP"] == tmp && env["TMP"] == tmp, "TEMP/TMP point at the admin-only folder");
        Expect(env.ContainsKey("ComSpec") && env["ComSpec"].EndsWith("cmd.exe"), "ComSpec set (vpnc-script needs it)");
        Expect(env.ContainsKey("SystemRoot") && env.ContainsKey("windir"), "SystemRoot/windir set");
        Expect(env.Count == 9, "exactly the fixed set: " + env.Count);

        Expect((bool)Call("ValidCookie", "authcookie=0123456789abcdef&portal=NTU&user=abc%40e.ntu.edu.sg&computer=PC"), "GP cookie accepted");
        Expect(!(bool)Call("ValidCookie", "short"), "too short refused");
        Expect(!(bool)Call("ValidCookie", "authcookie=a b"), "space refused");
        Expect(!(bool)Call("ValidCookie", "authcookie=abc\nmore"), "newline refused");
        Expect(!(bool)Call("ValidCookie", new string('a', 9000)), "too long refused");

        string cleaned = (string)Call("Clean", "POST login.esp prelogin-cookie=SECRET123 ok\u0007");
        Expect(!cleaned.Contains("SECRET123"), "cookie redacted in relayed output: " + cleaned);
        Expect(!cleaned.Contains("\u0007"), "control characters removed");

        Console.WriteLine(failures == 0 ? "ALL PASSED" : failures + " FAILED");
        return failures == 0 ? 0 : 1;
    }
}
