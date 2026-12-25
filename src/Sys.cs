using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace Cybertech
{
    /// <summary>Your brand. A branding.ini file next to the .exe overrides these without rebuilding.</summary>
    static class Brand
    {
        public static string Company = "Cybertech Security", Product = "PC Inspector", Website = "", VideoUrl = "";
        public const string Version = "1.0.0";
        public static void Load()
        {
            var f = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "branding.ini");
            if (!File.Exists(f)) return;
            foreach (var line in File.ReadAllLines(f))
            {
                int i = line.IndexOf('='); if (i < 1 || line.TrimStart().StartsWith("#")) continue;
                var k = line.Substring(0, i).Trim().ToLowerInvariant(); var v = line.Substring(i + 1).Trim();
                if (k == "company" && v.Length > 0) Company = v; else if (k == "product" && v.Length > 0) Product = v;
                else if (k == "website") Website = v; else if (k == "videourl") VideoUrl = v;
            }
        }
    }

    static class Settings
    {
        public static string VtKey = "", AbuseKey = "";
        public static bool Online = true, Voice = true;
        public static List<string> Trusted = new List<string>();
        static string Dir { get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "CybertechInspector"); } }
        static string FilePath { get { return Path.Combine(Dir, "settings.txt"); } }
        public static bool FirstRun { get { return !File.Exists(FilePath); } }
        public static void Load()
        {
            try
            {
                if (!File.Exists(FilePath)) return;
                foreach (var l in File.ReadAllLines(FilePath))
                {
                    int i = l.IndexOf('='); if (i < 1) continue;
                    var k = l.Substring(0, i); var v = l.Substring(i + 1);
                    if (k == "vt") VtKey = Unprotect(v); else if (k == "abuse") AbuseKey = Unprotect(v);
                    else if (k == "online") Online = v == "1"; else if (k == "voice") Voice = v == "1"; else if (k == "trust") Trusted.Add(v);
                }
            }
            catch (IOException) { }
            Apply();
        }
        public static void Save()
        {
            Directory.CreateDirectory(Dir);
            var l = new List<string> { "vt=" + Protect(VtKey), "abuse=" + Protect(AbuseKey), "online=" + (Online ? "1" : "0"), "voice=" + (Voice ? "1" : "0") };
            foreach (var t in Trusted) l.Add("trust=" + t);
            File.WriteAllLines(FilePath, l);
            Apply();
        }
        static void Apply() { var h = new HashSet<string>(); foreach (var t in Trusted) h.Add(Knowledge.Norm(t)); Rules.UserTrusted = h; }
        // Keys are encrypted for this Windows user, never stored as plain text.
        static string Protect(string s) { return s.Length == 0 ? "" : Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(s), null, DataProtectionScope.CurrentUser)); }
        static string Unprotect(string s)
        {
            if (s.Length == 0) return "";
            try { return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(s), null, DataProtectionScope.CurrentUser)); }
            catch (CryptographicException) { return ""; }
            catch (FormatException) { return ""; }
        }
    }

    static class Sys
    {
        public static bool IsAdmin
        {
            get { try { return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator); } catch { return false; } }
        }

        public static string Capture(string exe, string args, int timeoutMs)
        {
            var full = Path.Combine(Environment.SystemDirectory, exe); // full path, so a planted copy elsewhere is never run
            var psi = new ProcessStartInfo(full, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
            using (var p = Process.Start(psi))
            {
                p.BeginErrorReadLine();
                var read = p.StandardOutput.ReadToEndAsync();
                if (!p.WaitForExit(timeoutMs)) { try { p.Kill(); } catch { } throw new TimeoutException(exe + " took too long"); }
                return read.Result;
            }
        }

        public static string ProcessPath(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return null;
            try { var sb = new StringBuilder(1024); int n = sb.Capacity; return QueryFullProcessImageName(h, 0, sb, ref n) ? sb.ToString() : null; }
            finally { CloseHandle(h); }
        }

        public static string ReportFolder
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), Safe(Brand.Company) + " Reports"); }
        }
        static string Safe(string s) { foreach (var c in Path.GetInvalidFileNameChars()) s = s.Replace(c, ' '); return s.Trim(); }
        public static string SaveReport(string prefix, string text)
        {
            Directory.CreateDirectory(ReportFolder);
            var f = Path.Combine(ReportFolder, prefix + "-" + DateTime.Now.ToString("yyyy-MM-dd-HHmmss") + ".txt");
            File.WriteAllText(f, text, Encoding.UTF8);
            return f;
        }
        public static void Open(string target) { try { Process.Start(new ProcessStartInfo(target) { UseShellExecute = true }); } catch (System.ComponentModel.Win32Exception) { } }
        public static void ShowInFolder(string f)
        {
            if (File.Exists(f)) Process.Start(Path.Combine(Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows", "explorer.exe"), "/select,\"" + f + "\"");
        }

        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder sb, ref int n);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    }
}
