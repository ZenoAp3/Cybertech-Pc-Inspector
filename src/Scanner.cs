using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace Cybertech
{
    enum Verdict { Trusted, Unfamiliar, Review, Suspicious }

    class ScanItem
    {
        public string Kind, Name, Display, State, StartMode, Account, Command, FilePath, HostPath, About, Origin;
        public int Pid;
        public SigInfo Sig;
        public Verdict Verdict;
        public int Score;
        public List<string> Reasons = new List<string>();
        public List<NetLine> Connections = new List<NetLine>();
        public string FileDescription, Sha256;
        public string Title { get { return string.IsNullOrEmpty(Display) ? Name : Display; } }
        public string Publisher { get {
            if (Sig == null) return "";
            if (Sig.Status == SigStatus.Valid) return Sig.Signer;
            if (Sig.Status == SigStatus.Missing) return "File missing";
            if (Sig.Status == SigStatus.Unreadable) return "Not readable";
            if (Sig.Status == SigStatus.Unsigned) return "No signature";
            return "Not verified"; } }
    }

    class ScanResult
    {
        public List<ScanItem> Items = new List<ScanItem>();
        public DateTime Started, Finished;
        public bool SignaturesWork = true, Admin, Cancelled;
        public int Unreadable;
        public List<string> Problems = new List<string>();
        public string ReportPath;
        public int Count(Verdict v) { return Items.Count(i => i.Verdict == v); }
    }

    static class Labels
    {
        public static string Of(Verdict v)
        {
            return v == Verdict.Trusted ? "Trusted" : v == Verdict.Unfamiliar ? "Signed, unfamiliar" : v == Verdict.Review ? "Needs a look" : "Suspicious";
        }
    }

    static class Scanner
    {
        public static ScanResult Run(bool services, bool startup, bool processes, bool tasks, Action<string> status, Action<ScanItem, int> found, CancellationToken stop)
        {
            var r = new ScanResult { Started = DateTime.Now, Admin = Sys.IsAdmin };
            Signature.ClearCache();
            status("Checking that signature checks work on this PC");
            r.SignaturesWork = Signature.Works();
            var list = new List<ScanItem>();
            var net = new List<NetLine>();
            Step(r, "network connections", () => net = Netstat.Parse(Netstat.Run()));
            if (services) { status("Reading services"); Step(r, "services", () => list.AddRange(Services(r))); }
            if (startup) { status("Reading startup programs"); Step(r, "startup programs", () => list.AddRange(Startup())); }
            if (tasks) { status("Reading scheduled tasks"); Step(r, "scheduled tasks", () => list.AddRange(Tasks())); }
            if (processes) { status("Reading running programs"); Step(r, "running programs", () => list.AddRange(Processes(r))); }

            var byPid = net.Where(n => n.Pid > 0).ToLookup(n => n.Pid);
            status("Checking publishers");
            try
            {
                Parallel.ForEach(list, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(2, Math.Min(4, Environment.ProcessorCount)), CancellationToken = stop }, it =>
                {
                    if (it.Pid > 0 && byPid.Contains(it.Pid)) it.Connections = byPid[it.Pid].ToList();
                    Inspect(it);
                    Rules.Judge(it);
                    if (it.Verdict >= Verdict.Review && it.Sig.Status != SigStatus.Missing) it.Sha256 = Hashes.TrySha256(it.FilePath);
                    lock (r) { r.Items.Add(it); found(it, list.Count); }
                });
            }
            catch (OperationCanceledException) { r.Cancelled = true; }
            lock (r) r.Items = r.Items.OrderByDescending(i => i.Verdict).ThenBy(i => i.Kind).ThenBy(i => i.Title, StringComparer.OrdinalIgnoreCase).ToList();
            r.Finished = DateTime.Now;
            return r;
        }

        static void Step(ScanResult r, string what, Action a)
        {
            try { a(); } catch (Exception ex) { r.Problems.Add("Couldn't read " + what + ": " + ex.Message); }
        }

        static void Inspect(ScanItem it)
        {
            if (string.IsNullOrEmpty(it.FilePath)) { it.Sig = new SigInfo { Status = SigStatus.Missing }; return; }
            it.Sig = Signature.Check(it.FilePath);
            try { if (File.Exists(it.FilePath)) it.FileDescription = FileVersionInfo.GetVersionInfo(it.FilePath).FileDescription; } catch { }
        }

        // ---------- where things start from ----------
        // Some properties are missing on trimmed-down or damaged systems; a blank is better than losing the scan.
        static object Prop(ManagementBaseObject o, string n) { try { return o[n]; } catch (ManagementException) { return null; } }

        static List<ScanItem> Services(ScanResult r)
        {
            var live = new Dictionary<string, ManagementBaseObject>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using (var q = new ManagementObjectSearcher("SELECT * FROM Win32_Service"))
                    foreach (var o in q.Get()) live[Convert.ToString(Prop(o, "Name"))] = o;
            }
            catch (Exception ex) { Debug.WriteLine(ex); } // the registry below still lists every service
            var res = new List<ScanItem>();
            using (var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services"))
            {
                if (root == null) throw new InvalidOperationException("the service list isn't available");
                foreach (var name in root.GetSubKeyNames())
                {
                    try
                    {
                        using (var k = root.OpenSubKey(name))
                        {
                            if (k == null) continue;
                            int type = Convert.ToInt32(k.GetValue("Type", 0));
                            if ((type & 0x30) == 0) continue; // drivers are out of scope
                            var img = Convert.ToString(k.GetValue("ImagePath"));
                            if (string.IsNullOrEmpty(img)) continue;
                            var it = new ScanItem { Kind = "Service", Name = name, Command = Environment.ExpandEnvironmentVariables(img), Origin = @"HKLM\SYSTEM\CurrentControlSet\Services\" + name };
                            it.FilePath = Paths.FromCommand(img);
                            int start = Convert.ToInt32(k.GetValue("Start", 3));
                            it.StartMode = start <= 2 ? "Automatic" : start == 4 ? "Disabled" : "Manual";
                            it.Account = Convert.ToString(k.GetValue("ObjectName"));
                            var disp = Convert.ToString(k.GetValue("DisplayName"));
                            if (!disp.StartsWith("@")) it.Display = disp;
                            var desc = Convert.ToString(k.GetValue("Description"));
                            if (!desc.StartsWith("@")) it.About = desc;
                            ManagementBaseObject o;
                            if (live.TryGetValue(name, out o))
                            {
                                it.State = Convert.ToString(Prop(o, "State"));
                                it.Pid = Convert.ToInt32(Prop(o, "ProcessId") ?? 0);
                                var d = Convert.ToString(Prop(o, "DisplayName")); if (d.Length > 0) it.Display = d;
                                var a = Convert.ToString(Prop(o, "Description")); if (a.Length > 0) it.About = a;
                            }
                            if (Path.GetFileName(it.FilePath ?? "").Equals("svchost.exe", StringComparison.OrdinalIgnoreCase))
                            {
                                var dll = ServiceDll(root, name);
                                if (dll != null) { it.HostPath = it.FilePath; it.FilePath = dll; }
                            }
                            res.Add(it);
                        }
                    }
                    catch (Exception ex) { r.Problems.Add("Couldn't read the service " + name + ": " + ex.Message); }
                }
            }
            return res;
        }

        static string ServiceDll(RegistryKey root, string name)
        {
            // Per-user copies end in _1a2b3c; their DLL is recorded on the original service.
            foreach (var n in new[] { name, Regex.Replace(name, "_[0-9a-f]{4,}$", "", RegexOptions.IgnoreCase) }.Distinct())
                foreach (var sub in new[] { n + @"\Parameters", n })
                {
                    try
                    {
                        using (var p = root.OpenSubKey(sub))
                        {
                            var v = p == null ? null : p.GetValue("ServiceDll") as string;
                            if (!string.IsNullOrEmpty(v)) return Paths.Normalise(v);
                        }
                    }
                    catch (System.Security.SecurityException) { }
                }
            return null;
        }

        static List<ScanItem> Startup()
        {
            var res = new List<ScanItem>();
            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
                foreach (var view in Environment.Is64BitOperatingSystem ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : new[] { RegistryView.Default })
                    foreach (var key in new[] { "Run", "RunOnce" })
                    {
                        using (var b = RegistryKey.OpenBaseKey(hive, view))
                        using (var k = b.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\" + key))
                        {
                            if (k == null) continue;
                            foreach (var n in k.GetValueNames())
                            {
                                var cmd = Convert.ToString(k.GetValue(n));
                                if (cmd.Length == 0 || res.Any(x => x.Name == n && x.Command == cmd)) continue;
                                res.Add(new ScanItem { Kind = "Startup", Name = n.Length == 0 ? "(unnamed)" : n, Command = cmd, FilePath = Paths.FromCommand(cmd),
                                    StartMode = "When you sign in", Origin = (hive == RegistryHive.LocalMachine ? "HKLM" : "HKCU") + @"\SOFTWARE\Microsoft\Windows\CurrentVersion\" + key });
                            }
                        }
                    }
            foreach (var f in new[] { Environment.SpecialFolder.Startup, Environment.SpecialFolder.CommonStartup })
            {
                var dir = Environment.GetFolderPath(f);
                if (!Directory.Exists(dir)) continue;
                foreach (var file in Directory.GetFiles(dir))
                {
                    if (Path.GetFileName(file).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    string cmd = file;
                    if (file.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase)) cmd = Shortcut(file) ?? file;
                    res.Add(new ScanItem { Kind = "Startup", Name = Path.GetFileNameWithoutExtension(file), Command = cmd, FilePath = Paths.FromCommand(cmd), StartMode = "When you sign in", Origin = file });
                }
            }
            return res;
        }

        static string Shortcut(string lnk)
        {
            try
            {
                var t = Type.GetTypeFromProgID("WScript.Shell");
                object sh = Activator.CreateInstance(t);
                object s = t.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, sh, new object[] { lnk });
                var target = Convert.ToString(s.GetType().InvokeMember("TargetPath", BindingFlags.GetProperty, null, s, null));
                var args = Convert.ToString(s.GetType().InvokeMember("Arguments", BindingFlags.GetProperty, null, s, null));
                return target.Length == 0 ? null : "\"" + target + "\" " + args;
            }
            catch { return null; }
        }

        static List<ScanItem> Tasks() { return ParseTasks(Sys.Capture("schtasks.exe", "/query /xml ONE", 60000)); }

        public static List<ScanItem> ParseTasks(string xml)
        {
            var res = new List<ScanItem>();
            foreach (Match m in Regex.Matches(xml, @"<!--\s*(?<n>.+?)\s*-->\s*<Task\b(?<b>.*?)</Task>", RegexOptions.Singleline))
            {
                var body = m.Groups["b"].Value; var name = m.Groups["n"].Value;
                var settings = Regex.Match(body, "<Settings>.*?</Settings>", RegexOptions.Singleline).Value;
                foreach (Match e in Regex.Matches(body, @"<Exec\b.*?</Exec>", RegexOptions.Singleline))
                {
                    var who = Tag(body, "UserId"); var cmd = Paths.ForUser(Tag(e.Value, "Command").Trim('"', ' '), who); var args = Tag(e.Value, "Arguments");
                    if (cmd.Length == 0) continue;
                    var it = new ScanItem { Kind = "Task", Name = name, Display = name.Substring(name.LastIndexOf('\\') + 1), Command = ("\"" + cmd + "\" " + args).Trim(),
                        FilePath = Paths.FromCommand("\"" + cmd + "\""), StartMode = "On a schedule", Origin = "Task Scheduler " + name };
                    var about = Tag(body, "Description"); if (about.Length > 0 && !about.StartsWith("$(")) it.About = about;
                    it.State = Regex.IsMatch(settings, @"<Enabled>\s*false", RegexOptions.IgnoreCase) ? "Turned off" : "Turned on";
                    if (who == "S-1-5-18") it.Account = "LocalSystem";
                    res.Add(it);
                }
            }
            return res;
        }
        static string Tag(string s, string t)
        {
            var m = Regex.Match(s, "<" + t + @"\b[^>]*>(.*?)</" + t + ">", RegexOptions.Singleline);
            return m.Success ? WebUtility.HtmlDecode(m.Groups[1].Value).Trim() : "";
        }

        static List<ScanItem> Processes(ScanResult r)
        {
            var res = new Dictionary<string, ScanItem>(StringComparer.OrdinalIgnoreCase);
            Action<int, string, string, string> add = (pid, name, path, cmd) =>
            {
                if (pid <= 4) return;
                if (string.IsNullOrEmpty(path)) path = Sys.ProcessPath(pid);
                if (string.IsNullOrEmpty(path)) { r.Unreadable++; return; }
                path = Paths.Normalise(path);
                // One row per program, but keep separate rows for unusual command lines.
                string key = path + (Rules.CommandWarning(cmd) != null ? cmd : "");
                ScanItem it;
                if (res.TryGetValue(key, out it)) { it.State = "Running, " + (++it.Score) + " copies"; return; }
                res[key] = new ScanItem { Kind = "Running", Name = name, Pid = pid, FilePath = path, Command = string.IsNullOrEmpty(cmd) ? path : cmd, State = "Running", Score = 1 };
            };
            bool wmi = false;
            try
            {
                using (var q = new ManagementObjectSearcher("SELECT * FROM Win32_Process"))
                    foreach (var o in q.Get()) { add(Convert.ToInt32(Prop(o, "ProcessId")), Convert.ToString(Prop(o, "Name")), Prop(o, "ExecutablePath") as string, Prop(o, "CommandLine") as string); wmi = true; }
            }
            catch (Exception ex) { Debug.WriteLine(ex); wmi = false; }
            if (!wmi) { res.Clear(); r.Unreadable = 0; }
            if (!wmi) foreach (var p in Process.GetProcesses()) { try { add(p.Id, p.ProcessName + ".exe", null, null); } catch (InvalidOperationException) { } }
            return res.Values.ToList();
        }
    }

    static class Paths
    {
        static readonly string Win = Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows";
        public static string Normalise(string p)
        {
            p = Environment.ExpandEnvironmentVariables(p.Trim().Trim('"'));
            if (p.StartsWith(@"\??\") || p.StartsWith(@"\\?\")) p = p.Substring(4);
            if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase)) p = Win + p.Substring(11);
            else if (p.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase)) p = Win + "\\" + p;
            return p;
        }

        /// <summary>A task can belong to someone else on this PC, so %localappdata% must mean that person's folder, not ours.</summary>
        public static string ForUser(string cmd, string who)
        {
            if (cmd.IndexOf('%') < 0 || string.IsNullOrEmpty(who)) return cmd;
            try
            {
                var sid = who.StartsWith("S-1-") ? who : new System.Security.Principal.NTAccount(who).Translate(typeof(System.Security.Principal.SecurityIdentifier)).Value;
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\" + sid))
                {
                    var home = k == null ? null : k.GetValue("ProfileImagePath") as string;
                    if (string.IsNullOrEmpty(home)) return cmd;
                    foreach (var v in new[] { new[] { "%localappdata%", @"\AppData\Local" }, new[] { "%appdata%", @"\AppData\Roaming" }, new[] { "%userprofile%", "" } })
                    {
                        int i = cmd.IndexOf(v[0], StringComparison.OrdinalIgnoreCase);
                        if (i >= 0) cmd = cmd.Substring(0, i) + home + v[1] + cmd.Substring(i + v[0].Length);
                    }
                }
            }
            catch (Exception ex) { Debug.WriteLine(ex); }
            return cmd;
        }

        /// <summary>Finds the program inside a command line, including unquoted paths with spaces.</summary>
        public static string FromCommand(string cmd) { return FromCommand(cmd, File.Exists); }
        public static string FromCommand(string cmd, Func<string, bool> exists)
        {
            if (string.IsNullOrEmpty(cmd)) return null;
            cmd = Environment.ExpandEnvironmentVariables(cmd.Trim());
            string p = null;
            if (cmd.StartsWith("\"")) { int e = cmd.IndexOf('"', 1); p = e > 0 ? cmd.Substring(1, e - 1) : cmd.Substring(1); if (p.IndexOf('\\') >= 0 && !exists(p) && exists(p + ".exe")) p += ".exe"; }
            else
            {
                cmd = Normalise(cmd);
                for (int i = cmd.IndexOf(' '); i > 0 && p == null; i = cmd.IndexOf(' ', i + 1))
                {
                    var c = cmd.Substring(0, i);
                    if (exists(c)) p = c; else if (exists(c + ".exe")) p = c + ".exe";
                }
                if (p == null && exists(cmd)) p = cmd;
                if (p == null) { var m = Regex.Match(cmd, @"^(.+?\.(exe|com|bat|cmd|vbs|js|ps1|scr|dll))(\s|$)", RegexOptions.IgnoreCase); p = m.Success ? m.Groups[1].Value : cmd.Split(' ')[0]; }
            }
            p = Normalise(p);
            if (p.IndexOf('\\') < 0 && p.IndexOf('/') < 0)
            {
                foreach (var name in Path.HasExtension(p) ? new[] { p } : new[] { p + ".exe", p })
                    foreach (var d in new[] { Win + @"\System32", Win }.Concat((Environment.GetEnvironmentVariable("PATH") ?? "").Split(';')))
                    {
                        if (d.Length == 0) continue;
                        var f = d.TrimEnd('\\') + "\\" + name;
                        if (exists(f)) return f;
                    }
            }
            return p;
        }
    }

    /// <summary>Turns facts into a verdict. Every point added must also add a reason the user can read.</summary>
    static class Rules
    {
        public static HashSet<string> UserTrusted = new HashSet<string>();

        public static void Judge(ScanItem it)
        {
            it.Score = 0; it.Reasons.Clear();
            var path = it.FilePath ?? ""; var low = path.ToLowerInvariant();
            var file = low.Substring(low.LastIndexOf('\\') + 1);
            var stem = file.Contains(".") ? file.Substring(0, file.LastIndexOf('.')) : file;
            var win = (Environment.GetEnvironmentVariable("SystemRoot") ?? @"C:\Windows").ToLowerInvariant();
            bool inWindows = low.StartsWith(win + "\\") && !low.StartsWith(win + "\\temp\\") && !low.StartsWith(win + "\\tasks\\");
            bool valid = it.Sig.Status == SigStatus.Valid;
            bool known = valid && (Knowledge.IsKnownPublisher(it.Sig.Signer) || UserTrusted.Contains(Knowledge.Norm(it.Sig.Signer)));

            switch (it.Sig.Status)
            {
                case SigStatus.Tampered: Add(it, 4, it.Sig.Describe() + ". That is a strong warning sign."); break;
                case SigStatus.Distrusted: Add(it, 4, it.Sig.Describe() + "."); break;
                case SigStatus.Unproven: Add(it, 2, it.Sig.Describe() + ". Anyone can make a certificate with any name on it."); break;
                case SigStatus.Unsigned: Add(it, 2, it.Sig.Describe() + ". Small developers often skip signing, so this alone doesn't mean it's harmful."); break;
                case SigStatus.Missing: Add(it, 1, IsWindowsTask(it) ? "This task is listed with Windows' own tasks, but its file isn't on this PC. That's common after Windows updates." : "The file it points to isn't there. This is usually left over from something you uninstalled."); break;
                case SigStatus.Unreadable: Add(it, 1, "This file couldn't be read, so it hasn't been checked. Restart as administrator and scan again."); break;
            }
            if (it.Sig.Status != SigStatus.Missing)
            {
                if (Knowledge.CoreNames.Contains(stem) && file.EndsWith(".exe") && !inWindows && path.Length > 0)
                    Add(it, 5, "It uses the name of a Windows system file (" + file + ") but isn't in the Windows folder. Real copies never run from here.");
                else if (!valid && file.EndsWith(".exe"))
                {
                    var twin = Knowledge.CoreNames.FirstOrDefault(c => c.Length >= 5 && OneOff(stem, c));
                    if (twin != null) Add(it, 2, "Its name is almost identical to the Windows file " + twin + ".exe, a common way to hide.");
                }
                if (!valid)
                {
                    if (Regex.IsMatch(low, @"\\(temp|tmp|downloads|\$recycle\.bin)\\")) Add(it, 3, "It runs from a temporary or downloads folder, which installed programs rarely do.");
                    else if (low.Contains("\\users\\public\\") || Regex.IsMatch(low, @"^[a-z]:\\programdata\\[^\\]+$")) Add(it, 2, "It runs from a shared folder that any program can write to.");
                    else if (low.Contains("\\appdata\\")) Add(it, 1, "It runs from your AppData folder, where programs can install without asking.");
                }
                if (Regex.IsMatch(file, @"\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|zip)\.(exe|scr|com|bat|cmd|js|vbs)$")) Add(it, 4, "Its name has a hidden second ending so it looks like a document.");
            }
            var w = CommandWarning(it.Command);
            if (w != null) Add(it, 4, w);

            // An unsigned copy of this app is expected, but it still asks to be checked and never clears itself.
            if (it.Sig.Status == SigStatus.Unsigned && IsSelf(it)) { it.Score = 1; it.Reasons.Insert(0, "This is the app you're using now. It isn't code signed, so compare the SHA-256 of the zip you downloaded with the one on the release page."); }
            it.Verdict = it.Score >= 4 ? Verdict.Suspicious : it.Score > 0 ? Verdict.Review : known ? Verdict.Trusted : Verdict.Unfamiliar;
            if (it.Verdict == Verdict.Trusted) it.Reasons.Add(it.Sig.Describe() + ", a publisher on the trusted list.");
            if (it.Verdict == Verdict.Unfamiliar) it.Reasons.Add(it.Sig.Describe() + ". The signature is genuine, but this publisher isn't on the trusted list. If you recognise the name, you can trust it.");
        }
        public static bool IsWindowsTask(ScanItem it) { return it.Kind == "Task" && (it.Origin ?? "").IndexOf(@"Task Scheduler \Microsoft\Windows\", StringComparison.OrdinalIgnoreCase) == 0; }
        static readonly string Self = SelfPath();
        static string SelfPath() { try { return Assembly.GetExecutingAssembly().Location; } catch (Exception) { return ""; } }
        public static bool IsSelf(ScanItem it) { return Self.Length > 0 && string.Equals(it.FilePath, Self, StringComparison.OrdinalIgnoreCase); }
        static void Add(ScanItem it, int n, string why) { it.Score += n; it.Reasons.Add(why); }

        /// <summary>Genuine Windows tools can be told to do harmful things, so the command matters even when the file is signed.</summary>
        public static string CommandWarning(string cmd)
        {
            if (string.IsNullOrEmpty(cmd)) return null;
            var c = cmd.ToLowerInvariant();
            if (Regex.IsMatch(c, @"(powershell|pwsh)(\.exe)?\b"))
            {
                if (Regex.IsMatch(c, @"\s[-/]e(c|n[a-z]*)?\s+[a-z0-9+/=]{16,}")) return "It runs PowerShell with a scrambled command, which hides what it does.";
                if (Regex.IsMatch(c, @"downloadstring|downloadfile|invoke-webrequest|\biwr\b|net\.webclient")) return "It tells PowerShell to download something from the internet.";
            }
            if (Regex.IsMatch(c, @"mshta(\.exe)?""?\s+.*(https?:|javascript:|vbscript:)")) return "It uses a Windows tool (mshta) to run code from the web.";
            if (Regex.IsMatch(c, @"regsvr32(\.exe)?""?\s.*https?:")) return "It uses a Windows tool (regsvr32) to load code from the web.";
            if (Regex.IsMatch(c, @"rundll32(\.exe)?""?\s.*(javascript:|\\temp\\|\\downloads\\|\\users\\public\\)")) return "It uses a Windows tool (rundll32) to load code from an unusual place.";
            if (Regex.IsMatch(c, @"certutil(\.exe)?""?\s.*urlcache|bitsadmin(\.exe)?""?\s.*/transfer")) return "It uses a Windows tool to download a file in the background.";
            if (Regex.IsMatch(c, @"(wscript|cscript)(\.exe)?""?\s.*\\(temp|appdata|downloads|public)\\.*\.(js|jse|vbs|vbe|wsf)")) return "It runs a script from a folder any program can write to.";
            return null;
        }

        // One letter added, dropped, changed, or two neighbours swapped.
        public static bool OneOff(string a, string b)
        {
            if (a == b || Math.Abs(a.Length - b.Length) > 1) return false;
            int i = 0; while (i < a.Length && i < b.Length && a[i] == b[i]) i++;
            string x = a.Substring(i), y = b.Substring(i);
            if (x.Length == y.Length) return x.Substring(1) == y.Substring(1) || (x.Length > 1 && x[0] == y[1] && x[1] == y[0] && x.Substring(2) == y.Substring(2));
            return x.Length > y.Length ? x.Substring(1) == y : y.Substring(1) == x;
        }
    }

    /// <summary>Writes explanations. Lines starting "# " are headings and "! " a verdict line; the panes style them.</summary>
    static class Explain
    {
        public static string Item(ScanItem it)
        {
            var b = new StringBuilder();
            b.AppendLine("# " + it.Title);
            b.AppendLine("!" + (int)it.Verdict + " " + Labels.Of(it.Verdict));
            foreach (var r in it.Reasons) b.AppendLine(r);
            b.AppendLine(); b.AppendLine("## What it is"); b.AppendLine(WhatItIs(it));
            b.AppendLine(); b.AppendLine("## What it's doing"); foreach (var s in Doing(it)) b.AppendLine(s);
            b.AppendLine(); b.AppendLine("## Where it lives");
            b.AppendLine("File: " + (it.FilePath ?? "unknown"));
            if (it.HostPath != null) b.AppendLine("Loaded by: " + it.HostPath);
            if (!string.IsNullOrEmpty(it.Command) && it.Command != it.FilePath) b.AppendLine("Command: " + it.Command);
            if (!string.IsNullOrEmpty(it.Origin)) b.AppendLine("Started from: " + it.Origin);
            if (it.Sig != null) b.AppendLine("Publisher: " + it.Publisher + (it.Sig.Issuer != null ? " (certificate issued by " + it.Sig.Issuer + ")" : ""));
            if (it.Sha256 != null) b.AppendLine("SHA-256: " + it.Sha256);
            b.AppendLine(); b.AppendLine("## What to do"); b.AppendLine(Advice(it));
            return b.ToString();
        }

        static string WhatItIs(ScanItem it)
        {
            if (!string.IsNullOrEmpty(it.About)) return it.About + (it.Verdict >= Verdict.Review ? " (This is the program's own description, so don't take it as proof.)" : "");
            var file = (it.FilePath ?? "").Substring((it.FilePath ?? "").LastIndexOf('\\') + 1);
            var k = Knowledge.AboutFile(file);
            bool impostor = it.Sig != null && it.Sig.Status != SigStatus.Valid;
            if (k != null && !impostor) return k;
            if (k != null) return "It shares a name with this Windows program, but it isn't verified as the real one: " + k;
            if (!string.IsNullOrEmpty(it.FileDescription)) return "It calls itself \"" + it.FileDescription.Trim() + "\".";
            return "It gives no description of itself.";
        }

        static IEnumerable<string> Doing(ScanItem it)
        {
            var run = (it.State ?? "").StartsWith("Running", StringComparison.OrdinalIgnoreCase);
            if (it.Kind == "Service") yield return (run ? "Running now" : "Not running right now") + ". Start setting: " + (it.StartMode ?? "unknown").ToLowerInvariant() + ".";
            else if (it.Kind == "Startup") yield return "Starts by itself every time you sign in to Windows.";
            else if (it.Kind == "Task") yield return "Runs from Task Scheduler. The task is " + (it.State ?? "").ToLowerInvariant() + ".";
            else yield return it.State + " (process ID " + it.Pid + ").";
            var acc = Knowledge.AboutAccount(it.Account);
            if (acc != null) yield return "Runs as " + acc + ".";
            var outb = it.Connections.Where(c => c.IsRemote).ToList(); var lis = it.Connections.Where(c => c.Listening).ToList();
            bool shared = it.HostPath != null && it.Sig != null;
            var who = shared ? "Its host process, which it may share with other services, is" : "It is";
            foreach (var c in outb.Take(8)) yield return who + " connected to " + c.RemoteIp + " on port " + c.RemotePort + (Knowledge.AboutPort(c.RemotePort) != null ? " (" + Knowledge.AboutPort(c.RemotePort) + ")." : ".");
            if (outb.Count > 8) yield return "And " + (outb.Count - 8) + " more connections. See the Network tab.";
            if (lis.Count > 0) yield return who + " waiting for incoming connections on port " + string.Join(", ", lis.Select(l => l.LocalPort).Distinct().OrderBy(p => p).Take(10)) + ".";
            if (it.Pid > 0 && it.Connections.Count == 0) yield return "No network connections at the time of the scan.";
        }

        static string Advice(ScanItem it)
        {
            if (it.Verdict == Verdict.Trusted) return "Nothing. It checks out.";
            if (it.Verdict == Verdict.Unfamiliar) return "If you know this company or installed its software, choose Trust publisher. If you don't, search the web for the publisher name first.";
            if (Rules.IsSelf(it)) return "Compare your download with the SHA-256 on the release page. If it doesn't match, delete it and download it again.";
            if (it.Sig.Status == SigStatus.Missing && Rules.IsWindowsTask(it)) return "Nothing. Leave the task alone.";
            if (it.Sig.Status == SigStatus.Missing) return "Nothing is running from here. You can ignore it, or remove the leftover entry if you know which program it came from.";
            if (it.Sig.Status == SigStatus.Unreadable) return "Restart this tool as administrator and scan again.";
            if (it.Verdict == Verdict.Review) return "Ask yourself if you installed this. Then send it to SHA Lookup and see what VirusTotal says before you change anything.";
            return "1. Don't delete it by hand yet. Send it to SHA Lookup and check it on VirusTotal.\r\n2. Run a full scan in Windows Security, then an offline scan if it finds anything.\r\n3. If VirusTotal or Windows Security agrees it's harmful, disconnect from the internet, and change your important passwords from a different device.";
        }

        public static string Report(ScanResult r)
        {
            var b = new StringBuilder();
            b.AppendLine(Brand.Company + " " + Brand.Product + " report");
            b.AppendLine("PC: " + Environment.MachineName + "    Scanned: " + r.Finished.ToString("yyyy-MM-dd HH:mm") + "    Access: " + (r.Admin ? "administrator" : "standard"));
            b.AppendLine("Checked " + r.Items.Count + ": " + string.Join(", ", new[] { Verdict.Suspicious, Verdict.Review, Verdict.Unfamiliar, Verdict.Trusted }.Select(v => r.Count(v) + " " + Labels.Of(v).ToLowerInvariant())));
            if (r.Cancelled) b.AppendLine("The scan was stopped early, so this report is incomplete.");
            if (!r.SignaturesWork) b.AppendLine("WARNING: signature checks failed on this PC, so the results below can't be relied on.");
            if (r.Unreadable > 0) b.AppendLine(r.Unreadable + " running programs couldn't be read" + (r.Admin ? "." : " without administrator access."));
            foreach (var p in r.Problems) b.AppendLine(p);
            b.AppendLine("This report shows what stood out. It doesn't replace antivirus software.");
            foreach (var it in r.Items.Where(i => i.Verdict >= Verdict.Review))
            {
                b.AppendLine(); b.AppendLine(new string('-', 78));
                b.AppendLine("[" + Labels.Of(it.Verdict).ToUpperInvariant() + "] " + it.Kind);
                b.Append(Plain(Item(it)));
            }
            b.AppendLine(); b.AppendLine(new string('=', 78)); b.AppendLine("EVERYTHING ELSE THAT WAS CHECKED");
            foreach (var it in r.Items.Where(i => i.Verdict < Verdict.Review))
                b.AppendLine(Labels.Of(it.Verdict).PadRight(20) + it.Kind.PadRight(9) + it.Title + "  |  " + it.Publisher + "  |  " + it.FilePath + (Regex.IsMatch(it.FilePath ?? "", @"\\(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32)\.exe$", RegexOptions.IgnoreCase) ? "  |  runs: " + it.Command : ""));
            return b.ToString();
        }
        public static string Plain(string s) { return Regex.Replace(Regex.Replace(s, @"(?m)^#{1,2} ", ""), @"(?m)^!\d ", "Verdict: "); }
    }
}
