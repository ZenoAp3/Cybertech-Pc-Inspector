using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;

namespace Cybertech
{
    class NetLine
    {
        public string Proto, LocalIp, RemoteIp, State, Program;
        public int LocalPort, RemotePort, Pid;
        public bool Listening { get { return State == "LISTENING"; } }
        public bool IsRemote { get { IPAddress a; return !Listening && RemotePort > 0 && IPAddress.TryParse(RemoteIp, out a) && !IPAddress.IsLoopback(a) && !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any); } }
    }

    static class Netstat
    {
        public static string Run() { return Sys.Capture("netstat.exe", "-ano", 30000); }

        // Reads by position, not by words, so it also works on non-English Windows.
        public static List<NetLine> Parse(string text)
        {
            var res = new List<NetLine>();
            foreach (var raw in text.Split('\n'))
            {
                var t = raw.Split(new[] { ' ', '\t', '\r' }, StringSplitOptions.RemoveEmptyEntries);
                if (t.Length < 4) continue;
                bool tcp = t[0].Equals("TCP", StringComparison.OrdinalIgnoreCase), udp = t[0].Equals("UDP", StringComparison.OrdinalIgnoreCase);
                if (!tcp && !udp) continue;
                var n = new NetLine { Proto = t[0].ToUpperInvariant() };
                if (!Split(t[1], out n.LocalIp, out n.LocalPort)) continue;
                Split(t[2], out n.RemoteIp, out n.RemotePort);
                int pid;
                if (tcp) { if (t.Length < 5 || !int.TryParse(t[4], out pid)) continue; n.State = n.RemotePort == 0 ? "LISTENING" : t[3]; if (t.Length > 5) n.Program = string.Join(" ", t.Skip(5)); }
                else { if (!int.TryParse(t[3], out pid)) continue; n.State = ""; if (t.Length > 4) n.Program = string.Join(" ", t.Skip(4)); }
                n.Pid = pid; res.Add(n);
            }
            return res;
        }
        static bool Split(string s, out string ip, out int port)
        {
            int i = s.LastIndexOf(':'); ip = s; port = 0;
            if (i < 0) return false;
            ip = s.Substring(0, i).Trim('[', ']'); int z = ip.IndexOf('%'); if (z > 0) ip = ip.Substring(0, z);
            int.TryParse(s.Substring(i + 1), out port); return true;
        }

        public static void NamePrograms(List<NetLine> lines)
        {
            var names = new Dictionary<int, string>();
            foreach (var n in lines)
            {
                string v;
                if (!names.TryGetValue(n.Pid, out v))
                {
                    if (n.Pid == 0) v = "(closed)"; else if (n.Pid == 4) v = "System";
                    else try { using (var p = Process.GetProcessById(n.Pid)) v = p.ProcessName + ".exe"; } catch { v = "(ended)"; }
                    names[n.Pid] = v;
                }
                n.Program = v;
            }
        }

        public static string Format(List<NetLine> lines)
        {
            var b = new StringBuilder();
            int wl = Math.Max(16, lines.Select(n => End(n.LocalIp, n.LocalPort).Length).DefaultIfEmpty(0).Max()) + 2, wr = Math.Max(16, lines.Select(n => End(n.RemoteIp, n.RemotePort).Length).DefaultIfEmpty(0).Max()) + 2;
            b.AppendLine("Proto  " + "Local address".PadRight(wl) + "Remote address".PadRight(wr) + "State        PID    Program");
            foreach (var n in lines)
                b.AppendLine(n.Proto.PadRight(7) + End(n.LocalIp, n.LocalPort).PadRight(wl) + End(n.RemoteIp, n.RemotePort).PadRight(wr) + (n.State ?? "").PadRight(13) + n.Pid.ToString().PadRight(7) + n.Program);
            return b.ToString();
        }
        static string End(string ip, int port) { return (ip.Contains(":") ? "[" + ip + "]" : ip) + ":" + (port == 0 ? "*" : port.ToString()); }
    }

    enum IpVerdict { Local, Clean, Unknown, Caution, Malicious }

    class IpResult
    {
        public string Ip; public IpVerdict Verdict = IpVerdict.Unknown;
        public string Network, Owner, Country, HostName;
        public List<string> Findings = new List<string>(), Sources = new List<string>(), Failed = new List<string>();
        public List<string> Uses = new List<string>();  // what on this PC is talking to it
        public string Label { get { switch (Verdict) { case IpVerdict.Local: return "Your network"; case IpVerdict.Clean: return "No reports"; case IpVerdict.Caution: return "Be careful"; case IpVerdict.Malicious: return "Malicious"; default: return "Not checked"; } } }
    }

    static class IpTools
    {
        /// <summary>Finds every distinct address in pasted text: netstat from Windows or Linux, logs, or a plain list.</summary>
        public static List<string> Extract(string text)
        {
            var seen = new HashSet<string>(); var res = new List<string>();
            foreach (var tok in Regex.Split(text ?? "", @"[\s,;""'<>()|=]+"))
            {
                var a = Read(tok); if (a == null) continue;
                var s = a.ToString(); if (a.Equals(IPAddress.Any) || a.Equals(IPAddress.IPv6Any)) continue;
                if (seen.Add(s)) res.Add(s);
            }
            return res;
        }
        static IPAddress Read(string t)
        {
            IPAddress a; t = t.TrimEnd('.', ':');
            var m = Regex.Match(t, @"^\[([0-9a-fA-F:.]+)(%\w+)?\](:\d+|:\*)?$");
            if (m.Success) return IPAddress.TryParse(m.Groups[1].Value, out a) ? Map(a) : null;
            m = Regex.Match(t, @"^(?:\w+://)?(\d{1,3}(?:\.\d{1,3}){3})(?:[:/].*)?$");
            if (m.Success) return m.Groups[1].Value.Split('.').All(x => int.Parse(x) < 256) && IPAddress.TryParse(m.Groups[1].Value, out a) ? a : null;
            t = Regex.Replace(t, @"%\w+$", "");
            if (Regex.IsMatch(t, @"^[0-9a-fA-F:.]+$") && t.Count(c => c == ':') >= 2 && !Regex.IsMatch(t, @"^\d{1,2}:\d{2}:\d{2}") && IPAddress.TryParse(t, out a)) return Map(a);
            return null;
        }
        static IPAddress Map(IPAddress a)
        {
            if (!a.IsIPv4MappedToIPv6) return a;
            var b = a.GetAddressBytes(); return new IPAddress(new[] { b[12], b[13], b[14], b[15] });
        }

        /// <summary>Explains addresses that never leave the local network, or null for a public one.</summary>
        public static string LocalMeaning(string ip)
        {
            var a = IPAddress.Parse(ip); var b = a.GetAddressBytes();
            if (IPAddress.IsLoopback(a)) return "This PC talking to itself. Programs do this all the time.";
            if (b.Length == 4)
            {
                if (b[0] == 10 || (b[0] == 172 && b[1] >= 16 && b[1] < 32) || (b[0] == 192 && b[1] == 168)) return "A device on your own network, such as your router, printer or this PC.";
                if (b[0] == 169 && b[1] == 254) return "An address Windows gives itself when it can't reach a router.";
                if (b[0] == 100 && b[1] >= 64 && b[1] < 128) return "A shared address used inside internet providers and some VPNs.";
                if (b[0] >= 224 && b[0] < 240) return "A group address used to find devices on your own network.";
                if (b[0] == 0 || b[0] >= 240) return "A reserved address that isn't used on the internet.";
                if ((b[0] == 192 && b[1] == 0 && b[2] == 2) || (b[0] == 198 && b[1] == 51 && b[2] == 100) || (b[0] == 203 && b[1] == 0 && b[2] == 113)) return "An address reserved for examples in documentation.";
                return null;
            }
            if (a.IsIPv6LinkLocal || (b[0] & 0xfe) == 0xfc) return "A device on your own network.";
            if (b[0] == 0xff) return "A group address used to find devices on your own network.";
            return null;
        }

        public static bool InCidr(string ip, string cidr)
        {
            int s = cidr.IndexOf('/'); IPAddress a, n; int bits;
            if (s < 0 || !IPAddress.TryParse(ip, out a) || !IPAddress.TryParse(cidr.Substring(0, s), out n) || !int.TryParse(cidr.Substring(s + 1), out bits)) return false;
            byte[] x = a.GetAddressBytes(), y = n.GetAddressBytes(); if (x.Length != y.Length) return false;
            for (int i = 0; i < x.Length && bits > 0; i++, bits -= 8) { int m = bits >= 8 ? 255 : (0xff << (8 - bits)) & 0xff; if ((x[i] & m) != (y[i] & m)) return false; }
            return true;
        }
    }

    static class Web
    {
        static readonly JavaScriptSerializer Js = new JavaScriptSerializer { MaxJsonLength = 64 * 1024 * 1024 };
        public static void Init() { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 | (SecurityProtocolType)12288; ServicePointManager.DefaultConnectionLimit = 8; }
        public static HttpWebRequest Request(string url, string keyName, string key)
        {
            var q = (HttpWebRequest)WebRequest.Create(url);
            q.UserAgent = "CybertechInspector/" + Brand.Version; q.Timeout = 15000; q.ReadWriteTimeout = 20000; q.Accept = "application/json, text/plain, */*";
            q.AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate;
            if (key != null) { q.Headers[keyName] = key; q.AllowAutoRedirect = false; } // never pass a key on to another site
            return q;
        }
        public static string Get(string url, string keyName = null, string key = null)
        {
            using (var r = Request(url, keyName, key).GetResponse()) using (var s = new StreamReader(r.GetResponseStream())) return s.ReadToEnd();
        }
        public static object Json(string s) { return Js.DeserializeObject(s); }
        public static object At(object o, params object[] path)
        {
            foreach (var k in path)
            {
                if (o is IDictionary<string, object>) { object v; o = ((IDictionary<string, object>)o).TryGetValue(k as string ?? "", out v) ? v : null; }
                else if (o is IList && k is int) { var l = (IList)o; o = (int)k < l.Count ? l[(int)k] : null; }
                else return null;
            }
            return o;
        }
        public static int Status(WebException e) { var r = e.Response as HttpWebResponse; return r == null ? 0 : (int)r.StatusCode; }
        public static string Why(WebException e)
        {
            int s = Status(e);
            return s == 401 || s == 403 ? "the key was refused" : s == 429 ? "the lookup limit was reached" : s > 0 ? "the site answered with error " + s : "no connection";
        }
    }

    class Counts { public int Bad, Suspicious, Total; public bool Found; public string Name; }

    static class VirusTotal
    {
        static readonly object Gate = new object(); static DateTime last = DateTime.MinValue;
        public static bool HasKey { get { return Settings.VtKey.Length > 0; } }
        // A free key allows 4 lookups a minute, so calls are spaced out rather than refused.
        static void Wait(CancellationToken stop)
        {
            lock (Gate)
            {
                var w = last.AddSeconds(15.5) - DateTime.UtcNow;
                if (w > TimeSpan.Zero && stop.WaitHandle.WaitOne(w)) stop.ThrowIfCancellationRequested();
                last = DateTime.UtcNow;
            }
        }
        public static Counts Lookup(string kind, string id, CancellationToken stop)
        {
            Wait(stop);
            try
            {
                var j = Web.Json(Web.Get("https://www.virustotal.com/api/v3/" + kind + "/" + id, "x-apikey", Settings.VtKey));
                return Read(Web.At(j, "data", "attributes"));
            }
            catch (WebException e) { if (Web.Status(e) == 404) return new Counts(); throw; }
        }
        public static Counts Read(object attr)
        {
            var c = new Counts { Found = attr != null }; var st = Web.At(attr, "last_analysis_stats") as IDictionary<string, object>;
            if (st != null) foreach (var k in st) { int n = Convert.ToInt32(k.Value); if (k.Key == "malicious") c.Bad = n; if (k.Key == "suspicious") c.Suspicious = n; if (k.Key == "malicious" || k.Key == "suspicious" || k.Key == "harmless" || k.Key == "undetected") c.Total += n; }
            c.Name = Convert.ToString(Web.At(attr, "popular_threat_classification", "suggested_threat_label"));
            return c;
        }
        public static string FileUrl(string sha) { return "https://www.virustotal.com/gui/file/" + sha; }
        public const string UploadUrl = "https://www.virustotal.com/gui/home/upload";
        public const long MaxUpload = 32L * 1024 * 1024;

        public static void Upload(string path, CancellationToken stop)
        {
            Wait(stop);
            var q = Web.Request("https://www.virustotal.com/api/v3/files", "x-apikey", Settings.VtKey);
            var bound = "----cti" + Guid.NewGuid().ToString("N");
            q.Method = "POST"; q.ContentType = "multipart/form-data; boundary=" + bound; q.Timeout = 300000; q.ReadWriteTimeout = 300000; q.AllowWriteStreamBuffering = false;
            var name = Regex.Replace(Path.GetFileName(path), "[\"\r\n]", "_");
            var head = Encoding.UTF8.GetBytes("--" + bound + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + name + "\"\r\nContent-Type: application/octet-stream\r\n\r\n");
            var tail = Encoding.UTF8.GetBytes("\r\n--" + bound + "--\r\n");
            using (var f = File.OpenRead(path))
            {
                q.ContentLength = head.Length + f.Length + tail.Length;
                using (var s = q.GetRequestStream()) { s.Write(head, 0, head.Length); f.CopyTo(s); s.Write(tail, 0, tail.Length); }
            }
            using (q.GetResponse()) { }
        }
    }

    /// <summary>Checks addresses against public threat lists, the internet registries, and optional keyed services.</summary>
    static class Reputation
    {
        static List<string> drop, tor, feodo; static DateTime loaded; static readonly List<string> feedErrors = new List<string>();
        public static string DropCredit = "";

        public static void LoadFeeds(Action<string> status)
        {
            if ((DateTime.UtcNow - loaded).TotalHours < 6 && feedErrors.Count == 0) return;
            feedErrors.Clear(); drop = new List<string>(); tor = null; feodo = null;
            status("Downloading threat lists");
            Feed("Spamhaus DROP", () =>
            {
                foreach (var v in new[] { "v4", "v6" })
                    foreach (var l in Web.Get("https://www.spamhaus.org/drop/drop_" + v + ".json").Split('\n'))
                    {
                        if (l.Trim().Length == 0) continue; var o = Web.Json(l);
                        var c = Web.At(o, "cidr") as string; if (c != null) drop.Add(c);
                        var cp = Web.At(o, "copyright") as string; if (cp != null) DropCredit = cp;
                    }
                if (drop.Count == 0) throw new InvalidDataException("empty list");
            });
            if (feedErrors.Count > 0) drop = null;
            Feed("Tor exit list", () => tor = IpTools.Extract(Web.Get("https://check.torproject.org/torbulkexitlist")));
            Feed("Feodo Tracker", () => feodo = Web.Get("https://feodotracker.abuse.ch/downloads/ipblocklist.txt").Split('\n').Select(x => x.Trim()).Where(x => x.Length > 0 && x[0] != '#').ToList());
            loaded = DateTime.UtcNow;
        }
        static void Feed(string name, Action a) { try { a(); } catch (Exception e) { feedErrors.Add(name); Debug.WriteLine(e); } }

        public static IpResult Check(string ip, CancellationToken stop)
        {
            var r = new IpResult { Ip = ip };
            var local = IpTools.LocalMeaning(ip);
            if (local != null) { r.Verdict = IpVerdict.Local; r.Findings.Add(local); return r; }
            if (!Settings.Online) { r.Findings.Add("Online lookups are turned off in Settings, so this address wasn't checked."); return r; }

            if (drop != null) { r.Sources.Add("Spamhaus DROP"); if (drop.Any(c => IpTools.InCidr(ip, c))) Flag(r, IpVerdict.Malicious, "It's on the Spamhaus DROP list, which covers networks run by spammers and cybercriminals."); }
            if (feodo != null && feodo.Count > 0) { r.Sources.Add("Feodo Tracker"); if (feodo.Contains(ip)) Flag(r, IpVerdict.Malicious, "It's listed by Feodo Tracker as a server that controls infected computers."); }
            if (tor != null) { r.Sources.Add("Tor exit list"); if (tor.Contains(ip)) Flag(r, IpVerdict.Caution, "It's an exit point of the Tor privacy network. That isn't harmful by itself, but some malware uses it to hide."); }
            r.Failed.AddRange(feedErrors);
            if (Settings.AbuseKey.Length > 0) Try(r, "AbuseIPDB", () =>
            {
                var d = Web.At(Web.Json(Web.Get("https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress=" + Uri.EscapeDataString(ip), "Key", Settings.AbuseKey)), "data");
                int score = Convert.ToInt32(Web.At(d, "abuseConfidenceScore")), n = Convert.ToInt32(Web.At(d, "totalReports"));
                if (score >= 25) Flag(r, score >= 50 ? IpVerdict.Malicious : IpVerdict.Caution, "AbuseIPDB gives it an abuse score of " + score + " out of 100, from " + n + " reports in the last 90 days.");
                var use = Web.At(d, "usageType") as string; if (!string.IsNullOrEmpty(use)) r.Findings.Add("Used for: " + use + ".");
            });
            if (VirusTotal.HasKey) Try(r, "VirusTotal", () =>
            {
                var c = VirusTotal.Lookup("ip_addresses", ip, stop);
                if (c.Bad + c.Suspicious > 0) Flag(r, c.Bad >= 3 ? IpVerdict.Malicious : IpVerdict.Caution, c.Bad + " of " + c.Total + " security vendors on VirusTotal call it malicious" + (c.Suspicious > 0 ? ", and " + c.Suspicious + " call it suspicious." : "."));
            });
            Rdap(r);
            try { var t = Dns.GetHostEntryAsync(ip); if (t.Wait(2500)) { r.HostName = t.Result.HostName == ip ? null : t.Result.HostName; } } catch (AggregateException) { }
            if (r.Verdict == IpVerdict.Unknown && r.Sources.Any(s => s != "Tor exit list")) { r.Verdict = IpVerdict.Clean; r.Findings.Insert(0, "None of the lists that were checked report this address. That's a good sign, not a guarantee."); }
            if (r.Verdict == IpVerdict.Unknown) r.Findings.Insert(0, "No threat list could be reached, so there's no verdict. Check your connection and try again.");
            return r;
        }
        static void Flag(IpResult r, IpVerdict v, string why) { if (v > r.Verdict) r.Verdict = v; r.Findings.Insert(0, why); }
        static void Try(IpResult r, string name, Action a)
        {
            try { a(); r.Sources.Add(name); } catch (WebException e) { r.Failed.Add(name + " (" + Web.Why(e) + ")"); }
            catch (OperationCanceledException) { throw; } catch (Exception e) { r.Failed.Add(name); Debug.WriteLine(e); }
        }

        static void Rdap(IpResult r)
        {
            for (int i = 0; i < 2; i++)
            {
                try { ReadRdap(r, Web.Json(Web.Get("https://rdap.org/ip/" + r.Ip))); return; }
                catch (WebException e) { if (Web.Status(e) == 429 && i == 0) { Thread.Sleep(5000); continue; } r.Failed.Add("owner lookup (" + Web.Why(e) + ")"); return; }
                catch (Exception e) { r.Failed.Add("owner lookup"); Debug.WriteLine(e); return; }
            }
        }
        public static void ReadRdap(IpResult r, object j)
        {
            r.Network = Web.At(j, "name") as string; r.Country = CountryName(Web.At(j, "country") as string);
            var ents = Web.At(j, "entities") as IList; if (ents == null) return;
            foreach (var want in new[] { "registrant", "administrative", null })
                foreach (var e in ents)
                {
                    var roles = Web.At(e, "roles") as IList; if (want != null && (roles == null || !roles.Contains(want))) continue;
                    var card = Web.At(e, "vcardArray", 1) as IList; if (card == null) continue;
                    foreach (var f in card)
                    {
                        var k = Web.At(f, 0) as string;
                        if (k == "fn" && r.Owner == null) r.Owner = Web.At(f, 3) as string;
                        if (k == "adr" && r.Country == null) { var lab = Web.At(f, 1, "label") as string; if (lab != null) r.Country = lab.Trim().Split('\n').Last().Trim(); }
                    }
                    if (r.Owner != null) return;
                }
        }
        static string CountryName(string c) { if (string.IsNullOrEmpty(c)) return null; try { return new System.Globalization.RegionInfo(c).EnglishName; } catch (ArgumentException) { return c; } }

        public static string Describe(IpResult r)
        {
            var b = new StringBuilder();
            b.AppendLine("# " + r.Ip);
            b.AppendLine("!" + Level(r.Verdict) + " " + r.Label);
            foreach (var f in r.Findings) b.AppendLine(f);
            if (r.Verdict != IpVerdict.Local)
            {
                b.AppendLine(); b.AppendLine("## Where it comes from");
                b.AppendLine("Owner: " + (r.Owner ?? "not found")); if (r.Network != null) b.AppendLine("Network: " + r.Network);
                b.AppendLine("Registered in: " + (r.Country ?? "not found") + " (the server itself may be somewhere else)");
                if (r.HostName != null) b.AppendLine("Name: " + r.HostName);
            }
            b.AppendLine(); b.AppendLine("## What it's doing here");
            if (r.Uses.Count == 0) b.AppendLine("The text you pasted doesn't show which program uses it."); else foreach (var u in r.Uses) b.AppendLine(u);
            if (r.Verdict >= IpVerdict.Caution)
            {
                b.AppendLine(); b.AppendLine("## What to do");
                b.AppendLine(r.Verdict == IpVerdict.Malicious ? "Find the program named above in the System Scan tab, then send its file to SHA Lookup. If you don't recognise it, disconnect from the internet and run a full scan in Windows Security." : "Check that you recognise the program named above. If you don't, look it up in the System Scan tab.");
            }
            if (r.Sources.Count > 0) { b.AppendLine(); b.AppendLine("Checked with: " + string.Join(", ", r.Sources) + "."); }
            if (r.Failed.Count > 0) b.AppendLine("Couldn't reach: " + string.Join(", ", r.Failed) + ".");
            return b.ToString();
        }
        public static int Level(IpVerdict v) { return v == IpVerdict.Malicious ? 3 : v == IpVerdict.Caution ? 2 : v == IpVerdict.Clean ? 0 : 1; }

        /// <summary>Links pasted netstat lines to an address: which program, which port, what that port is for.</summary>
        public static List<string> UsesOf(string ip, List<NetLine> lines)
        {
            return lines.Where(l => l.RemoteIp == ip || (l.LocalIp == ip && l.Listening)).GroupBy(l => (l.Program ?? "Process " + l.Pid) + "|" + (l.Listening ? -l.LocalPort : l.RemotePort)).Select(g =>
            {
                var l = g.First(); int p = l.Listening ? l.LocalPort : l.RemotePort; var about = Knowledge.AboutPort(p);
                return (l.Program ?? "Process " + l.Pid) + (l.Listening ? " is waiting for connections on port " : " is connected on port ") + p + (about != null ? ": " + about : "") + (g.Count() > 1 ? " (" + g.Count() + " connections)." : ".");
            }).ToList();
        }
    }
}
