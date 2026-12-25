using System;
using System.Collections.Generic;
using System.Linq;

namespace Cybertech
{
    /// <summary>Made-up results for screenshots and training: run the app with --demo. Flagged names and publishers are invented.</summary>
    static class Demo
    {
        const string Ms = "Microsoft Windows", S32 = @"C:\Windows\System32\";
        static ScanItem I(string kind, string name, string path, SigStatus st, string signer, string state, string about, string cmd = null, string start = "Automatic", string acct = "LocalSystem")
        {
            return new ScanItem { Kind = kind, Name = name, Display = name, FilePath = path, Command = cmd ?? path, State = state, StartMode = start, Account = kind == "Service" ? acct : null, About = about, Pid = state == "Running" ? 4000 + name.Length * 37 : 0, Sig = new SigInfo { Status = st, Signer = signer, Issuer = st == SigStatus.Valid ? "Example Issuing CA" : null } };
        }
        public static ScanResult Scan()
        {
            var l = new List<ScanItem>();
            string[] win = { "Windows Update|wuaueng.dll|Finds, downloads and installs updates for Windows.", "Windows Audio|audiosrv.dll|Manages sound for Windows programs.", "DHCP Client|dhcpcore.dll|Gets this PC an address on the network.", "DNS Client|dnsrslvr.dll|Looks up website names.", "Print Spooler|spoolsv.exe|Sends documents to printers.", "Windows Event Log|wevtsvc.dll|Records what happens on this PC.", "Task Scheduler|schedsvc.dll|Runs tasks at set times.", "Themes|themeservice.dll|Manages the look of Windows.", "Plug and Play|umpnpmgr.dll|Recognises hardware when you connect it.", "Windows Time|w32time.dll|Keeps the clock correct.", "Bluetooth Support Service|bthserv.dll|Finds and connects Bluetooth devices.", "Windows Defender Firewall|mpssvc.dll|Blocks unwanted network traffic.", "Workstation|wkssvc.dll|Connects to shared folders.", "Server|srvsvc.dll|Shares files and printers.", "Power|umpo.dll|Manages power settings." };
            foreach (var w in win) { var p = w.Split('|'); l.Add(I("Service", p[0], S32 + p[1], SigStatus.Valid, Ms, "Running", p[2], S32 + "svchost.exe -k netsvcs")); }
            foreach (var n in new[] { "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "dwm.exe", "sihost.exe", "ctfmon.exe", "conhost.exe", "taskhostw.exe", "RuntimeBroker.exe", "SearchIndexer.exe", "audiodg.exe", "dllhost.exe", "fontdrvhost.exe" }) l.Add(I("Running", n, S32 + n, SigStatus.Valid, Ms, "Running", null));
            for (int i = 0; i < 46; i++) l.Add(I("Task", "Windows maintenance " + (i + 1), S32 + "taskhostw.exe", SigStatus.Valid, Ms, "Turned on", "Routine Windows upkeep.", null, "On a schedule"));
            l.Add(I("Startup", "OneDrive", @"C:\Program Files\Microsoft OneDrive\OneDrive.exe", SigStatus.Valid, "Microsoft Corporation", "", null)); l.Add(I("Running", "chrome.exe", @"C:\Program Files\Google\Chrome\Application\chrome.exe", SigStatus.Valid, "Google LLC", "Running", null));
            l.Add(I("Service", "Larkfield Keyboard Service", @"C:\Program Files\Larkfield\kbsvc.exe", SigStatus.Valid, "Larkfield Devices Ltd", "Running", "Remembers your keyboard's lighting and shortcuts.")); l.Add(I("Startup", "Tidepool Notes", @"C:\Users\sam\AppData\Local\Tidepool\tidepool.exe", SigStatus.Valid, "Tidepool Software GmbH", "", null));
            l.Add(I("Startup", "Pixel Ruler", @"C:\Tools\PixelRuler\ruler.exe", SigStatus.Unsigned, null, "", null)); l.Add(I("Service", "Oldprint Helper", @"C:\Program Files\Oldprint\helper.exe", SigStatus.Missing, null, "Stopped", null));
            var bad = I("Running", "svchost.exe", @"C:\Users\sam\AppData\Local\Temp\svchost.exe", SigStatus.Unsigned, null, "Running", null); bad.Sha256 = "3f0c5a91d27be4486c1e9b7f0a52d8c36be17f94a0d35c28e97b61f4d80a2c5e"; bad.Connections.Add(new NetLine { Proto = "TCP", LocalIp = "192.168.1.24", LocalPort = 50112, RemoteIp = "203.0.113.77", RemotePort = 4444, State = "ESTABLISHED", Pid = bad.Pid }); l.Add(bad);
            l.Add(I("Task", "System Sync", S32 + @"WindowsPowerShell\v1.0\powershell.exe", SigStatus.Valid, Ms, "Turned on", null, "powershell.exe -w hidden -enc UwBhAG0AcABsAGUAIABvAG4AbAB5AA==", "On a schedule"));
            foreach (var i in l) Rules.Judge(i);
            return new ScanResult { Items = l.OrderByDescending(i => i.Verdict).ThenBy(i => i.Kind).ThenBy(i => i.Title).ToList(), Started = DateTime.Now, Finished = DateTime.Now, Admin = true, ReportPath = @"C:\Users\sam\Documents\Cybertech Security Reports\scan-sample.txt" };
        }
        const string Net = "TCP 0.0.0.0:135 0.0.0.0:0 LISTENING 1140\nTCP 0.0.0.0:445 0.0.0.0:0 LISTENING 4\nTCP 127.0.0.1:5939 0.0.0.0:0 LISTENING 3320\nTCP 192.168.1.24:49811 198.51.100.14:443 ESTABLISHED 8124\nTCP 192.168.1.24:49812 198.51.100.14:443 ESTABLISHED 8124\nTCP 192.168.1.24:50040 192.0.2.61:5228 ESTABLISHED 8124\nTCP 192.168.1.24:50112 203.0.113.77:4444 ESTABLISHED 6632\nTCP 192.168.1.24:50120 192.168.1.1:53 TIME_WAIT 0\nTCP [::1]:49670 [::]:0 LISTENING 956\nUDP 0.0.0.0:5353 *:* 8124\nUDP 192.168.1.24:1900 *:* 2288";
        public static void Fill(ScanPage scan, NetPage net, ShaPage sha)
        {
            scan.Present(Scan());
            var names = new Dictionary<int, string> { { 1140, "svchost.exe" }, { 4, "System" }, { 3320, "helperd.exe" }, { 8124, "chrome.exe" }, { 6632, "svchost.exe" }, { 0, "(closed)" }, { 956, "lsass.exe" }, { 2288, "svchost.exe" } };
            var lines = Netstat.Parse(Net); foreach (var l in lines) l.Program = names[l.Pid]; net.Present(lines); var src = new List<string> { "Spamhaus DROP", "Tor exit list" };
            net.PresentIps("203.0.113.77\r\n198.51.100.14\r\n192.0.2.61\r\n192.168.1.1", new List<IpResult> {
                new IpResult { Ip = "203.0.113.77", Verdict = IpVerdict.Malicious, Owner = "Example Hosting Ltd", Network = "EXAMPLE-NET", Country = "Exampleland", Findings = { "It's on the Spamhaus DROP list, which covers networks run by spammers and cybercriminals." }, Sources = src, Uses = Reputation.UsesOf("203.0.113.77", lines) },
                new IpResult { Ip = "198.51.100.14", Verdict = IpVerdict.Clean, Owner = "Example Web Services", Country = "United States", Findings = { "None of the lists that were checked report this address." }, Sources = src, Uses = Reputation.UsesOf("198.51.100.14", lines) },
                new IpResult { Ip = "192.0.2.61", Verdict = IpVerdict.Clean, Owner = "Example Push Network", Country = "Ireland", Findings = { "None of the lists that were checked report this address." }, Sources = src, Uses = Reputation.UsesOf("192.0.2.61", lines) },
                new IpResult { Ip = "192.168.1.1", Verdict = IpVerdict.Local, Findings = { IpTools.LocalMeaning("192.168.1.1") } } });
            sha.Present(new List<FileHash> {
                new FileHash { Path = @"C:\Users\sam\Downloads\free-game-setup.exe", Size = 4812288, Sha256 = "9b1f6c0ad35e82f7714cbb09e2a6d85f03c79e1ab4460d2f8853e7a1c90bd642", Sha1 = "5c0e7a19b2d34f8865aa01c97e3bd2f04681ce7a", Md5 = "a41d07be62c95f3380e1c7d2945b6f08", Sig = new SigInfo { Status = SigStatus.Unsigned }, Vt = new Counts { Found = true, Bad = 41, Total = 72, Name = "trojan.sample" } },
                new FileHash { Path = @"C:\Users\sam\Downloads\tidepool-installer.exe", Size = 88211456, Sha256 = "27d4a80e15bc96f3e04b7718cd52a9603f1e8bd7294ac05e6613fd8b90e7124c", Sha1 = "e07b14c86f925ad3310fbe8842cc76d9051aa3f8", Md5 = "0c86e1f7ab3925d47b1e60c9f8d2a354", Sig = new SigInfo { Status = SigStatus.Valid, Signer = "Tidepool Software GmbH" }, Vt = new Counts { Found = true, Bad = 0, Total = 71 } },
                new FileHash { Path = @"C:\Users\sam\Downloads\holiday-photos.zip", Size = 19922944, Sha256 = "c8035fe1762ab94d0be7f86a41d3957c2ea60b8f134cd79206e5ba87f1493d0a", Sha1 = "12af9035be7c648d01e3f7a6c55bd982407ec1b9", Md5 = "7be3205da1f846c90b8e4d17f35a62cc", Sig = new SigInfo { Status = SigStatus.Unsigned } } }, "3 files read.");
        }
    }
}
