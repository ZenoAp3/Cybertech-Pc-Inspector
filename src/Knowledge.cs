using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace Cybertech
{
    /// <summary>Plain-language facts the scanner uses. Edit these lists to tune the product.</summary>
    static class Knowledge
    {
        // Organisation names as they appear in a verified signing certificate.
        static readonly string[] Publishers = {
            "Microsoft Corporation","Microsoft Windows","Microsoft Windows Publisher","Microsoft Windows Hardware Compatibility Publisher",
            "Google LLC","Google Inc","Mozilla Corporation","Apple Inc.","Adobe Inc.","Adobe Systems Incorporated","Intel Corporation",
            "NVIDIA Corporation","Advanced Micro Devices, Inc.","Realtek Semiconductor Corp.","Qualcomm Technologies, Inc.","Qualcomm Incorporated","Broadcom Inc",
            "Dell Inc","Dell Technologies Inc.","HP Inc.","Hewlett-Packard Company","Lenovo","Lenovo (Beijing) Limited","ASUSTeK COMPUTER INC.","Acer Incorporated",
            "Micro-Star International CO., LTD.","GIGA-BYTE TECHNOLOGY CO., LTD.","Samsung Electronics Co., Ltd.","LG Electronics Inc.",
            "Logitech Inc","Logitech, Inc.","Razer USA Ltd.","Corsair Memory, Inc.","SteelSeries ApS","Synaptics Incorporated","Dolby Laboratories, Inc.",
            "Canon Inc.","Seiko Epson Corporation","Brother Industries, Ltd.","Western Digital Technologies, Inc.","Seagate Technology LLC",
            "Valve Corp.","Valve","Epic Games Inc.","Epic Games, Inc.","Electronic Arts, Inc.","Ubisoft Entertainment","Riot Games, Inc.","Blizzard Entertainment, Inc.","Rockstar Games, Inc.","Roblox Corporation",
            "Discord Inc.","Spotify AB","Zoom Video Communications, Inc.","Slack Technologies, LLC","Slack Technologies, Inc.","Dropbox, Inc","Box, Inc.","Oracle America, Inc.","VMware, Inc.","Citrix Systems, Inc.","Cisco Systems, Inc.",
            "Malwarebytes Inc.","Malwarebytes Corporation","NortonLifeLock Inc.","Gen Digital Inc.","Symantec Corporation","McAfee, LLC","McAfee, Inc.","Avast Software s.r.o.","AVG Technologies CZ, s.r.o.",
            "Bitdefender SRL","ESET, spol. s r.o.","Sophos Ltd","Trend Micro, Inc.","CrowdStrike, Inc.","SentinelOne Inc.","F-Secure Corporation","Webroot Inc.",
            "TeamViewer Germany GmbH","Proton AG","Nord Security","1Password","AgileBits Inc.","GitHub, Inc.","Docker Inc","JetBrains s.r.o.","Python Software Foundation","Brave Software, Inc.","Opera Norway AS","Anthropic, PBC","OpenAI, L.L.C.","Cloudflare, Inc."
        };

        static readonly HashSet<string> Known = Build();
        static HashSet<string> Build()
        {
            var h = new HashSet<string>();
            foreach (var p in Publishers) h.Add(Norm(p));
            return h;
        }

        // Compare on letters and digits only, minus the company suffix, and never on "contains":
        // "Microsoft Support Ltd" must not pass as Microsoft.
        public static string Norm(string s)
        {
            if (s == null) return "";
            s = Regex.Replace(s.ToLowerInvariant(), @"[^\p{L}\p{Nd}]+", " ").Trim();
            string before;
            do { before = s; s = Regex.Replace(s, @"\s+(inc|incorporated|llc|ltd|limited|corp|corporation|company)$", ""); } while (s != before);
            return s;
        }

        public static bool IsKnownPublisher(string signer) { return !string.IsNullOrEmpty(signer) && Known.Contains(Norm(signer)); }
        public static bool IsMicrosoft(string signer)
        {
            var n = Norm(signer);
            return n == "microsoft" || n == "microsoft windows" || n == "microsoft windows publisher";
        }

        // Windows components malware likes to imitate.
        public static readonly string[] CoreNames = { "svchost", "lsass", "csrss", "winlogon", "services", "smss", "wininit", "explorer",
            "spoolsv", "taskhostw", "dwm", "runtimebroker", "conhost", "rundll32", "dllhost", "fontdrvhost", "sihost", "ctfmon" };

        static readonly Dictionary<string, string> Files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) {
            {"svchost.exe","The Windows service host. It runs services that are stored as DLL files, so many copies at once is normal."},
            {"lsass.exe","Handles sign-in and passwords for Windows. The real one lives only in System32."},
            {"csrss.exe","A core Windows process that must always run. The real one lives only in System32."},
            {"winlogon.exe","Handles signing in, signing out and locking the screen."},
            {"services.exe","Starts and stops every Windows service."},
            {"smss.exe","The first program Windows starts. It sets up user sessions."},
            {"wininit.exe","Starts the core Windows background processes at boot."},
            {"explorer.exe","The Windows desktop, taskbar and File Explorer."},
            {"dwm.exe","Draws windows and visual effects on the screen."},
            {"spoolsv.exe","Queues documents and sends them to printers."},
            {"taskhostw.exe","Runs scheduled Windows tasks that are stored as DLL files."},
            {"runtimebroker.exe","Checks the permissions of apps from the Microsoft Store."},
            {"conhost.exe","Shows the window for command-line programs."},
            {"rundll32.exe","Runs code stored in a DLL file. What matters is which DLL it was told to load."},
            {"dllhost.exe","Hosts small Windows components on behalf of other programs."},
            {"msmpeng.exe","The Microsoft Defender antivirus engine."},
            {"nissrv.exe","Microsoft Defender's network inspection service."},
            {"searchindexer.exe","Builds the index that makes Windows Search fast."},
            {"audiodg.exe","Processes audio for Windows."},
            {"powershell.exe","A Windows command and scripting tool. What matters is the command it was given."},
            {"cmd.exe","The Windows command prompt. What matters is the command it was given."},
            {"wscript.exe","Runs script files. What matters is which script it was told to run."},
            {"mshta.exe","Runs HTML application files. Few modern programs need it, and malware often abuses it."},
            {"onedrive.exe","Syncs your files with Microsoft OneDrive."},
            {"msedge.exe","The Microsoft Edge web browser."},
            {"chrome.exe","The Google Chrome web browser."},
            {"firefox.exe","The Mozilla Firefox web browser."},
            {"discord.exe","The Discord voice and text chat app."},
            {"steam.exe","The Steam game store and launcher."},
            {"spotify.exe","The Spotify music app."},
            {"teams.exe","Microsoft Teams chat and meetings."}
        };
        public static string AboutFile(string name) { string v; return name != null && Files.TryGetValue(name, out v) ? v : null; }

        static readonly Dictionary<int, string> Ports = new Dictionary<int, string> {
            {20,"FTP file transfer"},{21,"FTP file transfer"},{22,"SSH remote login"},{23,"Telnet remote login (not encrypted)"},{25,"sending email"},{53,"DNS name lookups"},
            {80,"web traffic (not encrypted)"},{110,"receiving email"},{123,"clock sync"},{135,"Windows RPC"},{137,"Windows network names"},{138,"Windows network names"},{139,"Windows file sharing"},
            {143,"receiving email"},{443,"encrypted web traffic"},{445,"Windows file sharing"},{465,"sending email"},{500,"VPN"},{587,"sending email"},{993,"receiving email"},{995,"receiving email"},
            {1194,"OpenVPN"},{1433,"Microsoft SQL database"},{1900,"device discovery on your network"},{3306,"MySQL database"},{3389,"Remote Desktop"},{4500,"VPN"},{5060,"internet calls"},{5222,"chat and push messages"},{5228,"Google push notifications"},
            {5353,"device discovery on your network"},{5355,"Windows name lookup"},{5432,"PostgreSQL database"},{5900,"VNC remote control"},{5938,"TeamViewer remote control"},{6667,"IRC chat (old botnets also used it)"},
            {7070,"AnyDesk remote control"},{8080,"web traffic or a proxy"},{8443,"encrypted web traffic"},{27015,"Steam games"},{51820,"WireGuard VPN"},
            {4444,"no standard use, but it is the default port of a common attack tool"}
        };
        public static string AboutPort(int p) { string v; return Ports.TryGetValue(p, out v) ? v : null; }
        public static bool IsOddPort(int p) { return p == 4444 || p == 6667 || p == 23; }

        public static string AboutAccount(string a)
        {
            if (string.IsNullOrEmpty(a)) return null;
            var l = a.ToLowerInvariant();
            if (l.Contains("localsystem") || l.EndsWith("\\system") || l == "system") return "the System account, which has full control of this PC";
            if (l.Contains("localservice") || l.Contains("local service")) return "Local Service, a low-privilege Windows account";
            if (l.Contains("networkservice") || l.Contains("network service")) return "Network Service, a low-privilege account that can use the network";
            return "the account " + a;
        }
    }
}
