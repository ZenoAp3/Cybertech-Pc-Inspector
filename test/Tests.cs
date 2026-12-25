using System; using System.IO; using System.Linq; using System.Threading; using System.Collections.Generic;
namespace Cybertech { static class Tests {
 static int bad; static void Ok(string n, bool c, string x="") { if(!c) bad++; Console.WriteLine((c?"ok   ":"FAIL ")+n+(c?"":"  got: "+x)); }
 static ScanItem J(string path, SigStatus s, string signer=null, string cmd=null){ var i=new ScanItem{Kind="Running",Name="x",FilePath=path,Command=cmd??path,Sig=new SigInfo{Status=s,Signer=signer}}; Rules.Judge(i); return i; }
 static void V(string n, ScanItem i, Verdict v){ Ok(n,i.Verdict==v,i.Verdict+" "+i.Score+" "+string.Join(" / ",i.Reasons)); }
 [STAThread] static void Main(string[] a) {
  var V1=SigStatus.Valid; var U=SigStatus.Unsigned;
  V("ms file trusted",J(@"C:\Windows\System32\svchost.exe",V1,"Microsoft Windows"),Verdict.Trusted);
  V("known vendor",J(@"C:\Program Files\x\a.exe",V1,"Google LLC"),Verdict.Trusted);
  V("lookalike vendor not trusted",J(@"C:\p\a.exe",V1,"Microsoft Support Ltd"),Verdict.Unfamiliar);
  V("unsigned normal",J(@"C:\Program Files\x\a.exe",U),Verdict.Review);
  V("unsigned temp",J(@"C:\Users\s\AppData\Local\Temp\a.exe",U),Verdict.Suspicious);
  V("unsigned appdata only review",J(@"C:\Users\s\AppData\Local\App\a.exe",U),Verdict.Review);
  V("svchost impostor",J(@"C:\Users\s\svchost.exe",U),Verdict.Suspicious);
  V("windows\\temp impostor",J(@"C:\Windows\Temp\svchost.exe",U),Verdict.Suspicious);
  V("scvhost lookalike",J(@"C:\x\scvhost.exe",U),Verdict.Suspicious);
  V("double ext",J(@"C:\x\invoice.pdf.exe",U),Verdict.Suspicious);
  V("tampered",J(@"C:\x\a.exe",SigStatus.Tampered,"Google LLC"),Verdict.Suspicious);
  V("missing",J(@"C:\x\a.exe",SigStatus.Missing),Verdict.Review);
  var ps=@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
  V("ps encoded",J(ps,V1,"Microsoft Windows","powershell.exe -NoP -enc SQBFAFgAIAAoAE4AZQB3AA=="),Verdict.Suspicious);
  V("ps policy ok",J(ps,V1,"Microsoft Windows","powershell.exe -ExecutionPolicy Bypass -File \"C:\\Program Files\\x\\a.ps1\""),Verdict.Trusted);
  V("rundll normal",J(@"C:\Windows\System32\rundll32.exe",V1,"Microsoft Windows",@"rundll32.exe C:\Windows\System32\shell32.dll,Control"),Verdict.Trusted);
  Func<string,bool> ex=p=>p==@"C:\Program Files\My App\app.exe";
  Ok("unquoted path",Paths.FromCommand(@"C:\Program Files\My App\app.exe -k x",ex)==@"C:\Program Files\My App\app.exe");
  Ok("quoted path",Paths.FromCommand("\"C:\\a b\\c.exe\" /x",ex)==@"C:\a b\c.exe");
  Ok("systemroot",Paths.FromCommand(@"\SystemRoot\System32\x.exe",ex).EndsWith(@"\System32\x.exe"));
  Ok("quoted without .exe",Paths.FromCommand("\"C:\\Program Files\\My App\\app\"",ex)==@"C:\Program Files\My App\app.exe");
  Ok("company in quotes",Signature.Unquote("\"SIA \"\"AVB Disc Soft\"\"\"")=="SIA \"AVB Disc Soft\"");
  using(var k=Microsoft.Win32.Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-1001")) k.SetValue("ProfileImagePath",@"C:\Users\other");
  Ok("other user's task",Paths.ForUser(@"%LocalAppData%\M\a.exe","S-1-5-21-1-2-3-1001")==@"C:\Users\other\AppData\Local\M\a.exe"); Ok("unknown user",Paths.ForUser(@"%localappdata%\a","S-1-5-21-9")==@"%localappdata%\a");
  var wt=new ScanItem{Kind="Task",Name="x",Origin=@"Task Scheduler \Microsoft\Windows\Location\Notifications",FilePath=@"C:\w\n.exe",Sig=new SigInfo{Status=SigStatus.Missing}}; Rules.Judge(wt); Ok("windows task advice",Explain.Item(wt).Contains("Leave the task alone"));
  var me=J(System.Reflection.Assembly.GetExecutingAssembly().Location,U); V("own app",me,Verdict.Review); V("own app tampered",J(me.FilePath,SigStatus.Tampered),Verdict.Suspicious);
  var raw="Active Connections\r\n\r\n  Proto  Local Address  Foreign Address State PID\r\n  TCP    0.0.0.0:135            0.0.0.0:0              ABHÖREN       1096\r\n  TCP    192.168.1.5:50000      8.8.8.8:443            ESTABLISHED     77\r\n  TCP    [fe80::1%12]:49670     [2001:4860:4860::8888]:443 ESTABLISHED 9\r\n  UDP    0.0.0.0:5353           *:*                                    2300\r\n";
  var l=Netstat.Parse(raw); Ok("netstat rows",l.Count==4,""+l.Count); Ok("listening in any language",l[0].Listening&&l[0].Pid==1096); Ok("ipv6 remote",l[2].RemoteIp=="2001:4860:4860::8888"&&l[2].RemotePort==443&&l[2].LocalIp=="fe80::1"); 
  foreach(var x in l) x.Program="p.exe"; var again=Netstat.Parse(Netstat.Format(l)); 
  Ok("own output re-parses",again.Count==4&&again[1].Program=="p.exe"&&again[1].RemotePort==443,""+again.Count);
  var ips=IpTools.Extract(raw+"\ntcp 0 0 10.0.0.2:22 45.33.32.156:51515 ESTABLISHED 1/sshd\nversion 1.2.3.400 at 12:30:45 http://1.1.1.1/x, 8.8.8.8.");
  Ok("extract",string.Join(",",ips)=="192.168.1.5,8.8.8.8,fe80::1%12,2001:4860:4860::8888,10.0.0.2,45.33.32.156,1.1.1.1"||string.Join(",",ips)=="192.168.1.5,8.8.8.8,fe80::1,2001:4860:4860::8888,10.0.0.2,45.33.32.156,1.1.1.1",string.Join(",",ips));
  Ok("cidr",IpTools.InCidr("1.10.17.9","1.10.16.0/20")&&!IpTools.InCidr("1.10.32.1","1.10.16.0/20")&&IpTools.InCidr("2a06:e480::5","2a06:e480::/29"));
  Ok("local",IpTools.LocalMeaning("172.20.1.1")!=null&&IpTools.LocalMeaning("172.32.1.1")==null&&IpTools.LocalMeaning("8.8.8.8")==null);
  var r=new IpResult{Ip="8.8.8.8"}; Reputation.ReadRdap(r,Web.Json("{\"name\":\"GOGL\",\"entities\":[{\"roles\":[\"abuse\"],\"vcardArray\":[\"vcard\",[[\"fn\",{},\"text\",\"Abuse\"]]]},{\"roles\":[\"registrant\"],\"vcardArray\":[\"vcard\",[[\"version\",{},\"text\",\"4.0\"],[\"fn\",{},\"text\",\"Google LLC\"],[\"adr\",{\"label\":\"1600 Amphitheatre\\nMountain View\\nUnited States\"},\"text\",[\"\"]]]]}]}"));
  Ok("rdap",r.Owner=="Google LLC"&&r.Country=="United States",r.Owner+"/"+r.Country);
  var c=VirusTotal.Read(Web.At(Web.Json("{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":5,\"suspicious\":1,\"harmless\":2,\"undetected\":60,\"timeout\":3}}}}"),"data","attributes")); Ok("vt",c.Bad==5&&c.Total==68);
  var t=Scanner.ParseTasks("<?xml version=\"1.0\"?><Tasks>\n<!-- \\Vendor\\Up--date -->\n<Task version=\"1.2\"><RegistrationInfo><Description>Keeps &amp; updates</Description></RegistrationInfo><Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>\"C:\\V\\u.exe\"</Command><Arguments>/x &quot;y&quot;</Arguments></Exec></Actions></Task></Tasks>");
  Ok("tasks",t.Count==1&&t[0].FilePath==@"C:\V\u.exe"&&t[0].State=="Turned off"&&t[0].About=="Keeps & updates",t.Count+"");
  foreach(var f in a){ var s=Signature.Check(f); Console.WriteLine("SIG "+Path.GetFileName(f)+" -> "+s.Status+" | "+s.Signer+" | "+s.Issuer+" | 0x"+s.Code.ToString("X8")); }
  Console.WriteLine("Signature.Works = "+Signature.Works());
  var h=new FileHash{Path=a[0]}; Hashes.Fill(h,CancellationToken.None); Console.WriteLine("HASH "+h.Sha256+" "+h.Sha1+" "+h.Md5+" "+h.Error);
  try{ Settings.VtKey="k123"; Settings.Save(); Settings.VtKey=""; Settings.Load(); Ok("key round trip",Settings.VtKey=="k123"); Ok("key not in plain text",!File.ReadAllText(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),"CybertechInspector","settings.txt")).Contains("k123")); Settings.VtKey=""; Settings.Save(); }catch(Exception e){Console.WriteLine("settings: "+e.Message);}
  var res=Scanner.Run(true,true,true,true,s=>{},(i,n)=>{},CancellationToken.None); foreach(var i in res.Items.Take(4)) Console.WriteLine("  "+i.Kind+" "+i.Title+" | "+i.FilePath+" | "+i.Verdict+" | "+i.State); Console.WriteLine("unreadable="+res.Unreadable+" SCAN items="+res.Items.Count+" "+string.Join(",",res.Items.GroupBy(i=>i.Kind).Select(g=>g.Key+":"+g.Count()))+" problems="+string.Join("; ",res.Problems)); File.WriteAllText(@"Z:\tmp\report.txt",Explain.Report(res));
  Console.WriteLine(bad+" failed"); } } }
