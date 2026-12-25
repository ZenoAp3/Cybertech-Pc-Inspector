using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Cybertech
{
    class PageBase : Panel
    {
        protected MainForm Main; protected int P { get { return Ui.S(20); } } protected int G { get { return Ui.S(10); } }
        protected PageBase(MainForm m) { Main = m; BackColor = Ui.Page; DoubleBuffered = true; ResizeRedraw = true; }
        protected T Put<T>(T c) where T : Control { Controls.Add(c); return c; }
        protected Label Lab(string t, Font f, Color c) { return Put(new Label { Text = t, Font = f, ForeColor = c, AutoSize = false, UseMnemonic = false, BackColor = Color.Transparent }); }
        protected void Post(Action a) { if (IsHandleCreated && !IsDisposed) try { BeginInvoke(a); } catch (InvalidOperationException) { } }
        /// <summary>Lays controls left to right and returns the next free x.</summary>
        protected int Flow(int x, int y, params Control[] cs) { foreach (var c in cs) { if (!c.Visible) continue; var b = c as Btn; if (b != null) b.Width = b.Fit; c.SetBounds(x, y, c.Width, c.Height); x += c.Width + Ui.S(8); } return x; }
        public virtual void Shown() { }
    }

    // ------------------------------------------------------------------ System Scan
    class ScanPage : PageBase
    {
        readonly Btn start, admin, trust, folder, sha, open, reports; readonly Check svc, run, startup, tasks; readonly CensusStrip strip; readonly Ledger list; readonly ViewPane view; readonly Label status, saved; readonly Btn[] filters;
        ScanResult result; CancellationTokenSource stop; int filter = -1;
        public ScanPage(MainForm m) : base(m)
        {
            start = Put(new Btn("Start scan", true, delegate { Toggle(); }));
            svc = Put(new Check("Services", true)); run = Put(new Check("Running programs", true)); startup = Put(new Check("Startup programs", true)); tasks = Put(new Check("Scheduled tasks", true));
            admin = Put(new Btn("Restart as administrator", false, delegate { Main.Elevate(); })); admin.Visible = !Sys.IsAdmin;
            strip = Put(new CensusStrip { Empty = "Each thing the scan checks becomes one bar here. Tall bars need your attention." });
            status = Lab("", Ui.Body, Ui.Soft);
            filters = new Btn[5]; for (int i = 0; i < 5; i++) { int k = i - 1; filters[i] = Put(new Btn("", false, delegate { filter = k; Fill(); })); }
            list = Put(new Ledger(new[] { "Name", "Publisher", "Type" }, new[] { 5f, 4f, 1.7f }) { Empty = "Nothing scanned yet. Choose Start scan to check what's on this PC. The scan only looks. It never changes or deletes anything." });
            view = Put(new ViewPane { Text = "# Details\nPick anything in the list to read what it is, what it's doing and whether to worry." });
            trust = Put(new Btn("Trust publisher", false, delegate { Trust(); })); folder = Put(new Btn("Show file", false, delegate { var i = Cur; if (i != null) Sys.ShowInFolder(i.FilePath); })); sha = Put(new Btn("Send to SHA Lookup", false, delegate { var i = Cur; if (i != null) Main.SendToSha(new[] { i.FilePath }); }));
            saved = Lab("", Ui.Small, Ui.Soft); open = Put(new Btn("Open report", false, delegate { if (result != null && result.ReportPath != null) Sys.Open(result.ReportPath); })); reports = Put(new Btn("Report folder", false, delegate { Directory.CreateDirectory(Sys.ReportFolder); Sys.Open(Sys.ReportFolder); }));
            list.Selected += o => ShowItem((ScanItem)o); strip.Picked += o => { filter = -1; Fill(); list.Pick(o); };
            Fill();
        }
        ScanItem Cur { get { return list.Current as ScanItem; } }
        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e); if (reports == null || Width < 50) return; int w = Width - 2 * P, y = P;
            int x = Flow(P, y, start) + Ui.S(8); foreach (var c in new[] { svc, run, startup, tasks }) { c.Location = new Point(x, y + (start.Height - c.Height) / 2); x += c.Width + Ui.S(14); }
            admin.Width = admin.Fit; admin.Location = new Point(Width - P - admin.Width, y); y += start.Height + G;
            strip.SetBounds(P, y, w, Ui.S(76)); y += strip.Height + Ui.S(6); status.SetBounds(P, y, w, Ui.S(22)); y += status.Height + Ui.S(4);
            Flow(P, y, filters); y += filters[0].Height + G;
            int foot = Ui.S(34) + G, h = Height - y - P - foot, lw = (int)(w * .56); list.SetBounds(P, y, lw, h); view.SetBounds(P + lw + G, y, w - lw - G, h); y += h + G;
            Flow(P + lw + G, y, sha, folder, trust); int rx = Flow(P, y, open, reports); saved.SetBounds(rx, y, Math.Max(10, lw - rx + P), Ui.S(34)); saved.TextAlign = ContentAlignment.MiddleLeft; saved.AutoEllipsis = true;
        }
        void Toggle()
        {
            if (stop != null) { stop.Cancel(); start.Enabled = false; status.Text = "Stopping"; return; }
            if (!svc.Checked && !run.Checked && !startup.Checked && !tasks.Checked) { status.Text = "Tick at least one thing to scan."; return; }
            stop = new CancellationTokenSource(); start.Text = "Stop"; result = null; filter = -1; strip.Reset(0); list.Set(new Row[0]); Fill(); bool a = svc.Checked, b = startup.Checked, c = run.Checked, d = tasks.Checked; var tok = stop.Token; int n = 0;
            Task.Factory.StartNew(() =>
            {
                var r = Scanner.Run(a, b, c, d, s => Post(() => status.Text = s), (it, total) => { Interlocked.Increment(ref n); Post(() => { strip.Add((int)it.Verdict, it.Title + ": " + Labels.Of(it.Verdict), it, total); status.Text = "Checked " + n + " of " + total + ": " + it.Title; }); }, tok);
                try { r.ReportPath = Sys.SaveReport("scan", Explain.Report(r)); } catch (Exception ex) { r.Problems.Add("The report couldn't be saved: " + ex.Message); }
                return r;
            }, TaskCreationOptions.LongRunning).ContinueWith(t => Post(() =>
            {
                stop = null; start.Text = "Scan again"; start.Enabled = true;
                if (t.IsFaulted) { status.Text = "The scan couldn't finish: " + t.Exception.GetBaseException().Message; return; }
                Present(t.Result);
            }));
        }
        public void Present(ScanResult r)
        {
            result = r; strip.Reset(0); foreach (var i in r.Items) strip.Add((int)i.Verdict, i.Title + ": " + Labels.Of(i.Verdict), i, r.Items.Count);
            int bad = r.Count(Verdict.Suspicious), look = r.Count(Verdict.Review);
            string s = !r.SignaturesWork ? "Signature checks failed on this PC, so don't rely on these results." : (r.Cancelled ? "Stopped early. " : "") + (bad > 0 ? bad + (bad == 1 ? " suspicious item" : " suspicious items") + " found. Start with those." : look > 0 ? "Nothing suspicious. " + look + (look == 1 ? " item needs" : " items need") + " a look." : "Nothing stood out. Everything has a valid signature.");
            if (r.Unreadable > 0) s += " " + r.Unreadable + " running programs couldn't be read" + (r.Admin ? "." : " without administrator access.");
            if (r.Problems.Count > 0) s += " " + r.Problems[0];
            status.Text = s; status.ForeColor = bad > 0 || !r.SignaturesWork ? Ui.Level[3] : Ui.Ink;
            saved.Text = r.ReportPath == null ? "" : "Saved to " + r.ReportPath; Fill(); list.PickFirst();
        }
        void Fill()
        {
            var items = result == null ? new List<ScanItem>() : result.Items; string[] n = { "All", "Trusted", "Unfamiliar", "Needs a look", "Suspicious" };
            for (int i = 0; i < 5; i++) { filters[i].Text = n[i] + (result == null ? "" : "  " + (i == 0 ? items.Count : items.Count(x => (int)x.Verdict == i - 1))); filters[i].Primary = filter == i - 1; filters[i].Enabled = result != null; }
            list.Set(items.Where(x => filter < 0 || (int)x.Verdict == filter).Select(x => new Row { Level = (int)x.Verdict, Label = Labels.Of(x.Verdict), Tag = x, Cells = new[] { x.Title, x.Publisher, x.Kind } }));
            open.Enabled = result != null && result.ReportPath != null; ShowItem(Cur); PerformLayout();
        }
        void ShowItem(ScanItem i)
        {
            bool file = i != null && i.Sig != null && i.Sig.Status != SigStatus.Missing; sha.Enabled = folder.Enabled = file; trust.Enabled = i != null && i.Verdict == Verdict.Unfamiliar;
            view.Text = i != null ? Explain.Item(i) : "# Details\nPick anything in the list to read what it is, what it's doing and whether to worry.";
        }
        void Trust()
        {
            var i = Cur; if (i == null) return;
            if (MessageBox.Show(Main, "Trust everything signed by \"" + i.Sig.Signer + "\" from now on? You can undo this in Settings.", "Trust publisher", MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return;
            Settings.Trusted.Add(i.Sig.Signer); Settings.Save(); foreach (var x in result.Items) Rules.Judge(x); Present(result); list.Pick(i);
        }
    }

    // ------------------------------------------------------------------ Network
    class NetPage : PageBase
    {
        readonly Btn run, copy, use, check, clear; readonly Box output, paste; readonly Ledger list; readonly CopyPane view; readonly Label h1, h2, h3, st1, st2; CancellationTokenSource stop; List<IpResult> results = new List<IpResult>(); List<NetLine> lastLines = new List<NetLine>();
        public NetPage(MainForm m) : base(m)
        {
            h1 = Lab("1. See what's connected", Ui.Head, Ui.Ink); run = Put(new Btn("Run netstat", true, delegate { Run(); })); copy = Put(new Btn("Copy all", false, delegate { if (output.T.TextLength > 0) Clipboard.SetText(output.T.Text); })); use = Put(new Btn("Check these addresses", false, delegate { paste.T.Text = output.T.Text; Go(); })); st1 = Lab("", Ui.Small, Ui.Soft);
            output = Put(new Box(true, false)); output.T.AccessibleName = "Netstat output, read only";
            h2 = Lab("2. Or paste addresses, logs or netstat output here", Ui.Head, Ui.Ink); paste = Put(new Box(false, false)); paste.T.AccessibleName = "Paste addresses here"; check = Put(new Btn("Check addresses", true, delegate { if (stop != null) { stop.Cancel(); check.Enabled = false; } else Go(); })); clear = Put(new Btn("Clear", false, delegate { paste.T.Clear(); })); st2 = Lab("", Ui.Small, Ui.Soft);
            h3 = Lab("3. Read the results", Ui.Head, Ui.Ink); list = Put(new Ledger(new[] { "Address", "Owner", "Registered in" }, new[] { 3.4f, 3.6f, 2.4f }) { Empty = "Addresses you check are listed here, with any threat list that names them." }); list.Selected += o => view.Show(Reputation.Describe((IpResult)o));
            view = Put(new CopyPane()); view.Show("# Address details\nPick an address to see who owns it, where it's registered, and which program on this PC is using it."); copy.Enabled = use.Enabled = false;
        }
        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e); if (view == null || Width < 50) return; int w = Width - 2 * P, lw = (int)(w * .54), y = P, rx = P + lw + Ui.S(16), rw = w - lw - Ui.S(16), hh = Ui.S(26), bh = Ui.S(34);
            int body = Height - 2 * P - 2 * hh - 2 * bh - 3 * G - Ui.S(10); int oh = (int)(body * .6), ph = body - oh;
            h1.SetBounds(P, y, lw, hh); y += hh; output.SetBounds(P, y, lw, oh); y += oh + G; int x = Flow(P, y, run, use, copy); st1.SetBounds(x, y, Math.Max(10, P + lw - x), bh); st1.TextAlign = ContentAlignment.MiddleLeft; y += bh + G + Ui.S(10);
            h2.SetBounds(P, y, lw, hh); y += hh; paste.SetBounds(P, y, lw, ph); y += ph + G; x = Flow(P, y, check, clear); st2.SetBounds(x, y, Math.Max(10, P + lw - x), bh); st2.TextAlign = ContentAlignment.MiddleLeft;
            int rh = Height - 2 * P - hh - G; h3.SetBounds(rx, P, rw, hh); list.SetBounds(rx, P + hh, rw, rh / 2 - Ui.S(20)); view.SetBounds(rx, list.Bottom + G, rw, Height - P - list.Bottom - G);
        }
        void Run()
        {
            run.Enabled = false; st1.Text = "Running";
            Task.Factory.StartNew(() => { var l = Netstat.Parse(Netstat.Run()); Netstat.NamePrograms(l); return l; }).ContinueWith(t => Post(() =>
            {
                run.Enabled = true; if (t.IsFaulted) { st1.Text = "Netstat couldn't run: " + t.Exception.GetBaseException().Message; return; } Present(t.Result);
            }));
        }
        public void Present(List<NetLine> l) { lastLines = l; output.T.Text = Netstat.Format(l); st1.Text = l.Count + " entries, " + l.Count(x => x.IsRemote) + " connected out"; copy.Enabled = use.Enabled = l.Count > 0; }
        void Go()
        {
            var text = paste.T.Text; var ips = IpTools.Extract(text); if (ips.Count == 0) { st2.Text = "No IP addresses found in that text."; return; }
            var lines = Netstat.Parse(text);
            if (lines.Count > 0) foreach (var n in lines) { var k = lastLines.FirstOrDefault(z => z.Pid == n.Pid && z.RemoteIp == n.RemoteIp); if (k != null) n.Program = k.Program; } else lines = lastLines;
            stop = new CancellationTokenSource(); var tok = stop.Token; check.Text = "Stop"; use.Enabled = false; results.Clear(); list.Set(new Row[0]);
            Task.Factory.StartNew(() =>
            {
                if (Settings.Online) Reputation.LoadFeeds(s => Post(() => st2.Text = s));
                int i = 0;
                foreach (var ip in ips.OrderBy(q => IpTools.LocalMeaning(q) == null ? 0 : 1)) { if (tok.IsCancellationRequested) break; int n = ++i; Post(() => st2.Text = "Checking " + n + " of " + ips.Count + (VirusTotal.HasKey ? " (VirusTotal allows 4 a minute)" : "")); var r = Reputation.Check(ip, tok); r.Uses = Reputation.UsesOf(ip, lines); Post(() => { results.Add(r); Fill(); }); }
            }, TaskCreationOptions.LongRunning).ContinueWith(t => Post(() =>
            {
                stop = null; check.Enabled = true; check.Text = "Check addresses"; use.Enabled = lastLines.Count > 0; bool cut = tok.IsCancellationRequested;
                if (t.IsFaulted && !cut) st2.Text = "The check stopped: " + t.Exception.GetBaseException().Message; else Done(cut);
            }));
        }
        void Done(bool cut)
        {
            int bad = results.Count(r => r.Verdict == IpVerdict.Malicious), un = results.Count(r => r.Verdict == IpVerdict.Unknown); st2.Text = (cut ? "Stopped. " : "") + results.Count + " checked, " + bad + " malicious" + (un > 0 ? ", " + un + " couldn't be checked" : ""); if (list.Current == null) list.PickFirst();
        }
        public void PresentIps(string pasted, List<IpResult> r) { paste.T.Text = pasted; results = r; Fill(); Done(false); }
        void Fill() { list.Set(results.OrderByDescending(r => r.Verdict).Select(r => new Row { Level = Reputation.Level(r.Verdict), Label = r.Label, Tag = r, Cells = new[] { r.Ip, r.Owner ?? (r.Verdict == IpVerdict.Local ? "Local" : "Not found"), r.Country ?? "" } })); }
    }

    // ------------------------------------------------------------------ SHA Lookup
    class ShaPage : PageBase
    {
        readonly Panel drop; readonly Btn files, folder, look, copy, page, upload, clear; readonly Ledger list; readonly CopyPane view; readonly Label status; List<FileHash> items = new List<FileHash>(); CancellationTokenSource stop;
        public ShaPage(MainForm m) : base(m)
        {
            drop = Put(new Panel { BackColor = Ui.Panel }); drop.Paint += (s, e) =>
            {
                using (var p = new Pen(Ui.Accent, Ui.S(2))) { p.DashPattern = new[] { 5f, 4f }; e.Graphics.DrawRectangle(p, Ui.S(8), Ui.S(8), drop.Width - Ui.S(17), drop.Height - Ui.S(17)); }
                Ui.Text(e.Graphics, "Drop files or a folder here", Ui.Title, new Rectangle(Ui.S(28), Ui.S(20), drop.Width, Ui.S(32)), Ui.Ink, Ui.Line);
                Ui.Text(e.Graphics, "Files are read on this PC. Nothing is uploaded unless you choose Upload file.", Ui.Body, new Rectangle(Ui.S(28), Ui.S(52), drop.Width, Ui.S(24)), Ui.Soft, Ui.Line);
            };
            files = new Btn("Choose files", false, delegate { using (var d = new OpenFileDialog { Multiselect = true, Title = "Choose files to check", DereferenceLinks = false }) if (d.ShowDialog(Main) == DialogResult.OK) Add(d.FileNames); });
            folder = new Btn("Choose folder", false, delegate { using (var d = new FolderBrowserDialog { Description = "Choose a folder to check", ShowNewFolderButton = false }) if (d.ShowDialog(Main) == DialogResult.OK) Add(new[] { d.SelectedPath }); }); drop.Controls.Add(files); drop.Controls.Add(folder);
            list = Put(new Ledger(new[] { "File", "SHA-256" }, new[] { 4f, 5f }) { Empty = "Every file has a unique fingerprint called a SHA-256. VirusTotal uses it to tell you if security vendors already know the file." }); list.Selected += o => { Show((FileHash)o); };
            view = Put(new CopyPane()); look = Put(new Btn("Look up on VirusTotal", true, delegate { Look(); })); copy = Put(new Btn("Copy SHA-256", false, delegate { if (Cur != null && Cur.Sha256 != null) { Clipboard.SetText(Cur.Sha256); status.Text = "Copied."; } })); page = Put(new Btn("Open VirusTotal page", false, delegate { if (Cur != null && Cur.Sha256 != null) Sys.Open(VirusTotal.FileUrl(Cur.Sha256)); }));
            upload = Put(new Btn("Upload file", false, delegate { Upload(); })); clear = Put(new Btn("Clear list", false, delegate { if (stop != null) stop.Cancel(); items = new List<FileHash>(); Fill(); Show(null); status.Text = ""; })); status = Lab("", Ui.Body, Ui.Soft); Show(null);
        }
        FileHash Cur { get { return list.Current as FileHash; } }
        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e); if (status == null || Width < 50) return; int w = Width - 2 * P, y = P, lw = (int)(w * .54); drop.SetBounds(P, y, w, Ui.S(98)); folder.Width = folder.Fit; files.Width = files.Fit; folder.Location = new Point(w - folder.Width - Ui.S(28), Ui.S(32)); files.Location = new Point(folder.Left - files.Width - Ui.S(8), Ui.S(32)); drop.Invalidate();
            y += drop.Height + G; status.SetBounds(P, y, w, Ui.S(24)); y += Ui.S(26); int h = Height - y - P - Ui.S(34) - G; list.SetBounds(P, y, lw, h); view.SetBounds(P + lw + G, y, w - lw - G, h); y += h + G; Flow(P + lw + G, y, look, copy); Flow(P, y, clear, upload, page);
        }
        void Show(FileHash f) { view.Show(f == null ? "# File details\nDrop a file, then pick it here to see its fingerprint, its signature and what VirusTotal knows." : Hashes.Describe(f)); bool ok = f != null && f.Sha256 != null; copy.Enabled = page.Enabled = ok; look.Enabled = ok && !busy; upload.Enabled = ok && !busy; clear.Enabled = items.Count > 0; look.Text = "Look up on VirusTotal"; PerformLayout(); }
        bool busy;
        public override void Shown() { Show(Cur); }
        void Fill() { list.Set(items.Select(f => new Row { Level = f.Level, Label = f.Result, Tag = f, Cells = new[] { f.Name, f.Sha256 ?? (f.Error != null ? "" : "Reading") } })); }
        public void Present(List<FileHash> l, string s) { items = l; Fill(); status.Text = s; list.PickFirst(); }
        public void Add(string[] paths)
        {
            if (stop != null) { status.Text = "Still reading the last batch. Wait a moment, then drop these again."; return; }
            stop = new CancellationTokenSource(); var tok = stop.Token; var target = items; status.Text = "Finding files"; FileHash first = null;
            Task.Factory.StartNew(() =>
            {
                bool cap; var fs = Hashes.Expand(paths, out cap).Where(p => !target.Any(i => i.Path.Equals(p, StringComparison.OrdinalIgnoreCase))).ToList(); int n = 0;
                foreach (var p in fs)
                {
                    if (tok.IsCancellationRequested) return ""; var f = new FileHash { Path = p }; Hashes.Fill(f, tok); n++; int k = n;
                    Post(() => { if (tok.IsCancellationRequested) return; target.Add(f); if (first == null) first = f; if (k % 20 == 0 || k == fs.Count || k < 5) Fill(); status.Text = "Read " + k + " of " + fs.Count; });
                }
                return fs.Count == 0 ? "No new files there." : fs.Count + (fs.Count == 1 ? " file" : " files") + " read." + (cap ? " Stopped at the limit of " + Hashes.MaxFiles + " files. Drop smaller folders to check the rest." : "");
            }, TaskCreationOptions.LongRunning).ContinueWith(t => Post(() => { bool cut = tok.IsCancellationRequested; stop = null; if (cut) return; status.Text = t.IsFaulted ? "Couldn't read that: " + t.Exception.GetBaseException().Message : t.Result; Fill(); if (first != null) list.Pick(first); }));
        }
        void Look()
        {
            var f = Cur; if (f == null) return; if (!VirusTotal.HasKey || !Settings.Online) { Sys.Open(VirusTotal.FileUrl(f.Sha256)); status.Text = "Opened in your browser. Add a VirusTotal key in Settings to see results here."; return; }
            Work("Asking VirusTotal", f, () => { f.Vt = VirusTotal.Lookup("files", f.Sha256, CancellationToken.None); }, "Done.");
        }
        void Work(string doing, FileHash f, Action a, string done)
        {
            busy = true; Show(Cur); status.Text = doing;
            Task.Factory.StartNew(a, TaskCreationOptions.LongRunning).ContinueWith(t => Post(() => { busy = false; if (t.IsFaulted) { var e = t.Exception.GetBaseException(); var w = e as System.Net.WebException; status.Text = "That didn't work: " + (w != null ? Web.Why(w) : e.Message) + "."; } else status.Text = done; Fill(); Show(Cur); }));
        }
        void Upload()
        {
            var f = Cur; if (f == null) return;
            if (MessageBox.Show(Main, "Uploading sends the whole file \"" + f.Name + "\" to VirusTotal, where security companies can keep and download a copy. It can't be taken back.\n\nDon't upload anything private, such as documents or photos.\n\nUpload it?", "Upload to VirusTotal", MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.OK) return;
            if (!VirusTotal.HasKey || !Settings.Online || f.Size > VirusTotal.MaxUpload) { Sys.Open(VirusTotal.UploadUrl); Sys.ShowInFolder(f.Path); status.Text = "Opened VirusTotal and the file's folder. Drag the file onto the page to upload it."; return; }
            Work("Uploading " + f.Name, f, () => { VirusTotal.Upload(f.Path, CancellationToken.None); f.VtNote = "Uploaded. VirusTotal needs a few minutes to scan it, then choose Look up on VirusTotal."; f.Vt = null; }, "Uploaded. Check again in a few minutes.");
        }
    }

    // ------------------------------------------------------------------ Settings
    class SettingsPage : PageBase
    {
        readonly Check online; readonly TextBox vt, abuse; readonly ListBox trusted; readonly Btn save, remove, getVt, getAbuse; readonly Label a, b, c, d, e1, note, note2, said, about;
        public SettingsPage(MainForm m) : base(m)
        {
            a = Lab("Online lookups", Ui.Head, Ui.Ink); online = Put(new Check("Check IP addresses and files with online services", Settings.Online)); note = Lab("When this is on, only the addresses and SHA-256 fingerprints you choose to check are sent. The system scan never sends anything.", Ui.Body, Ui.Soft);
            b = Lab("VirusTotal key (optional)", Ui.Head, Ui.Ink); vt = Put(new TextBox { Text = Settings.VtKey, UseSystemPasswordChar = true, Font = Ui.Body, BorderStyle = BorderStyle.FixedSingle, AccessibleName = "VirusTotal key" }); getVt = Put(new Btn("Get a key", false, delegate { Sys.Open("https://www.virustotal.com/gui/my-apikey"); }));
            c = Lab("AbuseIPDB key (optional)", Ui.Head, Ui.Ink); abuse = Put(new TextBox { Text = Settings.AbuseKey, UseSystemPasswordChar = true, Font = Ui.Body, BorderStyle = BorderStyle.FixedSingle, AccessibleName = "AbuseIPDB key" }); getAbuse = Put(new Btn("Get a key", false, delegate { Sys.Open("https://www.abuseipdb.com/account/api"); }));
            note2 = Lab("Keys are encrypted for your Windows account. A free VirusTotal key is for personal use only. Business use needs VirusTotal's paid plan.", Ui.Body, Ui.Soft); save = Put(new Btn("Save", true, delegate { Settings.Online = online.Checked; Settings.VtKey = vt.Text.Trim(); Settings.AbuseKey = abuse.Text.Trim(); try { Settings.Save(); said.Text = "Saved."; } catch (Exception ex) { said.Text = "Couldn't save: " + ex.Message; } })); said = Lab("", Ui.Body, Ui.Soft);
            d = Lab("Publishers you trust", Ui.Head, Ui.Ink); trusted = Put(new ListBox { Font = Ui.Body, BorderStyle = BorderStyle.FixedSingle, IntegralHeight = false }); remove = Put(new Btn("Stop trusting", false, delegate { var s = trusted.SelectedItem as string; if (s != null) { Settings.Trusted.Remove(s); Settings.Save(); Shown(); } }));
            e1 = Lab("About", Ui.Head, Ui.Ink); about = Lab("", Ui.Body, Ui.Soft);
        }
        public override void Shown()
        {
            trusted.Items.Clear(); foreach (var t in Settings.Trusted) trusted.Items.Add(t);
            about.Text = Brand.Company + " " + Brand.Product + " " + Brand.Version + (Brand.Website.Length > 0 ? "\n" + Brand.Website : "") + "\n\nThis tool finds what stands out. It doesn't remove malware and doesn't replace antivirus software.\n\nThreat data: The Spamhaus Project (DROP), abuse.ch (Feodo Tracker), the Tor Project, and the internet registries through rdap.org. " + Reputation.DropCredit; PerformLayout();
        }
        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e); if (about == null || Width < 50) return; int col = (Width - 2 * P - Ui.S(40)) / 2, y = P + Ui.S(4), hh = Ui.S(28), field = col - Ui.S(120); Func<Label, int, int> fit = (l, w) => Ui.Measure(l.Text, l.Font, w - Ui.S(8)).Height + Ui.S(8);
            a.SetBounds(P, y, col, hh); y += hh; online.Location = new Point(P, y); y += Ui.S(30); int h = fit(note, col); note.SetBounds(P, y, col, h); y += h + Ui.S(18);
            b.SetBounds(P, y, col, hh); y += hh; vt.SetBounds(P, y + Ui.S(4), field, vt.Height); getVt.Location = new Point(P + field + Ui.S(8), y); y += Ui.S(48); c.SetBounds(P, y, col, hh); y += hh; abuse.SetBounds(P, y + Ui.S(4), field, abuse.Height); getAbuse.Location = new Point(P + field + Ui.S(8), y); y += Ui.S(46);
            h = fit(note2, col); note2.SetBounds(P, y, col, h); y += h + Ui.S(8); save.Location = new Point(P, y); said.SetBounds(P + save.Width + Ui.S(12), y, col - save.Width - Ui.S(12), Ui.S(34)); said.TextAlign = ContentAlignment.MiddleLeft;
            int x = P + col + Ui.S(40); y = P + Ui.S(4); d.SetBounds(x, y, col, hh); y += hh; trusted.SetBounds(x, y, col, Ui.S(150)); y += Ui.S(150) + G; remove.Location = new Point(x, y); y += Ui.S(34) + Ui.S(24); e1.SetBounds(x, y, col, hh); y += hh; about.SetBounds(x, y, col, fit(about, col));
        }
    }
}
