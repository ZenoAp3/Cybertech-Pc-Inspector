using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Reflection;
using System.Windows.Forms;

namespace Cybertech
{
    class Shot
    {
        public string Chapter, Image, Say; public RectangleF Focus; public double Seconds;
        public Shot(string ch, string img, float x, float y, float w, float h, string say) { Chapter = ch; Image = img; Focus = new RectangleF(x, y, w, h); Say = say; Seconds = 1.6 + say.Split(' ').Length / 2.5; }
    }

    /// <summary>The Windows voice, reached late-bound so the app still runs where speech isn't installed.</summary>
    class Voice
    {
        object v;
        public void Say(string s) { Call(s, 1 | 2); } public void Hush() { if (v != null) Call("", 1 | 2); }
        void Call(string s, int flags)
        {
            try { if (v == null) { var t = Type.GetTypeFromProgID("SAPI.SpVoice"); if (t == null) return; v = Activator.CreateInstance(t); } v.GetType().InvokeMember("Speak", BindingFlags.InvokeMethod, null, v, new object[] { s, flags }); }
            catch (Exception ex) { System.Diagnostics.Debug.WriteLine(ex); }
        }
    }

    /// <summary>Plays the walkthrough: real screens of this app, zooming to each part as it's explained.</summary>
    class Player : Control
    {
        readonly List<Shot> shots; readonly double total; readonly Dictionary<string, Image> img = new Dictionary<string, Image>(); readonly Timer tick = new Timer { Interval = 33 }; readonly Voice voice = new Voice();
        double t; DateTime last; int spoken = -1; public bool Playing { get; private set; } public event Action Changed;
        public Player(List<Shot> s)
        {
            shots = s; total = s.Sum(x => x.Seconds); SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true); BackColor = Ui.Band; AccessibleName = "Video walkthrough";
            tick.Tick += delegate { var now = DateTime.UtcNow; t += Math.Min(.2, (now - last).TotalSeconds); last = now; if (t >= total) { t = total - .001; Pause(); } Speak(); Invalidate(); if (Changed != null) Changed(); };
        }
        public List<string> Chapters { get { return shots.Select(s => s.Chapter).Distinct().ToList(); } }
        public string Chapter { get { return shots[Index].Chapter; } }
        public int Index { get { double a = 0; for (int i = 0; i < shots.Count; i++) { a += shots[i].Seconds; if (t < a) return i; } return shots.Count - 1; } }
        double StartOf(int i) { return shots.Take(i).Sum(s => s.Seconds); }
        public void Play() { if (t >= total - .01) t = 0; Playing = true; last = DateTime.UtcNow; spoken = -1; tick.Start(); if (Changed != null) Changed(); }
        public void Pause() { Playing = false; tick.Stop(); voice.Hush(); Invalidate(); if (Changed != null) Changed(); }
        public void Seek(double s) { t = Math.Max(0, Math.Min(total - .001, s)); spoken = -1; Speak(); Invalidate(); if (Changed != null) Changed(); }
        public void Go(string ch) { Seek(StartOf(shots.FindIndex(s => s.Chapter == ch))); }
        public void VoiceChanged() { spoken = -1; if (!Settings.Voice) voice.Hush(); }
        void Speak() { int i = Index; if (Playing && Settings.Voice && i != spoken) { spoken = i; voice.Say(shots[i].Say); } }
        Image Pic(string n)
        {
            Image i; if (img.TryGetValue(n, out i)) return i; var s = Assembly.GetExecutingAssembly().GetManifestResourceStream(n + ".png"); i = s == null ? null : Image.FromStream(s); img[n] = i; return i;
        }
        int BarY { get { return Height - Ui.S(20); } } int CapH { get { return Ui.S(74); } }
        protected override void OnMouseDown(MouseEventArgs e) { if (e.Y > BarY - Ui.S(8)) Seek(total * (e.X - Ui.S(16)) / Math.Max(1.0, Width - Ui.S(32))); else if (Playing) Pause(); else Play(); base.OnMouseDown(e); }
        static float Ease(double x) { x = Math.Max(0, Math.Min(1, x)); return (float)(x * x * (3 - 2 * x)); }
        // The part of the picture on show: the focus area with room around it, kept to the screen's shape.
        static RectangleF View(Shot s, float ratio)
        {
            var f = s.Focus; float pad = .06f, w = Math.Min(1, f.Width + pad * 2), h = Math.Min(1, f.Height + pad * 2); float side = Math.Max(.55f, Math.Max(w, h)); side = Math.Min(1, side);
            return new RectangleF(Math.Max(0, Math.Min(1 - side, f.X + f.Width / 2 - side / 2)), Math.Max(0, Math.Min(1 - side, f.Y + f.Height / 2 - side / 2)), side, side);
        }
        static RectangleF Mix(RectangleF a, RectangleF b, float k) { return new RectangleF(a.X + (b.X - a.X) * k, a.Y + (b.Y - a.Y) * k, a.Width + (b.Width - a.Width) * k, a.Height + (b.Height - a.Height) * k); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; g.Clear(Ui.Band); int i = Index; var s = shots[i]; double into = t - StartOf(i); var area = new Rectangle(0, 0, Width, Height - CapH - Ui.S(26)); var pic = Pic(s.Image);
            if (pic != null && area.Height > 20)
            {
                float ratio = pic.Width / (float)pic.Height; int w = area.Width, h = (int)(w / ratio); if (h > area.Height) { h = area.Height; w = (int)(h * ratio); } var dst = new Rectangle((area.Width - w) / 2, (area.Height - h) / 2, w, h);
                var to = View(s, ratio); var from = i > 0 && shots[i - 1].Image == s.Image ? View(shots[i - 1], ratio) : new RectangleF(0, 0, 1, 1); var v = Mix(from, to, Ease(into / .9));
                g.InterpolationMode = Playing && into < .9 ? InterpolationMode.Bilinear : InterpolationMode.HighQualityBicubic; g.PixelOffsetMode = PixelOffsetMode.Half;
                g.DrawImage(pic, dst, v.X * pic.Width, v.Y * pic.Height, v.Width * pic.Width, v.Height * pic.Height, GraphicsUnit.Pixel);
                float k = Ease((into - .6) / .5);
                if (s.Focus.Width < 1 && k > 0)
                {
                    var f = new RectangleF(dst.X + (s.Focus.X - v.X) / v.Width * dst.Width, dst.Y + (s.Focus.Y - v.Y) / v.Height * dst.Height, s.Focus.Width / v.Width * dst.Width, s.Focus.Height / v.Height * dst.Height); f.Intersect(dst);
                    using (var b = new SolidBrush(Color.FromArgb((int)(110 * k), Ui.Band))) using (var rg = new Region(dst)) { rg.Exclude(f); g.FillRegion(b, rg); }
                    using (var p = new Pen(Color.FromArgb((int)(255 * k), 0xF0, 0xA0, 0x3C), Ui.S(3))) g.DrawRectangle(p, f.X, f.Y, f.Width - 1, f.Height - 1);
                }
                if (!Playing && t < .01)
                {
                    using (var b = new SolidBrush(Color.FromArgb(120, Ui.Band))) g.FillRectangle(b, dst); int c = Ui.S(38), cx = dst.X + dst.Width / 2, cy = dst.Y + dst.Height / 2; g.SmoothingMode = SmoothingMode.AntiAlias;
                    using (var b = new SolidBrush(Color.FromArgb(0xF0, 0xA0, 0x3C))) g.FillPolygon(b, new[] { new Point(cx - c / 2, cy - c * 2 / 3), new Point(cx + c * 3 / 4, cy), new Point(cx - c / 2, cy + c * 2 / 3) }); g.SmoothingMode = SmoothingMode.Default;
                }
            }
            Ui.Text(g, s.Say, Ui.Head, new Rectangle(Ui.S(16), area.Bottom + Ui.S(8), Width - Ui.S(32), CapH), Color.White, TextFormatFlags.WordBreak);
            int bx = Ui.S(16), bw = Width - Ui.S(32); double at = 0;
            foreach (var ch in Chapters)
            {
                double d = shots.Where(x => x.Chapter == ch).Sum(x => x.Seconds); int x0 = bx + (int)(bw * at / total), x1 = bx + (int)(bw * (at + d) / total) - Ui.S(3); double done = Math.Max(0, Math.Min(1, (t - at) / d));
                using (var b = new SolidBrush(Color.FromArgb(0x3A, 0x57, 0x63))) g.FillRectangle(b, x0, BarY, x1 - x0, Ui.S(6)); using (var b = new SolidBrush(Color.FromArgb(0xF0, 0xA0, 0x3C))) g.FillRectangle(b, x0, BarY, (int)((x1 - x0) * done), Ui.S(6)); at += d;
            }
        }
    }

    class HowPage : PageBase
    {
        readonly Player player; readonly Btn play, video, start; readonly Check voice; readonly List<Btn> chapters = new List<Btn>(); readonly CopyPane guide; readonly Label title, intro;
        public HowPage(MainForm m) : base(m)
        {
            title = Lab("Welcome. Let's find out what's running on your PC.", Ui.Title, Ui.Ink); intro = Lab("Watch the walkthrough, or read the guide beside it. When you're ready, start with a system scan.", Ui.Body, Ui.Soft); start = Put(new Btn("Go to System Scan", true, delegate { Main.Go(1); }));
            player = Put(new Player(GuideText.Shots)); play = Put(new Btn("Play walkthrough", true, delegate { if (player.Playing) player.Pause(); else player.Play(); })); voice = Put(new Check("Read aloud", Settings.Voice)); voice.CheckedChanged += delegate { Settings.Voice = voice.Checked; player.VoiceChanged(); };
            video = Put(new Btn("Watch full video", false, delegate { Sys.Open(Brand.VideoUrl); })); video.Visible = Brand.VideoUrl.StartsWith("https://");
            foreach (var c in player.Chapters) { var ch = c; chapters.Add(Put(new Btn(c, false, delegate { player.Go(ch); }))); }
            guide = Put(new CopyPane()); guide.Show(GuideText.Guide.Replace("{product}", Brand.Company + " " + Brand.Product)); player.Changed += Sync; Sync();
        }
        void Sync() { var s = player.Playing ? "Pause" : "Play walkthrough"; if (play.Text != s) { play.Text = s; PerformLayout(); } foreach (var c in chapters) { bool on = c.Text == player.Chapter; if (c.Primary != on) { c.Primary = on; c.Invalidate(); } } }
        public void Leave2() { if (player.Playing) player.Pause(); }
        public void SeekTo(double s) { player.Seek(s); }
        protected override void OnLayout(LayoutEventArgs e)
        {
            base.OnLayout(e); if (guide == null || Width < 50) return; int w = Width - 2 * P, y = P; title.SetBounds(P, y, w - Ui.S(200), Ui.S(32)); start.Location = new Point(Width - P - start.Width, y + Ui.S(6)); y += Ui.S(34); intro.SetBounds(P, y, w - Ui.S(200), Ui.S(24)); y += Ui.S(36);
            int lw = (int)(w * .60), foot = 2 * Ui.S(34) + 2 * G, h = Height - y - P; player.SetBounds(P, y, lw, h - foot); guide.SetBounds(P + lw + G, y, w - lw - G, h); y += h - foot + G; Flow(P, y, chapters.ToArray()); y += Ui.S(34) + G; int x = Flow(P, y, play); voice.Location = new Point(x + Ui.S(6), y + (Ui.S(34) - voice.Height) / 2); video.Width = video.Fit; video.Location = new Point(voice.Right + Ui.S(14), y);
        }
    }

    static class GuideText
    {
        // Focus areas are fractions of the screenshot: left, top, width, height.
        public static readonly List<Shot> Shots = new List<Shot> {
            new Shot("Welcome","scan",0,0,1,1,"This tool shows what's running on your PC, who made it, and who it's talking to. It only looks. It never changes or deletes anything."),
            new Shot("System Scan","scan",.012f,.142f,.50f,.058f,"Tick what you want to check and choose Start scan. Most PCs finish within a few minutes."),
            new Shot("System Scan","scan",.012f,.20f,.976f,.108f,"Every item becomes one bar. Short bars are fine. Tall bars need your attention. Click any bar to jump to it."),
            new Shot("Results","scan",.012f,.337f,.46f,.056f,"Use these buttons to filter. Look at Suspicious first, then Needs a look."),
            new Shot("Results","scan",.56f,.393f,.43f,.59f,"Pick an item to read what it is, what it's doing, and what to do next. The full report is saved to your Documents."),
            new Shot("Network","net",.012f,.15f,.535f,.475f,"Run netstat lists every connection on your PC and the program behind it. You can copy this text, but not change it."),
            new Shot("Network","net",.012f,.635f,.535f,.36f,"Paste addresses, logs or netstat output here, then choose Check addresses."),
            new Shot("Network","net",.545f,.15f,.445f,.84f,"Each address is checked against threat lists. You'll see who owns it, where it's registered, and which program is using it."),
            new Shot("SHA Lookup","sha",.012f,.145f,.976f,.14f,"Drop files or a folder here. The tool works out each file's fingerprint, called a SHA-256."),
            new Shot("SHA Lookup","sha",.54f,.32f,.45f,.67f,"Then look the fingerprint up on VirusTotal to see if security companies already know the file."),
            new Shot("Stay safe","scan",0,0,1,1,"One warning isn't proof. Check it twice before you delete anything, and keep your antivirus switched on.")
        };

        public const string Guide = @"# How to use {product}
Every program on a PC leaves clues about who made it. This tool collects those clues and explains them in plain English. Here's how to use each tab.

## 1. Run a system scan
Open System Scan and choose Start scan. It checks four places where malware tends to hide:
Services: programs that run in the background, often before you sign in.
Running programs: everything open right now, including what you can't see.
Startup programs: anything that opens by itself when you sign in.
Scheduled tasks: programs that Windows starts at a set time or event.

For the fullest results, choose Restart as administrator first. Without it, Windows hides some programs from the scan.

## 2. Understand the results
Trusted: the file has a genuine signature from a publisher on the trusted list. Nothing to do.
Signed, unfamiliar: the signature is genuine, but the publisher isn't on the list. If you know the company, choose Trust publisher.
Needs a look: something is missing, often a signature. Many small, honest programs land here.
Suspicious: several warning signs together, or one serious one. Look at these first.

A signature works like a wax seal. It proves who made the file and that nobody has changed it since. It doesn't prove that the maker is honest, and a thief can sometimes steal a seal.

The panel on the right is view only. To copy or print something, choose Open report. Every scan is saved in your Documents folder.

## 3. Check your connections
Open Network and choose Run netstat. You'll see one line for each connection:
Local address: your side of the connection.
Remote address: the computer at the other end.
State: ESTABLISHED means connected now. LISTENING means waiting for someone to connect.
PID and Program: which program owns the connection.

Choose Check these addresses, or paste your own list in the second box. Addresses on your own network are explained but not looked up.

Registered in tells you where the owner's paperwork is, not always where the server is. A foreign country isn't a warning sign by itself.

No reports means none of the lists that were checked name that address. New malicious servers can take time to appear on a list.

## 4. Look up a file
Open SHA Lookup and drop in a file or folder. A SHA-256 is a fingerprint: change one letter in the file and the whole fingerprint changes.

Look up on VirusTotal opens the results in your browser. To see results inside the app, add a VirusTotal key in Settings.

Upload file is for files VirusTotal has never seen. Security companies can download anything you upload, so never upload private documents or photos.

## 5. If you find something bad
1. Don't delete it by hand. You could break Windows or leave part of it behind.
2. Look the file up in SHA Lookup.
3. Run a full scan in Windows Security. If that finds something, run an offline scan too.
4. If two sources agree it's harmful, disconnect from the internet.
5. Change your important passwords from a different device, starting with your email.

## What this tool can't do
It can't promise that a PC is clean. It doesn't check drivers, browser extensions or code hidden inside another program's memory. It works alongside your antivirus and doesn't replace it.";
    }
}
