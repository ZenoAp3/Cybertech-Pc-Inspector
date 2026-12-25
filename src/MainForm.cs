using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;

namespace Cybertech
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles(); Application.SetCompatibleTextRenderingDefault(false);
            Brand.Load(); Settings.Load(); Web.Init(); Ui.Init();
            Application.ThreadException += (s, e) => MessageBox.Show("Something went wrong, but you can keep working.\n\n" + e.Exception.Message, Brand.Company, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            Application.Run(new MainForm(args));
        }
    }

    class MainForm : Form
    {
        readonly TabBand band; readonly PageBase[] pages; readonly HowPage how; readonly ScanPage scan; readonly NetPage net; readonly ShaPage sha;
        readonly string[] given;
        public MainForm(string[] args)
        {
            given = args.Where(a => !a.StartsWith("--") && (System.IO.File.Exists(a) || System.IO.Directory.Exists(a))).ToArray();
            Text = Brand.Company + " " + Brand.Product; Font = Ui.Body; BackColor = Ui.Page; AutoScaleMode = AutoScaleMode.None; StartPosition = FormStartPosition.CenterScreen; DoubleBuffered = true;
            var wa = Screen.PrimaryScreen.WorkingArea; Size = new Size(Math.Min(wa.Width, Ui.S(1240)), Math.Min(wa.Height, Ui.S(820))); MinimumSize = new Size(Math.Min(wa.Width, Ui.S(1080)), Math.Min(wa.Height, Ui.S(680)));
            var ico = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.ico"); if (ico != null) Icon = new Icon(ico);
            how = new HowPage(this); scan = new ScanPage(this); net = new NetPage(this); sha = new ShaPage(this); pages = new PageBase[] { how, scan, net, sha, new SettingsPage(this) };
            band = new TabBand(new[] { "How To Use", "System Scan", "Network", "SHA Lookup", "Settings" }); band.Changed += Switch; Controls.Add(band); foreach (var p in pages) { p.Visible = false; Controls.Add(p); }
            bool demo = args.Contains("--demo"); if (demo) { Text += " (sample data)"; Demo.Fill(scan, net, sha); }
            int tab = Settings.FirstRun ? 0 : 1; foreach (var a in args) if (a.StartsWith("--tab=")) int.TryParse(a.Substring(6), out tab); Go(Math.Max(0, Math.Min(4, tab)));
            foreach (var a in args) if (a.StartsWith("--seek=")) how.SeekTo(double.Parse(a.Substring(7), System.Globalization.CultureInfo.InvariantCulture));
            if (Settings.FirstRun && !demo) try { Settings.Save(); } catch (Exception ex) { Debug.WriteLine(ex); }
        }
        protected override void OnShown(EventArgs e) { base.OnShown(e); ActiveControl = null; if (given.Length > 0) SendToSha(given); } // files dropped on the app's icon
        public void Go(int i) { band.Index = i; }
        void Switch(int i) { for (int k = 0; k < pages.Length; k++) if (k != i) pages[k].Visible = false; if (i != 0) how.Leave2(); pages[i].Visible = true; pages[i].Shown(); PerformLayout(); }
        protected override void OnLayout(LayoutEventArgs e) { base.OnLayout(e); if (pages == null) return; int h = Ui.S(98); band.SetBounds(0, 0, ClientSize.Width, h); foreach (var p in pages) p.SetBounds(0, h, ClientSize.Width, Math.Max(1, ClientSize.Height - h)); }
        public void SendToSha(string[] paths) { Go(3); sha.Add(paths); }
        public void Elevate()
        {
            try { Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--tab=1") { UseShellExecute = true, Verb = "runas" }); Close(); }
            catch (Win32Exception) { } // they said no at the Windows prompt
        }

        // The classic drop message, because the newer drag-and-drop is blocked by Windows when the app runs as administrator.
        const int WM_DROPFILES = 0x233;
        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try { foreach (uint m in new uint[] { WM_DROPFILES, 0x4A, 0x49 }) ChangeWindowMessageFilterEx(Handle, m, 1, IntPtr.Zero); DragAcceptFiles(Handle, true); } catch (EntryPointNotFoundException) { }
        }
        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_DROPFILES)
            {
                var l = new List<string>(); uint n = DragQueryFile(m.WParam, 0xFFFFFFFF, null, 0);
                for (uint i = 0; i < n; i++) { uint len = DragQueryFile(m.WParam, i, null, 0); var sb = new StringBuilder((int)len + 1); DragQueryFile(m.WParam, i, sb, len + 1); l.Add(sb.ToString()); }
                DragFinish(m.WParam); if (l.Count > 0) SendToSha(l.ToArray()); return;
            }
            base.WndProc(ref m);
        }
        [DllImport("shell32.dll")] static extern void DragAcceptFiles(IntPtr h, bool on);
        [DllImport("shell32.dll", CharSet = CharSet.Unicode)] static extern uint DragQueryFile(IntPtr d, uint i, StringBuilder s, uint n);
        [DllImport("shell32.dll")] static extern void DragFinish(IntPtr d);
        [DllImport("user32.dll")] static extern bool ChangeWindowMessageFilterEx(IntPtr h, uint msg, uint action, IntPtr p);
    }
}
