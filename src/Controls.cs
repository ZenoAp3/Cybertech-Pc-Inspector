using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Cybertech
{
    static class Ui
    {
        public static float Scale = 1f;
        public static int S(double v) { return (int)Math.Round(v * Scale); }
        public static readonly Color Page = Color.FromArgb(0xE9, 0xED, 0xEE), Panel = Color.White, Ink = Color.FromArgb(0x17, 0x22, 0x26), Soft = Color.FromArgb(0x55, 0x64, 0x69),
            Rule = Color.FromArgb(0xCB, 0xD3, 0xD5), Band = Color.FromArgb(0x14, 0x2C, 0x36), BandSoft = Color.FromArgb(0xA9, 0xBE, 0xC6), Accent = Color.FromArgb(0x0F, 0x62, 0x7A), Pick = Color.FromArgb(0xDD, 0xEA, 0xEE);
        // Index = verdict level: trusted, unfamiliar, needs a look, suspicious
        public static readonly Color[] Level = { Color.FromArgb(0x4F, 0x8A, 0x78), Color.FromArgb(0x7C, 0x8C, 0x99), Color.FromArgb(0xB9, 0x77, 0x0E), Color.FromArgb(0xB4, 0x2B, 0x22) };
        public static Font Body, Small, Strong, Head, Title, Mono, Tab;
        public static void Init()
        {
            using (var g = Graphics.FromHwnd(IntPtr.Zero)) Scale = g.DpiX / 96f;
            Body = new Font("Segoe UI", 9.75f); Small = new Font("Segoe UI", 8.75f); Strong = new Font("Segoe UI Semibold", 9.75f); Tab = new Font("Segoe UI Semibold", 10f);
            Head = new Font("Segoe UI Semibold", 10.5f); Title = new Font("Segoe UI Semibold", 15f); Mono = new Font("Consolas", 9.5f);
        }
        public static void Text(Graphics g, string s, Font f, Rectangle r, Color c, TextFormatFlags x = TextFormatFlags.Default)
        {
            TextRenderer.DrawText(g, s, f, r, c, TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | x);
        }
        public static Size Measure(string s, Font f, int w = 100000) { return TextRenderer.MeasureText(s, f, new Size(w, 100000), Wrap); }
        public const TextFormatFlags Wrap = TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding | TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl;
        public const TextFormatFlags Line = TextFormatFlags.SingleLine | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis;
    }

    class Btn : Button
    {
        public bool Primary; bool hot, down;
        public Btn(string text, bool primary, EventHandler click)
        {
            Text = text; Primary = primary; Font = Ui.Strong; if (click != null) Click += click;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
            Height = Ui.S(34); Width = Fit;
        }
        public int Fit { get { return Ui.Measure(Text, Font).Width + Ui.S(28); } }
        protected override void OnTextChanged(EventArgs e) { base.OnTextChanged(e); Invalidate(); }
        protected override void OnMouseEnter(EventArgs e) { hot = true; Invalidate(); base.OnMouseEnter(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = down = false; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { down = true; Invalidate(); base.OnMouseDown(e); }
        protected override void OnMouseUp(MouseEventArgs e) { down = false; Invalidate(); base.OnMouseUp(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; var r = ClientRectangle;
            Color back = Primary ? (down ? Ui.Band : hot ? Color.FromArgb(0x0B, 0x50, 0x64) : Ui.Accent) : (down ? Ui.Pick : hot ? Color.FromArgb(0xF3, 0xF7, 0xF8) : Ui.Panel);
            Color fore = Primary ? Color.White : Ui.Ink;
            if (!Enabled) { back = Color.FromArgb(0xE1, 0xE6, 0xE7); fore = Color.FromArgb(0x7A, 0x86, 0x8A); }
            using (var b = new SolidBrush(back)) g.FillRectangle(b, r);
            if (!Primary || !Enabled) using (var p = new Pen(Enabled ? Color.FromArgb(0x9F, 0xAE, 0xB3) : Ui.Rule)) g.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
            if (Focused && ShowFocusCues) using (var p = new Pen(Primary ? Color.White : Ui.Accent)) { p.DashStyle = DashStyle.Dot; g.DrawRectangle(p, Ui.S(3), Ui.S(3), Width - Ui.S(6) - 1, Height - Ui.S(6) - 1); }
            Ui.Text(g, Text, Font, r, fore, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
        }
    }

    class Check : CheckBox
    {
        public Check(string t, bool on) { Text = t; Checked = on; AutoSize = true; Font = Ui.Body; ForeColor = Ui.Ink; BackColor = Color.Transparent; }
    }

    /// <summary>One cell per checked item. Trusted cells are short and quiet; problems stand tall, so they show without relying on colour.</summary>
    class CensusStrip : Control
    {
        class Cell { public int Level; public string Tip; public object Tag; }
        readonly List<Cell> cells = new List<Cell>(); int expected, cols, cw, rows; Cell hot; readonly ToolTip tip = new ToolTip();
        public event Action<object> Picked;
        public string Empty = "";
        public CensusStrip() { SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true); BackColor = Ui.Panel; AccessibleName = "Overview of everything checked"; }
        public void Reset(int n) { cells.Clear(); expected = n; Invalidate(); }
        public void Add(int level, string t, object tag, int total) { cells.Add(new Cell { Level = level, Tip = t, Tag = tag }); expected = Math.Max(total, cells.Count); Invalidate(); }
        Rectangle Area { get { return new Rectangle(Ui.S(12), Ui.S(10), Math.Max(1, Width - Ui.S(24)), Math.Max(1, Height - Ui.S(20))); } }
        void Grid()
        {
            int n = Math.Max(1, expected); var a = Area; rows = 1; cw = Ui.S(14);
            for (rows = 1; rows <= 4; rows++) { cols = (n + rows - 1) / rows; cw = Math.Min(Ui.S(14), a.Width / Math.Max(1, cols)); if (cw >= Ui.S(6)) break; }
            if (rows > 4) rows = 4; cw = Math.Max(2, cw);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; g.Clear(Ui.Panel); using (var p = new Pen(Ui.Rule)) g.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
            if (expected == 0) { Ui.Text(g, Empty, Ui.Body, Area, Ui.Soft, Ui.Line); return; }
            Grid(); var a = Area; int rh = a.Height / rows, gap = cw > 4 ? Math.Max(1, Ui.S(2)) : 1;
            for (int i = 0; i < expected; i++)
            {
                var c = i < cells.Count ? cells[i] : null; int lv = c == null ? -1 : c.Level;
                int full = rh - Ui.S(4), h = lv >= 2 ? full : lv == 1 ? full * 2 / 3 : lv == 0 ? full / 2 : Math.Max(2, Ui.S(3));
                var r = new Rectangle(a.X + (i % cols) * cw, a.Y + (i / cols) * rh + full - h, Math.Max(1, cw - gap), h);
                using (var b = new SolidBrush(c == null ? Ui.Rule : c == hot ? Ui.Ink : Ui.Level[lv])) g.FillRectangle(b, r);
            }
        }
        Cell Hit(Point p)
        {
            if (cells.Count == 0) return null; Grid(); var a = Area; int x = (p.X - a.X) / cw, y = (p.Y - a.Y) / Math.Max(1, a.Height / rows), i = y * cols + x;
            return p.X < a.X || p.Y < a.Y || x >= cols || i >= cells.Count ? null : cells[i];
        }
        protected override void OnMouseMove(MouseEventArgs e) { var c = Hit(e.Location); if (c != hot) { hot = c; Cursor = c == null ? Cursors.Default : Cursors.Hand; tip.SetToolTip(this, c == null ? "" : c.Tip); Invalidate(); } base.OnMouseMove(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = null; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseClick(MouseEventArgs e) { var c = Hit(e.Location); if (c != null && Picked != null) Picked(c.Tag); base.OnMouseClick(e); }
    }

    class Row { public int Level; public string[] Cells; public string Label; public object Tag; }

    /// <summary>The list used on every tab: a verdict edge, columns, and a verdict label. Works with the arrow keys.</summary>
    class Ledger : Control
    {
        readonly VScrollBar bar = new VScrollBar(); List<Row> rows = new List<Row>(); int sel = -1; readonly string[] heads; readonly float[] weights;
        public string Empty = ""; public event Action<object> Selected;
        int RowH { get { return Ui.S(30); } } int HeadH { get { return Ui.S(28); } } int LabelW { get { return Ui.S(124); } }
        public Ledger(string[] h, float[] w)
        {
            heads = h; weights = w; SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true);
            TabStop = true; BackColor = Ui.Panel; bar.Dock = DockStyle.Right; bar.Visible = false; bar.ValueChanged += delegate { Invalidate(); }; Controls.Add(bar); AccessibleRole = AccessibleRole.List;
        }
        public object Current { get { return sel >= 0 && sel < rows.Count ? rows[sel].Tag : null; } }
        public int Count { get { return rows.Count; } }
        public void Set(IEnumerable<Row> r) { var keep = Current; rows = r.ToList(); sel = keep == null ? -1 : rows.FindIndex(x => x.Tag == keep); Fix(); Invalidate(); }
        public void Pick(object tag) { int i = rows.FindIndex(r => r.Tag == tag); if (i >= 0) Go(i); }
        public void PickFirst() { if (rows.Count > 0) Go(0); }
        int Vis { get { return Math.Max(1, (Height - HeadH) / RowH); } }
        void Fix() { int max = Math.Max(0, rows.Count - Vis); bar.Visible = max > 0; bar.SmallChange = 1; bar.LargeChange = Vis; bar.Maximum = Math.Max(0, rows.Count - 1); if (bar.Value > max) bar.Value = max; }
        protected override void OnResize(EventArgs e) { base.OnResize(e); Fix(); }
        void Go(int i)
        {
            i = Math.Max(0, Math.Min(rows.Count - 1, i)); if (rows.Count == 0) return; sel = i;
            if (i < bar.Value) bar.Value = i; else if (i >= bar.Value + Vis) bar.Value = i - Vis + 1;
            AccessibleName = string.Join(", ", rows[i].Cells) + ", " + rows[i].Label; Invalidate(); if (Selected != null) Selected(rows[i].Tag);
        }
        protected override bool IsInputKey(Keys k) { return k == Keys.Up || k == Keys.Down || k == Keys.PageUp || k == Keys.PageDown || k == Keys.Home || k == Keys.End || base.IsInputKey(k); }
        protected override void OnKeyDown(KeyEventArgs e)
        {
            int d = e.KeyCode == Keys.Up ? -1 : e.KeyCode == Keys.Down ? 1 : e.KeyCode == Keys.PageUp ? -Vis : e.KeyCode == Keys.PageDown ? Vis : e.KeyCode == Keys.Home ? -rows.Count : e.KeyCode == Keys.End ? rows.Count : 0;
            if (d != 0) { Go(sel + d); e.Handled = true; } base.OnKeyDown(e);
        }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        protected override void OnMouseDown(MouseEventArgs e) { Focus(); int i = (e.Y - HeadH) / RowH + bar.Value; if (e.Y > HeadH && i < rows.Count) Go(i); base.OnMouseDown(e); }
        protected override void OnMouseWheel(MouseEventArgs e) { if (bar.Visible) bar.Value = Math.Max(0, Math.Min(Math.Max(0, rows.Count - Vis), bar.Value - Math.Sign(e.Delta) * 3)); base.OnMouseWheel(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; g.Clear(Ui.Panel); int w = Width - (bar.Visible ? bar.Width : 0), x0 = Ui.S(16), usable = Math.Max(10, w - x0 - LabelW - Ui.S(8)); float tot = weights.Sum();
            using (var line = new Pen(Ui.Rule)) using (var faint = new Pen(Color.FromArgb(0xE8, 0xEC, 0xED)))
            {
                int x = x0; for (int c = 0; c < heads.Length; c++) { int cwid = (int)(usable * weights[c] / tot); Ui.Text(g, heads[c], Ui.Small, new Rectangle(x, 0, cwid - Ui.S(8), HeadH), Ui.Soft, Ui.Line); x += cwid; }
                Ui.Text(g, "Result", Ui.Small, new Rectangle(w - LabelW, 0, LabelW, HeadH), Ui.Soft, Ui.Line);
                g.DrawLine(line, 0, HeadH - 1, w, HeadH - 1);
                if (rows.Count == 0) Ui.Text(g, Empty, Ui.Body, new Rectangle(x0, HeadH + Ui.S(16), w - 2 * x0, Math.Max(1, Height - HeadH)), Ui.Soft, TextFormatFlags.WordBreak);
                for (int i = bar.Value; i < rows.Count; i++)
                {
                    int y = HeadH + (i - bar.Value) * RowH; if (y > Height) break; var r = rows[i];
                    if (i == sel) using (var b = new SolidBrush(Ui.Pick)) g.FillRectangle(b, 0, y, w, RowH);
                    using (var b = new SolidBrush(Ui.Level[r.Level])) g.FillRectangle(b, 0, y, r.Level >= 2 ? Ui.S(6) : Ui.S(3), RowH);
                    x = x0; for (int c = 0; c < r.Cells.Length; c++) { int cwid = (int)(usable * weights[c] / tot); Ui.Text(g, r.Cells[c] ?? "", c == 0 ? Ui.Strong : Ui.Body, new Rectangle(x, y, cwid - Ui.S(8), RowH), c == 0 ? Ui.Ink : Ui.Soft, Ui.Line); x += cwid; }
                    Ui.Text(g, r.Label, r.Level >= 2 ? Ui.Strong : Ui.Body, new Rectangle(w - LabelW, y, LabelW - Ui.S(4), RowH), Shade(r.Level), Ui.Line);
                    g.DrawLine(faint, x0, y + RowH - 1, w, y + RowH - 1);
                }
                g.DrawRectangle(line, 0, 0, Width - 1, Height - 1);
            }
            if (Focused) using (var p = new Pen(Ui.Accent)) g.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
        }
        public static Color Shade(int lv) { return lv == 0 ? Color.FromArgb(0x2C, 0x66, 0x55) : lv == 1 ? Ui.Soft : lv == 2 ? Color.FromArgb(0x8A, 0x55, 0x00) : Ui.Level[3]; }
    }

    /// <summary>View-only text. It is painted, not typed, so it can't be edited, highlighted or copied.</summary>
    class ViewPane : Control
    {
        class Ln { public string T; public Font F; public Color C; public int Y, H, Kind; }
        readonly VScrollBar bar = new VScrollBar(); string text = ""; List<Ln> lines = new List<Ln>(); int total;
        public ViewPane()
        {
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true); TabStop = true;
            BackColor = Ui.Panel; bar.Dock = DockStyle.Right; bar.Visible = false; bar.ValueChanged += delegate { Invalidate(); }; Controls.Add(bar);
        }
        public override string Text { get { return text; } set { text = value ?? ""; AccessibleName = Explain.Plain(text); bar.Value = 0; Flow(); Invalidate(); } }
        void Flow()
        {
            int pad = Ui.S(18), w = Width - pad * 2 - bar.Width, y = Ui.S(14); lines = new List<Ln>(); if (w < 40) return;
            foreach (var raw in text.Replace("\r", "").Split('\n'))
            {
                var l = new Ln { T = raw, F = Ui.Body, C = Ui.Ink, Y = y };
                if (raw.StartsWith("# ")) { l.T = raw.Substring(2); l.F = Ui.Title; }
                else if (raw.StartsWith("## ")) { l.T = raw.Substring(3); l.F = Ui.Head; }
                else if (raw.Length > 2 && raw[0] == '!' && char.IsDigit(raw[1])) { l.T = raw.Substring(3); l.F = Ui.Head; l.Kind = raw[1] - '0' + 1; l.C = Color.White; }
                if (raw.Length == 0) { y += Ui.S(12); continue; }
                l.H = Ui.Measure(l.T, l.F, w).Height + Ui.S(3);
                if (l.Kind > 0) { l.Y += Ui.S(4); y += Ui.S(4); l.H += Ui.S(8); y += Ui.S(8); }
                lines.Add(l); y += l.H;
            }
            total = y + Ui.S(14); bool need = total > Height; bar.Visible = need;
            bar.Maximum = Math.Max(0, total); bar.LargeChange = Math.Max(1, Height); bar.SmallChange = Ui.S(30); int max = Math.Max(0, total - Height); if (bar.Value > max) bar.Value = max;
        }
        protected override void OnResize(EventArgs e) { base.OnResize(e); Flow(); }
        void By(int d) { if (bar.Visible) bar.Value = Math.Max(0, Math.Min(Math.Max(0, total - Height), bar.Value + d)); }
        protected override void OnMouseWheel(MouseEventArgs e) { By(-Math.Sign(e.Delta) * Ui.S(60)); base.OnMouseWheel(e); }
        protected override void OnMouseDown(MouseEventArgs e) { Focus(); base.OnMouseDown(e); }
        protected override bool IsInputKey(Keys k) { return k == Keys.Up || k == Keys.Down || base.IsInputKey(k); }
        protected override void OnKeyDown(KeyEventArgs e) { By(e.KeyCode == Keys.Down ? Ui.S(30) : e.KeyCode == Keys.Up ? -Ui.S(30) : e.KeyCode == Keys.PageDown ? Height * 4 / 5 : e.KeyCode == Keys.PageUp ? -Height * 4 / 5 : 0); base.OnKeyDown(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; g.Clear(BackColor); int pad = Ui.S(18), w = Width - pad * 2 - bar.Width, off = bar.Visible ? bar.Value : 0;
            foreach (var l in lines)
            {
                int y = l.Y - off; if (y + l.H < 0 || y > Height) continue; var r = new Rectangle(pad, y, w, l.H);
                if (l.Kind > 0)
                {
                    int tw = Math.Min(w, Ui.Measure(l.T, l.F, w - Ui.S(20)).Width + Ui.S(20)); r = new Rectangle(pad, y, tw, l.H);
                    using (var b = new SolidBrush(Ledger.Shade(l.Kind - 1))) g.FillRectangle(b, r);
                    Ui.Text(g, l.T, l.F, new Rectangle(r.X + Ui.S(10), r.Y, r.Width - Ui.S(10), r.Height), l.C, Ui.Line);
                }
                else Ui.Text(g, l.T, l.F, r, l.C, TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
            }
            using (var p = new Pen(Focused ? Ui.Accent : Ui.Rule)) g.DrawRectangle(p, 0, 0, Width - 1, Height - 1);
        }
    }

    /// <summary>Read-only text you can highlight and copy, with the same styling as ViewPane.</summary>
    class CopyPane : Panel
    {
        readonly RichTextBox box = new RichTextBox();
        public CopyPane()
        {
            BackColor = Ui.Panel; Padding = new Padding(Ui.S(17), Ui.S(13), 1, 1);
            box.ReadOnly = true; box.BorderStyle = BorderStyle.None; box.BackColor = Ui.Panel; box.ForeColor = Ui.Ink; box.Font = Ui.Body; box.Dock = DockStyle.Fill; box.DetectUrls = false; box.ScrollBars = RichTextBoxScrollBars.Vertical;
            Controls.Add(box); SetStyle(ControlStyles.ResizeRedraw, true);
        }
        protected override void OnPaint(PaintEventArgs e) { base.OnPaint(e); using (var p = new Pen(Ui.Rule)) e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1); }
        public void Show(string t)
        {
            box.Clear();
            foreach (var raw in t.Replace("\r", "").TrimEnd('\n').Split('\n'))
            {
                var s = raw; box.SelectionStart = box.TextLength; box.SelectionFont = Ui.Body; box.SelectionColor = Ui.Ink;
                if (raw.StartsWith("# ")) { s = raw.Substring(2); box.SelectionFont = Ui.Title; }
                else if (raw.StartsWith("## ")) { s = raw.Substring(3); box.SelectionFont = Ui.Head; }
                else if (raw.Length > 2 && raw[0] == '!' && char.IsDigit(raw[1])) { s = raw.Substring(3); box.SelectionFont = Ui.Head; box.SelectionColor = Ledger.Shade(raw[1] - '0'); }
                box.AppendText(s + "\n");
            }
            box.SelectionStart = 0; box.ScrollToCaret();
        }
    }

    /// <summary>A bordered multi-line box: read-only output or a paste area.</summary>
    class Box : Panel
    {
        public readonly TextBox T = new TextBox();
        public Box(bool readOnly, bool wrap)
        {
            BackColor = Ui.Panel; Padding = new Padding(Ui.S(10), Ui.S(8), 1, 1); SetStyle(ControlStyles.ResizeRedraw, true);
            T.Multiline = true; T.ReadOnly = readOnly; T.WordWrap = wrap; T.ScrollBars = wrap ? ScrollBars.Vertical : ScrollBars.Both; T.MaxLength = 0; T.BorderStyle = BorderStyle.None; T.BackColor = Ui.Panel; T.ForeColor = Ui.Ink; T.Font = Ui.Mono; T.Dock = DockStyle.Fill;
            T.KeyDown += (s, e) => { if (e.Control && e.KeyCode == Keys.A) { T.SelectAll(); e.SuppressKeyPress = true; } };
            Controls.Add(T);
        }
        protected override void OnPaint(PaintEventArgs e) { base.OnPaint(e); using (var p = new Pen(Ui.Rule)) e.Graphics.DrawRectangle(p, 0, 0, Width - 1, Height - 1); }
    }

    /// <summary>The brand band with folder tabs that join the page below.</summary>
    class TabBand : Control
    {
        public string[] Names; int sel, hot = -1; public event Action<int> Changed;
        public TabBand(string[] n) { Names = n; SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw | ControlStyles.Selectable, true); TabStop = true; AccessibleRole = AccessibleRole.PageTabList; }
        public int Index { get { return sel; } set { sel = value; AccessibleName = Names[value] + " tab"; Invalidate(); if (Changed != null) Changed(value); } }
        Rectangle R(int i) { int x = Ui.S(20); for (int k = 0; k < i; k++) x += Ui.Measure(Names[k], Ui.Tab).Width + Ui.S(36); int h = Ui.S(38); return new Rectangle(x, Height - h, Ui.Measure(Names[i], Ui.Tab).Width + Ui.S(32), h); }
        int Hit(Point p) { for (int i = 0; i < Names.Length; i++) if (R(i).Contains(p)) return i; return -1; }
        protected override void OnMouseMove(MouseEventArgs e) { int h = Hit(e.Location); if (h != hot) { hot = h; Cursor = h < 0 ? Cursors.Default : Cursors.Hand; Invalidate(); } base.OnMouseMove(e); }
        protected override void OnMouseLeave(EventArgs e) { hot = -1; Invalidate(); base.OnMouseLeave(e); }
        protected override void OnMouseDown(MouseEventArgs e) { Focus(); int h = Hit(e.Location); if (h >= 0) Index = h; base.OnMouseDown(e); }
        protected override bool IsInputKey(Keys k) { return k == Keys.Left || k == Keys.Right || base.IsInputKey(k); }
        protected override void OnKeyDown(KeyEventArgs e) { if (e.KeyCode == Keys.Right) Index = (sel + 1) % Names.Length; if (e.KeyCode == Keys.Left) Index = (sel + Names.Length - 1) % Names.Length; base.OnKeyDown(e); }
        protected override void OnGotFocus(EventArgs e) { Invalidate(); base.OnGotFocus(e); }
        protected override void OnLostFocus(EventArgs e) { Invalidate(); base.OnLostFocus(e); }
        public static void Mark(Graphics g, Rectangle r, Color bar, Color flag)
        {
            // The brand mark is the census strip in miniature: a row of quiet bars and the one that stands out.
            float u = r.Width / 9f; float[] h = { .38f, .5f, 1f, .44f, .56f };
            for (int i = 0; i < 5; i++) using (var b = new SolidBrush(i == 2 ? flag : bar)) g.FillRectangle(b, r.X + i * 2 * u, r.Bottom - r.Height * h[i], u, r.Height * h[i]);
        }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics; g.Clear(Ui.Band); int m = Ui.S(26);
            Mark(g, new Rectangle(Ui.S(24), Ui.S(17), m, m), Ui.BandSoft, Color.FromArgb(0xF0, 0xA0, 0x3C));
            int x = Ui.S(62); var cs = Ui.Measure(Brand.Company, Ui.Title); Ui.Text(g, Brand.Company, Ui.Title, new Rectangle(x, Ui.S(12), cs.Width + 4, Ui.S(34)), Color.White, Ui.Line);
            Ui.Text(g, Brand.Product, Ui.Title, new Rectangle(x + cs.Width + Ui.S(12), Ui.S(12), Ui.S(400), Ui.S(34)), Ui.BandSoft, Ui.Line);
            for (int i = 0; i < Names.Length; i++)
            {
                var r = R(i); if (i == sel) using (var b = new SolidBrush(Ui.Page)) g.FillRectangle(b, r); else if (i == hot) using (var b = new SolidBrush(Color.FromArgb(0x22, 0x40, 0x4C))) g.FillRectangle(b, r);
                Ui.Text(g, Names[i], Ui.Tab, r, i == sel ? Ui.Ink : Color.FromArgb(0xD5, 0xE0, 0xE4), TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine);
                if (i == sel && Focused && ShowFocusCues) using (var p = new Pen(Ui.Accent)) { r.Inflate(-Ui.S(4), -Ui.S(4)); g.DrawRectangle(p, r); }
            }
        }
    }
}
