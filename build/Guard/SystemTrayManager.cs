// Guard/SystemTrayManager.cs - Graphite Dark Tray Renderer & System Tray Host
// Isolated WinForms/Drawing/Service file to avoid WPF namespace collisions. Strict C# 5 syntax.

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

namespace Daysproject.USBLock
{
    // ========================================================================
    // 1. OWNER-DRAWN GRAPHITE DARK RENDERER FOR SYSTEM TRAY MENU
    //    (Zero reliance on WinForms ProfessionalColorTable / SystemColors)
    // ========================================================================

    internal sealed class DarkTrayRenderer : ToolStripRenderer
    {
        private readonly float _dpiScale;
        public string ActiveModeCode = "Open";
        public string StatusLabel = "Terbuka";

        private static readonly Color BgMenu       = Color.FromArgb(22, 25, 32);
        private static readonly Color BdMenu       = Color.FromArgb(46, 53, 66);
        private static readonly Color BgHeaderChip = Color.FromArgb(16, 18, 22);
        private static readonly Color BdHeaderChip = Color.FromArgb(35, 40, 49);
        private static readonly Color SepLine      = Color.FromArgb(36, 42, 52);

        private static readonly Color BgHover      = Color.FromArgb(35, 41, 53);
        private static readonly Color BdHover      = Color.FromArgb(56, 65, 82);

        private static readonly Color BgBlueHover  = Color.FromArgb(24, 38, 64);
        private static readonly Color BdBlueHover  = Color.FromArgb(59, 130, 246);

        private static readonly Color BgGreenHover = Color.FromArgb(18, 43, 31);
        private static readonly Color BdGreenHover = Color.FromArgb(32, 82, 58);
        private static readonly Color FgGreenIdle  = Color.FromArgb(110, 231, 183);
        private static readonly Color FgGreenHover = Color.FromArgb(167, 243, 208);

        private static readonly Color BgRedHover   = Color.FromArgb(49, 21, 24);
        private static readonly Color BdRedHover   = Color.FromArgb(104, 38, 44);
        private static readonly Color FgRedIdle    = Color.FromArgb(252, 165, 165);
        private static readonly Color FgRedHover   = Color.FromArgb(254, 202, 202);

        private static readonly Color FgWhite      = Color.FromArgb(244, 244, 245);
        private static readonly Color FgBody       = Color.FromArgb(212, 212, 216);
        private static readonly Color FgMuted      = Color.FromArgb(148, 155, 167);
        private static readonly Color DotGreen     = Color.FromArgb(110, 231, 183);
        private static readonly Color DotAmber     = Color.FromArgb(252, 211, 77);
        private static readonly Color DotRed       = Color.FromArgb(252, 165, 165);
        private static readonly Color DotBlue      = Color.FromArgb(147, 197, 253);

        public DarkTrayRenderer(float dpiScale)
        {
            _dpiScale = dpiScale > 0.5f ? dpiScale : 1.0f;
        }

        private int S(float px)
        {
            return (int)Math.Round(px * _dpiScale);
        }

        private static GraphicsPath MakeRoundedRect(Rectangle r, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            if (radius <= 0 || r.Width <= radius * 2 || r.Height <= radius * 2)
            {
                path.AddRectangle(r);
                return path;
            }
            int d = radius * 2;
            path.AddArc(r.X, r.Y, d, d, 180, 90);
            path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
        {
            using (SolidBrush b = new SolidBrush(BgMenu))
            {
                e.Graphics.FillRectangle(b, e.AffectedBounds);
            }
        }

        protected override void OnRenderImageMargin(ToolStripRenderEventArgs e)
        {
            // Suppressed completely so no light gutter ever appears
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs e)
        {
            Rectangle r = new Rectangle(0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
            using (Pen p = new Pen(BdMenu, 1f))
            {
                e.Graphics.DrawRectangle(p, r);
            }
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs e)
        {
            int y = e.Item.ContentRectangle.Top + (e.Item.ContentRectangle.Height / 2);
            int padX = S(8);
            using (Pen p = new Pen(SepLine, 1f))
            {
                e.Graphics.DrawLine(p, padX, y, e.Item.Width - padX, y);
            }
        }

        protected override void OnRenderMenuItemBackground(ToolStripItemRenderEventArgs e)
        {
            Graphics g = e.Graphics;
            SmoothingMode prev = g.SmoothingMode;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            string tag = e.Item.Tag as string ?? string.Empty;
            Rectangle box = new Rectangle(S(4), S(1), e.Item.Width - S(8) - 1, e.Item.Height - S(2) - 1);
            int rad = S(5);

            if (tag == "Header" || !e.Item.Enabled)
            {
                g.SmoothingMode = prev;
                return;
            }

            bool hovered = e.Item.Selected || e.Item.Pressed;
            if (hovered)
            {
                Color fillCol = BgHover;
                if (tag == "OpenWin") fillCol = BgBlueHover;
                else if (tag == "UnlockAll") fillCol = BgGreenHover;
                else if (tag == "ExitApp") fillCol = BgRedHover;

                using (GraphicsPath path = MakeRoundedRect(box, rad))
                using (SolidBrush fill = new SolidBrush(fillCol))
                {
                    g.FillPath(fill, path);
                }
            }

            g.SmoothingMode = prev;
        }

        protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
        {
            Graphics g = e.Graphics;
            string tag = e.Item.Tag as string ?? string.Empty;
            bool hovered = e.Item.Enabled && (e.Item.Selected || e.Item.Pressed);
            int padLeft = S(13);
            int padRight = S(12);

            if (tag == "Header" || !e.Item.Enabled)
            {
                SmoothingMode prev = g.SmoothingMode;
                g.SmoothingMode = SmoothingMode.AntiAlias;

                Color dotCol = DotGreen;
                if (ActiveModeCode == "ReadOnly") dotCol = DotAmber;
                else if (ActiveModeCode == "Timed") dotCol = DotBlue;
                else if (ActiveModeCode != "Open") dotCol = DotRed;

                int dotSz = S(6.5f);
                int dotX = padLeft;
                int dotY = (e.Item.Height - dotSz) / 2;
                using (SolidBrush db = new SolidBrush(dotCol))
                {
                    g.FillEllipse(db, dotX, dotY, dotSz, dotSz);
                }
                g.SmoothingMode = prev;

                int tx = dotX + dotSz + S(8);
                Rectangle hdrRect = new Rectangle(tx, 0, e.Item.Width - tx - padRight, e.Item.Height);
                TextRenderer.DrawText(
                    g,
                    e.Text,
                    e.TextFont,
                    hdrRect,
                    FgMuted,
                    TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
                return;
            }

            Color fg = hovered ? FgWhite : FgBody;
            if (tag == "OpenWin")
            {
                fg = FgWhite;
            }
            else if (tag == "UnlockAll")
            {
                fg = hovered ? FgGreenHover : FgGreenIdle;
            }
            else if (tag == "ExitApp")
            {
                fg = hovered ? FgRedHover : FgRedIdle;
            }

            bool isPresetActive =
                (tag == "PresetFull" && ActiveModeCode == "Full") ||
                (tag == "PresetSafe" && ActiveModeCode == "Safe") ||
                (tag == "PresetReadOnly" && ActiveModeCode == "ReadOnly");

            if (isPresetActive)
            {
                fg = FgWhite;
                SmoothingMode prev = g.SmoothingMode;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                int dotSz = S(6);
                int dotX = e.Item.Width - padRight - dotSz;
                int dotY = (e.Item.Height - dotSz) / 2;
                using (SolidBrush ab = new SolidBrush(DotBlue))
                {
                    g.FillEllipse(ab, dotX, dotY, dotSz, dotSz);
                }
                g.SmoothingMode = prev;
                padRight += dotSz + S(6);
            }

            Rectangle txtRect = new Rectangle(padLeft, 0, e.Item.Width - padLeft - padRight, e.Item.Height);
            TextRenderer.DrawText(
                g,
                e.Text,
                e.TextFont,
                txtRect,
                fg,
                TextFormatFlags.VerticalCenter | TextFormatFlags.Left | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
    }

    // ========================================================================
    // 2. SYSTEM TRAY MANAGER (NOTIFYICON + QUICK ACTIONS)
    // ========================================================================

    internal sealed class SystemTrayManager : IDisposable
    {
        private NotifyIcon _notifyIcon;
        private ContextMenuStrip _menu;
        private DarkTrayRenderer _renderer;
        private ToolStripMenuItem _lblHeaderItem;
        private readonly float _dpiScale;
        private readonly List<Font> _ownedFonts = new List<Font>();
        private Icon _ownedTrayIcon;

        public Action OnRequestShowWindow;
        public Action OnBalloonClicked;
        public Action<string> OnRequestQuickAction;

        public SystemTrayManager() : this(true)
        {
        }

        internal SystemTrayManager(bool createNotifyIcon)
        {
            _dpiScale = DetectDpiScale();
            _renderer = new DarkTrayRenderer(_dpiScale);

            int padOuter = ScalePx(5);
            _menu = new ContextMenuStrip();
            _menu.Renderer = _renderer;
            _menu.ShowImageMargin = false;
            _menu.ShowCheckMargin = false;
            _menu.BackColor = Color.FromArgb(22, 25, 32);
            _menu.ForeColor = Color.FromArgb(244, 244, 245);
            _menu.Padding = new Padding(padOuter, padOuter, padOuter, padOuter);
            Font menuFont = new Font("Segoe UI", 9.25f, FontStyle.Regular);
            _ownedFonts.Add(menuFont);
            _menu.Font = menuFont;

            _lblHeaderItem = MakeMenuItem("Status: Terbuka", "Header", true);
            _lblHeaderItem.Enabled = false;
            _menu.Items.Add(_lblHeaderItem);
            _menu.Items.Add(MakeSeparator());

            ToolStripMenuItem miOpen = MakeMenuItem("Buka Pengaturan", "OpenWin", true);
            miOpen.Click += delegate { if (OnRequestShowWindow != null) OnRequestShowWindow(); };
            _menu.Items.Add(miOpen);

            _menu.Items.Add(MakeSeparator());

            ToolStripMenuItem miFull = MakeMenuItem("Mode Ketat (Kunci Total)", "PresetFull", false);
            miFull.Click += delegate { TriggerAction("PresetFull"); };
            _menu.Items.Add(miFull);

            ToolStripMenuItem miSafe = MakeMenuItem("Mode Kantor / Ujian", "PresetSafe", false);
            miSafe.Click += delegate { TriggerAction("PresetSafe"); };
            _menu.Items.Add(miSafe);

            ToolStripMenuItem miRo = MakeMenuItem("Mode Tempat Print (Baca Saja)", "PresetReadOnly", false);
            miRo.Click += delegate { TriggerAction("PresetReadOnly"); };
            _menu.Items.Add(miRo);

            _menu.Items.Add(MakeSeparator());

            ToolStripMenuItem miTimed = MakeMenuItem("Buka Sementara 15 Menit", "Timed15", false);
            miTimed.Click += delegate { TriggerAction("Timed15"); };
            _menu.Items.Add(miTimed);

            ToolStripMenuItem miUnlock = MakeMenuItem("Buka Semua Kunci USB", "UnlockAll", false);
            miUnlock.Click += delegate { TriggerAction("UnlockAll"); };
            _menu.Items.Add(miUnlock);

            _menu.Items.Add(MakeSeparator());

            ToolStripMenuItem miExit = MakeMenuItem("Keluar", "ExitApp", false);
            miExit.Click += delegate { TriggerAction("ExitApp"); };
            _menu.Items.Add(miExit);

            if (createNotifyIcon)
            {
                _notifyIcon = new NotifyIcon();
                Icon extracted = LoadTrayIcon(out _ownedTrayIcon);
                _notifyIcon.Icon = extracted;
                _notifyIcon.Text = BuildVersion.AppTitle;
                _notifyIcon.ContextMenuStrip = _menu;
                _notifyIcon.Visible = true;
                _notifyIcon.DoubleClick += delegate
                {
                    if (OnRequestShowWindow != null) OnRequestShowWindow();
                };
                _notifyIcon.BalloonTipClicked += delegate
                {
                    if (OnBalloonClicked != null) OnBalloonClicked();
                    else if (OnRequestShowWindow != null) OnRequestShowWindow();
                };
            }
        }

        private static float DetectDpiScale()
        {
            try
            {
                using (Graphics g = Graphics.FromHwnd(IntPtr.Zero))
                {
                    if (g.DpiX >= 72f) return g.DpiX / 96f;
                }
            }
            catch { }
            return 1.0f;
        }

        private int ScalePx(float px)
        {
            return (int)Math.Round(px * _dpiScale);
        }

        private ToolStripMenuItem MakeMenuItem(string text, string tag, bool bold)
        {
            ToolStripMenuItem item = new ToolStripMenuItem(text);
            item.Tag = tag;
            item.AutoSize = false;
            item.Size = new Size(ScalePx(232), ScalePx(tag == "Header" ? 29 : 30));
            item.Margin = new Padding(0, ScalePx(1), 0, ScalePx(1));
            if (bold)
            {
                Font bf = new Font("Segoe UI", tag == "Header" ? 8.75f : 9.25f, FontStyle.Bold);
                _ownedFonts.Add(bf);
                item.Font = bf;
            }
            return item;
        }

        private ToolStripSeparator MakeSeparator()
        {
            ToolStripSeparator sep = new ToolStripSeparator();
            sep.AutoSize = false;
            sep.Size = new Size(ScalePx(232), ScalePx(8));
            sep.Margin = Padding.Empty;
            return sep;
        }

        private void TriggerAction(string code)
        {
            if (OnRequestQuickAction != null) OnRequestQuickAction(code);
        }

        private static Icon LoadTrayIcon(out Icon ownedIconOut)
        {
            ownedIconOut = null;
            try
            {
                string exePath = Assembly.GetExecutingAssembly().Location;
                if (!string.IsNullOrEmpty(exePath) && File.Exists(exePath))
                {
                    Icon ico = Icon.ExtractAssociatedIcon(exePath);
                    if (ico != null)
                    {
                        ownedIconOut = ico;
                        return ico;
                    }
                }
            }
            catch { }
            return SystemIcons.Shield;
        }

        public void UpdateStatusText(string modeLabel)
        {
            UpdateStatusText(modeLabel, null);
        }

        public void UpdateStatusText(string modeLabel, string modeCode)
        {
            string lbl = string.IsNullOrEmpty(modeLabel) ? "Terbuka" : modeLabel;
            if (_renderer != null)
            {
                _renderer.StatusLabel = lbl;
                if (!string.IsNullOrEmpty(modeCode))
                {
                    _renderer.ActiveModeCode = modeCode;
                }
                else
                {
                    if (lbl.IndexOf("Sementara", StringComparison.OrdinalIgnoreCase) >= 0) _renderer.ActiveModeCode = "Timed";
                    else if (lbl.IndexOf("Baca Saja", StringComparison.OrdinalIgnoreCase) >= 0 || lbl.IndexOf("Print", StringComparison.OrdinalIgnoreCase) >= 0) _renderer.ActiveModeCode = "ReadOnly";
                    else if (lbl.IndexOf("Ketat", StringComparison.OrdinalIgnoreCase) >= 0) _renderer.ActiveModeCode = "Full";
                    else if (lbl.IndexOf("Kantor", StringComparison.OrdinalIgnoreCase) >= 0) _renderer.ActiveModeCode = "Safe";
                    else if (lbl.IndexOf("Terbuka", StringComparison.OrdinalIgnoreCase) >= 0 || lbl.IndexOf("Normal", StringComparison.OrdinalIgnoreCase) >= 0) _renderer.ActiveModeCode = "Open";
                    else _renderer.ActiveModeCode = "Manual";
                }
            }

            if (_lblHeaderItem != null) _lblHeaderItem.Text = "Status: " + lbl;
            if (_menu != null && _menu.Visible) _menu.Invalidate();

            if (_notifyIcon != null)
            {
                // NotifyIcon.Text strictly requires < 64 chars on Windows
                string tip = "USB Lock Management - " + lbl;
                if (tip.Length > 62) tip = tip.Substring(0, 62);
                try { _notifyIcon.Text = tip; } catch { }
            }
        }

        internal static void RenderTrayMenuPreviewPng(string outPath)
        {
            using (SystemTrayManager mgr = new SystemTrayManager(false))
            {
                mgr.UpdateStatusText("Mode Kantor / Ujian", "Safe");
                ContextMenuStrip menu = mgr._menu;
                menu.CreateControl();
                menu.PerformLayout();

                // Select "Mode Tempat Print (Baca Saja)" to verify hover rendering
                foreach (ToolStripItem it in menu.Items)
                {
                    if ((it.Tag as string) == "PresetReadOnly")
                    {
                        it.Select();
                        break;
                    }
                }

                int w = menu.Width;
                int h = menu.Height;
                using (Bitmap bmp = new Bitmap(w * 2 + 36, h + 24))
                using (Graphics g = Graphics.FromImage(bmp))
                {
                    g.Clear(Color.FromArgb(14, 16, 20));

                    // Left: hovered on "Mode Tempat Print (Baca Saja)"
                    using (Bitmap b1 = new Bitmap(w, h))
                    {
                        menu.DrawToBitmap(b1, new Rectangle(0, 0, w, h));
                        g.DrawImage(b1, 12, 12);
                    }

                    // Right: hovered on "Keluar" (danger state) + "Mode Ketat" active
                    mgr.UpdateStatusText("Terbuka", "Open");
                    foreach (ToolStripItem it in menu.Items)
                    {
                        if ((it.Tag as string) == "ExitApp")
                        {
                            it.Select();
                            break;
                        }
                    }
                    using (Bitmap b2 = new Bitmap(w, h))
                    {
                        menu.DrawToBitmap(b2, new Rectangle(0, 0, w, h));
                        g.DrawImage(b2, w + 24, 12);
                    }

                    bmp.Save(outPath, ImageFormat.Png);
                }
            }
        }

        public void ShowBalloon(string title, string message, bool isWarning)
        {
            if (_notifyIcon == null || !_notifyIcon.Visible) return;
            try
            {
                _notifyIcon.ShowBalloonTip(
                    3200,
                    string.IsNullOrEmpty(title) ? BuildVersion.AppTitle : title,
                    string.IsNullOrEmpty(message) ? "Aktif di latar belakang." : message,
                    isWarning ? ToolTipIcon.Warning : ToolTipIcon.Info);
            }
            catch { }
        }

        public void Dispose()
        {
            if (_notifyIcon != null)
            {
                try { _notifyIcon.Visible = false; } catch { }
                try { _notifyIcon.Icon = null; } catch { }
                try { _notifyIcon.Dispose(); } catch { }
                _notifyIcon = null;
            }
            if (_ownedTrayIcon != null)
            {
                try { _ownedTrayIcon.Dispose(); } catch { }
                _ownedTrayIcon = null;
            }
            if (_menu != null)
            {
                try { _menu.Dispose(); } catch { }
                _menu = null;
            }
            for (int i = 0; i < _ownedFonts.Count; i++)
            {
                try { _ownedFonts[i].Dispose(); } catch { }
            }
            _ownedFonts.Clear();
        }
    }
}
