using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Microsoft.Win32;

namespace CiscoProxyGuard
{
    public static class NativeUi
    {
        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool DestroyIcon(IntPtr hIcon);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

        [DllImport("user32.dll")]
        public static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        public static extern bool WTSRegisterSessionNotification(IntPtr hWnd, int dwFlags);

        [DllImport("wtsapi32.dll", SetLastError = true)]
        public static extern bool WTSUnRegisterSessionNotification(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern IntPtr RegisterPowerSettingNotification(IntPtr hRecipient, ref Guid PowerSettingGuid, int Flags);

        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool UnregisterPowerSettingNotification(IntPtr Handle);

        [StructLayout(LayoutKind.Sequential)]
        public struct RECT { public int Left, Top, Right, Bottom; }

        [StructLayout(LayoutKind.Sequential)]
        public struct APPBARDATA
        {
            public uint cbSize;
            public IntPtr hWnd;
            public uint uCallbackMessage;
            public uint uEdge;
            public RECT rc;
            public int lParam;
        }

        [DllImport("shell32.dll")]
        public static extern UIntPtr SHAppBarMessage(uint dwMessage, ref APPBARDATA pData);

        public static readonly Guid GUID_CONSOLE_DISPLAY_STATE = new Guid("6FE69556-704A-47A0-8F24-C28D936FDA47");

        public static Rectangle GetTaskbarRect(out uint edge)
        {
            edge = 3; // ABE_BOTTOM default
            try
            {
                var data = new APPBARDATA { cbSize = (uint)Marshal.SizeOf(typeof(APPBARDATA)) };
                if (SHAppBarMessage(5 /* ABM_GETTASKBARPOS */, ref data) != UIntPtr.Zero)
                {
                    edge = data.uEdge;
                    return Rectangle.FromLTRB(data.rc.Left, data.rc.Top, data.rc.Right, data.rc.Bottom);
                }
            }
            catch { }
            return Rectangle.Empty;
        }

        public static void ApplyWin11Corners(IntPtr hwnd, bool dark)
        {
            try
            {
                int pref = 2; // DWMWCP_ROUND
                DwmSetWindowAttribute(hwnd, 33, ref pref, sizeof(int));
                int darkMode = dark ? 1 : 0;
                DwmSetWindowAttribute(hwnd, 20, ref darkMode, sizeof(int));
            }
            catch { }
        }

        public static bool IsLightTheme()
        {
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"))
                {
                    if (key != null)
                    {
                        object v = key.GetValue("AppsUseLightTheme");
                        if (v is int) return ((int)v) == 1;
                    }
                }
            }
            catch { }
            return false;
        }
    }

    public static class VectorIcons
    {
        private static GraphicsPath CreateShieldPath(float size)
        {
            float s = size / 24f;
            var path = new GraphicsPath();
            path.AddLine(12f * s, 2f * s, 4f * s, 5.5f * s);
            path.AddLine(4f * s, 5.5f * s, 4f * s, 11.5f * s);
            path.AddBezier(4f * s, 11.5f * s, 4f * s, 16.8f * s, 7.4f * s, 21.0f * s, 12f * s, 22.4f * s);
            path.AddBezier(12f * s, 22.4f * s, 16.6f * s, 21.0f * s, 20f * s, 16.8f * s, 20f * s, 11.5f * s);
            path.AddLine(20f * s, 11.5f * s, 20f * s, 5.5f * s);
            path.CloseFigure();
            return path;
        }

        // Flyout card hero icon: crisp vector shield + thin ring spinner while working/checking
        public static void DrawStateGlyph(Graphics g, string key, RectangleF bounds, float spinAngle)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.PixelOffsetMode = PixelOffsetMode.HighQuality;
            float size = Math.Min(bounds.Width, bounds.Height);
            float s = size / 24f;
            var state = g.Save();
            g.TranslateTransform(bounds.X + (bounds.Width - size) / 2f, bounds.Y + (bounds.Height - size) / 2f);

            if (key == "reconnecting")
            {
                using (var trackPen = new Pen(Color.FromArgb(65, 56, 189, 248), 2.5f * s))
                using (var arcPen = new Pen(Color.FromArgb(56, 189, 248), 2.5f * s))
                {
                    arcPen.StartCap = LineCap.Round;
                    arcPen.EndCap = LineCap.Round;
                    RectangleF r = new RectangleF(3f * s, 3f * s, 18f * s, 18f * s);
                    g.DrawEllipse(trackPen, r);
                    g.DrawArc(arcPen, r, spinAngle, 100f);
                }
            }
            else if (key == "direct" || key == "waiting")
            {
                using (var path = CreateShieldPath(size))
                using (var pen = new Pen(Color.FromArgb(148, 163, 184), 2.1f * s))
                {
                    pen.LineJoin = LineJoin.Round;
                    g.DrawPath(pen, path);
                }
                if (key == "waiting")
                {
                    using (var b = new SolidBrush(Color.FromArgb(148, 163, 184)))
                        g.FillEllipse(b, 10f * s, 10f * s, 4f * s, 4f * s);
                }
            }
            else
            {
                Color fill = Color.FromArgb(34, 197, 94);
                if (key == "stuck") fill = Color.FromArgb(239, 68, 68);
                else if (key == "paused") fill = Color.FromArgb(245, 158, 11);
                else if (key == "manual") fill = Color.FromArgb(99, 102, 241);

                using (var path = CreateShieldPath(size))
                using (var brush = new SolidBrush(fill))
                    g.FillPath(brush, path);

                using (var whitePen = new Pen(Color.White, 2.3f * s))
                using (var whiteBrush = new SolidBrush(Color.White))
                {
                    whitePen.StartCap = LineCap.Round;
                    whitePen.EndCap = LineCap.Round;
                    whitePen.LineJoin = LineJoin.Round;

                    if (key == "protected")
                    {
                        g.DrawLines(whitePen, new[] {
                            new PointF(8.3f * s, 12.2f * s),
                            new PointF(10.8f * s, 14.7f * s),
                            new PointF(15.8f * s, 9.3f * s)
                        });
                    }
                    else if (key == "stuck")
                    {
                        g.DrawLine(whitePen, 12f * s, 7.6f * s, 12f * s, 13.0f * s);
                        g.FillEllipse(whiteBrush, 10.6f * s, 15.2f * s, 2.8f * s, 2.8f * s);
                    }
                    else if (key == "paused")
                    {
                        g.DrawLine(whitePen, 9.8f * s, 8.5f * s, 9.8f * s, 15.5f * s);
                        g.DrawLine(whitePen, 14.2f * s, 8.5f * s, 14.2f * s, 15.5f * s);
                    }
                    else if (key == "manual")
                    {
                        using (var shacklePen = new Pen(Color.White, 1.8f * s))
                            g.DrawArc(shacklePen, 9.8f * s, 7.6f * s, 4.4f * s, 5.0f * s, 180f, 180f);
                        g.FillRectangle(whiteBrush, 8.5f * s, 11.2f * s, 7.0f * s, 5.2f * s);
                    }
                }
            }
            g.Restore(state);
        }

        // Taskbar tray icon ONLY: bold big dot (distinct from Defender/Windows icons)
        public static Icon CreateTrayIcon(string key, int px)
        {
            if (px < 16) px = 16;
            using (var bmp = new Bitmap(px, px))
            using (var g = Graphics.FromImage(bmp))
            {
                g.Clear(Color.Transparent);
                g.SmoothingMode = SmoothingMode.AntiAlias;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                float s = px / 24f;
                RectangleF dotRect = new RectangleF(2.5f * s, 2.5f * s, 19f * s, 19f * s);

                Color fill = Color.FromArgb(34, 197, 94);
                Color rim  = Color.FromArgb(21, 128, 61);
                if (key == "direct" || key == "waiting") { fill = Color.FromArgb(148, 163, 184); rim = Color.FromArgb(71, 85, 105); }
                else if (key == "reconnecting")          { fill = Color.FromArgb(56, 189, 248);  rim = Color.FromArgb(2, 132, 199); }
                else if (key == "stuck")                 { fill = Color.FromArgb(239, 68, 68);   rim = Color.FromArgb(185, 28, 28); }
                else if (key == "paused")                { fill = Color.FromArgb(245, 158, 11);  rim = Color.FromArgb(180, 83, 9); }
                else if (key == "manual")                { fill = Color.FromArgb(99, 102, 241);  rim = Color.FromArgb(67, 56, 202); }

                using (var brush = new SolidBrush(fill))
                using (var pen = new Pen(rim, 1.6f * s))
                {
                    g.FillEllipse(brush, dotRect);
                    g.DrawEllipse(pen, dotRect);
                }

                IntPtr hIcon = bmp.GetHicon();
                try
                {
                    using (var temp = Icon.FromHandle(hIcon))
                        return (Icon)temp.Clone();
                }
                finally
                {
                    NativeUi.DestroyIcon(hIcon);
                }
            }
        }
    }

    public sealed class FlyoutWindow : Form
    {
        public event Action<string> PowerOrSessionEvent;
        public event Action PrimaryClicked;
        public event Action ToggleAutoClicked;
        public event Action LogsClicked;
        public event Action QuitClicked;

        private IntPtr _powerHandle = IntPtr.Zero;
        private bool _wtsRegistered = false;
        private bool _dark = true;
        private string _stateKey = "protected";
        private string _title = "Proxy On";
        private string _subtitle = "Cisco connected";
        private string _wifiText = "";
        private string _primaryLabel = "Check";
        private bool _primaryDisabled = false;
        private bool _autoOn = true;
        private string _autoLabel = "Auto-proxy";
        private bool _showSteps = false;
        private int _activeStep = 0;
        private float _spinAngle = 270f;
        private bool _hoverBtn = false;
        private bool _hoverToggle = false;
        private bool _hoverLogs = false;
        private bool _hoverQuit = false;
        private System.Windows.Forms.Timer _animTimer;
        private ToolTip _toolTip;
        private string _lastTipTarget = "";
        private bool _confirmQuit = false;
        private System.Windows.Forms.Timer _confirmTimer;

        private Rectangle _btnRect;
        private Rectangle _toggleRect;
        private Rectangle _logsRect;
        private Rectangle _quitRect;
        private float _scale = 1f;

        private Font _titleFont;
        private Font _subFont;
        private Font _stepFont;
        private Font _stepBold;
        private Font _btnFont;
        private Font _togFont;
        private Font _footFont;
        private Font _confirmFont;

        public DateTime LastDeactivatedUtc = DateTime.MinValue;

        public FlyoutWindow()
        {
            this.FormBorderStyle = FormBorderStyle.None;
            this.ShowInTaskbar = false;
            this.TopMost = true;
            this.StartPosition = FormStartPosition.Manual;
            this.DoubleBuffered = true;
            this.KeyPreview = true;
            this._dark = !NativeUi.IsLightTheme();

            using (var g = this.CreateGraphics())
                _scale = g.DpiX / 96f;

            _titleFont   = new Font("Segoe UI Semibold", 10.5f, FontStyle.Bold);
            _subFont     = new Font("Segoe UI", 8.5f, FontStyle.Regular);
            _stepFont    = new Font("Segoe UI", 7.8f, FontStyle.Regular);
            _stepBold    = new Font("Segoe UI Semibold", 7.8f, FontStyle.Bold);
            _btnFont     = new Font("Segoe UI Semibold", 8.8f, FontStyle.Bold);
            _togFont     = new Font("Segoe UI", 8.5f, FontStyle.Regular);
            _footFont    = new Font("Segoe UI", 8.2f, FontStyle.Regular);
            _confirmFont = new Font("Segoe UI Semibold", 8.0f, FontStyle.Bold);

            this.Size = new Size(S(276), S(130));
            this.Opacity = 0;
            var _ = this.Handle; // Create HWND immediately for WTS & Power hooks while hidden

            _toolTip = new ToolTip
            {
                InitialDelay = 250,
                AutoPopDelay = 5000,
                ReshowDelay = 100,
                ShowAlways = true
            };

            _animTimer = new System.Windows.Forms.Timer { Interval = 50 };
            _animTimer.Tick += (s, e) =>
            {
                if (!this.Visible || _stateKey != "reconnecting")
                {
                    _animTimer.Stop();
                    return;
                }
                _spinAngle = (_spinAngle + 18f) % 360f;
                this.Invalidate();
            };

            _confirmTimer = new System.Windows.Forms.Timer { Interval = 4000 };
            _confirmTimer.Tick += (s, e) =>
            {
                _confirmTimer.Stop();
                _confirmQuit = false;
                _hoverQuit = false;
                this.Cursor = Cursors.Default;
                if (this.Visible) this.Invalidate();
            };

            this.KeyDown += (s, e) => { if (e.KeyCode == Keys.Escape) HideFlyout(); };
            this.Deactivate += (s, e) =>
            {
                LastDeactivatedUtc = DateTime.UtcNow;
                HideFlyout();
            };
            this.MouseMove += OnFlyoutMouseMove;
            this.MouseLeave += (s, e) =>
            {
                _hoverBtn = _hoverToggle = _hoverLogs = _hoverQuit = false;
                _lastTipTarget = "";
                try { _toolTip.SetToolTip(this, ""); } catch { }
                this.Cursor = Cursors.Default;
                this.Invalidate();
            };
            this.MouseClick += OnFlyoutMouseClick;
        }

        private int S(float px) { return (int)Math.Round(px * _scale); }

        private void SyncAnimTimer()
        {
            if (_animTimer == null) return;
            bool shouldRun = this.Visible && _stateKey == "reconnecting";
            if (shouldRun) { if (!_animTimer.Enabled) _animTimer.Start(); }
            else { if (_animTimer.Enabled) _animTimer.Stop(); }
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeUi.ApplyWin11Corners(this.Handle, _dark);
            try { _wtsRegistered = NativeUi.WTSRegisterSessionNotification(this.Handle, 0); } catch { }
            try
            {
                Guid g = NativeUi.GUID_CONSOLE_DISPLAY_STATE;
                _powerHandle = NativeUi.RegisterPowerSettingNotification(this.Handle, ref g, 0);
            }
            catch { }
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            if (_wtsRegistered) { try { NativeUi.WTSUnRegisterSessionNotification(this.Handle); } catch { } _wtsRegistered = false; }
            if (_powerHandle != IntPtr.Zero) { try { NativeUi.UnregisterPowerSettingNotification(_powerHandle); } catch { } _powerHandle = IntPtr.Zero; }
            base.OnHandleDestroyed(e);
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                if (_animTimer != null) { _animTimer.Dispose(); _animTimer = null; }
                if (_confirmTimer != null) { _confirmTimer.Dispose(); _confirmTimer = null; }
                if (_toolTip != null) { _toolTip.Dispose(); _toolTip = null; }
                foreach (var f in new[] { _titleFont, _subFont, _stepFont, _stepBold, _btnFont, _togFont, _footFont, _confirmFont })
                {
                    if (f != null) { try { f.Dispose(); } catch { } }
                }
            }
            base.Dispose(disposing);
        }

        protected override void WndProc(ref Message m)
        {
            const int WM_WTSSESSION_CHANGE = 0x02B1;
            const int WM_POWERBROADCAST = 0x0218;
            const int PBT_POWERSETTINGCHANGE = 0x8013;
            const int PBT_APMRESUMEAUTOMATIC = 0x0012;
            const int WTS_SESSION_LOCK = 0x7;
            const int WTS_SESSION_UNLOCK = 0x8;

            if (m.Msg == WM_WTSSESSION_CHANGE)
            {
                int w = unchecked((int)m.WParam.ToInt64());
                if (w == WTS_SESSION_LOCK && PowerOrSessionEvent != null) PowerOrSessionEvent("SessionLock");
                else if (w == WTS_SESSION_UNLOCK && PowerOrSessionEvent != null) PowerOrSessionEvent("SessionUnlock");
            }
            else if (m.Msg == WM_POWERBROADCAST)
            {
                int w = unchecked((int)m.WParam.ToInt64());
                if (w == PBT_APMRESUMEAUTOMATIC && PowerOrSessionEvent != null)
                {
                    PowerOrSessionEvent("PowerResume");
                }
                else if (w == PBT_POWERSETTINGCHANGE && m.LParam != IntPtr.Zero)
                {
                    try
                    {
                        Guid g = (Guid)Marshal.PtrToStructure(m.LParam, typeof(Guid));
                        if (g == NativeUi.GUID_CONSOLE_DISPLAY_STATE)
                        {
                            byte displayState = Marshal.ReadByte(m.LParam, 20);
                            if (PowerOrSessionEvent != null)
                                PowerOrSessionEvent(displayState == 0 ? "DisplayOff" : "DisplayOn");
                        }
                    }
                    catch { }
                }
            }
            base.WndProc(ref m);
        }

        public void UpdateModel(string key, string title, string subtitle, string wifi, string primaryLabel, bool autoOn, string autoLabel, bool showSteps, int activeStep)
        {
            _dark = !NativeUi.IsLightTheme();
            _stateKey = key ?? "direct";
            _title = title ?? "";
            _subtitle = subtitle ?? "";
            _wifiText = string.IsNullOrEmpty(wifi) ? "No Wi-Fi" : wifi;
            _primaryLabel = primaryLabel ?? "Check";
            _primaryDisabled = (_stateKey == "reconnecting");
            if (_primaryDisabled && _hoverBtn)
            {
                _hoverBtn = false;
                if (!_hoverToggle && !_hoverLogs && !_hoverQuit) this.Cursor = Cursors.Default;
            }
            _autoOn = autoOn;
            _autoLabel = autoLabel ?? "Auto-proxy";
            _showSteps = showSteps;
            _activeStep = activeStep;

            int desiredH = _showSteps ? S(162) : S(130);
            if (this.Height != desiredH)
            {
                int oldH = this.Height;
                this.Size = new Size(S(276), desiredH);
                if (this.Visible)
                {
                    // Keep bottom edge anchored without teleporting to the current cursor position
                    Rectangle wa = Screen.FromControl(this).WorkingArea;
                    int newTop = Math.Max(wa.Top + S(12), this.Top + (oldH - desiredH));
                    this.Top = newTop;
                }
            }

            SyncAnimTimer();

            if (this.Visible) this.Invalidate();
        }

        public void PositionNearTaskbar()
        {
            Point cursor = Cursor.Position;
            Screen scr = Screen.FromPoint(cursor);
            Rectangle wa = scr.WorkingArea;
            Rectangle bounds = scr.Bounds;
            uint edge;
            Rectangle tb = NativeUi.GetTaskbarRect(out edge);
            int gap = S(12);
            bool tbOnThisScreen = !tb.IsEmpty && tb.IntersectsWith(bounds);

            int x, y;
            if (tbOnThisScreen && edge == 1 /* Top */)
            {
                x = cursor.X - (this.Width / 2);
                int topAnchor = Math.Max(wa.Top, tb.Bottom);
                if (topAnchor < bounds.Top + S(52)) topAnchor = bounds.Top + S(52);
                y = topAnchor + gap;
            }
            else if (tbOnThisScreen && edge == 0 /* Left */)
            {
                x = Math.Max(wa.Left, tb.Right) + gap;
                y = cursor.Y - (this.Height / 2);
            }
            else if (tbOnThisScreen && edge == 2 /* Right */)
            {
                x = Math.Min(wa.Right, tb.Left) - this.Width - gap;
                y = cursor.Y - (this.Height / 2);
            }
            else
            {
                int bottomAnchor = wa.Bottom;
                if (tbOnThisScreen && tb.Top > bounds.Top + bounds.Height / 2 && tb.Height >= S(36))
                    bottomAnchor = Math.Min(bottomAnchor, tb.Top);
                if (bottomAnchor > bounds.Bottom - S(52))
                    bottomAnchor = bounds.Bottom - S(52);
                x = cursor.X - (this.Width / 2);
                y = bottomAnchor - this.Height - gap;
            }

            int maxX = wa.Right - this.Width - gap;
            int minX = wa.Left + gap;
            if (x > maxX) x = maxX;
            if (x < minX) x = minX;
            if (y < wa.Top + gap) y = wa.Top + gap;
            if (y + this.Height > bounds.Bottom - gap) y = bounds.Bottom - this.Height - gap;

            this.Location = new Point(x, y);
        }

        public void ToggleFlyout()
        {
            if (this.Visible)
            {
                HideFlyout();
                return;
            }
            if ((DateTime.UtcNow - LastDeactivatedUtc).TotalMilliseconds < 220)
                return;

            _dark = !NativeUi.IsLightTheme();
            NativeUi.ApplyWin11Corners(this.Handle, _dark);
            PositionNearTaskbar();
            this.Opacity = 1;
            this.Show();
            SyncAnimTimer();
            try { NativeUi.SetForegroundWindow(this.Handle); } catch { }
            this.Activate();
            this.Invalidate();
        }

        public void HideFlyout()
        {
            _confirmQuit = false;
            _hoverBtn = _hoverToggle = _hoverLogs = _hoverQuit = false;
            _lastTipTarget = "";
            this.Cursor = Cursors.Default;
            try { if (_toolTip != null) _toolTip.SetToolTip(this, ""); } catch { }
            if (_confirmTimer != null) _confirmTimer.Stop();
            this.Hide();
            SyncAnimTimer();
        }

        private void OnFlyoutMouseMove(object sender, MouseEventArgs e)
        {
            bool b = !_primaryDisabled && _btnRect.Contains(e.Location);
            bool t = _toggleRect.Contains(e.Location);
            bool l = _logsRect.Contains(e.Location);
            bool q = _quitRect.Contains(e.Location);
            if (b != _hoverBtn || t != _hoverToggle || l != _hoverLogs || q != _hoverQuit)
            {
                _hoverBtn = b; _hoverToggle = t; _hoverLogs = l; _hoverQuit = q;
                this.Cursor = (b || t || l || q) ? Cursors.Hand : Cursors.Default;
                string tipTarget = q ? "quit" : (l ? "logs" : (t ? "toggle" : ""));
                if (tipTarget != _lastTipTarget)
                {
                    _lastTipTarget = tipTarget;
                    if (q) _toolTip.SetToolTip(this, "Stop watching Cisco & exit");
                    else if (l) _toolTip.SetToolTip(this, "Open activity log");
                    else if (t) _toolTip.SetToolTip(this, "Switch proxy with Cisco");
                    else _toolTip.SetToolTip(this, "");
                }
                this.Invalidate();
            }
        }

        private void OnFlyoutMouseClick(object sender, MouseEventArgs e)
        {
            if (e.Button != MouseButtons.Left) return;
            if (_quitRect.Contains(e.Location))
            {
                if (!_confirmQuit)
                {
                    _confirmQuit = true;
                    _confirmTimer.Stop();
                    _confirmTimer.Start();
                    this.Invalidate();
                    return;
                }
                _confirmQuit = false;
                _confirmTimer.Stop();
                if (QuitClicked != null) { HideFlyout(); QuitClicked(); }
                return;
            }
            if (_confirmQuit)
            {
                _confirmQuit = false;
                _confirmTimer.Stop();
                this.Invalidate();
            }
            if (!_primaryDisabled && _btnRect.Contains(e.Location) && PrimaryClicked != null) PrimaryClicked();
            else if (_toggleRect.Contains(e.Location) && ToggleAutoClicked != null) ToggleAutoClicked();
            else if (_logsRect.Contains(e.Location) && LogsClicked != null) { HideFlyout(); LogsClicked(); }
        }

        private static GraphicsPath RoundRect(Rectangle r, int radius)
        {
            int d = radius * 2;
            var p = new GraphicsPath();
            p.AddArc(r.X, r.Y, d, d, 180, 90);
            p.AddArc(r.Right - d, r.Y, d, d, 270, 90);
            p.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
            p.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
            p.CloseFigure();
            return p;
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

            Color bg       = _dark ? Color.FromArgb(32, 32, 32)   : Color.FromArgb(249, 249, 249);
            Color border   = _dark ? Color.FromArgb(58, 58, 58)   : Color.FromArgb(218, 218, 218);
            Color divider  = _dark ? Color.FromArgb(48, 48, 48)   : Color.FromArgb(230, 230, 230);
            Color fg       = _dark ? Color.FromArgb(244, 244, 245): Color.FromArgb(24, 24, 27);
            Color muted    = _dark ? Color.FromArgb(161, 161, 170): Color.FromArgb(113, 113, 122);
            Color btnSec   = _dark ? Color.FromArgb(46, 46, 50)   : Color.FromArgb(234, 234, 238);
            Color btnSecHv = _dark ? Color.FromArgb(58, 58, 63)   : Color.FromArgb(222, 222, 228);

            g.Clear(bg);
            using (var pen = new Pen(border, 1f))
                g.DrawRectangle(pen, 0, 0, this.Width - 1, this.Height - 1);

            int pad = S(14);
            int y = S(12);

            // Row 1: Shield/Spinner badge + Headline + Subtitle
            Rectangle icoBox = new Rectangle(pad, y, S(34), S(34));
            Color icoBg = Color.FromArgb(32, 34, 197, 94);
            if (_stateKey == "reconnecting") icoBg = Color.FromArgb(32, 56, 189, 248);
            else if (_stateKey == "stuck") icoBg = Color.FromArgb(36, 239, 68, 68);
            else if (_stateKey == "paused") icoBg = Color.FromArgb(36, 245, 158, 11);
            else if (_stateKey == "manual") icoBg = Color.FromArgb(38, 99, 102, 241);
            else if (_stateKey == "direct" || _stateKey == "waiting") icoBg = Color.FromArgb(32, 148, 163, 184);

            using (var rp = RoundRect(icoBox, S(8)))
            using (var br = new SolidBrush(icoBg))
                g.FillPath(br, rp);

            VectorIcons.DrawStateGlyph(g, _stateKey, new RectangleF(icoBox.X + S(7), icoBox.Y + S(7), S(20), S(20)), _spinAngle);

            int textX = icoBox.Right + S(11);
            int textW = this.Width - textX - pad;
            TextRenderer.DrawText(g, _title, _titleFont, new Rectangle(textX, y, textW, S(19)), fg, TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
            TextRenderer.DrawText(g, _subtitle, _subFont, new Rectangle(textX, y + S(19), textW, S(16)), muted, TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);

            y = icoBox.Bottom + S(11);

            // Optional inset 4-segment progress pills (ONLY during Reconnecting)
            if (_showSteps)
            {
                string[] labels = new[] { "Proxy", "Wi-Fi", "Cisco", "On" };
                int gap = S(5);
                int segW = (this.Width - pad * 2 - gap * 3) / 4;
                int barH = Math.Max(3, S(3));
                for (int i = 0; i < 4; i++)
                {
                    int stepNum = i + 1;
                    int sx = pad + i * (segW + gap);
                    Rectangle barRect = new Rectangle(sx, y, segW, barH);
                    Color barColor = btnSec;
                    Color lblColor = muted;
                    Font lf = _stepFont;

                    if (stepNum < _activeStep)
                    {
                        barColor = Color.FromArgb(34, 197, 94);
                        lblColor = Color.FromArgb(34, 197, 94);
                    }
                    else if (stepNum == _activeStep)
                    {
                        double pulse = 0.55 + 0.45 * Math.Sin(_spinAngle * Math.PI / 90.0);
                        barColor = Color.FromArgb((int)(255 * pulse), 56, 189, 248);
                        lblColor = fg;
                        lf = _stepBold;
                    }

                    using (var br = new SolidBrush(barColor))
                        g.FillRectangle(br, barRect);

                    TextRenderer.DrawText(g, labels[i], lf, new Rectangle(sx, y + barH + S(4), segW, S(15)), lblColor, TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding);
                }
                y += S(30);
            }

            // Row 2: Primary Button + Auto-proxy Toggle Switch
            int btnH = S(30);
            int toggleAreaW = S(106);
            _btnRect = new Rectangle(pad, y, this.Width - pad * 2 - toggleAreaW - S(10), btnH);

            Color btnBg = (!_primaryDisabled && _hoverBtn) ? btnSecHv : btnSec;
            Color btnFg = _primaryDisabled ? muted : fg;
            if (_stateKey == "stuck") { btnBg = (!_primaryDisabled && _hoverBtn) ? Color.FromArgb(220, 38, 38) : Color.FromArgb(239, 68, 68); btnFg = Color.White; }
            else if (_stateKey == "manual") { btnBg = (!_primaryDisabled && _hoverBtn) ? Color.FromArgb(79, 70, 229) : Color.FromArgb(99, 102, 241); btnFg = Color.White; }

            using (var bp = RoundRect(_btnRect, S(7)))
            using (var br = new SolidBrush(btnBg))
                g.FillPath(br, bp);

            TextRenderer.DrawText(g, _primaryLabel, _btnFont, _btnRect, btnFg, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);

            _toggleRect = new Rectangle(this.Width - pad - toggleAreaW, y, toggleAreaW, btnH);
            int swW = S(34);
            int swH = S(18);
            Rectangle swRect = new Rectangle(_toggleRect.Right - swW, y + (btnH - swH) / 2, swW, swH);
            Color swColor = _autoOn ? Color.FromArgb(34, 197, 94) : (_dark ? Color.FromArgb(72, 72, 78) : Color.FromArgb(190, 190, 198));
            using (var sp = RoundRect(swRect, swH / 2))
            using (var br = new SolidBrush(swColor))
                g.FillPath(br, sp);

            int knobD = swH - S(4);
            int knobX = _autoOn ? (swRect.Right - knobD - S(2)) : (swRect.X + S(2));
            using (var br = new SolidBrush(Color.White))
                g.FillEllipse(br, knobX, swRect.Y + S(2), knobD, knobD);

            Rectangle lblR = new Rectangle(_toggleRect.X, y, _toggleRect.Width - swW - S(6), btnH);
            TextRenderer.DrawText(g, _autoLabel, _togFont, lblR, _hoverToggle ? fg : muted, TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);

            // Row 3: Footer divider + Wi-Fi name + Logs + IEC power icon (with 2-click Exit? confirm)
            int footY = this.Height - S(30);
            using (var pen = new Pen(divider, 1f))
                g.DrawLine(pen, 0, footY, this.Width, footY);

            int footH = S(30);
            int qW = _confirmQuit ? S(42) : S(22);
            int qH = S(22);
            _quitRect = new Rectangle(this.Width - pad - qW, footY + (footH - qH) / 2, qW, qH);
            _logsRect = new Rectangle(_quitRect.X - S(38), footY, S(34), footH);
            Rectangle wifiRect = new Rectangle(pad, footY, _logsRect.X - pad - S(6), footH);

            TextRenderer.DrawText(g, _wifiText, _footFont, wifiRect, muted, TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
            TextRenderer.DrawText(g, "Logs", _footFont, _logsRect, _hoverLogs ? fg : muted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);

            if (_confirmQuit)
            {
                using (var rp = RoundRect(_quitRect, S(5)))
                using (var hb = new SolidBrush(Color.FromArgb(239, 68, 68)))
                    g.FillPath(hb, rp);
                TextRenderer.DrawText(g, "Exit?", _confirmFont, _quitRect, Color.White, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
            }
            else
            {
                if (_hoverQuit)
                {
                    using (var rp = RoundRect(_quitRect, S(5)))
                    using (var hb = new SolidBrush(Color.FromArgb(40, 239, 68, 68)))
                        g.FillPath(hb, rp);
                }

                Color pwrColor = _hoverQuit ? Color.FromArgb(239, 68, 68) : muted;
                float cx = _quitRect.X + _quitRect.Width / 2f;
                float cy = _quitRect.Y + _quitRect.Height / 2f;
                float r = S(5.2f);
                using (var pPen = new Pen(pwrColor, Math.Max(1.4f, 1.5f * _scale)))
                {
                    pPen.StartCap = LineCap.Round;
                    pPen.EndCap = LineCap.Round;
                    g.DrawArc(pPen, cx - r, cy - r, r * 2f, r * 2f, -55f, 290f);
                    g.DrawLine(pPen, cx, cy - r - S(1.4f), cx, cy - S(0.6f));
                }
            }
        }
    }
}
