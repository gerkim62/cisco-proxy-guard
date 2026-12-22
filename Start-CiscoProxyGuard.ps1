<#
.SYNOPSIS
  Cisco Proxy Guard v4 — Low-CPU C# event host + Windows 11 tray flyout UI.
.DESCRIPTION
  - Event-driven compiled C# host (0% idle polling): EventLogWatcher -> Form.BeginInvoke,
    RegNotifyChangeKeyValue for instant manual-proxy detection, WTSRegisterSessionNotification
    + RegisterPowerSettingNotification (Modern Standby display on/off), and async C# TCP probes.
  - Native Windows 11 left-click flyout card (auto Dark/Light theme, rounded corners, DPI-aware,
    crisp vector shield tray icons, 4-segment inset progress pills during recovery).
  - Never modifies ProxyOverride (bypass list) or ProxyServer; zero admin required.
#>
[CmdletBinding()]
param(
    [string]$ProxyHost = '',
    [int]$ProxyPort = 0,
    [switch]$SyncOnStart
)

$ErrorActionPreference = 'Stop'

# Single-instance guard (user-scoped, no admin required)
$createdNew = $false
$mutex = New-Object System.Threading.Mutex($true, 'Local\CiscoProxyGuard_SingleInstance', [ref]$createdNew)
if (-not $createdNew) {
    exit 0
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

Import-Module (Join-Path $PSScriptRoot 'CiscoProxyGuard.psm1') -Force

# Logging setup (%LOCALAPPDATA%\CiscoProxyGuard\watcher.log)
$logDir = Join-Path $env:LOCALAPPDATA 'CiscoProxyGuard'
if (-not (Test-Path $logDir)) {
    New-Item -Path $logDir -ItemType Directory -Force | Out-Null
}
$logPath = Join-Path $logDir 'watcher.log'

function Write-GuardLog {
    param([string]$Message)
    try {
        if ((Test-Path $logPath) -and ((Get-Item $logPath).Length -gt 524288)) {
            $tail = Get-Content -Path $logPath -Tail 250 -ErrorAction SilentlyContinue
            Set-Content -Path $logPath -Value $tail -Encoding UTF8
        }
        Add-Content -Path $logPath -Value ("$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff')  $Message") -Encoding UTF8
    } catch {}
}

# Compiled C# v4 host: DPI awareness, Win11 rounded corners, WTS Lock/Unlock, Display On/Off,
# EventLogWatcher push, RegNotifyChangeKeyValue, async C# TCP probe, and crisp GDI+ vector icons.
if (-not ([System.Management.Automation.PSTypeName]'CiscoProxyGuard.FlyoutWindowV4').Type) {
    Add-Type -ReferencedAssemblies 'System.Core', 'System.Drawing', 'System.Windows.Forms' -TypeDefinition @'
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace CiscoProxyGuard
{
    public sealed class SignalV4
    {
        public string Source;
        public int EventId;
        public string Payload;
        public DateTime TimestampUtc;
    }

    public static class NativeUiV4
    {
        [DllImport("user32.dll", SetLastError = true)]
        public static extern bool DestroyIcon(IntPtr hIcon);

        [DllImport("user32.dll")]
        public static extern bool SetProcessDPIAware();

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

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern int RegOpenKeyEx(UIntPtr hKey, string subKey, uint ulOptions, int samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern int RegNotifyChangeKeyValue(IntPtr hKey, bool bWatchSubtree, uint dwNotifyFilter, IntPtr hEvent, bool fAsynchronous);

        [DllImport("advapi32.dll", SetLastError = true)]
        public static extern int RegCloseKey(IntPtr hKey);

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

        public static Rectangle GetTaskbarRect()
        {
            try
            {
                var data = new APPBARDATA { cbSize = (uint)Marshal.SizeOf(typeof(APPBARDATA)) };
                if (SHAppBarMessage(5 /* ABM_GETTASKBARPOS */, ref data) != UIntPtr.Zero)
                {
                    return Rectangle.FromLTRB(data.rc.Left, data.rc.Top, data.rc.Right, data.rc.Bottom);
                }
            }
            catch { }
            return Rectangle.Empty;
        }

        public static readonly Guid GUID_CONSOLE_DISPLAY_STATE = new Guid("6FE69556-704A-47A0-8F24-C28D936FDA47");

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

    public static class VectorIconsV4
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

        // Flyout card hero icon: crisp vector shield + thin ring spinner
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

        // Taskbar tray icon ONLY: clean bold big dot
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
                    NativeUiV4.DestroyIcon(hIcon);
                }
            }
        }
    }

    public sealed class FlyoutWindowV4 : Form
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

        public DateTime LastDeactivatedUtc = DateTime.MinValue;

        public FlyoutWindowV4()
        {
            this.FormBorderStyle = FormBorderStyle.None;
            this.ShowInTaskbar = false;
            this.TopMost = true;
            this.StartPosition = FormStartPosition.Manual;
            this.DoubleBuffered = true;
            this.KeyPreview = true;
            this._dark = !NativeUiV4.IsLightTheme();

            using (var g = this.CreateGraphics())
                _scale = g.DpiX / 96f;

            this.Size = new Size(S(276), S(128));
            this.Opacity = 0;
            // Create window handle immediately so WTS & Power notifications attach even while hidden
            var _ = this.Handle;

            _toolTip = new ToolTip();
            _toolTip.InitialDelay = 250;
            _toolTip.AutoPopDelay = 5000;
            _toolTip.ReshowDelay = 100;
            _toolTip.ShowAlways = true;

            _animTimer = new System.Windows.Forms.Timer();
            _animTimer.Interval = 50;
            _animTimer.Tick += (s, e) =>
            {
                _spinAngle = (_spinAngle + 18f) % 360f;
                if (this.Visible) this.Invalidate();
            };

            _confirmTimer = new System.Windows.Forms.Timer();
            _confirmTimer.Interval = 4000;
            _confirmTimer.Tick += (s, e) =>
            {
                _confirmTimer.Stop();
                _confirmQuit = false;
                if (this.Visible) this.Invalidate();
            };

            this.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Escape) HideFlyout();
            };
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

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            NativeUiV4.ApplyWin11Corners(this.Handle, _dark);
            try { _wtsRegistered = NativeUiV4.WTSRegisterSessionNotification(this.Handle, 0); } catch { }
            try
            {
                Guid g = NativeUiV4.GUID_CONSOLE_DISPLAY_STATE;
                _powerHandle = NativeUiV4.RegisterPowerSettingNotification(this.Handle, ref g, 0);
            }
            catch { }
        }

        protected override void OnHandleDestroyed(EventArgs e)
        {
            if (_wtsRegistered) { try { NativeUiV4.WTSUnRegisterSessionNotification(this.Handle); } catch { } _wtsRegistered = false; }
            if (_powerHandle != IntPtr.Zero) { try { NativeUiV4.UnregisterPowerSettingNotification(_powerHandle); } catch { } _powerHandle = IntPtr.Zero; }
            base.OnHandleDestroyed(e);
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
                int w = m.WParam.ToInt32();
                if (w == WTS_SESSION_LOCK && PowerOrSessionEvent != null) PowerOrSessionEvent("SessionLock");
                else if (w == WTS_SESSION_UNLOCK && PowerOrSessionEvent != null) PowerOrSessionEvent("SessionUnlock");
            }
            else if (m.Msg == WM_POWERBROADCAST)
            {
                int w = m.WParam.ToInt32();
                if (w == PBT_APMRESUMEAUTOMATIC && PowerOrSessionEvent != null)
                {
                    PowerOrSessionEvent("PowerResume");
                }
                else if (w == PBT_POWERSETTINGCHANGE && m.LParam != IntPtr.Zero)
                {
                    try
                    {
                        // POWERBROADCAST_SETTING: Guid (16) + DWORD DataLength (4) + byte Data[0]
                        Guid g = (Guid)Marshal.PtrToStructure(m.LParam, typeof(Guid));
                        if (g == NativeUiV4.GUID_CONSOLE_DISPLAY_STATE)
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
            _dark = !NativeUiV4.IsLightTheme();
            _stateKey = key ?? "direct";
            _title = title ?? "";
            _subtitle = subtitle ?? "";
            _wifiText = string.IsNullOrEmpty(wifi) ? "No Wi-Fi" : wifi;
            _primaryLabel = primaryLabel ?? "Fix Now";
            _primaryDisabled = (_stateKey == "reconnecting");
            _autoOn = autoOn;
            _autoLabel = autoLabel ?? "Auto";
            _showSteps = showSteps;
            _activeStep = activeStep;

            int desiredH = _showSteps ? S(162) : S(130);
            if (this.Height != desiredH)
            {
                this.Size = new Size(S(276), desiredH);
                if (this.Visible) PositionNearTaskbar();
            }

            if (_stateKey == "reconnecting") { if (!_animTimer.Enabled) _animTimer.Start(); }
            else { if (_animTimer.Enabled) _animTimer.Stop(); }

            if (this.Visible) this.Invalidate();
        }

        public void PositionNearTaskbar()
        {
            Point cursor = Cursor.Position;
            Screen scr = Screen.FromPoint(cursor);
            Rectangle wa = scr.WorkingArea;
            Rectangle bounds = scr.Bounds;
            Rectangle tb = NativeUiV4.GetTaskbarRect();
            int gap = S(12);

            // Compute safe top edge strictly above taskbar (works with normal, auto-hide, or overflow tray clicks)
            int bottomAnchor = wa.Bottom;
            if (!tb.IsEmpty && tb.IntersectsWith(bounds) && tb.Top > bounds.Top + bounds.Height / 2 && tb.Height >= S(36))
            {
                bottomAnchor = Math.Min(bottomAnchor, tb.Top);
            }
            if (bottomAnchor > bounds.Bottom - S(52))
            {
                // Auto-hide taskbar: reserve full 52 logical px taskbar height so flyout always floats cleanly above it
                bottomAnchor = bounds.Bottom - S(52);
            }

            int x = cursor.X - (this.Width / 2);
            int maxX = wa.Right - this.Width - gap;
            int minX = wa.Left + gap;
            if (x > maxX) x = maxX;
            if (x < minX) x = minX;

            int y = bottomAnchor - this.Height - gap;
            if (y < wa.Top + gap) y = wa.Top + gap;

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

            _dark = !NativeUiV4.IsLightTheme();
            NativeUiV4.ApplyWin11Corners(this.Handle, _dark);
            PositionNearTaskbar();
            this.Opacity = 1;
            this.Show();
            this.Activate();
            this.Invalidate();
        }

        public void HideFlyout()
        {
            _confirmQuit = false;
            if (_confirmTimer != null) _confirmTimer.Stop();
            this.Hide();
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

            // Row 1: Icon badge + Headline + Subtitle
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

            VectorIconsV4.DrawStateGlyph(g, _stateKey, new RectangleF(icoBox.X + S(7), icoBox.Y + S(7), S(20), S(20)), _spinAngle);

            int textX = icoBox.Right + S(11);
            int textW = this.Width - textX - pad;
            using (var titleFont = new Font("Segoe UI Semibold", 10.5f, FontStyle.Bold))
            using (var subFont = new Font("Segoe UI", 8.5f, FontStyle.Regular))
            {
                TextRenderer.DrawText(g, _title, titleFont, new Rectangle(textX, y, textW, S(19)), fg, TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
                TextRenderer.DrawText(g, _subtitle, subFont, new Rectangle(textX, y + S(19), textW, S(16)), muted, TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
            }

            y = icoBox.Bottom + S(11);

            // Optional inset 4-segment progress pills (ONLY during Reconnecting)
            if (_showSteps)
            {
                string[] labels = new[] { "Proxy", "Wi-Fi", "Cisco", "On" };
                int gap = S(5);
                int segW = (this.Width - pad * 2 - gap * 3) / 4;
                int barH = Math.Max(3, S(3));
                using (var stepFont = new Font("Segoe UI", 7.8f, FontStyle.Regular))
                using (var stepBold = new Font("Segoe UI Semibold", 7.8f, FontStyle.Bold))
                {
                    for (int i = 0; i < 4; i++)
                    {
                        int stepNum = i + 1;
                        int sx = pad + i * (segW + gap);
                        Rectangle barRect = new Rectangle(sx, y, segW, barH);
                        Color barColor = btnSec;
                        Color lblColor = muted;
                        Font lf = stepFont;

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
                            lf = stepBold;
                        }

                        using (var br = new SolidBrush(barColor))
                            g.FillRectangle(br, barRect);

                        TextRenderer.DrawText(g, labels[i], lf, new Rectangle(sx, y + barH + S(4), segW, S(15)), lblColor, TextFormatFlags.HorizontalCenter | TextFormatFlags.NoPadding);
                    }
                }
                y += S(30);
            }

            // Row 2: Primary Button + Auto-proxy Toggle Switch
            int btnH = S(30);
            int toggleAreaW = S(106);
            _btnRect = new Rectangle(pad, y, this.Width - pad * 2 - toggleAreaW - S(10), btnH);

            Color btnBg = _hoverBtn ? btnSecHv : btnSec;
            Color btnFg = _primaryDisabled ? muted : fg;
            if (_stateKey == "stuck") { btnBg = _hoverBtn ? Color.FromArgb(220, 38, 38) : Color.FromArgb(239, 68, 68); btnFg = Color.White; }
            else if (_stateKey == "manual") { btnBg = _hoverBtn ? Color.FromArgb(79, 70, 229) : Color.FromArgb(99, 102, 241); btnFg = Color.White; }

            using (var bp = RoundRect(_btnRect, S(7)))
            using (var br = new SolidBrush(btnBg))
                g.FillPath(br, bp);

            using (var btnFont = new Font("Segoe UI Semibold", 8.8f, FontStyle.Bold))
                TextRenderer.DrawText(g, _primaryLabel, btnFont, _btnRect, btnFg, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);

            // Auto toggle switch on right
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

            using (var togFont = new Font("Segoe UI", 8.5f, FontStyle.Regular))
            {
                Rectangle lblR = new Rectangle(_toggleRect.X, y, _toggleRect.Width - swW - S(6), btnH);
                TextRenderer.DrawText(g, _autoLabel, togFont, lblR, _hoverToggle ? fg : muted, TextFormatFlags.Right | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
            }

            // Row 3: Footer divider + Wi-Fi name + Logs + Power-off icon
            int footY = this.Height - S(30);
            using (var pen = new Pen(divider, 1f))
                g.DrawLine(pen, 0, footY, this.Width, footY);

            int footH = S(30);
            using (var footFont = new Font("Segoe UI", 8.2f, FontStyle.Regular))
            using (var confirmFont = new Font("Segoe UI Semibold", 8.0f, FontStyle.Bold))
            {
                int qW = _confirmQuit ? S(42) : S(22);
                int qH = S(22);
                _quitRect = new Rectangle(this.Width - pad - qW, footY + (footH - qH) / 2, qW, qH);
                _logsRect = new Rectangle(_quitRect.X - S(38), footY, S(34), footH);
                Rectangle wifiRect = new Rectangle(pad, footY, _logsRect.X - pad - S(6), footH);

                TextRenderer.DrawText(g, _wifiText, footFont, wifiRect, muted, TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPadding);
                TextRenderer.DrawText(g, "Logs", footFont, _logsRect, _hoverLogs ? fg : muted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);

                if (_confirmQuit)
                {
                    using (var rp = RoundRect(_quitRect, S(5)))
                    using (var hb = new SolidBrush(Color.FromArgb(239, 68, 68)))
                        g.FillPath(hb, rp);
                    TextRenderer.DrawText(g, "Exit?", confirmFont, _quitRect, Color.White, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding);
                }
                else
                {
                    if (_hoverQuit)
                    {
                        using (var rp = RoundRect(_quitRect, S(5)))
                        using (var hb = new SolidBrush(Color.FromArgb(40, 239, 68, 68)))
                            g.FillPath(hb, rp);
                    }

                    // Crisp vector IEC power symbol (open circle + top vertical bar)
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

    public sealed class GuardHostV4 : IDisposable
    {
        private readonly ConcurrentQueue<SignalV4> _queue = new ConcurrentQueue<SignalV4>();
        private readonly Control _uiControl;
        private readonly Action _wakeUi;
        private readonly EventLogWatcher _ciscoWatcher;
        private readonly EventLogWatcher _churnWatcher;
        private readonly EventLogWatcher _wlanWatcher;
        private readonly EventLogWatcher _netWatcher;
        private volatile string _probeHost;
        private volatile int _probePort;
        private readonly int _probeTimeoutMs;
        private readonly System.Threading.Timer _healthTimer;
        private readonly ManualResetEventSlim _stopEvent = new ManualResetEventSlim(false);
        private Thread _regThread;
        private IntPtr _regKey = IntPtr.Zero;
        private int _wakeScheduled = 0;
        private int _probeBusy = 0;
        private volatile bool _probeEnabled = true;
        private volatile bool _lastProbeOk = true;
        private volatile bool _disposed = false;

        public GuardHostV4(
            Control uiControl,
            Action wakeUi,
            EventLogWatcher ciscoWatcher,
            EventLogWatcher churnWatcher,
            EventLogWatcher wlanWatcher,
            EventLogWatcher netWatcher,
            string probeHost,
            int probePort,
            int probeTimeoutMs)
        {
            _uiControl = uiControl;
            _wakeUi = wakeUi;
            _ciscoWatcher = ciscoWatcher;
            _churnWatcher = churnWatcher;
            _wlanWatcher = wlanWatcher;
            _netWatcher = netWatcher;
            _probeHost = probeHost;
            _probePort = probePort;
            _probeTimeoutMs = probeTimeoutMs;

            Attach(_ciscoWatcher, "Cisco", true, false);
            Attach(_churnWatcher, "CiscoChurn", false, false);
            Attach(_wlanWatcher, "Wlan", false, true);
            Attach(_netWatcher, "Network", false, false);

            StartRegistryWatcher();
            _healthTimer = new System.Threading.Timer(OnHealthTick, null, 15000, 15000);
        }

        public void SetProbingEnabled(bool enabled) { _probeEnabled = enabled; }
        public void UpdateProbeTarget(string host, int port) { _probeHost = host ?? ""; _probePort = port; }
        public void ScheduleFastProbe(int delayMs)
        {
            if (!_disposed) { try { _healthTimer.Change(delayMs, 15000); } catch { } }
        }

        private void Attach(EventLogWatcher w, string source, bool readMessage, bool readXml)
        {
            if (w == null) return;
            w.EventRecordWritten += (s, e) =>
            {
                try
                {
                    if (e.EventRecord == null) return;
                    string payload = readXml ? (e.EventRecord.ToXml() ?? "")
                                   : (readMessage ? (e.EventRecord.FormatDescription() ?? "") : ("EventId:" + e.EventRecord.Id));
                    Enqueue(source, e.EventRecord.Id, payload);
                }
                catch { }
            };
            w.Enabled = true;
        }

        public void Enqueue(string source, int eventId, string payload)
        {
            if (_disposed) return;
            _queue.Enqueue(new SignalV4 { Source = source, EventId = eventId, Payload = payload ?? "", TimestampUtc = DateTime.UtcNow });
            if (Interlocked.Exchange(ref _wakeScheduled, 1) == 0)
            {
                try
                {
                    if (_uiControl != null && _uiControl.IsHandleCreated && !_uiControl.IsDisposed)
                    {
                        _uiControl.BeginInvoke(new Action(() =>
                        {
                            Interlocked.Exchange(ref _wakeScheduled, 0);
                            if (!_disposed && _wakeUi != null) _wakeUi();
                        }));
                    }
                    else
                    {
                        Interlocked.Exchange(ref _wakeScheduled, 0);
                    }
                }
                catch
                {
                    Interlocked.Exchange(ref _wakeScheduled, 0);
                }
            }
        }

        public SignalV4 TryDequeue()
        {
            SignalV4 s;
            return _queue.TryDequeue(out s) ? s : null;
        }

        private void StartRegistryWatcher()
        {
            _regThread = new Thread(() =>
            {
                // HKEY_CURRENT_USER = 0x80000001, KEY_NOTIFY = 0x0010
                if (NativeUiV4.RegOpenKeyEx(new UIntPtr(0x80000001u), @"Software\Microsoft\Windows\CurrentVersion\Internet Settings", 0, 0x0010, out _regKey) != 0)
                    return;

                using (var ev = new AutoResetEvent(false))
                {
                    var handles = new WaitHandle[] { ev, _stopEvent.WaitHandle };
                    while (!_disposed)
                    {
                        int rc = NativeUiV4.RegNotifyChangeKeyValue(_regKey, true, 0x00000004u, ev.SafeWaitHandle.DangerousGetHandle(), true);
                        if (rc != 0) break;
                        int idx = WaitHandle.WaitAny(handles);
                        if (idx == 1 || _disposed) break;
                        Enqueue("ProxyRegChanged", 0, "RegistryChanged");
                        // Coalesce burst writes
                        Thread.Sleep(150);
                    }
                }
            });
            _regThread.IsBackground = true;
            _regThread.Start();
        }

        private void OnHealthTick(object state)
        {
            if (_disposed || !_probeEnabled) return;
            if (Interlocked.Exchange(ref _probeBusy, 1) != 0) return;
            try
            {
                bool ok = ProbeTcp(_probeHost, _probePort, _probeTimeoutMs);
                if (!ok)
                {
                    _lastProbeOk = false;
                    Enqueue("HealthFail", 0, "TcpTimeout");
                    // Fast confirm check in 3s
                    try { _healthTimer.Change(3000, 15000); } catch { }
                }
                else
                {
                    if (!_lastProbeOk)
                    {
                        _lastProbeOk = true;
                        Enqueue("HealthRecovered", 0, "TcpOk");
                    }
                    else
                    {
                        // Still check lightweight self-heal occasionally only if needed
                        Enqueue("HealthOkQuiet", 0, "TcpOk");
                    }
                }
            }
            finally
            {
                Interlocked.Exchange(ref _probeBusy, 0);
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct DNS_RECORD_A
        {
            public IntPtr pNext;
            public IntPtr pName;
            public ushort wType;
            public ushort wDataLength;
            public uint Flags;
            public uint dwTtl;
            public uint dwReserved;
            public uint IpAddress;
        }

        [DllImport("dnsapi.dll", EntryPoint = "DnsQuery_W", CharSet = CharSet.Unicode, ExactSpelling = true)]
        private static extern int DnsQuery(string pszName, ushort wType, uint options, IntPtr pExtra, out IntPtr ppQueryResults, IntPtr pReserved);

        [DllImport("dnsapi.dll", EntryPoint = "DnsRecordListFree")]
        private static extern void DnsRecordListFree(IntPtr pRecordList, int freeType);

        private static string GetCiscoDnsSuffix()
        {
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    string desc = nic.Description ?? "";
                    if (desc.IndexOf("Cisco", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("AnyConnect", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        string suffix = nic.GetIPProperties().DnsSuffix;
                        if (!string.IsNullOrWhiteSpace(suffix)) return suffix.Trim();
                    }
                }
            }
            catch { }
            return string.Empty;
        }

        private static IPAddress ResolveIPv4BypassCache(string hostName)
        {
            IntPtr ptr = IntPtr.Zero;
            try
            {
                int status = DnsQuery(hostName, 0x0001, 0x00000008u, IntPtr.Zero, out ptr, IntPtr.Zero);
                if (status != 0 || ptr == IntPtr.Zero) return null;
                IntPtr cur = ptr;
                while (cur != IntPtr.Zero)
                {
                    var rec = (DNS_RECORD_A)Marshal.PtrToStructure(cur, typeof(DNS_RECORD_A));
                    if (rec.wType == 0x0001) return new IPAddress(rec.IpAddress);
                    cur = rec.pNext;
                }
            }
            catch { }
            finally { if (ptr != IntPtr.Zero) { try { DnsRecordListFree(ptr, 1); } catch { } } }
            return null;
        }

        public static bool ProbeTcp(string host, int port, int timeoutMs)
        {
            if (string.IsNullOrWhiteSpace(host) || port <= 0) return false;
            IPAddress directIp;
            bool isIp = IPAddress.TryParse(host.Trim('[', ']'), out directIp);

            if (!isIp && host.IndexOf('.') < 0)
            {
                string suffix = GetCiscoDnsSuffix();
                var candidates = new List<string>();
                if (!string.IsNullOrEmpty(suffix)) candidates.Add(host + "." + suffix);
                candidates.Add(host);
                foreach (var fqdn in candidates)
                {
                    IPAddress ip = ResolveIPv4BypassCache(fqdn);
                    if (ip != null)
                    {
                        try
                        {
                            using (var client = new TcpClient(AddressFamily.InterNetwork))
                            {
                                var t = client.ConnectAsync(ip, port);
                                if (t.Wait(timeoutMs) && client.Connected) return true;
                            }
                        }
                        catch { }
                    }
                }
            }

            try
            {
                using (var client = new TcpClient())
                {
                    var t = client.ConnectAsync(host.Trim('[', ']'), port);
                    if (!t.Wait(timeoutMs)) return false;
                    return client.Connected;
                }
            }
            catch { return false; }
        }

        public static System.Threading.Tasks.Task<bool> StartProbeAsync(string host, int port, int timeoutMs)
        {
            return System.Threading.Tasks.Task.Run(() => ProbeTcp(host, port, timeoutMs));
        }

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            try { _stopEvent.Set(); } catch { }
            try { _healthTimer.Dispose(); } catch { }
            foreach (var w in new[] { _ciscoWatcher, _churnWatcher, _wlanWatcher, _netWatcher })
            {
                if (w != null) { try { w.Enabled = false; } catch { } try { w.Dispose(); } catch { } }
            }
            if (_regKey != IntPtr.Zero) { try { NativeUiV4.RegCloseKey(_regKey); } catch { } _regKey = IntPtr.Zero; }
            try { _stopEvent.Dispose(); } catch { }
        }
    }
}
'@
}

[void][CiscoProxyGuard.NativeUiV4]::SetProcessDPIAware()

# Auto-detect proxy endpoint from Windows HKCU ProxyServer unless explicitly passed
$script:explicitProxyHost = $ProxyHost
$script:explicitProxyPort = $ProxyPort
$script:effectiveProxyHost = $ProxyHost
$script:effectiveProxyPort = $ProxyPort
$script:proxyConfigMode = 'Manual'

function Update-ResolvedProxyTarget {
    if (-not [string]::IsNullOrWhiteSpace($script:explicitProxyHost) -and $script:explicitProxyPort -gt 0) {
        $script:effectiveProxyHost = $script:explicitProxyHost
        $script:effectiveProxyPort = $script:explicitProxyPort
        $script:proxyConfigMode = 'Manual'
    } else {
        $ep = Resolve-SystemProxyEndpoint
        $script:proxyConfigMode = $ep.Mode
        $script:effectiveProxyHost = $ep.Host
        $script:effectiveProxyPort = $ep.Port
    }
    if ($null -ne $script:hostBridge) {
        $script:hostBridge.UpdateProbeTarget($script:effectiveProxyHost, $script:effectiveProxyPort)
    }
}
Update-ResolvedProxyTarget

# Build real OS boundary adapters + Guard state machine
$proxyAdapter = New-WinInetProxyAdapter -NotifySystem $true
$reachProbe   = New-TcpReachabilityProbe -HostName $script:explicitProxyHost -Port $script:explicitProxyPort -TimeoutMs 2500
$wlanAdapter  = New-WlanAdapter
$uiClock = [pscustomobject]@{
    SleepMs = {
        param([int]$ms)
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        while ($sw.ElapsedMilliseconds -lt $ms) {
            [System.Windows.Forms.Application]::DoEvents()
            Start-Sleep -Milliseconds 40
        }
    }
    GetNowMs = { [int64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
}

$guard = New-ProxyGuard `
    -ProxyAdapter $proxyAdapter `
    -ReachabilityProbe $reachProbe `
    -Clock $uiClock `
    -WlanAdapter $wlanAdapter `
    -ConnectRetryAttempts 10 `
    -ConnectRetryDelayMs 1000 `
    -CycleOffDurationMs 300 `
    -WifiDisconnectHoldMs 2500 `
    -DeadCheckThreshold 3 `
    -BackoffStepsMs @(20000, 45000, 90000) `
    -WaitingTimeoutMs 25000

$guard.LastVpnState = Get-LatestCiscoVpnState
$guard.EthernetActive = & $wlanAdapter.HasActiveEthernet
if ($script:proxyConfigMode -ne 'Manual') {
    [void](Set-ProxyGuardPaused -Guard $guard -Paused $true)
    Write-GuardLog "Auto-paused on startup because Windows proxy mode is '$($script:proxyConfigMode)' (not a non-loopback manual proxy)."
}
$initDiag = & $proxyAdapter.GetDiagnostics
$script:lastWrittenDefCounter = $initDiag.DefCounter
$script:lastWrittenProxyEnable = $initDiag.ProxyEnable
$script:cachedWifiName = ''
$initWifi = & $wlanAdapter.GetActiveWifi
if ($initWifi) { $script:cachedWifiName = $initWifi.Profile }
$script:lastTrayKey = ''
$script:latchRetryCount = 0

function Format-ProxyDiag {
    $d = & $proxyAdapter.GetDiagnostics
    $wh = if ([string]::IsNullOrEmpty($d.WinHttpProxy)) { '<direct>' } else { $d.WinHttpProxy }
    return ('PE={0} Flags=0x{1:X2} Def={2}:0x{3:X2} Saved={4}:0x{5:X2} WinHttp={6} BypassLen={7}' -f `
        $d.ProxyEnable, $d.WinInetFlags, $d.DefCounter, $d.DefFlags, $d.SavedCounter, $d.SavedFlags, $wh, $d.BypassLen)
}

function Record-GuardWrite {
    $d = & $proxyAdapter.GetDiagnostics
    $script:lastWrittenDefCounter = $d.DefCounter
    $script:lastWrittenProxyEnable = $d.ProxyEnable
}

# Build Win11 Flyout Form + Tray Icon + Right-Click Context Menu
$flyout = New-Object CiscoProxyGuard.FlyoutWindowV4
$iconPx = [System.Windows.Forms.SystemInformation]::SmallIconSize.Width
$trayIcons = @{
    protected    = [CiscoProxyGuard.VectorIconsV4]::CreateTrayIcon('protected', $iconPx)
    direct       = [CiscoProxyGuard.VectorIconsV4]::CreateTrayIcon('direct', $iconPx)
    waiting      = [CiscoProxyGuard.VectorIconsV4]::CreateTrayIcon('waiting', $iconPx)
    reconnecting = [CiscoProxyGuard.VectorIconsV4]::CreateTrayIcon('reconnecting', $iconPx)
    stuck        = [CiscoProxyGuard.VectorIconsV4]::CreateTrayIcon('stuck', $iconPx)
    paused       = [CiscoProxyGuard.VectorIconsV4]::CreateTrayIcon('paused', $iconPx)
    manual       = [CiscoProxyGuard.VectorIconsV4]::CreateTrayIcon('manual', $iconPx)
}

$notifyIcon = New-Object System.Windows.Forms.NotifyIcon
$notifyIcon.Visible = $true

$ctxMenu = New-Object System.Windows.Forms.ContextMenuStrip
$miOpen    = New-Object System.Windows.Forms.ToolStripMenuItem('Open Status Panel')
$miFix     = New-Object System.Windows.Forms.ToolStripMenuItem('Fix Connection Now')
$miRefresh = New-Object System.Windows.Forms.ToolStripMenuItem('Refresh Proxy Only')
$miPause   = New-Object System.Windows.Forms.ToolStripMenuItem('Pause Auto')
$miLogs    = New-Object System.Windows.Forms.ToolStripMenuItem('Open Log File')
$miQuit    = New-Object System.Windows.Forms.ToolStripMenuItem('Close App')
[void]$ctxMenu.Items.Add($miOpen)
[void]$ctxMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
[void]$ctxMenu.Items.Add($miFix)
[void]$ctxMenu.Items.Add($miRefresh)
[void]$ctxMenu.Items.Add($miPause)
[void]$ctxMenu.Items.Add($miLogs)
[void]$ctxMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
[void]$ctxMenu.Items.Add($miQuit)
$notifyIcon.ContextMenuStrip = $ctxMenu

function Update-Ui {
    $ui = Get-ProxyGuardUiState -Guard $guard
    if ($ui.Key -ne $script:lastTrayKey -and $trayIcons.ContainsKey($ui.Key)) {
        $notifyIcon.Icon = $trayIcons[$ui.Key]
        $script:lastTrayKey = $ui.Key
    }
    $tip = "$($ui.Title) - $($ui.Subtitle)"
    if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 63) }
    $notifyIcon.Text = $tip
    $miPause.Text = if ($guard.Paused -or $guard.ManualOverride -ne 'None') { 'Resume Auto' } else { 'Pause Auto' }

    $wifiLabel = if ($guard.EthernetActive) { 'Ethernet' } elseif ($script:cachedWifiName) { $script:cachedWifiName } else { 'No Wi-Fi' }
    $flyout.UpdateModel($ui.Key, $ui.Title, $ui.Subtitle, $wifiLabel, $ui.PrimaryLabel, $ui.AutoOn, $ui.AutoLabel, $ui.ShowSteps, $ui.ActiveStep)

    if ($null -ne $script:hostBridge) {
        $shouldProbe = (-not $guard.Paused) -and (-not $guard.ScreenLocked) -and (-not $guard.DisplayOff) -and ($guard.LastVpnState -eq 'Connected')
        $script:hostBridge.SetProbingEnabled($shouldProbe)
    }
}

# Attach real-time low-CPU C# host
$subs = New-CiscoEventSubscriptions
$script:busy = $false
$script:isShuttingDown = $false
$script:churnBoostUntilMs = [int64]0

# Lightweight 5s UI timer ONLY active during RecoveryPending (for Waiting-for-Cisco timeout & WLAN latch check)
$recoveryWatchTimer = New-Object System.Windows.Forms.Timer
$recoveryWatchTimer.Interval = 5000
$recoveryWatchTimer.Add_Tick({
    if ($script:busy -or $script:isShuttingDown) { return }
    if (-not $guard.RecoveryPending) {
        $recoveryWatchTimer.Stop()
        return
    }
    # Latch retry: if our bounce did not emit Event 8000 yet and target Wi-Fi is visible, retry up to 3x
    if ((-not $guard.WlanLatchCleared) -and ($null -ne $guard.BounceTargetProfile) -and (-not [string]::IsNullOrWhiteSpace($guard.BounceTargetInterface)) -and ($script:latchRetryCount -lt 3)) {
        $script:latchRetryCount++
        $visible = & $wlanAdapter.TestProfileVisible $guard.BounceTargetProfile
        if ($visible) {
            $r = & $wlanAdapter.Connect $guard.BounceTargetInterface $guard.BounceTargetProfile
            Write-GuardLog "Latch retry $($script:latchRetryCount)/3 for '$($guard.BounceTargetProfile)' on '$($guard.BounceTargetInterface)' -> Ok=$($r.Ok) Out='$($r.Output)'"
        } else {
            Write-GuardLog "Latch retry $($script:latchRetryCount)/3 skipped ('$($guard.BounceTargetProfile)' not visible)"
        }
    }
    Update-Ui
})

$onWake = {
    if ($script:busy -or $script:isShuttingDown) { return }
    $script:busy = $true
    try {
        while ($true) {
            $sig = $script:hostBridge.TryDequeue()
            if ($null -eq $sig) { break }

            switch ($sig.Source) {
                'Cisco' {
                    $parsed = ConvertFrom-CiscoVpnEventMessage -Message $sig.Payload
                    if ($parsed -ne 'Unknown') {
                        $before = Format-ProxyDiag
                        $sw = [System.Diagnostics.Stopwatch]::StartNew()
                        Write-GuardLog "Cisco Event 3020 -> $parsed | Before=[$before]"
                        $res = Invoke-ProxyGuardEvent -Guard $guard -EventType 'VpnStateChanged' -VpnState $parsed
                        Record-GuardWrite
                        $sw.Stop()
                        Write-GuardLog "Action -> $res ($($sw.ElapsedMilliseconds)ms) | After=[$(Format-ProxyDiag)]"
                        if ($parsed -eq 'Connected') {
                            $script:latchRetryCount = 0
                            $recoveryWatchTimer.Stop()
                        } elseif ($parsed -eq 'Reconnecting' -or $parsed -eq 'Connecting') {
                            if (-not $recoveryWatchTimer.Enabled) { $recoveryWatchTimer.Start() }
                        }
                        Update-Ui
                    }
                }
                'CiscoChurn' {
                    if ($guard.LastVpnState -eq 'Connected' -and (-not $guard.Paused) -and (-not $guard.RecoveryPending)) {
                        $script:churnBoostUntilMs = (& $uiClock.GetNowMs) + 15000
                        Write-GuardLog "Cisco route/IP churn ($($sig.Payload)) -> fast 2-fail probe"
                        $script:hostBridge.ScheduleFastProbe(1000)
                    }
                }
                'Wlan' {
                    $w = ConvertFrom-WlanAutoConfigEvent -EventXml $sig.Payload -Message $sig.Payload
                    $wRes = Invoke-ProxyGuardWlanEvent -Guard $guard -EventId $sig.EventId -ProfileName $w.ProfileName -ConnectionMode $w.ConnectionMode
                    if ($sig.EventId -eq 8001 -and $w.ProfileName) { $script:cachedWifiName = $w.ProfileName }
                    elseif ($sig.EventId -eq 8003) {
                        $aw = & $wlanAdapter.GetActiveWifi
                        $script:cachedWifiName = if ($aw) { $aw.Profile } else { '' }
                    }
                    Write-GuardLog "WLAN Event $($sig.EventId) ($($w.ConnectionMode), '$($w.ProfileName)') -> $wRes"
                    Update-Ui
                }
                'Network' {
                    $guard.EthernetActive = & $wlanAdapter.HasActiveEthernet
                    $aw = & $wlanAdapter.GetActiveWifi
                    if ($aw) { $script:cachedWifiName = $aw.Profile }
                    $res = Invoke-ProxyGuardEvent -Guard $guard -EventType 'NetworkChanged'
                    Record-GuardWrite
                    if ($res -notmatch '^Already OFF|^Deferred') {
                        Write-GuardLog "NetworkProfile ($($sig.Payload)) -> $res | After=[$(Format-ProxyDiag)]"
                    }
                    Update-Ui
                }
                'ProxyRegChanged' {
                    Update-ResolvedProxyTarget
                    $cur = & $proxyAdapter.GetDiagnostics
                    if ($cur.DefCounter -ne $script:lastWrittenDefCounter -and $cur.ProxyEnable -ne $script:lastWrittenProxyEnable) {
                        $script:lastWrittenDefCounter = $cur.DefCounter
                        $script:lastWrittenProxyEnable = $cur.ProxyEnable
                        $ov = Invoke-ProxyGuardExternalProxyChange -Guard $guard -IsProxyEnabled ($cur.ProxyEnable -eq 1)
                        Write-GuardLog "Manual proxy change detected -> $ov | $(Format-ProxyDiag)"
                        Update-Ui
                    } else {
                        $script:lastWrittenDefCounter = $cur.DefCounter
                        $script:lastWrittenProxyEnable = $cur.ProxyEnable
                    }
                }
                'HealthFail' {
                    $now = & $uiClock.GetNowMs
                    $thresh = if ($now -le $script:churnBoostUntilMs) { 2 } else { 3 }
                    $before = Format-ProxyDiag
                    $hc = Invoke-ProxyGuardHealthCheck -Guard $guard -ThresholdOverride $thresh
                    Record-GuardWrite
                    Write-GuardLog "HealthCheck(fail, thresh=$thresh) -> $hc | Before=[$before] | After=[$(Format-ProxyDiag)]"
                    if ($guard.RecoveryPending) {
                        $script:latchRetryCount = 0
                        if (-not $recoveryWatchTimer.Enabled) { $recoveryWatchTimer.Start() }
                    }
                    Update-Ui
                }
                'HealthRecovered' {
                    $hc = Invoke-ProxyGuardHealthCheck -Guard $guard
                    Record-GuardWrite
                    Write-GuardLog "HealthCheck(recovered) -> $hc | After=[$(Format-ProxyDiag)]"
                    $recoveryWatchTimer.Stop()
                    Update-Ui
                }
                'HealthOkQuiet' {
                    # Only call into guard if proxy is OFF (for safe self-heal check) or dead-checks need reset
                    if ((-not (& $proxyAdapter.GetEnabled)) -or $guard.ConsecutiveDeadChecks -gt 0 -or (-not $guard.TunnelHealthy)) {
                        $hc = Invoke-ProxyGuardHealthCheck -Guard $guard
                        Record-GuardWrite
                        if ($hc -eq 'SelfHealed') {
                            Write-GuardLog "HealthCheck -> $hc | After=[$(Format-ProxyDiag)]"
                        }
                        Update-Ui
                    }
                }
            }
        }
    } catch {
        Write-GuardLog "EventLoop ERROR: $_"
    } finally {
        $script:busy = $false
    }
}

$script:hostBridge = New-Object CiscoProxyGuard.GuardHostV4(
    $flyout,
    $onWake,
    $subs.CiscoWatcher,
    $subs.CiscoChurnWatcher,
    $subs.WlanWatcher,
    $subs.NetworkWatcher,
    $script:effectiveProxyHost,
    $script:effectiveProxyPort,
    2500
)

# Wire Win32 Lock / Unlock / Display On-Off / Modern Standby Wake
$flyout.add_PowerOrSessionEvent({
    param([string]$kind)
    Write-GuardLog "SystemPowerSession -> $kind"
    if ($kind -eq 'SessionLock') { $guard.ScreenLocked = $true }
    elseif ($kind -eq 'SessionUnlock') {
        $guard.ScreenLocked = $false
        $guard.DisplayOff = $false
        $guard.LastVpnState = Get-LatestCiscoVpnState
        $script:hostBridge.ScheduleFastProbe(800)
    }
    elseif ($kind -eq 'DisplayOff') { $guard.DisplayOff = $true }
    elseif ($kind -eq 'DisplayOn') {
        $guard.DisplayOff = $false
        $script:hostBridge.ScheduleFastProbe(1200)
    }
    elseif ($kind -eq 'PowerResume') {
        $guard.DisplayOff = $false
        $guard.LastVpnState = Get-LatestCiscoVpnState
        $res = Invoke-ProxyGuardEvent -Guard $guard -EventType 'SystemResumed'
        Record-GuardWrite
        Write-GuardLog "PowerResume -> $res | After=[$(Format-ProxyDiag)]"
        $script:hostBridge.ScheduleFastProbe(1000)
    }
    Update-Ui
})

# Shared UI action handlers
$doForceFix = {
    if ($script:busy) { return }
    $script:busy = $true
    try {
        if ($guard.Paused) {
            [void](Set-ProxyGuardPaused -Guard $guard -Paused $false)
        }
        $before = Format-ProxyDiag
        Write-GuardLog "UI FixNow triggered | Before=[$before]"
        $script:latchRetryCount = 0
        $smartCheck = { return (Get-LatestCiscoVpnState) -eq 'Reconnecting' }
        $res = Invoke-ProxyGuardRecovery -Guard $guard -Reason 'ManualFix' -Force -IsCiscoReconnecting $smartCheck
        Record-GuardWrite
        Write-GuardLog "UI FixNow -> $res | After=[$(Format-ProxyDiag)]"
        if (-not $recoveryWatchTimer.Enabled) { $recoveryWatchTimer.Start() }
        Update-Ui
    } catch {
        Write-GuardLog "UI FixNow ERROR: $_"
    } finally {
        $script:busy = $false
    }
}

$doPrimaryClick = {
    if ($script:busy) { return }
    if ($guard.ManualOverride -ne 'None' -or $guard.Paused) {
        $script:busy = $true
        try {
            $res = Resume-ProxyGuardAuto -Guard $guard
            Record-GuardWrite
            Write-GuardLog "UI Resume -> $res | After=[$(Format-ProxyDiag)]"
            Update-Ui
        } finally { $script:busy = $false }
        return
    }

    $ui = Get-ProxyGuardUiState -Guard $guard
    if ($ui.PrimaryLabel -eq 'Check') {
        $script:busy = $true
        try {
            $wifiLabel = if ($guard.EthernetActive) { 'Ethernet' } elseif ($script:cachedWifiName) { $script:cachedWifiName } else { 'No Wi-Fi' }
            # Immediately show smooth ring spinner (without 4-step bar) while checking
            $flyout.UpdateModel('reconnecting', 'Checking...', 'Testing connection', $wifiLabel, 'Checking...', $ui.AutoOn, $ui.AutoLabel, $false, 0)
            [System.Windows.Forms.Application]::DoEvents()

            $guard.LastVpnState = Get-LatestCiscoVpnState
            Update-ResolvedProxyTarget
            $sw = [System.Diagnostics.Stopwatch]::StartNew()
            $probeTask = [CiscoProxyGuard.GuardHostV4]::StartProbeAsync($script:effectiveProxyHost, $script:effectiveProxyPort, 2500)
            while (-not $probeTask.IsCompleted) {
                [System.Windows.Forms.Application]::DoEvents()
                Start-Sleep -Milliseconds 30
            }
            # Keep spinner visible at least 260ms so even fast 50ms checks give clear visual feedback
            while ($sw.ElapsedMilliseconds -lt 260) {
                [System.Windows.Forms.Application]::DoEvents()
                Start-Sleep -Milliseconds 30
            }
            $ok = $probeTask.Result
            $sw.Stop()

            if ($ok) {
                $guard.TunnelHealthy = $true
                $guard.ConsecutiveDeadChecks = 0
                Write-GuardLog "UI Check -> All good ($($sw.ElapsedMilliseconds)ms)"
                $flyout.UpdateModel($ui.Key, $ui.Title, "All good ($($sw.ElapsedMilliseconds) ms)", $wifiLabel, 'Check', $ui.AutoOn, $ui.AutoLabel, $false, 0)
                return
            }
            Write-GuardLog "UI Check -> proxy unreachable ($($sw.ElapsedMilliseconds)ms) -> triggering recovery"
        } finally { $script:busy = $false }

        if ($guard.LastVpnState -eq 'Connected') {
            & $doForceFix
        } else {
            $script:busy = $true
            try {
                $res = Sync-ProxyGuardState -Guard $guard -Reason 'ManualCheck'
                Record-GuardWrite
                Write-GuardLog "UI Check sync -> $res"
                Update-Ui
            } finally { $script:busy = $false }
        }
        return
    }

    & $doForceFix
}

$doToggleAuto = {
    if ($guard.ManualOverride -ne 'None' -or $guard.Paused) {
        $res = Resume-ProxyGuardAuto -Guard $guard
        Record-GuardWrite
        Write-GuardLog "UI Auto ON -> $res | After=[$(Format-ProxyDiag)]"
    } else {
        $res = Set-ProxyGuardPaused -Guard $guard -Paused $true
        Write-GuardLog "UI Auto OFF -> $res"
    }
    Update-Ui
}

$doOpenLogs = {
    if (-not (Test-Path $logPath)) { New-Item -Path $logPath -ItemType File -Force | Out-Null }
    Start-Process notepad.exe -ArgumentList "`"$logPath`""
}

$doQuit = {
    $script:isShuttingDown = $true
    Write-GuardLog "Quit requested by user (leaving current proxy state untouched). | $(Format-ProxyDiag)"
    [System.Windows.Forms.Application]::ExitThread()
}

$flyout.add_PrimaryClicked($doPrimaryClick)
$flyout.add_ToggleAutoClicked($doToggleAuto)
$flyout.add_LogsClicked($doOpenLogs)
$flyout.add_QuitClicked($doQuit)

$notifyIcon.Add_MouseClick({
    param($s, $e)
    if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left) {
        Update-Ui
        $flyout.ToggleFlyout()
    }
})

$miOpen.Add_Click({ Update-Ui; $flyout.ToggleFlyout() })
$miFix.Add_Click($doForceFix)
$miRefresh.Add_Click({
    if ($script:busy) { return }
    $script:busy = $true
    try {
        $guard.LastVpnState = Get-LatestCiscoVpnState
        $guard.ManualOverride = 'None'
        $res = Sync-ProxyGuardState -Guard $guard -ForceCycleOnEnable -Reason 'ManualRefresh'
        Record-GuardWrite
        Write-GuardLog "Menu RefreshProxy -> $res | After=[$(Format-ProxyDiag)]"
        Update-Ui
    } finally { $script:busy = $false }
})
$miPause.Add_Click($doToggleAuto)
$miLogs.Add_Click($doOpenLogs)
$miQuit.Add_Click($doQuit)

Write-GuardLog "Started CiscoProxyGuard v4 (LowCPU C# Host + Win11 Flyout). CiscoLog='$($subs.CiscoLogName)' ProxyTarget='$($script:effectiveProxyHost):$($script:effectiveProxyPort)' ($($script:proxyConfigMode)) VPN=$($guard.LastVpnState) WiFi='$($script:cachedWifiName)' Eth=$($guard.EthernetActive) | $(Format-ProxyDiag)"
if ($SyncOnStart) {
    $res = Sync-ProxyGuardState -Guard $guard -Reason 'Startup'
    Record-GuardWrite
    Write-GuardLog "SyncOnStart -> $res | After=[$(Format-ProxyDiag)]"
}
Update-Ui

try {
    [System.Windows.Forms.Application]::Run()
} finally {
    try { $recoveryWatchTimer.Stop(); $recoveryWatchTimer.Dispose() } catch {}
    try { $script:hostBridge.Dispose() } catch {}
    try { $notifyIcon.Visible = $false; $notifyIcon.Dispose() } catch {}
    foreach ($ic in $trayIcons.Values) { try { $ic.Dispose() } catch {} }
    try { $flyout.Dispose() } catch {}
    try { $mutex.ReleaseMutex(); $mutex.Dispose() } catch {}
}
