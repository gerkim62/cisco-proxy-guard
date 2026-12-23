using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace CiscoProxyGuard
{
    internal sealed class UiClock : IClock
    {
        private readonly Func<bool> _isShuttingDown;

        public UiClock(Func<bool> isShuttingDown) { _isShuttingDown = isShuttingDown; }

        public void SleepMs(int ms)
        {
            var sw = Stopwatch.StartNew();
            while (sw.ElapsedMilliseconds < ms)
            {
                if (_isShuttingDown != null && _isShuttingDown()) return;
                Application.DoEvents();
                Thread.Sleep(40);
            }
        }

        public long GetNowMs()
        {
            return DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        }
    }

    internal static class StartupShortcut
    {
        public static string ShortcutPath
        {
            get
            {
                string startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
                return Path.Combine(startup, "CiscoProxyGuard.lnk");
            }
        }

        public static bool IsInstalled()
        {
            return File.Exists(ShortcutPath);
        }

        public static bool SetInstalled(bool enable)
        {
            object shell = null;
            object shortcut = null;
            try
            {
                if (!enable)
                {
                    if (File.Exists(ShortcutPath)) File.Delete(ShortcutPath);
                    return true;
                }
                string exePath = Application.ExecutablePath;
                string workDir = Path.GetDirectoryName(exePath) ?? Environment.CurrentDirectory;
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null) return false;
                shell = Activator.CreateInstance(shellType);
                shortcut = shellType.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { ShortcutPath });
                Type scType = shortcut.GetType();
                scType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { exePath });
                scType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workDir });
                scType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { "Cisco Proxy Guard - Auto-toggle Windows proxy with Cisco VPN" });
                scType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
                return true;
            }
            catch { return false; }
            finally
            {
                if (shortcut != null) { try { Marshal.FinalReleaseComObject(shortcut); } catch { } }
                if (shell != null) { try { Marshal.FinalReleaseComObject(shell); } catch { } }
            }
        }
    }

    internal sealed class GuardLogger
    {
        private readonly string _logPath;
        private readonly string _archivePath;
        private readonly object _sync = new object();

        public string LogPath { get { return _logPath; } }

        public GuardLogger()
        {
            string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "CiscoProxyGuard");
            Directory.CreateDirectory(dir);
            _logPath = Path.Combine(dir, "watcher.log");
            _archivePath = Path.Combine(dir, "watcher.log.1");
        }

        public void Write(string message)
        {
            lock (_sync)
            {
                try
                {
                    if (File.Exists(_logPath) && new FileInfo(_logPath).Length > 524288)
                    {
                        try
                        {
                            if (File.Exists(_archivePath)) File.Delete(_archivePath);
                            File.Move(_logPath, _archivePath);
                        }
                        catch { }
                    }
                    File.AppendAllText(_logPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff") + "  " + message + Environment.NewLine, Encoding.UTF8);
                }
                catch { }
            }
        }
    }

    internal static class Program
    {
        private static string _explicitHost = "";
        private static int _explicitPort = 0;
        private static bool _syncOnStart = false;

        private static string _effectiveHost = "";
        private static int _effectivePort = 0;
        private static string _proxyMode = "Manual";

        private static GuardLogger _log;
        private static WinInetProxyAdapter _proxyAdapter;
        private static DnsTcpReachabilityProbe _probe;
        private static NetshWlanAdapter _wlanAdapter;
        private static UiClock _clock;
        private static ProxyGuardEngine _guard;
        private static GuardHost _host;
        private static FlyoutWindow _flyout;
        private static NotifyIcon _notifyIcon;
        private static Dictionary<string, Icon> _trayIcons;
        private static ToolStripMenuItem _miPause;
        private static ToolStripMenuItem _miStartup;
        private static System.Windows.Forms.Timer _recoveryWatchTimer;

        private static string _cachedWifiName = "";
        private static string _lastTrayKey = "";
        private static int _latchRetryCount = 0;
        private static bool _busy = false;
        private static volatile bool _shuttingDown = false;
        private static long _churnBoostUntilMs = 0;

        private static void ReleaseBusy()
        {
            _busy = false;
            if (!_shuttingDown && _host != null && _host.HasPendingSignals)
                _host.ScheduleWake();
        }

        private static void ParseArgs(string[] args)
        {
            if (args == null) return;
            for (int i = 0; i < args.Length; i++)
            {
                string a = args[i] ?? "";
                if ((a == "--host" || a == "-host") && i + 1 < args.Length) { _explicitHost = args[++i]; }
                else if ((a == "--port" || a == "-port") && i + 1 < args.Length)
                {
                    int p;
                    if (int.TryParse(args[++i], out p) && p >= 1 && p <= 65535) _explicitPort = p;
                }
                else if (a == "--sync" || a == "-sync") { _syncOnStart = true; }
            }
        }

        private static void UpdateResolvedProxyTarget()
        {
            var ep = WinInetProxyAdapter.ResolveCurrentSystemProxy();
            if (ep.Mode == "GpoLocked")
            {
                _proxyMode = "GpoLocked";
                _effectiveHost = "";
                _effectivePort = 0;
            }
            else if (!string.IsNullOrWhiteSpace(_explicitHost) && _explicitPort >= 1 && _explicitPort <= 65535)
            {
                _effectiveHost = _explicitHost;
                _effectivePort = _explicitPort;
                _proxyMode = "Manual";
            }
            else
            {
                _proxyMode = ep.Mode;
                _effectiveHost = ep.Host;
                _effectivePort = ep.Port;
            }
            if (_host != null) _host.UpdateProbeTarget(_effectiveHost, _effectivePort);
        }

        private static string FormatDiag()
        {
            return _proxyAdapter.GetDiagnostics().Format();
        }

        private static void RefreshVpnStateIfKnown()
        {
            string latest = CiscoEventReader.GetLatestVpnState(_host != null ? _host.CiscoLogName : null);
            _guard.SyncVpnState(latest);
        }

        private static string GetWifiLabel()
        {
            if (_guard.EthernetActive) return "Ethernet";
            if (!string.IsNullOrEmpty(_cachedWifiName)) return _cachedWifiName;
            return "No Wi-Fi";
        }

        private static void UpdateUi()
        {
            var ui = _guard.GetUiState();
            if (_proxyMode != "Manual" && _guard.Paused)
                ui.Subtitle = "Paused (" + _proxyMode + " proxy)";

            if (ui.Key != _lastTrayKey && _trayIcons.ContainsKey(ui.Key))
            {
                _notifyIcon.Icon = _trayIcons[ui.Key];
                _lastTrayKey = ui.Key;
            }
            string tip = ui.Title + " - " + ui.Subtitle;
            if (tip.Length > 63) tip = tip.Substring(0, 63);
            _notifyIcon.Text = tip;
            _miPause.Text = (_guard.Paused || _guard.ManualOverride != "None") ? "Resume Auto-proxy" : "Pause Auto-proxy";
            _miStartup.Checked = StartupShortcut.IsInstalled();

            _flyout.UpdateModel(ui.Key, ui.Title, ui.Subtitle, GetWifiLabel(), ui.PrimaryLabel, ui.AutoOn, ui.AutoLabel, ui.ShowSteps, ui.ActiveStep);

            if (_host != null)
            {
                bool shouldProbe = (_proxyMode == "Manual")
                    && !_guard.Paused
                    && _guard.ManualOverride == "None"
                    && !_guard.ScreenLocked
                    && !_guard.DisplayOff
                    && _guard.LastVpnState == "Connected";
                _host.SetProbingEnabled(shouldProbe);
            }
        }

        private static void DoForceFix()
        {
            if (_busy || _shuttingDown) return;
            UpdateResolvedProxyTarget();
            if (_proxyMode != "Manual")
            {
                _log.Write("UI ResetWiFi blocked: Windows proxy mode is '" + _proxyMode + "'");
                UpdateUi();
                return;
            }
            _busy = true;
            try
            {
                if (_guard.Paused) _guard.SetPaused(false);
                string before = FormatDiag();
                _log.Write("UI ResetWiFi triggered | Before=[" + before + "]");
                _latchRetryCount = 0;
                Func<bool> smartCheck = () => _shuttingDown || CiscoEventReader.GetLatestVpnState(_host.CiscoLogName) == "Reconnecting";
                string res = _guard.Recover("ManualFix", smartCheck);
                _log.Write("UI ResetWiFi -> " + res + " | After=[" + FormatDiag() + "]");
                if (_guard.RecoveryPending && !_recoveryWatchTimer.Enabled) _recoveryWatchTimer.Start();
                UpdateUi();
            }
            catch (Exception ex)
            {
                _log.Write("UI ResetWiFi ERROR: " + ex.Message);
            }
            finally { ReleaseBusy(); }
        }

        private static void DoPrimaryClick()
        {
            if (_busy || _shuttingDown) return;
            UpdateResolvedProxyTarget();

            if (_guard.ManualOverride != "None" || _guard.Paused)
            {
                if (_proxyMode != "Manual")
                {
                    _guard.SetPaused(true);
                    _log.Write("UI Resume blocked: Windows proxy mode is '" + _proxyMode + "'");
                    UpdateUi();
                    return;
                }
                _busy = true;
                try
                {
                    RefreshVpnStateIfKnown();
                    string res = _guard.ResumeAuto();
                    _log.Write("UI Resume -> " + res + " | After=[" + FormatDiag() + "]");
                    if (_guard.ShouldRunRecoveryWatch() && !_recoveryWatchTimer.Enabled)
                        _recoveryWatchTimer.Start();
                    UpdateUi();
                }
                finally { ReleaseBusy(); }
                return;
            }

            var ui = _guard.GetUiState();
            if (ui.PrimaryLabel == "Check")
            {
                bool dead = false;
                _busy = true;
                try
                {
                    string wifiLabel = GetWifiLabel();
                    _flyout.UpdateModel("reconnecting", "Checking...", "Testing connection", wifiLabel, "Checking...", ui.AutoOn, ui.AutoLabel, false, 0);
                    Application.DoEvents();

                    RefreshVpnStateIfKnown();
                    var sw = Stopwatch.StartNew();
                    var task = DnsTcpReachabilityProbe.StartProbeAsync(_effectiveHost, _effectivePort, 2500);
                    while (!task.IsCompleted && !_shuttingDown)
                    {
                        Application.DoEvents();
                        Thread.Sleep(30);
                    }
                    while (sw.ElapsedMilliseconds < 260 && !_shuttingDown)
                    {
                        Application.DoEvents();
                        Thread.Sleep(30);
                    }
                    if (_shuttingDown) return;
                    bool ok = task.Result;
                    sw.Stop();

                    if (ok)
                    {
                        bool setOk;
                        if (_proxyMode == "Manual")
                        {
                            string syncRes = _guard.SyncState(false, "ManualCheck", true);
                            setOk = !syncRes.StartsWith("Proxy write failed");
                            _log.Write("UI Check -> " + syncRes + " (" + sw.ElapsedMilliseconds + "ms) | After=[" + FormatDiag() + "]");
                        }
                        else
                        {
                            _guard.ClearRecoveryState();
                            setOk = true;
                            _log.Write("UI Check -> All good (" + sw.ElapsedMilliseconds + "ms)");
                        }
                        _recoveryWatchTimer.Stop();
                        UpdateUi();
                        var freshUi = _guard.GetUiState();
                        string sub = setOk ? ("All good (" + sw.ElapsedMilliseconds + " ms)") : "Proxy write failed";
                        _flyout.UpdateModel(freshUi.Key, freshUi.Title, sub, wifiLabel, freshUi.PrimaryLabel, freshUi.AutoOn, freshUi.AutoLabel, freshUi.ShowSteps, freshUi.ActiveStep);
                        return;
                    }
                    dead = true;
                    _log.Write("UI Check -> proxy unreachable (" + sw.ElapsedMilliseconds + "ms) -> triggering recovery");
                }
                finally { ReleaseBusy(); }

                if (dead && !_shuttingDown)
                {
                    if (_guard.LastVpnState == "Connected" && !_guard.EthernetActive)
                    {
                        DoForceFix();
                    }
                    else
                    {
                        _busy = true;
                        try
                        {
                            _guard.LastActor = "Guard";
                            if (_guard.LastVpnState == "Connected") _guard.TunnelHealthy = false;
                            if (_proxyMode == "Manual" && _proxyAdapter.GetEnabled())
                            {
                                bool offOk = _proxyAdapter.SetEnabled(false);
                                _log.Write("UI Check sync -> " + (offOk ? "Proxy OFF" : "Proxy write failed") + " (unreachable while VPN=" + _guard.LastVpnState + ")");
                            }
                            UpdateUi();
                        }
                        finally { ReleaseBusy(); }
                    }
                }
                return;
            }

            DoForceFix();
        }

        private static void DoToggleAuto()
        {
            if (_busy || _shuttingDown) return;
            UpdateResolvedProxyTarget();
            _busy = true;
            try
            {
                if (_guard.ManualOverride != "None" || _guard.Paused)
                {
                    if (_proxyMode != "Manual")
                    {
                        _guard.SetPaused(true);
                        _log.Write("UI Auto ON blocked: Windows proxy mode is '" + _proxyMode + "'");
                    }
                    else
                    {
                        RefreshVpnStateIfKnown();
                        string res = _guard.ResumeAuto();
                        _log.Write("UI Auto ON -> " + res + " | After=[" + FormatDiag() + "]");
                        if (_guard.ShouldRunRecoveryWatch() && !_recoveryWatchTimer.Enabled)
                            _recoveryWatchTimer.Start();
                    }
                }
                else
                {
                    string res = _guard.SetPaused(true);
                    _recoveryWatchTimer.Stop();
                    _log.Write("UI Auto OFF -> " + res);
                }
                UpdateUi();
            }
            finally { ReleaseBusy(); }
        }

        private static void DoOpenLogs()
        {
            try
            {
                if (!File.Exists(_log.LogPath)) File.WriteAllText(_log.LogPath, "", Encoding.UTF8);
                Process.Start("notepad.exe", "\"" + _log.LogPath + "\"");
            }
            catch { }
        }

        private static void DoQuit()
        {
            _shuttingDown = true;
            _log.Write("Quit requested by user (leaving current proxy state untouched). | " + FormatDiag());
            Application.ExitThread();
        }

        private static void HandlePowerOrSession(string kind)
        {
            _log.Write("SystemPowerSession -> " + kind);
            if (kind == "SessionLock") _guard.ScreenLocked = true;
            else if (kind == "SessionUnlock")
            {
                _guard.ScreenLocked = false;
                _guard.DisplayOff = false;
                RefreshVpnStateIfKnown();
                if (!_guard.Paused && _guard.ManualOverride == "None" && _proxyMode == "Manual")
                    _host.ScheduleFastProbe(800, true);
            }
            else if (kind == "DisplayOff") _guard.DisplayOff = true;
            else if (kind == "DisplayOn")
            {
                _guard.DisplayOff = false;
                RefreshVpnStateIfKnown();
                if (!_guard.ScreenLocked && !_guard.Paused && _guard.ManualOverride == "None" && _proxyMode == "Manual")
                    _host.ScheduleFastProbe(1200, true);
            }
            else if (kind == "PowerResume")
            {
                // Do NOT force DisplayOff=false on PBT_APMRESUMEAUTOMATIC (unattended Modern Standby wake)
                // Avoid blocking UI thread with synchronous SyncState(); mark discontinuity & schedule fast probe instead
                _guard.SawDiscontinuity = true;
                RefreshVpnStateIfKnown();
                if (!_guard.DisplayOff && !_guard.ScreenLocked && _guard.ManualOverride == "None" && !_guard.Paused && _proxyMode == "Manual")
                {
                    _host.ScheduleFastProbe(1200, true);
                }
            }
            UpdateUi();
        }

        private static void ProcessSignals()
        {
            if (_busy || _shuttingDown) return;
            _busy = true;
            try
            {
                while (!_shuttingDown)
                {
                    var sig = _host.TryDequeue();
                    if (sig == null) break;

                    switch (sig.Source)
                    {
                        case "PowerSession":
                        {
                            HandlePowerOrSession(sig.Payload);
                            break;
                        }
                        case "Cisco":
                        {
                            string parsed = GuardParsers.ParseCiscoVpnEvent(sig.Payload);
                            if (parsed != "Unknown")
                            {
                                string before = FormatDiag();
                                var sw = Stopwatch.StartNew();
                                _log.Write("Cisco Event 3020 -> " + parsed + " | Before=[" + before + "]");
                                Func<bool> smartCheck = () => _shuttingDown || CiscoEventReader.GetLatestVpnState(_host.CiscoLogName) == "Reconnecting";
                                string res = _guard.HandleEvent("VpnStateChanged", parsed, smartCheck);
                                sw.Stop();
                                _log.Write("Action -> " + res + " (" + sw.ElapsedMilliseconds + "ms) | After=[" + FormatDiag() + "]");
                                if (_guard.RecoveryPending)
                                {
                                    _latchRetryCount = 0;
                                    if (!_recoveryWatchTimer.Enabled) _recoveryWatchTimer.Start();
                                }
                                else if (parsed == "Connected")
                                {
                                    _latchRetryCount = 0;
                                    _recoveryWatchTimer.Stop();
                                }
                                else if (parsed == "Reconnecting" || parsed == "Connecting")
                                {
                                    if (!_recoveryWatchTimer.Enabled) _recoveryWatchTimer.Start();
                                }
                                UpdateUi();
                            }
                            break;
                        }
                        case "CiscoChurn":
                        {
                            if (_guard.LastVpnState == "Connected" && !_guard.Paused && _guard.ManualOverride == "None" && !_guard.RecoveryPending)
                            {
                                _churnBoostUntilMs = _clock.GetNowMs() + 15000;
                                _log.Write("Cisco route/IP churn (" + sig.Payload + ") -> fast 2-fail probe");
                                _host.ScheduleFastProbe(1000);
                            }
                            break;
                        }
                        case "Wlan":
                        {
                            var w = GuardParsers.ParseWlanAutoConfigEvent(sig.Payload, sig.Payload);
                            string wRes = _guard.HandleWlanEvent(sig.EventId, w.ProfileName, w.ConnectionMode);
                            if (sig.EventId == 8001 && !string.IsNullOrEmpty(w.ProfileName)) _cachedWifiName = w.ProfileName;
                            else if (sig.EventId == 8003)
                            {
                                var aw = _wlanAdapter.GetActiveWifi();
                                _cachedWifiName = aw != null ? aw.Profile : "";
                            }
                            _log.Write("WLAN Event " + sig.EventId + " (" + w.ConnectionMode + ", '" + w.ProfileName + "') -> " + wRes);
                            UpdateUi();
                            break;
                        }
                        case "Network":
                        {
                            _guard.EthernetActive = _wlanAdapter.HasActiveEthernet();
                            var aw = _wlanAdapter.GetActiveWifi();
                            _cachedWifiName = aw != null ? aw.Profile : "";
                            string res = _guard.HandleEvent("NetworkChanged");
                            if (!res.StartsWith("Already OFF") && !res.StartsWith("Deferred") && !res.StartsWith("Ignored"))
                                _log.Write("NetworkProfile (" + sig.Payload + ") -> " + res + " | After=[" + FormatDiag() + "]");
                            if (!_guard.RecoveryPending && _guard.LastVpnState != "Reconnecting" && _guard.LastVpnState != "Connecting")
                                _recoveryWatchTimer.Stop();
                            UpdateUi();
                            break;
                        }
                        case "ProxyRegChanged":
                        {
                            string prevMode = _proxyMode;
                            UpdateResolvedProxyTarget();
                            if (_proxyMode != "Manual")
                            {
                                if (!_guard.Paused)
                                {
                                    _guard.SetPaused(true);
                                    _recoveryWatchTimer.Stop();
                                    _log.Write("Auto-paused: Windows proxy mode changed from '" + prevMode + "' to '" + _proxyMode + "'");
                                }
                                UpdateUi();
                                break;
                            }
                            var cur = _proxyAdapter.GetDiagnostics();
                            if (_proxyAdapter.LastWriteProxyEnable < 0 && cur.ProxyEnable >= 0)
                            {
                                _proxyAdapter.SyncWriteBaseline();
                                break;
                            }
                            if (GuardParsers.IsExternalProxyChange(cur, _proxyAdapter.LastWriteProxyEnable, _proxyAdapter.LastWriteDefCounter))
                            {
                                _proxyAdapter.SyncWriteBaseline();
                                string ov = _guard.HandleExternalProxyChange(cur.ProxyEnable == 1);
                                _recoveryWatchTimer.Stop();
                                _log.Write("Manual proxy change detected -> " + ov + " | " + FormatDiag());
                                UpdateUi();
                            }
                            break;
                        }
                        case "SystemResumedProbe":
                        {
                            RefreshVpnStateIfKnown();
                            if (_guard.Paused || _guard.ManualOverride != "None" || _proxyMode != "Manual" || _guard.ScreenLocked || _guard.DisplayOff)
                                break;
                            bool reachable = sig.EventId != 0;
                            if (_guard.LastVpnState == "Connected")
                            {
                                string hc = _guard.HealthCheck(0, null, reachable);
                                _log.Write("SystemResumedProbe(VPN=Connected, reachable=" + reachable + ") -> " + hc + " | After=[" + FormatDiag() + "]");
                                if (hc.StartsWith("DeadCheck "))
                                    _host.ScheduleFastProbe(GuardHost.FastConfirmIntervalMs);
                                if (_guard.RecoveryPending)
                                {
                                    _latchRetryCount = 0;
                                    if (!_recoveryWatchTimer.Enabled) _recoveryWatchTimer.Start();
                                }
                            }
                            else if (_guard.LastVpnState == "Reconnecting" || _guard.LastVpnState == "Connecting")
                            {
                                if (_proxyAdapter.GetEnabled())
                                {
                                    bool offOk = _proxyAdapter.SetEnabled(false);
                                    _guard.LastActor = "Guard";
                                    _log.Write((offOk ? "Proxy OFF" : "Proxy write failed") + " (SystemResumedProbe while " + _guard.LastVpnState + ") | After=[" + FormatDiag() + "]");
                                }
                            }
                            else
                            {
                                string res = _guard.HandleEvent("SystemResumed", _guard.LastVpnState, null, reachable);
                                _log.Write("SystemResumedProbe(VPN=" + _guard.LastVpnState + ", reachable=" + reachable + ") -> " + res + " | After=[" + FormatDiag() + "]");
                            }
                            UpdateUi();
                            break;
                        }
                        case "HealthFail":
                        {
                            long now = _clock.GetNowMs();
                            int thresh = now <= _churnBoostUntilMs ? 2 : 3;
                            string before = FormatDiag();
                            Func<bool> smartCheck = () => _shuttingDown || CiscoEventReader.GetLatestVpnState(_host.CiscoLogName) == "Reconnecting";
                            // Pass precomputedReachable=false so we NEVER double-probe synchronously on the UI thread!
                            string hc = _guard.HealthCheck(thresh, smartCheck, false);
                            _log.Write("HealthCheck(fail, thresh=" + thresh + ") -> " + hc + " | Before=[" + before + "] | After=[" + FormatDiag() + "]");
                            if (hc.StartsWith("DeadTunnel (")) _host.ResetToIdleProbe();
                            if (_guard.RecoveryPending)
                            {
                                _latchRetryCount = 0;
                                if (!_recoveryWatchTimer.Enabled) _recoveryWatchTimer.Start();
                            }
                            UpdateUi();
                            break;
                        }
                        case "HealthRecovered":
                        {
                            string hc = _guard.HealthCheck(0, null, true);
                            _log.Write("HealthCheck(recovered) -> " + hc + " | After=[" + FormatDiag() + "]");
                            if (!_guard.RecoveryPending) _recoveryWatchTimer.Stop();
                            UpdateUi();
                            break;
                        }
                        case "HealthOkQuiet":
                        {
                            bool canSelfHeal = (!_proxyAdapter.GetEnabled() && _guard.LastActor == "Guard" && _guard.ManualOverride == "None");
                            if (canSelfHeal || _guard.ConsecutiveDeadChecks > 0 || !_guard.TunnelHealthy)
                            {
                                string hc = _guard.HealthCheck(0, null, true);
                                if (hc == "SelfHealed") _log.Write("HealthCheck -> " + hc + " | After=[" + FormatDiag() + "]");
                                UpdateUi();
                            }
                            break;
                        }
                    }
                }
            }
            catch (Exception ex)
            {
                _log.Write("EventLoop ERROR: " + ex.Message);
            }
            finally { ReleaseBusy(); }
        }

        [STAThread]
        public static void Main(string[] args)
        {
            ParseArgs(args);

            bool createdNew;
            using (var mutex = new Mutex(true, @"Local\CiscoProxyGuard_SingleInstance", out createdNew))
            {
                if (!createdNew) return;

                NativeUi.SetProcessDPIAware();
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);

                _log = new GuardLogger();
                UpdateResolvedProxyTarget();

                _proxyAdapter = new WinInetProxyAdapter(WinInetProxyAdapter.DefaultSubKey, true);
                _proxyAdapter.SyncWriteBaseline();
                _probe = new DnsTcpReachabilityProbe(_explicitHost, _explicitPort, 2500);
                _wlanAdapter = new NetshWlanAdapter();
                _clock = new UiClock(() => _shuttingDown);
                _guard = new ProxyGuardEngine(_proxyAdapter, _probe, _clock, _wlanAdapter);
                _guard.IsShuttingDown = () => _shuttingDown;
                _guard.StepChanged = step =>
                {
                    if (_flyout != null && !_flyout.IsDisposed && !_shuttingDown)
                    {
                        UpdateUi();
                        Application.DoEvents();
                    }
                };

                string ciscoLogName = CiscoEventReader.DetectInstalledCiscoLogName();
                _guard.SyncVpnState(CiscoEventReader.GetLatestVpnState(ciscoLogName));
                _guard.EthernetActive = _wlanAdapter.HasActiveEthernet();

                if (_proxyMode != "Manual")
                {
                    _guard.SetPaused(true);
                    _log.Write("Auto-paused on startup because Windows proxy mode is '" + _proxyMode + "' (not a non-loopback manual proxy).");
                }

                var initWifi = _wlanAdapter.GetActiveWifi();
                if (initWifi != null) _cachedWifiName = initWifi.Profile;

                _flyout = new FlyoutWindow();
                int iconPx = SystemInformation.SmallIconSize.Width;
                _trayIcons = new Dictionary<string, Icon>
                {
                    { "protected",    VectorIcons.CreateTrayIcon("protected", iconPx) },
                    { "direct",       VectorIcons.CreateTrayIcon("direct", iconPx) },
                    { "waiting",      VectorIcons.CreateTrayIcon("waiting", iconPx) },
                    { "reconnecting", VectorIcons.CreateTrayIcon("reconnecting", iconPx) },
                    { "stuck",        VectorIcons.CreateTrayIcon("stuck", iconPx) },
                    { "paused",       VectorIcons.CreateTrayIcon("paused", iconPx) },
                    { "manual",       VectorIcons.CreateTrayIcon("manual", iconPx) }
                };

                _notifyIcon = new NotifyIcon { Visible = true };
                var ctx = new ContextMenuStrip();
                var appVer = Assembly.GetExecutingAssembly().GetName().Version;
                string verTag = string.Format("v{0}.{1}.{2}", appVer.Major, appVer.Minor, appVer.Build);
                var miHeader = new ToolStripMenuItem("Cisco Proxy Guard " + verTag) { Enabled = false };
                var miOpen = new ToolStripMenuItem("Open Status Panel");
                var miFix = new ToolStripMenuItem("Reset Wi-Fi Now");
                var miRefresh = new ToolStripMenuItem("Refresh Proxy Only");
                _miPause = new ToolStripMenuItem("Pause Auto-proxy");
                _miStartup = new ToolStripMenuItem("Start with Windows") { CheckOnClick = false, Checked = StartupShortcut.IsInstalled() };
                var miLogs = new ToolStripMenuItem("Open Log File");
                var miQuit = new ToolStripMenuItem("Close App");

                ctx.Items.AddRange(new ToolStripItem[]
                {
                    miHeader,
                    new ToolStripSeparator(),
                    miOpen,
                    new ToolStripSeparator(),
                    miFix,
                    miRefresh,
                    _miPause,
                    new ToolStripSeparator(),
                    _miStartup,
                    miLogs,
                    new ToolStripSeparator(),
                    miQuit
                });
                _notifyIcon.ContextMenuStrip = ctx;

                _recoveryWatchTimer = new System.Windows.Forms.Timer { Interval = 5000 };
                _recoveryWatchTimer.Tick += (s, e) =>
                {
                    if (_busy || _shuttingDown) return;
                    if (!_guard.ShouldRunRecoveryWatch()) { _recoveryWatchTimer.Stop(); return; }
                    if (_guard.RecoveryPending && !_guard.WlanLatchCleared && !string.IsNullOrEmpty(_guard.BounceTargetProfile) && !string.IsNullOrWhiteSpace(_guard.BounceTargetInterface) && _latchRetryCount < 3)
                    {
                        _latchRetryCount++;
                        if (_wlanAdapter.TestProfileVisible(_guard.BounceTargetProfile))
                        {
                            _guard.ExtendBounceWindow(12000);
                            var r = _wlanAdapter.Connect(_guard.BounceTargetInterface, _guard.BounceTargetProfile);
                            _log.Write("Latch retry " + _latchRetryCount + "/3 for '" + _guard.BounceTargetProfile + "' on '" + _guard.BounceTargetInterface + "' -> Ok=" + r.Ok + " Out='" + r.Output + "'");
                        }
                        else
                        {
                            _log.Write("Latch retry " + _latchRetryCount + "/3 skipped ('" + _guard.BounceTargetProfile + "' not visible)");
                        }
                    }
                    UpdateUi();
                };
                if (_guard.ShouldRunRecoveryWatch()) _recoveryWatchTimer.Start();

                Func<Action, bool> postToUi = act =>
                {
                    if (_flyout != null && _flyout.IsHandleCreated && !_flyout.IsDisposed)
                    {
                        _flyout.BeginInvoke(act);
                        return true;
                    }
                    return false;
                };

                _host = new GuardHost(postToUi, ProcessSignals, _effectiveHost, _effectivePort, GuardHost.BackgroundProbeTimeoutMs);

                // Enqueue power/session events instead of mutating _guard synchronously inside WndProc
                _flyout.PowerOrSessionEvent += kind => _host.Enqueue("PowerSession", 0, kind);

                _flyout.PrimaryClicked += DoPrimaryClick;
                _flyout.ToggleAutoClicked += DoToggleAuto;
                _flyout.LogsClicked += DoOpenLogs;
                _flyout.QuitClicked += DoQuit;

                _notifyIcon.MouseClick += (s, e) =>
                {
                    if (e.Button == MouseButtons.Left)
                    {
                        UpdateUi();
                        _flyout.ToggleFlyout();
                    }
                };

                miOpen.Click += (s, e) => { UpdateUi(); _flyout.ToggleFlyout(); };
                miFix.Click += (s, e) => DoForceFix();
                miRefresh.Click += (s, e) =>
                {
                    if (_busy || _shuttingDown) return;
                    UpdateResolvedProxyTarget();
                    if (_proxyMode != "Manual")
                    {
                        _log.Write("Menu RefreshProxy blocked: Windows proxy mode is '" + _proxyMode + "'");
                        UpdateUi();
                        return;
                    }
                    _busy = true;
                    try
                    {
                        RefreshVpnStateIfKnown();
                        _guard.ManualOverride = "None";
                        string res = _guard.SyncState(true, "ManualRefresh");
                        _log.Write("Menu RefreshProxy -> " + res + " | After=[" + FormatDiag() + "]");
                        UpdateUi();
                    }
                    finally { ReleaseBusy(); }
                };
                _miPause.Click += (s, e) => DoToggleAuto();
                _miStartup.Click += (s, e) =>
                {
                    bool next = !StartupShortcut.IsInstalled();
                    StartupShortcut.SetInstalled(next);
                    _miStartup.Checked = StartupShortcut.IsInstalled();
                    _log.Write("Start with Windows -> " + _miStartup.Checked);
                };
                miLogs.Click += (s, e) => DoOpenLogs();
                miQuit.Click += (s, e) => DoQuit();

                _log.Write(string.Format("Started CiscoProxyGuard {0} (Pure C# .exe). CiscoLog='{1}' ProxyTarget='{2}:{3}' ({4}) VPN={5} WiFi='{6}' Eth={7} | {8}",
                    verTag, _host.CiscoLogName ?? "<none>", _effectiveHost, _effectivePort, _proxyMode, _guard.LastVpnState, _cachedWifiName, _guard.EthernetActive, FormatDiag()));

                if (_syncOnStart && _proxyMode == "Manual")
                {
                    string res = _guard.SyncState(false, "Startup");
                    _log.Write("SyncOnStart -> " + res + " | After=[" + FormatDiag() + "]");
                }

                UpdateUi();

                // Named per-session shutdown event so installer/uninstaller can exit cleanly and dispose NotifyIcon (zero ghost tray dot)
                EventWaitHandle shutdownEvent = null;
                try
                {
                    shutdownEvent = new EventWaitHandle(false, EventResetMode.ManualReset, @"Local\CiscoProxyGuard_Shutdown");
                    shutdownEvent.Reset();
                    var shutdownWaiter = new Thread(() =>
                    {
                        try
                        {
                            if (shutdownEvent.WaitOne())
                            {
                                bool already = _shuttingDown;
                                _shuttingDown = true;
                                if (!already)
                                {
                                    postToUi(() =>
                                    {
                                        _log.Write("Graceful shutdown requested by installer/uninstaller.");
                                        Application.ExitThread();
                                    });
                                }
                            }
                        }
                        catch { }
                    }) { IsBackground = true };
                    shutdownWaiter.Start();
                }
                catch { }

                try
                {
                    Application.Run();
                }
                finally
                {
                    try { if (shutdownEvent != null) { shutdownEvent.Set(); shutdownEvent.Dispose(); } } catch { }
                    try { _recoveryWatchTimer.Stop(); _recoveryWatchTimer.Dispose(); } catch { }
                    try { _host.Dispose(); } catch { }
                    try { _notifyIcon.Visible = false; _notifyIcon.Dispose(); } catch { }
                    foreach (var ic in _trayIcons.Values) { try { ic.Dispose(); } catch { } }
                    try { _flyout.Dispose(); } catch { }
                }
            }
        }
    }
}
