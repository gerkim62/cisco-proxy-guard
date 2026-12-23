using System;
using System.Collections.Generic;
using System.Net;
using System.Text.RegularExpressions;
using System.Xml;

namespace CiscoProxyGuard
{
    public sealed class ProxyEndpointInfo
    {
        public string Mode { get; set; } // Manual, Loopback, PacOnly, GpoLocked, Unconfigured
        public string Host { get; set; }
        public int Port { get; set; }
        public bool IsShortName { get; set; }
        public string Raw { get; set; }
    }

    public sealed class WlanEventInfo
    {
        public string ProfileName { get; set; }
        public string ConnectionMode { get; set; }
        public string Reason { get; set; }
    }

    public sealed class ActiveWifiInfo
    {
        public string Interface { get; set; }
        public string Profile { get; set; }
    }

    public sealed class WlanCommandResult
    {
        public bool Ok { get; set; }
        public int ExitCode { get; set; }
        public string Output { get; set; }
    }

    public sealed class ProxyDiagSnapshot
    {
        public int ProxyEnable { get; set; }
        public string ProxyServer { get; set; }
        public int BypassLen { get; set; }
        public int DefCounter { get; set; }
        public int DefFlags { get; set; }
        public int SavedCounter { get; set; }
        public int SavedFlags { get; set; }
        public int WinInetFlags { get; set; }
        public string WinHttpProxy { get; set; }

        public string Format()
        {
            string wh = string.IsNullOrEmpty(WinHttpProxy) ? "<direct>" : WinHttpProxy;
            return string.Format("PE={0} Flags=0x{1:X2} Def={2}:0x{3:X2} Saved={4}:0x{5:X2} WinHttp={6} BypassLen={7}",
                ProxyEnable, WinInetFlags, DefCounter, DefFlags, SavedCounter, SavedFlags, wh, BypassLen);
        }
    }

    public sealed class GuardUiState
    {
        public string Key { get; set; }
        public string Title { get; set; }
        public string Subtitle { get; set; }
        public string PrimaryLabel { get; set; }
        public bool AutoOn { get; set; }
        public string AutoLabel { get; set; }
        public bool ShowSteps { get; set; }
        public int ActiveStep { get; set; }
    }

    public interface IProxyAdapter
    {
        bool GetEnabled();
        bool SetEnabled(bool enabled);
        string GetBypassList();
        ProxyDiagSnapshot GetDiagnostics();
    }

    public interface IReachabilityProbe
    {
        bool TestProxyReachable();
    }

    public interface IClock
    {
        void SleepMs(int ms);
        long GetNowMs();
    }

    public interface IWlanAdapter
    {
        ActiveWifiInfo GetActiveWifi();
        WlanCommandResult Disconnect(string iface);
        WlanCommandResult Connect(string iface, string profile);
        bool TestProfileVisible(string profile);
        bool HasActiveEthernet();
    }

    public static class GuardParsers
    {
        public static string ParseCiscoVpnEvent(string message)
        {
            if (string.IsNullOrWhiteSpace(message)) return "Unknown";
            if (Regex.IsMatch(message, @"(?im)^\s*VPN state:\s*Reconnecting\b")) return "Reconnecting";
            if (Regex.IsMatch(message, @"(?im)^\s*VPN state:\s*Connecting\b")) return "Connecting";
            if (Regex.IsMatch(message, @"(?im)^\s*VPN state:\s*Connected\b")) return "Connected";
            if (Regex.IsMatch(message, @"(?im)^\s*VPN state:\s*Disconnect(?:ed|ing)\b")) return "Disconnected";
            return "Unknown";
        }

        public static string DetectCiscoEventLogName(IEnumerable<string> availableLogs)
        {
            if (availableLogs == null) return null;
            var set = new HashSet<string>(availableLogs, StringComparer.OrdinalIgnoreCase);
            string[] preferred = new[]
            {
                "Cisco Secure Client - AnyConnect VPN",
                "Cisco AnyConnect Secure Mobility Client"
            };
            foreach (string name in preferred)
            {
                if (set.Contains(name)) return name;
            }
            return null;
        }

        public static ActiveWifiInfo ParseNetshWlanOutput(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return null;
            string curName = null, curState = null, curProfile = null;
            string[] lines = text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None);
            foreach (string raw in lines)
            {
                string line = raw.Trim();
                var mName = Regex.Match(line, @"^Name\s*:\s*(.+)$");
                if (mName.Success)
                {
                    if (!string.IsNullOrEmpty(curName) && string.Equals(curState, "connected", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(curProfile))
                        return new ActiveWifiInfo { Interface = curName, Profile = curProfile };
                    curName = mName.Groups[1].Value.Trim();
                    curState = null;
                    curProfile = null;
                    continue;
                }
                var mState = Regex.Match(line, @"^State\s*:\s*(.+)$");
                if (mState.Success) { curState = mState.Groups[1].Value.Trim(); continue; }
                var mProf = Regex.Match(line, @"^Profile\s*:\s*(.+)$");
                if (mProf.Success) { curProfile = mProf.Groups[1].Value.Trim(); continue; }
            }
            if (!string.IsNullOrEmpty(curName) && string.Equals(curState, "connected", StringComparison.OrdinalIgnoreCase) && !string.IsNullOrEmpty(curProfile))
                return new ActiveWifiInfo { Interface = curName, Profile = curProfile };
            return null;
        }

        public static WlanEventInfo ParseWlanAutoConfigEvent(string eventXml, string message)
        {
            string profile = "", mode = "Unknown", reason = "";
            if (!string.IsNullOrWhiteSpace(eventXml))
            {
                try
                {
                    var doc = new XmlDocument();
                    doc.LoadXml(eventXml);
                    var nodes = doc.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']");
                    if (nodes != null)
                    {
                        foreach (XmlNode n in nodes)
                        {
                            string attr = n.Attributes != null && n.Attributes["Name"] != null ? n.Attributes["Name"].Value : "";
                            string val = (n.InnerText ?? "").Trim();
                            if (attr == "ProfileName" && val.Length > 0) profile = val;
                            else if (attr == "ConnectionMode" && val.Length > 0)
                            {
                                if (val.IndexOf("Manual", StringComparison.OrdinalIgnoreCase) >= 0) mode = "Manual";
                                else if (val.IndexOf("Automatic", StringComparison.OrdinalIgnoreCase) >= 0) mode = "Automatic";
                                else mode = val;
                            }
                            else if (attr == "Reason" && val.Length > 0) reason = val;
                        }
                    }
                }
                catch { }
            }

            if (string.IsNullOrEmpty(profile) && !string.IsNullOrWhiteSpace(message))
            {
                var m = Regex.Match(message, @"(?im)^\s*Profile Name:\s*(.+?)\s*$");
                if (m.Success) profile = m.Groups[1].Value.Trim();
            }
            if (mode == "Unknown" && !string.IsNullOrWhiteSpace(message))
            {
                var m = Regex.Match(message, @"(?im)^\s*Connection Mode:\s*(.+?)\s*$");
                if (m.Success)
                {
                    string rawMode = m.Groups[1].Value.Trim();
                    if (rawMode.IndexOf("Manual", StringComparison.OrdinalIgnoreCase) >= 0) mode = "Manual";
                    else if (rawMode.IndexOf("Automatic", StringComparison.OrdinalIgnoreCase) >= 0) mode = "Automatic";
                    else mode = rawMode;
                }
            }
            if (string.IsNullOrEmpty(reason) && !string.IsNullOrWhiteSpace(message))
            {
                var m = Regex.Match(message, @"(?im)^\s*Reason:\s*(.+?)\s*$");
                if (m.Success) reason = m.Groups[1].Value.Trim();
            }

            return new WlanEventInfo { ProfileName = profile, ConnectionMode = mode, Reason = reason };
        }

        public static ProxyEndpointInfo ResolveProxyEndpoint(string proxyServer, string autoConfigUrl, bool gpoLocked)
        {
            if (gpoLocked)
                return new ProxyEndpointInfo { Mode = "GpoLocked", Host = "", Port = 0, IsShortName = false, Raw = proxyServer ?? "" };

            string raw = (proxyServer ?? "").Trim();
            string pac = (autoConfigUrl ?? "").Trim();

            if (string.IsNullOrWhiteSpace(raw))
            {
                if (!string.IsNullOrWhiteSpace(pac))
                    return new ProxyEndpointInfo { Mode = "PacOnly", Host = "", Port = 0, IsShortName = false, Raw = pac };
                return new ProxyEndpointInfo { Mode = "Unconfigured", Host = "", Port = 0, IsShortName = false, Raw = "" };
            }

            string[] tokens = Regex.Split(raw, @"[;\s]+");
            var schemeMap = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string chosenScheme = "http";
            string chosenVal = null;

            foreach (string t in tokens)
            {
                if (string.IsNullOrWhiteSpace(t)) continue;
                var m = Regex.Match(t, @"^([a-zA-Z0-9]+)=(.+)$");
                if (m.Success) schemeMap[m.Groups[1].Value.ToLowerInvariant()] = m.Groups[2].Value.Trim();
                else if (chosenVal == null) chosenVal = t.Trim();
            }

            if (schemeMap.Count > 0)
            {
                foreach (string pref in new[] { "https", "http", "socks" })
                {
                    if (schemeMap.ContainsKey(pref))
                    {
                        chosenScheme = pref;
                        chosenVal = schemeMap[pref];
                        break;
                    }
                }
                if (chosenVal == null)
                {
                    foreach (var kv in schemeMap) { chosenScheme = kv.Key; chosenVal = kv.Value; break; }
                }
            }

            if (string.IsNullOrWhiteSpace(chosenVal))
                return new ProxyEndpointInfo { Mode = "Unconfigured", Host = "", Port = 0, IsShortName = false, Raw = raw };

            string uriText = Regex.IsMatch(chosenVal, @"^[a-zA-Z][a-zA-Z0-9+\-.]*://") ? chosenVal : (chosenScheme + "://" + chosenVal);
            Uri parsed;
            if (!Uri.TryCreate(uriText, UriKind.Absolute, out parsed))
                return new ProxyEndpointInfo { Mode = "Unconfigured", Host = "", Port = 0, IsShortName = false, Raw = raw };

            string host = parsed.DnsSafeHost;
            int port = parsed.Port;
            if (port <= 0)
            {
                if (chosenScheme == "https") port = 443;
                else if (chosenScheme == "socks") port = 1080;
                else port = 80;
            }

            IPAddress ipObj;
            bool isIp = IPAddress.TryParse(host, out ipObj);
            bool isLoopback = string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
                           || host == "0.0.0.0"
                           || (isIp && IPAddress.IsLoopback(ipObj));
            if (isLoopback)
                return new ProxyEndpointInfo { Mode = "Loopback", Host = host, Port = port, IsShortName = false, Raw = raw };

            bool isShort = !isIp && host.IndexOf('.') < 0;
            return new ProxyEndpointInfo { Mode = "Manual", Host = host, Port = port, IsShortName = isShort, Raw = raw };
        }

        public static bool IsExternalProxyChange(ProxyDiagSnapshot cur, int lastWriteProxyEnable, int lastWriteDefCounter)
        {
            if (cur == null || cur.ProxyEnable < 0 || lastWriteProxyEnable < 0) return false;
            bool proxyValChanged = cur.ProxyEnable != lastWriteProxyEnable;
            bool counterChangedOrMissing = (cur.DefCounter != lastWriteDefCounter) || (cur.DefCounter < 0);
            return proxyValChanged && counterChangedOrMissing;
        }
    }

    public sealed class ProxyGuardEngine
    {
        public IProxyAdapter ProxyAdapter { get; private set; }
        public IReachabilityProbe ReachabilityProbe { get; private set; }
        public IClock Clock { get; private set; }
        public IWlanAdapter WlanAdapter { get; private set; }

        public int ConnectRetryAttempts { get; set; }
        public int ConnectRetryDelayMs { get; set; }
        public int CycleOffDurationMs { get; set; }
        public int WifiDisconnectHoldMs { get; set; }
        public int DeadCheckThreshold { get; set; }
        public int[] BackoffStepsMs { get; set; }
        public int WaitingTimeoutMs { get; set; }
        public int RecoveryGraceMs { get; set; }

        public bool Paused { get; set; }
        public string ManualOverride { get; set; } // None, UserOff, UserOn
        public string LastActor { get; set; }      // Init, Guard, User
        public bool SawDiscontinuity { get; set; }
        public string LastVpnState { get; set; }
        public string LastAction { get; set; }
        public bool RecoveryPending { get; set; }
        public long RecoveryStartedMs { get; set; }
        public int RecoveryStep { get; set; }
        public bool TunnelHealthy { get; set; }
        public int ConsecutiveDeadChecks { get; set; }
        public int RecoveryAttempts { get; set; }
        public long NextRecoveryAllowedMs { get; set; }
        public bool ScreenLocked { get; set; }
        public bool DisplayOff { get; set; }
        public bool EthernetActive { get; set; }
        public string BounceTargetInterface { get; set; }
        public string BounceTargetProfile { get; set; }
        public long BounceWindowUntilMs { get; set; }
        public bool WlanLatchCleared { get; set; }
        public long UserWlanCooldownUntilMs { get; set; }

        public Action<int> StepChanged { get; set; }
        public Func<bool> IsShuttingDown { get; set; }

        public ProxyGuardEngine(IProxyAdapter proxyAdapter, IReachabilityProbe probe, IClock clock, IWlanAdapter wlanAdapter = null)
        {
            ProxyAdapter = proxyAdapter;
            ReachabilityProbe = probe;
            Clock = clock;
            WlanAdapter = wlanAdapter;

            ConnectRetryAttempts = 4;
            ConnectRetryDelayMs = 1000;
            CycleOffDurationMs = 300;
            WifiDisconnectHoldMs = 2500;
            DeadCheckThreshold = 3;
            BackoffStepsMs = new[] { 20000, 45000, 90000 };
            WaitingTimeoutMs = 25000;
            RecoveryGraceMs = 10000;

            ManualOverride = "None";
            LastActor = "Init";
            SawDiscontinuity = true;
            LastVpnState = "Unknown";
            LastAction = "Initialized";
            TunnelHealthy = true;
            WlanLatchCleared = true;
        }

        public string SetPaused(bool paused)
        {
            Paused = paused;
            LastAction = paused ? "Paused" : "Resumed";
            return LastAction;
        }

        public string HandleExternalProxyChange(bool isProxyEnabled)
        {
            LastActor = "User";
            ManualOverride = isProxyEnabled ? "UserOn" : "UserOff";
            LastAction = isProxyEnabled ? "You set Proxy On" : "You set Proxy Off";
            return ManualOverride;
        }

        public string ResumeAuto()
        {
            Paused = false;
            ManualOverride = "None";
            LastActor = "Guard";
            return SyncState(false, "ResumeAuto");
        }

        public void SyncVpnState(string vpnState)
        {
            if (string.IsNullOrEmpty(vpnState) || vpnState == "Unknown") return;
            bool changed = !string.Equals(LastVpnState, vpnState, StringComparison.Ordinal);
            LastVpnState = vpnState;
            if (vpnState == "Reconnecting" || vpnState == "Connecting")
            {
                if (RecoveryStartedMs == 0) RecoveryStartedMs = Clock.GetNowMs();
                if (RecoveryStep == 0) RecoveryStep = 3;
                if (changed) SawDiscontinuity = true;
            }
            else if (changed)
            {
                RecoveryPending = false;
                RecoveryStartedMs = 0;
                RecoveryStep = 0;
                ConsecutiveDeadChecks = 0;
                TunnelHealthy = true;
                SawDiscontinuity = true;
            }
        }

        public bool ShouldRunRecoveryWatch()
        {
            if (Paused || ManualOverride != "None") return false;
            return RecoveryPending || LastVpnState == "Reconnecting" || LastVpnState == "Connecting";
        }

        public string HandleWlanEvent(int eventId, string profileName, string connectionMode)
        {
            long now = Clock.GetNowMs();
            bool inWindow = !string.IsNullOrEmpty(BounceTargetProfile) && now <= BounceWindowUntilMs;
            bool isTarget = inWindow && string.Equals(profileName ?? "", BounceTargetProfile, StringComparison.OrdinalIgnoreCase);

            if (isTarget && eventId == 8000)
            {
                WlanLatchCleared = true;
                return "BounceLatchCleared";
            }
            if (isTarget && eventId == 8001)
            {
                BounceTargetInterface = null;
                BounceTargetProfile = null;
                BounceWindowUntilMs = 0;
                WlanLatchCleared = true;
                return "BounceConnectAck";
            }
            if (isTarget && eventId == 8003)
            {
                return "BounceDisconnectAck";
            }
            if (eventId == 8000 || eventId == 8001 || eventId == 8003)
            {
                bool isManual = string.Equals(connectionMode, "Manual", StringComparison.OrdinalIgnoreCase);
                if (!isManual)
                    return string.Format("AutoWlanIgnored (ID={0} Mode={1} Profile={2})", eventId, connectionMode ?? "", profileName ?? "");

                BounceTargetInterface = null;
                BounceTargetProfile = null;
                BounceWindowUntilMs = 0;
                WlanLatchCleared = true;
                UserWlanCooldownUntilMs = now + 30000;
                if (eventId == 8000 || eventId == 8001) ManualOverride = "None";
                return string.Format("UserWlanYield (ID={0} Profile={1})", eventId, profileName ?? "");
            }
            return "WlanIgnored";
        }

        public void ExtendBounceWindow(int extraMs = 12000)
        {
            long target = Clock.GetNowMs() + extraMs;
            if (target > BounceWindowUntilMs) BounceWindowUntilMs = target;
        }

        public void ClearRecoveryState()
        {
            RecoveryPending = false;
            RecoveryStartedMs = 0;
            RecoveryStep = 0;
            ConsecutiveDeadChecks = 0;
            RecoveryAttempts = 0;
            NextRecoveryAllowedMs = 0;
            TunnelHealthy = true;
            BounceTargetInterface = null;
            BounceTargetProfile = null;
            BounceWindowUntilMs = 0;
            WlanLatchCleared = true;
        }

        private bool CheckAbort()
        {
            return IsShuttingDown != null && IsShuttingDown();
        }

        public string SyncState(bool forceCycleOnEnable, string reason, bool? precomputedReachable = null)
        {
            LastActor = "Guard";
            bool reachable = precomputedReachable.HasValue ? precomputedReachable.Value : ReachabilityProbe.TestProxyReachable();
            if (CheckAbort()) return "Aborted (ShuttingDown)";
            if (reachable)
            {
                if (forceCycleOnEnable && ProxyAdapter.GetEnabled())
                {
                    if (!ProxyAdapter.SetEnabled(false))
                    {
                        LastAction = "Proxy write failed (" + reason + " - cycle OFF)";
                        return LastAction;
                    }
                    Clock.SleepMs(CycleOffDurationMs);
                    if (CheckAbort()) return "Aborted (ShuttingDown)";
                }
                if (!ProxyAdapter.GetEnabled())
                {
                    if (!ProxyAdapter.SetEnabled(true))
                    {
                        TunnelHealthy = false;
                        LastAction = "Proxy write failed (" + reason + " - enable)";
                        return LastAction;
                    }
                }
                ClearRecoveryState();
                LastAction = "Proxy ON (" + reason + " - proxy reachable)";
            }
            else
            {
                if (LastVpnState == "Connected") TunnelHealthy = false;
                if (ProxyAdapter.GetEnabled())
                {
                    if (!ProxyAdapter.SetEnabled(false))
                    {
                        LastAction = "Proxy write failed (" + reason + " - disable)";
                        return LastAction;
                    }
                }
                LastAction = "Proxy OFF (" + reason + " - proxy unreachable)";
            }
            return LastAction;
        }

        public string HandleEvent(string eventType, string vpnState = "Unknown", Func<bool> isCiscoReconnecting = null, bool? precomputedReachable = null)
        {
            if (Paused)
            {
                if (eventType == "VpnStateChanged") SyncVpnState(vpnState);
                else if (eventType == "SystemResumed") SawDiscontinuity = true;
                return "Ignored (Paused)";
            }
            long now = Clock.GetNowMs();

            if (eventType == "VpnStateChanged")
            {
                if (vpnState == "Connecting" || vpnState == "Reconnecting")
                {
                    LastVpnState = vpnState;
                    SawDiscontinuity = true;
                    ManualOverride = "None";
                    LastActor = "Guard";
                    if (RecoveryStartedMs == 0) RecoveryStartedMs = now;
                    if (RecoveryStep == 0) RecoveryStep = 3;
                    if (ProxyAdapter.GetEnabled())
                    {
                        if (!ProxyAdapter.SetEnabled(false))
                        {
                            LastAction = "Proxy write failed (" + vpnState + ")";
                            return LastAction;
                        }
                        LastAction = "Proxy OFF (" + vpnState + ")";
                    }
                    else
                    {
                        LastAction = "Already OFF (" + vpnState + ")";
                    }
                    return LastAction;
                }

                if (vpnState == "Connected")
                {
                    bool wasAlreadyConnected = (LastVpnState == "Connected");
                    LastVpnState = "Connected";
                    if (wasAlreadyConnected && !SawDiscontinuity && !RecoveryPending)
                    {
                        LastAction = ManualOverride != "None"
                            ? "Ignored (Duplicate Connected while ManualOverride)"
                            : "Already ON (Duplicate Connected ignored)";
                        return LastAction;
                    }

                    ManualOverride = "None";
                    LastActor = "Guard";
                    if (ProxyAdapter.GetEnabled())
                    {
                        if (ProxyAdapter.SetEnabled(false)) Clock.SleepMs(CycleOffDurationMs);
                    }
                    if (CheckAbort()) return "Aborted (ShuttingDown)";

                    bool reachable = false;
                    int attempts = 0;
                    for (int i = 1; i <= ConnectRetryAttempts; i++)
                    {
                        if (CheckAbort()) return "Aborted (ShuttingDown)";
                        attempts = i;
                        if (ReachabilityProbe.TestProxyReachable())
                        {
                            reachable = true;
                            break;
                        }
                        if (i < ConnectRetryAttempts) Clock.SleepMs(ConnectRetryDelayMs);
                    }
                    if (CheckAbort()) return "Aborted (ShuttingDown)";

                    if (reachable)
                    {
                        if (!ProxyAdapter.SetEnabled(true))
                        {
                            TunnelHealthy = false;
                            LastAction = "Proxy write failed (VPN Connected)";
                            return LastAction;
                        }
                        ClearRecoveryState();
                        SawDiscontinuity = false;
                        LastAction = string.Format("Proxy ON (VPN Connected, probe {0}/{1})", attempts, ConnectRetryAttempts);
                    }
                    else
                    {
                        TunnelHealthy = false;
                        bool offOk = !ProxyAdapter.GetEnabled() || ProxyAdapter.SetEnabled(false);
                        long nowAfter = Clock.GetNowMs();
                        if (!CheckAbort() && WlanAdapter != null && !ScreenLocked && !DisplayOff && !EthernetActive &&
                            nowAfter >= UserWlanCooldownUntilMs && nowAfter >= NextRecoveryAllowedMs)
                        {
                            return Recover("ZombieConnected", isCiscoReconnecting);
                        }
                        RecoveryPending = false;
                        RecoveryStartedMs = 0;
                        RecoveryStep = 0;
                        LastAction = offOk
                            ? string.Format("Proxy OFF (VPN Connected but proxy unreachable after {0}/{1})", attempts, ConnectRetryAttempts)
                            : string.Format("Proxy write failed (VPN Connected but proxy unreachable after {0}/{1})", attempts, ConnectRetryAttempts);
                    }
                    return LastAction;
                }

                if (vpnState == "Disconnected")
                {
                    LastVpnState = "Disconnected";
                    SawDiscontinuity = true;
                    ManualOverride = "None";
                    RecoveryPending = false;
                    RecoveryStartedMs = 0;
                    RecoveryStep = 0;
                    ConsecutiveDeadChecks = 0;
                    return SyncState(false, "VPN Disconnected");
                }
                return "NoOp";
            }

            if (eventType == "NetworkChanged")
            {
                if (ManualOverride != "None")
                {
                    LastAction = "Ignored (ManualOverride)";
                    return LastAction;
                }
                if (RecoveryPending || LastVpnState == "Connecting" || LastVpnState == "Reconnecting")
                {
                    if (ProxyAdapter.GetEnabled())
                    {
                        LastActor = "Guard";
                        if (!ProxyAdapter.SetEnabled(false))
                        {
                            LastAction = "Proxy write failed (NetworkChanged while recovering/" + LastVpnState + ")";
                            return LastAction;
                        }
                        LastAction = "Proxy OFF (NetworkChanged while recovering/" + LastVpnState + ")";
                    }
                    else
                    {
                        LastAction = "Already OFF (NetworkChanged while recovering/" + LastVpnState + ")";
                    }
                    return LastAction;
                }
                if (LastVpnState == "Connected")
                {
                    LastAction = "Deferred (NetworkChanged while VPN Connected)";
                    return LastAction;
                }
                return SyncState(false, "NetworkChanged");
            }

            if (eventType == "SystemResumed")
            {
                SawDiscontinuity = true;
                if (ManualOverride != "None") return "Ignored (ManualOverride)";
                return SyncState(false, "SystemResumed", precomputedReachable);
            }

            return "NoOp";
        }

        public string Recover(string reason, Func<bool> isCiscoReconnecting = null)
        {
            long now = Clock.GetNowMs();
            LastActor = "Guard";
            ManualOverride = "None";
            SawDiscontinuity = true;
            ConsecutiveDeadChecks = 0;
            TunnelHealthy = false;

            RecoveryPending = true;
            RecoveryStartedMs = now;
            RecoveryStep = 1;
            if (StepChanged != null) StepChanged(1);
            bool offOk = !ProxyAdapter.GetEnabled() || ProxyAdapter.SetEnabled(false);

            if (CheckAbort())
            {
                RecoveryPending = false;
                RecoveryStartedMs = 0;
                RecoveryStep = 0;
                LastAction = "Aborted (ShuttingDown)";
                return LastAction;
            }

            if (WlanAdapter == null)
            {
                RecoveryPending = false;
                RecoveryStartedMs = 0;
                RecoveryStep = 0;
                LastAction = (offOk ? "Proxy OFF (" : "Proxy write failed (") + reason + " - no Wi-Fi adapter)";
                return LastAction;
            }

            ActiveWifiInfo wifi = WlanAdapter.GetActiveWifi();
            if (CheckAbort())
            {
                RecoveryPending = false;
                RecoveryStartedMs = 0;
                RecoveryStep = 0;
                LastAction = "Aborted (ShuttingDown)";
                return LastAction;
            }

            if (wifi == null || string.IsNullOrEmpty(wifi.Profile))
            {
                RecoveryPending = false;
                RecoveryStartedMs = 0;
                RecoveryStep = 0;
                LastAction = (offOk ? "Proxy OFF (" : "Proxy write failed (") + reason + " - no active Wi-Fi profile)";
                return LastAction;
            }

            RecoveryStep = 2;
            if (StepChanged != null) StepChanged(2);
            if (CheckAbort())
            {
                RecoveryPending = false;
                RecoveryStartedMs = 0;
                RecoveryStep = 0;
                LastAction = "Aborted (ShuttingDown)";
                return LastAction;
            }

            int idx = Math.Min(RecoveryAttempts, BackoffStepsMs.Length - 1);
            long cooldownMs = BackoffStepsMs[idx];
            RecoveryAttempts++;
            NextRecoveryAllowedMs = now + cooldownMs;

            BounceTargetInterface = wifi.Interface;
            BounceTargetProfile = wifi.Profile;
            BounceWindowUntilMs = now + 20000;
            WlanLatchCleared = false;

            WlanCommandResult discRes = WlanAdapter.Disconnect(wifi.Interface);

            if (isCiscoReconnecting != null)
            {
                int waited = 0;
                const int stepMs = 200;
                while (waited < WifiDisconnectHoldMs)
                {
                    if (CheckAbort()) break;
                    Clock.SleepMs(stepMs);
                    waited += stepMs;
                    if (waited >= 600 && isCiscoReconnecting()) break;
                }
            }
            else
            {
                Clock.SleepMs(WifiDisconnectHoldMs);
            }

            WlanCommandResult connRes = WlanAdapter.Connect(wifi.Interface, wifi.Profile);
            // Set bounce window & recovery grace start AFTER Connect so slow Wi-Fi disconnect/connect never expires RecoveryGraceMs early
            long afterConnect = Clock.GetNowMs();
            long elapsedMs = Math.Max(0, afterConnect - now);
            bool discNative = discRes != null && discRes.Output != null && discRes.Output.StartsWith("WlanDisconnect", StringComparison.Ordinal);
            bool connNative = connRes != null && connRes.Output != null && connRes.Output.StartsWith("WlanConnect", StringComparison.Ordinal);
            string modeTag = (discNative && connNative) ? "native" : ((discNative || connNative) ? "mixed" : "netsh");
            RecoveryStartedMs = afterConnect;
            BounceWindowUntilMs = afterConnect + 15000;
            RecoveryStep = 3;
            if (StepChanged != null) StepChanged(3);
            LastAction = "Recovering (" + reason + " - bounced Wi-Fi '" + wifi.Profile + "' [" + modeTag + ", " + elapsedMs + "ms], waiting for Cisco Connected)";
            return LastAction;
        }

        public string HealthCheck(int thresholdOverride = 0, Func<bool> isCiscoReconnecting = null, bool? precomputedReachable = null)
        {
            if (Paused) return "Ignored (Paused)";
            if (ManualOverride != "None") return "Ignored (ManualOverride)";
            if (LastVpnState != "Connected")
            {
                ConsecutiveDeadChecks = 0;
                return "Skipped (VPN=" + LastVpnState + ")";
            }

            if (RecoveryPending && RecoveryStartedMs > 0 && (Clock.GetNowMs() - RecoveryStartedMs) < RecoveryGraceMs)
            {
                return "Skipped (RecoveryGrace)";
            }

            bool reachable = precomputedReachable.HasValue ? precomputedReachable.Value : ReachabilityProbe.TestProxyReachable();
            if (reachable)
            {
                ConsecutiveDeadChecks = 0;
                RecoveryAttempts = 0;
                NextRecoveryAllowedMs = 0;
                RecoveryPending = false;
                RecoveryStartedMs = 0;
                RecoveryStep = 0;
                TunnelHealthy = true;

                if (!ProxyAdapter.GetEnabled() && ManualOverride == "None" && LastActor == "Guard")
                {
                    if (!ProxyAdapter.SetEnabled(true))
                    {
                        TunnelHealthy = false;
                        LastAction = "Proxy write failed (Self-heal)";
                        return "ProxyWriteFailed";
                    }
                    LastActor = "Guard";
                    LastAction = "Proxy ON (Self-healed)";
                    return "SelfHealed";
                }
                return "Healthy";
            }

            ConsecutiveDeadChecks++;
            TunnelHealthy = false;
            int threshold = thresholdOverride > 0 ? thresholdOverride : DeadCheckThreshold;
            if (ConsecutiveDeadChecks < threshold)
                return string.Format("DeadCheck {0}/{1}", ConsecutiveDeadChecks, threshold);

            if (ScreenLocked || DisplayOff || EthernetActive)
            {
                ConsecutiveDeadChecks = 0;
                if (ProxyAdapter.GetEnabled() && ManualOverride == "None")
                {
                    ProxyAdapter.SetEnabled(false);
                    LastActor = "Guard";
                }
                string why = ScreenLocked ? "locked" : (DisplayOff ? "display-off" : "ethernet");
                LastAction = "Tunnel Dead (gated: " + why + ")";
                return "DeadTunnel (gated: " + why + ")";
            }

            long now = Clock.GetNowMs();
            if (now < UserWlanCooldownUntilMs)
            {
                ConsecutiveDeadChecks = 0;
                if (ProxyAdapter.GetEnabled() && ManualOverride == "None")
                {
                    ProxyAdapter.SetEnabled(false);
                    LastActor = "Guard";
                }
                LastAction = "Tunnel Dead (user Wi-Fi cooldown)";
                return "DeadTunnel (user Wi-Fi cooldown)";
            }

            if (now < NextRecoveryAllowedMs)
            {
                ConsecutiveDeadChecks = 0;
                if (ProxyAdapter.GetEnabled() && ManualOverride == "None")
                {
                    ProxyAdapter.SetEnabled(false);
                    LastActor = "Guard";
                }
                int remSec = (int)Math.Ceiling((NextRecoveryAllowedMs - now) / 1000.0);
                LastAction = "Tunnel Dead (cooldown " + remSec + "s)";
                return "DeadTunnel (cooldown " + remSec + "s)";
            }

            return Recover("AutoDeadTunnel", isCiscoReconnecting);
        }

        public GuardUiState GetUiState()
        {
            bool isOn = ProxyAdapter.GetEnabled();
            long now = Clock.GetNowMs();

            if (Paused)
            {
                return new GuardUiState
                {
                    Key = "paused", Title = "Paused", Subtitle = "Not watching Cisco",
                    PrimaryLabel = "Resume", AutoOn = false, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                };
            }

            if (ManualOverride != "None")
            {
                return new GuardUiState
                {
                    Key = "manual",
                    Title = ManualOverride == "UserOff" ? "Proxy Off" : "Proxy On",
                    Subtitle = "Set by you \u00B7 Paused",
                    PrimaryLabel = "Resume", AutoOn = false, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                };
            }

            if (RecoveryPending || (!isOn && (LastVpnState == "Reconnecting" || LastVpnState == "Connecting")))
            {
                long elapsed = RecoveryStartedMs > 0 ? (now - RecoveryStartedMs) : 0;
                if (RecoveryStartedMs > 0 && elapsed >= WaitingTimeoutMs)
                {
                    return new GuardUiState
                    {
                        Key = "waiting", Title = "Proxy Off", Subtitle = "Waiting for Cisco sign-in",
                        PrimaryLabel = EthernetActive ? "Check" : "Reset Wi-Fi", AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                    };
                }
                int step = RecoveryStep > 0 ? RecoveryStep : 3;
                string sub = step == 1 ? "Turning proxy off..." : (step == 2 ? "Resetting Wi-Fi..." : "Cisco reconnecting...");
                return new GuardUiState
                {
                    Key = "reconnecting", Title = "Proxy Off", Subtitle = sub,
                    PrimaryLabel = "Working...", AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = true, ActiveStep = step
                };
            }

            if (LastVpnState == "Connected" && !TunnelHealthy)
            {
                return new GuardUiState
                {
                    Key = "stuck",
                    Title = "Cisco Stuck",
                    Subtitle = EthernetActive ? "Proxy unreachable on Ethernet" : "Reset Wi-Fi to unstick",
                    PrimaryLabel = EthernetActive ? "Check" : "Reset Wi-Fi",
                    AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                };
            }

            if (LastVpnState == "Connected" && isOn)
            {
                return new GuardUiState
                {
                    Key = "protected", Title = "Proxy On", Subtitle = "Cisco connected",
                    PrimaryLabel = "Check", AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                };
            }

            if (LastVpnState == "Connected" && !isOn)
            {
                return new GuardUiState
                {
                    Key = "direct", Title = "Proxy Off", Subtitle = "Cisco connected",
                    PrimaryLabel = "Check", AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                };
            }

            if (LastVpnState == "Disconnected" && isOn)
            {
                return new GuardUiState
                {
                    Key = "protected", Title = "Proxy On", Subtitle = "Office network",
                    PrimaryLabel = "Check", AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                };
            }

            if (isOn)
            {
                return new GuardUiState
                {
                    Key = "protected", Title = "Proxy On", Subtitle = "Proxy active",
                    PrimaryLabel = "Check", AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
                };
            }

            return new GuardUiState
            {
                Key = "direct", Title = "Proxy Off", Subtitle = "Cisco disconnected",
                PrimaryLabel = "Check", AutoOn = true, AutoLabel = "Auto-proxy", ShowSteps = false, ActiveStep = 0
            };
        }
    }
}
