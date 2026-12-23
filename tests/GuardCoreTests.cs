using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using Microsoft.Win32;
using CiscoProxyGuard;

internal sealed class FakeProxyAdapter : IProxyAdapter
{
    public bool Enabled;
    public bool FailWrites = false;
    public string BypassList = "*.corp.example;vpn.corp.example;<local>";
    public List<bool> Transitions = new List<bool>();
    public List<string> ActionLog;
    public bool GetEnabled() { return Enabled; }
    public bool SetEnabled(bool val)
    {
        if (FailWrites) return false;
        Enabled = val;
        Transitions.Add(val);
        if (ActionLog != null) ActionLog.Add("Proxy:" + val);
        return true;
    }
    public string GetBypassList() { return BypassList; }
    public ProxyDiagSnapshot GetDiagnostics() { return new ProxyDiagSnapshot { ProxyEnable = Enabled ? 1 : 0, BypassLen = BypassList.Length }; }
}

internal sealed class FakeProbe : IReachabilityProbe
{
    private readonly bool[] _seq;
    public int Calls;
    public FakeProbe(params bool[] seq) { _seq = seq; }
    public bool TestProxyReachable()
    {
        int idx = Math.Min(Calls, _seq.Length - 1);
        Calls++;
        return _seq[idx];
    }
}

internal sealed class FakeClock : IClock
{
    public long NowMs = 100000;
    public long SleepTotalMs;
    public void SleepMs(int ms) { SleepTotalMs += ms; NowMs += ms; }
    public long GetNowMs() { return NowMs; }
}

internal sealed class FakeWlan : IWlanAdapter
{
    public string Interface = "Wi-Fi";
    public string Profile = "HomeWiFi";
    public int Bounces;
    public List<string> ActionLog;
    public Action OnGetActiveWifi;
    public string DisconnectOutput = "WlanDisconnect OK";
    public string ConnectOutput = "WlanConnect OK";
    public ActiveWifiInfo GetActiveWifi() { if (OnGetActiveWifi != null) OnGetActiveWifi(); return string.IsNullOrEmpty(Profile) ? null : new ActiveWifiInfo { Interface = Interface, Profile = Profile }; }
    public WlanCommandResult Disconnect(string iface) { if (ActionLog != null) ActionLog.Add("WifiDisconnect:" + iface); return new WlanCommandResult { Ok = true, Output = DisconnectOutput }; }
    public WlanCommandResult Connect(string iface, string profile) { Bounces++; if (ActionLog != null) ActionLog.Add("WifiConnect:" + iface + ":" + profile); return new WlanCommandResult { Ok = true, Output = ConnectOutput }; }
    public bool TestProfileVisible(string profile) { return true; }
    public bool HasActiveEthernet() { return false; }
}

internal static class TestRunner
{
    private static int _passed = 0, _failed = 0;

    private static void Check(string name, Action body)
    {
        try
        {
            body();
            _passed++;
            Console.WriteLine(" [+] " + name);
        }
        catch (Exception ex)
        {
            _failed++;
            Console.WriteLine(" [-] " + name + "\n     " + ex.Message);
        }
    }

    private static void Eq<T>(T actual, T expected)
    {
        if (!EqualityComparer<T>.Default.Equals(actual, expected))
            throw new Exception("Expected [" + expected + "], got [" + actual + "]");
    }

    public static int Main()
    {
        Console.WriteLine("Running CiscoProxyGuard C# Hermetic Test Suite...");

        Check("Seam 1: parses Cisco Event 3020 states accurately", () =>
        {
            Eq(GuardParsers.ParseCiscoVpnEvent("VPN state: Connected\nNetwork state: Network Accessible"), "Connected");
            Eq(GuardParsers.ParseCiscoVpnEvent("VPN state: Reconnecting (waiting for network connectivity)"), "Reconnecting");
            Eq(GuardParsers.ParseCiscoVpnEvent("VPN state: Connecting"), "Connecting");
            Eq(GuardParsers.ParseCiscoVpnEvent("VPN state: Disconnected"), "Disconnected");
            Eq(GuardParsers.ParseCiscoVpnEvent("VPN state: Disconnecting"), "Disconnected");
            Eq(GuardParsers.ParseCiscoVpnEvent(""), "Unknown");
        });

        Check("Seam 1: resolves all Windows ProxyServer formats + Loopback/PacOnly/GpoLocked/Unconfigured", () =>
        {
            var r1 = GuardParsers.ResolveProxyEndpoint("proxy.corp.example:8080", "", false);
            Eq(r1.Mode, "Manual"); Eq(r1.Host, "proxy.corp.example"); Eq(r1.Port, 8080); Eq(r1.IsShortName, false);

            var r2 = GuardParsers.ResolveProxyEndpoint("http://proxy:8080", "", false);
            Eq(r2.Mode, "Manual"); Eq(r2.Host, "proxy"); Eq(r2.Port, 8080); Eq(r2.IsShortName, true);

            var r3 = GuardParsers.ResolveProxyEndpoint("http=p1.corp.example:8080;https=p2.corp.example:8443;socks=s.corp.example:1080", "", false);
            Eq(r3.Mode, "Manual"); Eq(r3.Host, "p2.corp.example"); Eq(r3.Port, 8443);

            Eq(GuardParsers.ResolveProxyEndpoint("127.0.0.1:9000", "", false).Mode, "Loopback");
            Eq(GuardParsers.ResolveProxyEndpoint("[::1]:8080", "", false).Mode, "Loopback");
            Eq(GuardParsers.ResolveProxyEndpoint("", "http://pac.corp.example/proxy.pac", false).Mode, "PacOnly");
            Eq(GuardParsers.ResolveProxyEndpoint("", "", false).Mode, "Unconfigured");
            Eq(GuardParsers.ResolveProxyEndpoint("proxy.corp.example:8080", "", true).Mode, "GpoLocked");
        });

        Check("Seam 1: parses WLAN-AutoConfig XML (locale-safe) and text + detects Cisco 5.x over 4.x", () =>
        {
            string xml = "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData><Data Name='ConnectionMode'>Manual connection with a profile</Data><Data Name='ProfileName'>HomeWiFi</Data><Data Name='Reason'>The network is disconnected by the user.</Data></EventData></Event>";
            var w = GuardParsers.ParseWlanAutoConfigEvent(xml, "");
            Eq(w.ProfileName, "HomeWiFi"); Eq(w.ConnectionMode, "Manual");

            Eq(GuardParsers.DetectCiscoEventLogName(new[] { "Application", "Cisco AnyConnect Secure Mobility Client", "Cisco Secure Client - AnyConnect VPN" }), "Cisco Secure Client - AnyConnect VPN");
            Eq(GuardParsers.DetectCiscoEventLogName(new[] { "Application", "Cisco AnyConnect Secure Mobility Client" }), "Cisco AnyConnect Secure Mobility Client");
            Eq(GuardParsers.DetectCiscoEventLogName(new[] { "Application", "System" }), (string)null);

            var wifi = GuardParsers.ParseNetshWlanOutput("    Name                   : Wi-Fi\n    State                  : connected\n    Profile                : HomeWiFi");
            Eq(wifi.Interface, "Wi-Fi"); Eq(wifi.Profile, "HomeWiFi");
        });

        Check("Seam 2: turns proxy OFF immediately on Connecting/Reconnecting", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var g = new ProxyGuardEngine(p, new FakeProbe(true), new FakeClock());
            g.HandleEvent("VpnStateChanged", "Reconnecting");
            Eq(p.Enabled, false);
        });

        Check("Seam 2: waits for proxy reachability on Connected, suppresses duplicate Connected, cycles on micro-drops", () =>
        {
            var p = new FakeProxyAdapter { Enabled = false };
            var pr = new FakeProbe(false, false, true);
            var g = new ProxyGuardEngine(p, pr, new FakeClock()) { ConnectRetryAttempts = 5, ConnectRetryDelayMs = 10 };
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(p.Enabled, true); Eq(pr.Calls, 3); Eq(p.Transitions.Count, 1);

            // Duplicate Connected with no discontinuity -> no-op
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(p.Transitions.Count, 1);

            // Genuine micro-drop -> cycles OFF -> ON
            g.HandleEvent("VpnStateChanged", "Reconnecting");
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(string.Join(",", p.Transitions), "True,False,True");
        });

        Check("Seam 2: never turns proxy OFF on NetworkChanged while Connected, self-heals guard OFF, never fights user OFF", () =>
        {
            var p1 = new FakeProxyAdapter { Enabled = true };
            var g1 = new ProxyGuardEngine(p1, new FakeProbe(false), new FakeClock()) { LastVpnState = "Connected" };
            g1.HandleEvent("NetworkChanged");
            Eq(p1.Enabled, true);

            // Self-heal guard-caused OFF
            var p2 = new FakeProxyAdapter { Enabled = false };
            var g2 = new ProxyGuardEngine(p2, new FakeProbe(false, false, true), new FakeClock()) { ConnectRetryAttempts = 2, ConnectRetryDelayMs = 5 };
            g2.HandleEvent("VpnStateChanged", "Connected");
            Eq(p2.Enabled, false);
            g2.HealthCheck();
            Eq(p2.Enabled, true);

            // Never fight user manual OFF
            var p3 = new FakeProxyAdapter { Enabled = true };
            var g3 = new ProxyGuardEngine(p3, new FakeProbe(true), new FakeClock()) { LastVpnState = "Connected" };
            p3.SetEnabled(false);
            g3.HandleExternalProxyChange(false);
            Eq(g3.ManualOverride, "UserOff");
            Eq(g3.GetUiState().Subtitle, "Set by you \u00B7 Paused");
            g3.HealthCheck();
            Eq(p3.Enabled, false);
            g3.ResumeAuto();
            Eq(p3.Enabled, true);
        });

        Check("Seam 2: strict recovery order (Proxy OFF -> Wi-Fi bounce -> hold OFF -> Proxy ON), smart wait, backoff, gates & Waiting", () =>
        {
            var log = new List<string>();
            var p = new FakeProxyAdapter { Enabled = true, ActionLog = log };
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi", ActionLog = log };
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, new FakeProbe(true), clk, w) { LastVpnState = "Connected" };

            int checks = 0;
            g.Recover("DeadTunnel", () => (++checks >= 3)); // exits early around 600ms instead of full 2500ms!
            Eq(p.Enabled, false);
            Eq(g.BounceTargetInterface, "Wi-Fi");
            Eq(g.BounceTargetProfile, "HomeWiFi");
            Eq(string.Join(" -> ", log), "Proxy:False -> WifiDisconnect:Wi-Fi -> WifiConnect:Wi-Fi:HomeWiFi");
            if (clk.SleepTotalMs >= 2500) throw new Exception("Expected smart early exit < 2500ms, got " + clk.SleepTotalMs);

            // Intermediate NetworkChanged stays OFF
            g.HandleEvent("NetworkChanged");
            Eq(p.Enabled, false);

            // Event 8000 for bounce target clears latch
            Eq(g.WlanLatchCleared, false);
            g.HandleWlanEvent(8000, "HomeWiFi", "Manual");
            Eq(g.WlanLatchCleared, true);

            // Timeout >25s enters Waiting state
            clk.NowMs += 26000;
            Eq(g.GetUiState().Key, "waiting");

            // Connected completes recovery
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(p.Enabled, true);
            Eq(g.GetUiState().Key, "protected");
            Eq(g.GetUiState().Title, "Proxy On");
            Eq(g.GetUiState().Subtitle, "Cisco connected");
        });

        Check("Seam 2: backoff anti-spam, screen-lock gate, and manual Wi-Fi yield", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var w = new FakeWlan();
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, new FakeProbe(false), clk, w) { LastVpnState = "Connected", DeadCheckThreshold = 2 };

            g.HealthCheck(); Eq(w.Bounces, 0);
            g.HealthCheck(); Eq(w.Bounces, 1);
            clk.NowMs += 5000; g.HealthCheck(); g.HealthCheck(); Eq(w.Bounces, 1);

            clk.NowMs += 25000; g.ScreenLocked = true;
            g.HealthCheck(); g.HealthCheck(); Eq(w.Bounces, 1);

            g.ScreenLocked = false;
            g.HandleWlanEvent(8000, "GuestWiFi", "Manual");
            g.HealthCheck(); g.HealthCheck(); Eq(w.Bounces, 1);
        });

        Check("Seam 3: isolated registry contract preserves ProxyOverride & syncs Default/SavedLegacySettings", () =>
        {
            string subKey = @"Software\CiscoProxyGuard_Test_CSharp";
            string connSub = subKey + @"\Connections";
            string bypass = "*.corp.example;vpn.corp.example;<local>";
            string server = "http://proxy.corp.example:8080";
            byte[] blob = new byte[] { 0x46,0,0,0, 1,0,0,0, 0x09,0,0,0, 0,0,0,0 };

            try
            {
                using (var k = Registry.CurrentUser.CreateSubKey(subKey))
                {
                    k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                    k.SetValue("ProxyServer", server, RegistryValueKind.String);
                    k.SetValue("ProxyOverride", bypass, RegistryValueKind.String);
                }
                using (var kc = Registry.CurrentUser.CreateSubKey(connSub))
                {
                    kc.SetValue("DefaultConnectionSettings", blob, RegistryValueKind.Binary);
                    kc.SetValue("SavedLegacySettings", blob, RegistryValueKind.Binary);
                }

                var adapter = new WinInetProxyAdapter(subKey, false);
                Eq(adapter.GetEnabled(), false);
                adapter.SetEnabled(true);
                Eq(adapter.GetEnabled(), true);
                var dOn = adapter.GetDiagnostics();
                Eq(dOn.ProxyEnable, 1); Eq(dOn.DefCounter, dOn.SavedCounter); Eq(dOn.DefFlags, dOn.SavedFlags);
                Eq(adapter.GetBypassList(), bypass);

                adapter.SetEnabled(false);
                Eq(adapter.GetEnabled(), false);
                var dOff = adapter.GetDiagnostics();
                Eq(dOff.ProxyEnable, 0); Eq(dOff.DefCounter, dOff.SavedCounter); Eq(dOff.DefFlags, dOff.SavedFlags);
                Eq(adapter.GetBypassList(), bypass);
            }
            finally
            {
                try { Registry.CurrentUser.DeleteSubKeyTree(subKey, false); } catch { }
            }
        });

        Check("Seam 3: local loopback TcpListener probe passes open port and rejects closed port (100% offline)", () =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                Eq(DnsTcpReachabilityProbe.ProbeHostBypassCache("127.0.0.1", port, 1000), true);
                Eq(DnsTcpReachabilityProbe.ProbeHostBypassCache("127.0.0.1", 1, 300), false);
            }
            finally { try { listener.Stop(); } catch { } }
        });

        Check("Seam 2: HealthCheck suppresses premature SelfHealed during 10s bounce grace window, then self-heals after", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, new FakeProbe(true), clk, w) { LastVpnState = "Connected" };

            g.Recover("ManualFix");
            Eq(p.Enabled, false);
            Eq(g.RecoveryPending, true);

            // At +1.5s after Connect (inside 10s bounce grace window), HealthCheck MUST NOT flip Proxy ON prematurely
            clk.NowMs += 1500;
            Eq(g.HealthCheck(), "Skipped (RecoveryGrace)");
            Eq(p.Enabled, false);

            // After full 10s grace window post-Connect, if Cisco never dropped and proxy is reachable, safely self-heals
            clk.NowMs += 9000; // 10500ms after Connect > 10000ms
            Eq(g.HealthCheck(), "SelfHealed");
            Eq(p.Enabled, true);
            Eq(g.RecoveryPending, false);
        });

        Check("Seam 2: own bounce WLAN Event 8001 returns BounceConnectAck without 30s UserWlanYield cooldown", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, new FakeProbe(true), clk, w) { LastVpnState = "Connected" };

            g.Recover("ManualFix");
            Eq(g.HandleWlanEvent(8003, "HomeWiFi", "Manual"), "BounceDisconnectAck");
            Eq(g.HandleWlanEvent(8000, "HomeWiFi", "Manual"), "BounceLatchCleared");
            Eq(g.HandleWlanEvent(8001, "HomeWiFi", "Manual"), "BounceConnectAck");
            Eq(g.UserWlanCooldownUntilMs, 0L);

            // Different profile still yields immediately with 30s cooldown
            g.Recover("ManualFix2");
            string other = g.HandleWlanEvent(8001, "GuestWiFi", "Manual");
            if (!other.StartsWith("UserWlanYield")) throw new Exception("Expected UserWlanYield, got " + other);
            if (g.UserWlanCooldownUntilMs <= clk.NowMs) throw new Exception("Expected 30s cooldown for other profile");
        });

        Check("Seam 2: zombie Connected retries 4x by default then auto-recovers (respecting backoff & gates)", () =>
        {
            var p = new FakeProxyAdapter { Enabled = false };
            var pr = new FakeProbe(false);
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, pr, clk, w);

            Eq(g.ConnectRetryAttempts, 4);
            string res1 = g.HandleEvent("VpnStateChanged", "Connected");
            Eq(pr.Calls, 4);
            Eq(w.Bounces, 1);
            Eq(p.Enabled, false);
            Eq(g.RecoveryPending, true);
            if (!res1.Contains("ZombieConnected")) throw new Exception("Expected ZombieConnected recovery, got: " + res1);

            clk.NowMs += 5000;
            g.HandleEvent("VpnStateChanged", "Reconnecting");
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(w.Bounces, 1);
            Eq(g.TunnelHealthy, false);

            clk.NowMs += 25000;
            g.ScreenLocked = true;
            g.HandleEvent("VpnStateChanged", "Reconnecting");
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(w.Bounces, 1);
        });

        Check("Seam 2: ManualOverride stays paused across dead probes, NetworkChanged, duplicate Connected, and Automatic WLAN", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, new FakeProbe(false), clk, w) { LastVpnState = "Connected", SawDiscontinuity = false, DeadCheckThreshold = 2 };

            // User sets Proxy OFF manually -> dead probes must NOT bounce Wi-Fi or wipe override
            p.SetEnabled(false);
            g.HandleExternalProxyChange(false);
            Eq(g.HealthCheck(2, null, false), "Ignored (ManualOverride)");
            Eq(g.HealthCheck(2, null, false), "Ignored (ManualOverride)");
            Eq(w.Bounces, 0);
            Eq(g.ManualOverride, "UserOff");

            // Duplicate Cisco Connected must NOT wipe ManualOverride
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(g.ManualOverride, "UserOff");
            Eq(p.Enabled, false);

            // Automatic WLAN reconnect must NOT wipe ManualOverride or set 30s user cooldown
            g.HandleWlanEvent(8001, "HomeWiFi", "Automatic");
            Eq(g.ManualOverride, "UserOff");
            Eq(g.UserWlanCooldownUntilMs, 0L);

            // User sets Proxy ON manually -> NetworkChanged must NOT turn it OFF
            p.SetEnabled(true);
            g.HandleExternalProxyChange(true);
            g.LastVpnState = "Disconnected";
            Eq(g.HandleEvent("NetworkChanged"), "Ignored (ManualOverride)");
            Eq(p.Enabled, true);
        });

        Check("Seam 2: HealthCheck uses precomputed probe result, resets dead checks on gates, and Recover bails cleanly without Wi-Fi", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var pr = new FakeProbe(false);
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, pr, clk, w) { LastVpnState = "Connected", DeadCheckThreshold = 3 };

            // Passing precomputedReachable=false must NOT call synchronous probe again
            Eq(g.HealthCheck(3, null, false), "DeadCheck 1/3");
            Eq(g.HealthCheck(3, null, false), "DeadCheck 2/3");
            Eq(pr.Calls, 0);

            // Screen lock gate resets ConsecutiveDeadChecks so unlock requires 3 fresh fails
            g.ScreenLocked = true;
            Eq(g.HealthCheck(3, null, false), "DeadTunnel (gated: locked)");
            Eq(g.ConsecutiveDeadChecks, 0);
            g.ScreenLocked = false;
            Eq(g.HealthCheck(3, null, false), "DeadCheck 1/3");
            Eq(w.Bounces, 0);

            // Recover() with no active Wi-Fi must NOT lock UI into RecoveryPending or consume backoff
            var gNoWifi = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(false), new FakeClock(), null) { LastVpnState = "Connected" };
            gNoWifi.Recover("ManualFix");
            Eq(gNoWifi.RecoveryPending, false);
            Eq(gNoWifi.RecoveryAttempts, 0);
            Eq(gNoWifi.GetUiState().Key, "stuck");

            // SyncState while Connected & unreachable marks TunnelHealthy=false -> Cisco Stuck (not Cisco disconnected)
            var gSync = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(false), new FakeClock()) { LastVpnState = "Connected" };
            gSync.SyncState(false, "ManualCheck");
            Eq(gSync.TunnelHealthy, false);
            Eq(gSync.GetUiState().Key, "stuck");
        });

        Check("Seam 3: DNS uses STANDARD first, falls back to BYPASS_CACHE on miss/TCP-fail for FQDNs & short names, and caps hanging DNS", () =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                var calls = new List<string>();

                // 1. Standard DNS returns working IP for FQDN -> BYPASS_CACHE never called!
                bool ok1 = DnsTcpReachabilityProbe.ProbeHostWithResolver("proxy.corp.example", port, 1000, (name, flags) =>
                {
                    calls.Add(name + ":" + flags);
                    return flags == 0u ? new[] { IPAddress.Loopback } : new IPAddress[0];
                }, true);
                Eq(ok1, true);
                Eq(string.Join(",", calls), "proxy.corp.example:0");

                // 2. Standard DNS returns empty (negative cache) for FQDN -> escalates to BYPASS_CACHE (0x08)!
                calls.Clear();
                bool ok2 = DnsTcpReachabilityProbe.ProbeHostWithResolver("proxy.corp.example", port, 1000, (name, flags) =>
                {
                    calls.Add(name + ":" + flags);
                    return flags == 8u ? new[] { IPAddress.Loopback } : new IPAddress[0];
                }, true);
                Eq(ok2, true);
                Eq(string.Join(",", calls), "proxy.corp.example:0,proxy.corp.example:8");

            // 3. Deliberately hanging resolver is strictly cut off near 300ms budget and released immediately via gate (B1)
            var hangGate = new System.Threading.ManualResetEventSlim(false);
            var sw = System.Diagnostics.Stopwatch.StartNew();
            bool ok3;
            try
            {
                ok3 = DnsTcpReachabilityProbe.ProbeHostWithResolver("hang.corp.example", port, 300, (name, flags) =>
                {
                    hangGate.Wait(5000);
                    return new[] { IPAddress.Loopback };
                }, true);
            }
            finally
            {
                hangGate.Set();
            }
            sw.Stop();
            Eq(ok3, false);
            if (sw.ElapsedMilliseconds > 1000)
                throw new Exception("Hanging resolver exceeded wall-clock cap: " + sw.ElapsedMilliseconds + "ms");
        }
        finally { try { listener.Stop(); } catch { } }
    });

        Check("Seam 3: coalesced async broadcast never drops a trailing notification during rapid OFF->ON", () =>
        {
            int runs = 0;
            var startedFirst = new System.Threading.ManualResetEventSlim(false);
            var releaseFirst = new System.Threading.ManualResetEventSlim(false);
            var finishedSecond = new System.Threading.ManualResetEventSlim(false);

            var broadcaster = new CoalescedAsyncRunner(() =>
            {
                int n = System.Threading.Interlocked.Increment(ref runs);
                if (n == 1)
                {
                    startedFirst.Set();
                    releaseFirst.Wait(2000);
                }
                else if (n == 2)
                {
                    finishedSecond.Set();
                }
            });

            broadcaster.Trigger(); // OFF broadcast starts
            Eq(startedFirst.Wait(1000), true);
            broadcaster.Trigger(); // Rapid ON broadcast arrives while OFF broadcast is still running
            broadcaster.Trigger(); // Extra burst coalesces into that same trailing run
            releaseFirst.Set();
            Eq(finishedSecond.Wait(1000), true);
            Eq(runs, 2);
        });

        Check("Seam 2 (C10/C4/C5): dead tunnel on Ethernet turns proxy OFF & hides Reset Wi-Fi; SyncState clears recovery; GetUiState accurate", () =>
        {
            // C10: Dead tunnel on Ethernet turns dead proxy OFF and offers Refresh Proxy instead of Reset Wi-Fi
            var p = new FakeProxyAdapter { Enabled = true };
            var g = new ProxyGuardEngine(p, new FakeProbe(false), new FakeClock(), new FakeWlan()) { LastVpnState = "Connected", EthernetActive = true, DeadCheckThreshold = 2 };
            g.HealthCheck(2, null, false);
            g.HealthCheck(2, null, false);
            Eq(p.Enabled, false);
            Eq(g.GetUiState().Key, "stuck");
            if (g.GetUiState().PrimaryLabel == "Reset Wi-Fi")
                throw new Exception("Ethernet stuck UI should not say Reset Wi-Fi");

            // C5: SyncState on reachable clears RecoveryPending so UI doesn't stay stuck in Proxy Off
            var p5 = new FakeProxyAdapter { Enabled = false };
            var g5 = new ProxyGuardEngine(p5, new FakeProbe(true), new FakeClock()) { LastVpnState = "Connected", RecoveryPending = true, RecoveryStartedMs = 50000, RecoveryStep = 3 };
            g5.SyncState(false, "ManualCheck");
            Eq(p5.Enabled, true);
            Eq(g5.RecoveryPending, false);
            Eq(g5.GetUiState().Key, "protected");

            // C4: Unknown+isOn and Connected+Healthy+!isOn do NOT lie "Cisco disconnected"
            var gU = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(true), new FakeClock()) { LastVpnState = "Unknown" };
            Eq(gU.GetUiState().Title, "Proxy On");
            var gC = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = false }, new FakeProbe(true), new FakeClock()) { LastVpnState = "Connected", TunnelHealthy = true };
            Eq(gC.GetUiState().Subtitle, "Cisco connected");
        });

        Check("Seam 2 (C2/C9/C15/E10): BounceWindow starts after Connect & extends; shutdown aborts retries; SetEnabled failure respected; RecoveryStep fires 1->2->3", () =>
        {
            // C2 + E10: BounceWindow extends cleanly & RecoveryStep fires 1 -> 2 -> 3
            var steps = new List<int>();
            var clk = new FakeClock();
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var g = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(true), clk, w) { LastVpnState = "Connected" };
            g.StepChanged = step => steps.Add(step);
            g.Recover("ManualFix");
            Eq(string.Join(",", steps), "1,2,3");
            if (g.BounceWindowUntilMs < clk.NowMs + 10000)
                throw new Exception("BounceWindowUntilMs should be >=10s AFTER Connect finishes");
            g.ExtendBounceWindow(12000);
            clk.NowMs += 11000;
            Eq(g.HandleWlanEvent(8001, "HomeWiFi", "Manual"), "BounceConnectAck");

            // C9: IsShuttingDown aborts Connected retry loop immediately and prevents ZombieConnected Wi-Fi bounce
            bool shuttingDown = false;
            int probeCalls = 0;
            var w9 = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var pr9 = new FakeProbe(false);
            var g9 = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = false }, pr9, new FakeClock(), w9);
            g9.IsShuttingDown = () => { probeCalls++; if (probeCalls >= 1) shuttingDown = true; return shuttingDown; };
            string res9 = g9.HandleEvent("VpnStateChanged", "Connected");
            Eq(w9.Bounces, 0);
            if (!res9.Contains("Aborted")) throw new Exception("Expected Aborted on shutdown, got: " + res9);

            // C15: SetEnabled failure does not falsely claim Proxy ON or SelfHealed
            var pFail = new FakeProxyAdapter { Enabled = false, FailWrites = true };
            var gFail = new ProxyGuardEngine(pFail, new FakeProbe(true), new FakeClock()) { LastVpnState = "Connected", LastActor = "Guard" };
            string syncFail = gFail.SyncState(false, "Test");
            if (syncFail.StartsWith("Proxy ON")) throw new Exception("Failed write claimed Proxy ON: " + syncFail);
            string healFail = gFail.HealthCheck(0, null, true);
            if (healFail == "SelfHealed") throw new Exception("Failed write claimed SelfHealed");
        });

        Check("Seam 3 (C6/C7/E14): stale IP in Phase 1 leaves budget for Phase 2 BYPASS_CACHE; throttled bg DNS returns Throttled (not Unreachable)", () =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                // Phase 1 returns an unreachable blackhole/closed IP; Phase 2 returns live loopback -> must still succeed within budget!
                var phases = new List<uint>();
                var outcome = DnsTcpReachabilityProbe.ProbeHostOutcome("proxy.corp.example", port, 1200, (name, flags) =>
                {
                    phases.Add(flags);
                    if (flags == 0u) return new[] { IPAddress.Parse("192.0.2.1") }; // RFC 5737 blackhole
                    return new[] { IPAddress.Loopback };
                }, true);
                Eq(outcome, ProbeOutcome.Reachable);
                Eq(string.Join(",", phases), "0,8");

                // C7/B1: Saturated background DNS returns ProbeOutcome.Throttled instead of false-positive Unreachable (deterministic barrier)
                var bothEntered = new System.Threading.CountdownEvent(2);
                var hold = new System.Threading.ManualResetEventSlim(false);
                var t1 = System.Threading.Tasks.Task.Run(() => DnsTcpReachabilityProbe.ProbeHostOutcome("slow1.example", port, 2000, (n, f) => { bothEntered.Signal(); hold.Wait(5000); return new IPAddress[0]; }, false));
                var t2 = System.Threading.Tasks.Task.Run(() => DnsTcpReachabilityProbe.ProbeHostOutcome("slow2.example", port, 2000, (n, f) => { bothEntered.Signal(); hold.Wait(5000); return new IPAddress[0]; }, false));
                ProbeOutcome thOut;
                try
                {
                    Eq(bothEntered.Wait(5000), true);
                    thOut = DnsTcpReachabilityProbe.ProbeHostOutcome("slow3.example", port, 400, (n, f) => new[] { IPAddress.Loopback }, false);
                }
                finally
                {
                    hold.Set();
                    System.Threading.Tasks.Task.WaitAll(t1, t2);
                }
                Eq(thOut, ProbeOutcome.Throttled);
            }
            finally { try { listener.Stop(); } catch { } }
        });

        Check("Seam 1/2 (E15): multi-iface netsh parsing, SystemResumed, Disconnected office network, Paused, and ResolveProxyEndpoint edge cases", () =>
        {
            string multi = "Name : Wi-Fi 2\nState : disconnected\n\nName : WiFi\nState : connected\nProfile : CorpHotspot\n";
            var w = GuardParsers.ParseNetshWlanOutput(multi);
            Eq(w.Interface, "WiFi"); Eq(w.Profile, "CorpHotspot");

            var pOff = new FakeProxyAdapter { Enabled = false };
            var gOff = new ProxyGuardEngine(pOff, new FakeProbe(true), new FakeClock());
            gOff.HandleEvent("VpnStateChanged", "Disconnected");
            Eq(pOff.Enabled, true);
            Eq(gOff.GetUiState().Subtitle, "Office network");

            var pRes = new FakeProxyAdapter { Enabled = true };
            var gRes = new ProxyGuardEngine(pRes, new FakeProbe(false), new FakeClock());
            gRes.HandleEvent("SystemResumed");
            Eq(pRes.Enabled, false);

            var gP = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = false }, new FakeProbe(true), new FakeClock());
            gP.SetPaused(true);
            Eq(gP.HandleEvent("VpnStateChanged", "Connected"), "Ignored (Paused)");
            Eq(gP.GetUiState().Key, "paused");

            Eq(GuardParsers.ResolveProxyEndpoint("https=proxy.corp.example", "", false).Port, 443);
            Eq(GuardParsers.ResolveProxyEndpoint("socks=proxy.corp.example", "", false).Port, 1080);
            Eq(GuardParsers.ResolveProxyEndpoint("http://localhost:8888", "", false).Mode, "Loopback");
        });

        Check("Seam 3 (A1): blocking Phase 1 bg DNS skips Phase 2, returns Unreachable, and leaves 2nd bg slot free", () =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                int calls = 0;
                var entered1 = new System.Threading.ManualResetEventSlim(false);
                var gate1 = new System.Threading.ManualResetEventSlim(false);
                var exited1 = new System.Threading.ManualResetEventSlim(false);

                var tBlock = System.Threading.Tasks.Task.Run(() => DnsTcpReachabilityProbe.ProbeHostOutcome("a1-block.example", port, 1200, (n, f) =>
                {
                    System.Threading.Interlocked.Increment(ref calls);
                    entered1.Set();
                    try { gate1.Wait(5000); } finally { exited1.Set(); }
                    return new IPAddress[0];
                }, false));

                try
                {
                    Eq(entered1.Wait(5000), true);
                    Eq(tBlock.Wait(5000), true);
                    Eq(tBlock.Result, ProbeOutcome.Unreachable);
                    Eq(calls, 1);

                    // While Phase 1 task from tBlock is still holding 1 bg DNS slot, a concurrent bg probe must NOT be throttled
                    var out2 = DnsTcpReachabilityProbe.ProbeHostOutcome("a1-ok.example", port, 1200, (n, f) => new[] { IPAddress.Loopback }, false);
                    Eq(out2, ProbeOutcome.Reachable);
                }
                finally
                {
                    gate1.Set();
                    exited1.Wait(5000);
                }
            }
            finally { try { listener.Stop(); } catch { } }
        });

        Check("Seam 3 (A2): Phase 1 cap with multiple stale IPs and expired phase1CapMs still reaches Phase 2 BYPASS_CACHE", () =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;

                // 1. Multiple stale round-robin IPs in Phase 1 still leave budget for Phase 2 loopback
                var phases1 = new List<uint>();
                var out1 = DnsTcpReachabilityProbe.ProbeHostOutcome("stale-rr.corp.example", port, 1200, (n, f) =>
                {
                    phases1.Add(f);
                    if (f == 0u) return new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.2"), IPAddress.Parse("192.0.2.3"), IPAddress.Parse("192.0.2.4") };
                    return new[] { IPAddress.Loopback };
                }, true);
                Eq(out1, ProbeOutcome.Reachable);
                Eq(string.Join(",", phases1), "0,8");

                // 2. When phase1CapMs expires after IP 1, remaining stale IPs must NOT burn 350ms each, and Phase 2 still succeeds within budget
                var phases2 = new List<uint>();
                var sw = System.Diagnostics.Stopwatch.StartNew();
                var out2 = DnsTcpReachabilityProbe.ProbeHostOutcome("proxy", port, 1000, (n, f) =>
                {
                    phases2.Add(f);
                    if (f == 0u)
                    {
                        System.Threading.Thread.Sleep(400);
                        return new[] { IPAddress.Parse("192.0.2.1"), IPAddress.Parse("192.0.2.2"), IPAddress.Parse("192.0.2.3"), IPAddress.Parse("192.0.2.4") };
                    }
                    return new[] { IPAddress.Loopback };
                }, true);
                sw.Stop();
                Eq(out2, ProbeOutcome.Reachable);
                if (!phases2.Contains(8u)) throw new Exception("Expected Phase 2 BYPASS_CACHE to execute");
                if (sw.ElapsedMilliseconds >= 1000) throw new Exception("Stale IPs burned past timeoutMs: " + sw.ElapsedMilliseconds + "ms");
            }
            finally { try { listener.Stop(); } catch { } }
        });

        Check("Seam 2 (A3): Paused tracks VPN state via SyncVpnState with zero side effects and clean ResumeAuto", () =>
        {
            // 1. Reconnecting -> Connected while Paused
            var p1 = new FakeProxyAdapter { Enabled = false };
            var g1 = new ProxyGuardEngine(p1, new FakeProbe(true), new FakeClock())
            {
                LastVpnState = "Reconnecting",
                RecoveryPending = true,
                RecoveryStartedMs = 50000,
                RecoveryStep = 3
            };
            g1.SetPaused(true);
            Eq(g1.HandleEvent("VpnStateChanged", "Connected"), "Ignored (Paused)");
            Eq(p1.Enabled, false);
            Eq(p1.Transitions.Count, 0);
            Eq(g1.LastVpnState, "Connected");
            Eq(g1.RecoveryPending, false);
            Eq(g1.RecoveryStartedMs, 0L);
            Eq(g1.RecoveryStep, 0);
            g1.ResumeAuto();
            Eq(g1.LastVpnState, "Connected");
            Eq(p1.Enabled, true);
            Eq(g1.GetUiState().Key, "protected");

            // 2. Connected -> Disconnected while Paused, then ResumeAuto with unreachable proxy must NOT mark TunnelHealthy=false
            var p2 = new FakeProxyAdapter { Enabled = true };
            var g2 = new ProxyGuardEngine(p2, new FakeProbe(false), new FakeClock())
            {
                LastVpnState = "Connected",
                TunnelHealthy = true
            };
            g2.SetPaused(true);
            Eq(g2.HandleEvent("VpnStateChanged", "Disconnected"), "Ignored (Paused)");
            Eq(p2.Enabled, true);
            Eq(p2.Transitions.Count, 0);
            Eq(g2.LastVpnState, "Disconnected");
            g2.ResumeAuto();
            Eq(p2.Enabled, false);
            Eq(g2.TunnelHealthy, true);
            Eq(g2.GetUiState().Key, "direct");
            if (g2.GetUiState().Title == "Cisco Stuck") throw new Exception("Disconnected VPN must not show Cisco Stuck");
        });

        Check("Seam 2 (A4): SystemResumed uses precomputedReachable without invoking ReachabilityProbe", () =>
        {
            var p1 = new FakeProxyAdapter { Enabled = true };
            var pr1 = new FakeProbe(true);
            var g1 = new ProxyGuardEngine(p1, pr1, new FakeClock()) { LastVpnState = "Disconnected" };
            g1.HandleEvent("SystemResumed", "Disconnected", null, false);
            Eq(p1.Enabled, false);
            Eq(pr1.Calls, 0);

            var p2 = new FakeProxyAdapter { Enabled = false };
            var pr2 = new FakeProbe(false);
            var g2 = new ProxyGuardEngine(p2, pr2, new FakeClock()) { LastVpnState = "Disconnected" };
            g2.HandleEvent("SystemResumed", "Disconnected", null, true);
            Eq(p2.Enabled, true);
            Eq(pr2.Calls, 0);
        });

        Check("Seam 2 (A5): StepChanged(1) observes RecoveryPending, RecoveryStartedMs, and Step 1 reconnecting UI", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var w = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi" };
            var g = new ProxyGuardEngine(p, new FakeProbe(false), new FakeClock(), w) { LastVpnState = "Connected" };
            GuardUiState ui1 = null;
            bool pending1 = false;
            long started1 = 0;
            g.StepChanged = step =>
            {
                if (step == 1)
                {
                    ui1 = g.GetUiState();
                    pending1 = g.RecoveryPending;
                    started1 = g.RecoveryStartedMs;
                }
            };
            g.Recover("ManualFix");
            if (ui1 == null) throw new Exception("StepChanged(1) did not fire");
            Eq(ui1.Key, "reconnecting");
            Eq(ui1.Subtitle, "Turning proxy off...");
            Eq(ui1.ActiveStep, 1);
            Eq(ui1.ShowSteps, true);
            Eq(pending1, true);
            if (started1 <= 0) throw new Exception("Expected RecoveryStartedMs > 0 at StepChanged(1)");
        });

        Check("Seam 2 (A6): IsShuttingDown in StepChanged(1) or GetActiveWifi aborts Recover before Disconnect", () =>
        {
            // 1. Abort triggered in StepChanged(1)
            var log1 = new List<string>();
            var w1 = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi", ActionLog = log1 };
            var g1 = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(false), new FakeClock(), w1) { LastVpnState = "Connected" };
            bool shut1 = false;
            g1.StepChanged = step => { if (step == 1) shut1 = true; };
            g1.IsShuttingDown = () => shut1;
            Eq(g1.Recover("ManualFix"), "Aborted (ShuttingDown)");
            Eq(w1.Bounces, 0);
            Eq(log1.Contains("WifiDisconnect:Wi-Fi"), false);
            Eq(g1.RecoveryPending, false);
            Eq(g1.RecoveryAttempts, 0);

            // 2. Abort triggered in GetActiveWifi
            var log2 = new List<string>();
            bool shut2 = false;
            var w2 = new FakeWlan { Interface = "Wi-Fi", Profile = "HomeWiFi", ActionLog = log2, OnGetActiveWifi = () => { shut2 = true; } };
            var g2 = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(false), new FakeClock(), w2) { LastVpnState = "Connected" };
            g2.IsShuttingDown = () => shut2;
            Eq(g2.Recover("ManualFix"), "Aborted (ShuttingDown)");
            Eq(w2.Bounces, 0);
            Eq(log2.Contains("WifiDisconnect:Wi-Fi"), false);
            Eq(g2.RecoveryPending, false);
            Eq(g2.RecoveryAttempts, 0);
        });

        Check("Seam 2 (A7): FailWrites=true handles SyncState, Connected, NetworkChanged, and Recover failures cleanly", () =>
        {
            var p1 = new FakeProxyAdapter { Enabled = true, FailWrites = true };
            var g1 = new ProxyGuardEngine(p1, new FakeProbe(false), new FakeClock()) { LastVpnState = "Connected", TunnelHealthy = true };
            string s1 = g1.SyncState(false, "Test", false);
            Eq(g1.TunnelHealthy, false);
            if (!s1.StartsWith("Proxy write failed")) throw new Exception("Expected Proxy write failed, got " + s1);

            var p2 = new FakeProxyAdapter { Enabled = true, FailWrites = true };
            var g2 = new ProxyGuardEngine(p2, new FakeProbe(false), new FakeClock(), null) { ConnectRetryAttempts = 1 };
            string s2 = g2.HandleEvent("VpnStateChanged", "Connected");
            Eq(g2.TunnelHealthy, false);
            if (s2.StartsWith("Proxy OFF")) throw new Exception("Must not report Proxy OFF on FailWrites: " + s2);
            if (!s2.StartsWith("Proxy write failed")) throw new Exception("Expected Proxy write failed, got " + s2);

            var p3 = new FakeProxyAdapter { Enabled = true, FailWrites = true };
            var g3 = new ProxyGuardEngine(p3, new FakeProbe(false), new FakeClock()) { RecoveryPending = true, LastVpnState = "Reconnecting" };
            string s3 = g3.HandleEvent("NetworkChanged");
            if (!s3.StartsWith("Proxy write failed")) throw new Exception("Expected Proxy write failed on NetworkChanged, got " + s3);

            var p4 = new FakeProxyAdapter { Enabled = true, FailWrites = true };
            var g4 = new ProxyGuardEngine(p4, new FakeProbe(false), new FakeClock(), null) { LastVpnState = "Connected" };
            string s4 = g4.Recover("ManualFix");
            if (!s4.StartsWith("Proxy write failed")) throw new Exception("Expected Proxy write failed on Recover, got " + s4);
        });

        Check("Seam 1 (A8): IsExternalProxyChange ignores (-1,-1) and matching DefCounter, detects genuine changes", () =>
        {
            Eq(GuardParsers.IsExternalProxyChange(null, 1, 5), false);
            Eq(GuardParsers.IsExternalProxyChange(new ProxyDiagSnapshot { ProxyEnable = -1, DefCounter = -1 }, 1, 5), false);
            Eq(GuardParsers.IsExternalProxyChange(new ProxyDiagSnapshot { ProxyEnable = 0, DefCounter = -1 }, -1, -1), false);
            Eq(GuardParsers.IsExternalProxyChange(new ProxyDiagSnapshot { ProxyEnable = 0, DefCounter = 5 }, 1, 5), false);
            Eq(GuardParsers.IsExternalProxyChange(new ProxyDiagSnapshot { ProxyEnable = 1, DefCounter = 6 }, 1, 5), false);
            Eq(GuardParsers.IsExternalProxyChange(new ProxyDiagSnapshot { ProxyEnable = 0, DefCounter = 6 }, 1, 5), true);
            Eq(GuardParsers.IsExternalProxyChange(new ProxyDiagSnapshot { ProxyEnable = 0, DefCounter = -1 }, 1, 5), true);
        });

        Check("Seam 2 (A9): ShouldRunRecoveryWatch returns false when Paused or ManualOverride even if RecoveryPending", () =>
        {
            var g = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = false }, new FakeProbe(false), new FakeClock())
            {
                RecoveryPending = true,
                LastVpnState = "Reconnecting"
            };
            Eq(g.ShouldRunRecoveryWatch(), true);
            g.SetPaused(true);
            Eq(g.ShouldRunRecoveryWatch(), false);
            g.SetPaused(false);
            Eq(g.ShouldRunRecoveryWatch(), true);
            g.HandleExternalProxyChange(false);
            Eq(g.ShouldRunRecoveryWatch(), false);
            g.ManualOverride = "None";
            g.RecoveryPending = false;
            g.LastVpnState = "Connected";
            Eq(g.ShouldRunRecoveryWatch(), false);
        });

        Check("Seam 2 (A10/B3): ClearRecoveryState resets all fields, Reconnecting+Enabled shows Protected, SyncVpnState sets Waiting timer", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var clk = new FakeClock();
            var g = new ProxyGuardEngine(p, new FakeProbe(true), clk)
            {
                RecoveryPending = true,
                RecoveryStartedMs = 50000,
                RecoveryStep = 2,
                ConsecutiveDeadChecks = 2,
                RecoveryAttempts = 3,
                NextRecoveryAllowedMs = 999999,
                TunnelHealthy = false,
                BounceTargetInterface = "Wi-Fi",
                BounceTargetProfile = "HomeWiFi",
                BounceWindowUntilMs = 888888,
                WlanLatchCleared = false,
                LastVpnState = "Reconnecting"
            };

            g.ClearRecoveryState();
            Eq(g.RecoveryPending, false);
            Eq(g.RecoveryStartedMs, 0L);
            Eq(g.RecoveryStep, 0);
            Eq(g.ConsecutiveDeadChecks, 0);
            Eq(g.RecoveryAttempts, 0);
            Eq(g.NextRecoveryAllowedMs, 0L);
            Eq(g.TunnelHealthy, true);
            Eq(g.BounceTargetInterface, (string)null);
            Eq(g.BounceTargetProfile, (string)null);
            Eq(g.BounceWindowUntilMs, 0L);
            Eq(g.WlanLatchCleared, true);

            // A10: LastVpnState == Reconnecting with RecoveryPending == false and ProxyAdapter.Enabled == true -> Protected (Proxy On)
            var uiOn = g.GetUiState();
            Eq(uiOn.Key, "protected");
            Eq(uiOn.Title, "Proxy On");

            // B3: SyncVpnState("Reconnecting") sets RecoveryStartedMs > 0 and RecoveryStep == 3, transitioning to waiting after WaitingTimeoutMs
            p.Enabled = false;
            var gB3 = new ProxyGuardEngine(p, new FakeProbe(false), clk);
            gB3.SyncVpnState("Reconnecting");
            Eq(gB3.RecoveryStartedMs, clk.NowMs);
            Eq(gB3.RecoveryStep, 3);
            Eq(gB3.GetUiState().Key, "reconnecting");
            clk.NowMs += gB3.WaitingTimeoutMs + 1;
            Eq(gB3.GetUiState().Key, "waiting");
        });

        Check("Seam 2 (v4.4.2-1): slow Recover() re-stamps RecoveryStartedMs after Connect so RecoveryGraceMs blocks premature SelfHealed", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var clk = new FakeClock();
            var w = new FakeWlan
            {
                Interface = "WiFi",
                Profile = "Hotspot",
                OnGetActiveWifi = () => { clk.NowMs += 11000; } // Simulate slow Wi-Fi query/bounce exceeding 10s RecoveryGraceMs
            };
            var g = new ProxyGuardEngine(p, new FakeProbe(true), clk, w) { LastVpnState = "Connected" };
            string recRes = g.Recover("AutoDeadTunnel");
            if (!recRes.StartsWith("Recovering (")) throw new Exception("Expected Recovering, got: " + recRes);
            Eq(p.Enabled, false);

            // 1.3s after Recover() finishes, a queued HealthRecovered arrives before Cisco 3020 Reconnecting
            clk.NowMs += 1300;
            string hc = g.HealthCheck(0, null, true);
            Eq(hc, "Skipped (RecoveryGrace)");
            Eq(p.Enabled, false);
            Eq(g.RecoveryPending, true);

            // After full 10s grace from Connect completion, HealthCheck is allowed to SelfHeal
            clk.NowMs += g.RecoveryGraceMs;
            Eq(g.HealthCheck(0, null, true), "SelfHealed");
            Eq(p.Enabled, true);
        });

        Check("Seam 3 (v4.4.2-2): probe timeout/confirm resist 1000ms Windows TCP InitialRto and Phase 1 gets >1250ms while preserving Phase 2 budget", () =>
        {
            int bgTimeout = GuardHost.BackgroundProbeTimeoutMs;
            int fastConfirm = GuardHost.FastConfirmIntervalMs;
            if (bgTimeout < 2500)
                throw new Exception("BackgroundProbeTimeoutMs must be >= 2500ms, got: " + bgTimeout);
            if (fastConfirm < 2500)
                throw new Exception("FastConfirmIntervalMs must be >= 2500ms, got: " + fastConfirm);

            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;

                // 1. Phase 1 taking 1350ms (past old 1250ms/1000ms half-cap, simulating 1000ms InitialRto SYN retransmit) must still succeed in Phase 1 without touching Phase 2
                var phases = new List<uint>();
                var out1 = DnsTcpReachabilityProbe.ProbeHostOutcome("rto.corp.example", port, 2500, (name, flags) =>
                {
                    phases.Add(flags);
                    if (flags == 0u) System.Threading.Thread.Sleep(1350);
                    return new[] { IPAddress.Loopback };
                }, true);
                Eq(out1, ProbeOutcome.Reachable);
                Eq(string.Join(",", phases), "0");

                // 2. Blackhole IP in Phase 1 with 2500ms budget still transitions to Phase 2 BYPASS_CACHE and succeeds
                var phases2 = new List<uint>();
                var out2 = DnsTcpReachabilityProbe.ProbeHostOutcome("stale2500.corp.example", port, 2500, (name, flags) =>
                {
                    phases2.Add(flags);
                    if (flags == 0u) return new[] { IPAddress.Parse("192.0.2.1") };
                    return new[] { IPAddress.Loopback };
                }, true);
                Eq(out2, ProbeOutcome.Reachable);
                Eq(string.Join(",", phases2), "0,8");
            }
            finally { try { listener.Stop(); } catch { } }
        });

        Check("Seam 3 (v4.4.2-3): native WlanAPI GUID-to-NIC resolver works, NetshTimeoutMs >= 10s, and TryGetActiveWifiNative is safe", () =>
        {
            int netshTimeout = NetshWlanAdapter.NetshTimeoutMs;
            if (netshTimeout < 10000)
                throw new Exception("NetshTimeoutMs must be >= 10000ms, got: " + netshTimeout);

            Guid g = new Guid("11111111-2222-3333-4444-555555555555");
            var nics = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("{00000000-0000-0000-0000-000000000001}", "Ethernet"),
                new KeyValuePair<string, string>("{11111111-2222-3333-4444-555555555555}", "WiFi")
            };
            Eq(NetshWlanAdapter.ResolveInterfaceNameFromGuid(g, nics), "WiFi");
            Eq(NetshWlanAdapter.ResolveInterfaceNameFromGuid(Guid.Empty, nics), (string)null);

            // Live/CI safe smoke check: TryGetActiveWifiNative must never throw and, if connected, must return both Interface & Profile
            ActiveWifiInfo nativeWifi;
            bool handled = NetshWlanAdapter.TryGetActiveWifiNative(out nativeWifi);
            if (handled && nativeWifi != null)
            {
                if (string.IsNullOrWhiteSpace(nativeWifi.Interface) || string.IsNullOrWhiteSpace(nativeWifi.Profile))
                    throw new Exception("Native WlanAPI returned incomplete ActiveWifiInfo");
            }
        });

        Check("Seam 3 (v4.4.3): native WlanDisconnect/WlanConnect GUID lookup, struct ABI, safe failure, and fallback dispatch", () =>
        {
            // 1. Reverse GUID lookup from friendly interface name
            Guid expected = new Guid("11111111-2222-3333-4444-555555555555");
            var nics = new List<KeyValuePair<string, string>>
            {
                new KeyValuePair<string, string>("not-a-guid", "BrokenNic"),
                new KeyValuePair<string, string>("{00000000-0000-0000-0000-000000000001}", "Ethernet"),
                new KeyValuePair<string, string>("{11111111-2222-3333-4444-555555555555}", "WiFi"),
                new KeyValuePair<string, string>("22222222-3333-4444-5555-666666666666", "Wi-Fi 2")
            };
            Eq(NetshWlanAdapter.ResolveGuidFromInterfaceName("WiFi", nics), expected);
            Eq(NetshWlanAdapter.ResolveGuidFromInterfaceName("wifi", nics), expected);
            Eq(NetshWlanAdapter.ResolveGuidFromInterfaceName("Wi-Fi 2", nics), new Guid("22222222-3333-4444-5555-666666666666"));
            Eq(NetshWlanAdapter.ResolveGuidFromInterfaceName("BrokenNic", nics), Guid.Empty);
            Eq(NetshWlanAdapter.ResolveGuidFromInterfaceName("Missing", nics), Guid.Empty);
            Eq(NetshWlanAdapter.ResolveGuidFromInterfaceName("", nics), Guid.Empty);

            // 2. WLAN_CONNECTION_PARAMETERS Win32 ABI size check (40 bytes on x64, 24 bytes on x86)
            int expectedStructSize = IntPtr.Size == 8 ? 40 : 24;
            Eq(NetshWlanAdapter.NativeConnectionParamsSizeBytes, expectedStructSize);

            // 3. Native-with-fallback dispatch contract
            int fallbackCalls = 0;
            var rOk = NetshWlanAdapter.ExecuteWithNativeFallback(
                () => new WlanCommandResult { Ok = true, ExitCode = 0, Output = "NativeOk" },
                () => { fallbackCalls++; return new WlanCommandResult { Ok = true, ExitCode = 0, Output = "NetshOk" }; });
            Eq(rOk.Ok, true);
            Eq(rOk.Output, "NativeOk");
            Eq(fallbackCalls, 0);

            var rFail = NetshWlanAdapter.ExecuteWithNativeFallback(
                () => new WlanCommandResult { Ok = false, ExitCode = 5, Output = "WlanApiErr" },
                () => { fallbackCalls++; return new WlanCommandResult { Ok = true, ExitCode = 0, Output = "NetshFallback" }; });
            Eq(rFail.Ok, true);
            Eq(rFail.Output, "NetshFallback");
            Eq(fallbackCalls, 1);

            var rThrow = NetshWlanAdapter.ExecuteWithNativeFallback(
                () => { throw new InvalidOperationException("boom"); },
                () => { fallbackCalls++; return new WlanCommandResult { Ok = true, ExitCode = 0, Output = "NetshAfterThrow" }; });
            Eq(rThrow.Ok, true);
            Eq(rThrow.Output, "NetshAfterThrow");
            Eq(fallbackCalls, 2);

            // 4. Safe non-destructive negative calls (never touches live Wi-Fi adapter)
            Eq(NetshWlanAdapter.TryDisconnectNative("").Ok, false);
            Eq(NetshWlanAdapter.TryDisconnectNative("NonExistentIface_99999").Ok, false);
            Eq(NetshWlanAdapter.TryConnectNative("", "SomeProfile").Ok, false);
            Eq(NetshWlanAdapter.TryConnectNative("NonExistentIface_99999", "SomeProfile").Ok, false);
        });

        Check("Seam 3 (v4.4.4-1): hung Phase 2 bg DNS leaves 1 slot reserved for Phase 1 so subsequent probes never throttle", () =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                int phase2Calls = 0;
                var enteredPhase2 = new System.Threading.ManualResetEventSlim(false);
                var gatePhase2 = new System.Threading.ManualResetEventSlim(false);
                var exitedPhase2 = new System.Threading.ManualResetEventSlim(false);

                // Probe 1 (bg): Phase 1 returns unreachable IP -> Phase 2 hangs on live DNS and consumes 1 bg slot
                var t1 = System.Threading.Tasks.Task.Run(() => DnsTcpReachabilityProbe.ProbeHostOutcome("dead1.corp.example", port, 800, (n, f) =>
                {
                    if (f == 0u) return new[] { IPAddress.Parse("192.0.2.1") };
                    System.Threading.Interlocked.Increment(ref phase2Calls);
                    enteredPhase2.Set();
                    try { gatePhase2.Wait(5000); } finally { exitedPhase2.Set(); }
                    return new IPAddress[0];
                }, false));

                try
                {
                    Eq(enteredPhase2.Wait(5000), true);
                    Eq(t1.Wait(5000), true);
                    Eq(t1.Result, ProbeOutcome.Unreachable);
                    Eq(phase2Calls, 1);

                    // Probe 2 (bg): while Probe 1's Phase 2 is STILL hung, Phase 1 runs normally, Phase 2 is skipped (cannot saturate slot 2), returns Unreachable
                    var out2 = DnsTcpReachabilityProbe.ProbeHostOutcome("dead2.corp.example", port, 800, (n, f) =>
                    {
                        if (f == 0u) return new[] { IPAddress.Parse("192.0.2.1") };
                        System.Threading.Interlocked.Increment(ref phase2Calls);
                        return new IPAddress[0];
                    }, false);
                    Eq(out2, ProbeOutcome.Unreachable);
                    Eq(phase2Calls, 1);

                    // Probe 3 (bg): Phase 1 live IP succeeds immediately (NEVER Throttled!)
                    var out3 = DnsTcpReachabilityProbe.ProbeHostOutcome("alive3.corp.example", port, 800, (n, f) => new[] { IPAddress.Loopback }, false);
                    Eq(out3, ProbeOutcome.Reachable);
                }
                finally
                {
                    gatePhase2.Set();
                    exitedPhase2.Wait(5000);
                }
            }
            finally { try { listener.Stop(); } catch { } }
        });

        Check("Seam 2 (v4.4.4-2): Recover logs native/netsh mode and elapsed ms", () =>
        {
            var wNative = new FakeWlan { Interface = "WiFi", Profile = "Hotspot", DisconnectOutput = "WlanDisconnect OK", ConnectOutput = "WlanConnect OK" };
            var gNative = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(false), new FakeClock(), wNative) { LastVpnState = "Connected" };
            string resNative = gNative.Recover("AutoDeadTunnel");
            if (!resNative.Contains("[native, 2500ms]"))
                throw new Exception("Expected [native, 2500ms] in Recover output, got: " + resNative);

            var wNetsh = new FakeWlan { Interface = "WiFi", Profile = "Hotspot", DisconnectOutput = "Disconnection request was completed successfully.", ConnectOutput = "Connection request was completed successfully." };
            var gNetsh = new ProxyGuardEngine(new FakeProxyAdapter { Enabled = true }, new FakeProbe(false), new FakeClock(), wNetsh) { LastVpnState = "Connected" };
            string resNetsh = gNetsh.Recover("AutoDeadTunnel");
            if (!resNetsh.Contains("[netsh, 2500ms]"))
                throw new Exception("Expected [netsh, 2500ms] in Recover output, got: " + resNetsh);
        });

        Console.WriteLine(string.Format("\nTests complete: {0} passed, {1} failed.", _passed, _failed));
        return _failed == 0 ? 0 : 1;
    }
}
