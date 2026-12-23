using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using Microsoft.Win32;
using CiscoProxyGuard;

internal sealed class FakeProxyAdapter : IProxyAdapter
{
    public bool Enabled;
    public string BypassList = "*.corp.example;vpn.corp.example;<local>";
    public List<bool> Transitions = new List<bool>();
    public List<string> ActionLog;
    public bool GetEnabled() { return Enabled; }
    public bool SetEnabled(bool val)
    {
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
    public ActiveWifiInfo GetActiveWifi() { return string.IsNullOrEmpty(Profile) ? null : new ActiveWifiInfo { Interface = Interface, Profile = Profile }; }
    public WlanCommandResult Disconnect(string iface) { if (ActionLog != null) ActionLog.Add("WifiDisconnect:" + iface); return new WlanCommandResult { Ok = true }; }
    public WlanCommandResult Connect(string iface, string profile) { Bounces++; if (ActionLog != null) ActionLog.Add("WifiConnect:" + iface + ":" + profile); return new WlanCommandResult { Ok = true }; }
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

        Check("Seam 2: turns proxy OFF immediately on Connecting/Reconnecting without touching bypass list", () =>
        {
            var p = new FakeProxyAdapter { Enabled = true };
            var g = new ProxyGuardEngine(p, new FakeProbe(true), new FakeClock());
            g.HandleEvent("VpnStateChanged", "Reconnecting");
            Eq(p.Enabled, false);
            Eq(p.BypassList, "*.corp.example;vpn.corp.example;<local>");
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

            // At +4s (inside 10s bounce grace window), HealthCheck MUST NOT flip Proxy ON prematurely
            clk.NowMs += 1500; // total 4000ms since RecoveryStartedMs (2500ms hold + 1500ms)
            Eq(g.HealthCheck(), "Skipped (RecoveryGrace)");
            Eq(p.Enabled, false);

            // After 10s grace window, if Cisco never dropped and proxy is reachable, safely self-heals
            clk.NowMs += 7000; // total 11000ms > 10000ms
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

        Check("Seam 3: short-hostname probe enforces hard wall-clock timeout cap (never hangs 12-28s in DNS)", () =>
        {
            var sw = System.Diagnostics.Stopwatch.StartNew();
            bool ok = DnsTcpReachabilityProbe.ProbeHostBypassCache("nonexistent-cpg-test-host", 8080, 400);
            sw.Stop();
            Eq(ok, false);
            if (sw.ElapsedMilliseconds > 1500)
                throw new Exception("Probe exceeded wall-clock timeout cap: " + sw.ElapsedMilliseconds + "ms");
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

            // Second zombie Connected within 20s cooldown must NOT spam-bounce
            clk.NowMs += 5000;
            g.HandleEvent("VpnStateChanged", "Reconnecting");
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(w.Bounces, 1);
            Eq(g.TunnelHealthy, false);

            // After cooldown, screen lock must still gate auto-bounce
            clk.NowMs += 25000;
            g.ScreenLocked = true;
            g.HandleEvent("VpnStateChanged", "Reconnecting");
            g.HandleEvent("VpnStateChanged", "Connected");
            Eq(w.Bounces, 1);
        });

        Check("Seam 3: cached proxy IPv4 answers fast without DNS and invalidates on connection failure", () =>
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            try
            {
                listener.Start();
                int port = ((IPEndPoint)listener.LocalEndpoint).Port;
                DnsTcpReachabilityProbe.ClearIpCache();
                DnsTcpReachabilityProbe.SeedIpCache("cached-proxy-test", IPAddress.Loopback);

                var sw = System.Diagnostics.Stopwatch.StartNew();
                bool hit = DnsTcpReachabilityProbe.ProbeHostBypassCache("cached-proxy-test", port, 1000);
                sw.Stop();
                Eq(hit, true);
                if (sw.ElapsedMilliseconds > 300)
                    throw new Exception("Expected fast cached IPv4 hit <300ms, got " + sw.ElapsedMilliseconds + "ms");

                // Stop listener -> cached IP fails and gets invalidated
                listener.Stop();
                Eq(DnsTcpReachabilityProbe.ProbeHostBypassCache("cached-proxy-test", port, 300), false);
                Eq(DnsTcpReachabilityProbe.GetCachedIp("cached-proxy-test"), (IPAddress)null);
            }
            finally
            {
                DnsTcpReachabilityProbe.ClearIpCache();
                try { listener.Stop(); } catch { }
            }
        });

        Check("Seam 3: GuardHost watches Cisco SSL disruption events (2016/2046) and uses fast probe intervals (8s/1.5s/1.2s)", () =>
        {
            string q = GuardHost.CiscoChurnQuery;
            foreach (string id in new[] { "2016", "2026", "2046", "2070", "2071" })
            {
                if (!q.Contains("EventID=" + id))
                    throw new Exception("Missing EventID=" + id + " in CiscoChurnQuery: " + q);
            }
            Eq(GuardHost.IdleProbeIntervalMs, 8000);
            Eq(GuardHost.FastConfirmIntervalMs, 1500);
            Eq(GuardHost.BackgroundProbeTimeoutMs, 1200);
        });

        Console.WriteLine(string.Format("\nTests complete: {0} passed, {1} failed.", _passed, _failed));
        return _failed == 0 ? 0 : 1;
    }
}
