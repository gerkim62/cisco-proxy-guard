using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Win32;

namespace CiscoProxyGuard
{
    public sealed class WinInetSetResult
    {
        public bool Success { get; set; }
        public uint PrevFlags { get; set; }
        public uint NewFlags { get; set; }
        public int LastError { get; set; }
        public bool Notify39 { get; set; }
        public bool Notify37 { get; set; }
        public bool BroadcastOk { get; set; }
    }

    public sealed class WinHttpInfo
    {
        public bool Ok { get; set; }
        public bool AutoDetect { get; set; }
        public string Proxy { get; set; }
        public int BypassLen { get; set; }
    }

    public sealed class CoalescedAsyncRunner
    {
        private readonly Action _work;
        private int _pending = 0;
        private int _running = 0;

        public CoalescedAsyncRunner(Action work) { _work = work; }

        public void Trigger()
        {
            Interlocked.Exchange(ref _pending, 1);
            if (Interlocked.CompareExchange(ref _running, 1, 0) != 0) return;
            Task.Run(() =>
            {
                try
                {
                    while (Interlocked.Exchange(ref _pending, 0) == 1)
                    {
                        try { _work(); } catch { }
                    }
                }
                finally
                {
                    Interlocked.Exchange(ref _running, 0);
                    if (Interlocked.CompareExchange(ref _pending, 0, 0) == 1) Trigger();
                }
            });
        }
    }

    public static class WinInetApi
    {
        private const uint INTERNET_OPTION_REFRESH = 37;
        private const uint INTERNET_OPTION_SETTINGS_CHANGED = 39;
        private const uint INTERNET_OPTION_PER_CONNECTION_OPTION = 75;
        private const uint INTERNET_PER_CONNECTION_FLAGS = 1;
        private const uint INTERNET_PER_CONNECTION_FLAGS_UI = 10;
        private const uint PROXY_TYPE_DIRECT = 0x00000001;
        private const uint PROXY_TYPE_PROXY = 0x00000002;
        private const uint WM_SETTINGCHANGE = 0x001A;
        private const uint SMTO_ABORTIFHUNG = 0x0002;

        [StructLayout(LayoutKind.Explicit)]
        private struct INTERNET_PER_CONNECTION_OPTION_VALUE
        {
            [FieldOffset(0)] public uint dwValue;
            [FieldOffset(0)] public IntPtr pszValue;
            [FieldOffset(0)] public System.Runtime.InteropServices.ComTypes.FILETIME ftValue;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct INTERNET_PER_CONNECTION_OPTION
        {
            public uint dwOption;
            public INTERNET_PER_CONNECTION_OPTION_VALUE Value;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct INTERNET_PER_CONNECTION_OPTION_LIST
        {
            public uint dwSize;
            public IntPtr pszConnection;
            public uint dwOptionCount;
            public uint dwOptionError;
            public IntPtr pOptions;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WINHTTP_CURRENT_USER_IE_PROXY_CONFIG
        {
            public bool fAutoDetect;
            public IntPtr lpszAutoConfigUrl;
            public IntPtr lpszProxy;
            public IntPtr lpszProxyBypass;
        }

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool InternetQueryOption(IntPtr hInternet, uint dwOption, ref INTERNET_PER_CONNECTION_OPTION_LIST lpBuffer, ref uint lpdwBufferLength);

        [DllImport("wininet.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool InternetSetOption(IntPtr hInternet, uint dwOption, ref INTERNET_PER_CONNECTION_OPTION_LIST lpBuffer, uint dwBufferLength);

        [DllImport("wininet.dll", SetLastError = true)]
        private static extern bool InternetSetOption(IntPtr hInternet, uint dwOption, IntPtr lpBuffer, uint dwBufferLength);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

        [DllImport("winhttp.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool WinHttpGetIEProxyConfigForCurrentUser(out WINHTTP_CURRENT_USER_IE_PROXY_CONFIG pProxyConfig);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GlobalFree(IntPtr hMem);

        public static uint QueryFlagsUi()
        {
            int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION));
            IntPtr pOpt = Marshal.AllocHGlobal(optSize);
            try
            {
                var opt = new INTERNET_PER_CONNECTION_OPTION { dwOption = INTERNET_PER_CONNECTION_FLAGS_UI };
                Marshal.StructureToPtr(opt, pOpt, false);
                var list = new INTERNET_PER_CONNECTION_OPTION_LIST
                {
                    dwSize = (uint)Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION_LIST)),
                    pszConnection = IntPtr.Zero,
                    dwOptionCount = 1,
                    dwOptionError = 0,
                    pOptions = pOpt
                };
                uint sz = list.dwSize;
                if (!InternetQueryOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, ref sz))
                {
                    opt.dwOption = INTERNET_PER_CONNECTION_FLAGS;
                    Marshal.StructureToPtr(opt, pOpt, false);
                    sz = list.dwSize;
                    InternetQueryOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, ref sz);
                }
                var res = (INTERNET_PER_CONNECTION_OPTION)Marshal.PtrToStructure(pOpt, typeof(INTERNET_PER_CONNECTION_OPTION));
                return res.Value.dwValue;
            }
            finally
            {
                Marshal.FreeHGlobal(pOpt);
            }
        }

        private static readonly CoalescedAsyncRunner _broadcastRunner = new CoalescedAsyncRunner(() =>
        {
            UIntPtr smRes;
            SendMessageTimeout(new IntPtr(0xFFFF), WM_SETTINGCHANGE, UIntPtr.Zero, "Internet Settings", SMTO_ABORTIFHUNG, 500, out smRes);
        });

        public static WinInetSetResult SetProxyFlag(bool enabled)
        {
            var result = new WinInetSetResult();
            uint prev = QueryFlagsUi();
            if (prev == 0) prev = PROXY_TYPE_DIRECT;
            uint next = enabled ? (prev | PROXY_TYPE_PROXY | PROXY_TYPE_DIRECT) : ((prev & ~PROXY_TYPE_PROXY) | PROXY_TYPE_DIRECT);
            result.PrevFlags = prev;
            result.NewFlags = next;

            int optSize = Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION));
            IntPtr pOpt = Marshal.AllocHGlobal(optSize);
            try
            {
                var opt = new INTERNET_PER_CONNECTION_OPTION { dwOption = INTERNET_PER_CONNECTION_FLAGS_UI };
                opt.Value.dwValue = next;
                Marshal.StructureToPtr(opt, pOpt, false);
                var list = new INTERNET_PER_CONNECTION_OPTION_LIST
                {
                    dwSize = (uint)Marshal.SizeOf(typeof(INTERNET_PER_CONNECTION_OPTION_LIST)),
                    pszConnection = IntPtr.Zero,
                    dwOptionCount = 1,
                    dwOptionError = 0,
                    pOptions = pOpt
                };
                bool ok = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, list.dwSize);
                if (!ok)
                {
                    opt.dwOption = INTERNET_PER_CONNECTION_FLAGS;
                    Marshal.StructureToPtr(opt, pOpt, false);
                    list.dwOptionError = 0;
                    ok = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_PER_CONNECTION_OPTION, ref list, list.dwSize);
                }
                result.Success = ok;
                result.LastError = ok ? 0 : Marshal.GetLastWin32Error();
                result.Notify39 = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_SETTINGS_CHANGED, IntPtr.Zero, 0);
                result.Notify37 = InternetSetOption(IntPtr.Zero, INTERNET_OPTION_REFRESH, IntPtr.Zero, 0);

                // Dirty-coalesced async WM_SETTINGCHANGE: never blocks caller, never drops rapid OFF->ON trailing broadcast
                _broadcastRunner.Trigger();
                result.BroadcastOk = true;
                return result;
            }
            finally
            {
                Marshal.FreeHGlobal(pOpt);
            }
        }

        public static WinHttpInfo GetWinHttpConfig()
        {
            var info = new WinHttpInfo();
            WINHTTP_CURRENT_USER_IE_PROXY_CONFIG cfg;
            info.Ok = WinHttpGetIEProxyConfigForCurrentUser(out cfg);
            if (info.Ok)
            {
                info.AutoDetect = cfg.fAutoDetect;
                info.Proxy = cfg.lpszProxy != IntPtr.Zero ? Marshal.PtrToStringUni(cfg.lpszProxy) : string.Empty;
                string bypass = cfg.lpszProxyBypass != IntPtr.Zero ? Marshal.PtrToStringUni(cfg.lpszProxyBypass) : string.Empty;
                info.BypassLen = bypass.Length;
                if (cfg.lpszAutoConfigUrl != IntPtr.Zero) GlobalFree(cfg.lpszAutoConfigUrl);
                if (cfg.lpszProxy != IntPtr.Zero) GlobalFree(cfg.lpszProxy);
                if (cfg.lpszProxyBypass != IntPtr.Zero) GlobalFree(cfg.lpszProxyBypass);
            }
            return info;
        }
    }

    public sealed class WinInetProxyAdapter : IProxyAdapter
    {
        public const string DefaultSubKey = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

        private readonly string _subKey;
        private readonly string _connSubKey;
        private readonly bool _useNativeWinInet;

        public int LastWriteDefCounter { get; private set; }
        public int LastWriteProxyEnable { get; private set; }

        public WinInetProxyAdapter(string registrySubKey = DefaultSubKey, bool notifySystem = true)
        {
            _subKey = string.IsNullOrWhiteSpace(registrySubKey) ? DefaultSubKey : registrySubKey;
            _connSubKey = _subKey + @"\Connections";
            _useNativeWinInet = notifySystem && string.Equals(_subKey, DefaultSubKey, StringComparison.OrdinalIgnoreCase);
            LastWriteDefCounter = -1;
            LastWriteProxyEnable = -1;
        }

        public void SyncWriteBaseline()
        {
            var d = GetDiagnostics();
            if (d.ProxyEnable >= 0)
            {
                LastWriteDefCounter = d.DefCounter;
                LastWriteProxyEnable = d.ProxyEnable;
            }
        }

        public bool GetEnabled()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(_subKey))
                {
                    if (k == null) return false;
                    object val = k.GetValue("ProxyEnable");
                    if (val == null) return false;
                    return Convert.ToInt32(val) == 1;
                }
            }
            catch { return false; }
        }

        public string GetBypassList()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(_subKey))
                {
                    if (k == null) return string.Empty;
                    return (k.GetValue("ProxyOverride") as string) ?? string.Empty;
                }
            }
            catch { return string.Empty; }
        }

        public bool SetEnabled(bool enabled)
        {
            if (_useNativeWinInet)
            {
                var res = WinInetApi.SetProxyFlag(enabled);
                if (res.Success) SyncWriteBaseline();
                return res.Success;
            }

            // Isolated registry mode (used by hermetic diagnostics/fallback tests; never touches ProxyOverride/ProxyServer)
            using (var k = Registry.CurrentUser.CreateSubKey(_subKey))
            {
                k.SetValue("ProxyEnable", enabled ? 1 : 0, RegistryValueKind.DWord);
            }

            using (var kc = Registry.CurrentUser.OpenSubKey(_connSubKey, true))
            {
                if (kc != null)
                {
                    uint? nextCounter = null;
                    foreach (string name in new[] { "DefaultConnectionSettings", "SavedLegacySettings" })
                    {
                        byte[] raw = kc.GetValue(name) as byte[];
                        if (raw != null && raw.Length >= 9)
                        {
                            byte[] blob = (byte[])raw.Clone();
                            if (!nextCounter.HasValue)
                                nextCounter = BitConverter.ToUInt32(blob, 4) + 1u;
                            byte[] cntBytes = BitConverter.GetBytes(nextCounter.Value);
                            Array.Copy(cntBytes, 0, blob, 4, 4);
                            blob[8] = enabled ? (byte)(blob[8] | 0x02) : (byte)(blob[8] & 0xFD);
                            kc.SetValue(name, blob, RegistryValueKind.Binary);
                        }
                    }
                }
            }
            SyncWriteBaseline();
            return true;
        }

        public ProxyDiagSnapshot GetDiagnostics()
        {
            var snap = new ProxyDiagSnapshot
            {
                ProxyEnable = -1,
                ProxyServer = string.Empty,
                BypassLen = 0,
                DefCounter = -1,
                DefFlags = -1,
                SavedCounter = -1,
                SavedFlags = -1,
                WinInetFlags = -1,
                WinHttpProxy = string.Empty
            };

            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(_subKey))
                {
                    if (k != null)
                    {
                        object pe = k.GetValue("ProxyEnable");
                        if (pe != null) snap.ProxyEnable = Convert.ToInt32(pe);
                        snap.ProxyServer = (k.GetValue("ProxyServer") as string) ?? string.Empty;
                        string bypass = (k.GetValue("ProxyOverride") as string) ?? string.Empty;
                        snap.BypassLen = bypass.Length;
                    }
                }
                using (var kc = Registry.CurrentUser.OpenSubKey(_connSubKey))
                {
                    if (kc != null)
                    {
                        byte[] def = kc.GetValue("DefaultConnectionSettings") as byte[];
                        if (def != null && def.Length >= 9)
                        {
                            snap.DefCounter = (int)BitConverter.ToUInt32(def, 4);
                            snap.DefFlags = def[8];
                        }
                        byte[] saved = kc.GetValue("SavedLegacySettings") as byte[];
                        if (saved != null && saved.Length >= 9)
                        {
                            snap.SavedCounter = (int)BitConverter.ToUInt32(saved, 4);
                            snap.SavedFlags = saved[8];
                        }
                    }
                }
                if (_useNativeWinInet)
                {
                    var wh = WinInetApi.GetWinHttpConfig();
                    snap.WinHttpProxy = wh.Ok ? (wh.Proxy ?? string.Empty) : "<err>";
                    snap.WinInetFlags = (int)WinInetApi.QueryFlagsUi();
                }
            }
            catch { }

            return snap;
        }

        public static ProxyEndpointInfo ResolveCurrentSystemProxy(string registrySubKey = DefaultSubKey)
        {
            string proxyServer = string.Empty;
            string autoConfigUrl = string.Empty;
            bool gpoLocked = false;

            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(registrySubKey))
                {
                    if (k != null)
                    {
                        proxyServer = (k.GetValue("ProxyServer") as string) ?? string.Empty;
                        autoConfigUrl = (k.GetValue("AutoConfigURL") as string) ?? string.Empty;
                    }
                }
            }
            catch { }

            try
            {
                using (var pol = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings"))
                {
                    if (pol != null)
                    {
                        object perUser = pol.GetValue("ProxySettingsPerUser");
                        if (perUser != null && Convert.ToInt32(perUser) == 0) gpoLocked = true;
                    }
                }
            }
            catch { }

            return GuardParsers.ResolveProxyEndpoint(proxyServer, autoConfigUrl, gpoLocked);
        }
    }

    public enum ProbeOutcome
    {
        Reachable,
        Unreachable,
        Throttled
    }

    public sealed class DnsTcpReachabilityProbe : IReachabilityProbe
    {
        private const ushort DNS_TYPE_A = 0x0001;
        public const uint DNS_QUERY_STANDARD = 0x00000000;
        public const uint DNS_QUERY_BYPASS_CACHE = 0x00000008;

        private readonly string _explicitHost;
        private readonly int _explicitPort;
        private readonly int _timeoutMs;

        public DnsTcpReachabilityProbe(string explicitHost = "", int explicitPort = 0, int timeoutMs = 2500)
        {
            _explicitHost = explicitHost ?? string.Empty;
            _explicitPort = explicitPort;
            _timeoutMs = timeoutMs > 0 ? timeoutMs : 2500;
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

        public static List<string> GetCiscoDnsSuffixes()
        {
            var result = new List<string>();
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    string desc = nic.Description ?? string.Empty;
                    if (desc.IndexOf("Cisco", StringComparison.OrdinalIgnoreCase) >= 0 ||
                        desc.IndexOf("AnyConnect", StringComparison.OrdinalIgnoreCase) >= 0)
                    {
                        string suffix = (nic.GetIPProperties().DnsSuffix ?? string.Empty).Trim();
                        if (suffix.Length > 0 && seen.Add(suffix)) result.Add(suffix);
                    }
                }
            }
            catch { }
            return result;
        }

        public static IPAddress[] ResolveIPv4WithOptions(string hostName, uint queryOptions)
        {
            IntPtr ptr = IntPtr.Zero;
            var ips = new List<IPAddress>();
            try
            {
                int status = DnsQuery(hostName, DNS_TYPE_A, queryOptions, IntPtr.Zero, out ptr, IntPtr.Zero);
                if (status != 0 || ptr == IntPtr.Zero) return new IPAddress[0];
                IntPtr cur = ptr;
                while (cur != IntPtr.Zero)
                {
                    var rec = (DNS_RECORD_A)Marshal.PtrToStructure(cur, typeof(DNS_RECORD_A));
                    if (rec.wType == DNS_TYPE_A) ips.Add(new IPAddress(rec.IpAddress));
                    cur = rec.pNext;
                }
            }
            catch { }
            finally
            {
                if (ptr != IntPtr.Zero) { try { DnsRecordListFree(ptr, 1); } catch { } }
            }
            return ips.ToArray();
        }

        private static int _inFlightBgDns = 0;

        private static bool TryTcpConnectIp(IPAddress ip, int port, int timeoutMs)
        {
            if (ip == null || timeoutMs <= 50) return false;
            try
            {
                using (var client = new TcpClient(ip.AddressFamily))
                {
                    var t = client.ConnectAsync(ip, port);
                    t.ContinueWith(x => { var _ = x.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                    return t.Wait(timeoutMs) && client.Connected;
                }
            }
            catch { return false; }
        }

        private static IPAddress[] RunResolverWithTimeout(string fqdn, uint flags, int timeoutMs, Func<string, uint, IPAddress[]> resolver, bool isForeground, out bool throttled, out bool timedOut, int maxBgSlots = 2)
        {
            throttled = false;
            timedOut = false;
            if (timeoutMs <= 50) return new IPAddress[0];
            if (!isForeground)
            {
                if (Interlocked.Increment(ref _inFlightBgDns) > maxBgSlots)
                {
                    Interlocked.Decrement(ref _inFlightBgDns);
                    throttled = true;
                    return new IPAddress[0];
                }
            }
            var task = Task.Run(() =>
            {
                try { return resolver(fqdn, flags) ?? new IPAddress[0]; }
                catch { return new IPAddress[0]; }
                finally
                {
                    if (!isForeground) Interlocked.Decrement(ref _inFlightBgDns);
                }
            });
            if (task.Wait(timeoutMs)) return task.Result;
            timedOut = true;
            return new IPAddress[0];
        }

        public static ProbeOutcome ProbeHostOutcome(string hostName, int port, int timeoutMs, Func<string, uint, IPAddress[]> resolver, bool isForeground)
        {
            if (string.IsNullOrWhiteSpace(hostName) || port <= 0) return ProbeOutcome.Unreachable;
            if (timeoutMs <= 0) timeoutMs = 2500;
            var sw = Stopwatch.StartNew();
            string cleanHost = hostName.Trim('[', ']');

            IPAddress directIp;
            if (IPAddress.TryParse(cleanHost, out directIp))
                return TryTcpConnectIp(directIp, port, timeoutMs) ? ProbeOutcome.Reachable : ProbeOutcome.Unreachable;

            var candidates = new List<string>();
            if (cleanHost.IndexOf('.') < 0)
            {
                foreach (string suffix in GetCiscoDnsSuffixes())
                    candidates.Add(cleanHost + "." + suffix);
                candidates.Add(cleanHost);
            }
            else
            {
                candidates.Add(cleanHost);
            }

            var triedIps = new HashSet<IPAddress>();
            bool anyThrottled = false;
            bool anyDnsTimedOut = false;
            int phase1CapMs = Math.Max(350, timeoutMs - Math.Min(700, timeoutMs / 2));

            // Phase 1: Standard Windows Dnscache (0ms RAM hit, honors real TTL & OS VPN/network flushes)
            // Reserve up to 700ms for Phase 2 bypass-cache while giving Phase 1 >= 1800ms at 2500ms timeout (covers Windows 1000ms TCP InitialRto SYN retransmit).
            foreach (string fqdn in candidates)
            {
                int rem = Math.Min(phase1CapMs - (int)sw.ElapsedMilliseconds, timeoutMs - (int)sw.ElapsedMilliseconds);
                if (rem <= 50) break;
                bool th;
                bool timedOut;
                IPAddress[] ips = RunResolverWithTimeout(fqdn, DNS_QUERY_STANDARD, rem, resolver, isForeground, out th, out timedOut);
                if (th) { anyThrottled = true; break; }
                if (timedOut) { anyDnsTimedOut = true; break; }
                foreach (IPAddress ip in ips)
                {
                    int remTcp = Math.Min(phase1CapMs - (int)sw.ElapsedMilliseconds, timeoutMs - (int)sw.ElapsedMilliseconds);
                    if (remTcp <= 50) break;
                    if (!triedIps.Add(ip)) continue;
                    if (TryTcpConnectIp(ip, port, remTcp)) return ProbeOutcome.Reachable;
                }
            }

            // Phase 2: Bypass-cache fallback ONLY on miss or TCP failure (defeats 300-900s negative cache & mid-TTL IP change)
            if (!anyDnsTimedOut)
            {
                foreach (string fqdn in candidates)
                {
                    int rem = timeoutMs - (int)sw.ElapsedMilliseconds;
                    if (rem <= 50) break;
                    bool th;
                    bool timedOut;
                    // Reserve 1 bg DNS slot for Phase 1 so hung live bypass-cache queries never throttle subsequent probes
                    IPAddress[] ips = RunResolverWithTimeout(fqdn, DNS_QUERY_BYPASS_CACHE, rem, resolver, isForeground, out th, out timedOut, 1);
                    if (th) { anyThrottled = true; break; }
                    if (timedOut) { anyDnsTimedOut = true; break; }
                    foreach (IPAddress ip in ips)
                    {
                        int remTcp = timeoutMs - (int)sw.ElapsedMilliseconds;
                        if (remTcp <= 50) break;
                        if (!triedIps.Add(ip)) continue;
                        if (TryTcpConnectIp(ip, port, remTcp)) return ProbeOutcome.Reachable;
                    }
                }
            }

            if (anyThrottled && triedIps.Count == 0 && !anyDnsTimedOut) return ProbeOutcome.Throttled;
            if (triedIps.Count > 0 || anyDnsTimedOut) return ProbeOutcome.Unreachable;

            // Final OS fallback (e.g. hosts file / IPv6 AAAA) only when using real system resolver
            if (resolver == ResolveIPv4WithOptions)
            {
                int remFallback = timeoutMs - (int)sw.ElapsedMilliseconds;
                if (remFallback <= 50) return ProbeOutcome.Unreachable;
                try
                {
                    using (var client = new TcpClient())
                    {
                        var t = client.ConnectAsync(cleanHost, port);
                        t.ContinueWith(x => { var _ = x.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                        return (t.Wait(remFallback) && client.Connected) ? ProbeOutcome.Reachable : ProbeOutcome.Unreachable;
                    }
                }
                catch { return ProbeOutcome.Unreachable; }
            }
            return ProbeOutcome.Unreachable;
        }

        public static bool ProbeHostWithResolver(string hostName, int port, int timeoutMs, Func<string, uint, IPAddress[]> resolver, bool isForeground)
        {
            return ProbeHostOutcome(hostName, port, timeoutMs, resolver, isForeground) == ProbeOutcome.Reachable;
        }

        public static bool ProbeHostBypassCache(string hostName, int port, int timeoutMs, bool isForeground = true)
        {
            return ProbeHostWithResolver(hostName, port, timeoutMs, ResolveIPv4WithOptions, isForeground);
        }

        public static Task<bool> StartProbeAsync(string hostName, int port, int timeoutMs)
        {
            return Task.Run(() => ProbeHostBypassCache(hostName, port, timeoutMs, true));
        }

        public bool TestProxyReachable()
        {
            string h = _explicitHost;
            int p = _explicitPort;
            if (string.IsNullOrWhiteSpace(h) || p <= 0)
            {
                var ep = WinInetProxyAdapter.ResolveCurrentSystemProxy();
                if (ep.Mode != "Manual") return false;
                h = ep.Host;
                p = ep.Port;
            }
            return ProbeHostBypassCache(h, p, _timeoutMs, true);
        }
    }

    public sealed class NetshWlanAdapter : IWlanAdapter
    {
        public const int NetshTimeoutMs = 10000;
        private const int WLAN_INTF_OPCODE_CURRENT_CONNECTION = 7;
        private const int WLAN_INTERFACE_STATE_CONNECTED = 1;
        private const int WLAN_CONNECTION_MODE_PROFILE = 0;
        private const int DOT11_BSS_TYPE_ANY = 3;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WLAN_CONNECTION_PARAMETERS
        {
            public int wlanConnectionMode;
            [MarshalAs(UnmanagedType.LPWStr)]
            public string strProfile;
            public IntPtr pDot11Ssid;
            public IntPtr pDesiredBssidList;
            public int dot11BssType;
            public uint dwFlags;
        }

        [DllImport("wlanapi.dll")]
        private static extern uint WlanOpenHandle(uint dwClientVersion, IntPtr pReserved, out uint pdwNegotiatedVersion, out IntPtr phClientHandle);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanCloseHandle(IntPtr hClientHandle, IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanEnumInterfaces(IntPtr hClientHandle, IntPtr pReserved, out IntPtr ppInterfaceList);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanQueryInterface(IntPtr hClientHandle, ref Guid pInterfaceGuid, int opCode, IntPtr pReserved, out uint pdwDataSize, out IntPtr ppData, IntPtr pWlanOpcodeValueType);

        [DllImport("wlanapi.dll")]
        private static extern uint WlanDisconnect(IntPtr hClientHandle, ref Guid pInterfaceGuid, IntPtr pReserved);

        [DllImport("wlanapi.dll", CharSet = CharSet.Unicode)]
        private static extern uint WlanConnect(IntPtr hClientHandle, ref Guid pInterfaceGuid, ref WLAN_CONNECTION_PARAMETERS pConnectionParameters, IntPtr pReserved);

        [DllImport("wlanapi.dll")]
        private static extern void WlanFreeMemory(IntPtr pMemory);

        public static int NativeConnectionParamsSizeBytes
        {
            get { return Marshal.SizeOf(typeof(WLAN_CONNECTION_PARAMETERS)); }
        }

        private static readonly Regex VirtualNicRegex = new Regex(
            @"Cisco|AnyConnect|Virtual|VMware|VirtualBox|vEthernet|WSL|WireGuard|Tailscale|Npcap|Hyper-V|TAP|Bluetooth|Loopback",
            RegexOptions.IgnoreCase | RegexOptions.Compiled);

        public static string ResolveInterfaceNameFromGuid(Guid ifaceGuid, IEnumerable<KeyValuePair<string, string>> nicIdToName)
        {
            if (ifaceGuid == Guid.Empty || nicIdToName == null) return null;
            string braced = ifaceGuid.ToString("B");
            string plain = ifaceGuid.ToString("D");
            foreach (var kv in nicIdToName)
            {
                if (string.IsNullOrWhiteSpace(kv.Key) || string.IsNullOrWhiteSpace(kv.Value)) continue;
                if (string.Equals(kv.Key, braced, StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(kv.Key, plain, StringComparison.OrdinalIgnoreCase))
                {
                    return kv.Value;
                }
            }
            return null;
        }

        public static Guid ResolveGuidFromInterfaceName(string ifaceName, IEnumerable<KeyValuePair<string, string>> nicIdToName)
        {
            if (string.IsNullOrWhiteSpace(ifaceName) || nicIdToName == null) return Guid.Empty;
            string target = ifaceName.Trim();
            foreach (var kv in nicIdToName)
            {
                if (string.IsNullOrWhiteSpace(kv.Key) || string.IsNullOrWhiteSpace(kv.Value)) continue;
                if (string.Equals(kv.Value.Trim(), target, StringComparison.OrdinalIgnoreCase))
                {
                    Guid g;
                    if (Guid.TryParse(kv.Key.Trim(), out g) && g != Guid.Empty) return g;
                }
            }
            return Guid.Empty;
        }

        private static bool TryGetSystemInterfaceGuid(string ifaceName, out Guid guid)
        {
            guid = Guid.Empty;
            if (string.IsNullOrWhiteSpace(ifaceName)) return false;
            try
            {
                var nicMap = new List<KeyValuePair<string, string>>();
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                    nicMap.Add(new KeyValuePair<string, string>(nic.Id ?? string.Empty, nic.Name ?? string.Empty));
                guid = ResolveGuidFromInterfaceName(ifaceName, nicMap);
                return guid != Guid.Empty;
            }
            catch
            {
                return false;
            }
        }

        public static WlanCommandResult TryDisconnectNative(string iface)
        {
            string cleanIface = SanitizeNetshArg(iface);
            Guid g;
            if (!TryGetSystemInterfaceGuid(cleanIface, out g))
                return new WlanCommandResult { Ok = false, ExitCode = -1, Output = "InterfaceGuidNotFound" };

            IntPtr hClient = IntPtr.Zero;
            try
            {
                uint negotiatedVer;
                uint openRc = WlanOpenHandle(2, IntPtr.Zero, out negotiatedVer, out hClient);
                if (openRc != 0 || hClient == IntPtr.Zero)
                    return new WlanCommandResult { Ok = false, ExitCode = (int)openRc, Output = "WlanOpenHandle rc=" + openRc };

                uint rc = WlanDisconnect(hClient, ref g, IntPtr.Zero);
                return new WlanCommandResult
                {
                    Ok = (rc == 0),
                    ExitCode = (int)rc,
                    Output = rc == 0 ? "WlanDisconnect OK" : ("WlanDisconnect rc=" + rc)
                };
            }
            catch (Exception ex)
            {
                return new WlanCommandResult { Ok = false, ExitCode = -1, Output = ex.Message };
            }
            finally
            {
                if (hClient != IntPtr.Zero) { try { WlanCloseHandle(hClient, IntPtr.Zero); } catch { } }
            }
        }

        public static WlanCommandResult TryConnectNative(string iface, string profile)
        {
            string cleanIface = SanitizeNetshArg(iface);
            string cleanProfile = SanitizeNetshArg(profile);
            if (string.IsNullOrWhiteSpace(cleanProfile))
                return new WlanCommandResult { Ok = false, ExitCode = -1, Output = "EmptyProfile" };

            Guid g;
            if (!TryGetSystemInterfaceGuid(cleanIface, out g))
                return new WlanCommandResult { Ok = false, ExitCode = -1, Output = "InterfaceGuidNotFound" };

            IntPtr hClient = IntPtr.Zero;
            try
            {
                uint negotiatedVer;
                uint openRc = WlanOpenHandle(2, IntPtr.Zero, out negotiatedVer, out hClient);
                if (openRc != 0 || hClient == IntPtr.Zero)
                    return new WlanCommandResult { Ok = false, ExitCode = (int)openRc, Output = "WlanOpenHandle rc=" + openRc };

                var connParams = new WLAN_CONNECTION_PARAMETERS
                {
                    wlanConnectionMode = WLAN_CONNECTION_MODE_PROFILE,
                    strProfile = cleanProfile,
                    pDot11Ssid = IntPtr.Zero,
                    pDesiredBssidList = IntPtr.Zero,
                    dot11BssType = DOT11_BSS_TYPE_ANY,
                    dwFlags = 0
                };
                uint rc = WlanConnect(hClient, ref g, ref connParams, IntPtr.Zero);
                return new WlanCommandResult
                {
                    Ok = (rc == 0),
                    ExitCode = (int)rc,
                    Output = rc == 0 ? "WlanConnect OK" : ("WlanConnect rc=" + rc)
                };
            }
            catch (Exception ex)
            {
                return new WlanCommandResult { Ok = false, ExitCode = -1, Output = ex.Message };
            }
            finally
            {
                if (hClient != IntPtr.Zero) { try { WlanCloseHandle(hClient, IntPtr.Zero); } catch { } }
            }
        }

        public static WlanCommandResult ExecuteWithNativeFallback(Func<WlanCommandResult> nativeAction, Func<WlanCommandResult> fallbackAction)
        {
            if (nativeAction != null)
            {
                try
                {
                    var nativeRes = nativeAction();
                    if (nativeRes != null && nativeRes.Ok) return nativeRes;
                }
                catch { }
            }
            return fallbackAction != null
                ? fallbackAction()
                : new WlanCommandResult { Ok = false, ExitCode = -1, Output = "NoAction" };
        }

        public static bool TryGetActiveWifiNative(out ActiveWifiInfo info)
        {
            info = null;
            IntPtr hClient = IntPtr.Zero;
            try
            {
                uint negotiatedVer;
                if (WlanOpenHandle(2, IntPtr.Zero, out negotiatedVer, out hClient) != 0 || hClient == IntPtr.Zero)
                    return false;

                IntPtr pList = IntPtr.Zero;
                if (WlanEnumInterfaces(hClient, IntPtr.Zero, out pList) != 0 || pList == IntPtr.Zero)
                    return false;

                try
                {
                    int count = Marshal.ReadInt32(pList, 0);
                    List<KeyValuePair<string, string>> nicMap = null;
                    for (int i = 0; i < count; i++)
                    {
                        // WLAN_INTERFACE_INFO_LIST header = 8 bytes; WLAN_INTERFACE_INFO = Guid(16) + WCHAR[256](512) + int isState(4) = 532 bytes
                        IntPtr item = IntPtr.Add(pList, 8 + i * 532);
                        int state = Marshal.ReadInt32(item, 528);
                        if (state != WLAN_INTERFACE_STATE_CONNECTED) continue;

                        byte[] gb = new byte[16];
                        Marshal.Copy(item, gb, 0, 16);
                        Guid g = new Guid(gb);

                        uint dataSize;
                        IntPtr pConn = IntPtr.Zero;
                        if (WlanQueryInterface(hClient, ref g, WLAN_INTF_OPCODE_CURRENT_CONNECTION, IntPtr.Zero, out dataSize, out pConn, IntPtr.Zero) != 0 || pConn == IntPtr.Zero)
                            return false;

                        string profile = string.Empty;
                        try
                        {
                            if (dataSize >= 520)
                            {
                                // WLAN_CONNECTION_ATTRIBUTES: isState(4) + wlanConnectionMode(4) + WCHAR strProfileName[256](512)
                                string rawProf = Marshal.PtrToStringUni(IntPtr.Add(pConn, 8), 256);
                                int nul = rawProf.IndexOf('\0');
                                profile = (nul >= 0 ? rawProf.Substring(0, nul) : rawProf).Trim();
                            }
                        }
                        finally
                        {
                            WlanFreeMemory(pConn);
                        }

                        if (string.IsNullOrEmpty(profile)) return false;

                        if (nicMap == null)
                        {
                            nicMap = new List<KeyValuePair<string, string>>();
                            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                                nicMap.Add(new KeyValuePair<string, string>(nic.Id ?? string.Empty, nic.Name ?? string.Empty));
                        }
                        string ifaceName = ResolveInterfaceNameFromGuid(g, nicMap);
                        if (string.IsNullOrEmpty(ifaceName)) return false;

                        info = new ActiveWifiInfo { Interface = ifaceName, Profile = profile };
                        return true;
                    }
                    // Authoritatively enumerated WLAN interfaces and none is connected
                    return true;
                }
                finally
                {
                    WlanFreeMemory(pList);
                }
            }
            catch
            {
                return false;
            }
            finally
            {
                if (hClient != IntPtr.Zero) { try { WlanCloseHandle(hClient, IntPtr.Zero); } catch { } }
            }
        }

        private static string SanitizeNetshArg(string val)
        {
            if (string.IsNullOrEmpty(val)) return string.Empty;
            return val.Replace("\"", "").Replace("\r", "").Replace("\n", "").Trim();
        }

        private static string RunNetshRaw(string args, out int exitCode)
        {
            exitCode = -1;
            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = "netsh.exe",
                    Arguments = args,
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true
                };
                using (var proc = Process.Start(psi))
                {
                    // Drain stdout and stderr concurrently to prevent pipe buffer deadlock, and kill if hung
                    var outTask = proc.StandardOutput.ReadToEndAsync();
                    var errTask = proc.StandardError.ReadToEndAsync();
                    if (!proc.WaitForExit(NetshTimeoutMs))
                    {
                        try { proc.Kill(); } catch { }
                        return string.Empty;
                    }
                    exitCode = proc.ExitCode;
                    try { Task.WaitAll(new Task[] { outTask, errTask }, 500); } catch { }
                    return outTask.IsCompleted ? (outTask.Result ?? string.Empty) : string.Empty;
                }
            }
            catch { return string.Empty; }
        }

        private static WlanCommandResult RunNetsh(string args)
        {
            int code;
            string stdout = RunNetshRaw(args, out code);
            return new WlanCommandResult
            {
                Ok = (code == 0),
                ExitCode = code,
                Output = Regex.Replace(stdout ?? string.Empty, @"\r?\n", " ").Trim()
            };
        }

        public ActiveWifiInfo GetActiveWifi()
        {
            ActiveWifiInfo nativeInfo;
            if (TryGetActiveWifiNative(out nativeInfo)) return nativeInfo;
            int code;
            string raw = RunNetshRaw("wlan show interfaces", out code);
            return GuardParsers.ParseNetshWlanOutput(raw);
        }

        public WlanCommandResult Disconnect(string iface)
        {
            return ExecuteWithNativeFallback(
                () => TryDisconnectNative(iface),
                () => RunNetsh("wlan disconnect interface=\"" + SanitizeNetshArg(iface) + "\""));
        }

        public WlanCommandResult Connect(string iface, string profile)
        {
            return ExecuteWithNativeFallback(
                () => TryConnectNative(iface, profile),
                () => RunNetsh("wlan connect name=\"" + SanitizeNetshArg(profile) + "\" interface=\"" + SanitizeNetshArg(iface) + "\""));
        }

        public bool TestProfileVisible(string profile)
        {
            string clean = SanitizeNetshArg(profile);
            if (string.IsNullOrWhiteSpace(clean)) return false;
            int code;
            string raw = RunNetshRaw("wlan show networks", out code);
            if (code == 0)
            {
                string escaped = Regex.Escape(clean);
                if (Regex.IsMatch(raw, @"(?im)^\s*SSID\s+\d+\s*:\s*" + escaped + @"\s*$")) return true;
            }
            // Fallback for hidden SSIDs or profiles whose profile name differs from broadcast SSID
            int pCode;
            string pRaw = RunNetshRaw("wlan show profile name=\"" + clean + "\"", out pCode);
            if (pCode == 0 && !string.IsNullOrEmpty(pRaw))
            {
                if (Regex.IsMatch(pRaw, @"(?im)not\s+broadcasting|nonBroadcast")) return true;
                var mSsid = Regex.Match(pRaw, @"(?im)^\s*SSID name\s*:\s*""?([^""\r\n]+)""?");
                if (mSsid.Success && code == 0)
                {
                    string ssidEsc = Regex.Escape(mSsid.Groups[1].Value.Trim());
                    if (Regex.IsMatch(raw, @"(?im)^\s*SSID\s+\d+\s*:\s*" + ssidEsc + @"\s*$")) return true;
                }
            }
            return false;
        }

        public bool HasActiveEthernet()
        {
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
                {
                    if (nic.OperationalStatus != OperationalStatus.Up) continue;
                    if (nic.NetworkInterfaceType != NetworkInterfaceType.Ethernet) continue;
                    string desc = nic.Description ?? string.Empty;
                    if (VirtualNicRegex.IsMatch(desc)) continue;
                    if (nic.GetIPProperties().GatewayAddresses.Count > 0) return true;
                }
            }
            catch { }
            return false;
        }
    }

    public static class CiscoEventReader
    {
        private static string _cachedLogName;
        private static long _lastScanMs = 0;

        public static string DetectInstalledCiscoLogName()
        {
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            if (!string.IsNullOrEmpty(_cachedLogName)) return _cachedLogName;
            if (_lastScanMs > 0 && (now - _lastScanMs) < 60000) return null;
            _lastScanMs = now;
            try
            {
                var logs = EventLogSession.GlobalSession.GetLogNames();
                _cachedLogName = GuardParsers.DetectCiscoEventLogName(logs);
                return _cachedLogName;
            }
            catch { return null; }
        }

        public static string GetLatestVpnState(string ciscoLogName = null)
        {
            string logName = string.IsNullOrWhiteSpace(ciscoLogName) ? DetectInstalledCiscoLogName() : ciscoLogName;
            if (string.IsNullOrWhiteSpace(logName)) return "Unknown";
            try
            {
                var query = new EventLogQuery(logName, PathType.LogName, "*[System[(EventID=3020)]]")
                {
                    ReverseDirection = true
                };
                using (var reader = new EventLogReader(query))
                {
                    using (var ev = reader.ReadEvent())
                    {
                        if (ev != null) return GuardParsers.ParseCiscoVpnEvent(ev.FormatDescription());
                    }
                }
            }
            catch { }
            return "Unknown";
        }
    }

    public sealed class GuardSignal
    {
        public string Source { get; set; }
        public int EventId { get; set; }
        public string Payload { get; set; }
        public DateTime TimestampUtc { get; set; }
    }

    public sealed class GuardHost : IDisposable
    {
        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern int RegOpenKeyEx(UIntPtr hKey, string subKey, uint ulOptions, int samDesired, out IntPtr phkResult);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern int RegNotifyChangeKeyValue(IntPtr hKey, bool bWatchSubtree, uint dwNotifyFilter, IntPtr hEvent, bool fAsynchronous);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern int RegCloseKey(IntPtr hKey);

        private readonly ConcurrentQueue<GuardSignal> _queue = new ConcurrentQueue<GuardSignal>();
        private readonly Func<Action, bool> _postToUi;
        private readonly Action _onWake;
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
        private int _wakeScheduled = 0;
        private int _probeBusy = 0;
        private int _oneShotWakeProbe = 0;
        private long _nextFastProbeAtMs = 0;
        private volatile bool _probeEnabled = true;
        private volatile bool _lastProbeOk = true;
        private volatile bool _disposed = false;

        public const string CiscoChurnQuery = "*[System[(EventID=2016 or EventID=2026 or EventID=2046 or EventID=2070 or EventID=2071)]]";
        public const int IdleProbeIntervalMs = 8000;
        public const int FastConfirmIntervalMs = 2500;
        public const int BackgroundProbeTimeoutMs = 2500;

        public string CiscoLogName { get; private set; }
        public bool HasPendingSignals { get { return !_queue.IsEmpty; } }

        public GuardHost(Func<Action, bool> postToUi, Action onWake, string probeHost, int probePort, int probeTimeoutMs = BackgroundProbeTimeoutMs)
        {
            _postToUi = postToUi;
            _onWake = onWake;
            _probeHost = probeHost ?? string.Empty;
            _probePort = probePort;
            _probeTimeoutMs = probeTimeoutMs > 0 ? probeTimeoutMs : BackgroundProbeTimeoutMs;

            CiscoLogName = CiscoEventReader.DetectInstalledCiscoLogName();
            if (!string.IsNullOrWhiteSpace(CiscoLogName))
            {
                try
                {
                    _ciscoWatcher = new EventLogWatcher(new EventLogQuery(CiscoLogName, PathType.LogName, "*[System[(EventID=3020)]]"));
                    _churnWatcher = new EventLogWatcher(new EventLogQuery(CiscoLogName, PathType.LogName, CiscoChurnQuery));
                }
                catch { }
            }
            try
            {
                _wlanWatcher = new EventLogWatcher(new EventLogQuery("Microsoft-Windows-WLAN-AutoConfig/Operational", PathType.LogName, "*[System[(EventID=8000 or EventID=8001 or EventID=8003)]]"));
            }
            catch { }
            try
            {
                _netWatcher = new EventLogWatcher(new EventLogQuery("Microsoft-Windows-NetworkProfile/Operational", PathType.LogName, "*[System[(EventID=10000 or EventID=10001)]]"));
            }
            catch { }

            Attach(_ciscoWatcher, "Cisco", true, false);
            Attach(_churnWatcher, "CiscoChurn", false, false);
            Attach(_wlanWatcher, "Wlan", false, true);
            Attach(_netWatcher, "Network", false, false);

            StartRegistryWatcher();
            _healthTimer = new System.Threading.Timer(OnHealthTick, null, IdleProbeIntervalMs, IdleProbeIntervalMs);
        }

        public void SetProbingEnabled(bool enabled) { _probeEnabled = enabled; }
        public void UpdateProbeTarget(string host, int port) { _probeHost = host ?? string.Empty; _probePort = port; }

        public void ScheduleFastProbe(int delayMs, bool allowOneShotWhenDisabled = false)
        {
            if (_disposed) return;
            if (allowOneShotWhenDisabled) Interlocked.Exchange(ref _oneShotWakeProbe, 1);
            long now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            long target = now + delayMs;
            long cur = Interlocked.Read(ref _nextFastProbeAtMs);
            if (cur > now && cur <= target) return; // Don't delay an already-sooner pending probe
            Interlocked.Exchange(ref _nextFastProbeAtMs, target);
            try { _healthTimer.Change(delayMs, IdleProbeIntervalMs); } catch { }
        }

        private void Attach(EventLogWatcher watcher, string source, bool readMessage, bool readXml)
        {
            if (watcher == null) return;
            watcher.EventRecordWritten += (s, e) =>
            {
                try
                {
                    using (var rec = e.EventRecord)
                    {
                        if (rec == null) return;
                        string payload = readXml ? (rec.ToXml() ?? string.Empty)
                                       : (readMessage ? (rec.FormatDescription() ?? string.Empty) : ("EventId:" + rec.Id));
                        Enqueue(source, rec.Id, payload);
                    }
                }
                catch { }
            };
            try { watcher.Enabled = true; } catch { }
        }

        public void Enqueue(string source, int eventId, string payload)
        {
            if (_disposed) return;
            _queue.Enqueue(new GuardSignal
            {
                Source = source,
                EventId = eventId,
                Payload = payload ?? string.Empty,
                TimestampUtc = DateTime.UtcNow
            });
            ScheduleWake();
        }

        public void ScheduleWake()
        {
            if (_disposed) return;
            if (Interlocked.Exchange(ref _wakeScheduled, 1) == 0)
            {
                bool posted = false;
                try
                {
                    if (_postToUi != null)
                    {
                        posted = _postToUi(() =>
                        {
                            Interlocked.Exchange(ref _wakeScheduled, 0);
                            if (!_disposed && _onWake != null) _onWake();
                        });
                    }
                }
                catch { posted = false; }
                if (!posted) Interlocked.Exchange(ref _wakeScheduled, 0);
            }
        }

        public GuardSignal TryDequeue()
        {
            GuardSignal s;
            return _queue.TryDequeue(out s) ? s : null;
        }

        public void ResetToIdleProbe()
        {
            if (_disposed) return;
            Interlocked.Exchange(ref _nextFastProbeAtMs, 0);
            try { _healthTimer.Change(IdleProbeIntervalMs, IdleProbeIntervalMs); } catch { }
        }

        private void StartRegistryWatcher()
        {
            _regThread = new Thread(() =>
            {
                IntPtr localKey = IntPtr.Zero;
                try
                {
                    if (RegOpenKeyEx(new UIntPtr(0x80000001u), WinInetProxyAdapter.DefaultSubKey, 0, 0x0010, out localKey) != 0)
                        return;

                    using (var ev = new AutoResetEvent(false))
                    {
                        var handles = new WaitHandle[] { ev, _stopEvent.WaitHandle };
                        while (!_disposed)
                        {
                            int rc = RegNotifyChangeKeyValue(localKey, false, 0x00000004u, ev.SafeWaitHandle.DangerousGetHandle(), true);
                            if (rc != 0) break;
                            int idx = WaitHandle.WaitAny(handles);
                            if (idx == 1 || _disposed) break;
                            // Wait briefly BEFORE reading so multi-value WinINET writes settle first
                            if (_stopEvent.Wait(120)) break;
                            Enqueue("ProxyRegChanged", 0, "RegistryChanged");
                        }
                    }
                }
                catch { }
                finally
                {
                    if (localKey != IntPtr.Zero) { try { RegCloseKey(localKey); } catch { } }
                }
            });
            _regThread.IsBackground = true;
            _regThread.Start();
        }

        private void OnHealthTick(object state)
        {
            bool hasOneShot = Volatile.Read(ref _oneShotWakeProbe) == 1;
            if (_disposed || (!_probeEnabled && !hasOneShot)) return;
            if (Interlocked.Exchange(ref _probeBusy, 1) != 0) return;
            try
            {
                bool consumedOneShot = Interlocked.Exchange(ref _oneShotWakeProbe, 0) == 1;
                bool probingEnabled = _probeEnabled;
                if (!probingEnabled && !consumedOneShot) return;
                Interlocked.Exchange(ref _nextFastProbeAtMs, 0);
                ProbeOutcome outcome = DnsTcpReachabilityProbe.ProbeHostOutcome(
                    _probeHost, _probePort, _probeTimeoutMs, DnsTcpReachabilityProbe.ResolveIPv4WithOptions, false);
                if (!probingEnabled)
                {
                    if (outcome == ProbeOutcome.Throttled)
                    {
                        Interlocked.Exchange(ref _oneShotWakeProbe, 1);
                        try { _healthTimer.Change(FastConfirmIntervalMs, IdleProbeIntervalMs); } catch { }
                        return;
                    }
                    Enqueue("SystemResumedProbe", outcome == ProbeOutcome.Reachable ? 1 : 0, outcome == ProbeOutcome.Reachable ? "TcpOk" : "TcpTimeout");
                    return;
                }
                if (outcome == ProbeOutcome.Throttled)
                {
                    // Do NOT emit a false HealthFail when background DNS slots are saturated
                    int nextMs = _lastProbeOk ? IdleProbeIntervalMs : FastConfirmIntervalMs;
                    try { _healthTimer.Change(nextMs, IdleProbeIntervalMs); } catch { }
                    return;
                }
                if (outcome == ProbeOutcome.Unreachable)
                {
                    _lastProbeOk = false;
                    try { _healthTimer.Change(FastConfirmIntervalMs, IdleProbeIntervalMs); } catch { }
                    Enqueue("HealthFail", 0, "TcpTimeout");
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
                        Enqueue("HealthOkQuiet", 0, "TcpOk");
                    }
                }
            }
            finally
            {
                Interlocked.Exchange(ref _probeBusy, 0);
            }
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
            bool joined = true;
            try { if (_regThread != null && _regThread.IsAlive) joined = _regThread.Join(500); } catch { joined = false; }
            if (joined) { try { _stopEvent.Dispose(); } catch { } }
        }
    }
}
