# Cisco Proxy Guard

A lightweight, **zero-admin** native Windows 10/11 system tray app (~82 KB C# `.exe`) that automatically toggles your Windows manual HTTP proxy in lockstep with **Cisco Secure Client / AnyConnect VPN** — and recovers silently frozen phone-hotspot VPN tunnels without ever touching your corporate bypass list.

---

## Install (1 command — no git, no SDK, no admin, no SmartScreen)

Open **PowerShell** and run:

```powershell
irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/install.ps1 | iex
```

**What this does:**
1. Checks your installed version first — if already up to date, it skips rebuilding and ensures the app is running (safe to re-run anytime to update).
2. Downloads the 6 small C# source files into `%LOCALAPPDATA%\CiscoProxyGuard\` and compiles `CiscoProxyGuard.exe` locally in ~2 seconds using Windows' built-in `.NET Framework 4.x` compiler (`csc.exe`) — **zero Mark-of-the-Web, zero SmartScreen warning**.
3. Auto-detects your Windows manual proxy (`HKCU` `ProxyServer`) and installed Cisco VPN event log (Cisco 5.x or 4.x).
4. Adds a user-level Startup shortcut (`%APPDATA%\...\Startup\CiscoProxyGuard.lnk`) and launches the tray icon immediately.

### Uninstall (1 command)

```powershell
irm https://raw.githubusercontent.com/gerkim62/cisco-proxy-guard/main/uninstall.ps1 | iex
```

Stops the app, removes the Startup shortcut and `%LOCALAPPDATA%\CiscoProxyGuard\`, and leaves your current Windows proxy settings untouched.

---

## Why this exists

On corporate Windows laptops that use **Cisco Secure Client / AnyConnect** alongside a manual corporate HTTP proxy:

1. **Reconnect deadlock:** If Cisco connects or auto-reconnects while Windows Proxy is ON, the tunnel stalls until you toggle Proxy OFF and back ON after Cisco reaches `Connected`.
2. **Silent hotspot freezes:** When a phone hotspot pauses cellular data (e.g., an incoming phone call) while Wi-Fi stays attached, Cisco servers with `DPD=0s` stay stuck in `Connected` indefinitely. Recovering requires turning **Proxy OFF → disconnecting Wi-Fi → reconnecting Wi-Fi → waiting for Cisco `Connected` → turning Proxy ON**.

## How it works

- **Instant event-driven detection (0% idle polling):**
  - Subscribes to Cisco Event `3020` (`Connecting`, `Reconnecting`, `Connected`, `Disconnected`) and route-churn events (`2070`, `2071`, `2026`) on both **Cisco Secure Client 5.x** (`Cisco Secure Client - AnyConnect VPN`) and **Cisco AnyConnect 4.x** (`Cisco AnyConnect Secure Mobility Client`).
  - Subscribes to `WLAN-AutoConfig` Event XML (`8000`, `8001`, `8003`) so manual Wi-Fi switches yield immediately and never cause Wi-Fi tug-of-war.
  - Watches HKCU `Internet Settings` via `RegNotifyChangeKeyValue` — if **you** manually flip Windows Proxy, the guard immediately pauses and never fights you until you click **Resume** (or Cisco reconnects).
  - Respects lock screen (`WTSRegisterSessionNotification`), Modern Standby display-off (`GUID_CONSOLE_DISPLAY_STATE`), and wired Ethernet adapters.
- **Reliable Windows proxy switching (never touches `ProxyOverride` or `ProxyServer`):**
  - Uses `wininet.dll` `InternetSetOption(INTERNET_OPTION_PER_CONNECTION_OPTION, INTERNET_PER_CONNECTION_FLAGS_UI)` + `INTERNET_OPTION_SETTINGS_CHANGED` + `INTERNET_OPTION_REFRESH` + `WM_SETTINGCHANGE` broadcast so `ProxyEnable`, `DefaultConnectionSettings`, and `SavedLegacySettings` stay atomically in sync for browsers, Electron apps, and WinHTTP.
  - Bypasses Windows `Dnscache` negative-caching (900s `NXDOMAIN` trap) for unqualified short proxy hostnames via `dnsapi.dll` `DnsQuery_W` (`DNS_QUERY_BYPASS_CACHE`) using the active Cisco adapter's DNS suffix.
  - Safely auto-pauses if your PC uses a PAC-only URL, loopback proxy (`127.0.0.1` / `localhost`), GPO-locked proxy, or no manual proxy.

## Tray status & flyout panel

Left-click the **status dot** in the taskbar tray to open the Windows 11 flyout card (auto Dark/Light theme, DPI-aware, auto-hide taskbar safe). Right-click for extra actions including **Start with Windows**, **Refresh Proxy Only**, and **Open Log File**.

| Tray Dot | Card Status | Meaning | Primary Action |
|---|---|---|---|
| **Green** | `Proxy On · Cisco connected` | VPN connected and proxy verified reachable | `Check` (tests connection, shows latency) |
| **Gray** | `Proxy Off · Cisco disconnected` | VPN disconnected, direct internet | `Check` |
| **Blue** | `Proxy Off · Cisco reconnecting...` | Strict recovery sequence (`Proxy · Wi-Fi · Cisco · On`) | `Working...` |
| **Gray** | `Proxy Off · Waiting for Cisco sign-in` | Waiting >25s for Cisco MFA/login | `Reset Wi-Fi` |
| **Red** | `Cisco Stuck · Reset Wi-Fi to unstick` | Tunnel dead (gated or awaiting action) | `Reset Wi-Fi` |
| **Amber** | `Paused · Not watching Cisco` | Auto-proxy switched off by user | `Resume` |
| **Indigo** | `Proxy Off/On · Set by you · Paused` | Manual Windows proxy change detected | `Resume` |

## Optional CLI flags

```powershell
# Override the auto-detected proxy endpoint
CiscoProxyGuard.exe --host proxy.corp.example --port 8080

# Sync proxy state immediately on startup
CiscoProxyGuard.exe --sync
```

## Build & test from source

No Visual Studio or .NET SDK required — only Windows' built-in .NET Framework 4.x `csc.exe`:

```powershell
# Compile dist\CiscoProxyGuard.exe and run the hermetic C# test suite (100% offline, never touches live proxy/Wi-Fi)
.\build.ps1 -Test
```

### Project layout

```text
src/
  AssemblyInfo.cs      # Assembly metadata & version
  app.manifest         # asInvoker (zero admin), Win10/11 compatibility, DPI awareness
  GuardCore.cs         # Pure C# parsers & state machine (zero OS dependencies)
  WindowsAdapters.cs   # WinINET API, DNS bypass-cache probe, netsh WLAN, EventLogWatcher host
  TrayUi.cs            # Windows 11 tray dot, vector shield flyout card, WTS/Power hooks
  Program.cs           # Single-instance entry point, Startup shortcut helper, rotating log
tests/
  GuardCoreTests.cs    # Hermetic C# unit & isolated-registry contract tests
build.ps1              # Local compiler + test runner
install.ps1            # 1-line local-compile installer (no SmartScreen)
uninstall.ps1          # 1-line clean uninstaller
```

## Logs

Activity logs rotate automatically at 512 KB:

```text
%LOCALAPPDATA%\CiscoProxyGuard\watcher.log
```

## License

MIT — see [LICENSE](LICENSE).
