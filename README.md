<div align="center">
  <img src="public/app-icon.png" alt="GPClient Open Icon" width="92" height="92" />
  <h1>GPClient Open</h1>
  <p>
    <strong>Open-source, cross-platform Desktop &amp; Android corporate VPN client built with Rust, Tauri v2, and React 19.</strong>
  </p>
  <p>
    <a href="https://github.com/mattmurdock0011/GPClient-Open/actions/workflows/ci.yml"><img src="https://github.com/mattmurdock0011/GPClient-Open/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="https://github.com/mattmurdock0011/GPClient-Open/releases/latest"><img src="https://img.shields.io/github/v/release/mattmurdock0011/GPClient-Open" alt="Latest Release" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-GPL--3.0-blue.svg" alt="License: GPL-3.0" /></a>
    <img src="https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-10b981" alt="Platforms" />
  </p>
  <p>
    <a href="https://github.com/mattmurdock0011/GPClient-Open/releases/latest"><strong>Download Latest Release</strong></a> •
    <a href="CHANGELOG.md">Changelog</a> •
    <a href="PRIVACY.md">Privacy Policy</a> •
    <a href="SECURITY.md">Security</a> •
    <a href="CONTRIBUTING.md">Contributing</a> •
    <a href="docs/IOS_BUILD_GUIDE.md">iOS Guide</a> •
    <a href="docs/PLAY_STORE_CHECKLIST.md">Play Store Guide</a>
  </p>
</div>

---

**GPClient Open** brings fast, clean multi-server corporate VPN management to **Windows, macOS, Linux, and Android** (no root required) with **full 7/7 protocol parity across Desktop and rootless Android** — supporting **Palo Alto GlobalProtect** (first-login single-SMS auth, SAML/SSO, real HIP reporting, UDP ESP + GPST TLS), **Cisco AnyConnect**, **Fortinet FortiGate SSL VPN**, **Ivanti / Pulse Connect Secure**, **Juniper Network Connect**, **F5 BIG-IP APM**, and **Array Networks SSL VPN**.

Built with hardware-backed encrypted credential storage, **built-in RFC 6238 TOTP zero-click 2FA & QR scanner**, live tunnel route/DNS inspection, 60-second bandwidth sparkline, `Ctrl/Cmd+K` Command Palette, PC ↔ Phone QR transfer, encrypted `.gpclient` backups, and **5-language automatic OS localization** (`EN`, `DE`, `ES`, `FR`, `TR` — defaulting globally to English).

---

## Screenshots

| Desktop — Connected Telemetry & Tunnel Inspector | Desktop — Settings & About |
| :---: | :---: |
| ![Desktop Connected](docs/screenshots/desktop-connect.png) | ![Desktop About](docs/screenshots/desktop-about.png) |

| Android — Material 3 VPN | Android — Settings Index |
| :---: | :---: |
| <img src="docs/screenshots/mobile-connect.png" alt="Mobile VPN" width="280" /> | <img src="docs/screenshots/mobile-settings.png" alt="Mobile Settings" width="280" /> |

---

## Downloads & Verification

All official installers, portable archives, and signed Android APKs are published on [**GitHub Releases**](https://github.com/mattmurdock0011/GPClient-Open/releases/latest) alongside cryptographic **`SHA256SUMS.txt`** checksums:

| Platform | Formats | Notes |
| --- | --- | --- |
| **Windows (x64)** | `.exe` (NSIS), `.msi`, **Portable `.zip`** | Built-in SHA-256-verified OpenConnect + Wintun runtime (zero-setup / offline ready) & in-app SHA-256 updater |
| **macOS** | Apple Silicon (`arm64`) `.dmg` & Intel (`x64`) `.dmg` | Install OpenConnect via `brew install openconnect` |
| **Linux (x64)** | `.AppImage`, `.deb`, `.rpm` | Install OpenConnect via `sudo apt install openconnect` |
| **Android (ARM64 + ARMv7)** | Signed Universal `.apk` (Play Store `.aab` via `--play-store`) | Rootless `VpnService` engine + direct in-app SHA-256 & signing-cert-verified APK updater (zero external binaries required) |
| **iOS (iPhone / iPad)** | Source Foundation (`NEPacketTunnelProvider` + Rust FFI) | Build & sign on macOS with Xcode — see [`docs/IOS_BUILD_GUIDE.md`](docs/IOS_BUILD_GUIDE.md) |

```bash
# Verify any downloaded release artifact against SHA256SUMS.txt
sha256sum -c --ignore-missing SHA256SUMS.txt
```

---

## Key Features

### Authentication, 2FA & Security
- **Built-In RFC 6238 TOTP Authenticator, QR Scanner & Live Code Widget:** Scan corporate Okta / Microsoft / Google Authenticator `otpauth://` QR codes from camera or gallery (or paste Base32 secrets) into the OS Keychain / hardware `AndroidKeyStore`. Auto-submits 6-digit TOTP codes during login on Desktop & Android and shows a click-to-copy live code with a 30-second countdown.
- **Native GlobalProtect Single-SMS & Embedded SAML/SSO (Desktop + Android):** Speaks official `PAN GlobalProtect` portal/gateway flows natively in Rust (`gp_auth.rs`) with persistent `host-id` and `portal-userauthcookie` handoff for single-SMS first-time logins, plus embedded `https://`-only SAML/SSO login windows on both Desktop (Tauri WebView) and Android (`FLAG_SECURE` `SamlAuthActivity` with automatic cookie wipe on close).
- **One-Click Live TLS Certificate Pin Inspector (`Fetch Pin`) & Per-Profile mTLS (`.p12` / `.pfx`):** Inspect any VPN server's TLS certificate live to extract its OpenConnect-exact X.509 SPKI `pin-sha256:` fingerprint, Subject/Issuer CN, and expiry date (even behind private corporate CAs or proxies), and attach per-profile `.p12`/`.pfx` client certificates with vault-encrypted passphrases.
- **Enterprise Managed Deployment (`managed-profiles.json`) & CLI / Deep-Link Control:** Deploy read-only corporate profiles and locked security policies (`ignoreCertErrors: false`, `allowDesktopHooks: false`, mandatory pins) via GPO, Intune, or MDM, and script Desktop connections with `--connect "Profile"`, `--disconnect`, or `gpclient://connect?profile=...`.
- **Real GlobalProtect HIP Submission (Desktop + Android):** Computes RFC 1321 MD5 host posture hashes and answers `hipreportcheck.esp` / submits `hipreport.esp` XML natively in Rust.
- **OS Keychain, Hardware Vault & Biometric Lock:** Desktop uses Windows Credential Manager, macOS Keychain, and Linux Secret Service (`keyring`); Android encrypts credentials with hardware-backed `AndroidKeyStore` AES-256-GCM keys and supports optional `BiometricPrompt` lock.
- **Play Store–Safe Android SMS OTP Auto-Fill:** Uses Google Play Services **SMS User Consent API** with **zero SMS runtime permissions** to pre-fill 4–8 digit OTP codes.

### Networking, Routing & Diagnostics
- **Live Tunnel Inspector & 60s Bandwidth SVG Sparkline:** Expand *Tunnel Details* while connected to inspect real-time Gateway IP, MTU, active VPN DNS servers, pushed Include/Exclude routes, and session expiry alongside a lightweight dual-line `↓/↑` SVG sparkline and `ms` gateway latency readout.
- **Allow Local LAN Access, Corporate Proxy (`--proxy`) & Hostname/CIDR Split Routes with Scoped Split-DNS (Desktop + Android):** Keep local printers, NAS, and LAN devices (`192.168.0.0/16`, `172.16.0.0/12`, `169.254.0.0/16`) reachable on full-tunnel VPNs, traverse restricted corporate HTTP/HTTPS/SOCKS5 proxies (`--proxy` with credential scrubbing across Desktop and all 7 Android engines), and define per-profile Include/Exclude routes using IPv4 CIDRs or RFC-1123 hostnames/URLs (`jira.company.com`) alongside custom DNS — including post-connect pure-Rust RFC 1035 split-DNS resolution, dynamic `/32` routes, and exact-FQDN Windows NRPT rules cleaned up automatically on disconnect.
- **Session Expiry Monitor & One-Click Refresh:** Tracks gateway session lifetimes (`Session authentication will expire at ...` / `Tunnel timeout`), sends a native Desktop warning before expiration (configurable 5–30 min), and surfaces a live countdown with a one-click **Refresh Session** button inside the VPN status card.
- **Opt-In Desktop Automation Hooks (Post-Connect / Post-Disconnect):** Optionally mount corporate network shares (`net use`), start SSH tunnels, or clean up resources automatically on connect/disconnect (disabled globally by default, 30s timeout, scrubbed output, never imported via QR codes).
- **Parallel Gateway Latency Probe (`ms`):** Measures TCP/443 RTT across all portal gateways in parallel inside the manual gateway picker and cached gateway view.
- **One-Click Connection & DNS/IPv6 Leak Self-Test + Session History Summary:** Verifies public IPv4 exit address, IPv6 exposure, active DNS resolvers, and gateway reachability; summarizes the last 30 sessions (*Total Time*, *Total Traffic*, *Avg Latency*) and exports scrubbed `.txt` diagnostics reports with secrets automatically redacted.
- **Trusted Wi-Fi Automation & Sleep/Wake Auto-Recovery:** Automatically disconnect on trusted home/office Wi-Fi or auto-connect on untrusted Wi-Fi; Desktop detects system sleep/suspend and recovers dropped tunnels automatically.

### Multi-Profile Productivity & Transfer
- **Command Palette (`Ctrl/Cmd+K`) & Dynamic System Tray:** Search/switch servers, copy your assigned VPN IP (UI + tray), jump to settings, or trigger diagnostics from the keyboard; Desktop tray features a live 32×32 state-colored shield icon, one-click server switcher, OS login autostart (`--minimized`), native notifications, and global toggle hotkey (`Ctrl/Cmd+Alt+V`).
- **Environment Tags, Pinning, Auto-Connect & Cloning:** Pin favorite servers to the top of both the server list and tray menu, label profiles as `Production`, `Staging`, `Client`, or `Personal` with instant filter chips, enable *Auto-Connect on Launch*, and clone profiles (with vault credentials) in one click.
- **OpenConnect CLI & Cisco AnyConnect XML Importer:** Paste an existing `openconnect --protocol=...` command or upload an official Cisco `.xml` profile file to create or batch-import profiles immediately.
- **QR Transfer & Encrypted Multi-Profile Backup (`.gpclient`):** Share any profile via QR code or `gpclient://import?...` link with optional **AES-256-GCM 8-digit PIN (PBKDF2-SHA256 600k)** password protection, or back up/restore all profiles in a single **PBKDF2-SHA256 (600k iterations) + AES-256-GCM** `.gpclient` file.
- **5-Language Global Auto-Locale (`EN`, `DE`, `ES`, `FR`, `TR`):** Automatically follows the OS/device language (English default globally) with instant switching in *Settings → General*.

### Native Android Client (No Root Required)
- **7 Pure-Rust Rootless VPN Engines (Full Desktop Parity):** GlobalProtect **UDP ESP (RFC 4303)** with automatic GPST TLS fallback, **Cisco AnyConnect CSTP**, **Fortinet FortiGate PPP-over-TLS**, **Ivanti / Pulse Connect Secure IF-T/TLS**, **Juniper Network Connect oNCP TLS**, **F5 BIG-IP APM PPP-over-TLS**, and **Array Networks TLS Tunnel** — all with X.509 SPKI `pin-sha256` certificate pinning, automatic RFC 6238 TOTP / SMS 2FA, custom split routes, and Live Tunnel Inspector telemetry.
- **Active-Session Kill Switch & Per-App Split Tunneling:** Full IPv4 tunnel enforcement with split-app bypass disabled, IPv6 leak blocking (`::/0`), sink DNS fallback, and Play Store–compliant *All / Exclude / Only Selected* per-app routing.
- **Quick Settings Tile, Notification Disconnect & Wi-Fi ↔ Cellular Roaming:** Control VPN from Android Quick Settings, disconnect straight from the notification, and keep sessions alive seamlessly across network switches (`NetworkCallback`).

---

## Supported Protocols

| Protocol | OpenConnect Flag | Desktop | Android (Rootless) |
| --- | --- | :---: | :---: |
| Palo Alto GlobalProtect (Portal, Gateway, SAML, HIP) | `--protocol=gp` | Full | Native UDP ESP + GPST TLS |
| Cisco AnyConnect / OpenConnect | `--protocol=anyconnect` | Full | Native CSTP TLS |
| Fortinet FortiGate SSL VPN | `--protocol=fortinet` | Full | Native PPP-over-TLS |
| Ivanti / Pulse Connect Secure | `--protocol=pulse` | Full | Native IF-T/TLS |
| Juniper Network Connect | `--protocol=nc` | Full | Native oNCP TLS |
| F5 BIG-IP APM | `--protocol=f5` | Full | Native PPP-over-TLS |
| Array Networks SSL VPN | `--protocol=array` | Full | Native TLS Tunnel |

---

## Architecture

```text
GPClient-Open/
├── public/
│   └── app-icon.png                   # Brand icon asset & web favicon
├── src/                               # React 19 + TypeScript + Vite 8 + semantic CSS tokens
│   ├── components/                    # ConnectView, SettingsView, ProfileDialog, CommandPalette, QrTransferDialogs, BackupDialog, AppSelect, LogsDialog
│   ├── utils/                         # qrProfile.ts, backupVault.ts (Web Crypto AES-256-GCM), profileImport.ts (CLI & Cisco XML)
│   ├── i18n/                          # 5-language global dictionaries (en, de, es, fr, tr)
│   ├── services/                      # Tauri IPC bridge + standalone browser preview adapter
│   └── styles/                        # tokens.css & responsive Desktop + Material 3 Mobile CSS
├── scripts/
│   ├── sync-android-project.mjs       # Reproducible sync of Android Kotlin, manifest, Adaptive Icons, ProGuard & Gradle config
│   └── sync-ios-project.mjs           # Reproducible sync of iOS PacketTunnelProvider, Keychain/Face ID & entitlements
├── src-tauri/                         # Rust (Edition 2024) + Tauri v2 backend
│   ├── icons/                         # Windows .ico, macOS .icns, Linux PNGs & Android Adaptive Icon mipmaps
│   ├── embedded/                      # SHA-256-verified Windows x64 OpenConnect + Wintun bundle & THIRD_PARTY_LICENSES.txt
│   ├── ios-vpn-src/                   # Tracked iOS Network Extension (PacketTunnelProvider.swift, IosVpnManager, IosSecurityBridge, C header, entitlements)
│   ├── android-vpn-src/               # Tracked Android Kotlin sources, manifest, ProGuard & vector icons
│   │   ├── MainActivity.kt            # Edge-to-edge WindowInsetsCompat + Quick Settings intent handler
│   │   ├── GpVpnService.kt            # VpnService, Split Tunneling, active-session Kill Switch, notification Disconnect & roaming
│   │   ├── GpQuickSettingsTileService.kt # Android Quick Settings Tile
│   │   ├── SecurityBridge.kt          # Hardware AndroidKeyStore AES-256-GCM vault & BiometricPrompt
│   │   ├── VpnBridge.kt               # Kotlin <-> Rust JNI bridge (TUN, apps, Wi-Fi SSID, tile state, locale, roaming, SAML)
│   │   ├── SamlAuthActivity.kt        # Embedded FLAG_SECURE Android SAML/SSO WebView with automatic cookie wipe
│   │   └── SmsConsentBridge.kt        # Google Play Services SMS User Consent OTP bridge
│   └── src/
│       ├── backend/
│       │   ├── mod.rs                 # Platform-agnostic VpnBackend trait
│       │   ├── gp_auth.rs             # GlobalProtect auth, SAML, RFC 1321 MD5, real HIP, OTP parser, SHA256SUMS & updater
│       │   ├── esp_proto.rs           # Pure-Rust RFC 4303 UDP ESP AES-CBC + HMAC-SHA1/SHA256 codec
│       │   ├── cstp_proto.rs          # Pure-Rust Cisco AnyConnect XML auth & CSTP STF frame codec
│       │   ├── fortinet_proto.rs      # Pure-Rust Fortinet FortiGate SSL VPN logincheck, XML & PPP-TLS codec
│       │   ├── pulse_proto.rs         # Pure-Rust Ivanti / Pulse Connect Secure DSID auth & IF-T/TLS codec
│       │   ├── nc_proto.rs            # Pure-Rust Juniper Network Connect oNCP KMP/TLV & record framing codec
│       │   ├── f5_proto.rs            # Pure-Rust F5 BIG-IP APM /my.policy, XML profile & PPP-over-TLS codec
│       │   ├── array_proto.rs         # Pure-Rust Array Networks SSL VPN login, addrcfg & framed TLS codec
│       │   ├── ios_ffi.rs             # Cross-platform iOS NEPacketTunnelProvider IPC schema & C-ABI FFI bridge
│       │   ├── openconnect.rs         # Desktop OpenConnect runner, --proxy, Desktop hooks, expiry monitor, LAN bypass & telemetry
│       │   ├── gpst_android.rs        # All 7 pure-Rust rootless Android VPN engines + JNI VpnService bridge
│       │   ├── conpty_win.rs          # Native Win32 ConPTY runner (clean Ctrl+C teardown)
│       │   └── pty_unix.rs            # macOS & Linux process runner (clean SIGINT teardown)
│       ├── embedded_openconnect.rs    # Self-contained SHA-256-verified Windows x64 OpenConnect + Wintun runtime extractor
│       ├── totp.rs                    # Pure-Rust RFC 6238 TOTP (HMAC-SHA1 + Base32 / otpauth://)
│       ├── desktop_os.rs              # Desktop OS autostart, global shortcut, clipboard & native toast notifications
│       ├── diagnostics.rs             # Network/DNS/IPv6 leak test & sanitized diagnostics report builder
│       ├── managed_policy.rs          # Read-only IT managed-profiles.json policy engine & CLI/deep-link parser
│       ├── storage.rs                 # Config store, profile cloning & OS Keyring / AndroidKeyStore vault
│       ├── commands.rs                # Tauri v2 IPC commands (TOTP live code, gateway RTT probe, updates, biometrics, Wi-Fi)
│       └── lib.rs                     # Tauri builder, SAML WebView, Trusted Wi-Fi monitor & dynamic tray integration
├── .github/
│   ├── workflows/ci.yml               # Continuous cross-platform TypeScript & Rust unit test CI
│   ├── workflows/release.yml          # Automated Windows (Installer + Portable ZIP), macOS, Linux, Android & SHA256SUMS release pipeline
│   └── ISSUE_TEMPLATE/                # Structured bug report & feature request forms
├── PRIVACY.md                         # Privacy policy (zero telemetry)
├── SECURITY.md                        # Security architecture & responsible vulnerability disclosure
└── CONTRIBUTING.md                    # Developer setup, guidelines & PR checklist
```

---

## Prerequisites & Build

### Desktop (Windows, macOS, Linux)

#### 1. OpenConnect Runtime
- **Windows (x64):** **Zero setup required** — official builds bundle a self-contained, SHA-256-verified OpenConnect + Wintun runtime directly inside the app (works offline and on restricted corporate networks; you can still select a custom `openconnect.exe` under *Settings → Diagnostics*).
- **macOS:** `brew install openconnect`
- **Linux (Debian/Ubuntu):** `sudo apt install openconnect`

#### 2. Build & Test
```bash
npm ci
npm run tauri dev
npm run tauri build

# Typecheck & bundle frontend
npm run build

# Run Rust checks & unit tests (63 tests on Windows x64)
cd src-tauri
cargo clippy --all-targets -- -D warnings
cargo test --lib
```

### Android (Signed APK & Play Store AAB)
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
npx tauri android init --ci

# Direct GitHub Release APK (enables SHA-256 + signing-cert in-app APK updates)
node scripts/sync-android-project.mjs
npx tauri android build --apk --target aarch64 --target armv7

# Google Play Store Upload Bundle (.aab — strips REQUEST_INSTALL_PACKAGES and disables self-update)
node scripts/sync-android-project.mjs --play-store
npx tauri android build --aab --target aarch64 --target armv7
```

Create a gitignored `src-tauri/gen/android/keystore.properties` for local signing, or configure `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` in GitHub Repository Secrets for automated signed Android CI releases.

---

## Disclaimer & License

GPClient Open is an independent open-source project and is not affiliated with or endorsed by Palo Alto Networks, Inc., Cisco Systems, Fortinet, Ivanti, Juniper Networks, F5, or Array Networks.

Licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE) for details.
