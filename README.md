# GPClient Open

[![CI](https://github.com/mattmurdock0011/GPClient-Open/actions/workflows/ci.yml/badge.svg)](https://github.com/mattmurdock0011/GPClient-Open/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mattmurdock0011/GPClient-Open)](https://github.com/mattmurdock0011/GPClient-Open/releases/latest)
[![License: GPL-3.0](https://img.shields.io/badge/License-GPL--3.0-blue.svg)](LICENSE)

Open-source, cross-platform **Desktop & Android** VPN client built with **Rust**, **Tauri v2**, and **React 19 / TypeScript**, supporting **Palo Alto GlobalProtect** (single-SMS auth, SAML/SSO, real HIP reporting, UDP ESP + GPST TLS), **Cisco AnyConnect** (Desktop + native Android CSTP), **Fortinet FortiGate SSL VPN** (Desktop + native Android PPP-TLS), and **Ivanti / Pulse Connect Secure** (Desktop + native Android IF-T/TLS), plus Juniper NC, F5, and Array on Desktop.

Designed for connecting cleanly to multiple corporate VPN servers with hardware-backed encrypted credential storage, **built-in RFC 6238 TOTP zero-click 2FA**, favorite pinning & auto-connect on launch, PC ↔ Phone QR profile transfer, encrypted `.gpclient` multi-profile backups, live traffic & latency telemetry, one-click DNS/IPv6 leak diagnostics, native Material 3 mobile UI, and **5-language global auto-locale** (`EN`, `DE`, `ES`, `FR`, `TR` — defaulting globally to English).

**Latest Releases (Windows Installer & Portable ZIP, macOS, Linux, Android):** [GitHub Releases](https://github.com/mattmurdock0011/GPClient-Open/releases/latest)  
**Privacy Policy:** [PRIVACY.md](PRIVACY.md) • **Security:** [SECURITY.md](SECURITY.md) • **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) • **Play Store Guide:** [docs/PLAY_STORE_CHECKLIST.md](docs/PLAY_STORE_CHECKLIST.md)

---

## Screenshots

| Desktop — Connected Telemetry | Desktop — Settings & About |
| :---: | :---: |
| ![Desktop Connected](docs/screenshots/desktop-connect.png) | ![Desktop About](docs/screenshots/desktop-about.png) |

| Android — Material 3 VPN | Android — Settings Index |
| :---: | :---: |
| <img src="docs/screenshots/mobile-connect.png" alt="Mobile VPN" width="280" /> | <img src="docs/screenshots/mobile-settings.png" alt="Mobile Settings" width="280" /> |

---

## Features

- **Live Tunnel Inspector, 60s Bandwidth Sparkline & Session Traffic Summary** — Expand *Tunnel Details* while connected to inspect real-time Gateway IP, MTU, active VPN DNS servers, pushed Include/Exclude routes, and session expiry alongside a lightweight SVG bandwidth sparkline and aggregated Session History totals.
- **OpenConnect CLI / Cisco XML Import & Environment Tags (`Prod / Staging / Client / Personal`)** — Import servers instantly from `openconnect` terminal commands or Cisco AnyConnect `.xml` profile files, and organize multi-account profiles with color-coded environment badges and instant filter chips.
- **Built-In RFC 6238 TOTP Authenticator, QR Scanner & Live Code Widget** — Scan corporate `otpauth://` QR codes from camera or gallery (or paste Base32 secrets) into the OS Keychain / hardware `AndroidKeyStore`, view & copy live 6-digit TOTP codes with a 30s countdown, and enjoy zero-click 2FA auto-submission on Desktop and Android.
- **Command Palette (`Ctrl/Cmd+K`), Favorite Pinning, Copy VPN IP & Dynamic System Tray** — Search/switch servers or actions from the keyboard, duplicate profiles in one click, copy your VPN IP from the telemetry bar or Desktop tray, pin favorites to the top, enable startup auto-connect, OS login autostart, native notifications, and global hotkeys (`Ctrl/Cmd+Alt+V`).
- **Allow Local LAN Access & Hostname-Based Split Routes (Desktop + Android)** — Keep local printers, NAS, and LAN devices reachable (`192.168.0.0/16`, `172.16.0.0/12`, `169.254.0.0/16`) on full-tunnel VPNs, and configure per-profile Include/Exclude routes using IPv4 CIDRs or RFC-1123 hostnames (`jira.company.com`) alongside custom DNS.
- **5-Language Global Auto-Locale (`EN`, `DE`, `ES`, `FR`, `TR`)** — Automatically matches the device/OS locale across English, German, Spanish, French, and Turkish (defaulting worldwide to English), with instant switching in *Settings → General*.
- **One-Click Connection & DNS/IPv6 Leak Test + Session History** — Inspect public IPv4 exit address, IPv6 exposure, active DNS resolvers, and gateway TCP/443 latency right inside *Diagnostics*, review the last 30 VPN sessions, and export a sanitized `.txt` diagnostics report with credentials/cookies automatically redacted.
- **Per-Profile Custom Split Routes & Custom DNS (Desktop + Android)** — Configure custom Include CIDRs, Exclude CIDRs, and custom IPv4 DNS servers per profile under *Advanced Options*, applied natively on Android (`VpnService`) and Desktop (validated `vpnc-script` wrapper) and preserved in QR Share and `.gpclient` backups.
- **Live Gateway Latency (`ms`) & Sleep/Wake Auto-Recovery** — Live RTT (`ms`) readout alongside `↓ Download / ↑ Upload` traffic telemetry on Desktop and Android, plus cross-platform Desktop sleep/suspend jump detection and automatic tunnel recovery.
- **Native GlobalProtect Single-SMS & SAML/SSO Authentication** — Speaks official `PAN GlobalProtect` portal/gateway HTTP flows natively in Rust (`gp_auth.rs`) with persistent `host-id` and `portal-userauthcookie` handoff for **single-SMS first-time logins**, plus built-in **SAML / SSO** support (dedicated Desktop SSO WebView capturing `globalprotectcallback:` / `prelogin-cookie`, plus mobile SSO handoff).
- **Real GlobalProtect HIP Submission (Desktop + Android)** — Computes RFC 1321 MD5 host identity hashes and automatically answers `hipreportcheck.esp` / submits `hipreport.esp` posture XML natively in Rust on both Desktop and Android, updating *Last Submitted Report* live.
- **Native Android VPN Client (No Root Required)**
  - **Pure-Rust UDP ESP (RFC 4303) + GPST TLS Fallback (`esp_proto.rs` & `gpst_android.rs`):** High-throughput AES-128/256-CBC + HMAC-SHA1/SHA256-96 UDP ESP tunnel over Android `VpnService`, automatically falling back to GPST TLS if UDP/4501 is blocked.
  - **Built-In Cisco AnyConnect (`cstp_proto.rs`), Fortinet FortiGate (`fortinet_proto.rs`) & Ivanti / Pulse (`pulse_proto.rs`):** Rootless Android support for Cisco AnyConnect (XML POST + CSTP), Fortinet FortiGate (`/remote/logincheck` + PPP-over-TLS), and Ivanti / Pulse Connect Secure (`DSID` + 2FA + IF-T/TLS).
  - **Kill Switch & Always-On VPN:** Full IPv4 tunnel lock with split-app bypass disabled and IPv6 leak blocking (`::/0`), `SUPPORTS_ALWAYS_ON` manifest support + Always-On `GpVpnService` handling, and a one-tap *Open Android VPN Settings* button.
  - **Per-App Split Tunneling:** Route *All Apps*, *Exclude Selected*, or *Only Selected* Android apps via Play Store–compliant `<queries>` launcher enumeration.
  - **Hardware Vault (`AndroidKeyStore`) & Biometric Lock (`SecurityBridge.kt`):** Encrypts mobile credentials with hardware-backed `AndroidKeyStore` AES-256-GCM keys and supports optional `BiometricPrompt` lock on startup and password exports.
  - **Quick Settings Tile, Notification Disconnect & Wi-Fi ↔ Cellular Roaming:** Control VPN from Android Quick Settings (`GpQuickSettingsTileService.kt`), tap **Disconnect** right in the VPN notification, and recover automatically across Wi-Fi ↔ 4.5G/5G switches (`ConnectivityManager.NetworkCallback`).
  - **Play Store–Safe SMS OTP Auto-Fill (`SmsConsentBridge.kt`):** Uses **Google Play Services SMS User Consent API** with **zero SMS permissions** to pre-fill 4–8 digit Turkish/English OTP codes.
  - **Native Material 3 Mobile UI:** Edge-to-edge `WindowInsetsCompat`, Material 3 `TopAppBar`, 3-tab `BottomNavigationBar` (**VPN**, **Logs**, **Settings**), and edge-to-edge bottom sheets.
- **Trusted Wi-Fi Automation** — Configure trusted Wi-Fi SSIDs under *Settings → Connection* to automatically disconnect on office/home Wi-Fi or auto-connect when joining untrusted networks.
- **QR Code Transfer & Encrypted Multi-Profile Backup (`.gpclient`)**
  - Share any single profile via QR code or `gpclient://import?...` link with optional **AES-256-GCM 4-digit PIN** password protection (camera scan, gallery image decode, or link paste).
  - Export/restore all profiles in a single passphrase-protected **PBKDF2-SHA256 (200k iterations) + AES-256-GCM** `.gpclient` vault file.
- **Desktop In-App Updater & Windows OpenConnect Setup Helper**
  - Live GitHub Releases check in *Settings → About* with one-click download progress, **strict `SHA256SUMS.txt` cryptographic verification**, and automatic installer launch on Desktop.
  - One-click OpenConnect install helper and live **Rescan** button on Windows.
- **Multi-Protocol Matrix**
  | Protocol | OpenConnect Flag | Desktop | Android |
  | --- | --- | :---: | :---: |
  | Palo Alto GlobalProtect (Portal, Gateway, SAML) | `--protocol=gp` | Full | Native ESP + GPST |
  | Cisco AnyConnect / OpenConnect | `--protocol=anyconnect` | Full | Native CSTP |
  | Fortinet FortiGate SSL VPN | `--protocol=fortinet` | Full | Native PPP-TLS |
  | Ivanti / Pulse Connect Secure | `--protocol=pulse` | Full | Native IF-T/TLS |
  | Juniper Network Connect | `--protocol=nc` | Full | Planned |
  | F5 BIG-IP APM | `--protocol=f5` | Full | Planned |
  | Array Networks SSL VPN | `--protocol=array` | Full | Planned |

---

## Architecture

```text
GPClient-Open/
├── src/                               # React 19 + TypeScript + Vite 8 + semantic CSS tokens
│   ├── components/                    # ConnectView, SettingsView, ProfileDialog, QrTransferDialogs, BackupDialog, AppSelect, LogsDialog
│   ├── utils/                         # qrProfile.ts & backupVault.ts (Web Crypto AES-256-GCM)
│   ├── i18n/                          # 5-language global dictionaries (en, de, es, fr, tr)
│   ├── services/                      # Tauri IPC bridge + standalone browser preview adapter
│   └── styles/                        # tokens.css & responsive Desktop + Material 3 Mobile CSS
├── scripts/
│   └── sync-android-project.mjs       # Reproducible sync of Android Kotlin/manifest/resources/Gradle config
├── src-tauri/                         # Rust (Edition 2024) + Tauri v2 backend
│   ├── android-vpn-src/               # Tracked Android Kotlin sources, manifest, ProGuard & vector icons
│   │   ├── MainActivity.kt            # Edge-to-edge WindowInsetsCompat + Quick Settings intent handler
│   │   ├── GpVpnService.kt            # VpnService, Split Tunneling, notification Disconnect & NetworkCallback roaming
│   │   ├── GpQuickSettingsTileService.kt # Android Quick Settings Tile
│   │   ├── SecurityBridge.kt          # Hardware AndroidKeyStore AES-256-GCM vault & BiometricPrompt
│   │   ├── VpnBridge.kt               # Kotlin <-> Rust JNI bridge (TUN, apps, Wi-Fi SSID, tile state, roaming)
│   │   └── SmsConsentBridge.kt        # Google Play Services SMS User Consent OTP bridge
│   └── src/
│       ├── backend/
│       │   ├── mod.rs                 # Platform-agnostic VpnBackend trait
│       │   ├── gp_auth.rs             # GlobalProtect auth, SAML, RFC 1321 MD5, real HIP, OTP parser & updater
│       │   ├── esp_proto.rs           # Pure-Rust RFC 4303 UDP ESP AES-CBC + HMAC-SHA1/SHA256 codec
│       │   ├── cstp_proto.rs          # Pure-Rust Cisco AnyConnect XML auth & CSTP STF frame codec
│       │   ├── fortinet_proto.rs      # Pure-Rust Fortinet FortiGate SSL VPN logincheck, XML & PPP-TLS codec
│       │   ├── pulse_proto.rs         # Pure-Rust Ivanti / Pulse Connect Secure DSID auth & IF-T/TLS codec
│       │   ├── openconnect.rs         # Desktop OpenConnect runner + single-SMS + SAML + HIP + live telemetry
│       │   ├── gpst_android.rs        # Android ESP/GPST, AnyConnect CSTP & Fortinet PPP-TLS engine + JNI bridges
│       │   ├── conpty_win.rs          # Native Win32 ConPTY runner (clean Ctrl+C teardown)
│       │   └── pty_unix.rs            # macOS & Linux process runner (clean SIGINT teardown)
│       ├── totp.rs                    # Pure-Rust RFC 6238 TOTP (HMAC-SHA1 + Base32 / otpauth://)
│       ├── desktop_os.rs              # Desktop OS autostart, global shortcut & native toast notifications
│       ├── diagnostics.rs             # Network/DNS/IPv6 leak test & sanitized diagnostics report builder
│       ├── storage.rs                 # Config store + OS Keyring / AndroidKeyStore hardware vault
│       ├── commands.rs                # Tauri v2 IPC commands (updates, biometrics, Wi-Fi, setup helper)
│       └── lib.rs                     # Tauri builder, SAML WebView, Trusted Wi-Fi monitor & tray integration
└── .github/workflows/release.yml      # Multi-OS + Android automated release pipeline
```

---

## Prerequisites & Build

### Desktop (Windows, macOS, Linux)

#### 1. Install OpenConnect
- **Windows:** `choco install openconnect` (or use the built-in **Install OpenConnect** helper in the app)
- **macOS:** `brew install openconnect`
- **Linux (Debian/Ubuntu):** `sudo apt install openconnect`

#### 2. Build & Test
```bash
npm install
npm run tauri dev
npm run tauri build

# Run Rust unit tests (29 tests: Ivanti/Pulse IF-T, Tunnel Inspector, RFC 6238 TOTP, SHA256SUMS verifier, LAN bypass/hostname routes, ESP RFC 4303, AnyConnect CSTP, Fortinet PPP-TLS, SAML, HIP/MD5, diagnostics scrubber, OTP, semver, ConPTY)
cd src-tauri && cargo test --lib
```

### Android (Signed APK & Play Store AAB)
```bash
rustup target add aarch64-linux-android armv7-linux-androideabi
npx tauri android init --ci
node scripts/sync-android-project.mjs
npx tauri android build --apk --aab --target aarch64 --target armv7
```

Create a gitignored `src-tauri/gen/android/keystore.properties` for local signing, or configure `ANDROID_KEYSTORE_BASE64`, `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, and `ANDROID_KEY_PASSWORD` in GitHub Repository Secrets for automated signed Android CI releases.

---

## Disclaimer & License

GPClient Open is an independent open-source project and is not affiliated with or endorsed by Palo Alto Networks, Inc., Cisco Systems, or Fortinet.

Licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE) for details.
