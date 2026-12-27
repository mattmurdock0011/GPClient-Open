# GPClient Open

Open-source, cross-platform **Desktop & Android** VPN client built with **Rust**, **Tauri v2**, and **React 19 / TypeScript**, supporting **Palo Alto GlobalProtect** (native single-SMS authentication, real HIP reporting, and pure-Rust Android GPST tunnel) and all **OpenConnect** protocols.

Designed for connecting cleanly to multiple corporate VPN servers with OS-native encrypted password storage, single-SMS 2FA logins, PC ↔ Phone QR profile transfer, native Material 3 mobile UI, and full bilingual (**Türkçe / English**) Light & Dark themes.

**Latest Releases (Windows, macOS, Linux, Android):** [GitHub Releases](https://github.com/mattmurdock0011/GPClient-Open/releases/latest)

---

## Features

- **Native GlobalProtect Single-SMS Authentication** — Speaks official `PAN GlobalProtect` portal/gateway HTTP flows natively in Rust (`gp_auth.rs`) with persistent `host-id` and `portal-userauthcookie` handoff, so even **first-time portal connections** authenticate with a **single SMS/OTP** instead of prompting twice. Supports XML, JavaScript, and HTML-wrapped MFA challenges, encrypted portal session cookie caching, and automatic Portal fallback if gateways change.
- **Real GlobalProtect HIP Submission (Desktop + Android)** — Computes RFC 1321 MD5 host identity hashes and automatically answers `hipreportcheck.esp` / submits `hipreport.esp` posture XML natively in Rust on both Desktop and Android, updating *Last Submitted Report* live.
- **Native Android VPN Client (No Root Required)**
  - **Pure-Rust GPST SSL-VPN Tunnel (`gpst_android.rs` + `GpVpnService.kt`):** Establishes an encrypted TLS tunnel via `rustls` + `webpki-roots` over Android's native `VpnService` TUN interface with split include/exclude routes, custom DNS/MTU, 20-second DPD keepalive, and clean `/ssl-vpn/logout.esp` teardown.
  - **Quick Settings Tile & One-Tap Notification Disconnect:** Control VPN directly from the Android Quick Settings shade (`GpQuickSettingsTileService.kt`) or tap **Disconnect / Bağlantıyı Kes** directly in the persistent VPN notification.
  - **Wi-Fi ↔ Cellular Roaming Recovery:** Monitors physical network transitions via `ConnectivityManager.NetworkCallback` and re-establishes the GPST TLS stream reusing the active session cookie and TUN interface without requiring re-login or a new SMS.
  - **Play Store–Safe SMS OTP Auto-Fill (`SmsConsentBridge.kt`):** Uses **Google Play Services SMS User Consent API** — requires **zero SMS permissions** (`RECEIVE_SMS` not needed) and works with any corporate SMS gateway. One tap on Android's consent sheet extracts the 4–8 digit Turkish/English OTP code and pre-fills the input for confirmation.
  - **Native Material 3 Mobile UI:** Edge-to-edge `WindowInsetsCompat` (`systemBars | displayCutout | ime`) support, Material 3 `TopAppBar`, 3-tab `BottomNavigationBar` (**VPN**, **Logs**, **Settings**), edge-to-edge bottom-sheet modals, and automatic hiding of desktop-only settings on Android.
- **PC ↔ Phone QR Code Profile Transfer** — Share any VPN profile from Desktop to Mobile (or vice versa) via QR code or `gpclient://import?...` link:
  - Excludes passwords by default, or optionally encrypts the saved password with **AES-256-GCM (PBKDF2-SHA256, 100k iterations)** protected by a one-time 4-digit transfer PIN.
  - Supports live camera QR scanning, picking a QR screenshot from gallery, or pasting an exported link.
- **Live Auto-Update Check & Windows Setup Helper**
  - Built-in GitHub Releases version check in *Settings → About* (automatic background check toggle + manual **Check Now** button with direct release download).
  - One-click OpenConnect install helper and live **Rescan** button on Windows when `openconnect.exe` is not yet installed.
- **Multi-Server & Multi-Protocol Profiles**
  | Protocol | OpenConnect Flag | Desktop | Android |
  | --- | --- | :---: | :---: |
  | Palo Alto GlobalProtect (Portal & Direct Gateway) | `--protocol=gp` (`--usergroup=gateway`) | Full | Native GPST |
  | Cisco AnyConnect / OpenConnect | `--protocol=anyconnect` | Full | Planned |
  | Fortinet FortiGate SSL VPN | `--protocol=fortinet` | Full | Planned |
  | Ivanti / Pulse Connect Secure | `--protocol=pulse` | Full | Planned |
  | Juniper Network Connect | `--protocol=nc` | Full | Planned |
  | F5 BIG-IP APM | `--protocol=f5` | Full | Planned |
  | Array Networks SSL VPN | `--protocol=array` | Full | Planned |

- **Encrypted Credential Storage** — Passwords and cached session cookies are never written to profile config JSON:
  - **Windows:** Windows Credential Manager (DPAPI via [`keyring`](https://crates.io/crates/keyring))
  - **macOS:** Keychain Services
  - **Linux:** Secret Service (GNOME Keyring / KWallet)
  - **Android:** App-private File-Based Encrypted (FBE) internal storage vault
- **Hidden Windows ConPTY Bridge** — Runs `openconnect.exe` inside a hidden Windows Pseudo Console (`ConPTY`) with `--cookie-on-stdin` handoff so interactive prompts flush with zero buffering and **Disconnect** delivers a genuine `Ctrl+C` (`0x03`) so `vpnc-script-win.js` cleanly restores routes and DNS.

---

## Architecture

```text
GPClient-Open/
├── src/                               # React 19 + TypeScript + Vite 8 + semantic CSS tokens
│   ├── components/                    # ConnectView, SettingsView, ProfileDialog, QrTransferDialogs, AppSelect, LogsDialog
│   ├── utils/                         # qrProfile.ts (URI codec + Web Crypto AES-256-GCM PIN encryption)
│   ├── i18n/                          # Turkish (tr.ts) & English (en.ts) dictionaries
│   ├── services/                      # Tauri IPC bridge + standalone browser preview adapter
│   └── styles/                        # tokens.css & responsive Desktop + Material 3 Mobile CSS
├── scripts/
│   └── sync-android-project.mjs       # Reproducible sync of Android Kotlin/manifest/resources/Gradle config
├── src-tauri/                         # Rust (Edition 2024) + Tauri v2 backend
│   ├── android-vpn-src/               # Tracked Android Kotlin sources, manifest, ProGuard & vector icons
│   │   ├── MainActivity.kt            # Edge-to-edge WindowInsetsCompat + Quick Settings intent handler
│   │   ├── GpVpnService.kt            # VpnService, notification Disconnect action & NetworkCallback roaming
│   │   ├── GpQuickSettingsTileService.kt # Android Quick Settings Tile
│   │   ├── VpnBridge.kt               # Kotlin <-> Rust JNI bridge (TUN, tile state, disconnect, roaming)
│   │   └── SmsConsentBridge.kt        # Google Play Services SMS User Consent OTP bridge
│   └── src/
│       ├── backend/
│       │   ├── mod.rs                 # Platform-agnostic VpnBackend trait
│       │   ├── gp_auth.rs             # GlobalProtect auth, RFC 1321 MD5, real HIP submission, SMS OTP parser & update check
│       │   ├── openconnect.rs         # Desktop OpenConnect runner + single-SMS handoff + native HIP
│       │   ├── gpst_android.rs        # Pure-Rust Android GPST TLS tunnel + roaming reconnect + JNI callbacks
│       │   ├── conpty_win.rs          # Native Win32 ConPTY runner (clean Ctrl+C teardown)
│       │   └── pty_unix.rs            # macOS & Linux process runner (clean SIGINT teardown)
│       ├── storage.rs                 # Config store + OS Keyring / Android FBE vault
│       ├── commands.rs                # Tauri v2 IPC commands
│       └── lib.rs                     # Tauri builder, tray integration & platform lifecycle
└── .github/workflows/release.yml      # Multi-OS + Android automated release pipeline
```

---

## Prerequisites & Build

### Desktop (Windows, macOS, Linux)

#### 1. Install OpenConnect
- **Windows:** `choco install openconnect` (or use the built-in **Install OpenConnect** helper in the app)
- **macOS:** `brew install openconnect`
- **Linux (Debian/Ubuntu):** `sudo apt install openconnect`

#### 2. Toolchain
- **Rust** `1.85+` (Edition 2024, tested on `1.101.0`)
- **Node.js** `20+` & `npm`
- **Windows:** Visual Studio Build Tools (MSVC) + WebView2
- **Linux:** `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libsecret-1-dev`

#### 3. Build & Test
```bash
npm install

# Run in development mode
npm run tauri dev

# Build production installer / bundle
npm run tauri build

# Run Rust unit tests (14 tests: GlobalProtect auth, HIP XML/MD5, OTP parser, semver, ConPTY)
cd src-tauri && cargo test --lib
```

> **Windows Elevation Note:** Creating a Wintun virtual adapter and configuring system routes requires Administrator privileges. Release builds automatically embed a Windows UAC `requireAdministrator` manifest (`src-tauri/windows-app.manifest`).

---

### Android (Signed APK & Play Store AAB)

#### 1. Local Toolchain
- **JDK 21 LTS** (`JAVA_HOME`)
- **Android SDK** (`ANDROID_HOME`, `compileSdk = 36`, `targetSdk = 35`, `minSdk = 26`) & **Android NDK 27** (`NDK_HOME`)
- **Rust Android targets:**
  ```bash
  rustup target add aarch64-linux-android armv7-linux-androideabi
  ```

#### 2. Local Release Signing (Gitignored)
Create `src-tauri/gen/android/keystore.properties` (never commit this file):
```properties
storeFile=/absolute/path/to/your-release.keystore
storePassword=YOUR_STORE_PASSWORD
keyAlias=YOUR_KEY_ALIAS
keyPassword=YOUR_KEY_PASSWORD
```

#### 3. Sync & Build Universal ARM APK & AAB
```bash
npx tauri android init --ci
node scripts/sync-android-project.mjs
npx tauri android build --apk --aab --target aarch64 --target armv7
```

#### 4. Automated Signed Android Builds in GitHub Actions
`.github/workflows/release.yml` automatically builds and uploads the Android APK on every `v*` tag. To sign CI builds automatically, add these four repository secrets under **Settings → Secrets and variables → Actions**:

- `ANDROID_KEYSTORE_BASE64` — base64-encoded `.keystore` / `.jks` file
- `ANDROID_KEYSTORE_PASSWORD` — keystore password
- `ANDROID_KEY_ALIAS` — signing key alias
- `ANDROID_KEY_PASSWORD` — key password

If these secrets are not configured, CI still succeeds and uploads an unsigned APK so desktop releases are never blocked.

---

## iOS Roadmap

The Rust backend isolates tunnel transport behind `VpnBackend` (`src-tauri/src/backend/mod.rs`) and shares the platform-agnostic GlobalProtect authenticator (`gp_auth.rs`):

- **iOS / iPadOS:** Wire `VpnBackend` to Apple `NEPacketTunnelProvider` Network Extension using the existing pure-Rust GPST TLS tunnel, built and signed via Xcode on macOS (`npx tauri ios init`).

---

## Disclaimer & License

GPClient Open is an independent open-source project and is not affiliated with or endorsed by Palo Alto Networks, Inc., Cisco Systems, or Fortinet.

Licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE) for details.
