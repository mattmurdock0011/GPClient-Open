# GPClient Open

Open-source, cross-platform desktop VPN client built with **Rust**, **Tauri v2**, and **React / TypeScript**, powered by **OpenConnect**.

Designed for connecting cleanly to multiple corporate VPN servers (including **Palo Alto GlobalProtect** gateways with SMS/OTP 2FA) with OS-native encrypted password storage, zero console flicker, and full bilingual (**Turkish / English**) Light & Dark themes.

---

## Features

- **Multi-Server & Multi-Protocol Profiles** — Store and switch between unlimited VPN profiles across all OpenConnect-supported protocols:
  | Protocol | OpenConnect Flag |
  | --- | --- |
  | Palo Alto GlobalProtect (Portal & Direct Gateway) | `--protocol=gp` (`--usergroup=gateway`) |
  | Cisco AnyConnect / OpenConnect | `--protocol=anyconnect` |
  | Fortinet FortiGate SSL VPN | `--protocol=fortinet` |
  | Ivanti / Pulse Connect Secure | `--protocol=pulse` |
  | Juniper Network Connect | `--protocol=nc` |
  | F5 BIG-IP APM | `--protocol=f5` |
  | Array Networks SSL VPN | `--protocol=array` |

- **OS-Native Encrypted Credential Vault** — Passwords are never written to JSON or disk in plaintext. Stored via [`keyring`](https://crates.io/crates/keyring):
  - **Windows:** Windows Credential Manager (DPAPI)
  - **macOS:** Keychain Services
  - **Linux:** Secret Service (GNOME Keyring / KWallet)
- **Inline SMS / OTP Two-Factor Flow** — Automatically submits username & keychain password, surfaces an auto-focused inline verification card when the gateway triggers an SMS/OTP challenge, and shows live VPN IP, tunnel mode (`ESP` / `TLS`), and session timer in a single status card.
- **Hidden Windows ConPTY Bridge** — Runs `openconnect.exe` inside a hidden Windows Pseudo Console (`ConPTY`) so interactive prompts flush with zero C-stdio buffering and **Disconnect** delivers a genuine `Ctrl+C` (`0x03`) so `vpnc-script-win.js` cleanly restores routes and DNS.
- **Complete Settings Suite**
  - **General:** Light / System / Dark theme, instant **Türkçe / English** language toggle, System Tray mode, login & launch preferences.
  - **Connection:** System VPN / Local Proxy, Reported OS (`Windows` / `Linux` / `macOS`), custom Client Version, Gateway selection, IP preference, IPv4-Only, Force TCP (`--no-dtls`), Disable XML POST (`--no-xmlpost`), and advanced tunables (`Hostname`, `Reconnect Timeout`, `MTU`, `DPD`).
  - **Host Profile (HIP):** HIP reporting toggle, automatic or custom `--csd-wrapper` script, and dry-run XML preview.
  - **Authentication:** Remember usernames, OS Keychain password saving, session cookies, browser SSO selector, and `.p12`/`.pem` Client Certificate identity.
  - **SSL/TLS:** Certificate validation options and per-profile trusted server certificate pins (`pin-sha256:...`).
  - **Diagnostics:** Log verbosity (`Error`–`Trace`), live log viewer, log file reveal in Explorer/Finder, and safe settings reset preserving profiles, credentials, and certificates.
- **System Tray & Responsive UI** — Compact tray control menu, keyboard-accessible custom dropdowns (`↑/↓/Home/End/Enter/Esc`), native `<dialog>` modals, and responsive layout down to `375px`.

---

## Architecture

```text
GPClient-Open/
├── src/                      # React 19 + TypeScript + semantic CSS tokens (TR / EN, Light / Dark)
│   ├── components/           # ConnectView, SettingsView (7 tabs), ProfileDialog, AppSelect, LogsDialog
│   ├── i18n/                 # Turkish (tr.ts) & English (en.ts) dictionaries
│   ├── services/             # Tauri IPC bridge + standalone browser preview adapter
│   └── styles/               # tokens.css & responsive app.css
└── src-tauri/                # Rust (Edition 2024) + Tauri v2 backend
    └── src/
        ├── backend/
        │   ├── mod.rs        # Platform-agnostic VpnBackend trait (Desktop + Mobile seam)
        │   ├── conpty_win.rs # Native Win32 ConPTY runner (zero buffering, clean Ctrl+C)
        │   ├── pty_unix.rs   # macOS & Linux process runner (clean SIGINT teardown)
        │   └── openconnect.rs# OpenConnect protocol & challenge/SMS state machine
        ├── storage.rs        # JSON profile/settings store + OS Keyring vault
        ├── commands.rs       # Tauri v2 IPC commands
        └── lib.rs            # Tauri builder & system tray integration
```

---

## Prerequisites & Build

### 1. Install OpenConnect
- **Windows:** `choco install openconnect` (includes Wintun driver & `vpnc-script-win.js`)
- **macOS:** `brew install openconnect`
- **Linux (Debian/Ubuntu):** `sudo apt install openconnect`

### 2. Toolchain
- **Rust** `1.85+` (tested on `1.101.0`, Edition 2024)
- **Node.js** `20+` & `npm`
- **Windows:** Visual Studio Build Tools (MSVC) + WebView2 (pre-installed on Windows 11)
- **Linux:** `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libsecret-1-dev`

### 3. Build & Run
```bash
npm install

# Run in development mode
npm run tauri dev

# Build optimized production executable
npm run tauri build

# Run Rust unit & ConPTY tests
cd src-tauri && cargo test --lib
```

> **Windows Elevation Note:** Creating a Wintun virtual adapter and configuring system routes requires Administrator privileges. Release builds automatically embed a Windows UAC `requireAdministrator` manifest (`src-tauri/windows-app.manifest`).

---

## Mobile Roadmap (Android & iOS)

The frontend is responsive down to `375px` with touch-friendly targets, and the Rust backend isolates tunnel execution behind the `VpnBackend` trait (`src-tauri/src/backend/mod.rs`):

- **Android:** Implement `VpnBackend` over Android `VpnService` + NDK-compiled `libopenconnect` JNI bridge (`npx tauri android init`).
- **iOS (iPhone):** Implement `VpnBackend` over Apple `NEPacketTunnelProvider` Network Extension + static ARM64 `libopenconnect` built and signed via Xcode on macOS (`npx tauri ios init`).

---

## Disclaimer & License

GPClient Open is an independent open-source project and is not affiliated with or endorsed by Palo Alto Networks, Inc., Cisco Systems, or Fortinet.

Licensed under **GPL-3.0-or-later**. See [LICENSE](LICENSE) for details.
