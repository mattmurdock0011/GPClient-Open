# iOS (iPhone / iPad) Build & Network Extension Guide

GPClient Open includes the pure-Rust protocol cores (all 7 enterprise protocols), C-ABI FFI bridge (`src-tauri/src/backend/ios_ffi.rs`), and Swift `NEPacketTunnelProvider` + hardware Keychain / Face ID sources under `src-tauri/ios-vpn-src/`.

Because Apple requires **Xcode on macOS** and an **Apple Developer Program** team with the **Network Extensions (`packet-tunnel-provider`)** capability to sign `.ipa` binaries, follow these steps on a Mac:

## 1. Prerequisites (macOS)
- Xcode 16+ with iOS 18+ SDK & Command Line Tools
- Rust toolchain with iOS targets:
  ```bash
  rustup target add aarch64-apple-ios aarch64-apple-ios-sim
  ```
- Paid Apple Developer account with App IDs:
  - Main App: `org.gpclientopen.desktop` (Capabilities: **Personal VPN**, **Network Extensions**, **App Groups**, **Keychain Sharing**)
  - Network Extension: `org.gpclientopen.desktop.PacketTunnel` (Capabilities: **Network Extensions**, **App Groups**, **Keychain Sharing**)
  - App Group: `group.org.gpclientopen.ios`

## 2. Initialize & Sync the Xcode Project
```bash
npm ci
npx tauri ios init --ci
node scripts/sync-ios-project.mjs
```

## 3. Attach the Packet Tunnel Extension Target in Xcode
1. Open `src-tauri/gen/apple/*.xcodeproj` in Xcode.
2. Add a **Network Extension → Packet Tunnel** target named `PacketTunnel` with bundle ID `org.gpclientopen.desktop.PacketTunnel`.
3. Add `PacketTunnelExtension/PacketTunnelProvider.swift`, `IosSecurityBridge.swift`, `Info.plist`, and `PacketTunnel.entitlements` to the `PacketTunnel` target.
4. Add `Sources/GPClientOpenVpnBridge/IosVpnManager.swift`, `IosSecurityBridge.swift`, and `GPClientOpen.entitlements` to the main app target.
5. Set the Objective-C Bridging Header for both targets to `gpclient_ios.h` and link the static Rust library (`libgpclient_open_lib.a`).
6. Select your Apple Developer Team under **Signing & Capabilities** for both targets.

## 4. Build & Distribute via TestFlight / App Store
```bash
npx tauri ios build --export-method app-store-connect
```
Then upload the signed `.ipa` using Xcode Organizer or `xcrun altool` / Transporter.
