# iOS (iPhone / iPad) Network Extension Foundation Guide

> **Status: Developer Preview / Source Foundation.**  
> The pure-Rust protocol codecs (all 7 enterprise protocols), C-ABI validation/Keychain/biometric FFI (`src-tauri/src/backend/ios_ffi.rs`), and Swift `NEPacketTunnelProvider` / `IosVpnManager` / `IosSecurityBridge` scaffolding live under `src-tauri/ios-vpn-src/`. The native iOS packet-pumping loop and Xcode extension target linking require macOS + Apple Developer provisioning to complete and verify end-to-end before App Store / TestFlight distribution.

Because Apple requires **Xcode on macOS** and an **Apple Developer Program** team with the **Network Extensions (`packet-tunnel-provider`)** capability to compile and sign iOS VPN extensions, follow these steps on a Mac:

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
`sync-ios-project.mjs` copies the Swift sources, entitlements, and C-ABI header and ensures `AppIdentifierPrefix`, `NSFaceIDUsageDescription`, and `NSCameraUsageDescription` are present in the main app's `Info.plist`.

## 3. Attach the Packet Tunnel Extension Target in Xcode
1. Open `src-tauri/gen/apple/*.xcodeproj` in Xcode.
2. Add a **Network Extension → Packet Tunnel** target named `PacketTunnel` with bundle ID `org.gpclientopen.desktop.PacketTunnel`.
3. Add `PacketTunnelExtension/PacketTunnelProvider.swift`, `IosSecurityBridge.swift`, `Info.plist`, and `PacketTunnel.entitlements` to the `PacketTunnel` target.
4. Add `Sources/GPClientOpenVpnBridge/IosVpnManager.swift`, `IosSecurityBridge.swift`, and `GPClientOpen.entitlements` to the main app target.
5. Set the Objective-C Bridging Header for both targets to `gpclient_ios.h` and link the static Rust library (`libgpclient_open_lib.a`).
6. Select your Apple Developer Team under **Signing & Capabilities** for both targets.

## 4. Local Device Testing (Xcode)
Build and run on a physical iOS device from Xcode (the iOS Simulator does not support `NEPacketTunnelProvider` tunnels) to verify Keychain sharing, Face ID/Touch ID prompts, and tunnel extension integration.
