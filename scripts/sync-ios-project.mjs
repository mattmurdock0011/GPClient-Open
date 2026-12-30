#!/usr/bin/env node
/**
 * Syncs tracked iOS Network Extension (`NEPacketTunnelProvider`), Keychain/Biometric bridge,
 * C-ABI bridging header, entitlements, and extension Info.plist from `src-tauri/ios-vpn-src/`
 * into `src-tauri/gen/apple/` after `npx tauri ios init --ci` on macOS.
 */
import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const srcDir = path.join(root, "src-tauri", "ios-vpn-src");
const appleRoot = path.join(root, "src-tauri", "gen", "apple");
const extDest = path.join(appleRoot, "PacketTunnelExtension");
const bridgeDest = path.join(appleRoot, "Sources", "GPClientOpenVpnBridge");

if (!fs.existsSync(appleRoot)) {
  console.error("Missing src-tauri/gen/apple — run `npx tauri ios init --ci` on macOS first.");
  process.exit(1);
}

fs.mkdirSync(extDest, { recursive: true });
fs.mkdirSync(bridgeDest, { recursive: true });

for (const [from, to] of [
  ["PacketTunnelProvider.swift", path.join(extDest, "PacketTunnelProvider.swift")],
  ["IosSecurityBridge.swift", path.join(extDest, "IosSecurityBridge.swift")],
  ["PacketTunnel-Info.plist", path.join(extDest, "Info.plist")],
  ["PacketTunnel.entitlements", path.join(extDest, "PacketTunnel.entitlements")],
  ["gpclient_ios.h", path.join(extDest, "gpclient_ios.h")],
  ["IosVpnManager.swift", path.join(bridgeDest, "IosVpnManager.swift")],
  ["IosSecurityBridge.swift", path.join(bridgeDest, "IosSecurityBridge.swift")],
  ["gpclient_ios.h", path.join(bridgeDest, "gpclient_ios.h")],
  ["App.entitlements", path.join(appleRoot, "GPClientOpen.entitlements")],
]) {
  const srcPath = path.join(srcDir, from);
  if (fs.existsSync(srcPath)) {
    fs.copyFileSync(srcPath, to);
  }
}

// Keep PacketTunnel Extension Info.plist version aligned with tauri.conf.json
const tauriConfPath = path.join(root, "src-tauri", "tauri.conf.json");
const plistDest = path.join(extDest, "Info.plist");
if (fs.existsSync(tauriConfPath) && fs.existsSync(plistDest)) {
  const conf = JSON.parse(fs.readFileSync(tauriConfPath, "utf8"));
  const ver = String(conf.version || "1.9.10");
  const parts = ver.split(".").map((n) => Number.parseInt(n, 10) || 0);
  const buildCode = String((parts[0] || 0) * 10000 + (parts[1] || 0) * 100 + (parts[2] || 0));
  let plist = fs.readFileSync(plistDest, "utf8");
  plist = plist.replace(
    /(<key>CFBundleShortVersionString<\/key>\s*<string>)[^<]+(<\/string>)/,
    `$1${ver}$2`
  );
  plist = plist.replace(
    /(<key>CFBundleVersion<\/key>\s*<string>)[^<]+(<\/string>)/,
    `$1${buildCode}$2`
  );
  fs.writeFileSync(plistDest, plist, "utf8");
}

console.log("Synced iOS PacketTunnelProvider, Keychain/Biometric bridge, C-ABI header, and entitlements.");
