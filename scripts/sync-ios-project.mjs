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
  const ver = String(conf.version || "1.9.14");
  const buildVer = String(conf.bundle?.iOS?.bundleVersion || ver);
  let plist = fs.readFileSync(plistDest, "utf8");
  plist = plist.replace(
    /(<key>CFBundleShortVersionString<\/key>\s*<string>)[^<]+(<\/string>)/,
    `$1${ver}$2`
  );
  plist = plist.replace(
    /(<key>CFBundleVersion<\/key>\s*<string>)[^<]+(<\/string>)/,
    `$1${buildVer}$2`
  );
  fs.writeFileSync(plistDest, plist, "utf8");
}

// Inject TeamIdentifierPrefix, Face ID, and Camera usage strings into the main iOS app Info.plist
// so IosSecurityBridge.resolvedAccessGroup(), Face ID unlock, and QR camera scanning work reliably.
const SKIP_PLIST_DIRS = new Set(["PacketTunnelExtension", "build", "DerivedData", "Pods"]);
const findMainAppPlists = (dir) => {
  const results = [];
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (
        SKIP_PLIST_DIRS.has(entry.name) ||
        entry.name.endsWith(".xcodeproj") ||
        entry.name.endsWith(".xcworkspace") ||
        entry.name.endsWith(".xcarchive")
      ) {
        continue;
      }
      results.push(...findMainAppPlists(full));
    } else if (entry.name === "Info.plist") {
      results.push(full);
    }
  }
  return results;
};

const requiredMainPlistEntries = [
  ["TeamIdentifierPrefix", "$(DEVELOPMENT_TEAM)."],
  ["NSFaceIDUsageDescription", "Unlock GPClient Open and protect exported VPN credentials."],
  ["NSCameraUsageDescription", "Scan VPN profile and TOTP authenticator QR codes."],
];

for (const appPlistPath of findMainAppPlists(appleRoot)) {
  let content = fs.readFileSync(appPlistPath, "utf8");
  let changed = false;
  for (const [key, val] of requiredMainPlistEntries) {
    if (!content.includes(`<key>${key}</key>`)) {
      const idx = content.lastIndexOf("</dict>");
      if (idx !== -1) {
        const snippet = `\t<key>${key}</key>\n\t<string>${val}</string>\n`;
        content = content.slice(0, idx) + snippet + content.slice(idx);
        changed = true;
      }
    }
  }
  if (changed) {
    fs.writeFileSync(appPlistPath, content, "utf8");
  }
}

console.log("Synced iOS PacketTunnelProvider, Keychain/Biometric bridge, C-ABI header, and entitlements.");
