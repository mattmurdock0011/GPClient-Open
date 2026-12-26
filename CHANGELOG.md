# Changelog

## v1.0.2 (2026-12-27)

### Fixed & Improved
- **Zero-shift Form Alignment:** Fixed vertical misalignment between `Username` and `Password` fields in the Add/Edit Profile dialog when the `Clear password` action is shown or hidden.
- **Password Visibility Toggle:** Added accessible Show/Hide password eye toggles to both the Profile dialog and the inline one-time password card.
- **Unified Control Heights:** Standardized text inputs, password inputs, and custom `AppSelect` dropdowns (`38px` desktop / `44px` mobile), and aligned inline gateway picker & SMS verification forms flush with their submit buttons.
- **Cross-Platform Release Packaging:** Added macOS `icon.icns` bundle icon and configured GitHub Actions Release workflow to automatically publish Windows (`.exe` / `.msi`), macOS (Apple Silicon & Intel `.dmg`), and Linux (`.deb` / `.rpm` / `.AppImage`) artifacts directly to GitHub Releases.

## v1.0.1 (2026-12-27)

### Added
- **Multi-Gateway GlobalProtect Support:** Automatically parses portal gateway lists and picks the fastest reachable gateway via TCP port 443 RTT probe in `Auto` mode, or displays an inline gateway selector card in `Manual` mode.
- **Automatic Portal Fallback:** Automatically retries in Portal mode if a GlobalProtect Portal URL is mistakenly configured with Direct Gateway enabled.
- **Portal → Gateway Auth Continuity:** Preserves session credentials in memory strictly through multi-step portal/gateway handshakes and clears them immediately on connect, error, or disconnect.

## v1.0.0 (2026-12-27)

- Initial release built with Rust (Edition 2024) + Tauri v2 + React 19 + TypeScript 7 + Vite 8.
- Multi-protocol OpenConnect engine (`GlobalProtect`, `AnyConnect`, `Fortinet`, `Pulse`, `Juniper NC`, `F5 BIG-IP`, `Array`).
- OS-native encrypted password vault (`keyring 4.2`: Windows Credential Manager, macOS Keychain, Linux Secret Service).
- Hidden Windows ConPTY bridge with real-time prompt flushing and graceful `Ctrl+C` route/DNS cleanup.
- Full 7-tab Settings suite, Light/System/Dark themes, and instant Turkish / English language switcher.
