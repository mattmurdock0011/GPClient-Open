# Changelog

## v1.9.5 (2026-12-30) — SAML/SSO Lifecycle, Anti-Spoofing System Paths, Pin Normalization & Complete Memory Zeroization

### Security
- **Win32 Kernel-Backed System Paths & Managed Policy Anti-Shadowing (`models.rs`, `managed_policy.rs`):** Replaced user-overridable `%ProgramData%` and `%SystemRoot%` environment variable lookups on Windows with authoritative Win32 `SHGetKnownFolderPath(FOLDERID_ProgramData)` and `GetSystemWindowsDirectoryW` calls so unprivileged local users cannot shadow GPO/Intune `managed-profiles.json` policies or redirect `System32` helper calls, and validated `lockedSettings.openconnectPath` filenames.
- **Per-Host Certificate Pin Hostname Normalization (`openconnect.rs`, `gpst_android.rs`):** Applied `extract_bare_host` normalization across all remaining Desktop & Android GlobalProtect pin comparisons (`build_cookie_tunnel_args_with_script`, `maybe_submit_hip_report`, `build_cached_gateway_profile`, Android `gateway_getconfig`, and Android GPST TLS tunnel setup) so profiles saved with `https://`, `:443`, or trailing `/` never silently drop their SPKI `pin-sha256:` enforcement.
- **Unix PTY `libc::kill` Signaling & Absolute macOS Helper Paths (`pty_unix.rs`, `openconnect.rs`, `commands.rs`, `desktop_os.rs`, `diagnostics.rs`, `models.rs`):** Replaced `PATH`-based external `kill` process spawning with direct `libc::kill(pid, SIGINT)` under the `Child` mutex after `try_wait()` liveness verification (eliminating PATH lookup and PID-reuse races), and pinned macOS utility calls (`netstat`, `networksetup`, `open`, `pbcopy`, `scutil`, `defaults`) to absolute `/usr/bin` / `/usr/sbin` paths.
- **Proxy-Safe Gateway Login, TLS Handshake Deadline & Full Secret Zeroization (`gp_auth.rs`, `openconnect.rs`, `gpst_android.rs`, `storage.rs`, `conpty_win.rs`, `pty_unix.rs`, `commands.rs`, `SecurityBridge.kt`):** Skipped direct local OS DNS resolution (`resolve_ipv4`) inside `gateway_login` whenever a corporate HTTP/SOCKS5 proxy is configured, added a 12-second overall wall-clock handshake deadline to `inspect_server_certificate`, added `Drop` zeroization to `PortalPolicyResult`, and zeroized all remaining password/TOTP/cookie/proxy/vault buffers across Rust (`Zeroizing`) and Android Kotlin (`ByteArray.fill(0)`).

### Fixed
- **Desktop SAML/SSO Window Close & Passwordless SAML Profiles (`lib.rs`, `commands.rs`, `openconnect.rs`, `gpst_android.rs`, `SamlAuthActivity.kt`, `App.tsx`):** Scoped `WindowEvent::CloseRequested` tray interception strictly to the `"main"` window so the `gp-saml-login` popup always closes cleanly (preventing frozen cancellation and stale hidden popups on subsequent SSO logins), enabled passwordless GlobalProtect SAML/SSO connections across Desktop and Android (including tray, hotkey, CLI, and auto-connect), propagated gateway-stage `prelogin` SAML and TLS errors instead of silently ignoring them, and captured `<saml-username>` alongside `<prelogin-cookie>` in Android `SamlAuthActivity` with `LOAD_NO_CACHE`.
- **Android ESP IPv6/NAT64 Socket Binding & Protocol Teardown Polish (`gpst_android.rs`):** Matched Android ESP `UdpSocket::bind` family (`[::]:0` vs `0.0.0.0:0`) to the resolved gateway address so UDP ESP works on IPv6-only/NAT64 cellular networks, narrowed roaming abort error matching so unrelated transport errors still recover, normalized `/path` URLs in AnyConnect/Fortinet Android engines, and cleared residual tunnel inspector fields on AnyConnect/Fortinet clean disconnects.

## v1.9.4 (2026-12-30) — Proxy & Certificate Pin Parity, X.509 DoS Fix, Android/iOS Hardening & UI Reliability

### Security
- **GlobalProtect Proxy & Per-Host Certificate Pin Enforcement (`gpst_android.rs`, `openconnect.rs`, `commands.rs`, `diagnostics.rs`):** Fixed Android GlobalProtect Portal gateway authentication dropping `proxy_url` and same-host `server_cert_pin`, aligned Desktop & Android Phase A/B gateway clients to enforce `server_cert_pin` whenever gateway and portal share the same host (without false pin failures on distinct gateway hostnames), and routed `probe_gateways_latency`, `pick_fastest_gateway`, and `run_network_diagnostics` through the configured corporate proxy (zero direct leaks).
- **X.509 Timestamp DoS Fix & Proxy Protocol Hardening (`gp_auth.rs`):** Guarded `format_asn1_time` with strict ASCII digit checks before slicing so crafted non-ASCII DER certificate bytes cannot trigger a runtime panic, rejected unsupported `socks4://` proxy URLs (eliminating HTTP `CONNECT` protocol confusion and credential leaks), and zeroized `ParsedProxy` credentials plus SOCKS5/HTTP proxy auth buffers immediately after transmission.
- **Android Intent Hardening, iOS Keychain Wipe & Memory/Storage Safety (`MainActivity.kt`, `VpnBridge.kt`, `GpQuickSettingsTileService.kt`, `IosSecurityBridge.swift`, `PacketTunnelProvider.swift`, `openconnect.rs`, `gpst_android.rs`, `storage.rs`, `desktop_os.rs`):** Replaced exported Quick Settings Intent connect trigger with an in-process single-use atomic token, zeroized Keychain strings in `gpclient_swift_free_string`, added IPv6 `::/0` leak shield and strict exclude-route clearing under iOS Kill Switch, replaced remaining `.clear()` calls on secret buffers with `.zeroize()`, serialized `append_log_line` under `io_lock`, and escaped XDG `.desktop` `Exec=` special characters on Linux.
- **Frontend Biometric Lock, Prototype Safety & Clipboard Hygiene (`App.tsx`, `QrTransferDialogs.tsx`, `ConnectView.tsx`, `ProfileDialog.tsx`, `profileImport.ts`, `backupVault.ts`, `qrProfile.ts`, `tauriApi.ts`):** Blocked `Ctrl+K`, quick-connect, and deep-link modals while biometric lock is active (closing open dialogs on background re-lock), fixed `Object.hasOwn` lookups against prototype property injection (`--protocol=constructor`), enforced strict `URL` validation in `openExternalUrl`, added cryptographic parameter & file-size checks in backup/QR parsers, and auto-cleared copied live TOTP codes and QR transfer URIs from the clipboard after 45 seconds.

### Fixed
- **Android Split-Tunnel Routing Loop & Android 15 SAML Insets (`GpVpnService.kt`, `SamlAuthActivity.kt`, `proguard-rules.pro`):** Added fallback to `addDisallowedApplication(packageName)` when all selected `include`-mode split-tunnel packages are uninstalled, added `WindowInsetsCompat` edge-to-edge padding to `SamlAuthActivity` for Android 15 (`targetSdk 35`), and added `SamlAuthActivity` keep rule to ProGuard.
- **Desktop Portal mTLS, Cert Pin Sync & Frontend UI/State Fixes (`openconnect.rs`, `commands.rs`, `ProfileDialog.tsx`, `SettingsView.tsx`, `QrTransferDialogs.tsx`, `CommandPalette.tsx`, `BackupDialog.tsx`, `AppSelect.tsx`, `app.css`):** Populated `pending_cert_password` in `start_tunnel_with_cookie` for password-protected `.p12` certs on GlobalProtect Portal profiles, emitted `vpn://store` when saving a certificate pin during approval, eliminated double Android biometric prompts in `QrShareDialog`, fixed camera stream leaks on dialog close/unmount, fixed undefined CSS classes (`inline-link-btn`, `qr-video-frame`, `profile-name-line`), prevented inline Clear actions in `ProfileDialog` from wiping unsaved form fields, preserved `environment` tags across pin revocation and encrypted backups/QR transfers, hid/locked unmanaged actions on `managed` corporate profiles, fixed React StrictMode event listener cleanup, deferred `URL.revokeObjectURL` after downloads, synced iOS `PacketTunnel-Info.plist` version automatically via `sync-ios-project.mjs`, and added iOS safe-area CSS insets.

## v1.9.3 (2026-12-29) — Runtime Anti-Sideloading, Android D2D Protection & Tunnel Resilience

### Security
- **Windows Embedded Runtime Anti-Sideloading & Symlink Guard (`embedded_openconnect.rs`):** Hardened `verify_dir_against_authoritative()` and `extract_bundle_into_dir()` under `requireAdministrator` to reject symlinked runtime directories/files and fail/purge any unexpected or sideloaded files (e.g. rogue `version.dll`) outside the compiled-in SHA-256 manifest, verified by unit tests.
- **Android 12–15 `dataExtractionRules` (`AndroidManifest.xml`, `res/xml/data_extraction_rules.xml`, `sync-android-project.mjs`):** Added explicit `<cloud-backup>` and `<device-transfer>` exclusion rules so Android 12–15 Device-to-Device (D2D) migrations cannot copy VPN profiles, logs, or encrypted vault files.
- **Complete Memory Zeroization (`conpty_win.rs`, `openconnect.rs`, `gpst_android.rs`):** Zeroized UTF-16 ConPTY environment blocks (`https_proxy` credentials) immediately after `CreateProcessW`, zeroized `send_line` credential/cookie buffers, and zeroized active GlobalProtect session cookies and proxy URLs in both Desktop `SessionRuntime` and Android `AndroidRuntime` on disconnect and drop.
- **Per-Session Unique `vpnc-script` Wrapper (`openconnect.rs`):** Replaced the static `gpclient_vpnc_wrapper.{js,sh}` filename with per-session `UUID` files opened with `create_new(true)` (blocking symlink attacks) and cleaned up automatically when the OpenConnect process exits.

### Reliability
- **Android Half-Open Tunnel Stall Recovery & Proxy-Safe Latency Probes (`gpst_android.rs`):** Added a 15-second no-progress deadline to `read_exact_interruptible` so silently dropped (half-open) TCP sessions abort cleanly and trigger roaming reconnect, skipped direct TCP latency probes whenever a corporate proxy is configured, and standardized the remaining GPST framing error message to English.

## v1.9.2 (2026-12-29) — Deep Security Hardening, Android IPv6 Leak Shield & Zero-Warning Builds

### Security
- **Same-Origin HTTPS Redirect & Form Action Enforcement (`gp_auth.rs`, `gpst_android.rs`):** Blocked cross-origin and `http://` redirects on GlobalProtect HTTP authentication clients (`strict_same_origin_https_redirect_policy`) and enforced `resolve_same_origin_https_action` across Cisco AnyConnect, Ivanti/Pulse, Juniper NC, F5 BIG-IP, and Array Networks Android engines so credentials and OTP codes cannot be downgraded or redirected to third-party origins.
- **Android Full-Tunnel IPv6 Leak Shield & Proxy-Safe ESP (`GpVpnService.kt`, `gpst_android.rs`):** Automatically routes `::/0` into the local TUN sink whenever an IPv4 full-tunnel (`0.0.0.0/0`) VPN is active on Android (preventing IPv6 traffic & DNS leaks on dual-stack cellular/Wi-Fi networks even with Kill Switch off), and disables direct UDP ESP probing whenever a corporate proxy is configured.
- **Managed IT Policy, Binary Probing & Unix Wrapper Hardening (`managed_policy.rs`, `models.rs`, `openconnect.rs`):** Authoritatively strips user-injected hooks and bypass exclude routes on `managed: true` profiles, blocks OpenConnect `--csd-wrapper` custom HIP scripts when `allowDesktopHooks` is locked `false`, adds `openconnectPath` / `hipGenerationMode` locks to `ManagedLockedSettings`, restricts `probe_openconnect_binary` strictly to `openconnect` / `openconnect.exe` basenames, switched Unix `vpnc-script` wrappers to POSIX single-quoting (`0700` script directory), and added strict `ssl-tunnel-url` & raw HTTP header CRLF sanitization across GPST, NC, F5, and Array engines.
- **Fail-Closed Atomic Vault & Updater Hardening (`SecurityBridge.kt`, `storage.rs`, `commands.rs`, `totp.rs`):** Prevented transient AndroidKeyStore decryption failures from ever overwriting `vault.json` with an empty map, added mutex-serialized atomic temp-file + `sync_all` + rename writes for `config.json` and `vault.json`, strictly validated updater `release_tag` against URL-encoded path traversal with a 256 MB download cap and corporate proxy support, and zeroized TOTP secret buffers in memory.
- **Isolated SAML WebViews & Biometric Re-Lock (`lib.rs`, `SamlAuthActivity.kt`, `VpnBridge.kt`, `App.tsx`, `BackupDialog.tsx`):** Enabled `.incognito(true)` on the Desktop SAML WebView and `WebStorage.deleteAllData()` on Android `SamlAuthActivity` with clean cancellation callbacks on window/activity close, added automatic biometric re-lock after returning from background, replaced N+1 biometric backup prompts with a single-prompt batch export command (`get_profile_passwords_for_export`), and wired `vpn://import-uri` deep-links to the confirmation dialog.

### Build & Maintenance
- **Zero-Warning Builds & Node 24 CI (`ci.yml`, `release.yml`, `sync-android-project.mjs`):** Eliminated all Desktop, Linux, macOS, and Android Rust Clippy & `dead_code` warnings, enforced `cargo clippy --all-targets -- -D warnings` in CI across all OS runners, migrated Android `build.gradle.kts` to AGP 9.5 `extensions.configure<ApplicationExtension>`, and upgraded pinned GitHub Actions to Node-24-native versions.

## v1.9.1 (2026-12-29) — Comprehensive Security & Cryptography Hardening

### Security
- **Desktop GlobalProtect Native `pin-sha256:` Enforcement (`gp_auth.rs`, `openconnect.rs`):** Enabled constant-time X.509 SPKI `pin-sha256:` verification with real TLS 1.2/1.3 signature validation via `rustls` during Desktop native GlobalProtect Portal/Gateway authentication and HIP reporting whenever `serverCertPin` is configured (preserving OS root trust when unpinned).
- **Per-File SHA-256 Embedded Runtime Integrity & Strict Binary Probing (`embedded_openconnect.rs`, `models.rs`, `openconnect.rs`):** Upgraded embedded Windows x64 OpenConnect runtime verification from manifest file-length checks to per-file SHA-256 verification against the compiled-in archive digest table on every startup and connection launch, removed `%TEMP%` extraction fallback, and required OpenConnect signature output in `probe_openconnect_binary`.
- **Hardened In-App Updater (`commands.rs`):** Enforced strict `Url` parsing (rejecting `..` path traversal, queries/fragments, and untrusted redirect hosts), authoritative Rust-side `SHA256SUMS.txt` verification (never trusting caller-supplied digests alone), private per-user `updates/<uuid>/` staging (`0700`) with pre-launch disk re-hashing, and full `%SystemRoot%\System32\msiexec.exe` paths.
- **Windows ConPTY Command-Line Escaping & Explicit System32 Paths (`conpty_win.rs`, `openconnect.rs`, `commands.rs`, `desktop_os.rs`, `diagnostics.rs`, `models.rs`):** Implemented Microsoft `CommandLineToArgvW` quoting (`quote_windows_arg`), explicit `lpApplicationName` in `CreateProcessW`, `"` rejection in `is_safe_file_arg`, and explicit `%SystemRoot%\System32\...` paths across Rust and `gpclient_vpnc_wrapper.js` to prevent argument injection and Portable-mode binary hijacking.
- **Complete Live Log Scrubbing & Credentialed Proxy `argv` Isolation (`diagnostics.rs`, `openconnect.rs`, `gpst_android.rs`, `ios_ffi.rs`, `gp_auth.rs`):** Fixed `Authorization: Bearer` / `Basic` and multi-cookie `Cookie:` / `Set-Cookie:` redaction, applied scrubbing directly inside `emit_log` (protecting in-memory UI Live Logs and Copy Logs), passed credentialed OpenConnect proxies privately via `https_proxy` child environment instead of CLI `argv`, blocked cleartext `https://` proxy downgrade in `connect_tcp_stream`, and made mobile proxy parsing fail closed.
- **Managed IT Policy Enforcement (`commands.rs`, `storage.rs`):** Re-applied `managed-profiles.json` locked settings after `reset_settings`, prevented cloning `managed: true` profiles with vaulted secrets into unmanaged profiles, and blocked overwriting pinned certificates on managed profiles via `respond_cert_approval`.
- **RFC 4303 Android ESP Anti-Replay, CSPRNG IVs & Memory Zeroization (`esp_proto.rs`, `openconnect.rs`):** Added a 64-packet RFC 4303 sliding anti-replay window (updated strictly post-HMAC), sequential padding byte verification, full 128-bit `getrandom` CSPRNG IVs, outbound sequence exhaustion guard, and `zeroize` wiping for in-memory passwords and ESP keys.
- **Stronger QR Transfer & Backup KDF (`qrProfile.ts`, `backupVault.ts`, `QrTransferDialogs.tsx`):** Upgraded encrypted QR transfer codes from 4 digits (`100k` PBKDF2) to unbiased 8-digit PINs (`100M` space) with `600,000` PBKDF2-SHA256 iterations (backward-compatible with legacy 4-digit QRs) and raised `.gpclient` encrypted backup KDF to `600,000` iterations.
- **Android WebView, SMS Consent, iOS Keychain FFI & CI Supply-Chain Hardening (`SamlAuthActivity.kt`, `SmsConsentBridge.kt`, `storage.rs`, `ios_ffi.rs`, `IosSecurityBridge.swift`, `ci.yml`, `release.yml`):** Disabled mixed content and multi-window in `SamlAuthActivity` with safe JSON string decoding, verified `com.google.android.gms` + flag safety on SMS Consent intents, wired fail-closed iOS Keychain C-ABI into `storage.rs` (eliminating iOS plaintext `vault.json`), scoped GitHub Actions permissions to least privilege, and pinned all workflow actions to immutable commit SHAs.

## v1.9.0 (2026-12-29) — Self-Contained Embedded OpenConnect Runtime for Windows x64

### Added
- **Zero-Setup Embedded OpenConnect Runtime (`embedded_openconnect.rs`, `src-tauri/embedded/openconnect-win64.gpoc`):** Bundled a self-contained, SHA-256-verified Windows x64 OpenConnect runtime (`openconnect.exe` v9.12-222, GnuTLS 3.8.6, WireGuard-signed `wintun.dll`, `vpnc-script-win.js`, and all 16 runtime DLLs; 4.11 MB compressed) directly into the Windows build. Fresh and offline/restricted-network PCs (where `infradead.org` or Chocolatey is blocked) now work immediately out of the box across MSI, NSIS `.exe`, and Portable `.zip` distributions without leaving extra bytes in macOS, Linux, or Android builds.
- **Automatic Self-Healing Extraction & Offline Setup Button (`models.rs`, `commands.rs`, `App.tsx`):** Extracts and verifies the built-in runtime automatically on startup (preferring `<exe_dir>\runtime\openconnect-v9.12-222-win64\` for Program Files / AppLocker compatibility and portable deployments, with `%LOCALAPPDATA%\GPClientOpen\runtime\...` fallback), honors any explicit custom OpenConnect path configured by the user, annotates the built-in engine as `(Built-in)` in *Diagnostics*, and replaces the blocked `infradead.org` browser redirect with instant offline runtime extraction/repair.
- **Explicit Sibling `vpnc-script-win.js` Enforcement (`openconnect.rs`):** Always passes `--script` pointing to the bundled sibling `vpnc-script-win.js` (or `gpclient_vpnc_wrapper.js` when custom routes/DNS are active) on Windows so zero-setup machines never fail looking for a hardcoded `C:\Program Files\OpenConnect\vpnc-script-win.js`.

## v1.8.5 (2026-12-28) — Windows Post-Connect Split-DNS Resolver & Dynamic Split-Include Routes

### Fixed
- **Windows Post-Connect Split-DNS Resolution (`openconnect.rs`):** Moved VPN DNS resolution, dynamic `/32` route addition, and scoped Windows NRPT activation out of `gpclient_vpnc_wrapper.js` into Rust after OpenConnect exits `vpnc-script` and starts forwarding Wintun traffic (`openconnect_mainloop`). Previously, running `nslookup` synchronously inside `vpnc-script` always timed out because Wintun was not yet pumping packets, causing split-horizon corporate hostnames (e.g., `jira.corp.example`) to stay on their unreachable public/pre-VPN IP (`ERR_CONNECTION_REFUSED`).
- **Pure-Rust RFC 1035 DNS Client & Live Route Updates (`openconnect.rs`):** Queries VPN DNS servers directly over UDP/53 (with retry loop and CNAME + `0xC0` pointer support) once the tunnel is active, adds resolved internal `/32` routes via `route.exe` and updates *Tunnel Details → Included Routes* live, applies exact-FQDN Windows NRPT rules (`Add-DnsClientNrptRule`) + `Clear-DnsClientCache` exclusively for configured split-include hostnames without hijacking local/intranet DNS, and cleans up NRPT + DNS cache on disconnect or unexpected exit.

## v1.8.4 (2026-12-28) — Zero-Setup OpenConnect Auto-Detection & Live Rescan Fix

### Fixed
- **Fresh-PC OpenConnect Discovery & Silent Verification (`models.rs`, `commands.rs`, `storage.rs`, `openconnect.rs`):** Fixed `refresh_environment`, `get_initial_state`, `connect_vpn`, and `load_store` so stale or bare `"openconnect.exe"` paths left over from first launch are re-discovered across standard Windows install directories (`Program Files`, `ProgramW6432`, `Program Files (x86)`, `OpenConnect-GUI`, `%LOCALAPPDATA%\Programs`, Scoop, WinGet, MSYS2), Windows Registry (`App Paths`, `SOFTWARE\OpenConnect`), package-manager shims (`chocolatey\bin`), and fresh Machine + User Registry `PATH` (without restarting the app). Verifies `--version` silently (`CREATE_NO_WINDOW`), persists the resolved absolute path to `config.json`, emits `vpn://store`, locates `choco.exe` directly in the setup helper, and expands `resolve_default_vpnc_script()` across standard OpenConnect/OpenConnect-GUI folders.
- **Automatic Post-Install Detection & Manual Browse (`App.tsx`, `SettingsView.tsx`):** Automatically re-scans OpenConnect when returning focus to GPClient Open and polls every 3 seconds while setup is active until detected, plus adds a one-click **Browse** action next to the OpenConnect binary path in *Settings → Diagnostics*.

## v1.8.3 (2026-12-28) — Windows Custom Split-Include Routes (`.js` Wrapper) & Scoped Split-DNS Fix

### Fixed
- **Windows JScript `vpnc-script` Wrapper (`openconnect.rs`):** Replaced the broken `.cmd` batch wrapper (`gpclient_vpnc_wrapper.cmd`, rejected by Windows Script Host `cscript.exe` with exit code 1) with a native ES3 JScript wrapper (`gpclient_vpnc_wrapper.js`) that mutates process environment variables cleanly and delegates to `vpnc-script-win.js`, passing `--script` as separate CLI arguments and surfacing any script errors in live logs.
- **Per-Profile Split-Include Routes & Scoped Windows Split-DNS (`openconnect.rs`):** When *Custom Include Routes* are configured without *Custom DNS*, prevents the Wintun adapter from hijacking or blackholing global host DNS/IPv6; resolves configured hostnames against VPN DNS post-connect to add split-horizon internal `/32` routes and scoped Windows NRPT rules (cleaned up automatically on disconnect and process exit).
- **URL Route Normalization (`openconnect.rs` & `gpst_android.rs`):** Automatically extracts valid hostnames from pasted URLs (e.g. `https://jira.example.com/` -> `jira.example.com`) and supports internal-only include hostnames that only resolve inside the VPN tunnel.

## v1.8.2 (2026-12-28) — DNS / Connection Diagnostics, Portal Fallback & Windows UTF-8 ConPTY Fix

### Fixed
- **Direct Gateway Portal Fallback Guard & OpenConnect Error Reporting (`openconnect.rs`):** Tracked real HTTPS establishment and DNS/transport errors (`getaddrinfo failed`, `Failed to open HTTPS connection`, TLS/proxy failures) so Direct Gateway mode no longer falsely falls back to Portal mode on DNS or network errors, and surfaced the concrete failure reason directly in the UI error card.
- **URL-Safe TLS Detection & Clear HTTP Root Causes (`gp_auth.rs`, `gpst_android.rs`, `commands.rs`):** Fixed `is_tls_or_cert_error` to inspect only `std::error::Error::source()` (fixing false positives where `/ssl-vpn/prelogin.esp` matched `"ssl"` on every gateway network error), added locale-independent Windows Schannel HRESULT (`CERT_E_*`, `SEC_E_*`) and WinSock DNS (`11001–11004`) detection, replaced mobile `FallbackToOpenConnect` TLS prompts with direct certificate guidance, and formatted `reqwest` errors cleanly across Desktop and all 7 Android protocol engines without leaking raw URL query strings.
- **Windows 11 UTF-8 Beta (`ACP=65001`) ConPTY Fallback (`conpty_win.rs`):** Resolved the user locale's ANSI code page via `GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_IDEFAULTANSICODEPAGE)` whenever `GetACP() == CP_UTF8`, eliminating `U+FFFD` replacement characters for non-UTF-8 MinGW/MSVCRT output on UTF-8-enabled Windows 11 systems.

## v1.8.1 (2026-12-27) — Windows ConPTY Encoding & Session Expiry Formatting Fix

### Fixed
- **Windows ConPTY UTF-8 / ANSI (`CP_ACP`) Decoding (`conpty_win.rs`):** Replaced naive `String::from_utf8_lossy` on ConPTY pipe reads with a chunk-boundary-safe UTF-8 decoder that falls back to Win32 `MultiByteToWideChar(CP_ACP)` for MinGW/MSVCRT ANSI bytes (preventing replacement characters like `Trkiye` in Turkish, German, French, and Spanish Windows locales).
- **Locale-Native Session Expiry Formatting (`ConnectView.tsx` & `openconnect.rs`):** Formats `sessionExpiresAtEpochMs` in *Tunnel Details* via `Intl.DateTimeFormat` using the active UI language and normalizes broken MSVCRT timezone strings in live logs.

## v1.8.0 (2026-12-27) — Android Embedded SAML WebView, Live TLS Pin Inspector & Enterprise Policy

### Added
- **Embedded Android SAML / SSO WebView (`SamlAuthActivity.kt`):** Launches an isolated, `FLAG_SECURE`-protected Android WebView automatically on `WaitingForSaml` states, restricts navigation strictly to `https://` and `globalprotectcallback:`, captures `prelogin-cookie` directly via JNI without clipboard copy, and wipes all cookies, cache, history, and WebStorage in `onDestroy()`.
- **One-Click Live TLS Certificate Pin Inspector (`Fetch Pin`) & Per-Profile mTLS (`.p12` / `.pfx`):** Added a pure-Rust read-only `rustls` certificate inspector (`inspect_server_certificate`) extracting live X.509 SPKI `pin-sha256:`, Subject/Issuer CN, and validity dates (through direct or proxied connections), plus per-profile `.p12`/`.pfx` client certificates with encrypted vault passphrases fed safely over PTY (never via CLI flags).
- **Enterprise Managed Policy (`managed-profiles.json`) & Desktop CLI / Deep-Link Control:** Added read-only IT policy loading (`%ProgramData%\GPClientOpen\managed-profiles.json`, `/Library/Application Support/GPClientOpen/managed-profiles.json`, `/etc/gpclient-open/managed-profiles.json`) with `Managed` badge protection and locked security overrides (`ignoreCertErrors`, `allowDesktopHooks`, `proxyUrl`, `hipEnabled`), plus `--connect`, `--disconnect`, and `gpclient://connect?profile=...` automation.

## v1.7.0 (2026-12-27) — iOS Foundation, Corporate Proxy, Expiry Alerts & Desktop Hooks

### Added
- **iOS (iPhone / iPad) Network Extension & Rust FFI Foundation:** Added tracked Swift `NEPacketTunnelProvider` (`PacketTunnelProvider.swift`), host `NETunnelProviderManager` controller (`IosVpnManager.swift`), shared App Group hardware Keychain + Face ID/Touch ID vault (`IosSecurityBridge.swift`), C-ABI header (`gpclient_ios.h`), entitlements, Rust `ios_ffi.rs` (`IosVpnBackend`), `scripts/sync-ios-project.mjs`, and [`docs/IOS_BUILD_GUIDE.md`](docs/IOS_BUILD_GUIDE.md).
- **Corporate HTTP / HTTPS / SOCKS5 Proxy Support (`--proxy`):** Added strictly validated corporate proxy configuration under *Settings → Connection* (`proxyUrl`) wired to Desktop OpenConnect (`--proxy=...`), GlobalProtect native HTTP auth, and all 7 rootless Android VPN engines (including pure-Rust HTTP `CONNECT` + RFC 1928/1929 SOCKS5 TCP tunneling), with automatic URL credential redaction (`[REDACTED]@`) across all logs.
- **Session Expiry Monitor & One-Click Refresh:** Parses localized OpenConnect session expiry timestamps and GlobalProtect gateway tunnel lifetimes into `sessionExpiresAtEpochMs`, triggers a native Desktop notification before expiration (configurable 5–30 min), and displays a live countdown bar with a one-click **Refresh Session** action inside the connected status card.
- **Opt-In Desktop Post-Connect / Post-Disconnect Automation Hooks:** Added per-profile *Post-Connect* and *Post-Disconnect* local command fields on Desktop (*Profile → Advanced Options*), gated behind an explicit global *Desktop Automation Hooks* toggle (disabled by default for security), with 30-second execution timeouts, sanitized `GPCLIENT_VPN_*` env vars, scrubbed output logging, and strict exclusion from QR imports.

## v1.6.0 (2026-12-27) — Complete 7/7 Rootless Android Protocol Parity

### Added
- **Native Android Juniper Network Connect Engine (`nc_proto.rs`):** Added pure-Rust rootless Juniper Network Connect (`--protocol=nc`) support with `DSID` web login + automatic RFC 6238 TOTP / SMS 2FA, oNCP KMP client hello & binary/text TLV configuration parsing (IPv4, netmask, MTU, DNS, split-include/exclude routes), length-prefixed oNCP IPv4 packet framing, and keepalives.
- **Native Android F5 BIG-IP APM Engine (`f5_proto.rs`):** Added pure-Rust rootless F5 BIG-IP APM (`--protocol=f5`) support with `/my.policy` + 2FA authentication (`MRHSession` cookie), `/vdesk/vpn/index.php3?outform=xml&client_version=2.0` XML profile/route/DNS parsing, `/myvpn?hdlc_framing=no&ipv4=1` raw PPP-over-TLS transport with RFC 1661 LCP + RFC 1332 IPCP negotiation, and `/vdesk/hangup.php3` session teardown.
- **Native Android Array Networks SSL VPN Engine (`array_proto.rs`):** Added pure-Rust rootless Array Networks (`--protocol=array`) support with `/prx/000/http/localhost/login` + 2FA authentication (`AN_global_var_cookie`), `/prx/000/http/localhost/addrcfg` configuration parsing, and `/vpntunnel` 4-byte framed TLS tunnel transport with keepalive & clean `/logout` teardown.
- **Full 7/7 Android Enterprise Feature Parity & Log Scrubbing:** All three new Android engines integrate X.509 SPKI `pin-sha256:` certificate pinning, Live Tunnel Inspector telemetry (Gateway IP, MTU, DNS, Include/Exclude routes, latency), per-profile custom split routes & LAN bypass, Kill Switch, and live log redaction for `MRHSession` and `AN_global_var_cookie`.

## v1.5.1 (2026-12-27) — Enterprise Security Hardening

### Security
- **Android No-Backup, `FLAG_SECURE` & Fail-Closed Hardware Vault:** Disabled Android cloud/ADB backups (`android:allowBackup="false"`, `fullBackupContent="false"`), enabled `WindowManager.LayoutParams.FLAG_SECURE` to protect live TOTP codes, passwords, and QR transfer PINs from screen capture and Recents thumbnails, and removed the plaintext fallback in `save_mobile_vault` so `AndroidKeyStore` failures fail closed.
- **Real X.509 SPKI Certificate Pinning (`pin-sha256:`) on Android TLS:** Implemented pure-Rust ASN.1 DER `SubjectPublicKeyInfo` extraction and constant-time `pin-sha256:` verification with real TLS 1.2/1.3 signature validation in `PinnedCertVerifier` across all 4 Android engines (GlobalProtect, AnyConnect, Fortinet, Pulse), allowing internal corporate CAs without disabling TLS verification globally.
- **Mandatory (Fail-Closed) SHA-256 Update Verification & Shell-Free Launch:** `download_and_launch_update` now strictly requires a verified SHA-256 digest (auto-fetching `SHA256SUMS.txt` if absent and refusing to run unverified binaries), allowlists official installer extensions, and launches Windows `.exe`/`.msi` installers directly without `cmd.exe`.
- **SAML SSO & External URL `https://` Lock:** Restricted Desktop SAML WebView initial loads and navigation redirects strictly to `https://` (plus `globalprotectcallback:` capture) and enforced `https://` validation in `openExternalUrl`.
- **Backend Biometric Export Gate, `0600` Permissions, Live Log Scrubbing & CLI Guards:** Enforced `biometric_lock` directly inside Rust `get_profile_password_for_export` on Android, applied `0o700`/`0o600` Unix permissions on config/vault/log files, added live redaction (`DSID`, `SVPNCOOKIE`, `authcookie`, `secret`, `Bearer`, `Cookie`) + 5 MB rotation on `gpclient.log`, and hardened OpenConnect `--os` and file path argument validation.

## v1.5.0 (2026-12-27)

### Added
- **Live Tunnel Inspector & 60s Bandwidth SVG Sparkline:** Added an expandable *Tunnel Details* panel inside the connected status card showing real-time Gateway IP, MTU, active VPN DNS servers, pushed Include/Exclude routes, and session expiry on both Desktop and Android, paired with a lightweight 60-second dual-line `↓/↑` SVG throughput sparkline and an aggregated Session History summary strip (*Total Time*, *Total Traffic*, *Avg Latency*).
- **OpenConnect CLI / Cisco AnyConnect XML Importer & Profile Environment Tags:** Paste an `openconnect --protocol=...` command or upload an official Cisco AnyConnect `.xml` profile inside *Add VPN Profile* to populate or batch-import profiles automatically; tag profiles as `Production`, `Staging`, `Client`, or `Personal` with semantic badges and instant filter chips.
- **Native Android Ivanti / Pulse Connect Secure Engine (`pulse_proto.rs`):** Added rootless pure-Rust Ivanti / Pulse SSL VPN support (`DSID` login + automatic TOTP / interactive 2FA + `Upgrade: IF-T/TLS 1.0` framing + config AVP negotiation + Android `VpnService` TUN pump), expanding native Android support to 4 enterprise VPN protocols.
- **Windows x64 Portable `.zip` & Open-Source Governance Files:** Added a no-install Windows x64 Portable `.zip` release bundle automatically included in `SHA256SUMS.txt`, alongside [`SECURITY.md`](SECURITY.md), [`CONTRIBUTING.md`](CONTRIBUTING.md), and structured GitHub Issue/PR templates.

## v1.4.0 (2026-12-27)

### Added
- **New Cross-Platform Brand & Android Adaptive Icon:** Generated a custom interlocking cobalt-and-emerald shield icon across Windows (`.ico`), macOS (`.icns`), Linux PNG, in-app BrandMark/favicon, and Android Adaptive Icons (`#2F3E51` safe-padded foreground across `mdpi`–`xxxhdpi`).
- **TOTP QR Scanner (`otpauth://`) & Live 6-Digit Code Widget:** Scan corporate Okta / Microsoft / Google Authenticator QR codes via camera or gallery image directly inside *Edit Profile*, and view/copy live 6-digit TOTP codes with a 30-second countdown right from the active VPN card or Edit Profile dialog.
- **Allow Local LAN Access & Hostname-Based Split Routes:** Added *Allow Local LAN Access* (`allowLan`) under *Settings → Connection* to keep local printers, NAS, and LAN devices (`192.168.0.0/16`, `172.16.0.0/12`, `169.254.0.0/16`) reachable without overriding corporate `10.0.0.0/8` routes, plus RFC-1123 hostname resolution (`jira.company.com`) alongside IPv4 CIDRs in per-profile split routes on Desktop and Android.
- **Command Palette (`Ctrl/Cmd+K`), Copy VPN IP, Gateway Latency Probe & Duplicate Profile:** Search/switch servers, settings, or actions from the keyboard, copy your assigned VPN IP in one click from both the UI telemetry bar and Desktop system tray, measure parallel TCP/443 RTT (`ms`) for GlobalProtect gateways, and duplicate existing profiles (including vault credentials) in one click.
- **Automated `SHA256SUMS.txt` Verification & Continuous CI Workflow:** Release builds automatically compute and attach `SHA256SUMS.txt` verified strictly by the Desktop in-app updater (`parse_sha256sums_for_asset`), backed by a new cross-platform `.github/workflows/ci.yml` test gate on every push and pull request.

## v1.3.1 (2026-12-27)

### Added
- **Built-In RFC 6238 TOTP Authenticator (Zero-Click 2FA):** Save an optional Base32 secret or `otpauth://` URI per VPN profile (stored encrypted in the OS Keychain / hardware `AndroidKeyStore` vault) to automatically generate and submit 6-digit HMAC-SHA1 OTP codes during Desktop (native GlobalProtect & OpenConnect PTY) and Android (GlobalProtect, AnyConnect CSTP, Fortinet) logins.
- **Favorite Server Pinning & Auto-Connect on Launch:** Pin favorite VPN servers to the top of both the main server list and the Desktop system tray switcher via the star button, and enable *Auto-Connect on Launch* under *Settings → General* to automatically connect the preferred saved profile at startup.
- **5-Language Global Localization (`EN`, `DE`, `ES`, `FR`, `TR`):** Added full German, Spanish, and French UI translations alongside English and Turkish with automatic OS locale detection (defaulting globally to English), a unified searchable dropdown picker in *Settings → General*, and localized Windows NSIS installer languages.

### Improved & Fixed
- **100% Global English Backend Diagnostics:** Standardized all Rust backend connection logs, PTY prompts, Android tunnel messages, and IPC error strings to clean English across all platforms.
- **Cleaner Connection Settings:** Removed the non-functional *Local Proxy* mode/port controls from *Settings → Connection* while keeping full backward compatibility with existing `config.json` files.

## v1.3.0 (2026-12-27)

### Added
- **Real OS Autostart & Minimized Tray Launch (Desktop):** Wired *At Login* (`HKCU\...\Run` on Windows, `LaunchAgents` plist on macOS, `~/.config/autostart` on Linux) and `--minimized` / *Start in Tray* silent launch behavior.
- **Native Desktop Notifications & Global Hotkey:** Added OS-native desktop toast notifications for connect/unexpected drop/tray disconnect events and a configurable global VPN toggle shortcut (`Ctrl/Cmd+Alt+V`, `Ctrl/Cmd+Shift+V`, `Alt+Shift+V`).
- **One-Click Connection & DNS / IPv6 Leak Test:** Added built-in diagnostics checking public IPv4 exit address, IPv6 leak exposure, active system DNS resolvers, and gateway TCP/443 latency on both Desktop and Android.
- **Android Built-In Fortinet FortiGate SSL VPN Engine (`fortinet_proto.rs`):** Added pure-Rust rootless Fortinet FortiGate SSL VPN support (`/remote/logincheck` including 2FA/FortiToken/SMS, `/remote/fortisslvpn_xml` route/DNS parsing, `0x5050` PPP-over-TLS framing, and RFC 1661 LCP + RFC 1332 IPCP negotiation).
- **Session History & Sanitized Diagnostics Export:** Records the last 30 completed VPN sessions (duration, `↓/↑` bytes, latency, outcome) and exports a scrubbed `.txt` diagnostics report with passwords, session cookies, and tokens automatically redacted.

### Improved
- **Global Automatic System Locale:** Defaults to **English** worldwide and switches to **Turkish** automatically only when the device/OS locale is Turkish (`tr*`).
- **English-First Documentation & Releases:** Switched README screenshots and all GitHub Release notes to clean global English.

## v1.2.0 (2026-12-27)

### Added
- **Dynamic System Tray Icon & Profile Switcher (Desktop):** Live 32×32 status-colored shield tray icon (Connected = emerald, Connecting/SMS/SAML = amber, Error = red, Disconnected = slate), live tooltip with VPN IP & latency, and a dynamic tray menu listing all saved VPN profiles for one-click connecting or switching without opening the main window.
- **Per-Profile Custom Split Routes & Custom DNS (Desktop + Android):** Configure per-profile custom include routes (CIDR), exclude routes (CIDR), and custom IPv4 DNS servers under *Profile → Advanced Options*. Applied natively to Android `VpnService` (ESP/GPST & AnyConnect CSTP) and Desktop OpenConnect via a validated `vpnc-script` wrapper, and preserved across QR transfer and `.gpclient` backups.
- **Live Gateway Latency (`ms`) & Desktop Sleep/Wake Auto-Recovery:** Continuous gateway TCP RTT readout (`ms`) in the connected telemetry strip on both Desktop and Android, plus Desktop sleep/suspend detection with automatic tunnel health checks and optional auto-reconnect (`autoReconnectOnWake`).
- **Android Kill Switch & Always-On VPN Compatibility:** Added *Kill Switch* (`androidKillSwitch`) enforcing full IPv4 routing with split-app bypass disabled and IPv6 leak blocking (`::/0`), declared `android.net.VpnService.SUPPORTS_ALWAYS_ON` with `GpVpnService` Always-On auto-connect handling, and added a one-tap *Open Android VPN Settings* shortcut.
- **Play Store & Open-Source Release Prep:** Added bilingual [`PRIVACY.md`](PRIVACY.md), [`docs/PLAY_STORE_CHECKLIST.md`](docs/PLAY_STORE_CHECKLIST.md), and fresh Desktop + Mobile screenshots in `docs/screenshots/`.

### Fixed & Improved
- **About Screen Alignment & Dialog Polish:** Matched the update status badge (`.about-status-pill`) to the exact height (`34px` desktop / `44px` mobile), padding, and border-radius of the adjacent *Check Now* button (`deltaH = 0px`), unified title-row chip heights, and fixed full-width segmented tab styling inside dialogs.

## v1.1.0 (2026-12-27)

### Added
- **Android Per-App Split Tunneling:** Choose *All Apps*, *Exclude Selected*, or *Only Selected* Android apps under *Settings → Connection* (Play Store–compliant launcher `<queries>` enumeration; always keeps tunnel transport outside TUN).
- **Android Hardware Vault (`AndroidKeyStore`) & Biometric Lock:** Encrypted mobile credential vault using hardware-backed `AndroidKeyStore` AES-256-GCM keys (`SecurityBridge.kt`, transparent migration from earlier versions) plus optional `BiometricPrompt` lock on startup and password export.
- **Android Pure-Rust UDP ESP (RFC 4303) & Cisco AnyConnect (CSTP):** Added RFC 4303 AES-128/256-CBC + HMAC-SHA1/SHA256-96 UDP ESP tunnel on Android (`esp_proto.rs`) with automatic GPST TLS fallback if UDP/4501 is blocked, plus built-in pure-Rust Cisco AnyConnect CSTP (`cstp_proto.rs`) tunnel support.
- **GlobalProtect SAML / SSO Login:** Parses `saml-auth-method` / `saml-request` in `prelogin.esp`, opens a dedicated Tauri SSO window on Desktop intercepting `globalprotectcallback:` / `prelogin-cookie`, and provides an inline SSO browser + cookie completion card on Mobile.
- **Live Traffic Telemetry (`↓ Download / ↑ Upload`):** Real-time byte totals and throughput (`KB/s`, `MB/s`) on both Android (packet-pump counters) and Desktop (Win32 `GetIpAddrTable`/`GetIfEntry`, Linux `/sys/class/net`, macOS `netstat`).
- **Trusted Wi-Fi Automation:** Configure trusted Wi-Fi SSIDs under *Settings → Connection* to automatically disconnect on office/home Wi-Fi or auto-connect on untrusted Wi-Fi networks.
- **Multi-Profile Encrypted Backup (`.gpclient`):** Export and restore all VPN profiles (and optionally saved passwords) in a single passphrase-protected PBKDF2-SHA256 (200k iterations) + AES-256-GCM `.gpclient` file.
- **Desktop In-App Installer Updater:** One-click download with live progress, SHA-256 integrity verification, and automatic installer launch directly from *Settings → About*.

## v1.0.4 (2026-12-27)

### Added
- **Real GlobalProtect HIP Submission (Desktop + Android):** Implemented RFC 1321 MD5 hashing and real `hipreportcheck.esp` / `hipreport.esp` posture XML submission natively in Rust (`gp_auth.rs`), wired to both Desktop (`openconnect.rs`) and Android (`gpst_android.rs`), updating *Last Submitted Report* automatically.
- **Android Quick Settings Tile & Notification Disconnect:** Added `GpQuickSettingsTileService` for one-tap VPN control from the Android Quick Settings shade and a one-tap **Disconnect / Bağlantıyı Kes** action button inside the active VPN notification.
- **Android Wi-Fi ↔ Cellular Roaming Resilience:** Added `ConnectivityManager.NetworkCallback` monitoring so physical network transitions cleanly re-establish the GPST TLS stream reusing the active session cookie and TUN interface without dropping the tunnel or prompting for SMS again.
- **PC ↔ Phone QR Code Profile Transfer:** Added QR Share and QR Import dialogs (`QrTransferDialogs.tsx`) with optional **AES-256-GCM 4-digit PIN password encryption** (Web Crypto PBKDF2-SHA256), live camera scanning, gallery QR image decoding, and `gpclient://import?...` link paste.
- **Play Store–Safe SMS OTP Auto-Fill:** Integrated Google Play Services **SMS User Consent API** (`SmsConsentBridge.kt`) requiring zero SMS runtime permissions, with Turkish/English OTP extraction (`extract_otp_from_sms`) and an Android-only toggle under *Settings → Authentication*.
- **Live GitHub Auto-Update Check & Windows Setup Helper:** Wired *Settings → About* to GitHub Releases API (`check_for_updates`) and added one-click OpenConnect install + live environment rescan (`refresh_environment` / `launch_openconnect_setup`) on Desktop.
- **Automated Android CI Release Job:** Extended `.github/workflows/release.yml` with an `android-build` job and `scripts/sync-android-project.mjs` supporting optional GitHub Secrets signing.

### Improved
- **Native Material 3 Mobile UI:** Edge-to-edge `WindowInsetsCompat` padding, native `TopAppBar`, 3-destination `BottomNavigationBar` (`VPN`, `Logs`, `Settings`), bottom-sheet dialogs, trailing-right switches, and platform-accurate hiding of desktop-only settings on Android.
- **Zero-Warning Builds:** Cleaned up all Rust Desktop/Android compiler warnings and upgraded Android Gradle/Kotlin compilation to Java 17.

## v1.0.3 (2026-12-27)

### Added
- **First-Login Single-SMS Native GlobalProtect Auth:** Implemented native Rust GlobalProtect Portal/Gateway authentication (`prelogin.esp`, `getconfig.esp`, `login.esp`) matching official `PAN GlobalProtect` headers, persistent machine `host-id`, and clean `portal-userauthcookie` handoff to the gateway (passing the resulting JNLP session cookie via `openconnect --cookie-on-stdin`). Eliminates double SMS/OTP prompts even on the very first Portal connection when the firewall supports Authentication Override.
- **Smart Gateway & Session Cookie Caching:** Caches discovered gateways inside the profile and stores portal override cookies encrypted in the OS keychain (when session cookies are enabled), enabling 0-SMS reconnects while the cookie is valid and 1-SMS direct gateway connects thereafter.
- **Automatic Portal & OpenConnect Recovery:** Automatically falls back to the Portal if a cached gateway becomes unreachable or changes, and falls back seamlessly to interactive OpenConnect for self-signed certificate pinning or SAML/SSO portals.
- **Cached Gateway Indicator & Reset:** Portal profiles with cached gateways display `Portal • N GW` in the server list and include a one-click `Reset cache` control inside Edit Profile.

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
