# Security Policy

## Supported Versions

Only the latest stable minor release receives active security fixes.

| Version | Supported |
| ------- | --------- |
| 1.9.x   | Yes       |
| 1.8.x   | Security fixes only |
| < 1.8   | No        |

## Security Architecture Highlights

- **Credential Storage, Atomic Persistence & Complete Memory Hygiene:** Desktop passwords, TOTP secrets, and session cookies are stored encrypted in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service) with `0600`/`0700` Unix modes, atomic temp+`sync_all`+rename writes for `config.json`/`vault.json`, and `zeroize` memory wiping for passwords, TOTP buffers, ESP keys, ConPTY `env_block`/stdin buffers, and active session cookies. Android uses fail-closed hardware-backed `AndroidKeyStore` AES-256-GCM keys with versioned `AKS2:` AAD binding (never overwriting an unreadable vault), `allowBackup="false"` + Android 12–15 `dataExtractionRules.xml` (blocking both cloud backup and Device-to-Device transfer), `FLAG_SECURE` screen-capture protection, background-resume biometric re-lock, and backend-enforced single-prompt `BiometricPrompt` gating on credential export. iOS uses fail-closed App Group hardware Keychain (`AppIdentifierPrefix`) via C-ABI FFI.
- **Certificate Pinning, Same-Origin HTTPS, IPv6 Leak Shield, ESP Anti-Replay & Managed Locks:** Enforces constant-time X.509 SPKI `pin-sha256:` verification with real TLS 1.2/1.3 signature validation natively on both Desktop and Android (all 7 engines), strict same-origin HTTPS redirect & login form action policies, automatic full-tunnel IPv6 leak blocking (`::/0` sink) & proxy-safe transport (no UDP ESP or latency-probe bypass under corporate proxies) on Android and Desktop, RFC 4303 64-packet anti-replay + 128-bit CSPRNG IVs on Android UDP-ESP, per-profile `.p12`/`.pfx` mTLS, incognito Desktop SAML WebViews + Android `WebStorage` wipe (`MIXED_CONTENT_NEVER_ALLOW`), Play Services component verification on SMS Consent intents, and tamper-resistant IT `managed-profiles.json` locks (authoritatively stripping user hooks/bypass routes, blocking `--csd-wrapper` when hooks are locked, and supporting `openconnectPath`/`hipGenerationMode` locks).
- **No Telemetry or Remote Logging:** GPClient Open never sends credentials, server addresses, or diagnostics to any third-party server.
- **Mandatory Cryptographic Update & Anti-Sideloading Runtime Verification:** Every GitHub Release publishes `SHA256SUMS.txt`; the Desktop in-app updater enforces strict `github.com` URL/redirect allowlists, strict `release_tag` character validation, anti-downgrade semver checks (blocking older or identical release rollbacks), 256 MB download cap, corporate proxy support, authoritative `SHA256SUMS.txt` digest verification, admin-only `ProgramData\GPClientOpen\updates` staging on elevated Windows (private `0700`/`0600` `updates/<uuid>/` on Unix) with pre-launch disk re-hashing, and shell-free execution. Windows x64 builds verify every extracted OpenConnect + Wintun runtime file (including `existing_embedded_vpnc_script()`) against the compiled-in SHA-256 digest table, reject symlink/reparse-point directories/files, reject/purge any unexpected sideloaded DLLs (`embedded_openconnect.rs`), resolve system binaries via Win32 `GetSystemWindowsDirectoryW` and policies via `SHGetKnownFolderPath(FOLDERID_ProgramData)` with owner/DACL verification (and parent-dir checks on Unix), enforce strict admin-protected ACLs on all elevated binaries without path-substring exemptions, and restrict binary probing strictly to `openconnect`/`openconnect.exe` basenames (rejecting relative `PATH` and world-writable binaries on Unix).
- **Strict Input Sanitization, Proxy Isolation, Strong KDF & Live Log Redaction:** Server hostnames, proxy URLs, CIDRs, RFC-1123 route hostnames, custom DNS entries, GPST `ssl-tunnel-url` paths, raw tunnel headers, POSIX single-quoted/UUID per-session `vpnc-script` wrappers (with 128-bit Split-DNS nonce on Windows), and Windows ConPTY/OpenConnect arguments (`--` separator, `CommandLineToArgvW` + explicit `lpApplicationName`) are strictly validated and escaped; credentialed OpenConnect proxies are passed privately via `https_proxy` child env (never `argv`); QR transfers (`v: 2`) and `.gpclient` encrypted backups (`version: 2`) both bind metadata via AES-256-GCM AAD with `600,000` PBKDF2-SHA256 iterations; Desktop Post-Connect/Post-Disconnect hooks are globally disabled by default (opt-in only, 30s timeout, never imported from QR/backups); live UI logs (`emit_log`), `gpclient.log` on disk (5 MB rotation), and exported diagnostics reports automatically redact `Authorization: Bearer/Basic`, `Cookie`/`Set-Cookie`, passwords (`passwd`/`passphrase`), proxy credentials, SAML assertions (`SAMLResponse`/`SAMLRequest`), session tokens (`sess`/`session-token`/`Session_ID`), XML secret tags, and TOTP secrets.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Use [GitHub Private Vulnerability Reporting](https://github.com/mattmurdock0011/GPClient-Open/security/advisories/new) on this repository.
2. Include the affected platform/version, minimal reproduction steps, and potential impact.
3. We aim to acknowledge reports within 72 hours and publish a verified fix alongside release checksums as quickly as possible.
