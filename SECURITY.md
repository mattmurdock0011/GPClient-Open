# Security Policy

## Supported Versions

Only the latest stable minor release receives active security fixes.

| Version | Supported |
| ------- | --------- |
| 1.9.x   | Yes       |
| 1.8.x   | Security fixes only |
| < 1.8   | No        |

## Security Architecture Highlights

- **Credential Storage & Memory Hygiene:** Desktop passwords, TOTP secrets, and session cookies are stored encrypted in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service) with `0600`/`0700` Unix directory/file modes and `zeroize` memory wiping for active session passwords and ESP keys. Android uses fail-closed hardware-backed `AndroidKeyStore` AES-256-GCM keys, `allowBackup="false"`, `FLAG_SECURE` screen-capture protection, and backend-enforced `BiometricPrompt` gating on credential export. iOS uses fail-closed App Group hardware Keychain via C-ABI FFI.
- **Certificate Pinning, ESP Anti-Replay, Per-Profile mTLS & Managed Locks:** Enforces constant-time X.509 SPKI `pin-sha256:` verification with real TLS 1.2/1.3 signature validation natively on both Desktop (GlobalProtect HTTP auth + OpenConnect) and Android (all 7 engines), RFC 4303 64-packet anti-replay + 128-bit CSPRNG IVs on Android UDP-ESP, per-profile `.p12`/`.pfx` client certificates with vault-encrypted passphrases, strict `https://`-only SAML SSO WebViews (`MIXED_CONTENT_NEVER_ALLOW` + cookie wipe), Play Services component verification on SMS Consent intents, and tamper-resistant IT `managed-profiles.json` security locks (preserved across settings reset, profile duplication, and cert approval).
- **No Telemetry or Remote Logging:** GPClient Open never sends credentials, server addresses, or diagnostics to any third-party server.
- **Mandatory Cryptographic Update & Per-File Runtime Verification:** Every GitHub Release publishes `SHA256SUMS.txt`; the Desktop in-app updater enforces strict `github.com` URL/redirect allowlists, authoritative `SHA256SUMS.txt` digest verification, private per-user `updates/<uuid>/` staging with pre-launch disk re-hashing, and shell-free execution. Windows x64 builds verify every extracted OpenConnect + Wintun runtime file on disk against the compiled-in archive's per-file SHA-256 digest table before every launch (`embedded_openconnect.rs`) and resolve Windows system binaries strictly from `%SystemRoot%\System32`.
- **Strict Input Sanitization, Proxy Isolation, Strong KDF & Live Log Redaction:** Server hostnames, proxy URLs, CIDRs, RFC-1123 route hostnames, custom DNS entries, and Windows ConPTY/OpenConnect arguments are strictly validated and escaped (`CommandLineToArgvW` + explicit `lpApplicationName`); credentialed OpenConnect proxies are passed privately via `https_proxy` child env (never `argv`); QR transfers use 8-digit PINs + `600,000` PBKDF2-SHA256 iterations (matching `.gpclient` backups); Desktop Post-Connect/Post-Disconnect hooks are globally disabled by default (opt-in only, 30s timeout, never imported from QR codes); both live UI logs (`emit_log`), `gpclient.log` on disk (5 MB rotation), and exported diagnostics reports automatically redact `Authorization: Bearer/Basic`, `Cookie`/`Set-Cookie`, passwords, proxy credentials, session tokens, and TOTP secrets.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Use [GitHub Private Vulnerability Reporting](https://github.com/mattmurdock0011/GPClient-Open/security/advisories/new) on this repository.
2. Include the affected platform/version, minimal reproduction steps, and potential impact.
3. We aim to acknowledge reports within 72 hours and publish a verified fix alongside release checksums as quickly as possible.
