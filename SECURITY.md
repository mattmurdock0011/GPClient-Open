# Security Policy

## Supported Versions

Only the latest stable minor release receives active security fixes.

| Version | Supported |
| ------- | --------- |
| 1.9.x   | Yes       |
| 1.8.x   | Security fixes only |
| < 1.8   | No        |

## Security Architecture Highlights

- **Credential Storage:** Desktop passwords, TOTP secrets, and session cookies are stored encrypted in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service) with `0600`/`0700` Unix directory/file modes. Android uses fail-closed hardware-backed `AndroidKeyStore` AES-256-GCM keys, `allowBackup="false"`, `FLAG_SECURE` screen-capture protection, and backend-enforced `BiometricPrompt` gating on credential export.
- **Certificate Pinning, Per-Profile mTLS & Managed Locks:** Supports one-click live X.509 SPKI `pin-sha256:` inspection and pinning natively on both Desktop and Android (with full TLS 1.2/1.3 signature verification), per-profile `.p12`/`.pfx` client certificates with vault-encrypted passphrases, strict `https://`-only SAML SSO WebViews (with automatic cookie wipe on Android `SamlAuthActivity`), and read-only IT `managed-profiles.json` security locks.
- **No Telemetry or Remote Logging:** GPClient Open never sends credentials, server addresses, or diagnostics to any third-party server.
- **Mandatory Cryptographic Update & Runtime Verification:** Every GitHub Release publishes `SHA256SUMS.txt`; the Desktop in-app updater enforces fail-closed SHA-256 verification before launching installers directly (without shell interpolation) and deletes unverified or tampered files immediately. Windows x64 builds verify the bundled OpenConnect + Wintun runtime archive against a compiled-in SHA-256 digest before extraction (`embedded_openconnect.rs`) with path-traversal protection and atomic writes.
- **Strict Input Sanitization, Opt-In Hooks & Live Log Redaction:** Server hostnames, proxy URLs (`--proxy`), CIDRs, RFC-1123 route hostnames, custom DNS entries, and OpenConnect CLI arguments are strictly validated; Desktop Post-Connect/Post-Disconnect hooks are globally disabled by default (opt-in only, 30s timeout, never imported from QR codes); both `gpclient.log` on disk (with 5 MB rotation) and exported diagnostics reports automatically redact passwords, proxy URL credentials, cookies, `DSID`, `SVPNCOOKIE`, `MRHSession`, `AN_global_var_cookie`, TOTP secrets, and bearer tokens.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Use [GitHub Private Vulnerability Reporting](https://github.com/mattmurdock0011/GPClient-Open/security/advisories/new) on this repository.
2. Include the affected platform/version, minimal reproduction steps, and potential impact.
3. We aim to acknowledge reports within 72 hours and publish a verified fix alongside release checksums as quickly as possible.
