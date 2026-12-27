# Security Policy

## Supported Versions

Only the latest stable minor release receives active security fixes.

| Version | Supported |
| ------- | --------- |
| 1.5.x   | Yes       |
| 1.4.x   | Security fixes only |
| < 1.4   | No        |

## Security Architecture Highlights

- **Credential Storage:** Desktop passwords, TOTP secrets, and session cookies are stored encrypted in the OS keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service). Android uses hardware-backed `AndroidKeyStore` AES-256-GCM keys with optional `BiometricPrompt` gating.
- **No Telemetry or Remote Logging:** GPClient Open never sends credentials, server addresses, or diagnostics to any third-party server.
- **Cryptographic Update Verification:** Every GitHub Release publishes `SHA256SUMS.txt`; the Desktop in-app updater verifies downloaded installers against SHA-256 before execution and deletes tampered files immediately.
- **Strict Input Sanitization:** Server hostnames, CIDR routes, RFC-1123 route hostnames, custom DNS entries, and OpenConnect CLI arguments are validated against strict allowlists prior to tunnel setup.
- **Sanitized Diagnostics Export:** Diagnostics reports automatically redact passwords, session cookies, JNLP tokens, and bearer secrets.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Use [GitHub Private Vulnerability Reporting](https://github.com/mattmurdock0011/GPClient-Open/security/advisories/new) on this repository.
2. Include the affected platform/version, minimal reproduction steps, and potential impact.
3. We aim to acknowledge reports within 72 hours and publish a verified fix alongside release checksums as quickly as possible.
