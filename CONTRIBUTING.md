# Contributing to GPClient Open

Thank you for helping improve **GPClient Open**!

## Development Setup

### Prerequisites
- **Node.js 22+** and **npm**
- **Rust (stable, Edition 2024)** via `rustup`
- **OpenConnect** installed locally for Desktop VPN testing (`choco install openconnect` / `brew install openconnect` / `sudo apt install openconnect`)
- *(Optional, Android)* Android SDK 36, NDK 27, Java 17+, and `rustup target add aarch64-linux-android armv7-linux-androideabi`

### Common Commands
```bash
# Install frontend dependencies
npm ci

# Typecheck & production frontend build
npm run build

# Launch Desktop app in dev mode
npm run tauri dev

# Run Rust checks and unit tests (must pass with 0 warnings)
cd src-tauri
cargo check --all-targets
cargo test --lib
```

### Android Sync & Build
```bash
npx tauri android init --ci
node scripts/sync-android-project.mjs
npx tauri android build --apk --target aarch64 --target armv7
```

## Coding & UI Guidelines
- **Global-First English:** All Rust backend logs, error strings, commit messages, and documentation must be written in clear English. UI changes must update all 5 language dictionaries (`src/i18n/en.ts`, `de.ts`, `es.ts`, `fr.ts`, `tr.ts`) so TypeScript `DeepString<typeof en>` passes strictly.
- **Zero-Warning Policy:** Keep `cargo check --all-targets` and `npm run build` free of compiler warnings.
- **Security First:** Never commit `.keystore`, `keystore.properties`, real corporate hostnames, credentials, or session tokens. Validate all user-supplied network parameters (hostnames, CIDRs, DNS) before passing them to OS commands or TUN builders.
- **Responsive Desktop & Mobile UX:** Every UI change must stay free of horizontal overflow on both Desktop (`1024×680`) and Mobile Material 3 (`412×892`) viewports and keep visible keyboard `:focus-visible` states.

## Pull Request Checklist
- [ ] `npm run build` succeeds with 0 errors.
- [ ] `cargo check --all-targets` and `cargo test --lib` pass with 0 warnings.
- [ ] All 5 i18n dictionaries (`en`, `de`, `es`, `fr`, `tr`) updated if UI text changed.
- [ ] New protocol parsers or security helpers include unit tests.
