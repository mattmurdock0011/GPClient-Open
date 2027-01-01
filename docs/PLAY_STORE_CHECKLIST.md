# Google Play Store & Open-Source Release Checklist

This guide documents every requirement for submitting **GPClient Open (`org.gpclientopen.desktop`)** to Google Play Console and maintaining clean, auditable open-source releases.

---

## 1. Signed Release Artifacts

Run locally (or configure GitHub Actions secrets):

```bash
# Direct GitHub Release APK (includes in-app SHA-256 + signing-cert APK updater):
node scripts/sync-android-project.mjs
npx tauri android build --apk --target aarch64 --target armv7

# Google Play Store Upload Bundle (.aab — strips REQUEST_INSTALL_PACKAGES and disables self-update):
node scripts/sync-android-project.mjs --play-store
npx tauri android build --aab --target aarch64 --target armv7
```

- **Google Play Upload Bundle:** `src-tauri/gen/android/app/build/outputs/bundle/universalRelease/app-universal-release.aab` (built with `--play-store`)
- **Direct Sideload / GitHub Release APK:** `src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk` (built with default sync)
- **Verify Signature & Play Store Permissions Before Upload:**
  ```bash
  apksigner verify --verbose --print-certs src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk
  # Confirm Play Store AAB bundle contains ZERO REQUEST_INSTALL_PACKAGES permission:
  bundletool dump manifest --bundle=src-tauri/gen/android/app/build/outputs/bundle/universalRelease/app-universal-release.aab | grep -i REQUEST_INSTALL_PACKAGES
  ```
- **Target API Compliance:** `compileSdk = 36`, `targetSdk = 35`, `minSdk = 26` (Android 8.0+), Java 17 bytecode, R8 shrinking enabled (`isMinifyEnabled` / `optimization.enable = true`).

---

## 2. Google Play Console Declarations

### A. Privacy Policy URL
Set **App content → Privacy policy** to:
```text
https://github.com/mattmurdock0011/GPClient-Open/blob/main/PRIVACY.md
```

### B. Data Safety Form
| Question | Answer | Notes |
| --- | --- | --- |
| Does your app collect or share any required user data types? | **No** | Zero backend servers, zero telemetry, zero advertising/analytics SDKs. |
| Is all data encrypted in transit? | **Yes** | TLS 1.2/1.3 & IPsec ESP (RFC 4303) to user-configured corporate VPN gateways. |
| Do you provide a way for users to request data deletion? | **N/A (local-only)** | All credentials live only in local `AndroidKeyStore`; deleting a profile or uninstalling removes all data. |

### C. `VpnService` Policy Declaration
Under **App content → VpnService**:
- **Core Purpose:** User-initiated open-source corporate SSL/IPsec VPN client supporting all 7 enterprise protocols natively (Palo Alto GlobalProtect, Cisco AnyConnect, Fortinet FortiGate, Ivanti/Pulse Connect Secure, Juniper Network Connect, F5 BIG-IP APM, and Array Networks SSL VPN).
- **Encryption:** Pure-Rust RFC 4303 UDP ESP (AES-CBC + HMAC-SHA1/SHA256) and TLS 1.2/1.3 (`rustls`) with X.509 SPKI `pin-sha256:` certificate pinning, `allowBackup="false"`, and `FLAG_SECURE` screen-capture protection.
- **Prominent Disclosure:** Displayed natively by Android's `VpnService.prepare()` system consent dialog and documented in `PRIVACY.md`.
- **No Ad Fraud / Traffic Manipulation:** Confirmed — never injects ads, alters third-party traffic, or redirects traffic through developer-controlled servers.

### D. Foreground Service (`FOREGROUND_SERVICE_SPECIAL_USE`) Declaration
Under **App content → Foreground service permissions**:
- **Declared Subtype (`AndroidManifest.xml`):**
  `GlobalProtect SSL-VPN tunnel service for GPClient Open`
- **Justification:** Required on Android 14+ (API 34+) to keep the user-initiated `VpnService` TUN interface alive with a persistent notification (including a one-tap *Disconnect* action) while the VPN connection is active in the background.
- **Short Demo Video Tip:** Record a 20-second screen recording showing: opening GPClient Open → tapping **Connect** → persistent VPN notification with **Disconnect** action → toggling Android Quick Settings Tile → disconnecting cleanly.

### E. Sensitive Permissions Audit (Zero Play Store Red Flags)
- **NO `REQUEST_INSTALL_PACKAGES` on Google Play builds:** Always build Play Store `.aab` packages with `node scripts/sync-android-project.mjs --play-store` (or `GPCLIENT_PLAY_STORE=1`), which strips `REQUEST_INSTALL_PACKAGES` from `AndroidManifest.xml` and sets `BuildConfig.SELF_UPDATE_ENABLED = false` so Google Play handles updates exclusively. Direct GitHub Release APKs retain the SHA-256 + signing-certificate-verified in-app APK updater.
- **NO `READ_SMS` / `RECEIVE_SMS`:** Uses Google Play Services **SMS User Consent API** (`play-services-auth-api-phone`), which requires zero SMS permissions and prompts the user per message.
- **NO `QUERY_ALL_PACKAGES`:** Uses a scoped `<queries>` intent filter (`ACTION_MAIN` + `CATEGORY_LAUNCHER`) strictly for on-device Per-App Split Tunneling.
- **NO Location Permission for Wi-Fi:** Reads SSID only from active `NetworkCapabilities.transportInfo` when permitted by the OS; gracefully falls back to manual SSID entry.
- **`CAMERA` marked optional:** `<uses-feature android:name="android.hardware.camera" android:required="false" />` so Chromebooks, tablets, and camera-less devices remain eligible.

---

## 3. Store Listing Copy (Ready to Paste)

### Turkish (`tr-TR`)
- **App Name:** `GPClient Open`
- **Short Description (≤ 80 chars):**  
  `Açık kaynaklı kurumsal VPN: GlobalProtect, AnyConnect, Fortinet, Pulse, F5.`
- **Full Description Highlights:**
  - Root gerektirmeyen 7 kurumsal VPN protokolü: Palo Alto GlobalProtect (tek SMS, SAML/SSO, HIP, UDP ESP + GPST TLS), Cisco AnyConnect, Fortinet FortiGate, Ivanti/Pulse, Juniper NC, F5 BIG-IP APM ve Array Networks
  - Yerleşik RFC 6238 TOTP kimlik doğrulayıcı + QR tarayıcı, donanım destekli `AndroidKeyStore` AES-256-GCM şifre kasası, `FLAG_SECURE` ve biyometrik kilit
  - Uygulama bazlı bölünmüş tünel, özel rota/DNS, Yerel LAN erişimi, kurumsal proxy (`--proxy`) ve aktif oturum Kill Switch (IPv6 sızıntı koruması)
  - PC ↔ Telefon PIN şifreli QR profil aktarımı ve `.gpclient` çoklu profil yedeği
  - Reklamsız, telemetrisiz, %100 açık kaynak (GPL-3.0)

### English (`en-US`)
- **App Name:** `GPClient Open`
- **Short Description (≤ 80 chars):**  
  `Open-source corporate VPN: GlobalProtect, AnyConnect, Fortinet, Pulse & F5.`
- **Full Description Highlights:**
  - Native rootless support for all 7 corporate protocols: Palo Alto GlobalProtect (single-SMS, SAML/SSO, HIP, UDP ESP + GPST TLS), Cisco AnyConnect, Fortinet FortiGate, Ivanti/Pulse, Juniper NC, F5 BIG-IP APM, and Array Networks
  - Built-in RFC 6238 TOTP authenticator + QR scanner, hardware-backed `AndroidKeyStore` AES-256-GCM vault, `FLAG_SECURE` screen protection, and biometric lock
  - Per-app split tunneling, custom CIDR/hostname routes & DNS, Allow Local LAN, corporate HTTP/SOCKS5 proxy, and active-session Kill Switch (IPv6 leak shield)
  - Encrypted QR profile transfer (8-digit PIN) and multi-profile `.gpclient` vault backups
  - Zero ads, zero telemetry, 100% open source (GPL-3.0)

---

## 4. Release QA Checklist

- [ ] `npm run build` passes with 0 TypeScript/Vite errors and no chunk > 500 kB warnings.
- [ ] `cd src-tauri && cargo clippy --all-targets -- -D warnings && cargo test --lib` passes with 0 warnings and all tests green.
- [ ] `node scripts/sync-android-project.mjs` + `npx tauri android build --apk --target aarch64 --target armv7` (direct APK) and `node scripts/sync-android-project.mjs --play-store` + `npx tauri android build --aab --target aarch64 --target armv7` (Play Store AAB) both pass with 0 warnings.
- [ ] `apksigner verify --print-certs` confirms valid release signature on APK/AAB.
- [ ] Secret & personal data leak scan returns `0` matches across tracked files.
- [ ] `PRIVACY.md`, `CHANGELOG.md`, `README.md`, and `docs/screenshots/` are up to date.
