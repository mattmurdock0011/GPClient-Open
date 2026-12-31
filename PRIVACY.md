# Privacy Policy / Gizlilik Politikası — GPClient Open

**Effective Date / Yürürlük Tarihi:** 2026-12-27  
**Application / Uygulama:** GPClient Open (`org.gpclientopen.desktop`)  
**Repository / Kaynak Kod:** https://github.com/mattmurdock0011/GPClient-Open  

---

## English

### 1. Summary
**GPClient Open** is an open-source, self-hosted VPN client. We do **not** operate any VPN servers, analytics servers, advertising SDKs, crash-reporting services, or user accounts. All VPN connections are established directly between your device and the corporate or private VPN servers you configure.

### 2. Data Stored Locally on Your Device
GPClient Open stores only the configuration you explicitly create on your own device:
- **VPN Profiles & App Settings:** Server hostnames, usernames (optional), protocol selection, custom split routes/DNS, and UI preferences are saved locally in the application's private data directory.
- **Passwords & Session Cookies:** Stored encrypted using your operating system's native keystore (**Windows Credential Manager**, **macOS Keychain**, **Linux Secret Service**, or **Android Hardware-Backed `AndroidKeyStore` AES-256-GCM**). Android also excludes all app data from both cloud backups and Android 12+ Device-to-Device (D2D) transfers via `dataExtractionRules`. Credentials are never sent to any third party — only to the VPN server you choose to connect to.
- **Diagnostic Logs:** Connection logs are stored locally on your device for troubleshooting and are never uploaded automatically. Raw passwords and session cookies are masked from logs.

### 3. Android `VpnService` Disclosure
GPClient Open uses Android's `VpnService` API strictly to provide its core functionality as a user-initiated VPN client:
- Network traffic is encrypted locally in Rust (**GlobalProtect UDP ESP RFC 4303 / GPST TLS**, **Cisco AnyConnect CSTP**, **Fortinet FortiGate PPP-TLS**, **Ivanti / Pulse IF-T/TLS**, **Juniper Network Connect oNCP**, **F5 BIG-IP APM**, or **Array Networks TLS**) and routed solely to the VPN gateway configured by the user.
- Traffic is never inspected, monetized, logged externally, or redirected through third-party proxies.
- Optional **Per-App Split Tunneling** queries only launcher applications via `<queries>` on-device to let you choose which apps use or bypass the VPN tunnel; your installed app list never leaves your device.
- Full-tunnel (`0.0.0.0/0`) connections automatically block IPv6 traffic and DNS leaks; optional **Kill Switch** additionally disables split-app/route bypasses while the tunnel is active.

### 4. Permissions & Optional Features
- **SMS OTP Auto-Fill (Android):** Uses the Google Play Services **SMS User Consent API**, which does **not** request `READ_SMS` or `RECEIVE_SMS` permissions. Only a single SMS message you explicitly approve in Android's system consent prompt is read in memory to extract the one-time verification code.
- **Camera / Photo Picker (QR Profile Import):** Used strictly on-device to decode a QR code you point the camera at or select from your gallery. Images are never uploaded or stored.
- **Biometrics (Android):** Handled solely by Android `BiometricPrompt` to unlock the app or authorize password export. GPClient Open never accesses biometric templates.
- **Wi-Fi Network Name (SSID):** Read locally only if you configure *Trusted Wi-Fi Automation* rules.
- **Update Check & In-App Update Download:** When enabled (*Settings → About*), the app makes a read-only HTTPS GET request to the GitHub Releases API (`api.github.com/repos/mattmurdock0011/GPClient-Open/releases/latest`) to check whether a newer open-source release is available. If you explicitly click *Download & Install* (on Desktop or on direct GitHub Release Android APKs), the app downloads the release installer/APK and `SHA256SUMS.txt` directly from GitHub Releases and verifies the cryptographic SHA-256 digest (plus package ID, `versionCode`, and exact signing certificate on Android) before handing off to the OS installer. Google Play builds omit `REQUEST_INSTALL_PACKAGES` and receive updates exclusively through Google Play.
- **Network & DNS / IPv6 Check (User-Initiated):** Only when you explicitly tap *Run Network Check* under *Settings → Diagnostics*, the app sends lightweight HTTPS GET requests to `api4.ipify.org` and `api6.ipify.org` (`?format=text`, through your configured corporate proxy if set) to determine whether your public IPv4/IPv6 address is routed through the VPN.

### 5. Data Sharing & Third Parties
GPClient Open shares **zero** personal data with third parties, advertisers, or analytics providers.

### 6. Data Deletion
You can delete any saved profile and its encrypted credentials at any time inside the app, clear logs from *Diagnostics*, or uninstall the application to remove all local data permanently.

### 7. Contact
For privacy questions, open an issue at:  
https://github.com/mattmurdock0011/GPClient-Open/issues

For security vulnerabilities, **do not** open a public issue — please use [GitHub Private Vulnerability Reporting](https://github.com/mattmurdock0011/GPClient-Open/security/advisories/new) as described in [`SECURITY.md`](SECURITY.md).

---

## Türkçe

### 1. Özet
**GPClient Open**, tamamen açık kaynaklı bir VPN istemcisidir. Herhangi bir merkezi VPN sunucusu, reklam SDK'sı, analitik/telemetri servisi, çökme raporlayıcısı veya kullanıcı hesabı sistemi **çalıştırmaz**. Tüm VPN bağlantıları yalnızca sizin yapılandırdığınız kurumsal veya kişisel VPN sunucuları ile cihazınız arasında doğrudan kurulur.

### 2. Cihazınızda Yerel Olarak Saklanan Veriler
- **VPN Profilleri ve Ayarlar:** Sunucu adresleri, kullanıcı adları (isteğe bağlı), protokol seçimi, özel rota/DNS kuralları ve arayüz tercihleri yalnızca cihazınızdaki uygulama veri klasöründe tutulur.
- **Şifreler ve Oturum Çerezleri:** İşletim sisteminizin güvenli kasasında (**Windows Credential Manager**, **macOS Keychain**, **Linux Secret Service** veya Android'de donanım destekli **`AndroidKeyStore` AES-256-GCM**) şifreli olarak saklanır. Android'de `dataExtractionRules` ile tüm uygulama verileri hem bulut yedeklemesinden hem de Android 12+ cihazdan cihaza (D2D) aktarımlardan hariç tutulur. Yalnızca bağlanmayı seçtiğiniz VPN sunucusuna iletilir; başka hiçbir sunucuya gönderilmez.
- **Tanılama Günlükleri:** Bağlantı günlükleri yalnızca cihazınızda tutulur ve hiçbir yere otomatik yüklenmez. Ham şifreler ve oturum çerezleri günlüklerde maskelenir.

### 3. Android `VpnService` Kullanım Bildirimi
GPClient Open, Android `VpnService` API'sini yalnızca temel VPN istemcisi işlevini yerine getirmek için kullanır:
- Ağ trafiği cihaz içinde Rust ile şifrelenir (**GlobalProtect UDP ESP RFC 4303 / GPST TLS**, **Cisco AnyConnect CSTP**, **Fortinet FortiGate PPP-TLS**, **Ivanti / Pulse IF-T/TLS**, **Juniper Network Connect oNCP**, **F5 BIG-IP APM** veya **Array Networks TLS**) ve yalnızca kullanıcının tanımladığı VPN gateway sunucusuna iletilir.
- Trafik asla üçüncü taraf sunuculara yönlendirilmez, izlenmez veya gelir amaçlı kullanılmaz.
- İsteğe bağlı **Uygulama Bazlı Bölünmüş Tünel** için yüklü başlatıcı uygulamaları yalnızca cihaz içinde `<queries>` bildirimi ile listelenir; uygulama listeniz cihaz dışına çıkmaz.
- Tam-tünel (`0.0.0.0/0`) bağlantılarında IPv6 trafiği ve DNS sızıntıları otomatik engellenir; isteğe bağlı **Kill Switch** ayrıca tüm bölünmüş tünel/uygulama istisnalarını devre dışı bırakır.

### 4. İzinler ve İsteğe Bağlı Özellikler
- **SMS OTP Otomatik Doldurma (Android):** `READ_SMS` veya `RECEIVE_SMS` izni gerektirmeyen Google Play Services **SMS User Consent API** kullanılır. Yalnızca Android sistem penceresinde açıkça "İzin Ver" dediğiniz tek bir SMS bellekte okunarak doğrulama kodu kutuya doldurulur.
- **Kamera / Galeri (QR Profil Aktarımı):** QR kod okuma işlemi tamamen cihaz içinde yapılır; görüntü kaydedilmez veya yüklenmez.
- **Biyometrik Kilit:** Yalnızca Android `BiometricPrompt` üzerinden yerel kilit açma/doğrulama için kullanılır; biyometrik veriye erişilmez.
- **Wi-Fi Adı (SSID):** Yalnızca *Güvenilir Wi-Fi Otomasyonu* kuralı tanımlandığında yerel olarak okunur.
- **Güncelleme Denetimi ve Uygulama İçi İndirme:** Açık bırakıldığında yeni sürüm kontrolü için GitHub Releases API'sine (`api.github.com`) salt-okunur GET isteği gönderilir. *İndir ve Kur* düğmesine bastığınızda (Masaüstü veya doğrudan GitHub Release Android APK sürümlerinde) kurulum/APK dosyası ve `SHA256SUMS.txt` doğrudan GitHub Releases üzerinden indirilip kriptografik SHA-256 özeti (Android'de ayrıca paket adı, `versionCode` ve birebir imza sertifikası) doğrulanarak sistem yükleyicisine aktarılır. Google Play derlemelerinde `REQUEST_INSTALL_PACKAGES` izni kaldırılır.
- **Ağ ve DNS / IPv6 Denetimi (Kullanıcı Tetikli):** Yalnızca *Ayarlar → Tanılama* altından *Ağ Denetimini Çalıştır* düğmesine bastığınızda, genel IPv4/IPv6 çıkışınızın VPN üzerinden geçip geçmediğini kontrol etmek için `api4.ipify.org` ve `api6.ipify.org` (`?format=text`, proxy tanımlıysa proxy üzerinden) adreslerine HTTPS GET isteği gönderilir.

### 5. Veri Paylaşımı, Silme ve İletişim
GPClient Open üçüncü taraflarla hiçbir kişisel veri paylaşmaz. Tüm profilleri, şifreleri ve günlükleri uygulama içinden silebilir veya uygulamayı kaldırarak cihazdaki tüm verileri kalıcı olarak temizleyebilirsiniz. Güvenlik açıkları için herkese açık issue açmayın; [`SECURITY.md`](SECURITY.md) dosyasındaki [GitHub Özel Güvenlik Bildirimi](https://github.com/mattmurdock0011/GPClient-Open/security/advisories/new) kanalını kullanın.
