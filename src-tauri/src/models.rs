use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
#[derive(Default)]
pub enum VpnProtocol {
    #[default]
    Gp,
    Anyconnect,
    Fortinet,
    Pulse,
    Nc,
    F5,
    Array,
}

impl VpnProtocol {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn as_cli_arg(&self) -> &'static str {
        match self {
            Self::Gp => "gp",
            Self::Anyconnect => "anyconnect",
            Self::Fortinet => "fortinet",
            Self::Pulse => "pulse",
            Self::Nc => "nc",
            Self::F5 => "f5",
            Self::Array => "array",
        }
    }
}


#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnProfile {
    pub id: String,
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub protocol: VpnProtocol,
    #[serde(default = "default_true")]
    pub use_direct_gateway: bool,
    #[serde(default)]
    pub auth_group: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub has_saved_password: bool,
    #[serde(default)]
    pub has_totp_secret: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub environment: String, // "" | "production" | "staging" | "client" | "personal"
    #[serde(default)]
    pub server_cert_pin: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub last_connected_at: Option<String>,
    #[serde(default)]
    pub cached_gateways: Vec<GatewayOption>,
    #[serde(default)]
    pub preferred_gateway: Option<String>,
    #[serde(default)]
    pub custom_include_routes: Vec<String>,
    #[serde(default)]
    pub custom_exclude_routes: Vec<String>,
    #[serde(default)]
    pub custom_dns: Vec<String>,
    #[serde(default)]
    pub post_connect_hook: String,
    #[serde(default)]
    pub post_disconnect_hook: String,
    #[serde(default)]
    pub client_cert_path: String,
    #[serde(default)]
    pub has_client_cert_password: bool,
    #[serde(default)]
    pub managed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveProfileInput {
    pub id: Option<String>,
    pub name: String,
    pub server: String,
    pub protocol: VpnProtocol,
    pub use_direct_gateway: bool,
    pub auth_group: String,
    pub username: String,
    /// Some("") clears password, Some("secret") updates password, None leaves existing password untouched
    pub password: Option<String>,
    /// Some("") clears TOTP secret, Some("BASE32") updates TOTP secret, None leaves existing untouched
    #[serde(default)]
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub pinned: Option<bool>,
    #[serde(default)]
    pub environment: String,
    pub server_cert_pin: String,
    pub notes: String,
    #[serde(default)]
    pub custom_include_routes: Vec<String>,
    #[serde(default)]
    pub custom_exclude_routes: Vec<String>,
    #[serde(default)]
    pub custom_dns: Vec<String>,
    #[serde(default)]
    pub post_connect_hook: String,
    #[serde(default)]
    pub post_disconnect_hook: String,
    #[serde(default)]
    pub client_cert_path: String,
    /// Some("") clears cert passphrase, Some("pass") updates it, None keeps existing
    #[serde(default)]
    pub client_cert_password: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    // General
    pub theme: String,              // "light" | "system" | "dark"
    pub language: String,           // "en" | "de" | "es" | "fr" | "tr" (auto-detected from OS; "en" fallback globally)
    pub system_tray_flyout: bool,
    pub at_login: String,           // "dont_start" | "start_minimized" | "start_and_show"
    pub on_manual_launch: String,   // "show_main" | "minimized"
    #[serde(default)]
    pub auto_connect_on_launch: bool,
    #[serde(default = "default_true")]
    pub desktop_notifications: bool,
    #[serde(default = "default_true")]
    pub global_shortcut_enabled: bool,
    #[serde(default = "default_global_shortcut")]
    pub global_shortcut: String,

    // Connection
    #[serde(default = "default_traffic_routing")]
    pub traffic_routing: String,    // legacy field kept for config compatibility
    #[serde(default = "default_proxy_port")]
    pub local_proxy_port: u16,
    pub reported_os: String,        // "linux" | "win" | "mac"
    pub client_version: String,     // "" => default
    #[serde(default = "default_host_id")]
    pub host_id: String,            // Persistent machine UUID for GlobalProtect host-id / override cookies
    pub gateway_selection: String,  // "auto" | "manual"
    pub gateway_ip_preference: String, // "auto" | "ipv4" | "ipv6"
    pub ipv4_only_tunnel: bool,
    pub force_tcp_transport: bool,  // --no-dtls
    pub disable_xml_post: bool,     // --no-xmlpost
    pub custom_hostname: String,    // --local-hostname
    pub reconnect_timeout: u32,     // --reconnect-timeout
    pub mtu: Option<u32>,           // --mtu
    pub dpd_interval: Option<u32>,  // --force-dpd
    #[serde(default = "default_split_mode")]
    pub split_tunnel_mode: String,  // "all" | "exclude" | "include"
    #[serde(default)]
    pub split_tunnel_apps: Vec<String>,
    #[serde(default)]
    pub trusted_wifi_ssids: Vec<String>,
    #[serde(default = "default_wifi_action")]
    pub trusted_wifi_action: String, // "none" | "disconnect" | "auto_connect_untrusted"
    #[serde(default = "default_true")]
    pub auto_reconnect_on_wake: bool,
    #[serde(default)]
    pub android_kill_switch: bool,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default)]
    pub proxy_url: String,
    #[serde(default)]
    pub allow_desktop_hooks: bool,
    #[serde(default = "default_expiry_warn_minutes")]
    pub session_expiry_warn_minutes: u32,

    // Host Profile (HIP)
    pub hip_enabled: bool,
    pub hip_generation_mode: String, // "auto" | "custom_script"
    pub hip_script_path: String,
    pub hip_detector: String,        // "auto"
    pub last_hip_report_at: Option<String>,

    // Authentication
    pub remember_usernames: bool,
    pub remember_passwords: bool,
    pub remember_session_cookies: bool,
    #[serde(default = "default_true")]
    pub auto_read_sms_otp: bool,
    #[serde(default)]
    pub biometric_lock: bool,
    pub use_system_browser: bool,
    pub browser: String,            // "auto" | "edge" | "chrome" | "firefox" | "safari"
    pub client_cert_enabled: bool,
    pub client_cert_path: String,

    // SSL/TLS
    pub ignore_cert_errors: bool,

    // Diagnostics
    pub log_level: String,          // "error" | "warn" | "info" | "debug" | "trace"
    pub openconnect_path: String,

    // About Preferences
    pub check_updates_auto: bool,
    pub feature_highlights: bool,
}

impl Default for AppSettings {
    fn default() -> Self {
        let default_os = if cfg!(target_os = "windows") {
            "win"
        } else if cfg!(target_os = "macos") {
            "mac"
        } else if cfg!(target_os = "android") {
            "android"
        } else {
            "linux"
        };

        Self {
            theme: "system".to_string(),
            language: detect_system_language(),
            system_tray_flyout: false,
            at_login: "dont_start".to_string(),
            on_manual_launch: "show_main".to_string(),
            auto_connect_on_launch: false,
            desktop_notifications: true,
            global_shortcut_enabled: true,
            global_shortcut: default_global_shortcut(),

            traffic_routing: "system_vpn".to_string(),
            local_proxy_port: 1080,
            reported_os: default_os.to_string(),
            client_version: String::new(),
            host_id: default_host_id(),
            gateway_selection: "auto".to_string(),
            gateway_ip_preference: "auto".to_string(),
            ipv4_only_tunnel: false,
            force_tcp_transport: false,
            disable_xml_post: false,
            custom_hostname: String::new(),
            reconnect_timeout: 300,
            mtu: None,
            dpd_interval: None,
            split_tunnel_mode: default_split_mode(),
            split_tunnel_apps: Vec::new(),
            trusted_wifi_ssids: Vec::new(),
            trusted_wifi_action: default_wifi_action(),
            auto_reconnect_on_wake: true,
            android_kill_switch: false,
            allow_lan: false,
            proxy_url: String::new(),
            allow_desktop_hooks: false,
            session_expiry_warn_minutes: default_expiry_warn_minutes(),

            hip_enabled: false,
            hip_generation_mode: "auto".to_string(),
            hip_script_path: String::new(),
            hip_detector: "auto".to_string(),
            last_hip_report_at: None,

            remember_usernames: true,
            remember_passwords: true,
            remember_session_cookies: true,
            auto_read_sms_otp: true,
            biometric_lock: false,
            use_system_browser: false,
            browser: "auto".to_string(),
            client_cert_enabled: false,
            client_cert_path: String::new(),

            ignore_cert_errors: false,

            log_level: "info".to_string(),
            openconnect_path: resolve_openconnect_binary(),

            check_updates_auto: true,
            feature_highlights: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionHistoryEntry {
    pub id: String,
    pub profile_name: String,
    pub server: String,
    pub protocol: String,
    pub started_at: String,
    pub ended_at: String,
    pub duration_secs: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub latency_ms: Option<u32>,
    pub outcome: String, // "disconnected" | "error"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkDiagnosticsResult {
    pub checked_at: String,
    pub vpn_connected: bool,
    pub assigned_vpn_ip: String,
    pub public_ipv4: Option<String>,
    pub public_ipv6: Option<String>,
    pub ipv6_exposed: bool,
    pub dns_servers: Vec<String>,
    pub gateway_host: String,
    pub gateway_tcp_ms: Option<u32>,
    pub dns_resolve_ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PersistedStore {
    pub active_profile_id: Option<String>,
    pub profiles: Vec<VpnProfile>,
    pub settings: AppSettings,
    #[serde(default)]
    pub session_history: Vec<SessionHistoryEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnState {
    Disconnected,
    Connecting,
    WaitingForCertApproval,
    WaitingForSms,
    VerifyingSms,
    WaitingForGatewaySelection,
    WaitingForSaml,
    Connected,
    Disconnecting,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayOption {
    pub name: String,
    pub host: String,
    pub priority: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GatewayLatencyResult {
    pub name: String,
    pub host: String,
    pub latency_ms: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpCodeSnapshot {
    pub code: String,
    pub seconds_remaining: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerCertInspection {
    pub host: String,
    pub port: u16,
    pub pin_sha256: String,
    pub cert_sha256_hex: String,
    pub subject_cn: String,
    pub issuer_cn: String,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnStatusSnapshot {
    pub state: VpnState,
    pub message: String,
    pub active_profile_id: Option<String>,
    pub active_server: String,
    pub assigned_ip: String,
    pub tunnel_protocol: String,
    pub connected_at_epoch_ms: Option<i64>,
    pub pending_sms_prompt: Option<String>,
    pub pending_cert_server: Option<String>,
    pub pending_cert_pin: Option<String>,
    pub pending_gateways: Vec<GatewayOption>,
    #[serde(default)]
    pub pending_saml_url: Option<String>,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_bps: u64,
    #[serde(default)]
    pub tx_bps: u64,
    #[serde(default)]
    pub latency_ms: Option<u32>,
    #[serde(default)]
    pub gateway_ip: String,
    #[serde(default)]
    pub mtu: Option<u32>,
    #[serde(default)]
    pub dns_servers: Vec<String>,
    #[serde(default)]
    pub include_routes: Vec<String>,
    #[serde(default)]
    pub exclude_routes: Vec<String>,
    #[serde(default)]
    pub session_expires_at: Option<String>,
    #[serde(default)]
    pub session_expires_at_epoch_ms: Option<i64>,
}

impl Default for VpnStatusSnapshot {
    fn default() -> Self {
        Self {
            state: VpnState::Disconnected,
            message: String::new(),
            active_profile_id: None,
            active_server: String::new(),
            assigned_ip: String::new(),
            tunnel_protocol: String::new(),
            connected_at_epoch_ms: None,
            pending_sms_prompt: None,
            pending_cert_server: None,
            pending_cert_pin: None,
            pending_gateways: Vec::new(),
            pending_saml_url: None,
            rx_bytes: 0,
            tx_bytes: 0,
            rx_bps: 0,
            tx_bps: 0,
            latency_ms: None,
            gateway_ip: String::new(),
            mtu: None,
            dns_servers: Vec::new(),
            include_routes: Vec::new(),
            exclude_routes: Vec::new(),
            session_expires_at: None,
            session_expires_at_epoch_ms: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub timestamp: String,
    pub level: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentInfo {
    pub os: String,
    pub arch: String,
    pub app_version: String,
    pub openconnect_path: String,
    pub openconnect_available: bool,
    pub openconnect_version: String,
    pub log_file_path: String,
    pub config_file_path: String,
    pub backend_kind: String,
    #[serde(default)]
    pub locked_settings: Vec<String>,
    #[serde(default)]
    pub self_update_supported: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HipPreviewReport {
    pub generated_at: String,
    pub os_name: String,
    pub host_name: String,
    pub architecture: String,
    pub xml_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub update_available: bool,
    pub current_version: String,
    pub latest_version: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub release_notes: String,
    #[serde(default)]
    pub asset_name: Option<String>,
    #[serde(default)]
    pub asset_download_url: Option<String>,
    #[serde(default)]
    pub asset_size_bytes: Option<u64>,
    #[serde(default)]
    pub asset_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstalledAppInfo {
    pub package_name: String,
    pub label: String,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressEvent {
    pub downloaded_bytes: u64,
    pub total_bytes: u64,
    pub percent: u8,
    pub stage: String, // "downloading" | "verifying" | "launching" | "done"
}

fn default_true() -> bool {
    true
}

fn default_split_mode() -> String {
    "all".to_string()
}

fn default_wifi_action() -> String {
    "none".to_string()
}

fn default_host_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

fn default_global_shortcut() -> String {
    "CommandOrControl+Alt+V".to_string()
}

fn default_traffic_routing() -> String {
    "system_vpn".to_string()
}

fn default_proxy_port() -> u16 {
    1080
}

fn default_expiry_warn_minutes() -> u32 {
    10
}

fn map_locale_to_supported(locale: &str) -> Option<String> {
    let low = locale.trim().to_ascii_lowercase();
    if low.is_empty() {
        return None;
    }
    if low.starts_with("tr") {
        Some("tr".to_string())
    } else if low.starts_with("de") {
        Some("de".to_string())
    } else if low.starts_with("es") {
        Some("es".to_string())
    } else if low.starts_with("fr") {
        Some("fr".to_string())
    } else {
        Some("en".to_string())
    }
}

/// Detects the operating system UI language across supported locales
/// (`en`, `de`, `es`, `fr`, `tr`), defaulting to `"en"` globally.
pub fn detect_system_language() -> String {
    #[cfg(target_os = "android")]
    {
        map_locale_to_supported(&crate::backend::gpst_android::jni_get_system_language())
            .unwrap_or_else(|| "en".to_string())
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
        let mut buf = [0u16; 85];
        let len = unsafe { GetUserDefaultLocaleName(buf.as_mut_ptr(), buf.len() as i32) };
        if len > 1 {
            let locale = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
            if let Some(code) = map_locale_to_supported(&locale) {
                return code;
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleLocale"])
            .output()
        {
            let loc = String::from_utf8_lossy(&out.stdout);
            if let Some(code) = map_locale_to_supported(&loc) {
                return code;
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    {
        for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(key)
                && let Some(code) = map_locale_to_supported(&val) {
                    return code;
                }
        }
        "en".to_string()
    }
}

#[cfg(windows)]
fn expand_windows_env_vars(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(rel_end) = raw[i + 1..].find('%') {
                let name = &raw[i + 1..i + 1 + rel_end];
                if !name.is_empty() && !name.contains(['\\', '/', ';', ' '])
                    && let Ok(val) = std::env::var(name) {
                        out.push_str(&val);
                        i += rel_end + 2;
                        continue;
                    }
            }
        let ch = raw[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Resolves the authoritative Windows directory via `GetSystemWindowsDirectoryW`
/// (unaffected by user-overridable `%SystemRoot%` / `%windir%` process env vars).
#[cfg(windows)]
pub fn windows_system_root_dir() -> std::path::PathBuf {
    use std::sync::LazyLock;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

    static WIN_DIR: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
        let mut buf = [0u16; 32768];
        let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) };
        if len > 0 && (len as usize) < buf.len() {
            let s = String::from_utf16_lossy(&buf[..len as usize]);
            let p = std::path::PathBuf::from(s.trim());
            if p.is_dir() {
                return p;
            }
        }
        std::path::PathBuf::from(r"C:\Windows")
    });
    WIN_DIR.clone()
}

/// Resolves the authoritative machine-wide `ProgramData` directory via `SHGetKnownFolderPath`
/// (unaffected by user-overridable `%ProgramData%` process env vars, preventing managed-policy shadowing).
#[cfg(windows)]
pub fn windows_program_data_dir() -> std::path::PathBuf {
    use std::sync::LazyLock;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};

    static PROG_DATA: LazyLock<std::path::PathBuf> = LazyLock::new(|| {
        let mut ptr: *mut u16 = std::ptr::null_mut();
        let hr = unsafe {
            SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut ptr)
        };
        if hr == 0 && !ptr.is_null() {
            let mut len = 0usize;
            unsafe {
                while *ptr.add(len) != 0 && len < 32768 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(ptr, len);
                let path = std::path::PathBuf::from(String::from_utf16_lossy(slice));
                CoTaskMemFree(ptr as *const core::ffi::c_void);
                if path.is_dir() {
                    return path;
                }
            }
        } else if !ptr.is_null() {
            unsafe { CoTaskMemFree(ptr as *const core::ffi::c_void) };
        }
        std::path::PathBuf::from(r"C:\ProgramData")
    });
    PROG_DATA.clone()
}

/// Resolves a Windows binary inside the authoritative `System32` directory
/// (never relying on CWD, PATH, or spoofable `%SystemRoot%`).
#[cfg(windows)]
pub fn windows_system32_exe(relative_name: &str) -> std::path::PathBuf {
    windows_system_root_dir()
        .join("System32")
        .join(relative_name)
}

/// Parses a server endpoint (`host`, `host:port`, `[::1]:443`, `https://host:port/path`)
/// into `(bare_host, port)` safely handling bracketed and bare IPv6 literals.
pub fn parse_host_port(raw: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let without_scheme = if let Some(rest) = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
    {
        rest
    } else if let Some((_, rest)) = trimmed.split_once("://") {
        rest
    } else {
        trimmed
    };
    let host_port = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .trim();
    if host_port.is_empty() || host_port.starts_with('-') || host_port.contains('@') {
        return None;
    }
    if let Some(after_open) = host_port.strip_prefix('[') {
        let (ipv6, rest) = after_open.split_once(']')?;
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let port = if let Some(p_str) = rest.strip_prefix(':') {
            p_str.parse::<u16>().ok().filter(|p| *p > 0)?
        } else if rest.is_empty() {
            default_port
        } else {
            return None;
        };
        return Some((ipv6.to_string(), port));
    }
    if host_port.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((host_port.to_string(), default_port));
    }
    if let Some((h, p_str)) = host_port.rsplit_once(':') {
        if h.is_empty() || h.contains(':') || h.starts_with('-') {
            return None;
        }
        let port = p_str.parse::<u16>().ok().filter(|p| *p > 0)?;
        Some((h.to_string(), port))
    } else {
        Some((host_port.to_string(), default_port))
    }
}

/// Extracts only the normalized bare host (no scheme, path, query, brackets, or port).
pub fn extract_bare_host_common(raw: &str) -> String {
    parse_host_port(raw, 443)
        .map(|(h, _)| h)
        .unwrap_or_else(|| raw.trim().to_string())
}

/// Strictly validates a user-entered VPN server endpoint (optional `https://`/`http://` scheme,
/// valid host[:port] or IPv6 literal, optional safe path; rejects `@`, `?`, `#`, `\`, leading `-`,
/// whitespace, control chars, and `..` path segments).
pub fn is_safe_server_endpoint(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return false;
    }
    if trimmed.starts_with('-')
        || trimmed.contains(['@', '?', '#', '\\'])
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("HTTPS://"))
        .or_else(|| trimmed.strip_prefix("http://"))
        .or_else(|| trimmed.strip_prefix("HTTP://"))
        .unwrap_or(trimmed);
    if rest.contains("://") {
        return false;
    }
    let (authority, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    if !is_safe_gateway_host(authority) {
        return false;
    }
    if let Some(p) = path_part {
        if p.split('/').any(|seg| seg == "..") {
            return false;
        }
        if !p
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'-' | b'_' | b'~'))
        {
            return false;
        }
    }
    true
}

/// Strictly validates a VPN portal or gateway host string (rejects leading `-`, `@`, `?`, `#`,
/// whitespace, control chars, and path segments).
pub fn is_safe_gateway_host(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return false;
    }
    if trimmed.starts_with('-')
        || trimmed.contains(['@', '?', '#', '/', '\\'])
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return false;
    }
    let Some((host, _port)) = parse_host_port(trimmed, 443) else {
        return false;
    };
    if host.is_empty() || host.starts_with('-') || host.starts_with('.') {
        return false;
    }
    if host.parse::<std::net::Ipv4Addr>().is_ok() || host.parse::<std::net::Ipv6Addr>().is_ok() {
        return true;
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Resolves a Windows binary directly inside the authoritative Windows root directory (e.g. `explorer.exe`).
#[cfg(windows)]
pub fn windows_root_exe(name: &str) -> std::path::PathBuf {
    windows_system_root_dir().join(name)
}

/// Returns `true` if the current Windows process holds an elevated (Administrator) token.
#[cfg(windows)]
pub fn windows_is_elevated() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    let mut token: HANDLE = std::ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 || token.is_null() {
        return false;
    }
    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
    let mut ret_len = 0u32;
    let info_ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
    };
    unsafe { CloseHandle(token) };
    info_ok != 0 && elev.TokenIsElevated != 0
}

#[cfg(windows)]
fn is_sid_privileged_writer(sid: windows_sys::Win32::Security::PSID) -> bool {
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    if sid.is_null() {
        return false;
    }
    for wk in [WinLocalSystemSid, WinBuiltinAdministratorsSid] {
        let mut buf = [0u8; 68];
        let mut len = buf.len() as u32;
        if unsafe { CreateWellKnownSid(wk, std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut len) } != 0
            && unsafe { EqualSid(sid, buf.as_mut_ptr().cast()) } != 0
        {
            return true;
        }
    }
    // Also allow NT SERVICE\TrustedInstaller (S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464),
    // which holds inherited Full Control on `C:\Program Files` and owns `C:\Windows\System32`.
    const fn build_trusted_installer_sid() -> [u8; 32] {
        let s0 = 80u32.to_le_bytes();
        let s1 = 956_008_885u32.to_le_bytes();
        let s2 = 3_418_522_649u32.to_le_bytes();
        let s3 = 1_831_038_044u32.to_le_bytes();
        let s4 = 1_853_292_631u32.to_le_bytes();
        let s5 = 2_271_478_464u32.to_le_bytes();
        [
            0x01, 0x06, // Revision = 1, SubAuthorityCount = 6
            0x00, 0x00, 0x00, 0x00, 0x00, 0x05, // NT Authority (5)
            s0[0], s0[1], s0[2], s0[3],
            s1[0], s1[1], s1[2], s1[3],
            s2[0], s2[1], s2[2], s2[3],
            s3[0], s3[1], s3[2], s3[3],
            s4[0], s4[1], s4[2], s4[3],
            s5[0], s5[1], s5[2], s5[3],
        ]
    }
    const TRUSTED_INSTALLER_SID: [u8; 32] = build_trusted_installer_sid();
    unsafe { EqualSid(sid, TRUSTED_INSTALLER_SID.as_ptr() as *mut core::ffi::c_void) != 0 }
}

#[cfg(windows)]
fn is_sid_creator_owner(sid: windows_sys::Win32::Security::PSID) -> bool {
    use windows_sys::Win32::Security::{CreateWellKnownSid, EqualSid, WinCreatorOwnerSid};
    if sid.is_null() {
        return false;
    }
    let mut buf = [0u8; 68];
    let mut len = buf.len() as u32;
    unsafe {
        CreateWellKnownSid(
            WinCreatorOwnerSid,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        ) != 0
            && EqualSid(sid, buf.as_mut_ptr().cast()) != 0
    }
}

#[cfg(windows)]
pub(crate) fn is_windows_local_fixed_path(path: &std::path::Path) -> bool {
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_FIXED: u32 = 3;

    if !path.is_absolute() {
        return false;
    }
    let mut comps = path.components();
    let Some(Component::Prefix(prefix)) = comps.next() else {
        return false;
    };
    if !matches!(comps.next(), Some(Component::RootDir)) {
        return false;
    }
    if comps.any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    let drive = match prefix.kind() {
        Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d,
        _ => return false,
    };
    let root_wide: [u16; 4] = [drive as u16, b':' as u16, b'\\' as u16, 0];
    unsafe { GetDriveTypeW(root_wide.as_ptr()) == DRIVE_FIXED }
}

#[cfg(windows)]
pub(crate) fn is_windows_reparse_point(path: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        }
        Err(_) => true,
    }
}

#[cfg(windows)]
pub(crate) fn has_reparse_point_in_ancestors(path: &std::path::Path) -> bool {
    let mut cur = Some(path);
    while let Some(p) = cur {
        // Stop before checking drive root (`C:\`) itself.
        if p.parent().is_none() {
            break;
        }
        if is_windows_reparse_point(p) {
            return true;
        }
        cur = p.parent();
    }
    false
}

/// Checks existing path components (ignoring not-yet-created leaf segments) for NTFS reparse points
/// or symlinks so elevated file/directory creation never traverses an attacker-planted junction.
#[cfg(windows)]
pub(crate) fn has_reparse_point_in_existing_ancestors(path: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    let mut cur = Some(path);
    while let Some(p) = cur {
        if p.parent().is_none() {
            break;
        }
        match std::fs::symlink_metadata(p) {
            Ok(meta) => {
                if meta.file_type().is_symlink()
                    || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                {
                    return true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
        cur = p.parent();
    }
    false
}

#[cfg(windows)]
fn check_windows_path_dacl_mask(path: &std::path::Path, disallowed_mask: u32) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
        GetSecurityDescriptorDacl, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    };
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
    const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
    const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    if !is_windows_local_fixed_path(path) || has_reparse_point_in_ancestors(path) {
        return false;
    }

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        if !sd.is_null() {
            unsafe { LocalFree(sd.cast()) };
        }
        return false;
    }

    let mut protected = is_sid_privileged_writer(owner_sid);
    if protected {
        let mut dacl_present = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        if unsafe { GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted) } == 0
            || dacl_present == 0
            || dacl.is_null()
        {
            // NULL DACL grants full access to Everyone.
            protected = false;
        } else {
            let ace_count = unsafe { (*dacl).AceCount };
            for idx in 0..ace_count {
                let mut ace_ptr: *mut core::ffi::c_void = std::ptr::null_mut();
                if unsafe { GetAce(dacl, idx as u32, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                    protected = false;
                    break;
                }
                let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
                let is_inherit_only = (header.AceFlags & INHERIT_ONLY_ACE) != 0;
                match header.AceType {
                    ACCESS_ALLOWED_ACE_TYPE => {
                        let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                        let sid_ptr: PSID = std::ptr::addr_of!(ace.SidStart) as PSID;
                        if (ace.Mask & disallowed_mask) != 0 {
                            let allowed_sid = is_sid_privileged_writer(sid_ptr)
                                || (is_inherit_only && is_sid_creator_owner(sid_ptr));
                            if !allowed_sid {
                                protected = false;
                                break;
                            }
                        }
                    }
                    // Explicit deny ACEs only restrict access.
                    ACCESS_DENIED_ACE_TYPE
                    | ACCESS_DENIED_OBJECT_ACE_TYPE
                    | ACCESS_DENIED_CALLBACK_ACE_TYPE
                    | ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {}
                    // Fail closed on object/callback/unknown allow ACE types.
                    _ => {
                        protected = false;
                        break;
                    }
                }
            }
        }
    }

    unsafe { LocalFree(sd.cast()) };
    protected
}

/// Verifies on Windows that `path` is on a local fixed drive, has no symlink/junction/reparse-point
/// in itself or any ancestor, is owned strictly by `SYSTEM`, `Administrators`, or `TrustedInstaller`,
/// and has an explicit DACL where NO other principal holds write/delete/ACL-modify rights.
#[cfg(windows)]
fn check_single_windows_path_admin_protected(path: &std::path::Path) -> bool {
    const WRITE_OR_MODIFY_MASK: u32 = 0x4000_0000 // GENERIC_WRITE
        | 0x1000_0000 // GENERIC_ALL
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x0000_0002 // FILE_WRITE_DATA / FILE_ADD_FILE
        | 0x0000_0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
        | 0x0000_0010 // FILE_WRITE_EA
        | 0x0000_0040 // FILE_DELETE_CHILD
        | 0x0000_0100; // FILE_WRITE_ATTRIBUTES
    check_windows_path_dacl_mask(path, WRITE_OR_MODIFY_MASK)
}

#[cfg(windows)]
pub fn windows_is_admin_protected_path(path: &std::path::Path) -> bool {
    const ANCESTOR_TAMPER_MASK: u32 = 0x1000_0000 // GENERIC_ALL
        | 0x0001_0000 // DELETE
        | 0x0004_0000 // WRITE_DAC
        | 0x0008_0000 // WRITE_OWNER
        | 0x0000_0040; // FILE_DELETE_CHILD

    if !check_single_windows_path_admin_protected(path) {
        return false;
    }
    let mut cur = path.parent();
    if path.is_file()
        && let Some(parent) = cur
    {
        if !check_single_windows_path_admin_protected(parent) {
            return false;
        }
        cur = parent.parent();
    }
    // Verify no non-privileged user can delete/rename any ancestor directory up to the drive root.
    while let Some(anc) = cur {
        if anc.parent().is_none() {
            break;
        }
        if !check_windows_path_dacl_mask(anc, ANCESTOR_TAMPER_MASK) {
            return false;
        }
        cur = anc.parent();
    }
    true
}

#[cfg(windows)]
fn is_windows_path_owned_by_privileged(path: &std::path::Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};

    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut owner_sid: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner_sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if status != 0 || sd.is_null() {
        if !sd.is_null() {
            unsafe { LocalFree(sd.cast()) };
        }
        return false;
    }
    let ok = is_sid_privileged_writer(owner_sid);
    unsafe { LocalFree(sd.cast()) };
    ok
}

/// Ensures a protected directory under `C:\ProgramData\GPClientOpen\<subdir>` accessible only
/// to `SYSTEM` and `Administrators` (used for elevated helper scripts, runtime & update installers
/// to eliminate `%LOCALAPPDATA%` Medium->High integrity TOCTOU tampering).
#[cfg(windows)]
pub fn windows_secure_admin_dir(subdir: &str) -> Result<std::path::PathBuf, String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        SetNamedSecurityInfoW, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, PSECURITY_DESCRIPTOR,
        PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;

    if subdir.is_empty()
        || !subdir
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("Invalid secure admin directory name.".to_string());
    }

    let root = windows_program_data_dir().join("GPClientOpen");
    let target = root.join(subdir);

    // SDDL: protected DACL granting full access solely to LocalSystem (SY) and Administrators (BA).
    let sddl: Vec<u16> = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
        .encode_utf16()
        .chain(Some(0))
        .collect();

    for dir in [&root, &target] {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let mut sd_size = 0u32;
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                &mut sd_size,
            )
        } == 0
            || sd.is_null()
        {
            return Err("Failed to build admin-only security descriptor.".to_string());
        }

        let wide: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        // Create atomically with the admin-only SECURITY_ATTRIBUTES (no create-then-ACL TOCTOU).
        let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } != 0;
        let last_err = if created { 0 } else { unsafe { GetLastError() } };

        if !created {
            if last_err != ERROR_ALREADY_EXISTS {
                unsafe { LocalFree(sd.cast()) };
                return Err(format!(
                    "Failed to create secure directory {} (error {last_err}).",
                    dir.display()
                ));
            }
            // Existing path: reject symlinks/junctions, non-directories, or non-admin owners.
            match std::fs::symlink_metadata(dir) {
                Ok(existing_meta)
                    if !is_windows_reparse_point(dir) && existing_meta.is_dir() => {}
                _ => {
                    unsafe { LocalFree(sd.cast()) };
                    return Err(format!(
                        "Refusing to use symlinked or non-directory path {}",
                        dir.display()
                    ));
                }
            }
            if !is_windows_path_owned_by_privileged(dir) {
                unsafe { LocalFree(sd.cast()) };
                return Err(format!(
                    "Refusing to use pre-existing non-admin-owned directory {}",
                    dir.display()
                ));
            }
            let mut dacl_present = 0i32;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut dacl_defaulted = 0i32;
            let got_dacl = unsafe {
                GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
            };
            if got_dacl == 0 || dacl_present == 0 || dacl.is_null() {
                unsafe { LocalFree(sd.cast()) };
                return Err("Failed to extract DACL for admin-only directory.".to_string());
            }
            let rc = unsafe {
                SetNamedSecurityInfoW(
                    wide.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null_mut(),
                )
            };
            unsafe { LocalFree(sd.cast()) };
            if rc != 0 {
                return Err(format!(
                    "Failed to apply admin-only ACL on {} (error {rc}).",
                    dir.display()
                ));
            }
        } else {
            unsafe { LocalFree(sd.cast()) };
        }

        if !windows_is_admin_protected_path(dir) {
            return Err(format!(
                "Directory {} failed admin ownership/ACL verification.",
                dir.display()
            ));
        }
    }

    Ok(target)
}

#[cfg(windows)]
fn query_windows_reg_value(key: &str, value_name: Option<&str>) -> Option<String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let mut cmd = Command::new(windows_system32_exe("reg.exe"));
    cmd.arg("query").arg(key);
    match value_name {
        Some(v) => {
            cmd.arg("/v").arg(v);
        }
        None => {
            cmd.arg("/ve");
        }
    }
    let out = cmd.creation_flags(CREATE_NO_WINDOW).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    for line in text.lines() {
        for reg_type in ["REG_EXPAND_SZ", "REG_SZ"] {
            if let Some((_, val)) = line.split_once(reg_type) {
                let cleaned = val.trim();
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }
    None
}

#[cfg(windows)]
fn read_windows_registry_path_dirs() -> Vec<String> {
    let mut dirs = Vec::new();
    for key in [
        r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        r"HKCU\Environment",
    ] {
        if let Some(raw_path) = query_windows_reg_value(key, Some("Path")) {
            let expanded = expand_windows_env_vars(&raw_path);
            for part in expanded.split(';') {
                let clean = part.trim().trim_matches('"');
                if !clean.is_empty() {
                    dirs.push(clean.to_string());
                }
            }
        }
    }
    dirs
}

#[cfg(windows)]
fn read_windows_registry_openconnect_candidates() -> Vec<String> {
    let mut out = Vec::new();
    for key in [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\openconnect.exe",
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\openconnect.exe",
    ] {
        if let Some(raw) = query_windows_reg_value(key, None) {
            let clean = expand_windows_env_vars(raw.trim().trim_matches('"'));
            if !clean.is_empty() {
                out.push(clean);
            }
        }
        if let Some(raw_dir) = query_windows_reg_value(key, Some("Path")) {
            for part in expand_windows_env_vars(&raw_dir).split(';') {
                let dir = part.trim().trim_matches('"');
                if !dir.is_empty() {
                    out.push(
                        std::path::Path::new(dir)
                            .join("openconnect.exe")
                            .to_string_lossy()
                            .to_string(),
                    );
                }
            }
        }
    }
    for key in [
        r"HKLM\SOFTWARE\OpenConnect",
        r"HKLM\SOFTWARE\WOW6432Node\OpenConnect",
        r"HKCU\SOFTWARE\OpenConnect",
    ] {
        for val_name in ["InstallDir", "InstallLocation", "Path", ""] {
            let vn = if val_name.is_empty() { None } else { Some(val_name) };
            if let Some(raw) = query_windows_reg_value(key, vn) {
                let clean = expand_windows_env_vars(raw.trim().trim_matches('"'));
                let p = std::path::Path::new(&clean);
                if p.is_file() {
                    out.push(clean);
                } else if !clean.is_empty() {
                    out.push(p.join("openconnect.exe").to_string_lossy().to_string());
                }
            }
        }
    }
    out
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn push_unique_candidate(list: &mut Vec<String>, candidate: String) {
    let trimmed = candidate.trim().trim_matches('"').to_string();
    if trimmed.is_empty() {
        return;
    }
    let already = if cfg!(windows) {
        list.iter().any(|existing| existing.eq_ignore_ascii_case(&trimmed))
    } else {
        list.iter().any(|existing| existing == &trimmed)
    };
    if !already {
        list.push(trimmed);
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn collect_openconnect_candidates(configured: Option<&str>) -> Vec<String> {
    let mut candidates = Vec::new();
    let bin_name = if cfg!(windows) { "openconnect.exe" } else { "openconnect" };

    // 1. User-configured path (file or directory containing openconnect)
    if let Some(raw) = configured {
        let clean = raw.trim().trim_matches('"');
        let has_sep = clean.contains('\\') || clean.contains('/') || clean.contains(':');
        if !clean.is_empty() && has_sep {
            let p = std::path::Path::new(clean);
            #[cfg(windows)]
            let allow_probe = is_windows_local_fixed_path(p);
            #[cfg(not(windows))]
            let allow_probe = true;
            if allow_probe {
                if p.is_dir() {
                    push_unique_candidate(&mut candidates, p.join(bin_name).to_string_lossy().to_string());
                } else {
                    push_unique_candidate(&mut candidates, clean.to_string());
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let elevated = windows_is_elevated();
        // 2. Real installation directories first (preferred over shims because vpnc-script-win.js sits alongside)
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let pf_w64 = std::env::var("ProgramW6432").unwrap_or_else(|_| pf.clone());
        let pf_x86 =
            std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
        let sys_drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());

        for base in [
            format!(r"{pf}\OpenConnect\{bin_name}"),
            format!(r"{pf_w64}\OpenConnect\{bin_name}"),
            format!(r"{pf_x86}\OpenConnect\{bin_name}"),
            r"C:\Program Files\OpenConnect\openconnect.exe".to_string(),
            r"C:\Program Files (x86)\OpenConnect\openconnect.exe".to_string(),
            format!(r"{pf}\OpenConnect-GUI\{bin_name}"),
            format!(r"{pf_w64}\OpenConnect-GUI\{bin_name}"),
            format!(r"{pf_x86}\OpenConnect-GUI\{bin_name}"),
            format!(r"{sys_drive}\OpenConnect\{bin_name}"),
        ] {
            push_unique_candidate(&mut candidates, base);
        }

        // Only probe per-user writable locations (LocalAppData/Scoop/WinGet/Choco/HKCU PATH) when
        // NOT running elevated; elevated sessions strictly require Admin-owned binaries.
        if !elevated {
            let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
            let user_profile = std::env::var("USERPROFILE").unwrap_or_default();
            let choco_root = std::env::var("ChocolateyInstall")
                .unwrap_or_else(|_| r"C:\ProgramData\chocolatey".to_string());

            if !local_app.is_empty() {
                push_unique_candidate(&mut candidates, format!(r"{local_app}\Programs\OpenConnect\{bin_name}"));
                push_unique_candidate(
                    &mut candidates,
                    format!(r"{local_app}\Programs\OpenConnect-GUI\{bin_name}"),
                );
            }

            if !user_profile.is_empty() {
                push_unique_candidate(
                    &mut candidates,
                    format!(r"{user_profile}\scoop\apps\openconnect\current\{bin_name}"),
                );
            }

            if !local_app.is_empty() {
                let winget_pkgs = std::path::Path::new(&local_app)
                    .join("Microsoft")
                    .join("WinGet")
                    .join("Packages");
                if let Ok(entries) = std::fs::read_dir(&winget_pkgs) {
                    for entry in entries.flatten() {
                        let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                        if !name.contains("openconnect") {
                            continue;
                        }
                        let root = entry.path();
                        push_unique_candidate(&mut candidates, root.join(bin_name).to_string_lossy().to_string());
                        if let Ok(sub) = std::fs::read_dir(&root) {
                            for s in sub.flatten() {
                                if s.path().is_dir() {
                                    push_unique_candidate(
                                        &mut candidates,
                                        s.path().join(bin_name).to_string_lossy().to_string(),
                                    );
                                }
                            }
                        }
                    }
                }
            }

            for msys in [
                r"C:\msys64\mingw64\bin\openconnect.exe",
                r"C:\msys64\ucrt64\bin\openconnect.exe",
                r"C:\msys64\clang64\bin\openconnect.exe",
                r"C:\msys64\usr\bin\openconnect.exe",
            ] {
                push_unique_candidate(&mut candidates, msys.to_string());
            }

            for reg_cand in read_windows_registry_openconnect_candidates() {
                push_unique_candidate(&mut candidates, reg_cand);
            }

            push_unique_candidate(&mut candidates, format!(r"{choco_root}\bin\{bin_name}"));
            push_unique_candidate(&mut candidates, r"C:\ProgramData\chocolatey\bin\openconnect.exe".to_string());
            if !user_profile.is_empty() {
                push_unique_candidate(&mut candidates, format!(r"{user_profile}\scoop\shims\{bin_name}"));
            }
            if !local_app.is_empty() {
                push_unique_candidate(
                    &mut candidates,
                    format!(r"{local_app}\Microsoft\WinGet\Links\{bin_name}"),
                );
            }

            for dir in read_windows_registry_path_dirs() {
                push_unique_candidate(
                    &mut candidates,
                    std::path::Path::new(&dir)
                        .join(bin_name)
                        .to_string_lossy()
                        .to_string(),
                );
            }

            if let Ok(proc_path) = std::env::var("PATH") {
                for dir in proc_path.split(';') {
                    let clean = dir.trim().trim_matches('"');
                    if !clean.is_empty() {
                        push_unique_candidate(
                            &mut candidates,
                            std::path::Path::new(clean)
                                .join(bin_name)
                                .to_string_lossy()
                                .to_string(),
                        );
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        for c in [
            "/opt/homebrew/bin/openconnect",
            "/opt/homebrew/sbin/openconnect",
            "/usr/local/bin/openconnect",
            "/usr/local/sbin/openconnect",
            "/opt/local/bin/openconnect",
            "/usr/bin/openconnect",
            "/usr/sbin/openconnect",
        ] {
            push_unique_candidate(&mut candidates, c.to_string());
        }
        if let Ok(proc_path) = std::env::var("PATH") {
            for dir in proc_path.split(':') {
                let clean = dir.trim();
                let p = std::path::Path::new(clean);
                if !clean.is_empty() && p.is_absolute() {
                    push_unique_candidate(
                        &mut candidates,
                        p.join(bin_name).to_string_lossy().to_string(),
                    );
                }
            }
        }
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        for c in [
            "/usr/sbin/openconnect",
            "/usr/bin/openconnect",
            "/usr/local/sbin/openconnect",
            "/usr/local/bin/openconnect",
            "/sbin/openconnect",
        ] {
            push_unique_candidate(&mut candidates, c.to_string());
        }
        if let Ok(proc_path) = std::env::var("PATH") {
            for dir in proc_path.split(':') {
                let clean = dir.trim();
                let p = std::path::Path::new(clean);
                if !clean.is_empty() && p.is_absolute() {
                    push_unique_candidate(
                        &mut candidates,
                        p.join(bin_name).to_string_lossy().to_string(),
                    );
                }
            }
        }
    }

    candidates
}

/// Verifies on Unix that an executable/script path is absolute, canonicalizes symlinks so
/// target ancestors are checked (preventing symlink-into-`/tmp` bypasses), rejects world-writable
/// files/ancestors, and when running as `root` (`euid == 0`) strictly enforces `uid == 0` and
/// non-group/world-writable (`0o022`) on the target and every ancestor up to `/`.
/// Returns the verified canonical `PathBuf` so callers can execute the resolved path directly.
#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub(crate) fn unix_resolve_trusted_exec_path(path: &std::path::Path) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute() {
        return None;
    }
    let is_root = unsafe { libc::geteuid() } == 0;
    let forbidden_bits = if is_root { 0o022 } else { 0o002 };

    let verify_canonical_dir_chain = |start_dir: &std::path::Path| -> bool {
        let mut cur = Some(start_dir);
        while let Some(d) = cur {
            let Ok(dm) = std::fs::symlink_metadata(d) else {
                return false;
            };
            if !dm.is_dir() || dm.file_type().is_symlink() || (dm.mode() & forbidden_bits) != 0 {
                return false;
            }
            if is_root && dm.uid() != 0 {
                return false;
            }
            cur = d.parent();
        }
        true
    };

    // Check the original leaf metadata before canonicalization so an unprivileged symlink
    // (e.g., `/tmp/openconnect -> /usr/local/bin/openconnect` on macOS) cannot bypass root checks.
    let orig_leaf_meta = std::fs::symlink_metadata(path).ok()?;
    if orig_leaf_meta.file_type().is_symlink() && is_root && orig_leaf_meta.uid() != 0 {
        return None;
    }

    // Verify every ancestor of the original (pre-canonicalization) path as well so a symlink
    // placed inside a world/group-writable directory (e.g. macOS `/tmp -> /private/tmp` 01777)
    // cannot be swapped between validation and execve(). Standard root-owned OS compatibility
    // symlinks (macOS `/etc -> private/etc`, merged-usr Linux `/bin -> usr/bin`, `/sbin -> usr/sbin`)
    // are permitted ONLY when their canonicalized target directory and all of its ancestors also
    // pass the exact same ownership and mode restrictions.
    let mut orig_cur = path.parent();
    while let Some(dir) = orig_cur {
        let Ok(dm) = std::fs::symlink_metadata(dir) else {
            return None;
        };
        if dm.file_type().is_symlink() {
            if dm.uid() != 0 {
                return None;
            }
            let Ok(canon_dir) = std::fs::canonicalize(dir) else {
                return None;
            };
            if !verify_canonical_dir_chain(&canon_dir) {
                return None;
            }
        } else {
            if !dm.is_dir() || (dm.mode() & forbidden_bits) != 0 {
                return None;
            }
            if is_root && dm.uid() != 0 {
                return None;
            }
        }
        orig_cur = dir.parent();
    }

    let canonical = std::fs::canonicalize(path).ok()?;
    let meta = std::fs::symlink_metadata(&canonical).ok()?;
    if !meta.is_file() || meta.file_type().is_symlink() {
        return None;
    }
    if (meta.mode() & forbidden_bits) != 0 {
        return None;
    }
    if is_root && meta.uid() != 0 {
        return None;
    }
    if let Some(parent) = canonical.parent()
        && !verify_canonical_dir_chain(parent)
    {
        return None;
    }
    Some(canonical)
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub(crate) fn unix_is_trusted_exec_path(path: &std::path::Path) -> bool {
    unix_resolve_trusted_exec_path(path).is_some()
}

/// Verifies that a candidate binary path actually names an `openconnect` executable
/// before spawning it with `--version` (blocks arbitrary executable probing).
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn is_valid_openconnect_filename(path: &str) -> bool {
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return false;
    }
    #[cfg(windows)]
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        // Reject UNC/SMB/device-namespace paths before any filesystem probe.
        return false;
    }
    let Some(file_name) = std::path::Path::new(trimmed)
        .file_name()
        .and_then(|n| n.to_str())
    else {
        return false;
    };
    if cfg!(windows) {
        file_name.eq_ignore_ascii_case("openconnect.exe")
            || file_name.eq_ignore_ascii_case("openconnect")
    } else {
        file_name == "openconnect"
    }
}

/// Runs `openconnect --version` cleanly (without flashing a console window on Windows)
/// and returns the first version line only if the binary actually executes cleanly.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub fn probe_openconnect_binary(path: &str) -> Option<String> {
    let trimmed = path.trim().trim_matches('"');
    if trimmed.is_empty() || !is_valid_openconnect_filename(trimmed) {
        return None;
    }
    let has_sep = trimmed.contains('\\') || trimmed.contains('/') || trimmed.contains(':');
    #[cfg(windows)]
    if windows_is_elevated() {
        let p = std::path::Path::new(trimmed);
        // Check local fixed drive + ACL BEFORE Path::is_file() to prevent outbound SMB auth.
        if !has_sep || !is_windows_local_fixed_path(p) || !windows_is_admin_protected_path(p) {
            return None;
        }
    }
    if has_sep && !std::path::Path::new(trimmed).is_file() {
        return None;
    }
    #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
    if !has_sep || !unix_is_trusted_exec_path(std::path::Path::new(trimmed)) {
        return None;
    }

    let mut cmd = std::process::Command::new(trimmed);
    cmd.arg("--version")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    let exited = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
        }
    };
    if !exited {
        return None;
    }
    let out = child.wait_with_output().ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined_lower = format!("{stdout}\n{stderr}").to_ascii_lowercase();
    if !combined_lower.contains("openconnect") {
        return None;
    }
    let first = stdout
        .lines()
        .chain(stderr.lines())
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("OpenConnect")
        .to_string();
    Some(first)
}

/// Discovers a working OpenConnect executable across the configured path, standard install dirs,
/// Windows Registry / fresh PATH, and package manager locations, returning `(resolved_path, version)`.
pub fn discover_and_probe_openconnect(configured: Option<&str>) -> Option<(String, String)> {
    #[cfg(target_os = "android")]
    {
        let _ = configured;
        Some((
            "builtin".to_string(),
            "Built-in Rust GPST Engine (Android VpnService)".to_string(),
        ))
    }

    #[cfg(target_os = "ios")]
    {
        let _ = configured;
        return Some((
            "builtin".to_string(),
            "Built-in iOS Network Extension".to_string(),
        ));
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        #[cfg(all(windows, target_arch = "x86_64"))]
        {
            // 1. Honor an explicit user-configured EXTERNAL file/directory path first if valid.
            //    If the configured path points to our managed embedded runtime, ALWAYS run
            //    `ensure_embedded_openconnect()` in step 2 so every extracted DLL/script is
            //    cryptographically verified via SHA-256 before execution.
            if let Some(raw) = configured {
                let clean = raw.trim().trim_matches('"');
                let has_sep = clean.contains('\\') || clean.contains('/') || clean.contains(':');
                if !clean.is_empty() && has_sep {
                    let p = std::path::Path::new(clean);
                    // Block UNC/SMB/network paths BEFORE any filesystem probe (prevents Net-NTLMv2 leaks).
                    if is_windows_local_fixed_path(p) {
                        let candidate = if p.is_dir() {
                            p.join("openconnect.exe").to_string_lossy().to_string()
                        } else {
                            clean.to_string()
                        };
                        let cand_path = std::path::Path::new(&candidate);
                        if is_windows_local_fixed_path(cand_path)
                            && !crate::embedded_openconnect::is_embedded_openconnect_path(&candidate)
                            && cand_path.is_file()
                            && let Some(version) = probe_openconnect_binary(&candidate)
                        {
                            return Some((candidate, version));
                        }
                    }
                }
            }

            // 2. Automatically extract / SHA-256-verify GPClient Open's embedded Windows x64
            //    OpenConnect runtime so fresh, offline, or restricted-network PCs work securely.
            if let Ok(embedded_exe) = crate::embedded_openconnect::ensure_embedded_openconnect() {
                let exe_str = embedded_exe.to_string_lossy().to_string();
                if let Some(version) = probe_openconnect_binary(&exe_str) {
                    let display_ver = if version.contains("(Built-in)") {
                        version
                    } else {
                        format!("{version} (Built-in)")
                    };
                    return Some((exe_str, display_ver));
                }
            }
        }

        for cand in collect_openconnect_candidates(configured) {
            let cand_path = std::path::Path::new(&cand);
            #[cfg(windows)]
            if !is_windows_local_fixed_path(cand_path) {
                continue;
            }
            if !cand_path.is_file() {
                continue;
            }
            if let Some(version) = probe_openconnect_binary(&cand) {
                return Some((cand, version));
            }
        }
        // Final fallback on non-elevated Windows: try bare executable name on process PATH
        // (Unix candidates already enumerate all absolute PATH directories securely).
        #[cfg(windows)]
        {
            if let Some(version) = probe_openconnect_binary("openconnect.exe") {
                return Some(("openconnect.exe".to_string(), version));
            }
        }
        None
    }
}

#[allow(dead_code)]
pub fn discover_openconnect_binary(configured: Option<&str>) -> Option<String> {
    discover_and_probe_openconnect(configured).map(|(path, _)| path)
}

pub fn resolve_openconnect_binary() -> String {
    if let Some((path, _)) = discover_and_probe_openconnect(None) {
        return path;
    }
    if cfg!(windows) {
        "openconnect.exe".to_string()
    } else {
        "openconnect".to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openconnect_candidate_discovery_prioritizes_explicit_and_standard_installs() {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            #[cfg(windows)]
            assert!(is_valid_openconnect_filename(r"C:\Program Files\OpenConnect\openconnect.exe"));
            #[cfg(not(windows))]
            assert!(is_valid_openconnect_filename("/usr/bin/openconnect"));
            assert!(!is_valid_openconnect_filename(r"C:\Windows\System32\cmd.exe"));
            assert!(!is_valid_openconnect_filename("/bin/sh"));
            assert!(probe_openconnect_binary(r"C:\Windows\System32\cmd.exe").is_none());
            assert!(probe_openconnect_binary("/bin/sh").is_none());

            let bare_cands = collect_openconnect_candidates(Some("openconnect.exe"));
            assert!(!bare_cands.is_empty());
            #[cfg(windows)]
            {
                // Bare "openconnect.exe" must NOT be added as a broken relative path;
                // Program Files\OpenConnect must come before Chocolatey shims.
                assert!(!bare_cands.iter().any(|c| c.eq_ignore_ascii_case("openconnect.exe")));
                let pf_idx = bare_cands
                    .iter()
                    .position(|c| c.to_ascii_lowercase().ends_with(r"\openconnect\openconnect.exe"))
                    .expect("Program Files OpenConnect candidate expected");
                let choco_idx = bare_cands
                    .iter()
                    .position(|c| c.to_ascii_lowercase().contains(r"chocolatey\bin\openconnect.exe"));
                if windows_is_elevated() {
                    // Elevated sessions (including Windows CI runners) must exclude Chocolatey shims.
                    assert!(choco_idx.is_none(), "Chocolatey shim must be excluded when elevated");
                } else {
                    let choco_idx = choco_idx.expect("Chocolatey shim candidate expected");
                    assert!(pf_idx < choco_idx);
                }
                assert!(bare_cands
                    .iter()
                    .any(|c| c.to_ascii_lowercase().contains("openconnect-gui")));

                // UNC / SMB / network share paths must be rejected before any filesystem probe
                assert!(!is_valid_openconnect_filename(r"\\attacker.example\share\openconnect.exe"));
                assert!(!is_valid_openconnect_filename("//attacker.example/share/openconnect.exe"));
                assert!(!is_windows_local_fixed_path(std::path::Path::new(
                    r"\\attacker.example\share\openconnect.exe"
                )));
                assert!(!collect_openconnect_candidates(Some(r"\\attacker.example\share")).iter().any(|c| c.contains("attacker.example")));

                // Verify %VAR% expansion helper
                let expanded = expand_windows_env_vars("%SystemDrive%\\OpenConnect");
                assert!(!expanded.contains('%') || std::env::var("SystemDrive").is_err());

                // Verify bare "openconnect.exe" still detects installed OpenConnect on this machine if present
                if std::path::Path::new(r"C:\Program Files\OpenConnect\openconnect.exe").is_file() {
                    let (found_path, ver) = discover_and_probe_openconnect(Some("openconnect.exe"))
                        .expect("must detect installed OpenConnect even when configured is bare openconnect.exe");
                    assert!(std::path::Path::new(&found_path).is_file());
                    assert!(ver.to_ascii_lowercase().contains("openconnect"));
                }

                // Strict allowlist ACL check: System32 and Program Files\OpenConnect must pass;
                // user-writable temp_dir must fail (proving explicit per-user SID ACEs are rejected).
                assert!(windows_is_admin_protected_path(&windows_system32_exe("cmd.exe")));
                if std::path::Path::new(r"C:\Program Files\OpenConnect\openconnect.exe").is_file() {
                    assert!(windows_is_admin_protected_path(std::path::Path::new(
                        r"C:\Program Files\OpenConnect\openconnect.exe"
                    )));
                }
                assert!(!windows_is_admin_protected_path(&std::env::temp_dir()));
                assert!(!is_windows_local_fixed_path(std::path::Path::new(
                    r"\\attacker\share\openconnect.exe"
                )));
                assert!(!is_valid_openconnect_filename(
                    r"\\attacker\share\openconnect.exe"
                ));
            }
        }
    }

    #[test]
    fn validates_safe_server_endpoints() {
        assert!(is_safe_server_endpoint("vpn.example.com"));
        assert!(is_safe_server_endpoint("https://vpn.example.com:8443/portal"));
        assert!(is_safe_server_endpoint("[2001:db8::1]:443"));
        assert!(!is_safe_server_endpoint(""));
        assert!(!is_safe_server_endpoint("--script=evil"));
        assert!(!is_safe_server_endpoint("vpn.example.com?foo=bar"));
        assert!(!is_safe_server_endpoint("vpn.example.com#frag"));
        assert!(!is_safe_server_endpoint("vpn.example.com\nX-Injected: 1"));
    }
}
