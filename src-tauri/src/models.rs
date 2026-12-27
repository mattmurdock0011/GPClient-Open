use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VpnProtocol {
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

impl Default for VpnProtocol {
    fn default() -> Self {
        Self::Gp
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
        return map_locale_to_supported(&crate::backend::gpst_android::jni_get_system_language())
            .unwrap_or_else(|| "en".to_string());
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
        if let Ok(out) = std::process::Command::new("defaults")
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
            if let Ok(val) = std::env::var(key) {
                if let Some(code) = map_locale_to_supported(&val) {
                    return code;
                }
            }
        }
        "en".to_string()
    }
}

pub fn resolve_openconnect_binary() -> String {
    #[cfg(windows)]
    {
        let candidates = [
            r"C:\Program Files\OpenConnect\openconnect.exe",
            r"C:\Program Files (x86)\OpenConnect\openconnect.exe",
        ];
        for c in candidates {
            if std::path::Path::new(c).exists() {
                return c.to_string();
            }
        }
        "openconnect.exe".to_string()
    }

    #[cfg(target_os = "macos")]
    {
        let candidates = [
            "/opt/homebrew/bin/openconnect",
            "/usr/local/bin/openconnect",
            "/opt/local/bin/openconnect",
        ];
        for c in candidates {
            if std::path::Path::new(c).exists() {
                return c.to_string();
            }
        }
        "openconnect".to_string()
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let candidates = ["/usr/sbin/openconnect", "/usr/bin/openconnect", "/usr/local/bin/openconnect"];
        for c in candidates {
            if std::path::Path::new(c).exists() {
                return c.to_string();
            }
        }
        "openconnect".to_string()
    }
}
