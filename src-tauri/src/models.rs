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
    pub server_cert_pin: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub last_connected_at: Option<String>,
    #[serde(default)]
    pub cached_gateways: Vec<GatewayOption>,
    #[serde(default)]
    pub preferred_gateway: Option<String>,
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
    pub server_cert_pin: String,
    pub notes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    // General
    pub theme: String,              // "light" | "system" | "dark"
    pub language: String,           // "tr" | "en"
    pub system_tray_flyout: bool,
    pub at_login: String,           // "dont_start" | "start_minimized" | "start_and_show"
    pub on_manual_launch: String,   // "show_main" | "minimized"

    // Connection
    pub traffic_routing: String,    // "system_vpn" | "local_proxy"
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
            language: "tr".to_string(),
            system_tray_flyout: false,
            at_login: "dont_start".to_string(),
            on_manual_launch: "show_main".to_string(),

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

            hip_enabled: false,
            hip_generation_mode: "auto".to_string(),
            hip_script_path: String::new(),
            hip_detector: "auto".to_string(),
            last_hip_report_at: None,

            remember_usernames: true,
            remember_passwords: true,
            remember_session_cookies: true,
            auto_read_sms_otp: true,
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
pub struct PersistedStore {
    pub active_profile_id: Option<String>,
    pub profiles: Vec<VpnProfile>,
    pub settings: AppSettings,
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
}

fn default_true() -> bool {
    true
}

fn default_host_id() -> String {
    uuid::Uuid::new_v4().to_string()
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
