pub mod array_proto;
pub mod cstp_proto;
pub mod esp_proto;
pub mod f5_proto;
pub mod fortinet_proto;
pub mod gp_auth;
pub mod ios_ffi;
pub mod nc_proto;
pub mod pulse_proto;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub mod openconnect;

#[cfg(target_os = "android")]
pub mod gpst_android;

#[cfg(windows)]
pub mod conpty_win;

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
pub mod pty_unix;

#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub type PlatformBackend = openconnect::OpenConnectDesktopBackend;

#[cfg(target_os = "android")]
pub type PlatformBackend = gpst_android::AndroidVpnBackend;

#[cfg(target_os = "ios")]
pub type PlatformBackend = ios_ffi::IosVpnBackend;

use crate::models::{AppSettings, VpnProfile, VpnStatusSnapshot};

/// Platform-agnostic VPN engine boundary.
///
/// Desktop targets (Windows, macOS, Linux) use `OpenConnectDesktopBackend`.
/// Mobile targets (Android VpnService + JNI libopenconnect, iOS NEPacketTunnelProvider)
/// can implement this exact trait without modifying the UI, profile store, or settings layer.
pub trait VpnBackend: Send + Sync {
    fn backend_kind(&self) -> &'static str;
    fn status(&self) -> VpnStatusSnapshot;
    fn connect(
        &self,
        profile: &VpnProfile,
        password: String,
        settings: &AppSettings,
    ) -> Result<(), String>;
    fn submit_sms(&self, code: &str) -> Result<(), String>;
    fn submit_saml(&self, prelogin_cookie: &str, username: Option<&str>) -> Result<(), String>;
    fn cancel_saml(&self) {}
    fn select_gateway(&self, gateway_name: &str) -> Result<(), String>;
    fn respond_cert(&self, accept: bool) -> Result<(), String>;
    fn disconnect(&self) -> Result<(), String>;
}
