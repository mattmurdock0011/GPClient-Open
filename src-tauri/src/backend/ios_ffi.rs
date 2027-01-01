#![allow(dead_code)]

//! Cross-platform iOS Network Extension (`NEPacketTunnelProvider`) IPC schema and C-ABI FFI bridge.
//!
//! - Shared JSON payload structs (`IosTunnelStartRequest`, `IosTunnelNetworkConfig`, `IosTunnelTelemetry`)
//!   are compiled and unit-tested on all platforms to guarantee wire stability between Swift and Rust.
//! - On `target_os = "ios"`, `IosVpnBackend` implements `VpnBackend` and exchanges session commands
//!   with `IosVpnManager.swift` / `PacketTunnelProvider.swift` via C-ABI FFI and App Group IPC.

use serde::{Deserialize, Serialize};

pub const IOS_APP_GROUP_ID: &str = "group.org.gpclientopen.ios";
pub const IOS_TUNNEL_BUNDLE_ID: &str = "org.gpclientopen.desktop.PacketTunnel";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IosTunnelStartRequest {
    pub profile_id: String,
    pub profile_name: String,
    pub protocol: String,
    pub server: String,
    pub username: String,
    pub auth_group: String,
    pub use_direct_gateway: bool,
    pub server_cert_pin: String,
    pub ignore_cert_errors: bool,
    pub proxy_url: String,
    pub mtu: Option<u32>,
    pub allow_lan: bool,
    pub kill_switch: bool,
    pub custom_include_routes: Vec<String>,
    pub custom_exclude_routes: Vec<String>,
    pub custom_dns: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IosTunnelNetworkConfig {
    pub gateway_address: String,
    pub assigned_ipv4: String,
    pub subnet_mask: String,
    pub mtu: u32,
    pub dns_servers: Vec<String>,
    pub include_routes: Vec<String>,
    pub exclude_routes: Vec<String>,
    pub include_all_networks: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct IosTunnelTelemetry {
    pub state: String,
    pub assigned_ip: String,
    pub gateway_ip: String,
    pub tunnel_protocol: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub latency_ms: Option<u32>,
    pub session_expires_at: Option<String>,
}

pub fn serialize_ios_start_request(req: &IosTunnelStartRequest) -> Result<String, String> {
    serde_json::to_string(req).map_err(|e| format!("Failed to serialize iOS tunnel request: {e}"))
}

pub fn parse_ios_network_config(json: &str) -> Result<IosTunnelNetworkConfig, String> {
    serde_json::from_str(json).map_err(|e| format!("Failed to parse iOS network config: {e}"))
}

pub fn parse_ios_telemetry(json: &str) -> Result<IosTunnelTelemetry, String> {
    serde_json::from_str(json).map_err(|e| format!("Failed to parse iOS telemetry: {e}"))
}

fn is_valid_ios_route_cidr(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let (addr_part, prefix_opt) = match trimmed.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (trimmed, None),
    };
    if let Ok(_v4) = addr_part.parse::<std::net::Ipv4Addr>() {
        return prefix_opt.is_none_or(|p| p.parse::<u8>().is_ok_and(|n| n <= 32));
    }
    if let Ok(_v6) = addr_part.parse::<std::net::Ipv6Addr>() {
        return prefix_opt.is_none_or(|p| p.parse::<u8>().is_ok_and(|n| n <= 128));
    }
    false
}

fn is_valid_ios_dns_ip(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match trimmed.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => crate::backend::gp_auth::is_usable_tunnel_ipv4(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                crate::backend::gp_auth::is_usable_tunnel_ipv4(v4)
            } else {
                !v6.is_unspecified()
                    && !v6.is_loopback()
                    && !v6.is_multicast()
                    && (v6.segments()[0] & 0xffc0) != 0xfe80
            }
        }
        Err(_) => false,
    }
}

/// Validates and normalizes an iOS proxy URL, failing closed on invalid syntax or embedded
/// credentials (refusing both plaintext credential storage in `providerConfiguration` and
/// silent direct-connection bypass).
pub fn normalize_ios_proxy_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let valid = crate::backend::gp_auth::validate_proxy_url(trimmed)?
        .ok_or_else(|| "Invalid proxy URL.".to_string())?;
    let parsed = tauri::Url::parse(&valid)
        .map_err(|_| "Invalid proxy URL syntax.".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "Authenticated proxy URLs are not supported on iOS; refusing credential storage or direct bypass."
                .to_string(),
        );
    }
    Ok(parsed.to_string().trim_end_matches('/').to_string())
}

/// Cross-platform validator for `IosTunnelStartRequest` (shared by Swift FFI and unit tests).
pub fn validate_ios_start_request(req: &IosTunnelStartRequest) -> Result<(), String> {
    if !crate::storage::StorageManager::is_valid_profile_id(&req.profile_id) {
        return Err("Invalid iOS profile ID.".to_string());
    }
    if !crate::models::is_safe_server_endpoint(&req.server) {
        return Err("Invalid iOS server endpoint.".to_string());
    }
    if !matches!(
        req.protocol.as_str(),
        "gp" | "anyconnect" | "fortinet" | "pulse" | "nc" | "f5" | "array"
    ) {
        return Err("Unsupported VPN protocol.".to_string());
    }
    if req.profile_name.len() > 256
        || req.username.len() > 256
        || req.auth_group.len() > 256
        || req.server_cert_pin.len() > 256
        || req.profile_name.chars().any(char::is_control)
        || req.username.chars().any(char::is_control)
        || req.auth_group.chars().any(char::is_control)
        || req.server_cert_pin.chars().any(char::is_control)
    {
        return Err("Invalid control characters or field length in iOS start request.".to_string());
    }
    if !req.mtu.is_none_or(|m| (576..=1500).contains(&m)) {
        return Err("Invalid MTU value.".to_string());
    }
    if req.custom_include_routes.len() > 512
        || req.custom_exclude_routes.len() > 512
        || req.custom_dns.len() > 8
    {
        return Err("Too many custom routes or DNS entries.".to_string());
    }
    if !req.custom_include_routes.iter().all(|r| is_valid_ios_route_cidr(r))
        || !req.custom_exclude_routes.iter().all(|r| is_valid_ios_route_cidr(r))
    {
        return Err("Invalid custom route CIDR syntax.".to_string());
    }
    if !req.custom_dns.iter().all(|d| is_valid_ios_dns_ip(d)) {
        return Err("Invalid custom DNS IP address.".to_string());
    }
    let _ = normalize_ios_proxy_url(&req.proxy_url)?;
    Ok(())
}

#[cfg(target_os = "ios")]
mod ios_runtime {
    use super::*;
    use std::ffi::{CStr, CString};
    use std::os::raw::c_char;
    use std::sync::{Arc, Mutex};

    use chrono::Local;

    use crate::backend::VpnBackend;
    use crate::models::{
        AppSettings, GatewayOption, LogEntry, SessionHistoryEntry, VpnProfile, VpnState,
        VpnStatusSnapshot,
    };
    use crate::storage::StorageManager;

    pub type StateCallback = Arc<dyn Fn(VpnStatusSnapshot) + Send + Sync>;
    pub type LogCallback = Arc<dyn Fn(LogEntry) + Send + Sync>;
    pub type GatewayCacheCallback =
        Arc<dyn Fn(String, Vec<GatewayOption>, Option<String>) + Send + Sync>;
    pub type HipSubmittedCallback = Arc<dyn Fn(String) + Send + Sync>;
    pub type SessionRecordedCallback = Arc<dyn Fn(SessionHistoryEntry) + Send + Sync>;

    unsafe extern "C" {
        fn gpclient_swift_start_tunnel(config_json: *const c_char) -> i32;
        fn gpclient_swift_stop_tunnel() -> i32;
        fn gpclient_swift_submit_otp(code: *const c_char) -> i32;
        fn gpclient_swift_keychain_set(account: *const c_char, secret: *const c_char) -> i32;
        fn gpclient_swift_keychain_get(account: *const c_char) -> *mut c_char;
        fn gpclient_swift_keychain_delete(account: *const c_char) -> i32;
        fn gpclient_swift_biometric_available() -> i32;
        fn gpclient_swift_authenticate_biometric(reason: *const c_char) -> i32;
        fn gpclient_swift_free_string(ptr: *mut c_char);
    }

    pub fn ios_is_biometric_available() -> bool {
        unsafe { gpclient_swift_biometric_available() == 1 }
    }

    pub fn ios_authenticate_biometric(reason: &str) -> Result<bool, String> {
        let c_reason = CString::new(reason)
            .map_err(|_| "Invalid NUL byte in biometric prompt".to_string())?;
        let rc = unsafe { gpclient_swift_authenticate_biometric(c_reason.as_ptr()) };
        Ok(rc == 1)
    }

    pub fn ios_keychain_set(account: &str, secret: &str) -> Result<(), String> {
        let c_acc = CString::new(account).map_err(|_| "Invalid NUL byte in keychain account".to_string())?;
        let c_sec = CString::new(secret).map_err(|_| "Invalid NUL byte in keychain secret".to_string())?;
        let rc = unsafe { gpclient_swift_keychain_set(c_acc.as_ptr(), c_sec.as_ptr()) };
        let mut raw_sec = c_sec.into_bytes_with_nul();
        zeroize::Zeroize::zeroize(&mut raw_sec);
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("iOS Keychain save failed (code {rc}); refusing plaintext fallback."))
        }
    }

    pub fn ios_keychain_get(account: &str) -> Option<String> {
        let c_acc = CString::new(account).ok()?;
        let ptr = unsafe { gpclient_swift_keychain_get(c_acc.as_ptr()) };
        if ptr.is_null() {
            return None;
        }
        let val = unsafe { CStr::from_ptr(ptr) }.to_str().ok().map(|s| s.to_string());
        unsafe { gpclient_swift_free_string(ptr) };
        val
    }

    pub fn ios_keychain_delete(account: &str) -> Result<(), String> {
        let c_acc = CString::new(account).map_err(|_| "Invalid NUL byte in keychain account".to_string())?;
        let rc = unsafe { gpclient_swift_keychain_delete(c_acc.as_ptr()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("iOS Keychain delete failed (code {rc})."))
        }
    }

    pub struct IosVpnBackend {
        status: Mutex<VpnStatusSnapshot>,
        logs: Mutex<Vec<LogEntry>>,
        storage: Arc<StorageManager>,
        on_state: Mutex<Option<StateCallback>>,
        on_log: Mutex<Option<LogCallback>>,
    }

    impl IosVpnBackend {
        pub fn new(storage: Arc<StorageManager>) -> Arc<Self> {
            Arc::new(Self {
                status: Mutex::new(VpnStatusSnapshot::default()),
                logs: Mutex::new(Vec::new()),
                storage,
                on_state: Mutex::new(None),
                on_log: Mutex::new(None),
            })
        }

        pub fn set_callbacks(&self, on_state: StateCallback, on_log: LogCallback) {
            *self.on_state.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_state);
            *self.on_log.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_log);
        }

        pub fn set_gateway_cache_callback(&self, _cb: GatewayCacheCallback) {}
        pub fn set_hip_callback(&self, _cb: HipSubmittedCallback) {}
        pub fn set_session_callback(&self, _cb: SessionRecordedCallback) {}

        pub fn get_logs(&self) -> Vec<LogEntry> {
            self.logs.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        pub fn clear_logs(&self) {
            self.logs.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }

        fn emit_log(&self, level: &str, message: String) {
            let scrubbed = crate::diagnostics::scrub_sensitive_line(&message);
            let entry = LogEntry {
                timestamp: Local::now().format("%H:%M:%S").to_string(),
                level: level.to_string(),
                message: scrubbed.clone(),
            };
            {
                let mut logs = self.logs.lock().unwrap_or_else(|e| e.into_inner());
                logs.push(entry.clone());
                if logs.len() > 600 {
                    let drain_count = logs.len() - 500;
                    logs.drain(0..drain_count);
                }
            }
            self.storage.append_log_line(level, &scrubbed);
            let cb = self.on_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(cb) = cb {
                cb(entry);
            }
        }

        fn emit_state(&self, snap: VpnStatusSnapshot) {
            let cb = self.on_state.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(cb) = cb {
                cb(snap);
            }
        }
    }

    impl VpnBackend for Arc<IosVpnBackend> {
        fn backend_kind(&self) -> &'static str {
            "ios-nepackettunnel-ffi"
        }

        fn status(&self) -> VpnStatusSnapshot {
            self.status.lock().unwrap_or_else(|e| e.into_inner()).clone()
        }

        fn connect(
            &self,
            profile: &VpnProfile,
            mut password: String,
            settings: &AppSettings,
        ) -> Result<(), String> {
            use zeroize::Zeroize;
            // Zeroize ephemeral password immediately; iOS Network Extension loads secrets from App Group Keychain.
            password.zeroize();

            let proxy_url = normalize_ios_proxy_url(&settings.proxy_url)?;
            let req = IosTunnelStartRequest {
                profile_id: profile.id.clone(),
                profile_name: profile.name.clone(),
                protocol: format!("{:?}", profile.protocol).to_ascii_lowercase(),
                server: profile.server.clone(),
                username: profile.username.clone(),
                auth_group: profile.auth_group.clone(),
                use_direct_gateway: profile.use_direct_gateway,
                server_cert_pin: profile.server_cert_pin.clone(),
                ignore_cert_errors: settings.ignore_cert_errors,
                proxy_url,
                mtu: settings.mtu,
                allow_lan: settings.allow_lan,
                kill_switch: settings.android_kill_switch,
                custom_include_routes: profile.custom_include_routes.clone(),
                custom_exclude_routes: profile.custom_exclude_routes.clone(),
                custom_dns: profile.custom_dns.clone(),
            };
            validate_ios_start_request(&req)?;
            let mut json = serialize_ios_start_request(&req)?;
            let c_json = CString::new(json.as_str())
                .map_err(|_| "Invalid NUL byte in tunnel request".to_string())?;
            json.zeroize();
            let rc = unsafe { gpclient_swift_start_tunnel(c_json.as_ptr()) };
            let mut raw_json = c_json.into_bytes_with_nul();
            raw_json.zeroize();
            if rc != 0 {
                return Err(format!("iOS Network Extension failed to start (code {rc})."));
            }
            let snap = {
                let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
                st.state = VpnState::Connecting;
                st.active_profile_id = Some(profile.id.clone());
                st.active_server = profile.server.clone();
                st.message = format!("Starting iOS NEPacketTunnelProvider ({})...", profile.server);
                st.clone()
            };
            self.emit_log("INFO", "[GPClient Open] Requested iOS NEPacketTunnelProvider start.".to_string());
            self.emit_state(snap);
            Ok(())
        }

        fn submit_sms(&self, code: &str) -> Result<(), String> {
            let trimmed = code.trim();
            if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
                return Err("Invalid OTP code.".to_string());
            }
            let c_code = CString::new(trimmed).map_err(|_| "Invalid OTP code.".to_string())?;
            let rc = unsafe { gpclient_swift_submit_otp(c_code.as_ptr()) };
            let mut raw_code = c_code.into_bytes_with_nul();
            zeroize::Zeroize::zeroize(&mut raw_code);
            if rc != 0 {
                return Err(format!("Failed to forward OTP to iOS PacketTunnelProvider (code {rc})."));
            }
            Ok(())
        }

        fn submit_saml(&self, _prelogin_cookie: &str, _username: Option<&str>) -> Result<(), String> {
            Err("Interactive SAML sign-in is not yet implemented on iOS.".to_string())
        }

        fn select_gateway(&self, _gateway_name: &str) -> Result<(), String> {
            Err("Interactive gateway selection is not yet implemented on iOS.".to_string())
        }

        fn respond_cert(&self, _accept: bool) -> Result<(), String> {
            Err("Interactive certificate approval is not yet implemented on iOS; pin the certificate SHA-256 instead.".to_string())
        }

        fn disconnect(&self) -> Result<(), String> {
            let rc = unsafe { gpclient_swift_stop_tunnel() };
            let snap = {
                let mut st = self.status.lock().unwrap_or_else(|e| e.into_inner());
                *st = VpnStatusSnapshot {
                    state: VpnState::Disconnected,
                    message: "Disconnected.".to_string(),
                    ..VpnStatusSnapshot::default()
                };
                st.clone()
            };
            self.emit_state(snap);
            if rc != 0 {
                return Err(format!("iOS Network Extension stop failed (code {rc})."));
            }
            Ok(())
        }
    }

    /// Returns the compiled Rust core version string for the Swift Network Extension.
    #[unsafe(no_mangle)]
    pub extern "C" fn gpclient_rust_version() -> *mut c_char {
        CString::new(env!("CARGO_PKG_VERSION"))
            .map(CString::into_raw)
            .unwrap_or(std::ptr::null_mut())
    }

    /// Frees a C string previously allocated by Rust FFI.
    #[unsafe(no_mangle)]
    pub extern "C" fn gpclient_rust_free_string(ptr: *mut c_char) {
        if !ptr.is_null() {
            unsafe {
                let _ = CString::from_raw(ptr);
            }
        }
    }

    /// Validates a JSON start payload from Swift before launching a tunnel session inside the Extension.
    #[unsafe(no_mangle)]
    pub extern "C" fn gpclient_rust_validate_start_json(json_ptr: *const c_char) -> i32 {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if json_ptr.is_null() {
                return -1;
            }
            let Ok(raw) = unsafe { CStr::from_ptr(json_ptr) }.to_str() else {
                return -2;
            };
            if raw.len() > 64 * 1024 {
                return -3;
            }
            match serde_json::from_str::<IosTunnelStartRequest>(raw) {
                Ok(req) if validate_ios_start_request(&req).is_ok() => 0,
                _ => -3,
            }
        }))
        .unwrap_or(-4)
    }
}

#[cfg(target_os = "ios")]
pub use ios_runtime::{
    ios_authenticate_biometric, ios_is_biometric_available, ios_keychain_delete, ios_keychain_get,
    ios_keychain_set, IosVpnBackend,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_ios_tunnel_ipc_payloads() {
        let req = IosTunnelStartRequest {
            profile_id: "p-ios-1".to_string(),
            profile_name: "Corp iOS".to_string(),
            protocol: "gp".to_string(),
            server: "vpn.example.com".to_string(),
            username: "jdoe".to_string(),
            auth_group: "staff".to_string(),
            use_direct_gateway: false,
            server_cert_pin: "pin-sha256:AAAA".to_string(),
            ignore_cert_errors: false,
            proxy_url: "http://proxy.corp.local:8080".to_string(),
            mtu: Some(1360),
            allow_lan: true,
            kill_switch: false,
            custom_include_routes: vec!["10.0.0.0/8".to_string()],
            custom_exclude_routes: vec!["192.168.1.0/24".to_string()],
            custom_dns: vec!["10.0.0.53".to_string()],
        };
        let encoded = serialize_ios_start_request(&req).unwrap();
        let decoded: IosTunnelStartRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(decoded, req);

        let net_json = r#"{
            "gatewayAddress":"203.0.113.10",
            "assignedIpv4":"10.44.0.15",
            "subnetMask":"255.255.255.255",
            "mtu":1360,
            "dnsServers":["10.0.0.53"],
            "includeRoutes":["0.0.0.0/0"],
            "excludeRoutes":["192.168.0.0/16"],
            "includeAllNetworks":false
        }"#;
        let net = parse_ios_network_config(net_json).unwrap();
        assert_eq!(net.assigned_ipv4, "10.44.0.15");
        assert_eq!(net.mtu, 1360);

        // Fail-closed checks for proxy credentials, bad CIDR, and loopback DNS
        assert!(validate_ios_start_request(&req).is_ok());
        assert!(normalize_ios_proxy_url("http://user:pass@proxy.corp.local:8080").is_err());
        assert!(normalize_ios_proxy_url("not a proxy").is_err());
        let mut bad_route = req.clone();
        bad_route.custom_include_routes = vec!["invalid-cidr/99".to_string()];
        assert!(validate_ios_start_request(&bad_route).is_err());
        let mut bad_dns = req;
        bad_dns.custom_dns = vec!["127.0.0.1".to_string()];
        assert!(validate_ios_start_request(&bad_dns).is_err());
    }
}
