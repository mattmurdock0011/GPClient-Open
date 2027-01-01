use std::net::{Ipv4Addr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::mpsc;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime};

use chrono::{Local, Utc};
use regex::Regex;
use zeroize::Zeroize;

use crate::backend::gp_auth::{self, GatewayLoginAuth, GpClientIdentity, GpHttpOutcome};
use crate::backend::VpnBackend;
use crate::models::{
    AppSettings, GatewayOption, LogEntry, SessionHistoryEntry, VpnProfile, VpnProtocol, VpnState,
    VpnStatusSnapshot,
};
use crate::storage::StorageManager;

#[cfg(windows)]
use crate::backend::conpty_win::ConPtyProcess;
#[cfg(not(windows))]
use crate::backend::pty_unix::UnixPtyProcess;

static ASSIGNED_IP_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:Configured|Connected)\s+as\s+(\d{1,3}(?:\.\d{1,3}){3})").unwrap()
});
static CERT_PIN_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)--servercert\s+(pin-sha256:[A-Za-z0-9+/=]+)").unwrap());
static SAFE_SERVER_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9\[][A-Za-z0-9.\-:\[\]/_]*$").unwrap());
static SAFE_TOKEN_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^[^\x00-\x1f\x7f"'`;&|<>]+$"#).unwrap());

#[cfg(windows)]
static WINDOWS_NRPT_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
#[cfg(windows)]
static ACTIVE_WINDOWS_NRPT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

std::thread_local! {
    static CURRENT_NATIVE_GEN: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

struct NativeGenGuard(Option<u64>);
impl NativeGenGuard {
    fn enter(gen_id: u64) -> Self {
        let prev = CURRENT_NATIVE_GEN.with(|c| c.replace(Some(gen_id)));
        Self(prev)
    }
    fn update(gen_id: u64) {
        CURRENT_NATIVE_GEN.with(|c| c.set(Some(gen_id)));
    }
}
impl Drop for NativeGenGuard {
    fn drop(&mut self) {
        let prev = self.0;
        CURRENT_NATIVE_GEN.with(|c| c.set(prev));
    }
}
static PASSWORD_PROMPT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)Password\s*:\s*$").unwrap());
static CERT_PASSPHRASE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:PKCS#?12|PEM|certificate|key)\s+pass\s*phrase|pass\s*phrase\s*:\s*$").unwrap()
});
static GENERIC_OTP_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:Response|Answer|Code|PIN|Verification|Challenge)\s*:\s*$").unwrap()
});
static GATEWAY_ENTRY_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*([^\s(][^()]*?)\s+\(([^)\s]+)\)(?:\s+\[priority\s+(\d+)\])?\s*$").unwrap()
});
static GATEWAY_PROMPT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^GATEWAY:\s*\[([^\]]+)\]\s*:?\s*$").unwrap());
static HIP_MD5_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)hip\s+report\s+with\s+md5sum\s+([0-9a-f]{32})").unwrap());

pub type StateCallback = Arc<dyn Fn(VpnStatusSnapshot) + Send + Sync>;
pub type LogCallback = Arc<dyn Fn(LogEntry) + Send + Sync>;
pub type GatewayCacheCallback =
    Arc<dyn Fn(String, Vec<GatewayOption>, Option<String>) + Send + Sync>;
pub type HipSubmittedCallback = Arc<dyn Fn(String) + Send + Sync>;
pub type SessionRecordedCallback = Arc<dyn Fn(SessionHistoryEntry) + Send + Sync>;
type SamlChannelTx = mpsc::Sender<Option<(Option<String>, String)>>;

#[derive(Default)]
struct SessionRuntime {
    #[cfg(windows)]
    process: Option<Arc<ConPtyProcess>>,
    #[cfg(not(windows))]
    process: Option<Arc<UnixPtyProcess>>,

    status: VpnStatusSnapshot,
    line_buffer: String,
    suppress_cookie_wrap: bool,
    recent_lines: Vec<String>,
    logs: Vec<LogEntry>,

    active_profile: Option<VpnProfile>,
    original_portal_profile: Option<VpnProfile>,
    active_settings: Option<AppSettings>,
    auto_portal_fallback_attempted: bool,
    using_cached_gateway: bool,
    saw_ssl_vpn_prelogin: bool,
    saw_gateway_missing: bool,
    saw_https_connected: bool,
    saw_dns_or_connect_error: bool,
    last_connect_error: Option<String>,
    used_windows_split_hostnames: bool,
    session_generation: u64,

    // Kept in memory only during active handshake (cleared on Connected/Error/Disconnect)
    pending_password: String,
    session_password: String,
    pending_cert_password: String,
    password_sent: bool,
    password_sent_at: Option<Instant>,
    sms_prompt_active: bool,
    sms_submitted: bool,
    sms_submitted_at: Option<Instant>,
    last_auto_totp_at: Option<Instant>,
    cert_prompt_active: bool,

    discovered_gateways: Vec<GatewayOption>,
    pre_launch_cached_gateways: Vec<GatewayOption>,
    selected_gateway_name: Option<String>,
    gateways_cache_saved: bool,
    gateway_prompt_active: bool,
    gateway_selected: bool,
    gateway_selected_at: Option<Instant>,

    user_requested_disconnect: bool,
    last_cert_pin: String,

    native_auth_active: bool,
    native_sms_tx: Option<mpsc::Sender<Option<String>>>,
    native_gw_tx: Option<mpsc::Sender<Option<String>>>,
    native_saml_tx: Option<SamlChannelTx>,

    // Native HIP submission context (cleared on tunnel exit)
    active_gp_hip_ctx: Option<(String, String, GpClientIdentity, bool)>,
    active_vpnc_wrapper_path: Option<std::path::PathBuf>,
    split_dns_nonce: Option<String>,
    requested_hip_md5: Option<String>,
    hip_submitted: bool,
    telemetry_running: bool,
    post_connect_hook_ran: bool,
    last_wake_detected_at: Option<Instant>,
    last_wake_reconnect_at: Option<Instant>,
}

impl Drop for SessionRuntime {
    fn drop(&mut self) {
        self.pending_password.zeroize();
        self.session_password.zeroize();
        self.pending_cert_password.zeroize();
        if let Some((_, ref mut cookie, _, _)) = self.active_gp_hip_ctx {
            cookie.zeroize();
        }
        if let Some(wrapper_path) = self.active_vpnc_wrapper_path.take() {
            let _ = std::fs::remove_file(wrapper_path);
        }
    }
}


pub struct OpenConnectDesktopBackend {
    runtime: Arc<Mutex<SessionRuntime>>,
    storage: Arc<StorageManager>,
    on_state: Mutex<Option<StateCallback>>,
    on_log: Mutex<Option<LogCallback>>,
    on_gateways_cached: Mutex<Option<GatewayCacheCallback>>,
    on_hip_submitted: Mutex<Option<HipSubmittedCallback>>,
    on_session_recorded: Mutex<Option<SessionRecordedCallback>>,
}

impl OpenConnectDesktopBackend {
    pub fn new(storage: Arc<StorageManager>) -> Arc<Self> {
        Arc::new(Self {
            runtime: Arc::new(Mutex::new(SessionRuntime::default())),
            storage,
            on_state: Mutex::new(None),
            on_log: Mutex::new(None),
            on_gateways_cached: Mutex::new(None),
            on_hip_submitted: Mutex::new(None),
            on_session_recorded: Mutex::new(None),
        })
    }

    pub fn set_callbacks(&self, on_state: StateCallback, on_log: LogCallback) {
        *self.on_state.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_state);
        *self.on_log.lock().unwrap_or_else(|e| e.into_inner()) = Some(on_log);
    }

    pub fn set_gateway_cache_callback(&self, cb: GatewayCacheCallback) {
        *self.on_gateways_cached.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }

    pub fn set_hip_callback(&self, cb: HipSubmittedCallback) {
        *self.on_hip_submitted.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }

    pub fn set_session_callback(&self, cb: SessionRecordedCallback) {
        *self.on_session_recorded.lock().unwrap_or_else(|e| e.into_inner()) = Some(cb);
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner()).logs.clone()
    }

    pub fn clear_logs(&self) {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner()).logs.clear();
    }

    #[cfg(test)]
    pub fn build_cli_args(profile: &VpnProfile, settings: &AppSettings) -> Result<Vec<String>, String> {
        Self::build_cli_args_with_script(profile, settings, None)
    }

    pub fn build_cli_args_with_script(
        profile: &VpnProfile,
        settings: &AppSettings,
        script_override: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let server = profile.server.trim();
        let username = profile.username.trim();
        let cert_pin = profile.server_cert_pin.trim();
        let auth_group = profile.auth_group.trim();

        if server.is_empty() || !SAFE_SERVER_REGEX.is_match(server) {
            return Err("Please enter a valid VPN server address (e.g. vpn.example.com).".to_string());
        }
        if username.is_empty() || !SAFE_TOKEN_REGEX.is_match(username) {
            return Err("Please enter a valid username.".to_string());
        }
        if !cert_pin.is_empty() && (cert_pin.starts_with('-') || !SAFE_TOKEN_REGEX.is_match(cert_pin)) {
            return Err("Invalid certificate fingerprint format.".to_string());
        }
        if !auth_group.is_empty() && !SAFE_TOKEN_REGEX.is_match(auth_group) {
            return Err("Invalid auth group format.".to_string());
        }

        let mut args = vec![
            format!("--protocol={}", profile.protocol.as_cli_arg()),
            format!("--os={}", safe_reported_os(&settings.reported_os)),
        ];

        if profile.protocol == VpnProtocol::Gp && profile.use_direct_gateway {
            args.push("--usergroup=gateway".to_string());
        }

        if !auth_group.is_empty() {
            args.push(format!("--authgroup={auth_group}"));
        }

        args.push(format!("--user={username}"));

        if !cert_pin.is_empty() {
            args.push("--servercert".to_string());
            args.push(cert_pin.to_string());
        }

        if settings.force_tcp_transport {
            args.push("--no-dtls".to_string());
        }
        if settings.ipv4_only_tunnel {
            args.push("--disable-ipv6".to_string());
        }
        if settings.disable_xml_post {
            args.push("--no-xmlpost".to_string());
        }
        if settings.reconnect_timeout > 0 && settings.reconnect_timeout != 300 {
            args.push(format!("--reconnect-timeout={}", settings.reconnect_timeout));
        }
        if let Some(mtu) = settings.mtu
            && (576..=1500).contains(&mtu) {
                args.push(format!("--mtu={mtu}"));
            }
        if let Some(dpd) = settings.dpd_interval
            && dpd >= 10 {
                args.push(format!("--force-dpd={dpd}"));
            }
        if !settings.client_version.trim().is_empty()
            && SAFE_TOKEN_REGEX.is_match(settings.client_version.trim())
        {
            args.push(format!("--version-string={}", settings.client_version.trim()));
        }
        if !settings.custom_hostname.trim().is_empty()
            && SAFE_TOKEN_REGEX.is_match(settings.custom_hostname.trim())
        {
            args.push(format!("--local-hostname={}", settings.custom_hostname.trim()));
        }
        let effective_cert = if is_safe_file_arg(&profile.client_cert_path) {
            Some(profile.client_cert_path.trim())
        } else if settings.client_cert_enabled && is_safe_file_arg(&settings.client_cert_path) {
            Some(settings.client_cert_path.trim())
        } else {
            None
        };
        if let Some(cert_path) = effective_cert {
            args.push("--certificate".to_string());
            args.push(cert_path.to_string());
        }
        if settings.hip_enabled
            && settings.allow_desktop_hooks
            && settings.hip_generation_mode == "custom_script"
            && is_trusted_csd_wrapper(&settings.hip_script_path)
        {
            args.push("--csd-wrapper".to_string());
            args.push(settings.hip_script_path.trim().to_string());
        }
        if let Some(proxy) = gp_auth::validate_proxy_url(&settings.proxy_url)? {
            // Avoid exposing proxy credentials in OS process argv (`ps` / WMI);
            // credentialed proxy URLs are passed privately via `https_proxy` child env.
            if !proxy_has_credentials(&proxy) {
                args.push(format!("--proxy={proxy}"));
            }
        }
        if let Some(script_path) = script_override.filter(|s| !s.trim().is_empty()) {
            args.push("--script".to_string());
            args.push(script_path.to_string());
        }

        match settings.log_level.as_str() {
            "debug" => args.push("-v".to_string()),
            "trace" => args.push("-vv".to_string()),
            _ => {}
        }

        args.push("--".to_string());
        args.push(server.to_string());
        Ok(args)
    }

    pub fn build_cookie_tunnel_args_with_script(
        gateway_host: &str,
        portal_profile: &VpnProfile,
        settings: &AppSettings,
        identity: &GpClientIdentity,
        script_override: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let gw = gateway_host.trim();
        if gw.is_empty() || !SAFE_SERVER_REGEX.is_match(gw) {
            return Err("No valid gateway address found.".to_string());
        }

        let mut args = vec![
            "--protocol=gp".to_string(),
            format!("--os={}", safe_reported_os(&settings.reported_os)),
            "--usergroup=gateway".to_string(),
            "--cookie-on-stdin".to_string(),
            format!("--useragent={}", identity.user_agent),
            format!("--version-string={}", identity.client_version),
        ];

        if !portal_profile.auth_group.trim().is_empty()
            && SAFE_TOKEN_REGEX.is_match(portal_profile.auth_group.trim())
        {
            args.push(format!("--authgroup={}", portal_profile.auth_group.trim()));
        }

        if !portal_profile.server_cert_pin.trim().is_empty()
            && !portal_profile.server_cert_pin.trim().starts_with('-')
            && extract_bare_host(gw)
                .eq_ignore_ascii_case(&extract_bare_host(&portal_profile.server))
            && SAFE_TOKEN_REGEX.is_match(portal_profile.server_cert_pin.trim())
        {
            args.push("--servercert".to_string());
            args.push(portal_profile.server_cert_pin.trim().to_string());
        }

        if settings.force_tcp_transport {
            args.push("--no-dtls".to_string());
        }
        if settings.ipv4_only_tunnel {
            args.push("--disable-ipv6".to_string());
        }
        if settings.disable_xml_post {
            args.push("--no-xmlpost".to_string());
        }
        if settings.reconnect_timeout > 0 && settings.reconnect_timeout != 300 {
            args.push(format!("--reconnect-timeout={}", settings.reconnect_timeout));
        }
        if let Some(mtu) = settings.mtu
            && (576..=1500).contains(&mtu) {
                args.push(format!("--mtu={mtu}"));
            }
        if let Some(dpd) = settings.dpd_interval
            && dpd >= 10 {
                args.push(format!("--force-dpd={dpd}"));
            }
        if !settings.custom_hostname.trim().is_empty()
            && SAFE_TOKEN_REGEX.is_match(settings.custom_hostname.trim())
        {
            args.push(format!("--local-hostname={}", settings.custom_hostname.trim()));
        }
        let effective_cert = if is_safe_file_arg(&portal_profile.client_cert_path) {
            Some(portal_profile.client_cert_path.trim())
        } else if settings.client_cert_enabled && is_safe_file_arg(&settings.client_cert_path) {
            Some(settings.client_cert_path.trim())
        } else {
            None
        };
        if let Some(cert_path) = effective_cert {
            args.push("--certificate".to_string());
            args.push(cert_path.to_string());
        }
        if settings.hip_enabled
            && settings.allow_desktop_hooks
            && settings.hip_generation_mode == "custom_script"
            && is_trusted_csd_wrapper(&settings.hip_script_path)
        {
            args.push("--csd-wrapper".to_string());
            args.push(settings.hip_script_path.trim().to_string());
        }
        if let Some(proxy) = gp_auth::validate_proxy_url(&settings.proxy_url)? {
            // Avoid exposing proxy credentials in OS process argv (`ps` / WMI);
            // credentialed proxy URLs are passed privately via `https_proxy` child env.
            if !proxy_has_credentials(&proxy) {
                args.push(format!("--proxy={proxy}"));
            }
        }
        if let Some(script_path) = script_override.filter(|s| !s.trim().is_empty()) {
            args.push("--script".to_string());
            args.push(script_path.to_string());
        }

        match settings.log_level.as_str() {
            "debug" => args.push("-v".to_string()),
            "trace" => args.push("-vv".to_string()),
            _ => {}
        }

        args.push("--".to_string());
        args.push(gw.to_string());
        Ok(args)
    }

    fn stage_custom_vpnc_script(
        &self,
        openconnect_path: &str,
        profile: &VpnProfile,
        settings: &AppSettings,
    ) -> Result<StagedVpncScript, String> {
        let has_custom_rules = settings.allow_lan
            || !profile.custom_include_routes.is_empty()
            || !profile.custom_exclude_routes.is_empty()
            || !profile.custom_dns.is_empty();

        if !has_custom_rules {
            // On Windows, openconnect.exe compiles in `C:\Program Files\OpenConnect\vpnc-script-win.js`
            // as its default --script. When running the embedded runtime (or any non-default install)
            // on a fresh PC, always pass the sibling vpnc-script-win.js explicitly.
            #[cfg(windows)]
            {
                return Ok(StagedVpncScript {
                    script_override: resolve_default_vpnc_script(openconnect_path),
                    wrapper_path: None,
                    split_dns_nonce: None,
                    used_windows_split_hostnames: false,
                });
            }
            #[cfg(not(windows))]
            {
                let _ = openconnect_path;
                return Ok(StagedVpncScript::default());
            }
        }

        let mut nonce_bytes = [0u8; 16];
        getrandom::fill(&mut nonce_bytes)
            .map_err(|e| format!("CSPRNG failed while generating split-DNS nonce: {e}"))?;
        let session_nonce: String = nonce_bytes.iter().map(|b| format!("{b:02x}")).collect();
        // On Windows, skip pre-VPN local OS DNS resolution of split-include hostnames so internal
        // corporate hostnames never leak over untrusted Wi-Fi/ISP DNS before the tunnel connects.
        let skip_local_dns = cfg!(windows) || !settings.proxy_url.trim().is_empty();

        let Some(base_script) = resolve_default_vpnc_script(openconnect_path) else {
            return Err(
                "Could not locate a trusted vpnc-script to enforce custom profile routes/DNS."
                    .to_string(),
            );
        };
        let Some(content) = build_custom_vpnc_wrapper_content_ex(
            profile,
            settings.allow_lan,
            &base_script,
            cfg!(windows),
            skip_local_dns,
            Some(&session_nonce),
        ) else {
            #[cfg(windows)]
            return Ok(StagedVpncScript {
                script_override: Some(base_script),
                wrapper_path: None,
                split_dns_nonce: None,
                used_windows_split_hostnames: false,
            });
            #[cfg(not(windows))]
            return Ok(StagedVpncScript::default());
        };
        #[cfg(windows)]
        let scripts_dir = if crate::models::windows_is_elevated() {
            crate::models::windows_secure_admin_dir("scripts").map_err(|e| {
                format!("Failed to prepare admin-protected scripts directory for custom VPN rules: {e}")
            })?
        } else {
            let dir = self.storage.config_dir().join("scripts");
            if crate::models::has_reparse_point_in_existing_ancestors(&dir) {
                return Err(
                    "Refusing to write custom vpnc-script inside a reparse-point directory."
                        .to_string(),
                );
            }
            dir
        };
        #[cfg(not(windows))]
        let scripts_dir = {
            let is_root = unsafe { libc::geteuid() } == 0;
            if is_root {
                ensure_unix_root_scripts_dir()?
            } else {
                let dir = self.storage.config_dir().join("scripts");
                std::fs::create_dir_all(&dir)
                    .map_err(|e| format!("Failed to create scripts directory: {e}"))?;
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                dir
            }
        };
        #[cfg(windows)]
        std::fs::create_dir_all(&scripts_dir)
            .map_err(|e| format!("Failed to create scripts directory: {e}"))?;
        let ext = if cfg!(windows) { "js" } else { "sh" };
        let filename = format!("gpclient_vpnc_wrapper_{}.{ext}", uuid::Uuid::new_v4());
        let dest = scripts_dir.join(filename);
        let write_res = (|| -> std::io::Result<()> {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o700).custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(&dest)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = f.set_permissions(std::fs::Permissions::from_mode(0o700));
            }
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&dest);
            return Err(format!("Failed to write custom vpnc-script wrapper: {e}"));
        }
        #[cfg(windows)]
        let used_win_hosts = {
            let _ = std::fs::remove_file(scripts_dir.join("gpclient_vpnc_wrapper.cmd"));
            let _ = std::fs::remove_file(scripts_dir.join("gpclient_vpnc_wrapper.js"));
            profile
                .custom_include_routes
                .iter()
                .any(|raw| parse_valid_ipv4_cidr(raw).is_none() && normalize_route_hostname(raw).is_some())
        };
        #[cfg(not(windows))]
        let used_win_hosts = {
            let _ = std::fs::remove_file(scripts_dir.join("gpclient_vpnc_wrapper.sh"));
            false
        };
        Ok(StagedVpncScript {
            script_override: Some(dest.to_string_lossy().to_string()),
            wrapper_path: Some(dest),
            split_dns_nonce: Some(session_nonce),
            used_windows_split_hostnames: used_win_hosts,
        })
    }

    fn emit_log(&self, level: &str, message: String) {
        let scrubbed = crate::diagnostics::scrub_sensitive_line(&message);
        let entry = LogEntry {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message: scrubbed.clone(),
        };
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.logs.push(entry.clone());
            if rt.logs.len() > 600 {
                let drain_count = rt.logs.len() - 500;
                rt.logs.drain(0..drain_count);
            }
        }
        self.storage.append_log_line(level, &scrubbed);
        let cb = self.on_log.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = cb {
            cb(entry);
        }
    }

    fn emit_state(&self, snapshot: VpnStatusSnapshot) {
        let cb = self.on_state.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = cb {
            cb(snapshot);
        }
    }

    fn emit_gateways_cached(
        &self,
        profile_id: String,
        gateways: Vec<GatewayOption>,
        preferred_gateway: Option<String>,
    ) {
        let cb = self.on_gateways_cached.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = cb {
            cb(profile_id, gateways, preferred_gateway);
        }
    }

    fn emit_hip_submitted(&self, timestamp: String) {
        let cb = self.on_hip_submitted.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = cb {
            cb(timestamp);
        }
    }

    fn emit_session_recorded(&self, entry: SessionHistoryEntry) {
        let cb = self.on_session_recorded.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = cb {
            cb(entry);
        }
    }

    fn maybe_submit_hip_report(self: &Arc<Self>, client_ip: &str) {
        let task_data = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.hip_submitted {
                None
            } else {
                let hip_enabled = rt
                    .active_settings
                    .as_ref()
                    .map(|s| s.hip_enabled)
                    .unwrap_or(false);
                let known_md5 = rt.requested_hip_md5.clone();
                if let Some((gw_host, cookie, identity, ignore_cert)) = rt.active_gp_hip_ctx.clone() {
                    if hip_enabled || known_md5.is_some() {
                        rt.hip_submitted = true;
                        Some((gw_host, cookie, identity, ignore_cert, hip_enabled, known_md5))
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        if let Some((gw_host, cookie, identity, ignore_cert, hip_enabled, known_md5)) = task_data {
            let backend = Arc::clone(self);
            let ip = client_ip.to_string();
            let (proxy_url, cert_pin) = {
                let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                let p = rt
                    .active_settings
                    .as_ref()
                    .map(|s| s.proxy_url.clone())
                    .unwrap_or_default();
                let pin = rt
                    .original_portal_profile
                    .as_ref()
                    .or(rt.active_profile.as_ref())
                    .filter(|prof| {
                        extract_bare_host(&prof.server)
                            .eq_ignore_ascii_case(&extract_bare_host(&gw_host))
                    })
                    .map(|prof| prof.server_cert_pin.clone())
                    .unwrap_or_default();
                (p, pin)
            };
            std::thread::spawn(move || {
                let cookie = zeroize::Zeroizing::new(cookie);
                let proxy_url = zeroize::Zeroizing::new(proxy_url);
                match gp_auth::build_http_client_pinned_with_proxy(
                    &identity,
                    ignore_cert,
                    if cert_pin.is_empty() { None } else { Some(cert_pin.as_str()) },
                    Some(proxy_url.as_str()),
                ) {
                    Ok(client) => {
                        match gp_auth::submit_hip_report_if_needed(
                            &client,
                            &gw_host,
                            &cookie,
                            &ip,
                            &identity,
                            hip_enabled,
                            known_md5.as_deref(),
                        ) {
                            Ok(Some(ts)) => {
                                backend.emit_log(
                                    "INFO",
                                    format!("[GPClient Open] HIP posture report submitted ({ts})."),
                                );
                                backend.emit_hip_submitted(ts);
                            }
                            Ok(None) => {}
                            Err(e) => {
                                backend.emit_log("WARN", format!("[GPClient Open] HIP report warning: {e}"));
                            }
                        }
                    }
                    Err(e) => {
                        backend.emit_log("WARN", format!("[GPClient Open] Failed to create HIP client: {e}"));
                    }
                }
            });
        }
    }

    fn persist_discovered_gateways_if_needed(&self) {
        let update_opt = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.gateways_cache_saved {
                None
            } else if !rt.using_cached_gateway && !rt.discovered_gateways.is_empty() {
                let valid: Vec<GatewayOption> = rt
                    .discovered_gateways
                    .iter()
                    .filter(|g| !g.host.trim().is_empty() && SAFE_SERVER_REGEX.is_match(g.host.trim()))
                    .cloned()
                    .collect();
                let profile_id = rt.active_profile.as_ref().map(|p| p.id.clone());
                if let (false, Some(pid)) = (valid.is_empty(), profile_id) {
                    rt.gateways_cache_saved = true;
                    Some((pid, valid, rt.selected_gateway_name.clone(), true))
                } else {
                    None
                }
            } else if rt.using_cached_gateway {
                let portal_info = rt.original_portal_profile.as_ref().map(|portal| {
                    (
                        portal.id.clone(),
                        portal.cached_gateways.clone(),
                        portal.preferred_gateway.clone(),
                    )
                });
                if let Some((pid, cached_gws, prev_pref)) = portal_info {
                    let chosen = rt.selected_gateway_name.clone();
                    rt.gateways_cache_saved = true;
                    if chosen.is_some() && prev_pref != chosen {
                        Some((pid, cached_gws, chosen, false))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some((profile_id, gateways, preferred, newly_discovered)) = update_opt {
            let count = gateways.len();
            self.emit_gateways_cached(profile_id, gateways, preferred);
            if newly_discovered {
                self.emit_log(
                    "INFO",
                    format!(
                        "[GPClient Open] Cached {count} gateways — subsequent logins will connect directly with single OTP."
                    ),
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn start_process_internal(
        self: &Arc<Self>,
        profile: &VpnProfile,
        password: String,
        settings: &AppSettings,
        is_portal_fallback: bool,
        using_cached_gateway: bool,
        original_portal_profile: Option<VpnProfile>,
        selected_gateway_name: Option<String>,
        expected_gen: Option<u64>,
    ) -> Result<(), String> {
        let password = zeroize::Zeroizing::new(password);
        let oc_path = resolve_verified_openconnect_path(&settings.openconnect_path)?;
        let proxy_env_val =
            proxy_env_for_openconnect(&settings.proxy_url)?.map(zeroize::Zeroizing::new);
        let extra_env: Vec<(&str, &str)> = match proxy_env_val.as_deref() {
            Some(p) => vec![("https_proxy", p.as_str())],
            None => Vec::new(),
        };

        {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(exp) = expected_gen {
                if rt.session_generation != exp || rt.user_requested_disconnect {
                    return Ok(());
                }
                if rt.process.as_ref().is_some_and(|p| p.is_running()) {
                    return Err("A VPN connection is already active.".to_string());
                }
            } else if rt.process.as_ref().is_some_and(|p| p.is_running())
                || (!is_portal_fallback
                    && (rt.native_auth_active
                        || matches!(
                            rt.status.state,
                            VpnState::Connecting
                                | VpnState::Disconnecting
                                | VpnState::WaitingForCertApproval
                                | VpnState::WaitingForSms
                                | VpnState::VerifyingSms
                                | VpnState::WaitingForGatewaySelection
                                | VpnState::WaitingForSaml
                        )))
            {
                return Err("A VPN connection is already active.".to_string());
            }
        }

        let effective_settings = sanitize_settings_for_elevated_csd(self.storage.config_dir(), settings);
        let staged = self.stage_custom_vpnc_script(&oc_path, profile, &effective_settings)?;
        let args = match OpenConnectDesktopBackend::build_cli_args_with_script(
            profile,
            &effective_settings,
            staged.script_override.as_deref(),
        ) {
            Ok(a) => a,
            Err(e) => {
                if let Some(w) = staged.wrapper_path {
                    let _ = std::fs::remove_file(w);
                }
                return Err(e);
            }
        };

        let (session_gen, old_wrapper, has_custom_wrapper) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(exp) = expected_gen {
                if rt.session_generation != exp || rt.user_requested_disconnect {
                    if let Some(w) = staged.wrapper_path {
                        let _ = std::fs::remove_file(w);
                    }
                    return Ok(());
                }
                if rt.process.as_ref().is_some_and(|p| p.is_running()) {
                    if let Some(w) = staged.wrapper_path {
                        let _ = std::fs::remove_file(w);
                    }
                    return Err("A VPN connection is already active.".to_string());
                }
            } else if rt.process.as_ref().is_some_and(|p| p.is_running())
                || (!is_portal_fallback
                    && (rt.native_auth_active
                        || matches!(
                            rt.status.state,
                            VpnState::Connecting
                                | VpnState::Disconnecting
                                | VpnState::WaitingForCertApproval
                                | VpnState::WaitingForSms
                                | VpnState::VerifyingSms
                                | VpnState::WaitingForGatewaySelection
                                | VpnState::WaitingForSaml
                        )))
            {
                if let Some(w) = staged.wrapper_path {
                    let _ = std::fs::remove_file(w);
                }
                return Err("A VPN connection is already active.".to_string());
            }

            let has_custom = staged.wrapper_path.is_some();
            let old_w = rt.active_vpnc_wrapper_path.take();
            rt.active_vpnc_wrapper_path = staged.wrapper_path;
            rt.split_dns_nonce = staged.split_dns_nonce;
            rt.used_windows_split_hostnames = staged.used_windows_split_hostnames;

            rt.native_auth_active = false;
            rt.native_sms_tx = None;
            rt.native_gw_tx = None;
            rt.native_saml_tx = None;
            rt.line_buffer.clear();
            rt.suppress_cookie_wrap = false;
            rt.recent_lines.clear();
            rt.active_profile = Some(profile.clone());
            rt.original_portal_profile = original_portal_profile;
            rt.active_settings = Some(settings.clone());
            rt.auto_portal_fallback_attempted = is_portal_fallback;
            rt.using_cached_gateway = using_cached_gateway;
            rt.saw_ssl_vpn_prelogin = false;
            rt.saw_gateway_missing = false;
            rt.saw_https_connected = false;
            rt.saw_dns_or_connect_error = false;
            rt.last_connect_error = None;
            rt.session_generation = rt.session_generation.wrapping_add(1);
            let cur_gen = rt.session_generation;
            if expected_gen.is_some() {
                NativeGenGuard::update(cur_gen);
            }

            rt.pending_password = (*password).clone();
            rt.session_password = (*password).clone();
            rt.pending_cert_password = self
                .storage
                .get_client_cert_password(&profile.id)
                .unwrap_or_default();
            rt.password_sent = false;
            rt.password_sent_at = None;
            rt.sms_prompt_active = false;
            rt.sms_submitted = false;
            rt.sms_submitted_at = None;
            rt.last_auto_totp_at = None;
            rt.cert_prompt_active = false;

            rt.discovered_gateways.clear();
            rt.pre_launch_cached_gateways.clear();
            rt.selected_gateway_name = selected_gateway_name.clone();
            rt.gateways_cache_saved = false;
            rt.gateway_prompt_active = false;
            rt.gateway_selected = false;
            rt.gateway_selected_at = None;

            rt.user_requested_disconnect = false;
            rt.last_cert_pin.clear();

            rt.status = VpnStatusSnapshot {
                state: VpnState::Connecting,
                message: if is_portal_fallback {
                    format!("Reconnecting to {} in Portal mode...", profile.server)
                } else if using_cached_gateway {
                    match &selected_gateway_name {
                        Some(gw) => format!("Connecting directly to gateway {gw} ({})...", profile.server),
                        None => format!("Connecting directly to gateway {}...", profile.server),
                    }
                } else {
                    format!("Connecting to {}...", profile.server)
                },
                active_profile_id: Some(profile.id.clone()),
                active_server: profile.server.clone(),
                ..VpnStatusSnapshot::default()
            };
            (cur_gen, old_w, has_custom)
        };
        if let Some(old_w) = old_wrapper {
            let _ = std::fs::remove_file(old_w);
        }
        if has_custom_wrapper {
            self.emit_log(
                "INFO",
                format!(
                    "[GPClient Open] Custom profile network rules active (include: {}, exclude: {}, DNS: {}).",
                    profile.custom_include_routes.len(),
                    profile.custom_exclude_routes.len(),
                    profile.custom_dns.len()
                ),
            );
        }

        let snap = self.status();
        self.emit_state(snap);

        let args_display = crate::diagnostics::scrub_sensitive_line(&args.join(" "));
        self.emit_log("INFO", format!("[GPClient Open] Starting: openconnect {args_display}"));

        let backend_chunk = Arc::clone(self);
        let backend_exit = Arc::clone(self);

        #[cfg(windows)]
        let spawn_res = ConPtyProcess::spawn_with_env(
            &oc_path,
            &args,
            &extra_env,
            move |chunk| backend_chunk.handle_chunk(session_gen, chunk),
            move |code| backend_exit.handle_exit(session_gen, code),
        );

        #[cfg(not(windows))]
        let spawn_res = UnixPtyProcess::spawn_with_env(
            &oc_path,
            &args,
            &extra_env,
            move |chunk| backend_chunk.handle_chunk(session_gen, chunk),
            move |code| backend_exit.handle_exit(session_gen, code),
        );

        match spawn_res {
            Ok(proc) => {
                self.runtime
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .process = Some(proc);
                Ok(())
            }
            Err(err) => {
                let _guard = NativeGenGuard::enter(session_gen);
                self.fail_native_auth(err.clone());
                Err(err)
            }
        }
    }

    fn handle_chunk(self: &Arc<Self>, session_gen: u64, chunk: String) {
        let (completed_lines, partial_line) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation != session_gen {
                return;
            }
            rt.line_buffer.push_str(&chunk);
            let mut completed = Vec::new();
            if let Some(last_nl) = rt.line_buffer.rfind('\n') {
                let complete_part = rt.line_buffer[..last_nl].to_string();
                let remainder = rt.line_buffer[last_nl + 1..].to_string();
                rt.line_buffer = remainder;

                for raw in complete_part.split('\n') {
                    let trimmed = raw.trim_end().to_string();
                    if !trimmed.trim().is_empty() {
                        let lower = trimmed.to_ascii_lowercase();
                        let is_cookie_echo = is_cookie_echo_line(&lower);
                        if is_cookie_echo {
                            rt.suppress_cookie_wrap = true;
                        } else if rt.suppress_cookie_wrap && is_wrapped_cookie_continuation(&trimmed) {
                            continue;
                        } else {
                            rt.suppress_cookie_wrap = false;
                            let scrubbed = crate::diagnostics::scrub_sensitive_line(&trimmed);
                            rt.recent_lines.push(scrubbed);
                            if rt.recent_lines.len() > 30 {
                                rt.recent_lines.remove(0);
                            }
                        }
                        completed.push(trimmed);
                    }
                }
            }
            let partial = rt.line_buffer.trim().to_string();
            (completed, partial)
        };

        for line in completed_lines {
            self.process_line(&line, false);
        }
        if !partial_line.is_empty() {
            self.process_line(&partial_line, true);
        }
    }

    fn process_line(self: &Arc<Self>, line: &str, is_partial: bool) {
        let lower = line.to_ascii_lowercase();

        // Never echo or persist raw tunnel/session cookies sent via --cookie-on-stdin
        // (including ConPTY column-wrapped continuation lines).
        if is_cookie_echo_line(&lower) {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.suppress_cookie_wrap = true;
            if is_partial {
                rt.line_buffer.clear();
            }
            return;
        }
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.suppress_cookie_wrap {
                if is_wrapped_cookie_continuation(line) {
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    return;
                }
                if !is_partial {
                    rt.suppress_cookie_wrap = false;
                }
            }
        }

        if !is_partial {
            let log_line = if line.contains('\u{FFFD}') {
                if let Some(rest) = line.trim().strip_prefix("Session authentication will expire at ") {
                    if let Some(epoch_ms) = parse_session_expiry_epoch_ms(rest) {
                        if let Some(dt) = chrono::DateTime::from_timestamp_millis(epoch_ms) {
                            format!(
                                "Session authentication will expire at {}",
                                dt.with_timezone(&Local).format("%Y-%m-%d %H:%M:%S")
                            )
                        } else {
                            line.to_string()
                        }
                    } else {
                        line.to_string()
                    }
                } else {
                    line.to_string()
                }
            } else {
                line.to_string()
            };
            self.emit_log("INFO", log_line);
        }

        if lower.contains("/ssl-vpn/prelogin.esp") {
            self.runtime.lock().unwrap_or_else(|e| e.into_inner()).saw_ssl_vpn_prelogin = true;
        }
        if is_openconnect_https_established(&lower) {
            self.runtime.lock().unwrap_or_else(|e| e.into_inner()).saw_https_connected = true;
        }
        if lower.contains("globalprotect gateway does not exist")
            || lower.contains("unexpected 404 result from server")
            || lower.contains("got http response: http/1.1 404")
        {
            self.runtime.lock().unwrap_or_else(|e| e.into_inner()).saw_gateway_missing = true;
        }
        if !is_partial
            && let Some((is_dns, msg)) = classify_openconnect_connect_error(line) {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.saw_dns_or_connect_error = true;
                if is_dns || rt.last_connect_error.is_none() {
                    rt.last_connect_error = Some(msg);
                }
            }

        if let Some(cap) = CERT_PIN_REGEX.captures(line)
            && let Some(pin) = cap.get(1) {
                self.runtime.lock().unwrap_or_else(|e| e.into_inner()).last_cert_pin = pin.as_str().to_string();
            }

        // Capture available gateways listed by portal before the selection prompt:
        //   GP-EXT-GW-A (gw-a.example.com) [priority 1]
        if !is_partial
            && let Some(gw) = parse_gateway_entry(line) {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if !rt.discovered_gateways.iter().any(|g| g.name == gw.name) {
                    rt.discovered_gateways.push(gw);
                }
            }

        // 1. Certificate verification prompt
        if lower.contains("enter 'yes' to accept") {
            let locked_reject =
                crate::managed_policy::is_cert_errors_locked_false(self.storage.config_dir());
            if locked_reject {
                let proc_opt = {
                    let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.user_requested_disconnect = true;
                    rt.status.state = VpnState::Error;
                    rt.status.message =
                        "Enterprise policy prohibits accepting untrusted server certificates."
                            .to_string();
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    rt.process.clone()
                };
                self.emit_log(
                    "ERROR",
                    "[GPClient Open] Auto-rejected untrusted certificate prompt due to managed policy (ignoreCertErrors=false)."
                        .to_string(),
                );
                if let Some(proc) = proc_opt {
                    let _ = proc.send_line("no");
                }
                self.emit_state(self.status());
                return;
            }
            let snapshot_opt = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.cert_prompt_active {
                    None
                } else {
                    rt.cert_prompt_active = true;
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    rt.status.state = VpnState::WaitingForCertApproval;
                    rt.status.message = "Waiting for server certificate approval.".to_string();
                    rt.status.pending_cert_server = Some(rt.status.active_server.clone());
                    rt.status.pending_cert_pin = if rt.last_cert_pin.is_empty() {
                        None
                    } else {
                        Some(rt.last_cert_pin.clone())
                    };
                    Some(rt.status.clone())
                }
            };
            if let Some(snap) = snapshot_opt {
                if is_partial {
                    self.emit_log("WARN", line.to_string());
                }
                self.emit_state(snap);
            }
            return;
        }

        // 2. GlobalProtect multi-gateway selection prompt
        let is_gateway_prompt = lower.contains("please select globalprotect gateway")
            || GATEWAY_PROMPT_REGEX.is_match(line);

        if is_gateway_prompt {
            enum GatewayAction {
                Ignore,
                AutoPick(u64, Vec<GatewayOption>),
                ManualPrompt(Box<VpnStatusSnapshot>),
            }

            let action = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                let recently_selected = rt.gateway_selected
                    && rt
                        .gateway_selected_at
                        .map(|t| t.elapsed().as_millis() < 2000)
                        .unwrap_or(false);

                if rt.gateway_prompt_active || recently_selected || rt.user_requested_disconnect {
                    GatewayAction::Ignore
                } else {
                    if let Some(cap) = GATEWAY_PROMPT_REGEX.captures(line)
                        && let Some(list_str) = cap.get(1) {
                            for name in list_str.as_str().split('|') {
                                let trimmed = name.trim();
                                if !trimmed.is_empty()
                                    && !rt.discovered_gateways.iter().any(|g| g.name == trimmed)
                                {
                                    rt.discovered_gateways.push(GatewayOption {
                                        name: trimmed.to_string(),
                                        host: String::new(),
                                        priority: None,
                                    });
                                }
                            }
                        }

                    if rt.discovered_gateways.is_empty() {
                        // Wait for the subsequent `GATEWAY: [...]` line if `Please select...` came before choices
                        GatewayAction::Ignore
                    } else {
                        if is_partial {
                            rt.line_buffer.clear();
                        }
                        rt.gateway_prompt_active = true;
                        let auto_mode = rt
                            .active_settings
                            .as_ref()
                            .map(|s| s.gateway_selection == "auto")
                            .unwrap_or(true);

                        if auto_mode {
                            rt.status.state = VpnState::Connecting;
                            rt.status.message = "Selecting fastest gateway automatically...".to_string();
                            GatewayAction::AutoPick(rt.session_generation, rt.discovered_gateways.clone())
                        } else {
                            rt.status.state = VpnState::WaitingForGatewaySelection;
                            rt.status.message = "Select a GlobalProtect gateway to connect.".to_string();
                            rt.status.pending_gateways = rt.discovered_gateways.clone();
                            GatewayAction::ManualPrompt(Box::new(rt.status.clone()))
                        }
                    }
                }
            };

            match action {
                GatewayAction::Ignore => {}
                GatewayAction::ManualPrompt(snap) => {
                    if is_partial {
                        self.emit_log("INFO", line.to_string());
                    }
                    self.emit_state(*snap);
                }
                GatewayAction::AutoPick(pick_gen, gateways) => {
                    if is_partial {
                        self.emit_log("INFO", line.to_string());
                    }
                    self.emit_state(self.status());
                    let backend = Arc::clone(self);
                    std::thread::spawn(move || {
                        let has_proxy = backend
                            .runtime
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .active_settings
                            .as_ref()
                            .map(|s| !s.proxy_url.trim().is_empty())
                            .unwrap_or(false);
                        let chosen = pick_fastest_gateway(&gateways, has_proxy);
                        std::thread::sleep(Duration::from_millis(120));
                        let still_same = {
                            let rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                            rt.session_generation == pick_gen && !rt.user_requested_disconnect
                        };
                        if !still_same {
                            return;
                        }
                        backend.emit_log(
                            "INFO",
                            format!(
                                "[GPClient Open] Auto-selected gateway: {} ({})",
                                chosen.name,
                                if chosen.host.is_empty() { "portal" } else { &chosen.host }
                            ),
                        );
                        let _ = backend.select_gateway(&chosen.name);
                    });
                }
            }
            return;
        }

        // 3. Authentication rejection (HTTP 512 / explicit auth failure)
        if lower.contains("http/1.1 512")
            || lower.contains("status code 512")
            || lower.contains("authentication failed")
            || lower.contains("invalid username or password")
        {
            let stop_info = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.user_requested_disconnect || rt.status.state == VpnState::Disconnecting {
                    None
                } else {
                    let msg = if rt.sms_submitted {
                        "SMS / OTP verification code rejected or expired (HTTP 512).".to_string()
                    } else {
                        "Username or password rejected (HTTP 512).".to_string()
                    };
                    rt.pending_password.zeroize();
                    rt.session_password.zeroize();
                    rt.pending_cert_password.zeroize();
                    rt.sms_prompt_active = false;
                    rt.gateway_prompt_active = false;
                    rt.user_requested_disconnect = true;
                    rt.status.state = VpnState::Error;
                    rt.status.message = msg;
                    rt.status.pending_sms_prompt = None;
                    rt.status.pending_gateways.clear();
                    Some((rt.status.clone(), rt.process.clone()))
                }
            };
            if let Some((snap, proc_opt)) = stop_info {
                self.emit_state(snap);
                if let Some(proc) = proc_opt {
                    std::thread::spawn(move || {
                        proc.stop_gracefully(2000);
                    });
                }
            }
            return;
        }

        // 3b. Per-profile PKCS#12 / PEM client certificate passphrase prompt (never passed via CLI args)
        if CERT_PASSPHRASE_REGEX.is_match(line) {
            let cert_send = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if !rt.pending_cert_password.is_empty() && !rt.user_requested_disconnect {
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    let cpw = std::mem::take(&mut rt.pending_cert_password);
                    Some((cpw, rt.process.clone()))
                } else {
                    None
                }
            };
            if let Some((cpw, Some(proc))) = cert_send {
                self.emit_log(
                    "INFO",
                    "[GPClient Open] Unlocking client certificate with saved passphrase.".to_string(),
                );
                std::thread::spawn(move || {
                    let mut cpw = cpw;
                    std::thread::sleep(Duration::from_millis(80));
                    let _ = proc.send_line(&cpw);
                    cpw.zeroize();
                });
                return;
            }
        }

        // 4. Password prompt (Portal first, and Gateway second if gateway also asks after portal selection)
        if PASSWORD_PROMPT_REGEX.is_match(line) {
            enum PasswordAction {
                Ignore,
                Send(String, VpnStatusSnapshot),
                Reject(VpnStatusSnapshot),
            }

            let (action, proc_opt) = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.sms_prompt_active {
                    (PasswordAction::Ignore, None)
                } else if rt.password_sent {
                    let is_dup = rt
                        .password_sent_at
                        .map(|t| t.elapsed().as_millis() < 600)
                        .unwrap_or(false);
                    if is_dup
                        || rt.status.state == VpnState::Connected
                        || rt.user_requested_disconnect
                    {
                        (PasswordAction::Ignore, None)
                    } else if rt.gateway_selected && !rt.pending_password.is_empty() {
                        // Selected gateway requested a fresh password handshake
                        rt.password_sent_at = Some(Instant::now());
                        if is_partial {
                            rt.line_buffer.clear();
                        }
                        let pw = std::mem::take(&mut rt.pending_password);
                        rt.status.state = VpnState::Connecting;
                        rt.status.message = "Sending gateway credentials...".to_string();
                        (PasswordAction::Send(pw, rt.status.clone()), rt.process.clone())
                    } else {
                        rt.session_password.zeroize();
                        rt.pending_password.zeroize();
                        rt.pending_cert_password.zeroize();
                        rt.user_requested_disconnect = true;
                        rt.status.state = VpnState::Error;
                        rt.status.message = "Credentials or OTP code were rejected.".to_string();
                        (PasswordAction::Reject(rt.status.clone()), rt.process.clone())
                    }
                } else if !rt.pending_password.is_empty() {
                    rt.password_sent = true;
                    rt.password_sent_at = Some(Instant::now());
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    let pw = std::mem::take(&mut rt.pending_password);
                    rt.status.state = VpnState::Connecting;
                    rt.status.message = "Submitting credentials...".to_string();
                    (PasswordAction::Send(pw, rt.status.clone()), rt.process.clone())
                } else {
                    (PasswordAction::Ignore, None)
                }
            };

            match action {
                PasswordAction::Ignore => {}
                PasswordAction::Send(pw, snap) => {
                    if is_partial {
                        self.emit_log("INFO", "Password: ********".to_string());
                    }
                    self.emit_state(snap);
                    if let Some(proc) = proc_opt {
                        std::thread::spawn(move || {
                            let mut pw = pw;
                            std::thread::sleep(Duration::from_millis(80));
                            let _ = proc.send_line(&pw);
                            pw.zeroize();
                        });
                    }
                }
                PasswordAction::Reject(snap) => {
                    self.emit_state(snap);
                    if let Some(proc) = proc_opt {
                        std::thread::spawn(move || {
                            proc.stop_gracefully(2000);
                        });
                    }
                }
            }
            return;
        }

        // 5. SMS / OTP Challenge prompt
        let can_prompt_sms = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let allow_retry = rt.sms_submitted
                && rt
                    .sms_submitted_at
                    .map(|t| t.elapsed().as_millis() > 1500)
                    .unwrap_or(false);
            rt.password_sent
                && !rt.sms_prompt_active
                && !rt.gateway_prompt_active
                && (!rt.sms_submitted || allow_retry)
                && rt.status.state != VpnState::Connected
                && !rt.user_requested_disconnect
        };

        if can_prompt_sms {
            let looks_like_challenge = lower.contains("token code")
                || lower.contains("otp token")
                || lower.contains("challenge")
                || lower.contains("passcode")
                || lower.contains("otp")
                || lower.contains("sms")
                || GENERIC_OTP_REGEX.is_match(line)
                || (is_partial && line.ends_with(':') && !is_non_prompt_colon_line(line));

            if looks_like_challenge {
                if let Some(code) = self.try_auto_generate_totp() {
                    let (proc_opt, snap) = {
                        let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                        if is_partial {
                            rt.line_buffer.clear();
                        }
                        rt.sms_prompt_active = false;
                        rt.sms_submitted = true;
                        rt.sms_submitted_at = Some(Instant::now());
                        rt.status.state = VpnState::VerifyingSms;
                        rt.status.message = "Verifying TOTP code...".to_string();
                        rt.status.pending_sms_prompt = None;
                        (rt.process.clone(), rt.status.clone())
                    };
                    self.emit_state(snap);
                    if let Some(proc) = proc_opt {
                        std::thread::spawn(move || {
                            let mut code = code;
                            std::thread::sleep(Duration::from_millis(80));
                            let _ = proc.send_line(&code);
                            code.zeroize();
                        });
                    }
                    return;
                }

                let snap = {
                    let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.sms_prompt_active = true;
                    rt.sms_submitted = false;
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    let prompt_msg = extract_challenge_message(&rt.recent_lines, line);
                    rt.status.state = VpnState::WaitingForSms;
                    rt.status.message = "Waiting for SMS / OTP code.".to_string();
                    rt.status.pending_sms_prompt = Some(prompt_msg);
                    rt.status.clone()
                };
                if is_partial {
                    self.emit_log("INFO", line.to_string());
                }
                self.emit_state(snap);
                return;
            }
        }

        // Capture server-requested HIP md5sum if OpenConnect reports it
        if let Some(cap) = HIP_MD5_REGEX.captures(line)
            && let Some(m) = cap.get(1) {
                self.runtime.lock().unwrap_or_else(|e| e.into_inner()).requested_hip_md5 = Some(m.as_str().to_string());
            }

        // Capture live tunnel inspector metadata (gateway IP, MTU, DNS, split routes, session expiry)
        {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let changed = apply_openconnect_inspector_line(&mut rt.status, line);
            let flush_now = (changed && rt.status.state == VpnState::Connected)
                || lower.contains("legacy ip route configuration done");
            if flush_now && rt.status.state == VpnState::Connected {
                let snap = rt.status.clone();
                drop(rt);
                self.emit_state(snap);
            }
        }

        #[cfg(windows)]
        if !is_partial
            && let Some(split_ctx) = parse_split_dns_context_line(line)
        {
            let nonce_ok = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                let matched = matches!(
                    (rt.split_dns_nonce.as_deref(), split_ctx.nonce.as_deref()),
                    (Some(expected), Some(got)) if !expected.is_empty() && expected == got
                );
                if matched {
                    // Single-use nonce: consume upon first valid match for this session.
                    rt.split_dns_nonce = None;
                }
                matched
            };
            if nonce_ok {
                self.maybe_spawn_windows_post_connect_split_dns(split_ctx);
            }
        }

        // 6. Tunnel connected / IP assigned
        if let Some(cap) = ASSIGNED_IP_REGEX.captures(line)
            && let Some(ip_m) = cap.get(1) {
                let ip = ip_m.as_str().to_string();
                let snap = {
                    let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.pending_password.zeroize();
                    rt.session_password.zeroize();
                    rt.pending_cert_password.zeroize();
                    rt.status.assigned_ip = ip.clone();
                    rt.status.pending_sms_prompt = None;
                    rt.status.pending_cert_server = None;
                    rt.status.pending_cert_pin = None;
                    rt.status.pending_gateways.clear();
                    if rt.status.connected_at_epoch_ms.is_none() {
                        rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
                    }
                    rt.status.state = VpnState::Connected;
                    rt.status.message = ip.to_string();
                    rt.status.clone()
                };
                self.persist_discovered_gateways_if_needed();
                self.emit_state(snap);
                self.maybe_submit_hip_report(&ip);
                self.maybe_run_post_connect_hook(&ip);
                self.start_desktop_telemetry_loop(ip);
                return;
            }

        if lower.contains("esp session established") || lower.contains("esp tunnel connected") {
            let snap = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.pending_password.zeroize();
                rt.session_password.zeroize();
                rt.pending_cert_password.zeroize();
                rt.status.tunnel_protocol = "ESP (UDP)".to_string();
                if rt.status.connected_at_epoch_ms.is_none() {
                    rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
                }
                rt.status.state = VpnState::Connected;
                if rt.status.assigned_ip.is_empty() {
                    rt.status.message = "ESP (UDP)".to_string();
                }
                rt.status.clone()
            };
            self.persist_discovered_gateways_if_needed();
            self.emit_state(snap);
            return;
        }

        if lower.contains("cstp connected") || lower.contains("tunnel is up") {
            let snap = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.pending_password.zeroize();
                rt.session_password.zeroize();
                rt.pending_cert_password.zeroize();
                if rt.status.tunnel_protocol.is_empty() {
                    rt.status.tunnel_protocol = "TLS (TCP)".to_string();
                }
                if rt.status.connected_at_epoch_ms.is_none() {
                    rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
                }
                rt.status.state = VpnState::Connected;
                rt.status.clone()
            };
            self.persist_discovered_gateways_if_needed();
            self.emit_state(snap);
            return;
        }

        if lower.contains("failed to spawn script")
            || (lower.contains("script '") && lower.contains("returned error"))
        {
            self.emit_log(
                "WARN",
                format!("[GPClient Open] Network route configuration script failed: {line}"),
            );
        }

        if lower.contains("failed to open tun device") || lower.contains("access is denied") {
            let snap_opt = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.user_requested_disconnect {
                    None
                } else {
                    rt.status.state = VpnState::Error;
                    rt.status.message =
                        format!("Failed to open virtual network adapter (Administrator privileges required): {line}");
                    Some(rt.status.clone())
                }
            };
            if let Some(snap) = snap_opt {
                self.emit_state(snap);
            }
        }
    }

    fn handle_exit(self: &Arc<Self>, session_gen: u64, exit_code: i32) {
        {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation != session_gen {
                return;
            }
        }
        enum FallbackKind {
            CachedGatewayToPortal(VpnProfile, zeroize::Zeroizing<String>, AppSettings),
            DirectGatewayToPortal(VpnProfile, zeroize::Zeroizing<String>, AppSettings),
        }

        // Smart auto-fallback:
        // 1) If a cached gateway could not be reached/accepted before auth, invalidate stale cache & fall back to Portal.
        // 2) If a manually configured Direct Gateway failed prelogin on a Portal-only URL, retry once in Portal mode.
        let fallback_action = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let can_fallback = !rt.user_requested_disconnect
                && !rt.auto_portal_fallback_attempted
                && !rt.password_sent
                && !rt.session_password.is_empty();

            if can_fallback && rt.using_cached_gateway {
                if let Some(mut portal_profile) = rt.original_portal_profile.clone() {
                    let same_host = rt
                        .active_profile
                        .as_ref()
                        .map(|p| {
                            extract_bare_host(&p.server)
                                .eq_ignore_ascii_case(&extract_bare_host(&portal_profile.server))
                        })
                        .unwrap_or(false);
                    if !(rt.saw_dns_or_connect_error && same_host) {
                        portal_profile.use_direct_gateway = false;
                        portal_profile.cached_gateways.clear();
                        portal_profile.preferred_gateway = None;
                        let settings = rt.active_settings.clone().unwrap_or_default();
                        let pw = zeroize::Zeroizing::new(rt.session_password.clone());
                        rt.process = None;
                        rt.native_auth_active = true;
                        rt.session_generation = rt.session_generation.wrapping_add(1);
                        let gen_id = rt.session_generation;
                        Some((gen_id, FallbackKind::CachedGatewayToPortal(portal_profile, pw, settings)))
                    } else {
                        None
                    }
                } else {
                    None
                }
            } else if can_fallback
                && should_fallback_direct_gateway_to_portal(
                    rt.active_profile
                        .as_ref()
                        .map(|p| p.protocol == VpnProtocol::Gp && p.use_direct_gateway)
                        .unwrap_or(false),
                    rt.saw_gateway_missing,
                    rt.saw_ssl_vpn_prelogin,
                    rt.saw_https_connected,
                    rt.saw_dns_or_connect_error,
                )
            {
                let mut portal_profile = rt.active_profile.clone().unwrap();
                portal_profile.use_direct_gateway = false;
                let settings = rt.active_settings.clone().unwrap_or_default();
                let pw = zeroize::Zeroizing::new(rt.session_password.clone());
                rt.process = None;
                rt.native_auth_active = true;
                rt.session_generation = rt.session_generation.wrapping_add(1);
                let gen_id = rt.session_generation;
                Some((gen_id, FallbackKind::DirectGatewayToPortal(portal_profile, pw, settings)))
            } else {
                None
            }
        };

        if let Some((auth_gen, kind)) = fallback_action {
            let (portal_profile, pw, settings, warn_msg) = match kind {
                FallbackKind::CachedGatewayToPortal(p, pw, s) => {
                    self.emit_gateways_cached(p.id.clone(), Vec::new(), None);
                    (
                        p,
                        pw,
                        s,
                        "[GPClient Open] Cached gateway unreachable; refreshing gateway list from Portal...",
                    )
                }
                FallbackKind::DirectGatewayToPortal(p, pw, s) => (
                    p,
                    pw,
                    s,
                    "[GPClient Open] Endpoint is a Portal, not a direct gateway; retrying in Portal mode...",
                ),
            };
            self.emit_log("WARN", warn_msg.to_string());
            let backend = Arc::clone(self);
            std::thread::spawn(move || {
                backend.run_native_gp_portal_flow(auth_gen, portal_profile, (*pw).clone(), settings, true);
            });
            return;
        }

        let wake_candidate = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let auto_wake = rt
                .active_settings
                .as_ref()
                .map(|s| s.auto_reconnect_on_wake)
                .unwrap_or(true);
            let recent_wake = rt
                .last_wake_detected_at
                .map(|t| t.elapsed() < Duration::from_secs(45))
                .unwrap_or(false);
            let cooldown_ok = rt
                .last_wake_reconnect_at
                .map(|t| t.elapsed() > Duration::from_secs(60))
                .unwrap_or(true);
            if rt.session_generation == session_gen
                && !rt.user_requested_disconnect
                && rt.status.state == VpnState::Connected
                && auto_wake
                && recent_wake
                && cooldown_ok
            {
                rt.original_portal_profile
                    .clone()
                    .or_else(|| rt.active_profile.clone())
                    .map(|p| (p, rt.active_settings.clone().unwrap_or_default()))
            } else {
                None
            }
        };

        // Read OS keyring OUTSIDE `self.runtime.lock()` so macOS Keychain / Linux D-Bus never stall UI/status locks.
        let wake_pw = wake_candidate.as_ref().and_then(|(p, _)| {
            self.storage
                .get_password(&p.id)
                .or_else(|| (p.protocol == VpnProtocol::Gp).then(String::new))
                .map(zeroize::Zeroizing::new)
        });

        let wake_recovery = if let (Some((p, sets)), Some(pw)) = (wake_candidate, wake_pw) {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation == session_gen
                && !rt.user_requested_disconnect
                && rt.status.state == VpnState::Connected
            {
                rt.last_wake_reconnect_at = Some(Instant::now());
                rt.session_generation = rt.session_generation.wrapping_add(1);
                let wake_gen = rt.session_generation;
                rt.process = None;
                rt.telemetry_running = false;
                rt.native_auth_active = false;
                if let Some((_, ref mut cookie, _, _)) = rt.active_gp_hip_ctx {
                    cookie.zeroize();
                }
                rt.active_gp_hip_ctx = None;
                let wake_cleanup_nrpt = rt.used_windows_split_hostnames;
                rt.used_windows_split_hostnames = false;
                rt.split_dns_nonce = None;
                let wake_wrapper = rt.active_vpnc_wrapper_path.take();
                // Keep state Disconnected during the 1.5s backoff so backend.connect()
                // does not reject non-portal profiles with "already active".
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "Recovering VPN connection after sleep...".to_string();
                rt.status.latency_ms = None;
                Some((
                    wake_gen,
                    p,
                    pw,
                    sets,
                    rt.status.clone(),
                    wake_cleanup_nrpt,
                    wake_wrapper,
                ))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((wake_gen, prof, pw, sets, snap, wake_cleanup_nrpt, wake_wrapper)) = wake_recovery {
            if let Some(w) = wake_wrapper {
                let _ = std::fs::remove_file(w);
            }
            #[cfg(windows)]
            if wake_cleanup_nrpt {
                run_windows_nrpt_cleanup_sync();
            }
            #[cfg(not(windows))]
            let _ = wake_cleanup_nrpt;
            self.emit_log(
                "INFO",
                "[GPClient Open] Automatically restoring tunnel dropped after system sleep...".to_string(),
            );
            self.emit_state(snap);
            let backend = Arc::clone(self);
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(1500));
                let still_valid = {
                    let rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                    rt.session_generation == wake_gen
                        && !rt.user_requested_disconnect
                        && rt.status.state == VpnState::Disconnected
                };
                if !still_valid {
                    return;
                }
                if let Err(err) = backend.connect(&prof, (*pw).clone(), &sets) {
                    backend.emit_log(
                        "ERROR",
                        format!("[GPClient Open] Auto-reconnect after sleep failed: {err}"),
                    );
                }
            });
            return;
        }

        self.emit_log("INFO", format!("[GPClient Open] Session ended (code: {exit_code})."));
        // Clean up Windows NRPT rules BEFORE bumping session_generation / marking Disconnected so
        // an immediate reconnect cannot race with PowerShell NRPT teardown.
        #[cfg(windows)]
        {
            let needs_nrpt = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.session_generation == session_gen && rt.used_windows_split_hostnames {
                    rt.used_windows_split_hostnames = false;
                    true
                } else {
                    false
                }
            };
            if needs_nrpt {
                run_windows_nrpt_cleanup_sync();
            }
        }
        let (snap, session_entry, disconnect_hook_ctx) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation != session_gen {
                return;
            }
            let was_connected = rt.status.connected_at_epoch_ms.is_some() || rt.post_connect_hook_ran;
            let hook_ctx = if was_connected {
                let allow = rt
                    .active_settings
                    .as_ref()
                    .map(|s| s.allow_desktop_hooks)
                    .unwrap_or(false);
                let prof = rt
                    .original_portal_profile
                    .clone()
                    .or_else(|| rt.active_profile.clone());
                if allow {
                    prof.and_then(|p| {
                        let cmd = p.post_disconnect_hook.trim().to_string();
                        if cmd.is_empty() {
                            None
                        } else {
                            Some((cmd, p, rt.status.assigned_ip.clone()))
                        }
                    })
                } else {
                    None
                }
            } else {
                None
            };
            let recorded = rt.status.connected_at_epoch_ms.map(|start_ms| {
                let end_ms = Utc::now().timestamp_millis();
                let dur = ((end_ms - start_ms).max(0) / 1000) as u64;
                let prof_ref = rt
                    .original_portal_profile
                    .as_ref()
                    .or(rt.active_profile.as_ref());
                let outcome = if rt.user_requested_disconnect
                    || rt.status.state == VpnState::Disconnecting
                {
                    "disconnected"
                } else {
                    "error"
                };
                let started_str = chrono::DateTime::from_timestamp_millis(start_ms)
                    .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                SessionHistoryEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    profile_name: prof_ref
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| rt.status.active_server.clone()),
                    server: rt.status.active_server.clone(),
                    protocol: if !rt.status.tunnel_protocol.is_empty() {
                        rt.status.tunnel_protocol.clone()
                    } else {
                        prof_ref
                            .map(|p| p.protocol.as_cli_arg().to_string())
                            .unwrap_or_else(|| "vpn".to_string())
                    },
                    started_at: started_str,
                    ended_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
                    duration_secs: dur,
                    rx_bytes: rt.status.rx_bytes,
                    tx_bytes: rt.status.tx_bytes,
                    latency_ms: rt.status.latency_ms,
                    outcome: outcome.to_string(),
                }
            });

            let connect_error_msg = rt.last_connect_error.take();
            rt.used_windows_split_hostnames = false;
            rt.session_generation = rt.session_generation.wrapping_add(1);
            rt.saw_ssl_vpn_prelogin = false;
            rt.saw_gateway_missing = false;
            rt.saw_https_connected = false;
            rt.saw_dns_or_connect_error = false;
            rt.pending_password.zeroize();
            rt.session_password.zeroize();
            rt.pending_cert_password.zeroize();
            rt.sms_prompt_active = false;
            rt.cert_prompt_active = false;
            rt.gateway_prompt_active = false;
            rt.pre_launch_cached_gateways.clear();
            rt.using_cached_gateway = false;
            if let Some((_, ref mut cookie, _, _)) = rt.active_gp_hip_ctx {
                cookie.zeroize();
            }
            rt.active_gp_hip_ctx = None;
            if let Some(wrapper_path) = rt.active_vpnc_wrapper_path.take() {
                let _ = std::fs::remove_file(wrapper_path);
            }
            rt.split_dns_nonce = None;
            rt.requested_hip_md5 = None;
            rt.hip_submitted = false;
            rt.telemetry_running = false;
            rt.post_connect_hook_ran = false;
            rt.process = None;
            rt.status.connected_at_epoch_ms = None;
            rt.status.session_expires_at = None;
            rt.status.session_expires_at_epoch_ms = None;
            rt.status.pending_sms_prompt = None;
            rt.status.pending_saml_url = None;
            rt.status.pending_cert_server = None;
            rt.status.pending_cert_pin = None;
            rt.status.pending_gateways.clear();
            rt.status.rx_bytes = 0;
            rt.status.tx_bytes = 0;
            rt.status.rx_bps = 0;
            rt.status.tx_bps = 0;
            rt.status.latency_ms = None;

            if rt.user_requested_disconnect || rt.status.state == VpnState::Disconnecting {
                if rt.status.state != VpnState::Error {
                    rt.status.state = VpnState::Disconnected;
                    rt.status.message = "".to_string();
                    rt.status.assigned_ip.clear();
                    rt.status.tunnel_protocol.clear();
                }
            } else if rt.status.state == VpnState::Error {
                // Keep descriptive error
            } else if rt.status.state == VpnState::Connected {
                rt.status.state = VpnState::Error;
                rt.status.message = format!("VPN connection dropped unexpectedly (code: {exit_code}).");
            } else {
                rt.status.state = VpnState::Error;
                rt.status.message = connect_error_msg.unwrap_or_else(|| {
                    format!("Connection failed (code: {exit_code}). Check logs for details.")
                });
            }

            (rt.status.clone(), recorded, hook_ctx)
        };

        if let Some((cmd, prof, assigned_ip)) = disconnect_hook_ctx {
            self.spawn_desktop_hook("disconnected", cmd, prof, assigned_ip);
        }
        if let Some(entry) = session_entry {
            self.emit_session_recorded(entry);
        }
        self.emit_state(snap);
    }

    #[cfg(windows)]
    fn maybe_spawn_windows_post_connect_split_dns(self: &Arc<Self>, ctx: SplitDnsContext) {
        let setup = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.user_requested_disconnect
                || rt.process.is_none()
                || matches!(
                    rt.status.state,
                    VpnState::Disconnected | VpnState::Disconnecting | VpnState::Error
                )
            {
                return;
            }
            let prof = rt
                .original_portal_profile
                .clone()
                .or_else(|| rt.active_profile.clone());
            let Some(profile) = prof else {
                return;
            };
            let mut hostnames: Vec<String> = Vec::new();
            for raw in &profile.custom_include_routes {
                if parse_valid_ipv4_cidr(raw).is_none()
                    && let Some(host) = normalize_route_hostname(raw)
                        && !hostnames.contains(&host) {
                            hostnames.push(host);
                        }
            }
            if hostnames.is_empty() {
                return;
            }

            let mut excluded_hosts: Vec<String> = Vec::new();
            for candidate in [
                rt.active_profile.as_ref().map(|p| p.server.as_str()),
                rt.original_portal_profile.as_ref().map(|p| p.server.as_str()),
            ]
            .into_iter()
            .flatten()
            {
                if let Some(h) = normalize_route_hostname(candidate)
                    && !excluded_hosts.contains(&h) {
                        excluded_hosts.push(h);
                    }
            }

            let mut known_route_ips: std::collections::HashSet<Ipv4Addr> =
                std::collections::HashSet::new();
            for route in &rt.status.include_routes {
                if let Some(ip_str) = route.strip_suffix("/32")
                    && let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                        known_route_ips.insert(ip);
                    }
            }

            let gateway_ip = rt.status.gateway_ip.trim().parse::<Ipv4Addr>().ok();
            rt.used_windows_split_hostnames = true;
            (
                rt.session_generation,
                hostnames,
                excluded_hosts,
                known_route_ips,
                gateway_ip,
            )
        };

        let (generation, hostnames, excluded_hosts, mut known_route_ips, gateway_ip) = setup;
        let backend = Arc::clone(self);
        std::thread::spawn(move || {
            use std::collections::HashMap;
            use std::os::windows::process::CommandExt;
            use std::process::{Command, Stdio};
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;

            let is_still_active = |b: &Arc<OpenConnectDesktopBackend>| -> bool {
                let rt = b.runtime.lock().unwrap_or_else(|e| e.into_inner());
                rt.session_generation == generation
                    && !rt.user_requested_disconnect
                    && rt.process.is_some()
                    && !matches!(
                        rt.status.state,
                        VpnState::Disconnected | VpnState::Disconnecting | VpnState::Error
                    )
            };

            let sleep_while_active = |b: &Arc<OpenConnectDesktopBackend>, total_ms: u64| -> bool {
                let mut elapsed = 0u64;
                while elapsed < total_ms {
                    if !is_still_active(b) {
                        return false;
                    }
                    let step = (total_ms - elapsed).min(100);
                    std::thread::sleep(Duration::from_millis(step));
                    elapsed += step;
                }
                is_still_active(b)
            };

            // Wait briefly for vpnc-script to exit and OpenConnect to enter its main packet loop
            // so Wintun begins forwarding UDP/53 queries through the tunnel.
            if !sleep_while_active(&backend, 700) {
                return;
            }

            let dns_list = ctx
                .dns_servers
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(", ");

            let mut pending_hosts = hostnames;
            let mut nrpt_hosts: Vec<String> = Vec::new();
            let mut last_errors: HashMap<String, String> = HashMap::new();

            for attempt in 0..5usize {
                if attempt > 0 && !sleep_while_active(&backend, 1200) {
                    return;
                }
                if pending_hosts.is_empty() || !is_still_active(&backend) {
                    break;
                }

                let mut still_pending: Vec<String> = Vec::new();
                for host in pending_hosts {
                    if !is_still_active(&backend) {
                        return;
                    }

                    let mut resolved_ok: Option<(Ipv4Addr, DnsAResponse)> = None;
                    for &dns_ip in &ctx.dns_servers {
                        if !is_still_active(&backend) {
                            return;
                        }
                        match query_dns_a_records_udp(
                            dns_ip,
                            Some(ctx.vpn_ip),
                            &host,
                            Duration::from_secs(2),
                        ) {
                            Ok(resp) if !resp.ips.is_empty() => {
                                resolved_ok = Some((dns_ip, resp));
                                break;
                            }
                            Ok(_) => {
                                last_errors.insert(
                                    host.clone(),
                                    format!("no IPv4 A record returned by {dns_ip}"),
                                );
                            }
                            Err(e) => {
                                last_errors.insert(host.clone(), e);
                            }
                        }
                    }

                    if let Some((dns_ip, resp)) = resolved_ok {
                        let ips_str = resp
                            .ips
                            .iter()
                            .map(|ip| ip.to_string())
                            .collect::<Vec<_>>()
                            .join(", ");
                        backend.emit_log(
                            "INFO",
                            format!(
                                "[GPClient Open] Resolved {host} via VPN DNS ({dns_ip}) -> {ips_str}"
                            ),
                        );

                        if !excluded_hosts.iter().any(|eh| eh.eq_ignore_ascii_case(&host))
                            && !nrpt_hosts.iter().any(|h| h.eq_ignore_ascii_case(&host))
                        {
                            nrpt_hosts.push(host.clone());
                        }
                        // Intentionally do NOT register arbitrary server-returned CNAME targets
                        // in Windows NRPT rules (prevents VPN DNS CNAME hijacking of external domains).

                        let mut routes_updated = false;
                        for ip in resp.ips {
                            // Never route loopback, unspecified, link-local, multicast, broadcast,
                            // or the active VPN gateway itself into the tunnel (prevents routing loops).
                            if ip.is_unspecified()
                                || ip.is_loopback()
                                || ip.is_link_local()
                                || ip.is_multicast()
                                || ip.is_broadcast()
                                || Some(ip) == gateway_ip
                            {
                                continue;
                            }
                            if known_route_ips.contains(&ip) {
                                continue;
                            }
                            if !is_still_active(&backend) {
                                return;
                            }
                            let output = Command::new(crate::models::windows_system32_exe("route.exe"))
                                .args([
                                    "add",
                                    &ip.to_string(),
                                    "mask",
                                    "255.255.255.255",
                                    &ctx.vpn_ip.to_string(),
                                    "if",
                                    &ctx.tun_idx.to_string(),
                                ])
                                .creation_flags(CREATE_NO_WINDOW)
                                .stdin(Stdio::null())
                                .output();
                            match output {
                                Ok(out) if out.status.success() => {
                                    known_route_ips.insert(ip);
                                    let cidr = format!("{ip}/32");
                                    backend.emit_log(
                                        "INFO",
                                        format!(
                                            "[GPClient Open] Added VPN split-include route for {host}: {cidr}"
                                        ),
                                    );
                                    let mut rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                                    if rt.session_generation == generation
                                        && !rt.status.include_routes.contains(&cidr)
                                    {
                                        rt.status.include_routes.push(cidr);
                                        routes_updated = true;
                                    }
                                }
                                Ok(out) => {
                                    let detail = format!(
                                        "{} {}",
                                        String::from_utf8_lossy(&out.stdout).trim(),
                                        String::from_utf8_lossy(&out.stderr).trim()
                                    )
                                    .trim()
                                    .to_string();
                                    backend.emit_log(
                                        "WARN",
                                        format!(
                                            "[GPClient Open] Failed to add VPN split-include route {ip}/32 for {host} (exit {:?}): {detail}",
                                            out.status.code()
                                        ),
                                    );
                                }
                                Err(e) => {
                                    backend.emit_log(
                                        "WARN",
                                        format!(
                                            "[GPClient Open] Failed to invoke route.exe for {ip}/32 ({host}): {e}"
                                        ),
                                    );
                                }
                            }
                        }

                        if routes_updated {
                            let snap_opt = {
                                let rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                                if rt.session_generation == generation {
                                    Some(rt.status.clone())
                                } else {
                                    None
                                }
                            };
                            if let Some(snap) = snap_opt {
                                backend.emit_state(snap);
                            }
                        }
                    } else {
                        still_pending.push(host);
                    }
                }

                pending_hosts = still_pending;
            }

            if !is_still_active(&backend) {
                return;
            }

            for host in &pending_hosts {
                let reason = last_errors
                    .get(host)
                    .map(|s| s.as_str())
                    .unwrap_or("DNS query timed out");
                backend.emit_log(
                    "WARN",
                    format!(
                        "[GPClient Open] Could not resolve {host} via VPN DNS ({dns_list}): {reason}"
                    ),
                );
            }

            if nrpt_hosts.is_empty() {
                return;
            }

            let ps_script = build_windows_nrpt_apply_script(&nrpt_hosts, &ctx.dns_servers);
            let ps_out = {
                let _nrpt_guard = WINDOWS_NRPT_LOCK
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !is_still_active(&backend) {
                    return;
                }
                let out = Command::new(crate::models::windows_system32_exe(
                    r"WindowsPowerShell\v1.0\powershell.exe",
                ))
                .args([
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    &ps_script,
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .output();
                if !is_still_active(&backend) {
                    run_windows_nrpt_cleanup_locked();
                    return;
                }
                if out.as_ref().is_ok_and(|o| o.status.success()) {
                    ACTIVE_WINDOWS_NRPT.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                out
            };

            match ps_out {
                Ok(out) if out.status.success() => {
                    backend.emit_log(
                        "INFO",
                        format!(
                            "[GPClient Open] Scoped VPN split-DNS active for: {} (DNS: {dns_list})",
                            nrpt_hosts.join(", ")
                        ),
                    );
                }
                Ok(out) => {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    backend.emit_log(
                        "WARN",
                        format!(
                            "[GPClient Open] Failed to apply scoped Windows NRPT split-DNS rules (exit {:?}): {stderr}",
                            out.status.code()
                        ),
                    );
                }
                Err(e) => {
                    backend.emit_log(
                        "WARN",
                        format!(
                            "[GPClient Open] Failed to invoke PowerShell for scoped Windows NRPT split-DNS rules: {e}"
                        ),
                    );
                }
            }
        });
    }

    fn maybe_run_post_connect_hook(self: &Arc<Self>, assigned_ip: &str) {
        let hook_ctx = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.post_connect_hook_ran {
                return;
            }
            let allow = rt
                .active_settings
                .as_ref()
                .map(|s| s.allow_desktop_hooks)
                .unwrap_or(false);
            if !allow {
                return;
            }
            let prof = rt
                .original_portal_profile
                .clone()
                .or_else(|| rt.active_profile.clone());
            match prof {
                Some(p) if !p.post_connect_hook.trim().is_empty() => {
                    rt.post_connect_hook_ran = true;
                    Some((p.post_connect_hook.trim().to_string(), p))
                }
                _ => None,
            }
        };
        if let Some((cmd, prof)) = hook_ctx {
            self.spawn_desktop_hook("connected", cmd, prof, assigned_ip.to_string());
        }
    }

    fn spawn_desktop_hook(
        self: &Arc<Self>,
        event: &'static str,
        command: String,
        profile: VpnProfile,
        assigned_ip: String,
    ) {
        let backend = Arc::clone(self);
        std::thread::spawn(move || {
            use std::process::{Command, Stdio};
            backend.emit_log(
                "INFO",
                format!(
                    "[GPClient Open] Running {event} automation hook for {}...",
                    profile.name
                ),
            );
            #[cfg(windows)]
            if crate::models::windows_is_elevated() {
                // Never execute user-configured hooks from %LOCALAPPDATA%\config.json under the
                // elevated Administrator token (eliminates Medium->High integrity LPE).
                match run_windows_deelevated_hook(
                    &command,
                    &[
                        ("GPCLIENT_VPN_EVENT", event),
                        ("GPCLIENT_VPN_PROFILE", profile.name.as_str()),
                        ("GPCLIENT_VPN_SERVER", profile.server.as_str()),
                        ("GPCLIENT_VPN_IP", assigned_ip.as_str()),
                    ],
                ) {
                    Ok(exit_code) => {
                        backend.emit_log(
                            if exit_code == 0 { "INFO" } else { "WARN" },
                            format!(
                                "[GPClient Open] Automation hook ({event}) exited with code {exit_code}."
                            ),
                        );
                    }
                    Err(err) => {
                        backend.emit_log(
                            "WARN",
                            format!(
                                "[GPClient Open] Automation hook ({event}) blocked/failed safely: {err}"
                            ),
                        );
                    }
                }
                return;
            }
            #[cfg(windows)]
            let mut cmd = {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let mut c = Command::new(crate::models::windows_system32_exe("cmd.exe"));
                c.args(["/C", &command]).creation_flags(CREATE_NO_WINDOW);
                c
            };
            #[cfg(not(windows))]
            if unsafe { libc::geteuid() } == 0 {
                backend.emit_log(
                    "WARN",
                    format!(
                        "[GPClient Open] Automation hook ({event}) blocked: refusing to run user hook as root (euid=0)."
                    ),
                );
                return;
            }
            #[cfg(not(windows))]
            let mut cmd = {
                use std::os::unix::process::CommandExt;
                let mut c = Command::new("/bin/sh");
                c.args(["-c", &command]);
                // Place hook in its own process group so a 30s timeout kills grandchildren too.
                unsafe {
                    c.pre_exec(|| {
                        let _ = libc::setpgid(0, 0);
                        Ok(())
                    });
                }
                c
            };
            cmd.env_remove("https_proxy")
                .env_remove("HTTPS_PROXY")
                .env_remove("http_proxy")
                .env_remove("HTTP_PROXY")
                .env_remove("all_proxy")
                .env_remove("ALL_PROXY")
                .env("GPCLIENT_VPN_EVENT", event)
                .env("GPCLIENT_VPN_PROFILE", &profile.name)
                .env("GPCLIENT_VPN_SERVER", &profile.server)
                .env("GPCLIENT_VPN_IP", &assigned_ip)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let Ok(mut child) = cmd.spawn() else {
                backend.emit_log(
                    "WARN",
                    format!("[GPClient Open] Failed to launch {event} automation hook."),
                );
                return;
            };

            // Drain stdout & stderr concurrently (capped at 64 KB each) via bounded channels so
            // timed-out hooks whose grandchildren keep pipes open never hang the worker thread.
            fn spawn_capped_drain<R: std::io::Read + Send + 'static>(
                mut reader: R,
            ) -> mpsc::Receiver<String> {
                let (tx, rx) = mpsc::channel::<String>();
                std::thread::spawn(move || {
                    const MAX_HOOK_OUT: usize = 64 * 1024;
                    let mut collected = Vec::new();
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = reader.read(&mut buf) {
                        if n == 0 {
                            break;
                        }
                        if collected.len() < MAX_HOOK_OUT {
                            let rem = MAX_HOOK_OUT - collected.len();
                            collected.extend_from_slice(&buf[..n.min(rem)]);
                        }
                    }
                    let _ = tx.send(String::from_utf8_lossy(&collected).into_owned());
                });
                rx
            }
            let out_rx = child.stdout.take().map(spawn_capped_drain);
            let err_rx = child.stderr.take().map(spawn_capped_drain);

            let deadline = Instant::now() + Duration::from_secs(30);
            let mut timed_out = false;
            let mut exit_code = -1i32;
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => {
                        exit_code = st.code().unwrap_or(-1);
                        break;
                    }
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            #[cfg(unix)]
                            {
                                let pid = child.id() as libc::pid_t;
                                if pid > 0 {
                                    unsafe {
                                        libc::kill(-pid, libc::SIGKILL);
                                    }
                                }
                            }
                            let _ = child.kill();
                            let _ = child.wait();
                            timed_out = true;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(150));
                    }
                    Err(_) => break,
                }
            }

            let drain_wait = if timed_out {
                Duration::from_millis(250)
            } else {
                Duration::from_millis(1000)
            };
            let stdout_str = out_rx
                .and_then(|rx| rx.recv_timeout(drain_wait).ok())
                .unwrap_or_default();
            let stderr_str = err_rx
                .and_then(|rx| rx.recv_timeout(drain_wait).ok())
                .unwrap_or_default();

            if timed_out {
                backend.emit_log(
                    "WARN",
                    format!("[GPClient Open] Automation hook ({event}) timed out after 30s and was terminated."),
                );
                return;
            }

            let combined = format!("{stdout_str}{stderr_str}");
            let snippet = crate::diagnostics::scrub_sensitive_line(combined.trim());
            if snippet.is_empty() {
                backend.emit_log(
                    if exit_code == 0 { "INFO" } else { "WARN" },
                    format!("[GPClient Open] Automation hook ({event}) exited with code {exit_code}."),
                );
            } else {
                let short: String = snippet.chars().take(240).collect();
                backend.emit_log(
                    if exit_code == 0 { "INFO" } else { "WARN" },
                    format!("[GPClient Open] Automation hook ({event}, code {exit_code}): {short}"),
                );
            }
        });
    }
    fn fail_native_auth(&self, message: String) {
        let expected_gen = CURRENT_NATIVE_GEN.with(|c| c.get());
        let (snap_opt, is_cancelled) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(exp) = expected_gen
                && rt.session_generation != exp
            {
                return;
            }
            rt.native_auth_active = false;
            rt.native_sms_tx = None;
            rt.native_gw_tx = None;
            rt.native_saml_tx = None;
            rt.sms_prompt_active = false;
            rt.gateway_prompt_active = false;
            rt.cert_prompt_active = false;
            rt.pending_password.zeroize();
            rt.session_password.zeroize();
            rt.pending_cert_password.zeroize();
            if let Some((_, ref mut cookie, _, _)) = rt.active_gp_hip_ctx {
                cookie.zeroize();
            }
            rt.active_gp_hip_ctx = None;
            if let Some(wrapper_path) = rt.active_vpnc_wrapper_path.take() {
                let _ = std::fs::remove_file(wrapper_path);
            }
            rt.split_dns_nonce = None;
            rt.status.pending_saml_url = None;
            rt.status.pending_cert_server = None;
            rt.status.pending_cert_pin = None;
            let cancelled = rt.user_requested_disconnect;
            if cancelled {
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "Connection cancelled.".to_string();
                rt.status.pending_sms_prompt = None;
                rt.status.pending_gateways.clear();
                (Some(rt.status.clone()), true)
            } else {
                rt.status.state = VpnState::Error;
                rt.status.message = message.clone();
                rt.status.pending_sms_prompt = None;
                rt.status.pending_gateways.clear();
                (Some(rt.status.clone()), false)
            }
        };
        if !is_cancelled {
            self.emit_log("ERROR", format!("[GPClient Open] {message}"));
        }
        if let Some(snap) = snap_opt {
            self.emit_state(snap);
        }
    }

    fn try_auto_generate_totp(&self) -> Option<String> {
        let profile_id = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            let recently_sent = rt
                .last_auto_totp_at
                .map(|t| t.elapsed() < Duration::from_secs(25))
                .unwrap_or(false);
            if recently_sent {
                return None;
            }
            rt.original_portal_profile
                .as_ref()
                .or(rt.active_profile.as_ref())
                .map(|p| p.id.clone())?
        };
        let secret = zeroize::Zeroizing::new(self.storage.get_totp_secret(&profile_id)?);
        let code = crate::totp::generate_totp_now(&secret).ok()?;
        self.runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .last_auto_totp_at = Some(Instant::now());
        self.emit_log(
            "INFO",
            "[GPClient Open] Auto-submitting RFC 6238 TOTP code.".to_string(),
        );
        Some(code)
    }

    fn wait_for_native_sms(&self, prompt: &str) -> Option<String> {
        let expected_gen = CURRENT_NATIVE_GEN.with(|c| c.get());
        if let Some(exp) = expected_gen
            && self
                .runtime
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .session_generation
                != exp
        {
            return None;
        }
        if let Some(code) = self.try_auto_generate_totp() {
            return Some(code);
        }
        let (tx, rx) = mpsc::channel::<Option<String>>();
        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.user_requested_disconnect
                || expected_gen.is_some_and(|exp| rt.session_generation != exp)
            {
                return None;
            }
            rt.native_sms_tx = Some(tx);
            rt.sms_prompt_active = true;
            rt.sms_submitted = false;
            rt.status.state = VpnState::WaitingForSms;
            rt.status.message = "Waiting for SMS / OTP code.".to_string();
            rt.status.pending_sms_prompt = Some(prompt.to_string());
            rt.status.clone()
        };
        self.emit_log("INFO", prompt.to_string());
        self.emit_state(snap);
        rx.recv().ok().flatten()
    }

    fn wait_for_native_gateway(
        &self,
        gateways: &[GatewayOption],
        message: &str,
    ) -> Option<GatewayOption> {
        let expected_gen = CURRENT_NATIVE_GEN.with(|c| c.get());
        let (tx, rx) = mpsc::channel::<Option<String>>();
        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.user_requested_disconnect
                || expected_gen.is_some_and(|exp| rt.session_generation != exp)
            {
                return None;
            }
            rt.native_gw_tx = Some(tx);
            rt.gateway_prompt_active = true;
            rt.status.state = VpnState::WaitingForGatewaySelection;
            rt.status.message = message.to_string();
            rt.status.pending_gateways = gateways.to_vec();
            rt.status.clone()
        };
        self.emit_state(snap);
        let chosen_name = rx.recv().ok().flatten()?;
        gateways
            .iter()
            .find(|g| g.name == chosen_name)
            .cloned()
            .or_else(|| gateways.first().cloned())
    }

    fn wait_for_native_saml(
        &self,
        login_url: &str,
        expected_host: &str,
    ) -> Option<(Option<String>, String)> {
        let expected_gen = CURRENT_NATIVE_GEN.with(|c| c.get());
        let (tx, rx) = mpsc::channel::<Option<(Option<String>, String)>>();
        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.user_requested_disconnect
                || expected_gen.is_some_and(|exp| rt.session_generation != exp)
            {
                return None;
            }
            rt.native_saml_tx = Some(tx);
            if !expected_host.trim().is_empty() {
                rt.status.active_server = expected_host.trim().to_string();
            }
            rt.status.state = VpnState::WaitingForSaml;
            rt.status.message = "Waiting for corporate SSO (SAML) sign-in...".to_string();
            rt.status.pending_saml_url = Some(login_url.to_string());
            rt.status.clone()
        };
        self.emit_log("INFO", "[GPClient Open] Opening SAML / SSO sign-in window...".to_string());
        self.emit_state(snap);
        rx.recv().ok().flatten()
    }

    fn start_desktop_telemetry_loop(self: &Arc<Self>, assigned_ip: String) {
        let session_gen = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.telemetry_running {
                return;
            }
            rt.telemetry_running = true;
            rt.session_generation
        };
        let backend = Arc::clone(self);
        std::thread::spawn(move || {
            let mut baseline: Option<(u64, u64)> = None;
            let mut prev: Option<(u64, u64, Instant)> = None;
            let mut last_wall = SystemTime::now();
            let mut last_mono = Instant::now();
            let mut tick_count: u32 = 0;

            loop {
                std::thread::sleep(Duration::from_secs(2));
                let (active_server, auto_wake_enabled, proxy_active, proc_running) = {
                    let rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                    if rt.session_generation != session_gen
                        || rt.status.state != VpnState::Connected
                        || !rt.telemetry_running
                    {
                        break;
                    }
                    (
                        rt.status.active_server.clone(),
                        rt.active_settings
                            .as_ref()
                            .map(|s| s.auto_reconnect_on_wake)
                            .unwrap_or(true),
                        rt.active_settings
                            .as_ref()
                            .map(|s| !s.proxy_url.trim().is_empty())
                            .unwrap_or(false),
                        rt.process.as_ref().map(|p| p.is_running()).unwrap_or(false),
                    )
                };

                // Detect system sleep / suspend via wall-clock or monotonic jump (> 15s for a 2s sleep)
                let now_wall = SystemTime::now();
                let wall_jump = now_wall.duration_since(last_wall).unwrap_or_default();
                let mono_jump = last_mono.elapsed();
                last_wall = now_wall;
                last_mono = Instant::now();

                let woke_from_sleep =
                    wall_jump >= Duration::from_secs(15) || mono_jump >= Duration::from_secs(15);
                if woke_from_sleep {
                    let secs = wall_jump.max(mono_jump).as_secs();
                    backend.runtime.lock().unwrap_or_else(|e| e.into_inner()).last_wake_detected_at = Some(Instant::now());
                    backend.emit_log(
                        "INFO",
                        format!(
                            "[GPClient Open] System resumed from sleep (~{secs}s); verifying VPN tunnel health..."
                        ),
                    );
                    if auto_wake_enabled {
                        // Give NIC / Wi-Fi a short moment to come back up, then check gateway reachability.
                        // Never bypass a configured corporate proxy with direct TCP probes.
                        let mut reachable = proxy_active && proc_running;
                        if !proxy_active
                            && let Some((host_clean, port)) =
                                crate::models::parse_host_port(&active_server, 443)
                        {
                            for _ in 0..4 {
                                std::thread::sleep(Duration::from_secs(2));
                                if let Some(rtt) =
                                    probe_tcp_rtt(&host_clean, port, Duration::from_millis(1500))
                                {
                                    let ms = rtt.as_millis().max(1) as u32;
                                    let snap_opt = {
                                        let mut rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                                        if rt.session_generation == session_gen
                                            && rt.status.state == VpnState::Connected
                                        {
                                            rt.status.latency_ms = Some(ms);
                                            Some(rt.status.clone())
                                        } else {
                                            None
                                        }
                                    };
                                    if let Some(snap) = snap_opt {
                                        backend.emit_state(snap);
                                    }
                                    reachable = true;
                                    break;
                                }
                            }
                        }

                        // If the tunnel process died or gateway timed out across sleep (>120s), trigger clean auto-recovery
                        let should_recover = (!proc_running || (!reachable && secs >= 60)) && {
                            let rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                            rt.session_generation == session_gen
                                && rt.status.state == VpnState::Connected
                                && !rt.user_requested_disconnect
                                && rt
                                    .last_wake_reconnect_at
                                    .map(|t| t.elapsed() > Duration::from_secs(60))
                                    .unwrap_or(true)
                        };
                        if should_recover {
                            let cand = {
                                let rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                                if rt.session_generation == session_gen
                                    && rt.status.state == VpnState::Connected
                                {
                                    rt.original_portal_profile
                                        .clone()
                                        .or_else(|| rt.active_profile.clone())
                                        .map(|p| (p, rt.active_settings.clone().unwrap_or_default()))
                                } else {
                                    None
                                }
                            };
                            let rec_opt = if let Some((p, sets)) = cand {
                                // Query OS keyring outside `runtime.lock()` to prevent stalling UI/disconnects.
                                let pw_opt = backend
                                    .storage
                                    .get_password(&p.id)
                                    .or_else(|| (p.protocol == VpnProtocol::Gp).then(String::new))
                                    .map(zeroize::Zeroizing::new);
                                if let Some(pw) = pw_opt {
                                    let mut rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                                    if rt.session_generation == session_gen
                                        && rt.status.state == VpnState::Connected
                                    {
                                        rt.last_wake_reconnect_at = Some(Instant::now());
                                        Some((p, pw, sets))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                }
                            } else {
                                None
                            };
                            if let Some((prof, pw, sets)) = rec_opt {
                                backend.emit_log(
                                    "INFO",
                                    "[GPClient Open] Automatically reconnecting VPN session after sleep..."
                                        .to_string(),
                                );
                                let _ = backend.disconnect();
                                let deadline = Instant::now() + Duration::from_secs(3);
                                while Instant::now() < deadline {
                                    if matches!(
                                        backend.status().state,
                                        VpnState::Disconnected | VpnState::Error
                                    ) {
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_millis(50));
                                }
                                if let Err(err) = backend.connect(&prof, (*pw).clone(), &sets) {
                                    backend.emit_log(
                                        "WARN",
                                        format!(
                                            "[GPClient Open] Wake auto-reconnect failed: {err}"
                                        ),
                                    );
                                }
                                break;
                            }
                        }
                    }
                    last_wall = SystemTime::now();
                    last_mono = Instant::now();
                }

                // Live gateway RTT latency probe immediately (tick 0) and every ~10 seconds
                // (skipped when a corporate proxy is active so we never bypass the proxy directly)
                let mut updated_latency: Option<Option<u32>> = None;
                if !proxy_active
                    && (tick_count == 0 || tick_count.is_multiple_of(5))
                    && let Some((host_clean, port)) =
                        crate::models::parse_host_port(&active_server, 443)
                {
                    let ms = probe_tcp_rtt(&host_clean, port, Duration::from_millis(1200))
                        .map(|d| d.as_millis().max(1) as u32);
                    updated_latency = Some(ms);
                }
                tick_count = tick_count.wrapping_add(1);

                let counters = read_desktop_vpn_counters(&assigned_ip);
                if counters.is_some() || updated_latency.is_some() {
                    let (mut total_rx, mut total_tx, mut rx_bps, mut tx_bps) = (0u64, 0u64, 0u64, 0u64);
                    let has_counters = if let Some((raw_rx, raw_tx)) = counters {
                        let (base_rx, base_tx) = *baseline.get_or_insert((raw_rx, raw_tx));
                        total_rx = raw_rx.saturating_sub(base_rx);
                        total_tx = raw_tx.saturating_sub(base_tx);
                        let now = Instant::now();
                        if let Some((prx, ptx, pts)) = prev {
                            let ms = pts.elapsed().as_millis().max(1) as u64;
                            rx_bps = total_rx.saturating_sub(prx).saturating_mul(1000) / ms;
                            tx_bps = total_tx.saturating_sub(ptx).saturating_mul(1000) / ms;
                        }
                        prev = Some((total_rx, total_tx, now));
                        true
                    } else {
                        false
                    };

                    let snap_opt = {
                        let mut rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
                        if rt.session_generation == session_gen
                            && rt.status.state == VpnState::Connected
                        {
                            if has_counters {
                                rt.status.rx_bytes = total_rx;
                                rt.status.tx_bytes = total_tx;
                                rt.status.rx_bps = rx_bps;
                                rt.status.tx_bps = tx_bps;
                            }
                            if let Some(lat) = updated_latency {
                                rt.status.latency_ms = lat;
                            }
                            Some(rt.status.clone())
                        } else {
                            None
                        }
                    };
                    if let Some(snap) = snap_opt {
                        backend.emit_state(snap);
                    }
                }
            }
            let mut rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation == session_gen {
                rt.telemetry_running = false;
            }
        });
    }

    fn start_tunnel_with_cookie(
        self: &Arc<Self>,
        portal_profile: &VpnProfile,
        gateway: &GatewayOption,
        jnlp_cookie: String,
        settings: &AppSettings,
        identity: &GpClientIdentity,
    ) -> Result<(), String> {
        let jnlp_cookie = zeroize::Zeroizing::new(jnlp_cookie);
        let oc_path = resolve_verified_openconnect_path(&settings.openconnect_path)?;
        let proxy_env_val =
            proxy_env_for_openconnect(&settings.proxy_url)?.map(zeroize::Zeroizing::new);
        let extra_env: Vec<(&str, &str)> = match proxy_env_val.as_deref() {
            Some(p) => vec![("https_proxy", p.as_str())],
            None => Vec::new(),
        };

        let expected_gen = CURRENT_NATIVE_GEN.with(|c| c.get());
        {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.user_requested_disconnect
                || expected_gen.is_some_and(|exp| rt.session_generation != exp)
                || rt.process.as_ref().is_some_and(|p| p.is_running())
            {
                return Ok(());
            }
        }
        let effective_settings =
            sanitize_settings_for_elevated_csd(self.storage.config_dir(), settings);
        let staged = self.stage_custom_vpnc_script(&oc_path, portal_profile, &effective_settings)?;
        let args = match OpenConnectDesktopBackend::build_cookie_tunnel_args_with_script(
            &gateway.host,
            portal_profile,
            &effective_settings,
            identity,
            staged.script_override.as_deref(),
        ) {
            Ok(a) => a,
            Err(e) => {
                if let Some(w) = staged.wrapper_path {
                    let _ = std::fs::remove_file(w);
                }
                return Err(e);
            }
        };

        let cert_pass = if !portal_profile.client_cert_path.trim().is_empty() {
            self.storage
                .get_client_cert_password(&portal_profile.id)
                .unwrap_or_default()
        } else {
            String::new()
        };

        let (session_gen, old_wrapper, has_custom_wrapper) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.user_requested_disconnect
                || expected_gen.is_some_and(|exp| rt.session_generation != exp)
                || rt.process.as_ref().is_some_and(|p| p.is_running())
            {
                if let Some(w) = staged.wrapper_path {
                    let _ = std::fs::remove_file(w);
                }
                return Ok(());
            }
            let has_custom = staged.wrapper_path.is_some();
            let old_w = rt.active_vpnc_wrapper_path.take();
            rt.active_vpnc_wrapper_path = staged.wrapper_path;
            rt.split_dns_nonce = staged.split_dns_nonce;
            rt.used_windows_split_hostnames = staged.used_windows_split_hostnames;

            rt.native_auth_active = false;
            rt.native_sms_tx = None;
            rt.native_gw_tx = None;
            rt.line_buffer.clear();
            rt.recent_lines.clear();
            rt.active_profile = Some(build_cached_gateway_profile(portal_profile, gateway));
            rt.original_portal_profile = Some(portal_profile.clone());
            rt.active_settings = Some(settings.clone());
            rt.auto_portal_fallback_attempted = true;
            rt.using_cached_gateway = true;
            rt.saw_ssl_vpn_prelogin = false;
            rt.saw_gateway_missing = false;
            rt.saw_https_connected = false;
            rt.saw_dns_or_connect_error = false;
            rt.last_connect_error = None;
            rt.session_generation = rt.session_generation.wrapping_add(1);
            let cur_gen = rt.session_generation;
            NativeGenGuard::update(cur_gen);
            rt.pending_password.zeroize();
            rt.session_password.zeroize();
            rt.pending_cert_password.zeroize();
            rt.pending_cert_password = cert_pass;
            rt.password_sent = true;
            rt.sms_prompt_active = false;
            rt.gateway_prompt_active = false;
            rt.gateways_cache_saved = true;
            rt.active_gp_hip_ctx = Some((
                gateway.host.clone(),
                (*jnlp_cookie).clone(),
                identity.clone(),
                settings.ignore_cert_errors,
            ));
            rt.requested_hip_md5 = None;
            rt.hip_submitted = false;
            rt.status = VpnStatusSnapshot {
                state: VpnState::Connecting,
                message: format!("Establishing tunnel to {} ({})...", gateway.name, gateway.host),
                active_profile_id: Some(portal_profile.id.clone()),
                active_server: gateway.host.clone(),
                ..VpnStatusSnapshot::default()
            };
            (cur_gen, old_w, has_custom)
        };
        if let Some(old_w) = old_wrapper {
            let _ = std::fs::remove_file(old_w);
        }
        if has_custom_wrapper {
            self.emit_log(
                "INFO",
                format!(
                    "[GPClient Open] Custom profile network rules active (include: {}, exclude: {}, DNS: {}).",
                    portal_profile.custom_include_routes.len(),
                    portal_profile.custom_exclude_routes.len(),
                    portal_profile.custom_dns.len()
                ),
            );
        }

        self.emit_state(self.status());
        self.emit_log(
            "INFO",
            format!(
                "[GPClient Open] Starting tunnel: openconnect --protocol=gp --usergroup=gateway --cookie-on-stdin {}",
                gateway.host
            ),
        );

        let backend_chunk = Arc::clone(self);
        let backend_exit = Arc::clone(self);

        #[cfg(windows)]
        let spawn_res = ConPtyProcess::spawn_with_env(
            &oc_path,
            &args,
            &extra_env,
            move |chunk| backend_chunk.handle_chunk(session_gen, chunk),
            move |code| backend_exit.handle_exit(session_gen, code),
        );

        #[cfg(not(windows))]
        let spawn_res = UnixPtyProcess::spawn_with_env(
            &oc_path,
            &args,
            &extra_env,
            move |chunk| backend_chunk.handle_chunk(session_gen, chunk),
            move |code| backend_exit.handle_exit(session_gen, code),
        );

        let proc = match spawn_res {
            Ok(p) => p,
            Err(err) => {
                self.fail_native_auth(err.clone());
                return Err(err);
            }
        };

        self.runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .process = Some(Arc::clone(&proc));

        // Feed the gateway JNLP session cookie to openconnect's --cookie-on-stdin, waiting
        // gracefully if an interactive certificate approval or PKCS#12 passphrase prompt is active.
        let cookie_backend = Arc::clone(self);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            let deadline = Instant::now() + Duration::from_secs(60);
            let mut ready = false;
            while Instant::now() < deadline {
                let (same_gen, wait_prompt, disconnected) = {
                    let rt = cookie_backend
                        .runtime
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    (
                        rt.session_generation == session_gen,
                        rt.cert_prompt_active
                            || rt.status.state == VpnState::WaitingForCertApproval,
                        rt.user_requested_disconnect,
                    )
                };
                if !same_gen || disconnected || !proc.is_running() {
                    return;
                }
                if !wait_prompt {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(120));
            }
            if !ready {
                return;
            }
            let _ = proc.send_line(&jnlp_cookie);
        });

        Ok(())
    }

    fn run_native_gp_direct_saml_flow(
        self: &Arc<Self>,
        auth_gen: u64,
        profile: VpnProfile,
        settings: AppSettings,
    ) {
        let _gen_guard = NativeGenGuard::enter(auth_gen);
        let username = profile.username.trim().to_string();
        let identity = GpClientIdentity::from_settings(&settings);
        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let skip_local_dns = !settings.proxy_url.trim().is_empty();
        let client = match gp_auth::build_http_client_pinned_with_proxy(
            &identity,
            settings.ignore_cert_errors,
            pin_opt,
            Some(settings.proxy_url.as_str()),
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_native_auth(e);
                return;
            }
        };
        let sel_type = if settings.gateway_selection == "manual" {
            "manual"
        } else {
            "auto"
        };
        let gw = GatewayOption {
            name: profile.name.clone(),
            host: profile.server.trim().to_string(),
            priority: Some(1),
        };
        match gp_auth::prelogin(&client, &gw.host, true, &identity) {
            Ok(GpHttpOutcome::SamlRequired(saml)) => {
                let Some(url) = saml.login_url else {
                    self.fail_native_auth("Failed to parse gateway SAML redirect URL.".to_string());
                    return;
                };
                let Some((saml_user, prelogin_cookie)) =
                    self.wait_for_native_saml(&url, &gw.host)
                else {
                    self.fail_native_auth("SAML sign-in cancelled.".to_string());
                    return;
                };
                let prelogin_cookie = zeroize::Zeroizing::new(prelogin_cookie);
                let eff_user = saml_user.unwrap_or_else(|| username.clone());
                match gp_auth::gateway_login(
                    &client,
                    &gw,
                    &eff_user,
                    GatewayLoginAuth::PreloginCookie {
                        cookie: &prelogin_cookie,
                    },
                    sel_type,
                    None,
                    &identity,
                    skip_local_dns,
                ) {
                    Ok(GpHttpOutcome::Ready(jnlp_cookie)) => {
                        if let Err(err) =
                            self.start_tunnel_with_cookie(&profile, &gw, jnlp_cookie, &settings, &identity)
                        {
                            self.fail_native_auth(err);
                        }
                    }
                    Ok(_) => {
                        self.fail_native_auth("SAML gateway authentication did not complete.".to_string());
                    }
                    Err(e) => self.fail_native_auth(e),
                }
            }
            Ok(GpHttpOutcome::Ready(_)) | Ok(GpHttpOutcome::MfaChallenge { .. }) => {
                self.fail_native_auth(
                    "No saved password for this profile. Please enter your password.".to_string(),
                );
            }
            Ok(GpHttpOutcome::FallbackToOpenConnect(reason)) => {
                self.fail_native_auth(format!(
                    "{reason} Enter a password or enable Portal mode to continue."
                ));
            }
            Err(e) => self.fail_native_auth(e),
        }
    }

    fn run_native_gp_portal_flow(
        self: &Arc<Self>,
        auth_gen: u64,
        portal_profile: VpnProfile,
        password: String,
        settings: AppSettings,
        force_portal_discovery: bool,
    ) {
        let _gen_guard = NativeGenGuard::enter(auth_gen);
        let password = zeroize::Zeroizing::new(password);
        let username = portal_profile.username.trim().to_string();
        let skip_local_dns = !settings.proxy_url.trim().is_empty();

        let mut identity = GpClientIdentity::from_settings(&settings);
        let portal_pin_opt = {
            let p = portal_profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let client = match gp_auth::build_http_client_pinned_with_proxy(
            &identity,
            settings.ignore_cert_errors,
            portal_pin_opt,
            Some(settings.proxy_url.as_str()),
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_native_auth(e);
                return;
            }
        };

        let sel_type = if settings.gateway_selection == "manual" {
            "manual"
        } else {
            "auto"
        };

        // Helper closure: complete gateway login with password + optional MFA challenge
        let run_gateway_password_login = |http_client: &reqwest::blocking::Client,
                                          gw: &GatewayOption,
                                          gw_identity: &GpClientIdentity,
                                          connect_method: Option<&str>|
         -> Option<Result<String, String>> {
            if username.is_empty() {
                return Some(Err("Please enter a valid username.".to_string()));
            }
            if password.is_empty() {
                return Some(Err(
                    "No saved password for this profile. Please enter your password.".to_string(),
                ));
            }
            match gp_auth::gateway_login(
                http_client,
                gw,
                &username,
                GatewayLoginAuth::Password {
                    secret: &password,
                    input_str: "",
                },
                sel_type,
                connect_method,
                gw_identity,
                skip_local_dns,
            ) {
                Ok(GpHttpOutcome::Ready(cookie)) => Some(Ok(cookie)),
                Ok(GpHttpOutcome::MfaChallenge { message, input_str }) => {
                    let otp = zeroize::Zeroizing::new(self.wait_for_native_sms(&message)?);
                    match gp_auth::gateway_login(
                        http_client,
                        gw,
                        &username,
                        GatewayLoginAuth::Password {
                            secret: &otp,
                            input_str: &input_str,
                        },
                        sel_type,
                        connect_method,
                        gw_identity,
                        skip_local_dns,
                    ) {
                        Ok(GpHttpOutcome::Ready(cookie)) => Some(Ok(cookie)),
                        Ok(GpHttpOutcome::MfaChallenge { .. }) => {
                            Some(Err("Additional verification required; please try again.".to_string()))
                        }
                        Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => Some(Err(r)),
                        Ok(GpHttpOutcome::SamlRequired(_)) => {
                            Some(Err("Gateway requested additional SAML authentication.".to_string()))
                        }
                        Err(e) => Some(Err(e)),
                    }
                }
                Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => Some(Err(r)),
                Ok(GpHttpOutcome::SamlRequired(_)) => {
                    Some(Err("Gateway requires SAML authentication.".to_string()))
                }
                Err(e) => Some(Err(e)),
            }
        };

        // Phase A: If cached gateways exist (and not forcing fresh Portal discovery),
        // connect straight to a cached gateway (0 SMS if saved override cookie is still valid, otherwise 1 SMS).
        let cached = if force_portal_discovery {
            Vec::new()
        } else {
            usable_cached_gateways(&portal_profile)
        };

        if !cached.is_empty() {
            let chosen = if settings.gateway_selection == "manual" && cached.len() > 1 {
                self.emit_log(
                    "INFO",
                    format!(
                        "[GPClient Open] {} cached gateways ready; waiting for selection.",
                        cached.len()
                    ),
                );
                match self.wait_for_native_gateway(
                    &cached,
                    "Select a cached GlobalProtect gateway.",
                ) {
                    Some(g) => g,
                    None => {
                        self.fail_native_auth("Connection cancelled.".to_string());
                        return;
                    }
                }
            } else if cached.len() == 1 {
                cached[0].clone()
            } else {
                pick_fastest_gateway(&cached, !settings.proxy_url.trim().is_empty())
            };

            {
                let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.session_generation != auth_gen || rt.user_requested_disconnect {
                    return;
                }
            }

            self.emit_log(
                "INFO",
                format!(
                    "[GPClient Open] Using cached gateway: {} ({})",
                    chosen.name, chosen.host
                ),
            );

            let same_host = extract_bare_host(&chosen.host)
                .eq_ignore_ascii_case(&extract_bare_host(&portal_profile.server));
            let cached_gw_pin = if same_host {
                portal_pin_opt
            } else {
                if portal_pin_opt.is_some() && settings.ignore_cert_errors {
                    self.fail_native_auth(
                        "Gateway host differs from pinned portal host while Ignore Certificate Errors is enabled; refusing unpinned downgrade."
                            .to_string(),
                    );
                    return;
                }
                None
            };
            let cached_gw_client = match gp_auth::build_http_client_pinned_with_proxy(
                &identity,
                settings.ignore_cert_errors,
                cached_gw_pin,
                Some(settings.proxy_url.as_str()),
            ) {
                Ok(c) => c,
                Err(e) => {
                    self.fail_native_auth(e);
                    return;
                }
            };

            match gp_auth::prelogin(&cached_gw_client, &chosen.host, true, &identity) {
                Ok(GpHttpOutcome::Ready(_)) => {
                    // Try cached portal override cookie first (0 SMS while valid!)
                    if settings.remember_session_cookies
                        && let Some(saved_cookie) = self.storage.get_portal_cookie(&portal_profile.id).map(zeroize::Zeroizing::new) {
                            match gp_auth::gateway_login(
                                &cached_gw_client,
                                &chosen,
                                &username,
                                GatewayLoginAuth::PortalCookie {
                                    user_auth_cookie: &saved_cookie,
                                    prelogon_cookie: None,
                                },
                                sel_type,
                                None,
                                &identity,
                                skip_local_dns,
                            ) {
                                Ok(GpHttpOutcome::Ready(jnlp_cookie)) => {
                                    self.emit_log(
                                        "INFO",
                                        "[GPClient Open] Gateway authenticated with saved session cookie (no OTP needed).".to_string(),
                                    );
                                    if let Err(err) = self.start_tunnel_with_cookie(
                                        &portal_profile,
                                        &chosen,
                                        jnlp_cookie,
                                        &settings,
                                        &identity,
                                    ) {
                                        self.fail_native_auth(err);
                                    }
                                    return;
                                }
                                _ => {
                                    let _ = self.storage.delete_portal_cookie(&portal_profile.id);
                                }
                            }
                        }

                    // Otherwise authenticate directly on the cached gateway (1 SMS!)
                    match run_gateway_password_login(&cached_gw_client, &chosen, &identity, None) {
                        None => {
                            self.fail_native_auth("Connection cancelled.".to_string());
                            return;
                        }
                        Some(Ok(jnlp_cookie)) => {
                            self.emit_gateways_cached(
                                portal_profile.id.clone(),
                                portal_profile.cached_gateways.clone(),
                                Some(chosen.name.clone()),
                            );
                            if let Err(err) = self.start_tunnel_with_cookie(
                                &portal_profile,
                                &chosen,
                                jnlp_cookie,
                                &settings,
                                &identity,
                            ) {
                                self.fail_native_auth(err);
                            }
                            return;
                        }
                        Some(Err(err)) => {
                            self.fail_native_auth(err);
                            return;
                        }
                    }
                }
                Ok(GpHttpOutcome::FallbackToOpenConnect(reason)) => {
                    self.emit_log("INFO", format!("[GPClient Open] {reason}"));
                    let direct_profile = build_cached_gateway_profile(&portal_profile, &chosen);
                    if let Err(err) = self.start_process_internal(
                        &direct_profile,
                        (*password).clone(),
                        &settings,
                        false,
                        true,
                        Some(portal_profile),
                        Some(chosen.name),
                        Some(auth_gen),
                    ) {
                        self.fail_native_auth(err);
                    }
                    return;
                }
                Ok(GpHttpOutcome::SamlRequired(saml)) => {
                    if let Some(url) = saml.login_url
                        && let Some((saml_user, prelogin_cookie)) =
                            self.wait_for_native_saml(&url, &chosen.host)
                    {
                        let prelogin_cookie = zeroize::Zeroizing::new(prelogin_cookie);
                        let eff_user = saml_user.unwrap_or_else(|| username.clone());
                        match gp_auth::gateway_login(
                            &cached_gw_client,
                            &chosen,
                            &eff_user,
                            GatewayLoginAuth::PreloginCookie { cookie: &prelogin_cookie },
                            sel_type,
                            None,
                            &identity,
                            skip_local_dns,
                        ) {
                            Ok(GpHttpOutcome::Ready(jnlp_cookie)) => {
                                if let Err(err) = self.start_tunnel_with_cookie(
                                    &portal_profile,
                                    &chosen,
                                    jnlp_cookie,
                                    &settings,
                                    &identity,
                                ) {
                                    self.fail_native_auth(err);
                                }
                                return;
                            }
                            Ok(_) => {
                                self.fail_native_auth(
                                    "SAML gateway authentication did not complete.".to_string(),
                                );
                                return;
                            }
                            Err(err) => {
                                self.fail_native_auth(err);
                                return;
                            }
                        }
                    }
                    self.fail_native_auth("SAML gateway sign-in cancelled.".to_string());
                    return;
                }
                Ok(GpHttpOutcome::MfaChallenge { .. }) => {}
                Err(err) => {
                    self.emit_log(
                        "WARN",
                        format!(
                            "[GPClient Open] Cached gateway unreachable ({err}); querying Portal..."
                        ),
                    );
                    self.emit_gateways_cached(portal_profile.id.clone(), Vec::new(), None);
                    // Fall through to Phase B (fresh Portal discovery)
                }
            }
        }

        // Phase B: Fresh Portal Discovery + Official PAN GlobalProtect Override Cookie Handoff
        // Sends official User-Agent, persistent host-id, clientgpversion, and portal-userauthcookie=empty
        // so PAN-OS issues a portal-userauthcookie and gateway login succeeds with 1 SMS even on first login.
        self.emit_log(
            "INFO",
            format!(
                "[GPClient Open] Connecting to GlobalProtect Portal: {}",
                portal_profile.server
            ),
        );

        let (region, saml_cookie_opt) = match gp_auth::prelogin(&client, &portal_profile.server, false, &identity) {
            Ok(GpHttpOutcome::Ready(r)) => (r, None),
            Ok(GpHttpOutcome::SamlRequired(saml)) => {
                if let Some(url) = saml.login_url {
                    let Some((saml_user, prelogin_cookie)) =
                        self.wait_for_native_saml(&url, &portal_profile.server)
                    else {
                        self.fail_native_auth("SAML sign-in cancelled.".to_string());
                        return;
                    };
                    (saml.region, Some((saml_user, zeroize::Zeroizing::new(prelogin_cookie))))
                } else {
                    self.emit_log("INFO", "[GPClient Open] Handing off SAML POST flow to OpenConnect.".to_string());
                    if let Err(err) = self.start_process_internal(
                        &portal_profile,
                        (*password).clone(),
                        &settings,
                        force_portal_discovery,
                        false,
                        None,
                        None,
                        Some(auth_gen),
                    ) {
                        self.fail_native_auth(err);
                    }
                    return;
                }
            }
            Ok(GpHttpOutcome::FallbackToOpenConnect(reason)) => {
                self.emit_log("INFO", format!("[GPClient Open] {reason}"));
                if let Err(err) = self.start_process_internal(
                    &portal_profile,
                    (*password).clone(),
                    &settings,
                    force_portal_discovery,
                    false,
                    None,
                    None,
                    Some(auth_gen),
                ) {
                    self.fail_native_auth(err);
                }
                return;
            }
            Ok(GpHttpOutcome::MfaChallenge { .. }) => ("Any".to_string(), None),
            Err(err) => {
                self.fail_native_auth(err);
                return;
            }
        };

        {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation != auth_gen || rt.user_requested_disconnect {
                return;
            }
        }

        let mut effective_user = username.clone();
        let policy_res = if let Some((saml_user, prelogin_cookie)) = saml_cookie_opt {
            if let Some(u) = saml_user.filter(|s| !s.trim().is_empty()) {
                effective_user = u;
            }
            gp_auth::portal_getconfig_with_prelogin_cookie(
                &client,
                &portal_profile.server,
                &effective_user,
                &prelogin_cookie,
                &region,
                &identity,
            )
        } else {
            if username.is_empty() {
                self.fail_native_auth("Please enter a valid username.".to_string());
                return;
            }
            if password.is_empty() {
                self.fail_native_auth(
                    "No saved password for this profile. Please enter your password.".to_string(),
                );
                return;
            }
            gp_auth::portal_getconfig(
                &client,
                &portal_profile.server,
                &username,
                &password,
                "",
                &region,
                &identity,
            )
        };

        let policy = match policy_res {
            Ok(GpHttpOutcome::Ready(p)) => p,
            Ok(GpHttpOutcome::MfaChallenge { message, input_str }) => {
                let Some(otp) = self.wait_for_native_sms(&message).map(zeroize::Zeroizing::new) else {
                    self.fail_native_auth("Connection cancelled.".to_string());
                    return;
                };
                match gp_auth::portal_getconfig(
                    &client,
                    &portal_profile.server,
                    &effective_user,
                    &otp,
                    &input_str,
                    &region,
                    &identity,
                ) {
                    Ok(GpHttpOutcome::Ready(p)) => p,
                    Ok(GpHttpOutcome::MfaChallenge { .. }) | Ok(GpHttpOutcome::SamlRequired(_)) => {
                        self.fail_native_auth("Portal requested a second verification; please retry.".to_string());
                        return;
                    }
                    Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => {
                        self.emit_log("INFO", format!("[GPClient Open] {r}"));
                        if let Err(err) = self.start_process_internal(
                            &portal_profile,
                            (*password).clone(),
                            &settings,
                            true,
                            false,
                            None,
                            None,
                            Some(auth_gen),
                        ) {
                            self.fail_native_auth(err);
                        }
                        return;
                    }
                    Err(e) => {
                        self.fail_native_auth(e);
                        return;
                    }
                }
            }
            Ok(GpHttpOutcome::SamlRequired(_)) => {
                self.fail_native_auth("Portal requested additional SAML authentication.".to_string());
                return;
            }
            Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => {
                self.emit_log("INFO", format!("[GPClient Open] {r}"));
                if let Err(err) = self.start_process_internal(
                    &portal_profile,
                    (*password).clone(),
                    &settings,
                    true,
                    false,
                    None,
                    None,
                    Some(auth_gen),
                ) {
                    self.fail_native_auth(err);
                }
                return;
            }
            Err(e) => {
                self.fail_native_auth(e);
                return;
            }
        };

        if let Some(ver) = policy.portal_version.as_deref() {
            identity = identity.with_version(ver);
        }

        let has_override_cookie =
            policy.user_auth_cookie.is_some() || policy.prelogon_user_auth_cookie.is_some();
        self.emit_log(
            "INFO",
            format!(
                "[GPClient Open] Portal config received (version: {}, {} gateways, override cookie: {}).",
                policy.portal_version.as_deref().unwrap_or(&identity.client_version),
                policy.gateways.len(),
                if has_override_cookie { "present" } else { "none" }
            ),
        );

        {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation != auth_gen || rt.user_requested_disconnect {
                return;
            }
        }

        if settings.remember_session_cookies
            && let Some(cookie_val) = policy.user_auth_cookie.as_deref() {
                let _ = self.storage.set_portal_cookie(&portal_profile.id, cookie_val);
            }

        let chosen = if settings.gateway_selection == "manual" && policy.gateways.len() > 1 {
            match self.wait_for_native_gateway(
                &policy.gateways,
                "Select a GlobalProtect gateway to connect.",
            ) {
                Some(g) => g,
                None => {
                    self.fail_native_auth("Connection cancelled.".to_string());
                    return;
                }
            }
        } else {
            let best = pick_fastest_gateway(&policy.gateways, !settings.proxy_url.trim().is_empty());
            self.emit_log(
                "INFO",
                format!(
                    "[GPClient Open] Auto-selected gateway: {} ({})",
                    best.name, best.host
                ),
            );
            best
        };

        let same_host = extract_bare_host(&chosen.host)
            .eq_ignore_ascii_case(&extract_bare_host(&portal_profile.server));
        let gw_pin_opt = if same_host {
            portal_pin_opt
        } else {
            if portal_pin_opt.is_some() && settings.ignore_cert_errors {
                self.fail_native_auth(
                    "Gateway host differs from pinned portal host while Ignore Certificate Errors is enabled; refusing unpinned downgrade."
                        .to_string(),
                );
                return;
            }
            None
        };
        let gw_client = match gp_auth::build_http_client_pinned_with_proxy(
            &identity,
            settings.ignore_cert_errors,
            gw_pin_opt,
            Some(settings.proxy_url.as_str()),
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_native_auth(e);
                return;
            }
        };

        {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_generation != auth_gen || rt.user_requested_disconnect {
                return;
            }
        }

        // Persist discovered gateways right away so future connections always skip Portal
        self.emit_gateways_cached(
            portal_profile.id.clone(),
            policy.gateways.clone(),
            Some(chosen.name.clone()),
        );

        // Gateway prelogin (propagate TLS/network errors and handle gateway-side SAML cleanly)
        let mut gw_saml_required: Option<gp_auth::SamlChallenge> = None;
        match gp_auth::prelogin(&gw_client, &chosen.host, true, &identity) {
            Ok(GpHttpOutcome::Ready(_)) | Ok(GpHttpOutcome::MfaChallenge { .. }) => {}
            Ok(GpHttpOutcome::SamlRequired(saml)) => {
                gw_saml_required = Some(saml);
            }
            Ok(GpHttpOutcome::FallbackToOpenConnect(reason)) => {
                self.emit_log("INFO", format!("[GPClient Open] {reason}"));
                let direct = build_cached_gateway_profile(&portal_profile, &chosen);
                if let Err(err) = self.start_process_internal(
                    &direct,
                    (*password).clone(),
                    &settings,
                    true,
                    true,
                    Some(portal_profile),
                    Some(chosen.name),
                    Some(auth_gen),
                ) {
                    self.fail_native_auth(err);
                }
                return;
            }
            Err(err) => {
                self.fail_native_auth(err);
                return;
            }
        }

        // Gateway login attempt 1: Portal Override Cookie -> ZERO 2nd SMS on first login!
        if has_override_cookie {
            self.emit_log(
                "INFO",
                format!(
                    "[GPClient Open] Authenticating gateway {} ({}) using portal override cookie...",
                    chosen.name, chosen.host
                ),
            );
            match gp_auth::gateway_login(
                &gw_client,
                &chosen,
                &effective_user,
                GatewayLoginAuth::PortalCookie {
                    user_auth_cookie: policy.user_auth_cookie.as_deref().unwrap_or(""),
                    prelogon_cookie: policy.prelogon_user_auth_cookie.as_deref(),
                },
                sel_type,
                policy.connect_method.as_deref(),
                &identity,
                skip_local_dns,
            ) {
                Ok(GpHttpOutcome::Ready(jnlp_cookie)) => {
                    self.emit_log(
                        "INFO",
                        "[GPClient Open] Gateway authenticated via portal override cookie (single OTP)!".to_string(),
                    );
                    if let Err(err) = self.start_tunnel_with_cookie(
                        &portal_profile,
                        &chosen,
                        jnlp_cookie,
                        &settings,
                        &identity,
                    ) {
                        self.fail_native_auth(err);
                    }
                    return;
                }
                Ok(GpHttpOutcome::MfaChallenge { .. }) => {
                    self.emit_log(
                        "WARN",
                        "[GPClient Open] Gateway requested additional auth despite override cookie; falling back to standard gateway login.".to_string(),
                    );
                }
                Ok(GpHttpOutcome::FallbackToOpenConnect(_))
                | Ok(GpHttpOutcome::SamlRequired(_))
                | Err(_) => {
                    self.emit_log(
                        "WARN",
                        "[GPClient Open] Portal override cookie not accepted by gateway; falling back to standard gateway login.".to_string(),
                    );
                }
            }
        } else {
            self.emit_log(
                "INFO",
                "[GPClient Open] Server did not issue a portal override cookie; continuing with gateway login (future connects will use cached gateway).".to_string(),
            );
        }

        // Gateway login attempt 1b: If gateway requires separate SAML and override cookie wasn't accepted
        if let Some(saml) = gw_saml_required {
            if let Some(url) = saml.login_url
                && let Some((saml_user, prelogin_cookie)) =
                    self.wait_for_native_saml(&url, &chosen.host)
            {
                let prelogin_cookie = zeroize::Zeroizing::new(prelogin_cookie);
                let eff_user = saml_user.unwrap_or_else(|| effective_user.clone());
                match gp_auth::gateway_login(
                    &gw_client,
                    &chosen,
                    &eff_user,
                    GatewayLoginAuth::PreloginCookie {
                        cookie: &prelogin_cookie,
                    },
                    sel_type,
                    policy.connect_method.as_deref(),
                    &identity,
                    skip_local_dns,
                ) {
                    Ok(GpHttpOutcome::Ready(jnlp_cookie)) => {
                        if let Err(err) = self.start_tunnel_with_cookie(
                            &portal_profile,
                            &chosen,
                            jnlp_cookie,
                            &settings,
                            &identity,
                        ) {
                            self.fail_native_auth(err);
                        }
                        return;
                    }
                    Ok(_) => {
                        self.fail_native_auth("Gateway SAML authentication did not complete.".to_string());
                        return;
                    }
                    Err(err) => {
                        self.fail_native_auth(err);
                        return;
                    }
                }
            }
            self.fail_native_auth("Gateway SAML sign-in cancelled.".to_string());
            return;
        }

        // Gateway login attempt 2 (only if firewall did not issue / accept override cookie)
        match run_gateway_password_login(&gw_client, &chosen, &identity, policy.connect_method.as_deref()) {
            None => {
                self.fail_native_auth("Connection cancelled.".to_string());
            }
            Some(Ok(jnlp_cookie)) => {
                if let Err(err) = self.start_tunnel_with_cookie(
                    &portal_profile,
                    &chosen,
                    jnlp_cookie,
                    &settings,
                    &identity,
                ) {
                    self.fail_native_auth(err);
                }
            }
            Some(Err(err)) => {
                self.fail_native_auth(err);
            }
        }
    }
}

impl VpnBackend for Arc<OpenConnectDesktopBackend> {
    fn backend_kind(&self) -> &'static str {
        #[cfg(windows)]
        {
            "windows-openconnect-conpty"
        }
        #[cfg(target_os = "macos")]
        {
            "macos-openconnect-pty"
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            "linux-openconnect-pty"
        }
    }

    fn status(&self) -> VpnStatusSnapshot {
        self.runtime.lock().unwrap_or_else(|e| e.into_inner()).status.clone()
    }

    fn connect(
        &self,
        profile: &VpnProfile,
        password: String,
        settings: &AppSettings,
    ) -> Result<(), String> {
        let password = zeroize::Zeroizing::new(password);
        if password.is_empty() && profile.protocol != VpnProtocol::Gp {
            return Err("A password is required to connect.".to_string());
        }

        // For GlobalProtect Portal profiles (and passwordless Direct Gateway SAML profiles),
        // use native official-protocol Portal/Gateway auth (PAN GlobalProtect User-Agent +
        // persistent host-id + SAML WebView + portal-userauthcookie handoff + gateway cache).
        if profile.protocol == VpnProtocol::Gp
            && (!profile.use_direct_gateway || password.is_empty())
        {
            let (auth_gen, snap) = {
                let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                if rt.native_auth_active
                    || rt.status.state == VpnState::Disconnecting
                    || rt.process.as_ref().map(|p| p.is_running()).unwrap_or(false)
                {
                    return Err("A VPN connection is already active.".to_string());
                }
                rt.native_auth_active = true;
                rt.session_generation = rt.session_generation.wrapping_add(1);
                let cur_gen = rt.session_generation;
                rt.process = None;
                rt.telemetry_running = false;
                rt.native_sms_tx = None;
                rt.native_gw_tx = None;
                rt.native_saml_tx = None;
                rt.last_auto_totp_at = None;
                rt.user_requested_disconnect = false;
                rt.pre_launch_cached_gateways.clear();
                rt.original_portal_profile = Some(profile.clone());
                rt.active_profile = Some(profile.clone());
                rt.active_settings = Some(settings.clone());
                rt.status = VpnStatusSnapshot {
                    state: VpnState::Connecting,
                    message: format!("Connecting to {}...", profile.server),
                    active_profile_id: Some(profile.id.clone()),
                    active_server: profile.server.clone(),
                    ..VpnStatusSnapshot::default()
                };
                (cur_gen, rt.status.clone())
            };
            self.emit_state(snap);

            let backend = Arc::clone(self);
            let portal_profile = profile.clone();
            let settings_clone = settings.clone();
            let pw_owned = (*password).clone();
            if portal_profile.use_direct_gateway {
                std::thread::spawn(move || {
                    backend.run_native_gp_direct_saml_flow(auth_gen, portal_profile, settings_clone);
                });
            } else {
                std::thread::spawn(move || {
                    backend.run_native_gp_portal_flow(
                        auth_gen,
                        portal_profile,
                        pw_owned,
                        settings_clone,
                        false,
                    );
                });
            }
            return Ok(());
        }

        self.start_process_internal(
            profile,
            (*password).clone(),
            settings,
            false,
            false,
            None,
            None,
            None,
        )
    }

    fn submit_sms(&self, code: &str) -> Result<(), String> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err("SMS / OTP code cannot be empty.".to_string());
        }
        if trimmed.chars().any(char::is_control) {
            return Err("SMS / OTP code contains invalid control characters.".to_string());
        }

        let (native_tx, proc_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.status.state != VpnState::WaitingForSms {
                return Err("No pending SMS / OTP challenge.".to_string());
            }
            rt.sms_prompt_active = false;
            rt.sms_submitted = true;
            rt.sms_submitted_at = Some(Instant::now());
            rt.status.state = VpnState::VerifyingSms;
            rt.status.message = "Verifying code...".to_string();
            rt.status.pending_sms_prompt = None;
            (rt.native_sms_tx.take(), rt.process.clone(), rt.status.clone())
        };

        self.emit_log("INFO", "[GPClient Open] SMS / OTP code submitted.".to_string());
        self.emit_state(snap);

        if let Some(tx) = native_tx {
            let _ = tx.send(Some(trimmed.to_string()));
            return Ok(());
        }
        if let Some(proc) = proc_opt {
            proc.send_line(trimmed)?;
        }
        Ok(())
    }

    fn submit_saml(&self, prelogin_cookie: &str, username: Option<&str>) -> Result<(), String> {
        let trimmed = prelogin_cookie.trim();
        if trimmed.is_empty() {
            return Err("SAML session cookie cannot be empty.".to_string());
        }
        let (tx_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.status.state != VpnState::WaitingForSaml || rt.native_saml_tx.is_none() {
                return Err("No pending SAML / SSO login challenge.".to_string());
            }
            rt.status.state = VpnState::Connecting;
            rt.status.message = "Verifying SAML session...".to_string();
            rt.status.pending_saml_url = None;
            (rt.native_saml_tx.take(), rt.status.clone())
        };
        self.emit_log("INFO", "[GPClient Open] SAML session cookie received.".to_string());
        self.emit_state(snap);
        if let Some(tx) = tx_opt {
            let _ = tx.send(Some((username.map(|s| s.to_string()), trimmed.to_string())));
        }
        Ok(())
    }

    fn cancel_saml(&self) {
        let (tx_opt, snap_opt) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = rt.native_saml_tx.take() {
                rt.native_auth_active = false;
                rt.user_requested_disconnect = true;
                rt.status.state = VpnState::Disconnected;
                rt.status.pending_saml_url = None;
                rt.status.message = "SAML / SSO login was cancelled.".to_string();
                (Some(tx), Some(rt.status.clone()))
            } else {
                (None, None)
            }
        };
        if let Some(tx) = tx_opt {
            let _ = tx.send(None);
        }
        if let Some(snap) = snap_opt {
            self.emit_log("INFO", "[GPClient Open] SAML / SSO login cancelled by user.".to_string());
            self.emit_state(snap);
        }
    }

    fn select_gateway(&self, gateway_name: &str) -> Result<(), String> {
        let trimmed = gateway_name.trim();
        if trimmed.is_empty() {
            return Err("Gateway name cannot be empty.".to_string());
        }
        if trimmed.chars().any(char::is_control) {
            return Err("Gateway name contains invalid control characters.".to_string());
        }

        // Case 0: Native GlobalProtect manual gateway selection channel
        let native_gw = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = rt.native_gw_tx.take() {
                rt.gateway_prompt_active = false;
                rt.selected_gateway_name = Some(trimmed.to_string());
                rt.status.state = VpnState::Connecting;
                rt.status.message = format!("Connecting to gateway {trimmed}...");
                rt.status.pending_gateways.clear();
                Some((tx, rt.status.clone()))
            } else {
                None
            }
        };

        if let Some((tx, snap)) = native_gw {
            self.emit_log("INFO", format!("[GPClient Open] Selected gateway: {trimmed}"));
            self.emit_state(snap);
            let _ = tx.send(Some(trimmed.to_string()));
            return Ok(());
        }

        // Case 1: Pre-launch manual selection from cached gateways (legacy fallback)
        let pre_launch = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if !rt.pre_launch_cached_gateways.is_empty() && rt.process.is_none() {
                let chosen = rt
                    .pre_launch_cached_gateways
                    .iter()
                    .find(|g| g.name == trimmed)
                    .cloned()
                    .or_else(|| rt.pre_launch_cached_gateways.first().cloned());
                let portal = rt.original_portal_profile.clone();
                let settings = rt.active_settings.clone().unwrap_or_default();
                let pw = rt.session_password.clone();
                rt.pre_launch_cached_gateways.clear();
                rt.gateway_prompt_active = false;
                rt.status.pending_gateways.clear();
                chosen.zip(portal).map(|(gw, p)| (gw, p, pw, settings))
            } else {
                None
            }
        };

        if let Some((chosen, portal_profile, pw, settings)) = pre_launch {
            let pw = zeroize::Zeroizing::new(pw);
            let direct_profile = build_cached_gateway_profile(&portal_profile, &chosen);
            self.emit_log(
                "INFO",
                format!(
                    "[GPClient Open] Selected cached gateway: {} ({})",
                    chosen.name, chosen.host
                ),
            );
            return self.start_process_internal(
                &direct_profile,
                (*pw).clone(),
                &settings,
                false,
                true,
                Some(portal_profile),
                Some(chosen.name),
                None,
            );
        }

        // Case 2: Mid-session Portal gateway prompt (interactive OpenConnect fallback)
        let (proc_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if !rt.gateway_prompt_active {
                return Ok(());
            }
            rt.gateway_prompt_active = false;
            rt.gateway_selected = true;
            rt.gateway_selected_at = Some(Instant::now());
            rt.selected_gateway_name = Some(trimmed.to_string());
            if !rt.session_password.is_empty() {
                rt.pending_password = rt.session_password.clone();
            }
            rt.sms_submitted = false;
            rt.sms_prompt_active = false;

            rt.status.state = VpnState::Connecting;
            rt.status.message = format!("Connecting to gateway {trimmed}...");
            rt.status.pending_gateways.clear();
            (rt.process.clone(), rt.status.clone())
        };

        self.emit_log("INFO", format!("[GPClient Open] Sent selected gateway: {trimmed}"));
        self.emit_state(snap);

        if let Some(proc) = proc_opt {
            proc.send_line(trimmed)?;
        }
        Ok(())
    }

    fn respond_cert(&self, accept: bool) -> Result<(), String> {
        let (proc_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if !rt.cert_prompt_active {
                return Ok(());
            }
            rt.cert_prompt_active = false;
            rt.status.pending_cert_server = None;
            rt.status.pending_cert_pin = None;
            if accept {
                rt.status.state = VpnState::Connecting;
                rt.status.message = "Certificate approved; signing in...".to_string();
            } else {
                rt.user_requested_disconnect = true;
                rt.status.state = VpnState::Disconnecting;
                rt.status.message = "Certificate rejected; cancelling...".to_string();
            }
            (rt.process.clone(), rt.status.clone())
        };

        self.emit_state(snap);
        if let Some(proc) = proc_opt {
            proc.send_line(if accept { "yes" } else { "no" })?;
        }
        Ok(())
    }

    fn disconnect(&self) -> Result<(), String> {
        let (sms_tx, gw_tx, saml_tx, proc_opt, disconnect_gen, snap_opt, cleanup_nrpt, wrapper_opt) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.pending_password.zeroize();
            rt.session_password.zeroize();
            rt.pending_cert_password.zeroize();
            rt.pre_launch_cached_gateways.clear();
            rt.gateway_prompt_active = false;
            rt.sms_prompt_active = false;
            rt.native_auth_active = false;
            rt.telemetry_running = false;
            rt.user_requested_disconnect = true;
            let sms_tx = rt.native_sms_tx.take();
            let gw_tx = rt.native_gw_tx.take();
            let saml_tx = rt.native_saml_tx.take();
            let proc = rt.process.clone();
            let is_running = proc.as_ref().is_some_and(|p| p.is_running());
            rt.status.pending_sms_prompt = None;
            rt.status.pending_saml_url = None;
            rt.status.pending_gateways.clear();
            rt.status.latency_ms = None;

            if is_running {
                // Keep `rt.session_generation` unchanged while stopping the active process so
                // `handle_exit(disconnect_gen, code)` runs cleanly, records session history,
                // executes post-disconnect hooks, zeroizes HIP cookies, and transitions to Disconnected.
                let cur_gen = rt.session_generation;
                rt.status.state = VpnState::Disconnecting;
                rt.status.message = "Disconnecting cleanly...".to_string();
                (sms_tx, gw_tx, saml_tx, proc, Some(cur_gen), Some(rt.status.clone()), false, None)
            } else {
                rt.session_generation = rt.session_generation.wrapping_add(1);
                if let Some((_, ref mut cookie, _, _)) = rt.active_gp_hip_ctx {
                    cookie.zeroize();
                }
                rt.active_gp_hip_ctx = None;
                rt.process = None;
                let cleanup = rt.used_windows_split_hostnames;
                rt.used_windows_split_hostnames = false;
                rt.split_dns_nonce = None;
                let w = rt.active_vpnc_wrapper_path.take();
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "".to_string();
                rt.status.assigned_ip.clear();
                rt.status.tunnel_protocol.clear();
                rt.status.connected_at_epoch_ms = None;
                (sms_tx, gw_tx, saml_tx, None, None, Some(rt.status.clone()), cleanup, w)
            }
        };

        #[cfg(windows)]
        if cleanup_nrpt {
            run_windows_nrpt_cleanup_sync();
        }
        #[cfg(not(windows))]
        let _ = cleanup_nrpt;

        if let Some(tx) = sms_tx {
            let _ = tx.send(None);
        }
        if let Some(tx) = gw_tx {
            let _ = tx.send(None);
        }
        if let Some(tx) = saml_tx {
            let _ = tx.send(None);
        }

        if let Some(snap) = snap_opt {
            self.emit_state(snap);
        }

        if let Some(proc) = proc_opt {
            self.emit_log("INFO", "[GPClient Open] Sending graceful disconnect signal (Ctrl+C)...".to_string());
            let clean = proc.stop_gracefully(4500);
            self.emit_log(
                "INFO",
                if clean {
                    "[GPClient Open] Tunnel and network routes closed cleanly.".to_string()
                } else {
                    "[GPClient Open] Process terminated after timeout.".to_string()
                },
            );

            // Wait briefly for the PTY waiter thread's `handle_exit(disconnect_gen, code)` callback
            // to finalize state transition & cleanup; allow up to 8s when PowerShell NRPT teardown
            // is running on Windows so session history and post-disconnect hooks are never dropped.
            if let Some(expected_gen) = disconnect_gen {
                let wait_limit = {
                    let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                    if cfg!(windows) && rt.used_windows_split_hostnames {
                        Duration::from_secs(8)
                    } else {
                        Duration::from_millis(1500)
                    }
                };
                let wait_start = Instant::now();
                while wait_start.elapsed() < wait_limit {
                    let done = {
                        let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                        rt.session_generation != expected_gen
                            || rt.status.state != VpnState::Disconnecting
                    };
                    if done {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }

                let (fallback_snap, fallback_nrpt, fallback_wrapper) = {
                    let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
                    if rt.session_generation == expected_gen
                        && rt.status.state == VpnState::Disconnecting
                    {
                        rt.session_generation = rt.session_generation.wrapping_add(1);
                        if let Some((_, ref mut cookie, _, _)) = rt.active_gp_hip_ctx {
                            cookie.zeroize();
                        }
                        rt.active_gp_hip_ctx = None;
                        rt.process = None;
                        rt.telemetry_running = false;
                        let nrpt = rt.used_windows_split_hostnames;
                        rt.used_windows_split_hostnames = false;
                        rt.split_dns_nonce = None;
                        let w = rt.active_vpnc_wrapper_path.take();
                        rt.status.state = VpnState::Disconnected;
                        rt.status.message = "".to_string();
                        rt.status.assigned_ip.clear();
                        rt.status.tunnel_protocol.clear();
                        rt.status.connected_at_epoch_ms = None;
                        (Some(rt.status.clone()), nrpt, w)
                    } else {
                        // A different generation is active (or handle_exit already cleaned up);
                        // never delete a newly started session's vpnc-script wrapper.
                        (None, false, None)
                    }
                };
                if let Some(wrapper_path) = fallback_wrapper {
                    let _ = std::fs::remove_file(wrapper_path);
                }
                #[cfg(windows)]
                if fallback_nrpt {
                    run_windows_nrpt_cleanup_sync();
                }
                #[cfg(not(windows))]
                let _ = fallback_nrpt;
                if let Some(snap) = fallback_snap {
                    self.emit_state(snap);
                }
            }
        }
        // Remove wrapper script only after OpenConnect has exited so disconnect script runs cleanly.
        if let Some(wrapper_path) = wrapper_opt {
            let _ = std::fs::remove_file(wrapper_path);
        }
        Ok(())
    }
}

fn is_openconnect_https_established(lower: &str) -> bool {
    lower.contains("connected to https on ")
        || lower.contains("got http response:")
        || lower.contains("globalprotect gateway does not exist")
        || lower.contains("unexpected 404 result from server")
        || lower.contains("unexpected 502 result from server")
        || lower.contains("unexpected 403 result from server")
}

/// Decides whether a failed Direct Gateway attempt should auto-retry in GlobalProtect Portal mode.
/// Never falls back when DNS resolution or TCP/TLS connection failed before reaching the HTTPS server.
pub fn should_fallback_direct_gateway_to_portal(
    is_gp_direct_gateway: bool,
    saw_gateway_missing: bool,
    saw_ssl_vpn_prelogin: bool,
    saw_https_connected: bool,
    saw_dns_or_connect_error: bool,
) -> bool {
    if !is_gp_direct_gateway || saw_dns_or_connect_error {
        return false;
    }
    saw_gateway_missing || (saw_ssl_vpn_prelogin && saw_https_connected)
}

/// Extracts a human-readable DNS / network / TLS / proxy error from OpenConnect output lines.
/// Returns `Some((is_dns, message))` so DNS errors take precedence over generic follow-up lines.
pub fn classify_openconnect_connect_error(line: &str) -> Option<(bool, String)> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();

    if lower.contains("getaddrinfo failed") {
        if let Some(rest) = trimmed
            .strip_prefix("getaddrinfo failed for host ")
            .or_else(|| trimmed.strip_prefix("Getaddrinfo failed for host "))
            && let Some((raw_host, raw_detail)) = rest.split_once(':') {
                let host = raw_host.trim().trim_matches(['\'', '"']);
                let detail = raw_detail.trim();
                if !host.is_empty() && !detail.is_empty() {
                    let sep = if detail.ends_with('.') { "" } else { "." };
                    return Some((
                        true,
                        format!(
                            "DNS lookup failed for {host}: {detail}{sep} Check the server address and network/DNS connection."
                        ),
                    ));
                }
            }
        return Some((
            true,
            format!(
                "DNS lookup failed: {trimmed}. Check the server address and network/DNS connection."
            ),
        ));
    }

    if lower.contains("failed to connect via proxy") || lower.contains("proxy connection failed") {
        return Some((false, format!("Proxy connection failed: {trimmed}")));
    }

    if lower.contains("ssl connection failure")
        || lower.contains("server certificate verify failed")
        || lower.contains("certificate validation failed")
    {
        return Some((false, format!("TLS/SSL connection failed: {trimmed}")));
    }

    if lower.contains("failed to connect to ") {
        return Some((false, format!("Could not connect to server: {trimmed}")));
    }

    if lower.contains("failed to open https connection") {
        return Some((false, format!("Could not open HTTPS connection: {trimmed}")));
    }

    None
}

fn usable_cached_gateways(profile: &VpnProfile) -> Vec<GatewayOption> {
    profile
        .cached_gateways
        .iter()
        .filter(|g| !g.host.trim().is_empty() && SAFE_SERVER_REGEX.is_match(g.host.trim()))
        .cloned()
        .collect()
}

fn build_cached_gateway_profile(portal_profile: &VpnProfile, gw: &GatewayOption) -> VpnProfile {
    let mut direct = portal_profile.clone();
    direct.server = gw.host.trim().to_string();
    direct.use_direct_gateway = true;
    // A cert pin saved for the portal hostname will not match a distinct gateway hostname,
    // but must be preserved when the gateway matches the portal's bare hostname (ignoring scheme/port/slash).
    if !direct.server_cert_pin.is_empty()
        && !extract_bare_host(&direct.server)
            .eq_ignore_ascii_case(&extract_bare_host(&portal_profile.server))
    {
        direct.server_cert_pin.clear();
    }
    direct
}

fn parse_gateway_entry(line: &str) -> Option<GatewayOption> {
    let lower = line.to_ascii_lowercase();
    if lower.starts_with("post ")
        || lower.starts_with("get ")
        || lower.starts_with("connected to ")
        || lower.starts_with("portal ")
        || lower.starts_with("ssl ")
    {
        return None;
    }

    let cap = GATEWAY_ENTRY_REGEX.captures(line)?;
    let name = cap.get(1)?.as_str().trim().to_string();
    let host = cap.get(2)?.as_str().trim().to_string();
    // Host inside parentheses must look like a hostname or IP (contains '.' or ':')
    if !host.contains('.') && !host.contains(':') {
        return None;
    }
    let priority = cap.get(3).and_then(|m| m.as_str().parse::<u32>().ok());
    Some(GatewayOption { name, host, priority })
}

fn pick_fastest_gateway(gateways: &[GatewayOption], skip_direct_probe: bool) -> GatewayOption {
    if gateways.len() <= 1 {
        return gateways[0].clone();
    }

    // Prefer lowest priority value first; break ties by measuring TCP 443 RTT (650ms cap)
    let min_prio = gateways.iter().filter_map(|g| g.priority).min();
    let candidates: Vec<&GatewayOption> = match min_prio {
        Some(p) => gateways.iter().filter(|g| g.priority == Some(p)).collect(),
        None => gateways.iter().collect(),
    };

    if skip_direct_probe {
        return candidates[0].clone();
    }

    let mut best = candidates[0];
    let mut best_rtt = Duration::from_secs(10);

    for gw in candidates {
        if let Some((host, port)) = crate::models::parse_host_port(&gw.host, 443)
            && let Some(rtt) = probe_tcp_rtt(&host, port, Duration::from_millis(650))
            && rtt < best_rtt
        {
            best_rtt = rtt;
            best = gw;
        }
    }

    best.clone()
}

fn extract_bare_host(server: &str) -> String {
    crate::models::extract_bare_host_common(server)
}

pub fn parse_valid_ipv4_cidr(raw: &str) -> Option<(Ipv4Addr, u8, Ipv4Addr)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (ip_str, prefix) = match trimmed.split_once('/') {
        Some((ip, p)) => (ip.trim(), p.trim().parse::<u8>().ok()?),
        None => (trimmed, 32u8),
    };
    if prefix > 32 {
        return None;
    }
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let mask_u32 = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let network_ip = Ipv4Addr::from(u32::from(ip) & mask_u32);
    Some((network_ip, prefix, Ipv4Addr::from(mask_u32)))
}

pub fn parse_valid_ipv4(raw: &str) -> Option<Ipv4Addr> {
    raw.trim().parse::<Ipv4Addr>().ok()
}

pub fn safe_reported_os(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "win" | "windows" => "win",
        "mac" | "macos" | "mac-intel" => "mac",
        "android" => "android",
        "linux" | "linux-64" => "linux",
        _ => "linux",
    }
}

pub fn is_safe_file_arg(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && !t.starts_with('-')
        && !t.starts_with(r"\\")
        && !t.starts_with("//")
        && !t.contains('"')
        && !t.contains('\0')
        && !t.contains('\r')
        && !t.contains('\n')
}

/// Validates a custom OpenConnect `--csd-wrapper` HIP script path before execution.
/// On Windows, unconditionally requires a local fixed drive (blocking SMB/WebDAV UNC scripts),
/// blocks OS system directories (preventing signed script-host abuse like `mshta.exe`), and
/// enforces admin-protected ACLs when elevated; on Unix canonicalizes symlinks, blocks standard
/// shell/script interpreters, and rejects world-writable (or non-root when euid==0) paths.
fn is_trusted_csd_wrapper(raw: &str) -> bool {
    if !is_safe_file_arg(raw) {
        return false;
    }
    let p = Path::new(raw.trim());
    #[cfg(windows)]
    {
        if !crate::models::is_windows_local_fixed_path(p) {
            return false;
        }
        let lower = p.to_string_lossy().to_ascii_lowercase();
        let win_dir = crate::models::windows_root_exe("")
            .parent()
            .map(|d| d.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_else(|| r"c:\windows".to_string());
        let win_prefix = win_dir.trim_end_matches('\\');
        if !win_prefix.is_empty()
            && (lower == win_prefix || lower.starts_with(&format!(r"{win_prefix}\")))
        {
            return false;
        }
        if crate::models::windows_is_elevated()
            && !crate::models::windows_is_admin_protected_path(p)
        {
            return false;
        }
        p.is_file()
    }
    #[cfg(not(windows))]
    {
        let Some(canon) = crate::models::unix_resolve_trusted_exec_path(p) else {
            return false;
        };
        let fname = canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if matches!(
            fname.as_str(),
            "sh" | "bash" | "dash" | "zsh" | "ksh" | "csh" | "tcsh" | "env" | "perl" | "ruby" | "osascript" | "awk" | "node"
        ) || fname.starts_with("python")
        {
            return false;
        }
        true
    }
}

/// Prevents Medium->High (Windows Admin) or User->Root (Unix `euid == 0`) privilege escalation via
/// user-writable `config.json` `hip_script_path` (`--csd-wrapper`). When elevated/root, custom CSD
/// wrappers are permitted ONLY when explicitly locked by an admin-verified `managed-profiles.json`.
fn sanitize_settings_for_elevated_csd(config_dir: &Path, settings: &AppSettings) -> AppSettings {
    let mut eff = settings.clone();
    if eff.hip_script_path.trim().is_empty() {
        return eff;
    }
    #[cfg(windows)]
    let is_priv = crate::models::windows_is_elevated();
    #[cfg(not(windows))]
    let is_priv = unsafe { libc::geteuid() } == 0;
    if !is_priv {
        return eff;
    }
    let allowed_by_policy = crate::managed_policy::load_managed_policy(config_dir)
        .is_some_and(|pol| {
            pol.locked_settings.hip_generation_mode.as_deref() == Some("custom_script")
                && pol.locked_settings.allow_desktop_hooks != Some(false)
        });
    if !allowed_by_policy {
        eff.hip_script_path.clear();
    }
    eff
}

#[derive(Default)]
struct StagedVpncScript {
    script_override: Option<String>,
    wrapper_path: Option<std::path::PathBuf>,
    split_dns_nonce: Option<String>,
    used_windows_split_hostnames: bool,
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
fn ensure_unix_root_scripts_dir() -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // On macOS `/var/run` -> `/private/var/run` is 0775 (`root:daemon`), so include root-only
    // 0755/0700 fallbacks (`/private/var/root`, `/var/db`) after `/run` and `/var/run`.
    for base in ["/run", "/var/run", "/private/var/root", "/var/db"] {
        let base_path = Path::new(base);
        let Ok(base_canon) = std::fs::canonicalize(base_path) else {
            continue;
        };
        let Ok(bm) = std::fs::symlink_metadata(&base_canon) else {
            continue;
        };
        if !bm.is_dir() || bm.uid() != 0 || (bm.mode() & 0o022) != 0 {
            continue;
        }
        let app_dir = base_canon.join("gpclient-open");
        let scripts_dir = app_dir.join("scripts");
        for dir in [&app_dir, &scripts_dir] {
            if let Err(e) = std::fs::create_dir(dir)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(format!("Failed to create root scripts dir {}: {e}", dir.display()));
            }
            let dm = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("Failed to stat {}: {e}", dir.display()))?;
            if !dm.is_dir() || dm.file_type().is_symlink() || dm.uid() != 0 {
                return Err(format!(
                    "Refusing to stage root vpnc-script inside untrusted directory: {}",
                    dir.display()
                ));
            }
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("Failed to chmod {}: {e}", dir.display()))?;
            let dm2 = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("Failed to re-stat {}: {e}", dir.display()))?;
            if (dm2.mode() & 0o077) != 0 {
                return Err(format!(
                    "Root scripts directory has permissive mode: {}",
                    dir.display()
                ));
            }
        }
        return Ok(scripts_dir);
    }
    Err("Could not prepare a root-owned 0700 directory for custom vpnc-script.".to_string())
}

fn is_cookie_echo_line(lower: &str) -> bool {
    lower.contains("authcookie=")
        || lower.contains("persistent-cookie=")
        || (lower.contains("portal-userauthcookie=")
            && !lower.contains("portal-userauthcookie=empty"))
}

fn is_wrapped_cookie_continuation(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() {
        return false;
    }
    // ConPTY wraps long stdin lines (such as 512+ char JNLP cookies) across terminal rows without spaces,
    // including short (1–15 char) trailing tail fragments on the final wrapped row.
    !t.contains(' ')
        && !t.contains(':')
        && (t.starts_with('&')
            || t.contains("&portal=")
            || t.contains("&computer=")
            || t.contains("&preferred-ip=")
            || t.contains("&domain=")
            || t.contains("&user=")
            || t.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'&' | b'=' | b'%' | b'+' | b'/' | b'-' | b'_' | b'.')
            }))
}

fn proxy_has_credentials(valid_proxy_url: &str) -> bool {
    valid_proxy_url
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or("").contains('@'))
        .unwrap_or(false)
}

fn proxy_env_for_openconnect(raw_proxy: &str) -> Result<Option<String>, String> {
    match gp_auth::validate_proxy_url(raw_proxy)? {
        Some(valid) if proxy_has_credentials(&valid) => Ok(Some(valid)),
        _ => Ok(None),
    }
}

fn resolve_verified_openconnect_path(configured_raw: &str) -> Result<String, String> {
    let configured = configured_raw.trim();
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        if !configured.is_empty()
            && crate::embedded_openconnect::is_embedded_openconnect_path(configured)
        {
            let verified = crate::embedded_openconnect::ensure_embedded_openconnect()?;
            return Ok(verified.to_string_lossy().to_string());
        }
    }
    if !configured.is_empty() && crate::models::is_valid_openconnect_filename(configured) {
        let p = Path::new(configured);
        #[cfg(windows)]
        if crate::models::is_windows_local_fixed_path(p)
            && (!crate::models::windows_is_elevated()
                || crate::models::windows_is_admin_protected_path(p))
            && p.is_file()
        {
            return Ok(configured.to_string());
        }
        #[cfg(not(windows))]
        if let Some(canon) = crate::models::unix_resolve_trusted_exec_path(p) {
            return Ok(canon.to_string_lossy().to_string());
        }
    }
    if let Some(found) = crate::models::discover_openconnect_binary(Some(configured)) {
        return Ok(found);
    }
    if cfg!(windows) {
        Err(format!("openconnect.exe not found: {configured}"))
    } else {
        Err(format!("Trusted openconnect binary not found: {configured}"))
    }
}

/// Validates a strict RFC-1123 hostname (no whitespace, scheme, port, or shell metacharacters).
pub fn is_valid_route_hostname(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.contains('.') {
        return false;
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') {
        return false;
    }
    trimmed.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Normalizes a hostname or URL route entry (e.g. `https://jira.example.com/path` -> `jira.example.com`)
/// and validates it strictly as an RFC-1123 hostname.
pub fn normalize_route_hostname(raw: &str) -> Option<String> {
    let mut candidate = raw.trim();
    if candidate.is_empty() {
        return None;
    }
    let lower_prefix = candidate.to_ascii_lowercase();
    if lower_prefix.starts_with("https://") {
        candidate = &candidate[8..];
    } else if lower_prefix.starts_with("http://") {
        candidate = &candidate[7..];
    }
    if let Some(idx) = candidate.find(['/', '?', '#']) {
        candidate = &candidate[..idx];
    }
    if let Some((h, p)) = candidate.rsplit_once(':')
        && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok() {
            candidate = h;
        }
    let cleaned = candidate.trim().trim_end_matches('.');
    if is_valid_route_hostname(cleaned) {
        Some(cleaned.to_ascii_lowercase())
    } else {
        None
    }
}

/// Resolves a route entry (IPv4 CIDR, plain IPv4, RFC-1123 hostname, or https:// URL)
/// into validated `(ip, prefix, mask)` tuples.
pub fn resolve_route_entry_to_cidrs(raw: &str) -> Vec<(Ipv4Addr, u8, Ipv4Addr)> {
    if let Some(parsed) = parse_valid_ipv4_cidr(raw) {
        return vec![parsed];
    }
    let Some(host) = normalize_route_hostname(raw) else {
        return Vec::new();
    };
    let mut resolved = Vec::new();
    if let Ok(addrs) = (host.as_str(), 443u16).to_socket_addrs() {
        for sock in addrs {
            if let std::net::SocketAddr::V4(v4) = sock {
                let ip = *v4.ip();
                if ip.is_unspecified()
                    || ip.is_loopback()
                    || ip.is_link_local()
                    || ip.is_multicast()
                    || ip.is_broadcast()
                {
                    continue;
                }
                let entry = (ip, 32u8, Ipv4Addr::new(255, 255, 255, 255));
                if !resolved.contains(&entry) {
                    resolved.push(entry);
                }
            }
        }
    }
    resolved
}

/// Local LAN bypass subnets (excludes typical home/office LAN ranges without clobbering corporate 10.0.0.0/8).
pub const LAN_BYPASS_CIDRS: &[(Ipv4Addr, u8, Ipv4Addr)] = &[
    (Ipv4Addr::new(192, 168, 0, 0), 16, Ipv4Addr::new(255, 255, 0, 0)),
    (Ipv4Addr::new(172, 16, 0, 0), 12, Ipv4Addr::new(255, 240, 0, 0)),
    (Ipv4Addr::new(169, 254, 0, 0), 16, Ipv4Addr::new(255, 255, 0, 0)),
];

fn resolve_default_vpnc_script(openconnect_path: &str) -> Option<String> {
    #[cfg(windows)]
    {
        let elevated = crate::models::windows_is_elevated();
        if let Some(parent) = Path::new(openconnect_path).parent() {
            let sibling = parent.join("vpnc-script-win.js");
            if crate::models::is_windows_local_fixed_path(&sibling)
                && sibling.is_file()
                && (!elevated || crate::models::windows_is_admin_protected_path(&sibling))
            {
                return Some(sibling.to_string_lossy().to_string());
            }
        }
        if let Some(embedded_script) = crate::embedded_openconnect::existing_embedded_vpnc_script() {
            return Some(embedded_script);
        }
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
        let pf_w64 = std::env::var("ProgramW6432").unwrap_or_else(|_| pf.clone());
        let pf_x86 = std::env::var("ProgramFiles(x86)")
            .unwrap_or_else(|_| r"C:\Program Files (x86)".to_string());
        let local_app = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let mut candidates = vec![
            format!(r"{pf}\OpenConnect\vpnc-script-win.js"),
            format!(r"{pf_w64}\OpenConnect\vpnc-script-win.js"),
            format!(r"{pf_x86}\OpenConnect\vpnc-script-win.js"),
            r"C:\Program Files\OpenConnect\vpnc-script-win.js".to_string(),
            r"C:\Program Files (x86)\OpenConnect\vpnc-script-win.js".to_string(),
            format!(r"{pf}\OpenConnect-GUI\vpnc-script-win.js"),
            format!(r"{pf_w64}\OpenConnect-GUI\vpnc-script-win.js"),
            format!(r"{pf_x86}\OpenConnect-GUI\vpnc-script-win.js"),
        ];
        if !elevated && !local_app.is_empty() {
            candidates.push(format!(r"{local_app}\Programs\OpenConnect\vpnc-script-win.js"));
            candidates.push(format!(r"{local_app}\Programs\OpenConnect-GUI\vpnc-script-win.js"));
        }
        for c in candidates {
            let p = Path::new(&c);
            if crate::models::is_windows_local_fixed_path(p)
                && p.is_file()
                && (!elevated || crate::models::windows_is_admin_protected_path(p))
            {
                return Some(c);
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let _ = openconnect_path;
        for c in [
            "/opt/homebrew/etc/vpnc/vpnc-script",
            "/usr/local/etc/vpnc/vpnc-script",
            "/etc/vpnc/vpnc-script",
        ] {
            if crate::models::unix_is_trusted_exec_path(Path::new(c)) {
                return Some(c.to_string());
            }
        }
        None
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = openconnect_path;
        for c in [
            "/usr/share/vpnc-scripts/vpnc-script",
            "/etc/vpnc/vpnc-script",
            "/usr/libexec/vpnc-script",
        ] {
            if crate::models::unix_is_trusted_exec_path(Path::new(c)) {
                return Some(c.to_string());
            }
        }
        None
    }
}

#[cfg(windows)]
fn run_windows_nrpt_cleanup_locked() {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let _ = Command::new(crate::models::windows_system32_exe(
        r"WindowsPowerShell\v1.0\powershell.exe",
    ))
    .args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'GPClientOpen' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue",
    ])
    .creation_flags(CREATE_NO_WINDOW)
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null())
    .status();
}

#[cfg(windows)]
fn run_windows_nrpt_cleanup_sync() {
    let _guard = WINDOWS_NRPT_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    ACTIVE_WINDOWS_NRPT.store(false, std::sync::atomic::Ordering::SeqCst);
    run_windows_nrpt_cleanup_locked();
}

#[cfg(windows)]
pub fn cleanup_stale_windows_nrpt_rules_async() {
    std::thread::spawn(|| {
        let _guard = WINDOWS_NRPT_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if ACTIVE_WINDOWS_NRPT.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        run_windows_nrpt_cleanup_locked();
    });
}

/// Runs a user-configured Windows automation hook strictly under the non-elevated interactive
/// desktop Shell token (`CreateProcessWithTokenW`), failing closed if de-elevation is unavailable.
#[cfg(windows)]
fn run_windows_deelevated_hook(command: &str, extra_env: &[(&str, &str)]) -> Result<i32, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
    use windows_sys::Win32::Security::{
        DuplicateTokenEx, GetTokenInformation, SecurityImpersonation, TokenElevation, TokenPrimary,
        TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE,
        TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessWithTokenW, GetExitCodeProcess, OpenProcess, OpenProcessToken,
        TerminateProcess, WaitForSingleObject, PROCESS_INFORMATION,
        PROCESS_QUERY_LIMITED_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetShellWindow, GetWindowThreadProcessId, SW_HIDE,
    };
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

    if command.contains('\0') {
        return Err("Hook command contains invalid NUL byte.".to_string());
    }

    unsafe {
        let hwnd = GetShellWindow();
        if hwnd.is_null() {
            return Err("Interactive non-elevated Shell window not available; refusing to run hook as Administrator.".to_string());
        }
        let mut shell_pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut shell_pid);
        if shell_pid == 0 {
            return Err("Could not identify desktop Shell process; refusing elevated hook.".to_string());
        }
        let shell_proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid);
        if shell_proc.is_null() || shell_proc == INVALID_HANDLE_VALUE {
            return Err("Could not open Shell process for hook de-elevation.".to_string());
        }
        let mut shell_tok: HANDLE = null_mut();
        let ok_open = OpenProcessToken(shell_proc, TOKEN_DUPLICATE | TOKEN_QUERY, &mut shell_tok);
        CloseHandle(shell_proc);
        if ok_open == 0 || shell_tok.is_null() {
            return Err("Could not obtain Shell token for hook de-elevation.".to_string());
        }
        let mut primary_tok: HANDLE = null_mut();
        let ok_dup = DuplicateTokenEx(
            shell_tok,
            TOKEN_QUERY
                | TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            null(),
            SecurityImpersonation,
            TokenPrimary,
            &mut primary_tok,
        );
        CloseHandle(shell_tok);
        if ok_dup == 0 || primary_tok.is_null() {
            return Err("Could not duplicate non-elevated Shell token.".to_string());
        }

        // Verify the duplicated token is genuinely non-elevated before launching the user hook.
        let mut elev = TOKEN_ELEVATION { TokenIsElevated: 1 };
        let mut ret_len: u32 = 0;
        let ok_info = GetTokenInformation(
            primary_tok,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        if ok_info == 0 || elev.TokenIsElevated != 0 {
            CloseHandle(primary_tok);
            return Err("Desktop Shell token is elevated; refusing to run hook as Administrator.".to_string());
        }

        let cmd_exe = crate::models::windows_system32_exe("cmd.exe");
        let exe_wide: Vec<u16> = cmd_exe
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let full_cmd = format!("\"{}\" /C {command}", cmd_exe.display());
        let mut cmd_wide: Vec<u16> = OsStr::new(&full_cmd)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        // Build clean Unicode env block with hook metadata (excluding any proxy secrets).
        let mut env_entries: Vec<(String, String)> = std::env::vars()
            .filter(|(k, v)| {
                !k.eq_ignore_ascii_case("https_proxy")
                    && !k.eq_ignore_ascii_case("http_proxy")
                    && !k.eq_ignore_ascii_case("all_proxy")
                    && !k.is_empty()
                    && !k.contains('\0')
                    && !k.contains('=')
                    && !v.contains('\0')
            })
            .collect();
        for &(k, v) in extra_env {
            if k.is_empty() || k.contains('\0') || k.contains('=') || v.contains('\0') {
                continue;
            }
            env_entries.retain(|(ek, _)| !ek.eq_ignore_ascii_case(k));
            env_entries.push((k.to_string(), v.to_string()));
        }
        env_entries.sort_by_key(|a| a.0.to_ascii_uppercase());
        let mut env_block: Vec<u16> = Vec::new();
        for (k, v) in env_entries {
            env_block.extend(OsStr::new(&format!("{k}={v}")).encode_wide());
            env_block.push(0);
        }
        env_block.push(0);

        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE as u16;
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();

        let created = CreateProcessWithTokenW(
            primary_tok,
            0,
            exe_wide.as_ptr(),
            cmd_wide.as_mut_ptr(),
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env_block.as_ptr().cast(),
            null(),
            &si,
            &mut pi,
        );
        CloseHandle(primary_tok);
        if created == 0 {
            return Err("CreateProcessWithTokenW failed while starting de-elevated hook.".to_string());
        }
        CloseHandle(pi.hThread);

        // Attach the hook (and any grandchildren it spawns) to a KILL_ON_JOB_CLOSE Job Object
        // so a 30s timeout terminates the entire process tree instead of only cmd.exe.
        let mut job_handle: HANDLE = CreateJobObjectW(null(), null());
        if !job_handle.is_null() && job_handle != INVALID_HANDLE_VALUE {
            let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok_limit = SetInformationJobObject(
                job_handle,
                JobObjectExtendedLimitInformation,
                (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            let ok_assign = if ok_limit != 0 {
                AssignProcessToJobObject(job_handle, pi.hProcess)
            } else {
                0
            };
            if ok_limit == 0 || ok_assign == 0 {
                CloseHandle(job_handle);
                job_handle = null_mut();
            }
        } else {
            job_handle = null_mut();
        }

        let wait_rc = WaitForSingleObject(pi.hProcess, 30_000);
        let res = if wait_rc == WAIT_OBJECT_0 {
            let mut code: u32 = 0;
            GetExitCodeProcess(pi.hProcess, &mut code);
            Ok(code as i32)
        } else {
            if !job_handle.is_null() {
                TerminateJobObject(job_handle, 1);
            } else {
                TerminateProcess(pi.hProcess, 1);
            }
            Err("Automation hook timed out after 30s and was terminated.".to_string())
        };
        if !job_handle.is_null() {
            CloseHandle(job_handle);
        }
        CloseHandle(pi.hProcess);
        res
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitDnsContext {
    pub tun_idx: u32,
    pub vpn_ip: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
    pub nonce: Option<String>,
}

/// Parses the post-connect split-DNS metadata emitted by `gpclient_vpnc_wrapper.js`:
/// `[GPClient Open] Split-DNS context: tun=20 ip=10.10.0.42 dns=10.0.0.53,10.0.0.54 nonce=<hex>`
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_split_dns_context_line(line: &str) -> Option<SplitDnsContext> {
    let marker = "[GPClient Open] Split-DNS context:";
    let idx = line.find(marker)?;
    let rest = line[idx + marker.len()..].trim();
    let mut tun_idx: Option<u32> = None;
    let mut vpn_ip: Option<Ipv4Addr> = None;
    let mut dns_servers: Vec<Ipv4Addr> = Vec::new();
    let mut nonce: Option<String> = None;
    for tok in rest.split_whitespace() {
        if let Some(v) = tok.strip_prefix("tun=") {
            tun_idx = v.trim().parse::<u32>().ok();
        } else if let Some(v) = tok.strip_prefix("ip=") {
            vpn_ip = v.trim().parse::<Ipv4Addr>().ok();
        } else if let Some(v) = tok.strip_prefix("dns=") {
            for part in v.split(',') {
                if let Ok(ip) = part.trim().parse::<Ipv4Addr>()
                    && !dns_servers.contains(&ip) {
                        dns_servers.push(ip);
                    }
            }
        } else if let Some(v) = tok.strip_prefix("nonce=") {
            let n = v.trim();
            if !n.is_empty() && n.bytes().all(|b| b.is_ascii_hexdigit()) {
                nonce = Some(n.to_ascii_lowercase());
            }
        }
    }
    let tun = tun_idx?;
    let ip = vpn_ip?;
    if dns_servers.is_empty() {
        return None;
    }
    Some(SplitDnsContext {
        tun_idx: tun,
        vpn_ip: ip,
        dns_servers,
        nonce,
    })
}

#[cfg_attr(not(windows), allow(dead_code))]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsAResponse {
    pub ips: Vec<Ipv4Addr>,
    pub cnames: Vec<String>,
}

/// Builds an RFC 1035 standard recursive UDP DNS A-record query packet.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_dns_a_query(tx_id: u16, hostname: &str) -> Option<Vec<u8>> {
    let clean = hostname.trim().trim_end_matches('.');
    if clean.is_empty() || clean.len() > 253 {
        return None;
    }
    let mut packet = Vec::with_capacity(12 + clean.len() + 6);
    packet.extend_from_slice(&tx_id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // Standard query, RD=1
    packet.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    packet.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    packet.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT = 0
    for label in clean.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return None;
        }
        packet.push(bytes.len() as u8);
        packet.extend_from_slice(bytes);
    }
    packet.push(0); // Root label
    packet.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A (1)
    packet.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN (1)
    Some(packet)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn read_dns_name(packet: &[u8], start: usize) -> Option<(String, usize)> {
    let mut labels: Vec<String> = Vec::new();
    let mut pos = start;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0u8;

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            let end = next_offset.unwrap_or(pos + 1);
            return Some((labels.join("."), end));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if ptr >= packet.len() {
                return None;
            }
            if next_offset.is_none() {
                next_offset = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            pos = ptr;
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + label_len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += label_len;
    }
}

/// Parses an RFC 1035 DNS response packet, extracting all IPv4 A records and CNAME targets
/// from the Answer section while safely following 0xC0 name compression pointers.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn parse_dns_a_response(packet: &[u8], expected_tx_id: u16) -> Option<DnsAResponse> {
    if packet.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    if tx_id != expected_tx_id {
        return None;
    }
    let flags = u16::from_be_bytes([packet[2], packet[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000F;
    if !is_response || rcode != 0 {
        return None;
    }

    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;

    let mut offset = 12usize;
    for _ in 0..qdcount {
        let (_, next) = read_dns_name(packet, offset)?;
        offset = next;
        if offset + 4 > packet.len() {
            return None;
        }
        offset += 4;
    }

    let mut out = DnsAResponse::default();
    for _ in 0..ancount {
        let (_, next) = read_dns_name(packet, offset)?;
        offset = next;
        if offset + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
        let rclass = u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
        let rdlength = u16::from_be_bytes([packet[offset + 8], packet[offset + 9]]) as usize;
        offset += 10;
        if offset + rdlength > packet.len() {
            return None;
        }
        let rdata_start = offset;
        offset += rdlength;

        if rclass == 1 && rtype == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(
                packet[rdata_start],
                packet[rdata_start + 1],
                packet[rdata_start + 2],
                packet[rdata_start + 3],
            );
            if !ip.is_unspecified() && !out.ips.contains(&ip) {
                out.ips.push(ip);
            }
        } else if rclass == 1 && rtype == 5 && rdlength > 0
            && let Some((cname, _)) = read_dns_name(packet, rdata_start)
                && !cname.is_empty() && !out.cnames.contains(&cname) {
                    out.cnames.push(cname);
                }
    }

    Some(out)
}

#[cfg(windows)]
fn query_dns_a_records_udp(
    dns_server: Ipv4Addr,
    bind_ip: Option<Ipv4Addr>,
    hostname: &str,
    timeout: Duration,
) -> Result<DnsAResponse, String> {
    use std::net::{IpAddr, SocketAddr, UdpSocket};

    let mut tx_bytes = [0u8; 2];
    getrandom::fill(&mut tx_bytes)
        .map_err(|e| format!("CSPRNG failed for DNS transaction ID: {e}"))?;
    let tx_id = u16::from_be_bytes(tx_bytes).max(1);

    let query = build_dns_a_query(tx_id, hostname)
        .ok_or_else(|| format!("invalid DNS query hostname: {hostname}"))?;

    // Strictly bind to the VPN tunnel interface IP when supplied (never fall back to 0.0.0.0:0,
    // which could leak internal corporate hostname queries over the physical NIC).
    let socket = match bind_ip {
        Some(ip) => UdpSocket::bind(SocketAddr::from((ip, 0)))
            .map_err(|e| format!("failed to bind VPN UDP socket ({ip}): {e}"))?,
        None => UdpSocket::bind("0.0.0.0:0")
            .map_err(|e| format!("failed to bind UDP socket for VPN DNS query: {e}"))?,
    };

    socket
        .set_write_timeout(Some(timeout))
        .map_err(|e| format!("failed to set UDP write timeout: {e}"))?;
    let target = SocketAddr::from((dns_server, 53));
    socket
        .send_to(&query, target)
        .map_err(|e| format!("UDP send to {dns_server}:53 failed: {e}"))?;

    let deadline = Instant::now() + timeout;
    let mut buf = [0u8; 1500];
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("timed out querying {dns_server}:53 for {hostname}"));
        }
        let _ = socket.set_read_timeout(Some(deadline.saturating_duration_since(now)));
        match socket.recv_from(&mut buf) {
            Ok((len, src)) => {
                if src.ip() != IpAddr::V4(dns_server) || src.port() != 53 || len < 12 {
                    continue;
                }
                let resp_tx = u16::from_be_bytes([buf[0], buf[1]]);
                if resp_tx != tx_id {
                    continue;
                }
                let flags = u16::from_be_bytes([buf[2], buf[3]]);
                if (flags & 0x8000) == 0 {
                    continue;
                }
                let rcode = flags & 0x000F;
                if rcode != 0 {
                    return Err(format!(
                        "DNS server {dns_server} returned RCODE {rcode} for {hostname}"
                    ));
                }
                return parse_dns_a_response(&buf[..len], tx_id)
                    .ok_or_else(|| {
                        format!("malformed DNS response from {dns_server} for {hostname}")
                    })
                    .and_then(|resp| {
                        // Validate Question section name matches queried hostname
                        if let Some((qname, qnext)) = read_dns_name(&buf[..len], 12)
                            && qnext + 4 <= len
                            && qname.eq_ignore_ascii_case(hostname.trim_end_matches('.'))
                        {
                            Ok(resp)
                        } else {
                            Err(format!(
                                "DNS response question mismatch from {dns_server} for {hostname}"
                            ))
                        }
                    });
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(format!("timed out querying {dns_server}:53 for {hostname}"));
            }
            Err(e) => {
                return Err(format!("UDP recv from {dns_server}:53 failed: {e}"));
            }
        }
    }
}

/// Builds a PowerShell command that replaces GPClientOpen-owned Windows NRPT rules
/// with exact-FQDN rules scoped exclusively to `hosts` using `dns_servers`, then flushes DNS cache.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn build_windows_nrpt_apply_script(hosts: &[String], dns_servers: &[Ipv4Addr]) -> String {
    let dns_arr = dns_servers
        .iter()
        .map(|ip| format!("'{ip}'"))
        .collect::<Vec<_>>()
        .join(",");
    let mut cmds = vec![
        "$ErrorActionPreference = 'Stop'".to_string(),
        "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object { $_.Comment -eq 'GPClientOpen' } | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue".to_string(),
    ];
    for host in hosts {
        if is_valid_route_hostname(host) && !dns_arr.is_empty() {
            cmds.push(format!(
                "Add-DnsClientNrptRule -Namespace '{host}' -NameServers @({dns_arr}) -Comment 'GPClientOpen' | Out-Null"
            ));
        }
    }
    cmds.push("Clear-DnsClientCache -ErrorAction SilentlyContinue".to_string());
    cmds.join("; ")
}

fn escape_js_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\0' => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
pub fn build_custom_vpnc_wrapper_content(
    profile: &VpnProfile,
    allow_lan: bool,
    base_script: &str,
    is_windows: bool,
) -> Option<String> {
    build_custom_vpnc_wrapper_content_ex(profile, allow_lan, base_script, is_windows, false, None)
}

pub fn build_custom_vpnc_wrapper_content_ex(
    profile: &VpnProfile,
    allow_lan: bool,
    base_script: &str,
    is_windows: bool,
    skip_local_dns: bool,
    session_nonce: Option<&str>,
) -> Option<String> {
    let mut inc: Vec<(Ipv4Addr, u8, Ipv4Addr)> = Vec::new();
    let mut inc_hostnames: Vec<String> = Vec::new();
    for raw in &profile.custom_include_routes {
        if let Some(parsed) = parse_valid_ipv4_cidr(raw) {
            if !inc.contains(&parsed) {
                inc.push(parsed);
            }
        } else if let Some(host) = normalize_route_hostname(raw) {
            if !inc_hostnames.contains(&host) {
                inc_hostnames.push(host.clone());
            }
            if !skip_local_dns {
                for entry in resolve_route_entry_to_cidrs(&host) {
                    if !inc.contains(&entry) {
                        inc.push(entry);
                    }
                }
            }
        }
    }
    let mut exc: Vec<(Ipv4Addr, u8, Ipv4Addr)> = Vec::new();
    for raw in &profile.custom_exclude_routes {
        if let Some(parsed) = parse_valid_ipv4_cidr(raw) {
            if !exc.contains(&parsed) {
                exc.push(parsed);
            }
        } else if !skip_local_dns {
            for entry in resolve_route_entry_to_cidrs(raw) {
                if !exc.contains(&entry) {
                    exc.push(entry);
                }
            }
        }
    }
    if allow_lan {
        for &lan in LAN_BYPASS_CIDRS {
            if !exc.contains(&lan) {
                exc.push(lan);
            }
        }
    }
    let dns: Vec<Ipv4Addr> = profile
        .custom_dns
        .iter()
        .filter_map(|s| parse_valid_ipv4(s))
        .collect();

    let has_custom_inc = if is_windows {
        !inc.is_empty() || !inc_hostnames.is_empty()
    } else {
        !inc.is_empty()
    };
    if !has_custom_inc && exc.is_empty() && dns.is_empty() {
        return None;
    }

    let safe_base = base_script.replace(['"', '\r', '\n'], "");
    if is_windows {
        // Windows OpenConnect runs `--script` via Windows Script Host (`cscript.exe`),
        // so the wrapper MUST be valid ES3 JScript (`.js`), not a `.cmd` batch file.
        let base_js = escape_js_string(&safe_base);
        let inc_js = inc
            .iter()
            .map(|(ip, prefix, mask)| format!("[\"{ip}\",\"{mask}\",\"{prefix}\"]"))
            .collect::<Vec<_>>()
            .join(",");
        let inc_hosts_js = inc_hostnames
            .iter()
            .map(|h| format!("\"{}\"", escape_js_string(h)))
            .collect::<Vec<_>>()
            .join(",");
        let exc_js = exc
            .iter()
            .map(|(ip, prefix, mask)| format!("[\"{ip}\",\"{mask}\",\"{prefix}\"]"))
            .collect::<Vec<_>>()
            .join(",");
        let dns_js = dns
            .iter()
            .map(|ip| format!("\"{ip}\""))
            .collect::<Vec<_>>()
            .join(",");

        #[cfg(windows)]
        let sys_root_js = escape_js_string(&crate::models::windows_system_root_dir().to_string_lossy());
        #[cfg(not(windows))]
        let sys_root_js = "C:\\\\Windows".to_string();
        let nonce_js = escape_js_string(session_nonce.unwrap_or(""));

        let script = format!(
            "// Auto-generated by GPClient Open — Windows Script Host (ES3 JScript) vpnc-script wrapper\r\n\
var __gpWs = WScript.CreateObject(\"WScript.Shell\");\r\n\
var __gpEnv = __gpWs.Environment(\"Process\");\r\n\
var __gpReason = (__gpEnv(\"reason\") || \"\") + \"\";\r\n\
var __gpOrigDns = (__gpEnv(\"INTERNAL_IP4_DNS\") || \"\") + \"\";\r\n\
var __gpBaseScript = \"{base_js}\";\r\n\
var __gpNonce = \"{nonce_js}\";\r\n\
var __gpHasCustomInc = {has_custom_inc};\r\n\
var __gpInc = [{inc_js}];\r\n\
var __gpIncHosts = [{inc_hosts_js}];\r\n\
var __gpExc = [{exc_js}];\r\n\
var __gpCustomDns = [{dns_js}];\r\n\
function __gpTrim(s) {{ return (s || \"\").replace(/^\\s+|\\s+$/g, \"\"); }}\r\n\
function __gpIsIpv4(s) {{ return /^(?:\\d{{1,3}}\\.){{3}}\\d{{1,3}}$/.test(s); }}\r\n\
function __gpParseIpv4List(raw) {{\r\n\
    var parts = __gpTrim(raw).split(/\\s+/);\r\n\
    var out = [];\r\n\
    var seen = {{}};\r\n\
    for (var i = 0; i < parts.length; i++) {{\r\n\
        var tok = __gpTrim(parts[i]);\r\n\
        if (__gpIsIpv4(tok) && !seen[tok]) {{ seen[tok] = true; out.push(tok); }}\r\n\
    }}\r\n\
    return out;\r\n\
}}\r\n\
var __gpSysRoot = \"{sys_root_js}\";\r\n\
var __gpCscript = __gpSysRoot + \"\\\\System32\\\\cscript.exe\";\r\n\
var __gpPowershell = __gpSysRoot + \"\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe\";\r\n\
var __gpIpconfig = __gpSysRoot + \"\\\\System32\\\\ipconfig.exe\";\r\n\
__gpEnv(\"https_proxy\") = \"\";\r\n\
__gpEnv(\"HTTPS_PROXY\") = \"\";\r\n\
function __gpRunDirect(cmdLine) {{\r\n\
    var ex = __gpWs.Exec(cmdLine);\r\n\
    ex.StdIn.Close();\r\n\
    var out = \"\";\r\n\
    while (ex.Status === 0) {{\r\n\
        if (!ex.StdOut.AtEndOfStream) {{ out += ex.StdOut.ReadAll(); }}\r\n\
        if (!ex.StdErr.AtEndOfStream) {{ out += ex.StdErr.ReadAll(); }}\r\n\
        WScript.Sleep(20);\r\n\
    }}\r\n\
    if (!ex.StdOut.AtEndOfStream) {{ out += ex.StdOut.ReadAll(); }}\r\n\
    if (!ex.StdErr.AtEndOfStream) {{ out += ex.StdErr.ReadAll(); }}\r\n\
    return {{ code: ex.ExitCode, out: out }};\r\n\
}}\r\n\
function __gpCleanupNrpt() {{\r\n\
    __gpRunDirect('\"' + __gpPowershell + '\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Comment -eq \\'GPClientOpen\\' }} | Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue; Clear-DnsClientCache -ErrorAction SilentlyContinue\"');\r\n\
}}\r\n\
var __gpOrigDnsList = __gpParseIpv4List(__gpOrigDns);\r\n\
var __gpEffDnsList = __gpCustomDns.length > 0 ? __gpCustomDns : __gpOrigDnsList;\r\n\
if (__gpHasCustomInc) {{\r\n\
    var __gpFinalInc = [];\r\n\
    var __gpIncSeen = {{}};\r\n\
    for (var ii = 0; ii < __gpInc.length; ii++) {{\r\n\
        var row = __gpInc[ii];\r\n\
        var key = row[0] + \"/\" + row[2];\r\n\
        if (!__gpIncSeen[key]) {{\r\n\
            __gpIncSeen[key] = true;\r\n\
            __gpFinalInc.push(row);\r\n\
        }}\r\n\
    }}\r\n\
    if (__gpIncHosts.length > 0 && __gpEffDnsList.length > 0) {{\r\n\
        for (var di = 0; di < __gpEffDnsList.length; di++) {{\r\n\
            var dKey = __gpEffDnsList[di] + \"/32\";\r\n\
            if (!__gpIncSeen[dKey]) {{\r\n\
                __gpIncSeen[dKey] = true;\r\n\
                __gpFinalInc.push([__gpEffDnsList[di], \"255.255.255.255\", \"32\"]);\r\n\
            }}\r\n\
        }}\r\n\
    }}\r\n\
    __gpEnv(\"CISCO_SPLIT_INC\") = String(__gpFinalInc.length);\r\n\
    for (var fi = 0; fi < __gpFinalInc.length; fi++) {{\r\n\
        __gpEnv(\"CISCO_SPLIT_INC_\" + fi + \"_ADDR\") = __gpFinalInc[fi][0];\r\n\
        __gpEnv(\"CISCO_SPLIT_INC_\" + fi + \"_MASK\") = __gpFinalInc[fi][1];\r\n\
        __gpEnv(\"CISCO_SPLIT_INC_\" + fi + \"_MASKLEN\") = __gpFinalInc[fi][2];\r\n\
    }}\r\n\
    __gpEnv(\"INTERNAL_IP6_ADDRESS\") = \"\";\r\n\
    __gpEnv(\"INTERNAL_IP6_DNS\") = \"\";\r\n\
    if (__gpCustomDns.length === 0) {{\r\n\
        __gpEnv(\"INTERNAL_IP4_DNS\") = \"\";\r\n\
        __gpEnv(\"CISCO_DEF_DOMAIN\") = \"\";\r\n\
    }}\r\n\
}}\r\n\
if (__gpCustomDns.length > 0) {{\r\n\
    __gpEnv(\"INTERNAL_IP4_DNS\") = __gpCustomDns.join(\" \");\r\n\
}}\r\n\
if (__gpHasCustomInc) {{\r\n\
    if (__gpExc.length > 0) {{\r\n\
        __gpEnv(\"CISCO_SPLIT_EXC\") = String(__gpExc.length);\r\n\
        for (var ei = 0; ei < __gpExc.length; ei++) {{\r\n\
            __gpEnv(\"CISCO_SPLIT_EXC_\" + ei + \"_ADDR\") = __gpExc[ei][0];\r\n\
            __gpEnv(\"CISCO_SPLIT_EXC_\" + ei + \"_MASK\") = __gpExc[ei][1];\r\n\
            __gpEnv(\"CISCO_SPLIT_EXC_\" + ei + \"_MASKLEN\") = __gpExc[ei][2];\r\n\
        }}\r\n\
    }} else {{\r\n\
        __gpEnv(\"CISCO_SPLIT_EXC\") = \"\";\r\n\
    }}\r\n\
}} else if (__gpExc.length > 0) {{\r\n\
    var __gpExcIdx = parseInt(__gpEnv(\"CISCO_SPLIT_EXC\"), 10);\r\n\
    if (isNaN(__gpExcIdx) || __gpExcIdx < 0) {{ __gpExcIdx = 0; }}\r\n\
    for (var ej = 0; ej < __gpExc.length; ej++) {{\r\n\
        __gpEnv(\"CISCO_SPLIT_EXC_\" + __gpExcIdx + \"_ADDR\") = __gpExc[ej][0];\r\n\
        __gpEnv(\"CISCO_SPLIT_EXC_\" + __gpExcIdx + \"_MASK\") = __gpExc[ej][1];\r\n\
        __gpEnv(\"CISCO_SPLIT_EXC_\" + __gpExcIdx + \"_MASKLEN\") = __gpExc[ej][2];\r\n\
        __gpExcIdx++;\r\n\
    }}\r\n\
    __gpEnv(\"CISCO_SPLIT_EXC\") = String(__gpExcIdx);\r\n\
}}\r\n\
var __gpRunRes = __gpRunDirect('\"' + __gpCscript + '\" //nologo \"' + __gpBaseScript + '\"');\r\n\
if (__gpRunRes.out) {{ WScript.StdOut.Write(__gpRunRes.out); }}\r\n\
var __gpExitCode = __gpRunRes.code;\r\n\
if (__gpReason === \"connect\" && __gpExitCode === 0 && __gpHasCustomInc && __gpIncHosts.length > 0 && __gpEffDnsList.length > 0) {{\r\n\
    WScript.Echo(\"[GPClient Open] Split-DNS context: tun=\" + __gpTrim(__gpEnv(\"TUNIDX\")) + \" ip=\" + __gpTrim(__gpEnv(\"INTERNAL_IP4_ADDRESS\")) + \" dns=\" + __gpEffDnsList.join(\",\") + (__gpNonce ? \" nonce=\" + __gpNonce : \"\"));\r\n\
}} else if (__gpReason === \"disconnect\" && __gpHasCustomInc && __gpIncHosts.length > 0) {{\r\n\
    __gpCleanupNrpt();\r\n\
    __gpRunDirect('\"' + __gpIpconfig + '\" /flushdns');\r\n\
}}\r\n\
WScript.Quit(__gpExitCode);\r\n"
        );
        Some(script)
    } else {
        let mut s = String::from("#!/bin/sh\nunset https_proxy HTTPS_PROXY\n");
        if has_custom_inc {
            s.push_str(&format!("export CISCO_SPLIT_INC={}\n", inc.len()));
            for (i, (ip, prefix, mask)) in inc.iter().enumerate() {
                s.push_str(&format!("export CISCO_SPLIT_INC_{i}_ADDR={ip}\n"));
                s.push_str(&format!("export CISCO_SPLIT_INC_{i}_MASK={mask}\n"));
                s.push_str(&format!("export CISCO_SPLIT_INC_{i}_MASKLEN={prefix}\n"));
            }
            s.push_str("unset INTERNAL_IP6_ADDRESS INTERNAL_IP6_DNS\n");
            if dns.is_empty() {
                s.push_str("unset INTERNAL_IP4_DNS CISCO_DEF_DOMAIN\n");
            }
            if exc.is_empty() {
                s.push_str("unset CISCO_SPLIT_EXC\n");
            }
        }
        if !exc.is_empty() {
            if has_custom_inc {
                s.push_str("GP_IDX=0\n");
            } else {
                s.push_str("GP_IDX=${CISCO_SPLIT_EXC:-0}\n");
            }
            for (ip, prefix, mask) in &exc {
                s.push_str(&format!("export CISCO_SPLIT_EXC_${{GP_IDX}}_ADDR={ip}\n"));
                s.push_str(&format!("export CISCO_SPLIT_EXC_${{GP_IDX}}_MASK={mask}\n"));
                s.push_str(&format!("export CISCO_SPLIT_EXC_${{GP_IDX}}_MASKLEN={prefix}\n"));
                s.push_str("GP_IDX=$((GP_IDX + 1))\n");
            }
            s.push_str("export CISCO_SPLIT_EXC=$GP_IDX\n");
        }
        if !dns.is_empty() {
            let joined = dns
                .iter()
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            s.push_str(&format!("export INTERNAL_IP4_DNS=\"{joined}\"\n"));
        }
        let escaped_unix_base = safe_base.replace('\'', "'\\''");
        s.push_str(&format!("exec '{escaped_unix_base}' \"$@\"\n"));
        Some(s)
    }
}

fn probe_tcp_rtt(host: &str, port: u16, timeout: Duration) -> Option<Duration> {
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, timeout).ok()?;
    Some(start.elapsed())
}

/// Parses OpenConnect & vpnc-script output lines into live Tunnel Inspector fields on `status`.
pub fn apply_openconnect_inspector_line(status: &mut VpnStatusSnapshot, line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return false;
    }

    if let Some(rest) = trimmed.strip_prefix("Public VPN Gateway Address:") {
        let ip = rest.trim();
        if !ip.is_empty() && status.gateway_ip != ip {
            status.gateway_ip = ip.to_string();
            return true;
        }
        return false;
    }

    if status.gateway_ip.is_empty()
        && let Some(rest) = trimmed.strip_prefix("Connected to ")
            && let Some((ip_part, _)) = rest.split_once(':') {
                let ip = ip_part.trim();
                if ip.parse::<Ipv4Addr>().is_ok() {
                    status.gateway_ip = ip.to_string();
                    return true;
                }
            }

    if let Some(rest) = trimmed.strip_prefix("MTU:") {
        if let Ok(m) = rest.trim().parse::<u32>()
            && (576..=9000).contains(&m) && status.mtu != Some(m) {
                status.mtu = Some(m);
                return true;
            }
        return false;
    }

    if status.mtu.is_none() && trimmed.starts_with("No MTU received. Calculated ") {
        if let Some(num) = trimmed
            .trim_start_matches("No MTU received. Calculated ")
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u32>().ok())
            && (576..=9000).contains(&num) {
                status.mtu = Some(num);
                return true;
            }
        return false;
    }

    if let Some(idx) = trimmed.find("DNS servers:") {
        let list = &trimmed[idx + "DNS servers:".len()..];
        let parsed: Vec<String> = list
            .split_whitespace()
            .filter(|tok| {
                tok.parse::<Ipv4Addr>().is_ok() || tok.parse::<std::net::Ipv6Addr>().is_ok()
            })
            .map(|s| s.to_string())
            .collect();
        if !parsed.is_empty() && status.dns_servers != parsed {
            status.dns_servers = parsed;
            return true;
        }
        return false;
    }

    if let Some(rest) = trimmed.strip_prefix("Configured Legacy IP split-include route:") {
        let route = rest.trim();
        if !route.is_empty() && !status.include_routes.iter().any(|r| r == route) {
            status.include_routes.push(route.to_string());
            return true;
        }
        return false;
    }

    if let Some(rest) = trimmed.strip_prefix("Configured Legacy IP split-exclude route:") {
        let route = rest.trim();
        if !route.is_empty() && !status.exclude_routes.iter().any(|r| r == route) {
            status.exclude_routes.push(route.to_string());
            return true;
        }
        return false;
    }

    if let Some(rest) = trimmed.strip_prefix("Session authentication will expire at ") {
        let exp = rest.trim();
        if !exp.is_empty() {
            if let Some(epoch_ms) = parse_session_expiry_epoch_ms(exp) {
                status.session_expires_at_epoch_ms = Some(epoch_ms);
                if exp.contains('\u{FFFD}') {
                    if let Some(dt) = chrono::DateTime::from_timestamp_millis(epoch_ms) {
                        status.session_expires_at = Some(
                            dt.with_timezone(&Local)
                                .format("%Y-%m-%d %H:%M")
                                .to_string(),
                        );
                    } else {
                        status.session_expires_at = Some(exp.replace('\u{FFFD}', ""));
                    }
                } else {
                    status.session_expires_at = Some(exp.to_string());
                }
            } else {
                status.session_expires_at = Some(exp.to_string());
            }
            return true;
        }
    }

    if status.session_expires_at_epoch_ms.is_none()
        && trimmed.starts_with("Tunnel timeout (rekey interval) is ")
        && let Some(mins) = trimmed
            .trim_start_matches("Tunnel timeout (rekey interval) is ")
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            && (1..=10080).contains(&mins) {
                let exp_ms = Utc::now().timestamp_millis() + mins * 60_000;
                status.session_expires_at_epoch_ms = Some(exp_ms);
                if status.session_expires_at.is_none()
                    && let Some(dt) = chrono::DateTime::from_timestamp_millis(exp_ms) {
                        status.session_expires_at = Some(
                            dt.with_timezone(&Local)
                                .format("%Y-%m-%d %H:%M")
                                .to_string(),
                        );
                    }
                return true;
            }

    false
}

/// Parses OpenConnect `Session authentication will expire at ...` timestamps across English RFC 2822
/// and localized Windows/Linux month names (e.g. `Mon, 28 Dec 2026 02:01:56 UTC` or `Pzt, 28 Ara 2026 02:35:25`).
pub fn parse_session_expiry_epoch_ms(raw: &str) -> Option<i64> {
    use chrono::{NaiveDate, NaiveDateTime, NaiveTime, TimeZone};

    let trimmed = raw.trim();
    if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(trimmed) {
        return Some(dt.timestamp_millis());
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.timestamp_millis());
    }

    let tokens: Vec<&str> = trimmed
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .collect();

    let mut day: Option<u32> = None;
    let mut month: Option<u32> = None;
    let mut year: Option<i32> = None;
    let mut time_opt: Option<NaiveTime> = None;
    let mut is_utc = false;

    for tok in &tokens {
        let low = tok.to_ascii_lowercase();
        if low == "utc" || low == "gmt" || low == "z" {
            is_utc = true;
            continue;
        }
        if tok.contains(':') && time_opt.is_none()
            && let Ok(t) = NaiveTime::parse_from_str(tok, "%H:%M:%S")
                .or_else(|_| NaiveTime::parse_from_str(tok, "%H:%M"))
            {
                time_opt = Some(t);
                continue;
            }
        if month.is_none() {
            let m = match low.as_str() {
                "jan" | "oca" | "ene" | "janv" | "jan." => Some(1),
                "feb" | "sub" | "şub" | "fev" | "fév" | "févr" | "feb." => Some(2),
                "mar" | "mrt" | "mär" | "mars" | "mar." => Some(3),
                "apr" | "nis" | "abr" | "avr" | "apr." => Some(4),
                "may" | "mayis" | "mayıs" | "mai" => Some(5),
                "jun" | "haz" | "juin" | "jun." => Some(6),
                "jul" | "tem" | "juil" | "jul." => Some(7),
                "aug" | "agu" | "ağu" | "ago" | "aou" | "aoû" | "août" => Some(8),
                "sep" | "sept" | "eyl" => Some(9),
                "oct" | "eki" | "okt" => Some(10),
                "nov" | "kas" => Some(11),
                "dec" | "ara" | "dez" | "dic" | "déc" => Some(12),
                _ => None,
            };
            if m.is_some() {
                month = m;
                continue;
            }
        }
        if let Ok(num) = tok.parse::<i32>() {
            if (2020..=2100).contains(&num) && year.is_none() {
                year = Some(num);
            } else if (1..=31).contains(&num) && day.is_none() {
                day = Some(num as u32);
            }
        }
    }

    let date = NaiveDate::from_ymd_opt(year?, month?, day?)?;
    let naive = NaiveDateTime::new(date, time_opt?);
    if is_utc {
        Some(Utc.from_utc_datetime(&naive).timestamp_millis())
    } else {
        Local
            .from_local_datetime(&naive)
            .single()
            .map(|dt| dt.timestamp_millis())
            .or_else(|| Some(Utc.from_utc_datetime(&naive).timestamp_millis()))
    }
}

fn extract_challenge_message(recent: &[String], current: &str) -> String {
    for line in recent.iter().rev().take(5) {
        let l = line.to_ascii_lowercase();
        if l.contains("token") || l.contains("sms") || l.contains("otp") || l.contains("kod") || l.contains("enter") {
            return line.trim_start_matches(['-', ' ']).to_string();
        }
    }
    current.trim_start_matches(['-', ' ']).to_string()
}

fn is_non_prompt_colon_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    line.len() > 100
        || lower.starts_with("post ")
        || lower.starts_with("get ")
        || lower.starts_with("connected to ")
        || lower.starts_with("attempting ")
        || lower.starts_with("got http ")
        || lower.starts_with("ssl ")
        || lower.starts_with("password")
        || lower.starts_with("username")
        || lower.starts_with("gateway:")
        || lower.contains("gateway servers available")
        || lower.contains("https://")
        || lower.contains("pin-sha256:")
}

/// Reads cumulative `(rx_bytes, tx_bytes)` for the active VPN adapter matching `assigned_ip`.
fn read_desktop_vpn_counters(assigned_ip: &str) -> Option<(u64, u64)> {
    #[cfg(windows)]
    {
        use std::net::Ipv4Addr;
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetIfEntry, GetIpAddrTable, MIB_IFROW, MIB_IPADDRTABLE,
        };

        let target_ip: Ipv4Addr = assigned_ip.trim().parse().ok()?;
        let target_dw = u32::from_ne_bytes(target_ip.octets());

        let mut size: u32 = 0;
        unsafe {
            GetIpAddrTable(std::ptr::null_mut(), &mut size, 0);
        }
        if size < std::mem::size_of::<u32>() as u32 {
            return None;
        }
        // Allocate u32-aligned storage so casting to *const MIB_IPADDRTABLE is properly aligned.
        let word_count = (size as usize).div_ceil(std::mem::size_of::<u32>());
        let mut buf = vec![0u32; word_count];
        let mut alloc_bytes = (word_count * std::mem::size_of::<u32>()) as u32;
        let rc = unsafe {
            GetIpAddrTable(buf.as_mut_ptr() as *mut MIB_IPADDRTABLE, &mut alloc_bytes, 0)
        };
        if rc != 0 {
            return None;
        }

        let table = unsafe { &*(buf.as_ptr() as *const MIB_IPADDRTABLE) };
        let header_size = std::mem::offset_of!(MIB_IPADDRTABLE, table);
        let row_size = std::mem::size_of::<windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPADDRROW_XP>();
        let max_rows = (alloc_bytes as usize)
            .saturating_sub(header_size)
            .checked_div(row_size)
            .unwrap_or(0);
        let count = (table.dwNumEntries as usize).min(max_rows);
        let rows_ptr = table.table.as_ptr();
        let mut if_index: Option<u32> = None;
        for i in 0..count {
            let row = unsafe { &*rows_ptr.add(i) };
            if row.dwAddr == target_dw {
                if_index = Some(row.dwIndex);
                break;
            }
        }
        let idx = if_index?;
        // Prefer 64-bit MIB_IF_ROW2 counters via GetIfEntry2 (no 4 GiB wraparound).
        let mut if_row2: windows_sys::Win32::NetworkManagement::IpHelper::MIB_IF_ROW2 =
            unsafe { std::mem::zeroed() };
        if_row2.InterfaceIndex = idx;
        if unsafe {
            windows_sys::Win32::NetworkManagement::IpHelper::GetIfEntry2(&mut if_row2)
        } == 0
        {
            return Some((if_row2.InOctets, if_row2.OutOctets));
        }
        let mut if_row: MIB_IFROW = unsafe { std::mem::zeroed() };
        if_row.dwIndex = idx;
        if unsafe { GetIfEntry(&mut if_row) } == 0 {
            return Some((if_row.dwInOctets as u64, if_row.dwOutOctets as u64));
        }
        None
    }

    #[cfg(target_os = "linux")]
    {
        // Match the exact TUN/GPD interface holding `assigned_ip` first so Docker/WireGuard/OpenVPN
        // interfaces do not corrupt VPN traffic telemetry.
        let mut matched_iface: Option<String> = None;
        if !assigned_ip.is_empty()
            && let Some(ip_bin) = crate::desktop_os::resolve_trusted_linux_bin("ip")
            && let Ok(out) = std::process::Command::new(ip_bin)
                .args(["-4", "-o", "addr", "show"])
                .output()
        {
            let needle = format!(" {assigned_ip}/");
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if line.contains(&needle) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() >= 2 {
                        matched_iface = Some(cols[1].to_string());
                        break;
                    }
                }
            }
        }
        let read_iface = |name: &str| -> Option<(u64, u64)> {
            let base = std::path::Path::new("/sys/class/net").join(name);
            let rx = std::fs::read_to_string(base.join("statistics/rx_bytes"))
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()?;
            let tx = std::fs::read_to_string(base.join("statistics/tx_bytes"))
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()?;
            Some((rx, tx))
        };
        if let Some(ref iface) = matched_iface {
            return read_iface(iface);
        }
        let entries = std::fs::read_dir("/sys/class/net").ok()?;
        let tuns: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with("tun") || n.starts_with("gpd"))
            .collect();
        if tuns.len() == 1 {
            return read_iface(&tuns[0]);
        }
        None
    }

    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/sbin/netstat")
            .args(["-ibn"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 10 && cols[0].starts_with("utun") && cols[3] == assigned_ip {
                let rx = cols[6].parse::<u64>().ok()?;
                let tx = cols[9].parse::<u64>().ok()?;
                return Some((rx, tx));
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_gp_gateway_args_with_tunables() {
        let profile = VpnProfile {
            id: "p1".into(),
            name: "Corp VPN".into(),
            server: "vpn.example.com".into(),
            protocol: VpnProtocol::Gp,
            use_direct_gateway: true,
            auth_group: String::new(),
            username: "alice".into(),
            has_saved_password: true,
            has_totp_secret: false,
            pinned: false,
            environment: String::new(),
            server_cert_pin: String::new(),
            notes: String::new(),
            last_connected_at: None,
            cached_gateways: Vec::new(),
            preferred_gateway: None,
            custom_include_routes: Vec::new(),
            custom_exclude_routes: Vec::new(),
            custom_dns: Vec::new(),
            post_connect_hook: String::new(),
            post_disconnect_hook: String::new(),
            client_cert_path: String::new(),
            has_client_cert_password: false,
            managed: false,
        };
        let settings = AppSettings {
            reported_os: "win".into(),
            force_tcp_transport: true,
            mtu: Some(1380),
            ..AppSettings::default()
        };

        let args = OpenConnectDesktopBackend::build_cli_args(&profile, &settings).unwrap();
        assert!(args.contains(&"--protocol=gp".to_string()));
        assert!(args.contains(&"--usergroup=gateway".to_string()));
        assert!(args.contains(&"--no-dtls".to_string()));
        assert!(args.contains(&"--mtu=1380".to_string()));
        assert_eq!(args.last().unwrap(), "vpn.example.com");
    }

    #[test]
    fn rejects_shell_injection_in_server() {
        let profile = VpnProfile {
            id: "p2".into(),
            name: "Bad".into(),
            server: "vpn.test; calc.exe".into(),
            protocol: VpnProtocol::Anyconnect,
            use_direct_gateway: false,
            auth_group: String::new(),
            username: "alice".into(),
            has_saved_password: false,
            has_totp_secret: false,
            pinned: false,
            environment: String::new(),
            server_cert_pin: String::new(),
            notes: String::new(),
            last_connected_at: None,
            cached_gateways: Vec::new(),
            preferred_gateway: None,
            custom_include_routes: Vec::new(),
            custom_exclude_routes: Vec::new(),
            custom_dns: Vec::new(),
            post_connect_hook: String::new(),
            post_disconnect_hook: String::new(),
            client_cert_path: String::new(),
            has_client_cert_password: false,
            managed: false,
        };
        let settings = AppSettings::default();
        assert!(OpenConnectDesktopBackend::build_cli_args(&profile, &settings).is_err());
    }

    #[test]
    fn builds_direct_single_sms_profile_from_cached_gateway() {
        let portal = VpnProfile {
            id: "p3".into(),
            name: "Portal VPN".into(),
            server: "portal.example.com".into(),
            protocol: VpnProtocol::Gp,
            use_direct_gateway: false,
            auth_group: String::new(),
            username: "alice".into(),
            has_saved_password: true,
            has_totp_secret: false,
            pinned: false,
            environment: String::new(),
            server_cert_pin: "pin-sha256:PORTALPIN==".into(),
            notes: String::new(),
            last_connected_at: None,
            cached_gateways: vec![
                GatewayOption {
                    name: "GW-A".into(),
                    host: "gw-a.example.com".into(),
                    priority: Some(1),
                },
                GatewayOption {
                    name: "BAD".into(),
                    host: "gw.example.com; bad".into(),
                    priority: Some(1),
                },
            ],
            preferred_gateway: Some("GW-A".into()),
            custom_include_routes: Vec::new(),
            custom_exclude_routes: Vec::new(),
            custom_dns: Vec::new(),
            post_connect_hook: String::new(),
            post_disconnect_hook: String::new(),
            client_cert_path: String::new(),
            has_client_cert_password: false,
            managed: false,
        };

        let usable = usable_cached_gateways(&portal);
        assert_eq!(usable.len(), 1);
        assert_eq!(usable[0].host, "gw-a.example.com");

        let direct = build_cached_gateway_profile(&portal, &usable[0]);
        assert!(direct.use_direct_gateway);
        assert_eq!(direct.server, "gw-a.example.com");
        assert!(direct.server_cert_pin.is_empty());

        let args = OpenConnectDesktopBackend::build_cli_args(&direct, &AppSettings::default()).unwrap();
        assert!(args.contains(&"--usergroup=gateway".to_string()));
        assert_eq!(args.last().unwrap(), "gw-a.example.com");

        // When portal server has scheme/port/trailing slash matching the gateway's bare host,
        // both build_cached_gateway_profile and build_cookie_tunnel_args_with_script must keep server_cert_pin!
        let mut decorated_portal = portal.clone();
        decorated_portal.server = "https://gw-a.example.com:443/".into();
        let same_host_direct = build_cached_gateway_profile(&decorated_portal, &usable[0]);
        assert_eq!(same_host_direct.server_cert_pin, "pin-sha256:PORTALPIN==");

        let id = GpClientIdentity::from_settings(&AppSettings::default());
        let cookie_args = OpenConnectDesktopBackend::build_cookie_tunnel_args_with_script(
            "gw-a.example.com",
            &decorated_portal,
            &AppSettings::default(),
            &id,
            None,
        )
        .unwrap();
        assert!(cookie_args.contains(&"--servercert".to_string()));
        assert!(cookie_args.contains(&"pin-sha256:PORTALPIN==".to_string()));
    }

    #[test]
    fn parses_portal_gateway_entries() {
        let gw1 = parse_gateway_entry("  GP-EXT-GW-A (gw-a.example.com) [priority 1]").unwrap();
        assert_eq!(gw1.name, "GP-EXT-GW-A");
        assert_eq!(gw1.host, "gw-a.example.com");
        assert_eq!(gw1.priority, Some(1));

        let gw2 = parse_gateway_entry("  EU-West (eu.example.com)").unwrap();
        assert_eq!(gw2.name, "EU-West");
        assert_eq!(gw2.host, "eu.example.com");
        assert_eq!(gw2.priority, None);

        assert!(parse_gateway_entry("Portal set HIP report interval to 60 minutes).").is_none());
        assert!(parse_gateway_entry("Connected to HTTPS on vpn.example.com with ciphersuite (TLS1.3)").is_none());
    }

    #[test]
    fn validates_custom_ipv4_cidrs_and_rejects_injection() {
        let (ip, pfx, mask) = parse_valid_ipv4_cidr("10.20.0.0/16").unwrap();
        assert_eq!(ip, Ipv4Addr::new(10, 20, 0, 0));
        assert_eq!(pfx, 16);
        assert_eq!(mask, Ipv4Addr::new(255, 255, 0, 0));

        let (ip2, pfx2, mask2) = parse_valid_ipv4_cidr("192.168.1.5").unwrap();
        assert_eq!(ip2, Ipv4Addr::new(192, 168, 1, 5));
        assert_eq!(pfx2, 32);
        assert_eq!(mask2, Ipv4Addr::new(255, 255, 255, 255));

        assert!(parse_valid_ipv4_cidr("10.0.0.0/33").is_none());
        assert!(parse_valid_ipv4_cidr("10.0.0.1; calc.exe").is_none());
        assert!(parse_valid_ipv4("1.1.1.1 & whoami").is_none());
    }

    #[test]
    fn builds_safe_vpnc_wrapper_for_custom_routes_and_dns() {
        let profile = VpnProfile {
            id: "p4".into(),
            name: "Split Corp".into(),
            server: "vpn.example.com".into(),
            protocol: VpnProtocol::Gp,
            use_direct_gateway: true,
            auth_group: String::new(),
            username: "alice".into(),
            has_saved_password: true,
            has_totp_secret: false,
            pinned: false,
            environment: String::new(),
            server_cert_pin: String::new(),
            notes: String::new(),
            last_connected_at: None,
            cached_gateways: Vec::new(),
            preferred_gateway: None,
            custom_include_routes: vec!["10.0.0.0/8".into(), "bad;route".into()],
            custom_exclude_routes: vec!["192.168.1.0/24".into()],
            custom_dns: vec!["10.0.0.53".into(), "1.1.1.1".into()],
            post_connect_hook: String::new(),
            post_disconnect_hook: String::new(),
            client_cert_path: String::new(),
            has_client_cert_password: false,
            managed: false,
        };

        let win_js = build_custom_vpnc_wrapper_content(
            &profile,
            true,
            r"C:\Program Files\OpenConnect\vpnc-script-win.js",
            true,
        )
        .unwrap();
        assert!(!win_js.contains("@echo off"));
        assert!(win_js.contains("WScript.CreateObject(\"WScript.Shell\")"));
        assert!(win_js.contains("[\"10.0.0.0\",\"255.0.0.0\",\"8\"]"));
        assert!(win_js.contains("[\"192.168.1.0\",\"255.255.255.0\",\"24\"]"));
        assert!(win_js.contains("[\"192.168.0.0\",\"255.255.0.0\",\"16\"]"));
        assert!(win_js.contains("[\"172.16.0.0\",\"255.240.0.0\",\"12\"]"));
        assert!(win_js.contains("\"10.0.0.53\",\"1.1.1.1\""));
        assert!(win_js.contains(r#"C:\\Program Files\\OpenConnect\\vpnc-script-win.js"#));
        assert!(!win_js.contains("bad;route"));

        // Hostname & URL normalization for split-include (including internal-only hostnames that don't resolve pre-VPN)
        assert_eq!(
            normalize_route_hostname("https://jira.corp.example/secure/Dashboard.jspa").as_deref(),
            Some("jira.corp.example")
        );
        assert_eq!(
            normalize_route_hostname("http://git.corp.local:8443/").as_deref(),
            Some("git.corp.local")
        );
        assert_eq!(normalize_route_hostname("bad;calc.exe"), None);

        let mut split_host_profile = profile.clone();
        split_host_profile.custom_include_routes = vec!["https://internal-only.gpclient-test.invalid/".into()];
        split_host_profile.custom_exclude_routes.clear();
        split_host_profile.custom_dns.clear();
        let host_js = build_custom_vpnc_wrapper_content(
            &split_host_profile,
            false,
            r"C:\Program Files\OpenConnect\vpnc-script-win.js",
            true,
        )
        .expect("internal-only hostname must still generate Windows split-include wrapper");
        assert!(host_js.contains("var __gpHasCustomInc = true;"));
        assert!(host_js.contains("var __gpIncHosts = [\"internal-only.gpclient-test.invalid\"];"));
        assert!(host_js.contains("Split-DNS context:"));
        assert!(host_js.contains("Remove-DnsClientNrptRule"));
        assert!(!host_js.contains("nslookup"));

        #[cfg(windows)]
        {
            // Verify generated ES3 JScript executes cleanly in real Windows Script Host (cscript.exe)
            let tmp_base = std::env::temp_dir().join("gpclient_test_vpnc_base.js");
            let tmp_wrap = std::env::temp_dir().join("gpclient_test_vpnc_wrap.js");
            std::fs::write(
                &tmp_base,
                "var env = WScript.CreateObject('WScript.Shell').Environment('Process');\r\n\
                 WScript.Echo('INC=' + env('CISCO_SPLIT_INC') + ' DNS=' + env('INTERNAL_IP4_DNS') + ' ADDR0=' + env('CISCO_SPLIT_INC_0_ADDR'));\r\n\
                 WScript.Quit(0);\r\n",
            )
            .expect("write mock base script");
            let live_js = build_custom_vpnc_wrapper_content(
                &split_host_profile,
                false,
                &tmp_base.to_string_lossy(),
                true,
            )
            .unwrap();
            std::fs::write(&tmp_wrap, live_js).expect("write wrapper script");
            let out = std::process::Command::new("cscript.exe")
                .args(["//nologo", &tmp_wrap.to_string_lossy()])
                .env("reason", "connect")
                .env("TUNIDX", "20")
                .env("INTERNAL_IP4_ADDRESS", "10.10.0.42")
                .env("INTERNAL_IP4_DNS", "10.0.0.53 10.0.0.54")
                .output()
                .expect("run cscript.exe");
            let _ = std::fs::remove_file(&tmp_base);
            let _ = std::fs::remove_file(&tmp_wrap);
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success(),
                "cscript wrapper failed: stdout={stdout} stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(
                stdout.contains("INC=2 DNS= ADDR0=10.0.0.53"),
                "unexpected wrapper env passed to base script: {stdout}"
            );
            let parsed_ctx = stdout
                .lines()
                .find_map(parse_split_dns_context_line)
                .expect("wrapper must emit parseable Split-DNS context line on reason=connect");
            assert_eq!(parsed_ctx.tun_idx, 20);
            assert_eq!(parsed_ctx.vpn_ip, Ipv4Addr::new(10, 10, 0, 42));
            assert_eq!(
                parsed_ctx.dns_servers,
                vec![
                    Ipv4Addr::new(10, 0, 0, 53),
                    Ipv4Addr::new(10, 0, 0, 54)
                ]
            );

            // Also verify allow_lan-only mode appends to server-pushed CISCO_SPLIT_EXC and preserves VPN DNS
            let mut lan_profile = profile.clone();
            lan_profile.custom_include_routes.clear();
            lan_profile.custom_exclude_routes.clear();
            lan_profile.custom_dns.clear();
            let lan_js = build_custom_vpnc_wrapper_content(
                &lan_profile,
                true,
                &tmp_base.to_string_lossy(),
                true,
            )
            .unwrap();
            std::fs::write(
                &tmp_base,
                "var env = WScript.CreateObject('WScript.Shell').Environment('Process');\r\n\
                 WScript.Echo('EXC=' + env('CISCO_SPLIT_EXC') + ' DNS=' + env('INTERNAL_IP4_DNS') + ' EXC1=' + env('CISCO_SPLIT_EXC_1_ADDR'));\r\n\
                 WScript.Quit(0);\r\n",
            )
            .expect("write mock lan base script");
            std::fs::write(&tmp_wrap, lan_js).expect("write lan wrapper script");
            let lan_out = std::process::Command::new("cscript.exe")
                .args(["//nologo", &tmp_wrap.to_string_lossy()])
                .env("reason", "pre-init")
                .env("CISCO_SPLIT_EXC", "1")
                .env("CISCO_SPLIT_EXC_0_ADDR", "52.112.0.0")
                .env("INTERNAL_IP4_DNS", "10.0.0.53")
                .output()
                .expect("run cscript.exe for allow_lan");
            let _ = std::fs::remove_file(&tmp_base);
            let _ = std::fs::remove_file(&tmp_wrap);
            let lan_stdout = String::from_utf8_lossy(&lan_out.stdout);
            assert!(lan_out.status.success(), "cscript allow_lan failed: {lan_stdout}");
            assert!(
                lan_stdout.contains("EXC=4 DNS=10.0.0.53 EXC1=192.168.0.0"),
                "unexpected allow_lan wrapper env: {lan_stdout}"
            );
        }

        let unix_sh = build_custom_vpnc_wrapper_content(
            &profile,
            false,
            "/usr/share/vpnc-scripts/vpnc-script",
            false,
        )
        .unwrap();
        assert!(unix_sh.contains("export CISCO_SPLIT_INC=1"));
        assert!(unix_sh.contains("export INTERNAL_IP4_DNS=\"10.0.0.53 1.1.1.1\""));
        assert!(unix_sh.contains("exec '/usr/share/vpnc-scripts/vpnc-script' \"$@\""));
        assert!(!unix_sh.contains("172.16.0.0"));

        // Verify POSIX single-quoting neutralizes shell command substitution inside base_script
        let unix_inj = build_custom_vpnc_wrapper_content(
            &profile,
            false,
            "/tmp/$(id)/vpnc'script",
            false,
        )
        .unwrap();
        assert!(unix_inj.contains("exec '/tmp/$(id)/vpnc'\\''script' \"$@\""));

        assert!(is_valid_route_hostname("jira.company.com"));
        assert!(is_valid_route_hostname("git-01.internal.corp"));
        assert!(!is_valid_route_hostname("bad;calc.exe"));
        assert!(!is_valid_route_hostname("https://jira.company.com"));
        assert!(!is_valid_route_hostname("localhost"));
    }

    #[test]
    fn parses_live_tunnel_inspector_metadata_from_openconnect_output() {
        let mut st = VpnStatusSnapshot::default();
        assert!(apply_openconnect_inspector_line(
            &mut st,
            "Public VPN Gateway Address: 203.0.113.42"
        ));
        assert!(apply_openconnect_inspector_line(&mut st, "MTU: 1326"));
        assert!(apply_openconnect_inspector_line(
            &mut st,
            "Configured 2 DNS servers: 10.0.0.53 10.0.0.54"
        ));
        assert!(apply_openconnect_inspector_line(
            &mut st,
            "Configured Legacy IP split-include route: 10.0.0.0/8"
        ));
        assert!(apply_openconnect_inspector_line(
            &mut st,
            "Configured Legacy IP split-exclude route: 192.168.0.0/16"
        ));
        assert!(apply_openconnect_inspector_line(
            &mut st,
            "Session authentication will expire at Mon, 28 Dec 2026 02:01:56 UTC"
        ));

        assert_eq!(st.gateway_ip, "203.0.113.42");
        assert_eq!(st.mtu, Some(1326));
        assert_eq!(st.dns_servers, vec!["10.0.0.53", "10.0.0.54"]);
        assert_eq!(st.include_routes, vec!["10.0.0.0/8"]);
        assert_eq!(st.exclude_routes, vec!["192.168.0.0/16"]);
        assert_eq!(
            st.session_expires_at.as_deref(),
            Some("Mon, 28 Dec 2026 02:01:56 UTC")
        );
    }

    #[test]
    fn sanitizes_reported_os_and_rejects_option_injection_in_file_paths() {
        assert_eq!(safe_reported_os("win"), "win");
        assert_eq!(safe_reported_os("mac"), "mac");
        assert_eq!(safe_reported_os("win;calc.exe"), "linux");
        assert!(is_safe_file_arg(r"C:\Certs\client.p12"));
        assert!(!is_safe_file_arg("--script=evil.sh"));
        assert!(!is_safe_file_arg("cert.pem\n--script=evil.sh"));
        assert!(!is_safe_file_arg(r#"C:\Certs\foo" --script=evil.js"#));
    }

    #[test]
    fn builds_proxy_arg_and_parses_localized_session_expiry() {
        let mut settings = AppSettings {
            proxy_url: "socks5://127.0.0.1:1080".to_string(),
            ..AppSettings::default()
        };
        let profile = VpnProfile {
            id: "p1".to_string(),
            name: "Corp".to_string(),
            server: "vpn.example.com".to_string(),
            protocol: VpnProtocol::Gp,
            use_direct_gateway: true,
            auth_group: String::new(),
            username: "alice".to_string(),
            has_saved_password: true,
            has_totp_secret: false,
            pinned: false,
            environment: String::new(),
            server_cert_pin: String::new(),
            notes: String::new(),
            last_connected_at: None,
            cached_gateways: Vec::new(),
            preferred_gateway: None,
            custom_include_routes: Vec::new(),
            custom_exclude_routes: Vec::new(),
            custom_dns: Vec::new(),
            post_connect_hook: String::new(),
            post_disconnect_hook: String::new(),
            client_cert_path: r"C:\Certs\corp-user.p12".to_string(),
            has_client_cert_password: true,
            managed: false,
        };
        let args = OpenConnectDesktopBackend::build_cli_args(&profile, &settings).unwrap();
        assert!(args.iter().any(|a| a == "--proxy=socks5://127.0.0.1:1080"));
        assert!(args.iter().any(|a| a == "--certificate"));
        assert!(args.iter().any(|a| a == r"C:\Certs\corp-user.p12"));

        // Credentialed proxy URLs must NOT appear in CLI argv (passed via https_proxy child env)
        settings.proxy_url = "http://alice:SuperSecret@proxy.corp.local:8080".to_string();
        let cred_args = OpenConnectDesktopBackend::build_cli_args(&profile, &settings).unwrap();
        assert!(!cred_args.iter().any(|a| a.contains("SuperSecret") || a.starts_with("--proxy")));
        assert_eq!(
            proxy_env_for_openconnect(&settings.proxy_url).unwrap().as_deref(),
            Some("http://alice:SuperSecret@proxy.corp.local:8080")
        );

        settings.proxy_url = "http://proxy:8080; calc.exe".to_string();
        assert!(OpenConnectDesktopBackend::build_cli_args(&profile, &settings).is_err());

        let utc_ms = parse_session_expiry_epoch_ms("Mon, 28 Dec 2026 02:01:56 UTC").unwrap();
        assert!(utc_ms > 1_790_000_000_000);
        let tr_ms = parse_session_expiry_epoch_ms("Pzt, 28 Ara 2026 02:35:25 GMT").unwrap();
        assert!(tr_ms > utc_ms);

        // Broken MSVCRT timezone byte (U+FFFD) must still parse cleanly and never leak U+FFFD into session_expires_at
        let mut st = VpnStatusSnapshot::default();
        assert!(apply_openconnect_inspector_line(
            &mut st,
            "Session authentication will expire at Pzt, 28 Ara 2026 01:25:41 T\u{FFFD}rkiye Standart Saati"
        ));
        assert!(st.session_expires_at_epoch_ms.is_some());
        let formatted = st.session_expires_at.unwrap();
        assert!(!formatted.contains('\u{FFFD}'));
        assert!(formatted.contains("2026-12-28"));
    }

    #[test]
    fn suppresses_portal_fallback_on_dns_or_connect_error_and_allows_real_portal_fallback() {
        // Exact user log sequence: POST /ssl-vpn/prelogin.esp printed BEFORE getaddrinfo failed
        assert!(!should_fallback_direct_gateway_to_portal(
            true,  // is_gp_direct_gateway
            false, // saw_gateway_missing
            true,  // saw_ssl_vpn_prelogin
            false, // saw_https_connected
            true,  // saw_dns_or_connect_error
        ));

        // Even without explicit error flag, never fall back if HTTPS was never established
        assert!(!should_fallback_direct_gateway_to_portal(
            true, false, true, false, false
        ));

        // Real Portal-only server configured as Direct Gateway: HTTPS connected + gateway missing / prelogin failed
        assert!(should_fallback_direct_gateway_to_portal(
            true, true, true, true, false
        ));
        assert!(should_fallback_direct_gateway_to_portal(
            true, false, true, true, false
        ));

        // Non-GP or already Portal mode never triggers DirectGatewayToPortal fallback
        assert!(!should_fallback_direct_gateway_to_portal(
            false, true, true, true, false
        ));

        let (is_dns, dns_msg) = classify_openconnect_connect_error(
            "getaddrinfo failed for host 'vpn.corp.example': Bilinen böyle bir ana bilgisayar yok.",
        )
        .expect("should classify getaddrinfo DNS failure");
        assert!(is_dns);
        assert!(dns_msg.contains("DNS lookup failed for vpn.corp.example"));
        assert!(dns_msg.contains("Bilinen böyle bir ana bilgisayar yok."));

        let (is_dns2, https_msg) = classify_openconnect_connect_error(
            "Failed to open HTTPS connection to vpn.corp.example",
        )
        .expect("should classify HTTPS connect failure");
        assert!(!is_dns2);
        assert!(https_msg.contains("Could not open HTTPS connection"));

        assert!(is_openconnect_https_established(
            "connected to https on vpn.example.com with ciphersuite (tls1.3)"
        ));
        assert!(!is_openconnect_https_established(
            "post https://vpn.corp.example/ssl-vpn/prelogin.esp?tmp=tmp"
        ));
    }

    #[test]
    fn parses_split_dns_context_and_rfc1035_dns_packets() {
        // Parse clean line and line concatenated with cscript copyright banner
        let ctx = parse_split_dns_context_line(
            "Telif Hakkı (C) Microsoft Corporation.[GPClient Open] Split-DNS context: tun=20 ip=10.10.0.42 dns=10.0.0.53,10.0.0.54",
        )
        .expect("should parse prefixed Split-DNS context line");
        assert_eq!(ctx.tun_idx, 20);
        assert_eq!(ctx.vpn_ip, Ipv4Addr::new(10, 10, 0, 42));
        assert_eq!(
            ctx.dns_servers,
            vec![
                Ipv4Addr::new(10, 0, 0, 53),
                Ipv4Addr::new(10, 0, 0, 54),
            ]
        );
        assert!(parse_split_dns_context_line("[GPClient Open] Split-DNS context: tun=20 ip=10.10.0.42 dns=").is_none());

        // Build standard RFC 1035 A query
        let query = build_dns_a_query(0x1234, "jira.corp.example").expect("valid query");
        assert_eq!(&query[0..6], &[0x12, 0x34, 0x01, 0x00, 0x00, 0x01]);
        assert_eq!(&query[query.len() - 4..], &[0x00, 0x01, 0x00, 0x01]);
        assert!(build_dns_a_query(1, "").is_none());

        // Build synthetic DNS response: Question jira.corp.example
        // Answer 1: CNAME -> jira-int.corp.example (using 0xC0 pointer to "corp.example" at offset 17)
        // Answer 2: A -> 10.200.14.25
        // Answer 3: A -> 10.200.14.26
        // Answer 4: A -> 0.0.0.0 (ignored)
        // Answer 5: A -> 10.200.14.25 (duplicate, deduplicated)
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x1234u16.to_be_bytes()); // tx_id
        resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, RCODE=0
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        resp.extend_from_slice(&5u16.to_be_bytes()); // ANCOUNT=5
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT=0
        // Question at offset 12: 4 "jira" (12..17), 4 "corp" (17..22), 7 "example" (22..30), 0 (30)
        resp.extend_from_slice(&[4]);
        resp.extend_from_slice(b"jira");
        let corp_offset = resp.len();
        assert_eq!(corp_offset, 17);
        resp.extend_from_slice(&[4]);
        resp.extend_from_slice(b"corp");
        resp.extend_from_slice(&[7]);
        resp.extend_from_slice(b"example");
        resp.push(0);
        resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

        // Answer 1: CNAME with compressed owner name (0xC0 0x0C) and compressed RDATA ("jira-int" + 0xC0 0x11)
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&[0x00, 0x05, 0x00, 0x01]); // TYPE=CNAME, CLASS=IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
        let cname_rdata: Vec<u8> = [
            &[8u8][..],
            b"jira-int",
            &[0xC0, corp_offset as u8],
        ]
        .concat();
        resp.extend_from_slice(&(cname_rdata.len() as u16).to_be_bytes());
        let cname_target_offset = resp.len();
        resp.extend_from_slice(&cname_rdata);

        // Answers 2..5: A records pointing to CNAME target
        for ip in [
            [10u8, 200, 14, 25],
            [10, 200, 14, 26],
            [0, 0, 0, 0],
            [10, 200, 14, 25],
        ] {
            resp.extend_from_slice(&[0xC0, cname_target_offset as u8]);
            resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // TYPE=A, CLASS=IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
            resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH=4
            resp.extend_from_slice(&ip);
        }

        let parsed = parse_dns_a_response(&resp, 0x1234).expect("valid DNS A+CNAME response");
        assert_eq!(
            parsed.ips,
            vec![
                Ipv4Addr::new(10, 200, 14, 25),
                Ipv4Addr::new(10, 200, 14, 26),
            ]
        );
        assert_eq!(parsed.cnames, vec!["jira-int.corp.example".to_string()]);

        // Reject mismatched tx_id and non-zero RCODE (NXDOMAIN)
        assert!(parse_dns_a_response(&resp, 0x9999).is_none());
        let mut nxdomain = resp.clone();
        nxdomain[3] = 0x83; // RCODE=3
        assert!(parse_dns_a_response(&nxdomain, 0x1234).is_none());

        // Guard against compression pointer loops
        let mut loop_pkt = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01,
        ];
        assert!(parse_dns_a_response(&loop_pkt, 0x1234).is_none());
        loop_pkt.clear();

        // Verify NRPT PowerShell script safely scopes only valid hostnames and flushes DNS cache
        let ps = build_windows_nrpt_apply_script(
            &[
                "jira.corp.example".to_string(),
                "bad;calc.exe".to_string(),
            ],
            &[
                Ipv4Addr::new(10, 0, 0, 53),
                Ipv4Addr::new(10, 0, 0, 54),
            ],
        );
        assert!(ps.contains("Remove-DnsClientNrptRule"));
        assert!(ps.contains("Add-DnsClientNrptRule -Namespace 'jira.corp.example' -NameServers @('10.0.0.53','10.0.0.54') -Comment 'GPClientOpen'"));
        assert!(ps.contains("Clear-DnsClientCache"));
        assert!(!ps.contains("calc.exe"));
    }

    #[test]
    fn handle_exit_transitions_disconnecting_to_disconnected_for_matching_generation() {
        let storage = Arc::new(StorageManager::new());
        let backend = OpenConnectDesktopBackend::new(storage);
        let active_gen = {
            let mut rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.session_generation = 7;
            rt.user_requested_disconnect = true;
            rt.status.state = VpnState::Disconnecting;
            rt.status.assigned_ip = "10.44.1.10".to_string();
            rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis() - 5000);
            rt.active_gp_hip_ctx = Some((
                "gw.example.com".to_string(),
                "authcookie=secret".to_string(),
                gp_auth::GpClientIdentity::from_settings(&AppSettings::default()),
                false,
            ));
            rt.session_generation
        };

        // Stale generation must be ignored without clearing current state
        backend.handle_exit(active_gen - 1, 0);
        assert_eq!(backend.status().state, VpnState::Disconnecting);

        // Matching generation must complete cleanup and transition cleanly to Disconnected
        backend.handle_exit(active_gen, 0);
        let final_status = backend.status();
        assert_eq!(final_status.state, VpnState::Disconnected);
        assert!(final_status.assigned_ip.is_empty());
        let rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
        assert!(rt.active_gp_hip_ctx.is_none());
        assert_eq!(rt.session_generation, active_gen + 1);
    }

    #[test]
    fn rejects_leading_dash_cert_pin_and_unix_proxy_hostname_only_include() {
        let mut profile = VpnProfile {
            id: "test-pin".into(),
            name: "Pin Test".into(),
            server: "vpn.example.com".into(),
            protocol: VpnProtocol::Gp,
            use_direct_gateway: false,
            auth_group: String::new(),
            username: "alice".into(),
            has_saved_password: false,
            has_totp_secret: false,
            pinned: false,
            environment: String::new(),
            server_cert_pin: "--script=/tmp/evil.sh".into(),
            notes: String::new(),
            last_connected_at: None,
            cached_gateways: Vec::new(),
            preferred_gateway: None,
            custom_include_routes: Vec::new(),
            custom_exclude_routes: Vec::new(),
            custom_dns: Vec::new(),
            post_connect_hook: String::new(),
            post_disconnect_hook: String::new(),
            client_cert_path: String::new(),
            has_client_cert_password: false,
            managed: false,
        };
        let settings = AppSettings::default();
        let err = OpenConnectDesktopBackend::build_cli_args(&profile, &settings).unwrap_err();
        assert!(err.contains("certificate fingerprint"));

        profile.server_cert_pin = "pin-sha256:AAAA1111bbbb2222".into();
        assert!(OpenConnectDesktopBackend::build_cli_args(&profile, &settings).is_ok());

        // Unix with skip_local_dns=true and only hostname custom_include_routes must NOT emit CISCO_SPLIT_INC=0
        profile.custom_include_routes = vec!["jira.corp.example".to_string()];
        let unix_wrapper = build_custom_vpnc_wrapper_content_ex(
            &profile,
            false,
            "/etc/vpnc/vpnc-script",
            false,
            true,
            None,
        );
        assert!(unix_wrapper.is_none());

        // submit_sms and select_gateway must reject embedded CR/LF stdin injection
        let storage = Arc::new(StorageManager::new());
        let backend = OpenConnectDesktopBackend::new(storage);
        assert!(backend.submit_sms("123456\nyes").is_err());
        assert!(backend.select_gateway("GW-A\r\nyes").is_err());

        // cancel_saml must set user_requested_disconnect so fail_native_auth stays Disconnected
        let (tx, _rx) = mpsc::channel();
        {
            let mut rt = backend.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.native_auth_active = true;
            rt.native_saml_tx = Some(tx);
            rt.status.state = VpnState::WaitingForSaml;
        }
        backend.cancel_saml();
        backend.fail_native_auth("SAML sign-in cancelled.".to_string());
        assert_eq!(backend.status().state, VpnState::Disconnected);
    }

    #[test]
    fn v1_9_14_wrapped_cookie_tails_and_csd_wrapper_guards() {
        // Short 1-15 char wrapped cookie tail lines must also be suppressed after cookie line
        assert!(is_wrapped_cookie_continuation("AbCd123"));
        assert!(is_wrapped_cookie_continuation("a9+b/="));
        assert!(!is_wrapped_cookie_continuation("Connected to 10.0.0.1"));
        assert!(!is_wrapped_cookie_continuation("POST https://vpn.example.com/"));

        // Windows C:\Windows system binaries (or Unix shells) must never be trusted as CSD wrappers
        #[cfg(windows)]
        assert!(!is_trusted_csd_wrapper(r"C:\Windows\System32\cmd.exe"));
        #[cfg(unix)]
        assert!(!is_trusted_csd_wrapper("/bin/sh"));
    }
}
