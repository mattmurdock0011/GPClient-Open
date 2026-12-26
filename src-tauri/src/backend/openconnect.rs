use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use regex::Regex;

use crate::backend::VpnBackend;
use crate::models::{
    AppSettings, GatewayOption, HipPreviewReport, LogEntry, VpnProfile, VpnProtocol, VpnState,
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
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.\-:/_]+$").unwrap());
static SAFE_TOKEN_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^[^\r\n"'`;&|<>]+$"#).unwrap());
static PASSWORD_PROMPT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)Password\s*:\s*$").unwrap());
static GENERIC_OTP_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:Response|Answer|Code|PIN|Verification|Challenge)\s*:\s*$").unwrap()
});
static GATEWAY_ENTRY_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*([^\s(][^()]*?)\s+\(([^)\s]+)\)(?:\s+\[priority\s+(\d+)\])?\s*$").unwrap()
});
static GATEWAY_PROMPT_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^GATEWAY:\s*\[([^\]]+)\]\s*:?\s*$").unwrap());

pub type StateCallback = Arc<dyn Fn(VpnStatusSnapshot) + Send + Sync>;
pub type LogCallback = Arc<dyn Fn(LogEntry) + Send + Sync>;

struct SessionRuntime {
    #[cfg(windows)]
    process: Option<Arc<ConPtyProcess>>,
    #[cfg(not(windows))]
    process: Option<Arc<UnixPtyProcess>>,

    status: VpnStatusSnapshot,
    line_buffer: String,
    recent_lines: Vec<String>,
    logs: Vec<LogEntry>,

    active_profile: Option<VpnProfile>,
    active_settings: Option<AppSettings>,
    auto_portal_fallback_attempted: bool,
    saw_ssl_vpn_prelogin: bool,
    saw_gateway_missing: bool,

    // Kept in memory only during active handshake (cleared on Connected/Error/Disconnect)
    pending_password: String,
    session_password: String,
    password_sent: bool,
    password_sent_at: Option<Instant>,
    sms_prompt_active: bool,
    sms_submitted: bool,
    sms_submitted_at: Option<Instant>,
    cert_prompt_active: bool,

    discovered_gateways: Vec<GatewayOption>,
    gateway_prompt_active: bool,
    gateway_selected: bool,
    gateway_selected_at: Option<Instant>,

    user_requested_disconnect: bool,
    last_cert_pin: String,
}

impl Default for SessionRuntime {
    fn default() -> Self {
        Self {
            process: None,
            status: VpnStatusSnapshot::default(),
            line_buffer: String::new(),
            recent_lines: Vec::new(),
            logs: Vec::new(),
            active_profile: None,
            active_settings: None,
            auto_portal_fallback_attempted: false,
            saw_ssl_vpn_prelogin: false,
            saw_gateway_missing: false,
            pending_password: String::new(),
            session_password: String::new(),
            password_sent: false,
            password_sent_at: None,
            sms_prompt_active: false,
            sms_submitted: false,
            sms_submitted_at: None,
            cert_prompt_active: false,
            discovered_gateways: Vec::new(),
            gateway_prompt_active: false,
            gateway_selected: false,
            gateway_selected_at: None,
            user_requested_disconnect: false,
            last_cert_pin: String::new(),
        }
    }
}

pub struct OpenConnectDesktopBackend {
    runtime: Arc<Mutex<SessionRuntime>>,
    storage: Arc<StorageManager>,
    on_state: Mutex<Option<StateCallback>>,
    on_log: Mutex<Option<LogCallback>>,
}

impl OpenConnectDesktopBackend {
    pub fn new(storage: Arc<StorageManager>) -> Arc<Self> {
        Arc::new(Self {
            runtime: Arc::new(Mutex::new(SessionRuntime::default())),
            storage,
            on_state: Mutex::new(None),
            on_log: Mutex::new(None),
        })
    }

    pub fn set_callbacks(&self, on_state: StateCallback, on_log: LogCallback) {
        *self.on_state.lock().unwrap() = Some(on_state);
        *self.on_log.lock().unwrap() = Some(on_log);
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.runtime.lock().unwrap().logs.clone()
    }

    pub fn clear_logs(&self) {
        self.runtime.lock().unwrap().logs.clear();
    }

    pub fn build_cli_args(profile: &VpnProfile, settings: &AppSettings) -> Result<Vec<String>, String> {
        let server = profile.server.trim();
        let username = profile.username.trim();
        let cert_pin = profile.server_cert_pin.trim();
        let auth_group = profile.auth_group.trim();

        if server.is_empty() || !SAFE_SERVER_REGEX.is_match(server) {
            return Err("Geçerli bir VPN sunucu adresi girin (örn: vpn.example.com).".to_string());
        }
        if username.is_empty() || !SAFE_TOKEN_REGEX.is_match(username) {
            return Err("Geçerli bir kullanıcı adı girin.".to_string());
        }
        if !cert_pin.is_empty() && !SAFE_TOKEN_REGEX.is_match(cert_pin) {
            return Err("Geçersiz sertifika parmak izi formatı.".to_string());
        }
        if !auth_group.is_empty() && !SAFE_TOKEN_REGEX.is_match(auth_group) {
            return Err("Geçersiz kimlik grubu formatı.".to_string());
        }

        let mut args = vec![
            format!("--protocol={}", profile.protocol.as_cli_arg()),
            format!("--os={}", settings.reported_os),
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
        if settings.disable_xml_post {
            args.push("--no-xmlpost".to_string());
        }
        if settings.reconnect_timeout > 0 && settings.reconnect_timeout != 300 {
            args.push(format!("--reconnect-timeout={}", settings.reconnect_timeout));
        }
        if let Some(mtu) = settings.mtu {
            if (576..=1500).contains(&mtu) {
                args.push(format!("--mtu={mtu}"));
            }
        }
        if let Some(dpd) = settings.dpd_interval {
            if dpd >= 10 {
                args.push(format!("--force-dpd={dpd}"));
            }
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
        if settings.client_cert_enabled && !settings.client_cert_path.trim().is_empty() {
            args.push("--certificate".to_string());
            args.push(settings.client_cert_path.trim().to_string());
        }
        if settings.hip_enabled
            && settings.hip_generation_mode == "custom_script"
            && !settings.hip_script_path.trim().is_empty()
        {
            args.push("--csd-wrapper".to_string());
            args.push(settings.hip_script_path.trim().to_string());
        }

        match settings.log_level.as_str() {
            "debug" => args.push("-v".to_string()),
            "trace" => args.push("-vv".to_string()),
            _ => {}
        }

        args.push(server.to_string());
        Ok(args)
    }

    pub fn generate_hip_preview(&self) -> HipPreviewReport {
        let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let os_name = std::env::consts::OS.to_string();
        let arch = std::env::consts::ARCH.to_string();
        let host_name = std::env::var("COMPUTERNAME")
            .or_else(|_| std::env::var("HOSTNAME"))
            .unwrap_or_else(|_| "workstation".to_string());

        let xml_preview = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<hip-report name=\"hip-report\">\n\
  <generate-time>{now}</generate-time>\n\
  <host-info>\n\
    <os>{os_name}</os>\n\
    <arch>{arch}</arch>\n\
    <host-name>{host_name}</host-name>\n\
    <client-version>GPClient Open 1.0.1</client-version>\n\
  </host-info>\n\
</hip-report>"
        );

        HipPreviewReport {
            generated_at: now,
            os_name,
            host_name,
            architecture: arch,
            xml_preview,
        }
    }

    fn emit_log(&self, level: &str, message: String) {
        let entry = LogEntry {
            timestamp: Local::now().format("%H:%M:%S").to_string(),
            level: level.to_string(),
            message: message.clone(),
        };
        {
            let mut rt = self.runtime.lock().unwrap();
            rt.logs.push(entry.clone());
            if rt.logs.len() > 600 {
                let drain_count = rt.logs.len() - 500;
                rt.logs.drain(0..drain_count);
            }
        }
        self.storage.append_log_line(level, &message);
        if let Some(cb) = self.on_log.lock().unwrap().as_ref() {
            cb(entry);
        }
    }

    fn emit_state(&self, snapshot: VpnStatusSnapshot) {
        if let Some(cb) = self.on_state.lock().unwrap().as_ref() {
            cb(snapshot);
        }
    }

    fn start_process_internal(
        self: &Arc<Self>,
        profile: &VpnProfile,
        password: String,
        settings: &AppSettings,
        is_portal_fallback: bool,
    ) -> Result<(), String> {
        let oc_path = settings.openconnect_path.trim().to_string();
        if !Path::new(&oc_path).exists() && cfg!(windows) {
            return Err(format!("openconnect.exe bulunamadı: {oc_path}"));
        }

        let args = OpenConnectDesktopBackend::build_cli_args(profile, settings)?;

        {
            let mut rt = self.runtime.lock().unwrap();
            if !is_portal_fallback {
                if let Some(p) = &rt.process {
                    if p.is_running() {
                        return Err("Zaten aktif bir VPN bağlantısı var.".to_string());
                    }
                }
            }

            rt.line_buffer.clear();
            rt.recent_lines.clear();
            rt.active_profile = Some(profile.clone());
            rt.active_settings = Some(settings.clone());
            rt.auto_portal_fallback_attempted = is_portal_fallback;
            rt.saw_ssl_vpn_prelogin = false;
            rt.saw_gateway_missing = false;

            rt.pending_password = password.clone();
            rt.session_password = password;
            rt.password_sent = false;
            rt.password_sent_at = None;
            rt.sms_prompt_active = false;
            rt.sms_submitted = false;
            rt.sms_submitted_at = None;
            rt.cert_prompt_active = false;

            rt.discovered_gateways.clear();
            rt.gateway_prompt_active = false;
            rt.gateway_selected = false;
            rt.gateway_selected_at = None;

            rt.user_requested_disconnect = false;
            rt.last_cert_pin.clear();

            rt.status = VpnStatusSnapshot {
                state: VpnState::Connecting,
                message: if is_portal_fallback {
                    format!("{} Portal modunda yeniden bağlanılıyor...", profile.server)
                } else {
                    format!("{} sunucusuna bağlanılıyor...", profile.server)
                },
                active_profile_id: Some(profile.id.clone()),
                active_server: profile.server.clone(),
                assigned_ip: String::new(),
                tunnel_protocol: String::new(),
                connected_at_epoch_ms: None,
                pending_sms_prompt: None,
                pending_cert_server: None,
                pending_cert_pin: None,
                pending_gateways: Vec::new(),
            };
        }

        let snap = self.status();
        self.emit_state(snap);

        let args_display = args.join(" ");
        self.emit_log("INFO", format!("[GPClient Open] Başlatılıyor: openconnect {args_display}"));

        let backend_chunk = Arc::clone(self);
        let backend_exit = Arc::clone(self);

        #[cfg(windows)]
        let proc = {
            let quoted_args: String = args
                .iter()
                .map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.clone() })
                .collect::<Vec<_>>()
                .join(" ");

            ConPtyProcess::spawn(
                &oc_path,
                &quoted_args,
                move |chunk| backend_chunk.handle_chunk(chunk),
                move |code| backend_exit.handle_exit(code),
            )?
        };

        #[cfg(not(windows))]
        let proc = UnixPtyProcess::spawn(
            &oc_path,
            &args,
            move |chunk| backend_chunk.handle_chunk(chunk),
            move |code| backend_exit.handle_exit(code),
        )?;

        self.runtime.lock().unwrap().process = Some(proc);
        Ok(())
    }

    fn handle_chunk(self: &Arc<Self>, chunk: String) {
        let (completed_lines, partial_line) = {
            let mut rt = self.runtime.lock().unwrap();
            rt.line_buffer.push_str(&chunk);
            let mut completed = Vec::new();
            if let Some(last_nl) = rt.line_buffer.rfind('\n') {
                let complete_part = rt.line_buffer[..last_nl].to_string();
                let remainder = rt.line_buffer[last_nl + 1..].to_string();
                rt.line_buffer = remainder;

                for raw in complete_part.split('\n') {
                    let trimmed = raw.trim_end().to_string();
                    if !trimmed.trim().is_empty() {
                        rt.recent_lines.push(trimmed.clone());
                        if rt.recent_lines.len() > 30 {
                            rt.recent_lines.remove(0);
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
        if !is_partial {
            self.emit_log("INFO", line.to_string());
        }

        let lower = line.to_ascii_lowercase();

        if lower.contains("/ssl-vpn/prelogin.esp") {
            self.runtime.lock().unwrap().saw_ssl_vpn_prelogin = true;
        }
        if lower.contains("globalprotect gateway does not exist") {
            self.runtime.lock().unwrap().saw_gateway_missing = true;
        }

        if let Some(cap) = CERT_PIN_REGEX.captures(line) {
            if let Some(pin) = cap.get(1) {
                self.runtime.lock().unwrap().last_cert_pin = pin.as_str().to_string();
            }
        }

        // Capture available gateways listed by portal before the selection prompt:
        //   GP-EXT-GW-GBZ (vpnextportal-gw-gbz.turkcell.com.tr) [priority 1]
        if !is_partial {
            if let Some(gw) = parse_gateway_entry(line) {
                let mut rt = self.runtime.lock().unwrap();
                if !rt.discovered_gateways.iter().any(|g| g.name == gw.name) {
                    rt.discovered_gateways.push(gw);
                }
            }
        }

        // 1. Certificate verification prompt
        if lower.contains("enter 'yes' to accept") {
            let snapshot_opt = {
                let mut rt = self.runtime.lock().unwrap();
                if rt.cert_prompt_active {
                    None
                } else {
                    rt.cert_prompt_active = true;
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    rt.status.state = VpnState::WaitingForCertApproval;
                    rt.status.message = "Sunucu sertifika onayı bekleniyor.".to_string();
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
                AutoPick(Vec<GatewayOption>),
                ManualPrompt(VpnStatusSnapshot),
            }

            let action = {
                let mut rt = self.runtime.lock().unwrap();
                let recently_selected = rt.gateway_selected
                    && rt
                        .gateway_selected_at
                        .map(|t| t.elapsed().as_millis() < 2000)
                        .unwrap_or(false);

                if rt.gateway_prompt_active || recently_selected || rt.user_requested_disconnect {
                    GatewayAction::Ignore
                } else {
                    if let Some(cap) = GATEWAY_PROMPT_REGEX.captures(line) {
                        if let Some(list_str) = cap.get(1) {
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
                            rt.status.message = "En hızlı gateway otomatik seçiliyor...".to_string();
                            GatewayAction::AutoPick(rt.discovered_gateways.clone())
                        } else {
                            rt.status.state = VpnState::WaitingForGatewaySelection;
                            rt.status.message = "Bağlanılacak GlobalProtect gateway'ini seçin.".to_string();
                            rt.status.pending_gateways = rt.discovered_gateways.clone();
                            GatewayAction::ManualPrompt(rt.status.clone())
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
                    self.emit_state(snap);
                }
                GatewayAction::AutoPick(gateways) => {
                    if is_partial {
                        self.emit_log("INFO", line.to_string());
                    }
                    self.emit_state(self.status());
                    let backend = Arc::clone(self);
                    std::thread::spawn(move || {
                        let chosen = pick_fastest_gateway(&gateways);
                        backend.emit_log(
                            "INFO",
                            format!(
                                "[GPClient Open] Gateway otomatik seçildi: {} ({})",
                                chosen.name,
                                if chosen.host.is_empty() { "portal" } else { &chosen.host }
                            ),
                        );
                        std::thread::sleep(Duration::from_millis(120));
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
                let mut rt = self.runtime.lock().unwrap();
                if rt.user_requested_disconnect || rt.status.state == VpnState::Disconnecting {
                    None
                } else {
                    let msg = if rt.sms_submitted {
                        "SMS / OTP doğrulama kodu reddedildi veya süresi doldu (HTTP 512).".to_string()
                    } else {
                        "Kullanıcı adı veya şifre reddedildi (HTTP 512).".to_string()
                    };
                    rt.pending_password.clear();
                    rt.session_password.clear();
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

        // 4. Password prompt (Portal first, and Gateway second if gateway also asks after portal selection)
        if PASSWORD_PROMPT_REGEX.is_match(line) {
            enum PasswordAction {
                Ignore,
                Send(String, VpnStatusSnapshot),
                Reject(VpnStatusSnapshot),
            }

            let (action, proc_opt) = {
                let mut rt = self.runtime.lock().unwrap();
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
                        rt.status.message = "Gateway kimlik doğrulaması gönderiliyor...".to_string();
                        (PasswordAction::Send(pw, rt.status.clone()), rt.process.clone())
                    } else {
                        rt.session_password.clear();
                        rt.user_requested_disconnect = true;
                        rt.status.state = VpnState::Error;
                        rt.status.message = "Kimlik bilgileri veya OTP kodu kabul edilmedi.".to_string();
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
                    rt.status.message = "Kimlik bilgileri doğrulamaya gönderiliyor...".to_string();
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
                            std::thread::sleep(Duration::from_millis(80));
                            let _ = proc.send_line(&pw);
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
            let rt = self.runtime.lock().unwrap();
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
                let snap = {
                    let mut rt = self.runtime.lock().unwrap();
                    rt.sms_prompt_active = true;
                    rt.sms_submitted = false;
                    if is_partial {
                        rt.line_buffer.clear();
                    }
                    let prompt_msg = extract_challenge_message(&rt.recent_lines, line);
                    rt.status.state = VpnState::WaitingForSms;
                    rt.status.message = "SMS / OTP doğrulama kodu bekleniyor.".to_string();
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

        // 6. Tunnel connected / IP assigned
        if let Some(cap) = ASSIGNED_IP_REGEX.captures(line) {
            if let Some(ip_m) = cap.get(1) {
                let ip = ip_m.as_str().to_string();
                let snap = {
                    let mut rt = self.runtime.lock().unwrap();
                    rt.pending_password.clear();
                    rt.session_password.clear();
                    rt.status.assigned_ip = ip.clone();
                    rt.status.pending_sms_prompt = None;
                    rt.status.pending_cert_server = None;
                    rt.status.pending_cert_pin = None;
                    rt.status.pending_gateways.clear();
                    if rt.status.connected_at_epoch_ms.is_none() {
                        rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
                    }
                    rt.status.state = VpnState::Connected;
                    rt.status.message = format!("Bağlandı ({ip})");
                    rt.status.clone()
                };
                self.emit_state(snap);
                return;
            }
        }

        if lower.contains("esp session established") || lower.contains("esp tunnel connected") {
            let snap = {
                let mut rt = self.runtime.lock().unwrap();
                rt.pending_password.clear();
                rt.session_password.clear();
                rt.status.tunnel_protocol = "ESP (UDP)".to_string();
                if rt.status.connected_at_epoch_ms.is_none() {
                    rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
                }
                rt.status.state = VpnState::Connected;
                if rt.status.assigned_ip.is_empty() {
                    rt.status.message = "Bağlandı (ESP)".to_string();
                }
                rt.status.clone()
            };
            self.emit_state(snap);
            return;
        }

        if lower.contains("cstp connected") || lower.contains("tunnel is up") {
            let snap = {
                let mut rt = self.runtime.lock().unwrap();
                rt.pending_password.clear();
                rt.session_password.clear();
                if rt.status.tunnel_protocol.is_empty() {
                    rt.status.tunnel_protocol = "TLS (TCP)".to_string();
                }
                if rt.status.connected_at_epoch_ms.is_none() {
                    rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
                }
                rt.status.state = VpnState::Connected;
                rt.status.clone()
            };
            self.emit_state(snap);
            return;
        }

        if lower.contains("failed to open tun device") || lower.contains("access is denied") {
            let snap_opt = {
                let mut rt = self.runtime.lock().unwrap();
                if rt.user_requested_disconnect {
                    None
                } else {
                    rt.status.state = VpnState::Error;
                    rt.status.message =
                        format!("Sanal ağ adaptörü açılamadı (Yönetici yetkisi gerekir): {line}");
                    Some(rt.status.clone())
                }
            };
            if let Some(snap) = snap_opt {
                self.emit_state(snap);
            }
        }
    }

    fn handle_exit(self: &Arc<Self>, exit_code: i32) {
        // Smart auto-fallback: if Direct Gateway failed before auth on a GlobalProtect Portal,
        // automatically retry once in Portal mode (without --usergroup=gateway)!
        let fallback_params = {
            let mut rt = self.runtime.lock().unwrap();
            let should_fallback = !rt.user_requested_disconnect
                && !rt.auto_portal_fallback_attempted
                && !rt.password_sent
                && !rt.session_password.is_empty()
                && (rt.saw_gateway_missing || rt.saw_ssl_vpn_prelogin)
                && rt
                    .active_profile
                    .as_ref()
                    .map(|p| p.protocol == VpnProtocol::Gp && p.use_direct_gateway)
                    .unwrap_or(false);

            if should_fallback {
                let mut portal_profile = rt.active_profile.clone().unwrap();
                portal_profile.use_direct_gateway = false;
                let settings = rt.active_settings.clone().unwrap_or_default();
                let pw = rt.session_password.clone();
                rt.process = None;
                Some((portal_profile, pw, settings))
            } else {
                None
            }
        };

        if let Some((portal_profile, pw, settings)) = fallback_params {
            self.emit_log(
                "WARN",
                "[GPClient Open] Bu adres doğrudan gateway değil (Portal); otomatik olarak Portal modunda yeniden deneniyor...".to_string(),
            );
            let backend = Arc::clone(self);
            std::thread::spawn(move || {
                if let Err(err) = backend.start_process_internal(&portal_profile, pw, &settings, true) {
                    backend.emit_log("ERROR", format!("[GPClient Open] Portal yeniden denemesi başarısız: {err}"));
                }
            });
            return;
        }

        self.emit_log("INFO", format!("[GPClient Open] Oturum sonlandı (kod: {exit_code})."));
        let snap = {
            let mut rt = self.runtime.lock().unwrap();
            rt.pending_password.clear();
            rt.session_password.clear();
            rt.sms_prompt_active = false;
            rt.cert_prompt_active = false;
            rt.gateway_prompt_active = false;
            rt.process = None;
            rt.status.connected_at_epoch_ms = None;
            rt.status.pending_sms_prompt = None;
            rt.status.pending_cert_server = None;
            rt.status.pending_cert_pin = None;
            rt.status.pending_gateways.clear();

            if rt.user_requested_disconnect || rt.status.state == VpnState::Disconnecting {
                if rt.status.state != VpnState::Error {
                    rt.status.state = VpnState::Disconnected;
                    rt.status.message = "Bağlantı kesildi.".to_string();
                    rt.status.assigned_ip.clear();
                    rt.status.tunnel_protocol.clear();
                }
            } else if rt.status.state == VpnState::Error {
                // Keep descriptive error
            } else if rt.status.state == VpnState::Connected {
                rt.status.state = VpnState::Error;
                rt.status.message = format!("VPN bağlantısı beklenmedik şekilde kesildi (kod: {exit_code}).");
            } else {
                rt.status.state = VpnState::Error;
                rt.status.message = format!("Bağlantı kurulamadı (kod: {exit_code}). Günlüğü kontrol edin.");
            }

            rt.status.clone()
        };

        self.emit_state(snap);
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
        self.runtime.lock().unwrap().status.clone()
    }

    fn connect(
        &self,
        profile: &VpnProfile,
        password: String,
        settings: &AppSettings,
    ) -> Result<(), String> {
        if password.is_empty() {
            return Err("Bağlanmak için şifre girmeniz gerekir.".to_string());
        }
        self.start_process_internal(profile, password, settings, false)
    }

    fn submit_sms(&self, code: &str) -> Result<(), String> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err("SMS / OTP kodu boş olamaz.".to_string());
        }

        let (proc_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap();
            if rt.status.state != VpnState::WaitingForSms {
                return Err("Şu an bekleyen bir SMS / OTP doğrulaması yok.".to_string());
            }
            rt.sms_prompt_active = false;
            rt.sms_submitted = true;
            rt.sms_submitted_at = Some(Instant::now());
            rt.status.state = VpnState::VerifyingSms;
            rt.status.message = "Kod doğrulanıyor...".to_string();
            rt.status.pending_sms_prompt = None;
            (rt.process.clone(), rt.status.clone())
        };

        self.emit_log("INFO", "[GPClient Open] SMS / OTP kodu gönderildi.".to_string());
        self.emit_state(snap);

        if let Some(proc) = proc_opt {
            proc.send_line(trimmed)?;
        }
        Ok(())
    }

    fn select_gateway(&self, gateway_name: &str) -> Result<(), String> {
        let trimmed = gateway_name.trim();
        if trimmed.is_empty() {
            return Err("Gateway adı boş olamaz.".to_string());
        }

        let (proc_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap();
            if !rt.gateway_prompt_active {
                return Ok(());
            }
            rt.gateway_prompt_active = false;
            rt.gateway_selected = true;
            rt.gateway_selected_at = Some(Instant::now());
            // Re-arm password & SMS state in case the chosen gateway performs its own login step
            if !rt.session_password.is_empty() {
                rt.pending_password = rt.session_password.clone();
            }
            rt.sms_submitted = false;
            rt.sms_prompt_active = false;

            rt.status.state = VpnState::Connecting;
            rt.status.message = format!("{trimmed} gateway'ine bağlanılıyor...");
            rt.status.pending_gateways.clear();
            (rt.process.clone(), rt.status.clone())
        };

        self.emit_log("INFO", format!("[GPClient Open] Seçilen gateway gönderildi: {trimmed}"));
        self.emit_state(snap);

        if let Some(proc) = proc_opt {
            proc.send_line(trimmed)?;
        }
        Ok(())
    }

    fn respond_cert(&self, accept: bool) -> Result<(), String> {
        let (proc_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap();
            if !rt.cert_prompt_active {
                return Ok(());
            }
            rt.cert_prompt_active = false;
            rt.status.pending_cert_server = None;
            rt.status.pending_cert_pin = None;
            if accept {
                rt.status.state = VpnState::Connecting;
                rt.status.message = "Sertifika onaylandı, giriş yapılıyor...".to_string();
            } else {
                rt.user_requested_disconnect = true;
                rt.status.state = VpnState::Disconnecting;
                rt.status.message = "Sertifika reddedildi, iptal ediliyor...".to_string();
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
        let (proc_opt, snap_opt) = {
            let mut rt = self.runtime.lock().unwrap();
            rt.pending_password.clear();
            rt.session_password.clear();
            let proc = rt.process.clone();
            if proc.as_ref().map(|p| p.is_running()).unwrap_or(false) {
                rt.user_requested_disconnect = true;
                rt.status.state = VpnState::Disconnecting;
                rt.status.message = "Bağlantı güvenli şekilde kapatılıyor...".to_string();
                rt.status.pending_sms_prompt = None;
                rt.status.pending_gateways.clear();
                (proc, Some(rt.status.clone()))
            } else {
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "Bağlı değil.".to_string();
                rt.status.pending_gateways.clear();
                (None, Some(rt.status.clone()))
            }
        };

        if let Some(snap) = snap_opt {
            self.emit_state(snap);
        }

        if let Some(proc) = proc_opt {
            self.emit_log("INFO", "[GPClient Open] Temiz çıkış sinyali (Ctrl+C) gönderiliyor...".to_string());
            let clean = proc.stop_gracefully(4500);
            self.emit_log(
                "INFO",
                if clean {
                    "[GPClient Open] Tünel ve ağ rotaları temiz kapatıldı.".to_string()
                } else {
                    "[GPClient Open] İşlem zaman aşımında sonlandırıldı.".to_string()
                },
            );
        }
        Ok(())
    }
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

fn pick_fastest_gateway(gateways: &[GatewayOption]) -> GatewayOption {
    if gateways.len() <= 1 {
        return gateways[0].clone();
    }

    // Prefer lowest priority value first; break ties by measuring TCP 443 RTT (650ms cap)
    let min_prio = gateways.iter().filter_map(|g| g.priority).min();
    let candidates: Vec<&GatewayOption> = match min_prio {
        Some(p) => gateways.iter().filter(|g| g.priority == Some(p)).collect(),
        None => gateways.iter().collect(),
    };

    let mut best = candidates[0];
    let mut best_rtt = Duration::from_secs(10);

    for gw in candidates {
        if gw.host.is_empty() {
            continue;
        }
        if let Some(rtt) = probe_tcp_rtt(&gw.host, 443, Duration::from_millis(650)) {
            if rtt < best_rtt {
                best_rtt = rtt;
                best = gw;
            }
        }
    }

    best.clone()
}

fn probe_tcp_rtt(host: &str, port: u16, timeout: Duration) -> Option<Duration> {
    let addr = (host, port).to_socket_addrs().ok()?.next()?;
    let start = Instant::now();
    TcpStream::connect_timeout(&addr, timeout).ok()?;
    Some(start.elapsed())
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
            server_cert_pin: String::new(),
            notes: String::new(),
            last_connected_at: None,
        };
        let mut settings = AppSettings::default();
        settings.reported_os = "win".into();
        settings.force_tcp_transport = true;
        settings.mtu = Some(1380);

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
            server_cert_pin: String::new(),
            notes: String::new(),
            last_connected_at: None,
        };
        let settings = AppSettings::default();
        assert!(OpenConnectDesktopBackend::build_cli_args(&profile, &settings).is_err());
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
}
