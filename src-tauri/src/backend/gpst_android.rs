#![cfg(target_os = "android")]

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::{JNIEnv, JavaVM};
use regex::Regex;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use tauri::{Emitter, Manager};

use crate::backend::gp_auth::{
    self, GatewayLoginAuth, GatewayTunnelConfig, GpClientIdentity, GpHttpOutcome,
};
use crate::backend::VpnBackend;
use crate::models::{
    AppSettings, GatewayOption, LogEntry, VpnProfile, VpnProtocol, VpnState,
    VpnStatusSnapshot,
};
use crate::storage::StorageManager;

static SAFE_SERVER_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.\-:/_]+$").unwrap());

const GPST_MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
const GPST_DPD_PKT: [u8; 16] = [
    0x1a, 0x2b, 0x3c, 0x4d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

pub type StateCallback = Arc<dyn Fn(VpnStatusSnapshot) + Send + Sync>;
pub type LogCallback = Arc<dyn Fn(LogEntry) + Send + Sync>;
pub type GatewayCacheCallback =
    Arc<dyn Fn(String, Vec<GatewayOption>, Option<String>) + Send + Sync>;
pub type HipSubmittedCallback = Arc<dyn Fn(String) + Send + Sync>;

struct AndroidRuntime {
    status: VpnStatusSnapshot,
    logs: Vec<LogEntry>,
    active: bool,
    stop_flag: Arc<AtomicBool>,
    tun_fd: i32,
    active_gateway_host: String,
    active_jnlp_cookie: String,
    active_ignore_cert: bool,
    active_identity: Option<GpClientIdentity>,
    sms_tx: Option<mpsc::Sender<Option<String>>>,
    gw_tx: Option<mpsc::Sender<Option<String>>>,
}

impl Default for AndroidRuntime {
    fn default() -> Self {
        Self {
            status: VpnStatusSnapshot::default(),
            logs: Vec::new(),
            active: false,
            stop_flag: Arc::new(AtomicBool::new(false)),
            tun_fd: -1,
            active_gateway_host: String::new(),
            active_jnlp_cookie: String::new(),
            active_ignore_cert: false,
            active_identity: None,
            sms_tx: None,
            gw_tx: None,
        }
    }
}

pub struct AndroidVpnBackend {
    runtime: Arc<Mutex<AndroidRuntime>>,
    storage: Arc<StorageManager>,
    on_state: Mutex<Option<StateCallback>>,
    on_log: Mutex<Option<LogCallback>>,
    on_gateways_cached: Mutex<Option<GatewayCacheCallback>>,
    on_hip_submitted: Mutex<Option<HipSubmittedCallback>>,
}

impl AndroidVpnBackend {
    pub fn new(storage: Arc<StorageManager>) -> Arc<Self> {
        Arc::new(Self {
            runtime: Arc::new(Mutex::new(AndroidRuntime::default())),
            storage,
            on_state: Mutex::new(None),
            on_log: Mutex::new(None),
            on_gateways_cached: Mutex::new(None),
            on_hip_submitted: Mutex::new(None),
        })
    }

    pub fn set_callbacks(&self, on_state: StateCallback, on_log: LogCallback) {
        *self.on_state.lock().unwrap() = Some(on_state);
        *self.on_log.lock().unwrap() = Some(on_log);
    }

    pub fn set_gateway_cache_callback(&self, cb: GatewayCacheCallback) {
        *self.on_gateways_cached.lock().unwrap() = Some(cb);
    }

    pub fn set_hip_callback(&self, cb: HipSubmittedCallback) {
        *self.on_hip_submitted.lock().unwrap() = Some(cb);
    }

    pub fn get_logs(&self) -> Vec<LogEntry> {
        self.runtime.lock().unwrap().logs.clone()
    }

    pub fn clear_logs(&self) {
        self.runtime.lock().unwrap().logs.clear();
    }

    pub fn emit_external_log(&self, level: &str, message: String) {
        self.emit_log(level, message);
    }

    fn emit_hip_submitted(&self, timestamp: String) {
        if let Some(cb) = self.on_hip_submitted.lock().unwrap().as_ref() {
            cb(timestamp);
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
                let drain = rt.logs.len() - 500;
                rt.logs.drain(0..drain);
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

    fn emit_gateways_cached(
        &self,
        profile_id: String,
        gateways: Vec<GatewayOption>,
        preferred_gateway: Option<String>,
    ) {
        if let Some(cb) = self.on_gateways_cached.lock().unwrap().as_ref() {
            cb(profile_id, gateways, preferred_gateway);
        }
    }

    fn fail_with(&self, message: String) {
        let (cancelled, snap) = {
            let mut rt = self.runtime.lock().unwrap();
            let cancelled = rt.stop_flag.load(Ordering::SeqCst);
            rt.active = false;
            rt.sms_tx = None;
            rt.gw_tx = None;
            rt.status.connected_at_epoch_ms = None;
            rt.status.pending_sms_prompt = None;
            rt.status.pending_gateways.clear();
            if cancelled {
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "Bağlantı kesildi.".to_string();
                rt.status.assigned_ip.clear();
                rt.status.tunnel_protocol.clear();
            } else {
                rt.status.state = VpnState::Error;
                rt.status.message = message.clone();
            }
            (cancelled, rt.status.clone())
        };
        if !cancelled {
            self.emit_log("ERROR", format!("[GPClient Open] {message}"));
        }
        self.emit_state(snap);
    }

    fn wait_for_sms(&self, prompt: &str) -> Option<String> {
        let (tx, rx) = mpsc::channel::<Option<String>>();
        let snap = {
            let mut rt = self.runtime.lock().unwrap();
            if rt.stop_flag.load(Ordering::SeqCst) {
                return None;
            }
            rt.sms_tx = Some(tx);
            rt.status.state = VpnState::WaitingForSms;
            rt.status.message = "SMS / OTP doğrulama kodu bekleniyor.".to_string();
            rt.status.pending_sms_prompt = Some(prompt.to_string());
            rt.status.clone()
        };
        self.emit_log("INFO", prompt.to_string());
        self.emit_state(snap);
        rx.recv().ok().flatten()
    }

    fn wait_for_gateway(
        &self,
        gateways: &[GatewayOption],
        message: &str,
    ) -> Option<GatewayOption> {
        let (tx, rx) = mpsc::channel::<Option<String>>();
        let snap = {
            let mut rt = self.runtime.lock().unwrap();
            if rt.stop_flag.load(Ordering::SeqCst) {
                return None;
            }
            rt.gw_tx = Some(tx);
            rt.status.state = VpnState::WaitingForGatewaySelection;
            rt.status.message = message.to_string();
            rt.status.pending_gateways = gateways.to_vec();
            rt.status.clone()
        };
        self.emit_state(snap);
        let chosen = rx.recv().ok().flatten()?;
        gateways
            .iter()
            .find(|g| g.name == chosen)
            .cloned()
            .or_else(|| gateways.first().cloned())
    }

    fn run_android_gp_session(
        self: &Arc<Self>,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        if profile.protocol != VpnProtocol::Gp {
            self.fail_with(
                "Android yerleşik tünel motoru şu anda Palo Alto GlobalProtect (--protocol=gp) profillerini destekler.".to_string(),
            );
            return;
        }

        let username = profile.username.trim().to_string();
        if username.is_empty() {
            self.fail_with("Geçerli bir kullanıcı adı girin.".to_string());
            return;
        }

        let stop_flag = self.runtime.lock().unwrap().stop_flag.clone();
        let mut identity = GpClientIdentity::from_settings(&settings);
        let client = match gp_auth::build_http_client(&identity, settings.ignore_cert_errors) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };

        let sel_type = if settings.gateway_selection == "manual" {
            "manual"
        } else {
            "auto"
        };

        let run_gw_password_login = |http_client: &reqwest::blocking::Client,
                                     gw: &GatewayOption,
                                     gw_identity: &GpClientIdentity,
                                     connect_method: Option<&str>|
         -> Option<Result<String, String>> {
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
            ) {
                Ok(GpHttpOutcome::Ready(cookie)) => Some(Ok(cookie)),
                Ok(GpHttpOutcome::MfaChallenge { message, input_str }) => {
                    let otp = self.wait_for_sms(&message)?;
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
                    ) {
                        Ok(GpHttpOutcome::Ready(cookie)) => Some(Ok(cookie)),
                        Ok(GpHttpOutcome::MfaChallenge { .. }) => {
                            Some(Err("Ek doğrulama istendi; lütfen tekrar deneyin.".to_string()))
                        }
                        Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => Some(Err(r)),
                        Err(e) => Some(Err(e)),
                    }
                }
                Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => Some(Err(r)),
                Err(e) => Some(Err(e)),
            }
        };

        // 1. Authenticate (Direct Gateway, Cached Gateway, or Fresh Portal Discovery)
        let auth_result: Result<(GatewayOption, String, GpClientIdentity), String> = if profile.use_direct_gateway {
            let gw = GatewayOption {
                name: profile.name.clone(),
                host: profile.server.trim().to_string(),
                priority: Some(1),
            };
            self.emit_log("INFO", format!("[GPClient Open] Gateway bağlantısı başlatılıyor: {}", gw.host));
            match gp_auth::prelogin(&client, &gw.host, true, &identity) {
                Ok(GpHttpOutcome::Ready(_)) => match run_gw_password_login(&client, &gw, &identity, None) {
                    Some(Ok(cookie)) => Ok((gw, cookie, identity.clone())),
                    Some(Err(e)) => Err(e),
                    None => Err("Bağlantı iptal edildi.".to_string()),
                },
                Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => Err(r),
                Ok(GpHttpOutcome::MfaChallenge { .. }) => Err("Beklenmeyen prelogin yanıtı.".to_string()),
                Err(e) => Err(e),
            }
        } else {
            // Try cached gateways first for single-SMS/0-SMS fast path
            let usable_cached: Vec<GatewayOption> = profile
                .cached_gateways
                .iter()
                .filter(|g| !g.host.trim().is_empty() && SAFE_SERVER_REGEX.is_match(g.host.trim()))
                .cloned()
                .collect();

            let mut cached_auth: Option<Result<(GatewayOption, String, GpClientIdentity), String>> = None;

            if !usable_cached.is_empty() {
                let chosen_opt = if settings.gateway_selection == "manual" && usable_cached.len() > 1 {
                    self.wait_for_gateway(
                        &usable_cached,
                        "Önbellekteki GlobalProtect gateway'ini seçin (tek SMS).",
                    )
                } else if usable_cached.len() == 1 {
                    Some(usable_cached[0].clone())
                } else {
                    Some(pick_fastest_gateway(&usable_cached))
                };

                if let Some(chosen) = chosen_opt {
                    self.emit_log(
                        "INFO",
                        format!(
                            "[GPClient Open] Önbellekteki gateway kullanılıyor: {} ({})",
                            chosen.name, chosen.host
                        ),
                    );
                    if let Ok(GpHttpOutcome::Ready(_)) = gp_auth::prelogin(&client, &chosen.host, true, &identity) {
                        if settings.remember_session_cookies {
                            if let Some(saved_cookie) = self.storage.get_portal_cookie(&profile.id) {
                                if let Ok(GpHttpOutcome::Ready(jnlp_cookie)) = gp_auth::gateway_login(
                                    &client,
                                    &chosen,
                                    &username,
                                    GatewayLoginAuth::PortalCookie {
                                        user_auth_cookie: &saved_cookie,
                                        prelogon_cookie: None,
                                    },
                                    sel_type,
                                    None,
                                    &identity,
                                ) {
                                    self.emit_log(
                                        "INFO",
                                        "[GPClient Open] Kayıtlı oturum çerezi ile gateway açıldı.".to_string(),
                                    );
                                    cached_auth = Some(Ok((chosen.clone(), jnlp_cookie, identity.clone())));
                                } else {
                                    let _ = self.storage.delete_portal_cookie(&profile.id);
                                }
                            }
                        }

                        if cached_auth.is_none() {
                            cached_auth = match run_gw_password_login(&client, &chosen, &identity, None) {
                                Some(Ok(cookie)) => Some(Ok((chosen, cookie, identity.clone()))),
                                Some(Err(e)) => Some(Err(e)),
                                None => Some(Err("Bağlantı iptal edildi.".to_string())),
                            };
                        }
                    } else {
                        self.emit_log(
                            "WARN",
                            "[GPClient Open] Önbellekteki gateway'e ulaşılamadı; Portal üzerinden güncel liste alınıyor...".to_string(),
                        );
                        self.emit_gateways_cached(profile.id.clone(), Vec::new(), None);
                    }
                } else {
                    cached_auth = Some(Err("Bağlantı iptal edildi.".to_string()));
                }
            }

            match cached_auth {
                Some(res) => res,
                None => {
                    // Fresh Portal discovery + official override cookie handoff
                    self.emit_log(
                        "INFO",
                        format!("[GPClient Open] GlobalProtect Portal bağlantısı başlatılıyor: {}", profile.server),
                    );
                    let region = match gp_auth::prelogin(&client, &profile.server, false, &identity) {
                        Ok(GpHttpOutcome::Ready(r)) => r,
                        Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => {
                            self.fail_with(r);
                            return;
                        }
                        Ok(GpHttpOutcome::MfaChallenge { .. }) => "Any".to_string(),
                        Err(e) => {
                            self.fail_with(e);
                            return;
                        }
                    };

                    let policy = match gp_auth::portal_getconfig(
                        &client,
                        &profile.server,
                        &username,
                        &password,
                        "",
                        &region,
                        &identity,
                    ) {
                        Ok(GpHttpOutcome::Ready(p)) => p,
                        Ok(GpHttpOutcome::MfaChallenge { message, input_str }) => {
                            let Some(otp) = self.wait_for_sms(&message) else {
                                self.fail_with("Bağlantı iptal edildi.".to_string());
                                return;
                            };
                            match gp_auth::portal_getconfig(
                                &client,
                                &profile.server,
                                &username,
                                &otp,
                                &input_str,
                                &region,
                                &identity,
                            ) {
                                Ok(GpHttpOutcome::Ready(p)) => p,
                                Ok(_) => {
                                    self.fail_with("Portal ek doğrulama istedi.".to_string());
                                    return;
                                }
                                Err(e) => {
                                    self.fail_with(e);
                                    return;
                                }
                            }
                        }
                        Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => {
                            self.fail_with(r);
                            return;
                        }
                        Err(e) => {
                            self.fail_with(e);
                            return;
                        }
                    };

                    if let Some(ver) = policy.portal_version.as_deref() {
                        identity = identity.with_version(ver);
                    }
                    let gw_client = gp_auth::build_http_client(&identity, settings.ignore_cert_errors).unwrap_or(client);
                    let has_override = policy.user_auth_cookie.is_some() || policy.prelogon_user_auth_cookie.is_some();

                    self.emit_log(
                        "INFO",
                        format!(
                            "[GPClient Open] Portal yapılandırması alındı ({} gateway, override çerezi: {}).",
                            policy.gateways.len(),
                            if has_override { "mevcut" } else { "yok" }
                        ),
                    );

                    if settings.remember_session_cookies {
                        if let Some(c) = policy.user_auth_cookie.as_deref() {
                            let _ = self.storage.set_portal_cookie(&profile.id, c);
                        }
                    }

                    let chosen = if settings.gateway_selection == "manual" && policy.gateways.len() > 1 {
                        match self.wait_for_gateway(&policy.gateways, "Bağlanılacak GlobalProtect gateway'ini seçin.") {
                            Some(g) => g,
                            None => {
                                self.fail_with("Bağlantı iptal edildi.".to_string());
                                return;
                            }
                        }
                    } else {
                        pick_fastest_gateway(&policy.gateways)
                    };

                    self.emit_gateways_cached(
                        profile.id.clone(),
                        policy.gateways.clone(),
                        Some(chosen.name.clone()),
                    );

                    let _ = gp_auth::prelogin(&gw_client, &chosen.host, true, &identity);

                    if has_override {
                        if let Ok(GpHttpOutcome::Ready(jnlp_cookie)) = gp_auth::gateway_login(
                            &gw_client,
                            &chosen,
                            &username,
                            GatewayLoginAuth::PortalCookie {
                                user_auth_cookie: policy.user_auth_cookie.as_deref().unwrap_or(""),
                                prelogon_cookie: policy.prelogon_user_auth_cookie.as_deref(),
                            },
                            sel_type,
                            policy.connect_method.as_deref(),
                            &identity,
                        ) {
                            self.emit_log(
                                "INFO",
                                "[GPClient Open] Gateway oturumu portal override çereziyle tek SMS ile açıldı!".to_string(),
                            );
                            Ok((chosen, jnlp_cookie, identity))
                        } else {
                            match run_gw_password_login(&gw_client, &chosen, &identity, policy.connect_method.as_deref()) {
                                Some(Ok(cookie)) => Ok((chosen, cookie, identity)),
                                Some(Err(e)) => Err(e),
                                None => Err("Bağlantı iptal edildi.".to_string()),
                            }
                        }
                    } else {
                        match run_gw_password_login(&gw_client, &chosen, &identity, policy.connect_method.as_deref()) {
                            Some(Ok(cookie)) => Ok((chosen, cookie, identity)),
                            Some(Err(e)) => Err(e),
                            None => Err("Bağlantı iptal edildi.".to_string()),
                        }
                    }
                }
            }
        };

        let (gateway, jnlp_cookie, final_identity) = match auth_result {
            Ok(v) => v,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };

        if stop_flag.load(Ordering::SeqCst) {
            self.fail_with("Bağlantı iptal edildi.".to_string());
            return;
        }

        // 2. Fetch Gateway tunnel config (`POST /ssl-vpn/getconfig.esp`)
        let final_client = match gp_auth::build_http_client(&final_identity, settings.ignore_cert_errors) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };

        let mut tunnel_cfg = match gp_auth::gateway_getconfig(&final_client, &gateway.host, &jnlp_cookie, &final_identity) {
            Ok(cfg) => cfg,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };

        if let Some(custom_mtu) = settings.mtu {
            if (576..=1500).contains(&custom_mtu) {
                tunnel_cfg.mtu = custom_mtu;
            }
        }

        self.emit_log(
            "INFO",
            format!(
                "[GPClient Open] VPN IP: {}, MTU: {}, DNS: {}, Rotalar: {}",
                tunnel_cfg.ip_address,
                tunnel_cfg.mtu,
                tunnel_cfg.dns_servers.join(", "),
                tunnel_cfg.include_routes.len()
            ),
        );

        // 2b. Submit HIP posture report if requested by the gateway or enabled in settings
        match gp_auth::submit_hip_report_if_needed(
            &final_client,
            &gateway.host,
            &jnlp_cookie,
            &tunnel_cfg.ip_address,
            &final_identity,
            settings.hip_enabled,
            None,
        ) {
            Ok(Some(ts)) => {
                self.emit_log(
                    "INFO",
                    format!("[GPClient Open] HIP güvenlik raporu sunucuya gönderildi ({ts})."),
                );
                self.emit_hip_submitted(ts);
            }
            Ok(None) => {}
            Err(e) => {
                self.emit_log("WARN", format!("[GPClient Open] HIP raporu uyarısı: {e}"));
            }
        }

        // 3. Establish Android VpnService TUN interface via Kotlin JNI bridge
        let tun_fd = match jni_establish_vpn_tunnel(&tunnel_cfg, &gateway.host) {
            Ok(fd) if fd >= 0 => fd,
            Ok(_) => {
                gp_auth::gateway_logout(&final_client, &gateway.host, &jnlp_cookie);
                self.fail_with("Android VPN izni reddedildi veya TUN arayüzü açılamadı.".to_string());
                return;
            }
            Err(e) => {
                gp_auth::gateway_logout(&final_client, &gateway.host, &jnlp_cookie);
                self.fail_with(e);
                return;
            }
        };

        {
            let mut rt = self.runtime.lock().unwrap();
            rt.tun_fd = tun_fd;
            rt.active_gateway_host = gateway.host.clone();
            rt.active_jnlp_cookie = jnlp_cookie.clone();
            rt.active_ignore_cert = settings.ignore_cert_errors;
            rt.active_identity = Some(final_identity.clone());
        }

        // 4. Open GPST TLS tunnel with Wi-Fi <-> Cellular roaming auto-reconnect
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        NETWORK_ONLINE.store(true, Ordering::SeqCst);
        let tunnel_result = self.run_gpst_tls_with_roaming(
            &gateway,
            &jnlp_cookie,
            &tunnel_cfg,
            tun_fd,
            settings.ignore_cert_errors,
            settings.reconnect_timeout,
            stop_flag.clone(),
        );

        // 5. Clean teardown: close TUN fd, stop Android VpnService, and call gateway logout.esp
        unsafe {
            libc::close(tun_fd);
        }
        let _ = jni_stop_vpn_service();
        gp_auth::gateway_logout(&final_client, &gateway.host, &jnlp_cookie);

        {
            let mut rt = self.runtime.lock().unwrap();
            rt.tun_fd = -1;
            rt.active = false;
            rt.active_jnlp_cookie.clear();
        }

        match tunnel_result {
            Ok(()) => {
                self.emit_log("INFO", "[GPClient Open] Android VPN tüneli temiz kapatıldı.".to_string());
                let snap = {
                    let mut rt = self.runtime.lock().unwrap();
                    rt.status.state = VpnState::Disconnected;
                    rt.status.message = "Bağlantı kesildi.".to_string();
                    rt.status.assigned_ip.clear();
                    rt.status.tunnel_protocol.clear();
                    rt.status.connected_at_epoch_ms = None;
                    rt.status.clone()
                };
                self.emit_state(snap);
            }
            Err(e) => {
                self.fail_with(e);
            }
        }
    }

    fn run_gpst_tls_with_roaming(
        &self,
        gateway: &GatewayOption,
        jnlp_cookie: &str,
        cfg: &GatewayTunnelConfig,
        tun_fd: i32,
        ignore_cert_errors: bool,
        reconnect_timeout_secs: u32,
        stop_flag: Arc<AtomicBool>,
    ) -> Result<(), String> {
        // Set TUN fd non-blocking once for the entire roaming-capable session
        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        let max_wait_secs = reconnect_timeout_secs.clamp(10, 60) as u64;
        let mut attempt: u32 = 0;

        loop {
            ROAM_REQUESTED.store(false, Ordering::SeqCst);
            match self.run_gpst_tls_once(
                gateway,
                jnlp_cookie,
                cfg,
                tun_fd,
                ignore_cert_errors,
                stop_flag.clone(),
                attempt > 0,
            ) {
                Ok(GpstExitReason::Stopped) => return Ok(()),
                Ok(GpstExitReason::RoamReconnect) => {
                    attempt = 1;
                    self.emit_log(
                        "INFO",
                        "[GPClient Open] Ağ geçişi nedeniyle aktif oturumla GPST tüneli yenileniyor..."
                            .to_string(),
                    );
                }
                Err(err) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    // Session explicitly rejected by gateway -> do not loop
                    if err.contains("START_TUNNEL") || err.contains("geçersiz") {
                        return Err(err);
                    }
                    attempt += 1;
                    if attempt > 4 {
                        return Err(err);
                    }
                    self.emit_log(
                        "WARN",
                        format!(
                            "[GPClient Open] Tünel bağlantısı kesildi ({err}); yeniden bağlanılıyor ({attempt}/4)..."
                        ),
                    );
                }
            }

            if stop_flag.load(Ordering::SeqCst) {
                return Ok(());
            }

            let wait_started = Instant::now();
            while !NETWORK_ONLINE.load(Ordering::SeqCst)
                && !stop_flag.load(Ordering::SeqCst)
                && wait_started.elapsed() < Duration::from_secs(max_wait_secs)
            {
                std::thread::sleep(Duration::from_millis(250));
            }
            if stop_flag.load(Ordering::SeqCst) {
                return Ok(());
            }

            let backoff_ms = match attempt {
                0 | 1 => 600,
                2 => 1500,
                3 => 3000,
                _ => 5000,
            };
            let sleep_until = Instant::now() + Duration::from_millis(backoff_ms);
            while Instant::now() < sleep_until && !stop_flag.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(120));
            }
            if stop_flag.load(Ordering::SeqCst) {
                return Ok(());
            }
        }
    }

    fn run_gpst_tls_once(
        &self,
        gateway: &GatewayOption,
        jnlp_cookie: &str,
        cfg: &GatewayTunnelConfig,
        tun_fd: i32,
        ignore_cert_errors: bool,
        stop_flag: Arc<AtomicBool>,
        is_reconnect: bool,
    ) -> Result<GpstExitReason, String> {
        let bare_host = gateway
            .host
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .trim_end_matches('/');
        let (host_only, port) = match bare_host.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().unwrap_or(443)),
            None => (bare_host, 443),
        };

        let addr = (host_only, port)
            .to_socket_addrs()
            .map_err(|e| format!("Gateway DNS çözümlenemedi ({host_only}): {e}"))?
            .next()
            .ok_or_else(|| format!("Gateway IP adresi bulunamadı ({host_only})."))?;

        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(12))
            .map_err(|e| format!("Gateway TCP bağlantısı kurulamadı: {e}"))?;
        let _ = tcp.set_nodelay(true);
        let _ = tcp.set_read_timeout(Some(Duration::from_millis(250)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let tls_cfg = Arc::new(gp_auth::build_android_rustls_config(ignore_cert_errors)?);
        let server_name = ServerName::try_from(host_only.to_string())
            .map_err(|e| format!("Geçersiz SNI sunucu adı: {e}"))?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("TLS bağlantısı başlatılamadı: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let query = gp_auth::extract_tunnel_query_params(jnlp_cookie)?;
        let handshake = format!(
            "GET {}?{} HTTP/1.1\r\nHost: {}\r\n\r\n",
            cfg.ssl_tunnel_url, query, host_only
        );
        tls.write_all(handshake.as_bytes())
            .map_err(|e| format!("GPST tünel isteği gönderilemedi: {e}"))?;
        tls.flush()
            .map_err(|e| format!("GPST tünel isteği iletilemedi: {e}"))?;

        let mut start_buf = [0u8; 12];
        read_exact_interruptible(&mut tls, &mut start_buf, &stop_flag)
            .map_err(|e| format!("GPST tünel başlangıç yanıtı alınamadı: {e}"))?;
        if &start_buf != b"START_TUNNEL" {
            return Err("Gateway START_TUNNEL yanıtı vermedi (oturum geçersiz veya reddedildi).".to_string());
        }

        // Connected! Emit live status
        let snap = {
            let mut rt = self.runtime.lock().unwrap();
            rt.status.state = VpnState::Connected;
            rt.status.active_server = gateway.host.clone();
            rt.status.assigned_ip = cfg.ip_address.clone();
            rt.status.tunnel_protocol = "GPST (TLS)".to_string();
            if rt.status.connected_at_epoch_ms.is_none() {
                rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            }
            rt.status.message = format!("Bağlandı ({})", cfg.ip_address);
            rt.status.clone()
        };
        self.emit_log(
            "INFO",
            if is_reconnect {
                format!("[GPClient Open] Android GPST tüneli yeni ağda kesintisiz yenilendi ({})", cfg.ip_address)
            } else {
                format!("[GPClient Open] Android GPST TLS tüneli aktif ({})", cfg.ip_address)
            },
        );
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut hdr = [0u8; 16];
        let mut pkt_buf = vec![0u8; 65536];
        let mut last_dpd = Instant::now();

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                return Ok(GpstExitReason::RoamReconnect);
            }

            // 1) Drain outbound packets from Android TUN fd -> GPST TLS
            loop {
                let n = unsafe {
                    libc::read(
                        tun_fd,
                        tun_buf.as_mut_ptr() as *mut libc::c_void,
                        tun_buf.len(),
                    )
                };
                if n > 0 {
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 && pkt_len <= u16::MAX as usize {
                        let mut frame = Vec::with_capacity(16 + pkt_len);
                        frame.extend_from_slice(&GPST_MAGIC);
                        frame.extend_from_slice(&[0x08, 0x00]); // IPv4 EtherType
                        frame.extend_from_slice(&(pkt_len as u16).to_be_bytes());
                        frame.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0]);
                        frame.extend_from_slice(&tun_buf[..pkt_len]);
                        tls.write_all(&frame)
                            .map_err(|e| format!("GPST gönderim hatası: {e}"))?;
                    }
                } else {
                    break;
                }
            }

            // 2) Send periodic GPST DPD keepalive every 20s
            if last_dpd.elapsed() >= Duration::from_secs(20) {
                tls.write_all(&GPST_DPD_PKT)
                    .map_err(|e| format!("GPST keepalive hatası: {e}"))?;
                let _ = tls.flush();
                last_dpd = Instant::now();
            }

            // 3) Read inbound GPST frame from TLS -> Android TUN fd
            match tls.read(&mut hdr[..1]) {
                Ok(0) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(GpstExitReason::Stopped);
                    }
                    return Err("VPN sunucusu tünel bağlantısını kapattı.".to_string());
                }
                Ok(1) => {
                    read_exact_interruptible(&mut tls, &mut hdr[1..], &stop_flag)
                        .map_err(|e| format!("GPST başlık okuma hatası: {e}"))?;
                    if hdr[0..4] != GPST_MAGIC {
                        return Err("GPST paket senkronizasyonu bozuldu.".to_string());
                    }
                    let ethertype = u16::from_be_bytes([hdr[4], hdr[5]]);
                    let payload_len = u16::from_be_bytes([hdr[6], hdr[7]]) as usize;
                    if ethertype == 0 && payload_len == 0 {
                        let _ = tls.write_all(&GPST_DPD_PKT);
                        let _ = tls.flush();
                    } else if payload_len > 0 {
                        read_exact_interruptible(&mut tls, &mut pkt_buf[..payload_len], &stop_flag)
                            .map_err(|e| format!("GPST veri okuma hatası: {e}"))?;
                        if ethertype == 0x0800 {
                            unsafe {
                                libc::write(
                                    tun_fd,
                                    pkt_buf.as_ptr() as *const libc::c_void,
                                    payload_len,
                                );
                            }
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(e) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(GpstExitReason::Stopped);
                    }
                    return Err(format!("GPST okuma hatası: {e}"));
                }
            }
        }

        Ok(GpstExitReason::Stopped)
    }
}

impl VpnBackend for Arc<AndroidVpnBackend> {
    fn backend_kind(&self) -> &'static str {
        "android-vpnservice-gpst"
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

        let snap = {
            let mut rt = self.runtime.lock().unwrap();
            if rt.active {
                return Err("Zaten aktif bir VPN bağlantısı var.".to_string());
            }
            rt.active = true;
            rt.stop_flag = Arc::new(AtomicBool::new(false));
            rt.sms_tx = None;
            rt.gw_tx = None;
            rt.status = VpnStatusSnapshot {
                state: VpnState::Connecting,
                message: format!("{} sunucusuna bağlanılıyor...", profile.server),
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
            rt.status.clone()
        };
        self.emit_state(snap);

        let backend = Arc::clone(self);
        let prof = profile.clone();
        let sets = settings.clone();
        std::thread::spawn(move || {
            backend.run_android_gp_session(prof, password, sets);
        });
        Ok(())
    }

    fn submit_sms(&self, code: &str) -> Result<(), String> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err("SMS / OTP kodu boş olamaz.".to_string());
        }
        let (tx_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap();
            if rt.status.state != VpnState::WaitingForSms {
                return Err("Bekleyen SMS / OTP doğrulaması yok.".to_string());
            }
            rt.status.state = VpnState::VerifyingSms;
            rt.status.message = "Kod doğrulanıyor...".to_string();
            rt.status.pending_sms_prompt = None;
            (rt.sms_tx.take(), rt.status.clone())
        };
        self.emit_log("INFO", "[GPClient Open] SMS / OTP kodu gönderildi.".to_string());
        self.emit_state(snap);
        if let Some(tx) = tx_opt {
            let _ = tx.send(Some(trimmed.to_string()));
        }
        Ok(())
    }

    fn select_gateway(&self, gateway_name: &str) -> Result<(), String> {
        let trimmed = gateway_name.trim();
        if trimmed.is_empty() {
            return Err("Gateway adı boş olamaz.".to_string());
        }
        let (tx_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap();
            rt.status.state = VpnState::Connecting;
            rt.status.message = format!("{trimmed} gateway'ine bağlanılıyor...");
            rt.status.pending_gateways.clear();
            (rt.gw_tx.take(), rt.status.clone())
        };
        self.emit_log("INFO", format!("[GPClient Open] Seçilen gateway: {trimmed}"));
        self.emit_state(snap);
        if let Some(tx) = tx_opt {
            let _ = tx.send(Some(trimmed.to_string()));
        }
        Ok(())
    }

    fn respond_cert(&self, _accept: bool) -> Result<(), String> {
        Ok(())
    }

    fn disconnect(&self) -> Result<(), String> {
        let (sms_tx, gw_tx, snap) = {
            let mut rt = self.runtime.lock().unwrap();
            rt.stop_flag.store(true, Ordering::SeqCst);
            let sms_tx = rt.sms_tx.take();
            let gw_tx = rt.gw_tx.take();
            if rt.active {
                rt.status.state = VpnState::Disconnecting;
                rt.status.message = "VPN bağlantısı kapatılıyor...".to_string();
            } else {
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "Bağlı değil.".to_string();
            }
            rt.status.pending_sms_prompt = None;
            rt.status.pending_gateways.clear();
            (sms_tx, gw_tx, rt.status.clone())
        };
        if let Some(tx) = sms_tx {
            let _ = tx.send(None);
        }
        if let Some(tx) = gw_tx {
            let _ = tx.send(None);
        }
        self.emit_state(snap);
        Ok(())
    }
}

fn read_exact_interruptible<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    stop_flag: &AtomicBool,
) -> Result<(), std::io::Error> {
    let mut offset = 0;
    while offset < buf.len() {
        if stop_flag.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "stopped"));
        }
        match reader.read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
            }
            Ok(n) => offset += n,
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn pick_fastest_gateway(gateways: &[GatewayOption]) -> GatewayOption {
    if gateways.len() <= 1 {
        return gateways[0].clone();
    }
    let min_prio = gateways.iter().filter_map(|g| g.priority).min();
    let candidates: Vec<&GatewayOption> = match min_prio {
        Some(p) => gateways.iter().filter(|g| g.priority == Some(p)).collect(),
        None => gateways.iter().collect(),
    };
    let mut best = candidates[0];
    let mut best_rtt = Duration::from_secs(10);
    for gw in candidates {
        if let Some(addr) = (gw.host.as_str(), 443)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
        {
            let start = Instant::now();
            if TcpStream::connect_timeout(&addr, Duration::from_millis(650)).is_ok() {
                let rtt = start.elapsed();
                if rtt < best_rtt {
                    best_rtt = rtt;
                    best = gw;
                }
            }
        }
    }
    best.clone()
}

/// Calls Kotlin `org.gpclientopen.desktop.VpnBridge.establishTunnel(...)` via JNI using
/// the Android `JavaVM` + `Context` registered by Tauri (`ndk_context`).
fn jni_establish_vpn_tunnel(cfg: &GatewayTunnelConfig, server_name: &str) -> Result<i32, String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("Android JVM alınamadı: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("JNI thread bağlanamadı: {e}"))?;

    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let class_loader = env
        .call_method(&context_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
        .map_err(|e| format!("ClassLoader alınamadı: {e}"))?
        .l()
        .map_err(|e| format!("ClassLoader nesnesi çözülemedi: {e}"))?;

    let class_name = env
        .new_string("org.gpclientopen.desktop.VpnBridge")
        .map_err(|e| e.to_string())?;
    let bridge_class_obj = env
        .call_method(
            class_loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&class_name)],
        )
        .map_err(|e| format!("VpnBridge sınıfı yüklenemedi: {e}"))?
        .l()
        .map_err(|e| e.to_string())?;
    let bridge_class: jni::objects::JClass<'_> = bridge_class_obj.into();

    let j_ip = env.new_string(&cfg.ip_address).map_err(|e| e.to_string())?;
    let j_dns = env
        .new_string(cfg.dns_servers.join(","))
        .map_err(|e| e.to_string())?;
    let j_inc = env
        .new_string(cfg.include_routes.join(","))
        .map_err(|e| e.to_string())?;
    let j_exc = env
        .new_string(cfg.exclude_routes.join(","))
        .map_err(|e| e.to_string())?;
    let j_srv = env.new_string(server_name).map_err(|e| e.to_string())?;

    let fd = env
        .call_static_method(
            bridge_class,
            "establishTunnel",
            "(Landroid/content/Context;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)I",
            &[
                JValue::Object(&context_obj),
                JValue::Object(&j_ip),
                JValue::Int(cfg.mtu as i32),
                JValue::Object(&j_dns),
                JValue::Object(&j_inc),
                JValue::Object(&j_exc),
                JValue::Object(&j_srv),
            ],
        )
        .map_err(|e| format!("VpnBridge.establishTunnel çağrısı başarısız: {e}"))?
        .i()
        .map_err(|e| e.to_string())?;

    // Prevent Rust from deleting the global Android Context reference on drop
    std::mem::forget(context_obj);
    Ok(fd)
}

fn jni_stop_vpn_service() -> Result<(), String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("Android JVM alınamadı: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("JNI thread bağlanamadı: {e}"))?;

    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let class_loader = env
        .call_method(&context_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
        .map_err(|e| e.to_string())?
        .l()
        .map_err(|e| e.to_string())?;

    let class_name = env
        .new_string("org.gpclientopen.desktop.VpnBridge")
        .map_err(|e| e.to_string())?;
    let bridge_class_obj = env
        .call_method(
            class_loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&class_name)],
        )
        .map_err(|e| e.to_string())?
        .l()
        .map_err(|e| e.to_string())?;
    let bridge_class: jni::objects::JClass<'_> = bridge_class_obj.into();

    let _ = env.call_static_method(
        bridge_class,
        "stopTunnel",
        "(Landroid/content/Context;)V",
        &[JValue::Object(&context_obj)],
    );
    std::mem::forget(context_obj);
    Ok(())
}

static SMS_OTP_APP_HANDLE: LazyLock<Mutex<Option<tauri::AppHandle>>> =
    LazyLock::new(|| Mutex::new(None));
static SMS_CONSENT_ACTIVE: AtomicBool = AtomicBool::new(false);
static ROAM_REQUESTED: AtomicBool = AtomicBool::new(false);
static NETWORK_ONLINE: AtomicBool = AtomicBool::new(true);

enum GpstExitReason {
    Stopped,
    RoamReconnect,
}

pub fn register_sms_app_handle(handle: tauri::AppHandle) {
    *SMS_OTP_APP_HANDLE.lock().unwrap() = Some(handle);
}

/// Updates Android Quick Settings Tile state via `VpnBridge.updateTileState(Context, Int, String)`.
pub fn jni_update_tile_state(state_code: i32, subtitle: &str) {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    if let Ok(class_loader_val) =
        env.call_method(&context_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
    {
        if let Ok(class_loader) = class_loader_val.l() {
            if let Ok(class_name) = env.new_string("org.gpclientopen.desktop.VpnBridge") {
                if let Ok(bridge_val) = env.call_method(
                    class_loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[JValue::Object(&class_name)],
                ) {
                    if let Ok(bridge_obj) = bridge_val.l() {
                        if let Ok(j_sub) = env.new_string(subtitle) {
                            let bridge_class: JClass<'_> = bridge_obj.into();
                            let _ = env.call_static_method(
                                bridge_class,
                                "updateTileState",
                                "(Landroid/content/Context;ILjava/lang/String;)V",
                                &[
                                    JValue::Object(&context_obj),
                                    JValue::Int(state_code),
                                    JValue::Object(&j_sub),
                                ],
                            );
                        }
                    }
                }
            }
        }
    }
    std::mem::forget(context_obj);
}

/// Called from Android Notification "Disconnect" button, Quick Settings Tile, or VpnService.onRevoke().
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeRequestDisconnect(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    let handle_opt = SMS_OTP_APP_HANDLE.lock().unwrap().clone();
    if let Some(app_handle) = handle_opt {
        if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
            let _ = st.backend.disconnect();
        }
    }
}

/// Called when the user taps the Android Quick Settings Tile while disconnected.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeRequestQuickConnect(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    let handle_opt = SMS_OTP_APP_HANDLE.lock().unwrap().clone();
    if let Some(app_handle) = handle_opt {
        let _ = app_handle.emit("vpn://quick-connect", true);
    }
}

/// Called by Android ConnectivityManager.NetworkCallback on Wi-Fi <-> Cellular transitions.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeOnNetworkChanged(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    is_available: jni::sys::jboolean,
    transport: JString<'_>,
) {
    let online = is_available != 0;
    NETWORK_ONLINE.store(online, Ordering::SeqCst);
    let transport_name = env
        .get_string(&transport)
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "Network".to_string());

    let handle_opt = SMS_OTP_APP_HANDLE.lock().unwrap().clone();
    if online {
        ROAM_REQUESTED.store(true, Ordering::SeqCst);
        if let Some(app_handle) = handle_opt {
            if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
                st.backend.emit_external_log(
                    "INFO",
                    format!("[GPClient Open] Fiziksel ağ değişti ({transport_name}); tünel toparlanıyor..."),
                );
            }
        }
    } else if let Some(app_handle) = handle_opt {
        if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
            st.backend.emit_external_log(
                "WARN",
                "[GPClient Open] İnternet bağlantısı koptu; yeni ağ bekleniyor...".to_string(),
            );
        }
    }
}

/// Starts Google Play Services SMS User Consent listener via `SmsConsentBridge.startListening(Context)`.
pub fn jni_start_sms_consent() {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let started = (|| -> Result<bool, String> {
        let class_loader = env
            .call_method(&context_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
            .map_err(|e| e.to_string())?
            .l()
            .map_err(|e| e.to_string())?;
        let class_name = env
            .new_string("org.gpclientopen.desktop.SmsConsentBridge")
            .map_err(|e| e.to_string())?;
        let bridge_obj = env
            .call_method(
                class_loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&class_name)],
            )
            .map_err(|e| e.to_string())?
            .l()
            .map_err(|e| e.to_string())?;
        let bridge_class: JClass<'_> = bridge_obj.into();
        let ok = env
            .call_static_method(
                bridge_class,
                "startListening",
                "(Landroid/content/Context;)Z",
                &[JValue::Object(&context_obj)],
            )
            .map_err(|e| e.to_string())?
            .z()
            .map_err(|e| e.to_string())?;
        Ok(ok)
    })()
    .unwrap_or(false);

    std::mem::forget(context_obj);
    SMS_CONSENT_ACTIVE.store(started, Ordering::SeqCst);
}

/// Stops Google Play Services SMS User Consent listener cleanly when leaving OTP wait state.
pub fn jni_stop_sms_consent() {
    if !SMS_CONSENT_ACTIVE.swap(false, Ordering::SeqCst) {
        return;
    }
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    if let Ok(class_loader_val) =
        env.call_method(&context_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
    {
        if let Ok(class_loader) = class_loader_val.l() {
            if let Ok(class_name) = env.new_string("org.gpclientopen.desktop.SmsConsentBridge") {
                if let Ok(bridge_val) = env.call_method(
                    class_loader,
                    "loadClass",
                    "(Ljava/lang/String;)Ljava/lang/Class;",
                    &[JValue::Object(&class_name)],
                ) {
                    if let Ok(bridge_obj) = bridge_val.l() {
                        let bridge_class: JClass<'_> = bridge_obj.into();
                        let _ = env.call_static_method(
                            bridge_class,
                            "stopListening",
                            "(Landroid/content/Context;)V",
                            &[JValue::Object(&context_obj)],
                        );
                    }
                }
            }
        }
    }
    std::mem::forget(context_obj);
}

/// JNI callback invoked by Kotlin `SmsConsentBridge.nativeOnSmsMessageReceived(String)`
/// after the user approves the native Android SMS User Consent bottom sheet.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_SmsConsentBridge_nativeOnSmsMessageReceived(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    message: JString<'_>,
) {
    SMS_CONSENT_ACTIVE.store(false, Ordering::SeqCst);
    let Ok(sms_text) = env.get_string(&message).map(|s| s.to_string_lossy().into_owned()) else {
        return;
    };

    let handle_opt = SMS_OTP_APP_HANDLE.lock().unwrap().clone();
    let Some(app_handle) = handle_opt else {
        return;
    };

    match gp_auth::extract_otp_from_sms(&sms_text) {
        Some(code) => {
            if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
                st.backend.emit_external_log(
                    "INFO",
                    "[GPClient Open] SMS OTP kodu yakalandı ve doğrulama kutusuna dolduruldu."
                        .to_string(),
                );
            }
            let _ = app_handle.emit("vpn://sms-otp", code);
        }
        None => {
            if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
                st.backend.emit_external_log(
                    "WARN",
                    "[GPClient Open] Onaylanan SMS içinde doğrulama kodu ayrıştırılamadı; lütfen kodu elle girin."
                        .to_string(),
                );
            }
        }
    }
}
