#![cfg(target_os = "android")]

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{Local, Utc};
use jni::objects::{JClass, JObject, JString, JValue};
use jni::{JNIEnv, JavaVM};
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};
use tauri::{Emitter, Manager};
use zeroize::{Zeroize, Zeroizing};

use crate::backend::array_proto::{
    self, ArrayLoginOutcome, ARRAY_FLAG_DATA, ARRAY_FLAG_DATA_ALT, ARRAY_FLAG_DISCONNECT,
    ARRAY_FLAG_KEEPALIVE,
};
use crate::backend::cstp_proto::{
    self, CstpAuthStep, CstpTunnelConfig, CSTP_MAGIC, CSTP_PKT_DATA, CSTP_PKT_DISCONNECT,
    CSTP_PKT_DPD_REQ, CSTP_PKT_DPD_RESP, CSTP_PKT_KEEPALIVE,
};
use crate::backend::esp_proto::EspSession;
use crate::backend::f5_proto::{self, F5LoginOutcome};
use crate::backend::fortinet_proto::{
    self, FortiAuthStep, LCP_CONF_ACK, LCP_CONF_NAK, LCP_CONF_REJ, LCP_CONF_REQ, LCP_ECHO_REPLY,
    LCP_ECHO_REQ, LCP_TERM_ACK, LCP_TERM_REQ, PPP_PROTO_IPCP, PPP_PROTO_IPV4, PPP_PROTO_LCP,
};
use crate::backend::gp_auth::{
    self, GatewayLoginAuth, GatewayTunnelConfig, GpClientIdentity, GpHttpOutcome,
};
use crate::backend::nc_proto;
use crate::backend::pulse_proto::{
    self, PulseLoginOutcome, IFT_TYPE_CONFIG, IFT_TYPE_IP_PACKET, IFT_TYPE_KEEPALIVE,
    IFT_VENDOR_JUNIPER,
};
use crate::backend::VpnBackend;
use crate::models::{
    AppSettings, GatewayOption, InstalledAppInfo, LogEntry, SessionHistoryEntry, VpnProfile,
    VpnProtocol, VpnState, VpnStatusSnapshot,
};
use crate::storage::StorageManager;

const GPST_MAGIC: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
const GPST_DPD_PKT: [u8; 16] = [
    0x1a, 0x2b, 0x3c, 0x4d, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

pub type StateCallback = Arc<dyn Fn(VpnStatusSnapshot) + Send + Sync>;
pub type LogCallback = Arc<dyn Fn(LogEntry) + Send + Sync>;
pub type GatewayCacheCallback =
    Arc<dyn Fn(String, Vec<GatewayOption>, Option<String>) + Send + Sync>;
pub type HipSubmittedCallback = Arc<dyn Fn(String) + Send + Sync>;
pub type SessionRecordedCallback = Arc<dyn Fn(SessionHistoryEntry) + Send + Sync>;
type SamlChannelTx = mpsc::Sender<Option<(Option<String>, String)>>;

struct AndroidRuntime {
    status: VpnStatusSnapshot,
    logs: Vec<LogEntry>,
    active: bool,
    session_gen: u64,
    stop_flag: Arc<AtomicBool>,
    tun_fd: i32,
    active_gateway_host: String,
    active_jnlp_cookie: String,
    active_ignore_cert: bool,
    active_cert_pin: String,
    active_proxy_url: String,
    active_identity: Option<GpClientIdentity>,
    sms_tx: Option<mpsc::Sender<Option<String>>>,
    gw_tx: Option<mpsc::Sender<Option<String>>>,
    saml_tx: Option<SamlChannelTx>,
    last_auto_totp_at: Option<Instant>,
}

impl Default for AndroidRuntime {
    fn default() -> Self {
        Self {
            status: VpnStatusSnapshot::default(),
            logs: Vec::new(),
            active: false,
            session_gen: 0,
            stop_flag: Arc::new(AtomicBool::new(false)),
            tun_fd: -1,
            active_gateway_host: String::new(),
            active_jnlp_cookie: String::new(),
            active_ignore_cert: false,
            active_cert_pin: String::new(),
            active_proxy_url: String::new(),
            active_identity: None,
            sms_tx: None,
            gw_tx: None,
            saml_tx: None,
            last_auto_totp_at: None,
        }
    }
}

std::thread_local! {
    static CURRENT_ANDROID_GEN: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

struct AndroidSessionGuard {
    runtime: Arc<Mutex<AndroidRuntime>>,
    session_gen: u64,
    prev_gen: Option<u64>,
}

impl AndroidSessionGuard {
    fn enter(runtime: Arc<Mutex<AndroidRuntime>>, session_gen: u64) -> Self {
        let prev_gen = CURRENT_ANDROID_GEN.with(|c| c.replace(Some(session_gen)));
        Self {
            runtime,
            session_gen,
            prev_gen,
        }
    }
}

impl Drop for AndroidSessionGuard {
    fn drop(&mut self) {
        let prev = self.prev_gen;
        CURRENT_ANDROID_GEN.with(|c| c.set(prev));
        let leaked_fd = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.session_gen == self.session_gen {
                rt.active = false;
                rt.sms_tx = None;
                rt.gw_tx = None;
                rt.saml_tx = None;
                rt.active_jnlp_cookie.zeroize();
                rt.active_proxy_url.zeroize();
                let fd = rt.tun_fd;
                rt.tun_fd = -1;
                fd
            } else {
                -1
            }
        };
        if leaked_fd >= 0 {
            unsafe {
                libc::close(leaked_fd);
            }
            let _ = jni_stop_vpn_service();
        }
    }
}

/// Validates that an inbound tunnel payload is a genuine IPv4 packet (version nibble == 4, len >= 20)
/// before writing to Android's TUN fd, blocking IPv6 packet injection into the IPv6 sink interface.
#[inline]
fn write_ipv4_to_tun(tun_fd: i32, pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ip_total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if ip_total_len < 20 || ip_total_len > pkt.len() {
        return None;
    }
    let written = unsafe {
        libc::write(tun_fd, pkt.as_ptr() as *const libc::c_void, ip_total_len)
    };
    if written > 0 {
        Some(written as usize)
    } else {
        None
    }
}

/// Reads an HTTP/1.1 tunnel upgrade response header block up to `\r\n\r\n`, enforcing an overall
/// deadline and verifying exact HTTP status code token (`101` / `200`) to prevent stream desync.
fn read_http_upgrade_response(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    stop_flag: &AtomicBool,
    max_bytes: usize,
    timeout: Duration,
    allowed_codes: &[&str],
    label: &str,
) -> Result<String, String> {
    let mut hdr_bytes = Vec::with_capacity(512);
    let mut one = [0u8; 1];
    let deadline = Instant::now() + timeout;
    let mut complete = false;
    while hdr_bytes.len() < max_bytes && !stop_flag.load(Ordering::SeqCst) {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return Err(format!("{label} response header timed out."));
        };
        let _ = tls.sock.set_read_timeout(Some(rem.min(Duration::from_millis(300))));
        match read_exact_with_deadline(tls, &mut one, stop_flag, deadline) {
            Ok(()) => {
                hdr_bytes.push(one[0]);
                if hdr_bytes.ends_with(b"\r\n\r\n") {
                    complete = true;
                    break;
                }
            }
            Err(e) => return Err(format!("{label} header read error: {e}")),
        }
    }
    if stop_flag.load(Ordering::SeqCst) {
        return Err("Connection cancelled.".to_string());
    }
    if !complete {
        return Err(format!("{label} response header incomplete or exceeded limit."));
    }
    let text = String::from_utf8_lossy(&hdr_bytes).into_owned();
    let first_line = text.lines().next().unwrap_or("");
    let status_code = first_line.split_whitespace().nth(1).unwrap_or("");
    if !allowed_codes.contains(&status_code) {
        return Err(format!("{label} tunnel rejected: {first_line}"));
    }
    Ok(text)
}

fn spawn_best_effort_logout_get(
    client: reqwest::blocking::Client,
    url: String,
    cookie_header: Zeroizing<String>,
) {
    std::thread::spawn(move || {
        let _ = client
            .get(&url)
            .timeout(Duration::from_secs(3))
            .header(reqwest::header::COOKIE, cookie_header.as_str())
            .send();
    });
}

impl Drop for AndroidRuntime {
    fn drop(&mut self) {
        self.active_jnlp_cookie.zeroize();
        self.active_proxy_url.zeroize();
    }
}

pub struct AndroidVpnBackend {
    runtime: Arc<Mutex<AndroidRuntime>>,
    storage: Arc<StorageManager>,
    on_state: Mutex<Option<StateCallback>>,
    on_log: Mutex<Option<LogCallback>>,
    on_gateways_cached: Mutex<Option<GatewayCacheCallback>>,
    on_hip_submitted: Mutex<Option<HipSubmittedCallback>>,
    on_session_recorded: Mutex<Option<SessionRecordedCallback>>,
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

    pub fn emit_external_log(&self, level: &str, message: String) {
        self.emit_log(level, message);
    }

    fn emit_hip_submitted(&self, timestamp: String) {
        let cb = self.on_hip_submitted.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(cb) = cb {
            cb(timestamp);
        }
    }

    fn emit_session_recorded(&self, entry: SessionHistoryEntry) {
        let cb = self
            .on_session_recorded
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(cb) = cb {
            cb(entry);
        }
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
                let drain = rt.logs.len() - 500;
                rt.logs.drain(0..drain);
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

    fn fail_with(&self, message: String) {
        let expected_gen = CURRENT_ANDROID_GEN.with(|c| c.get());
        let (cancelled, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(exp) = expected_gen
                && rt.session_gen != exp
            {
                return;
            }
            let cancelled = rt.stop_flag.load(Ordering::SeqCst);
            rt.active = false;
            rt.tun_fd = -1;
            rt.sms_tx = None;
            rt.gw_tx = None;
            rt.saml_tx = None;
            rt.last_auto_totp_at = None;
            rt.status.connected_at_epoch_ms = None;
            rt.status.pending_sms_prompt = None;
            rt.status.pending_saml_url = None;
            rt.status.pending_gateways.clear();
            rt.status.rx_bytes = 0;
            rt.status.tx_bytes = 0;
            rt.status.rx_bps = 0;
            rt.status.tx_bps = 0;
            rt.status.latency_ms = None;
            rt.status.gateway_ip.clear();
            rt.status.mtu = None;
            rt.status.dns_servers.clear();
            rt.status.include_routes.clear();
            rt.status.exclude_routes.clear();
            rt.status.session_expires_at = None;
            rt.status.session_expires_at_epoch_ms = None;
            if cancelled {
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "".to_string();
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

    /// Atomically clears `rt.tun_fd = -1` under `self.runtime` lock before closing the TUN fd so
    /// an unwind between `libc::close()` and `finish_android_tunnel()` can never double-close it.
    fn take_and_close_tun_fd(&self, fallback_fd: i32) {
        let fd_to_close = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.tun_fd >= 0 {
                let fd = rt.tun_fd;
                rt.tun_fd = -1;
                fd
            } else if fallback_fd >= 0 {
                fallback_fd
            } else {
                -1
            }
        };
        if fd_to_close >= 0 {
            unsafe {
                libc::close(fd_to_close);
            }
        }
    }

    /// Atomically snapshots session history, clears `rt.active` + `tun_fd`, and emits final state
    /// under a single mutex acquisition gated by `CURRENT_ANDROID_GEN` (prevents teardown split-lock races).
    fn finish_android_tunnel(
        &self,
        profile_name: &str,
        err_msg: Option<String>,
        clean_disconnect_msg: &str,
    ) {
        let expected_gen = CURRENT_ANDROID_GEN.with(|c| c.get());
        let outcome = if err_msg.is_some() { "error" } else { "disconnected" };
        let (entry_opt, snap_opt, log_err) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(exp) = expected_gen
                && rt.session_gen != exp
            {
                return;
            }
            let entry = rt.status.connected_at_epoch_ms.map(|start_ms| {
                let end_ms = Utc::now().timestamp_millis();
                let dur = ((end_ms - start_ms).max(0) / 1000) as u64;
                let started_str = chrono::DateTime::from_timestamp_millis(start_ms)
                    .map(|dt| dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string())
                    .unwrap_or_default();
                SessionHistoryEntry {
                    id: uuid::Uuid::new_v4().to_string(),
                    profile_name: profile_name.to_string(),
                    server: rt.status.active_server.clone(),
                    protocol: rt.status.tunnel_protocol.clone(),
                    started_at: started_str,
                    ended_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
                    duration_secs: dur,
                    rx_bytes: rt.status.rx_bytes,
                    tx_bytes: rt.status.tx_bytes,
                    latency_ms: rt.status.latency_ms,
                    outcome: outcome.to_string(),
                }
            });
            let cancelled = rt.stop_flag.load(Ordering::SeqCst);
            rt.tun_fd = -1;
            rt.active = false;
            rt.sms_tx = None;
            rt.gw_tx = None;
            rt.saml_tx = None;
            rt.last_auto_totp_at = None;
            rt.active_gateway_host.clear();
            rt.active_cert_pin.clear();
            rt.active_identity = None;
            rt.active_jnlp_cookie.zeroize();
            rt.active_proxy_url.zeroize();
            let err_to_log = match err_msg {
                Some(e) if !cancelled => {
                    rt.status = VpnStatusSnapshot {
                        state: VpnState::Error,
                        message: e.clone(),
                        active_profile_id: rt.status.active_profile_id.clone(),
                        active_server: rt.status.active_server.clone(),
                        ..VpnStatusSnapshot::default()
                    };
                    Some(e)
                }
                _ => {
                    rt.status = VpnStatusSnapshot {
                        state: VpnState::Disconnected,
                        message: clean_disconnect_msg.to_string(),
                        ..VpnStatusSnapshot::default()
                    };
                    None
                }
            };
            (entry, Some(rt.status.clone()), err_to_log)
        };
        if let Some(entry) = entry_opt {
            self.emit_session_recorded(entry);
        }
        if let Some(e) = log_err {
            self.emit_log("ERROR", format!("[GPClient Open] {e}"));
        } else {
            self.emit_log("INFO", "[GPClient Open] Android VPN tunnel closed cleanly.".to_string());
        }
        if let Some(snap) = snap_opt {
            self.emit_state(snap);
        }
    }

    fn update_live_telemetry(
        &self,
        rx_bytes: u64,
        tx_bytes: u64,
        rx_bps: u64,
        tx_bps: u64,
        latency_ms: Option<u32>,
    ) {
        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.status.state != VpnState::Connected {
                return;
            }
            rt.status.rx_bytes = rx_bytes;
            rt.status.tx_bytes = tx_bytes;
            rt.status.rx_bps = rx_bps;
            rt.status.tx_bps = tx_bps;
            if latency_ms.is_some() {
                rt.status.latency_ms = latency_ms;
            }
            rt.status.clone()
        };
        self.emit_state(snap);
    }

    fn wait_for_saml(
        &self,
        login_url: &str,
        expected_host: &str,
    ) -> Option<(Option<String>, String)> {
        let (tx, rx) = mpsc::channel::<Option<(Option<String>, String)>>();
        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.stop_flag.load(Ordering::SeqCst) {
                return None;
            }
            rt.saml_tx = Some(tx);
            if !expected_host.trim().is_empty() {
                rt.status.active_server = expected_host.trim().to_string();
            }
            rt.status.state = VpnState::WaitingForSaml;
            rt.status.message = "Waiting for corporate SSO (SAML) sign-in...".to_string();
            rt.status.pending_saml_url = Some(login_url.to_string());
            rt.status.clone()
        };
        self.emit_log("INFO", "[GPClient Open] Waiting for SAML / SSO sign-in.".to_string());
        self.emit_state(snap);
        rx.recv().ok().flatten()
    }

    fn wait_for_sms(&self, prompt: &str) -> Option<String> {
        // Release runtime mutex before reading KeyStore-backed TOTP secret from disk/JNI.
        let pid_opt = {
            let rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.stop_flag.load(Ordering::SeqCst) {
                return None;
            }
            let recent = rt
                .last_auto_totp_at
                .map(|t| t.elapsed() < Duration::from_secs(25))
                .unwrap_or(false);
            if !recent {
                rt.status.active_profile_id.clone()
            } else {
                None
            }
        };
        let auto_totp = pid_opt
            .as_deref()
            .and_then(|pid| self.storage.get_totp_secret(pid).map(Zeroizing::new))
            .and_then(|sec| crate::totp::generate_totp_now(&sec).ok());
        if let Some(code) = auto_totp {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.stop_flag.load(Ordering::SeqCst) {
                return None;
            }
            rt.last_auto_totp_at = Some(Instant::now());
            drop(rt);
            self.emit_log(
                "INFO",
                "[GPClient Open] Auto-submitting RFC 6238 TOTP code.".to_string(),
            );
            return Some(code);
        }

        let (tx, rx) = mpsc::channel::<Option<String>>();
        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.stop_flag.load(Ordering::SeqCst) {
                return None;
            }
            rt.sms_tx = Some(tx);
            rt.status.state = VpnState::WaitingForSms;
            rt.status.message = "Waiting for SMS / OTP code.".to_string();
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
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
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
        session_gen: u64,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        let _session_guard = AndroidSessionGuard::enter(Arc::clone(&self.runtime), session_gen);
        match profile.protocol {
            VpnProtocol::Anyconnect => {
                self.run_android_cstp_session(profile, password, settings);
                return;
            }
            VpnProtocol::Fortinet => {
                self.run_android_fortinet_session(profile, password, settings);
                return;
            }
            VpnProtocol::Pulse => {
                self.run_android_pulse_session(profile, password, settings);
                return;
            }
            VpnProtocol::Nc => {
                self.run_android_nc_session(profile, password, settings);
                return;
            }
            VpnProtocol::F5 => {
                self.run_android_f5_session(profile, password, settings);
                return;
            }
            VpnProtocol::Array => {
                self.run_android_array_session(profile, password, settings);
                return;
            }
            VpnProtocol::Gp => {}
        }

        let password = Zeroizing::new(password);
        let username = profile.username.trim().to_string();

        let stop_flag = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).stop_flag.clone();
        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let proxy_opt = {
            let p = settings.proxy_url.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let skip_local_dns = proxy_opt.is_some();
        let mut identity = GpClientIdentity::from_settings(&settings);
        let client = match gp_auth::build_http_client_pinned_with_proxy(
            &identity,
            settings.ignore_cert_errors,
            pin_opt,
            proxy_opt,
        ) {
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
                    let otp = Zeroizing::new(self.wait_for_sms(&message)?);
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
                            Some(Err("Gateway requires SAML authentication.".to_string()))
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

        // 1. Authenticate (Direct Gateway, Cached Gateway, or Fresh Portal Discovery)
        let auth_result: Result<(GatewayOption, String, GpClientIdentity), String> = if profile.use_direct_gateway {
            let gw = GatewayOption {
                name: profile.name.clone(),
                host: profile.server.trim().to_string(),
                priority: Some(1),
            };
            self.emit_log("INFO", format!("[GPClient Open] Connecting to gateway: {}", gw.host));
            match gp_auth::prelogin(&client, &gw.host, true, &identity) {
                Ok(GpHttpOutcome::Ready(_)) => match run_gw_password_login(&client, &gw, &identity, None) {
                    Some(Ok(cookie)) => Ok((gw, cookie, identity.clone())),
                    Some(Err(e)) => Err(e),
                    None => Err("Connection cancelled.".to_string()),
                },
                Ok(GpHttpOutcome::SamlRequired(saml)) => {
                    let Some(url) = saml.login_url else {
                        self.fail_with("Failed to parse SAML redirect URL.".to_string());
                        return;
                    };
                    let Some((saml_user, prelogin_cookie)) = self.wait_for_saml(&url, &gw.host) else {
                        self.fail_with("SAML sign-in cancelled.".to_string());
                        return;
                    };
                    let prelogin_cookie = Zeroizing::new(prelogin_cookie);
                    let eff_user = saml_user.unwrap_or_else(|| username.clone());
                    match gp_auth::gateway_login(
                        &client,
                        &gw,
                        &eff_user,
                        GatewayLoginAuth::PreloginCookie { cookie: &prelogin_cookie },
                        sel_type,
                        None,
                        &identity,
                        skip_local_dns,
                    ) {
                        Ok(GpHttpOutcome::Ready(cookie)) => Ok((gw, cookie, identity.clone())),
                        Ok(_) => Err("SAML gateway authentication did not complete.".to_string()),
                        Err(e) => Err(e),
                    }
                }
                Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => Err(r),
                Ok(GpHttpOutcome::MfaChallenge { .. }) => Err("Unexpected prelogin response.".to_string()),
                Err(e) => Err(e),
            }
        } else {
            // Try cached gateways first for single-SMS/0-SMS fast path
            let usable_cached: Vec<GatewayOption> = profile
                .cached_gateways
                .iter()
                .filter(|g| crate::models::is_safe_gateway_host(&g.host))
                .cloned()
                .collect();

            let mut cached_auth: Option<Result<(GatewayOption, String, GpClientIdentity), String>> = None;

            if !usable_cached.is_empty() {
                let chosen_opt = if settings.gateway_selection == "manual" && usable_cached.len() > 1 {
                    self.wait_for_gateway(
                        &usable_cached,
                        "Select a cached GlobalProtect gateway.",
                    )
                } else if usable_cached.len() == 1 {
                    Some(usable_cached[0].clone())
                } else {
                    Some(pick_fastest_gateway(&usable_cached, proxy_opt.is_some(), &stop_flag))
                };

                if let Some(chosen) = chosen_opt {
                    self.emit_log(
                        "INFO",
                        format!(
                            "[GPClient Open] Using cached gateway: {} ({})",
                            chosen.name, chosen.host
                        ),
                    );
                    let same_host = extract_bare_host_android(&chosen.host)
                        .eq_ignore_ascii_case(&extract_bare_host_android(&profile.server));
                    let cached_gw_pin = if same_host {
                        pin_opt
                    } else {
                        if pin_opt.is_some() && settings.ignore_cert_errors {
                            self.fail_with(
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
                        proxy_opt,
                    ) {
                        Ok(c) => c,
                        Err(e) => {
                            self.fail_with(e);
                            return;
                        }
                    };
                    match gp_auth::prelogin(&cached_gw_client, &chosen.host, true, &identity) {
                        Ok(GpHttpOutcome::Ready(_)) => {
                            if settings.remember_session_cookies
                                && let Some(saved_cookie) = self.storage.get_portal_cookie(&profile.id).map(Zeroizing::new) {
                                    if let Ok(GpHttpOutcome::Ready(jnlp_cookie)) = gp_auth::gateway_login(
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
                                        self.emit_log(
                                            "INFO",
                                            "[GPClient Open] Gateway authenticated with saved session cookie.".to_string(),
                                        );
                                        cached_auth = Some(Ok((chosen.clone(), jnlp_cookie, identity.clone())));
                                    } else {
                                        let _ = self.storage.delete_portal_cookie(&profile.id);
                                    }
                                }

                            if cached_auth.is_none() {
                                cached_auth = match run_gw_password_login(&cached_gw_client, &chosen, &identity, None) {
                                    Some(Ok(cookie)) => Some(Ok((chosen, cookie, identity.clone()))),
                                    Some(Err(e)) => Some(Err(e)),
                                    None => Some(Err("Connection cancelled.".to_string())),
                                };
                            }
                        }
                        Ok(GpHttpOutcome::SamlRequired(saml)) => {
                            if let Some(url) = saml.login_url
                                && let Some((saml_user, prelogin_cookie)) =
                                    self.wait_for_saml(&url, &chosen.host)
                            {
                                let prelogin_cookie = Zeroizing::new(prelogin_cookie);
                                let eff_user = saml_user.unwrap_or_else(|| username.clone());
                                cached_auth = Some(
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
                                        Ok(GpHttpOutcome::Ready(cookie)) => Ok((chosen, cookie, identity.clone())),
                                        Ok(_) => Err("SAML gateway authentication did not complete.".to_string()),
                                        Err(e) => Err(e),
                                    },
                                );
                            } else {
                                cached_auth = Some(Err("SAML sign-in cancelled.".to_string()));
                            }
                        }
                        _ => {
                            self.emit_log(
                                "WARN",
                                "[GPClient Open] Cached gateway unreachable; refreshing gateway list from Portal...".to_string(),
                            );
                            self.emit_gateways_cached(profile.id.clone(), Vec::new(), None);
                        }
                    }
                } else {
                    cached_auth = Some(Err("Connection cancelled.".to_string()));
                }
            }

            match cached_auth {
                Some(res) => res,
                None => {
                    // Fresh Portal discovery + official override cookie handoff
                    self.emit_log(
                        "INFO",
                        format!("[GPClient Open] Connecting to GlobalProtect Portal: {}", profile.server),
                    );
                    let (region, saml_cookie_opt) = match gp_auth::prelogin(&client, &profile.server, false, &identity) {
                        Ok(GpHttpOutcome::Ready(r)) => (r, None),
                        Ok(GpHttpOutcome::SamlRequired(saml)) => {
                            let Some(url) = saml.login_url else {
                                self.fail_with("Failed to parse portal SAML redirect URL.".to_string());
                                return;
                            };
                            let Some((saml_user, prelogin_cookie)) =
                                self.wait_for_saml(&url, &profile.server)
                            else {
                                self.fail_with("SAML sign-in cancelled.".to_string());
                                return;
                            };
                            (saml.region, Some((saml_user, prelogin_cookie)))
                        }
                        Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => {
                            self.fail_with(r);
                            return;
                        }
                        Ok(GpHttpOutcome::MfaChallenge { .. }) => ("Any".to_string(), None),
                        Err(e) => {
                            self.fail_with(e);
                            return;
                        }
                    };

                    let mut effective_user = username.clone();
                    let policy_res = if let Some((saml_user, prelogin_cookie)) = saml_cookie_opt {
                        let prelogin_cookie = Zeroizing::new(prelogin_cookie);
                        if let Some(u) = saml_user.filter(|s| !s.trim().is_empty()) {
                            effective_user = u;
                        }
                        gp_auth::portal_getconfig_with_prelogin_cookie(
                            &client,
                            &profile.server,
                            &effective_user,
                            &prelogin_cookie,
                            &region,
                            &identity,
                        )
                    } else {
                        if username.is_empty() {
                            self.fail_with("Please enter a valid username.".to_string());
                            return;
                        }
                        if password.is_empty() {
                            self.fail_with(
                                "No saved password for this profile. Please enter your password."
                                    .to_string(),
                            );
                            return;
                        }
                        gp_auth::portal_getconfig(
                            &client,
                            &profile.server,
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
                            let Some(otp) = self.wait_for_sms(&message).map(Zeroizing::new) else {
                                self.fail_with("Connection cancelled.".to_string());
                                return;
                            };
                            match gp_auth::portal_getconfig(
                                &client,
                                &profile.server,
                                &effective_user,
                                &otp,
                                &input_str,
                                &region,
                                &identity,
                            ) {
                                Ok(GpHttpOutcome::Ready(p)) => p,
                                Ok(_) => {
                                    self.fail_with("Portal requested additional verification.".to_string());
                                    return;
                                }
                                Err(e) => {
                                    self.fail_with(e);
                                    return;
                                }
                            }
                        }
                        Ok(GpHttpOutcome::SamlRequired(_)) => {
                            self.fail_with("Portal requested additional SAML authentication.".to_string());
                            return;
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
                    let has_override = policy.user_auth_cookie.is_some() || policy.prelogon_user_auth_cookie.is_some();

                    self.emit_log(
                        "INFO",
                        format!(
                            "[GPClient Open] Portal config received ({} gateways, override cookie: {}).",
                            policy.gateways.len(),
                            if has_override { "present" } else { "none" }
                        ),
                    );

                    if settings.remember_session_cookies
                        && let Some(c) = policy.user_auth_cookie.as_deref() {
                            let _ = self.storage.set_portal_cookie(&profile.id, c);
                        }

                    let safe_gateways: Vec<GatewayOption> = policy
                        .gateways
                        .iter()
                        .filter(|g| crate::models::is_safe_gateway_host(&g.host))
                        .cloned()
                        .collect();
                    if safe_gateways.is_empty() {
                        self.fail_with(
                            "Portal did not return any valid gateway hostnames.".to_string(),
                        );
                        return;
                    }

                    let chosen = if settings.gateway_selection == "manual" && safe_gateways.len() > 1 {
                        match self.wait_for_gateway(&safe_gateways, "Select a GlobalProtect gateway to connect.") {
                            Some(g) => g,
                            None => {
                                self.fail_with("Connection cancelled.".to_string());
                                return;
                            }
                        }
                    } else {
                        pick_fastest_gateway(&safe_gateways, proxy_opt.is_some(), &stop_flag)
                    };

                    let same_host = extract_bare_host_android(&chosen.host)
                        .eq_ignore_ascii_case(&extract_bare_host_android(&profile.server));
                    let gw_pin_opt = if same_host {
                        pin_opt
                    } else {
                        if pin_opt.is_some() && settings.ignore_cert_errors {
                            self.fail_with(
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
                        proxy_opt,
                    ) {
                        Ok(c) => c,
                        Err(e) => {
                            self.fail_with(e);
                            return;
                        }
                    };

                    self.emit_gateways_cached(
                        profile.id.clone(),
                        safe_gateways.clone(),
                        Some(chosen.name.clone()),
                    );

                    let mut gw_saml_required: Option<gp_auth::SamlChallenge> = None;
                    match gp_auth::prelogin(&gw_client, &chosen.host, true, &identity) {
                        Ok(GpHttpOutcome::Ready(_)) | Ok(GpHttpOutcome::MfaChallenge { .. }) => {}
                        Ok(GpHttpOutcome::SamlRequired(saml)) => {
                            gw_saml_required = Some(saml);
                        }
                        Ok(GpHttpOutcome::FallbackToOpenConnect(r)) => {
                            self.fail_with(r);
                            return;
                        }
                        Err(e) => {
                            self.fail_with(e);
                            return;
                        }
                    }

                    if has_override {
                        if let Ok(GpHttpOutcome::Ready(jnlp_cookie)) = gp_auth::gateway_login(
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
                            self.emit_log(
                                "INFO",
                                "[GPClient Open] Gateway authenticated via portal override cookie (single OTP)!".to_string(),
                            );
                            Ok((chosen, jnlp_cookie, identity))
                        } else if let Some(saml) = gw_saml_required {
                            if let Some(url) = saml.login_url
                                && let Some((saml_user, prelogin_cookie)) =
                                    self.wait_for_saml(&url, &chosen.host)
                            {
                                let prelogin_cookie = Zeroizing::new(prelogin_cookie);
                                let eff_user = saml_user.unwrap_or_else(|| effective_user.clone());
                                match gp_auth::gateway_login(
                                    &gw_client,
                                    &chosen,
                                    &eff_user,
                                    GatewayLoginAuth::PreloginCookie { cookie: &prelogin_cookie },
                                    sel_type,
                                    policy.connect_method.as_deref(),
                                    &identity,
                                    skip_local_dns,
                                ) {
                                    Ok(GpHttpOutcome::Ready(cookie)) => Ok((chosen, cookie, identity)),
                                    Ok(_) => Err("Gateway SAML authentication did not complete.".to_string()),
                                    Err(e) => Err(e),
                                }
                            } else {
                                Err("Gateway SAML sign-in cancelled.".to_string())
                            }
                        } else {
                            match run_gw_password_login(&gw_client, &chosen, &identity, policy.connect_method.as_deref()) {
                                Some(Ok(cookie)) => Ok((chosen, cookie, identity)),
                                Some(Err(e)) => Err(e),
                                None => Err("Connection cancelled.".to_string()),
                            }
                        }
                    } else if let Some(saml) = gw_saml_required {
                        if let Some(url) = saml.login_url
                            && let Some((saml_user, prelogin_cookie)) =
                                self.wait_for_saml(&url, &chosen.host)
                        {
                            let prelogin_cookie = Zeroizing::new(prelogin_cookie);
                            let eff_user = saml_user.unwrap_or_else(|| effective_user.clone());
                            match gp_auth::gateway_login(
                                &gw_client,
                                &chosen,
                                &eff_user,
                                GatewayLoginAuth::PreloginCookie { cookie: &prelogin_cookie },
                                sel_type,
                                policy.connect_method.as_deref(),
                                &identity,
                                skip_local_dns,
                            ) {
                                Ok(GpHttpOutcome::Ready(cookie)) => Ok((chosen, cookie, identity)),
                                Ok(_) => Err("Gateway SAML authentication did not complete.".to_string()),
                                Err(e) => Err(e),
                            }
                        } else {
                            Err("Gateway SAML sign-in cancelled.".to_string())
                        }
                    } else {
                        match run_gw_password_login(&gw_client, &chosen, &identity, policy.connect_method.as_deref()) {
                            Some(Ok(cookie)) => Ok((chosen, cookie, identity)),
                            Some(Err(e)) => Err(e),
                            None => Err("Connection cancelled.".to_string()),
                        }
                    }
                }
            }
        };

        let (gateway, jnlp_cookie, final_identity) = match auth_result {
            Ok((gw, cookie, id)) => (gw, Zeroizing::new(cookie), id),
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };

        if stop_flag.load(Ordering::SeqCst) {
            self.fail_with("Connection cancelled.".to_string());
            return;
        }

        // 2. Fetch Gateway tunnel config (`POST /ssl-vpn/getconfig.esp`)
        let gw_pin_opt = if extract_bare_host_android(&gateway.host)
            .eq_ignore_ascii_case(&extract_bare_host_android(&profile.server))
        {
            pin_opt
        } else {
            None
        };
        let final_client = match gp_auth::build_http_client_pinned_with_proxy(
            &final_identity,
            settings.ignore_cert_errors,
            gw_pin_opt,
            proxy_opt,
        ) {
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

        if let Some(custom_mtu) = settings.mtu
            && (576..=1500).contains(&custom_mtu) {
                tunnel_cfg.mtu = custom_mtu;
            }
        let proxy_active = !settings.proxy_url.trim().is_empty();
        apply_profile_custom_network(
            &mut tunnel_cfg.include_routes,
            &mut tunnel_cfg.exclude_routes,
            &mut tunnel_cfg.dns_servers,
            &profile,
            settings.allow_lan && !settings.android_kill_switch,
            proxy_active,
        );

        self.emit_log(
            "INFO",
            format!(
                "[GPClient Open] VPN IP: {}, MTU: {}, DNS: {}, Routes: {}",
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
                    format!("[GPClient Open] HIP posture report submitted ({ts})."),
                );
                self.emit_hip_submitted(ts);
            }
            Ok(None) => {}
            Err(e) => {
                self.emit_log("WARN", format!("[GPClient Open] HIP report warning: {e}"));
            }
        }

        // 3. Establish Android VpnService TUN interface via Kotlin JNI bridge (Split Tunneling + Kill Switch)
        let tun_fd = match jni_establish_vpn_tunnel(
            &tunnel_cfg.ip_address,
            tunnel_cfg.mtu,
            &tunnel_cfg.dns_servers,
            &tunnel_cfg.include_routes,
            &tunnel_cfg.exclude_routes,
            &gateway.host,
            &settings.split_tunnel_mode,
            &settings.split_tunnel_apps,
            settings.android_kill_switch,
        ) {
            Ok(fd) if fd >= 0 => fd,
            Ok(_) => {
                let gw_host = gateway.host.clone();
                let jnlp_clone = Zeroizing::new(jnlp_cookie.to_string());
                let logout_client = final_client.clone();
                std::thread::spawn(move || {
                    gp_auth::gateway_logout(&logout_client, &gw_host, &jnlp_clone);
                });
                self.fail_with("Android VPN permission denied or TUN interface failed.".to_string());
                return;
            }
            Err(e) => {
                let gw_host = gateway.host.clone();
                let jnlp_clone = Zeroizing::new(jnlp_cookie.to_string());
                let logout_client = final_client.clone();
                std::thread::spawn(move || {
                    gp_auth::gateway_logout(&logout_client, &gw_host, &jnlp_clone);
                });
                self.fail_with(e);
                return;
            }
        };

        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                libc::close(tun_fd);
            }
            let _ = jni_stop_vpn_service();
            let gw_host = gateway.host.clone();
            let jnlp_clone = Zeroizing::new(jnlp_cookie.to_string());
            let logout_client = final_client.clone();
            std::thread::spawn(move || {
                gp_auth::gateway_logout(&logout_client, &gw_host, &jnlp_clone);
            });
            self.fail_with("Connection cancelled.".to_string());
            return;
        }

        {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.tun_fd = tun_fd;
            rt.active_gateway_host = gateway.host.clone();
            rt.active_jnlp_cookie = (*jnlp_cookie).clone();
            rt.active_ignore_cert = settings.ignore_cert_errors;
            rt.active_cert_pin = if extract_bare_host_android(&gateway.host)
                .eq_ignore_ascii_case(&extract_bare_host_android(&profile.server))
            {
                profile.server_cert_pin.trim().to_string()
            } else {
                String::new()
            };
            rt.active_proxy_url = settings.proxy_url.trim().to_string();
            rt.active_identity = Some(final_identity.clone());
            rt.status.gateway_ip = tunnel_cfg
                .ipsec
                .as_ref()
                .and_then(|ip| ip.gw_address.clone())
                .unwrap_or_else(|| gateway.host.clone());
            rt.status.mtu = Some(tunnel_cfg.mtu);
            rt.status.dns_servers = tunnel_cfg.dns_servers.clone();
            rt.status.include_routes = tunnel_cfg.include_routes.clone();
            rt.status.exclude_routes = tunnel_cfg.exclude_routes.clone();
            if let Some(secs) = tunnel_cfg.session_lifetime_secs {
                let clamped = secs.min(365 * 86_400) as i64;
                let exp_ms = Utc::now().timestamp_millis().saturating_add(clamped.saturating_mul(1000));
                rt.status.session_expires_at_epoch_ms = Some(exp_ms);
                if let Some(dt) = chrono::DateTime::from_timestamp_millis(exp_ms) {
                    rt.status.session_expires_at =
                        Some(dt.with_timezone(&Local).format("%Y-%m-%d %H:%M").to_string());
                }
            }
        }

        // 4. Open UDP ESP (RFC 4303) when available & enabled (skip UDP when corporate proxy is active)
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        NETWORK_ONLINE.store(true, Ordering::SeqCst);
        let tunnel_result = self.run_gpst_tls_with_roaming(
            &gateway,
            &jnlp_cookie,
            &tunnel_cfg,
            tun_fd,
            settings.ignore_cert_errors,
            settings.force_tcp_transport || proxy_opt.is_some(),
            settings.reconnect_timeout,
            stop_flag.clone(),
        );

        // 5. Clean teardown: atomically take & close TUN fd, stop Android VpnService, and dispatch best-effort logout
        self.take_and_close_tun_fd(tun_fd);
        let _ = jni_stop_vpn_service();
        {
            let gw_host = gateway.host.clone();
            let jnlp_clone = Zeroizing::new(jnlp_cookie.to_string());
            let logout_client = final_client.clone();
            std::thread::spawn(move || {
                gp_auth::gateway_logout(&logout_client, &gw_host, &jnlp_clone);
            });
        }
        self.finish_android_tunnel(&profile.name, tunnel_result.err(), "");
    }

    #[allow(clippy::too_many_arguments)]
    fn run_gpst_tls_with_roaming(
        &self,
        gateway: &GatewayOption,
        jnlp_cookie: &str,
        cfg: &GatewayTunnelConfig,
        tun_fd: i32,
        ignore_cert_errors: bool,
        force_tcp: bool,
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
        let has_proxy = !self.runtime.lock().unwrap_or_else(|e| e.into_inner()).active_proxy_url.trim().is_empty();
        // Never bypass a configured corporate HTTP/SOCKS5 proxy with direct UDP ESP packets.
        let mut esp_blocked = force_tcp || has_proxy;
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        // Persist a single EspSession (monotonic out_seq + anti-replay window) across roaming
        // retries for the lifetime of the SA so pre-roam packets cannot be replayed.
        let mut persistent_esp: Option<EspSession> = cfg
            .ipsec
            .as_ref()
            .and_then(|ipsec| EspSession::new(ipsec.clone()).ok());
        let latency_atomic =
            spawn_android_latency_probe(gateway.host.clone(), has_proxy, stop_flag.clone());

        loop {
            ROAM_REQUESTED.store(false, Ordering::SeqCst);

            let outcome = if !esp_blocked {
                if let Some(esp_session) = persistent_esp.as_mut() {
                    match self.run_esp_udp_once(
                        gateway,
                        cfg,
                        esp_session,
                        tun_fd,
                        stop_flag.clone(),
                        attempt > 0,
                        &mut total_rx,
                        &mut total_tx,
                        &latency_atomic,
                    ) {
                        Ok(GpstExitReason::EspFallbackToTls) => {
                            esp_blocked = true;
                            self.emit_log(
                                "INFO",
                                "[GPClient Open] UDP ESP timed out; falling back to GPST (TLS) tunnel..."
                                    .to_string(),
                            );
                            self.run_gpst_tls_once(
                                gateway,
                                jnlp_cookie,
                                cfg,
                                tun_fd,
                                ignore_cert_errors,
                                stop_flag.clone(),
                                attempt > 0,
                                &mut total_rx,
                                &mut total_tx,
                                &latency_atomic,
                            )
                        }
                        other => other,
                    }
                } else {
                    self.run_gpst_tls_once(
                        gateway,
                        jnlp_cookie,
                        cfg,
                        tun_fd,
                        ignore_cert_errors,
                        stop_flag.clone(),
                        attempt > 0,
                        &mut total_rx,
                        &mut total_tx,
                        &latency_atomic,
                    )
                }
            } else {
                self.run_gpst_tls_once(
                    gateway,
                    jnlp_cookie,
                    cfg,
                    tun_fd,
                    ignore_cert_errors,
                    stop_flag.clone(),
                    attempt > 0,
                    &mut total_rx,
                    &mut total_tx,
                    &latency_atomic,
                )
            };

            match outcome {
                Ok(GpstExitReason::Stopped) => return Ok(()),
                Ok(GpstExitReason::EspFallbackToTls) => {
                    esp_blocked = true;
                    continue;
                }
                Ok(GpstExitReason::RoamReconnect) => {
                    attempt = 1;
                    self.emit_log(
                        "INFO",
                        "[GPClient Open] Network changed; refreshing tunnel with active session..."
                            .to_string(),
                    );
                }
                Err(err) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(());
                    }
                    if err.contains("START_TUNNEL")
                        || err.contains("session invalid or rejected")
                        || err.contains("Invalid SNI")
                    {
                        return Err(err);
                    }
                    attempt += 1;
                    if attempt > 4 {
                        return Err(err);
                    }
                    self.emit_log(
                        "WARN",
                        format!(
                            "[GPClient Open] Tunnel disconnected ({err}); reconnecting ({attempt}/4)..."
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

    /// Runs a pure-Rust RFC 4303 UDP-encapsulated ESP tunnel. Probes UDP connectivity first;
    /// if the firewall drops UDP/4501 within 2.5s, returns `EspFallbackToTls` cleanly.
    #[allow(clippy::too_many_arguments)]
    fn run_esp_udp_once(
        &self,
        gateway: &GatewayOption,
        cfg: &GatewayTunnelConfig,
        esp: &mut EspSession,
        tun_fd: i32,
        stop_flag: Arc<AtomicBool>,
        is_reconnect: bool,
        total_rx: &mut u64,
        total_tx: &mut u64,
        latency_atomic: &Arc<AtomicI32>,
    ) -> Result<GpstExitReason, String> {
        let udp_port = esp.params().udp_port;
        let Some((gw_host_only, _)) = crate::models::parse_host_port(&gateway.host, udp_port) else {
            return Ok(GpstExitReason::EspFallbackToTls);
        };
        let Ok(resolved_gw_addrs) = (gw_host_only.as_str(), udp_port).to_socket_addrs() else {
            return Ok(GpstExitReason::EspFallbackToTls);
        };
        // Filter out non-routable / loopback / IPv4-mapped bypass addresses and prefer IPv4
        // (consistent with Android TUN IPv4 setup).
        let mut resolved_v4 = Vec::new();
        let mut resolved_v6 = Vec::new();
        for sa in resolved_gw_addrs {
            if !is_routable_probe_ip(sa.ip()) {
                continue;
            }
            if sa.is_ipv4() {
                if !resolved_v4.contains(&sa) {
                    resolved_v4.push(sa);
                }
            } else if !resolved_v6.contains(&sa) {
                resolved_v6.push(sa);
            }
        }
        let mut resolved_addrs = resolved_v4;
        resolved_addrs.extend(resolved_v6);
        if resolved_addrs.is_empty() {
            return Ok(GpstExitReason::EspFallbackToTls);
        }

        // Build candidate ESP peer list: honor XML `<gw-address>` if it matches a resolved IP
        // OR sits in the same routable IPv4 /24 as a resolved gateway IP (handles GeoDNS / VIP
        // split gateways while preventing arbitrary SSRF pivoting), then fall back to resolved IPs.
        let mut candidates: Vec<std::net::SocketAddr> = Vec::new();
        if let Some(claimed_ip) = esp
            .params()
            .gw_address
            .as_deref()
            .and_then(|raw| raw.trim().parse::<std::net::IpAddr>().ok())
            .filter(|ip| is_routable_probe_ip(*ip))
        {
            let exact_match = resolved_addrs.iter().any(|sa| sa.ip() == claimed_ip);
            let same_v4_slash24 = match claimed_ip {
                std::net::IpAddr::V4(c4) => resolved_addrs.iter().any(|sa| match sa.ip() {
                    std::net::IpAddr::V4(r4) => c4.octets()[0..3] == r4.octets()[0..3],
                    _ => false,
                }),
                _ => false,
            };
            if exact_match || same_v4_slash24 {
                candidates.push(std::net::SocketAddr::new(claimed_ip, udp_port));
            }
        }
        for sa in resolved_addrs {
            if !candidates.contains(&sa) && candidates.len() < 3 {
                candidates.push(sa);
            }
        }

        let probe_pkt = match esp.build_keepalive_packet() {
            Ok(p) => p,
            Err(_) => return Ok(GpstExitReason::EspFallbackToTls),
        };
        let mut udp_buf = vec![0u8; 4096];
        let total_probe_deadline = Instant::now() + Duration::from_millis(2500);
        let mut verified_udp: Option<UdpSocket> = None;

        for (idx, addr) in candidates.iter().enumerate() {
            if stop_flag.load(Ordering::SeqCst) || Instant::now() >= total_probe_deadline {
                break;
            }
            let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let Ok(cand_udp) = UdpSocket::bind(bind_addr) else {
                continue;
            };
            if cand_udp.connect(*addr).is_err() {
                continue;
            }
            let _ = cand_udp.set_read_timeout(Some(Duration::from_millis(25)));
            let _ = cand_udp.set_write_timeout(Some(Duration::from_secs(5)));
            if cand_udp.send(&probe_pkt).is_err() {
                continue;
            }
            let remaining_cands = (candidates.len() - idx) as u32;
            let slice_ms = (total_probe_deadline
                .saturating_duration_since(Instant::now())
                .as_millis() as u64)
                / (remaining_cands as u64).max(1);
            let cand_deadline = Instant::now() + Duration::from_millis(slice_ms.clamp(400, 2500));
            while Instant::now() < cand_deadline && !stop_flag.load(Ordering::SeqCst) {
                match cand_udp.recv(&mut udp_buf) {
                    Ok(n) if n > 0 && esp.decrypt_packet(&udp_buf[..n]).is_ok() => {
                        verified_udp = Some(cand_udp);
                        break;
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut
                            || e.kind() == std::io::ErrorKind::Interrupted => {}
                    _ => {}
                }
            }
            if verified_udp.is_some() {
                break;
            }
        }
        if stop_flag.load(Ordering::SeqCst) {
            return Ok(GpstExitReason::Stopped);
        }
        let Some(udp) = verified_udp else {
            return Ok(GpstExitReason::EspFallbackToTls);
        };

        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.status.state = VpnState::Connected;
            rt.status.active_server = gateway.host.clone();
            rt.status.assigned_ip = cfg.ip_address.clone();
            rt.status.tunnel_protocol = "ESP (UDP)".to_string();
            if rt.status.connected_at_epoch_ms.is_none() {
                rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            }
            rt.status.message = cfg.ip_address.to_string();
            rt.status.clone()
        };
        self.emit_log(
            "INFO",
            if is_reconnect {
                format!("[GPClient Open] Android ESP (UDP) tunnel restored on new network ({})", cfg.ip_address)
            } else {
                format!("[GPClient Open] Android ESP (UDP/{udp_port}) tunnel active ({})", cfg.ip_address)
            },
        );
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut last_dpd = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut prev_rx = *total_rx;
        let mut prev_tx = *total_tx;

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                return Ok(GpstExitReason::RoamReconnect);
            }

            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(tun_fd, tun_buf.as_mut_ptr() as *mut libc::c_void, tun_buf.len())
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 {
                        let wire = esp.encrypt_ipv4(&tun_buf[..pkt_len])?;
                        let _ = udp.send(&wire);
                        *total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }

            if last_dpd.elapsed() >= Duration::from_secs(15) {
                let ka = esp.build_keepalive_packet()?;
                let _ = udp.send(&ka);
                last_dpd = Instant::now();
            }

            if last_inbound.elapsed() >= Duration::from_secs(45) {
                return Ok(GpstExitReason::EspFallbackToTls);
            }

            match udp.recv(&mut udp_buf) {
                Ok(n) if n > 0 => {
                    if let Ok((next_hdr, payload)) = esp.decrypt_packet(&udp_buf[..n]) {
                        last_inbound = Instant::now();
                        if next_hdr == 4
                            && let Some(written) = write_ipv4_to_tun(tun_fd, &payload)
                        {
                            *total_rx = total_rx.saturating_add(written as u64);
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(GpstExitReason::Stopped);
                    }
                    return Err(format!("ESP read error: {e}"));
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = *total_rx;
                prev_tx = *total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(latency_atomic);
                self.update_live_telemetry(*total_rx, *total_tx, rx_bps, tx_bps, lat);
            }
        }

        Ok(GpstExitReason::Stopped)
    }

    #[allow(clippy::too_many_arguments)]
    fn run_gpst_tls_once(
        &self,
        gateway: &GatewayOption,
        jnlp_cookie: &str,
        cfg: &GatewayTunnelConfig,
        tun_fd: i32,
        ignore_cert_errors: bool,
        stop_flag: Arc<AtomicBool>,
        is_reconnect: bool,
        total_rx: &mut u64,
        total_tx: &mut u64,
        latency_atomic: &Arc<AtomicI32>,
    ) -> Result<GpstExitReason, String> {
        let Some((host_only, port)) = crate::models::parse_host_port(&gateway.host, 443) else {
            return Err("Invalid GlobalProtect gateway host.".to_string());
        };
        let host_only = host_only.as_str();

        let active_proxy = {
            let p = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).active_proxy_url.clone();
            if p.is_empty() { None } else { Some(Zeroizing::new(p)) }
        };
        let tcp = gp_auth::connect_tcp_stream(
            host_only,
            port,
            active_proxy.as_deref().map(|s| s.as_str()),
            Duration::from_secs(12),
        )?;
        let _ = tcp.set_nodelay(true);
        // Keep generous read timeout through TLS handshake + GPST START_TUNNEL reply so WAN RTT >250ms succeeds.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let active_pin = {
            let p = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).active_cert_pin.clone();
            if p.is_empty() { None } else { Some(p) }
        };
        let tls_cfg = Arc::new(gp_auth::build_android_rustls_config_pinned(
            ignore_cert_errors,
            active_pin.as_deref(),
        )?);
        let server_name = ServerName::try_from(host_only.to_string())
            .map_err(|e| format!("Invalid SNI hostname: {e}"))?;
        let conn = ClientConnection::new(tls_cfg, server_name)
            .map_err(|e| format!("Failed to initialize TLS session: {e}"))?;
        let mut tls = StreamOwned::new(conn, tcp);

        let query = Zeroizing::new(gp_auth::extract_tunnel_query_params(jnlp_cookie)?);
        let safe_tunnel_path = if cfg.ssl_tunnel_url.starts_with('/')
            && !cfg
                .ssl_tunnel_url
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            cfg.ssl_tunnel_url.as_str()
        } else {
            "/ssl-tunnel-connect.sslvpn"
        };
        let safe_host = gp_auth::sanitize_http_header_token(&if port == 443 {
            if host_only.contains(':') {
                format!("[{host_only}]")
            } else {
                host_only.to_string()
            }
        } else if host_only.contains(':') {
            format!("[{host_only}]:{port}")
        } else {
            format!("{host_only}:{port}")
        });
        let handshake = Zeroizing::new(format!(
            "GET {safe_tunnel_path}?{} HTTP/1.1\r\nHost: {safe_host}\r\n\r\n",
            query.as_str()
        ));
        tls.write_all(handshake.as_bytes())
            .map_err(|e| format!("Failed to send GPST tunnel request: {e}"))?;
        tls.flush()
            .map_err(|e| format!("Failed to flush GPST tunnel request: {e}"))?;
        drop(handshake);
        drop(query);

        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(300)));
        let mut start_buf = [0u8; 12];
        let start_deadline = Instant::now() + Duration::from_secs(10);
        read_exact_with_deadline(&mut tls, &mut start_buf, &stop_flag, start_deadline)
            .map_err(|e| format!("Failed to receive GPST START_TUNNEL response: {e}"))?;
        if &start_buf != b"START_TUNNEL" {
            return Err("Gateway did not return START_TUNNEL (session invalid or rejected).".to_string());
        }
        // Now lower socket read timeout for low-latency bidirectional TUN/TLS pumping.
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        // Connected! Emit live status
        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.status.state = VpnState::Connected;
            rt.status.active_server = gateway.host.clone();
            rt.status.assigned_ip = cfg.ip_address.clone();
            rt.status.tunnel_protocol = "GPST (TLS)".to_string();
            if rt.status.connected_at_epoch_ms.is_none() {
                rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            }
            rt.status.message = cfg.ip_address.to_string();
            rt.status.clone()
        };
        self.emit_log(
            "INFO",
            if is_reconnect {
                format!("[GPClient Open] Android GPST tunnel restored on new network ({})", cfg.ip_address)
            } else {
                format!("[GPClient Open] Android GPST TLS tunnel active ({})", cfg.ip_address)
            },
        );
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut hdr = [0u8; 16];
        let mut pkt_buf = vec![0u8; 65536];
        let mut last_dpd = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut prev_rx = *total_rx;
        let mut prev_tx = *total_tx;

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                return Ok(GpstExitReason::RoamReconnect);
            }

            // 1) Drain outbound packets from Android TUN fd -> GPST TLS (bounded burst prevents inbound starvation)
            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(
                        tun_fd,
                        tun_buf.as_mut_ptr() as *mut libc::c_void,
                        tun_buf.len(),
                    )
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 && pkt_len <= u16::MAX as usize {
                        let mut frame = Vec::with_capacity(16 + pkt_len);
                        frame.extend_from_slice(&GPST_MAGIC);
                        frame.extend_from_slice(&[0x08, 0x00]); // IPv4 EtherType
                        frame.extend_from_slice(&(pkt_len as u16).to_be_bytes());
                        frame.extend_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0]);
                        frame.extend_from_slice(&tun_buf[..pkt_len]);
                        tls.write_all(&frame)
                            .map_err(|e| format!("GPST write error: {e}"))?;
                        *total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }

            // 2) Send periodic GPST DPD keepalive every 20s and detect dead peer after 65s
            if last_dpd.elapsed() >= Duration::from_secs(20) {
                tls.write_all(&GPST_DPD_PKT)
                    .and_then(|_| tls.flush())
                    .map_err(|e| format!("GPST keepalive error: {e}"))?;
                last_dpd = Instant::now();
            }
            if last_inbound.elapsed() >= Duration::from_secs(65) {
                return Err("GPST gateway stopped responding (DPD timeout).".to_string());
            }

            // 3) Read inbound GPST frame from TLS -> Android TUN fd
            match tls.read(&mut hdr[..1]) {
                Ok(0) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(GpstExitReason::Stopped);
                    }
                    return Err("VPN gateway closed the tunnel.".to_string());
                }
                Ok(1) => {
                    read_exact_interruptible(&mut tls, &mut hdr[1..], &stop_flag)
                        .map_err(|e| format!("GPST header read error: {e}"))?;
                    if hdr[0..4] != GPST_MAGIC {
                        return Err("GPST packet synchronization lost.".to_string());
                    }
                    last_inbound = Instant::now();
                    let ethertype = u16::from_be_bytes([hdr[4], hdr[5]]);
                    let payload_len = u16::from_be_bytes([hdr[6], hdr[7]]) as usize;
                    if ethertype == 0 && payload_len == 0 {
                        let _ = tls.write_all(&GPST_DPD_PKT).and_then(|_| tls.flush());
                    } else if payload_len > 0 {
                        read_exact_interruptible(&mut tls, &mut pkt_buf[..payload_len], &stop_flag)
                            .map_err(|e| format!("GPST payload read error: {e}"))?;
                        if ethertype == 0x0800
                            && let Some(written) = write_ipv4_to_tun(tun_fd, &pkt_buf[..payload_len])
                        {
                            *total_rx = total_rx.saturating_add(written as u64);
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if stop_flag.load(Ordering::SeqCst) {
                        return Ok(GpstExitReason::Stopped);
                    }
                    return Err(format!("GPST read error: {e}"));
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = *total_rx;
                prev_tx = *total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(latency_atomic);
                self.update_live_telemetry(*total_rx, *total_tx, rx_bps, tx_bps, lat);
            }
        }

        Ok(GpstExitReason::Stopped)
    }

    /// Pure-Rust Cisco AnyConnect (CSTP) Android session: XML POST auth -> CONNECT /CSCOSSLC/tunnel -> STF pump.
    fn run_android_cstp_session(
        self: &Arc<Self>,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        let password = Zeroizing::new(password);
        let username = profile.username.trim().to_string();
        if username.is_empty() {
            self.fail_with("Please enter a valid username.".to_string());
            return;
        }
        let stop_flag = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).stop_flag.clone();
        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let identity = GpClientIdentity::from_settings(&settings);
        let client = match gp_auth::build_http_client_pinned_with_proxy(
            &identity,
            settings.ignore_cert_errors,
            pin_opt,
            Some(settings.proxy_url.as_str()),
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };

        let Some((host_only_str, port)) = crate::models::parse_host_port(&profile.server, 443) else {
            self.fail_with("Invalid AnyConnect server address.".to_string());
            return;
        };
        let host_only = host_only_str.as_str();
        let host_fmt = if host_only.contains(':') {
            format!("[{host_only}]")
        } else {
            host_only.to_string()
        };
        let host_port = if port == 443 {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let bare = host_port.as_str();
        let origin = format!("https://{host_port}");
        self.emit_log("INFO", format!("[GPClient Open] Connecting to Cisco AnyConnect: {host_port}"));

        let init_http = match client
            .post(&origin)
            .header("X-Transcend-Version", "1")
            .header("X-Aggregate-Auth", "1")
            .header(reqwest::header::CONTENT_TYPE, "application/xml; charset=utf-8")
            .body(cstp_proto::build_init_xml(&profile.auth_group))
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "Could not reach AnyConnect server",
                    bare,
                    &e,
                ));
                return;
            }
        };
        let mut current_auth_url = init_http.url().to_string();
        let init_resp = Zeroizing::new(gp_auth::read_response_text_limited(init_http, 2 * 1024 * 1024));

        let mut step = cstp_proto::parse_cstp_auth_xml(&init_resp);
        let mut session_token = None;
        for _ in 0..3 {
            match step {
                CstpAuthStep::Authenticated { session_token: tok } => {
                    session_token = Some(tok);
                    break;
                }
                CstpAuthStep::Failed(msg) => {
                    self.fail_with(msg);
                    return;
                }
                CstpAuthStep::NeedsCredentials {
                    opaque_xml,
                    action_path,
                    prompt,
                    group_name,
                    is_challenge,
                    secondary_field,
                } => {
                    let group = if !profile.auth_group.trim().is_empty() {
                        profile.auth_group.clone()
                    } else {
                        group_name.unwrap_or_default()
                    };
                    let needs_otp = is_challenge || secondary_field.is_some();
                    let otp_opt = if needs_otp {
                        let Some(code) = self.wait_for_sms(&prompt) else {
                            self.fail_with("Connection cancelled.".to_string());
                            return;
                        };
                        Some(Zeroizing::new(code))
                    } else {
                        None
                    };
                    let post_url =
                        match gp_auth::resolve_same_origin_https_action(&current_auth_url, &action_path) {
                            Ok(u) => u,
                            Err(e) => {
                                self.fail_with(e);
                                return;
                            }
                        };
                    // For single-step dual-auth (`secondary_field.is_some() && !is_challenge`),
                    // keep the primary password in `<password>` and send the OTP in `<secondary_password>` / `<answer>`.
                    let secret = if is_challenge {
                        otp_opt.as_deref().map(|s| s.as_str()).unwrap_or("")
                    } else {
                        &password
                    };
                    let reply_xml = Zeroizing::new(cstp_proto::build_auth_reply_xml(
                        &opaque_xml,
                        &group,
                        &username,
                        secret,
                        otp_opt.as_deref().map(|s| s.as_str()),
                    ));
                    let next_http = match client
                        .post(&post_url)
                        .header("X-Transcend-Version", "1")
                        .header("X-Aggregate-Auth", "1")
                        .header(reqwest::header::CONTENT_TYPE, "application/xml; charset=utf-8")
                        .body((*reply_xml).clone())
                        .send()
                    {
                        Ok(r) => r,
                        Err(e) => {
                            self.fail_with(gp_auth::format_reqwest_error(
                                "AnyConnect authentication request failed",
                                bare,
                                &e,
                            ));
                            return;
                        }
                    };
                    current_auth_url = next_http.url().to_string();
                    let next_body = Zeroizing::new(gp_auth::read_response_text_limited(
                        next_http,
                        2 * 1024 * 1024,
                    ));
                    step = cstp_proto::parse_cstp_auth_xml(&next_body);
                }
            }
        }

        let Some(webvpn_cookie) = session_token.map(Zeroizing::new) else {
            self.fail_with("Failed to obtain AnyConnect session token.".to_string());
            return;
        };

        let proxy_opt = {
            let p = settings.proxy_url.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let tcp = match gp_auth::connect_tcp_stream(host_only, port, proxy_opt, Duration::from_secs(12)) {
            Ok(s) => s,
            Err(e) => {
                self.fail_with(format!("AnyConnect TCP connection failed: {e}"));
                return;
            }
        };
        let _ = tcp.set_nodelay(true);
        // Keep generous read timeout through TLS handshake + GPST START_TUNNEL reply so WAN RTT >250ms succeeds.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let Ok(sni) = ServerName::try_from(host_only.to_string()) else {
            self.fail_with("Invalid AnyConnect hostname.".to_string());
            return;
        };
        let Ok(conn) = ClientConnection::new(tls_cfg, sni) else {
            self.fail_with("Failed to initialize AnyConnect TLS session.".to_string());
            return;
        };
        let mut tls = StreamOwned::new(conn, tcp);

        let req_mtu = settings.mtu.unwrap_or(1326).clamp(576, 1500);
        let clean_host = gp_auth::sanitize_http_header_token(&host_port);
        let clean_webvpn = Zeroizing::new(gp_auth::sanitize_http_header_token(&webvpn_cookie));
        let connect_req = Zeroizing::new(format!(
            "CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\n\
Host: {clean_host}\r\n\
User-Agent: AnyConnect Android 4.10.07061\r\n\
Cookie: webvpn={}\r\n\
X-CSTP-Version: 1\r\n\
X-CSTP-Hostname: android\r\n\
X-CSTP-MTU: {req_mtu}\r\n\
X-CSTP-Address-Type: IPv4\r\n\r\n",
            clean_webvpn.as_str()
        ));
        if tls.write_all(connect_req.as_bytes()).is_err() || tls.flush().is_err() {
            self.fail_with("Failed to send AnyConnect CSTP handshake.".to_string());
            return;
        }
        drop(connect_req);
        drop(clean_webvpn);

        // Read HTTP response headers until \r\n\r\n with strict status token check
        let header_text = match read_http_upgrade_response(
            &mut tls,
            &stop_flag,
            16384,
            Duration::from_secs(12),
            &["200"],
            "AnyConnect CSTP",
        ) {
            Ok(h) => h,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let mut cstp_cfg: CstpTunnelConfig = match cstp_proto::parse_cstp_connect_headers(&header_text) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        apply_profile_custom_network(
            &mut cstp_cfg.include_routes,
            &mut cstp_cfg.exclude_routes,
            &mut cstp_cfg.dns_servers,
            &profile,
            settings.allow_lan && !settings.android_kill_switch,
            !settings.proxy_url.trim().is_empty(),
        );

        let tun_fd = match jni_establish_vpn_tunnel(
            &cstp_cfg.ip_address,
            cstp_cfg.mtu,
            &cstp_cfg.dns_servers,
            &cstp_cfg.include_routes,
            &cstp_cfg.exclude_routes,
            host_only,
            &settings.split_tunnel_mode,
            &settings.split_tunnel_apps,
            settings.android_kill_switch,
        ) {
            Ok(fd) if fd >= 0 => fd,
            _ => {
                self.fail_with("Android VPN permission denied or TUN interface failed.".to_string());
                return;
            }
        };

        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                libc::close(tun_fd);
            }
            let _ = jni_stop_vpn_service();
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.tun_fd = tun_fd;
            rt.status.state = VpnState::Connected;
            rt.status.active_server = bare.to_string();
            rt.status.assigned_ip = cstp_cfg.ip_address.clone();
            rt.status.tunnel_protocol = "CSTP (TLS)".to_string();
            rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            rt.status.gateway_ip = host_only.to_string();
            rt.status.mtu = Some(cstp_cfg.mtu);
            rt.status.dns_servers = cstp_cfg.dns_servers.clone();
            rt.status.include_routes = cstp_cfg.include_routes.clone();
            rt.status.exclude_routes = cstp_cfg.exclude_routes.clone();
            rt.status.message = cstp_cfg.ip_address.to_string();
            rt.status.clone()
        };
        self.emit_log("INFO", format!("[GPClient Open] Android AnyConnect CSTP tunnel active ({})", cstp_cfg.ip_address));
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut hdr = [0u8; 8];
        let mut pkt_buf = vec![0u8; 65536];
        let mut last_dpd = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut prev_rx: u64 = 0;
        let mut prev_tx: u64 = 0;
        let mut err_msg: Option<String> = None;
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        let latency_atomic = spawn_android_latency_probe(
            host_only.to_string(),
            !settings.proxy_url.trim().is_empty(),
            stop_flag.clone(),
        );

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                err_msg = Some("Network interface changed; please reconnect AnyConnect tunnel.".to_string());
                break;
            }
            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(tun_fd, tun_buf.as_mut_ptr() as *mut libc::c_void, tun_buf.len())
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 && pkt_len <= u16::MAX as usize {
                        let frame = cstp_proto::encode_cstp_frame(CSTP_PKT_DATA, &tun_buf[..pkt_len]);
                        if let Err(e) = tls.write_all(&frame) {
                            err_msg = Some(format!("CSTP write error: {e}"));
                            break;
                        }
                        total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }
            if err_msg.is_some() {
                break;
            }

            if last_dpd.elapsed() >= Duration::from_secs(20) {
                if let Err(e) = tls
                    .write_all(&cstp_proto::encode_cstp_frame(CSTP_PKT_DPD_REQ, &[]))
                    .and_then(|_| tls.flush())
                {
                    err_msg = Some(format!("CSTP keepalive error: {e}"));
                    break;
                }
                last_dpd = Instant::now();
            }
            if last_inbound.elapsed() >= Duration::from_secs(65) {
                err_msg = Some("AnyConnect gateway stopped responding (DPD timeout).".to_string());
                break;
            }

            match tls.read(&mut hdr[..1]) {
                Ok(0) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some("AnyConnect gateway closed the tunnel.".to_string());
                    }
                    break;
                }
                Ok(1) => {
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut hdr[1..], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("CSTP header error: {e}"));
                        }
                        break;
                    }
                    if hdr[0..4] != CSTP_MAGIC {
                        err_msg = Some("CSTP frame synchronization lost.".to_string());
                        break;
                    }
                    last_inbound = Instant::now();
                    let plen = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
                    let ptype = hdr[6];
                    if plen > 0
                        && let Err(e) = read_exact_interruptible(&mut tls, &mut pkt_buf[..plen], &stop_flag) {
                            if !stop_flag.load(Ordering::SeqCst) {
                                err_msg = Some(format!("CSTP payload error: {e}"));
                            }
                            break;
                        }
                    match ptype {
                        CSTP_PKT_DATA if plen > 0 => {
                            if let Some(written) = write_ipv4_to_tun(tun_fd, &pkt_buf[..plen]) {
                                total_rx = total_rx.saturating_add(written as u64);
                            }
                        }
                        CSTP_PKT_DPD_REQ => {
                            let _ = tls.write_all(&cstp_proto::encode_cstp_frame(CSTP_PKT_DPD_RESP, &[]));
                            let _ = tls.flush();
                        }
                        CSTP_PKT_KEEPALIVE | CSTP_PKT_DPD_RESP => {}
                        CSTP_PKT_DISCONNECT => break,
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some(format!("CSTP read error: {e}"));
                    }
                    break;
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = total_rx;
                prev_tx = total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(&latency_atomic);
                self.update_live_telemetry(total_rx, total_tx, rx_bps, tx_bps, lat);
            }
        }

        let _ = tls.write_all(&cstp_proto::encode_cstp_frame(CSTP_PKT_DISCONNECT, &[]));
        self.take_and_close_tun_fd(tun_fd);
        let _ = jni_stop_vpn_service();
        self.finish_android_tunnel(&profile.name, err_msg, "");
    }

    /// Pure-Rust Fortinet FortiGate SSL VPN Android engine:
    /// `/remote/logincheck` (incl. 2FA) -> `/remote/fortisslvpn_xml` -> `/remote/fortisslvpn_ppp` (0x5050 PPP-over-TLS + LCP/IPCP).
    fn run_android_fortinet_session(
        self: &Arc<Self>,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        let password = Zeroizing::new(password);
        let username = profile.username.trim().to_string();
        if username.is_empty() {
            self.fail_with("Please enter a valid username.".to_string());
            return;
        }
        let stop_flag = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).stop_flag.clone();
        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let identity = GpClientIdentity::from_settings(&settings);
        let forti_tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let client = match build_android_no_redirect_http_client(
            forti_tls_cfg,
            &identity.user_agent,
            &settings.proxy_url,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };

        let Some((host_only_str, port)) = crate::models::parse_host_port(&profile.server, 443) else {
            self.fail_with("Invalid FortiGate server address.".to_string());
            return;
        };
        let host_only = host_only_str.as_str();
        let host_fmt = if host_only.contains(':') {
            format!("[{host_only}]")
        } else {
            host_only.to_string()
        };
        let host_port = if port == 443 {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let bare = host_port.as_str();
        let origin = format!("https://{host_port}");
        self.emit_log("INFO", format!("[GPClient Open] Fortinet FortiGate SSL VPN connecting: {host_port}"));

        let login_url = format!("{origin}/remote/logincheck");
        let resp = match client
            .post(&login_url)
            .form(&[
                ("ajax", "1"),
                ("username", username.as_str()),
                ("realm", profile.auth_group.trim()),
                ("credential", password.as_str()),
            ])
            .send()
        {
            Ok(r) => r,
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "FortiGate login request failed",
                    bare,
                    &e,
                ));
                return;
            }
        };
        let mut cookie_vals: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        let svpn_hdr = fortinet_proto::extract_svpn_cookie(cookie_vals.iter().map(|s| s.as_str()))
            .map(Zeroizing::new);
        for c in &mut cookie_vals {
            c.zeroize();
        }
        drop(cookie_vals);
        let login_body = Zeroizing::new(gp_auth::read_response_text_limited(resp, 2 * 1024 * 1024));

        let svpn_cookie = match fortinet_proto::parse_logincheck_response(
            &login_body,
            svpn_hdr.as_deref().map(|s| s.as_str()),
        ) {
            FortiAuthStep::Authenticated { svpn_cookie } => svpn_cookie,
            FortiAuthStep::NeedsOtp {
                prompt,
                reqid,
                polid,
                grp,
                magic,
                tokeninfo,
            } => {
                let Some(otp) = self.wait_for_sms(&prompt).map(Zeroizing::new) else {
                    self.fail_with("Connection cancelled.".to_string());
                    return;
                };
                let otp_resp = match client
                    .post(&login_url)
                    .form(&[
                        ("ajax", "1"),
                        ("username", username.as_str()),
                        ("realm", profile.auth_group.trim()),
                        ("code", otp.trim()),
                        ("code2", ""),
                        ("reqid", reqid.as_str()),
                        ("polid", polid.as_str()),
                        ("grp", grp.as_str()),
                        ("magic", magic.as_str()),
                        ("tokeninfo", tokeninfo.as_str()),
                    ])
                    .send()
                {
                    Ok(r) => r,
                    Err(e) => {
                        self.fail_with(gp_auth::format_reqwest_error(
                            "FortiGate 2FA verification failed",
                            bare,
                            &e,
                        ));
                        return;
                    }
                };
                let mut otp_cookies: Vec<String> = otp_resp
                    .headers()
                    .get_all(reqwest::header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
                    .collect();
                let otp_hdr =
                    fortinet_proto::extract_svpn_cookie(otp_cookies.iter().map(|s| s.as_str()))
                        .map(Zeroizing::new);
                for c in &mut otp_cookies {
                    c.zeroize();
                }
                drop(otp_cookies);
                let otp_body = Zeroizing::new(gp_auth::read_response_text_limited(otp_resp, 2 * 1024 * 1024));
                match fortinet_proto::parse_logincheck_response(
                    &otp_body,
                    otp_hdr.as_deref().map(|s| s.as_str()),
                ) {
                    FortiAuthStep::Authenticated { svpn_cookie } => svpn_cookie,
                    FortiAuthStep::Failed(msg) => {
                        self.fail_with(msg);
                        return;
                    }
                    FortiAuthStep::NeedsOtp { .. } => {
                        self.fail_with("Additional 2FA challenge rejected.".to_string());
                        return;
                    }
                }
            }
            FortiAuthStep::Failed(msg) => {
                self.fail_with(msg);
                return;
            }
        };

        let svpn_cookie = Zeroizing::new(svpn_cookie);
        let cookie_header = Zeroizing::new(format!("SVPNCOOKIE={}", svpn_cookie.as_str()));
        let xml_body = Zeroizing::new(match client
            .get(format!("{origin}/remote/fortisslvpn_xml"))
            .header(reqwest::header::COOKIE, cookie_header.as_str())
            .send()
        {
            Ok(r) => gp_auth::read_response_text_limited(r, 2 * 1024 * 1024),
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "FortiGate XML config fetch failed",
                    bare,
                    &e,
                ));
                return;
            }
        });

        let mut forti_cfg = match fortinet_proto::parse_fortisslvpn_xml(&xml_body) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        if let Some(custom_mtu) = settings.mtu
            && (576..=1500).contains(&custom_mtu) {
                forti_cfg.mtu = custom_mtu;
            }
        apply_profile_custom_network(
            &mut forti_cfg.include_routes,
            &mut forti_cfg.exclude_routes,
            &mut forti_cfg.dns_servers,
            &profile,
            settings.allow_lan && !settings.android_kill_switch,
            !settings.proxy_url.trim().is_empty(),
        );

        let proxy_opt = {
            let p = settings.proxy_url.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let tcp = match gp_auth::connect_tcp_stream(host_only, port, proxy_opt, Duration::from_secs(12)) {
            Ok(s) => s,
            Err(e) => {
                self.fail_with(format!("FortiGate TCP connection failed: {e}"));
                return;
            }
        };
        let _ = tcp.set_nodelay(true);
        // Keep generous read timeout through TLS handshake + GPST START_TUNNEL reply so WAN RTT >250ms succeeds.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let Ok(sni) = ServerName::try_from(host_only.to_string()) else {
            self.fail_with("Invalid FortiGate server hostname.".to_string());
            return;
        };
        let Ok(conn) = ClientConnection::new(tls_cfg, sni) else {
            self.fail_with("FortiGate TLS handshake initialization failed.".to_string());
            return;
        };
        let mut tls = StreamOwned::new(conn, tcp);

        let clean_svpn = Zeroizing::new(gp_auth::sanitize_http_header_token(&svpn_cookie));
        let ppp_req = Zeroizing::new(format!(
            "GET /remote/sslvpn-tunnel HTTP/1.1\r\n\
Host: sslvpn\r\n\
Cookie: SVPNCOOKIE={}\r\n\
User-Agent: Mozilla/5.0 (compatible; GPClient-Open)\r\n\r\n",
            clean_svpn.as_str()
        ));
        if tls.write_all(ppp_req.as_bytes()).is_err() || tls.flush().is_err() {
            self.fail_with("FortiGate PPP tunnel handshake send failed.".to_string());
            return;
        }
        drop(ppp_req);
        drop(clean_svpn);

        // Negotiate LCP + IPCP over Fortinet 0x5050 PPP-over-TLS frames
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(300)));
        let mut assigned_ip = forti_cfg
            .ip_address
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|&ip| gp_auth::is_usable_tunnel_ipv4(ip))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut lcp_id: u8 = 1;
        let mut ipcp_id: u8 = 1;
        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(
            PPP_PROTO_LCP,
            &fortinet_proto::build_lcp_conf_req(lcp_id, forti_cfg.mtu as u16),
        ));
        let _ = tls.flush();

        let mut hdr = [0u8; 6];
        let mut frame_buf = vec![0u8; 65536];
        let mut lcp_up = false;
        let mut ipcp_up = false;
        let nego_deadline = Instant::now() + Duration::from_secs(12);

        while (!lcp_up || !ipcp_up) && Instant::now() < nego_deadline && !stop_flag.load(Ordering::SeqCst) {
            if read_exact_with_deadline(&mut tls, &mut hdr, &stop_flag, nego_deadline).is_err() {
                break;
            }
            let Some(ppp_len) = fortinet_proto::decode_forti_ppp_header(&hdr) else {
                break;
            };
            if read_exact_with_deadline(&mut tls, &mut frame_buf[..ppp_len], &stop_flag, nego_deadline).is_err() {
                break;
            }
            let proto = u16::from_be_bytes([frame_buf[0], frame_buf[1]]);
            let payload = &frame_buf[2..ppp_len];
            let Some((code, id, body)) = parse_ppp_ctrl_fields(payload) else {
                continue;
            };

            if proto == PPP_PROTO_LCP {
                match code {
                    LCP_CONF_REQ => {
                        let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_LCP, &ack));
                        let _ = tls.flush();
                    }
                    LCP_CONF_ACK => {
                        lcp_up = true;
                        let req = fortinet_proto::build_ipcp_conf_req(ipcp_id, assigned_ip);
                        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_IPCP, &req));
                        let _ = tls.flush();
                    }
                    LCP_CONF_NAK | LCP_CONF_REJ => {
                        lcp_id = lcp_id.wrapping_add(1);
                        let req = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_REQ, lcp_id, &[]);
                        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_LCP, &req));
                        let _ = tls.flush();
                    }
                    LCP_ECHO_REQ => {
                        let rep = fortinet_proto::build_ppp_ctrl_packet(LCP_ECHO_REPLY, id, body);
                        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_LCP, &rep));
                        let _ = tls.flush();
                    }
                    _ => {}
                }
            } else if proto == PPP_PROTO_IPCP {
                match code {
                    LCP_CONF_REQ => {
                        let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_IPCP, &ack));
                        let _ = tls.flush();
                    }
                    LCP_CONF_NAK => {
                        if let Some(ip) = fortinet_proto::parse_ipcp_ip_option(body) {
                            assigned_ip = ip;
                        }
                        ipcp_id = ipcp_id.wrapping_add(1);
                        let req = fortinet_proto::build_ipcp_conf_req(ipcp_id, assigned_ip);
                        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_IPCP, &req));
                        let _ = tls.flush();
                    }
                    LCP_CONF_ACK => {
                        ipcp_up = true;
                    }
                    _ => {}
                }
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        if !lcp_up || !ipcp_up || !gp_auth::is_usable_tunnel_ipv4(assigned_ip) {
            self.fail_with("FortiGate PPP/IPCP negotiation failed or timed out.".to_string());
            return;
        }
        let ip_str = assigned_ip.to_string();

        let tun_fd = match jni_establish_vpn_tunnel(
            &ip_str,
            forti_cfg.mtu,
            &forti_cfg.dns_servers,
            &forti_cfg.include_routes,
            &forti_cfg.exclude_routes,
            host_only,
            &settings.split_tunnel_mode,
            &settings.split_tunnel_apps,
            settings.android_kill_switch,
        ) {
            Ok(fd) if fd >= 0 => fd,
            _ => {
                let _ = client
                    .get(format!("{origin}/remote/logout"))
                    .header(reqwest::header::COOKIE, cookie_header.as_str())
                    .send();
                self.fail_with("Android VPN permission denied or TUN interface failed.".to_string());
                return;
            }
        };

        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                libc::close(tun_fd);
            }
            let _ = jni_stop_vpn_service();
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.tun_fd = tun_fd;
            rt.status.state = VpnState::Connected;
            rt.status.active_server = host_port.to_string();
            rt.status.assigned_ip = ip_str.clone();
            rt.status.tunnel_protocol = "Fortinet (PPP-TLS)".to_string();
            rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            rt.status.gateway_ip = host_only.to_string();
            rt.status.mtu = Some(forti_cfg.mtu);
            rt.status.dns_servers = forti_cfg.dns_servers.clone();
            rt.status.include_routes = forti_cfg.include_routes.clone();
            rt.status.exclude_routes = forti_cfg.exclude_routes.clone();
            rt.status.message = format!("Connected ({ip_str})");
            rt.status.clone()
        };
        self.emit_log("INFO", format!("[GPClient Open] Android Fortinet PPP-TLS tunnel active ({ip_str})"));
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut last_echo = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut prev_rx: u64 = 0;
        let mut prev_tx: u64 = 0;
        let mut err_msg: Option<String> = None;
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        let latency_atomic = spawn_android_latency_probe(
            host_only.to_string(),
            !settings.proxy_url.trim().is_empty(),
            stop_flag.clone(),
        );

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                err_msg = Some("Network interface changed; please reconnect Fortinet tunnel.".to_string());
                break;
            }
            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(tun_fd, tun_buf.as_mut_ptr() as *mut libc::c_void, tun_buf.len())
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 && pkt_len <= 16384 {
                        let wire = fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_IPV4, &tun_buf[..pkt_len]);
                        if let Err(e) = tls.write_all(&wire) {
                            err_msg = Some(format!("Fortinet write error: {e}"));
                            break;
                        }
                        total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }
            if err_msg.is_some() {
                break;
            }

            if last_echo.elapsed() >= Duration::from_secs(20) {
                lcp_id = lcp_id.wrapping_add(1);
                let echo = fortinet_proto::build_ppp_ctrl_packet(LCP_ECHO_REQ, lcp_id, &[0, 0, 0, 0]);
                if let Err(e) = tls
                    .write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_LCP, &echo))
                    .and_then(|_| tls.flush())
                {
                    err_msg = Some(format!("Fortinet keepalive error: {e}"));
                    break;
                }
                last_echo = Instant::now();
            }
            if last_inbound.elapsed() >= Duration::from_secs(65) {
                err_msg = Some("FortiGate gateway stopped responding (LCP echo timeout).".to_string());
                break;
            }

            match tls.read(&mut hdr[..1]) {
                Ok(0) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some("FortiGate gateway closed tunnel.".to_string());
                    }
                    break;
                }
                Ok(1) => {
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut hdr[1..], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("Fortinet header read error: {e}"));
                        }
                        break;
                    }
                    let Some(ppp_len) = fortinet_proto::decode_forti_ppp_header(&hdr) else {
                        err_msg = Some("Fortinet PPP frame framing desynced.".to_string());
                        break;
                    };
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut frame_buf[..ppp_len], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("Fortinet payload read error: {e}"));
                        }
                        break;
                    }
                    last_inbound = Instant::now();
                    let proto = u16::from_be_bytes([frame_buf[0], frame_buf[1]]);
                    let payload = &frame_buf[2..ppp_len];
                    if proto == PPP_PROTO_IPV4 && !payload.is_empty() {
                        if let Some(written) = write_ipv4_to_tun(tun_fd, payload) {
                            total_rx = total_rx.saturating_add(written as u64);
                        }
                    } else if proto == PPP_PROTO_LCP
                        && let Some((code, id, body)) = parse_ppp_ctrl_fields(payload)
                    {
                        match code {
                            LCP_CONF_REQ => {
                                let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                                let _ = tls
                                    .write_all(&fortinet_proto::encode_forti_ppp_frame(PPP_PROTO_LCP, &ack))
                                    .and_then(|_| tls.flush());
                            }
                            LCP_ECHO_REQ => {
                                let rep = fortinet_proto::build_ppp_ctrl_packet(
                                    LCP_ECHO_REPLY,
                                    id,
                                    body,
                                );
                                let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(
                                    PPP_PROTO_LCP,
                                    &rep,
                                ));
                                let _ = tls.flush();
                            }
                            LCP_TERM_REQ => {
                                let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_TERM_ACK, id, &[]);
                                let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(
                                    PPP_PROTO_LCP,
                                    &ack,
                                ));
                                break;
                            }
                            _ => {}
                        }
                    } else if proto == PPP_PROTO_IPCP
                        && let Some((LCP_CONF_REQ, id, body)) = parse_ppp_ctrl_fields(payload)
                    {
                        let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                        let _ = tls.write_all(&fortinet_proto::encode_forti_ppp_frame(
                            PPP_PROTO_IPCP,
                            &ack,
                        ));
                        let _ = tls.flush();
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some(format!("Fortinet read error: {e}"));
                    }
                    break;
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = total_rx;
                prev_tx = total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(&latency_atomic);
                self.update_live_telemetry(total_rx, total_tx, rx_bps, tx_bps, lat);
            }
        }

        self.take_and_close_tun_fd(tun_fd);
        let _ = jni_stop_vpn_service();
        spawn_best_effort_logout_get(client, format!("{origin}/remote/logout"), cookie_header);
        self.finish_android_tunnel(&profile.name, err_msg, "Disconnected.");
    }

    /// Pure-Rust rootless Ivanti / Pulse Connect Secure SSL VPN engine for Android:
    /// 1) HTTPS `/dana-na/auth/.../login.cgi` authentication (with automatic TOTP or interactive 2FA) -> `DSID` cookie
    /// 2) Raw TLS `GET / HTTP/1.1` with `Upgrade: IF-T/TLS 1.0` + `Cookie: DSID=...`
    /// 3) IF-T/TLS configuration AVP negotiation (IPv4, MTU, DNS, split routes)
    /// 4) Android `VpnService` TUN interface + bidirectional IF-T IPv4 packet pump
    fn run_android_pulse_session(
        self: &Arc<Self>,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        let password = Zeroizing::new(password);
        let stop_flag = self
            .runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stop_flag
            .clone();

        if profile.username.trim().is_empty() {
            self.fail_with("Username is required for Ivanti / Pulse SSL VPN.".to_string());
            return;
        }

        let Some((host_only_str, port)) = crate::models::parse_host_port(&profile.server, 443) else {
            self.fail_with("Invalid Ivanti / Pulse server address.".to_string());
            return;
        };
        let host_only = host_only_str.as_str();
        let host_fmt = if host_only.contains(':') {
            format!("[{host_only}]")
        } else {
            host_only.to_string()
        };
        let host_port_str = if port == 443 {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let host_port = host_port_str.as_str();
        let origin = format!("https://{host_port}");

        self.emit_log(
            "INFO",
            format!("[GPClient Open] Starting Android Ivanti / Pulse SSL VPN: {host_port}"),
        );

        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let pulse_tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let client = match build_android_no_redirect_http_client(
            pulse_tls_cfg,
            "Pulse-Secure/9.1.15",
            &settings.proxy_url,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(format!("Failed to build Pulse HTTP client: {e}"));
                return;
            }
        };

        let login_url = format!("{origin}/dana-na/auth/url_default/login.cgi");
        let mut form: Vec<(String, String)> = vec![
            ("tz_offset".to_string(), "0".to_string()),
            ("username".to_string(), profile.username.clone()),
            ("password".to_string(), password.to_string()),
            ("btnSubmit".to_string(), "Sign In".to_string()),
        ];
        if !profile.auth_group.trim().is_empty() {
            form.push(("realm".to_string(), profile.auth_group.trim().to_string()));
        }

        let resp_res = client.post(&login_url).form(&form).send();
        for (_, v) in &mut form {
            v.zeroize();
        }
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "Pulse gateway unreachable",
                    host_port,
                    &e,
                ));
                return;
            }
        };

        let status_code = resp.status().as_u16();
        let resp_url = resp.url().to_string();
        let mut cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        let body = Zeroizing::new(gp_auth::read_response_text_limited(resp, 2 * 1024 * 1024));

        let dsid = match pulse_proto::parse_pulse_login_response(status_code, &cookies, &body) {
            PulseLoginOutcome::Authenticated { dsid } => dsid,
            PulseLoginOutcome::Challenge {
                prompt,
                form_action,
                code_field,
                hidden_fields,
            } => {
                let code = match self.wait_for_sms(&prompt) {
                    Some(c) => Zeroizing::new(c),
                    None => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with("2FA verification cancelled.".to_string());
                        return;
                    }
                };
                let action_url = match gp_auth::resolve_same_origin_https_action(&resp_url, &form_action) {
                    Ok(u) => u,
                    Err(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(e);
                        return;
                    }
                };
                let mut chal_form = hidden_fields;
                chal_form.push((code_field, (*code).clone()));
                let cookie_hdr = Zeroizing::new(
                    cookies
                        .iter()
                        .filter_map(|c| c.split(';').next().map(|s| s.trim().to_string()))
                        .collect::<Vec<_>>()
                        .join("; "),
                );
                let mut req_b = client.post(&action_url).form(&chal_form);
                if !cookie_hdr.is_empty() {
                    req_b = req_b.header(reqwest::header::COOKIE, cookie_hdr.as_str());
                }
                let resp2_res = req_b.send();
                for (_, v) in &mut chal_form {
                    v.zeroize();
                }
                drop(cookie_hdr);
                let resp2 = match resp2_res {
                    Ok(r) => r,
                    Err(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(gp_auth::format_reqwest_error(
                            "Pulse 2FA submission failed",
                            host_port,
                            &e,
                        ));
                        return;
                    }
                };
                let s2 = resp2.status().as_u16();
                let mut c2: Vec<String> = resp2
                    .headers()
                    .get_all(reqwest::header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
                    .collect();
                let b2 = Zeroizing::new(gp_auth::read_response_text_limited(resp2, 2 * 1024 * 1024));
                let outcome2 = pulse_proto::parse_pulse_login_response(s2, &c2, &b2);
                for c in &mut c2 {
                    c.zeroize();
                }
                drop(c2);
                match outcome2 {
                    PulseLoginOutcome::Authenticated { dsid } => dsid,
                    PulseLoginOutcome::Error(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(e);
                        return;
                    }
                    PulseLoginOutcome::Challenge { .. } => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with("Pulse gateway rejected the verification code.".to_string());
                        return;
                    }
                }
            }
            PulseLoginOutcome::Error(e) => {
                for c in &mut cookies {
                    c.zeroize();
                }
                self.fail_with(e);
                return;
            }
        };
        for c in &mut cookies {
            c.zeroize();
        }
        drop(cookies);

        let dsid = Zeroizing::new(dsid);
        let cookie_header = Zeroizing::new(format!("DSID={}", dsid.as_str()));
        self.emit_log("INFO", "[GPClient Open] Pulse DSID authenticated; upgrading IF-T/TLS tunnel...".to_string());

        let proxy_opt = {
            let p = settings.proxy_url.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let tcp = match gp_auth::connect_tcp_stream(host_only, port, proxy_opt, Duration::from_secs(15)) {
            Ok(s) => s,
            Err(e) => {
                self.fail_with(format!("Pulse TCP connection failed: {e}"));
                return;
            }
        };
        let _ = tcp.set_nodelay(true);
        // Keep generous read timeout through TLS handshake + HTTP upgrade so WAN RTT >25ms succeeds.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let server_name = match ServerName::try_from(host_only.to_string()) {
            Ok(sn) => sn,
            Err(_) => {
                self.fail_with("Invalid Pulse gateway TLS hostname.".to_string());
                return;
            }
        };
        let conn = match ClientConnection::new(tls_cfg, server_name) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(format!("Pulse TLS handshake setup failed: {e}"));
                return;
            }
        };
        let mut tls = StreamOwned::new(conn, tcp);

        let clean_host = gp_auth::sanitize_http_header_token(host_port);
        let clean_cookie = Zeroizing::new(gp_auth::sanitize_http_header_token(&cookie_header));
        let upgrade_req = Zeroizing::new(format!(
            "GET / HTTP/1.1\r\n\
Host: {clean_host}\r\n\
User-Agent: Pulse-Secure/9.1.15\r\n\
Content-Type: EAP\r\n\
Upgrade: IF-T/TLS 1.0\r\n\
Connection: Upgrade\r\n\
Cookie: {}\r\n\r\n",
            clean_cookie.as_str()
        ));
        if let Err(e) = tls.write_all(upgrade_req.as_bytes()).and_then(|_| tls.flush()) {
            self.fail_with(format!("Pulse IF-T/TLS upgrade request failed: {e}"));
            return;
        }
        drop(upgrade_req);
        drop(clean_cookie);

        if let Err(e) = read_http_upgrade_response(
            &mut tls,
            &stop_flag,
            8192,
            Duration::from_secs(10),
            &["101", "200"],
            "Pulse IF-T/TLS",
        ) {
            self.fail_with(e);
            return;
        }
        // Lower read timeout for IF-T config negotiation & packet loop after upgrade succeeds.
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let mut seq_id: u32 = 1;
        let auth_frame = Zeroizing::new(pulse_proto::build_pulse_dsid_auth_frame(&dsid, seq_id));
        seq_id = seq_id.wrapping_add(1);
        if let Err(e) = tls.write_all(&auth_frame).and_then(|_| tls.flush()) {
            self.fail_with(format!("Pulse IF-T authentication packet failed: {e}"));
            return;
        }
        drop(auth_frame);

        // Negotiate tunnel IP/routes/DNS from IF-T configuration frames (up to 10s)
        let mut pulse_cfg = pulse_proto::PulseTunnelConfig {
            mtu: 1380,
            ..Default::default()
        };
        let mut ift_hdr = [0u8; 16];
        let mut ift_buf = vec![0u8; 65536];
        let neg_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < neg_deadline && !stop_flag.load(Ordering::SeqCst) {
            match tls.read(&mut ift_hdr[..1]) {
                Ok(0) => {
                    self.fail_with("Pulse gateway closed IF-T tunnel during configuration.".to_string());
                    return;
                }
                Ok(1) => {
                    if read_exact_interruptible(&mut tls, &mut ift_hdr[1..], &stop_flag).is_err() {
                        break;
                    }
                    let Some((vendor_id, msg_type, plen, _)) = pulse_proto::decode_ift_header(&ift_hdr) else {
                        break;
                    };
                    if plen > 0
                        && read_exact_interruptible(&mut tls, &mut ift_buf[..plen], &stop_flag).is_err()
                    {
                        break;
                    }
                    if vendor_id == IFT_VENDOR_JUNIPER && msg_type == IFT_TYPE_CONFIG && plen > 0 {
                        let parsed = pulse_proto::parse_pulse_config_payload(&ift_buf[..plen]);
                        if !parsed.ip_address.is_empty() {
                            pulse_cfg = parsed;
                            break;
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }

        if pulse_cfg.ip_address.is_empty() {
            self.fail_with("Pulse IF-T/TLS gateway did not assign an IPv4 address.".to_string());
            return;
        }

        if let Some(custom_mtu) = settings.mtu
            && (576..=1500).contains(&custom_mtu) {
                pulse_cfg.mtu = custom_mtu;
            }
        apply_profile_custom_network(
            &mut pulse_cfg.include_routes,
            &mut pulse_cfg.exclude_routes,
            &mut pulse_cfg.dns_servers,
            &profile,
            settings.allow_lan && !settings.android_kill_switch,
            !settings.proxy_url.trim().is_empty(),
        );

        let tun_fd = match jni_establish_vpn_tunnel(
            &pulse_cfg.ip_address,
            pulse_cfg.mtu,
            &pulse_cfg.dns_servers,
            &pulse_cfg.include_routes,
            &pulse_cfg.exclude_routes,
            host_only,
            &settings.split_tunnel_mode,
            &settings.split_tunnel_apps,
            settings.android_kill_switch,
        ) {
            Ok(fd) if fd >= 0 => fd,
            _ => {
                let _ = client
                    .get(format!("{origin}/dana-na/auth/logout.cgi"))
                    .header(reqwest::header::COOKIE, cookie_header.as_str())
                    .send();
                self.fail_with("Android VPN permission denied or TUN interface failed.".to_string());
                return;
            }
        };

        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                libc::close(tun_fd);
            }
            let _ = jni_stop_vpn_service();
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.tun_fd = tun_fd;
            rt.status.state = VpnState::Connected;
            rt.status.active_server = host_port.to_string();
            rt.status.assigned_ip = pulse_cfg.ip_address.clone();
            rt.status.tunnel_protocol = "Pulse (IF-T/TLS)".to_string();
            rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            rt.status.gateway_ip = host_only.to_string();
            rt.status.mtu = Some(pulse_cfg.mtu);
            rt.status.dns_servers = pulse_cfg.dns_servers.clone();
            rt.status.include_routes = pulse_cfg.include_routes.clone();
            rt.status.exclude_routes = pulse_cfg.exclude_routes.clone();
            rt.status.message = format!("Connected ({})", pulse_cfg.ip_address);
            rt.status.clone()
        };
        self.emit_log(
            "INFO",
            format!("[GPClient Open] Android Pulse IF-T/TLS tunnel active ({})", pulse_cfg.ip_address),
        );
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut last_ka = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut prev_rx: u64 = 0;
        let mut prev_tx: u64 = 0;
        let mut err_msg: Option<String> = None;
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        let latency_atomic = spawn_android_latency_probe(
            host_only.to_string(),
            !settings.proxy_url.trim().is_empty(),
            stop_flag.clone(),
        );

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                err_msg = Some("Network interface changed; please reconnect Pulse tunnel.".to_string());
                break;
            }
            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(tun_fd, tun_buf.as_mut_ptr() as *mut libc::c_void, tun_buf.len())
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 {
                        let frame = pulse_proto::encode_ift_frame(
                            IFT_VENDOR_JUNIPER,
                            IFT_TYPE_IP_PACKET,
                            seq_id,
                            &tun_buf[..pkt_len],
                        );
                        seq_id = seq_id.wrapping_add(1);
                        if let Err(e) = tls.write_all(&frame) {
                            err_msg = Some(format!("Pulse write error: {e}"));
                            break;
                        }
                        total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }
            if err_msg.is_some() {
                break;
            }

            if last_ka.elapsed() >= Duration::from_secs(20) {
                let ka = pulse_proto::encode_ift_frame(IFT_VENDOR_JUNIPER, IFT_TYPE_KEEPALIVE, seq_id, &[]);
                seq_id = seq_id.wrapping_add(1);
                if let Err(e) = tls.write_all(&ka).and_then(|_| tls.flush()) {
                    err_msg = Some(format!("Pulse keepalive error: {e}"));
                    break;
                }
                last_ka = Instant::now();
            }
            if last_inbound.elapsed() >= Duration::from_secs(65) {
                err_msg = Some("Pulse gateway stopped responding (IF-T timeout).".to_string());
                break;
            }

            match tls.read(&mut ift_hdr[..1]) {
                Ok(0) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some("Pulse gateway closed IF-T tunnel.".to_string());
                    }
                    break;
                }
                Ok(1) => {
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut ift_hdr[1..], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("Pulse header read error: {e}"));
                        }
                        break;
                    }
                    let Some((vendor_id, msg_type, plen, _)) = pulse_proto::decode_ift_header(&ift_hdr) else {
                        err_msg = Some("Pulse IF-T framing desynced.".to_string());
                        break;
                    };
                    last_inbound = Instant::now();
                    if plen > 0 {
                        if let Err(e) = read_exact_interruptible(&mut tls, &mut ift_buf[..plen], &stop_flag) {
                            if !stop_flag.load(Ordering::SeqCst) {
                                err_msg = Some(format!("Pulse payload read error: {e}"));
                            }
                            break;
                        }
                        if vendor_id == IFT_VENDOR_JUNIPER
                            && msg_type == IFT_TYPE_IP_PACKET
                            && let Some(written) = write_ipv4_to_tun(tun_fd, &ift_buf[..plen])
                        {
                            total_rx = total_rx.saturating_add(written as u64);
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some(format!("Pulse read error: {e}"));
                    }
                    break;
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = total_rx;
                prev_tx = total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(&latency_atomic);
                self.update_live_telemetry(total_rx, total_tx, rx_bps, tx_bps, lat);
            }
        }

        self.take_and_close_tun_fd(tun_fd);
        let _ = jni_stop_vpn_service();
        spawn_best_effort_logout_get(
            client,
            format!("{origin}/dana-na/auth/logout.cgi"),
            cookie_header,
        );
        self.finish_android_tunnel(&profile.name, err_msg, "Disconnected.");
    }

    /// Pure-Rust rootless Juniper Network Connect (`--protocol=nc`, oNCP) Android engine:
    /// 1) HTTPS `/dana-na/auth/.../login.cgi` auth + 2FA -> `DSID` cookie
    /// 2) Raw TLS `GET /dana/na?prot=1&svc=4` + oNCP KMP client hello & TLV config negotiation
    /// 3) Android `VpnService` TUN + bidirectional oNCP length-prefixed IPv4 packet pump
    fn run_android_nc_session(
        self: &Arc<Self>,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        let password = Zeroizing::new(password);
        let username = profile.username.trim().to_string();
        if username.is_empty() {
            self.fail_with("Please enter a valid username.".to_string());
            return;
        }
        let stop_flag = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).stop_flag.clone();
        let Some((host_only_str, port)) = crate::models::parse_host_port(&profile.server, 443) else {
            self.fail_with("Invalid Juniper NC server address.".to_string());
            return;
        };
        let host_only = host_only_str.as_str();
        let host_fmt = if host_only.contains(':') {
            format!("[{host_only}]")
        } else {
            host_only.to_string()
        };
        let host_port_str = if port == 443 {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let host_port = host_port_str.as_str();
        let origin = format!("https://{host_port}");

        self.emit_log(
            "INFO",
            format!("[GPClient Open] Starting Android Juniper Network Connect (oNCP): {host_port}"),
        );

        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let nc_tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let client = match build_android_no_redirect_http_client(
            nc_tls_cfg,
            "Mozilla/5.0 (compatible; GPClient-Open)",
            &settings.proxy_url,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(format!("Failed to build Juniper NC HTTP client: {e}"));
                return;
            }
        };

        let login_url = format!("{origin}/dana-na/auth/url_default/login.cgi");
        let mut form: Vec<(String, String)> = vec![
            ("tz_offset".to_string(), "0".to_string()),
            ("username".to_string(), username),
            ("password".to_string(), password.to_string()),
            ("btnSubmit".to_string(), "Sign In".to_string()),
        ];
        if !profile.auth_group.trim().is_empty() {
            form.push(("realm".to_string(), profile.auth_group.trim().to_string()));
        }

        let resp_res = client.post(&login_url).form(&form).send();
        for (_, v) in &mut form {
            v.zeroize();
        }
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "Juniper NC gateway unreachable",
                    host_port,
                    &e,
                ));
                return;
            }
        };
        let status_code = resp.status().as_u16();
        let resp_url = resp.url().to_string();
        let mut cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        let body = Zeroizing::new(gp_auth::read_response_text_limited(resp, 2 * 1024 * 1024));

        let dsid = match pulse_proto::parse_pulse_login_response(status_code, &cookies, &body) {
            PulseLoginOutcome::Authenticated { dsid } => dsid,
            PulseLoginOutcome::Challenge {
                prompt,
                form_action,
                code_field,
                hidden_fields,
            } => {
                let Some(code) = self.wait_for_sms(&prompt).map(Zeroizing::new) else {
                    for c in &mut cookies {
                        c.zeroize();
                    }
                    self.fail_with("2FA verification cancelled.".to_string());
                    return;
                };
                let action_url = match gp_auth::resolve_same_origin_https_action(&resp_url, &form_action) {
                    Ok(u) => u,
                    Err(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(e);
                        return;
                    }
                };
                let mut chal_form = hidden_fields;
                chal_form.push((code_field, (*code).clone()));
                let cookie_hdr = Zeroizing::new(
                    cookies
                        .iter()
                        .filter_map(|c| c.split(';').next().map(|s| s.trim().to_string()))
                        .collect::<Vec<_>>()
                        .join("; "),
                );
                let mut req_b = client.post(&action_url).form(&chal_form);
                if !cookie_hdr.is_empty() {
                    req_b = req_b.header(reqwest::header::COOKIE, cookie_hdr.as_str());
                }
                let resp2_res = req_b.send();
                for (_, v) in &mut chal_form {
                    v.zeroize();
                }
                drop(cookie_hdr);
                let resp2 = match resp2_res {
                    Ok(r) => r,
                    Err(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(gp_auth::format_reqwest_error(
                            "Juniper NC 2FA submission failed",
                            host_port,
                            &e,
                        ));
                        return;
                    }
                };
                let s2 = resp2.status().as_u16();
                let mut c2: Vec<String> = resp2
                    .headers()
                    .get_all(reqwest::header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
                    .collect();
                let b2 = Zeroizing::new(gp_auth::read_response_text_limited(resp2, 2 * 1024 * 1024));
                let outcome2 = pulse_proto::parse_pulse_login_response(s2, &c2, &b2);
                for c in &mut c2 {
                    c.zeroize();
                }
                drop(c2);
                match outcome2 {
                    PulseLoginOutcome::Authenticated { dsid } => dsid,
                    PulseLoginOutcome::Error(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(e);
                        return;
                    }
                    PulseLoginOutcome::Challenge { .. } => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with("Juniper NC gateway rejected the verification code.".to_string());
                        return;
                    }
                }
            }
            PulseLoginOutcome::Error(e) => {
                for c in &mut cookies {
                    c.zeroize();
                }
                self.fail_with(e);
                return;
            }
        };
        for c in &mut cookies {
            c.zeroize();
        }
        drop(cookies);

        let dsid = Zeroizing::new(dsid);
        let cookie_header = Zeroizing::new(format!("DSID={}", dsid.as_str()));
        self.emit_log("INFO", "[GPClient Open] Juniper DSID authenticated; negotiating oNCP TLS tunnel...".to_string());

        let proxy_opt = {
            let p = settings.proxy_url.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let tcp = match gp_auth::connect_tcp_stream(host_only, port, proxy_opt, Duration::from_secs(15)) {
            Ok(s) => s,
            Err(e) => {
                self.fail_with(format!("Juniper NC TCP connection failed: {e}"));
                return;
            }
        };
        let _ = tcp.set_nodelay(true);
        // Keep generous read timeout through TLS handshake + HTTP upgrade so WAN RTT >25ms succeeds.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let Ok(server_name) = ServerName::try_from(host_only.to_string()) else {
            self.fail_with("Invalid Juniper NC gateway TLS hostname.".to_string());
            return;
        };
        let Ok(conn) = ClientConnection::new(tls_cfg, server_name) else {
            self.fail_with("Juniper NC TLS handshake setup failed.".to_string());
            return;
        };
        let mut tls = StreamOwned::new(conn, tcp);

        let oncp_req = Zeroizing::new(nc_proto::build_oncp_tunnel_request(host_port, &dsid));
        if let Err(e) = tls.write_all(oncp_req.as_bytes()).and_then(|_| tls.flush()) {
            self.fail_with(format!("Juniper oNCP request failed: {e}"));
            return;
        }
        drop(oncp_req);

        if let Err(e) = read_http_upgrade_response(
            &mut tls,
            &stop_flag,
            8192,
            Duration::from_secs(10),
            &["200", "101"],
            "Juniper oNCP",
        ) {
            self.fail_with(e);
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let hello = nc_proto::build_oncp_kmp_hello("GPClientOpen");
        if let Err(e) = tls.write_all(&hello).and_then(|_| tls.flush()) {
            self.fail_with(format!("Juniper oNCP KMP hello send failed: {e}"));
            return;
        }

        let mut nc_cfg = nc_proto::NcTunnelConfig {
            mtu: 1380,
            ..Default::default()
        };
        let mut len_hdr = [0u8; 2];
        let mut rec_buf = vec![0u8; 65536];
        let neg_deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < neg_deadline && !stop_flag.load(Ordering::SeqCst) {
            match tls.read(&mut len_hdr[..1]) {
                Ok(0) => {
                    self.fail_with("Juniper oNCP gateway closed tunnel during negotiation.".to_string());
                    return;
                }
                Ok(1) => {
                    if read_exact_interruptible(&mut tls, &mut len_hdr[1..], &stop_flag).is_err() {
                        break;
                    }
                    let rec_len = u16::from_le_bytes(len_hdr) as usize;
                    if rec_len == 0 {
                        continue;
                    }
                    if read_exact_interruptible(&mut tls, &mut rec_buf[..rec_len], &stop_flag).is_err() {
                        break;
                    }
                    let parsed = nc_proto::parse_oncp_kmp_config(&rec_buf[..rec_len]);
                    if !parsed.ip_address.is_empty() {
                        nc_cfg = parsed;
                        break;
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }

        if nc_cfg.ip_address.is_empty() {
            self.fail_with("Juniper oNCP gateway did not assign an IPv4 address.".to_string());
            return;
        }
        if let Some(custom_mtu) = settings.mtu
            && (576..=1500).contains(&custom_mtu) {
                nc_cfg.mtu = custom_mtu;
            }
        apply_profile_custom_network(
            &mut nc_cfg.include_routes,
            &mut nc_cfg.exclude_routes,
            &mut nc_cfg.dns_servers,
            &profile,
            settings.allow_lan && !settings.android_kill_switch,
            !settings.proxy_url.trim().is_empty(),
        );

        let tun_fd = match jni_establish_vpn_tunnel(
            &nc_cfg.ip_address,
            nc_cfg.mtu,
            &nc_cfg.dns_servers,
            &nc_cfg.include_routes,
            &nc_cfg.exclude_routes,
            host_only,
            &settings.split_tunnel_mode,
            &settings.split_tunnel_apps,
            settings.android_kill_switch,
        ) {
            Ok(fd) if fd >= 0 => fd,
            _ => {
                let _ = client
                    .get(format!("{origin}/dana-na/auth/logout.cgi"))
                    .header(reqwest::header::COOKIE, cookie_header.as_str())
                    .send();
                self.fail_with("Android VPN permission denied or TUN interface failed.".to_string());
                return;
            }
        };

        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                libc::close(tun_fd);
            }
            let _ = jni_stop_vpn_service();
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.tun_fd = tun_fd;
            rt.status.state = VpnState::Connected;
            rt.status.active_server = host_port.to_string();
            rt.status.assigned_ip = nc_cfg.ip_address.clone();
            rt.status.tunnel_protocol = "Juniper NC (oNCP TLS)".to_string();
            rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            rt.status.gateway_ip = host_only.to_string();
            rt.status.mtu = Some(nc_cfg.mtu);
            rt.status.dns_servers = nc_cfg.dns_servers.clone();
            rt.status.include_routes = nc_cfg.include_routes.clone();
            rt.status.exclude_routes = nc_cfg.exclude_routes.clone();
            rt.status.message = format!("Connected ({})", nc_cfg.ip_address);
            rt.status.clone()
        };
        self.emit_log(
            "INFO",
            format!("[GPClient Open] Android Juniper oNCP tunnel active ({})", nc_cfg.ip_address),
        );
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut last_ka = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut prev_rx: u64 = 0;
        let mut prev_tx: u64 = 0;
        let mut err_msg: Option<String> = None;
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        let latency_atomic = spawn_android_latency_probe(
            host_only.to_string(),
            !settings.proxy_url.trim().is_empty(),
            stop_flag.clone(),
        );

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                err_msg = Some("Network interface changed; please reconnect Juniper NC tunnel.".to_string());
                break;
            }
            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(tun_fd, tun_buf.as_mut_ptr() as *mut libc::c_void, tun_buf.len())
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 && pkt_len <= 16384 {
                        let wire = nc_proto::encode_oncp_data_record(&tun_buf[..pkt_len]);
                        if let Err(e) = tls.write_all(&wire) {
                            err_msg = Some(format!("Juniper oNCP write error: {e}"));
                            break;
                        }
                        total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }
            if err_msg.is_some() {
                break;
            }

            if last_ka.elapsed() >= Duration::from_secs(20) {
                if let Err(e) = tls
                    .write_all(&nc_proto::encode_oncp_keepalive())
                    .and_then(|_| tls.flush())
                {
                    err_msg = Some(format!("Juniper oNCP keepalive error: {e}"));
                    break;
                }
                last_ka = Instant::now();
            }
            if last_inbound.elapsed() >= Duration::from_secs(65) {
                err_msg = Some("Juniper NC gateway stopped responding (oNCP timeout).".to_string());
                break;
            }

            match tls.read(&mut len_hdr[..1]) {
                Ok(0) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some("Juniper NC gateway closed oNCP tunnel.".to_string());
                    }
                    break;
                }
                Ok(1) => {
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut len_hdr[1..], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("Juniper oNCP header read error: {e}"));
                        }
                        break;
                    }
                    last_inbound = Instant::now();
                    let rec_len = u16::from_le_bytes(len_hdr) as usize;
                    if rec_len == 0 {
                        continue;
                    }
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut rec_buf[..rec_len], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("Juniper oNCP payload read error: {e}"));
                        }
                        break;
                    }
                    for pkt in nc_proto::decode_oncp_record(&rec_buf[..rec_len]) {
                        if let Some(written) = write_ipv4_to_tun(tun_fd, pkt) {
                            total_rx = total_rx.saturating_add(written as u64);
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some(format!("Juniper oNCP read error: {e}"));
                    }
                    break;
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = total_rx;
                prev_tx = total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(&latency_atomic);
                self.update_live_telemetry(total_rx, total_tx, rx_bps, tx_bps, lat);
            }
        }

        self.take_and_close_tun_fd(tun_fd);
        let _ = jni_stop_vpn_service();
        spawn_best_effort_logout_get(
            client,
            format!("{origin}/dana-na/auth/logout.cgi"),
            cookie_header,
        );
        self.finish_android_tunnel(&profile.name, err_msg, "Disconnected.");
    }

    /// Pure-Rust rootless F5 BIG-IP APM (`--protocol=f5`) Android engine:
    /// 1) HTTPS `/my.policy` login + optional 2FA -> `MRHSession` cookie
    /// 2) `/vdesk/vpn/index.php3?outform=xml&client_version=2.0` profile/route/DNS XML fetch
    /// 3) Raw TLS `GET /myvpn?sess=...&hdlc_framing=no&ipv4=1` + RFC 1661 LCP / RFC 1332 IPCP negotiation
    /// 4) Android `VpnService` TUN + bidirectional PPP-over-TLS IPv4 packet pump
    fn run_android_f5_session(
        self: &Arc<Self>,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        let password = Zeroizing::new(password);
        let username = profile.username.trim().to_string();
        if username.is_empty() {
            self.fail_with("Please enter a valid username.".to_string());
            return;
        }
        let stop_flag = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).stop_flag.clone();
        let Some((host_only_str, port)) = crate::models::parse_host_port(&profile.server, 443) else {
            self.fail_with("Invalid F5 BIG-IP server address.".to_string());
            return;
        };
        let host_only = host_only_str.as_str();
        let host_fmt = if host_only.contains(':') {
            format!("[{host_only}]")
        } else {
            host_only.to_string()
        };
        let host_port_str = if port == 443 {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let host_port = host_port_str.as_str();
        let origin = format!("https://{host_port}");

        self.emit_log(
            "INFO",
            format!("[GPClient Open] Starting Android F5 BIG-IP APM SSL VPN: {host_port}"),
        );

        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let f5_tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let client = match build_android_no_redirect_http_client(
            f5_tls_cfg,
            "Mozilla/5.0 (compatible; GPClient-Open)",
            &settings.proxy_url,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(format!("Failed to build F5 HTTP client: {e}"));
                return;
            }
        };

        // Initial GET /my.policy to obtain starting MRHSession cookie
        let policy_url = format!("{origin}/my.policy");
        let init_session = client
            .get(&policy_url)
            .send()
            .ok()
            .and_then(|r| {
                let mut c: Vec<String> = r
                    .headers()
                    .get_all(reqwest::header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
                    .collect();
                let extracted = f5_proto::extract_mrh_session(&c).map(Zeroizing::new);
                for s in &mut c {
                    s.zeroize();
                }
                extracted
            });

        let mut login_req = client.post(&policy_url).form(&[
            ("username", username.as_str()),
            ("password", password.as_str()),
            ("vhost", "standard"),
        ]);
        if let Some(ref s) = init_session {
            let init_hdr = Zeroizing::new(format!("MRHSession={}", s.as_str()));
            login_req = login_req.header(reqwest::header::COOKIE, init_hdr.as_str());
        }

        let resp = match login_req.send() {
            Ok(r) => r,
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "F5 BIG-IP gateway unreachable",
                    host_port,
                    &e,
                ));
                return;
            }
        };
        let status_code = resp.status().as_u16();
        let resp_url = resp.url().to_string();
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let mut cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        let body = Zeroizing::new(gp_auth::read_response_text_limited(resp, 2 * 1024 * 1024));

        let mrh_session = match f5_proto::parse_f5_login_response(
            status_code,
            location.as_deref(),
            &cookies,
            &body,
            init_session.as_deref().map(|s| s.as_str()),
        ) {
            F5LoginOutcome::Authenticated { mrh_session } => mrh_session,
            F5LoginOutcome::Challenge {
                prompt,
                form_action,
                code_field,
                hidden_fields,
            } => {
                let Some(code) = self.wait_for_sms(&prompt).map(Zeroizing::new) else {
                    for c in &mut cookies {
                        c.zeroize();
                    }
                    self.fail_with("2FA verification cancelled.".to_string());
                    return;
                };
                let cur_sess = f5_proto::extract_mrh_session(&cookies)
                    .map(Zeroizing::new)
                    .or(init_session);
                for c in &mut cookies {
                    c.zeroize();
                }
                let action_url = match gp_auth::resolve_same_origin_https_action(&resp_url, &form_action) {
                    Ok(u) => u,
                    Err(e) => {
                        self.fail_with(e);
                        return;
                    }
                };
                let mut chal_form = hidden_fields;
                chal_form.push((code_field, (*code).clone()));
                let mut req2 = client.post(&action_url).form(&chal_form);
                if let Some(ref s) = cur_sess {
                    let hdr2 = Zeroizing::new(format!("MRHSession={}", s.as_str()));
                    req2 = req2.header(reqwest::header::COOKIE, hdr2.as_str());
                }
                let resp2_res = req2.send();
                for (_, v) in &mut chal_form {
                    v.zeroize();
                }
                let resp2 = match resp2_res {
                    Ok(r) => r,
                    Err(e) => {
                        self.fail_with(gp_auth::format_reqwest_error(
                            "F5 2FA submission failed",
                            host_port,
                            &e,
                        ));
                        return;
                    }
                };
                let s2 = resp2.status().as_u16();
                let loc2 = resp2
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|s| s.to_string());
                let mut c2: Vec<String> = resp2
                    .headers()
                    .get_all(reqwest::header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
                    .collect();
                let b2 = Zeroizing::new(gp_auth::read_response_text_limited(resp2, 2 * 1024 * 1024));
                let outcome2 = f5_proto::parse_f5_login_response(
                    s2,
                    loc2.as_deref(),
                    &c2,
                    &b2,
                    cur_sess.as_deref().map(|s| s.as_str()),
                );
                for c in &mut c2 {
                    c.zeroize();
                }
                drop(c2);
                match outcome2 {
                    F5LoginOutcome::Authenticated { mrh_session } => mrh_session,
                    F5LoginOutcome::Error(e) => {
                        self.fail_with(e);
                        return;
                    }
                    F5LoginOutcome::Challenge { .. } => {
                        self.fail_with("F5 BIG-IP gateway rejected the verification code.".to_string());
                        return;
                    }
                }
            }
            F5LoginOutcome::Error(e) => {
                for c in &mut cookies {
                    c.zeroize();
                }
                self.fail_with(e);
                return;
            }
        };
        for c in &mut cookies {
            c.zeroize();
        }
        drop(cookies);

        let mrh_session = Zeroizing::new(mrh_session);
        let cookie_header = Zeroizing::new(format!("MRHSession={}", mrh_session.as_str()));
        let profile_xml = Zeroizing::new(match client
            .get(format!("{origin}/vdesk/vpn/index.php3?outform=xml&client_version=2.0"))
            .header(reqwest::header::COOKIE, cookie_header.as_str())
            .send()
        {
            Ok(r) => gp_auth::read_response_text_limited(r, 2 * 1024 * 1024),
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "F5 VPN profile XML fetch failed",
                    host_port,
                    &e,
                ));
                return;
            }
        });

        let mut f5_prof = match f5_proto::parse_f5_vpn_profile_xml(&profile_xml, &mrh_session) {
            Ok(p) => p,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        if let Some(custom_mtu) = settings.mtu
            && (576..=1500).contains(&custom_mtu) {
                f5_prof.mtu = custom_mtu;
            }
        apply_profile_custom_network(
            &mut f5_prof.include_routes,
            &mut f5_prof.exclude_routes,
            &mut f5_prof.dns_servers,
            &profile,
            settings.allow_lan && !settings.android_kill_switch,
            !settings.proxy_url.trim().is_empty(),
        );

        let proxy_opt = {
            let p = settings.proxy_url.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let tcp = match gp_auth::connect_tcp_stream(host_only, port, proxy_opt, Duration::from_secs(15)) {
            Ok(s) => s,
            Err(e) => {
                self.fail_with(format!("F5 TCP connection failed: {e}"));
                return;
            }
        };
        let _ = tcp.set_nodelay(true);
        // Keep generous read timeout through TLS handshake + HTTP upgrade so WAN RTT >25ms succeeds.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let Ok(sni) = ServerName::try_from(host_only.to_string()) else {
            self.fail_with("Invalid F5 gateway TLS hostname.".to_string());
            return;
        };
        let Ok(conn) = ClientConnection::new(tls_cfg, sni) else {
            self.fail_with("F5 TLS handshake setup failed.".to_string());
            return;
        };
        let mut tls = StreamOwned::new(conn, tcp);

        let myvpn_req = Zeroizing::new(f5_proto::build_f5_myvpn_request(host_port, &f5_prof.session_id, &f5_prof.resource_z));
        if let Err(e) = tls.write_all(myvpn_req.as_bytes()).and_then(|_| tls.flush()) {
            self.fail_with(format!("F5 /myvpn tunnel handshake failed: {e}"));
            return;
        }
        drop(myvpn_req);

        if let Err(e) = read_http_upgrade_response(
            &mut tls,
            &stop_flag,
            8192,
            Duration::from_secs(10),
            &["200"],
            "F5 /myvpn",
        ) {
            self.fail_with(e);
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(300)));

        // Negotiate RFC 1661 LCP + RFC 1332 IPCP over F5 HDLC-free PPP-over-TLS
        let mut assigned_ip = f5_prof
            .ip_address
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|&ip| gp_auth::is_usable_tunnel_ipv4(ip))
            .unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut lcp_id: u8 = 1;
        let mut ipcp_id: u8 = 1;
        let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(
            PPP_PROTO_LCP,
            &fortinet_proto::build_lcp_conf_req(lcp_id, f5_prof.mtu as u16),
        ));
        let _ = tls.flush();

        let mut len_hdr = [0u8; 2];
        let mut frame_buf = vec![0u8; 65536];
        let mut lcp_up = false;
        let mut ipcp_up = false;
        let nego_deadline = Instant::now() + Duration::from_secs(12);

        while (!lcp_up || !ipcp_up) && Instant::now() < nego_deadline && !stop_flag.load(Ordering::SeqCst) {
            if read_exact_with_deadline(&mut tls, &mut len_hdr, &stop_flag, nego_deadline).is_err() {
                break;
            }
            let flen = u16::from_be_bytes(len_hdr) as usize;
            if flen == 0
                || read_exact_with_deadline(&mut tls, &mut frame_buf[..flen], &stop_flag, nego_deadline)
                    .is_err()
            {
                break;
            }
            let Some((proto, payload)) = f5_proto::decode_f5_ppp_body(&frame_buf[..flen]) else {
                continue;
            };
            let Some((code, id, body)) = parse_ppp_ctrl_fields(payload) else {
                continue;
            };

            if proto == PPP_PROTO_LCP {
                match code {
                    LCP_CONF_REQ => {
                        let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                        let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_LCP, &ack));
                        let _ = tls.flush();
                    }
                    LCP_CONF_ACK => {
                        lcp_up = true;
                        let req = fortinet_proto::build_ipcp_conf_req(ipcp_id, assigned_ip);
                        let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_IPCP, &req));
                        let _ = tls.flush();
                    }
                    LCP_CONF_NAK | LCP_CONF_REJ => {
                        lcp_id = lcp_id.wrapping_add(1);
                        let req = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_REQ, lcp_id, &[]);
                        let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_LCP, &req));
                        let _ = tls.flush();
                    }
                    LCP_ECHO_REQ => {
                        let rep = fortinet_proto::build_ppp_ctrl_packet(LCP_ECHO_REPLY, id, body);
                        let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_LCP, &rep));
                        let _ = tls.flush();
                    }
                    _ => {}
                }
            } else if proto == PPP_PROTO_IPCP {
                match code {
                    LCP_CONF_REQ => {
                        let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                        let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_IPCP, &ack));
                        let _ = tls.flush();
                    }
                    LCP_CONF_NAK => {
                        if let Some(ip) = fortinet_proto::parse_ipcp_ip_option(body) {
                            assigned_ip = ip;
                        }
                        ipcp_id = ipcp_id.wrapping_add(1);
                        let req = fortinet_proto::build_ipcp_conf_req(ipcp_id, assigned_ip);
                        let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_IPCP, &req));
                        let _ = tls.flush();
                    }
                    LCP_CONF_ACK => {
                        ipcp_up = true;
                    }
                    _ => {}
                }
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        if !lcp_up || !ipcp_up || !gp_auth::is_usable_tunnel_ipv4(assigned_ip) {
            self.fail_with("F5 BIG-IP PPP/IPCP negotiation failed or timed out.".to_string());
            return;
        }
        let ip_str = assigned_ip.to_string();

        let tun_fd = match jni_establish_vpn_tunnel(
            &ip_str,
            f5_prof.mtu,
            &f5_prof.dns_servers,
            &f5_prof.include_routes,
            &f5_prof.exclude_routes,
            host_only,
            &settings.split_tunnel_mode,
            &settings.split_tunnel_apps,
            settings.android_kill_switch,
        ) {
            Ok(fd) if fd >= 0 => fd,
            _ => {
                let _ = client
                    .get(format!("{origin}/vdesk/hangup.php3"))
                    .header(reqwest::header::COOKIE, cookie_header.as_str())
                    .send();
                self.fail_with("Android VPN permission denied or TUN interface failed.".to_string());
                return;
            }
        };

        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                libc::close(tun_fd);
            }
            let _ = jni_stop_vpn_service();
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.tun_fd = tun_fd;
            rt.status.state = VpnState::Connected;
            rt.status.active_server = host_port.to_string();
            rt.status.assigned_ip = ip_str.clone();
            rt.status.tunnel_protocol = "F5 BIG-IP (PPP-TLS)".to_string();
            rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            rt.status.gateway_ip = host_only.to_string();
            rt.status.mtu = Some(f5_prof.mtu);
            rt.status.dns_servers = f5_prof.dns_servers.clone();
            rt.status.include_routes = f5_prof.include_routes.clone();
            rt.status.exclude_routes = f5_prof.exclude_routes.clone();
            rt.status.message = format!("Connected ({ip_str})");
            rt.status.clone()
        };
        self.emit_log(
            "INFO",
            format!("[GPClient Open] Android F5 BIG-IP PPP-TLS tunnel active ({ip_str})"),
        );
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut last_echo = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut prev_rx: u64 = 0;
        let mut prev_tx: u64 = 0;
        let mut err_msg: Option<String> = None;
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        let latency_atomic = spawn_android_latency_probe(
            host_only.to_string(),
            !settings.proxy_url.trim().is_empty(),
            stop_flag.clone(),
        );

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                err_msg = Some("Network interface changed; please reconnect F5 BIG-IP tunnel.".to_string());
                break;
            }
            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(tun_fd, tun_buf.as_mut_ptr() as *mut libc::c_void, tun_buf.len())
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 && pkt_len <= 16384 {
                        let wire = f5_proto::encode_f5_ppp_frame(PPP_PROTO_IPV4, &tun_buf[..pkt_len]);
                        if let Err(e) = tls.write_all(&wire) {
                            err_msg = Some(format!("F5 PPP write error: {e}"));
                            break;
                        }
                        total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }
            if err_msg.is_some() {
                break;
            }

            if last_echo.elapsed() >= Duration::from_secs(20) {
                lcp_id = lcp_id.wrapping_add(1);
                let echo = fortinet_proto::build_ppp_ctrl_packet(LCP_ECHO_REQ, lcp_id, &[0, 0, 0, 0]);
                if let Err(e) = tls
                    .write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_LCP, &echo))
                    .and_then(|_| tls.flush())
                {
                    err_msg = Some(format!("F5 keepalive error: {e}"));
                    break;
                }
                last_echo = Instant::now();
            }
            if last_inbound.elapsed() >= Duration::from_secs(65) {
                err_msg = Some("F5 BIG-IP gateway stopped responding (LCP echo timeout).".to_string());
                break;
            }

            match tls.read(&mut len_hdr[..1]) {
                Ok(0) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some("F5 BIG-IP gateway closed PPP tunnel.".to_string());
                    }
                    break;
                }
                Ok(1) => {
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut len_hdr[1..], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("F5 frame length read error: {e}"));
                        }
                        break;
                    }
                    last_inbound = Instant::now();
                    let flen = u16::from_be_bytes(len_hdr) as usize;
                    if flen == 0 {
                        continue;
                    }
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut frame_buf[..flen], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("F5 payload read error: {e}"));
                        }
                        break;
                    }
                    if let Some((proto, payload)) = f5_proto::decode_f5_ppp_body(&frame_buf[..flen]) {
                        if proto == PPP_PROTO_IPV4 && !payload.is_empty() {
                            if let Some(written) = write_ipv4_to_tun(tun_fd, payload) {
                                total_rx = total_rx.saturating_add(written as u64);
                            }
                        } else if proto == PPP_PROTO_LCP
                            && let Some((code, id, body)) = parse_ppp_ctrl_fields(payload)
                        {
                            match code {
                                LCP_CONF_REQ => {
                                    let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                                    let _ = tls
                                        .write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_LCP, &ack))
                                        .and_then(|_| tls.flush());
                                }
                                LCP_ECHO_REQ => {
                                    let rep = fortinet_proto::build_ppp_ctrl_packet(
                                        LCP_ECHO_REPLY,
                                        id,
                                        body,
                                    );
                                    let _ = tls
                                        .write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_LCP, &rep))
                                        .and_then(|_| tls.flush());
                                }
                                LCP_TERM_REQ => {
                                    let ack = fortinet_proto::build_ppp_ctrl_packet(
                                        LCP_TERM_ACK,
                                        id,
                                        &[],
                                    );
                                    let _ = tls.write_all(&f5_proto::encode_f5_ppp_frame(
                                        PPP_PROTO_LCP,
                                        &ack,
                                    ));
                                    break;
                                }
                                _ => {}
                            }
                        } else if proto == PPP_PROTO_IPCP
                            && let Some((LCP_CONF_REQ, id, body)) = parse_ppp_ctrl_fields(payload)
                        {
                            let ack = fortinet_proto::build_ppp_ctrl_packet(LCP_CONF_ACK, id, body);
                            let _ = tls
                                .write_all(&f5_proto::encode_f5_ppp_frame(PPP_PROTO_IPCP, &ack))
                                .and_then(|_| tls.flush());
                        }
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some(format!("F5 PPP read error: {e}"));
                    }
                    break;
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = total_rx;
                prev_tx = total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(&latency_atomic);
                self.update_live_telemetry(total_rx, total_tx, rx_bps, tx_bps, lat);
            }
        }

        self.take_and_close_tun_fd(tun_fd);
        let _ = jni_stop_vpn_service();
        spawn_best_effort_logout_get(client, format!("{origin}/vdesk/hangup.php3"), cookie_header);
        self.finish_android_tunnel(&profile.name, err_msg, "Disconnected.");
    }

    /// Pure-Rust rootless Array Networks SSL VPN (`--protocol=array`) Android engine:
    /// 1) HTTPS `/prx/000/http/localhost/login` + optional 2FA -> `AN_global_var_cookie`
    /// 2) `/prx/000/http/localhost/addrcfg` tunnel IPv4/MTU/DNS/route fetch
    /// 3) Raw TLS `GET /vpntunnel` + 4-byte `[flags: u16][len: u16]` framed IPv4 tunnel pump
    fn run_android_array_session(
        self: &Arc<Self>,
        profile: VpnProfile,
        password: String,
        settings: AppSettings,
    ) {
        let password = Zeroizing::new(password);
        let username = profile.username.trim().to_string();
        if username.is_empty() {
            self.fail_with("Please enter a valid username.".to_string());
            return;
        }
        let stop_flag = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).stop_flag.clone();
        let Some((host_only_str, port)) = crate::models::parse_host_port(&profile.server, 443) else {
            self.fail_with("Invalid Array VPN server address.".to_string());
            return;
        };
        let host_only = host_only_str.as_str();
        let host_fmt = if host_only.contains(':') {
            format!("[{host_only}]")
        } else {
            host_only.to_string()
        };
        let host_port_str = if port == 443 {
            host_fmt
        } else {
            format!("{host_fmt}:{port}")
        };
        let host_port = host_port_str.as_str();
        let origin = format!("https://{host_port}");

        self.emit_log(
            "INFO",
            format!("[GPClient Open] Starting Android Array Networks SSL VPN: {host_port}"),
        );

        let pin_opt = {
            let p = profile.server_cert_pin.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let arr_tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let client = match build_android_no_redirect_http_client(
            arr_tls_cfg,
            "Mozilla/5.0 (compatible; GPClient-Open)",
            &settings.proxy_url,
        ) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(format!("Failed to build Array VPN HTTP client: {e}"));
                return;
            }
        };

        let login_url = format!("{origin}/prx/000/http/localhost/login");
        let mut form: Vec<(String, String)> = vec![
            ("uname".to_string(), username),
            ("pwd".to_string(), password.to_string()),
            ("submitbutton".to_string(), "Sign In".to_string()),
        ];
        if !profile.auth_group.trim().is_empty() {
            form.push(("method".to_string(), profile.auth_group.trim().to_string()));
        }

        let resp_res = client.post(&login_url).form(&form).send();
        for (_, v) in &mut form {
            v.zeroize();
        }
        let resp = match resp_res {
            Ok(r) => r,
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "Array VPN gateway unreachable",
                    host_port,
                    &e,
                ));
                return;
            }
        };
        let status_code = resp.status().as_u16();
        let resp_url = resp.url().to_string();
        let mut cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
            .collect();
        let body = Zeroizing::new(gp_auth::read_response_text_limited(resp, 2 * 1024 * 1024));

        let session_cookie = match array_proto::parse_array_login_response(status_code, &cookies, &body) {
            ArrayLoginOutcome::Authenticated { session_cookie } => session_cookie,
            ArrayLoginOutcome::Challenge {
                prompt,
                form_action,
                code_field,
                hidden_fields,
            } => {
                let Some(code) = self.wait_for_sms(&prompt).map(Zeroizing::new) else {
                    for c in &mut cookies {
                        c.zeroize();
                    }
                    self.fail_with("2FA verification cancelled.".to_string());
                    return;
                };
                let action_url = match gp_auth::resolve_same_origin_https_action(&resp_url, &form_action) {
                    Ok(u) => u,
                    Err(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(e);
                        return;
                    }
                };
                let mut chal_form = hidden_fields;
                chal_form.push((code_field, (*code).clone()));
                let cookie_hdr = Zeroizing::new(
                    cookies
                        .iter()
                        .filter_map(|c| c.split(';').next().map(|s| s.trim().to_string()))
                        .collect::<Vec<_>>()
                        .join("; "),
                );
                let mut req2 = client.post(&action_url).form(&chal_form);
                if !cookie_hdr.is_empty() {
                    req2 = req2.header(reqwest::header::COOKIE, cookie_hdr.as_str());
                }
                let resp2_res = req2.send();
                for (_, v) in &mut chal_form {
                    v.zeroize();
                }
                drop(cookie_hdr);
                let resp2 = match resp2_res {
                    Ok(r) => r,
                    Err(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(gp_auth::format_reqwest_error(
                            "Array VPN 2FA submission failed",
                            host_port,
                            &e,
                        ));
                        return;
                    }
                };
                let s2 = resp2.status().as_u16();
                let mut c2: Vec<String> = resp2
                    .headers()
                    .get_all(reqwest::header::SET_COOKIE)
                    .iter()
                    .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
                    .collect();
                let b2 = Zeroizing::new(gp_auth::read_response_text_limited(resp2, 2 * 1024 * 1024));
                let outcome2 = array_proto::parse_array_login_response(s2, &c2, &b2);
                for c in &mut c2 {
                    c.zeroize();
                }
                drop(c2);
                match outcome2 {
                    ArrayLoginOutcome::Authenticated { session_cookie } => session_cookie,
                    ArrayLoginOutcome::Error(e) => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with(e);
                        return;
                    }
                    ArrayLoginOutcome::Challenge { .. } => {
                        for c in &mut cookies {
                            c.zeroize();
                        }
                        self.fail_with("Array VPN gateway rejected the verification code.".to_string());
                        return;
                    }
                }
            }
            ArrayLoginOutcome::Error(e) => {
                for c in &mut cookies {
                    c.zeroize();
                }
                self.fail_with(e);
                return;
            }
        };
        for c in &mut cookies {
            c.zeroize();
        }
        drop(cookies);

        let session_cookie = Zeroizing::new(session_cookie);
        let cookie_header = Zeroizing::new(format!("AN_global_var_cookie={}", session_cookie.as_str()));
        let cfg_body = Zeroizing::new(match client
            .get(format!("{origin}/prx/000/http/localhost/addrcfg"))
            .header(reqwest::header::COOKIE, cookie_header.as_str())
            .send()
        {
            Ok(r) => gp_auth::read_response_text_limited(r, 2 * 1024 * 1024),
            Err(e) => {
                self.fail_with(gp_auth::format_reqwest_error(
                    "Array VPN addrcfg request failed",
                    host_port,
                    &e,
                ));
                return;
            }
        });

        let mut arr_cfg = match array_proto::parse_array_addrcfg(&cfg_body) {
            Ok(c) => c,
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        if let Some(custom_mtu) = settings.mtu
            && (576..=1500).contains(&custom_mtu) {
                arr_cfg.mtu = custom_mtu;
            }
        apply_profile_custom_network(
            &mut arr_cfg.include_routes,
            &mut arr_cfg.exclude_routes,
            &mut arr_cfg.dns_servers,
            &profile,
            settings.allow_lan && !settings.android_kill_switch,
            !settings.proxy_url.trim().is_empty(),
        );

        let proxy_opt = {
            let p = settings.proxy_url.trim();
            if p.is_empty() { None } else { Some(p) }
        };
        let tcp = match gp_auth::connect_tcp_stream(host_only, port, proxy_opt, Duration::from_secs(15)) {
            Ok(s) => s,
            Err(e) => {
                self.fail_with(format!("Array VPN TCP connection failed: {e}"));
                return;
            }
        };
        let _ = tcp.set_nodelay(true);
        // Keep generous read timeout through TLS handshake + HTTP upgrade so WAN RTT >25ms succeeds.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));

        let tls_cfg = match gp_auth::build_android_rustls_config_pinned(
            settings.ignore_cert_errors,
            pin_opt,
        ) {
            Ok(c) => Arc::new(c),
            Err(e) => {
                self.fail_with(e);
                return;
            }
        };
        let Ok(sni) = ServerName::try_from(host_only.to_string()) else {
            self.fail_with("Invalid Array VPN gateway TLS hostname.".to_string());
            return;
        };
        let Ok(conn) = ClientConnection::new(tls_cfg, sni) else {
            self.fail_with("Array VPN TLS handshake setup failed.".to_string());
            return;
        };
        let mut tls = StreamOwned::new(conn, tcp);

        let tun_req = Zeroizing::new(array_proto::build_array_tunnel_request(
            host_port,
            &arr_cfg.tunnel_path,
            &session_cookie,
        ));
        if let Err(e) = tls.write_all(tun_req.as_bytes()).and_then(|_| tls.flush()) {
            self.fail_with(format!("Array VPN tunnel request failed: {e}"));
            return;
        }
        drop(tun_req);

        if let Err(e) = read_http_upgrade_response(
            &mut tls,
            &stop_flag,
            8192,
            Duration::from_secs(10),
            &["200", "101"],
            "Array VPN",
        ) {
            self.fail_with(e);
            return;
        }

        let tun_fd = match jni_establish_vpn_tunnel(
            &arr_cfg.ip_address,
            arr_cfg.mtu,
            &arr_cfg.dns_servers,
            &arr_cfg.include_routes,
            &arr_cfg.exclude_routes,
            host_only,
            &settings.split_tunnel_mode,
            &settings.split_tunnel_apps,
            settings.android_kill_switch,
        ) {
            Ok(fd) if fd >= 0 => fd,
            _ => {
                let _ = client
                    .get(format!("{origin}/prx/000/http/localhost/logout"))
                    .header(reqwest::header::COOKIE, cookie_header.as_str())
                    .send();
                self.fail_with("Android VPN permission denied or TUN interface failed.".to_string());
                return;
            }
        };

        unsafe {
            let flags = libc::fcntl(tun_fd, libc::F_GETFL);
            if flags >= 0 {
                libc::fcntl(tun_fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }

        if stop_flag.load(Ordering::SeqCst) {
            unsafe {
                libc::close(tun_fd);
            }
            let _ = jni_stop_vpn_service();
            self.fail_with("Connection cancelled.".to_string());
            return;
        }
        let _ = tls.sock.set_read_timeout(Some(Duration::from_millis(25)));

        let snap = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.tun_fd = tun_fd;
            rt.status.state = VpnState::Connected;
            rt.status.active_server = host_port.to_string();
            rt.status.assigned_ip = arr_cfg.ip_address.clone();
            rt.status.tunnel_protocol = "Array (TLS Tunnel)".to_string();
            rt.status.connected_at_epoch_ms = Some(Utc::now().timestamp_millis());
            rt.status.gateway_ip = host_only.to_string();
            rt.status.mtu = Some(arr_cfg.mtu);
            rt.status.dns_servers = arr_cfg.dns_servers.clone();
            rt.status.include_routes = arr_cfg.include_routes.clone();
            rt.status.exclude_routes = arr_cfg.exclude_routes.clone();
            rt.status.message = format!("Connected ({})", arr_cfg.ip_address);
            rt.status.clone()
        };
        self.emit_log(
            "INFO",
            format!("[GPClient Open] Android Array TLS tunnel active ({})", arr_cfg.ip_address),
        );
        self.emit_state(snap);

        let mut tun_buf = vec![0u8; 4096];
        let mut arr_hdr = [0u8; 4];
        let mut pkt_buf = vec![0u8; 65536];
        let mut last_ka = Instant::now();
        let mut last_inbound = Instant::now();
        let mut last_stats = Instant::now();
        let mut total_rx: u64 = 0;
        let mut total_tx: u64 = 0;
        let mut prev_rx: u64 = 0;
        let mut prev_tx: u64 = 0;
        let mut err_msg: Option<String> = None;
        ROAM_REQUESTED.store(false, Ordering::SeqCst);
        let latency_atomic = spawn_android_latency_probe(
            host_only.to_string(),
            !settings.proxy_url.trim().is_empty(),
            stop_flag.clone(),
        );

        while !stop_flag.load(Ordering::SeqCst) {
            if ROAM_REQUESTED.swap(false, Ordering::SeqCst) {
                err_msg = Some("Network interface changed; please reconnect Array VPN tunnel.".to_string());
                break;
            }
            let mut burst = 0usize;
            while burst < 48 && !stop_flag.load(Ordering::SeqCst) {
                let n = unsafe {
                    libc::read(tun_fd, tun_buf.as_mut_ptr() as *mut libc::c_void, tun_buf.len())
                };
                if n > 0 {
                    burst += 1;
                    let pkt_len = n as usize;
                    if pkt_len >= 20 && (tun_buf[0] >> 4) == 4 && pkt_len <= 16384 {
                        let wire = array_proto::encode_array_frame(ARRAY_FLAG_DATA, &tun_buf[..pkt_len]);
                        if let Err(e) = tls.write_all(&wire) {
                            err_msg = Some(format!("Array tunnel write error: {e}"));
                            break;
                        }
                        total_tx = total_tx.saturating_add(pkt_len as u64);
                    }
                } else {
                    break;
                }
            }
            if err_msg.is_some() {
                break;
            }

            if last_ka.elapsed() >= Duration::from_secs(20) {
                let ka = array_proto::encode_array_frame(ARRAY_FLAG_KEEPALIVE, &[]);
                if let Err(e) = tls.write_all(&ka).and_then(|_| tls.flush()) {
                    err_msg = Some(format!("Array keepalive error: {e}"));
                    break;
                }
                last_ka = Instant::now();
            }
            if last_inbound.elapsed() >= Duration::from_secs(65) {
                err_msg = Some("Array VPN gateway stopped responding (tunnel timeout).".to_string());
                break;
            }

            match tls.read(&mut arr_hdr[..1]) {
                Ok(0) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some("Array VPN gateway closed tunnel.".to_string());
                    }
                    break;
                }
                Ok(1) => {
                    if let Err(e) = read_exact_interruptible(&mut tls, &mut arr_hdr[1..], &stop_flag) {
                        if !stop_flag.load(Ordering::SeqCst) {
                            err_msg = Some(format!("Array header read error: {e}"));
                        }
                        break;
                    }
                    let Some((flags, plen)) = array_proto::decode_array_header(&arr_hdr) else {
                        err_msg = Some("Array VPN framing desynced.".to_string());
                        break;
                    };
                    last_inbound = Instant::now();
                    if plen > 0
                        && let Err(e) = read_exact_interruptible(&mut tls, &mut pkt_buf[..plen], &stop_flag) {
                            if !stop_flag.load(Ordering::SeqCst) {
                                err_msg = Some(format!("Array payload read error: {e}"));
                            }
                            break;
                        }
                    match flags {
                        ARRAY_FLAG_DATA | ARRAY_FLAG_DATA_ALT if plen > 0 => {
                            if let Some(written) = write_ipv4_to_tun(tun_fd, &pkt_buf[..plen]) {
                                total_rx = total_rx.saturating_add(written as u64);
                            }
                        }
                        ARRAY_FLAG_KEEPALIVE => {}
                        ARRAY_FLAG_DISCONNECT => break,
                        _ => {}
                    }
                }
                Ok(_) => {}
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => {
                    if !stop_flag.load(Ordering::SeqCst) {
                        err_msg = Some(format!("Array tunnel read error: {e}"));
                    }
                    break;
                }
            }

            let elapsed_ms = last_stats.elapsed().as_millis() as u64;
            if elapsed_ms >= 2000 {
                let rx_bps = total_rx.saturating_sub(prev_rx).saturating_mul(1000) / elapsed_ms;
                let tx_bps = total_tx.saturating_sub(prev_tx).saturating_mul(1000) / elapsed_ms;
                prev_rx = total_rx;
                prev_tx = total_tx;
                last_stats = Instant::now();
                let lat = read_atomic_latency(&latency_atomic);
                self.update_live_telemetry(total_rx, total_tx, rx_bps, tx_bps, lat);
            }
        }

        let _ = tls.write_all(&array_proto::encode_array_frame(ARRAY_FLAG_DISCONNECT, &[]));
        self.take_and_close_tun_fd(tun_fd);
        let _ = jni_stop_vpn_service();
        spawn_best_effort_logout_get(
            client,
            format!("{origin}/prx/000/http/localhost/logout"),
            cookie_header,
        );
        self.finish_android_tunnel(&profile.name, err_msg, "Disconnected.");
    }
}

impl VpnBackend for Arc<AndroidVpnBackend> {
    fn backend_kind(&self) -> &'static str {
        "android-vpnservice-gpst"
    }

    fn status(&self) -> VpnStatusSnapshot {
        self.runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .status
            .clone()
    }

    fn connect(
        &self,
        profile: &VpnProfile,
        password: String,
        settings: &AppSettings,
    ) -> Result<(), String> {
        let password = Zeroizing::new(password);
        if password.is_empty() && profile.protocol != VpnProtocol::Gp {
            return Err("A password is required to connect.".to_string());
        }

        let (session_gen, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.active {
                return Err("A VPN connection is already active.".to_string());
            }
            rt.active = true;
            rt.session_gen = rt.session_gen.wrapping_add(1);
            let cur_gen = rt.session_gen;
            rt.stop_flag = Arc::new(AtomicBool::new(false));
            rt.sms_tx = None;
            rt.gw_tx = None;
            rt.saml_tx = None;
            rt.last_auto_totp_at = None;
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
        let prof = profile.clone();
        let sets = settings.clone();
        let pw_owned = (*password).clone();
        std::thread::spawn(move || {
            backend.run_android_gp_session(session_gen, prof, pw_owned, sets);
        });
        Ok(())
    }

    fn submit_sms(&self, code: &str) -> Result<(), String> {
        let trimmed = code.trim();
        if trimmed.is_empty() {
            return Err("SMS / OTP code cannot be empty.".to_string());
        }
        if trimmed.chars().any(char::is_control) {
            return Err("SMS / OTP code contains invalid control characters.".to_string());
        }
        let (tx_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.status.state != VpnState::WaitingForSms {
                return Err("No pending SMS / OTP challenge.".to_string());
            }
            rt.status.state = VpnState::VerifyingSms;
            rt.status.message = "Verifying code...".to_string();
            rt.status.pending_sms_prompt = None;
            (rt.sms_tx.take(), rt.status.clone())
        };
        self.emit_log("INFO", "[GPClient Open] SMS / OTP code submitted.".to_string());
        self.emit_state(snap);
        if let Some(tx) = tx_opt {
            let _ = tx.send(Some(trimmed.to_string()));
        }
        Ok(())
    }

    fn submit_saml(&self, prelogin_cookie: &str, username: Option<&str>) -> Result<(), String> {
        let trimmed = prelogin_cookie.trim();
        if trimmed.is_empty() {
            return Err("SAML session cookie cannot be empty.".to_string());
        }
        if trimmed.chars().any(char::is_control)
            || username.is_some_and(|u| u.chars().any(char::is_control))
        {
            return Err("SAML session payload contains invalid control characters.".to_string());
        }
        let (tx_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.status.state != VpnState::WaitingForSaml {
                return Err("No pending SAML / SSO login challenge.".to_string());
            }
            rt.status.state = VpnState::Connecting;
            rt.status.message = "Verifying SAML session...".to_string();
            rt.status.pending_saml_url = None;
            (rt.saml_tx.take(), rt.status.clone())
        };
        self.emit_state(snap);
        if let Some(tx) = tx_opt {
            let _ = tx.send(Some((username.map(|s| s.to_string()), trimmed.to_string())));
        }
        Ok(())
    }

    fn cancel_saml(&self) {
        let (tx_opt, snap_opt) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(tx) = rt.saml_tx.take() {
                // Signal stop_flag so the woken worker exits cleanly as Disconnected (not Error)
                // and cannot overwrite a newly started session.
                rt.stop_flag.store(true, Ordering::SeqCst);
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
        let (tx_opt, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            if rt.status.state != VpnState::WaitingForGatewaySelection {
                return Ok(());
            }
            rt.status.state = VpnState::Connecting;
            rt.status.message = format!("Connecting to gateway {trimmed}...");
            rt.status.pending_gateways.clear();
            (rt.gw_tx.take(), rt.status.clone())
        };
        self.emit_log("INFO", format!("[GPClient Open] Selected gateway: {trimmed}"));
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
        let (sms_tx, gw_tx, saml_tx, snap) = {
            let mut rt = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
            rt.stop_flag.store(true, Ordering::SeqCst);
            let sms_tx = rt.sms_tx.take();
            let gw_tx = rt.gw_tx.take();
            let saml_tx = rt.saml_tx.take();
            if rt.active {
                rt.status.state = VpnState::Disconnecting;
                rt.status.message = "Disconnecting VPN...".to_string();
            } else {
                rt.status.state = VpnState::Disconnected;
                rt.status.message = "".to_string();
            }
            rt.status.pending_sms_prompt = None;
            rt.status.pending_saml_url = None;
            rt.status.pending_gateways.clear();
            rt.status.latency_ms = None;
            (sms_tx, gw_tx, saml_tx, rt.status.clone())
        };
        if let Some(tx) = sms_tx {
            let _ = tx.send(None);
        }
        if let Some(tx) = gw_tx {
            let _ = tx.send(None);
        }
        if let Some(tx) = saml_tx {
            let _ = tx.send(None);
        }
        self.emit_state(snap);
        Ok(())
    }
}

fn build_android_no_redirect_http_client(
    tls_cfg: rustls::ClientConfig,
    user_agent: &str,
    proxy_url: &str,
) -> Result<reqwest::blocking::Client, String> {
    let mut b = reqwest::blocking::Client::builder()
        .tls_backend_preconfigured(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(20))
        .user_agent(user_agent);
    if let Some(valid) = gp_auth::validate_proxy_url(proxy_url)? {
        let p = reqwest::Proxy::all(&valid)
            .map_err(|e| format!("Invalid proxy configuration: {e}"))?;
        b = b.proxy(p);
    }
    b.build().map_err(|e| e.to_string())
}

/// Parses an RFC 1661 PPP control packet (`[code: u8][id: u8][len: u16 BE][data...]`)
/// enforcing `4 <= len <= payload.len()` so trailing PPP padding is excluded cleanly.
fn parse_ppp_ctrl_fields(payload: &[u8]) -> Option<(u8, u8, &[u8])> {
    if payload.len() < 4 {
        return None;
    }
    let ctrl_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if ctrl_len < 4 || ctrl_len > payload.len() {
        return None;
    }
    Some((payload[0], payload[1], &payload[4..ctrl_len]))
}

fn read_exact_with_deadline<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    stop_flag: &AtomicBool,
    deadline: Instant,
) -> Result<(), std::io::Error> {
    let mut offset = 0;
    while offset < buf.len() {
        if stop_flag.load(Ordering::SeqCst) {
            return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "stopped"));
        }
        if Instant::now() >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "tunnel read timed out",
            ));
        }
        match reader.read(&mut buf[offset..]) {
            Ok(0) => {
                return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof"));
            }
            Ok(n) => {
                offset += n;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::Interrupted =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_exact_interruptible<R: Read>(
    reader: &mut R,
    buf: &mut [u8],
    stop_flag: &AtomicBool,
) -> Result<(), std::io::Error> {
    read_exact_with_deadline(reader, buf, stop_flag, Instant::now() + Duration::from_secs(15))
}

fn extract_bare_host_android(server: &str) -> String {
    crate::models::extract_bare_host_common(server)
}

fn is_routable_probe_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => gp_auth::is_usable_tunnel_ipv4(v4) && !v4.is_link_local(),
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped().or_else(|| v6.to_ipv4()) {
                gp_auth::is_usable_tunnel_ipv4(v4) && !v4.is_link_local()
            } else {
                !v6.is_unspecified()
                    && !v6.is_loopback()
                    && !v6.is_multicast()
                    && (v6.segments()[0] & 0xffc0) != 0xfe80
            }
        }
    }
}

fn pick_fastest_gateway(
    gateways: &[GatewayOption],
    skip_direct_probe: bool,
    stop_flag: &AtomicBool,
) -> GatewayOption {
    if gateways.len() <= 1 {
        return gateways[0].clone();
    }
    let min_prio = gateways.iter().filter_map(|g| g.priority).min();
    let candidates: Vec<&GatewayOption> = match min_prio {
        Some(p) => gateways.iter().filter(|g| g.priority == Some(p)).take(12).collect(),
        None => gateways.iter().take(12).collect(),
    };
    if skip_direct_probe || stop_flag.load(Ordering::SeqCst) {
        return candidates[0].clone();
    }
    let overall_deadline = Instant::now() + Duration::from_secs(4);
    let (tx, rx) = std::sync::mpsc::channel::<(usize, Duration)>();
    let total_spawned = candidates.len();

    // Run bounded parallel DNS+TCP probes so a single unresponsive DNS lookup never stalls connect.
    for (idx, gw) in candidates.iter().enumerate() {
        let Some((host, port)) = crate::models::parse_host_port(&gw.host, 443) else {
            continue;
        };
        let tx_c = tx.clone();
        std::thread::spawn(move || {
            let Ok(addrs) = (host.as_str(), port).to_socket_addrs() else {
                return;
            };
            let mut v4_pick = None;
            let mut v6_pick = None;
            for a in addrs {
                if !is_routable_probe_ip(a.ip()) {
                    continue;
                }
                if a.is_ipv4() && v4_pick.is_none() {
                    v4_pick = Some(a);
                    break;
                } else if a.is_ipv6() && v6_pick.is_none() {
                    v6_pick = Some(a);
                }
            }
            let Some(addr) = v4_pick.or(v6_pick) else {
                return;
            };
            let start = Instant::now();
            if TcpStream::connect_timeout(&addr, Duration::from_millis(1200)).is_ok() {
                let _ = tx_c.send((idx, start.elapsed()));
            }
        });
    }
    drop(tx);

    let mut best_idx = 0usize;
    let mut best_rtt = Duration::from_secs(10);
    let mut received = 0usize;
    while received < total_spawned && !stop_flag.load(Ordering::SeqCst) {
        let rem = overall_deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        match rx.recv_timeout(rem.min(Duration::from_millis(100))) {
            Ok((idx, rtt)) => {
                received += 1;
                if rtt < best_rtt {
                    best_rtt = rtt;
                    best_idx = idx;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    candidates[best_idx].clone()
}

fn normalize_valid_cidr(raw: &str) -> Option<String> {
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
    Some(format!("{network_ip}/{prefix}"))
}

fn resolve_route_entry_android(raw: &str, skip_local_dns: bool) -> Vec<String> {
    if let Some(cidr) = normalize_valid_cidr(raw) {
        return vec![cidr];
    }
    if skip_local_dns {
        return Vec::new();
    }
    let mut trimmed = raw.trim();
    let lower_prefix = trimmed.to_ascii_lowercase();
    if lower_prefix.starts_with("https://") {
        trimmed = &trimmed[8..];
    } else if lower_prefix.starts_with("http://") {
        trimmed = &trimmed[7..];
    }
    if let Some(idx) = trimmed.find(['/', '?', '#']) {
        trimmed = &trimmed[..idx];
    }
    if let Some((h, p)) = trimmed.rsplit_once(':')
        && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok() {
            trimmed = h;
        }
    trimmed = trimmed.trim().trim_end_matches('.');
    if trimmed.is_empty()
        || trimmed.len() > 253
        || !trimmed.contains('.')
        || trimmed.starts_with('.')
        || trimmed.ends_with('.')
        || !trimmed.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Vec::new();
    }
    let mut out = Vec::new();
    if let Ok(addrs) = (trimmed, 443u16).to_socket_addrs() {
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
                let cidr = format!("{ip}/32");
                if !out.contains(&cidr) {
                    out.push(cidr);
                }
            }
        }
    }
    out
}

fn apply_profile_custom_network(
    include_routes: &mut Vec<String>,
    exclude_routes: &mut Vec<String>,
    dns_servers: &mut Vec<String>,
    profile: &VpnProfile,
    allow_lan: bool,
    proxy_active: bool,
) {
    let mut custom_inc: Vec<String> = Vec::new();
    for raw in &profile.custom_include_routes {
        for cidr in resolve_route_entry_android(raw, proxy_active) {
            if !custom_inc.contains(&cidr) {
                custom_inc.push(cidr);
            }
        }
    }
    if !custom_inc.is_empty() {
        *include_routes = custom_inc;
    }

    for raw in &profile.custom_exclude_routes {
        for exc in resolve_route_entry_android(raw, proxy_active) {
            if !exclude_routes.contains(&exc) {
                exclude_routes.push(exc);
            }
        }
    }

    if allow_lan {
        for lan in ["192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16"] {
            let s = lan.to_string();
            if !exclude_routes.contains(&s) {
                exclude_routes.push(s);
            }
        }
    }

    let custom_dns: Vec<String> = profile
        .custom_dns
        .iter()
        .filter_map(|s| {
            s.trim()
                .parse::<Ipv4Addr>()
                .ok()
                .filter(|ip| gp_auth::is_usable_tunnel_ipv4(*ip))
                .map(|ip| ip.to_string())
        })
        .collect();
    if !custom_dns.is_empty() {
        *dns_servers = custom_dns;
    }
}

fn spawn_android_latency_probe(
    host: String,
    proxy_active: bool,
    stop_flag: Arc<AtomicBool>,
) -> Arc<AtomicI32> {
    let latency = Arc::new(AtomicI32::new(-1));
    if proxy_active {
        // Never send direct TCP probes bypassing a configured corporate HTTP/SOCKS5 proxy.
        return latency;
    }
    let lat_clone = Arc::clone(&latency);
    std::thread::spawn(move || {
        let Some((host_only, port)) = crate::models::parse_host_port(&host, 443) else {
            return;
        };
        while !stop_flag.load(Ordering::SeqCst) {
            if let Some(addr) = (host_only.as_str(), port)
                .to_socket_addrs()
                .ok()
                .and_then(|mut it| it.next())
            {
                let start = Instant::now();
                if TcpStream::connect_timeout(&addr, Duration::from_millis(1200)).is_ok() {
                    let ms = start.elapsed().as_millis().clamp(1, i32::MAX as u128) as i32;
                    lat_clone.store(ms, Ordering::Relaxed);
                }
            }
            for _ in 0..24 {
                if stop_flag.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    });
    latency
}

fn read_atomic_latency(lat: &Arc<AtomicI32>) -> Option<u32> {
    let v = lat.load(Ordering::Relaxed);
    if v > 0 {
        Some(v as u32)
    } else {
        None
    }
}

fn clear_jni_exception(env: &mut JNIEnv<'_>) {
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

/// Calls Kotlin `org.gpclientopen.desktop.VpnBridge.establishTunnel(...)` via JNI using
/// the Android `JavaVM` + `Context` registered by Tauri (`ndk_context`).
#[allow(clippy::too_many_arguments)]
fn jni_establish_vpn_tunnel(
    ip_address: &str,
    mtu: u32,
    dns_servers: &[String],
    include_routes: &[String],
    exclude_routes: &[String],
    server_name: &str,
    split_mode: &str,
    split_apps: &[String],
    kill_switch: bool,
) -> Result<i32, String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("Failed to acquire Android JVM: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("Failed to attach JNI thread: {e}"))?;

    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let res = env
        .with_local_frame(24, |env| -> jni::errors::Result<Result<i32, String>> {
            let inner = (|| -> Result<i32, String> {
                let bridge_class = jni_load_bridge_class(
                    env,
                    &context_obj,
                    "org.gpclientopen.desktop.VpnBridge",
                )
                .ok_or_else(|| "Failed to load VpnBridge class.".to_string())?;

                let j_ip = env.new_string(ip_address).map_err(|e| e.to_string())?;
                let j_dns = env
                    .new_string(dns_servers.join(","))
                    .map_err(|e| e.to_string())?;
                let j_inc = env
                    .new_string(include_routes.join(","))
                    .map_err(|e| e.to_string())?;
                let j_exc = env
                    .new_string(exclude_routes.join(","))
                    .map_err(|e| e.to_string())?;
                let j_srv = env.new_string(server_name).map_err(|e| e.to_string())?;
                let j_split_mode = env.new_string(split_mode).map_err(|e| e.to_string())?;
                let j_split_apps = env
                    .new_string(split_apps.join(","))
                    .map_err(|e| e.to_string())?;

                env.call_static_method(
                    bridge_class,
                    "establishTunnel",
                    "(Landroid/content/Context;Ljava/lang/String;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z)I",
                    &[
                        JValue::Object(&context_obj),
                        JValue::Object(&j_ip),
                        JValue::Int(mtu as i32),
                        JValue::Object(&j_dns),
                        JValue::Object(&j_inc),
                        JValue::Object(&j_exc),
                        JValue::Object(&j_srv),
                        JValue::Object(&j_split_mode),
                        JValue::Object(&j_split_apps),
                        JValue::Bool(if kill_switch { 1 } else { 0 }),
                    ],
                )
                .map_err(|e| format!("VpnBridge.establishTunnel call failed: {e}"))?
                .i()
                .map_err(|e| e.to_string())
            })();
            Ok(inner)
        })
        .unwrap_or_else(|e| Err(format!("JNI local frame failed: {e}")));
    if res.is_err() {
        clear_jni_exception(&mut env);
    }
    let _ = &context_obj;
    res
}

pub fn jni_get_system_language() -> String {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return "en".to_string();
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return "en".to_string();
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let lang = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<String>> {
            Ok((|| -> Option<String> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let out_obj = env
                    .call_static_method(cls, "getSystemLanguage", "()Ljava/lang/String;", &[])
                    .ok()?
                    .l()
                    .ok()?;
                let j_str = JString::from(out_obj);
                env.get_string(&j_str).ok().map(|s| s.to_string_lossy().into_owned())
            })())
        })
        .ok()
        .flatten()
        .unwrap_or_else(|| "en".to_string());
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    lang
}

pub fn jni_get_active_dns_servers() -> Vec<String> {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return Vec::new();
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return Vec::new();
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let csv = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<String>> {
            Ok((|| -> Option<String> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let out_obj = env
                    .call_static_method(
                        cls,
                        "getActiveDnsServers",
                        "(Landroid/content/Context;)Ljava/lang/String;",
                        &[JValue::Object(&context_obj)],
                    )
                    .ok()?
                    .l()
                    .ok()?;
                let j_str = JString::from(out_obj);
                env.get_string(&j_str).ok().map(|s| s.to_string_lossy().into_owned())
            })())
        })
        .ok()
        .flatten()
        .unwrap_or_default();
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    csv.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn jni_open_system_vpn_settings() -> Result<(), String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("Failed to acquire Android JVM: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("Failed to attach JNI thread: {e}"))?;
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
        if let Some(cls) =
            jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")
        {
            let _ = env.call_static_method(
                cls,
                "openSystemVpnSettings",
                "(Landroid/content/Context;)V",
                &[JValue::Object(&context_obj)],
            );
        }
        Ok(())
    });
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    Ok(())
}

fn jni_stop_vpn_service() -> Result<(), String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("Failed to acquire Android JVM: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("Failed to attach JNI thread: {e}"))?;

    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let res = env
        .with_local_frame(16, |env| -> jni::errors::Result<Result<(), String>> {
            let inner = (|| -> Result<(), String> {
                let bridge_class = jni_load_bridge_class(
                    env,
                    &context_obj,
                    "org.gpclientopen.desktop.VpnBridge",
                )
                .ok_or_else(|| "Failed to load VpnBridge class.".to_string())?;
                let _ = env.call_static_method(
                    bridge_class,
                    "stopTunnel",
                    "(Landroid/content/Context;)V",
                    &[JValue::Object(&context_obj)],
                );
                Ok(())
            })();
            Ok(inner)
        })
        .unwrap_or_else(|e| Err(format!("JNI local frame failed: {e}")));
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    res
}

static SMS_OTP_APP_HANDLE: LazyLock<Mutex<Option<tauri::AppHandle>>> =
    LazyLock::new(|| Mutex::new(None));
static SMS_CONSENT_ACTIVE: AtomicBool = AtomicBool::new(false);
static ROAM_REQUESTED: AtomicBool = AtomicBool::new(false);
static NETWORK_ONLINE: AtomicBool = AtomicBool::new(true);
static PENDING_QUICK_CONNECT: AtomicBool = AtomicBool::new(false);

pub fn take_pending_quick_connect() -> bool {
    PENDING_QUICK_CONNECT.swap(false, Ordering::SeqCst)
}

enum GpstExitReason {
    Stopped,
    RoamReconnect,
    EspFallbackToTls,
}

fn jni_load_bridge_class<'a>(
    env: &mut JNIEnv<'a>,
    context_obj: &JObject<'a>,
    class_fqn: &str,
) -> Option<JClass<'a>> {
    let class_loader = env
        .call_method(context_obj, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])
        .ok()?
        .l()
        .ok()?;
    let j_name = env.new_string(class_fqn).ok()?;
    let cls_obj = env
        .call_method(
            class_loader,
            "loadClass",
            "(Ljava/lang/String;)Ljava/lang/Class;",
            &[JValue::Object(&j_name)],
        )
        .ok()?
        .l()
        .ok()?;
    Some(cls_obj.into())
}

pub fn jni_encrypt_vault(plaintext: &str) -> Option<String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.ok()?;
    let mut env = vm.attach_current_thread().ok()?;
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let res = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<String>> {
            Ok((|| -> Option<String> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.SecurityBridge")?;
                let j_in = env.new_string(plaintext).ok()?;
                let out_obj = env
                    .call_static_method(
                        cls,
                        "encryptVault",
                        "(Ljava/lang/String;)Ljava/lang/String;",
                        &[JValue::Object(&j_in)],
                    )
                    .ok()?
                    .l()
                    .ok()?;
                let j_str = JString::from(out_obj);
                env.get_string(&j_str).ok().map(|s| s.to_string_lossy().into_owned())
            })())
        })
        .ok()
        .flatten();
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    res
}

pub fn jni_decrypt_vault(stored: &str) -> Option<String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.ok()?;
    let mut env = vm.attach_current_thread().ok()?;
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let res = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<String>> {
            Ok((|| -> Option<String> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.SecurityBridge")?;
                let j_in = env.new_string(stored).ok()?;
                let out_obj = env
                    .call_static_method(
                        cls,
                        "decryptVault",
                        "(Ljava/lang/String;)Ljava/lang/String;",
                        &[JValue::Object(&j_in)],
                    )
                    .ok()?
                    .l()
                    .ok()?;
                let j_str = JString::from(out_obj);
                env.get_string(&j_str).ok().map(|s| s.to_string_lossy().into_owned())
            })())
        })
        .ok()
        .flatten();
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    res
}

pub fn jni_is_biometric_available() -> bool {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return false;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let res = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<bool>> {
            Ok((|| -> Option<bool> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.SecurityBridge")?;
                env.call_static_method(
                    cls,
                    "isBiometricAvailable",
                    "(Landroid/content/Context;)Z",
                    &[JValue::Object(&context_obj)],
                )
                .ok()?
                .z()
                .ok()
            })())
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    res
}

pub fn jni_authenticate_biometric(title: &str, subtitle: &str) -> bool {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return false;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let res = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<bool>> {
            Ok((|| -> Option<bool> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.SecurityBridge")?;
                let j_title = env.new_string(title).ok()?;
                let j_sub = env.new_string(subtitle).ok()?;
                env.call_static_method(
                    cls,
                    "authenticateBiometric",
                    "(Ljava/lang/String;Ljava/lang/String;)Z",
                    &[JValue::Object(&j_title), JValue::Object(&j_sub)],
                )
                .ok()?
                .z()
                .ok()
            })())
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    res
}

pub fn jni_list_installed_apps() -> Vec<InstalledAppInfo> {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return Vec::new();
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return Vec::new();
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let raw = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<String>> {
            Ok((|| -> Option<String> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let out_obj = env
                    .call_static_method(
                        cls,
                        "listInstalledApps",
                        "(Landroid/content/Context;)Ljava/lang/String;",
                        &[JValue::Object(&context_obj)],
                    )
                    .ok()?
                    .l()
                    .ok()?;
                let j_str = JString::from(out_obj);
                env.get_string(&j_str).ok().map(|s| s.to_string_lossy().into_owned())
            })())
        })
        .ok()
        .flatten()
        .unwrap_or_default();
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn jni_get_current_wifi_ssid() -> Option<String> {
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.ok()?;
    let mut env = vm.attach_current_thread().ok()?;
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let res = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<String>> {
            Ok((|| -> Option<String> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let out_obj = env
                    .call_static_method(
                        cls,
                        "getCurrentWifiSsid",
                        "(Landroid/content/Context;)Ljava/lang/String;",
                        &[JValue::Object(&context_obj)],
                    )
                    .ok()?
                    .l()
                    .ok()?;
                let j_str = JString::from(out_obj);
                env.get_string(&j_str)
                    .ok()
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.trim().is_empty())
            })())
        })
        .ok()
        .flatten();
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    res
}

pub fn register_sms_app_handle(handle: tauri::AppHandle) {
    *SMS_OTP_APP_HANDLE.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
}

static LAST_TILE_STATE: LazyLock<Mutex<Option<(i32, String)>>> =
    LazyLock::new(|| Mutex::new(None));

/// Updates Android Quick Settings Tile state via `VpnBridge.updateTileState(Context, Int, String)`.
/// Deduplicates unchanged `(state_code, subtitle)` pairs to avoid redundant JNI/TileService wakeups every 2s.
pub fn jni_update_tile_state(state_code: i32, subtitle: &str) {
    {
        let mut last = LAST_TILE_STATE.lock().unwrap_or_else(|e| e.into_inner());
        if last
            .as_ref()
            .is_some_and(|(c, s)| *c == state_code && s == subtitle)
        {
            return;
        }
        *last = Some((state_code, subtitle.to_string()));
    }
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
        if let Some(bridge_class) =
            jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")
            && let Ok(j_sub) = env.new_string(subtitle)
        {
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
        Ok(())
    });
    clear_jni_exception(&mut env);
    let _ = &context_obj;
}

/// Returns whether Android in-app APK self-update is permitted for this build/install source.
pub fn jni_is_self_update_supported() -> bool {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return false;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let supported = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<bool>> {
            Ok((|| -> Option<bool> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                env.call_static_method(
                    cls,
                    "isSelfUpdateSupported",
                    "(Landroid/content/Context;)Z",
                    &[JValue::Object(&context_obj)],
                )
                .ok()?
                .z()
                .ok()
            })())
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    supported
}

/// Verifies (packageName, versionCode, signing certificate digest) and launches the Android
/// PackageInstaller for a downloaded APK staged under `<cacheDir>/apk_updates/`.
pub fn jni_install_downloaded_apk(apk_path: &std::path::Path) -> Result<String, String> {
    let path_str = apk_path.to_string_lossy().to_string();
    let ctx = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }
        .map_err(|e| format!("Failed to acquire Android JVM: {e}"))?;
    let mut env = vm
        .attach_current_thread()
        .map_err(|e| format!("Failed to attach JNI thread: {e}"))?;
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let raw = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<String>> {
            Ok((|| -> Option<String> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let j_path = env.new_string(&path_str).ok()?;
                let out_obj = env
                    .call_static_method(
                        cls,
                        "installDownloadedApk",
                        "(Landroid/content/Context;Ljava/lang/String;)Ljava/lang/String;",
                        &[JValue::Object(&context_obj), JValue::Object(&j_path)],
                    )
                    .ok()?
                    .l()
                    .ok()?;
                let j_str = JString::from(out_obj);
                env.get_string(&j_str).ok().map(|s| s.to_string_lossy().into_owned())
            })())
        })
        .ok()
        .flatten();
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    match raw.as_deref() {
        Some("launched") => Ok("launched".to_string()),
        Some("permission_required") => Ok("permission_required".to_string()),
        Some(other) => Err(other
            .strip_prefix("error:")
            .unwrap_or(other)
            .trim()
            .to_string()),
        None => Err("Failed to invoke Android APK installer bridge.".to_string()),
    }
}

/// Opens the native Android Share Sheet for an exported file staged under `<cacheDir>/exports/`.
pub fn jni_share_exported_file(file_path: &std::path::Path, mime_type: &str) -> bool {
    let path_str = file_path.to_string_lossy().to_string();
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return false;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let ok = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<bool>> {
            Ok((|| -> Option<bool> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let j_path = env.new_string(&path_str).ok()?;
                let j_mime = env.new_string(mime_type).ok()?;
                env.call_static_method(
                    cls,
                    "shareExportedFile",
                    "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z",
                    &[
                        JValue::Object(&context_obj),
                        JValue::Object(&j_path),
                        JValue::Object(&j_mime),
                    ],
                )
                .ok()?
                .z()
                .ok()
            })())
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    ok
}

/// Copies a secret string to the Android clipboard marked `EXTRA_IS_SENSITIVE = true` (API 33+)
/// and schedules automatic native clearing after `ttl_seconds`.
pub fn jni_copy_secret_to_clipboard(secret: &str, ttl_seconds: u32) -> bool {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return false;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let ok = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<bool>> {
            Ok((|| -> Option<bool> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let j_secret = env.new_string(secret).ok()?;
                env.call_static_method(
                    cls,
                    "copySecretToClipboard",
                    "(Landroid/content/Context;Ljava/lang/String;I)Z",
                    &[
                        JValue::Object(&context_obj),
                        JValue::Object(&j_secret),
                        JValue::Int(ttl_seconds as i32),
                    ],
                )
                .ok()?
                .z()
                .ok()
            })())
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    ok
}

/// Immediately clears the Android clipboard if it still holds the last copied sensitive secret.
pub fn jni_clear_secret_clipboard() {
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
        if let Some(cls) =
            jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")
        {
            let _ = env.call_static_method(
                cls,
                "clearSecretClipboard",
                "(Landroid/content/Context;)V",
                &[JValue::Object(&context_obj)],
            );
        }
        Ok(())
    });
    clear_jni_exception(&mut env);
    let _ = &context_obj;
}

/// Launches the embedded FLAG_SECURE Android SAML WebView Activity (`SamlAuthActivity`).
pub fn jni_launch_saml_auth(login_url: &str, expected_host: &str, proxy_url: &str) -> bool {
    if !login_url.trim().to_ascii_lowercase().starts_with("https://") {
        return false;
    }
    let ctx = ndk_context::android_context();
    let Ok(vm) = (unsafe { JavaVM::from_raw(ctx.vm().cast()) }) else {
        return false;
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    let context_obj = unsafe { JObject::from_raw(ctx.context().cast()) };
    let launched = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<bool>> {
            Ok((|| -> Option<bool> {
                let cls = jni_load_bridge_class(env, &context_obj, "org.gpclientopen.desktop.VpnBridge")?;
                let j_url = env.new_string(login_url.trim()).ok()?;
                let j_host = env.new_string(expected_host.trim()).ok()?;
                let j_proxy = env.new_string(proxy_url.trim()).ok()?;
                env.call_static_method(
                    cls,
                    "launchSamlAuth",
                    "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z",
                    &[
                        JValue::Object(&context_obj),
                        JValue::Object(&j_url),
                        JValue::Object(&j_host),
                        JValue::Object(&j_proxy),
                    ],
                )
                .ok()?
                .z()
                .ok()
            })())
        })
        .ok()
        .flatten()
        .unwrap_or(false);
    clear_jni_exception(&mut env);
    let _ = &context_obj;
    launched
}

/// JNI callback invoked by `SamlAuthActivity` when `globalprotectcallback:` or `<prelogin-cookie>` is captured.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeOnSamlCallback(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    payload: JString<'_>,
    username: JString<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let raw = Zeroizing::new(
            env.get_string(&payload)
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        clear_jni_exception(&mut env);
        let user_raw = env
            .get_string(&username)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        clear_jni_exception(&mut env);

        let cancel_on_failure = |log_msg: Option<&str>| {
            let handle_opt = SMS_OTP_APP_HANDLE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(app_handle) = handle_opt
                && let Some(st) = app_handle.try_state::<crate::commands::AppState>()
            {
                if let Some(msg) = log_msg {
                    st.backend.emit_external_log("ERROR", msg.to_string());
                }
                st.backend.cancel_saml();
            }
        };

        let trimmed = raw.trim();
        if trimmed.is_empty() {
            cancel_on_failure(Some(
                "[GPClient Open] Received empty SAML callback payload; cancelling SSO challenge.",
            ));
            return;
        }

        let (cookie, parsed_user) =
            if trimmed
                .get(..22)
                .is_some_and(|p| p.eq_ignore_ascii_case("globalprotectcallback:"))
            {
                if let Some((u, c)) = gp_auth::parse_saml_callback_url(trimmed) {
                    (Zeroizing::new(c), u)
                } else {
                    cancel_on_failure(Some(
                        "[GPClient Open] SAML callback URI could not be parsed; cancelling SSO challenge.",
                    ));
                    return;
                }
            } else {
                let u = if user_raw.trim().is_empty() {
                    None
                } else {
                    Some(user_raw.trim().to_string())
                };
                (Zeroizing::new(trimmed.to_string()), u)
            };

        let handle_opt = SMS_OTP_APP_HANDLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(app_handle) = handle_opt
            && let Some(st) = app_handle.try_state::<crate::commands::AppState>()
        {
            st.backend.emit_external_log(
                "INFO",
                "[GPClient Open] Captured SAML SSO session token from embedded Android WebView."
                    .to_string(),
            );
            if st.backend.submit_saml(&cookie, parsed_user.as_deref()).is_err() {
                st.backend.cancel_saml();
            }
        }
    }));
}

/// JNI callback invoked by `SamlAuthActivity.onDestroy()` when the user cancels SSO without completing it.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeOnSamlCancelled(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let handle_opt = SMS_OTP_APP_HANDLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(app_handle) = handle_opt
            && let Some(st) = app_handle.try_state::<crate::commands::AppState>()
        {
            st.backend.cancel_saml();
        }
    }));
}

/// Called from Android Notification "Disconnect" button, Quick Settings Tile, or VpnService.onRevoke().
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeRequestDisconnect(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let handle_opt = SMS_OTP_APP_HANDLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(app_handle) = handle_opt
            && let Some(st) = app_handle.try_state::<crate::commands::AppState>()
        {
            let _ = st.backend.disconnect();
        }
    }));
}

/// Called when the user taps the Android Quick Settings Tile while disconnected.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeRequestQuickConnect(
    _env: JNIEnv<'_>,
    _class: JClass<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        PENDING_QUICK_CONNECT.store(true, Ordering::SeqCst);
        let handle_opt = SMS_OTP_APP_HANDLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(app_handle) = handle_opt {
            let _ = app_handle.emit("vpn://quick-connect", true);
        }
    }));
}

/// Called by `VpnBridge` when a deferred Android APK installation resumes after returning from
/// Android "Install unknown apps" permission settings (clears `permission_required` or reports errors).
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeOnUpdateProgress(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    stage: JString<'_>,
    error_message: JString<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let stage_str = env
            .get_string(&stage)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        clear_jni_exception(&mut env);
        let err_str = env
            .get_string(&error_message)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        clear_jni_exception(&mut env);

        let handle_opt = SMS_OTP_APP_HANDLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(app_handle) = handle_opt {
            if !stage_str.trim().is_empty() {
                let _ = app_handle.emit(
                    "vpn://update-progress",
                    crate::models::UpdateProgressEvent {
                        downloaded_bytes: 0,
                        total_bytes: 0,
                        percent: 100,
                        stage: stage_str.trim().to_string(),
                    },
                );
            }
            if !err_str.trim().is_empty() {
                if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
                    st.backend
                        .emit_external_log("ERROR", format!("[GPClient Open] {err_str}"));
                }
                let _ = app_handle.emit("vpn://update-error", err_str.trim().to_string());
            }
        }
    }));
}

/// Called by Android ConnectivityManager.NetworkCallback on Wi-Fi <-> Cellular transitions.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_VpnBridge_nativeOnNetworkChanged(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    is_available: jni::sys::jboolean,
    transport: JString<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let online = is_available != 0;
        NETWORK_ONLINE.store(online, Ordering::SeqCst);
        let transport_name = env
            .get_string(&transport)
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "Network".to_string());

        let handle_opt = SMS_OTP_APP_HANDLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if online {
            ROAM_REQUESTED.store(true, Ordering::SeqCst);
            if let Some(app_handle) = handle_opt
                && let Some(st) = app_handle.try_state::<crate::commands::AppState>()
            {
                st.backend.emit_external_log(
                    "INFO",
                    format!(
                        "[GPClient Open] Physical network changed ({transport_name}); recovering tunnel..."
                    ),
                );
            }
        } else if let Some(app_handle) = handle_opt
            && let Some(st) = app_handle.try_state::<crate::commands::AppState>()
        {
            st.backend.emit_external_log(
                "WARN",
                "[GPClient Open] Network lost; waiting for connectivity...".to_string(),
            );
        }
    }));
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
    let started = env
        .with_local_frame(16, |env| -> jni::errors::Result<Option<bool>> {
            Ok((|| -> Option<bool> {
                let bridge_class = jni_load_bridge_class(
                    env,
                    &context_obj,
                    "org.gpclientopen.desktop.SmsConsentBridge",
                )?;
                env.call_static_method(
                    bridge_class,
                    "startListening",
                    "(Landroid/content/Context;)Z",
                    &[JValue::Object(&context_obj)],
                )
                .ok()?
                .z()
                .ok()
            })())
        })
        .ok()
        .flatten()
        .unwrap_or(false);

    clear_jni_exception(&mut env);
    let _ = &context_obj;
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
    let _ = env.with_local_frame(16, |env| -> jni::errors::Result<()> {
        if let Some(bridge_class) = jni_load_bridge_class(
            env,
            &context_obj,
            "org.gpclientopen.desktop.SmsConsentBridge",
        ) {
            let _ = env.call_static_method(
                bridge_class,
                "stopListening",
                "(Landroid/content/Context;)V",
                &[JValue::Object(&context_obj)],
            );
        }
        Ok(())
    });
    clear_jni_exception(&mut env);
    let _ = &context_obj;
}

/// JNI callback invoked by Kotlin `SmsConsentBridge.nativeOnSmsMessageReceived(String)`
/// after the user approves the native Android SMS User Consent bottom sheet.
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_gpclientopen_desktop_SmsConsentBridge_nativeOnSmsMessageReceived(
    mut env: JNIEnv<'_>,
    _class: JClass<'_>,
    message: JString<'_>,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        SMS_CONSENT_ACTIVE.store(false, Ordering::SeqCst);
        let Ok(sms_text) = env
            .get_string(&message)
            .map(|s| Zeroizing::new(s.to_string_lossy().into_owned()))
        else {
            return;
        };

        let handle_opt = SMS_OTP_APP_HANDLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(app_handle) = handle_opt else {
            return;
        };

        match gp_auth::extract_otp_from_sms(&sms_text).map(Zeroizing::new) {
            Some(code) => {
                if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
                    st.backend.emit_external_log(
                        "INFO",
                        "[GPClient Open] SMS OTP captured and pre-filled.".to_string(),
                    );
                }
                let _ = app_handle.emit("vpn://sms-otp", code.as_str());
            }
            None => {
                if let Some(st) = app_handle.try_state::<crate::commands::AppState>() {
                    st.backend.emit_external_log(
                        "WARN",
                        "[GPClient Open] Could not parse OTP code from approved SMS; please enter it manually."
                            .to_string(),
                    );
                }
            }
        }
    }));
}
