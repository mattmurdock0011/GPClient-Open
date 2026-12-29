use std::path::Path;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::process::Command;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use tauri::{AppHandle, State};

use crate::backend::{gp_auth, PlatformBackend, VpnBackend};
use crate::diagnostics;
use crate::models::{
    AppSettings, EnvironmentInfo, GatewayLatencyResult, GatewayOption, HipPreviewReport,
    InstalledAppInfo, LogEntry, NetworkDiagnosticsResult, PersistedStore, SaveProfileInput,
    ServerCertInspection, TotpCodeSnapshot, UpdateCheckResult, UpdateProgressEvent, VpnProfile,
    VpnStatusSnapshot,
};
use crate::storage::StorageManager;
use tauri::Emitter;

pub struct AppState {
    pub storage: Arc<StorageManager>,
    pub store: Mutex<PersistedStore>,
    pub backend: Arc<PlatformBackend>,
    pub latest_diagnostics: Mutex<Option<NetworkDiagnosticsResult>>,
}

#[tauri::command]
pub fn get_initial_state(state: State<'_, AppState>) -> Result<(PersistedStore, VpnStatusSnapshot, EnvironmentInfo), String> {
    let env_info = sync_and_build_env_info(None, &state);
    let store = state.store.lock().unwrap().clone();
    let status = state.backend.status();
    Ok((store, status, env_info))
}

#[tauri::command]
pub fn save_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    input: SaveProfileInput,
) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.save_profile(&mut store, input)?;
    let cloned = store.clone();
    drop(store);
    #[cfg(desktop)]
    crate::refresh_desktop_tray(&app);
    #[cfg(not(desktop))]
    let _ = app;
    Ok(cloned)
}

#[tauri::command]
pub fn delete_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.delete_profile(&mut store, &profile_id)?;
    let cloned = store.clone();
    drop(store);
    #[cfg(desktop)]
    crate::refresh_desktop_tray(&app);
    #[cfg(not(desktop))]
    let _ = app;
    Ok(cloned)
}

#[tauri::command]
pub fn set_active_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    if store.profiles.iter().any(|p| p.id == profile_id) {
        store.active_profile_id = Some(profile_id);
        state.storage.save_store(&store)?;
    }
    let cloned = store.clone();
    drop(store);
    #[cfg(desktop)]
    crate::refresh_desktop_tray(&app);
    #[cfg(not(desktop))]
    let _ = app;
    Ok(cloned)
}

#[tauri::command]
pub fn toggle_profile_pin(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.toggle_profile_pin(&mut store, &profile_id)?;
    let cloned = store.clone();
    drop(store);
    #[cfg(desktop)]
    crate::refresh_desktop_tray(&app);
    #[cfg(not(desktop))]
    let _ = app;
    Ok(cloned)
}

#[tauri::command]
pub fn duplicate_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    suffix: Option<String>,
) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state
        .storage
        .duplicate_profile(&mut store, &profile_id, suffix.as_deref().unwrap_or("Copy"))?;
    let cloned = store.clone();
    drop(store);
    #[cfg(desktop)]
    crate::refresh_desktop_tray(&app);
    #[cfg(not(desktop))]
    let _ = app;
    Ok(cloned)
}

#[tauri::command]
pub async fn inspect_server_certificate(
    state: State<'_, AppState>,
    server: String,
) -> Result<ServerCertInspection, String> {
    let proxy_url = {
        let store = state.store.lock().unwrap();
        let p = store.settings.proxy_url.trim().to_string();
        if p.is_empty() { None } else { Some(p) }
    };
    tauri::async_runtime::spawn_blocking(move || {
        gp_auth::inspect_server_certificate(&server, proxy_url.as_deref())
    })
    .await
    .map_err(|e| format!("Certificate inspection task failed: {e}"))?
}

#[tauri::command]
pub fn clear_profile_cert_password(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    let _ = state.storage.delete_client_cert_password(&profile_id);
    if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile_id) {
        p.has_client_cert_password = false;
    }
    state.storage.save_store(&store)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn get_profile_totp_code(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<TotpCodeSnapshot, String> {
    let secret = state
        .storage
        .get_totp_secret(&profile_id)
        .ok_or_else(|| "No TOTP secret configured for this profile.".to_string())?;
    let (code, seconds_remaining) = crate::totp::generate_totp_with_remaining(&secret)?;
    Ok(TotpCodeSnapshot {
        code,
        seconds_remaining,
    })
}

#[tauri::command]
pub async fn probe_gateways_latency(
    gateways: Vec<GatewayOption>,
) -> Result<Vec<GatewayLatencyResult>, String> {
    tauri::async_runtime::spawn_blocking(move || {
        use std::net::{TcpStream, ToSocketAddrs};
        use std::time::{Duration, Instant};

        let handles: Vec<_> = gateways
            .into_iter()
            .take(16)
            .map(|gw| {
                std::thread::spawn(move || {
                    let bare = gw
                        .host
                        .trim()
                        .trim_start_matches("https://")
                        .trim_start_matches("http://")
                        .trim_end_matches('/');
                    let (host_only, port) = match bare.rsplit_once(':') {
                        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(443)),
                        None => (bare.to_string(), 443),
                    };
                    let latency_ms = (host_only.as_str(), port)
                        .to_socket_addrs()
                        .ok()
                        .and_then(|mut it| it.next())
                        .and_then(|addr| {
                            let start = Instant::now();
                            TcpStream::connect_timeout(&addr, Duration::from_millis(1200))
                                .ok()
                                .map(|_| start.elapsed().as_millis().max(1) as u32)
                        });
                    GatewayLatencyResult {
                        name: gw.name,
                        host: gw.host,
                        latency_ms,
                    }
                })
            })
            .collect();

        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect::<Vec<_>>()
    })
    .await
    .map_err(|e| format!("Gateway latency probe failed: {e}"))
}

#[tauri::command]
pub fn clear_profile_password(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.delete_password(&profile_id)?;
    if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile_id) {
        p.has_saved_password = false;
    }
    state.storage.save_store(&store)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn clear_profile_totp(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.delete_totp_secret(&profile_id)?;
    if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile_id) {
        p.has_totp_secret = false;
    }
    state.storage.save_store(&store)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn clear_profile_gateway_cache(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state
        .storage
        .update_profile_cached_gateways(&mut store, &profile_id, Vec::new(), None)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn update_settings(
    app: AppHandle,
    state: State<'_, AppState>,
    settings: AppSettings,
) -> Result<AppSettings, String> {
    let mut store = state.store.lock().unwrap();
    store.settings = settings;
    if let Some(policy) = crate::managed_policy::load_managed_policy(state.storage.config_dir()) {
        crate::managed_policy::apply_managed_policy(&mut store, &policy);
    }
    let effective = store.settings.clone();
    state.storage.save_store(&store)?;
    drop(store);
    #[cfg(desktop)]
    {
        let _ = crate::desktop_os::sync_autostart(&effective.at_login);
        crate::desktop_os::sync_global_shortcut(
            &app,
            effective.global_shortcut_enabled,
            &effective.global_shortcut,
        );
        crate::refresh_desktop_tray(&app);
    }
    #[cfg(not(desktop))]
    let _ = app;
    Ok(effective)
}

#[tauri::command]
pub fn reset_settings(app: AppHandle, state: State<'_, AppState>) -> Result<AppSettings, String> {
    let fresh = {
        let mut store = state.store.lock().unwrap();
        state.storage.reset_settings_preserving_data(&mut store)?
    };
    #[cfg(desktop)]
    {
        let _ = crate::desktop_os::sync_autostart(&fresh.at_login);
        crate::desktop_os::sync_global_shortcut(
            &app,
            fresh.global_shortcut_enabled,
            &fresh.global_shortcut,
        );
        crate::refresh_desktop_tray(&app);
    }
    #[cfg(not(desktop))]
    let _ = app;
    Ok(fresh)
}

#[tauri::command]
pub fn connect_vpn(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    one_time_password: Option<String>,
) -> Result<(), String> {
    let (profile, settings) = {
        let mut store = state.store.lock().unwrap();
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let cur_path = store.settings.openconnect_path.clone();
            if crate::models::probe_openconnect_binary(&cur_path).is_none() {
                if let Some((resolved, _)) =
                    crate::models::discover_and_probe_openconnect(Some(&cur_path))
                {
                    if resolved != store.settings.openconnect_path {
                        store.settings.openconnect_path = resolved;
                    }
                }
            }
        }
        store.active_profile_id = Some(profile_id.clone());
        let p = store
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| "Selected VPN profile was not found.".to_string())?;
        p.last_connected_at = Some(Utc::now().to_rfc3339());
        let p_clone: VpnProfile = p.clone();
        let s_clone = store.settings.clone();
        let _ = state.storage.save_store(&store);
        let _ = app.emit("vpn://store", store.clone());
        (p_clone, s_clone)
    };

    let password = match one_time_password {
        Some(pw) if !pw.is_empty() => {
            if settings.remember_passwords {
                let _ = state.storage.set_password(&profile.id, &pw);
                let mut store = state.store.lock().unwrap();
                if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile.id) {
                    p.has_saved_password = true;
                }
                let _ = state.storage.save_store(&store);
            }
            pw
        }
        _ => state
            .storage
            .get_password(&profile.id)
            .ok_or_else(|| "No saved password for this profile. Please enter your password.".to_string())?,
    };

    state.backend.connect(&profile, password, &settings)
}

#[tauri::command]
pub fn disconnect_vpn(state: State<'_, AppState>) -> Result<(), String> {
    let backend = Arc::clone(&state.backend);
    std::thread::spawn(move || {
        let _ = backend.disconnect();
    });
    Ok(())
}

#[tauri::command]
pub fn submit_sms_code(state: State<'_, AppState>, code: String) -> Result<(), String> {
    state.backend.submit_sms(&code)
}

#[tauri::command]
pub fn submit_saml_cookie(
    state: State<'_, AppState>,
    prelogin_cookie: String,
    username: Option<String>,
) -> Result<(), String> {
    state
        .backend
        .submit_saml(&prelogin_cookie, username.as_deref())
}

#[tauri::command]
pub fn select_gateway(state: State<'_, AppState>, gateway_name: String) -> Result<(), String> {
    state.backend.select_gateway(&gateway_name)
}

#[tauri::command]
pub fn respond_cert_approval(
    state: State<'_, AppState>,
    accept: bool,
    save_pin: bool,
    pin: Option<String>,
) -> Result<(), String> {
    if accept && save_pin {
        if let Some(pin_val) = pin.filter(|s| !s.trim().is_empty()) {
            let mut store = state.store.lock().unwrap();
            if let Some(active_id) = store.active_profile_id.clone() {
                if let Some(p) = store.profiles.iter_mut().find(|p| p.id == active_id) {
                    p.server_cert_pin = pin_val;
                    let _ = state.storage.save_store(&store);
                }
            }
        }
    }
    state.backend.respond_cert(accept)
}

#[tauri::command]
pub fn get_logs(state: State<'_, AppState>) -> Vec<LogEntry> {
    state.backend.get_logs()
}

#[tauri::command]
pub fn clear_logs(state: State<'_, AppState>) {
    state.backend.clear_logs();
}

#[tauri::command]
pub fn preview_hip_report(state: State<'_, AppState>) -> HipPreviewReport {
    let settings = state.store.lock().unwrap().settings.clone();
    let identity = gp_auth::GpClientIdentity::from_settings(&settings);
    let (_, generated_at, xml_preview) =
        gp_auth::build_hip_report_xml(&identity, "user", "", "10.0.0.1", None);
    HipPreviewReport {
        generated_at,
        os_name: std::env::consts::OS.to_string(),
        host_name: identity.computer,
        architecture: std::env::consts::ARCH.to_string(),
        xml_preview,
    }
}

#[tauri::command]
pub fn refresh_environment(app: AppHandle, state: State<'_, AppState>) -> EnvironmentInfo {
    sync_and_build_env_info(Some(&app), &state)
}

#[tauri::command]
pub async fn check_for_updates() -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    tauri::async_runtime::spawn_blocking(move || gp_auth::check_github_latest_release(&current))
        .await
        .map_err(|e| format!("Update check failed: {e}"))?
}

#[tauri::command]
pub async fn get_profile_password_for_export(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Option<String>, String> {
    let require_biometric = state.store.lock().unwrap().settings.biometric_lock;
    #[cfg(target_os = "android")]
    if require_biometric {
        let ok = tauri::async_runtime::spawn_blocking(|| {
            crate::backend::gpst_android::jni_authenticate_biometric(
                "GPClient Open",
                "Verify your identity to export saved credentials.",
            )
        })
        .await
        .map_err(|e| format!("Biometric verification failed: {e}"))?;
        if !ok {
            return Err("Biometric verification required before exporting credentials.".to_string());
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = require_biometric;

    Ok(state.storage.get_password(&profile_id))
}

#[tauri::command]
pub fn list_installed_apps() -> Vec<InstalledAppInfo> {
    #[cfg(target_os = "android")]
    {
        crate::backend::gpst_android::jni_list_installed_apps()
    }
    #[cfg(not(target_os = "android"))]
    {
        Vec::new()
    }
}

#[tauri::command]
pub fn check_biometric_available() -> bool {
    #[cfg(target_os = "android")]
    {
        crate::backend::gpst_android::jni_is_biometric_available()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

#[tauri::command]
pub async fn authenticate_biometric(title: String, subtitle: String) -> Result<bool, String> {
    #[cfg(target_os = "android")]
    {
        tauri::async_runtime::spawn_blocking(move || {
            crate::backend::gpst_android::jni_authenticate_biometric(&title, &subtitle)
        })
        .await
        .map_err(|e| format!("Biometric authentication failed: {e}"))
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = (title, subtitle);
        Ok(true)
    }
}

#[tauri::command]
pub fn get_current_wifi_ssid() -> Option<String> {
    detect_current_wifi_ssid()
}

#[tauri::command]
pub fn open_system_vpn_settings() -> Result<(), String> {
    #[cfg(target_os = "android")]
    {
        crate::backend::gpst_android::jni_open_system_vpn_settings()?;
        Ok(())
    }
    #[cfg(windows)]
    {
        Command::new("cmd.exe")
            .args(["/C", "start", "", "ms-settings:network-vpn"])
            .spawn()
            .map_err(|e| format!("Failed to open system VPN settings: {e}"))?;
        Ok(())
    }
    #[cfg(not(any(target_os = "android", windows)))]
    {
        Ok(())
    }
}

#[tauri::command]
pub async fn run_network_diagnostics(
    state: State<'_, AppState>,
) -> Result<NetworkDiagnosticsResult, String> {
    let status = state.backend.status();
    let active_server = if !status.active_server.trim().is_empty() {
        status.active_server.clone()
    } else {
        let store = state.store.lock().unwrap();
        store
            .active_profile_id
            .as_deref()
            .and_then(|id| store.profiles.iter().find(|p| p.id == id))
            .or_else(|| store.profiles.first())
            .map(|p| p.server.clone())
            .unwrap_or_default()
    };
    let vpn_connected = status.state == crate::models::VpnState::Connected;
    let assigned_ip = status.assigned_ip.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        diagnostics::run_network_diagnostics(&active_server, vpn_connected, &assigned_ip)
    })
    .await
    .map_err(|e| format!("Network diagnostics failed: {e}"))?;

    *state.latest_diagnostics.lock().unwrap() = Some(result.clone());
    Ok(result)
}

#[tauri::command]
pub fn clear_session_history(state: State<'_, AppState>) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    store.session_history.clear();
    state.storage.save_store(&store)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn export_sanitized_diagnostics(state: State<'_, AppState>) -> Result<String, String> {
    let store = state.store.lock().unwrap().clone();
    let status = state.backend.status();
    let env_info = build_env_info(&state, &store.settings);
    let logs = state.backend.get_logs();
    let latest_diag = state.latest_diagnostics.lock().unwrap().clone();
    Ok(diagnostics::build_sanitized_diagnostics_report(
        &store,
        &status,
        &env_info,
        &logs,
        latest_diag.as_ref(),
    ))
}

pub fn detect_current_wifi_ssid() -> Option<String> {
    #[cfg(target_os = "android")]
    {
        crate::backend::gpst_android::jni_get_current_wifi_ssid()
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let out = Command::new("netsh")
            .args(["wlan", "show", "interfaces"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once(':') {
                let key = k.trim();
                if key.eq_ignore_ascii_case("SSID") {
                    let ssid = v.trim();
                    if !ssid.is_empty() {
                        return Some(ssid.to_string());
                    }
                }
            }
        }
        None
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("networksetup")
            .args(["-getairportnetwork", "en0"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        text.split_once(':')
            .map(|(_, v)| v.trim().to_string())
            .filter(|s| !s.is_empty() && !s.contains("not associated"))
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        if let Ok(out) = Command::new("iwgetid").arg("-r").output() {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
        if let Ok(out) = Command::new("nmcli")
            .args(["-t", "-f", "active,ssid", "dev", "wifi"])
            .output()
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                if let Some(ssid) = line.strip_prefix("yes:") {
                    let s = ssid.trim();
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
        }
        None
    }
    #[cfg(target_os = "ios")]
    {
        None
    }
}

#[tauri::command]
pub async fn download_and_launch_update(
    app: AppHandle,
    url: String,
    filename: String,
    expected_sha256: Option<String>,
) -> Result<String, String> {
    if !url.starts_with("https://github.com/mattmurdock0011/GPClient-Open/releases/download/") {
        return Err("Only official GPClient Open GitHub Release assets can be downloaded.".to_string());
    }
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .collect();
    let lower_name = safe_name.to_ascii_lowercase();
    let allowed_ext = lower_name.ends_with(".exe")
        || lower_name.ends_with(".msi")
        || lower_name.ends_with(".dmg")
        || lower_name.ends_with(".appimage")
        || lower_name.ends_with(".deb")
        || lower_name.ends_with(".rpm")
        || lower_name.ends_with(".apk");
    if safe_name.is_empty() || safe_name.contains("..") || !allowed_ext {
        return Err("Invalid or unsupported update installer filename.".to_string());
    }

    tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
        use sha2::{Digest, Sha256};
        use std::io::{Read, Write};

        let identity = gp_auth::GpClientIdentity {
            client_os: "Generic",
            os_version: std::env::consts::OS.to_string(),
            client_version: env!("CARGO_PKG_VERSION").to_string(),
            user_agent: format!("GPClient-Open/{}", env!("CARGO_PKG_VERSION")),
            computer: String::new(),
            host_id: String::new(),
        };
        let client = gp_auth::build_http_client(&identity, false)?;
        let mut resp = client
            .get(&url)
            .send()
            .map_err(|e| gp_auth::format_reqwest_error("Update download failed", "github.com", &e))?;
        if !resp.status().is_success() {
            return Err(format!("Update download error (HTTP {}).", resp.status().as_u16()));
        }

        let total = resp.content_length().unwrap_or(0);
        let dir = std::env::temp_dir().join("GPClientOpen-Updates");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let dest = dir.join(&safe_name);
        let mut file = std::fs::File::create(&dest).map_err(|e| e.to_string())?;

        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32768];
        let mut downloaded: u64 = 0;
        let mut last_pct: u8 = 255;

        loop {
            let n = resp.read(&mut buf).map_err(|e| format!("Download read error: {e}"))?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            hasher.update(&buf[..n]);
            downloaded += n as u64;

            let pct = if total > 0 {
                ((downloaded.saturating_mul(100)) / total).min(100) as u8
            } else {
                0
            };
            if pct != last_pct && (pct == 100 || pct % 4 == 0) {
                last_pct = pct;
                let _ = app.emit(
                    "vpn://update-progress",
                    UpdateProgressEvent {
                        downloaded_bytes: downloaded,
                        total_bytes: total,
                        percent: pct,
                        stage: "downloading".to_string(),
                    },
                );
            }
        }
        drop(file);

        let mut resolved_sha256 = expected_sha256
            .as_deref()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));

        // Fail-closed: if caller did not supply a SHA-256 digest, fetch official SHA256SUMS.txt from the same tag
        if resolved_sha256.is_none() {
            if let Some((tag_base, _)) = url.rsplit_once('/') {
                let sums_url = format!("{tag_base}/SHA256SUMS.txt");
                if let Ok(sums_resp) = client.get(&sums_url).send() {
                    if sums_resp.status().is_success() {
                        if let Ok(sums_text) = sums_resp.text() {
                            resolved_sha256 =
                                gp_auth::parse_sha256sums_for_asset(&sums_text, &safe_name);
                        }
                    }
                }
            }
        }

        let expected = match resolved_sha256 {
            Some(h) => h,
            None => {
                let _ = std::fs::remove_file(&dest);
                return Err(
                    "Refusing to launch unverified update: no official SHA-256 checksum available."
                        .to_string(),
                );
            }
        };

        let _ = app.emit(
            "vpn://update-progress",
            UpdateProgressEvent {
                downloaded_bytes: downloaded,
                total_bytes: total,
                percent: 100,
                stage: "verifying".to_string(),
            },
        );
        let digest = hasher.finalize();
        let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        if actual != expected {
            let _ = std::fs::remove_file(&dest);
            return Err("SHA-256 integrity verification failed for downloaded update.".to_string());
        }

        let _ = app.emit(
            "vpn://update-progress",
            UpdateProgressEvent {
                downloaded_bytes: downloaded,
                total_bytes: total,
                percent: 100,
                stage: "launching".to_string(),
            },
        );

        #[cfg(windows)]
        {
            if safe_name.to_ascii_lowercase().ends_with(".msi") {
                Command::new("msiexec.exe")
                    .args(["/i", &dest.to_string_lossy()])
                    .spawn()
                    .map_err(|e| format!("Failed to launch MSI installer: {e}"))?;
            } else {
                Command::new(&dest)
                    .spawn()
                    .map_err(|e| format!("Failed to launch installer: {e}"))?;
            }
        }
        #[cfg(target_os = "macos")]
        {
            Command::new("open")
                .arg(&dest)
                .spawn()
                .map_err(|e| format!("Failed to open update package: {e}"))?;
        }
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
        {
            let _ = Command::new("xdg-open").arg(&dest).spawn();
        }

        let _ = app.emit(
            "vpn://update-progress",
            UpdateProgressEvent {
                downloaded_bytes: downloaded,
                total_bytes: total,
                percent: 100,
                stage: "done".to_string(),
            },
        );

        Ok(dest.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| format!("Update task failed: {e}"))?
}

#[tauri::command]
pub fn launch_openconnect_setup(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        // Extract and activate the self-contained embedded OpenConnect runtime completely offline
        // (no external download from infradead.org or Chocolatey required).
        let exe_path = crate::embedded_openconnect::ensure_embedded_openconnect()?;
        let exe_str = exe_path.to_string_lossy().to_string();
        if crate::models::probe_openconnect_binary(&exe_str).is_none() {
            return Err(format!(
                "Built-in OpenConnect extracted to {exe_str} but failed verification."
            ));
        }
        let updated_store = {
            let mut store = state.store.lock().unwrap();
            store.settings.openconnect_path = exe_str;
            let _ = state.storage.save_store(&store);
            store.clone()
        };
        let _ = app.emit("vpn://store", updated_store);
        return Ok("builtin".to_string());
    }

    #[cfg(all(windows, not(target_arch = "x86_64")))]
    {
        let _ = (app, state);
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let choco_root = std::env::var("ChocolateyInstall")
            .unwrap_or_else(|_| r"C:\ProgramData\chocolatey".to_string());
        let choco_candidates = [
            format!(r"{choco_root}\bin\choco.exe"),
            r"C:\ProgramData\chocolatey\bin\choco.exe".to_string(),
        ];
        let choco_exe = choco_candidates
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .or_else(|| {
                Command::new("where.exe")
                    .arg("choco")
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| {
                        String::from_utf8_lossy(&o.stdout)
                            .lines()
                            .map(str::trim)
                            .find(|l| !l.is_empty())
                            .map(str::to_string)
                    })
            });

        if let Some(choco_bin) = choco_exe {
            let escaped = choco_bin.replace('\'', "''");
            let ps_cmd = format!(
                "Write-Host 'GPClient Open — Installing OpenConnect...' -ForegroundColor Cyan; \
                 & '{escaped}' install openconnect -y; \
                 Write-Host 'Installation complete. Return to GPClient Open or click Rescan.' -ForegroundColor Green"
            );
            Command::new("powershell.exe")
                .args(["-NoExit", "-Command", &ps_cmd])
                .spawn()
                .map_err(|e| format!("Failed to open setup terminal: {e}"))?;
            return Ok("choco".to_string());
        }

        return Ok("winget install openconnect".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (app, state);
        return Ok("brew install openconnect".to_string());
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        let _ = (app, state);
        return Ok("sudo apt install openconnect".to_string());
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = (app, state);
        Ok("builtin".to_string())
    }
}

#[tauri::command]
pub fn reveal_log_file(state: State<'_, AppState>) -> Result<(), String> {
    let path = state.storage.log_file_path();
    let target = if path.exists() {
        path
    } else {
        path.parent().unwrap_or(Path::new(".")).to_path_buf()
    };

    #[cfg(windows)]
    {
        let arg = format!("/select,{}", target.display());
        Command::new("explorer.exe")
            .arg(arg)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .args(["-R", &target.to_string_lossy()])
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        let dir = target.parent().unwrap_or(&target);
        Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = target;
    }
    Ok(())
}

#[tauri::command]
pub fn quit_app(app: AppHandle, state: State<'_, AppState>) {
    let _ = state.backend.disconnect();
    app.exit(0);
}

fn sync_and_build_env_info(
    app: Option<&AppHandle>,
    state: &State<'_, AppState>,
) -> EnvironmentInfo {
    let configured = state.store.lock().unwrap().settings.openconnect_path.clone();
    let discovered = crate::models::discover_and_probe_openconnect(Some(&configured));

    let (oc_path, available, version) = match discovered {
        Some((resolved_path, ver)) => {
            let updated_store = {
                let mut store = state.store.lock().unwrap();
                if store.settings.openconnect_path != resolved_path {
                    store.settings.openconnect_path = resolved_path.clone();
                    let _ = state.storage.save_store(&store);
                    Some(store.clone())
                } else {
                    None
                }
            };
            if let (Some(app_handle), Some(next_store)) = (app, updated_store) {
                let _ = app_handle.emit("vpn://store", next_store);
            }
            (resolved_path, true, ver)
        }
        None => (configured, false, "Not installed".to_string()),
    };

    EnvironmentInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        openconnect_path: oc_path,
        openconnect_available: available,
        openconnect_version: version,
        log_file_path: state.storage.log_file_path().to_string_lossy().to_string(),
        config_file_path: state.storage.config_file_path().to_string_lossy().to_string(),
        backend_kind: state.backend.backend_kind().to_string(),
    }
}

fn build_env_info(state: &State<'_, AppState>, settings: &AppSettings) -> EnvironmentInfo {
    let (oc_path, available, version) =
        match crate::models::discover_and_probe_openconnect(Some(&settings.openconnect_path)) {
            Some((resolved, ver)) => (resolved, true, ver),
            None => (
                settings.openconnect_path.clone(),
                false,
                "Not installed".to_string(),
            ),
        };
    EnvironmentInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        openconnect_path: oc_path,
        openconnect_available: available,
        openconnect_version: version,
        log_file_path: state.storage.log_file_path().to_string_lossy().to_string(),
        config_file_path: state.storage.config_file_path().to_string_lossy().to_string(),
        backend_kind: state.backend.backend_kind().to_string(),
    }
}
