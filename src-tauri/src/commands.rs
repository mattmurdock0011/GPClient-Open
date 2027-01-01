use std::path::Path;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::process::Command;
#[cfg(not(target_os = "ios"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use tauri::{AppHandle, State};
#[cfg(target_os = "android")]
use tauri::Manager;

use crate::backend::{gp_auth, PlatformBackend, VpnBackend};
use crate::diagnostics;
#[cfg(not(target_os = "ios"))]
use crate::models::UpdateProgressEvent;
use crate::models::{
    AppSettings, EnvironmentInfo, GatewayLatencyResult, GatewayOption, HipPreviewReport,
    InstalledAppInfo, LogEntry, NetworkDiagnosticsResult, PersistedStore, SaveProfileInput,
    ServerCertInspection, TotpCodeSnapshot, UpdateCheckResult, VpnProfile, VpnStatusSnapshot,
};
use crate::storage::StorageManager;
use tauri::Emitter;

#[cfg(not(target_os = "ios"))]
static UPDATE_DOWNLOAD_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

#[cfg(not(target_os = "ios"))]
struct UpdateFlightGuard;

#[cfg(not(target_os = "ios"))]
impl Drop for UpdateFlightGuard {
    fn drop(&mut self) {
        UPDATE_DOWNLOAD_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

pub struct AppState {
    pub storage: Arc<StorageManager>,
    pub store: Mutex<PersistedStore>,
    pub backend: Arc<PlatformBackend>,
    pub latest_diagnostics: Mutex<Option<NetworkDiagnosticsResult>>,
}

#[tauri::command]
pub fn get_initial_state(state: State<'_, AppState>) -> Result<(PersistedStore, VpnStatusSnapshot, EnvironmentInfo), String> {
    let env_info = sync_and_build_env_info(None, &state);
    let store = state.store.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let status = state.backend.status();
    Ok((store, status, env_info))
}

#[tauri::command]
pub fn save_profile(
    app: AppHandle,
    state: State<'_, AppState>,
    input: SaveProfileInput,
) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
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
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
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
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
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
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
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
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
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
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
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
    if !crate::storage::StorageManager::is_valid_profile_id(&profile_id) {
        return Err("Invalid profile identifier.".to_string());
    }
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    if !store.profiles.iter().any(|p| p.id == profile_id) {
        return Err("Selected VPN profile was not found.".to_string());
    }
    state.storage.delete_client_cert_password(&profile_id)?;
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
    if !crate::storage::StorageManager::is_valid_profile_id(&profile_id) {
        return Err("Invalid profile identifier.".to_string());
    }
    {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        if !store.profiles.iter().any(|p| p.id == profile_id) {
            return Err("Selected VPN profile was not found.".to_string());
        }
    }
    let secret = zeroize::Zeroizing::new(
        state
            .storage
            .get_totp_secret(&profile_id)
            .ok_or_else(|| "No TOTP secret configured for this profile.".to_string())?,
    );
    let (code, seconds_remaining) = crate::totp::generate_totp_with_remaining(&secret)?;
    Ok(TotpCodeSnapshot {
        code,
        seconds_remaining,
    })
}

#[tauri::command]
pub async fn probe_gateways_latency(
    state: State<'_, AppState>,
    gateways: Vec<GatewayOption>,
) -> Result<Vec<GatewayLatencyResult>, String> {
    let proxy_url = {
        let p = state.store.lock().unwrap_or_else(|e| e.into_inner()).settings.proxy_url.trim().to_string();
        if p.is_empty() { None } else { Some(p) }
    };
    tauri::async_runtime::spawn_blocking(move || {
        use std::time::{Duration, Instant};

        let handles: Vec<_> = gateways
            .into_iter()
            .take(16)
            .map(|gw| {
                let proxy_clone = proxy_url.clone();
                std::thread::spawn(move || {
                    let Some((host_only, port)) = crate::models::parse_host_port(&gw.host, 443) else {
                        return GatewayLatencyResult {
                            name: gw.name,
                            host: gw.host,
                            latency_ms: None,
                        };
                    };
                    let start = Instant::now();
                    let latency_ms = gp_auth::connect_tcp_stream(
                        &host_only,
                        port,
                        proxy_clone.as_deref(),
                        Duration::from_millis(1500),
                    )
                    .ok()
                    .map(|_| start.elapsed().as_millis().max(1) as u32);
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
    if !crate::storage::StorageManager::is_valid_profile_id(&profile_id) {
        return Err("Invalid profile identifier.".to_string());
    }
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    if !store.profiles.iter().any(|p| p.id == profile_id) {
        return Err("Selected VPN profile was not found.".to_string());
    }
    state.storage.delete_password(&profile_id)?;
    if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile_id) {
        p.has_saved_password = false;
    }
    state.storage.save_store(&store)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn clear_profile_totp(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    if !crate::storage::StorageManager::is_valid_profile_id(&profile_id) {
        return Err("Invalid profile identifier.".to_string());
    }
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    if !store.profiles.iter().any(|p| p.id == profile_id) {
        return Err("Selected VPN profile was not found.".to_string());
    }
    state.storage.delete_totp_secret(&profile_id)?;
    if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile_id) {
        p.has_totp_secret = false;
    }
    state.storage.save_store(&store)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn clear_profile_gateway_cache(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    if !crate::storage::StorageManager::is_valid_profile_id(&profile_id) {
        return Err("Invalid profile identifier.".to_string());
    }
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    if !store.profiles.iter().any(|p| p.id == profile_id) {
        return Err("Selected VPN profile was not found.".to_string());
    }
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
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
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
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        state.storage.reset_settings_preserving_data(&mut store)?;
        if let Some(policy) = crate::managed_policy::load_managed_policy(state.storage.config_dir()) {
            crate::managed_policy::apply_managed_policy(&mut store, &policy);
            state.storage.save_store(&store)?;
        }
        store.settings.clone()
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
pub async fn connect_vpn(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    one_time_password: Option<String>,
) -> Result<(), String> {
    let one_time_password = one_time_password.map(zeroize::Zeroizing::new);
    if !crate::storage::StorageManager::is_valid_profile_id(&profile_id) {
        return Err("Invalid profile identifier.".to_string());
    }
    let config_dir = state.storage.config_dir().to_path_buf();
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let resolved_oc_path = {
        let cur_path = state
            .store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .settings
            .openconnect_path
            .clone();
        tauri::async_runtime::spawn_blocking(move || {
            let locked_oc = crate::managed_policy::load_managed_policy(&config_dir)
                .and_then(|p| p.locked_settings.openconnect_path)
                .is_some();
            if !locked_oc && crate::models::probe_openconnect_binary(&cur_path).is_none() {
                crate::models::discover_and_probe_openconnect(Some(&cur_path)).map(|(p, _)| p)
            } else {
                None
            }
        })
        .await
        .ok()
        .flatten()
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let _ = config_dir;

    let (profile, settings) = {
        let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        if let Some(resolved) = resolved_oc_path
            && resolved != store.settings.openconnect_path
        {
            store.settings.openconnect_path = resolved;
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
            if settings.remember_passwords
                && state.storage.set_password(&profile.id, &pw).is_ok()
            {
                let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile.id) {
                    p.has_saved_password = true;
                }
                let _ = state.storage.save_store(&store);
                let _ = app.emit("vpn://store", store.clone());
            }
            pw.to_string()
        }
        _ => match state.storage.get_password(&profile.id) {
            Some(saved) => saved,
            // GlobalProtect SAML/SSO servers authenticate via WebView prelogin without a local VPN password.
            None if profile.protocol == crate::models::VpnProtocol::Gp => String::new(),
            None => {
                return Err(
                    "No saved password for this profile. Please enter your password.".to_string(),
                )
            }
        },
    };

    // Execute backend.connect() off the main UI thread so iOS NETunnelProviderManager callbacks
    // (which dispatch onto DispatchQueue.main) and Desktop spawn/probe work never deadlock the UI.
    let backend = Arc::clone(&state.backend);
    tauri::async_runtime::spawn_blocking(move || backend.connect(&profile, password, &settings))
        .await
        .map_err(|e| format!("VPN connect task failed: {e}"))?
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
pub async fn submit_sms_code(state: State<'_, AppState>, code: String) -> Result<(), String> {
    let code = zeroize::Zeroizing::new(code);
    let backend = Arc::clone(&state.backend);
    tauri::async_runtime::spawn_blocking(move || backend.submit_sms(&code))
        .await
        .map_err(|e| format!("OTP submission task failed: {e}"))?
}

#[tauri::command]
pub fn consume_pending_quick_connect() -> bool {
    #[cfg(target_os = "android")]
    {
        crate::backend::gpst_android::take_pending_quick_connect()
    }
    #[cfg(not(target_os = "android"))]
    {
        false
    }
}

#[tauri::command]
pub fn submit_saml_cookie(
    state: State<'_, AppState>,
    prelogin_cookie: String,
    username: Option<String>,
) -> Result<(), String> {
    let prelogin_cookie = zeroize::Zeroizing::new(prelogin_cookie);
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
    app: AppHandle,
    state: State<'_, AppState>,
    accept: bool,
    save_pin: bool,
    pin: Option<String>,
) -> Result<(), String> {
    if accept && crate::managed_policy::is_cert_errors_locked_false(state.storage.config_dir()) {
        let _ = state.backend.respond_cert(false);
        return Err(
            "Enterprise policy prohibits accepting untrusted server certificates.".to_string(),
        );
    }
    if accept && save_pin
        && let Some(pin_val) = pin
            .map(|s| s.trim().to_string())
            .filter(|s| {
                s.strip_prefix("pin-sha256:").is_some_and(|b64| {
                    (43..=44).contains(&b64.len())
                        && b64
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
                })
            })
        {
            let target_id = state.backend.status().active_profile_id;
            let updated_store = {
                let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                let pid = target_id.or_else(|| store.active_profile_id.clone());
                if let Some(active_id) = pid
                    && let Some(p) = store.profiles.iter_mut().find(|p| p.id == active_id)
                        && !p.managed {
                            p.server_cert_pin = pin_val;
                            let _ = state.storage.save_store(&store);
                            Some(store.clone())
                        } else {
                            None
                        }
            };
            if let Some(next_store) = updated_store {
                let _ = app.emit("vpn://store", next_store);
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
    let settings = state.store.lock().unwrap_or_else(|e| e.into_inner()).settings.clone();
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
pub async fn check_for_updates(state: State<'_, AppState>) -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let proxy_url = {
        let p = state.store.lock().unwrap_or_else(|e| e.into_inner()).settings.proxy_url.trim().to_string();
        if p.is_empty() { None } else { Some(p) }
    };
    tauri::async_runtime::spawn_blocking(move || {
        gp_auth::check_github_latest_release(&current, proxy_url.as_deref())
    })
    .await
    .map_err(|e| format!("Update check failed: {e}"))?
}

#[tauri::command]
pub async fn get_profile_password_for_export(
    state: State<'_, AppState>,
    profile_id: String,
) -> Result<Option<String>, String> {
    if !crate::storage::StorageManager::is_valid_profile_id(&profile_id) {
        return Err("Invalid profile identifier.".to_string());
    }
    let (require_biometric, found, is_managed) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let matched = store.profiles.iter().find(|p| p.id == profile_id);
        (
            store.settings.biometric_lock,
            matched.is_some(),
            matched.map(|p| p.managed).unwrap_or(true),
        )
    };
    if !found {
        return Err("Selected VPN profile was not found.".to_string());
    }
    if is_managed {
        return Err("Credentials for enterprise-managed profiles cannot be exported.".to_string());
    }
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
    #[cfg(target_os = "ios")]
    if require_biometric {
        let ok = tauri::async_runtime::spawn_blocking(|| {
            crate::backend::ios_ffi::ios_authenticate_biometric(
                "Verify your identity to export saved credentials.",
            )
        })
        .await
        .map_err(|e| format!("Biometric verification failed: {e}"))??;
        if !ok {
            return Err("Biometric verification required before exporting credentials.".to_string());
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let _ = require_biometric;

    Ok(state.storage.get_password(&profile_id))
}

/// Batch export helper that prompts for biometric verification ONCE for an entire backup.
#[tauri::command]
pub async fn get_profile_passwords_for_export(
    state: State<'_, AppState>,
    profile_ids: Vec<String>,
) -> Result<std::collections::HashMap<String, Option<String>>, String> {
    let (require_biometric, exportable_ids) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        // Strict allowlist: ONLY existing, non-managed profiles with valid IDs may be exported
        // (prevents `<id>:totp_secret` / `:gp_portal_cookie` / `:cert_pass` namespace confusion).
        let exportable: std::collections::HashSet<String> = store
            .profiles
            .iter()
            .filter(|p| !p.managed && crate::storage::StorageManager::is_valid_profile_id(&p.id))
            .map(|p| p.id.clone())
            .collect();
        (store.settings.biometric_lock, exportable)
    };
    let has_exportable = profile_ids
        .iter()
        .take(256)
        .any(|id| exportable_ids.contains(id));
    #[cfg(target_os = "android")]
    if require_biometric && has_exportable {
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
    #[cfg(target_os = "ios")]
    if require_biometric && has_exportable {
        let ok = tauri::async_runtime::spawn_blocking(|| {
            crate::backend::ios_ffi::ios_authenticate_biometric(
                "Verify your identity to export saved credentials.",
            )
        })
        .await
        .map_err(|e| format!("Biometric verification failed: {e}"))??;
        if !ok {
            return Err("Biometric verification required before exporting credentials.".to_string());
        }
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let _ = (require_biometric, has_exportable);

    let mut out = std::collections::HashMap::with_capacity(profile_ids.len().min(256));
    for id in profile_ids.into_iter().take(256) {
        if !exportable_ids.contains(&id) {
            out.insert(id, None);
            continue;
        }
        let pw = state.storage.get_password(&id);
        out.insert(id, pw);
    }
    Ok(out)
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
    #[cfg(target_os = "ios")]
    {
        crate::backend::ios_ffi::ios_is_biometric_available()
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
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
    #[cfg(target_os = "ios")]
    {
        let _ = title;
        tauri::async_runtime::spawn_blocking(move || {
            crate::backend::ios_ffi::ios_authenticate_biometric(&subtitle)
        })
        .await
        .map_err(|e| format!("Biometric authentication failed: {e}"))?
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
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
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        Command::new(crate::models::windows_system32_exe("cmd.exe"))
            .args(["/C", "start", "", "ms-settings:network-vpn"])
            .creation_flags(CREATE_NO_WINDOW)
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
    let (active_server, proxy_url) = {
        let store = state.store.lock().unwrap_or_else(|e| e.into_inner());
        let srv = if !status.active_server.trim().is_empty() {
            status.active_server.clone()
        } else {
            store
                .active_profile_id
                .as_deref()
                .and_then(|id| store.profiles.iter().find(|p| p.id == id))
                .or_else(|| store.profiles.first())
                .map(|p| p.server.clone())
                .unwrap_or_default()
        };
        let p = store.settings.proxy_url.trim().to_string();
        (srv, if p.is_empty() { None } else { Some(p) })
    };
    let vpn_connected = status.state == crate::models::VpnState::Connected;
    let assigned_ip = status.assigned_ip.clone();

    let result = tauri::async_runtime::spawn_blocking(move || {
        diagnostics::run_network_diagnostics(
            &active_server,
            vpn_connected,
            &assigned_ip,
            proxy_url.as_deref(),
        )
    })
    .await
    .map_err(|e| format!("Network diagnostics failed: {e}"))?;

    *state.latest_diagnostics.lock().unwrap_or_else(|e| e.into_inner()) = Some(result.clone());
    Ok(result)
}

#[tauri::command]
pub fn clear_session_history(state: State<'_, AppState>) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
    store.session_history.clear();
    state.storage.save_store(&store)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn export_sanitized_diagnostics(state: State<'_, AppState>) -> Result<String, String> {
    let store = state.store.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let status = state.backend.status();
    let env_info = build_env_info(&state, &store.settings);
    let logs = state.backend.get_logs();
    let latest_diag = state.latest_diagnostics.lock().unwrap_or_else(|e| e.into_inner()).clone();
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
        let out = Command::new(crate::models::windows_system32_exe("netsh.exe"))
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
        // Resolve the active Wi-Fi BSD device dynamically (not all Macs bind Wi-Fi to en0).
        let mut wifi_device = "en0".to_string();
        if let Ok(ports_out) = Command::new("/usr/sbin/networksetup")
            .args(["-listallhardwareports"])
            .output()
            && ports_out.status.success()
        {
            let ports_text = String::from_utf8_lossy(&ports_out.stdout);
            let mut in_wifi_block = false;
            for line in ports_text.lines() {
                let t = line.trim();
                if let Some(port_name) = t.strip_prefix("Hardware Port:") {
                    let pn = port_name.trim().to_ascii_lowercase();
                    in_wifi_block = pn == "wi-fi" || pn == "airport";
                } else if in_wifi_block
                    && let Some(dev) = t.strip_prefix("Device:")
                {
                    let d = dev.trim();
                    if !d.is_empty()
                        && d.bytes().all(|b| b.is_ascii_alphanumeric())
                    {
                        wifi_device = d.to_string();
                        break;
                    }
                }
            }
        }
        let out = Command::new("/usr/sbin/networksetup")
            .args(["-getairportnetwork", &wifi_device])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        text.split_once(':')
            .map(|(_, v)| v.trim().to_string())
            .filter(|s| {
                let low = s.to_ascii_lowercase();
                !s.is_empty()
                    && !low.contains("not associated")
                    && !low.contains("redacted")
                    && !low.contains("error")
            })
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        if let Some(iwgetid) = crate::desktop_os::resolve_trusted_linux_bin("iwgetid")
            && let Ok(out) = Command::new(iwgetid).arg("-r").output()
        {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
        if let Some(nmcli) = crate::desktop_os::resolve_trusted_linux_bin("nmcli")
            && let Ok(out) = Command::new(nmcli)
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
    state: State<'_, AppState>,
    url: String,
    filename: String,
    expected_sha256: Option<String>,
) -> Result<String, String> {
    #[cfg(target_os = "ios")]
    {
        let _ = (&app, &state, &url, &filename, &expected_sha256);
        Err(
            "In-app installer launch is not supported on iOS. Please install updates from the App Store or TestFlight."
                .to_string(),
        )
    }

    #[cfg(not(target_os = "ios"))]
    {
        #[cfg(target_os = "android")]
        if !crate::backend::gpst_android::jni_is_self_update_supported() {
            return Err(
                "In-app APK updates are disabled for Google Play installations. Please update via Google Play."
                    .to_string(),
            );
        }

        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        if unsafe { libc::geteuid() } == 0 {
            return Err(
                "Refusing to launch desktop update installer while running as root (euid=0)."
                    .to_string(),
            );
        }

        if UPDATE_DOWNLOAD_IN_FLIGHT
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err("An update download is already in progress.".to_string());
        }
        let flight_guard = UpdateFlightGuard;

        let parsed_url = tauri::Url::parse(url.trim())
            .map_err(|_| "Invalid update download URL.".to_string())?;
        let path_segments: Vec<&str> = parsed_url
            .path_segments()
            .map(|s| s.collect())
            .unwrap_or_default();
        if parsed_url.scheme() != "https"
            || parsed_url.host_str() != Some("github.com")
            || parsed_url.port().is_some()
            || !parsed_url.username().is_empty()
            || parsed_url.password().is_some()
            || parsed_url.query().is_some()
            || parsed_url.fragment().is_some()
            || !parsed_url
                .path()
                .starts_with("/mattmurdock0011/GPClient-Open/releases/download/")
            || path_segments.len() != 6
            || path_segments.iter().any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
        {
            return Err("Only official GPClient Open GitHub Release assets can be downloaded.".to_string());
        }
        let release_tag = path_segments[4].to_string();
        let valid_release_tag = !release_tag.is_empty()
            && release_tag.len() <= 64
            && !release_tag.contains("..")
            && release_tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if !valid_release_tag {
            return Err("Invalid release tag in update download URL.".to_string());
        }
        if !gp_auth::compare_semver(env!("CARGO_PKG_VERSION"), &release_tag) {
            return Err(format!(
                "Refusing to install older or identical release '{release_tag}' over v{}.",
                env!("CARGO_PKG_VERSION")
            ));
        }
        let url_asset_name = path_segments[5];
        let safe_name: String = filename
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        let lower_name = safe_name.to_ascii_lowercase();
        #[cfg(target_os = "windows")]
        let allowed_ext = lower_name.ends_with(".exe") || lower_name.ends_with(".msi");
        #[cfg(target_os = "macos")]
        let allowed_ext = lower_name.ends_with(".dmg");
        #[cfg(target_os = "android")]
        let allowed_ext = lower_name.ends_with(".apk");
        #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
        let allowed_ext = lower_name.ends_with(".appimage")
            || lower_name.ends_with(".deb")
            || lower_name.ends_with(".rpm");
        if safe_name.is_empty()
            || safe_name.contains("..")
            || !allowed_ext
            || safe_name != url_asset_name
        {
            return Err("Invalid or unsupported update installer filename.".to_string());
        }

        #[cfg(target_os = "android")]
        let updates_base_dir = app
            .path()
            .app_cache_dir()
            .map_err(|e| format!("Failed to resolve Android cache directory: {e}"))?
            .join("apk_updates");
        #[cfg(not(target_os = "android"))]
        let updates_base_dir = state.storage.config_dir().join("updates");

        let proxy_url = {
            let p = state
                .store
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .settings
                .proxy_url
                .trim()
                .to_string();
            if p.is_empty() { None } else { Some(p) }
        };

        tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
            let _flight = flight_guard;
            use sha2::{Digest, Sha256};
            use std::io::{Read, Write};

            const MAX_UPDATE_BYTES: u64 = 256 * 1024 * 1024;
            let ua = format!("GPClient-Open/{}", env!("CARGO_PKG_VERSION"));
            let redirect_policy = reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 5 {
                    return attempt.error("Too many redirects during update download.");
                }
                let url = attempt.url();
                let host = url.host_str().unwrap_or("");
                let allowed_host = url.scheme() == "https"
                    && url.port().is_none()
                    && (host == "github.com"
                        || host == "objects.githubusercontent.com"
                        || host == "release-assets.githubusercontent.com"
                        || host == "github-releases.githubusercontent.com");
                if allowed_host {
                    attempt.follow()
                } else {
                    attempt.error("Blocked redirect to untrusted update host.")
                }
            });
            let mut client_builder = reqwest::blocking::Client::builder()
                .user_agent(&ua)
                .connect_timeout(std::time::Duration::from_secs(15))
                .timeout(std::time::Duration::from_secs(300))
                .redirect(redirect_policy);
            #[cfg(target_os = "android")]
            {
                let tls_cfg = gp_auth::build_android_rustls_config_pinned(false, None)?;
                client_builder = client_builder.tls_backend_preconfigured(tls_cfg);
            }
            if let Some(raw_proxy) = proxy_url.as_deref()
                && let Some(valid_proxy) = gp_auth::validate_proxy_url(raw_proxy)?
            {
                let proxy = reqwest::Proxy::all(&valid_proxy)
                    .map_err(|e| format!("Invalid proxy configuration for update: {e}"))?;
                client_builder = client_builder.proxy(proxy);
            }
            let client = client_builder
                .build()
                .map_err(|e| format!("Failed to initialize update HTTP client: {e}"))?;

            // Authoritative SHA-256 lookup directly from official GitHub Release SHA256SUMS.txt
            let sums_url = format!(
                "https://github.com/mattmurdock0011/GPClient-Open/releases/download/{release_tag}/SHA256SUMS.txt"
            );
            let sums_resp = client
                .get(&sums_url)
                .send()
                .map_err(|e| gp_auth::format_reqwest_error("Failed to fetch SHA256SUMS.txt", "github.com", &e))?;
            if !sums_resp.status().is_success() {
                return Err(format!(
                    "Refusing to launch unverified update: official SHA256SUMS.txt unavailable (HTTP {}).",
                    sums_resp.status().as_u16()
                ));
            }
            let mut sums_text = String::new();
            const MAX_SUMS_BYTES: u64 = 256 * 1024;
            sums_resp
                .take(MAX_SUMS_BYTES)
                .read_to_string(&mut sums_text)
                .map_err(|e| format!("Failed to read SHA256SUMS.txt: {e}"))?;
            let official_sha256 = gp_auth::parse_sha256sums_for_asset(&sums_text, &safe_name)
                .ok_or_else(|| {
                    "Refusing to launch unverified update: asset digest missing from official SHA256SUMS.txt."
                        .to_string()
                })?;

            if let Some(caller_sha) = expected_sha256
                .as_deref()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                && caller_sha != official_sha256
            {
                return Err("Update SHA-256 digest mismatch against official SHA256SUMS.txt.".to_string());
            }

            let mut resp = client
                .get(parsed_url.as_str())
                .send()
                .map_err(|e| gp_auth::format_reqwest_error("Update download failed", "github.com", &e))?;
            if !resp.status().is_success() {
                return Err(format!("Update download error (HTTP {}).", resp.status().as_u16()));
            }

            let total = resp.content_length().unwrap_or(0);
            if total > MAX_UPDATE_BYTES {
                return Err("Update package exceeds the 256 MB maximum size limit.".to_string());
            }
            // Use an admin-only protected directory on elevated Windows (eliminates %LOCALAPPDATA%
            // Medium->High TOCTOU installer hijacking), app_cache_dir/apk_updates on Android,
            // or a private 0700 UUID folder on Unix.
            #[cfg(windows)]
            let updates_root = if crate::models::windows_is_elevated() {
                crate::models::windows_secure_admin_dir("updates")?
            } else {
                if crate::models::has_reparse_point_in_existing_ancestors(&updates_base_dir) {
                    return Err(
                        "Refusing to stage update inside a symlink or junction directory."
                            .to_string(),
                    );
                }
                updates_base_dir.clone()
            };
            #[cfg(not(windows))]
            let updates_root = {
                #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
                if !crate::storage::unix_ancestors_safe_for_private_write(&updates_base_dir) {
                    return Err(
                        "Refusing to stage update inside an untrusted or symlinked directory."
                            .to_string(),
                    );
                }
                updates_base_dir.clone()
            };
            // Prune stale prior UUID update directories to avoid leaving old installers on disk.
            if let Ok(entries) = std::fs::read_dir(&updates_root) {
                for entry in entries.flatten() {
                    let is_real_dir = entry
                        .file_type()
                        .map(|ft| ft.is_dir() && !ft.is_symlink())
                        .unwrap_or(false);
                    let p = entry.path();
                    #[cfg(windows)]
                    let safe_to_prune =
                        is_real_dir && !crate::models::is_windows_reparse_point(&p);
                    #[cfg(not(windows))]
                    let safe_to_prune = is_real_dir;
                    if safe_to_prune {
                        let _ = std::fs::remove_dir_all(&p);
                    }
                }
            }
            let run_dir = updates_root.join(uuid::Uuid::new_v4().to_string());
            std::fs::create_dir_all(&run_dir).map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&updates_base_dir, std::fs::Permissions::from_mode(0o700));
                let _ = std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700));
            }
            let dest = run_dir.join(&safe_name);
            let mut open_opts = std::fs::OpenOptions::new();
            open_opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                open_opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let mut file = open_opts.open(&dest).map_err(|e| e.to_string())?;

            let mut buf = [0u8; 32768];
            let mut downloaded: u64 = 0;
            let mut last_pct: u8 = 255;

            loop {
                let n = resp.read(&mut buf).map_err(|e| format!("Download read error: {e}"))?;
                if n == 0 {
                    break;
                }
                downloaded = downloaded.saturating_add(n as u64);
                if downloaded > MAX_UPDATE_BYTES {
                    drop(file);
                    let _ = std::fs::remove_file(&dest);
                    let _ = std::fs::remove_dir(&run_dir);
                    return Err("Update download exceeded the 256 MB maximum size limit.".to_string());
                }
                file.write_all(&buf[..n]).map_err(|e| e.to_string())?;

                let pct = downloaded
                    .saturating_mul(100)
                    .checked_div(total)
                    .unwrap_or(0)
                    .min(100) as u8;
                if pct != last_pct && (pct == 100 || pct.is_multiple_of(4)) {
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
            file.sync_all().map_err(|e| e.to_string())?;
            drop(file);

            let _ = app.emit(
                "vpn://update-progress",
                UpdateProgressEvent {
                    downloaded_bytes: downloaded,
                    total_bytes: total,
                    percent: 100,
                    stage: "verifying".to_string(),
                },
            );
            // Hash the closed file on disk immediately before launch
            let mut verify_file = std::fs::File::open(&dest).map_err(|e| e.to_string())?;
            let mut hasher = Sha256::new();
            loop {
                let n = verify_file.read(&mut buf).map_err(|e| e.to_string())?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
            }
            drop(verify_file);
            let digest = hasher.finalize();
            let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
            if actual != official_sha256 {
                let _ = std::fs::remove_file(&dest);
                let _ = std::fs::remove_dir(&run_dir);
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

            #[cfg(target_os = "android")]
            {
                let install_status =
                    match crate::backend::gpst_android::jni_install_downloaded_apk(&dest) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = std::fs::remove_file(&dest);
                            let _ = std::fs::remove_dir(&run_dir);
                            return Err(e);
                        }
                    };
                let final_stage = if install_status == "permission_required" {
                    "permission_required"
                } else {
                    "done"
                };
                let _ = app.emit(
                    "vpn://update-progress",
                    UpdateProgressEvent {
                        downloaded_bytes: downloaded,
                        total_bytes: total,
                        percent: 100,
                        stage: final_stage.to_string(),
                    },
                );
                Ok(install_status)
            }

            #[cfg(windows)]
            {
                if safe_name.to_ascii_lowercase().ends_with(".msi") {
                    Command::new(crate::models::windows_system32_exe("msiexec.exe"))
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
                Command::new("/usr/bin/open")
                    .arg(&dest)
                    .spawn()
                    .map_err(|e| format!("Failed to open update package: {e}"))?;
            }
            #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
            {
                if safe_name.to_ascii_lowercase().ends_with(".appimage") {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o700));
                }
                let xdg_open = crate::desktop_os::resolve_trusted_linux_bin("xdg-open")
                    .ok_or_else(|| "Trusted xdg-open utility not found.".to_string())?;
                Command::new(xdg_open)
                    .arg(&dest)
                    .spawn()
                    .map_err(|e| format!("Failed to open update package via xdg-open: {e}"))?;
            }

            #[cfg(not(target_os = "android"))]
            {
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
            }
        })
        .await
        .map_err(|e| format!("Update task failed: {e}"))?
    }
}

#[tauri::command]
pub async fn save_exported_file(
    app: AppHandle,
    filename: String,
    content: String,
    mime_type: String,
) -> Result<String, String> {
    let content = zeroize::Zeroizing::new(content);
    const MAX_EXPORT_BYTES: usize = 32 * 1024 * 1024;
    if content.len() > MAX_EXPORT_BYTES {
        return Err("Export payload exceeds the 32 MB maximum size limit.".to_string());
    }
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        .take(128)
        .collect();
    let lower_name = safe_name.to_ascii_lowercase();
    let allowed_ext = lower_name.ends_with(".gpclient")
        || lower_name.ends_with(".txt")
        || lower_name.ends_with(".log")
        || lower_name.ends_with(".json");
    if safe_name.is_empty()
        || safe_name.contains("..")
        || safe_name.starts_with('.')
        || !allowed_ext
    {
        return Err("Invalid or unsupported export filename.".to_string());
    }

    #[cfg(target_os = "android")]
    {
        let exports_dir = app
            .path()
            .app_cache_dir()
            .map_err(|e| format!("Failed to resolve Android cache directory: {e}"))?
            .join("exports");
        let safe_mime = if mime_type.trim().is_empty() || mime_type.chars().any(char::is_control) {
            "application/octet-stream".to_string()
        } else {
            mime_type.trim().to_string()
        };
        tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
            std::fs::create_dir_all(&exports_dir).map_err(|e| e.to_string())?;
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&exports_dir, std::fs::Permissions::from_mode(0o700));
            // Prune prior export files so old backups/diagnostics don't linger in cache.
            if let Ok(entries) = std::fs::read_dir(&exports_dir) {
                for entry in entries.flatten() {
                    if entry.file_type().map(|ft| ft.is_file()).unwrap_or(false) {
                        let _ = std::fs::remove_file(entry.path());
                    }
                }
            }
            let dest = exports_dir.join(&safe_name);
            crate::storage::atomic_write_private(&dest, content.as_bytes())?;
            if !crate::backend::gpst_android::jni_share_exported_file(&dest, &safe_mime) {
                let _ = std::fs::remove_file(&dest);
                return Err("Failed to open Android share sheet for exported file.".to_string());
            }
            Ok("shared".to_string())
        })
        .await
        .map_err(|e| format!("Export task failed: {e}"))?
    }

    #[cfg(desktop)]
    {
        let _ = &mime_type;
        let default_ext = std::path::Path::new(&safe_name)
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("txt")
            .to_ascii_lowercase();
        tauri::async_runtime::spawn_blocking(move || -> Result<String, String> {
            use tauri_plugin_dialog::DialogExt;

            // Open the OS Save File dialog directly from Rust so the WebView IPC surface
            // can never specify an arbitrary destination path (critical on elevated Windows).
            let Some(chosen) = app
                .dialog()
                .file()
                .set_file_name(&safe_name)
                .add_filter(default_ext.to_ascii_uppercase(), &[default_ext.as_str()])
                .blocking_save_file()
            else {
                return Ok("cancelled".to_string());
            };
            let target = chosen
                .into_path()
                .map_err(|_| "Selected destination is not a local filesystem path.".to_string())?;
            validate_desktop_export_target(&target)?;
            crate::storage::atomic_write_private(&target, content.as_bytes())?;
            Ok("saved".to_string())
        })
        .await
        .map_err(|e| format!("Export task failed: {e}"))?
    }

    #[cfg(target_os = "ios")]
    {
        let _ = (&app, &safe_name, &content, &mime_type);
        Err("Native export sharing is not yet supported on iOS.".to_string())
    }
}

#[cfg(desktop)]
fn validate_desktop_export_target(target: &std::path::Path) -> Result<(), String> {
    if !target.is_absolute()
        || target
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err("Export destination must be a clean absolute path.".to_string());
    }
    let ext = target
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_ascii_lowercase())
        .unwrap_or_default();
    if !matches!(ext.as_str(), "gpclient" | "txt" | "log" | "json") {
        return Err(
            "Exports can only be saved with .gpclient, .txt, .log, or .json extensions."
                .to_string(),
        );
    }
    #[cfg(windows)]
    {
        if !crate::models::is_windows_local_fixed_path(target) {
            return Err("Exports can only be saved to a local fixed drive.".to_string());
        }
        let lower = target.to_string_lossy().to_ascii_lowercase();
        let win_dir = crate::models::windows_root_exe("")
            .parent()
            .map(|p| p.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_else(|| r"c:\windows".to_string());
        let prog_data = crate::models::windows_program_data_dir()
            .join("GPClientOpen")
            .to_string_lossy()
            .to_ascii_lowercase();
        for blocked in [
            win_dir.as_str(),
            prog_data.as_str(),
            r"c:\program files",
            r"c:\program files (x86)",
        ] {
            let prefix = blocked.trim_end_matches('\\');
            if !prefix.is_empty()
                && (lower == prefix || lower.starts_with(&format!(r"{prefix}\")))
            {
                return Err(
                    "Refusing to write export into a protected system or policy directory."
                        .to_string(),
                );
            }
        }
    }
    #[cfg(unix)]
    {
        let s = target.to_string_lossy();
        for blocked in [
            "/etc",
            "/private/etc",
            "/usr",
            "/bin",
            "/sbin",
            "/System",
            "/Library",
            "/var/db",
            "/private/var/db",
        ] {
            if s == blocked || s.starts_with(&format!("{blocked}/")) {
                return Err(
                    "Refusing to write export into a protected system or policy directory."
                        .to_string(),
                );
            }
        }
    }
    Ok(())
}

#[tauri::command]
pub fn copy_secret_to_clipboard(secret: String, ttl_seconds: u32) -> Result<(), String> {
    const MAX_SECRET_CLIPBOARD_BYTES: usize = 64 * 1024;
    let secret = zeroize::Zeroizing::new(secret);
    if secret.is_empty() {
        return Ok(());
    }
    if secret.len() > MAX_SECRET_CLIPBOARD_BYTES {
        return Err("Secret exceeds clipboard size limit.".to_string());
    }
    if secret.contains('\0') {
        return Err("Secret contains invalid NUL character.".to_string());
    }
    #[cfg(desktop)]
    {
        crate::desktop_os::copy_secret_to_desktop_clipboard(
            secret,
            u64::from(ttl_seconds.clamp(5, 300)),
        )
    }
    #[cfg(target_os = "android")]
    {
        if crate::backend::gpst_android::jni_copy_secret_to_clipboard(
            &secret,
            ttl_seconds.clamp(5, 300),
        ) {
            Ok(())
        } else {
            Err("Failed to copy secret to Android clipboard.".to_string())
        }
    }
    #[cfg(target_os = "ios")]
    {
        let _ = ttl_seconds;
        Err("Native secret clipboard is not available on iOS.".to_string())
    }
}

#[tauri::command]
pub fn clear_secret_clipboard() -> Result<(), String> {
    #[cfg(desktop)]
    {
        crate::desktop_os::clear_desktop_secret_clipboard();
    }
    #[cfg(target_os = "android")]
    {
        crate::backend::gpst_android::jni_clear_secret_clipboard();
    }
    Ok(())
}

#[tauri::command]
pub fn launch_openconnect_setup(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<String, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        let locked_oc = crate::managed_policy::load_managed_policy(state.storage.config_dir())
            .and_then(|p| p.locked_settings.openconnect_path)
            .is_some();
        if locked_oc {
            return Err("OpenConnect binary path is locked by enterprise policy.".to_string());
        }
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
            let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
            store.settings.openconnect_path = exe_str;
            let _ = state.storage.save_store(&store);
            store.clone()
        };
        let _ = app.emit("vpn://store", updated_store);
        Ok("builtin".to_string())
    }

    #[cfg(all(windows, not(target_arch = "x86_64")))]
    {
        let _ = (app, state);
        // Never execute Chocolatey/PATH binaries automatically under an elevated process.
        return Ok("winget install openconnect".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        let _ = (app, state);
        Ok("brew install openconnect".to_string())
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        let _ = (app, state);
        Ok("sudo apt install openconnect".to_string())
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
        Command::new(crate::models::windows_root_exe("explorer.exe"))
            .arg(arg)
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(target_os = "macos")]
    {
        Command::new("/usr/bin/open")
            .args(["-R", &target.to_string_lossy()])
            .spawn()
            .map_err(|e| e.to_string())?;
    }
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        let dir = target.parent().unwrap_or(&target);
        let xdg_open = crate::desktop_os::resolve_trusted_linux_bin("xdg-open")
            .ok_or_else(|| "Trusted xdg-open utility not found.".to_string())?;
        Command::new(xdg_open)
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
    #[cfg(desktop)]
    crate::desktop_os::clear_desktop_secret_clipboard();
    let backend = Arc::clone(&state.backend);
    std::thread::spawn(move || {
        let _ = backend.disconnect();
        app.exit(0);
    });
}

fn is_self_update_supported_runtime() -> bool {
    #[cfg(target_os = "android")]
    {
        crate::backend::gpst_android::jni_is_self_update_supported()
    }
    #[cfg(target_os = "ios")]
    {
        false
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    {
        true
    }
}

fn sync_and_build_env_info(
    app: Option<&AppHandle>,
    state: &State<'_, AppState>,
) -> EnvironmentInfo {
    let policy = crate::managed_policy::load_managed_policy(state.storage.config_dir());
    let locked_settings = crate::managed_policy::locked_setting_keys(policy.as_ref());
    let locked_oc = policy
        .as_ref()
        .and_then(|p| p.locked_settings.openconnect_path.as_ref())
        .is_some();

    let configured = state.store.lock().unwrap_or_else(|e| e.into_inner()).settings.openconnect_path.clone();
    let discovered = if locked_oc {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            crate::models::probe_openconnect_binary(&configured).map(|ver| (configured.clone(), ver))
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            crate::models::discover_and_probe_openconnect(Some(&configured))
        }
    } else {
        crate::models::discover_and_probe_openconnect(Some(&configured))
    };

    let (oc_path, available, version) = match discovered {
        Some((resolved_path, ver)) => {
            let updated_store = if !locked_oc {
                let mut store = state.store.lock().unwrap_or_else(|e| e.into_inner());
                if store.settings.openconnect_path != resolved_path {
                    store.settings.openconnect_path = resolved_path.clone();
                    let _ = state.storage.save_store(&store);
                    Some(store.clone())
                } else {
                    None
                }
            } else {
                None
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
        locked_settings,
        self_update_supported: is_self_update_supported_runtime(),
    }
}

fn build_env_info(state: &State<'_, AppState>, settings: &AppSettings) -> EnvironmentInfo {
    let policy = crate::managed_policy::load_managed_policy(state.storage.config_dir());
    let locked_settings = crate::managed_policy::locked_setting_keys(policy.as_ref());
    let locked_oc = policy
        .as_ref()
        .and_then(|p| p.locked_settings.openconnect_path.as_ref())
        .is_some();
    let probed = if locked_oc {
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            crate::models::probe_openconnect_binary(&settings.openconnect_path)
                .map(|ver| (settings.openconnect_path.clone(), ver))
        }
        #[cfg(any(target_os = "android", target_os = "ios"))]
        {
            crate::models::discover_and_probe_openconnect(Some(&settings.openconnect_path))
        }
    } else {
        crate::models::discover_and_probe_openconnect(Some(&settings.openconnect_path))
    };
    let (oc_path, available, version) = match probed {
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
        locked_settings,
        self_update_supported: is_self_update_supported_runtime(),
    }
}

#[cfg(all(test, desktop))]
mod tests {
    use super::*;

    #[test]
    fn desktop_export_target_blocks_protected_dirs_and_bad_extensions() {
        assert!(validate_desktop_export_target(Path::new("relative.gpclient")).is_err());
        #[cfg(windows)]
        {
            assert!(validate_desktop_export_target(Path::new(r"C:\Windows\System32\out.txt")).is_err());
            assert!(validate_desktop_export_target(Path::new(r"C:\ProgramData\GPClientOpen\managed-profiles.json")).is_err());
            assert!(validate_desktop_export_target(Path::new(r"C:\Users\Public\evil.exe")).is_err());
            assert!(validate_desktop_export_target(Path::new(r"\\server\share\out.gpclient")).is_err());
        }
        #[cfg(unix)]
        {
            assert!(validate_desktop_export_target(Path::new("/etc/gpclient-open/out.json")).is_err());
            assert!(validate_desktop_export_target(Path::new("/tmp/evil.sh")).is_err());
        }
    }
}
