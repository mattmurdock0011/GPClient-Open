use std::path::Path;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use std::process::Command;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use tauri::{AppHandle, State};

use crate::backend::{gp_auth, PlatformBackend, VpnBackend};
use crate::models::{
    AppSettings, EnvironmentInfo, HipPreviewReport, LogEntry, PersistedStore, SaveProfileInput,
    UpdateCheckResult, VpnProfile, VpnStatusSnapshot,
};
use crate::storage::StorageManager;

pub struct AppState {
    pub storage: Arc<StorageManager>,
    pub store: Mutex<PersistedStore>,
    pub backend: Arc<PlatformBackend>,
}

#[tauri::command]
pub fn get_initial_state(state: State<'_, AppState>) -> Result<(PersistedStore, VpnStatusSnapshot, EnvironmentInfo), String> {
    let store = state.store.lock().unwrap().clone();
    let status = state.backend.status();
    let env_info = build_env_info(&state, &store.settings);
    Ok((store, status, env_info))
}

#[tauri::command]
pub fn save_profile(state: State<'_, AppState>, input: SaveProfileInput) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.save_profile(&mut store, input)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn delete_profile(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.delete_profile(&mut store, &profile_id)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn set_active_profile(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    if store.profiles.iter().any(|p| p.id == profile_id) {
        store.active_profile_id = Some(profile_id);
        state.storage.save_store(&store)?;
    }
    Ok(store.clone())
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
pub fn clear_profile_gateway_cache(state: State<'_, AppState>, profile_id: String) -> Result<PersistedStore, String> {
    let mut store = state.store.lock().unwrap();
    state
        .storage
        .update_profile_cached_gateways(&mut store, &profile_id, Vec::new(), None)?;
    Ok(store.clone())
}

#[tauri::command]
pub fn update_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<AppSettings, String> {
    let mut store = state.store.lock().unwrap();
    store.settings = settings.clone();
    state.storage.save_store(&store)?;
    Ok(settings)
}

#[tauri::command]
pub fn reset_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    let mut store = state.store.lock().unwrap();
    state.storage.reset_settings_preserving_data(&mut store)
}

#[tauri::command]
pub fn connect_vpn(
    state: State<'_, AppState>,
    profile_id: String,
    one_time_password: Option<String>,
) -> Result<(), String> {
    let (profile, settings) = {
        let mut store = state.store.lock().unwrap();
        store.active_profile_id = Some(profile_id.clone());
        let p = store
            .profiles
            .iter_mut()
            .find(|p| p.id == profile_id)
            .ok_or_else(|| "Seçili VPN profili bulunamadı.".to_string())?;
        p.last_connected_at = Some(Utc::now().to_rfc3339());
        let p_clone: VpnProfile = p.clone();
        let s_clone = store.settings.clone();
        let _ = state.storage.save_store(&store);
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
            .ok_or_else(|| "Bu profil için kayıtlı şifre yok. Lütfen şifrenizi girin.".to_string())?,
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
pub fn refresh_environment(state: State<'_, AppState>) -> EnvironmentInfo {
    let settings = state.store.lock().unwrap().settings.clone();
    build_env_info(&state, &settings)
}

#[tauri::command]
pub async fn check_for_updates() -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    tauri::async_runtime::spawn_blocking(move || gp_auth::check_github_latest_release(&current))
        .await
        .map_err(|e| format!("Güncelleme denetimi başarısız: {e}"))?
}

#[tauri::command]
pub fn get_profile_password_for_export(
    state: State<'_, AppState>,
    profile_id: String,
) -> Option<String> {
    state.storage.get_password(&profile_id)
}

#[tauri::command]
pub fn launch_openconnect_setup() -> Result<String, String> {
    #[cfg(windows)]
    {
        let has_choco = Command::new("where.exe")
            .arg("choco")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if has_choco {
            Command::new("powershell.exe")
                .args([
                    "-NoExit",
                    "-Command",
                    "Write-Host 'GPClient Open — OpenConnect kurulumu başlatılıyor...' -ForegroundColor Cyan; choco install openconnect -y; Write-Host 'Kurulum tamamlandı. Uygulamada Yeniden Tara butonuna basın.' -ForegroundColor Green",
                ])
                .spawn()
                .map_err(|e| format!("Kurulum terminali açılamadı: {e}"))?;
            return Ok("choco".to_string());
        }

        // Chocolatey yoksa resmi OpenConnect kurulum rehberini tarayıcıda aç
        let _ = Command::new("cmd.exe")
            .args(["/C", "start", "", "https://www.infradead.org/openconnect/packages.html"])
            .spawn();
        return Ok("browser".to_string());
    }

    #[cfg(target_os = "macos")]
    {
        return Ok("brew install openconnect".to_string());
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        return Ok("sudo apt install openconnect".to_string());
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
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

fn build_env_info(state: &State<'_, AppState>, settings: &AppSettings) -> EnvironmentInfo {
    let oc_path = settings.openconnect_path.clone();
    let (available, version) = probe_openconnect_version(&oc_path);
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

fn probe_openconnect_version(path: &str) -> (bool, String) {
    #[cfg(target_os = "android")]
    {
        let _ = path;
        return (true, "Built-in Rust GPST Engine (Android VpnService)".to_string());
    }
    #[cfg(not(target_os = "android"))]
    {
        if cfg!(windows) && !Path::new(path).exists() {
            return (false, "Kurulu değil".to_string());
        }
        match Command::new(path).arg("--version").output() {
            Ok(out) => {
                let text = String::from_utf8_lossy(&out.stdout);
                let first = text.lines().next().unwrap_or("OpenConnect").trim().to_string();
                (true, first)
            }
            Err(_) => (false, "Bulunamadı".to_string()),
        }
    }
}
