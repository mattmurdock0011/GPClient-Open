//! Enterprise IT managed deployment (`managed-profiles.json`) and Desktop CLI / deep-link parser.
//!
//! Administrators can deploy a read-only `managed-profiles.json` via GPO, Intune, Jamf, or MDM to:
//! - Pre-provision corporate VPN profiles with mandatory certificate pins (`pin-sha256:...`)
//! - Lock sensitive security settings (`ignoreCertErrors: false`, `allowDesktopHooks: false`, proxy URL, HIP)
//! - Prevent end-users from deleting managed profiles or weakening pinned endpoints.

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use urlencoding::decode;

use crate::models::{PersistedStore, VpnProfile, VpnProtocol};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedLockedSettings {
    #[serde(default)]
    pub ignore_cert_errors: Option<bool>,
    #[serde(default)]
    pub allow_desktop_hooks: Option<bool>,
    #[serde(default)]
    pub force_tcp_transport: Option<bool>,
    #[serde(default)]
    pub hip_enabled: Option<bool>,
    #[serde(default)]
    pub hip_generation_mode: Option<String>,
    #[serde(default)]
    pub openconnect_path: Option<String>,
    #[serde(default)]
    pub proxy_url: Option<String>,
    #[serde(default)]
    pub session_expiry_warn_minutes: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedProfileSpec {
    pub id: String,
    pub name: String,
    pub server: String,
    #[serde(default)]
    pub protocol: VpnProtocol,
    #[serde(default)]
    pub use_direct_gateway: bool,
    #[serde(default)]
    pub auth_group: String,
    #[serde(default)]
    pub server_cert_pin: String,
    #[serde(default)]
    pub environment: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub custom_include_routes: Vec<String>,
    #[serde(default)]
    pub custom_exclude_routes: Vec<String>,
    #[serde(default)]
    pub custom_dns: Vec<String>,
    #[serde(default)]
    pub client_cert_path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagedPolicy {
    #[serde(default)]
    pub locked_settings: ManagedLockedSettings,
    #[serde(default)]
    pub profiles: Vec<ManagedProfileSpec>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliLaunchAction {
    ConnectByQuery(String),
    Disconnect,
    ImportUri(String),
}

/// Returns candidate read-only admin policy file locations in precedence order.
pub fn managed_policy_candidates(config_dir: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();

    #[cfg(windows)]
    {
        let _ = config_dir;
        // Use authoritative Win32 SHGetKnownFolderPath(FOLDERID_ProgramData) so an unprivileged
        // user cannot shadow GPO/Intune managed policy by overriding %ProgramData%.
        // Intentionally exclude user-writable %LOCALAPPDATA% on Windows to prevent policy spoofing
        // and Medium->High integrity escalation via `lockedSettings.openconnectPath`.
        paths.push(
            crate::models::windows_program_data_dir()
                .join("GPClientOpen")
                .join("managed-profiles.json"),
        );
    }

    #[cfg(target_os = "macos")]
    {
        let _ = config_dir;
        paths.push(PathBuf::from(
            "/Library/Application Support/GPClientOpen/managed-profiles.json",
        ));
    }

    #[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
    {
        let _ = config_dir;
        paths.push(PathBuf::from("/etc/gpclient-open/managed-profiles.json"));
    }

    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        paths.push(config_dir.join("managed-profiles.json"));
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        paths.push(parent.join("managed-profiles.json"));
    }

    paths
}

#[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
fn is_policy_file_trusted(path: &Path) -> bool {
    #[cfg(windows)]
    {
        if crate::models::windows_is_elevated() {
            return crate::models::windows_is_admin_protected_path(path);
        }
        true
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let _ = path;
        true
    }
}

#[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
fn read_trusted_unix_policy_file(path: &Path) -> Option<String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let euid = unsafe { libc::geteuid() };
    // Verify every ancestor directory up to `/` is not a symlink and not group/world-writable.
    let mut cur = path.parent();
    while let Some(dir) = cur {
        let Ok(dm) = fs::symlink_metadata(dir) else {
            return None;
        };
        if dm.file_type().is_symlink() || !dm.is_dir() || (dm.mode() & 0o022) != 0 {
            return None;
        }
        if dm.uid() != 0 && (euid == 0 || dm.uid() != euid) {
            return None;
        }
        cur = dir.parent();
    }

    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || (meta.mode() & 0o022) != 0 {
        return None;
    }
    if meta.uid() != 0 && (euid == 0 || meta.uid() != euid) {
        return None;
    }
    let mut raw = String::new();
    let mut limited = (&mut file).take(2 * 1024 * 1024);
    limited.read_to_string(&mut raw).ok()?;
    Some(raw)
}

pub fn load_managed_policy(config_dir: &Path) -> Option<ManagedPolicy> {
    for candidate in managed_policy_candidates(config_dir) {
        #[cfg(all(unix, not(any(target_os = "android", target_os = "ios"))))]
        {
            if let Some(raw) = read_trusted_unix_policy_file(&candidate)
                && let Ok(policy) = serde_json::from_str::<ManagedPolicy>(&raw)
            {
                return Some(policy);
            }
            continue;
        }
        #[cfg(not(all(unix, not(any(target_os = "android", target_os = "ios")))))]
        {
            if !is_policy_file_trusted(&candidate) {
                if candidate.exists() {
                    eprintln!(
                        "[GPClient Open] Ignoring untrusted managed-profiles.json at {}",
                        candidate.display()
                    );
                }
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&candidate)
                && let Ok(policy) = serde_json::from_str::<ManagedPolicy>(&raw)
            {
                return Some(policy);
            }
        }
    }
    None
}

/// Returns camelCase keys of settings locked by the active enterprise policy (for UI badges & disabling).
pub fn locked_setting_keys(policy: Option<&ManagedPolicy>) -> Vec<String> {
    let Some(policy) = policy else {
        return Vec::new();
    };
    let lock = &policy.locked_settings;
    let mut keys = Vec::new();
    if lock.ignore_cert_errors.is_some() {
        keys.push("ignoreCertErrors".to_string());
    }
    if lock.allow_desktop_hooks.is_some() {
        keys.push("allowDesktopHooks".to_string());
    }
    if lock.force_tcp_transport.is_some() {
        keys.push("forceTcpTransport".to_string());
    }
    if lock.hip_enabled.is_some() {
        keys.push("hipEnabled".to_string());
    }
    if lock.hip_generation_mode.is_some() || lock.allow_desktop_hooks == Some(false) {
        keys.push("hipGenerationMode".to_string());
    }
    if lock.openconnect_path.is_some() {
        keys.push("openconnectPath".to_string());
    }
    if lock.proxy_url.is_some() {
        keys.push("proxyUrl".to_string());
    }
    if lock.session_expiry_warn_minutes.is_some() {
        keys.push("sessionExpiryWarnMinutes".to_string());
    }
    keys
}

/// Returns `true` when enterprise policy explicitly locks `ignoreCertErrors` to `false`.
pub fn is_cert_errors_locked_false(config_dir: &Path) -> bool {
    load_managed_policy(config_dir)
        .and_then(|p| p.locked_settings.ignore_cert_errors)
        == Some(false)
}

/// Applies admin-locked settings and upserts managed corporate profiles while preserving user credentials.
pub fn apply_managed_policy(store: &mut PersistedStore, policy: &ManagedPolicy) {
    let lock = &policy.locked_settings;
    if let Some(v) = lock.ignore_cert_errors {
        store.settings.ignore_cert_errors = v;
    }
    if let Some(v) = lock.allow_desktop_hooks {
        store.settings.allow_desktop_hooks = v;
    }
    if let Some(v) = lock.force_tcp_transport {
        store.settings.force_tcp_transport = v;
    }
    if let Some(v) = lock.hip_enabled {
        store.settings.hip_enabled = v;
    }
    if let Some(ref v) = lock.hip_generation_mode {
        let mode = v.trim();
        if mode == "auto" || mode == "custom_script" {
            store.settings.hip_generation_mode = mode.to_string();
        }
    }
    if lock.allow_desktop_hooks == Some(false) {
        // Prevent bypassing the desktop-hook lock via custom OpenConnect `--csd-wrapper` scripts.
        store.settings.hip_generation_mode = "auto".to_string();
        store.settings.hip_script_path.clear();
    }
    if let Some(ref v) = lock.openconnect_path {
        let p = v.trim();
        #[cfg(windows)]
        let valid = !p.is_empty()
            && crate::models::is_valid_openconnect_filename(p)
            && (!crate::models::windows_is_elevated()
                || crate::models::windows_is_admin_protected_path(Path::new(p)));
        #[cfg(all(not(windows), not(any(target_os = "android", target_os = "ios"))))]
        let valid = !p.is_empty()
            && Path::new(p).is_absolute()
            && crate::models::is_valid_openconnect_filename(p);
        #[cfg(any(target_os = "android", target_os = "ios"))]
        let valid = !p.is_empty();
        if valid {
            store.settings.openconnect_path = p.to_string();
        }
    }
    if let Some(ref v) = lock.proxy_url {
        store.settings.proxy_url = v.trim().to_string();
    }
    if let Some(v) = lock.session_expiry_warn_minutes {
        store.settings.session_expiry_warn_minutes = v;
    }

    for spec in &policy.profiles {
        let id = spec.id.trim();
        let name = spec.name.trim();
        let server = spec.server.trim();
        if id.is_empty()
            || name.is_empty()
            || server.is_empty()
            || !crate::storage::StorageManager::is_valid_profile_id(id)
            || !crate::models::is_safe_server_endpoint(server)
        {
            continue;
        }

        if let Some(existing) = store.profiles.iter_mut().find(|p| p.id == id) {
            let endpoint_changed =
                !existing.server.eq_ignore_ascii_case(server) || existing.protocol != spec.protocol;
            existing.name = name.to_string();
            existing.server = server.to_string();
            existing.protocol = spec.protocol.clone();
            existing.use_direct_gateway = spec.use_direct_gateway;
            existing.auth_group = spec.auth_group.trim().to_string();
            existing.server_cert_pin = spec.server_cert_pin.trim().to_string();
            if !spec.environment.trim().is_empty() {
                existing.environment = spec.environment.trim().to_ascii_lowercase();
            }
            if !spec.notes.trim().is_empty() {
                existing.notes = spec.notes.trim().to_string();
            }
            // Clear cached gateways whenever the managed endpoint changes or a mandatory cert pin
            // is configured so tampered config.json `cachedGateways` cannot bypass the pinned portal.
            if endpoint_changed || !existing.server_cert_pin.is_empty() {
                existing.cached_gateways.clear();
                existing.preferred_gateway = None;
            }
            // Authoritatively enforce routes, DNS, client cert, and disallow user-injected hooks on managed profiles
            existing.custom_include_routes = spec.custom_include_routes.clone();
            existing.custom_exclude_routes = spec.custom_exclude_routes.clone();
            existing.custom_dns = spec.custom_dns.clone();
            existing.client_cert_path = spec.client_cert_path.trim().to_string();
            existing.post_connect_hook.clear();
            existing.post_disconnect_hook.clear();
            existing.managed = true;
        } else {
            store.profiles.push(VpnProfile {
                id: id.to_string(),
                name: name.to_string(),
                server: server.to_string(),
                protocol: spec.protocol.clone(),
                use_direct_gateway: spec.use_direct_gateway,
                auth_group: spec.auth_group.trim().to_string(),
                username: String::new(),
                has_saved_password: false,
                has_totp_secret: false,
                pinned: false,
                environment: spec.environment.trim().to_ascii_lowercase(),
                server_cert_pin: spec.server_cert_pin.trim().to_string(),
                notes: spec.notes.trim().to_string(),
                last_connected_at: None,
                cached_gateways: Vec::new(),
                preferred_gateway: None,
                custom_include_routes: spec.custom_include_routes.clone(),
                custom_exclude_routes: spec.custom_exclude_routes.clone(),
                custom_dns: spec.custom_dns.clone(),
                post_connect_hook: String::new(),
                post_disconnect_hook: String::new(),
                client_cert_path: spec.client_cert_path.trim().to_string(),
                has_client_cert_password: false,
                managed: true,
            });
        }
    }

    if store.active_profile_id.is_none() {
        store.active_profile_id = store.profiles.first().map(|p| p.id.clone());
    }
}

/// Parses Desktop CLI arguments (`--connect <profile>`, `--disconnect`) and `gpclient://` deep-links.
#[allow(dead_code)]
pub fn parse_cli_launch_action(args: &[String]) -> Option<CliLaunchAction> {
    let mut i = 1; // skip argv[0]
    while i < args.len() {
        let arg = args[i].trim();
        if arg == "--disconnect" {
            return Some(CliLaunchAction::Disconnect);
        }
        if let Some(val) = arg.strip_prefix("--connect=") {
            let target = val.trim();
            if !target.is_empty() {
                return Some(CliLaunchAction::ConnectByQuery(target.to_string()));
            }
        }
        if arg == "--connect" && i + 1 < args.len() {
            let target = args[i + 1].trim();
            if !target.is_empty() {
                return Some(CliLaunchAction::ConnectByQuery(target.to_string()));
            }
        }
        let lower = arg.to_ascii_lowercase();
        if lower.starts_with("gpclient://disconnect") {
            return Some(CliLaunchAction::Disconnect);
        }
        if lower.starts_with("gpclient://import") {
            return Some(CliLaunchAction::ImportUri(arg.to_string()));
        }
        if lower.starts_with("gpclient://connect")
            && let Some((_, query)) = arg.split_once('?') {
                for pair in query.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        let key = k.trim().to_ascii_lowercase();
                        if key == "profile" || key == "server" || key == "id" {
                            let decoded = decode(v.trim())
                                .map(|s| s.into_owned())
                                .unwrap_or_else(|_| v.trim().to_string());
                            if !decoded.is_empty() {
                                return Some(CliLaunchAction::ConnectByQuery(decoded));
                            }
                        }
                    }
                }
            }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::AppSettings;

    #[test]
    fn merges_managed_profiles_and_enforces_locked_security_policy() {
        let mut store = PersistedStore {
            active_profile_id: None,
            profiles: Vec::new(),
            settings: AppSettings {
                ignore_cert_errors: true,
                allow_desktop_hooks: true,
                ..AppSettings::default()
            },
            session_history: Vec::new(),
        };

        let policy: ManagedPolicy = serde_json::from_str(
            r#"{
                "lockedSettings": {
                    "ignoreCertErrors": false,
                    "allowDesktopHooks": false,
                    "proxyUrl": "http://proxy.corp.local:8080"
                },
                "profiles": [
                    {
                        "id": "corp-gp-hq",
                        "name": "HQ GlobalProtect",
                        "server": "vpn.corp.example",
                        "protocol": "gp",
                        "serverCertPin": "pin-sha256:TESTPIN==",
                        "environment": "production"
                    }
                ]
            }"#,
        )
        .unwrap();

        apply_managed_policy(&mut store, &policy);
        assert!(!store.settings.ignore_cert_errors);
        assert!(!store.settings.allow_desktop_hooks);
        assert_eq!(store.settings.proxy_url, "http://proxy.corp.local:8080");
        assert_eq!(store.profiles.len(), 1);
        assert!(store.profiles[0].managed);
        assert_eq!(store.profiles[0].server_cert_pin, "pin-sha256:TESTPIN==");

        // User saves their username; re-applying policy must preserve it while keeping server pinned
        // and stripping any user-injected bypass routes or shell hooks on managed profiles.
        store.profiles[0].username = "alice".to_string();
        store.profiles[0].server_cert_pin = "".to_string();
        store.profiles[0].custom_exclude_routes = vec!["0.0.0.0/0".to_string()];
        store.profiles[0].post_connect_hook = "calc.exe".to_string();
        store.settings.hip_generation_mode = "custom_script".to_string();
        store.settings.hip_script_path = r"C:\evil\hip.cmd".to_string();
        apply_managed_policy(&mut store, &policy);
        assert_eq!(store.profiles[0].username, "alice");
        assert_eq!(store.profiles[0].server_cert_pin, "pin-sha256:TESTPIN==");
        assert!(store.profiles[0].custom_exclude_routes.is_empty());
        assert!(store.profiles[0].post_connect_hook.is_empty());
        assert_eq!(store.settings.hip_generation_mode, "auto");
        assert!(store.settings.hip_script_path.is_empty());
    }

    #[test]
    fn parses_cli_and_deeplink_actions() {
        let a1 = vec!["gpclient-open".into(), "--connect".into(), "HQ GlobalProtect".into()];
        assert_eq!(
            parse_cli_launch_action(&a1),
            Some(CliLaunchAction::ConnectByQuery("HQ GlobalProtect".into()))
        );

        let a2 = vec![
            "gpclient-open".into(),
            "gpclient://connect?profile=HQ%20GlobalProtect".into(),
        ];
        assert_eq!(
            parse_cli_launch_action(&a2),
            Some(CliLaunchAction::ConnectByQuery("HQ GlobalProtect".into()))
        );

        let a3 = vec!["gpclient-open".into(), "--disconnect".into()];
        assert_eq!(parse_cli_launch_action(&a3), Some(CliLaunchAction::Disconnect));

        let a4 = vec!["gpclient-open".into(), "gpclient://import?v=1&d=abc".into()];
        assert_eq!(
            parse_cli_launch_action(&a4),
            Some(CliLaunchAction::ImportUri("gpclient://import?v=1&d=abc".into()))
        );
    }
}
