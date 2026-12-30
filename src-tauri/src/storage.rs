#[cfg(target_os = "android")]
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use chrono::Local;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
use keyring::Entry;
use uuid::Uuid;
use zeroize::Zeroize;

use crate::models::{
    resolve_openconnect_binary, AppSettings, GatewayOption, PersistedStore, SaveProfileInput,
    VpnProfile,
};

#[cfg(not(any(target_os = "android", target_os = "ios")))]
const KEYRING_SERVICE: &str = "org.gpclientopen.vault";

pub struct StorageManager {
    config_dir: PathBuf,
    io_lock: Mutex<()>,
}

impl StorageManager {
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn new() -> Self {
        let base = dirs::data_local_dir()
            .or_else(dirs::config_dir)
            .unwrap_or_else(|| PathBuf::from("."));
        Self::new_with_dir(base.join("GPClientOpen"))
    }

    pub fn new_with_dir(config_dir: PathBuf) -> Self {
        let logs_dir = config_dir.join("logs");
        let _ = fs::create_dir_all(&logs_dir);
        harden_dir_permissions(&config_dir);
        harden_dir_permissions(&logs_dir);
        Self {
            config_dir,
            io_lock: Mutex::new(()),
        }
    }

    #[allow(dead_code)]
    pub fn config_dir(&self) -> &std::path::Path {
        &self.config_dir
    }

    pub fn config_file_path(&self) -> PathBuf {
        self.config_dir.join("config.json")
    }

    pub fn log_file_path(&self) -> PathBuf {
        self.config_dir.join("logs").join("gpclient.log")
    }

    pub fn load_store(&self) -> PersistedStore {
        let path = self.config_file_path();
        if let Ok(raw) = fs::read_to_string(&path)
            && let Ok(mut parsed) = serde_json::from_str::<PersistedStore>(&raw) {
                let mut needs_save = false;
                if parsed.settings.openconnect_path.trim().is_empty()
                    || !std::path::Path::new(&parsed.settings.openconnect_path).is_file()
                {
                    let resolved = resolve_openconnect_binary();
                    if resolved != parsed.settings.openconnect_path {
                        parsed.settings.openconnect_path = resolved;
                        needs_save = true;
                    }
                }
                if parsed.settings.host_id.trim().is_empty() {
                    parsed.settings.host_id = Uuid::new_v4().to_string();
                    needs_save = true;
                }
                if needs_save {
                    let _ = self.save_store(&parsed);
                }
                #[cfg(target_os = "android")]
                {
                    let vault_res = {
                        let _guard = self.io_lock.lock().unwrap();
                        self.load_mobile_vault_strict()
                    };
                    if let Ok(mut map) = vault_res {
                        for p in &mut parsed.profiles {
                            p.has_saved_password = map
                                .get(&p.id)
                                .is_some_and(|v| !v.is_empty());
                            p.has_totp_secret = map
                                .get(&format!("{}:totp_secret", p.id))
                                .is_some_and(|v| !v.is_empty());
                            p.has_client_cert_password = map
                                .get(&format!("{}:cert_pass", p.id))
                                .is_some_and(|v| !v.is_empty());
                        }
                        for v in map.values_mut() {
                            v.zeroize();
                        }
                    }
                    // If the hardware Keystore is transiently locked (e.g. Direct Boot / locked screen),
                    // preserve the persisted boolean flags instead of resetting all profiles to `false`.
                }
                #[cfg(not(target_os = "android"))]
                for p in &mut parsed.profiles {
                    p.has_saved_password = self.has_password(&p.id);
                    p.has_totp_secret = self.has_totp_secret(&p.id);
                    p.has_client_cert_password = self.has_client_cert_password(&p.id);
                }
                if let Some(policy) = crate::managed_policy::load_managed_policy(&self.config_dir) {
                    crate::managed_policy::apply_managed_policy(&mut parsed, &policy);
                }
                return parsed;
            }

        // Clean first-run empty profile list; users add their own VPN servers via the UI.
        let mut store = PersistedStore {
            active_profile_id: None,
            profiles: Vec::new(),
            settings: AppSettings::default(),
            session_history: Vec::new(),
        };
        if let Some(policy) = crate::managed_policy::load_managed_policy(&self.config_dir) {
            crate::managed_policy::apply_managed_policy(&mut store, &policy);
        }
        let _ = self.save_store(&store);
        store
    }

    pub fn save_store(&self, store: &PersistedStore) -> Result<(), String> {
        let _guard = self.io_lock.lock().unwrap();
        fs::create_dir_all(&self.config_dir).map_err(|e| e.to_string())?;
        harden_dir_permissions(&self.config_dir);
        let path = self.config_file_path();
        let json = serde_json::to_string_pretty(store).map_err(|e| e.to_string())?;
        atomic_write_private(&path, json.as_bytes())
    }

    pub fn save_profile(&self, store: &mut PersistedStore, input: SaveProfileInput) -> Result<VpnProfile, String> {
        let name = input.name.trim().to_string();
        let server = input.server.trim().to_string();
        if name.is_empty() {
            return Err("Profile name cannot be empty.".to_string());
        }
        if server.is_empty() {
            return Err("Server address cannot be empty.".to_string());
        }

        let id = input
            .id
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| Uuid::new_v4().to_string());

        if let Some(mut pwd) = input.password {
            let res = if store.settings.remember_passwords && !pwd.is_empty() {
                self.set_password(&id, &pwd)
            } else if pwd.is_empty() {
                let _ = self.delete_password(&id);
                Ok(())
            } else {
                Ok(())
            };
            pwd.zeroize();
            res?;
        }

        if let Some(mut totp_raw) = input.totp_secret {
            let res = {
                let trimmed = totp_raw.trim();
                if trimmed.is_empty() {
                    let _ = self.delete_totp_secret(&id);
                    Ok(())
                } else {
                    match crate::totp::normalize_totp_secret(trimmed) {
                        Ok(mut normalized) => {
                            let r = self.set_totp_secret(&id, &normalized);
                            normalized.zeroize();
                            r
                        }
                        Err(e) => Err(e),
                    }
                }
            };
            totp_raw.zeroize();
            res?;
        }

        if let Some(mut cert_pw) = input.client_cert_password {
            let res = if cert_pw.is_empty() {
                let _ = self.delete_client_cert_password(&id);
                Ok(())
            } else {
                self.set_client_cert_password(&id, &cert_pw)
            };
            cert_pw.zeroize();
            res?;
        }

        let has_saved = self.has_password(&id);
        let has_totp = self.has_totp_secret(&id);
        let has_cert_pw = self.has_client_cert_password(&id);
        let existing_profile = store.profiles.iter().find(|p| p.id == id);
        let is_managed = existing_profile.map(|p| p.managed).unwrap_or(false);
        let existing_last = existing_profile.and_then(|p| p.last_connected_at.clone());
        let pinned = input
            .pinned
            .unwrap_or_else(|| existing_profile.map(|p| p.pinned).unwrap_or(false));
        let same_endpoint = is_managed
            || existing_profile
                .map(|p| p.server.eq_ignore_ascii_case(&server) && p.protocol == input.protocol)
                .unwrap_or(false);
        let (cached_gateways, preferred_gateway) = if same_endpoint {
            (
                existing_profile
                    .map(|p| p.cached_gateways.clone())
                    .unwrap_or_default(),
                existing_profile.and_then(|p| p.preferred_gateway.clone()),
            )
        } else {
            let _ = self.delete_portal_cookie(&id);
            (Vec::new(), None)
        };

        let clean_vec = |items: Vec<String>| -> Vec<String> {
            items
                .into_iter()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        };

        let profile = if let Some(existing) = existing_profile.filter(|p| p.managed) {
            // Preserve all IT-owned attributes on managed profiles even if managed-profiles.json
            // is transiently unavailable; only user-owned credentials, username, and pin flag update.
            VpnProfile {
                id: existing.id.clone(),
                name: existing.name.clone(),
                server: existing.server.clone(),
                protocol: existing.protocol.clone(),
                use_direct_gateway: existing.use_direct_gateway,
                auth_group: existing.auth_group.clone(),
                username: if store.settings.remember_usernames {
                    input.username.trim().to_string()
                } else {
                    String::new()
                },
                has_saved_password: has_saved,
                has_totp_secret: has_totp,
                pinned,
                environment: existing.environment.clone(),
                server_cert_pin: existing.server_cert_pin.clone(),
                notes: existing.notes.clone(),
                last_connected_at: existing_last,
                cached_gateways,
                preferred_gateway,
                custom_include_routes: existing.custom_include_routes.clone(),
                custom_exclude_routes: existing.custom_exclude_routes.clone(),
                custom_dns: existing.custom_dns.clone(),
                post_connect_hook: String::new(),
                post_disconnect_hook: String::new(),
                client_cert_path: existing.client_cert_path.clone(),
                has_client_cert_password: has_cert_pw,
                managed: true,
            }
        } else {
            VpnProfile {
                id: id.clone(),
                name,
                server,
                protocol: input.protocol,
                use_direct_gateway: input.use_direct_gateway,
                auth_group: input.auth_group.trim().to_string(),
                username: if store.settings.remember_usernames {
                    input.username.trim().to_string()
                } else {
                    String::new()
                },
                has_saved_password: has_saved,
                has_totp_secret: has_totp,
                pinned,
                environment: input.environment.trim().to_ascii_lowercase(),
                server_cert_pin: input.server_cert_pin.trim().to_string(),
                notes: input.notes.trim().to_string(),
                last_connected_at: existing_last,
                cached_gateways,
                preferred_gateway,
                custom_include_routes: clean_vec(input.custom_include_routes),
                custom_exclude_routes: clean_vec(input.custom_exclude_routes),
                custom_dns: clean_vec(input.custom_dns),
                post_connect_hook: input.post_connect_hook.trim().to_string(),
                post_disconnect_hook: input.post_disconnect_hook.trim().to_string(),
                client_cert_path: input.client_cert_path.trim().to_string(),
                has_client_cert_password: has_cert_pw,
                managed: false,
            }
        };

        if let Some(pos) = store.profiles.iter().position(|p| p.id == id) {
            store.profiles[pos] = profile.clone();
        } else {
            store.profiles.push(profile.clone());
        }

        if let Some(policy) = crate::managed_policy::load_managed_policy(&self.config_dir) {
            crate::managed_policy::apply_managed_policy(store, &policy);
        }

        let effective = store
            .profiles
            .iter()
            .find(|p| p.id == id)
            .cloned()
            .unwrap_or(profile);

        if store.active_profile_id.is_none() {
            store.active_profile_id = Some(id);
        }

        self.save_store(store)?;
        Ok(effective)
    }

    pub fn delete_profile(&self, store: &mut PersistedStore, profile_id: &str) -> Result<(), String> {
        if store
            .profiles
            .iter()
            .any(|p| p.id == profile_id && p.managed)
        {
            return Err("Managed corporate VPN profiles cannot be deleted.".to_string());
        }
        let _ = self.delete_password(profile_id);
        let _ = self.delete_portal_cookie(profile_id);
        let _ = self.delete_totp_secret(profile_id);
        let _ = self.delete_client_cert_password(profile_id);
        store.profiles.retain(|p| p.id != profile_id);
        if store.active_profile_id.as_deref() == Some(profile_id) {
            store.active_profile_id = store.profiles.first().map(|p| p.id.clone());
        }
        self.save_store(store)
    }

    pub fn toggle_profile_pin(&self, store: &mut PersistedStore, profile_id: &str) -> Result<(), String> {
        if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.pinned = !p.pinned;
            self.save_store(store)?;
        }
        Ok(())
    }

    pub fn duplicate_profile(
        &self,
        store: &mut PersistedStore,
        profile_id: &str,
        suffix: &str,
    ) -> Result<VpnProfile, String> {
        let src = store
            .profiles
            .iter()
            .find(|p| p.id == profile_id)
            .cloned()
            .ok_or_else(|| "Selected VPN profile was not found.".to_string())?;

        if src.managed {
            return Err("Managed corporate VPN profiles cannot be duplicated.".to_string());
        }

        let new_id = Uuid::new_v4().to_string();
        let clean_suffix = suffix.trim();
        let new_name = if clean_suffix.is_empty() {
            format!("{} (Copy)", src.name)
        } else {
            format!("{} ({clean_suffix})", src.name)
        };

        let mut has_saved_password = false;
        if let Some(mut pw) = self.get_password(profile_id) {
            if self.set_password(&new_id, &pw).is_ok() {
                has_saved_password = true;
            }
            pw.zeroize();
        }
        let mut has_totp_secret = false;
        if let Some(mut totp) = self.get_totp_secret(profile_id) {
            if self.set_totp_secret(&new_id, &totp).is_ok() {
                has_totp_secret = true;
            }
            totp.zeroize();
        }
        let mut has_client_cert_password = false;
        if let Some(mut cpw) = self.get_client_cert_password(profile_id) {
            if self.set_client_cert_password(&new_id, &cpw).is_ok() {
                has_client_cert_password = true;
            }
            cpw.zeroize();
        }

        let cloned = VpnProfile {
            id: new_id.clone(),
            name: new_name,
            server: src.server,
            protocol: src.protocol,
            use_direct_gateway: src.use_direct_gateway,
            auth_group: src.auth_group,
            username: src.username,
            has_saved_password,
            has_totp_secret,
            pinned: false,
            environment: src.environment,
            server_cert_pin: src.server_cert_pin,
            notes: src.notes,
            last_connected_at: None,
            cached_gateways: src.cached_gateways,
            preferred_gateway: src.preferred_gateway,
            custom_include_routes: src.custom_include_routes,
            custom_exclude_routes: src.custom_exclude_routes,
            custom_dns: src.custom_dns,
            post_connect_hook: src.post_connect_hook,
            post_disconnect_hook: src.post_disconnect_hook,
            client_cert_path: src.client_cert_path,
            has_client_cert_password,
            managed: false,
        };

        store.profiles.push(cloned.clone());
        store.active_profile_id = Some(new_id);
        self.save_store(store)?;
        Ok(cloned)
    }

    pub fn update_profile_cached_gateways(
        &self,
        store: &mut PersistedStore,
        profile_id: &str,
        gateways: Vec<GatewayOption>,
        preferred_gateway: Option<String>,
    ) -> Result<bool, String> {
        if gateways.is_empty() {
            let _ = self.delete_portal_cookie(profile_id);
        }
        if let Some(p) = store.profiles.iter_mut().find(|p| p.id == profile_id) {
            p.cached_gateways = gateways;
            p.preferred_gateway = preferred_gateway;
            self.save_store(store)?;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn reset_settings_preserving_data(&self, store: &mut PersistedStore) -> Result<AppSettings, String> {
        let preserved_cert_enabled = store.settings.client_cert_enabled;
        let preserved_cert_path = store.settings.client_cert_path.clone();
        let preserved_lang = store.settings.language.clone();
        let preserved_host_id = store.settings.host_id.clone();

        let mut fresh = AppSettings {
            client_cert_enabled: preserved_cert_enabled,
            client_cert_path: preserved_cert_path,
            language: preserved_lang,
            ..AppSettings::default()
        };
        if !preserved_host_id.trim().is_empty() {
            fresh.host_id = preserved_host_id;
        }

        store.settings = fresh.clone();
        self.save_store(store)?;
        Ok(fresh)
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn set_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        let entry = Entry::new(KEYRING_SERVICE, profile_id).map_err(|e| e.to_string())?;
        entry.set_password(password).map_err(|e| e.to_string())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn get_password(&self, profile_id: &str) -> Option<String> {
        let entry = Entry::new(KEYRING_SERVICE, profile_id).ok()?;
        entry.get_password().ok().filter(|s| !s.is_empty())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn has_password(&self, profile_id: &str) -> bool {
        self.get_password(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn delete_password(&self, profile_id: &str) -> Result<(), String> {
        let entry = Entry::new(KEYRING_SERVICE, profile_id).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn set_portal_cookie(&self, profile_id: &str, cookie: &str) -> Result<(), String> {
        let key = format!("{profile_id}:gp_portal_cookie");
        let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
        entry.set_password(cookie).map_err(|e| e.to_string())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn get_portal_cookie(&self, profile_id: &str) -> Option<String> {
        let key = format!("{profile_id}:gp_portal_cookie");
        let entry = Entry::new(KEYRING_SERVICE, &key).ok()?;
        entry.get_password().ok().filter(|s| !s.is_empty())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn delete_portal_cookie(&self, profile_id: &str) -> Result<(), String> {
        let key = format!("{profile_id}:gp_portal_cookie");
        let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn set_totp_secret(&self, profile_id: &str, secret: &str) -> Result<(), String> {
        let key = format!("{profile_id}:totp_secret");
        let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
        entry.set_password(secret).map_err(|e| e.to_string())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn get_totp_secret(&self, profile_id: &str) -> Option<String> {
        let key = format!("{profile_id}:totp_secret");
        let entry = Entry::new(KEYRING_SERVICE, &key).ok()?;
        entry.get_password().ok().filter(|s| !s.is_empty())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn has_totp_secret(&self, profile_id: &str) -> bool {
        self.get_totp_secret(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn delete_totp_secret(&self, profile_id: &str) -> Result<(), String> {
        let key = format!("{profile_id}:totp_secret");
        let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn set_client_cert_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        let key = format!("{profile_id}:cert_pass");
        let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
        entry.set_password(password).map_err(|e| e.to_string())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn get_client_cert_password(&self, profile_id: &str) -> Option<String> {
        let key = format!("{profile_id}:cert_pass");
        let entry = Entry::new(KEYRING_SERVICE, &key).ok()?;
        entry.get_password().ok().filter(|s| !s.is_empty())
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn has_client_cert_password(&self, profile_id: &str) -> bool {
        self.get_client_cert_password(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn delete_client_cert_password(&self, profile_id: &str) -> Result<(), String> {
        let key = format!("{profile_id}:cert_pass");
        let entry = Entry::new(KEYRING_SERVICE, &key).map_err(|e| e.to_string())?;
        match entry.delete_credential() {
            Ok(_) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    // Mobile hardware-backed AndroidKeyStore AES-256-GCM vault (Android)
    #[cfg(target_os = "android")]
    fn mobile_vault_path(&self) -> PathBuf {
        self.config_dir.join("vault.json")
    }

    /// Reads and decrypts `vault.json`. Fails closed (`Err`) if an encrypted `AKS1:` vault
    /// cannot be decrypted so transient Keystore errors NEVER wipe existing credentials on write.
    #[cfg(target_os = "android")]
    fn load_mobile_vault_strict(&self) -> Result<HashMap<String, String>, String> {
        let path = self.mobile_vault_path();
        let raw = match fs::read_to_string(&path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
            Err(e) => return Err(format!("Failed to read mobile credential vault: {e}")),
        };
        if raw.trim().is_empty() {
            return Ok(HashMap::new());
        }
        let mut decoded = if raw.starts_with("AKS2:") || raw.starts_with("AKS1:") {
            crate::backend::gpst_android::jni_decrypt_vault(&raw)
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    "AndroidKeyStore vault decryption failed; refusing to overwrite existing encrypted vault."
                        .to_string()
                })?
        } else {
            raw
        };
        let parsed = serde_json::from_str::<HashMap<String, String>>(&decoded)
            .map_err(|_| "Mobile credential vault JSON is corrupted; refusing to overwrite.".to_string());
        decoded.zeroize();
        parsed
    }

    #[cfg(target_os = "android")]
    fn load_mobile_vault_readonly(&self) -> HashMap<String, String> {
        let _guard = self.io_lock.lock().unwrap();
        self.load_mobile_vault_strict().unwrap_or_default()
    }

    #[cfg(target_os = "android")]
    fn mutate_mobile_vault<F>(&self, mutate: F) -> Result<(), String>
    where
        F: FnOnce(&mut HashMap<String, String>),
    {
        let _guard = self.io_lock.lock().unwrap();
        let mut map = self.load_mobile_vault_strict()?;
        mutate(&mut map);
        fs::create_dir_all(&self.config_dir).map_err(|e| e.to_string())?;
        harden_dir_permissions(&self.config_dir);
        let mut json = serde_json::to_string(&map).map_err(|e| e.to_string())?;
        for v in map.values_mut() {
            v.zeroize();
        }
        let payload_res = crate::backend::gpst_android::jni_encrypt_vault(&json)
            .filter(|s| (s.starts_with("AKS2:") || s.starts_with("AKS1:")) && s.len() > 16)
            .ok_or_else(|| {
                "Hardware AndroidKeyStore encryption failed; refusing to write plaintext credentials."
                    .to_string()
            });
        json.zeroize();
        let payload = payload_res?;
        let path = self.mobile_vault_path();
        atomic_write_private(&path, payload.as_bytes())
    }

    #[cfg(target_os = "android")]
    pub fn set_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        self.mutate_mobile_vault(|map| {
            map.insert(profile_id.to_string(), password.to_string());
        })
    }

    #[cfg(target_os = "android")]
    pub fn get_password(&self, profile_id: &str) -> Option<String> {
        let mut map = self.load_mobile_vault_readonly();
        let val = map.remove(profile_id).filter(|s| !s.is_empty());
        for v in map.values_mut() {
            v.zeroize();
        }
        val
    }

    #[cfg(target_os = "android")]
    pub fn has_password(&self, profile_id: &str) -> bool {
        self.get_password(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(target_os = "android")]
    pub fn delete_password(&self, profile_id: &str) -> Result<(), String> {
        self.mutate_mobile_vault(|map| {
            map.remove(profile_id);
        })
    }

    #[cfg(target_os = "android")]
    pub fn set_portal_cookie(&self, profile_id: &str, cookie: &str) -> Result<(), String> {
        let key = format!("{profile_id}:gp_portal_cookie");
        self.mutate_mobile_vault(|map| {
            map.insert(key, cookie.to_string());
        })
    }

    #[cfg(target_os = "android")]
    pub fn get_portal_cookie(&self, profile_id: &str) -> Option<String> {
        let mut map = self.load_mobile_vault_readonly();
        let val = map
            .remove(&format!("{profile_id}:gp_portal_cookie"))
            .filter(|s| !s.is_empty());
        for v in map.values_mut() {
            v.zeroize();
        }
        val
    }

    #[cfg(target_os = "android")]
    pub fn delete_portal_cookie(&self, profile_id: &str) -> Result<(), String> {
        let key = format!("{profile_id}:gp_portal_cookie");
        self.mutate_mobile_vault(|map| {
            map.remove(&key);
        })
    }

    #[cfg(target_os = "android")]
    pub fn set_totp_secret(&self, profile_id: &str, secret: &str) -> Result<(), String> {
        let key = format!("{profile_id}:totp_secret");
        self.mutate_mobile_vault(|map| {
            map.insert(key, secret.to_string());
        })
    }

    #[cfg(target_os = "android")]
    pub fn get_totp_secret(&self, profile_id: &str) -> Option<String> {
        let mut map = self.load_mobile_vault_readonly();
        let val = map
            .remove(&format!("{profile_id}:totp_secret"))
            .filter(|s| !s.is_empty());
        for v in map.values_mut() {
            v.zeroize();
        }
        val
    }

    #[cfg(target_os = "android")]
    pub fn has_totp_secret(&self, profile_id: &str) -> bool {
        self.get_totp_secret(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(target_os = "android")]
    pub fn delete_totp_secret(&self, profile_id: &str) -> Result<(), String> {
        let key = format!("{profile_id}:totp_secret");
        self.mutate_mobile_vault(|map| {
            map.remove(&key);
        })
    }

    #[cfg(target_os = "android")]
    pub fn set_client_cert_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        let key = format!("{profile_id}:cert_pass");
        self.mutate_mobile_vault(|map| {
            map.insert(key, password.to_string());
        })
    }

    #[cfg(target_os = "android")]
    pub fn get_client_cert_password(&self, profile_id: &str) -> Option<String> {
        let mut map = self.load_mobile_vault_readonly();
        let val = map
            .remove(&format!("{profile_id}:cert_pass"))
            .filter(|s| !s.is_empty());
        for v in map.values_mut() {
            v.zeroize();
        }
        val
    }

    #[cfg(target_os = "android")]
    pub fn has_client_cert_password(&self, profile_id: &str) -> bool {
        self.get_client_cert_password(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(target_os = "android")]
    pub fn delete_client_cert_password(&self, profile_id: &str) -> Result<(), String> {
        let key = format!("{profile_id}:cert_pass");
        self.mutate_mobile_vault(|map| {
            map.remove(&key);
        })
    }

    // iOS fail-closed App Group hardware Keychain vault via IosSecurityBridge.swift C-ABI
    #[cfg(target_os = "ios")]
    pub fn set_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_set(profile_id, password)
    }

    #[cfg(target_os = "ios")]
    pub fn get_password(&self, profile_id: &str) -> Option<String> {
        crate::backend::ios_ffi::ios_keychain_get(profile_id).filter(|s| !s.is_empty())
    }

    #[cfg(target_os = "ios")]
    pub fn has_password(&self, profile_id: &str) -> bool {
        self.get_password(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(target_os = "ios")]
    pub fn delete_password(&self, profile_id: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_delete(profile_id)
    }

    #[cfg(target_os = "ios")]
    pub fn set_portal_cookie(&self, profile_id: &str, cookie: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_set(&format!("{profile_id}:gp_portal_cookie"), cookie)
    }

    #[cfg(target_os = "ios")]
    pub fn get_portal_cookie(&self, profile_id: &str) -> Option<String> {
        crate::backend::ios_ffi::ios_keychain_get(&format!("{profile_id}:gp_portal_cookie"))
            .filter(|s| !s.is_empty())
    }

    #[cfg(target_os = "ios")]
    pub fn delete_portal_cookie(&self, profile_id: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_delete(&format!("{profile_id}:gp_portal_cookie"))
    }

    #[cfg(target_os = "ios")]
    pub fn set_totp_secret(&self, profile_id: &str, secret: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_set(&format!("{profile_id}:totp_secret"), secret)
    }

    #[cfg(target_os = "ios")]
    pub fn get_totp_secret(&self, profile_id: &str) -> Option<String> {
        crate::backend::ios_ffi::ios_keychain_get(&format!("{profile_id}:totp_secret"))
            .filter(|s| !s.is_empty())
    }

    #[cfg(target_os = "ios")]
    pub fn has_totp_secret(&self, profile_id: &str) -> bool {
        self.get_totp_secret(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(target_os = "ios")]
    pub fn delete_totp_secret(&self, profile_id: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_delete(&format!("{profile_id}:totp_secret"))
    }

    #[cfg(target_os = "ios")]
    pub fn set_client_cert_password(&self, profile_id: &str, password: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_set(&format!("{profile_id}:cert_pass"), password)
    }

    #[cfg(target_os = "ios")]
    pub fn get_client_cert_password(&self, profile_id: &str) -> Option<String> {
        crate::backend::ios_ffi::ios_keychain_get(&format!("{profile_id}:cert_pass"))
            .filter(|s| !s.is_empty())
    }

    #[cfg(target_os = "ios")]
    pub fn has_client_cert_password(&self, profile_id: &str) -> bool {
        self.get_client_cert_password(profile_id)
            .map(zeroize::Zeroizing::new)
            .is_some()
    }

    #[cfg(target_os = "ios")]
    pub fn delete_client_cert_password(&self, profile_id: &str) -> Result<(), String> {
        crate::backend::ios_ffi::ios_keychain_delete(&format!("{profile_id}:cert_pass"))
    }

    pub fn append_log_line(&self, level: &str, message: &str) {
        const MAX_LOG_BYTES: u64 = 5 * 1024 * 1024;
        let _guard = self.io_lock.lock().unwrap();
        let log_path = self.log_file_path();
        if let Some(parent) = log_path.parent() {
            let _ = fs::create_dir_all(parent);
            harden_dir_permissions(parent);
        }
        if let Ok(sm) = fs::symlink_metadata(&log_path) {
            if sm.file_type().is_symlink() {
                return;
            }
            if sm.len() >= MAX_LOG_BYTES {
                let rotated = log_path.with_extension("log.1");
                if fs::rename(&log_path, &rotated).is_err() {
                    // On Windows, fs::rename fails if destination already exists.
                    let _ = fs::remove_file(&rotated);
                    let _ = fs::rename(&log_path, &rotated);
                }
                harden_file_permissions(&rotated);
            }
        }
        let clean = crate::diagnostics::scrub_sensitive_line(message);
        let mut opts = fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(mut file) = opts.open(&log_path) {
            harden_file_permissions(&log_path);
            let ts = Local::now().format("%Y-%m-%d %H:%M:%S");
            let _ = writeln!(file, "[{ts}] [{level}] {clean}");
        }
    }
}

fn atomic_write_private(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Target storage path has no parent directory.".to_string())?;
    let stem = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("state");
    let tmp_path = parent.join(format!(".{stem}.tmp.{}", Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        harden_file_permissions(&tmp_path);
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }

    if let Err(rename_err) = fs::rename(&tmp_path, path) {
        // On Windows, fs::rename may fail if destination exists; preserve original in a `.bak`
        // file before swapping so a failed rename never loses user configuration.
        #[cfg(windows)]
        {
            let _ = rename_err;
            let bak_path = parent.join(format!(".{stem}.bak.{}", Uuid::new_v4()));
            let backed_up = path.exists() && fs::rename(path, &bak_path).is_ok();
            if let Err(retry_err) = fs::rename(&tmp_path, path) {
                if backed_up {
                    let _ = fs::rename(&bak_path, path);
                }
                let _ = fs::remove_file(&tmp_path);
                return Err(format!("Failed to replace {}: {retry_err}", path.display()));
            }
            if backed_up {
                let _ = fs::remove_file(&bak_path);
            }
        }
        #[cfg(not(windows))]
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("Failed to replace {}: {rename_err}", path.display()));
        }
    }
    harden_file_permissions(path);
    Ok(())
}

fn harden_dir_permissions(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn harden_file_permissions(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}
