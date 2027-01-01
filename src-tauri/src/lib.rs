mod backend;
mod commands;
#[cfg(desktop)]
mod desktop_os;
mod diagnostics;
mod embedded_openconnect;
mod managed_policy;
mod models;
mod storage;
mod totp;

use std::sync::{Arc, Mutex};
#[cfg(desktop)]
use tauri::image::Image;
#[cfg(desktop)]
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
#[cfg(desktop)]
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager};
#[cfg(desktop)]
use tauri::WindowEvent;

use backend::PlatformBackend;
use backend::VpnBackend;
use commands::AppState;
use models::VpnState;
use storage::StorageManager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init());

    #[cfg(desktop)]
    let builder = builder
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build());

    let builder = builder
        .setup(move |app| {
            #[cfg(any(target_os = "android", target_os = "ios"))]
            let storage = {
                let data_dir = app
                    .path()
                    .app_data_dir()
                    .unwrap_or_else(|_| std::path::PathBuf::from("."));
                Arc::new(StorageManager::new_with_dir(data_dir.join("GPClientOpen")))
            };

            #[cfg(not(any(target_os = "android", target_os = "ios")))]
            let storage = Arc::new(StorageManager::new());

            let persisted = storage.load_store();
            #[cfg(desktop)]
            let initial_settings = persisted.settings.clone();
            let backend = PlatformBackend::new(Arc::clone(&storage));

            let app_state = AppState {
                storage,
                store: Mutex::new(persisted),
                backend: Arc::clone(&backend),
                latest_diagnostics: Mutex::new(None),
            };
            app.manage(app_state);

            #[cfg(desktop)]
            {
                // Sweep any stale Windows NRPT split-DNS rules left behind by a prior crash/power loss.
                #[cfg(windows)]
                backend::openconnect::cleanup_stale_windows_nrpt_rules_async();

                let args: Vec<String> = std::env::args().collect();
                let start_hidden = args.iter().any(|a| a == "--minimized")
                    || (initial_settings.on_manual_launch == "minimized"
                        && !args.iter().any(|a| a == "--show"));
                if start_hidden
                    && let Some(win) = app.get_webview_window("main") {
                        let _ = win.hide();
                    }
                desktop_os::sync_global_shortcut(
                    app.handle(),
                    initial_settings.global_shortcut_enabled,
                    &initial_settings.global_shortcut,
                );
            }

            #[cfg(target_os = "android")]
            backend::gpst_android::register_sms_app_handle(app.handle().clone());

            let handle_state = app.handle().clone();
            let handle_log = app.handle().clone();
            let handle_cache = app.handle().clone();
            let handle_hip = app.handle().clone();
            let handle_session = app.handle().clone();
            #[cfg(desktop)]
            let prev_vpn_state = Mutex::new(VpnState::Disconnected);
            #[cfg(target_os = "android")]
            let saml_activity_launched = std::sync::atomic::AtomicBool::new(false);

            backend.set_callbacks(
                Arc::new(move |snapshot| {
                    #[cfg(desktop)]
                    {
                        let prev = {
                            let mut guard = prev_vpn_state.lock().unwrap_or_else(|e| e.into_inner());
                            let old = guard.clone();
                            *guard = snapshot.state.clone();
                            old
                        };

                        if prev != snapshot.state
                            && let Some(st) = handle_state.try_state::<AppState>() {
                                let (notify_enabled, is_tr) = {
                                    let store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                                    (
                                        store.settings.desktop_notifications,
                                        store.settings.language.eq_ignore_ascii_case("tr"),
                                    )
                                };
                                if notify_enabled {
                                    match (&prev, &snapshot.state) {
                                        (_, VpnState::Connected) => {
                                            let body = if is_tr {
                                                format!("Bağlandı: {} ({})", snapshot.active_server, snapshot.assigned_ip)
                                            } else {
                                                format!("Connected: {} ({})", snapshot.active_server, snapshot.assigned_ip)
                                            };
                                            desktop_os::send_desktop_notification(&handle_state, "GPClient Open", &body);
                                        }
                                        (VpnState::Connected, VpnState::Error) => {
                                            let body = if is_tr {
                                                "VPN bağlantısı beklenmedik şekilde kesildi.".to_string()
                                            } else {
                                                "VPN connection dropped unexpectedly.".to_string()
                                            };
                                            desktop_os::send_desktop_notification(&handle_state, "GPClient Open", &body);
                                        }
                                        (VpnState::Connected, VpnState::Disconnected) => {
                                            let hidden = handle_state
                                                .get_webview_window("main")
                                                .and_then(|w| w.is_visible().ok())
                                                .map(|v| !v)
                                                .unwrap_or(false);
                                            if hidden {
                                                let body = if is_tr {
                                                    "VPN bağlantısı kapatıldı.".to_string()
                                                } else {
                                                    "VPN disconnected.".to_string()
                                                };
                                                desktop_os::send_desktop_notification(&handle_state, "GPClient Open", &body);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                    }

                    #[cfg(desktop)]
                    if matches!(
                        snapshot.state,
                        VpnState::WaitingForSms
                            | VpnState::WaitingForCertApproval
                            | VpnState::WaitingForGatewaySelection
                            | VpnState::WaitingForSaml
                    )
                        && let Some(win) = handle_state.get_webview_window("main") {
                            let _ = win.unminimize();
                            let _ = win.show();
                            let _ = win.set_focus();
                        }

                    #[cfg(desktop)]
                    if snapshot.state == VpnState::WaitingForSaml {
                        if let Some(url_str) = snapshot.pending_saml_url.clone() {
                            let expected_host = snapshot.active_server.clone();
                            let proxy_url = handle_state
                                .try_state::<AppState>()
                                .map(|st| st.store.lock().unwrap_or_else(|e| e.into_inner()).settings.proxy_url.trim().to_string())
                                .filter(|s| !s.is_empty());
                            open_desktop_saml_window(
                                handle_state.clone(),
                                url_str,
                                expected_host,
                                proxy_url,
                            );
                        }
                    } else {
                        close_all_desktop_saml_windows(&handle_state);
                    }

                    #[cfg(target_os = "android")]
                    {
                        if snapshot.state == VpnState::WaitingForSms {
                            let auto_read = handle_state
                                .try_state::<AppState>()
                                .map(|st| st.store.lock().unwrap_or_else(|e| e.into_inner()).settings.auto_read_sms_otp)
                                .unwrap_or(true);
                            if auto_read {
                                backend::gpst_android::jni_start_sms_consent();
                            }
                        } else {
                            backend::gpst_android::jni_stop_sms_consent();
                        }

                        if snapshot.state == VpnState::WaitingForSaml {
                            if !saml_activity_launched.swap(true, std::sync::atomic::Ordering::SeqCst)
                                && let Some(url_str) = snapshot.pending_saml_url.as_deref()
                            {
                                let raw_proxy = handle_state
                                    .try_state::<AppState>()
                                    .map(|st| {
                                        st.store
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .settings
                                            .proxy_url
                                            .trim()
                                            .to_string()
                                    })
                                    .unwrap_or_default();
                                // Validate & normalize proxy upfront in Rust so plaintext credentials
                                // are NEVER placed into an Android Binder Intent and unsupported
                                // proxies fail closed with a clear diagnostic log.
                                let android_proxy_res: Result<String, String> = if raw_proxy.is_empty() {
                                    Ok(String::new())
                                } else {
                                    match backend::gp_auth::validate_proxy_url(&raw_proxy) {
                                        Ok(Some(valid)) => match tauri::Url::parse(&valid) {
                                            Ok(parsed) => {
                                                if !parsed.username().is_empty() || parsed.password().is_some() {
                                                    Err("Android embedded SAML WebView does not support authenticated proxies; refusing to bypass corporate proxy.".to_string())
                                                } else if parsed.scheme() != "http" {
                                                    Err(format!("Android embedded SAML WebView only supports HTTP proxies (got '{}'); refusing to bypass corporate proxy.", parsed.scheme()))
                                                } else if let Some(host) = parsed.host_str() {
                                                    let port = parsed.port().unwrap_or(8080);
                                                    let h = if host.contains(':') && !host.starts_with('[') {
                                                        format!("[{host}]")
                                                    } else {
                                                        host.to_string()
                                                    };
                                                    Ok(format!("http://{h}:{port}"))
                                                } else {
                                                    Err("Corporate proxy URL is missing a host.".to_string())
                                                }
                                            }
                                            Err(_) => Err("Invalid corporate proxy URL for Android SAML WebView.".to_string()),
                                        },
                                        Ok(None) => Ok(String::new()),
                                        Err(e) => Err(e),
                                    }
                                };
                                let launched = match android_proxy_res {
                                    Ok(norm_proxy) => backend::gpst_android::jni_launch_saml_auth(
                                        url_str,
                                        &snapshot.active_server,
                                        &norm_proxy,
                                    ),
                                    Err(reason) => {
                                        if let Some(st) = handle_state.try_state::<AppState>() {
                                            st.storage.append_log_line(
                                                "ERROR",
                                                &format!("[GPClient Open] {reason}"),
                                            );
                                            let _ = handle_state.emit(
                                                "vpn://log",
                                                models::LogEntry {
                                                    timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                                                    level: "ERROR".to_string(),
                                                    message: format!("[GPClient Open] {reason}"),
                                                },
                                            );
                                        }
                                        false
                                    }
                                };
                                if !launched {
                                    saml_activity_launched.store(false, std::sync::atomic::Ordering::SeqCst);
                                    if let Some(st) = handle_state.try_state::<AppState>() {
                                        st.backend.cancel_saml();
                                    }
                                }
                            }
                        } else {
                            saml_activity_launched.store(false, std::sync::atomic::Ordering::SeqCst);
                        }

                        let (tile_code, tile_sub) = match snapshot.state {
                            VpnState::Connected => (
                                2,
                                if !snapshot.assigned_ip.is_empty() {
                                    snapshot.assigned_ip.clone()
                                } else {
                                    snapshot.active_server.clone()
                                },
                            ),
                            VpnState::Connecting
                            | VpnState::WaitingForSms
                            | VpnState::VerifyingSms
                            | VpnState::WaitingForGatewaySelection
                            | VpnState::WaitingForSaml
                            | VpnState::WaitingForCertApproval => (1, snapshot.active_server.clone()),
                            _ => (0, String::new()),
                        };
                        backend::gpst_android::jni_update_tile_state(tile_code, &tile_sub);
                    }

                    let _ = handle_state.emit("vpn://state", snapshot);
                    #[cfg(desktop)]
                    refresh_desktop_tray(&handle_state);
                }),
                Arc::new(move |entry| {
                    let _ = handle_log.emit("vpn://log", entry);
                }),
            );

            backend.set_gateway_cache_callback(Arc::new(move |profile_id, gateways, preferred| {
                let st = handle_cache.state::<AppState>();
                let updated = {
                    let mut store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                    if st
                        .storage
                        .update_profile_cached_gateways(&mut store, &profile_id, gateways, preferred)
                        .unwrap_or(false)
                    {
                        Some(store.clone())
                    } else {
                        None
                    }
                };
                if let Some(next_store) = updated {
                    let _ = handle_cache.emit("vpn://store", next_store);
                }
            }));

            backend.set_hip_callback(Arc::new(move |timestamp| {
                let st = handle_hip.state::<AppState>();
                let next_store = {
                    let mut store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                    store.settings.last_hip_report_at = Some(timestamp);
                    let _ = st.storage.save_store(&store);
                    store.clone()
                };
                let _ = handle_hip.emit("vpn://store", next_store);
            }));

            backend.set_session_callback(Arc::new(move |entry| {
                let st = handle_session.state::<AppState>();
                let next_store = {
                    let mut store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                    store.session_history.insert(0, entry);
                    store.session_history.truncate(30);
                    let _ = st.storage.save_store(&store);
                    store.clone()
                };
                let _ = handle_session.emit("vpn://store", next_store);
            }));

            // Trusted Wi-Fi automation + Desktop session-expiry warning background monitor
            let handle_wifi = app.handle().clone();
            std::thread::spawn(move || {
                let mut last_auto_triggered_ssid: Option<String> = None;
                #[cfg(desktop)]
                let mut last_expiry_warned_session: Option<i64> = None;
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(12));
                    let Some(st) = handle_wifi.try_state::<AppState>() else {
                        continue;
                    };

                    #[cfg(desktop)]
                    {
                        let status = st.backend.status();
                        let (warn_mins, notify_enabled, lang) = {
                            let store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                            (
                                store.settings.session_expiry_warn_minutes,
                                store.settings.desktop_notifications,
                                store.settings.language.clone(),
                            )
                        };
                        if status.state == VpnState::Connected && warn_mins > 0 {
                            if let (Some(conn_ms), Some(exp_ms)) =
                                (status.connected_at_epoch_ms, status.session_expires_at_epoch_ms)
                            {
                                let rem_ms = exp_ms - chrono::Utc::now().timestamp_millis();
                                let warn_window_ms = (warn_mins as i64) * 60_000;
                                if rem_ms > 0
                                    && rem_ms <= warn_window_ms
                                    && last_expiry_warned_session != Some(conn_ms)
                                {
                                    last_expiry_warned_session = Some(conn_ms);
                                    let mins_left = ((rem_ms + 59_999) / 60_000).max(1);
                                    if notify_enabled {
                                        let body = if lang.eq_ignore_ascii_case("tr") {
                                            format!(
                                                "VPN oturumu ~{mins_left} dk içinde sona erecek — yenilemek için GPClient Open'ı açın."
                                            )
                                        } else {
                                            format!(
                                                "VPN session expires in ~{mins_left} min — open GPClient Open to refresh."
                                            )
                                        };
                                        desktop_os::send_desktop_notification(
                                            &handle_wifi,
                                            "GPClient Open",
                                            &body,
                                        );
                                    }
                                }
                            }
                        } else if status.state != VpnState::Connected {
                            last_expiry_warned_session = None;
                        }
                    }

                    let (action, trusted_ssids) = {
                        let store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                        (
                            store.settings.trusted_wifi_action.clone(),
                            store.settings.trusted_wifi_ssids.clone(),
                        )
                    };
                    if action == "none" || trusted_ssids.is_empty() {
                        last_auto_triggered_ssid = None;
                        continue;
                    }
                    let Some(ssid) = commands::detect_current_wifi_ssid() else {
                        continue;
                    };
                    let is_trusted = trusted_ssids
                        .iter()
                        .any(|t| t.trim().eq_ignore_ascii_case(&ssid));
                    let cur_state = st.backend.status().state;

                    if action == "disconnect" && is_trusted && cur_state == VpnState::Connected {
                        let _ = st.backend.disconnect();
                    } else if action == "auto_connect_untrusted"
                        && !is_trusted
                        && cur_state == VpnState::Disconnected
                    {
                        if last_auto_triggered_ssid.as_deref() != Some(ssid.as_str()) {
                            last_auto_triggered_ssid = Some(ssid);
                            let _ = handle_wifi.emit("vpn://quick-connect", true);
                        }
                    } else if is_trusted {
                        last_auto_triggered_ssid = None;
                    }
                }
            });

            #[cfg(desktop)]
            {
                let initial_icon = build_tray_status_icon(&VpnState::Disconnected);
                let show_i = MenuItem::with_id(app, "show", "GPClient Open", true, None::<&str>)?;
                let quit_i = MenuItem::with_id(app, "quit", "Çıkış / Quit", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&show_i, &quit_i])?;

                let tray_builder = TrayIconBuilder::with_id("main-tray")
                    .icon(initial_icon)
                    .menu(&menu)
                    .tooltip("GPClient Open")
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app_handle, event| {
                        let id = event.id.as_ref();
                        if let Some(profile_id) = id.strip_prefix("profile:") {
                            handle_tray_profile_click(app_handle, profile_id.to_string());
                            return;
                        }
                        match id {
                            "show" => {
                                if let Some(win) = app_handle.get_webview_window("main") {
                                    let _ = win.unminimize();
                                    let _ = win.show();
                                    let _ = win.set_focus();
                                }
                            }
                            "copy_ip" => {
                                let st = app_handle.state::<AppState>();
                                let ip = st.backend.status().assigned_ip;
                                if !ip.is_empty() && desktop_os::copy_to_desktop_clipboard(&ip).is_ok() {
                                    let (notif_enabled, lang) = {
                                        let store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                                        (store.settings.desktop_notifications, store.settings.language.clone())
                                    };
                                    if notif_enabled {
                                        let title = if lang.eq_ignore_ascii_case("tr") {
                                            "VPN IP Kopyalandı"
                                        } else {
                                            "VPN IP Copied"
                                        };
                                        desktop_os::send_desktop_notification(app_handle, title, &ip);
                                    }
                                }
                            }
                            "disconnect" => {
                                let st = app_handle.state::<AppState>();
                                let b = Arc::clone(&st.backend);
                                std::thread::spawn(move || {
                                    let _ = b.disconnect();
                                });
                            }
                            "quit" => {
                                desktop_os::clear_desktop_secret_clipboard();
                                let st = app_handle.state::<AppState>();
                                let b = Arc::clone(&st.backend);
                                let app_exit = app_handle.clone();
                                std::thread::spawn(move || {
                                    let _ = b.disconnect();
                                    app_exit.exit(0);
                                });
                            }
                            _ => {}
                        }
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            let app_handle = tray.app_handle();
                            if let Some(win) = app_handle.get_webview_window("main") {
                                let _ = win.unminimize();
                                let _ = win.show();
                                let _ = win.set_focus();
                            }
                        }
                    });

                let _ = tray_builder.build(app)?;
                refresh_desktop_tray(app.handle());

                let cli_args: Vec<String> = std::env::args().collect();
                if let Some(action) = managed_policy::parse_cli_launch_action(&cli_args) {
                    let handle_cli = app.handle().clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(1200));
                        let Some(st) = handle_cli.try_state::<AppState>() else {
                            return;
                        };
                        match action {
                            managed_policy::CliLaunchAction::ConnectByQuery(query) => {
                                let q_low = query.trim().to_ascii_lowercase();
                                let (prof_opt, sets, store_snap) = {
                                    let mut store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                                    let found = store
                                        .profiles
                                        .iter()
                                        .find(|p| {
                                            p.id.eq_ignore_ascii_case(&query)
                                                || p.name.eq_ignore_ascii_case(&query)
                                                || p.server.eq_ignore_ascii_case(&query)
                                                || p.name.to_ascii_lowercase().contains(&q_low)
                                        })
                                        .cloned();
                                    if let Some(ref p) = found {
                                        store.active_profile_id = Some(p.id.clone());
                                        let _ = st.storage.save_store(&store);
                                    }
                                    (found, store.settings.clone(), store.clone())
                                };
                                if let Some(profile) = prof_opt {
                                    let _ = handle_cli.emit("vpn://store", store_snap);
                                    let pw_opt = st.storage.get_password(&profile.id).or_else(|| {
                                        (profile.protocol == models::VpnProtocol::Gp)
                                            .then(String::new)
                                    });
                                    if let Some(pw) = pw_opt {
                                        let pw = zeroize::Zeroizing::new(pw);
                                        let _ = st.backend.connect(&profile, (*pw).clone(), &sets);
                                    }
                                }
                            }
                            managed_policy::CliLaunchAction::Disconnect => {
                                let _ = st.backend.disconnect();
                            }
                            managed_policy::CliLaunchAction::ImportUri(uri) => {
                                let _ = handle_cli.emit("vpn://import-uri", uri);
                            }
                        }
                    });
                } else if initial_settings.auto_connect_on_launch {
                    let handle_autoconnect = app.handle().clone();
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_millis(1200));
                        let Some(st) = handle_autoconnect.try_state::<AppState>() else {
                            return;
                        };
                        if st.backend.status().state != VpnState::Disconnected {
                            return;
                        }
                        let (prof_opt, sets) = {
                            let store = st.store.lock().unwrap_or_else(|e| e.into_inner());
                            let chosen = store
                                .active_profile_id
                                .as_deref()
                                .and_then(|id| store.profiles.iter().find(|p| p.id == id))
                                .or_else(|| store.profiles.iter().find(|p| p.pinned))
                                .or_else(|| store.profiles.first())
                                .cloned();
                            (chosen, store.settings.clone())
                        };
                        if let Some(profile) = prof_opt {
                            let pw_opt = st.storage.get_password(&profile.id).or_else(|| {
                                (profile.protocol == models::VpnProtocol::Gp).then(String::new)
                            });
                            if let Some(pw) = pw_opt {
                                let pw = zeroize::Zeroizing::new(pw);
                                let _ = st.backend.connect(&profile, (*pw).clone(), &sets);
                            }
                        }
                    });
                }
            }

            Ok(())
        });

    #[cfg(desktop)]
    let builder = builder.on_window_event(|window, event| {
        if window.label() != "main" {
            return;
        }
        if let WindowEvent::CloseRequested { api, .. } = event {
            let st = window.state::<AppState>();
            let is_connected = matches!(
                st.backend.status().state,
                VpnState::Connected
                    | VpnState::Connecting
                    | VpnState::Disconnecting
                    | VpnState::WaitingForSms
                    | VpnState::VerifyingSms
                    | VpnState::WaitingForGatewaySelection
                    | VpnState::WaitingForSaml
                    | VpnState::WaitingForCertApproval
            );
            let flyout = st.store.lock().unwrap_or_else(|e| e.into_inner()).settings.system_tray_flyout;
            if is_connected || flyout {
                api.prevent_close();
                let _ = window.hide();
            } else {
                desktop_os::clear_desktop_secret_clipboard();
                let b = Arc::clone(&st.backend);
                std::thread::spawn(move || {
                    let _ = b.disconnect();
                });
            }
        }
    });

    builder
        .invoke_handler(tauri::generate_handler![
            commands::get_initial_state,
            commands::save_profile,
            commands::delete_profile,
            commands::set_active_profile,
            commands::toggle_profile_pin,
            commands::duplicate_profile,
            commands::get_profile_totp_code,
            commands::inspect_server_certificate,
            commands::clear_profile_cert_password,
            commands::probe_gateways_latency,
            commands::clear_profile_password,
            commands::clear_profile_totp,
            commands::clear_profile_gateway_cache,
            commands::update_settings,
            commands::reset_settings,
            commands::connect_vpn,
            commands::disconnect_vpn,
            commands::submit_sms_code,
            commands::consume_pending_quick_connect,
            commands::submit_saml_cookie,
            commands::select_gateway,
            commands::respond_cert_approval,
            commands::get_logs,
            commands::clear_logs,
            commands::preview_hip_report,
            commands::refresh_environment,
            commands::check_for_updates,
            commands::download_and_launch_update,
            commands::save_exported_file,
            commands::copy_secret_to_clipboard,
            commands::clear_secret_clipboard,
            commands::get_profile_password_for_export,
            commands::get_profile_passwords_for_export,
            commands::list_installed_apps,
            commands::check_biometric_available,
            commands::authenticate_biometric,
            commands::get_current_wifi_ssid,
            commands::open_system_vpn_settings,
            commands::run_network_diagnostics,
            commands::clear_session_history,
            commands::export_sanitized_diagnostics,
            commands::launch_openconnect_setup,
            commands::reveal_log_file,
            commands::quit_app,
        ])
        .run(tauri::generate_context!())
        .expect("error while running GPClient Open");
}

#[cfg(desktop)]
pub fn build_tray_status_icon(state: &VpnState) -> Image<'static> {
    const SIZE: usize = 32;
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    let (top_rgb, bot_rgb, rim_rgb): ([f32; 3], [f32; 3], [f32; 3]) = match state {
        VpnState::Connected => ([16.0, 185.0, 129.0], [5.0, 150.0, 105.0], [167.0, 243.0, 208.0]),
        VpnState::Connecting
        | VpnState::WaitingForSms
        | VpnState::VerifyingSms
        | VpnState::WaitingForGatewaySelection
        | VpnState::WaitingForSaml
        | VpnState::WaitingForCertApproval
        | VpnState::Disconnecting => ([245.0, 158.0, 11.0], [217.0, 119.0, 6.0], [254.0, 243.0, 199.0]),
        VpnState::Error => ([239.0, 68.0, 68.0], [185.0, 28.0, 28.0], [254.0, 202.0, 202.0]),
        VpnState::Disconnected => ([100.0, 116.0, 139.0], [71.0, 85.0, 105.0], [203.0, 213.0, 225.0]),
    };

    for y in 0..SIZE {
        for x in 0..SIZE {
            let fx = (x as f32 + 0.5) / SIZE as f32;
            let fy = (y as f32 + 0.5) / SIZE as f32;
            let dx = (fx - 0.5).abs();

            // Shield boundary: clean flat-arched top from y=0.08..0.16, tapered body down to tip at y=0.93
            let in_y = (0.08..=0.93).contains(&fy);
            let half_w = if !in_y {
                0.0
            } else if fy < 0.16 {
                0.42 * (0.65 + 0.35 * ((fy - 0.08) / 0.08))
            } else if fy < 0.54 {
                0.42 - 0.03 * ((fy - 0.16) / 0.38)
            } else {
                let t = (fy - 0.54) / (0.93 - 0.54);
                0.39 * (1.0 - t * t)
            };

            let edge_dist = half_w - dx;
            if !in_y || edge_dist <= -0.025 {
                continue;
            }
            let alpha = ((edge_dist + 0.025) / 0.05).clamp(0.0, 1.0);
            let is_rim = edge_dist < 0.055 || fy < 0.13 || fy > 0.89;

            // Crisp lock / keyhole silhouette in the center of the shield
            let lock_body = dx <= 0.155 && (0.45..=0.69).contains(&fy);
            let shackle_r = ((fx - 0.5).powi(2) + (fy - 0.44).powi(2)).sqrt();
            let lock_shackle = (0.27..=0.46).contains(&fy) && (0.075..=0.135).contains(&shackle_r);
            let is_lock = lock_body || lock_shackle;

            let idx = (y * SIZE + x) * 4;
            let (r, g, b) = if is_lock {
                (255u8, 255u8, 255u8)
            } else if is_rim {
                (rim_rgb[0] as u8, rim_rgb[1] as u8, rim_rgb[2] as u8)
            } else {
                let t = ((fy - 0.08) / 0.85).clamp(0.0, 1.0);
                (
                    (top_rgb[0] + (bot_rgb[0] - top_rgb[0]) * t) as u8,
                    (top_rgb[1] + (bot_rgb[1] - top_rgb[1]) * t) as u8,
                    (top_rgb[2] + (bot_rgb[2] - top_rgb[2]) * t) as u8,
                )
            };

            rgba[idx] = r;
            rgba[idx + 1] = g;
            rgba[idx + 2] = b;
            rgba[idx + 3] = (alpha * 255.0) as u8;
        }
    }

    Image::new_owned(rgba, SIZE as u32, SIZE as u32)
}

#[cfg(desktop)]
pub fn refresh_desktop_tray(app: &tauri::AppHandle) {
    let Some(tray) = app.tray_by_id("main-tray") else {
        return;
    };
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };

    let status = st.backend.status();
    let (mut profiles, active_id, is_tr) = {
        let store = st.store.lock().unwrap_or_else(|e| e.into_inner());
        (
            store.profiles.clone(),
            store.active_profile_id.clone(),
            store.settings.language.eq_ignore_ascii_case("tr"),
        )
    };
    profiles.sort_by_key(|p| !p.pinned);

    let _ = tray.set_icon(Some(build_tray_status_icon(&status.state)));

    let tooltip = match status.state {
        VpnState::Connected => {
            let lat = status
                .latency_ms
                .map(|ms| format!(" • {ms} ms"))
                .unwrap_or_default();
            if is_tr {
                format!("GPClient Open — Bağlı ({}{lat})", status.assigned_ip)
            } else {
                format!("GPClient Open — Connected ({}{lat})", status.assigned_ip)
            }
        }
        VpnState::Connecting
        | VpnState::WaitingForSms
        | VpnState::VerifyingSms
        | VpnState::WaitingForGatewaySelection
        | VpnState::WaitingForSaml
        | VpnState::WaitingForCertApproval => {
            if is_tr {
                format!("GPClient Open — Bağlanıyor ({})", status.active_server)
            } else {
                format!("GPClient Open — Connecting ({})", status.active_server)
            }
        }
        VpnState::Disconnecting => {
            if is_tr {
                "GPClient Open — Kapatılıyor...".to_string()
            } else {
                "GPClient Open — Disconnecting...".to_string()
            }
        }
        VpnState::Error => {
            if is_tr {
                "GPClient Open — Bağlantı Hatası".to_string()
            } else {
                "GPClient Open — Connection Error".to_string()
            }
        }
        VpnState::Disconnected => "GPClient Open".to_string(),
    };
    let _ = tray.set_tooltip(Some(tooltip));

    let Ok(menu) = Menu::new(app) else {
        return;
    };

    let header_label = match status.state {
        VpnState::Connected => {
            let lat = status
                .latency_ms
                .map(|ms| format!(" • {ms} ms"))
                .unwrap_or_default();
            if is_tr {
                format!("● Bağlı — {}{lat}", status.assigned_ip)
            } else {
                format!("● Connected — {}{lat}", status.assigned_ip)
            }
        }
        VpnState::Connecting
        | VpnState::WaitingForSms
        | VpnState::VerifyingSms
        | VpnState::WaitingForGatewaySelection
        | VpnState::WaitingForSaml
        | VpnState::WaitingForCertApproval => {
            if is_tr {
                format!("◐ Bağlanıyor — {}", status.active_server)
            } else {
                format!("◐ Connecting — {}", status.active_server)
            }
        }
        VpnState::Disconnecting => {
            if is_tr {
                "◐ Bağlantı kesiliyor...".to_string()
            } else {
                "◐ Disconnecting...".to_string()
            }
        }
        VpnState::Error => {
            if is_tr {
                "✕ Bağlantı Hatası".to_string()
            } else {
                "✕ Connection Error".to_string()
            }
        }
        VpnState::Disconnected => {
            if is_tr {
                "○ Bağlı Değil".to_string()
            } else {
                "○ Disconnected".to_string()
            }
        }
    };

    if let Ok(hdr) = MenuItem::with_id(app, "status_hdr", header_label, false, None::<&str>) {
        let _ = menu.append(&hdr);
    }
    if status.state == VpnState::Connected && !status.assigned_ip.is_empty() {
        let copy_label = if is_tr {
            format!("VPN IP Kopyala ({})", status.assigned_ip)
        } else {
            format!("Copy VPN IP ({})", status.assigned_ip)
        };
        if let Ok(copy_item) = MenuItem::with_id(app, "copy_ip", copy_label, true, None::<&str>) {
            let _ = menu.append(&copy_item);
        }
    }
    if let Ok(sep) = PredefinedMenuItem::separator(app) {
        let _ = menu.append(&sep);
    }

    if !profiles.is_empty() {
        for p in profiles.iter().take(15) {
            let is_connected_this = status.state == VpnState::Connected
                && status.active_profile_id.as_deref() == Some(p.id.as_str());
            let is_selected = active_id.as_deref() == Some(p.id.as_str());
            let marker = if is_connected_this {
                "● "
            } else if p.pinned {
                "★ "
            } else if is_selected {
                "▸ "
            } else {
                "   "
            };
            let label = format!("{marker}{} ({})", p.name, p.server);
            let item_id = format!("profile:{}", p.id);
            if let Ok(item) = MenuItem::with_id(app, item_id, label, true, None::<&str>) {
                let _ = menu.append(&item);
            }
        }
        if let Ok(sep) = PredefinedMenuItem::separator(app) {
            let _ = menu.append(&sep);
        }
    }

    let can_disconnect = !matches!(status.state, VpnState::Disconnected | VpnState::Error);
    let disconnect_label = if is_tr { "Bağlantıyı Kes" } else { "Disconnect" };
    if let Ok(disc) = MenuItem::with_id(app, "disconnect", disconnect_label, can_disconnect, None::<&str>) {
        let _ = menu.append(&disc);
    }

    let show_label = if is_tr { "Pencereyi Göster" } else { "Show Window" };
    if let Ok(show_i) = MenuItem::with_id(app, "show", show_label, true, None::<&str>) {
        let _ = menu.append(&show_i);
    }

    if let Ok(sep) = PredefinedMenuItem::separator(app) {
        let _ = menu.append(&sep);
    }

    let quit_label = if is_tr { "Çıkış" } else { "Quit" };
    if let Ok(quit_i) = MenuItem::with_id(app, "quit", quit_label, true, None::<&str>) {
        let _ = menu.append(&quit_i);
    }

    let _ = tray.set_menu(Some(menu));
}

#[cfg(desktop)]
fn handle_tray_profile_click(app: &tauri::AppHandle, profile_id: String) {
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };

    let (profile_opt, settings, store_snapshot) = {
        let mut store = st.store.lock().unwrap_or_else(|e| e.into_inner());
        let prof = store.profiles.iter().find(|p| p.id == profile_id).cloned();
        if prof.is_some() {
            store.active_profile_id = Some(profile_id.clone());
            let _ = st.storage.save_store(&store);
        }
        (prof, store.settings.clone(), store.clone())
    };

    let _ = app.emit("vpn://store", store_snapshot);
    refresh_desktop_tray(app);

    let Some(profile) = profile_opt else {
        return;
    };

    let cur = st.backend.status();
    let already_this = matches!(
        cur.state,
        VpnState::Connected
            | VpnState::Connecting
            | VpnState::WaitingForSms
            | VpnState::VerifyingSms
            | VpnState::WaitingForSaml
            | VpnState::WaitingForGatewaySelection
            | VpnState::WaitingForCertApproval
    ) && cur.active_profile_id.as_deref() == Some(profile.id.as_str());

    if already_this {
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.unminimize();
            let _ = win.show();
            let _ = win.set_focus();
        }
        return;
    }

    let saved_pw = st.storage.get_password(&profile.id).or_else(|| {
        (profile.protocol == models::VpnProtocol::Gp).then(String::new)
    });
    if let Some(pw) = saved_pw {
        let pw = zeroize::Zeroizing::new(pw);
        let backend = Arc::clone(&st.backend);
        let need_disconnect = !matches!(cur.state, VpnState::Disconnected | VpnState::Error);
        std::thread::spawn(move || {
            if need_disconnect {
                let _ = backend.disconnect();
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
                while std::time::Instant::now() < deadline {
                    if matches!(
                        backend.status().state,
                        VpnState::Disconnected | VpnState::Error
                    ) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            }
            let _ = backend.connect(&profile, (*pw).clone(), &settings);
        });
    } else if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

#[cfg(desktop)]
pub fn toggle_active_vpn_from_shortcut(app: &tauri::AppHandle) {
    let Some(st) = app.try_state::<AppState>() else {
        return;
    };
    let cur = st.backend.status();
    if !matches!(cur.state, VpnState::Disconnected | VpnState::Error) {
        let b = Arc::clone(&st.backend);
        std::thread::spawn(move || {
            let _ = b.disconnect();
        });
        return;
    }

    let (profile_opt, settings) = {
        let store = st.store.lock().unwrap_or_else(|e| e.into_inner());
        let prof = store
            .active_profile_id
            .as_deref()
            .and_then(|id| store.profiles.iter().find(|p| p.id == id))
            .or_else(|| store.profiles.first())
            .cloned();
        (prof, store.settings.clone())
    };

    if let Some(profile) = profile_opt {
        let pw_opt = st.storage.get_password(&profile.id).or_else(|| {
            (profile.protocol == models::VpnProtocol::Gp).then(String::new)
        });
        if let Some(pw) = pw_opt {
            let pw = zeroize::Zeroizing::new(pw);
            let b = Arc::clone(&st.backend);
            std::thread::spawn(move || {
                let _ = b.connect(&profile, (*pw).clone(), &settings);
            });
            return;
        }
    }

    if let Some(win) = app.get_webview_window("main") {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}

#[cfg(desktop)]
static SAML_WIN_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
#[cfg(desktop)]
static ACTIVE_SAML_WIN_GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
#[cfg(desktop)]
static ACTIVE_SAML_URL: std::sync::LazyLock<Mutex<Option<String>>> =
    std::sync::LazyLock::new(|| Mutex::new(None));

#[cfg(desktop)]
fn close_all_desktop_saml_windows(app: &tauri::AppHandle) {
    let active_gen = ACTIVE_SAML_WIN_GEN.swap(0, std::sync::atomic::Ordering::SeqCst);
    let had_url = ACTIVE_SAML_URL
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .is_some();
    let app_close = app.clone();
    if active_gen == 0 && !had_url {
        // Still check if any orphaned SAML popup exists (e.g., disarmed right before submit_saml).
        let has_saml_win = app
            .webview_windows()
            .keys()
            .any(|k| k.starts_with("gp-saml-login"));
        if !has_saml_win {
            return;
        }
    }
    let _ = app.run_on_main_thread(move || {
        for (label, win) in app_close.webview_windows() {
            if label.starts_with("gp-saml-login") {
                let _ = win.close();
            }
        }
    });
}

#[cfg(desktop)]
fn normalize_webview_proxy_url(raw_proxy: &str) -> Result<tauri::Url, String> {
    let valid = backend::gp_auth::validate_proxy_url(raw_proxy)?
        .ok_or_else(|| "Empty proxy URL.".to_string())?;
    let mut parsed = tauri::Url::parse(&valid)
        .map_err(|_| "Invalid corporate proxy URL.".to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "Embedded SAML WebView does not support authenticated proxies (username/password); refusing to bypass corporate proxy."
                .to_string(),
        );
    }
    let normalized_scheme = match parsed.scheme() {
        "http" => "http",
        "socks5" | "socks5h" => "socks5",
        "https" => {
            return Err(
                "Embedded SAML WebView does not support HTTPS proxy scheme; configure an HTTP or SOCKS5 proxy."
                    .to_string(),
            );
        }
        other => {
            return Err(format!("Unsupported proxy scheme '{other}' for SAML WebView."));
        }
    };
    let port = parsed.port().unwrap_or(match normalized_scheme {
        "socks5" => 1080,
        _ => 8080,
    });
    let host = parsed
        .host_str()
        .ok_or_else(|| "Corporate proxy URL is missing a host.".to_string())?
        .to_string();
    let host_formatted = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    parsed = tauri::Url::parse(&format!("{normalized_scheme}://{host_formatted}:{port}"))
        .map_err(|_| "Failed to normalize proxy URL for SAML WebView.".to_string())?;
    Ok(parsed)
}

#[cfg(desktop)]
fn open_desktop_saml_window(
    app: tauri::AppHandle,
    url_str: String,
    expected_host: String,
    proxy_url: Option<String>,
) {
    let Ok(parsed_url) = tauri::Url::parse(&url_str) else {
        if let Some(st) = app.try_state::<AppState>() {
            st.backend.cancel_saml();
        }
        return;
    };
    if parsed_url.scheme() != "https" {
        if let Some(st) = app.try_state::<AppState>() {
            st.backend.cancel_saml();
        }
        return;
    }
    // Validate & normalize corporate proxy configuration upfront (fail closed — never silently bypass proxy).
    let validated_proxy_url: Option<tauri::Url> = if let Some(raw_proxy) = proxy_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match normalize_webview_proxy_url(raw_proxy) {
            Ok(parsed) => Some(parsed),
            Err(reason) => {
                if let Some(st) = app.try_state::<AppState>() {
                    st.storage.append_log_line(
                        "ERROR",
                        &format!("[GPClient Open] {reason}"),
                    );
                    st.backend.cancel_saml();
                }
                return;
            }
        }
    } else {
        None
    };

    // Avoid closing and wiping an in-progress SAML login window if a duplicate state snapshot arrives.
    let existing_gen = ACTIVE_SAML_WIN_GEN.load(std::sync::atomic::Ordering::SeqCst);
    if existing_gen != 0 {
        let same_url = ACTIVE_SAML_URL
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_deref()
            == Some(url_str.as_str());
        let existing_label = format!("gp-saml-login-{existing_gen}");
        if same_url
            && let Some(existing_win) = app.get_webview_window(&existing_label)
        {
            let _ = existing_win.unminimize();
            let _ = existing_win.show();
            let _ = existing_win.set_focus();
            return;
        }
    }
    // Use a unique window label per SAML challenge so closing the Portal SSO window
    // asynchronously never cancels a subsequent Gateway SSO window.
    let saml_gen = SAML_WIN_COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let prev_gen = ACTIVE_SAML_WIN_GEN.swap(saml_gen, std::sync::atomic::Ordering::SeqCst);
    *ACTIVE_SAML_URL.lock().unwrap_or_else(|e| e.into_inner()) = Some(url_str);
    if prev_gen != 0 {
        let prev_label = format!("gp-saml-login-{prev_gen}");
        if let Some(prev_win) = app.get_webview_window(&prev_label) {
            let _ = prev_win.close();
        }
    }
    let label = format!("gp-saml-login-{saml_gen}");
    let app_for_nav = app.clone();
    let app_for_close = app.clone();
    let label_for_nav = label.clone();
    let expected_host_for_nav = expected_host;

    let mut builder = tauri::WebviewWindowBuilder::new(
        &app,
        &label,
        tauri::WebviewUrl::External(parsed_url),
    )
    .title("GPClient Open — SSO / SAML")
    .inner_size(520.0, 680.0)
    .center()
    .incognito(true)
    .content_protected(true);

    if let Some(proxy_parsed) = validated_proxy_url {
        builder = builder.proxy_url(proxy_parsed);
    }

    if let Ok(win) = builder
        .on_navigation(move |nav_url| {
            use zeroize::Zeroize;
            if let Some((mut user, mut cookie)) = backend::gp_auth::parse_saml_callback_url_for_host(
                nav_url.as_str(),
                if expected_host_for_nav.trim().is_empty() {
                    None
                } else {
                    Some(expected_host_for_nav.as_str())
                },
            ) {
                // Disarm cancellation BEFORE closing so WindowEvent::Destroyed cannot race with submit_saml.
                let _ = ACTIVE_SAML_WIN_GEN.compare_exchange(
                    saml_gen,
                    0,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                );
                *ACTIVE_SAML_URL.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if let Some(st) = app_for_nav.try_state::<AppState>() {
                    let _ = st.backend.submit_saml(&cookie, user.as_deref());
                }
                cookie.zeroize();
                if let Some(ref mut u) = user {
                    u.zeroize();
                }
                // Always schedule closing the SSO popup window on the main thread outside the
                // synchronous `on_navigation` callback so WebView2/WKWebView tears down cleanly.
                let app_close = app_for_nav.clone();
                let label_close = label_for_nav.clone();
                let _ = app_for_nav.run_on_main_thread(move || {
                    if let Some(w) = app_close.get_webview_window(&label_close) {
                        let _ = w.close();
                    }
                });
                return false;
            }
            // Strictly restrict SSO WebView navigation to HTTPS URLs (block http://, file://, javascript:, etc.)
            nav_url.scheme() == "https"
        })
        .build()
    {
        win.on_window_event(move |event| {
            if let WindowEvent::Destroyed = event
                && ACTIVE_SAML_WIN_GEN
                    .compare_exchange(
                        saml_gen,
                        0,
                        std::sync::atomic::Ordering::SeqCst,
                        std::sync::atomic::Ordering::SeqCst,
                    )
                    .is_ok()
            {
                *ACTIVE_SAML_URL.lock().unwrap_or_else(|e| e.into_inner()) = None;
                if let Some(st) = app_for_close.try_state::<AppState>() {
                    st.backend.cancel_saml();
                }
            }
        });
    } else {
        let _ = ACTIVE_SAML_WIN_GEN.compare_exchange(
            saml_gen,
            0,
            std::sync::atomic::Ordering::SeqCst,
            std::sync::atomic::Ordering::SeqCst,
        );
        *ACTIVE_SAML_URL.lock().unwrap_or_else(|e| e.into_inner()) = None;
        if let Some(st) = app.try_state::<AppState>() {
            st.backend.cancel_saml();
        }
    }
}
