mod backend;
mod commands;
mod models;
mod storage;

use std::sync::{Arc, Mutex};
#[cfg(desktop)]
use tauri::menu::{Menu, MenuItem};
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
        .plugin(tauri_plugin_opener::init())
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
            let backend = PlatformBackend::new(Arc::clone(&storage));

            let app_state = AppState {
                storage,
                store: Mutex::new(persisted),
                backend: Arc::clone(&backend),
            };
            app.manage(app_state);

            #[cfg(target_os = "android")]
            backend::gpst_android::register_sms_app_handle(app.handle().clone());

            let handle_state = app.handle().clone();
            let handle_log = app.handle().clone();
            let handle_cache = app.handle().clone();
            let handle_hip = app.handle().clone();

            backend.set_callbacks(
                Arc::new(move |snapshot| {
                    #[cfg(desktop)]
                    if matches!(
                        snapshot.state,
                        VpnState::WaitingForSms
                            | VpnState::WaitingForCertApproval
                            | VpnState::WaitingForGatewaySelection
                            | VpnState::WaitingForSaml
                    ) {
                        if let Some(win) = handle_state.get_webview_window("main") {
                            let _ = win.unminimize();
                            let _ = win.show();
                            let _ = win.set_focus();
                        }
                    }

                    #[cfg(desktop)]
                    if snapshot.state == VpnState::WaitingForSaml {
                        if let Some(url_str) = snapshot.pending_saml_url.clone() {
                            open_desktop_saml_window(handle_state.clone(), url_str);
                        }
                    } else if let Some(saml_win) = handle_state.get_webview_window("gp-saml-login") {
                        let _ = saml_win.close();
                    }

                    #[cfg(target_os = "android")]
                    {
                        if snapshot.state == VpnState::WaitingForSms {
                            let auto_read = handle_state
                                .try_state::<AppState>()
                                .map(|st| st.store.lock().unwrap().settings.auto_read_sms_otp)
                                .unwrap_or(true);
                            if auto_read {
                                backend::gpst_android::jni_start_sms_consent();
                            }
                        } else {
                            backend::gpst_android::jni_stop_sms_consent();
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
                }),
                Arc::new(move |entry| {
                    let _ = handle_log.emit("vpn://log", entry);
                }),
            );

            backend.set_gateway_cache_callback(Arc::new(move |profile_id, gateways, preferred| {
                let st = handle_cache.state::<AppState>();
                let updated = {
                    let mut store = st.store.lock().unwrap();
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
                    let mut store = st.store.lock().unwrap();
                    store.settings.last_hip_report_at = Some(timestamp);
                    let _ = st.storage.save_store(&store);
                    store.clone()
                };
                let _ = handle_hip.emit("vpn://store", next_store);
            }));

            // Trusted Wi-Fi automation background monitor (polls only when rule is active)
            let handle_wifi = app.handle().clone();
            std::thread::spawn(move || {
                let mut last_auto_triggered_ssid: Option<String> = None;
                loop {
                    std::thread::sleep(std::time::Duration::from_secs(12));
                    let Some(st) = handle_wifi.try_state::<AppState>() else {
                        continue;
                    };
                    let (action, trusted_ssids) = {
                        let store = st.store.lock().unwrap();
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
                let show_i = MenuItem::with_id(app, "show", "GPClient Open", true, None::<&str>)?;
                let disconnect_i = MenuItem::with_id(
                    app,
                    "disconnect",
                    "Bağlantıyı Kes / Disconnect",
                    true,
                    None::<&str>,
                )?;
                let quit_i = MenuItem::with_id(app, "quit", "Çıkış / Quit", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&show_i, &disconnect_i, &quit_i])?;

                let mut tray_builder = TrayIconBuilder::with_id("main-tray")
                    .menu(&menu)
                    .tooltip("GPClient Open")
                    .show_menu_on_left_click(false)
                    .on_menu_event(|app_handle, event| match event.id.as_ref() {
                        "show" => {
                            if let Some(win) = app_handle.get_webview_window("main") {
                                let _ = win.unminimize();
                                let _ = win.show();
                                let _ = win.set_focus();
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
                            let st = app_handle.state::<AppState>();
                            let _ = st.backend.disconnect();
                            app_handle.exit(0);
                        }
                        _ => {}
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

                if let Some(icon) = app.default_window_icon().cloned() {
                    tray_builder = tray_builder.icon(icon);
                }
                let _ = tray_builder.build(app)?;
            }

            Ok(())
        });

    #[cfg(desktop)]
    let builder = builder.on_window_event(|window, event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            let st = window.state::<AppState>();
            let is_connected = matches!(
                st.backend.status().state,
                VpnState::Connected
                    | VpnState::Connecting
                    | VpnState::WaitingForSms
                    | VpnState::VerifyingSms
                    | VpnState::WaitingForGatewaySelection
            );
            let flyout = st.store.lock().unwrap().settings.system_tray_flyout;
            if is_connected || flyout {
                api.prevent_close();
                let _ = window.hide();
            } else {
                let _ = st.backend.disconnect();
            }
        }
    });

    builder
        .invoke_handler(tauri::generate_handler![
            commands::get_initial_state,
            commands::save_profile,
            commands::delete_profile,
            commands::set_active_profile,
            commands::clear_profile_password,
            commands::clear_profile_gateway_cache,
            commands::update_settings,
            commands::reset_settings,
            commands::connect_vpn,
            commands::disconnect_vpn,
            commands::submit_sms_code,
            commands::submit_saml_cookie,
            commands::select_gateway,
            commands::respond_cert_approval,
            commands::get_logs,
            commands::clear_logs,
            commands::preview_hip_report,
            commands::refresh_environment,
            commands::check_for_updates,
            commands::download_and_launch_update,
            commands::get_profile_password_for_export,
            commands::list_installed_apps,
            commands::check_biometric_available,
            commands::authenticate_biometric,
            commands::get_current_wifi_ssid,
            commands::launch_openconnect_setup,
            commands::reveal_log_file,
            commands::quit_app,
        ])
        .run(tauri::generate_context!())
        .expect("error while running GPClient Open");
}

#[cfg(desktop)]
fn open_desktop_saml_window(app: tauri::AppHandle, url_str: String) {
    if let Some(existing) = app.get_webview_window("gp-saml-login") {
        let _ = existing.set_focus();
        return;
    }
    let Ok(parsed_url) = tauri::Url::parse(&url_str) else {
        return;
    };
    let app_for_nav = app.clone();
    let _ = tauri::WebviewWindowBuilder::new(
        &app,
        "gp-saml-login",
        tauri::WebviewUrl::External(parsed_url),
    )
    .title("GPClient Open — SSO / SAML")
    .inner_size(520.0, 680.0)
    .center()
    .on_navigation(move |nav_url| {
        if let Some((user, cookie)) = backend::gp_auth::parse_saml_callback_url(nav_url.as_str()) {
            if let Some(st) = app_for_nav.try_state::<AppState>() {
                let _ = st.backend.submit_saml(&cookie, user.as_deref());
            }
            if let Some(w) = app_for_nav.get_webview_window("gp-saml-login") {
                let _ = w.close();
            }
            return false;
        }
        true
    })
    .build();
}
