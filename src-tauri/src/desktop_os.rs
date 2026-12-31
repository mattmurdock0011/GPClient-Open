#![cfg(desktop)]

use std::str::FromStr;
use tauri::AppHandle;
use tauri_plugin_global_shortcut::{GlobalShortcutExt, Shortcut, ShortcutState};
use tauri_plugin_notification::NotificationExt;

/// Registers or removes GPClient Open from the current OS login startup items.
/// Supports `"dont_start"`, `"start_minimized"`, and `"start_and_show"`.
pub fn sync_autostart(at_login: &str) -> Result<(), String> {
    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to locate executable: {e}"))?;
    let exe_str = exe_path.to_string_lossy().to_string();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const RUN_KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
        const VALUE_NAME: &str = "GPClientOpen";

        if at_login == "dont_start" {
            let _ = Command::new(crate::models::windows_system32_exe("reg.exe"))
                .args(["delete", RUN_KEY, "/v", VALUE_NAME, "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output();
            return Ok(());
        }

        if exe_str.contains('"') || exe_str.chars().any(char::is_control) {
            return Err("Refusing to register autostart for executable path with invalid characters.".to_string());
        }
        let cmd_val = if at_login == "start_minimized" {
            format!("\"{exe_str}\" --minimized")
        } else {
            format!("\"{exe_str}\"")
        };

        let out = Command::new(crate::models::windows_system32_exe("reg.exe"))
            .args(["add", RUN_KEY, "/v", VALUE_NAME, "/t", "REG_SZ", "/d", &cmd_val, "/f"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Failed to update Windows startup registry: {e}"))?;

        if !out.status.success() {
            return Err(format!(
                "Startup registry update failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        if exe_str.chars().any(char::is_control) {
            return Err("Refusing to register autostart for executable path with control characters.".to_string());
        }
        let home = dirs::home_dir().ok_or_else(|| "Home directory not found.".to_string())?;
        let agents_dir = home.join("Library").join("LaunchAgents");
        let plist_path = agents_dir.join("org.gpclientopen.desktop.plist");

        if at_login == "dont_start" {
            let _ = std::fs::remove_file(&plist_path);
            return Ok(());
        }

        std::fs::create_dir_all(&agents_dir).map_err(|e| e.to_string())?;
        let escaped_exe = exe_str
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let args_xml = if at_login == "start_minimized" {
            format!("    <string>{escaped_exe}</string>\n    <string>--minimized</string>")
        } else {
            format!("    <string>{escaped_exe}</string>")
        };
        let plist = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>org.gpclientopen.desktop</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n\
{args_xml}\n\
  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
</dict>\n\
</plist>\n"
        );
        if let Ok(meta) = std::fs::symlink_metadata(&plist_path)
            && meta.file_type().is_symlink()
        {
            return Err("Refusing to overwrite symlinked LaunchAgent plist.".to_string());
        }
        write_unix_private_atomic(&plist_path, plist.as_bytes())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let config_home = dirs::config_dir().ok_or_else(|| "Config directory not found.".to_string())?;
        let autostart_dir = config_home.join("autostart");
        let desktop_file = autostart_dir.join("gpclient-open.desktop");

        if at_login == "dont_start" {
            let _ = std::fs::remove_file(&desktop_file);
            return Ok(());
        }

        std::fs::create_dir_all(&autostart_dir).map_err(|e| e.to_string())?;
        let escaped_exec = escape_xdg_exec_arg(&exe_str);
        let exec_line = if at_login == "start_minimized" {
            format!("\"{escaped_exec}\" --minimized")
        } else {
            format!("\"{escaped_exec}\"")
        };
        let entry = format!(
            "[Desktop Entry]\n\
Type=Application\n\
Name=GPClient Open\n\
Comment=Open-source multi-protocol VPN client\n\
Exec={exec_line}\n\
Terminal=false\n\
X-GNOME-Autostart-enabled=true\n"
        );
        if let Ok(meta) = std::fs::symlink_metadata(&desktop_file)
            && meta.file_type().is_symlink()
        {
            return Err("Refusing to overwrite symlinked XDG autostart desktop file.".to_string());
        }
        write_unix_private_atomic(&desktop_file, entry.as_bytes())
    }
}

/// Registers (or unregisters) the desktop global hotkey to toggle the active VPN profile.
pub fn sync_global_shortcut(app: &AppHandle, enabled: bool, shortcut_str: &str) {
    let gs = app.global_shortcut();
    let _ = gs.unregister_all();

    if !enabled {
        return;
    }

    let trimmed = shortcut_str.trim();
    if trimmed.is_empty() {
        return;
    }

    let Ok(parsed) = Shortcut::from_str(trimmed) else {
        return;
    };

    let _ = gs.on_shortcut(parsed, |app_handle, _shortcut, event| {
        if event.state == ShortcutState::Pressed {
            crate::toggle_active_vpn_from_shortcut(app_handle);
        }
    });
}

/// Sends a native OS desktop notification if permitted by the OS.
pub fn send_desktop_notification(app: &AppHandle, title: &str, body: &str) {
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .show();
}

/// Copies plain text to the desktop OS clipboard without extra native crate dependencies.
pub fn copy_to_desktop_clipboard(text: &str) -> Result<(), String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut child = Command::new(crate::models::windows_system32_exe("clip.exe"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("Failed to access Windows clipboard: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("Failed to write to clipboard: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("Failed waiting for clipboard utility: {e}"))?;
        if !status.success() {
            return Err("Windows clipboard utility returned an error.".to_string());
        }
        Ok(())
    }

    #[cfg(target_os = "macos")]
    {
        let mut child = Command::new("/usr/bin/pbcopy")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Failed to access macOS clipboard: {e}"))?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(text.as_bytes())
                .map_err(|e| format!("Failed to write to clipboard: {e}"))?;
        }
        let status = child
            .wait()
            .map_err(|e| format!("Failed waiting for clipboard utility: {e}"))?;
        if !status.success() {
            return Err("macOS clipboard utility returned an error.".to_string());
        }
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for (bin_name, args) in [
            ("wl-copy", &[][..]),
            ("xclip", &["-selection", "clipboard"][..]),
            ("xsel", &["--clipboard", "--input"][..]),
        ] {
            let Some(bin) = resolve_trusted_linux_bin(bin_name) else {
                continue;
            };
            if let Ok(mut child) = Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = stdin.write_all(text.as_bytes());
                }
                if child.wait().map(|s| s.success()).unwrap_or(false) {
                    return Ok(());
                }
            }
        }
        Err("No clipboard utility found (wl-copy, xclip, or xsel).".to_string())
    }
}

#[cfg(unix)]
fn write_unix_private_atomic(path: &std::path::Path, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let parent = path
        .parent()
        .ok_or_else(|| "Target autostart path has no parent directory.".to_string())?;
    let stem = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("autostart");
    let tmp_path = parent.join(format!(".{stem}.tmp.{}", uuid::Uuid::new_v4()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.sync_all()?;
        let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e.to_string());
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "android", target_os = "ios"))))]
pub(crate) fn resolve_trusted_linux_bin(name: &str) -> Option<std::path::PathBuf> {
    for dir in ["/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin"] {
        let p = std::path::PathBuf::from(dir).join(name);
        if crate::models::unix_is_trusted_exec_path(&p) {
            return Some(p);
        }
    }
    None
}

/// Escapes an executable path for a double-quoted XDG Desktop Entry `Exec=` field.
/// Per Freedesktop Desktop Entry Spec, general string unescaping runs BEFORE `Exec` quote parsing,
/// so `\`, `"`, `$`, and `` ` `` must be double-escaped (`\\\\`, `\\"`, `\\$`, `` \\` ``).
#[allow(dead_code)]
fn escape_xdg_exec_arg(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 12);
    for ch in input.chars() {
        match ch {
            '\r' | '\n' | '\0' => {}
            '\\' => out.push_str("\\\\\\\\"),
            '"' => out.push_str("\\\\\""),
            '$' => out.push_str("\\\\$"),
            '`' => out.push_str("\\\\`"),
            '%' => out.push_str("%%"),
            _ => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_xdg_desktop_entry_exec_special_chars() {
        assert_eq!(
            escape_xdg_exec_arg("/opt/GP\"$HOME`id`%u\\bin\nEvil"),
            r#"/opt/GP\\"$HOME\\`id\\`%%u\\\\binEvil"#.replace("$HOME", r#"\\$HOME"#)
        );
    }
}
