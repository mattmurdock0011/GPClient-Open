fn main() {
    #[cfg(windows)]
    {
        let is_release = std::env::var("PROFILE").as_deref() == Ok("release");
        if is_release {
            let windows = tauri_build::WindowsAttributes::new()
                .app_manifest(include_str!("windows-app.manifest"));
            tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
                .expect("failed to run tauri-build");
            return;
        }
    }

    tauri_build::build();
}
