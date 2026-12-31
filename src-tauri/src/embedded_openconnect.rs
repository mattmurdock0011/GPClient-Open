#![cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]

//! Self-contained embedded OpenConnect runtime manager for Windows x64.
//!
//! Embeds a gzip-compressed `GPOC0001` binary archive (`openconnect-win64.gpoc`) containing
//! `openconnect.exe`, `vpnc-script-win.js`, WireGuard-signed `wintun.dll`, and all required
//! MinGW/GnuTLS runtime DLLs so GPClient Open works out-of-the-box on fresh or air-gapped
//! Windows PCs without downloading OpenConnect from `infradead.org` or Chocolatey.

use std::path::{Path, PathBuf};

#[cfg(all(windows, target_arch = "x86_64"))]
use std::io::Read;
#[cfg(all(windows, target_arch = "x86_64"))]
use std::sync::{LazyLock, Mutex};

pub const BUNDLE_MAGIC: &[u8; 8] = b"GPOC0001";
pub const BUNDLE_DIR_NAME: &str = "openconnect-v9.12-222-win64";
pub const MANIFEST_FILENAME: &str = ".gpclient-bundle-manifest.txt";

#[cfg(all(windows, target_arch = "x86_64"))]
pub const EMBEDDED_ARCHIVE_SHA256: &str =
    "9455c4b24ed4e2753037c1ad6809af11d3dfdf0dc3c47b37499c112d09adf517";

#[cfg(all(windows, target_arch = "x86_64"))]
static EMBEDDED_OPENCONNECT_GPOC: &[u8] = include_bytes!("../embedded/openconnect-win64.gpoc");

#[cfg(all(windows, target_arch = "x86_64"))]
static EXTRACT_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

#[cfg(all(windows, target_arch = "x86_64"))]
type ManifestEntry = (String, u64, String);

#[cfg(all(windows, target_arch = "x86_64"))]
static AUTHORITATIVE_MANIFEST: LazyLock<Result<Vec<ManifestEntry>, String>> =
    LazyLock::new(|| {
        let actual_sha = sha256_hex(EMBEDDED_OPENCONNECT_GPOC);
        if actual_sha != EMBEDDED_ARCHIVE_SHA256 {
            return Err(format!(
                "Embedded OpenConnect archive integrity check failed (expected {EMBEDDED_ARCHIVE_SHA256}, got {actual_sha})."
            ));
        }
        let mut decoder = flate2::read::GzDecoder::new(EMBEDDED_OPENCONNECT_GPOC);
        let mut raw = Vec::with_capacity(11 * 1024 * 1024);
        decoder
            .read_to_end(&mut raw)
            .map_err(|e| format!("Failed to decompress embedded OpenConnect archive: {e}"))?;
        let entries = parse_gpoc_archive(&raw)?;
        Ok(entries
            .into_iter()
            .map(|e| (e.name.to_string(), e.data.len() as u64, sha256_hex(e.data)))
            .collect())
    });

/// A single flat file entry unpacked from a `GPOC0001` archive.
#[derive(Debug, PartialEq, Eq)]
pub struct BundleEntry<'a> {
    pub name: &'a str,
    pub data: &'a [u8],
}

/// Validates that a bundle entry name is a safe flat filename with no directory traversal.
pub fn is_safe_bundle_filename(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    if name == "." || name == ".." || name.contains("..") {
        return false;
    }
    if name.contains(['/', '\\', ':', '\0', '\r', '\n']) {
        return false;
    }
    name.bytes().all(|b| (0x20..=0x7E).contains(&b))
}

/// Parses an uncompressed `GPOC0001` binary bundle stream into validated flat file entries.
pub fn parse_gpoc_archive(raw: &[u8]) -> Result<Vec<BundleEntry<'_>>, String> {
    if raw.len() < 12 {
        return Err("Embedded OpenConnect archive is truncated.".to_string());
    }
    if &raw[0..8] != BUNDLE_MAGIC {
        return Err("Embedded OpenConnect archive magic header mismatch.".to_string());
    }
    let count = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
    if count == 0 || count > 256 {
        return Err(format!(
            "Embedded OpenConnect archive entry count out of bounds: {count}"
        ));
    }

    let mut offset = 12usize;
    let mut entries = Vec::with_capacity(count);
    for idx in 0..count {
        if offset + 2 > raw.len() {
            return Err(format!("Truncated filename length at entry {idx}."));
        }
        let name_len = u16::from_le_bytes([raw[offset], raw[offset + 1]]) as usize;
        offset += 2;
        if offset + name_len + 4 > raw.len() {
            return Err(format!("Truncated header at entry {idx}."));
        }
        let name = std::str::from_utf8(&raw[offset..offset + name_len])
            .map_err(|_| format!("Invalid UTF-8 filename at entry {idx}."))?;
        if !is_safe_bundle_filename(name) {
            return Err(format!("Unsafe filename in embedded archive: {name}"));
        }
        offset += name_len;

        let data_len = u32::from_le_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ]) as usize;
        offset += 4;
        let end = offset
            .checked_add(data_len)
            .ok_or_else(|| format!("Length overflow for {name}."))?;
        if end > raw.len() {
            return Err(format!("Truncated payload for {name}."));
        }
        let data = &raw[offset..end];
        offset = end;

        entries.push(BundleEntry { name, data });
    }

    if offset != raw.len() {
        return Err("Unexpected trailing bytes in embedded OpenConnect archive.".to_string());
    }

    Ok(entries)
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Checks whether a previously extracted runtime directory matches `expected_sha256` and every
/// listed file on disk matches its exact expected byte length AND cryptographic SHA-256 digest.
#[allow(dead_code)]
pub fn is_runtime_dir_valid(dir: &Path, expected_sha256: &str) -> bool {
    let manifest_path = dir.join(MANIFEST_FILENAME);
    let Ok(text) = std::fs::read_to_string(&manifest_path) else {
        return false;
    };
    let mut lines = text.lines().map(str::trim).filter(|l| !l.is_empty());
    let Some(first) = lines.next() else {
        return false;
    };
    if first != format!("sha256={expected_sha256}") {
        return false;
    }

    let mut saw_exe = false;
    let mut saw_script = false;
    let mut saw_wintun = false;
    let mut file_count = 0usize;

    for line in lines {
        let Some((name, meta_str)) = line.split_once('=') else {
            return false;
        };
        if !is_safe_bundle_filename(name) {
            return false;
        }
        // Require `size:sha256` format so every file on disk is cryptographically verified.
        let Some((size_str, expected_file_sha)) = meta_str.split_once(':') else {
            return false;
        };
        if expected_file_sha.len() != 64
            || !expected_file_sha.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return false;
        }
        let Ok(expected_size) = size_str.parse::<u64>() else {
            return false;
        };
        let path = dir.join(name);
        let Ok(meta) = std::fs::metadata(&path) else {
            return false;
        };
        if !meta.is_file() || meta.len() != expected_size {
            return false;
        }
        let Ok(disk_bytes) = std::fs::read(&path) else {
            return false;
        };
        if sha256_hex(&disk_bytes) != expected_file_sha.to_ascii_lowercase() {
            return false;
        }
        if name.eq_ignore_ascii_case("openconnect.exe") {
            saw_exe = true;
        } else if name.eq_ignore_ascii_case("vpnc-script-win.js") {
            saw_script = true;
        } else if name.eq_ignore_ascii_case("wintun.dll") {
            saw_wintun = true;
        }
        file_count += 1;
    }

    file_count > 0 && saw_exe && saw_script && saw_wintun
}

/// Cryptographically verifies every file on disk in `dir` against an authoritative compiled-in
/// `(name, size, sha256)` table without trusting the on-disk manifest file, and rejects any
/// unexpected/sideloaded DLL, executable, subdirectory, or symlink inside `dir`.
#[cfg(all(windows, target_arch = "x86_64"))]
fn verify_dir_against_authoritative(dir: &Path, expected: &[(String, u64, String)]) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Ok(dir_meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if dir_meta.file_type().is_symlink()
        || !dir_meta.is_dir()
        || crate::models::is_windows_reparse_point(dir)
    {
        return false;
    }

    // Reject any unexpected / sideloaded files (e.g. rogue version.dll) or subdirectories
    let Ok(read_dir) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            return false;
        };
        let Ok(ft) = entry.file_type() else {
            return false;
        };
        if ft.is_symlink() || !ft.is_file() || crate::models::is_windows_reparse_point(&entry.path()) {
            return false;
        }
        let Some(fname) = entry.file_name().to_str().map(|s| s.to_string()) else {
            return false;
        };
        let is_allowed = fname.eq_ignore_ascii_case(MANIFEST_FILENAME)
            || expected
                .iter()
                .any(|(exp_name, _, _)| exp_name.eq_ignore_ascii_case(&fname));
        if !is_allowed {
            return false;
        }
    }

    for (name, expected_size, expected_sha) in expected {
        let path = dir.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return false;
        };
        if meta.file_type().is_symlink()
            || !meta.is_file()
            || crate::models::is_windows_reparse_point(&path)
            || meta.len() != *expected_size
        {
            return false;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            return false;
        };
        if sha256_hex(&bytes) != *expected_sha {
            return false;
        }
    }
    true
}

/// Returns true if `path` points to GPClient Open's authoritative managed embedded `openconnect.exe`
/// inside an expected runtime directory (blocks spoofed substring paths and non-canonical 8.3/`\\?\`
/// bypasses that could otherwise skip SHA-256 verification).
pub fn is_embedded_openconnect_path(path: &str) -> bool {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        fn normalize_win_path(p: &Path) -> String {
            let resolved = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
            let s = resolved.to_string_lossy().replace('/', "\\");
            let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
            stripped.to_ascii_lowercase()
        }
        let trimmed = path.trim().trim_matches('"');
        if trimmed.is_empty() {
            return false;
        }
        let candidate_path = Path::new(trimmed);
        // Reject UNC/SMB/device-namespace paths BEFORE calling canonicalize() to prevent SMB auth leaks.
        if !crate::models::is_windows_local_fixed_path(candidate_path) {
            return false;
        }
        let candidate_raw = trimmed.replace('/', "\\").to_ascii_lowercase();
        let candidate_canon = normalize_win_path(candidate_path);
        expected_runtime_dirs_readonly().into_iter().any(|dir| {
            let expected = dir.join("openconnect.exe");
            let exp_raw = expected
                .to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase();
            let exp_canon = normalize_win_path(&expected);
            candidate_raw == exp_raw || candidate_canon == exp_canon
        })
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let _ = path;
        false
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn is_cargo_target_dir(dir: &Path) -> bool {
    let lower = dir.to_string_lossy().to_ascii_lowercase();
    lower.contains(r"\target\debug")
        || lower.contains(r"\target\release")
        || lower.ends_with(r"\deps")
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn expected_runtime_dirs_readonly() -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    let elevated = crate::models::windows_is_elevated();
    if elevated {
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
            && !is_cargo_target_dir(parent)
            && crate::models::windows_is_admin_protected_path(parent)
        {
            dirs_out.push(parent.join("runtime").join(BUNDLE_DIR_NAME));
        }
        let prog_rt = crate::models::windows_program_data_dir()
            .join("GPClientOpen")
            .join("runtime")
            .join(BUNDLE_DIR_NAME);
        if !dirs_out.contains(&prog_rt) {
            dirs_out.push(prog_rt);
        }
    } else {
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
            && !is_cargo_target_dir(parent)
        {
            dirs_out.push(parent.join("runtime").join(BUNDLE_DIR_NAME));
        }
        if let Some(base) = dirs::data_local_dir().or_else(dirs::config_dir) {
            let p = base
                .join("GPClientOpen")
                .join("runtime")
                .join(BUNDLE_DIR_NAME);
            if !dirs_out.contains(&p) {
                dirs_out.push(p);
            }
        }
    }
    dirs_out
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn candidate_runtime_dirs() -> Vec<PathBuf> {
    let mut dirs_out = Vec::new();
    let elevated = crate::models::windows_is_elevated();

    if elevated {
        // 1. Alongside the installed executable ONLY if that directory is strictly admin-protected
        //    (e.g. `C:\Program Files\GPClient Open`), preventing Medium->High TOCTOU DLL sideloading
        //    when launched elevated from a user-writable folder like Downloads.
        if let Ok(exe) = std::env::current_exe()
            && let Some(parent) = exe.parent()
            && !is_cargo_target_dir(parent)
            && crate::models::windows_is_admin_protected_path(parent)
        {
            dirs_out.push(parent.join("runtime").join(BUNDLE_DIR_NAME));
        }
        // 2. Authoritative admin-only `C:\ProgramData\GPClientOpen\runtime\<bundle>` directory
        //    (D:P SY+BA) for elevated Portable deployments and read-only Program Files fallback.
        if let Ok(secure_rt) = crate::models::windows_secure_admin_dir("runtime") {
            let p = secure_rt.join(BUNDLE_DIR_NAME);
            if !dirs_out.contains(&p) {
                dirs_out.push(p);
            }
        }
        return dirs_out;
    }

    // Non-elevated (dev / unit-test) runtime locations:
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
        && !is_cargo_target_dir(parent)
    {
        dirs_out.push(parent.join("runtime").join(BUNDLE_DIR_NAME));
    }
    if let Some(local) = dirs::data_local_dir() {
        let p = local
            .join("GPClientOpen")
            .join("runtime")
            .join(BUNDLE_DIR_NAME);
        if !dirs_out.contains(&p) {
            dirs_out.push(p);
        }
    }
    dirs_out
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn extract_bundle_into_dir(dir: &Path, archive_bytes: &[u8], expected_sha256: &str) -> Result<PathBuf, String> {
    let actual_sha = sha256_hex(archive_bytes);
    if actual_sha != expected_sha256 {
        return Err(format!(
            "Embedded OpenConnect archive integrity check failed (expected {expected_sha256}, got {actual_sha})."
        ));
    }

    if crate::models::has_reparse_point_in_existing_ancestors(dir) {
        return Err(format!(
            "Refusing to extract runtime into symlinked/reparse-point directory {}",
            dir.display()
        ));
    }
    if crate::models::windows_is_elevated() {
        let mut cur = Some(dir);
        let mut nearest_existing = None;
        while let Some(p) = cur {
            if std::fs::symlink_metadata(p).is_ok() {
                nearest_existing = Some(p);
                break;
            }
            cur = p.parent();
        }
        if !nearest_existing.is_some_and(crate::models::windows_is_admin_protected_path) {
            return Err(format!(
                "Refusing to extract elevated runtime outside admin-protected directory {}",
                dir.display()
            ));
        }
    }

    std::fs::create_dir_all(dir)
        .map_err(|e| format!("Failed to create runtime directory {}: {e}", dir.display()))?;

    let mut decoder = flate2::read::GzDecoder::new(archive_bytes);
    let mut raw = Vec::with_capacity(11 * 1024 * 1024);
    decoder
        .read_to_end(&mut raw)
        .map_err(|e| format!("Failed to decompress embedded OpenConnect archive: {e}"))?;

    let entries = parse_gpoc_archive(&raw)?;

    // Purge any unexpected/sideloaded files (e.g. rogue DLLs) or subdirectories before verifying.
    if let Ok(existing_entries) = std::fs::read_dir(dir) {
        for item in existing_entries.flatten() {
            let fname = item.file_name().to_string_lossy().to_string();
            let is_expected = fname.eq_ignore_ascii_case(MANIFEST_FILENAME)
                || entries.iter().any(|e| e.name.eq_ignore_ascii_case(&fname));
            if !is_expected {
                let item_path = item.path();
                let is_reparse = crate::models::is_windows_reparse_point(&item_path);
                if is_reparse {
                    let _ = std::fs::remove_file(&item_path)
                        .or_else(|_| std::fs::remove_dir(&item_path));
                } else if item.file_type().map(|ft| ft.is_dir()).unwrap_or(false) {
                    let _ = std::fs::remove_dir_all(&item_path);
                } else {
                    let _ = std::fs::remove_file(&item_path);
                }
            }
        }
    }

    let mut manifest = format!("sha256={expected_sha256}\n");

    for entry in &entries {
        let dest = dir.join(entry.name);
        if let Ok(sm) = std::fs::symlink_metadata(&dest)
            && (sm.file_type().is_symlink() || crate::models::is_windows_reparse_point(&dest))
        {
            let _ = std::fs::remove_file(&dest).or_else(|_| std::fs::remove_dir(&dest));
        }
        let already_matches = match std::fs::symlink_metadata(&dest) {
            Ok(meta)
                if !meta.file_type().is_symlink()
                    && !crate::models::is_windows_reparse_point(&dest)
                    && meta.is_file()
                    && meta.len() == entry.data.len() as u64 =>
            {
                std::fs::read(&dest).map(|b| b == entry.data).unwrap_or(false)
            }
            _ => false,
        };
        if !already_matches {
            let tmp = dir.join(format!("{}.tmp", entry.name));
            if let Ok(sm) = std::fs::symlink_metadata(&tmp)
                && (sm.file_type().is_symlink() || crate::models::is_windows_reparse_point(&tmp))
            {
                let _ = std::fs::remove_file(&tmp).or_else(|_| std::fs::remove_dir(&tmp));
            }
            std::fs::write(&tmp, entry.data)
                .map_err(|e| format!("Failed to write {}: {e}", tmp.display()))?;
            if let Err(rename_err) = std::fs::rename(&tmp, &dest) {
                // On Windows rename fails if destination already exists; fall back to direct overwrite.
                let _ = std::fs::remove_file(&dest);
                if std::fs::rename(&tmp, &dest).is_err() {
                    let _ = std::fs::remove_file(&tmp);
                    std::fs::write(&dest, entry.data).map_err(|e| {
                        format!(
                            "Failed to install {} (rename: {rename_err}; write: {e})",
                            dest.display()
                        )
                    })?;
                }
            }
        }
        use std::fmt::Write;
        let entry_sha = sha256_hex(entry.data);
        let _ = writeln!(&mut manifest, "{}={}:{}", entry.name, entry.data.len(), entry_sha);
    }

    let manifest_path = dir.join(MANIFEST_FILENAME);
    std::fs::write(&manifest_path, manifest)
        .map_err(|e| format!("Failed to write runtime manifest {}: {e}", manifest_path.display()))?;

    let exe_path = dir.join("openconnect.exe");
    if !exe_path.is_file() {
        return Err("Embedded OpenConnect archive did not contain openconnect.exe.".to_string());
    }
    Ok(exe_path)
}

/// Ensures the embedded Windows x64 OpenConnect runtime is extracted and verified on disk,
/// returning the absolute path to the extracted `openconnect.exe`.
#[cfg(all(windows, target_arch = "x86_64"))]
pub fn ensure_embedded_openconnect() -> Result<PathBuf, String> {
    let _guard = EXTRACT_LOCK.lock().unwrap();
    let authoritative = AUTHORITATIVE_MANIFEST
        .as_ref()
        .map_err(|e| e.clone())?;
    let candidates = candidate_runtime_dirs();

    // Fast path: reuse an existing directory ONLY if every file's actual SHA-256 on disk
    // matches the authoritative compiled-in archive digest table (and passes admin ACL checks when elevated).
    let elevated = crate::models::windows_is_elevated();
    for dir in &candidates {
        if elevated && !crate::models::windows_is_admin_protected_path(dir) {
            continue;
        }
        if verify_dir_against_authoritative(dir, authoritative) {
            return Ok(dir.join("openconnect.exe"));
        }
    }

    let mut last_err = String::from("No writable runtime directory found.");
    for dir in &candidates {
        match extract_bundle_into_dir(dir, EMBEDDED_OPENCONNECT_GPOC, EMBEDDED_ARCHIVE_SHA256) {
            Ok(exe) => {
                if elevated && !crate::models::windows_is_admin_protected_path(&exe) {
                    last_err = format!(
                        "Refusing to use extracted embedded runtime outside admin-protected ACL: {}",
                        exe.display()
                    );
                    continue;
                }
                return Ok(exe);
            }
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// Returns the already-extracted embedded `vpnc-script-win.js` path only if the runtime
/// directory passes authoritative SHA-256 verification (prevents tampered script execution).
#[cfg(all(windows, target_arch = "x86_64"))]
pub fn existing_embedded_vpnc_script() -> Option<String> {
    let authoritative = AUTHORITATIVE_MANIFEST.as_ref().ok()?;
    let elevated = crate::models::windows_is_elevated();
    for dir in candidate_runtime_dirs() {
        let script = dir.join("vpnc-script-win.js");
        if elevated && !crate::models::windows_is_admin_protected_path(&script) {
            continue;
        }
        if script.is_file() && verify_dir_against_authoritative(&dir, authoritative) {
            return Some(script.to_string_lossy().to_string());
        }
    }
    None
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[allow(dead_code)]
pub fn ensure_embedded_openconnect() -> Result<PathBuf, String> {
    Err("Embedded OpenConnect runtime is only bundled on Windows x64.".to_string())
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
#[allow(dead_code)]
pub fn existing_embedded_vpnc_script() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_gpoc(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(BUNDLE_MAGIC);
        raw.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (name, data) in entries {
            raw.extend_from_slice(&(name.len() as u16).to_le_bytes());
            raw.extend_from_slice(name.as_bytes());
            raw.extend_from_slice(&(data.len() as u32).to_le_bytes());
            raw.extend_from_slice(data);
        }
        raw
    }

    #[test]
    fn parses_gpoc_archive_and_rejects_path_traversal() {
        let raw = build_synthetic_gpoc(&[
            ("openconnect.exe", b"MZtest"),
            ("vpnc-script-win.js", b"WScript.Quit(0);"),
            ("wintun.dll", b"MZtun"),
        ]);
        let parsed = parse_gpoc_archive(&raw).expect("valid GPOC archive");
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "openconnect.exe");
        assert_eq!(parsed[0].data, b"MZtest");
        assert_eq!(parsed[1].name, "vpnc-script-win.js");
        assert_eq!(parsed[2].name, "wintun.dll");

        // Reject path traversal & absolute names
        for bad_name in ["../evil.dll", r"..\evil.dll", "sub/file.dll", "C:evil.dll", ""] {
            assert!(!is_safe_bundle_filename(bad_name));
            let bad = build_synthetic_gpoc(&[(bad_name, b"x")]);
            assert!(parse_gpoc_archive(&bad).is_err());
        }

        // Reject bad magic and truncated stream
        let mut bad_magic = raw.clone();
        bad_magic[0] = b'X';
        assert!(parse_gpoc_archive(&bad_magic).is_err());
        assert!(parse_gpoc_archive(&raw[..raw.len() - 1]).is_err());

        // Spoofed user-writable paths containing BUNDLE_DIR_NAME must NEVER match embedded runtime
        assert!(!is_embedded_openconnect_path(
            r"C:\Users\victim\Downloads\openconnect-v9.12-222-win64\openconnect.exe"
        ));
        assert!(!is_embedded_openconnect_path(
            r"C:\Temp\openconnect-v9.12-222-win64\evil.exe"
        ));
    }

    #[cfg(all(windows, target_arch = "x86_64"))]
    #[test]
    fn extracts_and_runs_embedded_openconnect_completely_standalone() {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let unique = format!(
            "gpclient_embedded_test_{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let test_dir = if crate::models::windows_is_elevated() {
            // Elevated sessions must reject extracting into user-writable %TEMP%.
            let untrusted_tmp = std::env::temp_dir().join(&unique);
            assert!(
                extract_bundle_into_dir(
                    &untrusted_tmp,
                    EMBEDDED_OPENCONNECT_GPOC,
                    EMBEDDED_ARCHIVE_SHA256,
                )
                .is_err(),
                "elevated runtime extraction into user-writable %TEMP% must be rejected"
            );
            let _ = std::fs::remove_dir_all(&untrusted_tmp);
            crate::models::windows_secure_admin_dir(&unique)
                .expect("create admin-protected test dir")
        } else {
            std::env::temp_dir().join(&unique)
        };
        let exe = extract_bundle_into_dir(
            &test_dir,
            EMBEDDED_OPENCONNECT_GPOC,
            EMBEDDED_ARCHIVE_SHA256,
        )
        .expect("embedded OpenConnect bundle must extract cleanly");

        assert!(exe.is_file());
        assert!(test_dir.join("vpnc-script-win.js").is_file());
        assert!(test_dir.join("wintun.dll").is_file());
        assert!(is_runtime_dir_valid(&test_dir, EMBEDDED_ARCHIVE_SHA256));

        // Same-size 1-byte tamper must be detected by cryptographic per-file SHA-256 verification
        let script_path = test_dir.join("vpnc-script-win.js");
        let mut tampered = std::fs::read(&script_path).expect("read extracted script");
        tampered[0] ^= 0x01;
        std::fs::write(&script_path, &tampered).expect("write tampered script");
        assert!(
            !is_runtime_dir_valid(&test_dir, EMBEDDED_ARCHIVE_SHA256),
            "same-size byte tamper must fail SHA-256 runtime validation"
        );
        // Re-extracting heals the tampered file cleanly
        let _ = extract_bundle_into_dir(
            &test_dir,
            EMBEDDED_OPENCONNECT_GPOC,
            EMBEDDED_ARCHIVE_SHA256,
        )
        .expect("re-extraction must heal tampered runtime file");
        assert!(is_runtime_dir_valid(&test_dir, EMBEDDED_ARCHIVE_SHA256));

        // Dropping an unexpected/sideloaded DLL (e.g. version.dll) must fail authoritative verification
        // and be purged cleanly upon re-extraction.
        let authoritative = AUTHORITATIVE_MANIFEST.as_ref().expect("authoritative manifest");
        assert!(verify_dir_against_authoritative(&test_dir, authoritative));
        let rogue_dll = test_dir.join("version.dll");
        std::fs::write(&rogue_dll, b"MZrogue").expect("write rogue dll");
        assert!(
            !verify_dir_against_authoritative(&test_dir, authoritative),
            "rogue sideloaded DLL must fail authoritative runtime verification"
        );
        let _ = extract_bundle_into_dir(
            &test_dir,
            EMBEDDED_OPENCONNECT_GPOC,
            EMBEDDED_ARCHIVE_SHA256,
        )
        .expect("re-extraction must purge rogue sideloaded DLL");
        assert!(!rogue_dll.exists());
        assert!(verify_dir_against_authoritative(&test_dir, authoritative));

        // Run extracted openconnect.exe with stripped PATH (no C:\Program Files\OpenConnect!)
        // to prove every DLL dependency is self-contained inside the extracted directory.
        let out = std::process::Command::new(&exe)
            .arg("--version")
            .env("PATH", r"C:\Windows\System32;C:\Windows")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("spawn standalone embedded openconnect.exe");

        let script_out = std::process::Command::new("cscript.exe")
            .args([
                "//nologo",
                &test_dir.join("vpnc-script-win.js").to_string_lossy(),
            ])
            .env("reason", "pre-init")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .expect("run extracted vpnc-script-win.js");

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        let script_ok = script_out.status.success();
        let script_err = String::from_utf8_lossy(&script_out.stderr).to_string();
        let _ = std::fs::remove_dir_all(&test_dir);

        assert!(
            out.status.success(),
            "standalone openconnect.exe failed: stdout={stdout} stderr={stderr}"
        );
        assert!(
            script_ok,
            "extracted vpnc-script-win.js pre-init failed: {script_err}"
        );
        assert!(
            stdout.contains("OpenConnect version v9.12"),
            "unexpected standalone version output: {stdout}"
        );
        assert!(
            stdout.to_ascii_lowercase().contains("gp")
                && stdout.to_ascii_lowercase().contains("esp"),
            "expected gp and esp support in standalone openconnect: {stdout}"
        );
    }
}
