#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use zeroize::Zeroize;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::Globalization::{
    GetACP, GetLocaleInfoW, MultiByteToWideChar, CP_ACP, CP_UTF8, LOCALE_IDEFAULTANSICODEPAGE,
    LOCALE_USER_DEFAULT,
};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, COORD, HPCON,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetExitCodeProcess,
    InitializeProcThreadAttributeList, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject, EXTENDED_STARTUPINFO_PRESENT, INFINITE, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

const PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE: usize = 0x0002_0016;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;

/// Quotes a single Windows command-line argument according to Microsoft's
/// `CommandLineToArgvW` / MSVCRT rules so embedded quotes, spaces, tabs, and
/// trailing backslashes cannot inject additional CLI flags.
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"')) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => backslashes += 1,
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            c => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(c);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

fn build_unicode_env_block(extra_env: &[(&str, &str)]) -> Vec<u16> {
    let mut entries: Vec<(String, String)> = std::env::vars().collect();
    for &(k, v) in extra_env {
        if let Some(existing) = entries.iter_mut().find(|(ek, _)| ek.eq_ignore_ascii_case(k)) {
            existing.1.zeroize();
            existing.1 = v.to_string();
        } else {
            entries.push((k.to_string(), v.to_string()));
        }
    }
    entries.sort_by_key(|a| a.0.to_ascii_uppercase());
    let mut block = Vec::<u16>::new();
    for (mut k, mut v) in entries {
        if k.is_empty() || k.contains('=') || k.contains('\0') || v.contains('\0') {
            k.zeroize();
            v.zeroize();
            continue;
        }
        let mut line = format!("{k}={v}");
        block.extend(OsStr::new(&line).encode_wide());
        block.push(0);
        line.zeroize();
        k.zeroize();
        v.zeroize();
    }
    block.push(0);
    block
}

static ANSI_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1B(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[@-Z\\-_])")
        .expect("valid ANSI regex")
});

/// Wraps a hidden Windows Pseudo Console (ConPTY) child process.
/// Guarantees zero C-stdio buffering and real Ctrl+C graceful termination.
pub struct ConPtyProcess {
    hpc: Mutex<HPCON>,
    process_handle: Mutex<HANDLE>,
    job_handle: Mutex<HANDLE>,
    input_writer: Mutex<Option<File>>,
    running: Arc<AtomicBool>,
}

unsafe impl Send for ConPtyProcess {}
unsafe impl Sync for ConPtyProcess {}

impl ConPtyProcess {
    #[allow(dead_code)]
    pub fn spawn<FOut, FExit>(
        exe_path: &str,
        args: &str,
        on_chunk: FOut,
        on_exit: FExit,
    ) -> Result<Arc<Self>, String>
    where
        FOut: Fn(String) + Send + 'static,
        FExit: Fn(i32) + Send + 'static,
    {
        Self::spawn_raw(exe_path, args, &[], on_chunk, on_exit)
    }

    pub fn spawn_with_env<FOut, FExit>(
        exe_path: &str,
        args: &[String],
        extra_env: &[(&str, &str)],
        on_chunk: FOut,
        on_exit: FExit,
    ) -> Result<Arc<Self>, String>
    where
        FOut: Fn(String) + Send + 'static,
        FExit: Fn(i32) + Send + 'static,
    {
        let escaped_args: String = args
            .iter()
            .map(|a| quote_windows_arg(a))
            .collect::<Vec<_>>()
            .join(" ");
        Self::spawn_raw(exe_path, &escaped_args, extra_env, on_chunk, on_exit)
    }

    fn spawn_raw<FOut, FExit>(
        exe_path: &str,
        args: &str,
        extra_env: &[(&str, &str)],
        on_chunk: FOut,
        on_exit: FExit,
    ) -> Result<Arc<Self>, String>
    where
        FOut: Fn(String) + Send + 'static,
        FExit: Fn(i32) + Send + 'static,
    {
        if !Path::new(exe_path).exists() {
            return Err(format!("OpenConnect executable not found: {exe_path}"));
        }

        unsafe {
            let mut in_read: HANDLE = INVALID_HANDLE_VALUE;
            let mut in_write: HANDLE = INVALID_HANDLE_VALUE;
            let mut out_read: HANDLE = INVALID_HANDLE_VALUE;
            let mut out_write: HANDLE = INVALID_HANDLE_VALUE;

            if CreatePipe(&mut in_read, &mut in_write, null(), 0) == 0 {
                return Err("Failed to create ConPTY input pipe.".to_string());
            }
            if CreatePipe(&mut out_read, &mut out_write, null(), 0) == 0 {
                CloseHandle(in_read);
                CloseHandle(in_write);
                return Err("Failed to create ConPTY output pipe.".to_string());
            }

            let size = COORD { X: 512, Y: 40 };
            let mut hpc: HPCON = 0;
            let hr = CreatePseudoConsole(size, in_read, out_write, 0, &mut hpc);
            if hr != 0 {
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err(format!("CreatePseudoConsole failed: 0x{hr:08X}"));
            }

            // Prepare properly pointer-aligned PROC_THREAD_ATTRIBUTE_LIST
            let mut attr_size: usize = 0;
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
            let word_len = attr_size.div_ceil(std::mem::size_of::<usize>()).max(1);
            let mut attr_buf = vec![0usize; word_len];
            let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;

            if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
                ClosePseudoConsole(hpc);
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err("InitializeProcThreadAttributeList failed.".to_string());
            }

            if UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
                hpc as *const std::ffi::c_void,
                std::mem::size_of::<HPCON>(),
                null_mut(),
                null_mut(),
            ) == 0
            {
                DeleteProcThreadAttributeList(attr_list);
                ClosePseudoConsole(hpc);
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err("UpdateProcThreadAttribute failed.".to_string());
            }

            let mut si_ex: STARTUPINFOEXW = std::mem::zeroed();
            si_ex.StartupInfo = STARTUPINFOW {
                cb: std::mem::size_of::<STARTUPINFOEXW>() as u32,
                // Null std handles + STARTF_USESTDHANDLES prevents inheriting parent redirected pipes
                // so the child attaches cleanly to our ConPTY.
                dwFlags: STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES,
                wShowWindow: SW_HIDE as u16,
                hStdInput: null_mut(),
                hStdOutput: null_mut(),
                hStdError: null_mut(),
                ..std::mem::zeroed()
            };
            si_ex.lpAttributeList = attr_list;

            if exe_path.contains('\0') || args.contains('\0') {
                return Err("Refusing to launch process with interior NUL byte.".to_string());
            }
            let exe_wide: Vec<u16> = OsStr::new(exe_path)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let full_cmd = if args.is_empty() {
                quote_windows_arg(exe_path)
            } else {
                format!("{} {args}", quote_windows_arg(exe_path))
            };
            let mut cmd_wide: Vec<u16> = OsStr::new(&full_cmd)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let mut env_block: Option<Vec<u16>> = if extra_env.is_empty() {
                None
            } else {
                Some(build_unicode_env_block(extra_env))
            };
            let creation_flags = if env_block.is_some() {
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT
            } else {
                EXTENDED_STARTUPINFO_PRESENT
            };

            let work_dir_wide: Option<Vec<u16>> = Path::new(exe_path)
                .parent()
                .map(|p| p.as_os_str().encode_wide().chain(std::iter::once(0)).collect());

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let created = CreateProcessW(
                exe_wide.as_ptr(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                0,
                creation_flags,
                env_block.as_ref().map_or(null(), |v| v.as_ptr() as *const std::ffi::c_void),
                work_dir_wide.as_ref().map_or(null(), |v| v.as_ptr()),
                &mut si_ex.StartupInfo as *mut STARTUPINFOW,
                &mut pi,
            );
            if let Some(ref mut block) = env_block {
                block.zeroize();
            }

            DeleteProcThreadAttributeList(attr_list);
            CloseHandle(in_read);
            CloseHandle(out_write);

            if created == 0 {
                ClosePseudoConsole(hpc);
                CloseHandle(in_write);
                CloseHandle(out_read);
                return Err("Failed to launch openconnect.exe (CreateProcessW error).".to_string());
            }

            CloseHandle(pi.hThread);

            // Attach the spawned child (and any cscript/powershell grandchildren) to a Job Object
            // with KILL_ON_JOB_CLOSE so an app crash never orphans an elevated openconnect.exe.
            let mut job_handle: HANDLE = CreateJobObjectW(null(), null());
            if !job_handle.is_null() && job_handle != INVALID_HANDLE_VALUE {
                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_limit = SetInformationJobObject(
                    job_handle,
                    JobObjectExtendedLimitInformation,
                    &limits as *const _ as *const core::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                let ok_assign = if ok_limit != 0 {
                    AssignProcessToJobObject(job_handle, pi.hProcess)
                } else {
                    0
                };
                if ok_limit == 0 || ok_assign == 0 {
                    CloseHandle(job_handle);
                    job_handle = null_mut();
                }
            } else {
                job_handle = null_mut();
            }

            let input_file = File::from_raw_handle(in_write as _);
            let mut output_file = File::from_raw_handle(out_read as _);

            let running = Arc::new(AtomicBool::new(true));
            let session = Arc::new(Self {
                hpc: Mutex::new(hpc),
                process_handle: Mutex::new(pi.hProcess),
                job_handle: Mutex::new(job_handle),
                input_writer: Mutex::new(Some(input_file)),
                running: running.clone(),
            });

            let (reader_done_tx, reader_done_rx) = mpsc::channel::<()>();

            // Reader thread (UTF-8 aware with Windows CP_ACP fallback for MinGW/MSVCRT ANSI output)
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut carry = Vec::<u8>::new();
                loop {
                    match output_file.read(&mut buf) {
                        Ok(0) => {
                            if !carry.is_empty() {
                                let raw = decode_pty_bytes(&carry, true);
                                let cleaned = sanitize_terminal_output(&raw);
                                if !cleaned.is_empty() {
                                    on_chunk(cleaned);
                                }
                            }
                            break;
                        }
                        Ok(n) => {
                            carry.extend_from_slice(&buf[..n]);
                            let (raw, remaining) = decode_pty_stream_chunk(&carry);
                            carry = remaining;
                            let cleaned = sanitize_terminal_output(&raw);
                            if !cleaned.is_empty() {
                                on_chunk(cleaned);
                            }
                        }
                        Err(_) => break,
                    }
                }
                let _ = reader_done_tx.send(());
            });

            // Waiter thread
            let waiter_session = Arc::clone(&session);
            thread::spawn(move || {
                let h_proc = *waiter_session
                    .process_handle
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if !h_proc.is_null() && h_proc != INVALID_HANDLE_VALUE {
                    WaitForSingleObject(h_proc, INFINITE);
                    let mut exit_code: u32 = 0;
                    GetExitCodeProcess(h_proc, &mut exit_code);
                    waiter_session.running.store(false, Ordering::SeqCst);

                    // Close ConPTY first so Windows flushes buffered PTY output and sends EOF to the
                    // reader pipe, then wait for the reader thread to finish delivering tail lines.
                    waiter_session.close_pseudo_console();
                    let _ = reader_done_rx.recv_timeout(Duration::from_secs(1));
                    on_exit(exit_code as i32);
                }
            });

            Ok(session)
        }
    }

    pub fn is_running(&self) -> bool {
        if !self.running.load(Ordering::SeqCst) {
            return false;
        }
        let h_proc = *self.process_handle.lock().unwrap_or_else(|e| e.into_inner());
        if h_proc.is_null() || h_proc == INVALID_HANDLE_VALUE {
            return false;
        }
        unsafe { WaitForSingleObject(h_proc, 0) != WAIT_OBJECT_0 }
    }

    pub fn send_line(&self, text: &str) -> Result<(), String> {
        let mut guard = self.input_writer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(writer) = guard.as_mut() {
            let mut payload = format!("{text}\r");
            let res = writer
                .write_all(payload.as_bytes())
                .and_then(|_| writer.flush());
            payload.zeroize();
            res.map_err(|e| e.to_string())
        } else {
            Err("ConPTY input stream is closed.".to_string())
        }
    }

    pub fn send_ctrl_c(&self) {
        let mut guard = self.input_writer.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(writer) = guard.as_mut() {
            let _ = writer.write_all(&[0x03]);
            let _ = writer.flush();
        }
    }

    pub fn stop_gracefully(&self, timeout_ms: u64) -> bool {
        if !self.is_running() {
            return true;
        }
        self.send_ctrl_c();
        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(timeout_ms) {
            if !self.is_running() {
                return true;
            }
            thread::sleep(Duration::from_millis(80));
        }

        // Second Ctrl+C attempt before terminate
        self.send_ctrl_c();
        thread::sleep(Duration::from_millis(900));
        if !self.is_running() {
            return true;
        }

        self.force_kill();
        false
    }

    pub fn force_kill(&self) {
        let h_job = *self.job_handle.lock().unwrap_or_else(|e| e.into_inner());
        if !h_job.is_null() && h_job != INVALID_HANDLE_VALUE {
            unsafe {
                TerminateJobObject(h_job, 1);
            }
        }
        let h_proc = *self.process_handle.lock().unwrap_or_else(|e| e.into_inner());
        if !h_proc.is_null() && h_proc != INVALID_HANDLE_VALUE && self.is_running() {
            unsafe {
                TerminateProcess(h_proc, 1);
            }
        }
    }

    fn close_pseudo_console(&self) {
        let mut guard = self.hpc.lock().unwrap_or_else(|e| e.into_inner());
        if *guard != 0 {
            unsafe {
                ClosePseudoConsole(*guard);
            }
            *guard = 0;
        }
    }
}

impl Drop for ConPtyProcess {
    fn drop(&mut self) {
        self.close_pseudo_console();
        if let Ok(mut guard) = self.input_writer.lock() {
            *guard = None;
        }
        if let Ok(mut h_job) = self.job_handle.lock()
            && !h_job.is_null()
            && *h_job != INVALID_HANDLE_VALUE
        {
            unsafe {
                CloseHandle(*h_job);
            }
            *h_job = null_mut();
        }
        if let Ok(mut h_proc) = self.process_handle.lock()
            && !h_proc.is_null() && *h_proc != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(*h_proc);
                }
                *h_proc = null_mut();
            }
    }
}

/// Decodes a ConPTY byte stream chunk:
/// - Preserves valid UTF-8 sequences (e.g. `cscript.exe` / Win32 `WriteConsoleW`)
/// - Buffers trailing incomplete multi-byte UTF-8 sequences for the next pipe read
/// - Decodes invalid UTF-8 runs via Windows `MultiByteToWideChar(CP_ACP)` so MinGW/MSVCRT
///   localized output (e.g. CP1254 Turkish `ü/ı/ş/ğ/ç/ö`, CP1252 German/French/Spanish) renders cleanly.
fn decode_pty_stream_chunk(input: &[u8]) -> (String, Vec<u8>) {
    let mut out = String::with_capacity(input.len());
    let mut cur = input;
    while !cur.is_empty() {
        match std::str::from_utf8(cur) {
            Ok(valid) => {
                out.push_str(valid);
                return (out, Vec::new());
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    out.push_str(std::str::from_utf8(&cur[..valid_len]).unwrap_or(""));
                    cur = &cur[valid_len..];
                }
                match err.error_len() {
                    None => {
                        // Incomplete UTF-8 sequence at the end of the chunk — hold for next read
                        return (out, cur.to_vec());
                    }
                    Some(bad_len) => {
                        out.push_str(&decode_ansi_cp_acp(&cur[..bad_len]));
                        cur = &cur[bad_len..];
                    }
                }
            }
        }
    }
    (out, Vec::new())
}

fn decode_pty_bytes(input: &[u8], flush_tail: bool) -> String {
    let (mut out, rem) = decode_pty_stream_chunk(input);
    if flush_tail && !rem.is_empty() {
        out.push_str(&decode_ansi_cp_acp(&rem));
    }
    out
}

fn resolve_fallback_ansi_codepage() -> u32 {
    unsafe {
        let acp = GetACP();
        if acp != 0 && acp != CP_UTF8 {
            return CP_ACP;
        }
        // When Windows 11 UTF-8 Beta is enabled (GetACP() == 65001), CP_ACP itself is UTF-8,
        // so non-UTF-8 MinGW/MSVCRT ANSI bytes must be decoded with the user's locale ANSI code page
        // (e.g. 1254 for tr-TR, 1252 for Western European/English) rather than UTF-8.
        let mut buf = [0u16; 16];
        let len = GetLocaleInfoW(
            LOCALE_USER_DEFAULT,
            LOCALE_IDEFAULTANSICODEPAGE,
            buf.as_mut_ptr(),
            buf.len() as i32,
        );
        if len > 1 {
            let s = String::from_utf16_lossy(&buf[..(len as usize - 1)]);
            if let Ok(cp) = s.trim().parse::<u32>()
                && cp != 0 && cp != CP_UTF8 {
                    return cp;
                }
        }
        1252
    }
}

fn decode_ansi_cp_acp(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let codepage = resolve_fallback_ansi_codepage();
    unsafe {
        let needed = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            null_mut(),
            0,
        );
        if needed <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            bytes.len() as i32,
            wide.as_mut_ptr(),
            needed,
        );
        if written <= 0 {
            return String::from_utf8_lossy(bytes).into_owned();
        }
        String::from_utf16_lossy(&wide[..written as usize])
    }
}

pub fn sanitize_terminal_output(raw: &str) -> String {
    let stripped = ANSI_REGEX.replace_all(raw, "");
    let normalized = stripped.replace("\r\n", "\n").replace('\r', "");
    normalized
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || (c as u32) >= 0x20)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    #[test]
    fn sanitize_strips_ansi_and_carriage_returns() {
        let raw = "\x1b[32mConnected\x1b[0m\r\nPassword: ";
        assert_eq!(sanitize_terminal_output(raw), "Connected\nPassword: ");
    }

    #[test]
    fn decodes_split_utf8_and_cp_acp_fallback_without_replacement_char() {
        // Split 2-byte UTF-8 character 'ü' (0xC3 0xBC) across two pipe reads
        let (part1, carry) = decode_pty_stream_chunk(b"S\xc3");
        assert_eq!(part1, "S");
        assert_eq!(carry, vec![0xC3]);
        let mut next = carry;
        next.extend_from_slice(b"\xbcrm");
        let (part2, carry2) = decode_pty_stream_chunk(&next);
        assert_eq!(part2, "ürm");
        assert!(carry2.is_empty());

        // Raw CP1252/CP1254 byte 0xFC ('ü') must decode cleanly via CP_ACP (no U+FFFD)
        let decoded = decode_pty_bytes(b"T\xfcrkiye", true);
        assert!(!decoded.contains('\u{FFFD}'));
        assert!(decoded.starts_with('T') && decoded.ends_with("rkiye"));
    }

    #[test]
    fn conpty_captures_output_from_cmd_process() {
        let (tx, rx) = mpsc::channel::<String>();
        let captured = Arc::new(Mutex::new(String::new()));
        let captured_clone = Arc::clone(&captured);

        let proc = ConPtyProcess::spawn(
            r"C:\Windows\System32\cmd.exe",
            "/C echo GPCLIENT_CONPTY_OK",
            move |chunk| {
                let mut g = captured_clone.lock().unwrap();
                g.push_str(&chunk);
                if g.contains("GPCLIENT_CONPTY_OK") {
                    let _ = tx.send(g.clone());
                }
            },
            |_code| {},
        )
        .expect("ConPtyProcess should spawn cmd.exe");

        let out = rx
            .recv_timeout(Duration::from_secs(5))
            .expect("ConPTY should flush stdout in real time");
        assert!(out.contains("GPCLIENT_CONPTY_OK"));
        let _ = proc.stop_gracefully(1500);
    }

    #[test]
    fn quotes_windows_command_line_args_safely() {
        assert_eq!(quote_windows_arg("--protocol=gp"), "--protocol=gp");
        assert_eq!(
            quote_windows_arg(r"C:\Program Files\OpenConnect\vpnc-script-win.js"),
            r#""C:\Program Files\OpenConnect\vpnc-script-win.js""#
        );
        // Embedded double quote and trailing backslash must be escaped so no extra arg is injected
        assert_eq!(
            quote_windows_arg(r#"foo" --script=evil.js"#),
            r#""foo\" --script=evil.js""#
        );
        assert_eq!(
            quote_windows_arg(r"C:\Path With Space\"),
            r#""C:\Path With Space\\""#
        );
    }
}
