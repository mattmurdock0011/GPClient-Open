#![cfg(windows)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::{Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::FromRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use regex::Regex;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{
    ClosePseudoConsole, CreatePseudoConsole, COORD, HPCON,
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

static ANSI_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\x1B(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1B]*(?:\x07|\x1B\\)|[@-Z\\-_])")
        .expect("valid ANSI regex")
});

/// Wraps a hidden Windows Pseudo Console (ConPTY) child process.
/// Guarantees zero C-stdio buffering and real Ctrl+C graceful termination.
pub struct ConPtyProcess {
    hpc: Mutex<HPCON>,
    process_handle: Mutex<HANDLE>,
    input_writer: Mutex<Option<File>>,
    running: Arc<AtomicBool>,
}

unsafe impl Send for ConPtyProcess {}
unsafe impl Sync for ConPtyProcess {}

impl ConPtyProcess {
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
        if !Path::new(exe_path).exists() {
            return Err(format!("openconnect yürütülebilir dosyası bulunamadı: {exe_path}"));
        }

        unsafe {
            let mut in_read: HANDLE = INVALID_HANDLE_VALUE;
            let mut in_write: HANDLE = INVALID_HANDLE_VALUE;
            let mut out_read: HANDLE = INVALID_HANDLE_VALUE;
            let mut out_write: HANDLE = INVALID_HANDLE_VALUE;

            if CreatePipe(&mut in_read, &mut in_write, null(), 0) == 0 {
                return Err("ConPTY giriş pipe oluşturulamadı.".to_string());
            }
            if CreatePipe(&mut out_read, &mut out_write, null(), 0) == 0 {
                CloseHandle(in_read);
                CloseHandle(in_write);
                return Err("ConPTY çıkış pipe oluşturulamadı.".to_string());
            }

            let size = COORD { X: 160, Y: 40 };
            let mut hpc: HPCON = 0;
            let hr = CreatePseudoConsole(size, in_read, out_write, 0, &mut hpc);
            if hr != 0 {
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err(format!("CreatePseudoConsole başarısız: 0x{hr:08X}"));
            }

            // Prepare PROC_THREAD_ATTRIBUTE_LIST
            let mut attr_size: usize = 0;
            InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut attr_size);
            let mut attr_buf = vec![0u8; attr_size];
            let attr_list = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;

            if InitializeProcThreadAttributeList(attr_list, 1, 0, &mut attr_size) == 0 {
                ClosePseudoConsole(hpc);
                CloseHandle(in_read);
                CloseHandle(in_write);
                CloseHandle(out_read);
                CloseHandle(out_write);
                return Err("InitializeProcThreadAttributeList başarısız.".to_string());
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
                return Err("UpdateProcThreadAttribute başarısız.".to_string());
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

            let full_cmd = format!("\"{exe_path}\" {args}");
            let mut cmd_wide: Vec<u16> = OsStr::new(&full_cmd)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            let work_dir_wide: Option<Vec<u16>> = Path::new(exe_path)
                .parent()
                .map(|p| p.as_os_str().encode_wide().chain(std::iter::once(0)).collect());

            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let created = CreateProcessW(
                null(),
                cmd_wide.as_mut_ptr(),
                null(),
                null(),
                0,
                EXTENDED_STARTUPINFO_PRESENT,
                null(),
                work_dir_wide.as_ref().map_or(null(), |v| v.as_ptr()),
                &mut si_ex.StartupInfo as *mut STARTUPINFOW,
                &mut pi,
            );

            DeleteProcThreadAttributeList(attr_list);
            CloseHandle(in_read);
            CloseHandle(out_write);

            if created == 0 {
                ClosePseudoConsole(hpc);
                CloseHandle(in_write);
                CloseHandle(out_read);
                return Err("openconnect.exe başlatılamadı (CreateProcessW hatası).".to_string());
            }

            CloseHandle(pi.hThread);

            let input_file = File::from_raw_handle(in_write as _);
            let mut output_file = File::from_raw_handle(out_read as _);

            let running = Arc::new(AtomicBool::new(true));
            let session = Arc::new(Self {
                hpc: Mutex::new(hpc),
                process_handle: Mutex::new(pi.hProcess),
                input_writer: Mutex::new(Some(input_file)),
                running: running.clone(),
            });

            // Reader thread
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match output_file.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            let raw = String::from_utf8_lossy(&buf[..n]);
                            let cleaned = sanitize_terminal_output(&raw);
                            if !cleaned.is_empty() {
                                on_chunk(cleaned);
                            }
                        }
                        Err(_) => break,
                    }
                }
            });

            // Waiter thread
            let waiter_session = Arc::clone(&session);
            thread::spawn(move || {
                let h_proc = *waiter_session.process_handle.lock().unwrap();
                if !h_proc.is_null() && h_proc != INVALID_HANDLE_VALUE {
                    WaitForSingleObject(h_proc, INFINITE);
                    let mut exit_code: u32 = 0;
                    GetExitCodeProcess(h_proc, &mut exit_code);
                    waiter_session.running.store(false, Ordering::SeqCst);

                    // Drain final PTY output before closing ConPTY
                    thread::sleep(Duration::from_millis(140));
                    waiter_session.close_pseudo_console();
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
        let h_proc = *self.process_handle.lock().unwrap();
        if h_proc.is_null() || h_proc == INVALID_HANDLE_VALUE {
            return false;
        }
        unsafe { WaitForSingleObject(h_proc, 0) != WAIT_OBJECT_0 }
    }

    pub fn send_line(&self, text: &str) -> Result<(), String> {
        let mut guard = self.input_writer.lock().unwrap();
        if let Some(writer) = guard.as_mut() {
            let payload = format!("{text}\r");
            writer.write_all(payload.as_bytes()).map_err(|e| e.to_string())?;
            writer.flush().map_err(|e| e.to_string())?;
            Ok(())
        } else {
            Err("ConPTY giriş akışı kapalı.".to_string())
        }
    }

    pub fn send_ctrl_c(&self) {
        let mut guard = self.input_writer.lock().unwrap();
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
        let h_proc = *self.process_handle.lock().unwrap();
        if !h_proc.is_null() && h_proc != INVALID_HANDLE_VALUE && self.is_running() {
            unsafe {
                TerminateProcess(h_proc, 1);
            }
        }
    }

    fn close_pseudo_console(&self) {
        let mut guard = self.hpc.lock().unwrap();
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
        if let Ok(mut h_proc) = self.process_handle.lock() {
            if !h_proc.is_null() && *h_proc != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(*h_proc);
                }
                *h_proc = null_mut();
            }
        }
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
}
