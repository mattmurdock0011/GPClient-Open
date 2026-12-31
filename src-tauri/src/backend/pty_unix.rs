#![cfg(not(windows))]

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroize;

/// Decodes all complete UTF-8 sequences from `carry`, retaining any incomplete
/// multi-byte UTF-8 sequence at the end of the buffer for the next `read()` chunk.
fn drain_valid_utf8(carry: &mut Vec<u8>) -> String {
    let mut out = String::new();
    let mut idx = 0usize;
    while idx < carry.len() {
        match std::str::from_utf8(&carry[idx..]) {
            Ok(valid) => {
                out.push_str(valid);
                idx = carry.len();
                break;
            }
            Err(e) => {
                let valid_len = e.valid_up_to();
                if valid_len > 0 {
                    out.push_str(
                        std::str::from_utf8(&carry[idx..idx + valid_len]).unwrap_or_default(),
                    );
                    idx += valid_len;
                }
                if let Some(err_len) = e.error_len() {
                    out.push('\u{FFFD}');
                    idx += err_len;
                } else {
                    // Incomplete multi-byte UTF-8 sequence at end of chunk; keep for next read.
                    break;
                }
            }
        }
    }
    carry.drain(..idx);
    out
}

/// Cross-platform macOS / Linux OpenConnect process wrapper.
pub struct UnixPtyProcess {
    child: Mutex<Option<Child>>,
    stdin: Mutex<Option<ChildStdin>>,
    pid: u32,
    running: Arc<AtomicBool>,
}

impl UnixPtyProcess {
    #[allow(dead_code)]
    pub fn spawn<FOut, FExit>(
        exe_path: &str,
        args: &[String],
        on_chunk: FOut,
        on_exit: FExit,
    ) -> Result<Arc<Self>, String>
    where
        FOut: Fn(String) + Send + Clone + 'static,
        FExit: Fn(i32) + Send + 'static,
    {
        Self::spawn_with_env(exe_path, args, &[], on_chunk, on_exit)
    }

    pub fn spawn_with_env<FOut, FExit>(
        exe_path: &str,
        args: &[String],
        extra_env: &[(&str, &str)],
        on_chunk: FOut,
        on_exit: FExit,
    ) -> Result<Arc<Self>, String>
    where
        FOut: Fn(String) + Send + Clone + 'static,
        FExit: Fn(i32) + Send + 'static,
    {
        let mut cmd = Command::new(exe_path);
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            // Place openconnect and its vpnc-script children in an isolated process group
            // so SIGINT/SIGKILL reaches child scripts without leaking into our own process group.
            unsafe {
                cmd.pre_exec(|| {
                    let _ = libc::setpgid(0, 0);
                    Ok(())
                });
            }
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to launch openconnect ({exe_path}): {e}"))?;

        let pid = child.id();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let running = Arc::new(AtomicBool::new(true));

        let session = Arc::new(Self {
            child: Mutex::new(Some(child)),
            stdin: Mutex::new(stdin),
            pid,
            running: running.clone(),
        });

        let out_done_rx = stdout.map(|mut out| {
            let (tx, rx) = mpsc::channel::<()>();
            let cb = on_chunk.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut carry: Vec<u8> = Vec::new();
                while let Ok(n) = out.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    carry.extend_from_slice(&buf[..n]);
                    let chunk = drain_valid_utf8(&mut carry);
                    if !chunk.is_empty() {
                        cb(chunk);
                    }
                }
                if !carry.is_empty() {
                    cb(String::from_utf8_lossy(&carry).to_string());
                }
                let _ = tx.send(());
            });
            rx
        });

        let err_done_rx = stderr.map(|mut err| {
            let (tx, rx) = mpsc::channel::<()>();
            let cb = on_chunk;
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let mut carry: Vec<u8> = Vec::new();
                while let Ok(n) = err.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    carry.extend_from_slice(&buf[..n]);
                    let chunk = drain_valid_utf8(&mut carry);
                    if !chunk.is_empty() {
                        cb(chunk);
                    }
                }
                if !carry.is_empty() {
                    cb(String::from_utf8_lossy(&carry).to_string());
                }
                let _ = tx.send(());
            });
            rx
        });

        let waiter = Arc::clone(&session);
        thread::spawn(move || {
            let mut exit_code = -1;
            loop {
                {
                    let mut guard = waiter.child.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(c) = guard.as_mut() {
                        match c.try_wait() {
                            Ok(Some(status)) => {
                                exit_code = status.code().unwrap_or(-1);
                                break;
                            }
                            Ok(None) => {}
                            Err(_) => break,
                        }
                    } else {
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(80));
            }
            // Mark process exited immediately once reaped so stop_gracefully() does not escalate
            // to SIGKILL while waiting on inherited grandchild pipe descriptors.
            waiter.running.store(false, Ordering::SeqCst);
            if let Ok(mut stdin_guard) = waiter.stdin.lock() {
                *stdin_guard = None;
            }
            // Share a single 400ms total deadline across stdout/stderr drain so disconnect()'s
            // 1500ms wait reliably observes on_exit() even if a grandchild keeps pipes open.
            let drain_deadline = Instant::now() + Duration::from_millis(400);
            if let Some(rx) = out_done_rx {
                let rem = drain_deadline.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    let _ = rx.recv_timeout(rem);
                }
            }
            if let Some(rx) = err_done_rx {
                let rem = drain_deadline.saturating_duration_since(Instant::now());
                if !rem.is_zero() {
                    let _ = rx.recv_timeout(rem);
                }
            }
            on_exit(exit_code);
        });

        Ok(session)
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn send_line(&self, text: &str) -> Result<(), String> {
        let mut guard = self.stdin.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(stdin) = guard.as_mut() {
            let mut payload = format!("{text}\n");
            let res = stdin
                .write_all(payload.as_bytes())
                .and_then(|_| stdin.flush());
            payload.zeroize();
            res.map_err(|e| e.to_string())
        } else {
            Err("stdin stream is closed.".to_string())
        }
    }

    pub fn stop_gracefully(&self, timeout_ms: u64) -> bool {
        if !self.is_running() {
            return true;
        }
        // Send SIGINT to the isolated process group (-pid) while holding the Child lock and
        // verifying it has not yet been reaped, avoiding PID-reuse races and orphaned children.
        {
            if let Ok(mut guard) = self.child.lock()
                && let Some(c) = guard.as_mut()
                && matches!(c.try_wait(), Ok(None))
                && let Ok(pid) = i32::try_from(self.pid)
                && pid > 0
            {
                unsafe {
                    if libc::kill(-(pid as libc::pid_t), libc::SIGINT) != 0 {
                        libc::kill(pid as libc::pid_t, libc::SIGINT);
                    }
                }
            }
        }

        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(timeout_ms) {
            if !self.is_running() {
                return true;
            }
            thread::sleep(Duration::from_millis(80));
        }

        if let Ok(mut stdin_guard) = self.stdin.lock() {
            *stdin_guard = None;
        }
        if let Ok(mut guard) = self.child.lock()
            && let Some(c) = guard.as_mut()
            && matches!(c.try_wait(), Ok(None))
        {
            if let Ok(pid) = i32::try_from(self.pid)
                && pid > 0
            {
                unsafe {
                    let _ = libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
                }
            }
            let _ = c.kill();
        }
        let kill_wait = Instant::now();
        while kill_wait.elapsed() < Duration::from_millis(300) {
            if !self.is_running() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        false
    }
}

impl Drop for UnixPtyProcess {
    fn drop(&mut self) {
        if let Ok(mut stdin_guard) = self.stdin.lock() {
            *stdin_guard = None;
        }
        if let Ok(mut guard) = self.child.lock()
            && let Some(c) = guard.as_mut()
            && matches!(c.try_wait(), Ok(None))
        {
            if let Ok(pid) = i32::try_from(self.pid)
                && pid > 0
            {
                unsafe {
                    let _ = libc::kill(-(pid as libc::pid_t), libc::SIGTERM);
                }
            }
            let _ = c.kill();
        }
    }
}
