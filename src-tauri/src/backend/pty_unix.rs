#![cfg(not(windows))]

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use zeroize::Zeroize;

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

        let out_handle = stdout.map(|mut out| {
            let cb = on_chunk.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = out.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    cb(String::from_utf8_lossy(&buf[..n]).to_string());
                }
            })
        });

        let err_handle = stderr.map(|mut err| {
            let cb = on_chunk;
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while let Ok(n) = err.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    cb(String::from_utf8_lossy(&buf[..n]).to_string());
                }
            })
        });

        let waiter = Arc::clone(&session);
        thread::spawn(move || {
            let mut exit_code = -1;
            loop {
                {
                    let mut guard = waiter.child.lock().unwrap();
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
                thread::sleep(Duration::from_millis(120));
            }
            if let Some(h) = out_handle {
                let _ = h.join();
            }
            if let Some(h) = err_handle {
                let _ = h.join();
            }
            waiter.running.store(false, Ordering::SeqCst);
            on_exit(exit_code);
        });

        Ok(session)
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn send_line(&self, text: &str) -> Result<(), String> {
        let mut guard = self.stdin.lock().unwrap();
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
        // Send SIGINT directly via libc while holding the Child lock and verifying it has not
        // yet been reaped, avoiding external PATH `kill` lookup and PID-reuse races.
        {
            if let Ok(mut guard) = self.child.lock()
                && let Some(c) = guard.as_mut()
                && matches!(c.try_wait(), Ok(None))
                && let Ok(pid) = i32::try_from(self.pid)
                && pid > 0
            {
                unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGINT);
                }
            }
        }

        let start = Instant::now();
        while start.elapsed() < Duration::from_millis(timeout_ms) {
            if !self.is_running() {
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }

        if let Ok(mut guard) = self.child.lock()
            && let Some(c) = guard.as_mut()
        {
            let _ = c.kill();
        }
        false
    }
}
