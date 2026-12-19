//! Process-level boot/failure tests for the `bytehive` CLI binary.
//!
//! Each test spawns the real binary, uses its own temp dir, waits with bounded
//! deadlines (no unbounded sleeps), and always kills/reaps the child via an
//! RAII guard so no process leaks on panic.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

/// Serialises tests that allocate/free ephemeral ports so one test cannot grab
/// a port another test just released before its child binds it.
static PORT_TEST_LOCK: Mutex<()> = Mutex::new(());

fn bytehive_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bytehive")
}

/// Kills and reaps the child if it is still alive, including on panic.
struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child already reaped")
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

fn wait_for_exit(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait().expect("try_wait on child") {
            Some(status) => return Some(status),
            None => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(POLL_INTERVAL);
            }
        }
    }
}

fn free_local_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn escape_toml_basic_string(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}

fn write_boot_config(dir: &Path, port: u16) -> PathBuf {
    let cfg = dir.join("config.toml");
    let logs_dir = escape_toml_basic_string(&dir.join("logs").display().to_string());
    let content = format!(
        "[framework]\n\
         http_addr = \"127.0.0.1:{port}\"\n\
         log_level = \"info\"\n\
         \n\
         [logging]\n\
         dir = \"{logs_dir}\"\n\
         cleanup_interval_secs = 0\n"
    );
    std::fs::write(&cfg, content).expect("write config");
    cfg
}

/// One-shot raw HTTP GET. Returns `None` on connect/write/read failure so the
/// caller can retry while the server is still starting.
fn try_http_get(port: u16, path: &str) -> Option<String> {
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(250)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                // Enough to inspect the status line and headers.
                if response.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                break;
            }
            Err(_) => return None,
        }
    }
    if response.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(&response).into_owned())
}

#[test]
fn config_path_that_is_directory_fails_closed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut child = Command::new(bytehive_bin())
        .arg("--config")
        .arg(dir.path())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bytehive");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let mut guard = ChildGuard::new(child);

    let status = wait_for_exit(guard.child_mut(), STARTUP_TIMEOUT)
        .expect("bytehive must exit promptly when --config is a directory");
    let mut stderr = String::new();
    stderr_pipe
        .read_to_string(&mut stderr)
        .expect("read child stderr");

    assert!(!status.success(), "stderr: {stderr}");
    assert_eq!(status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("config file") && stderr.contains("refusing to start"),
        "stderr should explain the config failure: {stderr}"
    );
}

#[test]
fn missing_config_starts_with_defaults_and_logs_notice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing.toml");
    assert!(!missing.exists());

    let mut child = Command::new(bytehive_bin())
        .arg("--config")
        .arg(&missing)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bytehive");
    let stderr_pipe = child.stderr.take().expect("stderr piped");
    let (tx, rx) = mpsc::channel::<String>();
    let reader = thread::spawn(move || {
        let reader = BufReader::new(stderr_pipe);
        for line in reader.lines() {
            match line {
                Ok(line) => {
                    if tx.send(line).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    let mut guard = ChildGuard::new(child);

    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let mut stderr = String::new();
    let mut started = false;
    while Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(line) => {
                stderr.push_str(&line);
                stderr.push('\n');
                if stderr.contains("not found — starting with built-in defaults")
                    && stderr.contains("ByteHive running")
                {
                    started = true;
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some(status) = guard.child_mut().try_wait().expect("try_wait") {
                    let _ = reader.join();
                    panic!("bytehive exited before startup ({status}); stderr: {stderr}");
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let status = guard.child_mut().wait().expect("wait");
                panic!("bytehive exited before startup ({status}); stderr: {stderr}");
            }
        }
    }
    if !started {
        guard.kill_and_wait();
        let _ = reader.join();
        panic!("timed out waiting for startup notice; stderr: {stderr}");
    }

    assert!(
        stderr.contains("not found — starting with built-in defaults"),
        "missing config should log the defaults notice: {stderr}"
    );
    assert!(
        guard.child_mut().try_wait().expect("try_wait").is_none(),
        "server should still be running after startup: {stderr}"
    );

    guard.kill_and_wait();
    let _ = reader.join();
}

#[test]
fn valid_config_boots_on_ephemeral_port_and_serves_setup_portal() {
    let _port_guard = PORT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("tempdir");
    let port = free_local_port();
    let cfg = write_boot_config(dir.path(), port);

    let mut child = Command::new(bytehive_bin())
        .arg("--config")
        .arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bytehive");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let mut guard = ChildGuard::new(child);

    let deadline = Instant::now() + STARTUP_TIMEOUT;
    let mut response = None;
    let mut early_exit = None;
    while Instant::now() < deadline {
        if let Some(status) = guard.child_mut().try_wait().expect("try_wait") {
            early_exit = Some(status);
            break;
        }
        if let Some(resp) = try_http_get(port, "/setup") {
            if resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200") {
                response = Some(resp);
                break;
            }
        }
        thread::sleep(POLL_INTERVAL);
    }

    let Some(resp) = response else {
        guard.kill_and_wait();
        let mut stderr = String::new();
        let _ = stderr_pipe.read_to_string(&mut stderr);
        panic!(
            "server did not serve /setup on 127.0.0.1:{port} (early_exit={early_exit:?}); stderr: {stderr}"
        );
    };

    assert!(
        resp.contains("HTTP/1."),
        "expected an HTTP response, got: {resp}"
    );
    assert!(
        guard.child_mut().try_wait().expect("try_wait").is_none(),
        "server should still be running while serving requests"
    );

    guard.kill_and_wait();
}

#[test]
fn occupied_http_port_exits_nonzero_with_clear_error() {
    let _port_guard = PORT_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = tempfile::tempdir().expect("tempdir");
    // Keep the listener alive so the child cannot bind the same address.
    let occupied = TcpListener::bind("127.0.0.1:0").expect("bind occupied port");
    let port = occupied.local_addr().expect("local addr").port();
    let cfg = write_boot_config(dir.path(), port);

    let mut child = Command::new(bytehive_bin())
        .arg("--config")
        .arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bytehive");
    let mut stderr_pipe = child.stderr.take().expect("stderr piped");
    let mut guard = ChildGuard::new(child);

    let status = wait_for_exit(guard.child_mut(), STARTUP_TIMEOUT);
    if status.is_none() {
        guard.kill_and_wait();
    }
    let mut stderr = String::new();
    stderr_pipe
        .read_to_string(&mut stderr)
        .expect("read child stderr");
    let status = status
        .unwrap_or_else(|| panic!("bytehive should exit when port is occupied; stderr: {stderr}"));

    assert!(!status.success(), "stderr: {stderr}");
    assert_eq!(status.code(), Some(1), "stderr: {stderr}");
    let lower = stderr.to_lowercase();
    assert!(
        lower.contains("bind") && lower.contains("failed"),
        "stderr should explain the bind failure: {stderr}"
    );
    drop(occupied);
}
