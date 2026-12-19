use super::*;
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::sync_engine::SyncEngine;
use std::sync::OnceLock;

fn tls() -> Arc<rustls::ClientConfig> {
    static TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS.get_or_init(crate::app::build_ephemeral_client_tls_config)
        .clone()
}

fn test_client(root: &Path, node: &str) -> (Client, Arc<SyncEngine>) {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new(root.to_path_buf(), node.to_string(), ex));
    let client = Client {
        engine: engine.clone(),
        server_addr: "127.0.0.1:1".to_string(),
        bus: None,
        stopped: Arc::new(AtomicBool::new(false)),
        identity_dir: root.to_path_buf(),
        tls_config: tls(),
        gui_state: None,
        awaiting_approval: Arc::new(AtomicBool::new(false)),
        active_conn: Arc::new(Mutex::new(None)),
        bind_share: Mutex::new(None),
        status: Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default())),
        adopt_requested: Arc::new(AtomicBool::new(false)),
        share_cache_cb: Mutex::new(None),
        timing: Mutex::new(RunTiming::default()),
        wake: Arc::new((Mutex::new(false), Condvar::new())),
        policy_seen: AtomicBool::new(false),
        tripwire: Arc::new(Mutex::new(ClientTripwireState::default())),
    };
    (client, engine)
}

#[test]
fn wait_wake_and_retry_signal_and_stop_paths() {
    let dir = tempfile::tempdir().unwrap();
    let (client, _engine) = test_client(dir.path(), "cli");
    // Armed wake returns immediately true.
    client.signal_retry();
    assert!(client.wait_wake(Some(Duration::from_secs(1))));
    // Timeout with no signal returns false quickly.
    assert!(!client.wait_wake(Some(Duration::from_millis(20))));
    // Shutdown arms the wake once, then the stopped check returns false.
    client.shutdown();
    assert!(client.wait_wake(None));
    assert!(!client.wait_wake(None));
    // Retry calls force_disconnect safely when no active conn.
    client.retry();
    assert!(client.stopped.load(Ordering::SeqCst));
}

// ---- format_unix_secs tests ----

#[test]
fn epoch_formats_correctly() {
    assert_eq!(format_unix_secs(0), "1970-01-01 00:00");
}

#[test]
fn known_date_formats_correctly() {
    assert_eq!(format_unix_secs(1_717_236_000), "2024-06-01 10:00");
}
