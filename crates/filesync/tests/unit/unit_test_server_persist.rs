use super::*;
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::known_hosts::KnownClients;

#[test]
fn concurrent_holds_mutations_and_persists_keep_all_records() {
    let base = std::env::temp_dir().join(format!(
        "bh_holds_persist_{}_{}",
        std::process::id(),
        crate::timestamp_id()
    ));
    let root = base.join("root");
    std::fs::create_dir_all(&root).unwrap();
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new(root.clone(), "srv".into(), ex));
    let known = Arc::new(Mutex::new(KnownClients::load_from_config(
        &base.join("known_clients.toml"),
    )));
    let tls_dir = base.join("tls");
    std::fs::create_dir_all(&tls_dir).unwrap();
    let tls = crate::app::build_server_tls_config(&tls_dir).unwrap();
    let srv = Server::new_single_share(
        engine,
        "127.0.0.1:0".into(),
        bytehive_core::MessageBus::new(),
        known,
        tls,
    );
    let shared = srv.shared.clone();
    let holds = srv.holds_handle();
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for t in 0..8usize {
        let shared = shared.clone();
        let holds = holds.clone();
        let barrier = barrier.clone();
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            let mut ids = Vec::new();
            for i in 0..10usize {
                let client_ref = format!("stress-ref-{t}-{i}");
                let fingerprint = format!("stress-fp-{t}-{i}");
                let path = PathBuf::from(format!("stress-path-{t}-{i}.txt"));
                let rec = {
                    let mut reg = holds.lock();
                    reg.register_client_report(
                        "s1",
                        &fingerprint,
                        Some(format!("node-{t}-{i}")),
                        Some("alice".into()),
                        &client_ref,
                        vec![path],
                        1,
                        now_ms(),
                    )
                    .unwrap()
                };
                persist_holds(&shared, "s1");
                ids.push(rec.hold_id);
            }
            ids
        }));
    }
    let mut expected = Vec::new();
    for h in handles {
        expected.extend(h.join().unwrap());
    }
    assert_eq!(expected.len(), 80);
    let loaded = crate::tripwire::load_share(&root, "s1").unwrap();
    assert_eq!(
        loaded.len(),
        expected.len(),
        "every concurrently registered hold must survive persistence"
    );
    for id in &expected {
        assert!(
            loaded.iter().any(|h| &h.hold_id == id),
            "hold {id} lost from holds.json"
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}
