use bytehive_filesync::{ClientStatus, KnownClients, KnownServers};
use std::path::PathBuf;
use tempfile::TempDir;

fn tmp_path(name: &str) -> (TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join(name);
    (dir, p)
}

#[test]
fn new_client_upsert_returns_true() {
    let (_dir, p) = tmp_path("kc1.toml");
    let mut kc = KnownClients::load_from_config(&p);
    assert!(kc.upsert_pending("node-1", "fp-aaa", "127.0.0.1:1234"));
}

#[test]
fn repeat_upsert_returns_false() {
    let (_dir, p) = tmp_path("kc2.toml");
    let mut kc = KnownClients::load_from_config(&p);
    kc.upsert_pending("node-1", "fp-bbb", "127.0.0.1:1");
    assert!(!kc.upsert_pending("node-1", "fp-bbb", "127.0.0.1:2"));
}

#[test]
fn new_client_has_pending_status() {
    let (_dir, p) = tmp_path("kc3.toml");
    let mut kc = KnownClients::load_from_config(&p);
    kc.upsert_pending("node-1", "fp-ccc", "127.0.0.1:1");
    assert_eq!(kc.status("fp-ccc"), Some(ClientStatus::Pending));
}

#[test]
fn approve_changes_status_to_allowed() {
    let (_dir, p) = tmp_path("kc4.toml");
    let mut kc = KnownClients::load_from_config(&p);
    kc.upsert_pending("node-1", "fp-ddd", "127.0.0.1:1");
    assert!(kc.set_status("fp-ddd", ClientStatus::Allowed));
    assert_eq!(kc.status("fp-ddd"), Some(ClientStatus::Allowed));
}

#[test]
fn set_status_unknown_fingerprint_returns_false() {
    let (_dir, p) = tmp_path("kc5.toml");

    let mut kc = KnownClients::load_from_config(&p);
    assert!(!kc.set_status("no-such-fp", ClientStatus::Allowed));
}

#[test]
fn remove_deletes_entry() {
    let (_dir, p) = tmp_path("kc6.toml");
    let mut kc = KnownClients::load_from_config(&p);
    kc.upsert_pending("node-1", "fp-eee", "127.0.0.1:1");
    assert!(kc.remove("fp-eee"));
    assert_eq!(kc.status("fp-eee"), None);
    assert!(!kc.remove("fp-eee"));
}

#[test]
fn pending_count_is_accurate() {
    let (_dir, p) = tmp_path("kc7.toml");
    let mut kc = KnownClients::load_from_config(&p);
    kc.upsert_pending("n1", "fp-f1", "");
    kc.upsert_pending("n2", "fp-f2", "");
    kc.upsert_pending("n3", "fp-f3", "");
    assert_eq!(kc.pending_count(), 3);
    kc.set_status("fp-f1", ClientStatus::Allowed);
    assert_eq!(kc.pending_count(), 2);
    kc.set_status("fp-f2", ClientStatus::Rejected);
    assert_eq!(kc.pending_count(), 1);
}

#[test]
fn persists_and_reloads() {
    let (_dir, p) = tmp_path("kc8.toml");
    {
        let mut kc = KnownClients::load_from_config(&p);
        kc.upsert_pending("node-1", "fp-ppp", "10.0.0.1:7878");
        kc.set_status("fp-ppp", ClientStatus::Allowed);
    }
    // reload from disk
    let kc2 = KnownClients::load_from_config(&p);
    assert_eq!(kc2.status("fp-ppp"), Some(ClientStatus::Allowed));
    assert_eq!(kc2.list()[0].addr, "10.0.0.1:7878");
}

#[test]
fn load_nonexistent_file_gives_empty_store() {
    let (_dir, p) = tmp_path("kc9_nonexistent.toml");
    let kc = KnownClients::load_from_config(&p);
    assert_eq!(kc.list().len(), 0);
}

#[test]
fn save_splices_and_preserves_auth_sections_with_backup() {
    let (_dir, p) = tmp_path("kc_splice.toml");
    std::fs::write(
        &p,
        "# header\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[[users]]\nusername = \"admin\"\npassword_hash = \"h\"\n",
    )
    .unwrap();
    let mut kc = KnownClients::load_from_config(&p);
    kc.upsert_pending("node-1", "fp-splice", "10.0.0.1:7878");
    kc.set_status("fp-splice", ClientStatus::Allowed);

    let text = std::fs::read_to_string(&p).unwrap();
    let v: toml::Value = toml::from_str(&text).unwrap();
    assert_eq!(v["users"][0]["username"].as_str(), Some("admin"));
    assert_eq!(
        v["filesync_known_clients"][0]["status"].as_str(),
        Some("allowed")
    );
    assert!(text.contains("# header"));
    let bak = format!("{}.bak", p.display());
    assert!(
        std::fs::read_to_string(&bak)
            .unwrap()
            .contains("[[users]]"),
        "previous good config backed up"
    );
}

#[test]
fn first_pin_is_tofu() {
    let (_dir, p) = tmp_path("ks1.toml");
    let mut ks = KnownServers::load_or_create(&p);
    assert!(ks.get_fingerprint("server:7878").is_none());
    ks.pin("server:7878", "abcdef");
    assert_eq!(ks.get_fingerprint("server:7878"), Some("abcdef"));
}

#[test]
fn re_pin_updates_fingerprint() {
    let (_dir, p) = tmp_path("ks2.toml");
    let mut ks = KnownServers::load_or_create(&p);
    ks.pin("server:7878", "old-fp");
    ks.pin("server:7878", "new-fp");
    assert_eq!(ks.get_fingerprint("server:7878"), Some("new-fp"));
}

#[test]
fn remove_server_clears_pin() {
    let (_dir, p) = tmp_path("ks3.toml");
    let mut ks = KnownServers::load_or_create(&p);
    ks.pin("srv:1", "fp-x");
    assert!(ks.remove("srv:1"));
    assert!(ks.get_fingerprint("srv:1").is_none());
    assert!(!ks.remove("srv:1"));
}

#[test]
fn server_persists_and_reloads() {
    let (_dir, p) = tmp_path("ks4.toml");
    {
        let mut ks = KnownServers::load_or_create(&p);
        ks.pin("192.168.1.10:7878", "server-fingerprint-hex");
    }
    let ks2 = KnownServers::load_or_create(&p);
    assert_eq!(
        ks2.get_fingerprint("192.168.1.10:7878"),
        Some("server-fingerprint-hex")
    );
}

#[test]
fn corrupt_known_servers_fails_closed_and_refuses_pin() {
    let (_dir, p) = tmp_path("ks_corrupt.toml");
    let bad = b"[[servers]\nthis = [not valid toml";
    std::fs::write(&p, bad).unwrap();

    let mut ks = KnownServers::load_or_create(&p);
    assert!(ks.is_corrupt(), "corrupt file must put store in error state");
    assert!(ks
        .load_error()
        .expect("load error message")
        .contains("parse error"));
    assert_eq!(
        ks.load_error_kind(),
        Some(std::io::ErrorKind::InvalidData)
    );
    assert!(ks.list().is_empty());

    let err = ks.try_pin("server:1", "fp-new").unwrap_err();
    assert!(err.to_string().contains("refusing to pin"), "err: {err}");
    assert!(ks.get_fingerprint("server:1").is_none());
    // Best-effort wrapper also must not mutate or overwrite the corrupt file.
    ks.pin("server:1", "fp-new");
    assert!(ks.get_fingerprint("server:1").is_none());
    assert!(!ks.remove("server:1"));
    assert_eq!(std::fs::read(&p).unwrap(), bad);
}

#[test]
fn unreadable_known_servers_fails_closed() {
    let (dir, p) = tmp_path("ks_unreadable.toml");
    // A directory where the file is expected is unreadable as a file even for
    // privileged test users.
    std::fs::create_dir(&p).unwrap();
    assert!(dir.path().exists());

    let mut ks = KnownServers::load_or_create(&p);
    assert!(ks.is_corrupt());
    let msg = ks.load_error().expect("load error message");
    assert!(msg.contains("cannot read"), "msg: {msg}");
    let kind = ks.load_error_kind().expect("error kind");
    assert_ne!(kind, std::io::ErrorKind::NotFound);
    assert!(ks.try_pin("server:1", "fp").is_err());
    assert!(ks.get_fingerprint("server:1").is_none());
    assert!(!ks.remove("server:1"));
}

#[test]
fn atomic_save_leaves_no_temp_files_and_reloads() {
    let (dir, p) = tmp_path("ks_atomic.toml");
    let mut ks = KnownServers::load_or_create(&p);
    ks.try_pin("a:1", "fp1").unwrap();

    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["ks_atomic.toml".to_string()]);

    let ks2 = KnownServers::load_or_create(&p);
    assert!(!ks2.is_corrupt());
    assert_eq!(ks2.get_fingerprint("a:1"), Some("fp1"));

    // Re-pin (overwrite existing file) is atomic too.
    ks.try_pin("a:1", "fp2").unwrap();
    let entries: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["ks_atomic.toml".to_string()]);
    let ks3 = KnownServers::load_or_create(&p);
    assert_eq!(ks3.get_fingerprint("a:1"), Some("fp2"));
}

#[test]
fn pin_write_failure_returns_error_and_preserves_state() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("cfg");
    std::fs::create_dir(&parent).unwrap();
    let p = parent.join("known_servers.toml");
    std::fs::write(&p, "servers = []\n").unwrap();
    let mut ks = KnownServers::load_or_create(&p);
    assert!(!ks.is_corrupt());

    // Replace the parent directory with a regular file so save cannot create
    // the directory / temp sibling.
    std::fs::remove_dir_all(&parent).unwrap();
    std::fs::write(&parent, b"blocked").unwrap();

    let err = ks.try_pin("a:1", "fp").unwrap_err();
    assert!(!err.to_string().is_empty());
    assert!(
        ks.get_fingerprint("a:1").is_none(),
        "failed write must roll back in-memory state"
    );
}

#[test]
fn remove_write_failure_rolls_back_state() {
    let dir = tempfile::tempdir().unwrap();
    let parent = dir.path().join("cfg");
    std::fs::create_dir(&parent).unwrap();
    let p = parent.join("known_servers.toml");
    let mut ks = KnownServers::load_or_create(&p);
    ks.try_pin("a:1", "fp").unwrap();

    std::fs::remove_dir_all(&parent).unwrap();
    std::fs::write(&parent, b"blocked").unwrap();

    assert!(!ks.remove("a:1"));
    assert_eq!(ks.get_fingerprint("a:1"), Some("fp"));
}

#[test]
fn corrupt_known_clients_loads_empty_and_refuses_to_clobber_file() {
    let (_dir, p) = tmp_path("kc_corrupt.toml");
    let bad = b"[[filesync_known_clients]\nbroken = [";
    std::fs::write(&p, bad).unwrap();

    let mut kc = KnownClients::load_from_config(&p);
    assert!(kc.list().is_empty());
    assert_eq!(kc.pending_count(), 0);
    assert_eq!(kc.status("any"), None);

    // In-memory update succeeds, but persistence fails closed because the
    // corrupt file fails config validation; the corrupt bytes stay intact.
    assert!(kc.upsert_pending("node-1", "fp-x", "127.0.0.1:1"));
    assert_eq!(std::fs::read(&p).unwrap(), bad);
}

#[test]
fn unreadable_known_clients_loads_empty_and_refuses_to_clobber_dir() {
    let (_dir, p) = tmp_path("kc_unreadable.toml");
    std::fs::create_dir(&p).unwrap();

    let mut kc = KnownClients::load_from_config(&p);
    assert!(kc.list().is_empty());
    assert!(kc.upsert_pending("node-1", "fp-y", "127.0.0.1:1"));
    assert!(p.is_dir(), "unreadable config path must not be replaced");
}
