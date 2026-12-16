//! Boot-time config tests: corrupt/invalid config must refuse to start.

use std::process::Command;

fn scratch_dir(name: &str) -> std::path::PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "bytehive-boot-test-{}-{name}-{seq}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn corrupt_config_exits_nonzero_without_starting() {
    let dir = scratch_dir("corrupt");
    let cfg = dir.join("config.toml");
    std::fs::write(&cfg, "[framework\nnot valid toml [[[").unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_bytehive"))
        .arg("--config")
        .arg(&cfg)
        .output()
        .expect("spawn bytehive");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success(),
        "corrupt config must refuse to start; stderr: {stderr}"
    );
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("invalid") || stderr.contains("refusing to start"),
        "stderr should explain the config failure: {stderr}"
    );
    // Fail-closed must not rewrite the corrupt file.
    let after = std::fs::read_to_string(&cfg).unwrap();
    assert_eq!(after, "[framework\nnot valid toml [[[");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_api_key_config_exits_nonzero() {
    let dir = scratch_dir("api-key");
    let cfg = dir.join("config.toml");
    std::fs::write(
        &cfg,
        "[[api_keys]]\nname = \"k\"\nkey = \"secret\"\nas_user = \"  \"\n",
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_bytehive"))
        .arg("--config")
        .arg(&cfg)
        .output()
        .expect("spawn bytehive");

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "stderr: {stderr}");
    assert_eq!(out.status.code(), Some(1), "stderr: {stderr}");
    assert!(
        stderr.contains("as_user"),
        "stderr should mention as_user: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
