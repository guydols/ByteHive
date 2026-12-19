//! Snapshot tests for stable CLI output and fail-closed config errors.

use std::process::Command;

#[test]
fn cli_help_output_snapshot() {
    let out = Command::new(env!("CARGO_BIN_EXE_bytehive"))
        .arg("--help")
        .output()
        .expect("spawn bytehive --help");

    assert!(
        out.status.success(),
        "--help must succeed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("help output is UTF-8");
    insta::assert_snapshot!(stdout);
}

#[test]
fn cli_invalid_config_stderr_snapshot() {
    let dir = tempfile::tempdir().expect("create temp dir");
    let cfg = dir.path().join("config.toml");
    std::fs::write(&cfg, "[framework\nnot valid toml [[[").expect("write invalid config");

    let out = Command::new(env!("CARGO_BIN_EXE_bytehive"))
        .arg("--config")
        .arg(&cfg)
        .output()
        .expect("spawn bytehive with invalid config");

    assert!(
        !out.status.success(),
        "corrupt config must fail closed; stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(1));

    let stderr = String::from_utf8(out.stderr).expect("stderr is UTF-8");
    let tmp = dir.path().display().to_string();
    let normalized = stderr.replace(&tmp, "<TMP>");
    insta::assert_snapshot!(normalized);
}
