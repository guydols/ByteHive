# Testing Guide

ByteHive keeps all tests out of production source files. Every crate has a
`tests/` directory that separates **unit tests** from **integration tests**.

See [`TESTING_STRATEGY.md`](TESTING_STRATEGY.md) for the risk matrix, quality
signals, and tool policy.

## Layout

```text
<crate>/
├── src/
│   └── ...                  # production code only
└── tests/
    ├── unit/                # unit_test_*.rs (crate-internal test modules)
    │   ├── unit_test_bus.rs
    │   └── unit_test_config_logging.rs
    ├── integration_test_bus.rs
    ├── integration_test_server_http.rs
    └── test_support/        # optional shared helper modules (not test targets)
        └── mod.rs
```

### Unit tests — `tests/unit/unit_test_<name>.rs`

Unit tests validate one production module in isolation, including private
functions and edge branches. They live under `tests/unit/` and are included
from the production module with a `#[path]` declaration so Rust keeps the same
module privacy as an inline `#[cfg(test)] mod tests` block:

```rust
// src/bus.rs
#[cfg(test)]
#[path = "../tests/unit/unit_test_bus.rs"]
mod tests;
```

- The file must be named `unit_test_<description>.rs`.
- The `#[path]` is relative to the source file containing the declaration.
- Do not put a `mod.rs` in `tests/unit/`; these files are not standalone Cargo
  test binaries, they are compiled into the crate's unit-test build.
- Tests use `use super::*;` just like inline tests.

### Integration tests — `tests/integration_test_<name>.rs`

Integration tests exercise the crate through its public API and across module
or process boundaries (HTTP routes, TLS client/server flows, on-disk sync
workflows, GUI state/manager wiring, CLI boot). They live directly in
`tests/` and Cargo auto-discovers each file as an independent test crate.

- The file must be named `integration_test_<description>.rs`.
- Use the public API only; do not require access to private items.
- Shared harness code belongs in a helper directory such as
  `tests/test_support/mod.rs`, imported with `mod test_support;`. Helper
  modules are not named `integration_test_*` and are not Cargo test targets.
- Platform-specific suites keep their existing `#![cfg(target_os = "...")]`
  guard at the top of the file.

## Naming Rules

- Prefix identifies the category: `unit_test_` or `integration_test_`.
- Use lower `snake_case` and name the file for the behaviour or module being
  tested.
- Do not include process metadata in file names: no `phase4b`, protocol versions
  (`v10`, `v11`), `coverage`, `extended`, `e2e`, or similar tags. Describe
  what is tested instead (for example `integration_test_protocol_live_actions.rs`
  or `integration_test_share_adopt.rs`).

## Choosing Unit vs Integration

Write a **unit test** when:

- The behaviour is fully contained in one module or a private helper.
- The test can run in-process without a server, socket, or full app lifecycle.
- You need to verify error branches, parsing rules, validation, or state
  transitions directly.

Write an **integration test** when:

- The test exercises a public API contract used by another component.
- Multiple modules, storage, HTTP handlers, a real TLS connection, or GUI
  manager wiring must cooperate.
- You want regression protection for an end-to-end workflow.

## Test Quality

Line coverage is a smoke signal, not the goal. A test is valuable when it
asserts observable behaviour, fails for the right reason, and does not rely on
fragile timing or sleeps. Prefer:

- Assertions on outputs, persisted state, protocol messages, or error types —
  not just "did not panic".
- Regression tests that reproduce the bug being fixed.
- Fast unit tests for the bulk of branch logic, with targeted integration tests
  for cross-boundary risks.

### Hermetic tests

Every test is isolated and repeatable:

- Give each test its own temporary directory and data paths; never share mutable
  files or process-wide state between tests.
- Bind servers/sockets to ephemeral ports (`127.0.0.1:0`) or unique Unix sockets,
  never fixed port numbers.
- Do not use `sleep`-based waits for synchronization. Use bounded polling,
  channels/conditions, or explicit readiness signals. Tests whose subject is
  real elapsed time inject a deterministic clock where practical.
- Inject deterministic clocks and seeded RNGs for retry/backoff/expiry/ordering
  logic; keep real cryptographic randomness out of deterministic assertions.
- New or changed tests must follow these rules; existing tests are aligned as
  they are touched.

### HTTP tests

- For new or changed HTTP behaviour, prefer full-router tests using
  `tower::ServiceExt::oneshot` (no bound port; exercises middleware, extractors,
  status/headers/body shape).
- Keep a small number of real-listener/server tests for actual socket and
  transport behaviour.

## Additional Test Techniques

- **Property-based tests (`proptest`):** use for pure logic where an invariant
  can express correctness — path normalization, config/manifest parsing,
  serialization round-trips, and sync invariants. Property tests live in
  `tests/unit/unit_test_*_properties.rs`. Commit generated
  `proptest-regressions` failure seeds when a property finds a bug.
- **Snapshot tests (`insta`):** use for stable CLI output, API JSON payloads,
  and user-facing error messages. Snapshots live under `tests/snapshots/`.
  Review diffs deliberately and redact volatile fields (paths, timestamps, IDs).
- **Mutation testing (`cargo-mutants`):** run
  `../scripts/run_mutants_diff.sh [base-ref]` for changed/core code. Missed
  mutants are review prompts for test gaps, not a 100% gate. Requires
  `cargo install cargo-mutants`; the default base ref is `origin/main`.

## Flake and CI Policy

`.config/nextest.toml` defines `default` and `ci` profiles:

- `retries = 0` — do not hide nondeterminism with automatic retries.
- `flaky-result = "fail"` — flaky tests fail rather than silently pass.
- Generous slow-test timeout (`60s`, terminate after 2 periods) to catch hangs.
- CI profile writes JUnit XML to `target/nextest/ci/junit.xml`; the workflow
  uploads it as the `nextest-junit` artifact for flake/duration visibility.
- CI runs `cargo nextest` for all test targets and a separate
  `cargo test --workspace --doc` step for doctests (nextest does not run them).

## Running Tests

```bash
# Faster parallel runner with per-test isolation (recommended locally)
cargo nextest run --workspace --all-targets --no-fail-fast --profile ci

# Cargo test runner (also runs doctests)
cargo test --workspace

# Doctests only (CI checks these separately)
cargo test --workspace --doc

# Coverage report (CI job; advisory only)
cargo llvm-cov nextest --workspace --all-targets --no-fail-fast
```

CI runs `cargo build --verbose`, `cargo nextest run --workspace --all-targets
--no-fail-fast --profile ci` (uploading `nextest-junit`), and `cargo test
--workspace --doc --verbose` on push/PR. A separate coverage job publishes the
advisory line-coverage badge on `main`.
