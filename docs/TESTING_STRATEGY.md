# Testing Strategy

ByteHive optimizes for confidence that behaviour is correct, not for line
coverage percentage. Test effort follows likelihood × impact of failure.
Layout, naming, and test-writing conventions are in
[`TESTING.md`](TESTING.md).

## Risk Focus

Update this matrix when a high-risk area or its evidence changes.

| Risk area | Required test evidence |
|---|---|
| Filesync overwrite/delete/trash/rename, crash recovery, large files | Tempdir integration workflows for each operation, failure-injection/recovery cases, large-file staging tests |
| TLS identity, known hosts, tokens, ACL/admin gates, path traversal | Negative integration tests for every rejection path, path/marker hardening tests, auth boundary tests |
| Protocol/config/manifest parsing and wire compatibility | Round-trip property tests, malformed-input cases, snapshot checks |
| Retry/backoff/session/reconnect/concurrency | Synchronized deterministic integration tests with bounded waits; explicit race/tripwire/hold tests |
| CLI boot/config failure safety, destructive commands | Process/unit tests asserting exit status, error messages, and unchanged state on failure |
| GUI manager/state logic | Headless manager/state/status tests plus conflict/trash/model edge cases |
| HTTP API contracts | Full-router status/headers/body/error tests plus a small real-listener suite |

## Coverage and Quality Signals

- Line coverage is **advisory**; there is no percentage gate. Review changed and
  high-risk uncovered code instead.
- Track **flaky-test rate/age** and **suite duration** from nextest JUnit data.
- Use **changed-code coverage** review to focus on new behaviour.
- Track mutation score on changed/core code as an advisory signal when running
  `cargo-mutants`.
- Total test count and raw coverage percentages are not goals.

## Test Practices

- Tests are isolated, deterministic, and can run in any order: unique temp dirs,
  ephemeral ports, no shared mutable state, no `sleep`-based synchronization,
  deterministic clocks/RNG where needed.
- Unit tests cover module internals and edge branches; integration tests cover
  public contracts and cross-module workflows (HTTP/TLS/storage/GUI/CLI).
- New or changed HTTP tests prefer full-router `tower::ServiceExt::oneshot`
  coverage; a small real-listener suite covers socket/transport behaviour.
- `cargo-nextest` runs with no automatic retries, flaky tests fail, timeouts
  catch hangs, and CI uploads JUnit results. Doctests run in a separate CI step.
- Property tests (`proptest`) cover pure logic; snapshot tests (`insta`) cover
  stable CLI/API output with volatile values redacted; changed-code mutation
  testing runs advisory via `../scripts/run_mutants_diff.sh`.
- Every fixed bug gets a regression test that fails without the fix.

## Deliberately Excluded / Hard-to-Test Areas

These areas are excluded from meaningful coverage targets because their value is
in platform integration or external process orchestration, not in testable
logic. Cover the extracted pure logic and state they delegate to instead.

- GTK/tray setup (`gui/tray.rs`) and the `bin/filesync_gui.rs` wrapper: thin
  platform glue around state and configuration that is unit-tested directly.
- iced rendering and event loops: rendering output is not asserted; test the
  model/state transitions and pure view data instead.
- inotify kernel event-race internals: kernel delivery ordering is not
  reproducible; test watcher event translation and deterministic race handling
  at the state layer.
- Benchmark process orchestration (`stress_bench` harness and CLI
  orchestration): process wiring is not a coverage target; test the extracted
  pure helpers (data store, workload generation, metrics, reporting) directly.

## Conditional and Deferred Tools

- Use Miri if `unsafe` code is introduced; use sanitizers or Loom only for
  proven native-memory or custom-concurrency risk — not across the whole async
  app.
- `cargo-fuzz` is not used; revisit when untrusted parsers are isolated and a
  committed corpus workflow exists.
- `proptest-state-machine` is not used: sync-engine/retry flows depend on real
  filesystem/clock/async seams and existing integration/property tests cover
  known transitions. Sequence properties on pure in-memory state (`DeletionLedger`)
  are preferred. Revisit model-based testing if a sequence-dependent sync/ledger
  bug escapes or sync planning and retry decisions become pure reducers.
- Production incident→regression-test requirements apply once the project has
  production deployments.
