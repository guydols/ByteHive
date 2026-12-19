#!/usr/bin/env bash
set -euo pipefail

# Advisory local helper for changed-code mutation testing:
#   scripts/run_mutants_diff.sh [BASE_REF]
# BASE_REF defaults to origin/main. Run from the repository root.
# This is not a hard gate: missed mutants are review prompts.
# Keep mutation runs clean; retries, timeouts, and flaky tests must not be ignored.

BASE_REF="${1:-origin/main}"

if ! git rev-parse --verify --quiet "${BASE_REF}^{commit}" >/dev/null 2>&1; then
  echo "Error: base ref not found: $BASE_REF" >&2
  exit 1
fi

if ! command -v cargo-mutants >/dev/null 2>&1; then
  echo "Error: cargo-mutants is not installed. Install it with: cargo install cargo-mutants" >&2
  exit 1
fi

mkdir -p target
git diff "$BASE_REF"...HEAD > target/mutants.diff

if [[ ! -s target/mutants.diff ]]; then
  echo "No diff between $BASE_REF and HEAD; skipping mutation testing."
  exit 0
fi

echo "Advisory: running changed-code mutation testing; missed mutants are review prompts, not a hard gate."

# Default settings are intentionally conservative and fixed for local comparison.
# Any retries, timeouts, or flaky tests encountered here must stay clean.
status=0
if cargo mutants \
  --in-diff target/mutants.diff \
  --test-tool nextest \
  --jobs 2 \
  --timeout 60 \
  crates/core/src \
  crates/filesync/src \
  crates/filebrowser/src \
  crates/notes/src \
  bin/bytehive/src
then
  echo "Advisory: cargo-mutants finished successfully; missed mutants are still review prompts, not a hard gate."
else
  status=$?
  echo "Advisory: cargo-mutants exited with status $status; missed mutants are review prompts, not a hard gate." >&2
fi

exit "$status"
