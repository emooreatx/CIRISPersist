#!/usr/bin/env bash
# The one command that takes PostgreSQL out of the tree (64.0.0). Run it on a
# clean tree; then apply scripts/cut/after/*.patch in order (`git apply`).
# The files named by --keep-gate have an inner `#![cfg(all(sqlite, postgres))]`
# with tests that ran on SQLite too: they stay, with the gate `sqlite`.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
exec python3 scripts/cut/cut_feature.py --false postgres --false pyo3 \
  --keep-gate tests/age_self_declared.rs \
  --keep-gate tests/ask_people_count.rs \
  --keep-gate tests/ask_scoring.rs \
  --keep-gate tests/blobs_gather_rooms.rs \
  --keep-gate tests/chunk_gate_looks.rs \
  --keep-gate tests/chunked_files.rs \
  --keep-gate tests/custody_receipts.rs \
  --keep-gate tests/dedup_shard.rs \
  --keep-gate tests/fountain_content.rs \
  --keep-gate tests/trace_run_kind.rs \
  --keep-gate tests/wholeness_witness.rs \
  "$@"
