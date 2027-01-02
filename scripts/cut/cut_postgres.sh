#!/usr/bin/env bash
# The one command that takes PostgreSQL out of the tree (64.0.0).
#
#   scripts/cut/cut_postgres.sh            cut, then apply scripts/cut/after/NN-*.patch in
#                                          order, then regenerate the two generated lists
#   scripts/cut/cut_postgres.sh --check    what the tool would do; changes nothing
#
# Run it on a clean tree. It stops at the FIRST hand patch that no longer applies
# and says which one and why it exists (the first line of the patch); the tree then
# holds the tool's output and the patches before it, and that patch is the one to
# redo by hand (and save again as a patch). Extra arguments go to the tool.
#
# The files named by --keep-gate have an inner `#![cfg(all(sqlite, postgres))]`
# with tests that ran on SQLite too: they stay, with the gate `sqlite`.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
here=scripts/cut
python3 $here/cut_feature.py --false postgres --false pyo3 \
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
for a in "$@"; do
  if [ "$a" = "--check" ]; then exit 0; fi
done
# (used by the script that rebuilds the patches: the tool's own output alone)
if [ -n "${CUT_TOOL_ONLY:-}" ]; then exit 0; fi
for p in $here/after/[0-9][0-9]-*.patch; do
  if ! out=$(git apply "$p" 2>&1); then
    echo "STOP: hand patch $p does not apply to this tree." >&2
    echo "Why it exists: $(head -1 "$p")" >&2
    echo "$out" >&2
    echo "The tree holds the tool's output and the patches before this one. Redo this patch's work by hand, then save it again as a patch (scripts/cut/README.md)." >&2
    exit 3
  fi
  echo "applied $p"
done
bash $here/after/99-regenerate.sh
