#!/usr/bin/env bash
# Run last, after the patches. Two files are generated from the tree and are
# never edited by hand: the claim-evidence list and the size list.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
python3 scripts/evidence_tsv.py write
python3 scripts/size_report.py write
# Cargo.lock is not a patch: the first cargo command (for instance `cargo check`)
# drops tokio-postgres, deadpool-postgres, postgres-types and what only they
# pulled in, because Cargo.toml no longer names them.
