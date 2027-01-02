# Cutting a cargo feature out of the tree

`cut_feature.py --false postgres [--true NAME] [--keep-gate FILE] [--check]` takes a
feature out of `src`, `tests`, `benches`, `examples`, `build.rs` and `Cargo.toml` as if it
were false for ever. `cut_postgres.sh` is the one command for 64.0.0: the tool, then the
hand patches in `after/` in order, then `after/99-regenerate.sh`. It stops at the first
patch that no longer applies and says which. `cut_python.sh` is the second cut (the Python
glue), not run yet. Tests: `python3 -m unittest discover -s scripts/cut`.

`--check` and every real run name each file the tool deletes although its gate names
another feature beside the one cut (`all(sqlite, postgres)`): its other half goes too.
`--keep-gate FILE` keeps such a file with the gate of the other feature (11 files in
`cut_postgres.sh`).

## The hand patches (`after/`)

Each has one line at its top saying why the tool cannot do it.

- 01 build and migrations: `build.rs`, `migrations/postgres/`, `emit_persist_extras`,
  `src/manifest/mod.rs`, `docs/BUILD_SIGNING.md`, `Cargo.toml`.
- 02 refusal: `EngineError::PostgresRemoved`, one function (`refuse_a_postgres_address`),
  `tests/postgres_removed.rs` for each way in.
- 03 SQL that no gate names (Postgres dialect code without a cfg), and allows for what the
  cut leaves unused.
- 04 repository checks: lists and scans that compare with the tree, changed at the list.
- 05 tests: Postgres in test macros and helpers, and the Postgres halves of the 11 kept files.
- 06 scripts, 07 workflows, 99 regenerate (`evidence/size.tsv`, `evidence/cc_impl.tsv`).

## Files that went by hand, and why

- `src/store/schema_parity.rs` (9 tests): it compared the Postgres DDL with SQLite's; with
  one DDL nothing is left to compare.
- `tests/pg_role_race.rs`: about the PostgreSQL role only (the tool deletes it by its gate).
- `scripts/pg_test_db.sh`, `scripts/pg_tune_test_cluster.sh`,
  `tools/scenarios/concurrent_boot_advisory_lock.py`, `scripts/mutants/scope-5912-pool.txt`,
  `rules/pg-provisioner-env-read.yml` and its rule-test,
  `tests/fixtures/edition1_schema/postgres.*`, `migrations/postgres/`.

## No longer a check after this cut

Each still passes, and none can fail now: they compared SQLite with Postgres, or looped over
the two dialects, and one is left. The cut of SQL that follows should delete them knowingly.

- `src/store/parity.rs`: the cross-backend comparison now runs SQLite against itself.
- One-element loops over `["sqlite"]` that stay for the next backend
  (`#[allow(clippy::single_element_loop)]`): `src/store/migration_immutability.rs` (3),
  `src/store/host_seams_gate.rs`, `src/federation/blob_surface_gates.rs`,
  `src/scope/sql.rs` (4), `src/observe/tests.rs`.
- `scripts/earlier_form_doors.py` `BACKENDS`, `scripts/size_report.py` `BACKENDS`: one entry.
- `scripts/ci_feature_matrix.py`: the rider `test-anchor-pg` and its check are gone.

## `migration_set_sha256`

From 64.0.0 it is the hash of `migrations/sqlite/lens`, the old schema this build can read
at a move; same shape (`sha256:` and 64 hex), different value. Read or written in this
repository at: `src/bin/emit_persist_extras.rs` (writes it), `src/manifest/mod.rs` (checks
the shape), `docs/BUILD_SIGNING.md` (names it twice), and the past values in
`evidence/manifest_remediation/*/*.build.json`.
