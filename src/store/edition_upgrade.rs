//! v62.0.0 (slice E2b) — **the upgrade deletes the earlier store.**
//!
//! CC 1.0-rc20, "nothing carries, clean mesh": a v62 node reads nothing from
//! an earlier store. On the earlier store (Eric): "No just delete it, we can
//! not store old data indefinitely and no holds exist." A node's storage
//! layout is its own (CC 2.7.9), so edition 2 starts from a fresh baseline
//! ([`crate::store::edition_baseline`]) and an edition-1 store is deleted,
//! never migrated, archived or held.
//!
//! # The flow (one entry point, [`delete_earlier_store`])
//!
//! 1. **Find** what the store is ([`StoreFinding`]): nothing yet (a fresh
//!    store), edition 2 (history at V300+), edition 1 (history 1..=216 that
//!    begins with persist's own V001), or **foreign** (anything persist cannot
//!    prove it created). A foreign store is refused, never touched.
//! 2. **Guard** (CC 4.5.3; C312 "law wins"): an edition-1 store that holds a
//!    live legal hold ([`LEGAL_HOLD_PLANES`]) is refused with
//!    [`EarlierStoreRefusal::LegalHold`] and nothing is deleted. Not expected
//!    to fire. A guard read that fails refuses too: a store is never deleted
//!    on a guard that did not run.
//! 3. **Count** the rows of every plane (table): counts only, never content.
//! 4. **Delete** the earlier store outright. SQLite: the file and its
//!    `-wal` / `-shm` / `-journal`, with no connection open. PostgreSQL: the
//!    five schemas persist owns, `cirislens_pseudonyms` and the history table
//!    in the connection's current schema, in one transaction that ROLLS BACK
//!    if any object outside them changed (a cascade into a host's objects).
//! 5. **Create** a fresh edition-2 store (the baseline) and write the
//!    local-tier record of the deletion (`store_edition_deletions`: the
//!    counts, the earlier head, the instant from the host clock).
//!
//! [`UpgradeMode::DryRun`] runs steps 1–3 and reports, deleting nothing.
//!
//! Every open reaches it: `SqliteBackend::open*` (file paths) before the
//! first connection opens, and `PostgresBackend::run_migrations` inside the
//! migration advisory lock, so the Engine, the PyO3 `Engine(...)` and a
//! consumer opening a backend directly all upgrade the same way.

// With no backend compiled the flow has no store to act on: the pure pieces
// (classification, the guard's verdict) stay for the witnesses.
#![cfg_attr(not(feature = "sqlite"), allow(dead_code))]

use std::collections::BTreeMap;

use super::Error;

/// Whether [`delete_earlier_store`] deletes or only reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeMode {
    /// Find, guard and count; delete nothing, create nothing.
    DryRun,
    /// Find, guard, count, delete, create the fresh store, record.
    Delete,
}

/// What a store is, as the upgrade finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreFinding {
    /// Nothing of persist's (and nothing else) is there: a fresh store.
    Absent,
    /// An edition-2 store (history at V300 or above).
    EditionTwo {
        /// The highest applied version.
        head: i32,
    },
    /// An edition-1 store: what deleting it would delete.
    EditionOne(EarlierStore),
    /// Something persist cannot prove it created. Never touched.
    Foreign {
        /// Why.
        detail: String,
    },
}

/// An edition-1 store, counted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlierStore {
    /// The highest applied edition-1 version.
    pub head: i32,
    /// How many history rows it carries.
    pub migrations: u64,
    /// Rows per plane (table), keyed by name (`schema.table` on PostgreSQL).
    pub plane_counts: BTreeMap<String, u64>,
    /// Every plane's rows, summed.
    pub rows: u64,
    /// Live legal holds per hold plane ([`LEGAL_HOLD_PLANES`]); empty when
    /// the guard passes.
    pub legal_holds: BTreeMap<String, u64>,
}

/// What [`delete_earlier_store`] found and did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeReport {
    /// The mode it ran in.
    pub mode: UpgradeMode,
    /// What it found.
    pub finding: StoreFinding,
    /// `true` only when an earlier store was deleted and replaced.
    pub deleted: bool,
    /// The instant of the deletion (the host clock), when there was one.
    pub deleted_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Why an open refused to delete an earlier store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EarlierStoreRefusal {
    /// The edition-1 store holds a live legal hold (CC 4.5.3, "law wins").
    #[error(
        "the earlier (edition-1) store holds a live legal hold ({holds}); a v62 node deletes \
         the earlier store at upgrade and will not delete one under a hold. Nothing was deleted. \
         Resolve the hold with counsel, then open again (CC 4.5.3)"
    )]
    LegalHold {
        /// `plane=rows`, comma-separated.
        holds: String,
    },
    /// The store is not one persist can prove it created.
    #[error(
        "refusing to upgrade a store persist did not create: {detail}. Nothing was deleted; \
         point the node at its own store"
    )]
    Foreign {
        /// Why.
        detail: String,
    },
    /// An edition-1 store on a host that cannot delete files (a
    /// `SingleProcess` host: no edition-1 node ran there).
    #[error(
        "an edition-1 store was found on a single-process host, which cannot delete it; \
         nothing was deleted. Remove the store with the host's own tools"
    )]
    SingleProcessHost,
}

impl EarlierStoreRefusal {
    /// The stable token.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::LegalHold { .. } => "store_earlier_store_legal_hold",
            Self::Foreign { .. } => "store_foreign_store",
            Self::SingleProcessHost => "store_earlier_store_single_process_host",
        }
    }
}

/// A plane whose rows are a live legal hold on an edition-1 store.
///
/// - `hard_case_events.kind = 'legal_hold…'` and an attestation subject of
///   dimension `hard_case:legal_hold…`: a recorded `hard_case:legal_hold`.
/// - a community record whose `policy_blob` declares the CC 4.4.3.2.8
///   `legal_hold` limb (carried verbatim in `AffiliationConfig::other`).
/// - a takedown under counter-notice (`counter_noticed`): the law may yet
///   require the content restored.
///
/// A plane whose table (or column) the store does not have holds nothing:
/// that edition-1 version never wrote it.
#[derive(Debug, Clone, Copy)]
pub struct HoldPlane {
    /// The name reported.
    pub name: &'static str,
    /// SQLite table, column, predicate.
    pub sqlite: (&'static str, &'static str, &'static str),
    /// PostgreSQL schema, table, column, predicate.
    pub postgres: (&'static str, &'static str, &'static str, &'static str),
}

/// The closed set of hold planes.
pub const LEGAL_HOLD_PLANES: &[HoldPlane] = &[
    HoldPlane {
        name: "hard_case:legal_hold",
        sqlite: (
            "hard_case_events",
            "kind",
            "substr(kind, 1, 10) = 'legal_hold'",
        ),
        postgres: (
            "cirislens",
            "hard_case_events",
            "kind",
            "left(kind, 10) = 'legal_hold'",
        ),
    },
    HoldPlane {
        name: "attestation:hard_case:legal_hold",
        sqlite: (
            "attestation_subjects",
            "dimension",
            "substr(dimension, 1, 20) = 'hard_case:legal_hold'",
        ),
        postgres: (
            "cirislens",
            "attestation_subjects",
            "dimension",
            "left(dimension, 20) = 'hard_case:legal_hold'",
        ),
    },
    HoldPlane {
        name: "community:legal_hold",
        sqlite: (
            "federation_communities",
            "policy_blob",
            "instr(policy_blob, '\"legal_hold\"') > 0",
        ),
        postgres: (
            "cirislens",
            "federation_communities",
            "policy_blob",
            "strpos(policy_blob::text, '\"legal_hold\"') > 0",
        ),
    },
    HoldPlane {
        name: "takedown:counter_noticed",
        sqlite: (
            "cirisnode_scheduled_takedown_actions",
            "status",
            "status = 'counter_noticed'",
        ),
        postgres: (
            "cirisnode",
            "scheduled_takedown_actions",
            "status",
            "status = 'counter_noticed'",
        ),
    },
];

/// Edition 1's V001, as persist shipped it: `(name, sqlite checksum,
/// postgres checksum)`. A history that does not begin with it is not
/// persist's.
pub(crate) const EDITION_ONE_V001: (&str, u64, u64) = (
    "trace_events",
    2_252_041_362_105_431_945,
    14_517_195_475_708_850_296,
);

/// The target of [`delete_earlier_store`].
#[derive(Debug, Clone, Copy)]
pub enum StoreTarget<'a> {
    /// A SQLite database file (a path, not a `sqlite://` DSN).
    #[cfg(any(feature = "sqlite", feature = "ceg"))]
    Sqlite(&'a str),
    #[doc(hidden)]
    #[cfg(not(feature = "sqlite"))]
    _None(std::marker::PhantomData<&'a ()>),
}

/// **The one entry point.** Find the store at `target`; on an edition-1
/// store, guard, count and (in [`UpgradeMode::Delete`]) delete it, create the
/// fresh edition-2 store and record the deletion. A foreign store, or an
/// edition-1 store under a live legal hold, refuses in `Delete` mode
/// ([`Error::EarlierStore`]) and is reported in `DryRun`.
///
/// The open paths call this themselves; a host calls it to dry-run.
pub async fn delete_earlier_store(
    target: StoreTarget<'_>,
    mode: UpgradeMode,
) -> Result<UpgradeReport, Error> {
    match target {
        #[cfg(any(feature = "sqlite", feature = "ceg"))]
        StoreTarget::Sqlite(path) => {
            let path = path.to_owned();
            crate::host::rt::dispatch_blocking(move || sqlite::upgrade(&path, mode)).await
        }
        #[cfg(not(feature = "sqlite"))]
        StoreTarget::_None(_) => {
            let _ = mode;
            Err(Error::NotImplemented("delete_earlier_store: no backend"))
        }
    }
}

/// The guard and the foreign check, as `Delete` mode applies them.
pub(crate) fn refusal_of(finding: &StoreFinding) -> Option<EarlierStoreRefusal> {
    match finding {
        StoreFinding::Foreign { detail } => Some(EarlierStoreRefusal::Foreign {
            detail: detail.clone(),
        }),
        StoreFinding::EditionOne(e) if !e.legal_holds.is_empty() => {
            Some(EarlierStoreRefusal::LegalHold {
                holds: e
                    .legal_holds
                    .iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join(","),
            })
        }
        _ => None,
    }
}

/// Decide a store from its history rows `(version, name, checksum)`;
/// `v001_checksum` is the dialect's pinned edition-1 V001 checksum.
pub(crate) fn classify_history(rows: &[(i32, String, u64)], v001_checksum: u64) -> Classified {
    if rows.is_empty() {
        return Classified::Empty;
    }
    let below = rows
        .iter()
        .filter(|r| r.0 < crate::store::edition_baseline::EDITION_TWO_BASELINE)
        .count();
    let head = rows.iter().map(|r| r.0).max().unwrap_or(0);
    if below == 0 {
        return Classified::EditionTwo { head };
    }
    if below != rows.len() {
        return Classified::Foreign(format!(
            "its history mixes edition-1 versions with edition-2 ones (head V{head})"
        ));
    }
    if head > crate::store::edition_baseline::EDITION_ONE_HEAD {
        return Classified::Foreign(format!(
            "its history reaches V{head}, which edition 1 never shipped"
        ));
    }
    let v001 = rows.iter().find(|r| r.0 == 1);
    match v001 {
        Some((_, name, sum)) if name == EDITION_ONE_V001.0 && *sum == v001_checksum => {
            Classified::EditionOne {
                head,
                migrations: rows.len() as u64,
            }
        }
        _ => Classified::Foreign(
            "its history does not begin with persist's edition-1 V001 (trace_events, its \
             shipped checksum)"
                .to_owned(),
        ),
    }
}

/// [`classify_history`]'s answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Classified {
    Empty,
    EditionTwo { head: i32 },
    EditionOne { head: i32, migrations: u64 },
    Foreign(String),
}

/// The record's `plane_counts` text: a JSON object, keys sorted.
pub(crate) fn plane_counts_json(counts: &BTreeMap<String, u64>) -> String {
    serde_json::to_string(counts).unwrap_or_else(|_| "{}".to_owned())
}

fn log_before_delete(dialect: &str, e: &EarlierStore) {
    tracing::warn!(
        dialect,
        earlier_head = e.head,
        earlier_migrations = e.migrations,
        rows = e.rows,
        planes = e.plane_counts.len(),
        plane_counts = %plane_counts_json(&e.plane_counts),
        "v62 edition upgrade: DELETING the earlier (edition-1) store; nothing carries (CC rc20)"
    );
}

// ── SQLite ────────────────────────────────────────────────────────────────

#[cfg(any(feature = "sqlite", feature = "ceg"))]
pub(crate) mod sqlite {
    use super::*;
    use rusqlite::{Connection, OpenFlags};

    const HISTORY: &str = "refinery_schema_history";

    /// The sidecar files SQLite may leave beside `path`.
    pub(crate) fn sidecars(path: &str) -> [String; 3] {
        [
            format!("{path}-wal"),
            format!("{path}-shm"),
            format!("{path}-journal"),
        ]
    }

    /// Find what the database at `path` is, reading it (and closing it
    /// before returning). A missing or empty file is `Absent`.
    pub(crate) fn find(path: &str) -> Result<StoreFinding, Error> {
        match std::fs::metadata(path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(StoreFinding::Absent),
            Err(e) => return Err(Error::Backend(format!("edition upgrade: stat {path}: {e}"))),
            Ok(m) if m.len() == 0 && !sidecars(path).iter().any(|s| exists(s)) => {
                return Ok(StoreFinding::Absent)
            }
            Ok(_) => {}
        }
        // Read-write without CREATE, then `query_only`: a read-only
        // connection cannot create a WAL store's `-shm` on Apple's SQLite
        // (CIRISPersist#1261), and nothing here writes.
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| Error::Backend(format!("edition upgrade: open {path}: {e}")))?;
        conn.execute_batch("PRAGMA query_only = ON;").map_err(be)?;
        let r = find_on(&conn);
        drop(conn);
        r
    }

    fn exists(p: &str) -> bool {
        std::path::Path::new(p).exists()
    }

    fn be(e: rusqlite::Error) -> Error {
        Error::Backend(format!("edition upgrade (sqlite): {e}"))
    }

    fn tables(conn: &Connection) -> Result<Vec<String>, Error> {
        let mut st = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .map_err(be)?;
        let v = st
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(be)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(be)?;
        Ok(v)
    }

    fn has_column(conn: &Connection, table: &str, column: &str) -> Result<bool, Error> {
        let n: i64 = conn
            .query_row(
                "SELECT count(*) FROM pragma_table_info(?1) WHERE name = ?2",
                rusqlite::params![table, column],
                |r| r.get(0),
            )
            .map_err(be)?;
        Ok(n > 0)
    }

    /// What the first migration of every CIRIS agent before 2.9 made in its own database.
    const AN_OLD_AGENTS: [&str; 3] = ["graph_nodes", "tasks", "thoughts"];
    /// The agent looks for these words in the refusal and puts the file aside. They stay as they are.
    pub(crate) const MADE_BY_AN_OLD_AGENT: &str = "an agent from before 2.9 made it";

    /// [`find`] on an open connection.
    pub(crate) fn find_on(conn: &Connection) -> Result<StoreFinding, Error> {
        let tables = tables(conn)?;
        if !tables.iter().any(|t| t == HISTORY) {
            return Ok(if tables.is_empty() {
                StoreFinding::Absent
            } else if AN_OLD_AGENTS
                .iter()
                .all(|t| tables.iter().any(|there| there == t))
            {
                StoreFinding::Foreign {
                    detail: MADE_BY_AN_OLD_AGENT.to_owned(),
                }
            } else {
                StoreFinding::Foreign {
                    detail: format!(
                        "the database holds {} table(s) and no persist history ({HISTORY})",
                        tables.len()
                    ),
                }
            });
        }
        let rows: Vec<(i32, String, String)> = {
            let mut st = conn
                .prepare(&format!(
                    "SELECT version, name, checksum FROM {HISTORY} ORDER BY version"
                ))
                .map_err(be)?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(be)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(be)?;
            v
        };
        let mut parsed = Vec::with_capacity(rows.len());
        for (v, n, c) in rows {
            let Ok(sum) = c.parse::<u64>() else {
                return Ok(StoreFinding::Foreign {
                    detail: format!("history row V{v} carries no persist checksum"),
                });
            };
            parsed.push((v, n, sum));
        }
        match classify_history(&parsed, EDITION_ONE_V001.1) {
            Classified::Empty => Ok(if tables.len() == 1 {
                StoreFinding::Absent
            } else {
                StoreFinding::Foreign {
                    detail: "the history is empty but the database holds tables".to_owned(),
                }
            }),
            Classified::EditionTwo { head } => Ok(StoreFinding::EditionTwo { head }),
            Classified::Foreign(detail) => Ok(StoreFinding::Foreign { detail }),
            Classified::EditionOne { head, migrations } => {
                let mut plane_counts = BTreeMap::new();
                let mut rows = 0u64;
                for t in tables.iter().filter(|t| *t != HISTORY) {
                    let n: i64 = conn
                        .query_row(&format!("SELECT count(*) FROM \"{t}\""), [], |r| r.get(0))
                        .map_err(be)?;
                    let n = u64::try_from(n).unwrap_or(0);
                    rows += n;
                    plane_counts.insert(t.clone(), n);
                }
                let mut legal_holds = BTreeMap::new();
                for h in LEGAL_HOLD_PLANES {
                    let (table, column, pred) = h.sqlite;
                    if !tables.iter().any(|t| t == table) || !has_column(conn, table, column)? {
                        continue;
                    }
                    let n: i64 = conn
                        .query_row(
                            &format!("SELECT count(*) FROM \"{table}\" WHERE {pred}"),
                            [],
                            |r| r.get(0),
                        )
                        .map_err(be)?;
                    if n > 0 {
                        legal_holds.insert(h.name.to_owned(), u64::try_from(n).unwrap_or(0));
                    }
                }
                Ok(StoreFinding::EditionOne(EarlierStore {
                    head,
                    migrations,
                    plane_counts,
                    rows,
                    legal_holds,
                }))
            }
        }
    }

    /// The SQLite flow. Runs with no connection to `path` open.
    pub(crate) fn upgrade(path: &str, mode: UpgradeMode) -> Result<UpgradeReport, Error> {
        let finding = find(path)?;
        let report = |finding, deleted, deleted_at| UpgradeReport {
            mode,
            finding,
            deleted,
            deleted_at,
        };
        let StoreFinding::EditionOne(earlier) = &finding else {
            if mode == UpgradeMode::Delete {
                if let Some(r) = refusal_of(&finding) {
                    return Err(Error::EarlierStore(r));
                }
            }
            return Ok(report(finding, false, None));
        };
        if mode == UpgradeMode::DryRun {
            return Ok(report(finding, false, None));
        }
        if let Some(r) = refusal_of(&finding) {
            return Err(Error::EarlierStore(r));
        }
        let earlier = earlier.clone();
        log_before_delete("sqlite", &earlier);
        // Delete: the database file and every sidecar. No connection is
        // open (find closed its own), so nothing re-creates them.
        for f in std::iter::once(path.to_owned()).chain(sidecars(path)) {
            match std::fs::remove_file(&f) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(Error::Backend(format!(
                        "edition upgrade: delete {f}: {e} (the earlier store may be partly \
                         deleted; open again to finish)"
                    )))
                }
            }
        }
        let now = crate::host::clock::now();
        create_and_record(path, &earlier, now)?;
        Ok(report(finding, true, Some(now)))
    }

    /// Create the fresh edition-2 store at `path` and write the record.
    fn create_and_record(
        path: &str,
        earlier: &EarlierStore,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), Error> {
        let conn = Connection::open(path).map_err(be)?;
        let mut conn = crate::store::old_sqlite::with_settings(conn).map_err(be)?;
        crate::store::migration_runner::run_sqlite(
            &mut conn,
            &crate::store::migration_runner::sqlite_migrations(),
            None,
            &crate::host::clock::now,
        )
        .map_err(|e| Error::Migration {
            sqlstate: None,
            detail: format!("edition upgrade: the fresh store: {e}"),
        })?;
        record(&conn, earlier, now)
    }

    /// Write the local-tier record of the deletion.
    pub(crate) fn record(
        conn: &Connection,
        earlier: &EarlierStore,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<(), Error> {
        conn.execute(
            "INSERT INTO store_edition_deletions \
             (tier, deleted_at, earlier_edition, earlier_head, earlier_migrations, plane_counts, \
              rows_deleted) VALUES ('local', ?1, 1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                now.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
                earlier.head,
                i64::try_from(earlier.migrations).unwrap_or(i64::MAX),
                plane_counts_json(&earlier.plane_counts),
                i64::try_from(earlier.rows).unwrap_or(i64::MAX),
            ],
        )
        .map_err(be)?;
        Ok(())
    }

    /// Whether `path` holds an edition-2 record table row count (tests).
    #[cfg(test)]
    pub(crate) fn records(path: &str) -> Vec<(String, i32, i64, String, i64)> {
        let c = Connection::open(path).unwrap();
        let mut st = c
            .prepare(
                "SELECT tier, earlier_head, earlier_migrations, plane_counts, rows_deleted \
                 FROM store_edition_deletions ORDER BY deletion_id",
            )
            .unwrap();
        let v = st
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        v
    }

    /// For the `SingleProcess` open: refuse an edition-1 (or foreign) store
    /// that host cannot delete, read on the open writer.
    pub(crate) fn refuse_on_single_process(conn: &Connection) -> Result<(), Error> {
        match find_on(conn)? {
            StoreFinding::EditionOne(_) => {
                Err(Error::EarlierStore(EarlierStoreRefusal::SingleProcessHost))
            }
            f => match refusal_of(&f) {
                Some(r) => Err(Error::EarlierStore(r)),
                None => Ok(()),
            },
        }
    }
}

// ── PostgreSQL ────────────────────────────────────────────────────────────
