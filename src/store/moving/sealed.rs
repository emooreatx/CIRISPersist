//! **A SQLite file of sealed pairs** (`crate::encrypted_kv`), as the store takes it over when a host opens it: what stands in it, the mark that says "moved", and
//! the emptying. What is done with the pairs is in `src/store/ceg/tables/sealed_pairs.rs`.
//!
//! **The mark is a table with the store's name for these pairs, and a view in the place of the pairs' table.** The view reads from a table that is not there. So every
//! Persist before this one fails at its first question, with the view's text in the error, and never comes to where it would begin an empty store: it makes its
//! table only "if not exists", and a view of that name exists.
//!
//! [`Old`] has the file: alone, with every sync, and its write-ahead file is written over before it is cut. The rest of it knows the tables of the main store.
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OptionalExtension as _, Row};

use super::look::{beside, file_of, itself};
use super::old::{with_zeros, Old};
use super::over::point;
pub(crate) use super::over::Refused;
use crate::encrypted_kv::Sealed;

/// The pairs' table before the mark, and behind it.
const BEFORE: &str = "encrypted_kv";
const BEHIND: &str = "moved_pairs";
/// The table of the mark.
const MARK: &str = "moved_to_the_ceg_store";
/// An older Persist shows this to its host: "no such table: main.<this>".
const SAYS: &str = "these keys were moved into the store of Persist 64 or later";

/// The head of a rollback journal.
const JOURNAL_HEAD: u64 = 28;
/// So many pairs are deleted at once at the most, and about so many bytes.
const LINES: usize = 500;
const AT_ONCE: u64 = 4 << 20;
/// So many bytes of zeros are written at once over free pages.
const ZEROS: i64 = 1 << 18;

type Sql<T> = rusqlite::Result<T>;

/// How far the file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// It has no mark.
    InUse,
    /// It has the mark, and all that was in it.
    Marked([u8; 32]),
    /// Something may have gone out of it: the store had all of it, and was told that it is in use.
    Emptying([u8; 32]),
    /// Nothing is in it any more.
    Emptied([u8; 32]),
}

/// The file, held by this process alone.
pub(crate) struct KeyFile(Old);

/// The file that SQLite opens for this path, behind every link.
pub(crate) fn file_at(path: &Path) -> PathBuf {
    itself(&path.to_str().map_or_else(|| path.to_owned(), file_of))
}

pub(crate) fn bad(name: &str) -> bool {
    std::env::var("CIRIS_BAD").is_ok_and(|b| b == name)
}

/// A place where a test can end the process, for the steps in the store.
pub(crate) fn step(name: &'static str) {
    point(name);
}

fn is_there(c: &Connection, table: &str) -> Sql<bool> {
    let there = "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1";
    let there = c.query_row(there, [table], |_| Ok(())).optional()?;
    Ok(there.is_some())
}

fn pair(line: &Row) -> Sql<Sealed> {
    Ok(Sealed {
        ns_blind: line.get("ns_blind")?,
        key_blind: line.get("key_blind")?,
        nonce: line.get("nonce")?,
        value_ct: line.get("value_ct")?,
        key_nonce: line.get("key_nonce")?,
        key_ct: line.get("key_ct")?,
    })
}

impl KeyFile {
    /// Take the file at `path`, if there is one. Nobody else can read or write it until this goes, and nothing in it is changed.
    pub(crate) fn take(path: &Path) -> Result<Option<Self>, Refused> {
        let file = file_at(path);
        match std::fs::metadata(&file) {
            Ok(m) if m.is_file() => Ok(Some(Self(Old::take(&file)?))),
            Ok(_) => Err(Refused::Unclear(
                "at its path is something else than a file",
            )),
            // its volume may come back
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && path.is_symlink() => Err(
                Refused::Unclear("its path is a link to a file that is not there"),
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(super::look::Error::Io(e).into()),
        }
    }

    pub(crate) fn stage(&self) -> Result<Stage, Refused> {
        let of = |c: &Connection| {
            if !is_there(c, MARK)? {
                return Ok(Stage::InUse);
            }
            let mark = format!("SELECT store, stage FROM {MARK}");
            c.query_row(&mark, [], |r| {
                let store = r.get(0)?;
                Ok(match r.get::<_, i64>(1)? {
                    0 => Stage::Marked(store),
                    1 => Stage::Emptying(store),
                    _ => Stage::Emptied(store),
                })
            })
        };
        Ok(self.0.with(of)?)
    }

    /// Each pair, in the order of its key. The table can be missing: a process that was killed early leaves such a file.
    pub(crate) fn each(
        &self,
        each: &mut dyn FnMut(Sealed) -> Result<(), Refused>,
    ) -> Result<(), Refused> {
        let mut failed = Ok(());
        self.0.with(|c| {
            for table in [BEFORE, BEHIND] {
                if !is_there(c, table)? {
                    continue;
                }
                let mut lines = c.prepare(&format!(
                    "SELECT * FROM {table} ORDER BY ns_blind, key_blind"
                ))?;
                let mut lines = lines.query([])?;
                while let Some(line) = lines.next()? {
                    failed = each(pair(line)?);
                    if failed.is_err() {
                        return Ok(());
                    }
                }
            }
            Ok(())
        })?;
        failed
    }

    /// The pair with this key.
    pub(crate) fn get(&self, ns_blind: &[u8], key_blind: &[u8]) -> Result<Option<Sealed>, Refused> {
        Ok(self.0.with(|c| {
            for table in [BEFORE, BEHIND] {
                if is_there(c, table)? {
                    let one =
                        format!("SELECT * FROM {table} WHERE ns_blind = ?1 AND key_blind = ?2");
                    return c.query_row(&one, [ns_blind, key_blind], pair).optional();
                }
            }
            Ok(None)
        })?)
    }

    pub(crate) fn has_pairs(&self) -> Result<bool, Refused> {
        let mut some = false;
        Ok(self.0.with(|c| {
            for table in [BEFORE, BEHIND] {
                if is_there(c, table)? {
                    let any = format!("SELECT EXISTS (SELECT 1 FROM {table})");
                    some |= c.query_row(&any, [], |r| r.get::<_, bool>(0))?;
                }
            }
            Ok(some)
        })?)
    }

    /// An error if SQLite finds its own file damaged: then pairs could be missing in what it gives.
    pub(crate) fn is_whole(&self) -> Result<(), Refused> {
        match self.0.says_of_its_file()? {
            said if said == "ok" => Ok(()),
            said => Err(Refused::FileDamaged(said)),
        }
    }

    /// **The moment of the change**: one commit. From here on no older Persist opens the file.
    ///
    /// The file is changed to a write-ahead file before it, for that one is written over when it is cut. A rollback journal is deleted as it is.
    pub(crate) fn mark(&self, store: &[u8; 32]) -> Result<(), Refused> {
        let file = self.0.with(|c| {
            let file = "SELECT file FROM pragma_database_list WHERE name = 'main'";
            c.query_row(file, [], |r| r.get::<_, String>(0))
        })?;
        // one that a killed process left has been played back by now, and the older pages are in it still
        with_zeros(&beside(Path::new(&file), "-journal"), JOURNAL_HEAD)?;
        self.journal("wal")?;
        self.0.with(|c| {
            let has_table = is_there(c, BEFORE)?;
            let tx = c.unchecked_transaction()?;
            if has_table {
                tx.execute_batch(&format!("ALTER TABLE {BEFORE} RENAME TO {BEHIND}"))?;
            }
            if bad("empty_table") {
                tx.execute_batch(&format!("CREATE TABLE {BEFORE} AS SELECT * FROM {BEHIND} WHERE 0"))?;
            } else if !bad("no_view") { tx.execute_batch(&format!("CREATE VIEW {BEFORE} AS SELECT * FROM \"{SAYS}\""))?; }
            tx.execute_batch(&format!(
                "CREATE TABLE {MARK} (only INTEGER PRIMARY KEY CHECK (only = 0), store BLOB NOT NULL, stage INTEGER NOT NULL)"
            ))?;
            tx.execute(
                &format!("INSERT INTO {MARK} (only, store, stage) VALUES (0, ?1, 0)"),
                [&store[..]],
            )?;
            tx.commit()
        })?;
        self.0.cut_wal()
    }

    fn journal(&self, kind: &str) -> Result<(), Refused> {
        let is: String = self
            .0
            .with(|c| c.query_row(&format!("PRAGMA journal_mode = {kind}"), [], |r| r.get(0)))?;
        if is == kind {
            Ok(())
        } else {
            Err(Refused::Unclear(
                "SQLite does not change the file's journal",
            ))
        }
    }

    fn set_stage(&self, store: &[u8; 32], stage: i64) -> Result<(), Refused> {
        self.0.with(|c| {
            let sql = format!("UPDATE {MARK} SET store = ?1, stage = ?2");
            c.execute(&sql, rusqlite::params![&store[..], stage])
        })?;
        self.0.cut_wal()
    }

    /// Take the pairs out of the file, and every trace of them out of its pages. Each step is a commit of its own, so this goes on where it was stopped. Tables of
    /// somebody else in the file stay.
    pub(crate) fn empty(&self, store: &[u8; 32]) -> Result<(), Refused> {
        if bad("not_emptied") {
            return Ok(());
        }
        if let Stage::Emptied(_) = self.stage()? {
            return Ok(());
        }
        self.journal("wal")?;
        self.0.wipe_beside()?;
        self.set_stage(store, 1)?;
        point("the file is being emptied");
        let step = || -> Result<(), Refused> {
            self.0.cut_wal()?;
            point("emptying");
            Ok(())
        };
        while self.0.with(|c| is_there(c, BEHIND))? {
            self.0.with(|c| match next_lines(c)? {
                Some(last) => {
                    let some = format!("DELETE FROM {BEHIND} WHERE rowid <= ?1");
                    c.execute(&some, [last]).map(drop)
                }
                None => c.execute_batch(&format!("DROP TABLE {BEHIND}")),
            })?;
            step()?;
        }
        // free pages have pairs from a time without `secure_delete`. A table of zeros takes them all
        self.0
            .with(|c| c.execute_batch("CREATE TABLE IF NOT EXISTS moved_zeros (z BLOB)"))?;
        let free =
            |c: &Connection| c.query_row("PRAGMA freelist_count", [], |r| r.get::<_, i64>(0));
        while !bad("no_zeros") && self.0.with(free)? > 0 {
            self.0
                .with(|c| c.execute("INSERT INTO moved_zeros VALUES (zeroblob(?1))", [ZEROS]))?;
            step()?;
        }
        point("no page is free");
        self.0.with(|c| c.execute_batch("DROP TABLE moved_zeros"))?;
        step()?;
        self.0.with(|c| c.execute_batch("VACUUM"))?;
        step()?;
        self.set_stage(store, 2)?;
        point("the file is empty");
        // so that the next open makes no file beside it
        self.journal("delete")
    }
}

/// The last of the next lines that go together.
fn next_lines(c: &Connection) -> Sql<Option<i64>> {
    let mut lines = c.prepare(&format!(
        "SELECT rowid, length(value_ct) + length(key_ct) FROM {BEHIND} ORDER BY rowid"
    ))?;
    let (mut lines, mut bytes, mut last) = (lines.query([])?, 0, None);
    for _ in 0..LINES {
        let Some(line) = lines.next()? else { break };
        bytes += line.get::<_, i64>(1)?.unsigned_abs();
        // one that is longer than that goes alone
        if last.is_some() && bytes > AT_ONCE {
            break;
        }
        last = Some(line.get(0)?);
    }
    Ok(last)
}
