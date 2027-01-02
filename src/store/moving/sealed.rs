//! **A SQLite file of sealed pairs** (`crate::encrypted_kv`), as the store takes it over when a host opens it: what stands in it, the mark that says "moved", and
//! the emptying. What is done with the pairs is in `src/store/ceg/tables/sealed_pairs.rs`.
//!
//! **The mark is a table with the store's name for these pairs, and a view in the place of the pairs' table.** The view reads from a table that is not there. So every
//! Persist before this one fails at its first question, with the view's text in the error, and never comes to where it would begin an empty store: it makes its
//! table only "if not exists", and a view of that name exists.
//!
//! [`Old`] has the file: alone, with every sync, and its write-ahead file is written over before it is cut. The rest of it knows the tables of the main store.
use std::path::{Path, PathBuf};

use rusqlite::{config::DbConfig, Connection, OptionalExtension as _, Row};

use super::look::{beside, file_of, itself};
use super::old::{with_zeros, Old};
use super::over::point;
pub(crate) use super::over::Refused;
use crate::encrypted_kv::{is_somebodys, Keys, Sealed, Tables};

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
    Marked(Mark),
    /// Something may have gone out of it: the store had all of it, and was told that it is in use.
    Emptying(Mark),
    /// Nothing is in it any more.
    Emptied(Mark),
}

/// What the mark says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Mark {
    /// The store's name for these pairs.
    pub(crate) store: [u8; 32],
    /// The random number of this move, which the store has too.
    pub(crate) number: [u8; 32],
}

impl Stage {
    pub(crate) fn mark(self) -> Option<Mark> {
        match self {
            Self::InUse => None,
            Self::Marked(mark) | Self::Emptying(mark) | Self::Emptied(mark) => Some(mark),
        }
    }
}

/// The file, held by this process alone.
pub(crate) struct KeyFile(Old);

/// The file that SQLite opens for this path, behind every link.
pub(crate) fn file_at(path: &Path) -> PathBuf {
    itself(&path.to_str().map_or_else(|| path.to_owned(), file_of))
}

/// Whether SQLite keeps what it opens for this path in memory, or in a file without a name: it is gone with the connection.
pub(crate) fn is_in_memory(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    let name = file_of(text);
    if name.as_os_str().is_empty() || name == Path::new(":memory:") {
        return true;
    }
    let address = text.strip_prefix("file:").unwrap_or_default();
    let address = address.split('#').next().unwrap_or_default();
    let (_, asks) = address.split_once('?').unwrap_or_default();
    asks.split('&').any(|ask| {
        // `%41` for an `A`, here too
        let ask = file_of(&format!("file:{ask}"));
        ["mode=memory", "vfs=memdb"]
            .iter()
            .any(|m| ask == Path::new(m))
    })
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
        Self::take_within(path, 2000)
    }

    /// The same, and it waits for nobody.
    pub(crate) fn take_at_once(path: &Path) -> Result<Option<Self>, Refused> {
        Self::take_within(path, 0)
    }

    fn take_within(path: &Path, millis: u32) -> Result<Option<Self>, Refused> {
        let file = file_at(path);
        match std::fs::metadata(&file) {
            // nothing is in it, as if it were not there, and SQLite would write into it
            Ok(m) if m.is_file() && m.len() == 0 => Ok(None),
            Ok(m) if m.is_file() => {
                let somebodys = || {
                    Refused::Unclear("nothing in the file at its path says that it is one of sealed pairs. It was not touched")
                };
                if !crate::encrypted_kv::bad("opens_somebodys")
                    && is_somebodys(&file).map_err(super::look::Error::Io)?
                {
                    return Err(somebodys());
                }
                let file = Old::take_within(&file, millis)?;
                // a file that is only looked at keeps its write-ahead file as it is
                file.with(|c| c.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true))?;
                // with what is in its write-ahead file
                let tables = file.with(Tables::of)?;
                if !crate::encrypted_kv::bad("no_second_look")
                    && tables.ours == 0
                    && tables.others > 0
                {
                    return Err(somebodys());
                }
                Ok(Some(Self(file)))
            }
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
            let mark = format!("SELECT store, number, stage FROM {MARK}");
            c.query_row(&mark, [], |r| {
                let mark = Mark {
                    store: r.get(0)?,
                    number: r.get(1)?,
                };
                Ok(match r.get::<_, i64>(2)? {
                    0 => Stage::Marked(mark),
                    1 => Stage::Emptying(mark),
                    _ => Stage::Emptied(mark),
                })
            })
        };
        Ok(self.0.with(of)?)
    }

    /// Each pair, **read from the table itself**: an index can lack a line that the table has. An error if they are not as many as the table has lines. The table can be missing:
    /// a process that was killed early leaves such a file.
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
                let count = format!("SELECT count(*) FROM {table} NOT INDEXED");
                let mut left: i64 = c.query_row(&count, [], |r| r.get(0))?;
                let mut lines =
                    c.prepare(&format!("SELECT * FROM {table} NOT INDEXED ORDER BY rowid"))?;
                let mut lines = lines.query([])?;
                while let Some(line) = lines.next()? {
                    failed = each(pair(line)?);
                    if failed.is_err() {
                        return Ok(());
                    }
                    left -= 1;
                }
                if left != 0 {
                    let why = format!("{left} lines of its table were not read");
                    failed = Err(Refused::FileDamaged(why));
                    return Ok(());
                }
            }
            Ok(())
        })?;
        failed
    }

    /// The pair that tells the right key from a wrong one, read from the table itself.
    pub(crate) fn verifier(&self) -> Result<Option<Sealed>, Refused> {
        Ok(self.0.with(|c| {
            for table in [BEFORE, BEHIND] {
                if is_there(c, table)? {
                    let one = format!(
                        "SELECT * FROM {table} NOT INDEXED WHERE ns_blind = ?1 AND key_blind = ?2"
                    );
                    return c.query_row(&one, Keys::VERIFIER_AT, pair).optional();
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
                    let any = format!("SELECT EXISTS (SELECT 1 FROM {table} NOT INDEXED)");
                    some |= c.query_row(&any, [], |r| r.get::<_, bool>(0))?;
                }
            }
            Ok(some)
        })?)
    }

    /// An error if SQLite finds its own file damaged: then pairs could be missing in what it gives. **The whole look**: the quick one does not compare an index with
    /// its table.
    pub(crate) fn is_whole(&self) -> Result<(), Refused> {
        let look = "PRAGMA integrity_check(1)";
        let said = self
            .0
            .with(|c| c.query_row(look, [], |r| r.get::<_, String>(0)))?;
        if said == "ok" {
            Ok(())
        } else {
            Err(Refused::FileDamaged(said))
        }
    }

    /// **The moment of the change**: one commit. From here on no older Persist opens the file.
    ///
    /// The file is changed to a write-ahead file before it, for that one is written over when it is cut. A rollback journal is deleted as it is.
    pub(crate) fn mark(&self, mark: Mark) -> Result<(), Refused> {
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
            tx.execute_batch(&format!(
                "CREATE VIEW {BEFORE} AS SELECT * FROM \"{SAYS}\"; \
                 CREATE TABLE {MARK} (only INTEGER PRIMARY KEY CHECK (only = 0), store BLOB NOT NULL, number BLOB NOT NULL, stage INTEGER NOT NULL)"
            ))?;
            tx.execute(
                &format!("INSERT INTO {MARK} (only, store, number, stage) VALUES (0, ?1, ?2, 0)"),
                [mark.store, mark.number],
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

    fn set_stage(&self, stage: i64) -> Result<(), Refused> {
        self.0
            .with(|c| c.execute(&format!("UPDATE {MARK} SET stage = ?1"), [stage]))?;
        self.0.cut_wal()
    }

    /// Take the pairs out of the file, and every trace of them out of its pages. Each step is a commit of its own, so this goes on where it was stopped. Tables of
    /// somebody else in the file stay.
    pub(crate) fn empty(&self) -> Result<(), Refused> {
        match self.stage()? {
            Stage::Emptied(_) => return Ok(()),
            // nothing was moved out of it
            Stage::InUse => return Err(Refused::Unclear("it has no mark")),
            Stage::Marked(_) | Stage::Emptying(_) => {}
        }
        self.journal("wal")?;
        self.0.wipe_beside()?;
        self.set_stage(1)?;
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
        while self.0.with(free)? > 0 {
            self.0
                .with(|c| c.execute("INSERT INTO moved_zeros VALUES (zeroblob(?1))", [ZEROS]))?;
            step()?;
        }
        point("no page is free");
        self.0.with(|c| c.execute_batch("DROP TABLE moved_zeros"))?;
        step()?;
        self.0.with(|c| c.execute_batch("VACUUM"))?;
        step()?;
        self.set_stage(2)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A bit turns over in the index entry of the newest line: the table has it, and a read through the index does not find it.
    fn with_a_bad_index() -> (tempfile::TempDir, PathBuf) {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rooms.db");
        drop(crate::encrypted_kv::XChaChaKvStore::open(&path, b"any").unwrap());
        let c = Connection::open(&path).unwrap();
        let root = "SELECT rootpage FROM sqlite_master WHERE type = 'index'";
        let root = c.query_row(root, [], |r| r.get::<_, i64>(0)).unwrap() as usize;
        drop(c);
        let mut b = std::fs::read(&path).unwrap();
        let page = (root - 1) * usize::from(u16::from_be_bytes([b[16], b[17]]));
        let first = usize::from(u16::from_be_bytes([b[page + 5], b[page + 6]]));
        b[page + first + 20] ^= 1;
        std::fs::write(&path, b).unwrap();
        (home, path)
    }

    #[test]
    fn the_table_itself_is_read() {
        let (_home, path) = with_a_bad_index();
        let c = Connection::open(&path).unwrap();
        let by_index = "SELECT count(*) FROM encrypted_kv WHERE ns_blind = ?1 AND key_blind = ?2";
        let by_index: i64 = c
            .query_row(by_index, Keys::VERIFIER_AT, |r| r.get(0))
            .unwrap();
        assert_eq!(by_index, 0, "the index is whole");
        drop(c);
        let file = KeyFile::take(&path).unwrap().unwrap();
        assert!(file.verifier().unwrap().is_some());
        let mut n = 0;
        let each = file.each(&mut |pair| {
            // the index has another key for it
            assert_eq!(
                [pair.ns_blind, pair.key_blind],
                Keys::VERIFIER_AT.map(Vec::from)
            );
            n += 1;
            Ok(())
        });
        assert!(each.is_ok());
        assert_eq!(n, 1);
        assert!(matches!(file.is_whole(), Err(Refused::FileDamaged(_))));
    }

    #[test]
    fn which_paths_are_in_memory() {
        for (path, is) in [
            ("", true),
            (":memory:", true),
            ("file:", true),
            ("file::memory:", true),
            ("file::memory:?cache=shared", true),
            ("file:rooms?mode=memory", true),
            ("file:rooms?cache=shared&mode=%6demory#x", true),
            ("file:/rooms?vfs=memdb", true),
            ("file:rooms.db?mode=rw", false),
            ("file:rooms.db#?mode=memory", false),
            ("rooms.db?mode=memory", false),
            ("/a/:memory:", false),
            ("mode=memory", false),
        ] {
            assert_eq!(is_in_memory(Path::new(path)), is, "{path}");
        }
    }
}
