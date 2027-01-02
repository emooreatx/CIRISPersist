//! **Wipe a store for good** (CIRISPersist#1447): the older file of SQLite, the folder of the new store, and what stands beside them. A host calls it first in its reset,
//! and clears the rest of its data folder after.
//!
//! The order is the one thing that must not change:
//!
//! 1. The lock of the folder and the lock of the older file are taken. Somebody who has either ([`crate::store::Error::StoreLocked`]) stops it, and nothing is changed.
//! 2. **The older file goes first**: it is marked as moved, emptied as a move empties it (every page written over), and deleted with its `-wal` and `-shm`. An older file
//!    that was never moved goes the same way, for the person asked for all of it to go.
//! 3. The folder: it says that it is a copy, so that a cut leaves no store that opens with a part of its content; then every file is written over and deleted,
//!    the lock the last, and the folder removed.
//! 4. What stands beside the older file and begins with its name and `.ceg` (`x.db.ceg-names`, `x.db.ceg-differs`, `x.db.ceg-full`).
//! 5. The folder above is synced.
//!
//! Cut off anywhere, the next call does the rest, and an open between two calls never shows what step 2 took: where the older file is marked and the folder is gone, or
//! the older file is gone and the folder says that it is a copy, an open refuses and says so ([`super::over::Refused::Unclear`]). Where only the older file is gone, the
//! new store opens as it was, and is wiped by the next call. **Nothing there at all is a success**, and [`Wiped::nothing_was_there`] says so.
//!
//! Not covered: the sealed stores for room keys, which stand at paths of their own, and key files that are Verify's. The disk is not
//! scrubbed: on flash and on file systems that write anew elsewhere the zeros need not reach the blocks a file had. Only an encrypted volume answers that.
use std::path::{Path, PathBuf};

use super::look::{beside, file_of, itself};
use super::old::{with_zeros, Old};
use super::over::{folder_of, older_of, Refused};
use crate::store::ceg::copy::ForWipe;
use crate::store::Error;

/// What was wiped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wiped {
    /// No old file, no folder and nothing beside them was there. It is a success.
    pub nothing_was_there: bool,
    /// How many files went: the older file with its `-wal` and `-shm`, the files of the new store, and what stood beside.
    pub files: usize,
    /// Whether every one of them was written over before it went, and no power cut can bring one back. False on a volume that does not keep syncs, or where a file
    /// was cut and deleted without zeros for the volume was full.
    pub every_one_written_over: bool,
    /// What is there still, and why. The folder stays where one of these is in it.
    pub left: Vec<Left>,
}

/// Something that a wipe did not take.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Left {
    /// Its name, by the path that the host gave, or the folder's name and the name in it.
    pub name: String,
    /// Why it stays.
    pub why: &'static str,
}

/// Where a wipe is, for a test that stops it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The older file was marked, or was emptied a little more.
    Emptying,
    /// The older file and what stood beside it are deleted.
    OldGone,
    /// The folder is wiped and removed, or is left with what is not the store's.
    FolderGone,
    /// What stood beside the older file by its name is deleted.
    BesideGone,
}

/// What an address means: the older file, if it can have one, and the folder. `None`: a store in memory, which leaves nothing.
fn places(address: &str) -> Result<Option<(Option<PathBuf>, PathBuf)>, Error> {
    let no = |why: String| Error::Backend(format!("wipe: {why}"));
    if matches!(
        address,
        "sqlite::memory:" | "sqlite:///:memory:" | "sqlite://:memory:" | "ceg::memory:"
    ) {
        return Ok(None);
    }
    if let Some(folder) = address.strip_prefix("ceg://") {
        if folder.is_empty() {
            return Err(no("a ceg address with no folder".into()));
        }
        let folder = PathBuf::from(folder);
        return Ok(Some((older_of(&folder), folder)));
    }
    // as the engine reads it
    let Some(path) = address
        .strip_prefix("sqlite:///")
        .or_else(|| address.strip_prefix("sqlite://"))
    else {
        return Err(no("an address that is neither sqlite:// nor ceg://".into()));
    };
    if path.is_empty() {
        return Err(no("a sqlite address with no path".into()));
    }
    let old = file_of(path);
    let folder = folder_of(&old);
    Ok(Some((Some(old), folder)))
}

fn of_the_folder(e: ceg_store::Error) -> Error {
    match e {
        ceg_store::Error::Locked => {
            Error::StoreLocked("the lock of the new store's folder is held")
        }
        e => Error::Backend(format!("wipe: the new store: {e}")),
    }
}

fn of_the_old_file(e: Refused) -> Error {
    match e {
        Refused::InUse | Refused::Store(ceg_store::Error::Locked) => {
            Error::StoreLocked("the old file is open")
        }
        e => Error::Backend(format!("wipe: the old store: {e}")),
    }
}

fn of_io(what: &str, e: std::io::Error) -> Error {
    Error::Backend(format!("wipe: {what}: {e}"))
}

/// **Wipe the store at this address for good**: `sqlite:///p/x.db` or `ceg:///p/x.db.ceg`, which both mean the older file and the folder beside it. The forms are read as
/// the engine reads them (`sqlite:///p/x.db` is `p/x.db`, and a path that starts at the root is `sqlite:////p/x.db`). A store in memory is nothing to wipe.
///
/// See the module for the order. It takes no engine, and it refuses while anybody has the store open.
///
/// # Errors
/// [`Error::StoreLocked`]: somebody has the store, and nothing was changed. Any other: the disk said no, or the address is none; the next call goes on.
pub fn wipe(address: &str) -> Result<Wiped, Error> {
    run(address, &mut |_| ())
}

fn run(address: &str, tell: &mut dyn FnMut(Step)) -> Result<Wiped, Error> {
    let Some((old, folder)) = places(address)? else {
        return Ok(Wiped {
            nothing_was_there: true,
            files: 0,
            every_one_written_over: true,
            left: vec![],
        });
    };
    let mut out = Wiped {
        nothing_was_there: true,
        files: 0,
        every_one_written_over: true,
        left: vec![],
    };
    // 1: the locks, the folder's first
    let in_folder = ForWipe::take(&folder).map_err(of_the_folder)?;
    let held = match &old {
        Some(old) => take_the_old(old)?,
        None => None,
    };
    // 2: the older file
    if let Some(old) = &old {
        let (files, written_over) = old_first(old, held, tell)?;
        out.nothing_was_there &= files == 0;
        out.files += files;
        out.every_one_written_over &= written_over;
        tell(Step::OldGone);
        sync_above(old)?;
    }
    // 3: the folder
    if let Some(in_folder) = in_folder {
        let gone = in_folder.wipe().map_err(of_the_folder)?;
        out.nothing_was_there = false;
        out.files += gone.files;
        out.every_one_written_over &= gone.for_good;
        let name = folder
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        out.left.extend(gone.left.into_iter().map(|inside| Left {
            name: format!("{name}/{inside}"),
            why: "it is none of the store's",
        }));
        if folder.exists() {
            out.left.push(Left {
                name: name.clone(),
                why: "a file of the host is in it",
            });
        }
        tell(Step::FolderGone);
    }
    // 4: what stands beside the older file, by its name
    if let Some(old) = &old {
        beside_the_old_file(old, &folder, &mut out)?;
        tell(Step::BesideGone);
    }
    // 5: the folder above
    sync_above(old.as_deref().unwrap_or(&folder))?;
    Ok(out)
}

/// The older file, held, where it is one that SQLite opens. `None`: there is none, or it is no store of SQLite: it is written over and deleted as a file.
fn take_the_old(old: &Path) -> Result<Option<Old>, Error> {
    let file = itself(old);
    match std::fs::metadata(&file) {
        Ok(m) if m.is_file() => {}
        Ok(_) => {
            return Err(Error::Backend(
                "wipe: at the older store's path is something else than a file".into(),
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(of_io("the older file", e)),
    }
    match Old::take(&file) {
        Ok(held) => Ok(Some(held)),
        Err(e @ (Refused::InUse | Refused::Store(ceg_store::Error::Locked))) => {
            Err(of_the_old_file(e))
        }
        // a file that is no store of SQLite, or is damaged: it goes all the same
        Err(_) => Ok(None),
    }
}

/// The older file goes first. How many files there were, and whether all were written over.
fn old_first(
    old: &Path,
    held: Option<Old>,
    tell: &mut dyn FnMut(Step),
) -> Result<(usize, bool), Error> {
    let file = itself(old);
    let mut written_over = true;
    if let Some(held) = held {
        // marked before anything goes, so that a cut never lets a start move what is left of it
        let marked = match held.is_marked() {
            Ok(true) => true,
            Ok(false) => held.mark(0).is_ok(),
            Err(_) => false,
        };
        if marked {
            let mut step = || tell(Step::Emptying);
            held.empty(&mut step).map_err(of_the_old_file)?;
            // free pages are zeros by now, and a file that is small goes to its least length
            let _ = held.shrink();
        }
        held.wipe_beside().map_err(of_the_old_file)?;
        written_over &= marked;
        drop(held);
    }
    let mut files = 0;
    for end in ["", "-wal", "-shm"] {
        let one = beside(&file, end);
        match with_zeros(&one, 0) {
            Ok(None) => continue,
            Ok(Some(_)) => {}
            Err(e) => {
                return Err(Error::Backend(format!(
                    "wipe: an old file could not be written over: {e}"
                )))
            }
        }
        std::fs::remove_file(&one).map_err(|e| of_io("the older file could not be deleted", e))?;
        files += 1;
    }
    // where the path was a link, it goes too
    if old != file && std::fs::symlink_metadata(old).is_ok() {
        std::fs::remove_file(old)
            .map_err(|e| of_io("a link to the older file could not be deleted", e))?;
    }
    Ok((files, written_over))
}

/// What stands in the folder of the older file and begins with its name and `.ceg`: the small files that other parts write beside it. The folder itself is not one of them.
fn beside_the_old_file(old: &Path, folder: &Path, out: &mut Wiped) -> Result<(), Error> {
    let (Some(dir), Some(name)) = (old.parent(), old.file_name()) else {
        return Ok(());
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let start = format!("{}.ceg", name.to_string_lossy());
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(of_io("the folder of the older file", e)),
    };
    let mut names: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with(&start))
        })
        .filter(|p| p.file_name() != folder.file_name())
        .collect();
    names.sort();
    for one in names {
        let shown = one
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        match std::fs::symlink_metadata(&one) {
            Ok(m) if m.is_file() => {
                match with_zeros(&one, 0) {
                    Ok(_) => {}
                    Err(e) => {
                        return Err(Error::Backend(format!(
                            "wipe: a file beside the older one could not be written over: {e}"
                        )))
                    }
                }
                std::fs::remove_file(&one)
                    .map_err(|e| of_io("a file beside the older one could not be deleted", e))?;
                out.files += 1;
                out.nothing_was_there = false;
            }
            Ok(_) => out.left.push(Left {
                name: shown,
                why: "it is no file",
            }),
            Err(_) => {}
        }
    }
    Ok(())
}

/// Sync the folder that holds this path, so that no power cut brings a deleted name back. A system that cannot open a folder to sync it (Windows) says so by refusing, and that is no error.
fn sync_above(path: &Path) -> Result<(), Error> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    match std::fs::File::open(dir).and_then(|d| d.sync_all()) {
        Ok(()) => Ok(()),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound
                    | std::io::ErrorKind::PermissionDenied
                    | std::io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(e) => Err(of_io("the folder above could not be synced", e)),
    }
}

/// For tests: cut the wipe of the folder of this address inside the folder, as a power cut would: the folder says that it is a copy, and `gone` of its files are gone. The older
/// file is not touched (a wipe takes it first, so a test that wants it gone deletes it). How many files went.
///
/// # Errors
/// The folder is not there, or is locked.
#[cfg(feature = "ceg-under-test")]
pub fn cut_in_the_folder(address: &str, gone: usize) -> Result<usize, Error> {
    let Some((_, folder)) = places(address)? else {
        return Ok(0);
    };
    crate::store::ceg::copy::cut_a_wipe(&folder, gone).map_err(of_the_folder)
}

/// For tests: the same, stopped after the `n`-th step (counting from 1) as if the process had ended there. Where it is given no stop, it goes to the end. How many steps there were.
#[cfg(feature = "ceg-under-test")]
pub fn wipe_stopping_at(address: &str, stop: usize) -> (Result<Wiped, Error>, usize) {
    struct Stopped;
    let mut n = 0;
    let mut tell = |_: Step| {
        n += 1;
        if n == stop {
            std::panic::resume_unwind(Box::new(Stopped));
        }
    };
    let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(address, &mut tell)));
    match done {
        Ok(done) => (done, n),
        Err(e) if e.is::<Stopped>() => (Err(Error::Backend("stopped for a test".into())), n),
        Err(e) => std::panic::resume_unwind(e),
    }
}
