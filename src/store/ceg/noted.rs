//! The store, with one thing beside it: **a damaged fact that is met is counted**, whoever meets it and whatever it does
//! then ([`super::lost`]). So no part has to say so, and none can forget it.
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ops::Deref;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;

use ceg_store::index::RedbIndex;
use ceg_store::log::Change;
use ceg_store::store::{Kept, Opening, Settings};
use ceg_store::types::{Id, Number, Put, Space};
use ceg_store::{Error, Result};

use super::later::Later;
use super::lost::Absence;
use super::older::{Goes, Older};
use super::quiet::Quiet;
use super::{CegRule, HostFiles};

pub(super) type Inner = ceg_store::store::Store<HostFiles, RedbIndex<HostFiles>, CegRule>;

/// The writes of facts by their kind, so that a read is not disturbed by a writer of other kinds. Two kinds can share a place: then a
/// read looks once more than it has to.
struct Writes {
    begun: [AtomicU64; KINDS],
    ended: [AtomicU64; KINDS],
}

const KINDS: usize = 128;

fn place(space: Space) -> usize {
    usize::from(space) % KINDS
}

/// What a read has looked at: for each kind of fact how many writes had begun just before its first look. `None`: one was under way.
type Looked = BTreeMap<usize, Option<u64>>;

thread_local! {
    /// Of the work that [`Noted::of_one_moment`] does on this thread.
    static LOOKED: RefCell<Option<Looked>> = const { RefCell::new(None) };
}

pub(crate) struct Noted {
    store: Inner,
    writes: Writes,
    absence: Absence,
    quiet: Quiet,
    later: Later,
    /// How far the look at the index is ([`super::look`]), for the note of it may wait to be written.
    looked: std::sync::Mutex<Option<super::look::IndexLook>>,
    /// How many erasures and changes of facts there were since the open, for who looks whether anything is to be tidied.
    erasures: AtomicU64,
    changes: AtomicU64,
    /// How many of these have ended.
    changed: AtomicU64,
    /// The file that this store was moved from.
    older: Older,
}

impl Noted {
    /// `folder`: where the store is, if it is on the machine's disk.
    pub(super) fn open(
        files: Arc<HostFiles>,
        index: impl FnOnce() -> Result<RedbIndex<HostFiles>>,
        rule: CegRule,
        settings: Settings,
        folder: Option<&Path>,
    ) -> Result<(Self, Opening)> {
        let (store, found) = Inner::open(files, index, rule, settings)?;
        let absence = Absence::new(&found, folder);
        let quiet = Quiet::default();
        let this = Self {
            store,
            writes: Writes {
                begun: std::array::from_fn(|_| AtomicU64::default()),
                ended: std::array::from_fn(|_| AtomicU64::default()),
            },
            absence,
            quiet,
            later: Later::default(),
            looked: std::sync::Mutex::default(),
            erasures: AtomicU64::default(),
            changes: AtomicU64::default(),
            changed: AtomicU64::default(),
            older: Older::default(),
        };
        Ok((this, found))
    }

    pub(super) fn looked(&self) -> std::sync::MutexGuard<'_, Option<super::look::IndexLook>> {
        self.looked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// What is lost or damaged in it.
    pub(super) fn absence(&self) -> &Absence {
        &self.absence
    }

    pub(super) fn older(&self) -> &Older {
        &self.older
    }

    pub(super) fn erasures(&self) -> u64 {
        self.erasures.load(SeqCst)
    }

    pub(super) fn changes(&self) -> u64 {
        self.changes.load(SeqCst)
    }

    /// How many changes of facts there were, if none is under way. Where it is the same before and after some reads, they saw one moment.
    pub(super) fn still(&self) -> Option<u64> {
        // in this order: one that begins between the two is seen
        let done = self.changed.load(SeqCst);
        Some(self.changes()).filter(|begun| *begun == done)
    }

    /// What `work` gives, if it saw one moment: no fact of a kind that it read was written between its first look at that kind and its
    /// end. So at its end all that it had read was so. `None`: somebody wrote, and the answer may be torn.
    ///
    /// **Only facts are watched.** A statement, an erasure or a piece that comes meanwhile is not noticed, and neither is what
    /// [`Self::later`] lets wait.
    pub(super) fn of_one_moment<T>(&self, work: impl FnOnce() -> T) -> Option<T> {
        /// Also where the work panics.
        struct Ends;
        impl Drop for Ends {
            fn drop(&mut self) {
                LOOKED.take();
            }
        }
        LOOKED.set(Some(Looked::new()));
        let ends = Ends;
        let done = work();
        let looked = LOOKED.take().unwrap_or_default();
        drop(ends);
        let same = |(at, begun): (&usize, &Option<u64>)| {
            *begun == Some(self.writes.begun[*at].load(SeqCst))
        };
        looked.iter().all(same).then_some(done)
    }

    /// This thread is about to read facts of this kind.
    fn looks_at(&self, space: Space) {
        LOOKED.with_borrow_mut(|looked| {
            let Some(looked) = looked else { return };
            let at = place(space);
            if super::mutant("L:firstlook") {
                looked.remove(&at);
            }
            looked.entry(at).or_insert_with(|| {
                // in this order: one that begins between the two is seen
                let ended = self.writes.ended[at].load(SeqCst);
                let begun = self.writes.begun[at].load(SeqCst);
                (begun == ended || super::mutant("L:still")).then_some(begun)
            });
        });
    }

    /// A change of these facts begins. Whoever says this says [`Self::change_ends`] too.
    fn change_begins(&self, changes: &[Change]) {
        self.changes.fetch_add(1, SeqCst);
        for c in changes.iter().take(if super::mutant("L:onekind") { 1 } else { usize::MAX }) {
            self.writes.begun[place(c.space)].fetch_add(1, SeqCst);
        }
    }

    fn change_ends(&self, changes: &[Change]) {
        for c in changes {
            self.writes.ended[place(c.space)].fetch_add(1, SeqCst);
        }
        self.changed.fetch_add(1, SeqCst);
    }

    /// A change that began before the read which comes now, as [`Self::change`] makes it.
    #[cfg(test)]
    pub(super) fn begin_a_change(&self, changes: &[Change]) {
        self.change_begins(changes);
    }

    /// The facts of that change are there now, and it ends.
    #[cfg(test)]
    pub(super) fn end_a_change(&self, changes: &[Change]) {
        self.store.change(changes).unwrap();
        self.change_ends(changes);
    }

    /// If a write failed and the store has stopped by it, that is told with the store's own word for it.
    fn heard<T>(&self, done: Result<T>) -> Result<T> {
        if let Err(e) = &done {
            if self.store.is_stopped() && !matches!(e, Error::Stopped) {
                self.absence.stopped(Some(e));
            }
        }
        done
    }

    /// Its flush when it is left alone.
    pub(super) fn quiet(&self) -> &Quiet {
        &self.quiet
    }

    /// These changes of facts wait for the next one, or until the store is left alone ([`super::later`]): no sync of their own. A crash
    /// loses them, and **no read of the store sees them before they are written**: ask [`Self::waiting`] too.
    ///
    /// # Errors
    /// Many waited and could not be written. They go on waiting.
    pub(crate) fn later(&self, changes: &[Change]) -> Result<()> {
        let done = self.later.add(&self.store, changes);
        self.quiet.wrote();
        self.heard(done)
    }

    /// The keys of this space that wait, and whether each is to be there. **Ask this first and [`Self::facts`] after it**: one that is
    /// written in between is in both then, and never in neither.
    pub(crate) fn waiting(&self, space: Space) -> Vec<(Vec<u8>, bool)> {
        self.later.of(space)
    }

    /// The store's own, behind what waits: how far its logs go is noted, and the index is left alone.
    pub(crate) fn note_the_end(&self) -> Result<()> {
        let written = self.heard(self.later.write(&self.store));
        self.heard(self.store.note_the_end())?;
        written
    }

    /// The store's own, behind what waits.
    pub(crate) fn flush(&self) -> Result<()> {
        let written = self.heard(self.later.write(&self.store));
        self.heard(self.store.flush())?;
        written
    }

    /// The store's own. What it writes or deletes is not named as damaged any more.
    pub(crate) fn change(&self, changes: &[Change]) -> Result<()> {
        /// Also where the store panics in it.
        struct Ends<'a>(&'a Noted, &'a [Change<'a>]);
        impl Drop for Ends<'_> {
            fn drop(&mut self) {
                self.0.change_ends(self.1);
            }
        }
        self.change_begins(changes);
        let ends = Ends(self, changes);
        let done = self.later.with(&self.store, changes);
        drop(ends);
        self.quiet.wrote();
        self.heard(done)?;
        self.absence.written(changes);
        Ok(())
    }

    /// The store's own.
    pub(crate) fn facts(&self, space: Space, from: &[u8], limit: usize) -> Result<Vec<Vec<u8>>> {
        self.looks_at(space);
        self.store.facts(space, from, limit)
    }

    /// The store's own.
    pub(crate) fn fact(&self, space: Space, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.looks_at(space);
        let read = self.store.fact(space, key);
        if let Err(Error::Damaged { .. }) = read {
            self.absence.damaged_fact(space, key);
        }
        read
    }
}

/// The store's own writes. After each the store waits to be left alone ([`super::quiet`]).
macro_rules! writes {
    ($($name:ident($($arg:ident: $of:ty),*) -> $gives:ty;)*) => {
        impl Noted {$(
            pub(crate) fn $name(&self, $($arg: $of),*) -> Result<$gives> {
                let done = self.store.$name($($arg),*);
                self.quiet.wrote();
                self.heard(done)
            }
        )*}
    };
}
writes! {
    put(puts: &[Put]) -> Vec<Kept>;
    set_proof(number: Number, rules: u64, proof: &[u8]) -> ();
    set_proofs(proofs: &[(Number, u64, &[u8])]) -> ();
    put_piece(hash: &Id, len: u64, from: &mut dyn std::io::Read) -> bool;
}

impl Noted {
    /// The store's own, and before it from the older store's file.
    pub(crate) fn erase(&self, row: &Id) -> Result<usize> {
        self.older.goes_first(Goes::Statement(row))?;
        self.erasures.fetch_add(1, SeqCst);
        let done = self.store.erase(row);
        self.quiet.wrote();
        self.heard(done)
    }

    /// The store's own, and before it from the older store's file.
    pub(crate) fn erase_voice(&self, statement: &Id) -> Result<bool> {
        self.older.goes_first(Goes::Statement(statement))?;
        self.erasures.fetch_add(1, SeqCst);
        let done = self.store.erase_voice(statement);
        self.quiet.wrote();
        self.heard(done)
    }

    /// The store's own, and before it from the older store's file.
    pub(crate) fn remove_piece(&self, hash: &Id) -> Result<bool> {
        self.older.goes_first(Goes::Bytes(hash))?;
        let done = self.store.remove_piece(hash);
        self.quiet.wrote();
        self.heard(done)
    }
}

/// All the rest, which reads.
impl Deref for Noted {
    type Target = Inner;

    fn deref(&self) -> &Inner {
        &self.store
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ceg::{CegBackend, Failed};

    /// A list that begins while a change is under way cannot tell by the count alone that it saw one moment: the change was counted before, and is done after.
    #[tokio::test]
    async fn a_change_under_way_is_no_stillness() {
        let backend = CegBackend::open_in_memory().await.unwrap();
        let done = backend.store("a test", |store| {
            let before = store.still();
            assert!(before.is_some());
            // as `change` does it, stopped in its middle
            store.changes.fetch_add(1, SeqCst);
            assert_eq!(store.still(), None);
            store.changed.fetch_add(1, SeqCst);
            assert_eq!(store.still(), before.map(|n| n + 1));
            Ok::<_, Failed<crate::store::Error>>(())
        });
        done.await.unwrap();
    }
}
