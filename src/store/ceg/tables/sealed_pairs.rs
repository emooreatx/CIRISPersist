//! **The sealed pairs of a host** (`Engine::open_mls_state`): the keys of its rooms and calls. On SQLite each path was a file of its own; here they are this
//! device's facts, apart for each path. The sealing is `crate::encrypted_kv`'s, and a pair has the same bytes in both.
//!
//! - `SEALED_PAIRS`, key: the store's name, the blind of the namespace, the blind of the key. Value: the two nonces and the two sealed texts ([`written`]). So a
//!   reader of the files sees what one of SQLite's file saw: blinds, lengths and counts.
//! - `SEALED_PAIRS_LISTED`, key: the store's name and 0, and once more with 1, so that one damaged record does not lose a store. Value: [`Kept`], with a second
//!   copy of the pair that tells the right key from a wrong one.
//!
//! **A store's name is a random number.** Which path is its path stands in its record, as hashes that each open brings up to date: the whole path, the way from this
//! store's folder to it, and the file's own name. The whole path finds it first, then the way, for a phone gives an app another folder at each update, with all that is in
//! it; and last the name that is in the file's mark.
//!
//! **The move of a SQLite file** is made by the open that finds one ([`take_over`]): every pair is copied, all are compared, the file gets its mark, the store is told that
//! the pairs are in use, and the file is emptied. Each step is done again by the next call if it was cut off. Until the mark the file is the truth, and what is here is made the
//! same as the file; behind it the pairs here are. Each move has a random number, in the mark and in the record: a file is emptied only where that number and the pair that
//! tells the key are the same in both.
//!
//! **No open gives an empty store where one was, or may have been.** It is an error with a name at its beginning:
//!
//! | the file | not known here | being copied | in use here |
//! |---|---|---|---|
//! | none, or nothing in it | a new one, or `sealed_store_unsure` ([`unsure`]) | `sealed_file_gone` | opens |
//! | in use | is taken over | is taken over | `sealed_file_put_back` |
//! | marked, with its pairs | is taken over | is taken over | opens, and the file is emptied; `sealed_file_put_back` if it is of another move |
//! | partly emptied | `sealed_store_gone` | `sealed_store_gone` | the same |
//! | emptied | `sealed_store_gone` | `sealed_store_gone` | opens |
//! | held by somebody, damaged | its error | its error | opens |
//!
//! Only the host ends a store ([`CegBackend::delete_sealed_pairs`]). No open and no error does it. Where the store was made by another path than the one that it is deleted by, a
//! record with the earlier paths stays ([`Is::Gone`]), and an open of one of them is `sealed_store_deleted_elsewhere`.
//!
//! **Known:** whoever can write the store's files can put an older value of a pair back, or the pair of another path in its place, and it opens, as in SQLite's file.
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ceg_store::files::Durability;
use ceg_store::types::{Id, Space};
use ceg_store::Error as StoreError;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::named;
use crate::encrypted_kv::{
    with_key_of_row, HardwareRootResult, ItsFile, KVError, Keys, MlsStateCustody, MlsStateDeleted,
    Sealed, XChaChaKvStore,
};
use crate::federation::at_rest_cascade::ContentMasterRow;
use crate::federation::BlobError;
use crate::host::clock::{monotonic_now, Instant};
use crate::store::ceg::blobs::facts::{encode, get, is_there, key, under, Batch};
use crate::store::ceg::held::Statements;
use crate::store::ceg::{settings, spaces, BackendError, CegBackend, CegStore, Failed};
use crate::store::moving::sealed::{file_at, step, KeyFile, Mark, Refused, Stage};

const PAIRS: Space = spaces::SEALED_PAIRS;
const STORES: Space = spaces::SEALED_PAIRS_LISTED;

/// A batch of the move is written when it has so many pairs, or so many bytes.
const MANY: usize = 256;
const BYTES: usize = 1 << 20;

/// One open at a time in this process: each looks at a file and at what is known here, and then changes both.
static ONE: Mutex<()> = Mutex::new(());

type Done<T> = Result<T, Failed<KVError>>;

impl BackendError for KVError {
    fn backend(said: String) -> Self {
        Self::Backend(said)
    }
}

/// How far a store is.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Is {
    /// The SQLite file is the truth.
    Copying,
    InUse,
    /// The host has said that nothing is at this path: the next open begins anew.
    Ended,
    /// A store was deleted, and nobody has said it of the paths in `was`: they had it before. Without one: nobody knew whose it was.
    Gone,
}

/// What is known here of a host's store. The paths are hashes, and of the last open.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    is: Is,
    #[serde(flatten)]
    names: Names,
    /// The whole paths that it had before, the last ones.
    was: Vec<String>,
    /// The number of the move that it came by. None: it began here.
    moved: Option<String>,
    /// When it was deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gone: Option<String>,
    /// The pair that tells the right key, once more.
    verifier: Option<String>,
}

/// So many earlier paths are kept.
const EARLIER: usize = 64;

/// By what a host's store is found: hashes.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Names {
    /// The whole path.
    at: String,
    /// The way from this store's folder. Empty: another store is there now.
    way: String,
    /// The last part of the path.
    file: String,
    /// This store's folder.
    folder: String,
}

enum Known {
    Not,
    Copying(Kept),
    InUse(Kept),
    Ended(Kept),
    /// There is one, and its record is lost or damaged. The file's mark has its name, so its pairs were whole.
    Unread,
}

fn has_some(store: &CegStore, id: &Id) -> Result<bool, StoreError> {
    let first = store.facts(PAIRS, id, 1)?;
    Ok(first.first().is_some_and(|at| at.starts_with(id)))
}

/// Where the two copies of a store's record are.
fn records_of(id: &Id) -> [Vec<u8>; 2] {
    [0, 1].map(|n| key(&[id, &[n]]))
}

/// Every store here by its name, and whether the two copies of its record are the same. None: neither of them can be read. **Of two that differ the one that says "in use" counts**:
/// the other one would have the host begin anew.
fn both_copies(store: &CegStore) -> Result<BTreeMap<Id, (Option<Kept>, bool)>, StoreError> {
    let mut ids = BTreeSet::new();
    for at in under(store, STORES, &[])? {
        ids.extend(at.get(..32).and_then(|id| Id::try_from(id).ok()));
    }
    let mut all = BTreeMap::new();
    for id in ids {
        let [first, second] = records_of(&id).map(|at| match get::<Kept>(store, STORES, &at) {
            Ok(kept) => Ok(kept),
            Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => Ok(None),
            Err(e) => Err(e),
        });
        let (first, second) = (first?, second?);
        let same = first == second;
        let rank = |kept: &Option<Kept>| match kept.as_ref().map(|kept| kept.is) {
            Some(Is::InUse) => 4,
            Some(Is::Copying) => 3,
            Some(Is::Gone) => 2,
            Some(Is::Ended) => 1,
            None => 0,
        };
        let first = first.filter(|_| !crate::encrypted_kv::bad("second_wins") || second.is_none());
        let kept = if rank(&second) > rank(&first) && !(crate::encrypted_kv::bad("first_wins") && first.is_some()) {
            second
        } else {
            first
        };
        all.insert(id, (kept, same));
    }
    Ok(all)
}

fn records(store: &CegStore) -> Result<BTreeMap<Id, Option<Kept>>, StoreError> {
    let all = both_copies(store)?.into_iter();
    Ok(all.map(|(id, (kept, _))| (id, kept)).collect())
}

/// Put both copies of a record.
fn put_record(batch: &mut Batch, id: &Id, kept: &Kept) -> Result<(), StoreError> {
    let kept = encode(kept)?;
    for at in records_of(id) {
        batch.put(STORES, at, kept.clone());
    }
    Ok(())
}

/// **Write both copies anew where they are not the same**, or the next damage would take the one that is left. If that fails the log says so, and the open goes on.
fn mend_copies(s: &Statements) {
    let mend = || -> Result<(), StoreError> {
        let _alone = s.lock();
        for (id, (kept, same)) in both_copies(s.store)? {
            if let (Some(kept), false) = (kept, same || crate::encrypted_kv::bad("not_mended")) {
                let mut batch = Batch::default();
                put_record(&mut batch, &id, &kept)?;
                batch.write(s.store)?;
            }
        }
        Ok(())
    };
    if let Err(e) = mend() {
        tracing::warn!(error = %e, "the second copy of a record of sealed pairs was not written anew");
    }
}

/// The stores here that have pairs and no record that can be read: nobody can say whose they are.
fn without_record(store: &CegStore) -> Result<Vec<Id>, StoreError> {
    let all = records(store)?;
    let (mut from, mut some) = (vec![], vec![]);
    while let Some(at) = store.facts(PAIRS, &from, 1)?.pop() {
        let Some(Ok(id)) = at.get(..32).map(Id::try_from) else {
            return Err(StoreError::Invalid("the key of a sealed pair"));
        };
        if !matches!(all.get(&id), Some(Some(_))) {
            some.push(id);
        }
        // behind every pair of this one
        from = key(&[&id, &[0xFF; 65]]);
    }
    Ok(some)
}

/// The name in `News::unfinished` for the stores that no record claims.
const WITHOUT_RECORD: &str = "sealed_pairs_without_record";

fn count_without_record(store: &CegStore, many: usize) {
    let why =
        "the records of these stores of room keys are lost, and nobody can say whose they are";
    store.absence().unfinished(
        WITHOUT_RECORD,
        many as u64,
        (many > 0).then(|| why.to_owned()),
    );
}

/// Which of the stores here is the host's, and what is known of it.
fn find(
    store: &CegStore,
    names: &Names,
    mark: Option<Id>,
) -> Result<(Option<Id>, Known), StoreError> {
    let all = records(store)?;
    let by = |is_it: &dyn Fn(&Names) -> bool| {
        let mut read = all
            .iter()
            .filter_map(|(id, kept)| Some((*id, kept.as_ref()?)));
        read.find(|(_, kept)| is_it(&kept.names))
    };
    // a host that says the same whole path as before means the same store
    let found = by(&|n| n.at == names.at).or_else(|| by(&|n| n.way == names.way));
    let found = match (found, mark) {
        (Some((id, kept)), _) => Some((id, Some(kept))),
        (None, Some(id)) => match all.get(&id) {
            Some(kept) => Some((id, kept.as_ref())),
            None => has_some(store, &id)?.then_some((id, None)),
        },
        (None, None) => None,
    };
    let Some((id, kept)) = found else {
        return Ok((None, Known::Not));
    };
    let known = match kept.cloned() {
        None => Known::Unread,
        Some(kept) => match kept.is {
            Is::Copying => Known::Copying(kept),
            Is::InUse => Known::InUse(kept),
            Is::Ended => Known::Ended(kept),
            // it has no path by which it could be found
            Is::Gone => Known::Not,
        },
    };
    Ok((Some(id), known))
}

/// **Why a path that no store here is known for may have had one all the same.** None: it is a new one. `but` is not looked at.
fn unsure(
    store: &CegStore,
    names: &Names,
    but: Option<&Id>,
) -> Result<Option<&'static str>, StoreError> {
    let all = records(store)?;
    for (id, kept) in &all {
        let why = match kept {
            _ if Some(id) == but => continue,
            None => "the record of a store here cannot be read, and it may be this one",
            Some(kept) if kept.is == Is::Ended => continue,
            Some(kept) if kept.is == Is::Gone && kept.was.is_empty() => {
                "the host has deleted a store here whose record was lost, and it may have been this one"
            }
            // [`gone`] tells of it
            Some(kept) if kept.is == Is::Gone => continue,
            Some(kept) if kept.was.contains(&names.at) => {
                "the store that this path had was opened by another path since"
            }
            Some(kept) if kept.names.folder != names.folder && kept.names.file == names.file => {
                "this store's folder has moved, and a store here whose file has the same name was not opened since"
            }
            Some(_) => continue,
        };
        return Ok(Some(why));
    }
    if !crate::encrypted_kv::bad("no_orphans") && without_record(store)?.iter().any(|id| Some(id) != but) {
        return Ok(Some("sealed pairs are here whose store has no record"));
    }
    let lost = !store.absence().sure();
    Ok(lost.then_some("records of this store were lost, and that of this path may be among them"))
}

/// The records that say of this path that its store was deleted by another one.
fn gone(store: &CegStore, names: &Names) -> Result<Vec<(Id, Kept)>, StoreError> {
    let all = records(store)?.into_iter();
    let all = all.filter_map(|(id, kept)| Some((id, kept?)));
    Ok(all
        .filter(|(_, kept)| kept.is == Is::Gone && kept.was.contains(&names.at))
        .collect())
}

/// What a host can do where a store cannot be had any more.
const BEGIN_ANEW: &str =
    "Where its keys are gone for good, Engine::delete_mls_state lets this path begin anew";

/// A pair as the value of its fact: the lengths of the first three, each in four bytes with the high one first, then all four.
fn written(pair: &Sealed) -> Result<Vec<u8>, StoreError> {
    let parts = [&pair.nonce, &pair.key_nonce, &pair.key_ct];
    let mut value = vec![];
    for part in parts {
        let len = u32::try_from(part.len()).map_err(|_| StoreError::Invalid("a pair too long"))?;
        value.extend(len.to_be_bytes());
    }
    parts.iter().for_each(|part| value.extend(&part[..]));
    value.extend(&pair.value_ct);
    Ok(value)
}

fn read(ns_blind: &[u8], key_blind: &[u8], value: &[u8]) -> Option<Sealed> {
    let (lens, mut rest) = value.split_at_checked(12)?;
    let mut part = |n: usize| {
        let len = u32::from_be_bytes(lens[n * 4..][..4].try_into().ok()?);
        let (part, behind) = rest.split_at_checked(len as usize)?;
        rest = behind;
        Some(part.to_vec())
    };
    let (nonce, key_nonce, key_ct) = (part(0)?, part(1)?, part(2)?);
    Some(Sealed {
        ns_blind: ns_blind.to_vec(),
        key_blind: key_blind.to_vec(),
        nonce,
        value_ct: rest.to_vec(),
        key_nonce,
        key_ct,
    })
}

/// The pair with this key. One that is there and cannot be read never will be, which is what a host has to hear: not "try again".
fn pair_at(store: &CegStore, at: &[u8]) -> Done<Option<Sealed>> {
    let damaged = || KVError::AuthFailure("the pair's record is damaged".into()).into();
    match store.fact(PAIRS, at) {
        Ok(None) => Ok(None),
        Ok(Some(value)) => {
            let pair = at
                .get(32..96)
                .and_then(|blinds| read(&blinds[..32], &blinds[32..], &value));
            pair.map(Some).ok_or_else(damaged)
        }
        Err(StoreError::Damaged { .. }) => Err(damaged()),
        Err(e) => Err(e.into()),
    }
}

/// The pairs of one path, in this engine's store. **It keeps that store open.**
pub(crate) struct SealedPairs {
    backend: CegBackend,
    id: Id,
    /// The file that its pairs came from, as long as they may be in it still.
    left: Left,
}

type Left = Arc<Mutex<Option<Behind>>>;

struct Behind {
    path: PathBuf,
    /// When it was tried the last time.
    tried: Instant,
    /// The log has it.
    said: bool,
}

/// So long after a try that failed a change of a pair does not try again.
const PAUSE: Duration = Duration::from_secs(60);

#[cfg(feature = "ceg-under-test")]
static NO_PAUSE: Mutex<BTreeSet<PathBuf>> = Mutex::new(BTreeSet::new());

/// **Tests only**: from now on each change of a pair of this path tries to empty what is left of its file, as behind the pause.
#[cfg(feature = "ceg-under-test")]
pub fn without_a_pause(path: &Path) {
    NO_PAUSE.lock().insert(path.to_owned());
}

fn is_time(behind: &Behind) -> bool {
    #[cfg(feature = "ceg-under-test")]
    if NO_PAUSE.lock().contains(&behind.path) {
        return true;
    }
    behind.tried.elapsed() >= PAUSE
}

/// A handle goes on after the host has deleted the store: here every call is an error then.
fn is_not_deleted(store: &CegStore, id: &Id) -> Done<()> {
    for at in records_of(id) {
        if is_there(store, STORES, &at)? {
            return Ok(());
        }
    }
    Err(says(
        "sealed_store_deleted",
        "this store was deleted while it was open",
    )
    .into())
}

/// **Before a pair is deleted or written over: empty the file that it came from**, for what goes here would stay there. Where that cannot be done the
/// change is made all the same, and the log says so, once for each handle. **No change waits for it**: not for who has the file, and not for an open. The open has tried it, and
/// it is tried again after a [`PAUSE`].
fn empty_first(s: &Statements, id: &Id, left: &Left, at: &[u8]) -> Done<()> {
    let mut left = left.lock();
    let Some(behind) = &mut *left else {
        return Ok(());
    };
    if !is_there(s.store, PAIRS, at)? {
        return Ok(());
    }
    if !behind.said {
        tracing::warn!("a sealed pair is deleted or written over, and the file that it was moved from may have it still");
        behind.said = true;
    }
    if !crate::encrypted_kv::bad("no_pause") && !is_time(behind) {
        return Ok(());
    }
    let Some(_one) = (if crate::encrypted_kv::bad("waits_for_opens") { Some(ONE.lock()) } else { ONE.try_lock() }) else {
        return Ok(());
    };
    let stays = match if crate::encrypted_kv::bad("waits") { KeyFile::take(&behind.path) } else { KeyFile::take_at_once(&behind.path) } {
        Err(e) => Err(Stays::ForNow(e.to_string())),
        Ok(None) => Ok(()),
        Ok(Some(file)) => empty_later(s, id, &file),
    };
    behind.tried = monotonic_now();
    match stays {
        Ok(()) => *left = None,
        Err(Stays::ForNow(why)) => {
            tracing::warn!(%why, "the file that sealed pairs were moved from still has them");
        }
        Err(Stays::ForGood(why)) => {
            tracing::warn!(%why, "the file that sealed pairs were moved from keeps them");
            *left = None;
        }
    }
    Ok(())
}

// Not `async fn`s: those in this folder are the backend's, and each has to be in a list of `lost.rs`.
impl SealedPairs {
    pub(crate) fn get(
        &self,
        ns_blind: &[u8],
        key_blind: &[u8],
    ) -> impl Future<Output = Result<Option<Sealed>, KVError>> + Send + '_ {
        let at = key(&[&self.id, ns_blind, key_blind]);
        let absence = self.backend.absence();
        let id = self.id;
        self.backend.store("sealed_pair", move |store| {
            let pair = pair_at(store, &at)?;
            if pair.is_none() {
                is_not_deleted(store, &id)?;
                absence.may_lack("sealed_pair");
            }
            Ok(pair)
        })
    }

    pub(crate) fn put(
        &self,
        pair: Sealed,
    ) -> impl Future<Output = Result<(), KVError>> + Send + '_ {
        let at = key(&[&self.id, &pair.ns_blind, &pair.key_blind]);
        let (id, left) = (self.id, Arc::clone(&self.left));
        self.backend.statements("put_sealed_pair", move |s| {
            empty_first(&s, &id, &left, &at)?;
            let mut batch = Batch::default();
            batch.put(PAIRS, at, written(&pair)?);
            let _alone = s.lock();
            is_not_deleted(s.store, &id)?;
            Ok(batch.write(s.store)?)
        })
    }

    pub(crate) fn delete(
        &self,
        ns_blind: &[u8],
        key_blind: &[u8],
    ) -> impl Future<Output = Result<(), KVError>> + Send + '_ {
        let at = key(&[&self.id, ns_blind, key_blind]);
        let (id, left) = (self.id, Arc::clone(&self.left));
        self.backend.statements("delete_sealed_pair", move |s| {
            empty_first(&s, &id, &left, &at)?;
            let _alone = s.lock();
            is_not_deleted(s.store, &id)?;
            if !is_there(s.store, PAIRS, &at)? {
                return Ok(());
            }
            let mut batch = Batch::default();
            batch.delete(PAIRS, at);
            Ok(batch.write(s.store)?)
        })
    }

    /// Every pair of a namespace, in the order of the blinds, as SQLite gives them. **It takes the writers' lock**, as no other read: a host reads a room's state with it,
    /// and that has to be of one moment.
    pub(crate) fn all(
        &self,
        ns_blind: &[u8],
    ) -> impl Future<Output = Result<Vec<Sealed>, KVError>> + Send + '_ {
        let of = key(&[&self.id, ns_blind]);
        let (id, absence) = (self.id, self.backend.absence());
        self.backend.statements("sealed_pairs", move |s| {
            let _alone = s.lock();
            is_not_deleted(s.store, &id)?;
            let mut pairs = vec![];
            for at in under(s.store, PAIRS, &of)? {
                pairs.extend(pair_at(s.store, &at)?);
            }
            absence.may_lack("sealed_pairs");
            Ok(pairs)
        })
    }
}

/// How the hardware's key is asked for.
pub(crate) type Hardware = Box<dyn FnOnce(bool) -> HardwareRootResult + Send>;

impl CegBackend {
    /// **Open the host's store at `path`**, under the first of these content masters that opens it: the one in use, then the older ones that are there. Where no master
    /// opens it, nothing is changed.
    pub(crate) fn open_sealed_pairs(
        &self,
        path: PathBuf,
        row: ContentMasterRow,
        hardware: Hardware,
        older: Result<Vec<ContentMasterRow>, BlobError>,
    ) -> impl Future<Output = Result<(XChaChaKvStore, MlsStateCustody), KVError>> + Send + '_ {
        let folder = self.open.path.clone();
        let backend = Self {
            open: Arc::clone(&self.open),
            settings: settings::Settings::default(),
        };
        self.statements("open_sealed_pairs", move |s| {
            let _one = ONE.lock();
            mend_copies(&s);
            if !crate::encrypted_kv::bad("not_counted_at_open") { count_without_record(s.store, without_record(s.store)?.len()); }
            let (id, keys, custody, is_left) = open(&s, &folder, &path, row, hardware, older)?;
            let left = is_left.then(|| Behind {
                path,
                tried: monotonic_now(),
                said: false,
            });
            let left = Arc::new(Mutex::new(left));
            let pairs = SealedPairs { backend, id, left };
            Ok((XChaChaKvStore::in_the_store(pairs, keys), custody))
        })
    }

    /// **The host ends the store that an open of `path` would give**: the file there goes, with what SQLite has beside it, then every pair and the record, in one commit, and a link
    /// last. No key is needed.
    ///
    /// The file goes first: one that stayed would be taken over by the next open. Cut off anywhere, the same call goes on: until the commit the store is there as before, and behind
    /// it a link is the only thing that is left, whose path has a record then.
    pub(crate) fn delete_sealed_pairs(
        &self,
        path: PathBuf,
    ) -> impl Future<Output = Result<MlsStateDeleted, KVError>> + Send + '_ {
        let folder = self.open.path.clone();
        self.statements("delete_sealed_pairs", move |s| {
            let _one = (!crate::encrypted_kv::bad("no_one_in_delete")).then(|| ONE.lock());
            let names = names(&folder, &path);
            let file = ItsFile::look(&path)?;
            let store = s.store;
            let (found, known) = find(store, &names, file.mark)?;
            let is_store = matches!(known, Known::Copying(_) | Known::InUse(_) | Known::Unread);
            step("what is deleted is found");
            // where the host has said already that nothing is here, a link can be what is left
            let is_known = is_store || (file.is_behind_a_link() && found.is_some());
            let had_file = if crate::encrypted_kv::bad("keep_file") { false } else { file.delete(is_known)? };
            if crate::encrypted_kv::bad("link_first") { file.delete_link()?; }
            step("its file is deleted");

            let _alone = (!crate::encrypted_kv::bad("no_lock_in_delete")).then(|| s.lock());
            let mut batch = Batch::default();
            let nobodys = without_record(store)?;
            let nobodys = nobodys.into_iter().filter(|id| Some(id) != found.as_ref());
            let nobodys: Vec<Id> = nobodys.collect();
            // one that nobody else claims can only be this one, where none is known
            let taken = match &nobodys[..] {
                _ if crate::encrypted_kv::bad("none_taken") => None,
                [one, ..] if crate::encrypted_kv::bad("any_taken") && !is_store => Some(*one),
                [one] if !is_store || crate::encrypted_kv::bad("taken_all_the_same") => Some(*one),
                _ => None,
            };
            for id in found.iter().chain(&taken) {
                for at in under(store, PAIRS, id)? {
                    if crate::encrypted_kv::bad("keep_pairs") { continue; }
                    batch.delete(PAIRS, at);
                }
                for at in records_of(id) {
                    if is_there(store, STORES, &at)? {
                        batch.delete(STORES, at);
                    }
                }
            }
            let ends = |is: Is, names: Names, was: Vec<String>| Kept {
                is,
                names,
                was,
                moved: None,
                gone: Some(crate::host::clock::now().to_rfc3339()),
                verifier: None,
            };
            // what an earlier deletion left of this path: the host has said it of this one too now
            let told = gone(store, &names)?;
            for (id, mut kept) in told.iter().cloned() {
                if !crate::encrypted_kv::bad("gone_stays") { kept.was.retain(|at| *at != names.at); }
                if kept.was.is_empty() {
                    for at in records_of(&id) {
                        batch.delete(STORES, at);
                    }
                } else {
                    put_record(&mut batch, &id, &kept)?;
                }
            }
            // the other paths that this store had: an open there is not to begin empty in silence
            if let Known::Copying(kept) | Known::InUse(kept) = &known {
                let mut had = if crate::encrypted_kv::bad("only_the_last") { vec![] } else { kept.was.clone() };
                had.push(kept.names.at.clone());
                had.retain(|at| *at != names.at);
                if !had.is_empty() && !crate::encrypted_kv::bad("no_gone_record") {
                    let gone = ends(Is::Gone, Names::default(), had);
                    put_record(&mut batch, &random()?, &gone)?;
                }
            }
            // it may have been another path's
            if taken.is_some() && !crate::encrypted_kv::bad("in_silence") {
                let gone = ends(Is::Gone, Names::default(), vec![]);
                put_record(&mut batch, &random()?, &gone)?;
            }
            // where the next open could not tell, the host has told it now
            let but = found.or(taken);
            if taken.is_some()
                || (file.is_behind_a_link() && !crate::encrypted_kv::bad("link_unsaid"))
                || (!crate::encrypted_kv::bad("no_ended") && unsure(store, &names, but.as_ref())?.is_some())
            {
                put_record(&mut batch, &random()?, &ends(Is::Ended, names, vec![]))?;
            }
            batch.write(store)?;
            step("its pairs are deleted");
            let had_link = file.delete_link()?;

            let left = nobodys.len() - usize::from(taken.is_some());
            if !crate::encrypted_kv::bad("not_counted_at_deletion") { count_without_record(store, left); }
            if left > 0 {
                tracing::warn!(
                    left,
                    "stores of sealed pairs stay whose records are lost: nobody can say whose they are"
                );
            }
            Ok(MlsStateDeleted {
                was_there: had_file || had_link || is_store || taken.is_some() || !told.is_empty(),
                without_record: left,
            })
        })
    }
}

fn random() -> Result<Id, StoreError> {
    let mut id = [0; 32];
    getrandom::getrandom(&mut id)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    Ok(id)
}

fn names(folder: &Path, path: &Path) -> Names {
    let file = file_at(path);
    let file = std::path::absolute(&file).unwrap_or(file);
    // The folder's own name by the system. The file itself is not asked for, for it can go
    let known = file.ancestors().skip(1).find_map(|a| {
        let rest = file.strip_prefix(a).ok()?;
        Some(a.canonicalize().ok()?.join(rest))
    });
    let file = known.unwrap_or(file);
    let parts = |p: &Path| -> Vec<Vec<u8>> {
        let parts = p.components();
        parts
            .map(|c| c.as_os_str().as_encoded_bytes().to_vec())
            .collect()
    };
    let hash = |kind: &str, parts: &[Vec<u8>]| {
        let mut all = vec![kind.as_bytes()];
        all.extend(parts.iter().map(Vec::as_slice));
        hex::encode(named(&all))
    };
    let (from, to) = (parts(folder), parts(&file));
    let same = from.iter().zip(&to).take_while(|(a, b)| a == b).count();
    let way = match same {
        0 => to.clone(),
        _ => {
            let up = vec![b"..".to_vec(); from.len() - same];
            [&up[..], &to[same..]].concat()
        }
    };
    Names {
        at: hash("path", &to),
        way: hash("way", &way),
        file: hash("file", to.last().map_or(&[], std::slice::from_ref)),
        folder: hash("folder", &from),
    }
}

fn says(name: &str, why: impl std::fmt::Display) -> KVError {
    KVError::Backend(format!("{name}: {why}"))
}

/// What a host hears when the file cannot be taken over. Before the mark nothing in it was changed.
fn of_the_file(why: Refused) -> KVError {
    match why {
        Refused::InUse => says(
            "sealed_file_in_use",
            "somebody else has this file open. It was not touched",
        ),
        Refused::FileDamaged(why) => says("sealed_file_damaged", why),
        Refused::Full => says(
            "sealed_move_full",
            "the disk is full. The next call goes on",
        ),
        Refused::Differs(what, about) => says("sealed_move_differs", format!("{what} {about}")),
        why => says("sealed_file_unread", why),
    }
}

/// What an open gives: the store's name, its keys, and whether the file that it came from may have its pairs still.
type Opened = (Id, Keys, MlsStateCustody, bool);

fn open(
    s: &Statements,
    folder: &Path,
    path: &Path,
    row: ContentMasterRow,
    hardware: Hardware,
    older: Result<Vec<ContentMasterRow>, BlobError>,
) -> Done<Opened> {
    let store = s.store;
    let names = names(folder, path);
    let file = KeyFile::take(path).and_then(|file| {
        let Some(file) = file else { return Ok(None) };
        Ok(Some((file.stage()?, file.has_pairs()?, file)))
    });
    let mark = match &file {
        Ok(Some((stage, ..))) => stage.mark(),
        _ => None,
    };
    let (id, known) = find(store, &names, mark.map(|m| m.store))?;
    let is_here = matches!(known, Known::InUse(_) | Known::Unread);
    // what is in use here does not wait for what is left of its file
    let mut is_left = false;
    let file = match file {
        Err(e) if is_here => {
            tracing::warn!(error = %e, "what is left of a file of sealed pairs could not be looked at");
            is_left = true;
            None
        }
        file => file.map_err(of_the_file)?,
    };
    if let (Known::Not, [(_, kept), ..]) = (&known, &gone(store, &names)?[..]) {
        let when = kept.gone.as_deref().unwrap_or("a time that is not known");
        let why = format!("the store of this path was deleted, at {when}, by another path of the same folder. Engine::delete_mls_state lets this path begin anew");
        return Err(says("sealed_store_deleted_elsewhere", why).into());
    }
    match (&file, &known) {
        (None | Some((Stage::InUse, false, _)), Known::Copying(_))
            if file.is_none() || id.is_some_and(|id| has_some(store, &id).unwrap_or(true)) =>
        {
            let why = format!("this file was being moved, and is not there any more. What was copied of it is not all. {BEGIN_ANEW}");
            return Err(says("sealed_file_gone", why).into());
        }
        (None | Some((Stage::InUse, false, _)), Known::Not) => {
            if let Some(why) = unsure(store, &names, None)? {
                store.absence().left_out("sealed_store");
                tracing::warn!(%why, "a path for sealed pairs is not opened: nobody can tell whether it had a store");
                return Err(says("sealed_store_unsure", format!("{why}. {BEGIN_ANEW}")).into());
            }
            let others = records(store)?.len();
            if others > 0 {
                tracing::warn!(
                    others,
                    "a new store of sealed pairs begins at a path that none was known for, and others are here"
                );
            }
        }
        (Some((Stage::InUse, true, _)), Known::InUse(_) | Known::Unread) => {
            let why = "this file was moved, and another one is in its place now: was an old one put back? Neither was touched";
            return Err(says("sealed_file_put_back", why).into());
        }
        (
            Some((Stage::Emptying(_) | Stage::Emptied(_), ..)),
            Known::Not | Known::Copying(_) | Known::Ended(_),
        ) => {
            let why = format!("this file's keys were moved into a store, and this one does not have them: is it another store, or an old copy of it? {BEGIN_ANEW}");
            return Err(says("sealed_store_gone", why).into());
        }
        _ => {}
    }

    // the key first: a file that it does not open is not touched
    let verifier = match (&file, &id) {
        (_, Some(id)) if is_here => Some(verifier_here(store, id, &known)?),
        (Some((_, has_pairs, file)), _) => {
            // before anything that it says is believed
            file.is_whole().map_err(of_the_file)?;
            let verifier = file.verifier().map_err(of_the_file)?;
            if verifier.is_none() && *has_pairs {
                let why = "it has pairs, and not the one that tells the right key from a wrong one";
                return Err(of_the_file(Refused::FileDamaged(why.into())).into());
            }
            verifier
        }
        _ => None,
    };
    if let (Some((stage, _, file)), true) = (&file, is_here) {
        let is_its = is_of_this(file, *stage, &known, verifier.as_ref()).map_err(of_the_file)?;
        match stage {
            _ if is_its || crate::encrypted_kv::bad("not_of_this") => {}
            // nothing is in it, and it stays as it is
            Stage::InUse => {}
            Stage::Emptied(_) => {
                tracing::warn!(
                    "an emptied file of sealed pairs is of another move than the store here"
                )
            }
            _ => {
                let why = "this file was moved by another store, or at another time, and the pairs here are not its. Neither was touched";
                return Err(says("sealed_file_put_back", why).into());
            }
        }
    }
    let under = |row: &ContentMasterRow, hardware: Hardware| {
        let key = row.master_key_b64.as_ref().map(|b64| b64.as_str());
        with_key_of_row(&row.key_kind, key, &row.descriptor, hardware, |key| {
            let keys = Keys::derive(&key)?;
            if let Some(verifier) = &verifier {
                keys.check(verifier)?;
            }
            Ok(keys)
        })
    };
    let (keys, custody) = match under(&row, hardware) {
        Ok(opened) => opened,
        Err(why) => {
            // keyed from a master that a new one has taken the place of, and that is there: it stays its key
            let older = older.map_err(|e| KVError::Backend(e.to_string()))?;
            let mut older = older.iter().map(|row| {
                let hardware = crate::encrypted_kv::hardware_mls_state_key;
                under(row, Box::new(hardware))
            });
            older.find_map(Result::ok).ok_or(why)?
        }
    };

    let id = match id {
        Some(id) => id,
        None => random()?,
    };
    let before = match &known {
        Known::Copying(kept) | Known::InUse(kept) => Some(kept),
        _ => None,
    };
    let mut was = before.map_or(vec![], |kept| kept.was.clone());
    if let Some(before) = before.filter(|kept| kept.names.at != names.at) {
        was.push(before.names.at.clone());
        was.drain(..was.len().saturating_sub(EARLIER));
    }
    // a file that has a mark keeps its number, and so has the one that is marked now
    let moved = match (&file, before) {
        (_, Some(kept)) if is_here => kept.moved.clone(),
        (None, _) => None,
        (Some(_), _) => Some(hex::encode(match mark {
            Some(mark) => mark.number,
            None => random()?,
        })),
    };
    let here = Here {
        s,
        id,
        keys: &keys,
        kept: Kept {
            is: Is::Copying,
            names,
            was,
            moved,
            gone: None,
            verifier: None,
        },
        verifier,
    };
    match (&file, &known) {
        (Some((stage, _, file)), Known::Not | Known::Copying(_) | Known::Ended(_)) => {
            take_over(&here, file, *stage)?;
            is_left = is_told(empty_it(s, file));
        }
        (None, Known::Not | Known::Copying(_) | Known::Ended(_)) => here.in_use()?,
        (file, known) => {
            if !matches!(known, Known::InUse(kept) if kept.names == here.kept.names) {
                // it is for a later open, and this one goes on without it
                if let Err(e) = here.in_use() {
                    tracing::warn!(error = %e, "where a store of sealed pairs is was not noted");
                }
            }
            if let Some((Stage::Marked(_) | Stage::Emptying(_), _, file)) = file {
                is_left = is_told(empty_later(s, &id, file));
            }
        }
    }
    Ok((id, keys, custody, is_left))
}

/// Is this the file that the pairs here came from? **Its mark says so, by the random number of the move**, and a file without a mark is none. Another key in it can only say no.
fn is_of_this(
    file: &KeyFile,
    stage: Stage,
    known: &Known,
    here: Option<&Sealed>,
) -> Result<bool, Refused> {
    let Some(mark) = stage.mark() else {
        return Ok(crate::encrypted_kv::bad("no_mark_is_ours"));
    };
    let same_number = match known {
        Known::InUse(kept) => kept.moved.as_deref() == Some(&*hex::encode(mark.number)),
        // found by the store's name in the mark, which is random too
        _ => true,
    };
    let same_key = match file.verifier()? {
        Some(there) => Some(&there) == here,
        // it goes with the first ones
        None => !matches!(stage, Stage::Marked(_)) || !file.has_pairs()?,
    };
    Ok((same_number || crate::encrypted_kv::bad("no_number")) && (same_key || crate::encrypted_kv::bad("no_key")))
}

/// The pair by which a key is known, of a store that is in use here. Without it no key can be told from another, and to seal a new one would be to begin anew.
fn verifier_here(store: &CegStore, id: &Id, known: &Known) -> Done<Sealed> {
    let [ns, of] = Keys::VERIFIER_AT;
    let why = match pair_at(store, &key(&[id, &ns, &of])) {
        Ok(Some(pair)) => return Ok(pair),
        Ok(None) => "it is not there",
        Err(Failed::Own(e)) if matches!(*e, KVError::AuthFailure(_)) => "it is damaged",
        Err(e) => return Err(e),
    };
    let again = match known {
        Known::InUse(Kept { verifier, .. }) => verifier.as_deref().unwrap_or_default(),
        _ => "",
    };
    let again = hex::decode(again).unwrap_or_default();
    read(&ns, &of, &again).ok_or_else(|| {
        let why =
            format!("the record that tells the right key: {why}, nor is its copy. {BEGIN_ANEW}");
        says("sealed_store_damaged", why).into()
    })
}

/// A host's store here, whose key is known.
struct Here<'a> {
    s: &'a Statements<'a>,
    id: Id,
    keys: &'a Keys,
    /// What is to be known of it: [`Self::says`] has the rest.
    kept: Kept,
    verifier: Option<Sealed>,
}

impl Here<'_> {
    fn key_of(&self, pair: &Sealed) -> Result<Vec<u8>, Refused> {
        if (pair.ns_blind.len(), pair.key_blind.len()) != (32, 32) {
            return Err(Refused::FileDamaged(
                "a pair's key has another length".into(),
            ));
        }
        Ok(key(&[&self.id, &pair.ns_blind, &pair.key_blind]))
    }

    fn write(&self, batch: Batch) -> Result<(), StoreError> {
        let _alone = self.s.lock();
        batch.write(self.s.store)
    }

    /// The two copies of its record.
    fn says(&self, batch: &mut Batch, is: Is, verifier: Option<&Sealed>) -> Result<(), StoreError> {
        let kept = Kept {
            is,
            verifier: verifier.map(written).transpose()?.map(hex::encode),
            ..self.kept.clone()
        };
        let kept = encode(&kept)?;
        for at in records_of(&self.id) {
            batch.put(STORES, at, kept.clone());
        }
        Ok(())
    }

    /// **From now on the pairs here are the truth.** One commit, with the pair that tells the key where there is none.
    fn in_use(&self) -> Result<(), KVError> {
        let fresh = match &self.verifier {
            Some(_) => None,
            None => Some(self.keys.verifier()?),
        };
        let pair = self.verifier.as_ref().or(fresh.as_ref());
        let batch = || {
            let mut batch = Batch::default();
            self.says(&mut batch, Is::InUse, pair)?;
            if let Some(pair) = pair {
                let at = key(&[&self.id, &pair.ns_blind, &pair.key_blind]);
                batch.put(PAIRS, at, written(pair)?);
            }
            // one way leads to one store: another that had it from an earlier place of this store's folder is found by its whole path
            for (id, other) in records(self.s.store)? {
                if let Some(mut other) =
                    other.filter(|o| id != self.id && o.names.way == self.kept.names.way)
                {
                    other.names.way.clear();
                    let other = encode(&other)?;
                    for at in records_of(&id) {
                        batch.put(STORES, at, other.clone());
                    }
                }
            }
            self.write(batch)
        };
        batch().map_err(|e: StoreError| says("sealed_store_not_begun", e))
    }
}

/// **Take the file's pairs over**, up to the word that they are in use here. Each step can be the last one before the process ends.
fn take_over(here: &Here, file: &KeyFile, stage: Stage) -> Done<()> {
    copy(here, file).map_err(of_the_file)?;
    step("before the mark");
    if stage == Stage::InUse {
        let number = here.kept.moved.as_deref().unwrap_or_default();
        let number = hex::decode(number).ok().and_then(|n| n.try_into().ok());
        let number = number.ok_or(StoreError::Invalid("the number of a move"))?;
        let store = here.id;
        file.mark(Mark { store, number }).map_err(of_the_file)?;
    }
    step("after the mark");
    here.in_use()?;
    step("it is told");
    Ok(())
}

/// Make what is here the same as what the file has, and compare all of it. A copy from a call before can be of another state of the file, which was found whole.
fn copy(here: &Here, file: &KeyFile) -> Result<(), Refused> {
    let store = here.s.store;
    let mut batch = Batch::default();
    here.says(&mut batch, Is::Copying, None)?;
    let (mut many, mut bytes, mut all) = (0, 0, HashSet::new());
    file.each(&mut |pair| {
        let (at, value) = (here.key_of(&pair)?, written(&pair)?);
        let same = matches!(store.fact(PAIRS, &at), Ok(Some(there)) if there == value);
        all.insert(at.clone());
        if !same {
            many += 1;
            bytes += value.len();
            batch.put(PAIRS, at, value);
        }
        if many >= MANY || bytes >= BYTES {
            (many, bytes) = (0, 0);
            here.write(std::mem::take(&mut batch))?;
            step("some are copied");
        }
        Ok(())
    })?;
    for at in under(store, PAIRS, &here.id)? {
        if !all.contains(&at) {
            batch.delete(PAIRS, at);
        }
    }
    here.write(batch)?;
    step("all are copied");

    let mut n = 0;
    file.each(&mut |pair| {
        let at = here.key_of(&pair)?;
        if store.fact(PAIRS, &at)? != Some(written(&pair)?) {
            return Err(Refused::Differs("a sealed pair", hex::encode(&at[32..])));
        }
        n += 1;
        Ok(())
    })?;
    if (under(store, PAIRS, &here.id)?.len(), all.len()) != (n, n) {
        return Err(Refused::Differs("the count of", "sealed pairs".into()));
    }
    Ok(())
}

/// Whether nothing of this store is lost here, as far as anybody can know.
fn all_read(store: &CegStore, id: &Id) -> Result<bool, StoreError> {
    for at in under(store, PAIRS, id)? {
        match store.fact(PAIRS, &at) {
            Ok(Some(_)) => {}
            Ok(None) | Err(StoreError::Damaged { .. }) => return Ok(false),
            Err(e) => return Err(e),
        }
    }
    Ok(store.absence().sure())
}

/// Why a file that was moved still has its pairs.
enum Stays {
    /// The next try can be another one.
    ForNow(String),
    ForGood(String),
}

/// Empty the file whose pairs were compared just now.
fn empty_it(s: &Statements, file: &KeyFile) -> Result<(), Stays> {
    // a power cut could take what is here, and then the file is all there is
    if s.store.durability() != Durability::Synced {
        let why = "the store's volume does not keep syncs, so the file keeps the pairs too";
        return Err(Stays::ForGood(why.into()));
    }
    file.empty().map_err(|e| Stays::ForNow(e.to_string()))
}

/// Whether the file has its pairs still, which the log is told. The store opens all the same, and the next open tries again.
fn is_told(done: Result<(), Stays>) -> bool {
    let Err(Stays::ForNow(why) | Stays::ForGood(why)) = &done else {
        return false;
    };
    tracing::error!(%why, "a file of sealed pairs was moved and is not emptied. They are sealed");
    true
}

/// Empty the file of a move that was made before: if it is of this store, and if nothing of it was lost here since.
fn empty_later(s: &Statements, id: &Id, file: &KeyFile) -> Result<(), Stays> {
    let for_now = |e: &dyn std::fmt::Display| Stays::ForNow(e.to_string());
    let stage = file.stage().map_err(|e| for_now(&e))?;
    match stage {
        Stage::Emptied(_) => return Ok(()),
        Stage::InUse if crate::encrypted_kv::bad("no_mark_is_ours") => {}
        Stage::InUse => {
            let why = "another file is in its place, which was never moved";
            return Err(Stays::ForGood(why.into()));
        }
        Stage::Marked(_) | Stage::Emptying(_) => {}
    }
    let kept = records(s.store).map_err(|e| for_now(&e))?.remove(id);
    let known = kept.flatten().map_or(Known::Unread, Known::InUse);
    let here = verifier_here(s.store, id, &known).ok();
    if !is_of_this(file, stage, &known, here.as_ref()).map_err(|e| for_now(&e))? {
        return Err(Stays::ForGood(
            "it is of another move than the pairs here".into(),
        ));
    }
    if !all_read(s.store, id).map_err(|e| for_now(&e))? {
        let why = "sealed pairs are lost or damaged in the store, and the file may have them";
        return Err(Stays::ForGood(why.into()));
    }
    if matches!(stage, Stage::Marked(_)) {
        file.is_whole().map_err(|e| Stays::ForGood(e.to_string()))?;
    }
    empty_it(s, file)
}
