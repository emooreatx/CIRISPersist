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
//! Only the host ends a store ([`CegBackend::delete_sealed_pairs`]), and only one that is proven to be its path's: by its record, or by the mark of the file there. No open and no
//! error does it. Where the store was made by another path than the one that it is deleted by, a record with the earlier paths stays ([`Is::Gone`]), and an open of one of them is
//! `sealed_store_deleted_elsewhere`. The stores whose records are lost have a door of their own ([`CegBackend::delete_unnamed_sealed_pairs`]).
//!
//! **A deletion is written down before the first byte of a file goes** ([`Is::Deleting`]), and its last commit takes that record away with the pairs. Where it was cut off, each open of
//! the store, of a path, and each deletion goes on with it first ([`go_on`]). **It knows the file then, and never guesses it** ([`Deletes::its_file`]): by the hash of all its bytes, or by
//! a random number that is in the record and that the wiping writes into the file first.
//!
//! **A store that came with a copy of the main store is an older state**, and is not opened: its keys may have been used since. Which ones did is written down by the first start on the copy
//! ([`Is::Came`]), and the host's word about the copy deletes them ([`copy_is_judged`]).
//!
//! **A store that a handle has open is never without a record for long** ([`LIVE`]): where it is lost, the next open or deletion writes it anew.
//!
//! **Where a file is** stands here in two records only, for hashes cannot be followed: in that of a deletion, as long as it lasts, and in that of a store that came from a file,
//! sealed under the number of its move ([`placed`]). That number is in the file's mark, and here is its hash.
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
    delete_link, is_the_one, seal, unseal, with_key_of_row, HardwareRootResult, ItsFile, KVError,
    Keys, MlsStateCustody, MlsStateDeleted, Sealed, UnnamedMlsStatesDeleted, XChaChaKvStore, WAIT,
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
    /// A store was deleted, and nobody has said it of the paths in `was`: they had it before.
    Gone,
    /// The host has ordered a deletion, and it is not at its end.
    Deleting,
    /// The host has judged the loss of records, up to the count in `judged`.
    Judged,
    /// The main store was put back from a copy, and `came` has which stores were in it.
    Came,
}

/// What is known here of a host's store. The paths are hashes, and of the last open.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Kept {
    is: Is,
    #[serde(flatten)]
    names: Names,
    /// The whole paths that it had before, the last ones.
    was: Vec<String>,
    /// The hash of the number of the move that it came by ([`number_of`]). None: it began here.
    moved: Option<String>,
    /// Where that file is, sealed ([`placed`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    place: Option<String>,
    /// When it was deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gone: Option<String>,
    /// The pair that tells the right key, once more.
    verifier: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deletes: Option<Deletes>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    judged: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    came: Option<Came>,
}

/// What came with a copy of the main store. Written once, before any store here is opened.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Came {
    /// Which copy, by the two times that the main store keeps of it.
    copy: (i64, i64),
    /// The stores that were in use in it, or have no record that can be read.
    stores: Vec<String>,
    /// Of those that were being copied from a file the hash of the move's number.
    begun: Vec<String>,
    /// The host has judged the copy, and so many of them were deleted.
    gone: Option<u64>,
}

impl Kept {
    /// A record that is no store's.
    fn that(is: Is) -> Self {
        Self {
            is,
            names: Names::default(),
            was: vec![],
            moved: None,
            place: None,
            gone: None,
            verifier: None,
            deletes: None,
            judged: None,
            came: None,
        }
    }
}

/// What the host has ordered to be deleted.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Deletes {
    /// The store.
    store: Option<String>,
    /// By what the path is found, behind a link.
    path: Names,
    /// Where its file is. None: its name is no text, so only a call with its path goes on.
    place: Option<Place>,
    /// The link that led there.
    link: Option<(Names, Option<Place>)>,
    /// What the file had ([`ItsFile::hash`]). None: there was none.
    hash: Option<String>,
    /// The random number that is in the file as soon as a byte of it may be gone ([`ItsFile::wipe`]).
    sign: String,
    /// The file is gone.
    wiped: bool,
    /// **Only of a store that came with a copy**: nobody knows where its file is, for its path is a hash here. The hash of its move's number, by which an open of the path knows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    moved: Option<String>,
}

/// Where a file is, in clear.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Place {
    at: String,
    /// The way from this store's folder.
    way: String,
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
            Some(Is::Gone | Is::Deleting | Is::Came) => 2,
            Some(Is::Ended | Is::Judged) => 1,
            None => 0,
        };
        let kept = if rank(&second) > rank(&first) {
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

/// The stores that a handle has open, by this store's folder and their name: how many handles, and the record as the last open left it.
static LIVE: Mutex<BTreeMap<(PathBuf, Id), (usize, Kept)>> = Mutex::new(BTreeMap::new());

/// One handle in [`LIVE`].
struct Live((PathBuf, Id));

impl Live {
    fn new(folder: PathBuf, id: Id, kept: Kept) -> Self {
        let of = (folder, id);
        let mut live = LIVE.lock();
        let many = live.get(&of).map_or(0, |(many, _)| *many);
        live.insert(of.clone(), (many + 1, kept));
        Self(of)
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        let mut live = LIVE.lock();
        if let Some((many, _)) = live.get_mut(&self.0) {
            *many -= 1;
            if *many == 0 {
                live.remove(&self.0);
            }
        }
    }
}

/// The record of a store that a handle has open.
fn live(store: &CegStore, folder: &Path, id: &Id) -> Result<Option<Kept>, StoreError> {
    let kept = LIVE.lock().get(&(folder.to_owned(), *id)).cloned();
    let Some((_, mut kept)) = kept else {
        return Ok(None);
    };
    // another store came to its way since ([`Here::in_use`])
    let all = records(store)?;
    let mut others = all.iter().filter(|(other, _)| *other != id);
    if others.any(|(_, other)| {
        other
            .as_ref()
            .is_some_and(|other| other.names.way == kept.names.way)
    }) {
        kept.names.way.clear();
    }
    Ok(Some(kept))
}

/// **Write both copies anew where they are not the same**, or the next damage would take the one that is left; and where both are lost, if a handle has the store open. If that fails
/// the log says so, and the call goes on.
fn mend_records(s: &Statements, folder: &Path) {
    let mend = || -> Result<(), StoreError> {
        let _alone = s.lock();
        let write = |id: &Id, kept: &Kept| {
            let mut batch = Batch::default();
            put_record(&mut batch, id, kept)?;
            batch.write(s.store)
        };
        for (id, (kept, same)) in both_copies(s.store)? {
            if let (Some(kept), false) = (kept, same) {
                write(&id, &kept)?;
            }
        }
        for id in without_record(s.store)? {
            if let Some(kept) = live(s.store, folder, &id)? {
                write(&id, &kept)?;
            }
        }
        Ok(())
    };
    if let Err(e) = mend() {
        tracing::warn!(error = %e, "a record of sealed pairs was not written anew");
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
            // they have no path by which they could be found
            Is::Gone | Is::Deleting | Is::Judged | Is::Came => Known::Not,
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
            // [`gone`] tells of the second one
            Some(kept) if !matches!(kept.is, Is::InUse | Is::Copying) => continue,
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
    if without_record(store)?.iter().any(|id| Some(id) != but) {
        return Ok(Some("sealed pairs are here whose store has no record"));
    }
    let absence = store.absence();
    let is_judged = all.values().flatten().any(|kept| {
        // more was lost since, or may have been where the count is at its end
        kept.judged
            .is_some_and(|n| n >= absence.facts_counted() as u64 && n < LOSSES)
    });
    let lost = !absence.sure() && !is_judged;
    Ok(lost.then_some("records of this store were lost, and that of this path may be among them"))
}

/// A count of losses as high as this says nothing: the store writes 131,069 down, and no more (`ceg_store::store::Counts`).
const LOSSES: u64 = 131_069;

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

/// The same where nobody can tell whether there was one. In this order, for what is deleted does not come back.
const WHAT_TO_DO: &str = "First open every path that the host knows: a store whose emptied file is still there is found by it. Then, where the keys of this path are gone for \
     good or it never had any, Engine::delete_mls_state lets this path begin anew; and Engine::delete_unnamed_mls_states deletes all that nobody can name, for every path";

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
    left: Rest,
    _live: Live,
}

type Rest = Arc<Mutex<Option<Behind>>>;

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
fn empty_first(s: &Statements, id: &Id, left: &Rest, at: &[u8]) -> Done<()> {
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
    if !is_time(behind) {
        return Ok(());
    }
    let Some(_one) = ONE.try_lock() else {
        return Ok(());
    };
    let stays = match KeyFile::take_at_once(&behind.path) {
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
            mend_records(&s, &folder);
            note_what_came(&s, true)?;
            let nobodys = without_record(s.store)?.len();
            count_without_record(s.store, nobodys);
            let left = go_on_with_all(&s, &folder, &By::Open(&path))?;
            let opened = open(&s, &folder, &path, row, hardware, older, left);
            let (id, kept, keys, custody, is_left) = opened?;
            if nobodys > 0 {
                // this one may have been among them, and has its record again
                count_without_record(s.store, without_record(s.store)?.len());
            }
            count_what_came(&s)?;
            let left = is_left.then(|| Behind {
                path,
                tried: monotonic_now(),
                said: false,
            });
            let left = Arc::new(Mutex::new(left));
            let pairs = SealedPairs {
                backend,
                id,
                left,
                _live: Live::new(folder, id, kept),
            };
            Ok((XChaChaKvStore::in_the_store(pairs, keys), custody))
        })
    }

    /// **The host ends the store of `path`**: the one of its record, or of the mark in the file there. The deletion is written down; then the file goes, with what SQLite has beside
    /// it, and a link; and then every pair and the records, in one commit. No key is needed.
    ///
    /// **No other store goes.** Of those without a record it says how many there are. Where nothing of this path is known, the host's word is written down if an open could not tell.
    pub(crate) fn delete_sealed_pairs(
        &self,
        path: PathBuf,
    ) -> impl Future<Output = Result<MlsStateDeleted, KVError>> + Send + '_ {
        let folder = self.open.path.clone();
        self.statements("delete_sealed_pairs", move |s| {
            let _one = ONE.lock();
            let store = s.store;
            mend_records(&s, &folder);
            let names = names(&folder, &path);
            let mut before = go_on_with_all(&s, &folder, &By::Order(&path))?;
            if let Some(e) = before.of(|d| d.is_of(&names)) {
                return Err(e.into());
            }
            let file = ItsFile::look(&path, WAIT)?;
            let (found, known) = find(store, &names, file.mark.map(|m| m.0))?;
            if matches!(known, Known::Unread) {
                // the file may be a copy, and only the record could tell
                let why = "the file here leads to a store whose record is lost, and it may be a copy of another path's file. Nothing was touched. First open every path that the host \
                     knows: that writes the record anew, and then this call works. Where none of them opens, and the keys are not wanted any more: take this file away, and then call \
                     Engine::delete_unnamed_mls_states";
                return Err(says("sealed_store_unsure", why).into());
            }
            if let (Known::Copying(kept) | Known::InUse(kept), Some((_, number))) =
                (&known, &file.mark)
            {
                let is_by_mark = kept.names.at != names.at && kept.names.way != names.way;
                let own = is_by_mark.then(|| place_of(kept, number)).flatten();
                for at in own.iter().flat_map(|own| own.both(&folder)) {
                    if file.is_a_copy_of(&at)? {
                        let why = "this file is a copy of what is left of another path's store. Nothing was touched. To delete that store, call with its own path. Or is this one the original, and a copy was opened since? Then open this path once, and call again";
                        return Err(says("sealed_file_copied", why).into());
                    }
                }
            }
            let is_known = matches!(known, Known::Copying(_) | Known::InUse(_));
            let goes = file.goes(is_known)?;
            step("what is deleted is found");

            let link = file.link.as_ref().map(|link| {
                let link = whole(link);
                (names_of(&folder, &link), place(&folder, &link))
            });
            let deletes = Deletes {
                store: found.map(hex::encode),
                place: place(&folder, &whole(&file_at(&path))),
                path: names,
                link,
                hash: file.hash()?,
                sign: hex::encode(random()?),
                wiped: false,
                moved: None,
            };
            let mut id = None;
            if goes && file.has_something() {
                let new = random()?;
                let mut batch = Batch::default();
                let mut kept = Kept::that(Is::Deleting);
                kept.deletes = Some(deletes.clone());
                put_record(&mut batch, &new, &kept)?;
                committed(&s, batch)?;
                id = Some(new);
            }
            step("it is written down");
            let links: Vec<_> = file.link.iter().filter(|_| goes).cloned().collect();
            let was_there = ends(&s, id, &deletes, goes.then_some(&file), &links)?;

            count_what_came(&s)?;
            let left = without_record(store)?.len();
            count_without_record(store, left);
            if left > 0 {
                tracing::warn!(
                    left,
                    "stores of sealed pairs stay whose records are lost: nobody can say whose they are"
                );
            }
            Ok(MlsStateDeleted {
                was_there: was_there || before.ended,
                without_record: left,
            })
        })
    }

    /// **The host ends all stores that nobody can name**: those with no record that can be read, in one commit. And it has judged the loss: what is lost by now makes no path
    /// unsure any more. One that a handle has open is not among them: its record is written anew in the same commit.
    pub(crate) fn delete_unnamed_sealed_pairs(
        &self,
    ) -> impl Future<Output = Result<UnnamedMlsStatesDeleted, KVError>> + Send + '_ {
        let folder = self.open.path.clone();
        self.statements("delete_unnamed_sealed_pairs", move |s| {
            let _one = ONE.lock();
            let _alone = s.lock();
            let store = s.store;
            // before the look: what is lost after it is not judged
            let lost = store.absence().facts_counted() as u64;
            let mut batch = Batch::default();
            let mut done = UnnamedMlsStatesDeleted::default();
            let mut stay = BTreeSet::new();
            for id in without_record(store)? {
                if let Some(kept) = live(store, &folder, &id)? {
                    put_record(&mut batch, &id, &kept)?;
                    stay.insert(id);
                    continue;
                }
                done.stores += 1;
                for at in under(store, PAIRS, &id)? {
                    done.pairs += 1;
                    batch.delete(PAIRS, at);
                }
            }
            for (id, kept) in records(store)? {
                // and the word about an earlier loss, for there is a new one
                if !stay.contains(&id) && kept.is_none_or(|kept| kept.is == Is::Judged) {
                    without(&s, &mut batch, &id)?;
                }
            }
            if !store.absence().sure() {
                let mut kept = Kept::that(Is::Judged);
                kept.judged = Some(lost);
                put_record(&mut batch, &random()?, &kept)?;
            }
            committed_alone(&s, batch)?;
            count_without_record(store, 0);
            count_what_came(&s)?;
            Ok(done)
        })
    }
}

fn committed(s: &Statements, batch: Batch) -> Result<(), StoreError> {
    let _alone = s.lock();
    committed_alone(s, batch)
}

/// For who has the lock. Each commit of a deletion is a step.
fn committed_alone(s: &Statements, batch: Batch) -> Result<(), StoreError> {
    batch.write(s.store)?;
    step("a commit of a deletion");
    Ok(())
}

/// Delete both copies of a record.
fn without(s: &Statements, batch: &mut Batch, id: &Id) -> Result<(), StoreError> {
    for at in records_of(id) {
        if is_there(s.store, STORES, &at)? {
            batch.delete(STORES, at);
        }
    }
    Ok(())
}

/// **The deletion itself, behind the look and the record `id`**: the file, the word that it is gone, the links that led to it, and the rest in one commit. Whether there was anything.
fn ends(
    s: &Statements,
    id: Option<Id>,
    deletes: &Deletes,
    file: Option<&ItsFile>,
    links: &[PathBuf],
) -> Done<bool> {
    let mut was_there = false;
    if let Some(file) = file {
        was_there |= file.wipe(Some(&deletes.sign()?))?;
        step("its file is deleted");
    }
    if let Some(id) = id.filter(|_| !deletes.wiped) {
        // from here on the file, its folder and the link can all be missing, and it is no riddle
        let mut kept = Kept::that(Is::Deleting);
        kept.deletes = Some(Deletes {
            wiped: true,
            ..deletes.clone()
        });
        let mut batch = Batch::default();
        put_record(&mut batch, &id, &kept)?;
        committed(s, batch)?;
        step("it is written down that its file is gone");
    }
    for link in links {
        was_there |= delete_link(link)?;
        step("its link is deleted");
    }
    let _alone = s.lock();
    was_there |= ends_here(s, id, deletes)?;
    step("its pairs are deleted");
    Ok(was_there)
}

fn ends_here(s: &Statements, id: Option<Id>, deletes: &Deletes) -> Result<bool, StoreError> {
    let store = s.store;
    // the host has named the one or the other
    let link = deletes.link.as_ref().map(|(names, _)| names);
    let named: Vec<&Names> = [Some(&deletes.path), link].into_iter().flatten().collect();
    let is_named = |at: &String| named.iter().any(|names| names.at == *at);
    let mut was_there = false;
    let mut batch = Batch::default();
    if let Some(id) = id {
        without(s, &mut batch, &id)?;
    }
    let found = deletes.store();
    if let Some(id) = &found {
        let kept = records(store)?.remove(id).flatten();
        was_there = has_some(store, id)?;
        for at in under(store, PAIRS, id)? {
            batch.delete(PAIRS, at);
        }
        without(s, &mut batch, id)?;
        // the other paths that this store had: an open there is not to begin empty in silence
        if let Some(kept) = kept.filter(|kept| matches!(kept.is, Is::Copying | Is::InUse)) {
            was_there = true;
            let mut paths = kept.was;
            paths.push(kept.names.at);
            paths.retain(|at| !is_named(at));
            had(&mut batch, paths)?;
        }
    }
    // what an earlier deletion left of this path: the host has said it of this one too now
    let mut told = gone(store, &deletes.path)?;
    if let Some(link) = link {
        told.extend(gone(store, link)?);
    }
    for (id, mut kept) in told {
        was_there = true;
        kept.was.retain(|at| !is_named(at));
        if kept.was.is_empty() {
            without(s, &mut batch, &id)?;
        } else {
            put_record(&mut batch, &id, &kept)?;
        }
    }
    // where the next open could not tell, the host has told it now
    for names in named {
        if unsure(store, names, found.as_ref())?.is_some() {
            let mut ended = Kept::that(Is::Ended);
            ended.names = names.clone();
            put_record(&mut batch, &random()?, &ended)?;
        }
    }
    committed_alone(s, batch)?;
    Ok(was_there)
}

impl Deletes {
    fn store(&self) -> Option<Id> {
        let id = hex::decode(self.store.as_ref()?).ok()?;
        id.try_into().ok()
    }

    /// Whether it is this path's, by what [`find`] goes.
    fn is_of(&self, names: &Names) -> bool {
        let is = |of: &Names| of.at == names.at || of.way == names.way;
        is(&self.path) || self.link.as_ref().is_some_and(|(link, _)| is(link))
    }

    fn sign(&self) -> Result<Id, StoreError> {
        let sign = hex::decode(&self.sign).ok();
        let sign = sign.and_then(|sign| sign.try_into().ok());
        sign.ok_or(StoreError::Invalid("the sign of a deletion"))
    }

    /// **Its file as it is now**, which is to be wiped. None: there is nothing to wipe. An error: nobody can know, and the deletion waits for the host.
    ///
    /// What the host orders to be deleted goes. Without an order a file goes only if it is the one that it was ordered for ([`is_the_one`]): another one can be at its path, and where
    /// this store's folder has moved, one of somebody else's can lie to it as that one did. And what is not there was wiped only if its folder is there.
    fn its_file(
        &self,
        folder: &Path,
        by: &By,
        waits: Duration,
    ) -> Result<Option<ItsFile>, KVError> {
        if self.wiped {
            return Ok(None);
        }
        let waits_for_the_host = |why: &str| Err(says("sealed_file_not_deleted", why));
        let sign = self
            .sign()
            .map_err(|e| Failed::<KVError>::from(e).said("delete_sealed_pairs"))?;
        let is_it = |at: &Path| is_the_one(at, self.hash.as_deref(), &sign);
        let is_ordered = matches!(by, By::Order(_));
        if let Some(moved) = &self.moved {
            let Some(at) = by.path().map(file_at) else {
                return waits_for_the_host("the store of a path came with a copy of the main store and is deleted. What is left of its old file is at a path that is not known here. An open of that path deletes it");
            };
            let file = ItsFile::look(&at, waits)?;
            let by_mark = !crate::encrypted_kv::bad("mark_unasked")
                && file.mark.is_some_and(|(store, number)| {
                    Some(hex::encode(store)) == self.store && number_of(&number) == *moved
                });
            if !is_ordered
                && file.is_there()
                && !crate::encrypted_kv::bad("any_file")
                && !by_mark
                && (crate::encrypted_kv::bad("sign_unasked_m") || !is_it(&at)?)
            {
                return waits_for_the_host(ANOTHER);
            }
            if !is_ordered && !file.is_there() && !has_folder(&at) {
                return waits_for_the_host(NO_FOLDER);
            }
            file.goes(true)?;
            return Ok(Some(file));
        }
        let named = by.path().map(|path| (path, names(folder, path).at));
        let is = |names: &Names| named.as_ref().is_some_and(|(_, at)| *at == names.at);
        let by_link = self.link.as_ref().is_some_and(|(link, _)| is(link));

        let at = match (&named, &self.place) {
            (Some((path, _)), _) if is(&self.path) => Some(*path),
            (_, Some(place)) if by_link || self.is_here(folder) => Some(Path::new(&place.at)),
            (_, Some(_)) => None,
            (_, None) => {
                return waits_for_the_host("a store is being deleted whose path is no text. The next call for that path goes on");
            }
        };
        if let Some(at) = at.map(file_at) {
            let file = ItsFile::look(&at, waits)?;
            if !is_ordered && file.is_there() && !is_it(&at)? {
                return waits_for_the_host(ANOTHER);
            }
            let was_there = self.hash.is_some();
            if !is_ordered && !file.is_there() && was_there && !has_folder(&at) {
                return waits_for_the_host(NO_FOLDER);
            }
            file.goes(true)?;
            return Ok(Some(file));
        }

        let Some(place) = &self.place else {
            return Ok(None);
        };
        let (old, new) = (Path::new(&place.at), folder.join(&place.way));
        let file = ItsFile::look(&new, waits)?;
        // one that cannot be read is not known to be it. Where it is there twice the host has to say which, so the old place comes first
        let (is_new, is_old) = (is_it(&new)?, is_it(old).unwrap_or(false));
        if is_old || !is_new && !is_ordered && old.symlink_metadata().is_ok() {
            return waits_for_the_host("a store is being deleted, this store's folder has moved since, and at the old place of its file is something still. Nothing was touched. Engine::delete_mls_state for the path that was named goes on");
        }
        if !is_new && !is_ordered && file.is_there() {
            return waits_for_the_host("a store is being deleted, this store's folder has moved since, and the file that lies to it now as that one did is another one. It was not touched. Engine::delete_mls_state for the path that was named ends this; for the path of this file it would delete this file");
        }
        if is_new || is_ordered {
            file.goes(true)?;
            return Ok(Some(file));
        }
        // where all has moved together the old folder is gone too, and looks the same as one that comes back
        if self.hash.is_some() && !(has_folder(old) && has_folder(&new)) {
            return waits_for_the_host(NO_FOLDER);
        }
        // it was wiped
        Ok(None)
    }

    /// The links that lead to where its file was, or is now.
    fn links(&self, folder: &Path, by: &By) -> Vec<PathBuf> {
        if self.link.is_none() && self.moved.is_none() {
            return vec![];
        }
        let link = self.link.iter().filter_map(|(_, link)| link.as_ref());
        let all = link.flat_map(|link| link.both(folder));
        let all = all.chain(by.path().map(Path::to_owned));
        let leads_there = |link: &PathBuf| {
            let to = names(folder, link);
            link.is_symlink() && (to.at == self.path.at || to.way == self.path.way)
        };
        let all: BTreeSet<_> = all.filter(leads_there).collect();
        all.into_iter().collect()
    }

    /// This store's folder is where it was.
    fn is_here(&self, folder: &Path) -> bool {
        self.path.folder == names_of(folder, Path::new("")).folder
    }
}

const ANOTHER: &str = "a store is being deleted, and at its path is another file now than the one that was to go. It was not touched. Move it away, and the next call goes on. Or is it to go too? \
     Then Engine::delete_mls_state for this path deletes it with the rest";

/// What a host hears where the file of a deletion may come back.
const NO_FOLDER: &str = "a store is being deleted, and the folder of its file is not there. If it comes back, as with a volume, the next call goes on. If it is gone for good, \
     Engine::delete_mls_state for the path that was named ends this";

fn has_folder(file: &Path) -> bool {
    file.parent().is_some_and(Path::is_dir)
}

/// Who goes on with the deletions that were cut off.
enum By<'a> {
    /// The open of the store.
    Start,
    /// The open of this path. **No order**: it only says where a file is.
    Open(&'a Path),
    /// The host orders the deletion of this path.
    Order(&'a Path),
}

impl By<'_> {
    fn path(&self) -> Option<&Path> {
        match self {
            Self::Start => None,
            Self::Open(path) | Self::Order(path) => Some(path),
        }
    }
}

/// The deletions that are not at their end.
struct Left {
    left: Vec<(Deletes, KVError)>,
    /// One of the path that was asked for came to its end.
    ended: bool,
}

impl Left {
    /// Why one of these did not come to its end.
    fn of(&mut self, is_it: impl Fn(&Deletes) -> bool) -> Option<KVError> {
        let at = self.left.iter().position(|(deletes, _)| is_it(deletes))?;
        Some(self.left.swap_remove(at).1)
    }
}

/// The name in `News::unfinished` for deletions that are not at their end.
const DELETIONS: &str = "sealed_pairs_being_deleted";

/// **Go on with every deletion that was cut off.** The host has ordered it, so nobody has to ask for it again. What could not be done is in the news, and is tried again by the next call.
///
/// **Only for who has the file of the path that is asked for does this wait.** The others are tried once, so that they do not add up.
fn go_on_with_all(s: &Statements, folder: &Path, by: &By) -> Result<Left, StoreError> {
    let (mut left, mut ended) = (vec![], false);
    let named = by.path().map(|path| names(folder, path));
    for (id, kept) in records(s.store)? {
        let Some(deletes) = kept.and_then(|kept| kept.deletes) else {
            continue;
        };
        let is_its = named.as_ref().is_some_and(|named| deletes.is_of(named));
        let (by, waits) = match is_its {
            true => (by, WAIT),
            false => (&By::Start, Duration::ZERO),
        };
        match go_on(s, folder, &id, &deletes, by, waits) {
            Ok(()) => ended |= is_its,
            Err(e) => {
                tracing::error!(error = %e, "a deletion of sealed pairs that the host ordered is not at its end");
                left.push((deletes, e));
            }
        }
    }
    let first = left.first().map(|(_, e)| e.to_string());
    let many = left.len() as u64;
    s.store.absence().unfinished(DELETIONS, many, first);
    Ok(Left { left, ended })
}

fn go_on(
    s: &Statements,
    folder: &Path,
    id: &Id,
    deletes: &Deletes,
    by: &By,
    waits: Duration,
) -> Result<(), KVError> {
    let file = deletes.its_file(folder, by, waits)?;
    let links = deletes.links(folder, by);
    let is_ordered = matches!(by, By::Order(_));
    if deletes.link.is_some() && links.is_empty() && !deletes.wiped && !is_ordered {
        let why = "a store is being deleted whose path was a link, and the link is not there any more, or leads elsewhere. Nothing was touched. Engine::delete_mls_state for the path that was named goes on";
        return Err(says("sealed_file_not_deleted", why));
    }
    let done = ends(s, Some(*id), deletes, file.as_ref(), &links);
    done.map(drop).map_err(|e| e.said("delete_sealed_pairs"))
}

/// **At the open of the store**: what was cut off goes on. No fault of it keeps the store shut.
pub(in crate::store::ceg) fn at_open(s: &Statements, folder: &Path) {
    let _one = ONE.lock();
    // before the deletions: they go on all the same, and an open asks again
    if let Err(e) = at_open_of_a_copy(s) {
        tracing::warn!(error = %e, "which stores of sealed pairs came with the copy is not written down. None opens before it is");
    }
    if let Err(e) = go_on_with_all(s, folder, &By::Start) {
        tracing::warn!(error = %e, "whether deletions of sealed pairs were cut off is not known");
    }
}

/// Which copy this is, if the host has not judged it, and what is written down of it. **Both times are 0 where the main store cannot read its own word any more**: then what was written
/// down is of this copy, for a first start writes both.
fn copy_of(s: &Statements) -> Result<Option<((i64, i64), Option<(Id, Came)>)>, StoreError> {
    let Some(from) = s.store.absence().from_a_copy() else {
        return Ok(None);
    };
    let copy = (
        from.made.timestamp_millis(),
        from.put_back.timestamp_millis(),
    );
    let all = records(s.store)?.into_iter();
    let mut came = all.filter_map(|(id, kept)| Some((id, kept?.came?)));
    let came = came.find(|(_, came)| {
        came.copy == copy || crate::encrypted_kv::bad("old_word_stays") || copy == (0, 0)
    });
    Ok(Some((copy, came)))
}

/// **Write down which stores came with the copy**, if this is the first start on it. `begins`: an open is about to begin a store, so it has to be written down also that there was none.
fn note_what_came(s: &Statements, begins: bool) -> Result<(), StoreError> {
    let Some((copy, None)) = copy_of(s)? else {
        return Ok(());
    };
    if s.store
        .absence()
        .from_a_copy()
        .is_none_or(|from| from.judged)
    {
        return Ok(());
    }
    let _alone = s.lock();
    let (mut batch, mut came) = (Batch::default(), vec![]);
    let (mut stores, mut begun) = (without_record(s.store)?, vec![]);
    for (id, kept) in records(s.store)? {
        match kept {
            Some(kept) if kept.is == Is::InUse => stores.push(id),
            Some(kept) if kept.is == Is::Copying => begun.extend(kept.moved),
            // of a copy that this one was made from
            Some(kept) if kept.is == Is::Came => came.push(id),
            _ => {}
        }
    }
    if (crate::encrypted_kv::bad("none_unwritten") || !begins)
        && stores.is_empty()
        && begun.is_empty()
        && came.is_empty()
    {
        return Ok(());
    }
    for id in came {
        without(s, &mut batch, &id)?;
    }
    let mut kept = Kept::that(Is::Came);
    kept.came = Some(Came {
        copy,
        stores: stores.iter().map(hex::encode).collect(),
        begun,
        gone: None,
    });
    put_record(&mut batch, &random()?, &kept)?;
    batch.write(s.store)?;
    step("what came with the copy is written down");
    Ok(())
}

/// Tell the news how many stores came with the copy and are here still, and how many were deleted.
fn count_what_came(s: &Statements) -> Result<(), StoreError> {
    if let Some((_, Some((_, came)))) = copy_of(s)? {
        let held = if came.gone.is_some() {
            0
        } else {
            those_that_came(s.store, &came)?.len()
        };
        s.store.absence().room_states_of_the_copy(
            if crate::encrypted_kv::bad("uncounted") {
                0
            } else {
                held as u64
            },
            came.gone.unwrap_or_default(),
        );
    }
    Ok(())
}

/// Those that are here still, with their records.
fn those_that_came(store: &CegStore, came: &Came) -> Result<Vec<(Id, Option<Kept>)>, StoreError> {
    let (mut all, mut there) = (records(store)?, vec![]);
    for id in &came.stores {
        let id = hex::decode(id).ok().and_then(|id| Id::try_from(id).ok());
        let id = id.ok_or(StoreError::Invalid("a store that came with a copy"))?;
        let kept = all.remove(&id);
        if kept.is_some() || has_some(store, &id)? {
            there.push((id, kept.flatten()));
        }
    }
    Ok(there)
}

fn at_open_of_a_copy(s: &Statements) -> Result<(), StoreError> {
    note_what_came(s, false)?;
    let is_judged = s
        .store
        .absence()
        .from_a_copy()
        .is_none_or(|from| from.judged);
    if let (Some((copy, Some((_, came)))), false) = (copy_of(s)?, is_judged) {
        // the host has said it, and the process ended before the main store had written that down
        if !crate::encrypted_kv::bad("not_ended_at_start")
            && came.gone.is_some()
            && came.copy == copy
        {
            s.store.copy_was_judged()?;
            s.store.absence().copy_is_judged();
        }
    }
    count_what_came(s)
}

/// **The host has judged the copy that the main store came from: every store that came with it is deleted**, in one commit, with the word that it is done. What is left of a file that one of
/// them was moved from goes with the next open of its path, for nobody knows here where it is; until then it is in the news with the deletions that wait.
///
/// The caller writes the host's word down behind this. Where that is cut off the next start does it ([`at_open_of_a_copy`]).
pub(in crate::store::ceg) fn copy_is_judged(
    s: &Statements,
    folder: &Path,
) -> Result<(), StoreError> {
    let _one = ONE.lock();
    if s.store
        .absence()
        .from_a_copy()
        .is_none_or(|from| from.judged)
    {
        return Ok(());
    }
    note_what_came(s, false)?;
    step("what came with the copy is found");
    if let Some((_, Some((of_copy, mut came)))) = copy_of(s)?.filter(|(_, came)| {
        let came = came.as_ref();
        came.is_some_and(|(_, came)| came.gone.is_none())
    }) {
        let _alone = s.lock();
        let there = those_that_came(s.store, &came)?;
        let mut batch = Batch::default();
        for (id, kept) in &there {
            if crate::encrypted_kv::bad("pairs_stay") {
                continue;
            }
            for at in under(s.store, PAIRS, id)? {
                batch.delete(PAIRS, at);
            }
            without(s, &mut batch, id)?;
            let Some(kept) = kept else { continue };
            had(&mut batch, kept.was.clone())?;
            if !crate::encrypted_kv::bad("file_unwritten") && kept.moved.is_some() {
                let mut file = Kept::that(Is::Deleting);
                file.deletes = Some(Deletes {
                    store: Some(hex::encode(id)),
                    path: kept.names.clone(),
                    place: None,
                    link: None,
                    hash: None,
                    sign: hex::encode(random()?),
                    wiped: false,
                    moved: kept.moved.clone(),
                });
                put_record(&mut batch, &random()?, &file)?;
            }
        }
        came.gone = Some(there.len() as u64);
        came.stores.clear();
        let mut kept = Kept::that(Is::Came);
        kept.came = Some(came);
        put_record(&mut batch, &of_copy, &kept)?;
        batch.write(s.store)?;
        step("what came with the copy is deleted");
    }
    count_what_came(s)?;
    count_without_record(s.store, without_record(s.store)?.len());
    // it only tells of the files that wait
    go_on_with_all(s, folder, &By::Start).map(drop)
}

/// What a host hears of a store that came with a copy.
const OF_A_COPY: &str = "sealed_store_of_a_copy";

/// **An error if what would open is the older state of a copy.** `came`: what is written down of it.
fn is_no_older_state(
    s: &Statements,
    id: Option<Id>,
    known: &Known,
    stage: Option<Stage>,
) -> Done<()> {
    let Some((_, came)) = copy_of(s)? else {
        return Ok(());
    };
    let came = came.map(|(_, came)| came);
    let is_its = |id: Id| {
        let came = came.iter().filter(|came| came.gone.is_none());
        came.flat_map(|came| &came.stores)
            .any(|one| *one == hex::encode(id))
    };
    if !crate::encrypted_kv::bad("opens_old") && id.is_some_and(is_its) {
        let why = "this main store was put back from a copy, and the keys of this path came with it. They are older than the rooms: what was sent since used keys that are in here still, and to go on with them \
             would use those a second time. So they do not open, and that stays. Let the node fetch from its peers and judge the copy, then call Engine::copy_was_judged: it deletes them, this path begins anew, and the device \
             is to be added to its rooms again. For this path alone Engine::delete_mls_state does the same at once";
        return Err(says(OF_A_COPY, why).into());
    }
    // a file that was marked and not emptied has what it had at its move. Was that one of this store since the start, or of the store that this is a copy of?
    let is_older = match (stage, known) {
        (Some(Stage::Marked(mark)), Known::Not | Known::Ended(_)) => Some(mark),
        (Some(Stage::Marked(mark)), _) if crate::encrypted_kv::bad("always_older") => Some(mark),
        (Some(Stage::Marked(mark)), Known::Copying(kept)) => {
            let begun_before = came.iter().flat_map(|came| &came.begun);
            let number = Some(number_of(&mark.number));
            let is_this_ones = kept.moved == number
                && (crate::encrypted_kv::bad("begun_unasked")
                    || !begun_before.map(Some).any(|one| one == number.as_ref()));
            let _ = !came
                .iter()
                .flat_map(|came| &came.begun)
                .map(Some)
                .any(|one| one == number.as_ref());
            (!(is_this_ones || crate::encrypted_kv::bad("number_unasked") && kept.moved != number))
                .then_some(mark)
        }
        _ => None,
    };
    if !crate::encrypted_kv::bad("marked_opens") && is_older.is_some() {
        let why = "this main store was put back from a copy, and the keys in the file at this path were moved into the newer store since that copy was made. They are older than the rooms, and do not open. \
             Engine::delete_mls_state lets this path begin anew, and the device is to be added to its rooms again";
        return Err(says(OF_A_COPY, why).into());
    }
    Ok(())
}

/// Of these paths a store is deleted that they had before: an open there is not to begin empty in silence.
fn had(batch: &mut Batch, paths: Vec<String>) -> Result<(), StoreError> {
    if paths.is_empty() {
        return Ok(());
    }
    let mut gone = Kept::that(Is::Gone);
    gone.gone = Some(crate::host::clock::now().to_rfc3339());
    gone.was = paths;
    put_record(batch, &random()?, &gone)
}

/// A record has this of the random number of a move, and the file's mark the number itself.
fn number_of(number: &[u8; 32]) -> String {
    hex::encode(named(&[b"the number of a move", number]))
}

/// By this a file's place is sealed: who has the file, or a copy of it, can read it here, and nobody else.
fn key_of_place(number: &[u8; 32]) -> [u8; 32] {
    named(&[b"where the file of a move is", number])
}

/// The place of the file of this move, for its store's record.
fn placed(number: &[u8; 32], place: &Place) -> Option<String> {
    let (nonce, sealed) = seal(&key_of_place(number), &encode(place).ok()?).ok()?;
    Some(format!("{}{}", hex::encode(nonce), hex::encode(sealed)))
}

fn place_of(kept: &Kept, number: &[u8; 32]) -> Option<Place> {
    let sealed = hex::decode(kept.place.as_ref()?).ok()?;
    let (nonce, sealed) = sealed.split_at_checked(24)?;
    let place = unseal(&key_of_place(number), nonce, sealed).ok()?;
    serde_json::from_slice(&place).ok()
}

impl Place {
    /// As it was, and as it is where all files have moved together.
    fn both(&self, folder: &Path) -> [PathBuf; 2] {
        [PathBuf::from(&self.at), folder.join(&self.way)]
    }
}

/// Where this file is, whose path is a whole one. None: it is no text.
fn place(folder: &Path, file: &Path) -> Option<Place> {
    Some(Place {
        at: file.to_str()?.to_owned(),
        way: way_to(folder, file).to_str()?.to_owned(),
    })
}

fn random() -> Result<Id, StoreError> {
    let mut id = [0; 32];
    getrandom::getrandom(&mut id)
        .map_err(|e| StoreError::Io(std::io::Error::other(e.to_string())))?;
    Ok(id)
}

fn names(folder: &Path, path: &Path) -> Names {
    names_of(folder, &whole(&file_at(path)))
}

/// The whole path of this file.
fn whole(file: &Path) -> PathBuf {
    let file = std::path::absolute(file).unwrap_or(file.to_owned());
    // The folder's own name by the system. The file itself is not asked for, for it can go
    let known = file.ancestors().skip(1).find_map(|a| {
        let rest = file.strip_prefix(a).ok()?;
        Some(a.canonicalize().ok()?.join(rest))
    });
    known.unwrap_or(file)
}

/// The way from this folder to this file. Both are whole paths. The path itself where they have nothing in common.
fn way_to(folder: &Path, file: &Path) -> PathBuf {
    let (from, to) = (folder.components(), file.components());
    let same = from.clone().zip(to.clone()).take_while(|(a, b)| a == b);
    let same = same.count();
    if same == 0 {
        return file.to_owned();
    }
    let up = from.skip(same).map(|_| std::path::Component::ParentDir);
    up.chain(to.skip(same)).collect()
}

fn names_of(folder: &Path, file: &Path) -> Names {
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
    let to = parts(file);
    Names {
        at: hash("path", &to),
        way: hash("way", &parts(&way_to(folder, file))),
        file: hash("file", to.last().map_or(&[], std::slice::from_ref)),
        folder: hash("folder", &parts(folder)),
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

/// What an open gives: the store's name, its record, its keys, and whether the file that it came from may have its pairs still.
type Opened = (Id, Kept, Keys, MlsStateCustody, bool);

fn open(
    s: &Statements,
    folder: &Path,
    path: &Path,
    row: ContentMasterRow,
    hardware: Hardware,
    older: Result<Vec<ContentMasterRow>, BlobError>,
    mut left: Left,
) -> Done<Opened> {
    let store = s.store;
    let names = names(folder, path);
    if let Some(e) = left.of(|d| d.is_of(&names)) {
        return Err(e.into());
    }
    let file = KeyFile::take(path).and_then(|file| {
        let Some(file) = file else { return Ok(None) };
        Ok(Some((file.stage()?, file.has_pairs()?, file)))
    });
    let mark = match &file {
        Ok(Some((stage, ..))) => stage.mark(),
        _ => None,
    };
    let (id, known) = find(store, &names, mark.map(|m| m.store))?;
    // the host has ordered its end, by another path
    if let Some(e) = left.of(|d| id.is_some() && d.store() == id) {
        return Err(e.into());
    }
    let stage = file.as_ref().ok().and_then(Option::as_ref).map(|f| f.0);
    is_no_older_state(s, id, &known, stage)?;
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
                return Err(says("sealed_store_unsure", format!("{why}. {WHAT_TO_DO}")).into());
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
            _ if is_its => {}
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
    // a file that has a mark keeps its number, and another one gets it now
    let number = match (&file, mark) {
        (_, Some(mark)) => Some(mark.number),
        (Some(_), None) if !is_here => Some(random()?),
        _ => None,
    };
    let moved = match before {
        Some(kept) if is_here => kept.moved.clone(),
        _ => number.as_ref().map(number_of),
    };
    let same = before.filter(|kept| kept.names == names && kept.moved == moved);
    let new_place = || {
        let number = number
            .as_ref()
            .filter(|n| moved.as_ref() == Some(&number_of(n)))?;
        placed(number, &self::place(folder, &whole(&file_at(path)))?)
    };
    let place = same.and_then(|kept| kept.place.clone()).or_else(new_place);
    let here = Here {
        s,
        id,
        keys: &keys,
        kept: Kept {
            names,
            was,
            moved,
            place,
            ..Kept::that(Is::Copying)
        },
        number,
        verifier,
    };
    match (&file, &known) {
        (Some((stage, _, file)), Known::Not | Known::Copying(_) | Known::Ended(_)) => {
            take_over(&here, file, *stage)?;
            is_left = is_told(empty_it(s, file));
        }
        (None, Known::Not | Known::Copying(_) | Known::Ended(_)) => here.in_use()?,
        (file, known) => {
            if !matches!(known, Known::InUse(kept) if kept.names == here.kept.names && kept.place == here.kept.place)
            {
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
    let kept = records(store)?.remove(&id).flatten();
    let kept = match kept {
        Some(kept) => kept,
        // it could not be written
        None => here.record(Is::InUse, here.verifier.as_ref())?,
    };
    Ok((id, kept, keys, custody, is_left))
}

/// Is this the file that the pairs here came from? **Its mark says so, by the random number of the move**, and a file without a mark is none. Another key in it can only say no.
fn is_of_this(
    file: &KeyFile,
    stage: Stage,
    known: &Known,
    here: Option<&Sealed>,
) -> Result<bool, Refused> {
    let Some(mark) = stage.mark() else {
        return Ok(false);
    };
    let same_number = match known {
        Known::InUse(kept) => kept.moved == Some(number_of(&mark.number)),
        // found by the store's name in the mark, which is random too
        _ => true,
    };
    let same_key = match file.verifier()? {
        Some(there) => Some(&there) == here,
        // it goes with the first ones
        None => !matches!(stage, Stage::Marked(_)) || !file.has_pairs()?,
    };
    Ok(same_number && same_key)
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
    /// The number of its move, if its file is there.
    number: Option<[u8; 32]>,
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

    fn record(&self, is: Is, verifier: Option<&Sealed>) -> Result<Kept, StoreError> {
        Ok(Kept {
            is,
            verifier: verifier.map(written).transpose()?.map(hex::encode),
            ..self.kept.clone()
        })
    }

    /// The two copies of its record.
    fn says(&self, batch: &mut Batch, is: Is, verifier: Option<&Sealed>) -> Result<(), StoreError> {
        put_record(batch, &self.id, &self.record(is, verifier)?)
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
        let number = here
            .number
            .ok_or(StoreError::Invalid("the number of a move"))?;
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
