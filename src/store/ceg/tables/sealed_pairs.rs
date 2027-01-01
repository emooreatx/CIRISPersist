//! **The sealed pairs of a host** (`Engine::open_mls_state`): the keys of its rooms and calls. On SQLite each path was a file of its own; here they are this
//! device's facts, apart for each path. The sealing is `crate::encrypted_kv`'s, and a pair has the same bytes in both.
//!
//! - `SEALED_PAIRS`, key: the store's name, the blind of the namespace, the blind of the key. Value: the two nonces and the two sealed texts ([`written`]). So a
//!   reader of the files sees what one of SQLite's file saw: blinds, lengths and counts.
//! - `SEALED_PAIRS_LISTED`, key: the store's name. Value: [`Kept`], with a second copy of the pair that tells the right key from a wrong one.
//!
//! **A store's name is a hash of the way from this store's folder to the host's path.** A phone gives an app another folder at each update, with all that is in it, so
//! the whole path would not do. Where that way changed and the whole path did not, the whole path finds it, and last the name that is in the file's mark.
//!
//! **The move of a SQLite file** is made by the open that finds one ([`take_over`]): every pair is copied, all are compared, the file gets its mark, the store is told that
//! the pairs are in use, and the file is emptied. Each step is done again by the next call if it was cut off. Until the mark the file is the truth, and what is here is made the
//! same as the file; behind it the pairs here are.
//!
//! **No open gives an empty store where one was.** It is an error with a name at its beginning:
//!
//! | the file | not known here | being copied | in use here |
//! |---|---|---|---|
//! | none | a new one | `sealed_file_gone` | opens |
//! | in use | is taken over | is taken over | `sealed_file_put_back` |
//! | marked, with its pairs | is taken over | is taken over | opens, and the file is emptied |
//! | emptied, or nearly | `sealed_store_gone` | `sealed_store_gone` | opens |
//! | held by somebody, damaged | its error | its error | opens |
use std::collections::HashSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ceg_store::files::Durability;
use ceg_store::types::{Id, Space};
use ceg_store::Error as StoreError;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::named;
use crate::encrypted_kv::{
    with_key_of_row, HardwareRootResult, KVError, Keys, MlsStateCustody, Sealed, XChaChaKvStore,
};
use crate::federation::at_rest_cascade::ContentMasterRow;
use crate::federation::BlobError;
use crate::store::ceg::blobs::facts::{encode, get, is_there, key, under, Batch};
use crate::store::ceg::held::Statements;
use crate::store::ceg::{settings, spaces, BackendError, CegBackend, CegStore, Failed};
use crate::store::moving::sealed::{bad, file_at, step, KeyFile, Refused, Stage};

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

/// What is known here of a host's store.
#[derive(Serialize, Deserialize)]
struct Kept {
    /// False: it is being copied, and the SQLite file is the truth.
    in_use: bool,
    /// A hash of its whole path, when it was last opened.
    at: String,
    /// The pair that tells the right key, once more.
    verifier: Option<String>,
}

enum Known {
    Not,
    Copying,
    InUse(Kept),
    /// There is one, and its record is lost or damaged. Its pairs are whole if the file has the mark or is gone.
    Unread,
}

fn has_some(store: &CegStore, id: &Id) -> Result<bool, StoreError> {
    let first = store.facts(PAIRS, id, 1)?;
    Ok(first.first().is_some_and(|at| at.starts_with(id)))
}

fn known(store: &CegStore, id: &Id) -> Result<Known, StoreError> {
    match get::<Kept>(store, STORES, id) {
        Ok(Some(kept)) if kept.in_use => Ok(Known::InUse(kept)),
        Ok(Some(_)) => Ok(Known::Copying),
        Ok(None) if bad("no_trace") || !has_some(store, id)? => Ok(Known::Not),
        Ok(None) | Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => Ok(Known::Unread),
        Err(e) => Err(e),
    }
}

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
        Err(StoreError::Damaged { .. }) if bad("damaged_is_none") => Ok(None),
        Ok(None) => Ok(None),
        Ok(Some(value)) if bad("damaged_is_none") => Ok(read(&at[32..64], &at[64..], &value)),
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
        self.backend.store("sealed_pair", move |store| {
            let pair = pair_at(store, &at)?;
            if pair.is_none() {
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
        self.backend.statements("put_sealed_pair", move |s| {
            let mut batch = Batch::default();
            batch.put(PAIRS, at, written(&pair)?);
            let _alone = s.lock();
            Ok(batch.write(s.store)?)
        })
    }

    pub(crate) fn delete(
        &self,
        ns_blind: &[u8],
        key_blind: &[u8],
    ) -> impl Future<Output = Result<(), KVError>> + Send + '_ {
        let at = key(&[&self.id, ns_blind, key_blind]);
        self.backend.statements("delete_sealed_pair", move |s| {
            let _alone = s.lock();
            if bad("no_delete") || !is_there(s.store, PAIRS, &at)? {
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
        let absence = self.backend.absence();
        self.backend.statements("sealed_pairs", move |s| {
            let _alone = (!bad("no_lock")).then(|| s.lock());
            let mut pairs = vec![];
            for at in under(s.store, PAIRS, &of)? {
                pairs.extend(pair_at(s.store, &at)?);
            }
            if bad("order") {
                pairs.reverse();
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
            let (id, keys, custody) = open(&s, &folder, &path, row, hardware, older)?;
            let pairs = SealedPairs { backend, id };
            Ok((XChaChaKvStore::in_the_store(pairs, keys), custody))
        })
    }
}

/// The name of the host's store, and the hash of its whole path.
fn names(folder: &Path, path: &Path) -> (Id, Id) {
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
        named(&all)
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
    let way = match std::env::var("CIRIS_BAD").as_deref() {
        Ok("one_name") => vec![],
        Ok("whole_path") => to.clone(),
        _ => way,
    };
    (
        hash("way", &way),
        if bad("no_path") {
            [0; 32]
        } else {
            hash("path", &to)
        },
    )
}

/// Which of the stores here is the host's, and what is known of it.
fn find(store: &CegStore, (id, at): (Id, Id), mark: Option<Id>) -> Result<(Id, Known), StoreError> {
    match known(store, &id)? {
        Known::Not => {}
        known => return Ok((id, known)),
    }
    let at = hex::encode(at);
    for other in under(store, STORES, &[])? {
        let is_it = matches!(get::<Kept>(store, STORES, &other), Ok(Some(kept)) if kept.at == at);
        if let (true, Ok(other)) = (is_it, Id::try_from(&other[..])) {
            return Ok((other, known(store, &other)?));
        }
    }
    if let Some(mark) = mark {
        match known(store, &mark)? {
            Known::Not => {}
            known => return Ok((mark, known)),
        }
    }
    Ok((id, Known::Not))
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

fn open(
    s: &Statements,
    folder: &Path,
    path: &Path,
    row: ContentMasterRow,
    hardware: Hardware,
    older: Result<Vec<ContentMasterRow>, BlobError>,
) -> Done<(Id, Keys, MlsStateCustody)> {
    let store = s.store;
    let names = names(folder, path);
    let file = KeyFile::take(path)
        .or_else(|e| if bad("no_file") { Ok(None) } else { Err(e) })
        .and_then(|file| {
            let Some(file) = file else { return Ok(None) };
            Ok(Some((file.stage()?, file.has_pairs()?, file)))
        });
    let mark = match &file {
        Ok(Some((Stage::Marked(id) | Stage::Emptying(id) | Stage::Emptied(id), ..))) => Some(*id),
        _ => None,
    };
    let (id, known) = find(store, names, mark)?;
    let is_here = matches!(known, Known::InUse(_) | Known::Unread);
    // what is in use here does not wait for what is left of its file
    let file = match file {
        Err(e) if is_here => {
            tracing::warn!(error = %e, "what is left of a file of sealed pairs could not be looked at");
            None
        }
        file => file.map_err(of_the_file)?,
    };
    match (&file, &known) {
        (None, Known::Copying) => {
            let why = "this file was being moved, and is not there any more. What was copied of it is not all";
            return Err(says("sealed_file_gone", why).into());
        }
        (Some((Stage::InUse, true, _)), Known::InUse(_) | Known::Unread) if !bad("put_back") => {
            let why = "this file was moved, and another one is in its place now: was an old one put back? Neither was touched";
            return Err(says("sealed_file_put_back", why).into());
        }
        (Some((Stage::Emptying(_) | Stage::Emptied(_), ..)), Known::Not | Known::Copying)
            if !bad("gone") =>
        {
            let why = "this file's keys were moved into a store, and this one does not have them: is it another store, or an old copy of it?";
            return Err(says("sealed_store_gone", why).into());
        }
        _ => {}
    }

    // the key first: a file that it does not open is not touched
    let verifier = match &file {
        _ if is_here && bad("seal_anew") => verifier_here(store, &id, &known).ok(),
        _ if is_here => Some(verifier_here(store, &id, &known)?),
        Some((.., file)) => {
            let [ns, key] = Keys::VERIFIER_AT;
            file.get(&ns, &key).map_err(of_the_file)?
        }
        None => None,
    };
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
    if let (true, Some((.., file))) = (bad("touch_first"), &file) {
        _ = file.mark(&id);
    }
    let (keys, custody) = match under(&row, hardware) {
        Ok(opened) => opened,
        Err(why) => {
            // keyed from a master that a new one has taken the place of, and that is there: it stays its key
            let older = older.map_err(|e| KVError::Backend(e.to_string()))?;
            let mut older = older.iter().map(|row| {
                let hardware = crate::encrypted_kv::hardware_mls_state_key;
                under(row, Box::new(hardware))
            });
            older
                .find_map(Result::ok)
                .filter(|_| !bad("no_older"))
                .ok_or(why)?
        }
    };

    let here = Here {
        s,
        id,
        at: hex::encode(names.1),
        keys: &keys,
        verifier,
    };
    match (&file, known) {
        (Some((stage, _, file)), Known::Not | Known::Copying) => {
            take_over(&here, file, *stage)?;
            empty(&here, file);
        }
        (_, Known::Not | Known::Copying) => {
            store.absence().may_lack("sealed_store");
            here.in_use()?;
        }
        (file, known) => {
            if !matches!(&known, Known::InUse(kept) if kept.at == here.at) {
                // it is for a later open, and this one goes on without it
                if let Err(e) = here.in_use() {
                    tracing::warn!(error = %e, "where a store of sealed pairs is was not noted");
                }
            }
            match file {
                Some((Stage::Emptying(_), _, file)) => empty(&here, file),
                Some((Stage::Marked(_), _, file)) if all_read(store, &id)? => empty(&here, file),
                Some((Stage::Marked(_), ..)) => tracing::error!(
                    "sealed pairs are lost or damaged in the store, so the file that they came from is not emptied: it may have them"
                ),
                _ => {}
            }
        }
    }
    Ok((id, keys, custody))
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
        Known::InUse(Kept { verifier, .. }) if !bad("no_copy") => {
            verifier.as_deref().unwrap_or_default()
        }
        _ => "",
    };
    let again = hex::decode(again).unwrap_or_default();
    read(&ns, &of, &again).ok_or_else(|| {
        let why = format!("the record that tells the right key: {why}, nor is its copy");
        says("sealed_store_damaged", why).into()
    })
}

/// A host's store here, whose key is known.
struct Here<'a> {
    s: &'a Statements<'a>,
    id: Id,
    at: String,
    keys: &'a Keys,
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

    fn says(&self, in_use: bool, verifier: Option<&Sealed>) -> Result<Vec<u8>, StoreError> {
        encode(&Kept {
            in_use,
            at: if bad("clear") {
                format!("{} a-name-of-rooms", self.at)
            } else {
                self.at.clone()
            },
            verifier: verifier.map(written).transpose()?.map(hex::encode),
        })
    }

    /// **From now on the pairs here are the truth.** One commit, with the pair that tells the key where there is none.
    fn in_use(&self) -> Result<(), KVError> {
        let failed = |e: StoreError| says("sealed_store_not_begun", e);
        let fresh = match &self.verifier {
            Some(_) => None,
            None => Some(self.keys.verifier()?),
        };
        let pair = self.verifier.as_ref().or(fresh.as_ref());
        let mut batch = Batch::default();
        batch.put(
            STORES,
            self.id.to_vec(),
            self.says(true, pair).map_err(failed)?,
        );
        if let Some(pair) = pair {
            let at = key(&[&self.id, &pair.ns_blind, &pair.key_blind]);
            batch.put(PAIRS, at, written(pair).map_err(failed)?);
        }
        self.write(batch).map_err(failed)
    }
}

/// **Take the file's pairs over**, up to the word that they are in use here. Each step can be the last one before the process ends.
fn take_over(here: &Here, file: &KeyFile, stage: Stage) -> Done<()> {
    copy(here, file).map_err(of_the_file)?;
    if bad("early") {
        here.in_use()?;
    }
    step("before the mark");
    if stage == Stage::InUse {
        file.mark(&here.id).map_err(of_the_file)?;
    }
    step("after the mark");
    if !bad("not_told") {
        here.in_use()?;
    }
    step("it is told");
    Ok(())
}

/// Make what is here the same as what the file has, and compare all of it. A copy from a call before can be of another state of the file.
fn copy(here: &Here, file: &KeyFile) -> Result<(), Refused> {
    file.is_whole()?;
    let store = here.s.store;
    let mut batch = Batch::default();
    batch.put(STORES, here.id.to_vec(), here.says(false, None)?);
    let (mut many, mut bytes, mut all) = (0, 0, HashSet::new());
    file.each(&mut |pair| {
        let (at, value) = (here.key_of(&pair)?, written(&pair)?);
        let same = matches!(store.fact(PAIRS, &at), Ok(Some(there)) if there == value);
        all.insert(at.clone());
        if !same && !((bad("short") || bad("short_unseen")) && at[95] % 16 == 0) {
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
        if !all.contains(&at) && !bad("stale") {
            batch.delete(PAIRS, at);
        }
    }
    here.write(batch)?;
    step("all are copied");

    let mut n = 0;
    file.each(&mut |pair| {
        let at = here.key_of(&pair)?;
        if !bad("short_unseen") && store.fact(PAIRS, &at)? != Some(written(&pair)?) {
            return Err(Refused::Differs("a sealed pair", hex::encode(&at[32..])));
        }
        n += 1;
        Ok(())
    })?;
    if !bad("short_unseen")
        && !bad("stale")
        && (under(store, PAIRS, &here.id)?.len(), all.len()) != (n, n)
    {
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

/// Empty the file. If that fails the store opens all the same, and the next open tries again.
fn empty(here: &Here, file: &KeyFile) {
    // a power cut could take what is here, and then the file is all there is
    if !bad("no_syncs") && here.s.store.durability() != Durability::Synced {
        tracing::warn!("the store's volume does not keep syncs, so a file of sealed pairs that was moved into it keeps them too");
        return;
    }
    if let Err(e) = file.empty(&here.id) {
        tracing::error!(error = %e, "a file of sealed pairs was moved and could not be emptied. They are sealed");
    }
}
