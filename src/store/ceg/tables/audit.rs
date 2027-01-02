//! The audit: an agent's chain of entries, its tree of leaves and signed heads, and the keys of the accord
//! ([`AuditService`](crate::audit::AuditService)).
//!
//! The tables are those of SQLite's `cirislens_audit_log`, `merkle_leaves`, `merkle_sth_log` and `accord_public_keys`,
//! with the same columns and values, so that a chain written there and copied row by row verifies here and goes on.
//!
//! **What SQLite promises, and this store does the same.** `record_entry` and `try_claim_event` read the chain's last
//! entry and write the next one under one lock (`BEGIN IMMEDIATE` there, the writers' lock here), so two writers never
//! get the same place: the second finds the tail moved and is refused with `ChainIntegrity`. `next_chain_position`
//! promises nothing once it has answered: it takes no lock, and a caller that stamps the place it was given can lose it.
//! The caller reads the place again and stamps again.
//!
//! **Reads that can be long go in pages.** `verify_chain` reads [`PAGE`] entries, checks them, and reads the next
//! ones. A head is the root of all leaves, and is worked out from the leaves' hashes in their keys, a few bytes at a
//! time, so no leaf is read and none is kept.
//!
//! **Where this differs from SQLite** is in the report of the part that wrote it: the archives of the audit have no
//! place here, and `archive_audit_range` and `lookup_audit_archive` still refuse by name.
use chrono::{DateTime, Utc};
use ciris_verify_core::transparency::{hash_node, SignedTreeHead, TransparencyLeaf};

use super::{micros, named, walk, Batch, Cell, Kept, KeyedBy, Row, Table};
use crate::audit::merkle_leaf::AuditLeaf;
use crate::audit::merkle_store::{hash_leaf, log_id_for_tenant, require_hybrid_sth};
use crate::audit::types::{
    AuditCursor, AuditEntry, AuditEventRef, AuditFilter, AuditListPage, ChainBreakReason,
    ChainVerification, ChainVerifyOutcome, CorrelationQuery, CORRELATION_QUERY_MAX_LIMIT,
};
use crate::audit::verify::{compute_entry_hash, stored_entry_instant_ms, verify_entry_signature};
use crate::audit::{Error, GENESIS_PREV_HASH};
use crate::federation::edition2::composite_verify::now_ms;
use crate::store::ceg::lost::Absence;
use crate::store::ceg::{spaces, CegBackend, CegStore, Failed};
use crate::ClaimResult;

type Res<T> = Result<T, Failed<Error>>;

/// So many entries are read at once.
const PAGE: usize = 256;

/// SQLite's `cirislens_audit_log`. Its lists, each for one tenant: the chain in order of its numbers, the chain from its
/// last entry back, the entries by their time (the later first), a claimed content hash, and the entries of one
/// correlation id.
pub(crate) const AUDIT: Table = Table {
    name: "cirislens_audit_log",
    rows: spaces::AUDIT,
    lists: spaces::AUDIT_LISTED,
    keyed_by: KeyedBy::Texts(&["entry_id"]),
    places: audit_places,
};

/// SQLite's `merkle_leaves`. Each place of the first list has the leaf's hash in its key, so that a root is worked out from keys.
pub(crate) const LEAVES: Table = Table {
    name: "merkle_leaves",
    rows: spaces::AUDIT_LEAVES,
    lists: spaces::AUDIT_LEAVES_LISTED,
    keyed_by: KeyedBy::Texts(&["tenant_id", "leaf_index"]),
    places: leaf_places,
};

/// SQLite's `merkle_sth_log`.
pub(crate) const HEADS: Table = Table {
    name: "merkle_sth_log",
    rows: spaces::AUDIT_HEADS,
    lists: spaces::AUDIT_HEADS_LISTED,
    keyed_by: KeyedBy::Texts(&["tenant_id", "tree_size"]),
    places: head_places,
};

/// SQLite's `accord_public_keys`.
pub(crate) const ACCORD_KEYS: Table = Table {
    name: "accord_public_keys",
    rows: spaces::ACCORD_KEYS,
    lists: spaces::ACCORD_KEYS_LISTED,
    keyed_by: KeyedBy::Texts(&["key_id"]),
    places: accord_key_places,
};

/// The one place of an accord key: the SHA-256 of its public key, in front of the record's key. Where the record cannot be read,
/// the place still tells whether a key given again is the same one.
fn accord_key_places(row: &Row) -> Vec<Vec<u8>> {
    match row.text("public_key_base64") {
        Ok(key) => vec![accord_key_place(key)],
        Err(_) => vec![],
    }
}

fn accord_key_place(public_key_base64: &str) -> Vec<u8> {
    use sha2::{Digest as _, Sha256};
    let mut place = vec![1];
    place.extend_from_slice(&Sha256::digest(public_key_base64.as_bytes()));
    place
}

// The lists of the audit's entries.
const CHAIN: u8 = 1;
const TAIL: u8 = 2;
const BY_TIME: u8 = 3;
const CLAIM: u8 = 4;
const BY_CORRELATION: u8 = 5;
/// The end of a chain, a fact of its own: its key is no longer than a record's (`put_right` leaves it). The value is the number of
/// the last entry and its hash.
const END: u8 = 6;

// The lists of the leaves.
const LEAF_BY_INDEX: u8 = 1;
const LEAF_TAIL: u8 = 2;
const LEAF_OF_ENTRY: u8 = 3;
/// The roots of the whole subtrees of a tenant's tree, a fact of its own (the key is as long as a record's key at most).
const LEAF_FRONTIER: u8 = 4;

// The list of the heads.
const HEAD_TAIL: u8 = 1;
/// Why a chain has no new heads, where its tree cannot be made again: a fact of its own.
const HEAD_WHY_NOT: u8 = 2;

/// A whole number in a key, so that keys are in the order of the numbers, the negative ones first.
fn ord(n: i64) -> [u8; 8] {
    (n as u64 ^ (1 << 63)).to_be_bytes()
}

fn tenant_hash(tenant: &str) -> [u8; 32] {
    named(&[tenant.as_bytes()])
}

fn prefix(kind: u8, tenant: &[u8; 32]) -> Vec<u8> {
    [&[kind][..], tenant].concat()
}

fn text_of<'a>(row: &'a Row, column: &str) -> &'a str {
    row.text_opt(column).ok().flatten().unwrap_or("")
}

fn int_of(row: &Row, column: &str) -> i64 {
    row.int_opt(column).ok().flatten().unwrap_or(0)
}

/// The correlation id of an entry, where its payload has one that is a text: what SQLite's `json_extract` compares.
fn correlation_of(row: &Row) -> Option<String> {
    let payload: serde_json::Value = serde_json::from_str(row.text_opt("payload").ok()??).ok()?;
    payload.get("correlation_id")?.as_str().map(str::to_owned)
}

fn audit_places(row: &Row) -> Vec<Vec<u8>> {
    let tenant = tenant_hash(text_of(row, "tenant_id"));
    let (seq, at) = (
        int_of(row, "sequence_number"),
        micros(row.text_opt("recorded_at").ok().flatten()),
    );
    let mut places = vec![
        [&prefix(CHAIN, &tenant)[..], &ord(seq)].concat(),
        [&prefix(TAIL, &tenant)[..], &ord(!seq)].concat(),
        [&prefix(BY_TIME, &tenant)[..], &ord(!at)].concat(),
    ];
    if let Some(Cell::Bytes(hash)) = row.cell("content_hash") {
        places.push([&[CLAIM][..], hash].concat());
    }
    if let Some(correlation) = correlation_of(row) {
        let head = prefix(BY_CORRELATION, &tenant);
        let of = tenant_hash(&correlation);
        places.push([&head[..], &of, &ord(!at), &ord(!seq)].concat());
    }
    places
}

fn leaf_places(row: &Row) -> Vec<Vec<u8>> {
    let tenant = tenant_hash(text_of(row, "tenant_id"));
    let (index, chain) = (int_of(row, "leaf_index"), int_of(row, "chain_event_id"));
    let hash = row.bytes_opt("leaf_hash").ok().flatten().unwrap_or(&[]);
    vec![
        [&prefix(LEAF_BY_INDEX, &tenant)[..], &ord(index), hash].concat(),
        [&prefix(LEAF_TAIL, &tenant)[..], &ord(!index)].concat(),
        [&prefix(LEAF_OF_ENTRY, &tenant)[..], &ord(chain)].concat(),
    ]
}

fn head_places(row: &Row) -> Vec<Vec<u8>> {
    let tenant = tenant_hash(text_of(row, "tenant_id"));
    vec![[
        &prefix(HEAD_TAIL, &tenant)[..],
        &ord(!int_of(row, "tree_size")),
    ]
    .concat()]
}

/// The first place of a list, as its key and the record's key.
fn first_place(
    store: &CegStore,
    space: ceg_store::types::Space,
    list: &[u8],
) -> Kept<Option<Vec<u8>>> {
    Ok(store
        .facts(space, list, 1)?
        .pop()
        .filter(|k| k.starts_with(list)))
}

/// The record that a place names. It is asked for by its key: a damaged one is an error and is not passed over.
fn record_of(table: &Table, store: &CegStore, place: &[u8]) -> Kept<Row> {
    let key = &place[place.len().saturating_sub(32)..];
    table
        .get(store, key)?
        .ok_or(ceg_store::Error::Invalid("a place without its record"))
}

/// Where a chain ends: the number of its last entry and that entry's hash.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct End {
    seq: i64,
    hash: [u8; 32],
}

/// The key of the end of a tenant's chain, and of what else is kept as a fact of a tenant: a key of 32 bytes.
fn own_key(kind: u8, tenant: &[u8; 32]) -> Vec<u8> {
    [&[kind][..], &tenant[..31]].concat()
}

fn end_value(seq: i64, hash: &[u8]) -> Vec<u8> {
    [&seq.to_be_bytes()[..], hash].concat()
}

fn is_unreadable(e: &ceg_store::Error) -> bool {
    matches!(
        e,
        ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)
    )
}

/// The end that its own fact says.
fn end_fact(store: &CegStore, tenant: &[u8; 32]) -> Kept<Option<End>> {
    let Some(v) = store.fact(spaces::AUDIT_LISTED, &own_key(END, tenant))? else {
        return Ok(None);
    };
    match (v.get(..8), v.get(8..)) {
        (Some(seq), Some(hash)) if v.len() == 40 => Ok(Some(End {
            seq: i64::from_be_bytes(seq.try_into().unwrap_or([0; 8])),
            hash: hash.try_into().unwrap_or([0; 32]),
        })),
        _ => Err(ceg_store::Error::Invalid("the end of a chain")),
    }
}

/// The end that the last entry says. One that cannot be read is the error.
fn end_of_entries(store: &CegStore, tenant: &[u8; 32]) -> Kept<Option<End>> {
    let list = prefix(TAIL, tenant);
    let Some(place) = first_place(store, spaces::AUDIT_LISTED, &list)? else {
        return Ok(None);
    };
    let row = record_of(&AUDIT, store, &place)?;
    let unread = |_| ceg_store::Error::Invalid("the last entry of a chain");
    let hash = row.bytes("entry_hash").map_err(unread)?;
    Ok(Some(End {
        seq: row.int("sequence_number").map_err(unread)?,
        hash: hash
            .try_into()
            .map_err(|_| ceg_store::Error::Invalid("the last entry of a chain"))?,
    }))
}

/// The end that the last leaf says, where there is one: its entry is in it.
fn end_of_leaves(store: &CegStore, tenant: &[u8; 32]) -> Option<End> {
    let list = prefix(LEAF_TAIL, tenant);
    let place = first_place(store, spaces::AUDIT_LEAVES_LISTED, &list).ok()??;
    let row = record_of(&LEAVES, store, &place).ok()?;
    let leaf: AuditLeaf = serde_json::from_slice(row.bytes("leaf_serialized").ok()?).ok()?;
    Some(End {
        seq: leaf.chain_event_id,
        hash: leaf.entry.entry_hash.as_slice().try_into().ok()?,
    })
}

/// The size of the newest head of a tenant, where one can be read.
fn size_of_newest_head(store: &CegStore, tenant: &[u8; 32]) -> Option<i64> {
    let list = prefix(HEAD_TAIL, tenant);
    let place = first_place(store, spaces::AUDIT_HEADS_LISTED, &list).ok()??;
    record_of(&HEADS, store, &place)
        .ok()?
        .int_opt("tree_size")
        .ok()?
}

/// **The end of a tenant's chain**: what the next entry follows. It is the highest of what the last entry, the end's own fact and,
/// where both are gone, the last leaf say, so that no number is given twice while any of them is there. An entry that cannot be
/// read does not stop the chain if its end is known. Where facts were lost every answer may be wrong, and is said to be.
fn chain_end(store: &CegStore, tenant: &[u8; 32], absence: &Absence) -> Kept<Option<End>> {
    if !super::rev_mut(21) {
        absence.may_lack("audit_chain_tail");
    }
    let (entries, fact) = (end_of_entries(store, tenant), end_fact(store, tenant));
    let (entries, fact) = match (entries, fact) {
        (Ok(e), Ok(f)) => (e, f),
        (Err(e), Ok(Some(f))) if is_unreadable(&e) && !super::rev_mut(6) => (None, Some(f)),
        (Ok(e), Err(f)) if is_unreadable(&f) => (e, None),
        (Err(e), _) | (_, Err(e)) => return Err(e),
    };
    let mut best = entries;
    // the last leaf has its entry in it: where facts were lost it is a third witness
    let leaf = if absence.sure() {
        None
    } else {
        end_of_leaves(store, tenant)
    };
    let fact = fact.filter(|_| !super::rev_mut(2));
    let leaf = leaf.filter(|_| !super::rev_mut(3));
    for other in [fact, leaf].into_iter().flatten() {
        match best {
            Some(b) if b.seq > other.seq => {}
            Some(b) if b.seq == other.seq && b.hash != other.hash && !super::rev_mut(4) => {
                return Err(ceg_store::Error::Invalid(
                    "the end of a chain and its last entry say two hashes",
                ));
            }
            _ => best = Some(other),
        }
    }
    // a head over more leaves than the chain has entries: entries were lost, and their hash is not known
    if let Some(size) = size_of_newest_head(store, tenant) {
        if size > best.map_or(0, |b| b.seq) && !super::rev_mut(5) {
            return Err(ceg_store::Error::Invalid(
                "a head of the tree is over more leaves than the chain has entries",
            ));
        }
    }
    Ok(best)
}

fn fmt_datetime(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

fn parse_datetime(s: &str) -> Result<DateTime<Utc>, Error> {
    let normalized = if s.contains('T') {
        s.to_owned()
    } else {
        format!("{}+00:00", s.replacen(' ', "T", 1))
    };
    DateTime::parse_from_rfc3339(&normalized)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| Error::Backend(format!("datetime parse: {e} (raw={s})")))
}

/// As SQLite's `CURRENT_TIMESTAMP` gives a time.
fn current_timestamp() -> String {
    let mut now = crate::host::clock::now();
    if super::rev_mut(26) {
        now += chrono::Duration::milliseconds(500);
    }
    if super::rev_mut(28) {
        now = Utc::now();
    }
    now.format("%Y-%m-%d %H:%M:%S").to_string()
}

fn row_of(entry: &AuditEntry, content_hash: Option<[u8; 32]>) -> Result<Row, Error> {
    let payload = serde_json::to_string(&entry.payload)
        .map_err(|e| Error::Internal(format!("payload serialize: {e}")))?;
    let mut row = Row::default();
    row.set("entry_id", entry.entry_id.as_str())
        .set("sequence_number", entry.sequence_number)
        .set("tenant_id", entry.tenant_id.as_str())
        .set("actor_id", entry.actor_id.as_str())
        .set("action_type", entry.action_type.as_str())
        .set("subject_kind", entry.subject_kind.as_str())
        .set("subject_id", entry.subject_id.as_str())
        .set("payload", payload)
        .set("prev_hash", entry.prev_hash.clone())
        .set("entry_hash", entry.entry_hash.clone())
        .set("recorded_at", fmt_datetime(entry.recorded_at))
        .set("signature", entry.signature.as_str())
        // the entry is signed by its actor
        .set("signing_key_id", entry.actor_id.as_str())
        .set("signature_verified", 1_i64)
        .set("persist_row_hash", entry.signature.as_str())
        .set("content_hash", content_hash.map(|h| h.to_vec()));
    Ok(row)
}

fn entry_of(row: &Row) -> Result<AuditEntry, Error> {
    let said = |u: super::Unread| Error::Backend(format!("ceg: {}", u.0));
    let text = |c: &str| row.text(c).map(str::to_owned).map_err(said);
    let payload = serde_json::from_str(row.text("payload").map_err(said)?)
        .map_err(|e| Error::Backend(format!("payload JSON decode: {e}")))?;
    Ok(AuditEntry {
        entry_id: text("entry_id")?,
        sequence_number: row.int("sequence_number").map_err(said)?,
        tenant_id: text("tenant_id")?,
        actor_id: text("actor_id")?,
        action_type: text("action_type")?,
        subject_kind: text("subject_kind")?,
        subject_id: text("subject_id")?,
        payload,
        prev_hash: row.bytes("prev_hash").map_err(said)?.to_vec(),
        entry_hash: row.bytes("entry_hash").map_err(said)?.to_vec(),
        recorded_at: parse_datetime(row.text("recorded_at").map_err(said)?)?,
        signature: text("signature")?,
    })
}

/// What `record_entry` and `try_claim_event` refuse before they look at the chain.
fn check_entry(entry: &AuditEntry) -> Result<(), Error> {
    if entry.sequence_number < 1 {
        return Err(Error::InvalidArgument(
            "sequence_number must be >= 1".into(),
        ));
    }
    if entry.tenant_id.is_empty() {
        return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
    }
    if entry.prev_hash.len() != 32 {
        return Err(Error::InvalidArgument(format!(
            "prev_hash must be 32 bytes, got {}",
            entry.prev_hash.len()
        )));
    }
    if entry.entry_hash.len() != 32 {
        return Err(Error::InvalidArgument(format!(
            "entry_hash must be 32 bytes, got {}",
            entry.entry_hash.len()
        )));
    }
    let derived = compute_entry_hash(entry)?;
    if derived.as_slice() != entry.entry_hash.as_slice() {
        return Err(Error::ChainIntegrity(
            "entry_hash mismatch: caller-claimed differs from canonical-bytes derivation".into(),
        ));
    }
    Ok(())
}

/// Whether an entry is the next one of its chain. Under the writers' lock.
fn check_place(store: &CegStore, entry: &AuditEntry, absence: &Absence) -> Res<()> {
    let end = chain_end(store, &tenant_hash(&entry.tenant_id), absence)?;
    if let Some(end) = end {
        let (prev_seq, prev_hash) = (end.seq, &end.hash[..]);
        if entry.sequence_number != prev_seq + 1 {
            return Err(Error::ChainIntegrity(format!(
                "sequence gap: expected {} but got {}",
                prev_seq + 1,
                entry.sequence_number
            ))
            .into());
        }
        if entry.prev_hash.as_slice() != prev_hash {
            return Err(Error::ChainIntegrity(format!(
                "prev_hash mismatch at sequence {} for tenant {}",
                entry.sequence_number, entry.tenant_id
            ))
            .into());
        }
    } else {
        if entry.sequence_number != 1 {
            return Err(Error::ChainIntegrity(format!(
                "first entry for tenant {} must have sequence_number=1, got {}",
                entry.tenant_id, entry.sequence_number
            ))
            .into());
        }
        // a bridge entry: the first of a chain that goes on from another
        if entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice() {
            tracing::info!(
                tenant_id = %entry.tenant_id,
                prev_hash_hex = %hex::encode(&entry.prev_hash),
                "audit chain bridge entry: non-zero prev_hash on sequence_number=1"
            );
        }
    }
    Ok(())
}

/// Write an entry. Under the writers' lock, after `check_place`.
fn put_entry(
    store: &CegStore,
    entry: &AuditEntry,
    content_hash: Option<[u8; 32]>,
    op: &str,
) -> Res<()> {
    let key = AUDIT.at(&[&entry.entry_id]);
    if AUDIT.has(store, &key)? {
        return Err(Error::Conflict(format!(
            "{op}: UNIQUE constraint failed: cirislens_audit_log.entry_id"
        ))
        .into());
    }
    let mut batch = Batch::default();
    AUDIT.put(store, &mut batch, &row_of(entry, content_hash)?)?;
    // the end of the chain is written in the commit of its entry
    if !super::rev_mut(1) {
        batch.put(
            spaces::AUDIT_LISTED,
            own_key(END, &tenant_hash(&entry.tenant_id)),
            end_value(entry.sequence_number, &entry.entry_hash),
        );
    }
    batch.write(store)?;
    Ok(())
}

impl CegBackend {
    // AuditService

    pub(crate) async fn record_entry(&self, entry: AuditEntry) -> Result<(), Error> {
        check_entry(&entry)?;
        // the entry's one composite, under its signer's live key at this node's now
        verify_entry_signature(self, &entry, now_ms()).await?;
        let (written, absence) = (entry.clone(), self.absence());
        self.statements::<_, Error, _>("record_entry", move |s| {
            let (store, _alone) = (s.store, (!super::rev_mut(23)).then(|| s.lock()));
            check_place(store, &written, &absence)?;
            put_entry(store, &written, None, "audit record insert")
        })
        .await?;
        // the chain is the source of truth and the tree is worked out from it
        self.merkle_hook(&entry).await
    }

    pub(crate) async fn list_entries(
        &self,
        filter: AuditFilter,
        cursor: Option<AuditCursor>,
        limit: i64,
    ) -> Result<AuditListPage, Error> {
        if filter.tenant_id.is_empty() {
            return Err(Error::InvalidArgument(
                "tenant_id is required (AV-51 — no cross-tenant reads)".into(),
            ));
        }
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "AuditCursor version {} unsupported (expected v1)",
                    cur.version
                )));
            }
        }
        let (limit_usize, absence) = (limit as usize, self.absence());
        self.listing::<_, Error, _>("list_entries", move |store| {
            let list = prefix(BY_TIME, &tenant_hash(&filter.tenant_id));
            // an empty last id is "no cursor yet"
            let after = cursor.clone().filter(|c| !c.last_id.is_empty());
            // the list starts at the later of the cursor and the time that it is bounded by, and stops at the earlier bound
            let mut from = list.clone();
            if let Some(c) = &after {
                from = [&list[..], &ord(!c.last_ts.timestamp_micros())].concat();
            }
            if let Some(before) = filter.recorded_before {
                if !super::rev_mut(13) {
                    from = from.max([&list[..], &ord(!before.timestamp_micros())].concat());
                }
                if super::rev_mut(15) {
                    from = from.max([&list[..], &ord(!before.timestamp_micros() + 1)].concat());
                }
            }
            let not_before = filter
                .recorded_after
                .filter(|_| !super::rev_mut(14))
                .map(|t| t.timestamp_micros());
            let at = (
                filter.recorded_after.map(fmt_datetime),
                filter.recorded_before.map(fmt_datetime),
                after.map(|c| (fmt_datetime(c.last_ts), c.last_id)),
            );
            let (mut items, mut failed) = (Vec::new(), None);
            AUDIT.serving("list_entries").each_group_in(
                store,
                &list,
                &from,
                &mut |mut group| {
                    // the list is from the later time to the earlier: it ends where the bound does
                    if let (Some(bound), Some(first)) = (not_before, group.first()) {
                        if micros(first.text_opt("recorded_at").ok().flatten()) < bound {
                            return Ok(false);
                        }
                    }
                    // the order of SQL's tie: by the id, the greater first
                    group.sort_by(|a, b| text_of(b, "entry_id").cmp(text_of(a, "entry_id")));
                    for row in group {
                        let when = text_of(&row, "recorded_at");
                        let is = |column: &str, wanted: &Option<String>| {
                            wanted.as_deref().is_none_or(|w| text_of(&row, column) == w)
                        };
                        let fits = is("action_type", &filter.action_type)
                            && is("actor_id", &filter.actor_id)
                            && is("subject_kind", &filter.subject_kind)
                            && is("subject_id", &filter.subject_id)
                            && at.0.as_deref().is_none_or(|a| when >= a)
                            && at.1.as_deref().is_none_or(|b| when <= b)
                            && at.2.as_ref().is_none_or(|(ts, id)| {
                                (when, text_of(&row, "entry_id")) < (ts.as_str(), id.as_str())
                            });
                        if !fits {
                            continue;
                        }
                        match entry_of(&row) {
                            Ok(entry) => items.push(entry),
                            Err(e) => {
                                failed = Some(e);
                                return Ok(false);
                            }
                        }
                        if items.len() == limit_usize {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;
            if let Some(e) = failed {
                return Err(e.into());
            }
            // a list that is not empty can lack entries too
            absence.may_lack("list_entries");
            let next_cursor = if items.len() == limit_usize {
                items
                    .last()
                    .map(|last| AuditCursor::from_trailing(last.recorded_at, last.entry_id.clone()))
            } else {
                None
            };
            Ok(AuditListPage { items, next_cursor })
        })
        .await
    }

    pub(crate) async fn verify_chain(
        &self,
        tenant_id: &str,
        from_sequence: i64,
        to_sequence: Option<i64>,
    ) -> Result<ChainVerification, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        if from_sequence < 1 {
            return Err(Error::InvalidArgument("from_sequence must be >= 1".into()));
        }
        let tenant = tenant_id.to_owned();
        let absence = self.absence();
        // a chain that is walked can lack entries, and then it says so, for every answer
        if !super::rev_mut(20) {
            absence.may_lack("verify_chain");
        }
        // where the chain ends, as far as the store knows
        let known = {
            let (tenant, absence) = (tenant.clone(), absence.clone());
            self.listing::<_, Error, _>("verify_chain", move |store| {
                match chain_end(store, &tenant_hash(&tenant), &absence) {
                    Ok(end) => Ok(end.map(|e| e.seq)),
                    // the walk finds what cannot be read; a head says at least how far the chain went
                    Err(e) if is_unreadable(&e) => {
                        Ok(size_of_newest_head(store, &tenant_hash(&tenant)))
                    }
                    Err(e) => Err(e.into()),
                }
            })
            .await?
        };
        let to = match to_sequence {
            Some(n) if n < from_sequence => {
                return Err(Error::InvalidArgument(format!(
                    "to_sequence ({n}) < from_sequence ({from_sequence})"
                )))
            }
            Some(n) => n,
            None => known.unwrap_or(0),
        };
        // the last entry that there must be: the one asked for, or the end of the chain if that is lower
        let last_wanted = known.map_or(to, |end| end.min(to));
        let brk = |walked: usize, at_sequence: i64, reason: ChainBreakReason, detail: String| {
            ChainVerification {
                tenant_id: tenant.clone(),
                from_sequence,
                to_sequence: to,
                entries_walked: walked,
                outcome: ChainVerifyOutcome::Break {
                    at_sequence,
                    reason,
                    detail,
                },
            }
        };
        let mut prior_hash: Option<Vec<u8>> = None;
        let mut prior_seq: Option<i64> = None;
        let mut walked = 0usize;
        // the place that the walk goes on from: the key of the last place read, and not a number
        let mut from_key = [
            &prefix(CHAIN, &tenant_hash(&tenant))[..],
            &ord(from_sequence),
        ]
        .concat();
        loop {
            let page = {
                let (tenant, from_key) = (tenant.clone(), from_key.clone());
                self.listing::<_, Error, _>("verify_chain", move |store| {
                    Ok(chain_page(store, &tenant_hash(&tenant), &from_key, to)?)
                })
                .await?
            };
            let (items, last_place) = page;
            let Some(last_place) = last_place else { break };
            from_key = [&last_place[..], &[0][..]].concat();
            if super::rev_mut(10) {
                let n = last_place[33..41].try_into().unwrap_or([0; 8]);
                let n = (u64::from_be_bytes(n) + 1).to_be_bytes();
                from_key = [&last_place[..33], &n[..]].concat();
            }
            if super::rev_mut(11) {
                prior_hash = None;
            }
            for item in &items {
                walked += 1;
                let (number, read) = match item {
                    Read::Entry(entry) => (entry.sequence_number, Some(&**entry)),
                    Read::Unread(number, _) => (*number, None),
                };
                match prior_seq {
                    None => {
                        // the first entry that is read is the first that was asked for
                        if number != from_sequence && !super::rev_mut(7) {
                            return Ok(brk(
                                walked,
                                number,
                                ChainBreakReason::SequenceGap,
                                format!("expected {from_sequence} got {number}"),
                            ));
                        }
                        if let Some(entry) = read {
                            if entry.sequence_number == 1
                                && entry.prev_hash.as_slice() != GENESIS_PREV_HASH.as_slice()
                            {
                                return Ok(brk(
                                    walked,
                                    1,
                                    ChainBreakReason::GenesisPrevHashNotZero,
                                    "genesis entry must have prev_hash = all zeros".into(),
                                ));
                            }
                        }
                    }
                    Some(prev_n) => {
                        if number != prev_n + 1 && !super::rev_mut(9) {
                            return Ok(brk(
                                walked,
                                number,
                                ChainBreakReason::SequenceGap,
                                format!("expected {} got {number}", prev_n + 1),
                            ));
                        }
                        if let (Some(entry), Some(ph)) = (read, &prior_hash) {
                            if entry.prev_hash.as_slice() != ph.as_slice() {
                                return Ok(brk(
                                    walked,
                                    entry.sequence_number,
                                    ChainBreakReason::PrevHashMismatch,
                                    format!(
                                        "prev_hash at seq {} did not match prior entry's entry_hash",
                                        entry.sequence_number
                                    ),
                                ));
                            }
                        }
                    }
                }
                let Some(entry) = read else {
                    // an entry that cannot be read is a break, as any other: the walk stops there
                    let Read::Unread(_, why) = item else { continue };
                    if super::rev_mut(12) {
                        prior_hash = None;
                        prior_seq = Some(number);
                        continue;
                    }
                    return Ok(brk(
                        walked,
                        number,
                        ChainBreakReason::EntryHashMismatch,
                        format!("entry at seq {number} cannot be read: {why}"),
                    ));
                };
                let derived = compute_entry_hash(entry)?;
                if derived.as_slice() != entry.entry_hash.as_slice() {
                    return Ok(brk(
                        walked,
                        entry.sequence_number,
                        ChainBreakReason::EntryHashMismatch,
                        format!(
                            "entry_hash at seq {} does not match canonical-bytes derivation",
                            entry.sequence_number
                        ),
                    ));
                }
                if let Err(e) =
                    verify_entry_signature(self, entry, stored_entry_instant_ms(entry)).await
                {
                    return Ok(brk(
                        walked,
                        entry.sequence_number,
                        ChainBreakReason::SignatureFailure,
                        format!("signature failed at seq {}: {e}", entry.sequence_number),
                    ));
                }
                prior_hash = Some(entry.entry_hash.clone());
                prior_seq = Some(entry.sequence_number);
            }
        }
        // the last entry that was read is the last that was asked for
        if last_wanted >= from_sequence && prior_seq != Some(last_wanted) && !super::rev_mut(8) {
            let at = prior_seq.map_or(from_sequence, |n| n + 1);
            return Ok(brk(
                walked,
                at,
                ChainBreakReason::SequenceGap,
                format!(
                    "expected {at}, and the chain goes on to {last_wanted}, but no entry was read"
                ),
            ));
        }
        Ok(ChainVerification {
            tenant_id: tenant.clone(),
            from_sequence,
            to_sequence: to,
            entries_walked: walked,
            outcome: ChainVerifyOutcome::Ok,
        })
    }

    pub(crate) async fn try_claim_event(
        &self,
        content_hash: [u8; 32],
        entry: AuditEntry,
        accessor: String,
    ) -> Result<ClaimResult<AuditEventRef>, Error> {
        // surfaced into tracing only: the actor is the identity
        let _ = accessor;
        check_entry(&entry)?;
        verify_entry_signature(self, &entry, now_ms()).await?;
        let (written, absence) = (entry.clone(), self.absence());
        let result = self
            .statements::<_, Error, _>("try_claim_event", move |s| {
                let (store, _alone) = (s.store, s.lock());
                let named_by = |row: &Row| -> Res<AuditEventRef> {
                    Ok(AuditEventRef {
                        entry_id: row.text("entry_id")?.to_owned(),
                        tenant_id: row.text("tenant_id")?.to_owned(),
                        sequence_number: row.int("sequence_number")?,
                    })
                };
                // already claimed: before the chain's checks
                let claimed = [&[CLAIM][..], &content_hash[..]].concat();
                if let Some(place) = first_place(store, spaces::AUDIT_LISTED, &claimed)? {
                    let row = record_of(&AUDIT, store, &place)?;
                    return Ok(ClaimResult::AlreadyClaimed(named_by(&row)?));
                }
                // a claim that was lost is claimed anew
                absence.may_lack("audit_claim");
                check_place(store, &written, &absence)?;
                // an entry id that is there is a collision that the insert ignores, and nothing is claimed
                if AUDIT.has(store, &AUDIT.at(&[&written.entry_id]))? {
                    return Err(Error::Conflict(
                        "try_claim_event: (tenant_id, sequence_number) already claimed by a different content_hash".into(),
                    )
                    .into());
                }
                put_entry(store, &written, Some(content_hash), "try_claim_event insert")?;
                Ok(ClaimResult::Stored(AuditEventRef {
                    entry_id: written.entry_id.clone(),
                    tenant_id: written.tenant_id.clone(),
                    sequence_number: written.sequence_number,
                }))
            })
            .await?;
        // only an entry that was stored has a leaf: the other one has its own
        if let ClaimResult::Stored(_) = &result {
            self.merkle_hook(&entry).await?;
        }
        Ok(result)
    }

    pub(crate) async fn query_by_correlation_id(
        &self,
        tenant_id: &str,
        correlation_id: &str,
        filter: CorrelationQuery,
    ) -> Result<Vec<AuditEntry>, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument(
                "tenant_id is required (AV-51 — no cross-tenant reads)".into(),
            ));
        }
        if correlation_id.is_empty() {
            // defined as no entries
            return Ok(Vec::new());
        }
        let limit = filter.limit.clamp(1, CORRELATION_QUERY_MAX_LIMIT);
        let (tenant, correlation) = (tenant_id.to_owned(), correlation_id.to_owned());
        let absence = self.absence();
        let (start, end) = (
            filter.time_window_start.map(fmt_datetime),
            filter.time_window_end.map(fmt_datetime),
        );
        let (start_at, end_at) = (
            filter.time_window_start.map(|t| t.timestamp_micros()),
            filter.time_window_end.map(|t| t.timestamp_micros()),
        );
        self.listing::<_, Error, _>("query_by_correlation_id", move |store| {
            let list = [
                &prefix(BY_CORRELATION, &tenant_hash(&tenant))[..],
                &tenant_hash(&correlation),
            ]
            .concat();
            // later first: it starts at the end of the window and stops at its start
            let from = match end_at {
                Some(end) => [&list[..], &ord(!end + i64::from(super::rev_mut(39)))].concat(),
                None => list.clone(),
            };
            let (mut items, mut failed) = (Vec::new(), None);
            AUDIT.each_in(store, &list, &from, &mut |row| {
                let when = text_of(&row, "recorded_at");
                if start_at.is_some_and(|s| micros(Some(when)) < s + i64::from(super::rev_mut(40)))
                {
                    return Ok(false);
                }
                if start.as_deref().is_none_or(|s| when >= s)
                    && end.as_deref().is_none_or(|e| when <= e)
                {
                    match entry_of(&row) {
                        Ok(entry) => items.push(entry),
                        Err(e) => {
                            failed = Some(e);
                            return Ok(false);
                        }
                    }
                }
                Ok(items.len() < limit)
            })?;
            absence.may_lack("query_by_correlation_id");
            match failed {
                Some(e) => Err(e.into()),
                None => Ok(items),
            }
        })
        .await
    }

    pub(crate) async fn next_chain_position(
        &self,
        tenant_id: &str,
    ) -> Result<crate::audit::service::ChainPosition, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        let (tenant, absence) = (tenant_id.to_owned(), self.absence());
        self.listing::<_, Error, _>("next_chain_position", move |store| {
            let Some(end) = chain_end(store, &tenant_hash(&tenant), &absence)? else {
                return Ok(crate::audit::service::ChainPosition {
                    next_sequence_number: 1,
                    prev_hash: GENESIS_PREV_HASH,
                });
            };
            Ok(crate::audit::service::ChainPosition {
                next_sequence_number: end.seq + 1,
                prev_hash: end.hash,
            })
        })
        .await
    }

    /// The tenants that have a chain, in the order of their names: what `SELECT DISTINCT tenant_id` gives on SQLite. Whoever
    /// walks the chains of all of them takes this for the list of chains, so a tenant that is left out would be a chain that
    /// nobody checks: a record that cannot be read is the error here, and is not passed over.
    pub async fn audit_tenants(&self) -> Result<Vec<String>, Error> {
        let absence = self.absence();
        self.listing::<_, Error, _>("audit_tenants", move |store| {
            let (mut names, mut from) = (vec![], vec![CHAIN]);
            // one look at each tenant: its first place, and then past all of its places
            while let Some(place) = store.facts(spaces::AUDIT_LISTED, &from, 1)?.pop() {
                if place.first() != Some(&CHAIN) || place.len() < 33 {
                    break;
                }
                let row = record_of(&AUDIT, store, &place)?;
                names.push(row.text("tenant_id")?.to_owned());
                from = [&place[..33], &[0xFF; 40][..], &[0]].concat();
            }
            names.sort_unstable();
            names.dedup();
            if names.is_empty() && !super::rev_mut(29) {
                // chains that were lost altogether leave no place to read
                absence.may_lack("audit_tenants");
            }
            Ok(names)
        })
        .await
    }

    pub(crate) async fn current_sth(
        &self,
        tenant_id: &str,
    ) -> Result<Option<SignedTreeHead>, Error> {
        if tenant_id.is_empty() {
            return Err(Error::InvalidArgument("tenant_id must be non-empty".into()));
        }
        let (tenant, absence) = (tenant_id.to_owned(), self.absence());
        self.listing::<_, Error, _>("current_sth", move |store| {
            let list = prefix(HEAD_TAIL, &tenant_hash(&tenant));
            // a chain whose tree cannot be made again says why it has no new heads
            if let Some(why) = store.fact(
                spaces::AUDIT_HEADS_LISTED,
                &own_key(HEAD_WHY_NOT, &tenant_hash(&tenant)),
            )? {
                return Err(Error::Merkle(format!(
                    "this chain has no new heads: {}",
                    String::from_utf8_lossy(&why)
                ))
                .into());
            }
            // the newest head may be older than the tree, where heads were lost: every answer says so
            if !super::rev_mut(22) {
                absence.may_lack("current_sth");
            }
            let Some(place) = first_place(store, spaces::AUDIT_HEADS_LISTED, &list)? else {
                return Ok(None);
            };
            let row = record_of(&HEADS, store, &place)?;
            Ok(Some(
                head_of(&tenant, &row).map_err(|e| Error::Merkle(format!("latest_sth: {e}")))?,
            ))
        })
        .await
    }

    // The keys of the accord

    /// Keep the key that an agent's traces and audit chain are checked with: `ON CONFLICT (key_id) DO NOTHING`, and a key that
    /// is there already is told as the same or as a rotation.
    pub async fn register_accord_public_key(
        &self,
        key_id: &str,
        public_key_base64: &str,
        algorithm: &str,
        description: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        added_by: Option<&str>,
    ) -> Result<crate::store::KeyRegistrationOutcome, crate::store::Error> {
        let (key_id, pubkey, algorithm) = (
            key_id.to_owned(),
            public_key_base64.to_owned(),
            algorithm.to_owned(),
        );
        let (description, added_by) = (description.map(str::to_owned), added_by.map(str::to_owned));
        let expires = expires_at.map(|t| t.to_rfc3339());
        let absence = self.absence();
        self.statements("register_accord_public_key", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let key = ACCORD_KEYS.at(&[&key_id]);
            let existing = match ACCORD_KEYS.get(store, &key) {
                Ok(existing) => existing,
                // a record that cannot be read: the same key given again makes it anew (its place has the key's hash), another is refused
                Err(e @ (ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_))) => {
                    let place = [accord_key_place(&pubkey), key.clone()].concat();
                    if store.fact(spaces::ACCORD_KEYS_LISTED, &place)?.is_none()
                        && !super::rev_mut(43)
                    {
                        return Err(e.into());
                    }
                    absence.may_lack("register_accord_public_key");
                    None
                }
                Err(e) => return Err(e.into()),
            };
            if let Some(existing) = existing {
                let stored = existing.text("public_key_base64")?;
                return Ok(crate::store::classify_key_registration(
                    false,
                    Some(stored),
                    &pubkey,
                ));
            }
            // a key that was lost is registered anew, and a rotation goes unnoticed
            absence.may_lack("register_accord_public_key");
            let mut row = Row::default();
            row.set("key_id", key_id.as_str())
                .set("public_key_base64", pubkey.as_str())
                .set("algorithm", algorithm.as_str())
                .set("description", description)
                .set("created_at", current_timestamp())
                .set("expires_at", expires)
                .set("added_by", added_by);
            if super::rev_mut(42) {
                row.set("created_at", crate::host::clock::now().to_rfc3339());
            }
            let mut batch = Batch::default();
            ACCORD_KEYS.put(store, &mut batch, &row)?;
            batch.write(store)?;
            Ok(crate::store::KeyRegistrationOutcome::Registered)
        })
        .await
    }
}

/// **At the move:** the facts that keep the end of each chain, made from the lines of the old table: for each tenant the line of the
/// highest number. The lines themselves go through [`AUDIT`]'s own `facts_of`.
pub(crate) fn end_facts_of_lines(
    lines: &[Row],
) -> Vec<(ceg_store::types::Space, Vec<u8>, Vec<u8>)> {
    let mut ends = std::collections::BTreeMap::<String, (i64, Vec<u8>)>::new();
    for line in lines {
        let (Some(tenant), Some(seq), Some(Cell::Bytes(hash))) = (
            line.text_opt("tenant_id").ok().flatten(),
            line.int_opt("sequence_number").ok().flatten(),
            line.cell("entry_hash"),
        ) else {
            continue;
        };
        if ends.get(tenant).is_none_or(|(n, _)| *n < seq) {
            ends.insert(tenant.to_owned(), (seq, hash.clone()));
        }
    }
    ends.into_iter()
        .map(|(tenant, (seq, hash))| {
            (
                spaces::AUDIT_LISTED,
                own_key(END, &tenant_hash(&tenant)),
                end_value(seq, &hash),
            )
        })
        .collect()
}

/// An entry of a chain as it is read: or the number of one that cannot be, and why.
enum Read {
    Entry(Box<AuditEntry>),
    Unread(i64, String),
}

/// The entries of a tenant's chain from the place `from` on, up to number `to`: at most one page, and the key of the last place.
fn chain_page(
    store: &CegStore,
    tenant: &[u8; 32],
    from: &[u8],
    to: i64,
) -> Kept<(Vec<Read>, Option<Vec<u8>>)> {
    let list = prefix(CHAIN, tenant);
    let (mut items, mut last) = (Vec::new(), None);
    for place in store.facts(spaces::AUDIT_LISTED, from, PAGE)? {
        let number = place
            .get(list.len()..list.len() + 8)
            .and_then(|n| <[u8; 8]>::try_from(n).ok())
            .map(|n| (u64::from_be_bytes(n) ^ (1 << 63)) as i64);
        match number {
            Some(n) if place.starts_with(&list) && n <= to => {
                let key = &place[place.len().saturating_sub(32)..];
                items.push(match AUDIT.get(store, key) {
                    Ok(Some(row)) => match entry_of(&row) {
                        Ok(entry) => Read::Entry(Box::new(entry)),
                        Err(e) => Read::Unread(n, e.to_string()),
                    },
                    Ok(None) => Read::Unread(n, "a place without its record".into()),
                    Err(e) if is_unreadable(&e) => Read::Unread(n, e.to_string()),
                    Err(e) => return Err(e),
                });
                last = Some(place);
            }
            _ => break,
        }
    }
    Ok((items, last))
}

/// A signed head as SQLite's `latest_sth` gives it.
fn head_of(tenant: &str, row: &Row) -> Result<SignedTreeHead, String> {
    let said = |u: super::Unread| u.0;
    let tree_size = row.int("tree_size").map_err(said)?;
    let root = row.bytes("root_hash").map_err(said)?;
    let signed_at =
        parse_datetime(row.text("signed_at").map_err(said)?).map_err(|e| e.to_string())?;
    let signature = row.bytes("signature_blob").map_err(said)?;
    crate::federation::sth_form::classify(signature)
        .map_err(|e| format!("sth signature deserialize: {e}"))?;
    let witness_signatures = crate::federation::sth_form::witnesses_from_json(
        row.text("witness_signatures").map_err(said)?,
    )
    .map_err(|e| format!("witness sigs deserialize: {e}"))?;
    Ok(SignedTreeHead {
        log_id: log_id_for_tenant(tenant),
        tree_size: u64::try_from(tree_size).unwrap_or(u64::MAX),
        root_hash: root
            .try_into()
            .map_err(|_| format!("root_hash column expected 32 bytes, got {}", root.len()))?,
        timestamp: crate::verify::utc::to_verify(signed_at).map_err(|e| e.to_string())?,
        signature: signature.to_vec(),
        witness_signatures,
    })
}

/// The roots of the whole subtrees of a tree, the left ones first (RFC 6962): each with its level.
type Peaks = Vec<(u32, [u8; 32])>;

/// Add a leaf's hash to the peaks.
fn push_leaf(peaks: &mut Peaks, hash: [u8; 32]) {
    peaks.push((0, hash));
    while let [.., (lower, left), (level, right)] = peaks[..] {
        if lower != level {
            break;
        }
        peaks.truncate(peaks.len() - 2);
        peaks.push((level + 1, hash_node(&left, &right)));
    }
}

/// The root of the tree of these peaks.
fn root_of(peaks: &Peaks) -> [u8; 32] {
    peaks
        .iter()
        .rev()
        .map(|(_, h)| *h)
        .reduce(|right, left| hash_node(&left, &right))
        .unwrap_or([0; 32])
}

/// The number of leaves of a tenant, and the peaks of their tree, worked out from the hashes in the leaves' places: nothing is read
/// but keys. A leaf that is missing in the numbers is the error.
fn peaks_from_keys(store: &CegStore, tenant: &[u8; 32]) -> Kept<(u64, Peaks)> {
    let list = prefix(LEAF_BY_INDEX, tenant);
    let (mut size, mut peaks): (u64, Peaks) = (0, vec![]);
    walk(
        store,
        spaces::AUDIT_LEAVES_LISTED,
        &list,
        &list,
        &mut |place| {
            let Some(hash) = place
                .get(list.len() + 8..list.len() + 40)
                .and_then(|h| <[u8; 32]>::try_from(h).ok())
            else {
                return Err(ceg_store::Error::Invalid("a place of a leaf"));
            };
            if place.get(list.len()..list.len() + 8) != Some(&ord(size as i64)[..]) {
                return Err(ceg_store::Error::Invalid("a leaf of the tree is missing"));
            }
            size += 1;
            push_leaf(&mut peaks, hash);
            Ok(true)
        },
    )?;
    Ok((size, peaks))
}

/// The peaks that a tenant's own fact keeps, and the number of leaves they are of. What it says is used only where it is of as many
/// leaves as the tree has.
fn frontier_fact(store: &CegStore, tenant: &[u8; 32]) -> Kept<Option<(u64, Peaks)>> {
    let Some(v) = store.fact(spaces::AUDIT_LEAVES_LISTED, &own_key(LEAF_FRONTIER, tenant))? else {
        return Ok(None);
    };
    let bad = || ceg_store::Error::Invalid("the peaks of a tree");
    let size = u64::from_be_bytes(v.get(..8).and_then(|s| s.try_into().ok()).ok_or_else(bad)?);
    let mut peaks = vec![];
    for one in v.get(8..).ok_or_else(bad)?.chunks(33) {
        let hash: [u8; 32] = one
            .get(1..)
            .and_then(|h| h.try_into().ok())
            .ok_or_else(bad)?;
        peaks.push((u32::from(one[0]), hash));
    }
    Ok(Some((size, peaks)))
}

fn frontier_value(size: u64, peaks: &Peaks) -> Vec<u8> {
    let mut v = size.to_be_bytes().to_vec();
    for (level, hash) in peaks {
        v.push(*level as u8);
        v.extend_from_slice(hash);
    }
    v
}

/// As the head's stored form has it: its instant must be whole microseconds.
fn is_of_substrate_resolution(sth: &SignedTreeHead) -> bool {
    use chrono::Timelike as _;
    crate::verify::utc::from_verify(sth.timestamp).is_ok_and(|t| {
        t.nanosecond()
            % 1_000_000_000
            % crate::federation::admission::CONSENT_INSTANT_RESOLUTION_NANOS
            == 0
    })
}

impl CegBackend {
    /// The leaf of an entry, and the signed head over the tree: a no-op where the host has told no signer, and where the tree of
    /// this chain cannot be made again (a leaf and its entry are lost): the entry is recorded all the same, and the head says why.
    async fn merkle_hook(&self, entry: &AuditEntry) -> Result<(), Error> {
        use crate::audit::merkle_store::sign_audit_head;
        let Some(signer) = self.merkle_signer() else {
            return Ok(());
        };
        let leaf = AuditLeaf::with_chain_event_id(entry.clone(), entry.sequence_number);
        let tenant = entry.tenant_id.clone();
        let appended = {
            let tenant = tenant.clone();
            let absence = self.absence();
            self.statements("audit_merkle_append", move |s| {
                let (store, _alone) = (s.store, (!super::rev_mut(24)).then(|| s.lock()));
                append_leaf(store, &tenant, &leaf, &absence)
            })
            .await
            .map_err(|e: Error| Error::Merkle(format!("append: {e}")))?
        };
        let Some((size, root)) = appended else {
            return Ok(());
        };
        let head = sign_audit_head(&signer, log_id_for_tenant(&tenant), size, root)
            .await
            .map_err(|e| Error::Merkle(format!("sign audit head: {e}")))?;
        self.statements("audit_merkle_store_head", move |s| {
            let (store, _alone) = (s.store, s.lock());
            store_head(store, &tenant, &head).map_err(Failed::from)
        })
        .await
        .map_err(|e: Error| Error::Merkle(format!("store_sth: {e}")))
    }
}

/// The row of a leaf.
fn leaf_row(tenant: &str, index: i64, leaf: &AuditLeaf) -> Result<Row, Error> {
    let canonical = leaf
        .canonical_bytes()
        .map_err(|e| Error::Internal(e.to_string()))?;
    let leaf_serialized =
        serde_json::to_vec(leaf).map_err(|e| Error::Internal(format!("leaf serialize: {e}")))?;
    let mut row = Row::default();
    row.set("tenant_id", tenant)
        .set("leaf_index", index)
        .set("chain_event_id", leaf.chain_event_id)
        .set("leaf_hash", hash_leaf(&canonical).to_vec())
        .set("canonical_bytes", canonical)
        .set("leaf_serialized", leaf_serialized)
        .set("appended_at", current_timestamp());
    Ok(row)
}

/// Make the leaves again that were lost, each from its entry: the leaf of number `i` is of the entry `base + i`. Nothing is written
/// if the tree that they make is not the one that the newest head is of. `Ok(Err(why))`: it cannot be made again.
fn mend_leaves(store: &CegStore, tenant: &str) -> Res<Result<(), String>> {
    let said = |e: ceg_store::Error| Failed::from(Error::Backend(format!("ceg: {e}")));
    let tenant_h = tenant_hash(tenant);
    let list = prefix(LEAF_BY_INDEX, &tenant_h);
    let mut present = std::collections::BTreeMap::<i64, [u8; 32]>::new();
    walk(
        store,
        spaces::AUDIT_LEAVES_LISTED,
        &list,
        &list,
        &mut |place| {
            let at = place
                .get(list.len()..list.len() + 8)
                .and_then(|n| <[u8; 8]>::try_from(n).ok())
                .map(|n| (u64::from_be_bytes(n) ^ (1 << 63)) as i64);
            let hash = place
                .get(list.len() + 8..list.len() + 40)
                .and_then(|h| <[u8; 32]>::try_from(h).ok());
            if let (Some(at), Some(hash)) = (at, hash) {
                present.insert(at, hash);
            }
            Ok(true)
        },
    )
    .map_err(said)?;
    let newest = size_of_newest_head(store, &tenant_h).unwrap_or(0);
    let expected = newest.max(present.keys().last().map_or(0, |i| i + 1));
    let missing: Vec<i64> = (0..expected).filter(|i| !present.contains_key(i)).collect();
    if missing.is_empty() {
        return Ok(Ok(()));
    }
    // where the numbers of the entries begin: what a leaf that is there says
    let base = match present.keys().next() {
        Some(j) => {
            let key = LEAVES.at(&[tenant, &j.to_string()]);
            let row = LEAVES.get(store, &key).map_err(said)?;
            match row.and_then(|r| r.int("chain_event_id").ok()) {
                Some(c) => c - j,
                None => return Ok(Err(format!("leaf {j} cannot be read"))),
            }
        }
        None => 1,
    };
    let mut hashes = present.clone();
    let mut remade = vec![];
    for i in missing {
        let seq = base + i;
        let place = first_place(
            store,
            spaces::AUDIT_LISTED,
            &[&prefix(CHAIN, &tenant_h)[..], &ord(seq)].concat(),
        )
        .map_err(said)?;
        let entry = place
            .and_then(|p| record_of(&AUDIT, store, &p).ok())
            .and_then(|row| entry_of(&row).ok());
        let Some(entry) = entry else {
            return Ok(Err(format!("leaf {i} and its entry {seq} are lost")));
        };
        let row = leaf_row(tenant, i, &AuditLeaf::with_chain_event_id(entry, seq))?;
        let Some(Cell::Bytes(hash)) = row.cell("leaf_hash") else {
            return Ok(Err(format!("leaf {i} has no hash")));
        };
        hashes.insert(i, hash.as_slice().try_into().unwrap_or([0; 32]));
        remade.push(row);
    }
    // the tree that they make is the one that the newest head is of
    if newest > 0 {
        let mut peaks = vec![];
        for i in 0..newest {
            push_leaf(&mut peaks, hashes[&i]);
        }
        let place = first_place(
            store,
            spaces::AUDIT_HEADS_LISTED,
            &prefix(HEAD_TAIL, &tenant_h),
        )
        .map_err(said)?;
        let head = place.and_then(|p| record_of(&HEADS, store, &p).ok());
        let root = head.as_ref().and_then(|h| h.bytes("root_hash").ok());
        if root != Some(&root_of(&peaks)[..]) && !super::rev_mut(17) {
            return Ok(Err(
                "the leaves that are made again are not those of the newest head".into(),
            ));
        }
    }
    let mut batch = Batch::default();
    for row in &remade {
        LEAVES.put(store, &mut batch, row).map_err(said)?;
    }
    let (mut peaks, mut size) = (vec![], 0_u64);
    for hash in hashes.values() {
        push_leaf(&mut peaks, *hash);
        size += 1;
    }
    batch.put(
        spaces::AUDIT_LEAVES_LISTED,
        own_key(LEAF_FRONTIER, &tenant_h),
        frontier_value(size, &peaks),
    );
    batch.write(store).map_err(said)?;
    Ok(Ok(()))
}

/// Add a leaf to a tenant's tree: the next number, and the tree's size and root after it. `None`: the tree cannot be kept for this
/// chain, and the head says why.
fn append_leaf(
    store: &CegStore,
    tenant: &str,
    leaf: &AuditLeaf,
    absence: &Absence,
) -> Result<Option<(u64, [u8; 32])>, Failed<Error>> {
    let said = |e: ceg_store::Error| Error::Backend(format!("ceg: {e}"));
    let unread = |e: super::Unread| Error::Backend(format!("ceg: {}", e.0));
    let tenant_h = tenant_hash(tenant);
    let why_not = own_key(HEAD_WHY_NOT, &tenant_h);
    if store
        .fact(spaces::AUDIT_HEADS_LISTED, &why_not)
        .map_err(said)?
        .is_some()
    {
        return Ok(None);
    }
    let of_entry = [
        &prefix(LEAF_OF_ENTRY, &tenant_h)[..],
        &ord(leaf.chain_event_id),
    ]
    .concat();
    if first_place(store, spaces::AUDIT_LEAVES_LISTED, &of_entry)
        .map_err(said)?
        .is_some()
    {
        return Err(Error::Conflict(
            "UNIQUE constraint failed: merkle_leaves.tenant_id, merkle_leaves.chain_event_id"
                .into(),
        )
        .into());
    }
    // where facts were lost, the leaves are made again before a new one goes on them
    if !absence.sure() && !super::rev_mut(16) {
        if let Err(why) = mend_leaves(store, tenant)? {
            let mut batch = Batch::default();
            if !super::rev_mut(18) {
                batch.put(spaces::AUDIT_HEADS_LISTED, why_not, why.into_bytes());
            }
            batch.write(store).map_err(said)?;
            return Ok(None);
        }
    }
    absence.may_lack("audit_leaf_tail");
    let index = match first_place(
        store,
        spaces::AUDIT_LEAVES_LISTED,
        &prefix(LEAF_TAIL, &tenant_h),
    )
    .map_err(said)?
    {
        Some(place) => {
            record_of(&LEAVES, store, &place)
                .map_err(said)?
                .int("leaf_index")
                .map_err(unread)?
                + 1
        }
        None => 0,
    };
    // the peaks that were kept are of as many leaves as there are, or they are worked out from the leaves' keys
    let mut peaks = match frontier_fact(store, &tenant_h) {
        Ok(Some((size, peaks))) if size as i64 == index || super::rev_mut(25) => peaks,
        _ => peaks_from_keys(store, &tenant_h).map_err(said)?.1,
    };
    let row = leaf_row(tenant, index, leaf)?;
    let hash: [u8; 32] = match row.cell("leaf_hash") {
        Some(Cell::Bytes(h)) => h.as_slice().try_into().unwrap_or([0; 32]),
        _ => [0; 32],
    };
    push_leaf(&mut peaks, hash);
    let size = index as u64 + 1;
    let mut batch = Batch::default();
    LEAVES.put(store, &mut batch, &row).map_err(said)?;
    batch.put(
        spaces::AUDIT_LEAVES_LISTED,
        own_key(LEAF_FRONTIER, &tenant_h),
        frontier_value(size, &peaks),
    );
    batch.write(store).map_err(said)?;
    Ok(Some((size, root_of(&peaks))))
}

/// Keep a signed head, the first one of its tree size: a second is ignored, if its root is the same.
fn store_head(store: &CegStore, tenant: &str, sth: &SignedTreeHead) -> Result<(), Error> {
    let said = |e: ceg_store::Error| Error::Backend(format!("ceg: {e}"));
    require_hybrid_sth(sth).map_err(|e| Error::Internal(e.to_string()))?;
    if !is_of_substrate_resolution(sth) {
        return Err(Error::Internal(
            "audit_sth_instant_finer_than_substrate: the head's signed instant carries sub-microsecond digits".into(),
        ));
    }
    let tree_size = i64::try_from(sth.tree_size)
        .map_err(|_| Error::Internal("tree_size exceeds i64 range".into()))?;
    if !sth.witness_signatures.is_empty() {
        return Err(Error::Internal(format!(
            "merkle_sth_log refuses {} witness cosignature(s): the audit plane has no trusted-witness roster to verify them against",
            sth.witness_signatures.len()
        )));
    }
    let signed_at = crate::verify::utc::from_verify(sth.timestamp)
        .map_err(|e| Error::Internal(e.to_string()))?;
    let key = HEADS.at(&[tenant, &tree_size.to_string()]);
    if let Some(there) = HEADS.get(store, &key).map_err(said)? {
        // a head of this size with another root is never passed over
        if there.bytes_opt("root_hash").ok().flatten() != Some(&sth.root_hash[..])
            && !super::rev_mut(19)
        {
            return Err(Error::Conflict(format!(
                "a head of tree size {tree_size} is kept with another root"
            )));
        }
        return Ok(());
    }
    let mut row = Row::default();
    row.set("tenant_id", tenant)
        .set("tree_size", tree_size)
        .set("root_hash", sth.root_hash.to_vec())
        .set("signed_at", fmt_datetime(signed_at))
        .set(
            "signer_key_id",
            crate::federation::sth_form::signer_column(&sth.signature),
        )
        .set("signature_blob", sth.signature.clone())
        .set("witness_signatures", "[]");
    let mut batch = Batch::default();
    HEADS.put(store, &mut batch, &row).map_err(said)?;
    batch.write(store).map_err(said)
}

// What the engine asks and no trait has: the archives of the audit have no place in this store yet.
impl CegBackend {
    pub(crate) async fn archive_audit_range(
        &self,
        from_ts: DateTime<Utc>,
        to_ts: DateTime<Utc>,
    ) -> Result<crate::retention::ArchiveHandle, crate::retention::RetentionError> {
        if from_ts >= to_ts {
            return Err(crate::retention::RetentionError::InvalidArgument(format!(
                "from_ts ({from_ts}) must be < to_ts ({to_ts})"
            )));
        }
        // not the empty archive that SQLite gives for a range without entries, and no cut of the chain without its archive
        Err(crate::retention::RetentionError::Backend(
            NO_AUDIT_ARCHIVE.into(),
        ))
    }

    pub(crate) async fn lookup_audit_archive(
        &self,
        archive_id: uuid::Uuid,
    ) -> Result<Option<Vec<u8>>, crate::retention::RetentionError> {
        let _ = archive_id;
        Err(crate::retention::RetentionError::Backend(
            NO_AUDIT_ARCHIVE.into(),
        ))
    }
}

/// The Agent keeps its trail whole: this store cuts no part of the audit chain out and keeps no archive of one. It is no lack
/// that will be made good, and a host that asks for an archive is told so.
const NO_AUDIT_ARCHIVE: &str =
    "this store keeps the audit chain whole and keeps no archives of it: nothing of the chain is cut out, and this refusal is permanent";

#[cfg(all(test, feature = "sqlite", feature = "ceg-under-test"))]
#[path = "rev_audit.rs"]
mod rev;

#[cfg(test)]
mod tests {
    #[cfg(feature = "sqlite")]
    mod with_sqlite {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;
        use rusqlite::types::ValueRef;

        use chrono::TimeZone as _;

        use super::super::*;
        use crate::audit::sqlite::SqliteAuditBackend;
        use crate::audit::verify::{entry_signing_preimage, truncate_to_micros};
        use crate::audit::AuditService as _;
        use crate::federation::edition2::fixture_switch::{key_record, kid, signing_key};
        use crate::federation::edition2::ingest::{put_statement, INGEST_TIER};
        use crate::store::sqlite::SqliteBackend;
        use crate::store::Backend as _;

        fn seal(seed: &str, mut e: AuditEntry) -> AuditEntry {
            e.actor_id = kid(seed);
            e.recorded_at = truncate_to_micros(e.recorded_at);
            e.signature = String::new();
            e.entry_hash = compute_entry_hash(&e).unwrap().to_vec();
            let preimage = entry_signing_preimage(&e).unwrap();
            e.signature = B64.encode(signing_key(seed).sign(&preimage).unwrap());
            e
        }

        fn entry(tenant: &str, seq: i64, prev: &[u8], id: &str) -> AuditEntry {
            AuditEntry {
                entry_id: id.into(),
                sequence_number: seq,
                tenant_id: tenant.into(),
                actor_id: String::new(),
                action_type: "act".into(),
                subject_kind: "task".into(),
                subject_id: format!("s{seq}"),
                payload: serde_json::json!({ "correlation_id": format!("c{}", seq % 2) }),
                prev_hash: prev.to_vec(),
                entry_hash: vec![],
                recorded_at: chrono::Utc::now() - chrono::Duration::seconds(30 - seq),
                signature: String::new(),
            }
        }

        /// The lines of a SQLite table as records, by the column's own type: what a move reads.
        fn lines(conn: &rusqlite::Connection, table: &str, order: &str) -> Vec<Row> {
            let mut stmt = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY {order}"))
                .unwrap();
            let names: Vec<String> = stmt.column_names().map(str::to_owned).collect();
            let rows = stmt.query_map([], |r| {
                let mut row = Row::default();
                for (i, n) in names.iter().enumerate() {
                    match r.get_ref(i)? {
                        ValueRef::Null => &mut row,
                        ValueRef::Integer(v) => row.set(n, v),
                        ValueRef::Real(v) => row.set(n, v),
                        ValueRef::Text(t) => row.set(n, std::str::from_utf8(t).unwrap()),
                        ValueRef::Blob(b) => row.set(n, b.to_vec()),
                    };
                }
                Ok(row)
            });
            rows.unwrap().collect::<Result<_, _>>().unwrap()
        }

        /// A chain that SQLite wrote, with its tree and its heads, copied line by line: it verifies here, and goes on.
        #[tokio::test(flavor = "multi_thread")]
        async fn a_chain_copied_line_by_line_verifies_and_goes_on() {
            let old = SqliteBackend::open_in_memory().await.unwrap();
            old.run_migrations().await.unwrap();
            let audit = SqliteAuditBackend::new(old.conn_handle());
            let signer = crate::federation::tier_ingest::test_support::local_signer("copied-heads");
            audit.set_merkle_signer(Some(signer.clone()));
            let new = CegBackend::open_in_memory().await.unwrap();
            new.set_merkle_signer(Some(signer));
            let seed = "copied-actor";
            for dir in [&old as &dyn crate::federation::FederationDirectory, &new] {
                put_statement(dir, &key_record(seed, &["user"]), None, INGEST_TIER)
                    .await
                    .unwrap();
            }
            let (mut prev, mut claimed) = (vec![0u8; 32], 0);
            for seq in 1..=5 {
                let e = seal(seed, entry("copy", seq, &prev, &format!("e{seq}")));
                prev = e.entry_hash.clone();
                if seq % 2 == 0 {
                    claimed += 1;
                    audit
                        .try_claim_event([seq as u8; 32], e, "w".into())
                        .await
                        .unwrap();
                } else {
                    audit.record_entry(e).await.unwrap();
                }
            }
            assert_eq!(claimed, 2);
            let conn = old.conn_handle();
            let (log, leaves, heads) = {
                let c = conn.lock();
                (
                    lines(&c, "cirislens_audit_log", "sequence_number"),
                    lines(&c, "merkle_leaves", "leaf_index"),
                    lines(&c, "merkle_sth_log", "tree_size"),
                )
            };
            assert_eq!((log.len(), leaves.len(), heads.len()), (5, 5, 5));
            assert!(
                log.iter()
                    .filter(|r| r.cell("content_hash").is_some())
                    .count()
                    == 2
            );
            let moved = log.clone();
            let (l, h) = (leaves.clone(), heads.clone());
            new.statements::<_, crate::store::Error, _>("copy", move |s| {
                let (store, _alone) = (s.store, s.lock());
                for (table, rows) in [(&AUDIT, &moved), (&LEAVES, &l), (&HEADS, &h)] {
                    for row in rows {
                        let mut batch = Batch::default();
                        table.put(store, &mut batch, row)?;
                        batch.write(store)?;
                        // what comes back is what went in, value by value
                        assert_eq!(table.get(store, &table.key_of(row)?)?.as_ref(), Some(row));
                    }
                }
                Ok(())
            })
            .await
            .unwrap();
            let walked = new.verify_chain("copy", 1, None).await.unwrap();
            let there = audit.verify_chain("copy", 1, None).await.unwrap();
            assert_eq!(walked.outcome, ChainVerifyOutcome::Ok);
            assert_eq!(format!("{walked:?}"), format!("{there:?}"));
            // the claims, the tail, the heads and the list are as they were
            let (p, q) = (
                new.next_chain_position("copy").await.unwrap(),
                audit.next_chain_position("copy").await.unwrap(),
            );
            assert_eq!(p, q);
            let (a, b) = (
                new.current_sth("copy").await.unwrap().unwrap(),
                audit.current_sth("copy").await.unwrap().unwrap(),
            );
            assert_eq!(
                (a.tree_size, a.root_hash, a.signature),
                (b.tree_size, b.root_hash, b.signature)
            );
            let e2 = seal(seed, entry("copy", 2, &[0; 32], "other"));
            assert!(matches!(
                new.try_claim_event([2; 32], e2, "w".into()).await.unwrap(),
                ClaimResult::AlreadyClaimed(r) if r.entry_id == "e2"
            ));
            let by_chain = new
                .query_by_correlation_id("copy", "c1", CorrelationQuery::default())
                .await
                .unwrap();
            assert_eq!(by_chain.len(), 3);
            // and it goes on, with a leaf and a head that follow the copied ones
            let next = seal(
                seed,
                entry("copy", p.next_sequence_number, &p.prev_hash, "e6"),
            );
            new.record_entry(next.clone()).await.unwrap();
            audit.record_entry(next).await.unwrap();
            assert_eq!(
                new.verify_chain("copy", 1, None)
                    .await
                    .unwrap()
                    .entries_walked,
                6
            );
            let (a, b) = (
                new.current_sth("copy").await.unwrap().unwrap(),
                audit.current_sth("copy").await.unwrap().unwrap(),
            );
            assert_eq!((a.tree_size, a.root_hash), (b.tree_size, b.root_hash));
            assert_eq!(a.tree_size, 6);
        }

        /// The root that the keys give is the RFC 6962 root, for every size.
        #[tokio::test]
        async fn the_root_from_the_keys_is_the_root_of_the_tree() {
            fn reference(leaves: &[[u8; 32]]) -> [u8; 32] {
                match leaves.len() {
                    0 => [0; 32],
                    1 => leaves[0],
                    n => {
                        let k = (1..n).rev().find(|k| k.is_power_of_two()).unwrap();
                        hash_node(&reference(&leaves[..k]), &reference(&leaves[k..]))
                    }
                }
            }
            let backend = CegBackend::open_in_memory().await.unwrap();
            backend
                .statements::<_, crate::store::Error, _>("tree", move |s| {
                    let (store, _alone) = (s.store, s.lock());
                    let tree_of = |store: &CegStore, t: &[u8; 32]| {
                        peaks_from_keys(store, t).map(|(n, p)| (n, root_of(&p)))
                    };
                    let mut leaves = vec![];
                    assert_eq!(tree_of(store, &tenant_hash("x"))?, (0, [0; 32]));
                    for n in 0..70_u8 {
                        let hash: [u8; 32] = hash_leaf(&[n]);
                        leaves.push(hash);
                        let mut row = Row::default();
                        row.set("tenant_id", "x")
                            .set("leaf_index", i64::from(n))
                            .set("chain_event_id", i64::from(n) + 1)
                            .set("leaf_hash", hash.to_vec());
                        let mut batch = Batch::default();
                        LEAVES.put(store, &mut batch, &row)?;
                        batch.write(store)?;
                        // another tenant's leaves are not in it
                        let mut other = row.clone();
                        other.set("tenant_id", "y");
                        let mut batch = Batch::default();
                        LEAVES.put(store, &mut batch, &other)?;
                        batch.write(store)?;
                        assert_eq!(
                            tree_of(store, &tenant_hash("x"))?,
                            (leaves.len() as u64, reference(&leaves)),
                            "{n}"
                        );
                    }
                    Ok(())
                })
                .await
                .unwrap();
        }

        /// A page is at most `PAGE` entries, from the number asked for, and stops at the number where it ends.
        #[tokio::test]
        async fn a_page_of_the_chain_is_bounded() {
            let backend = CegBackend::open_in_memory().await.unwrap();
            backend
                .statements::<_, crate::store::Error, _>("page", move |s| {
                    let (store, _alone) = (s.store, s.lock());
                    let total = PAGE as i64 * 2 + 10;
                    for seq in 1..=total {
                        let mut e = entry("p", seq, &[0; 32], &format!("p{seq}"));
                        e.entry_hash = vec![0; 32];
                        let mut batch = Batch::default();
                        AUDIT.put(store, &mut batch, &row_of(&e, None).unwrap())?;
                        batch.write(store)?;
                    }
                    let t = tenant_hash("p");
                    let at = |n: i64| [&prefix(CHAIN, &t)[..], &ord(n)].concat();
                    let page = |from: i64, to| {
                        chain_page(store, &t, &at(from), to)
                            .map_err(|_| ())
                            .unwrap()
                            .0
                            .into_iter()
                            .map(|r| match r {
                                Read::Entry(e) => e.sequence_number,
                                Read::Unread(n, _) => -n,
                            })
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(page(1, i64::MAX).len(), PAGE);
                    assert_eq!(*page(1, i64::MAX).last().unwrap(), PAGE as i64);
                    assert_eq!(page(PAGE as i64 + 1, i64::MAX).len(), PAGE);
                    assert_eq!(page(2 * PAGE as i64 + 1, i64::MAX).len(), 10);
                    assert_eq!(page(total + 1, i64::MAX).len(), 0);
                    assert_eq!(page(5, 7), [5, 6, 7]);
                    let nobody = [&prefix(CHAIN, &tenant_hash("nobody"))[..], &ord(1)].concat();
                    assert!(chain_page(store, &tenant_hash("nobody"), &nobody, 9)
                        .map_err(|_| ())
                        .unwrap()
                        .0
                        .is_empty());
                    Ok(())
                })
                .await
                .unwrap();
        }

        /// What a key of the accord keeps: the columns that SQLite's row has, its time as `CURRENT_TIMESTAMP` writes it and its
        /// expiry as `to_rfc3339` does, and a second registration of the key changes nothing.
        #[tokio::test]
        async fn an_accord_key_keeps_the_columns_of_its_row() {
            let backend = CegBackend::open_in_memory().await.unwrap();
            let expires = chrono::Utc.with_ymd_and_hms(2040, 1, 2, 3, 4, 5).unwrap();
            let said = backend
                .register_accord_public_key(
                    "k1",
                    "AAAA",
                    "Ed25519",
                    Some("d"),
                    Some(expires),
                    Some("me"),
                )
                .await
                .unwrap();
            assert_eq!(said, crate::store::KeyRegistrationOutcome::Registered);
            let said = backend
                .register_accord_public_key("k1", "BBBB", "Ed25519", None, None, None)
                .await
                .unwrap();
            assert!(matches!(
                said,
                crate::store::KeyRegistrationOutcome::RotationCollision { .. }
            ));
            backend
                .store::<_, crate::store::Error, _>("look", move |store| {
                    let row = ACCORD_KEYS.get(store, &ACCORD_KEYS.at(&["k1"]))?.unwrap();
                    let cols: Vec<_> = row.cells().map(|(c, _)| c.to_owned()).collect();
                    assert_eq!(
                        cols,
                        [
                            "added_by",
                            "algorithm",
                            "created_at",
                            "description",
                            "expires_at",
                            "key_id",
                            "public_key_base64"
                        ]
                    );
                    assert_eq!(row.text("public_key_base64")?, "AAAA");
                    assert_eq!(row.text("expires_at")?, "2040-01-02T03:04:05+00:00");
                    let made = row.text("created_at")?;
                    assert!(
                        chrono::NaiveDateTime::parse_from_str(made, "%Y-%m-%d %H:%M:%S").is_ok(),
                        "{made}"
                    );
                    Ok(())
                })
                .await
                .unwrap();
        }
    }

    /// A chain that lost entries, its end, or its leaves: what is said, and what the next entry gets.
    #[cfg(feature = "sqlite")]
    mod losses {
        use base64::engine::general_purpose::STANDARD as B64;
        use base64::Engine as _;

        use super::super::*;
        use crate::audit::verify::{entry_signing_preimage, truncate_to_micros};
        use crate::federation::edition2::fixture_switch::{key_record, kid, signing_key};
        use crate::federation::edition2::ingest::{put_statement, INGEST_TIER};
        use crate::store::ceg::for_tests;

        const SEED: &str = "loss-actor";

        fn seal(mut e: AuditEntry) -> AuditEntry {
            e.actor_id = kid(SEED);
            e.recorded_at = truncate_to_micros(e.recorded_at);
            e.signature = String::new();
            e.entry_hash = compute_entry_hash(&e).unwrap().to_vec();
            let preimage = entry_signing_preimage(&e).unwrap();
            e.signature = B64.encode(signing_key(SEED).sign(&preimage).unwrap());
            e
        }

        fn entry(seq: i64, prev: &[u8], id: &str) -> AuditEntry {
            AuditEntry {
                entry_id: id.into(),
                sequence_number: seq,
                tenant_id: "t".into(),
                actor_id: String::new(),
                action_type: "act".into(),
                subject_kind: "task".into(),
                subject_id: format!("s{seq}"),
                payload: serde_json::json!({ "n": seq }),
                prev_hash: prev.to_vec(),
                entry_hash: vec![],
                recorded_at: chrono::Utc::now() - chrono::Duration::seconds(30 - seq),
                signature: String::new(),
            }
        }

        async fn next(b: &CegBackend, id: &str) -> AuditEntry {
            let p = b.next_chain_position("t").await.unwrap();
            seal(entry(p.next_sequence_number, &p.prev_hash, id))
        }

        /// A chain of six with heads, then these facts lost, and the store opened again.
        async fn lost(
            entries: &[i64],
            end: bool,
            leaves: &[i64],
        ) -> (CegBackend, Vec<u8>, tempfile::TempDir) {
            lost_with(true, entries, end, leaves).await
        }

        /// The same, for a chain with no heads at all where `signed` is false: the end's fact is then the only witness.
        async fn lost_with(
            signed: bool,
            entries: &[i64],
            end: bool,
            leaves: &[i64],
        ) -> (CegBackend, Vec<u8>, tempfile::TempDir) {
            let folder = tempfile::tempdir().unwrap();
            let b = CegBackend::open(folder.path()).await.unwrap();
            if signed {
                b.set_merkle_signer(Some(
                    crate::federation::tier_ingest::test_support::local_signer("loss-heads"),
                ));
            }
            put_statement(&b, &key_record(SEED, &["user"]), None, INGEST_TIER)
                .await
                .unwrap();
            for i in 1..=6 {
                b.record_entry(next(&b, &format!("e{i}")).await)
                    .await
                    .unwrap();
            }
            let hash6 = b.next_chain_position("t").await.unwrap().prev_hash.to_vec();
            let (entries, leaves) = (entries.to_vec(), leaves.to_vec());
            b.statements::<_, crate::store::Error, _>("lose", move |s| {
                let (store, _alone) = (s.store, s.lock());
                let mut batch = Batch::default();
                for n in &entries {
                    assert!(AUDIT.delete(store, &mut batch, &AUDIT.at(&[&format!("e{n}")]))?);
                }
                for i in &leaves {
                    assert!(LEAVES.delete(
                        store,
                        &mut batch,
                        &LEAVES.at(&["t", &i.to_string()])
                    )?);
                }
                if end {
                    batch.delete(spaces::AUDIT_LISTED, own_key(END, &tenant_hash("t")));
                }
                batch.write(store)?;
                Ok(())
            })
            .await
            .unwrap();
            drop(b);
            for_tests::say_facts_were_lost(folder.path()).unwrap();
            let b = CegBackend::open(folder.path()).await.unwrap();
            if signed {
                b.set_merkle_signer(Some(
                    crate::federation::tier_ingest::test_support::local_signer("loss-heads"),
                ));
            }
            (b, hash6, folder)
        }

        fn told(b: &CegBackend, read: &str) -> bool {
            b.news()
                .answers
                .iter()
                .any(|a| a.read == read && a.given > 0)
        }

        fn breaks(v: &ChainVerification) -> Option<(i64, ChainBreakReason)> {
            match &v.outcome {
                ChainVerifyOutcome::Break {
                    at_sequence,
                    reason,
                    ..
                } => Some((*at_sequence, *reason)),
                ChainVerifyOutcome::Ok => None,
            }
        }

        /// Where the chain went on: the number of the next entry and its `prev_hash` are those of the last entry there was.
        async fn goes_on(b: &CegBackend, hash6: &[u8]) {
            let p = b.next_chain_position("t").await.unwrap();
            assert_eq!(p.next_sequence_number, 7);
            assert_eq!(p.prev_hash.as_slice(), hash6);
            assert!(told(b, "audit_chain_tail"));
            b.record_entry(next(b, "e7").await).await.unwrap();
            assert_eq!(
                b.next_chain_position("t")
                    .await
                    .unwrap()
                    .next_sequence_number,
                8
            );
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn the_last_entry_is_lost() {
            let (b, h6, _f) = lost(&[6], false, &[]).await;
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), Some((6, ChainBreakReason::SequenceGap)));
            assert!(told(&b, "verify_chain"));
            goes_on(&b, &h6).await;
        }

        /// With no heads there is no leaf to say where the chain ended: the end's fact alone does, and the chain goes on from it.
        #[tokio::test(flavor = "multi_thread")]
        async fn the_end_fact_alone_knows_the_end_of_a_chain_with_no_heads() {
            let (b, h6, _f) = lost_with(false, &[5, 6], false, &[]).await;
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), Some((5, ChainBreakReason::SequenceGap)));
            goes_on(&b, &h6).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn the_last_three_are_lost() {
            let (b, h6, _f) = lost(&[4, 5, 6], false, &[]).await;
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), Some((4, ChainBreakReason::SequenceGap)));
            // and against a number that was asked for
            let v = b.verify_chain("t", 1, Some(6)).await.unwrap();
            assert_eq!(breaks(&v), Some((4, ChainBreakReason::SequenceGap)));
            goes_on(&b, &h6).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn the_end_fact_is_lost() {
            let (b, h6, _f) = lost(&[], true, &[]).await;
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), None);
            assert!(told(&b, "verify_chain"));
            goes_on(&b, &h6).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn the_last_entry_and_the_end_fact_are_lost() {
            // the last leaf has its entry in it
            let (b, h6, _f) = lost(&[6], true, &[]).await;
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), Some((6, ChainBreakReason::SequenceGap)));
            goes_on(&b, &h6).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn the_first_entry_is_lost() {
            let (b, h6, _f) = lost(&[1], false, &[]).await;
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), Some((2, ChainBreakReason::SequenceGap)));
            let v = b.verify_chain("t", 2, None).await.unwrap();
            assert_eq!(breaks(&v), None);
            goes_on(&b, &h6).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn every_entry_is_lost() {
            let (b, h6, _f) = lost(&[1, 2, 3, 4, 5, 6], false, &[]).await;
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), Some((1, ChainBreakReason::SequenceGap)));
            goes_on(&b, &h6).await;
        }

        #[tokio::test(flavor = "multi_thread")]
        async fn every_entry_and_every_leaf_and_the_end_are_lost() {
            // heads are over six leaves, and nothing says what the last entry was: no place is given
            let (b, _h6, _f) = lost(&[1, 2, 3, 4, 5, 6], true, &[0, 1, 2, 3, 4, 5]).await;
            b.next_chain_position("t")
                .await
                .expect_err("no place without the hash");
            assert!(told(&b, "audit_chain_tail"));
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!(breaks(&v), Some((1, ChainBreakReason::SequenceGap)));
        }

        /// Eight writers for one place, many times: one wins each time, and the chain is whole. Take the writers' lock out of
        /// `record_entry` and this is red.
        #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
        async fn eight_writers_for_one_place_have_one_winner() {
            let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
            put_statement(&*b, &key_record(SEED, &["user"]), None, INGEST_TIER)
                .await
                .unwrap();
            for round in 0..40 {
                let p = b.next_chain_position("t").await.unwrap();
                let gate = std::sync::Arc::new(tokio::sync::Barrier::new(8));
                let tasks: Vec<_> = (0..8)
                    .map(|n| {
                        let e = seal(entry(
                            p.next_sequence_number,
                            &p.prev_hash,
                            &format!("r{round}-{n}"),
                        ));
                        let (b, gate) = (b.clone(), gate.clone());
                        tokio::spawn(async move {
                            gate.wait().await;
                            b.record_entry(e).await.is_ok()
                        })
                    })
                    .collect();
                let mut won = 0;
                for t in tasks {
                    won += usize::from(t.await.unwrap());
                }
                assert_eq!(won, 1, "round {round}");
            }
            let v = b.verify_chain("t", 1, None).await.unwrap();
            assert_eq!((v.entries_walked, breaks(&v)), (40, None));
        }

        /// Eight writers of leaves at once: none is lost and none fails. Take the lock out of the leaf's append and this is red.
        #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
        async fn eight_writers_of_leaves_lose_none() {
            let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
            b.set_merkle_signer(Some(
                crate::federation::tier_ingest::test_support::local_signer("loss-heads"),
            ));
            let gate = std::sync::Arc::new(tokio::sync::Barrier::new(8));
            let tasks: Vec<_> = (0..8_i64)
                .map(|n| {
                    let (b, gate) = (b.clone(), gate.clone());
                    tokio::spawn(async move {
                        let mut failed = 0;
                        for round in 0..20 {
                            let e =
                                seal(entry(1 + n + 8 * round, &[0; 32], &format!("l{round}-{n}")));
                            gate.wait().await;
                            failed += usize::from(b.merkle_hook(&e).await.is_err());
                        }
                        failed
                    })
                })
                .collect();
            let mut failed = 0;
            for t in tasks {
                failed += t.await.unwrap();
            }
            assert_eq!(failed, 0);
            let t = tenant_hash("t");
            let (size, _) = b
                .listing::<_, crate::store::Error, _>("look", move |store| {
                    Ok(peaks_from_keys(store, &t)?)
                })
                .await
                .unwrap();
            assert_eq!(size, 160);
            assert_eq!(b.current_sth("t").await.unwrap().unwrap().tree_size, 160);
        }

        /// At the move the end of each chain is made from the lines: the highest number of a tenant, in whatever order they come.
        #[test]
        fn the_ends_are_made_from_the_lines_at_the_move() {
            let line = |tenant: &str, seq: i64, hash: u8| {
                let mut row = Row::default();
                row.set("tenant_id", tenant)
                    .set("sequence_number", seq)
                    .set("entry_hash", vec![hash; 32]);
                row
            };
            let lines = [
                line("a", 2, 2),
                line("b", 1, 9),
                line("a", 3, 3),
                line("a", 1, 1),
            ];
            let mut ends = end_facts_of_lines(&lines);
            ends.sort();
            let mut want = vec![
                (
                    spaces::AUDIT_LISTED,
                    own_key(END, &tenant_hash("a")),
                    end_value(3, &[3; 32]),
                ),
                (
                    spaces::AUDIT_LISTED,
                    own_key(END, &tenant_hash("b")),
                    end_value(1, &[9; 32]),
                ),
            ];
            want.sort();
            assert_eq!(ends, want);
        }

        /// A lost leaf is made again from its entry, and the next head follows from the tree that there was.
        #[tokio::test(flavor = "multi_thread")]
        async fn a_lost_leaf_is_made_again() {
            let (b, _h6, _f) = lost(&[], false, &[2]).await;
            let before = b.current_sth("t").await.unwrap().unwrap();
            assert_eq!(before.tree_size, 6);
            b.record_entry(next(&b, "e7").await).await.unwrap();
            let after = b.current_sth("t").await.unwrap().unwrap();
            assert_eq!(after.tree_size, 7);
            let (size, peaks) = {
                let t = tenant_hash("t");
                b.listing::<_, crate::store::Error, _>("look", move |store| {
                    Ok(peaks_from_keys(store, &t)?)
                })
                .await
                .unwrap()
            };
            assert_eq!((size, root_of(&peaks)), (7, after.root_hash));
        }

        /// A leaf and its entry both lost: no new heads, the entry is recorded all the same, and the head says why.
        #[tokio::test(flavor = "multi_thread")]
        async fn a_leaf_and_its_entry_lost_leave_no_heads() {
            let (b, _h6, _f) = lost(&[3], false, &[2]).await;
            b.record_entry(next(&b, "e7").await)
                .await
                .expect("the entry is recorded");
            let said = b.current_sth("t").await.expect_err("it says why");
            assert!(said.to_string().contains("no new heads"), "{said}");
        }

        /// A head of one size is never passed over with another root.
        #[tokio::test(flavor = "multi_thread")]
        async fn a_head_of_one_size_with_another_root_is_refused() {
            let (b, _h6, _f) = lost(&[], false, &[]).await;
            let sth = b.current_sth("t").await.unwrap().unwrap();
            let mut other = sth.clone();
            other.root_hash = [7; 32];
            b.statements::<_, Error, _>("again", move |s| {
                let (store, _alone) = (s.store, s.lock());
                store_head(store, "t", &other).map_err(Failed::from)
            })
            .await
            .expect_err("another root");
        }
    }
}
