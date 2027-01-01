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
    places: |_| vec![],
};

// The lists of the audit's entries.
const CHAIN: u8 = 1;
const TAIL: u8 = 2;
const BY_TIME: u8 = 3;
const CLAIM: u8 = 4;
const BY_CORRELATION: u8 = 5;

// The lists of the leaves.
const LEAF_BY_INDEX: u8 = 1;
const LEAF_TAIL: u8 = 2;
const LEAF_OF_ENTRY: u8 = 3;

// The list of the heads.
const HEAD_TAIL: u8 = 1;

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

/// The last entry of a tenant's chain.
/// Where there is none, the chain starts: so that may be wrong where records were lost.
fn tail_of(store: &CegStore, tenant: &[u8; 32], absence: &Absence) -> Kept<Option<Row>> {
    let list = prefix(TAIL, tenant);
    let tail = first_place(store, spaces::AUDIT_LISTED, &list)?
        .and_then(|place| record_of(&AUDIT, store, &place).ok());
    if tail.is_none() {
        absence.may_lack("audit_chain_tail");
    }
    Ok(tail)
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
    crate::host::clock::now()
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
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
    let tail = tail_of(store, &tenant_hash(&entry.tenant_id), absence)?;
    if let Some(tail) = tail {
        let (prev_seq, prev_hash) = (tail.int("sequence_number")?, tail.bytes("entry_hash")?);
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
            let (store, _alone) = (s.store, s.lock());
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
        self.store("list_entries", move |store| {
            let list = prefix(BY_TIME, &tenant_hash(&filter.tenant_id));
            // an empty last id is "no cursor yet"
            let after = cursor.filter(|c| !c.last_id.is_empty());
            let from = match &after {
                Some(c) => [&list[..], &ord(!c.last_ts.timestamp_micros())].concat(),
                None => list.clone(),
            };
            let at = (
                filter.recorded_after.map(fmt_datetime),
                filter.recorded_before.map(fmt_datetime),
                after.map(|c| (fmt_datetime(c.last_ts), c.last_id)),
            );
            let (mut items, mut failed) = (Vec::new(), None);
            AUDIT.each_group_in(store, &list, &from, &mut |mut group| {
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
            })?;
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
        // a chain that is walked can lack entries, and then it breaks where it does not
        absence.may_lack("verify_chain");
        let to = match to_sequence {
            Some(n) if n < from_sequence => {
                return Err(Error::InvalidArgument(format!(
                    "to_sequence ({n}) < from_sequence ({from_sequence})"
                )))
            }
            Some(n) => n,
            None => {
                let (tenant, absence) = (tenant.clone(), absence.clone());
                self.store::<_, Error, _>("verify_chain", move |store| {
                    let tail = tail_of(store, &tenant_hash(&tenant), &absence)?;
                    Ok(tail.map_or(Ok(0), |row| row.int("sequence_number"))?)
                })
                .await?
            }
        };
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
        let mut next = from_sequence;
        while next <= to {
            let page = {
                let tenant = tenant.clone();
                self.store::<_, Error, _>("verify_chain", move |store| {
                    chain_page(store, &tenant_hash(&tenant), next, to)
                })
                .await?
            };
            let Some(last) = page.last() else { break };
            next = last.sequence_number.saturating_add(1);
            for entry in &page {
                walked += 1;
                match prior_seq {
                    None => {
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
                    Some(prev_n) => {
                        if entry.sequence_number != prev_n + 1 {
                            return Ok(brk(
                                walked,
                                entry.sequence_number,
                                ChainBreakReason::SequenceGap,
                                format!("expected {} got {}", prev_n + 1, entry.sequence_number),
                            ));
                        }
                        if let Some(ph) = &prior_hash {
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
        self.store("query_by_correlation_id", move |store| {
            let list = [
                &prefix(BY_CORRELATION, &tenant_hash(&tenant))[..],
                &tenant_hash(&correlation),
            ]
            .concat();
            let (mut items, mut failed) = (Vec::new(), None);
            AUDIT.each_in(store, &list, &list, &mut |row| {
                let when = text_of(&row, "recorded_at");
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
        self.store("next_chain_position", move |store| {
            let Some(tail) = tail_of(store, &tenant_hash(&tenant), &absence)? else {
                return Ok(crate::audit::service::ChainPosition {
                    next_sequence_number: 1,
                    prev_hash: GENESIS_PREV_HASH,
                });
            };
            let hash = tail.bytes("entry_hash")?;
            let prev_hash: [u8; 32] = hash.try_into().map_err(|_| {
                Error::Backend(format!(
                    "entry_hash column expected 32 bytes, got {}",
                    hash.len()
                ))
            })?;
            Ok(crate::audit::service::ChainPosition {
                next_sequence_number: tail.int("sequence_number")? + 1,
                prev_hash,
            })
        })
        .await
    }

    /// The tenants that have a chain, in the order of their names: what `SELECT DISTINCT tenant_id` gives on SQLite. Whoever
    /// walks the chains of all of them takes this for the list of chains, so a tenant that is left out would be a chain that
    /// nobody checks: a record that cannot be read is the error here, and is not passed over.
    pub async fn audit_tenants(&self) -> Result<Vec<String>, Error> {
        let absence = self.absence();
        self.store("audit_tenants", move |store| {
            let (mut names, mut from) = (vec![], vec![CHAIN]);
            // one look at each tenant: its first place, and then past all of its places
            while let Some(place) = store.facts(spaces::AUDIT_LISTED, &from, 1)?.pop() {
                if place.first() != Some(&CHAIN) || place.len() < 33 {
                    break;
                }
                let Ok(row) = record_of(&AUDIT, store, &place) else { from = [&place[..33], &[0xFF; 40][..], &[0]].concat(); continue; };
                names.push(row.text("tenant_id")?.to_owned());
                from = [&place[..33], &[0xFF; 40][..], &[0]].concat();
            }
            names.reverse();
            if names.is_empty() {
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
        self.store("current_sth", move |store| {
            let list = prefix(HEAD_TAIL, &tenant_hash(&tenant));
            let Some(place) = first_place(store, spaces::AUDIT_HEADS_LISTED, &list)? else {
                absence.may_lack("current_sth");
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
            if let Some(existing) = ACCORD_KEYS.get(store, &key).ok().flatten() {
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
            let mut batch = Batch::default();
            ACCORD_KEYS.put(store, &mut batch, &row)?;
            batch.write(store)?;
            Ok(crate::store::KeyRegistrationOutcome::Registered)
        })
        .await
    }
}

/// The entries of a tenant's chain from number `from` to number `to`, in order: at most one page.
fn chain_page(store: &CegStore, tenant: &[u8; 32], from: i64, to: i64) -> Res<Vec<AuditEntry>> {
    let list = prefix(CHAIN, tenant);
    let at = [&list[..], &ord(from)].concat();
    let mut entries = Vec::new();
    for place in store.facts(spaces::AUDIT_LISTED, &at, PAGE)? {
        let number = place
            .get(list.len()..list.len() + 8)
            .and_then(|n| <[u8; 8]>::try_from(n).ok())
            .map(|n| (u64::from_be_bytes(n) ^ (1 << 63)) as i64);
        match number {
            Some(n) if place.starts_with(&list) && n <= to => {
                entries.push(entry_of(&record_of(&AUDIT, store, &place)?)?);
            }
            _ => break,
        }
    }
    Ok(entries)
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

/// The number of leaves of a tenant, and the root of their tree (RFC 6962), worked out from the hashes in the leaves'
/// places: nothing is read but keys, and only the roots of the whole subtrees are kept.
fn tree_of(store: &CegStore, tenant: &[u8; 32]) -> Kept<(u64, [u8; 32])> {
    let list = prefix(LEAF_BY_INDEX, tenant);
    let (mut size, mut stack): (u64, Vec<(u32, [u8; 32])>) = (0, vec![]);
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
            size += 1;
            stack.push((0, hash));
            while let [.., (lower, left), (level, right)] = stack[..] {
                if lower != level {
                    break;
                }
                stack.truncate(stack.len() - 2);
                stack.push((level + 1, hash_node(&left, &right)));
            }
            Ok(true)
        },
    )?;
    let root = stack
        .into_iter()
        .rev()
        .map(|(_, h)| h)
        .reduce(|right, left| hash_node(&left, &right))
        .unwrap_or([0; 32]);
    Ok((size, root))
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
    /// The leaf of an entry, and the signed head over the tree: a no-op where the host has told no signer.
    async fn merkle_hook(&self, entry: &AuditEntry) -> Result<(), Error> {
        use crate::audit::merkle_store::sign_audit_head;
        let Some(signer) = self.merkle_signer() else {
            return Ok(());
        };
        let leaf = AuditLeaf::with_chain_event_id(entry.clone(), entry.sequence_number);
        let tenant = entry.tenant_id.clone();
        let (size, root) = {
            let tenant = tenant.clone();
            let absence = self.absence();
            self.statements("audit_merkle_append", move |s| {
                let (store, _alone) = (s.store, s.lock());
                append_leaf(store, &tenant, &leaf, &absence).map_err(Failed::from)
            })
            .await
            .map_err(|e: Error| Error::Merkle(format!("append: {e}")))?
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

/// Add a leaf to a tenant's tree: the next number, and the tree's size and root after it.
fn append_leaf(
    store: &CegStore,
    tenant: &str,
    leaf: &AuditLeaf,
    absence: &Absence,
) -> Result<(u64, [u8; 32]), Error> {
    let said = |e: ceg_store::Error| Error::Backend(format!("ceg: {e}"));
    let unread = |u: super::Unread| Error::Backend(format!("ceg: {}", u.0));
    let canonical = leaf
        .canonical_bytes()
        .map_err(|e| Error::Internal(e.to_string()))?;
    let leaf_serialized =
        serde_json::to_vec(leaf).map_err(|e| Error::Internal(format!("leaf serialize: {e}")))?;
    let tenant_h = tenant_hash(tenant);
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
        ));
    }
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
        None => {
            // the tree starts again where its leaves were lost
            absence.may_lack("audit_leaf_tail");
            0
        }
    };
    let mut row = Row::default();
    row.set("tenant_id", tenant)
        .set("leaf_index", index)
        .set("chain_event_id", leaf.chain_event_id)
        .set("leaf_hash", hash_leaf(&canonical).to_vec())
        .set("canonical_bytes", canonical)
        .set("leaf_serialized", leaf_serialized)
        .set("appended_at", current_timestamp());
    let mut batch = Batch::default();
    LEAVES.put(store, &mut batch, &row).map_err(said)?;
    batch.write(store).map_err(said)?;
    tree_of(store, &tenant_h).map_err(said)
}

/// Keep a signed head, the first one of its tree size: a second is ignored.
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
    if HEADS
        .has(store, &HEADS.at(&[tenant, &tree_size.to_string()]))
        .map_err(said)?
    {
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

/// The archives of the audit (`cirislens_audit_archives`) have no space yet.
const NO_AUDIT_ARCHIVE: &str =
    "this store keeps no archives of the audit: its entries are kept, but an archive has no place in it yet (CIRISPersist#1389)";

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
                    let page = |from, to| chain_page(store, &t, from, to).map_err(|_| ()).unwrap();
                    assert_eq!(page(1, i64::MAX).len(), PAGE);
                    assert_eq!(
                        page(1, i64::MAX).last().unwrap().sequence_number,
                        PAGE as i64
                    );
                    assert_eq!(page(PAGE as i64 + 1, i64::MAX).len(), PAGE);
                    assert_eq!(page(2 * PAGE as i64 + 1, i64::MAX).len(), 10);
                    assert_eq!(page(total + 1, i64::MAX).len(), 0);
                    assert_eq!(
                        page(5, 7)
                            .iter()
                            .map(|e| e.sequence_number)
                            .collect::<Vec<_>>(),
                        [5, 6, 7]
                    );
                    assert!(chain_page(store, &tenant_hash("nobody"), 1, 9)
                        .map_err(|_| ())
                        .unwrap()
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
}
