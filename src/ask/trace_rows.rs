//! **The traces this node holds as signed rows**, read as summaries.
//!
//! A trace another node shared arrives as its signed row (`trace:complete:v1`)
//! and its blob. Nothing writes `trace_events` from them, so a scorer that
//! reads that table finds nothing on the node that should score. Here the
//! summary is made from the row and its blob: the trace is taken out of the
//! blob, decomposed in memory ([`crate::store::decompose`]) and folded by the
//! paths of [`crate::trace_summary_contract`], the contract the two SQL
//! backends derive their `SELECT` from.
//!
//! - [`shared_traces`]: a page of the held trace rows, in the order in which
//!   this node first held them, then by row id.
//! - [`shared_traces_state`]: how many such rows are held and when the newest
//!   came. It reads no blob and no row: an index of the held rows is kept by
//!   the store's generation and moved on by the change log.
//! - [`rows_of_trace`]: every held signed row that carries one trace id.
//!
//! Whether a row is good is not decided here. A row the Kernel's reads say is
//! withdrawn is left out; one that is erased is left out; a row whose past is
//! not all held, or whose proof is not held yet, is named with its reason.
//! A trace kept only locally ([`crate::Engine::keep_trace_local`]) has no row
//! and is in none of these.
//!
//! The summary's fields follow the SQLite projection value by value
//! ([`summarize`]); what it does not reproduce is in [`summarize`]'s words.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use ciris_verify_core::cde::Value;
use sha2::{Digest, Sha256};

use super::blobs::BlobPlaneError;
use super::rows::{self, load_row, Loaded};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::Generation;
use crate::federation::{BlobStorage, FederationDirectory};
use crate::read::TraceSummary;
use crate::schema::CompleteTrace;
use crate::store::types::TraceEventRow;
use crate::trace_summary_contract::{summary_fields, Agg};

/// The most rows one page holds.
pub const MOST_PER_PAGE: usize = 1000;

/// Why a trace row could not be read.
#[derive(Debug, thiserror::Error)]
pub enum TraceRowsError {
    /// A held-row read failed.
    #[error("trace rows: row read: {0}")]
    Rows(Box<rows::Error>),
    /// A directory read failed.
    #[error("trace rows: directory: {0}")]
    Directory(Box<crate::federation::Error>),
    /// The byte store failed.
    #[error("trace rows: blob plane: {0}")]
    Blobs(Box<BlobPlaneError>),
    /// The limit is outside `1..=`[`MOST_PER_PAGE`], or a window is upside down.
    #[error("trace rows: {0}")]
    InvalidArgument(String),
    /// A cursor that is not one this door gave.
    #[error("trace rows: cursor: {0}")]
    InvalidCursor(String),
}

impl From<rows::Error> for TraceRowsError {
    fn from(e: rows::Error) -> Self {
        Self::Rows(Box::new(e))
    }
}

impl From<crate::federation::Error> for TraceRowsError {
    fn from(e: crate::federation::Error) -> Self {
        Self::Directory(Box::new(e))
    }
}

impl From<BlobPlaneError> for TraceRowsError {
    fn from(e: BlobPlaneError) -> Self {
        Self::Blobs(Box::new(e))
    }
}

/// Which rows a page reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedTracesFilter {
    /// One agent, by its identity reference (the row's `iss`); `None`: all.
    pub agent: Option<String>,
    /// Rows this node first held at or after this instant.
    pub held_from: Option<DateTime<Utc>>,
    /// Rows this node first held before this instant.
    pub held_to: Option<DateTime<Utc>>,
}

/// A place in the order: the instant this node first held a row (µs), then the
/// row id. Good after new rows came: they come after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedTraceCursor {
    /// The instant this node first held the last row of the page, POSIX µs.
    pub held_at_us: i64,
    /// That row.
    pub row_id: RowId,
}

impl SharedTraceCursor {
    /// The cursor as text a host can carry: `v1:{µs}:{row id hex}`.
    #[must_use]
    pub fn to_token(&self) -> String {
        format!("v1:{}:{}", self.held_at_us, self.row_id.hex())
    }

    /// The cursor of [`Self::to_token`].
    ///
    /// # Errors
    /// [`TraceRowsError::InvalidCursor`].
    pub fn from_token(token: &str) -> Result<Self, TraceRowsError> {
        let bad = |why: &str| TraceRowsError::InvalidCursor(format!("{why}: {token:?}"));
        let mut parts = token.splitn(3, ':');
        if parts.next() != Some("v1") {
            return Err(bad("not version v1"));
        }
        let held_at_us = parts
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| bad("no instant"))?;
        let bytes = parts
            .next()
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| bad("no row id"))?;
        Ok(Self {
            held_at_us,
            row_id: RowId(bytes),
        })
    }
}

/// Why a held trace row has no summary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnreadKind {
    /// The row states the digest of its blob and this node does not hold the
    /// bytes yet.
    BlobNotHeld,
    /// This node holds the bytes and may not read them: a sealed blob with no
    /// grant this node can open, or bytes that are not inline.
    BlobNotReadable,
    /// The bytes do not match the row (their digest, the trace they hold).
    BlobMismatch,
    /// The bytes are no trace this node can read (not JSON, not a complete
    /// trace, no components, or a shape the decomposition refuses).
    TraceUnreadable,
    /// The row names no blob, or no `trace_id`.
    RowMalformed,
    /// The signer's key is not held yet, so no statement of the row is proven.
    RowNotProven,
    /// The row cannot be presented as one row yet.
    RowNotPresentable,
    /// A withdrawal names the row and the Kernel's reading waits on a row this
    /// node does not hold: neither withdrawn nor not.
    WithdrawalWaits,
}

/// A held trace row that has no summary, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unread {
    /// The kind.
    pub kind: UnreadKind,
    /// The reason, in words.
    pub reason: String,
}

/// What a page says of one row.
#[derive(Clone, Debug, PartialEq)]
pub enum SharedTraceRead {
    /// The summary, with the fields and the rules of the one from
    /// `trace_events`.
    Summary(Box<TraceSummary>),
    /// No summary, and why.
    Unread(Unread),
}

/// One held trace row of a page.
#[derive(Clone, Debug, PartialEq)]
pub struct SharedTrace {
    /// The row id.
    pub row_id: RowId,
    /// The agent's identity reference (the row's `iss`); `None` for a row whose
    /// statements are not proven here, when the page was not asked for one agent.
    pub agent_identity_ref: Option<String>,
    /// When this node first held the row.
    pub first_held_at: DateTime<Utc>,
    /// The trace id the row states, where it states one.
    pub trace_id: Option<String>,
    /// The summary, or why there is none.
    pub read: SharedTraceRead,
}

/// One page of [`shared_traces`].
#[derive(Clone, Debug, PartialEq)]
pub struct SharedTracesPage {
    /// The rows, in the order of the first holding, then by row id.
    pub items: Vec<SharedTrace>,
    /// The place to go on from; `None` when nothing is left after this page.
    pub next_cursor: Option<SharedTraceCursor>,
}

/// What [`shared_traces_state`] says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedTracesState {
    /// How many `trace:complete:v1` rows are held, withdrawn ones and ones
    /// that cannot be read included: a page leaves out what is withdrawn.
    pub held: u64,
    /// When this node first held the newest of them.
    pub newest_first_held_at: Option<DateTime<Utc>>,
}

/// One signed row that carries a trace id ([`rows_of_trace`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowOfTrace {
    /// The row id.
    pub row_id: RowId,
    /// The family the row states.
    pub family: String,
    /// Every held statement of the row, as received, by statement id.
    pub statements: Vec<Vec<u8>>,
}

// ---- the index -------------------------------------------------------------

#[derive(Clone, Debug)]
struct Entry {
    first_held_us: i64,
    trace_id: Option<String>,
    complete: bool,
}

/// The held rows of the trace family, as of one generation of the store.
#[derive(Clone, Debug, Default)]
struct Index {
    at: Option<Generation>,
    rows: BTreeMap<RowId, Entry>,
    /// `(first held µs, row id)` of the `trace:complete:v1` rows.
    order: BTreeSet<(i64, RowId)>,
    by_trace: BTreeMap<String, BTreeSet<RowId>>,
}

impl Index {
    fn put(&mut self, id: RowId, entry: Option<Entry>) {
        if let Some(old) = self.rows.remove(&id) {
            self.order.remove(&(old.first_held_us, id));
            if let Some(t) = old.trace_id {
                if let Some(s) = self.by_trace.get_mut(&t) {
                    s.remove(&id);
                    if s.is_empty() {
                        self.by_trace.remove(&t);
                    }
                }
            }
        }
        let Some(e) = entry else { return };
        if e.complete {
            self.order.insert((e.first_held_us, id));
        }
        if let Some(t) = &e.trace_id {
            self.by_trace.entry(t.clone()).or_default().insert(id);
        }
        self.rows.insert(id, e);
    }
}

/// The indexes kept, newest first. Each is the state of one store at one
/// generation; a store's change log says which one to move on.
static INDEXES: Mutex<Vec<Arc<Index>>> = Mutex::new(Vec::new());
const INDEXES_KEPT: usize = 8;

fn kept() -> Vec<Arc<Index>> {
    INDEXES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

fn keep(next: &Arc<Index>, base: Option<&Arc<Index>>) {
    let mut all = INDEXES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(b) = base {
        all.retain(|i| !Arc::ptr_eq(i, b));
    }
    all.insert(0, next.clone());
    all.truncate(INDEXES_KEPT);
}

/// Test support: forget every kept index.
#[doc(hidden)]
pub fn forget_kept_for_tests() {
    INDEXES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// Review only.
#[doc(hidden)]
pub fn kept_for_review() -> Vec<(u64, Vec<String>)> {
    kept()
        .iter()
        .map(|i| {
            (
                i.at.map_or(0, |g| g.seq),
                i.by_trace.keys().cloned().collect(),
            )
        })
        .collect()
}

fn us_of(t: DateTime<Utc>) -> i64 {
    t.timestamp_micros()
}

fn at_us(us: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(us).unwrap_or_default()
}

fn family() -> &'static str {
    crate::ingest::TRACE_FAMILY_ID
}

/// One row as the index keeps it, `None` where it is gone or no trace row.
async fn entry_of<D>(dir: &D, id: &RowId) -> Result<Option<Entry>, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(first_held_us) = dir.edition2_first_held_us(id).await? else {
        return Ok(None);
    };
    let held = dir.edition2_voices(id).await?;
    let Some(row) = held.iter().find_map(|b| rows::decode_statement(b).ok()) else {
        return Ok(None);
    };
    if row.family != family() {
        return Ok(None);
    }
    let text = |m: &str| {
        row.payload
            .get_text(m)
            .and_then(Value::as_text)
            .map(str::to_owned)
    };
    Ok(Some(Entry {
        first_held_us,
        trace_id: text("trace_id"),
        complete: text("dimension").as_deref() == Some(crate::ingest::TRACE_COMPLETE_DIMENSION),
    }))
}

async fn build<D>(dir: &D, at: Option<Generation>) -> Result<Index, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let mut index = Index {
        at,
        ..Index::default()
    };
    for id in dir.edition2_rows_of_family(family()).await? {
        let e = entry_of(dir, &id).await?;
        index.put(id, e);
    }
    Ok(index)
}

async fn advance<D>(
    dir: &D,
    base: &Index,
    head: Generation,
    changed: &[RowId],
) -> Result<Index, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let mut next = base.clone();
    next.at = Some(head);
    for id in changed {
        let e = entry_of(dir, id).await?;
        next.put(*id, e);
    }
    Ok(next)
}

/// The index of the store's present generation: the one kept when nothing
/// changed, the kept one moved on by the change log, or a new one.
async fn index_of<D>(dir: &D) -> Result<Arc<Index>, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(g) = dir.edition2_generation().await? else {
        return Ok(Arc::new(build(dir, None).await?));
    };
    let known = kept();
    if let Some(i) = known.iter().find(|i| i.at.as_ref() == Some(&g)) {
        return Ok(i.clone());
    }
    for base in &known {
        let Some(at) = base.at.as_ref() else { continue };
        if let Some((head, ids)) = dir.edition2_changed_since(at).await? {
            let next = Arc::new(advance(dir, base, head, &ids).await?);
            keep(&next, Some(base));
            return Ok(next);
        }
    }
    let fresh = Arc::new(build(dir, Some(g)).await?);
    keep(&fresh, None);
    Ok(fresh)
}

// ---- the three reads -------------------------------------------------------

/// **How many trace rows are held and when the newest came.** One generation
/// read when nothing changed; no blob and no row is read.
///
/// # Errors
/// [`TraceRowsError`].
pub async fn shared_traces_state<D>(dir: &D) -> Result<SharedTracesState, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let index = index_of(dir).await?;
    Ok(SharedTracesState {
        held: index.order.len() as u64,
        newest_first_held_at: index.order.last().map(|(us, _)| at_us(*us)),
    })
}

/// **Every held signed row that carries `trace_id`**, with its family and its
/// statements as received. No judgement of the row is made: a withdrawn row
/// is here too.
///
/// # Errors
/// [`TraceRowsError`].
pub async fn rows_of_trace<D>(dir: &D, trace_id: &str) -> Result<Vec<RowOfTrace>, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let index = index_of(dir).await?;
    let mut out = Vec::new();
    for id in index.by_trace.get(trace_id).into_iter().flatten() {
        let statements = dir.edition2_voices(id).await?;
        let Some(row) = statements
            .iter()
            .find_map(|b| rows::decode_statement(b).ok())
        else {
            continue;
        };
        out.push(RowOfTrace {
            row_id: *id,
            family: row.family,
            statements,
        });
    }
    Ok(out)
}

/// **A page of the trace rows this node holds**, as summaries.
///
/// The order is the instant this node first held the row, then the row id. A
/// row whose blob is not held, may not be read or does not match is named with
/// its reason ([`SharedTraceRead::Unread`]), never left out. A row that is
/// withdrawn or erased is left out.
///
/// # Errors
/// [`TraceRowsError::InvalidArgument`] for a limit outside
/// `1..=`[`MOST_PER_PAGE`] or a window that ends before it begins; the reads'.
pub async fn shared_traces<D>(
    dir: &D,
    filter: &SharedTracesFilter,
    cursor: Option<&SharedTraceCursor>,
    limit: usize,
) -> Result<SharedTracesPage, TraceRowsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    if !(1..=MOST_PER_PAGE).contains(&limit) {
        return Err(TraceRowsError::InvalidArgument(format!(
            "limit must be in 1..={MOST_PER_PAGE}, got {limit}"
        )));
    }
    if let (Some(from), Some(to)) = (filter.held_from, filter.held_to) {
        if to < from {
            return Err(TraceRowsError::InvalidArgument(
                "held_to is before held_from".into(),
            ));
        }
    }
    let index = index_of(dir).await?;
    let of_agent: Option<BTreeSet<RowId>> = match &filter.agent {
        Some(agent) => Some(
            rows::rows_about_in_family(
                dir,
                &ciris_verify_core::namespace_match::family_id(family()),
                agent,
            )
            .await?
            .into_iter()
            .collect(),
        ),
        None => None,
    };
    let floor = (filter.held_from.map_or(i64::MIN, us_of), RowId([0; 32]));
    let start = match cursor {
        Some(c) => Bound::Excluded((c.held_at_us, c.row_id)),
        None => Bound::Included(floor),
    };
    let to = filter.held_to.map(us_of);
    // A cursor before the window begins still starts at the window.
    let start = match (&start, cursor) {
        (Bound::Excluded(c), Some(_)) if *c < floor => Bound::Included(floor),
        _ => start,
    };
    let mut items = Vec::new();
    let mut last: Option<(i64, RowId)> = None;
    let mut more = false;
    for (us, id) in index.order.range((start, Bound::Unbounded)) {
        if to.is_some_and(|t| *us >= t) {
            break;
        }
        if items.len() == limit {
            more = true;
            break;
        }
        last = Some((*us, *id));
        if of_agent.as_ref().is_some_and(|a| !a.contains(id)) {
            continue;
        }
        if let Some(item) = read_one(dir, id, *us, filter.agent.as_deref()).await? {
            items.push(item);
        }
    }
    let next_cursor = match (more, last) {
        (true, Some((held_at_us, row_id))) => Some(SharedTraceCursor { held_at_us, row_id }),
        _ => None,
    };
    Ok(SharedTracesPage { items, next_cursor })
}

fn unread(kind: UnreadKind, reason: impl Into<String>) -> SharedTraceRead {
    SharedTraceRead::Unread(Unread {
        kind,
        reason: reason.into(),
    })
}

/// One row of a page: `None` where it is left out.
async fn read_one<D>(
    dir: &D,
    id: &RowId,
    held_us: i64,
    asked_agent: Option<&str>,
) -> Result<Option<SharedTrace>, TraceRowsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let named = |agent: Option<String>, trace_id: Option<String>, read: SharedTraceRead| {
        Some(SharedTrace {
            row_id: *id,
            agent_identity_ref: agent,
            first_held_at: at_us(held_us),
            trace_id,
            read,
        })
    };
    let p = match load_row(dir, id).await? {
        Loaded::Row(p) => p,
        Loaded::Absent | Loaded::Object { .. } => return Ok(None),
        Loaded::Unproven { .. } => {
            return Ok(named(
                asked_agent.map(str::to_owned),
                None,
                unread(
                    UnreadKind::RowNotProven,
                    "no statement of the row is proven: its signer's key is not held",
                ),
            ))
        }
        Loaded::NotPresentable { error, .. } => {
            return Ok(named(
                asked_agent.map(str::to_owned),
                None,
                unread(UnreadKind::RowNotPresentable, error.to_string()),
            ))
        }
    };
    let text = |m: &str| {
        p.payload
            .as_ref()
            .and_then(|pl| pl.get_text(m))
            .and_then(Value::as_text)
            .map(str::to_owned)
    };
    if text("dimension").as_deref() != Some(crate::ingest::TRACE_COMPLETE_DIMENSION) {
        return Ok(None);
    }
    let iss = p
        .voices
        .first()
        .map_or_else(|| p.signer.clone(), |v| v.iss.clone());
    if asked_agent.is_some_and(|a| a != iss) {
        return Ok(None);
    }
    // Erased (a tombstone or a kept stub), or taken down whole.
    if super::withdrawals::erased(dir, id).await?
        || super::takedown::down(dir, id, p.payload.as_ref())
            .await?
            .is_some()
    {
        return Ok(None);
    }
    let trace_id = text("trace_id");
    match super::withdrawals::withdrawn_held(dir, &p).await? {
        Ok(Some(_)) => return Ok(None),
        Ok(None) => {}
        Err(_) => {
            return Ok(named(
                Some(iss),
                trace_id,
                unread(
                    UnreadKind::WithdrawalWaits,
                    "a withdrawal names the row and a row its reading needs is not held",
                ),
            ))
        }
    }
    let read = match read_summary(dir, &p, &iss, held_us).await? {
        Ok(s) => SharedTraceRead::Summary(Box::new(s)),
        Err(u) => SharedTraceRead::Unread(u),
    };
    Ok(named(Some(iss), trace_id, read))
}

/// The summary of a proven trace row, or why there is none.
async fn read_summary<D>(
    dir: &D,
    p: &crate::present::PRow,
    iss: &str,
    held_us: i64,
) -> Result<Result<TraceSummary, Unread>, TraceRowsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let no = |kind, reason: String| Ok(Err(Unread { kind, reason }));
    let Some(payload) = p.payload.as_ref() else {
        return no(UnreadKind::RowMalformed, "the row has no payload".into());
    };
    if payload
        .get_text("trace_id")
        .and_then(Value::as_text)
        .is_none()
    {
        return no(
            UnreadKind::RowMalformed,
            "the row states no trace_id".into(),
        );
    }
    let Some(sha) = super::blobs::trace_body_stated(p) else {
        return no(
            UnreadKind::RowMalformed,
            "the row states no blob (manifest.content_hash)".into(),
        );
    };
    let held = match dir.get_blob(&sha).await.map_err(BlobPlaneError::Store)? {
        Some(crate::federation::BlobBody::Inline(b)) => b,
        Some(_) => {
            return no(
                UnreadKind::BlobNotReadable,
                "the bytes are held, and not inline".into(),
            )
        }
        None => {
            return no(
                UnreadKind::BlobNotHeld,
                format!("the blob sha256:{} is not held here", hex::encode(sha)),
            )
        }
    };
    let digest: [u8; 32] = Sha256::digest(&held).into();
    if digest != sha {
        return no(
            UnreadKind::BlobMismatch,
            "the bytes held do not hash to the digest the row states".into(),
        );
    }
    let plain = if crate::ingest::is_sealed_trace_blob(&held) {
        match open_sealed(dir, &sha, &held).await? {
            Ok(b) => b,
            Err(why) => return no(UnreadKind::BlobNotReadable, why),
        }
    } else {
        held
    };
    let raw = match crate::ingest::parse_trace_blob(&plain) {
        Ok(v) => v,
        Err(e) => return no(UnreadKind::TraceUnreadable, e.to_string()),
    };
    let mut trace: CompleteTrace = match serde_json::from_value(raw) {
        Ok(t) => t,
        Err(e) => return no(UnreadKind::TraceUnreadable, format!("not a trace: {e}")),
    };
    if let Err(e) = crate::ingest::check_trace_row_members(payload, &trace) {
        return no(UnreadKind::BlobMismatch, e.to_string());
    }
    // As the statement door does it: the trace is the signer's, by the row.
    trace.signature_key_id = iss.to_owned();
    let events = match crate::store::decompose(&trace) {
        Ok(d) => d.events,
        Err(e) => return no(UnreadKind::TraceUnreadable, e.to_string()),
    };
    let Some(mut summary) = summarize(&events) else {
        return no(
            UnreadKind::TraceUnreadable,
            "the trace has no components".into(),
        );
    };
    summary.admitted_at = Some(at_us(held_us));
    summary.agent_identity_ref =
        ciris_verify_core::edition2::is_identity_ref(iss).then(|| iss.to_owned());
    Ok(Ok(summary))
}

/// The plain bytes of a sealed trace blob, by the grant this node keeps for
/// itself; `Err` with why where it cannot.
async fn open_sealed<D>(
    dir: &D,
    sha: &[u8; 32],
    envelope: &[u8],
) -> Result<Result<Vec<u8>, String>, TraceRowsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    use crate::federation::at_rest_cascade as arc;
    let store = |e| TraceRowsError::from(BlobPlaneError::Store(e));
    let Some((_, wrapped)) = dir
        .get_at_rest_grant(sha, arc::PERSIST_SELF_RECIPIENT)
        .await
        .map_err(store)?
    else {
        return Ok(Err(
            "the blob is sealed and this node holds no grant to open it".into(),
        ));
    };
    let master = dir.load_or_init_content_master().await.map_err(store)?;
    let opened = arc::unwrap_dek_for_persist(&master, &wrapped)
        .and_then(|dek| arc::AtRestEnvelope::from_bytes(envelope).map(|e| (dek, e)))
        .and_then(|(dek, e)| arc::open(&dek, &e, None));
    Ok(opened.map_err(|e| format!("the sealed blob does not open here: {e}")))
}

// ---- the summary ------------------------------------------------------------

/// What SQLite's `json_extract` yields for one path, with SQLite's own order.
#[derive(Clone, Debug, PartialEq)]
enum Sv {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

impl Sv {
    fn of(v: Option<&serde_json::Value>) -> Self {
        use serde_json::Value as J;
        match v {
            None | Some(J::Null) => Sv::Null,
            Some(J::Bool(b)) => Sv::Int(i64::from(*b)),
            Some(J::Number(n)) => n
                .as_i64()
                .map_or_else(|| n.as_f64().map_or(Sv::Null, Sv::Real), Sv::Int),
            Some(J::String(s)) => Sv::Text(s.clone()),
            Some(other) => Sv::Text(other.to_string()),
        }
    }

    fn rank(&self) -> u8 {
        match self {
            Sv::Null => 0,
            Sv::Int(_) | Sv::Real(_) => 1,
            Sv::Text(_) => 2,
        }
    }

    fn num(&self) -> f64 {
        match self {
            Sv::Int(i) => *i as f64,
            Sv::Real(r) => *r,
            _ => 0.0,
        }
    }

    /// SQLite's order among non-null values.
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (Sv::Text(a), Sv::Text(b)) => a.cmp(b),
            (Sv::Int(a), Sv::Int(b)) => a.cmp(b),
            _ if self.rank() != other.rank() => self.rank().cmp(&other.rank()),
            _ => self
                .num()
                .partial_cmp(&other.num())
                .unwrap_or(std::cmp::Ordering::Equal),
        }
    }
}

/// The longest numeric prefix of a text, as SQLite's `AVG` reads a text; 0 when
/// there is none.
fn numeric_prefix(s: &str) -> f64 {
    let t = s.trim_start();
    (1..=t.len())
        .rev()
        .filter(|i| t.is_char_boundary(*i))
        .find_map(|i| t[..i].parse::<f64>().ok().filter(|f| f.is_finite()))
        .unwrap_or(0.0)
}

fn fold(agg: Agg, values: &[Sv]) -> Sv {
    let live: Vec<&Sv> = values.iter().filter(|v| **v != Sv::Null).collect();
    if live.is_empty() {
        return Sv::Null;
    }
    match agg {
        Agg::AvgF64 => {
            let sum: f64 = live
                .iter()
                .map(|v| match v {
                    Sv::Text(t) => numeric_prefix(t),
                    other => other.num(),
                })
                .sum();
            Sv::Real(sum / live.len() as f64)
        }
        Agg::MaxText | Agg::MaxInt | Agg::BoolOr => {
            (*live
                .iter()
                .skip(1)
                .fold(live[0], |m, v| if v.cmp(m).is_gt() { v } else { m }))
            .clone()
        }
        Agg::BoolAnd => (*live
            .iter()
            .skip(1)
            .fold(live[0], |m, v| if v.cmp(m).is_lt() { v } else { m }))
        .clone(),
    }
}

/// `events` without the rows the table's dedup key would have refused: the
/// first of each `(agent_id_hash, trace_id, thought_id, event_type,
/// attempt_index, ts)` stays (the table's unique index holds `ts` too).
fn deduplicated(events: &[TraceEventRow]) -> Vec<&TraceEventRow> {
    let mut seen = BTreeSet::new();
    events
        .iter()
        .filter(|e| {
            let (a, t, th, et, n) = crate::store::dedup_key(e);
            seen.insert((a, t, th, et.as_str(), n, e.ts))
        })
        .collect()
}

/// **The summary of one trace from its decomposed rows**: what
/// `list_trace_summaries` would read over the same rows in `trace_events`
/// (the SQLite projection `SQLITE_TRACE_SUMMARY_SELECT`), made in memory by
/// the extraction contract ([`crate::trace_summary_contract`]). `None` for no
/// row.
///
/// `admitted_at` and `agent_identity_ref` are left `None`: they are the
/// holder's ([`shared_traces`] fills them). The SQL reads are reproduced with
/// these exceptions, where SQLite would fail the whole read and this gives a
/// value or `None` instead: a value of the wrong JSON type under a path (a
/// number where text is named reads as its text; a text or a fraction where a
/// flag or an integer is named reads as `None`, and a non-zero fraction as
/// true); an integer outside `i32` reads as `None`. The floating mean is a sum
/// in row order, as SQLite's own may differ from it in the last digit when it
/// sums fractions.
#[must_use]
pub fn summarize(events: &[TraceEventRow]) -> Option<TraceSummary> {
    let rows = deduplicated(events);
    let first = rows.first()?;
    let min_text = |f: fn(&TraceEventRow) -> Option<&String>| -> Option<String> {
        rows.iter().filter_map(|r| f(r)).min().cloned()
    };
    let min_ts = rows.iter().map(|r| r.ts).min()?;
    let max_ts = rows.iter().map(|r| r.ts).max()?;
    let tier = |r: &TraceEventRow| r.trace_level.as_str();
    // The contract's fields, folded over the rows of the event they name.
    let mut got: BTreeMap<&'static str, Sv> = BTreeMap::new();
    for f in summary_fields() {
        let gated = |r: &&&TraceEventRow| {
            r.event_type.as_str() == f.event_type
                && match f.min_tier {
                    "generic" => true,
                    "detailed" => matches!(tier(r), "detailed" | "full_traces"),
                    _ => tier(r) == "full_traces",
                }
        };
        let values: Vec<Sv> = rows
            .iter()
            .filter(gated)
            .map(|r| Sv::of(r.payload.get(f.flat_path)))
            .collect();
        got.insert(f.alias, fold(f.agg, &values));
    }
    let text = |a: &str| match got.get(a) {
        Some(Sv::Text(s)) => Some(s.clone()),
        Some(Sv::Int(i)) => Some(i.to_string()),
        Some(Sv::Real(r)) => Some(r.to_string()),
        _ => None,
    };
    let real = |a: &str| match got.get(a) {
        Some(Sv::Real(r)) => Some(*r),
        Some(Sv::Int(i)) => Some(*i as f64),
        _ => None,
    };
    let flag = |a: &str| match got.get(a) {
        Some(Sv::Int(i)) => Some(*i != 0),
        Some(Sv::Real(r)) => Some(*r != 0.0),
        _ => None,
    };
    let int32 = |a: &str| match got.get(a) {
        Some(Sv::Int(i)) => i32::try_from(*i).ok(),
        _ => None,
    };
    let signing = rows.iter().map(|r| r.signing_key_id.as_str()).min();
    Some(TraceSummary {
        trace_id: min_text_of(&rows, |r| r.trace_id.as_str()),
        agent_key_id: signing.map(str::to_owned),
        agent_identity_ref: None,
        thought_id: min_text_of(&rows, |r| r.thought_id.as_str()),
        task_id: min_text(|r| r.task_id.as_ref()),
        agent_id_hash: min_text_of(&rows, |r| r.agent_id_hash.as_str()),
        agent_name: min_text(|r| r.agent_name.as_ref()),
        agent_role: min_text(|r| r.agent_role.as_ref()),
        deployment_domain: min_text(|r| r.deployment_domain.as_ref()),
        deployment_type: min_text(|r| r.deployment_type.as_ref()),
        started_at: min_ts,
        completed_at: max_ts,
        admitted_at: None,
        trace_level: first.trace_level,
        schema_version: min_text_of(&rows, |r| r.schema_version.as_str()),
        signature_verified: rows.iter().all(|r| r.signature_verified),
        cognitive_state: min_text(|r| r.cognitive_state.as_ref()),
        thought_type: text("thought_type"),
        thought_depth: int32("thought_depth"),
        csdma_plausibility_score: real("csdma_plausibility_score"),
        dsdma_domain_alignment: real("dsdma_domain_alignment"),
        dsdma_domain: text("dsdma_domain"),
        idma_k_eff: real("idma_k_eff"),
        idma_correlation_risk: real("idma_correlation_risk"),
        idma_fragility_flag: flag("idma_fragility_flag"),
        idma_phase: text("idma_phase"),
        conscience_passed: flag("conscience_passed"),
        action_was_overridden: flag("action_was_overridden"),
        entropy_passed: flag("entropy_passed"),
        coherence_passed: flag("coherence_passed"),
        optimization_veto_passed: flag("optimization_veto_passed"),
        epistemic_humility_passed: flag("epistemic_humility_passed"),
        pdma_plausibility_score: real("pdma_plausibility_score"),
        pdma_domain_alignment: real("pdma_domain_alignment"),
        pdma_ethical_alignment_score: real("pdma_ethical_alignment_score"),
        pdma_weight_alignment_score: real("pdma_weight_alignment_score"),
        idma_rule_decline: flag("idma_rule_decline"),
        idma_rule_none: flag("idma_rule_none"),
        idma_change_stated: flag("idma_change_stated"),
        iris_v_failed: flag("iris_v_failed"),
        iris_g_failed: flag("iris_g_failed"),
        iris_f_failed: flag("iris_f_failed"),
        m1_confidence: real("m1_confidence"),
        benefit_exchanged: flag("benefit_exchanged"),
        requester_kind: text("requester_kind"),
        run_kind: text("run_kind"),
        agent_version: text("agent_version"),
        verify_version: text("verify_version"),
        policy_version: int32("policy_version"),
        signed_guidance_in_force: flag("signed_guidance_in_force"),
        amendment_in_force: flag("amendment_in_force"),
        id_scoped: flag("id_scoped"),
        advisory_rule: flag("advisory_rule"),
        accord_manifest_sha256: text("accord_manifest_sha256"),
        template_manifest_sha256: text("template_manifest_sha256"),
        reasoning_manifest_sha256: text("reasoning_manifest_sha256"),
        profile_in_force_sha256: text("profile_in_force_sha256"),
        profile_in_force_status: text("profile_in_force_status"),
        selected_action: text("selected_action"),
        action_success: flag("action_success"),
        llm_calls: rows.iter().filter_map(|r| r.cost_llm_calls).max(),
        tokens_total: rows.iter().filter_map(|r| r.cost_tokens).max(),
        cost_usd: rows
            .iter()
            .filter_map(|r| r.cost_usd)
            .fold(None, |m: Option<f64>, c| Some(m.map_or(c, |m| m.max(c)))),
    })
}

fn min_text_of(rows: &[&TraceEventRow], f: fn(&TraceEventRow) -> &str) -> String {
    rows.iter()
        .map(|r| f(r))
        .min()
        .unwrap_or_default()
        .to_owned()
}
