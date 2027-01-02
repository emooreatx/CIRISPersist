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
//! # The reads
//!
//! - [`shared_traces`]: a page of the held trace rows, with a filter (one agent,
//!   one trace id, a window of the instant this node first held the row, a
//!   window of the trace's completion) and an order ([`TraceOrder`]).
//! - [`shared_trace`]: one row by its id, as a page item. It reads rows that a
//!   page gave as [`SharedTraceRead::Unread`] again, and reads a row that is not
//!   counted (no proof held yet).
//! - [`shared_traces_state`]: how many traces are held and when the newest came.
//! - [`rows_of_trace`]: every held signed row that carries one trace id.
//!
//! # Who asks
//!
//! Each read takes a [`CallerScope`] and asks its `admits` with the row's own
//! signed audience (`cohort_scope`, its room) BEFORE a blob is read. A row the
//! caller may not see is left out without a word of it, in the count too. Each
//! item names its audience. There is no default: the host says who asks.
//!
//! # What a page gives, and what it leaves out
//!
//! A row is given once per `(signer, trace id, audience)`: the row held first
//! is the trace, and a later row of the same three is a
//! [`SharedTraceRead::Repeat`] that names the first and has no summary. If the
//! first is withdrawn or erased, the next one counts.
//!
//! A row whose blob is not held yet, may not be read here, is over
//! [`MAX_SUMMARY_BLOB_BYTES`], or does not match, is given as
//! [`SharedTraceRead::Unread`] with its kind and reason, never left out. A row
//! that is withdrawn, erased, or held back (a root's purge of its bytes or of
//! its trace id, a takedown) is left out.
//!
//! **A page may be short, or empty, and still not be the last.** A page looks
//! at [`LOOKED_AT_PER_PAGE`] rows at most, then ends with the cursor of where it
//! is and says `more`. Go on while `more` is set.
//!
//! **The cursor stays good** after new rows came: they come after it in the
//! held order. In the completed order a row with an earlier completion instant
//! can arrive after the cursor has passed it; a reader that wants those asks
//! again from the start.
//!
//! # What becomes readable later
//!
//! A key that proves a waiting row moves the count ([`SharedTracesState::moves`]
//! moves too). **A blob that arrives later does not move anything the state
//! shows**: the store's change log names statements, not bytes. A host keeps the
//! rows it got as [`SharedTraceRead::Unread`] (by their row id) and asks for them
//! again with [`shared_trace`] when it wants them.
//!
//! # What counts
//!
//! A row counts (in the state and in every page) only where one of its
//! statements is proven, its `sub` is that statement's `iss` (the agent's own
//! row), its dimension is `trace:complete:v1`, and its trace id is at most
//! [`MAX_TRACE_ID_BYTES`] long. Any other row is no row of an agent: it is in no
//! number and wakes nobody, and is readable by its row id as `Unread`. The count
//! is of rows held: a row that is withdrawn stays counted until the index moves
//! on, and a root's purge is not in the change log, so a purged row stays counted
//! until its statements go.
//!
//! # The index, and its memory
//!
//! One index per store, built and moved on under one lock, in place, by the
//! store's change log (the whole family is read again where the log no longer
//! reaches back, and after a restart). A row that is erased leaves it on the
//! next call. ESTIMATE, not measured: about 600 bytes a row (the row's entry,
//! its position in four ordered sets, its group and its audience), about 60 MB
//! for 100,000 rows, and the same again while it is built. At most
//! [`STORES_KEPT`] stores are kept.
//!
//! Whether a row is good is not decided here. A trace kept only locally
//! ([`crate::Engine::keep_trace_local`]) has no row and is in none of these.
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
use crate::scope::CallerScope;
use crate::store::types::TraceEventRow;
use crate::trace_summary_contract::{summary_fields, Agg};

/// The most items one page holds.
pub const MOST_PER_PAGE: usize = 1000;

/// The most rows one page reads from the store (at least `limit`, which is at
/// most [`MOST_PER_PAGE`]). Then the page ends with its cursor.
pub const LOOKED_AT_PER_PAGE: usize = 1000;

/// **The largest trace blob a summary is made of**: Edge's `MAX_BLOB_LEN`
/// (1 MiB + 4096), the longest blob its wire carries, so what a peer can send
/// this node. The door takes bodies up to 64 MiB; one over this bound is given
/// as [`UnreadKind::TraceTooLarge`] and not opened.
pub const MAX_SUMMARY_BLOB_BYTES: u64 =
    crate::federation::trace_blob_floor::EDGE_MAX_BLOB_LEN as u64;

/// The longest trace id the index keeps. A row that states a longer one is no
/// counted row.
pub const MAX_TRACE_ID_BYTES: usize = 256;

/// The most rows that prove nothing yet the index remembers, to look at again
/// when a key comes.
const MAX_UNPROVEN: usize = 10_000;
/// Review only.
#[doc(hidden)]
pub static UNPROVEN_CAP: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(MAX_UNPROVEN);
fn max_unproven() -> usize {
    UNPROVEN_CAP.load(std::sync::atomic::Ordering::Relaxed)
}

/// The earlier rows of a group a page looks at to find the one that counts.
const EARLIER_LOOKED_AT: usize = 64;

/// The stores whose index is kept.
pub const STORES_KEPT: usize = 8;

/// The longest text of a score a mean reads a number from.
const NUMBER_TEXT_BYTES: usize = 400;

/// What a trace's per-trace constants, copied onto each of its rows, may come to.
const CONSTANTS_TIMES_ROWS_MAX: usize = 32 * 1024 * 1024;

// ---- the test switch --------------------------------------------------------

/// Planted mistakes, for the tests that show each rule is witnessed. One at a
/// time; 0 is none. Tests run one process each (nextest).
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub static MUTANT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// The page budget, for the tests.
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub static BUDGET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(any(test, feature = "test-anchor"))]
fn mutant(n: u32) -> bool {
    MUTANT.load(std::sync::atomic::Ordering::Relaxed) == n
}

#[cfg(not(any(test, feature = "test-anchor")))]
fn mutant(_: u32) -> bool {
    false
}

fn budget_of(limit: usize) -> usize {
    if mutant(planted::BUDGET_OFF) {
        return 1_000_000;
    }
    #[cfg(any(test, feature = "test-anchor"))]
    {
        let b = BUDGET.load(std::sync::atomic::Ordering::Relaxed);
        if b > 0 {
            return b;
        }
    }
    LOOKED_AT_PER_PAGE.max(limit)
}

/// The planted mistakes, by number.
#[doc(hidden)]
pub mod planted {
    /// The blob's digest is not compared with the row's.
    pub const DIGEST_UNCHECKED: u32 = 1;
    /// The trace is not compared with the row's members.
    pub const MEMBERS_UNCHECKED: u32 = 2;
    /// A row that proves nothing is left out of a read by its id.
    pub const UNPROVEN_HIDDEN: u32 = 3;
    /// A row that cannot be presented is left out of a read by its id.
    pub const NOT_PRESENTABLE_HIDDEN: u32 = 4;
    /// A withdrawal that waits is read as none.
    pub const WAIT_AS_NONE: u32 = 5;
    /// A sealed blob is never opened.
    pub const SEALED_UNOPENED: u32 = 6;
    /// What marks a row or its bytes as gone is not asked.
    pub const MARKS_IGNORED: u32 = 7;
    /// A mark on the trace id is not asked.
    pub const TRACE_MARK_IGNORED: u32 = 8;
    /// The caller's scope is not asked.
    pub const SCOPE_IGNORED: u32 = 9;
    /// The filter by agent is not applied.
    pub const AGENT_IGNORED: u32 = 10;
    /// A cursor before the window is not moved into it.
    pub const CURSOR_IN_WINDOW: u32 = 11;
    /// A repeat of a trace is not found.
    pub const REPEAT_OFF: u32 = 12;
    /// The size bound is not asked.
    pub const SIZE_UNCHECKED: u32 = 13;
    /// A page reads without end.
    pub const BUDGET_OFF: u32 = 14;
    /// A key that comes is not let to prove waiting rows.
    pub const RECHECK_OFF: u32 = 15;
    /// A row whose `sub` is not its signer is counted.
    pub const SUB_UNCHECKED: u32 = 16;
}

/// Set the planted mistake (0: none).
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub fn set_mutant_for_tests(n: u32) {
    MUTANT.store(n, std::sync::atomic::Ordering::Relaxed);
}

/// Set the page budget (0: the constant).
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub fn set_budget_for_tests(n: usize) {
    BUDGET.store(n, std::sync::atomic::Ordering::Relaxed);
}

// ---- types ------------------------------------------------------------------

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
    /// The limit is outside `1..=`[`MOST_PER_PAGE`], a window is upside down, or
    /// an agent is not named by its identity reference.
    #[error("trace rows: {0}")]
    InvalidArgument(String),
    /// A cursor that is not one this door gave.
    #[error("trace rows: cursor: {0}")]
    InvalidCursor(String),
    /// The blocking work of a summary did not finish.
    #[error("trace rows: blocking work: {0}")]
    Blocking(String),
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

/// The audience a row states: who may read it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Audience {
    /// The row's `cohort_scope` (`federation` where it states none).
    pub cohort_scope: String,
    /// The family or the room it names, where it names one.
    pub cohort_target: Option<String>,
}

/// The order of a page.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TraceOrder {
    /// By the instant this node first held the row, oldest first, then row id.
    #[default]
    HeldOldestFirst,
    /// By the instant this node first held the row, newest first.
    HeldNewestFirst,
    /// By the trace's completion instant (the row's `asserted_at`), oldest
    /// first, then row id.
    CompletedOldestFirst,
    /// By the trace's completion instant, newest first.
    CompletedNewestFirst,
}

impl TraceOrder {
    fn by_held(self) -> bool {
        matches!(self, Self::HeldOldestFirst | Self::HeldNewestFirst)
    }

    fn newest_first(self) -> bool {
        matches!(self, Self::HeldNewestFirst | Self::CompletedNewestFirst)
    }
}

/// Which rows a page reads.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedTracesFilter {
    /// One agent, by its identity reference: the proven signer of the row. A
    /// name that is no identity reference is refused.
    pub agent: Option<String>,
    /// One trace id.
    pub trace_id: Option<String>,
    /// Rows this node first held at or after this instant.
    pub held_from: Option<DateTime<Utc>>,
    /// Rows this node first held before this instant.
    pub held_to: Option<DateTime<Utc>>,
    /// Traces completed after this instant (exclusive)...
    pub completed_after: Option<DateTime<Utc>>,
    /// ...and at or before this one, as the scorer's window reads
    /// (`from < completed_at <= to`).
    pub completed_through: Option<DateTime<Utc>>,
    /// The order.
    pub order: TraceOrder,
}

/// A place in the order: the instant this node first held a row (µs), or the
/// trace's completion (ms), by the order asked, then the row id. The cursor of
/// one order is not the cursor of another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SharedTraceCursor {
    /// The key of the last row the page read.
    pub key: i64,
    /// That row.
    pub row_id: RowId,
}

impl SharedTraceCursor {
    /// The cursor as text a host can carry: `v1:{key}:{row id hex}`.
    #[must_use]
    pub fn to_token(&self) -> String {
        format!("v1:{}:{}", self.key, self.row_id.hex())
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
        let key = parts
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or_else(|| bad("no key"))?;
        let bytes = parts
            .next()
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
            .ok_or_else(|| bad("no row id"))?;
        Ok(Self {
            key,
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
    /// The blob is over [`MAX_SUMMARY_BLOB_BYTES`], or the trace's own texts
    /// would make its rows cost more than [`CONSTANTS_TIMES_ROWS_MAX`] bytes.
    TraceTooLarge,
    /// The row names no blob or no `trace_id`, or its `sub` is not its signer.
    RowMalformed,
    /// No statement of the row is proven: its signer's key is not held yet.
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
    /// The same signer sent this trace id again, to the same audience: the row
    /// named is the trace, and this one is not counted.
    Repeat {
        /// The row held first that is not gone.
        first: RowId,
    },
}

/// One held trace row of a page.
#[derive(Clone, Debug, PartialEq)]
pub struct SharedTrace {
    /// The row id.
    pub row_id: RowId,
    /// The agent's identity reference: the proven signer. `None` for a row that
    /// proves nothing yet.
    pub agent_identity_ref: Option<String>,
    /// Who may read the row, as it states.
    pub audience: Audience,
    /// When this node first held the row.
    pub first_held_at: DateTime<Utc>,
    /// When the trace was completed (the row's `asserted_at`).
    pub completed_at: Option<DateTime<Utc>>,
    /// The trace id the row states, where it states one.
    pub trace_id: Option<String>,
    /// The summary, or why there is none.
    pub read: SharedTraceRead,
}

/// One page of [`shared_traces`].
#[derive(Clone, Debug, PartialEq)]
pub struct SharedTracesPage {
    /// The items, in the order asked.
    pub items: Vec<SharedTrace>,
    /// How many rows the page read from the store.
    pub looked_at: usize,
    /// Whether there is more after this page. **The page may be empty and still
    /// have more.**
    pub more: bool,
    /// Where to go on from: set exactly when `more`.
    pub next_cursor: Option<SharedTraceCursor>,
}

/// What [`shared_traces_state`] says, of the rows the caller may see.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedTracesState {
    /// How many traces are held: one per `(signer, trace id, audience)`, of the
    /// rows that count. Withdrawn ones are in it.
    pub held: u64,
    /// When this node first held the newest row.
    pub newest_first_held_at: Option<DateTime<Utc>>,
    /// A number that moves when the rows that count change (one came, one went,
    /// or a key proved a waiting one), or when a withdrawal names one. It is
    /// the store's own: the same for every caller, and it says nothing of what
    /// a caller may see.
    pub moves: u64,
}

/// One signed row that carries a trace id ([`rows_of_trace`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowOfTrace {
    /// The row id.
    pub row_id: RowId,
    /// The family the row states.
    pub family: String,
    /// The proven signer; `None` for a row that proves nothing yet.
    pub signer: Option<String>,
    /// The audience the row states.
    pub audience: Audience,
    /// Whether a statement of the row is proven.
    pub proven: bool,
    /// Every held statement of the row, as received, by statement id.
    pub statements: Vec<Vec<u8>>,
}

// ---- the index --------------------------------------------------------------

/// Who a row is the voice of, and to whom: a count and a scope are read by it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Who {
    signer: Arc<str>,
    audience: Audience,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    held_us: i64,
    done_ms: i64,
    trace: Arc<str>,
    who: Arc<Who>,
}

type Pos = (i64, RowId);

#[derive(Default)]
struct Bucket {
    /// Groups: one per trace id.
    groups: u64,
    held: BTreeSet<Pos>,
}

#[derive(Default)]
struct Lane {
    all: BTreeSet<Pos>,
    by_signer: BTreeMap<Arc<str>, BTreeSet<Pos>>,
}

#[derive(Default)]
struct Index {
    at: Option<Generation>,
    moves: u64,
    rows: BTreeMap<RowId, Entry>,
    held: Lane,
    done: Lane,
    /// trace id, then who: the rows of one group, by first holding.
    groups: BTreeMap<Arc<str>, BTreeMap<Arc<Who>, BTreeSet<Pos>>>,
    buckets: BTreeMap<Arc<Who>, Bucket>,
    /// Trace rows that prove nothing yet, with the trace id they state.
    unproven: BTreeMap<RowId, Option<Arc<str>>>,
}

fn lane_add(l: &mut Lane, signer: &Arc<str>, pos: Pos) {
    l.all.insert(pos);
    l.by_signer.entry(signer.clone()).or_default().insert(pos);
}

fn lane_del(l: &mut Lane, signer: &Arc<str>, pos: &Pos) {
    l.all.remove(pos);
    if let Some(s) = l.by_signer.get_mut(signer) {
        s.remove(pos);
        if s.is_empty() {
            l.by_signer.remove(signer);
        }
    }
}

impl Index {
    fn who(&self, signer: &str, audience: Audience) -> Arc<Who> {
        let who = Who {
            signer: Arc::from(signer),
            audience,
        };
        match self.buckets.get_key_value(&who) {
            Some((k, _)) => k.clone(),
            None => Arc::new(who),
        }
    }

    fn insert(&mut self, id: RowId, e: Entry) {
        lane_add(&mut self.held, &e.who.signer, (e.held_us, id));
        lane_add(&mut self.done, &e.who.signer, (e.done_ms, id));
        let group = self
            .groups
            .entry(e.trace.clone())
            .or_default()
            .entry(e.who.clone())
            .or_default();
        let first = group.is_empty();
        group.insert((e.held_us, id));
        let b = self.buckets.entry(e.who.clone()).or_default();
        if first {
            b.groups += 1;
        }
        b.held.insert((e.held_us, id));
        self.rows.insert(id, e);
    }

    fn remove(&mut self, id: &RowId) -> bool {
        let Some(e) = self.rows.remove(id) else {
            return false;
        };
        lane_del(&mut self.held, &e.who.signer, &(e.held_us, *id));
        lane_del(&mut self.done, &e.who.signer, &(e.done_ms, *id));
        let mut emptied = false;
        if let Some(by_who) = self.groups.get_mut(&e.trace) {
            if let Some(g) = by_who.get_mut(&e.who) {
                g.remove(&(e.held_us, *id));
                if g.is_empty() {
                    by_who.remove(&e.who);
                    emptied = true;
                }
            }
            if by_who.is_empty() {
                self.groups.remove(&e.trace);
            }
        }
        if let Some(b) = self.buckets.get_mut(&e.who) {
            if emptied {
                b.groups = b.groups.saturating_sub(1);
            }
            b.held.remove(&(e.held_us, *id));
            if b.held.is_empty() {
                self.buckets.remove(&e.who);
            }
        }
        true
    }

    /// Take in what one row is now. Whether the rows that count changed.
    fn apply(&mut self, id: &RowId, seen: Seen) -> bool {
        let old = self.rows.get(id).cloned();
        self.unproven.remove(id);
        match seen {
            Seen::Trace {
                held_us,
                done_ms,
                trace,
                signer,
                audience,
            } => {
                let e = Entry {
                    held_us,
                    done_ms,
                    trace: Arc::from(trace.as_str()),
                    who: self.who(&signer, audience),
                };
                if old.as_ref() == Some(&e) {
                    return false;
                }
                self.remove(id);
                self.insert(*id, e);
                self.moves += 1;
                true
            }
            other => {
                let gone = self.remove(id);
                if gone {
                    self.moves += 1;
                }
                match other {
                    Seen::Unproven(t) if self.unproven.len() < max_unproven() => {
                        self.unproven.insert(*id, t.map(|t| Arc::from(t.as_str())));
                    }
                    Seen::Withdraws(names) if names.iter().any(|n| self.rows.contains_key(n)) => {
                        self.moves += 1;
                        return true;
                    }
                    _ => {}
                }
                gone
            }
        }
    }
}

/// What one changed row is, for the index.
enum Seen {
    Trace {
        held_us: i64,
        done_ms: i64,
        trace: String,
        signer: String,
        audience: Audience,
    },
    Unproven(Option<String>),
    Withdraws(Vec<RowId>),
    KeyPlane,
    Nothing,
}

fn text(v: &Value, m: &str) -> Option<String> {
    v.get_text(m).and_then(Value::as_text).map(str::to_owned)
}

fn audience_of(payload: &Value) -> Audience {
    Audience {
        cohort_scope: text(payload, "cohort_scope").unwrap_or_else(|| "federation".to_owned()),
        cohort_target: text(payload, "family_id").or_else(|| text(payload, "community_id")),
    }
}

fn is_trace_complete(payload: &Value) -> bool {
    text(payload, "dimension").as_deref() == Some(crate::ingest::TRACE_COMPLETE_DIMENSION)
}

/// The first decodable statement of a held row.
async fn stated_row<D>(
    dir: &D,
    id: &RowId,
) -> Result<Option<crate::federation::edition2::door::AdmittedRow>, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(dir
        .edition2_voices(id)
        .await?
        .iter()
        .find_map(|b| rows::decode_statement(b).ok()))
}

async fn classify<D>(dir: &D, id: &RowId) -> Result<Seen, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(row) = stated_row(dir, id).await? else {
        return Ok(Seen::Nothing);
    };
    if row.row_type == "withdraws" || row.row_type == "recants" {
        return Ok(Seen::Withdraws(row.names.iter().map(|n| n.row).collect()));
    }
    if row.family.starts_with("key:") {
        return Ok(Seen::KeyPlane);
    }
    if row.family != crate::ingest::TRACE_FAMILY_ID || !is_trace_complete(&row.payload) {
        return Ok(Seen::Nothing);
    }
    let trace = text(&row.payload, "trace_id");
    let Some(held_us) = dir.edition2_first_held_us(id).await? else {
        return Ok(Seen::Nothing);
    };
    Ok(match load_row(dir, id).await? {
        Loaded::Unproven { .. } => Seen::Unproven(trace),
        Loaded::Row(p) => {
            let signer = p.voices.first().map(|v| v.iss.clone());
            match (signer, trace) {
                (Some(signer), Some(trace))
                    if (p.sub == signer || mutant(planted::SUB_UNCHECKED))
                        && trace.len() <= MAX_TRACE_ID_BYTES =>
                {
                    Seen::Trace {
                        held_us,
                        done_ms: p.asserted_at_ms,
                        trace,
                        signer,
                        audience: audience_of(&row.payload),
                    }
                }
                _ => Seen::Nothing,
            }
        }
        Loaded::Absent | Loaded::Object { .. } | Loaded::NotPresentable { .. } => Seen::Nothing,
    })
}

use planted::*;

async fn recheck_unproven<D>(dir: &D, ix: &mut Index) -> Result<(), TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    if mutant(RECHECK_OFF) {
        return Ok(());
    }
    let ids: Vec<RowId> = ix.unproven.keys().copied().collect();
    for id in ids {
        let s = classify(dir, &id).await?;
        ix.apply(&id, s);
    }
    Ok(())
}

/// Bring the index to the store's present generation: by the change log where it
/// reaches back, else by reading the family again.
async fn refresh<D>(dir: &D, ix: &mut Index) -> Result<(), TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    // The generation before the rows: a change met early is only read twice.
    let generation = dir.edition2_generation().await?;
    if let (Some(g), Some(at)) = (generation, ix.at) {
        if g == at {
            return Ok(());
        }
        if let Some((head, ids)) = dir.edition2_changed_since(&at).await? {
            let mut keys = false;
            for id in &ids {
                let s = classify(dir, id).await?;
                keys |= matches!(s, Seen::KeyPlane);
                ix.apply(id, s);
            }
            if keys {
                recheck_unproven(dir, ix).await?;
            }
            ix.at = Some(head);
            return Ok(());
        }
    }
    let moves = if ix.at.is_some() { ix.moves + 1 } else { 0 };
    *ix = Index {
        moves,
        ..Index::default()
    };
    for id in dir
        .edition2_rows_of_family(crate::ingest::TRACE_FAMILY_ID)
        .await?
    {
        let s = classify(dir, &id).await?;
        ix.apply(&id, s);
    }
    ix.at = generation;
    Ok(())
}

type Shared = Arc<tokio::sync::Mutex<Index>>;

/// The indexes kept, one per store, the last asked first.
static STORES: Mutex<Vec<(usize, Shared)>> = Mutex::new(Vec::new());

fn store_of<D: ?Sized>(dir: &D) -> Shared {
    let key = (dir as *const D).cast::<()>() as usize;
    let mut all = STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(i) = all.iter().position(|(k, _)| *k == key) {
        let kept = all.remove(i);
        all.insert(0, kept);
    } else {
        all.insert(0, (key, Shared::default()));
        all.truncate(STORES_KEPT);
    }
    all[0].1.clone()
}

/// Test support: forget every kept index, as a process that has just started
/// has none.
#[doc(hidden)]
pub fn forget_kept_for_tests() {
    STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// Test support: make the kept index of `dir` name a generation the store never
/// had, as one whose change log no longer reaches back does.
#[doc(hidden)]
pub async fn break_log_for_tests<D>(dir: &D)
where
    D: FederationDirectory + ?Sized,
{
    let shared = store_of(dir);
    let mut ix = shared.lock().await;
    if ix.at.is_some() {
        ix.at = Some(Generation {
            token: [0xEE; 16],
            seq: 0,
        });
    }
}

/// Test support: how many indexes are kept, and how many rows the one of `dir`
/// holds.
#[doc(hidden)]
pub async fn kept_for_tests<D>(dir: &D) -> (usize, usize, usize)
where
    D: FederationDirectory + ?Sized,
{
    let shared = store_of(dir);
    let n = STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len();
    let ix = shared.lock().await;
    (n, ix.rows.len(), ix.unproven.len())
}

fn us_of(t: DateTime<Utc>) -> i64 {
    t.timestamp_micros()
}

fn ms_of(t: DateTime<Utc>) -> i64 {
    t.timestamp_millis()
}

fn at_us(us: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_micros(us).unwrap_or_default()
}

fn at_ms(ms: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp_millis(ms)
}

// ---- the reads --------------------------------------------------------------

fn admits(scope: Option<&CallerScope>, who: &Who) -> bool {
    if mutant(SCOPE_IGNORED) {
        return true;
    }
    scope.is_none_or(|s| {
        s.admits(
            &who.audience.cohort_scope,
            &who.signer,
            who.audience.cohort_target.as_deref(),
            Some(crate::ingest::TRACE_COMPLETE_DIMENSION),
        )
    })
}

/// **How many traces are held and when the newest came**, of the rows `scope`
/// may see. One generation read when nothing changed; no blob and no row is read.
///
/// # Errors
/// [`TraceRowsError`].
pub async fn shared_traces_state<D>(
    dir: &D,
    scope: &CallerScope,
) -> Result<SharedTracesState, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let shared = store_of(dir);
    let mut ix = shared.lock().await;
    refresh(dir, &mut ix).await?;
    let mut state = SharedTracesState {
        moves: ix.moves,
        ..SharedTracesState::default()
    };
    let mut newest: Option<i64> = None;
    for (who, b) in &ix.buckets {
        if !admits(Some(scope), who) {
            continue;
        }
        state.held += b.groups;
        if let Some((us, _)) = b.held.last() {
            newest = newest.max(Some(*us));
        }
    }
    state.newest_first_held_at = newest.map(at_us);
    Ok(state)
}

/// What a page needs of one row, read under the index's lock.
struct Cand {
    key: i64,
    id: RowId,
    entry: Entry,
    earlier: Vec<RowId>,
}

fn check_filter(f: &SharedTracesFilter) -> Result<(), TraceRowsError> {
    let bad = |m: &str| Err(TraceRowsError::InvalidArgument(m.to_owned()));
    if let Some(a) = &f.agent {
        if !ciris_verify_core::edition2::is_identity_ref(a) {
            return bad(
                "agent must be an identity reference, the proven signer of the row (not a key \
                 name, a hash or a subject)",
            );
        }
    }
    if let Some(t) = &f.trace_id {
        if t.len() > MAX_TRACE_ID_BYTES {
            return bad("trace_id is longer than a trace id the index keeps");
        }
    }
    if matches!((f.held_from, f.held_to), (Some(a), Some(b)) if b < a) {
        return bad("held_to is before held_from");
    }
    if matches!((f.completed_after, f.completed_through), (Some(a), Some(b)) if b < a) {
        return bad("completed_through is before completed_after");
    }
    Ok(())
}

fn min_pos(k: i64) -> Pos {
    (k, RowId([0; 32]))
}

/// The bounds a window and a cursor make on the lane of the order asked.
fn bounds(f: &SharedTracesFilter, cursor: Option<&SharedTraceCursor>) -> (Bound<Pos>, Bound<Pos>) {
    let (mut lo, mut hi) = (Bound::Unbounded, Bound::Unbounded);
    if f.order.by_held() {
        if let Some(t) = f.held_from {
            lo = Bound::Included(min_pos(us_of(t)));
        }
        if let Some(t) = f.held_to {
            hi = Bound::Excluded(min_pos(us_of(t)));
        }
    } else {
        if let Some(t) = f.completed_after {
            lo = Bound::Included(min_pos(ms_of(t).saturating_add(1)));
        }
        if let Some(t) = f.completed_through {
            hi = Bound::Excluded(min_pos(ms_of(t).saturating_add(1)));
        }
    }
    if let Some(c) = cursor {
        let at = (c.key, c.row_id);
        if f.order.newest_first() {
            match hi {
                Bound::Unbounded => hi = Bound::Excluded(at),
                Bound::Included(h) | Bound::Excluded(h) if at < h => hi = Bound::Excluded(at),
                _ => {}
            }
        } else if mutant(CURSOR_IN_WINDOW) {
            lo = Bound::Excluded(at);
        } else {
            match lo {
                Bound::Unbounded => lo = Bound::Excluded(at),
                Bound::Included(l) | Bound::Excluded(l) if at >= l => lo = Bound::Excluded(at),
                _ => {}
            }
        }
    }
    (lo, hi)
}

fn nothing_between(lo: &Bound<Pos>, hi: &Bound<Pos>) -> bool {
    use Bound::{Excluded, Included};
    match (lo, hi) {
        (Included(a), Included(b)) => a > b,
        (Included(a) | Excluded(a), Included(b) | Excluded(b)) => a >= b,
        _ => false,
    }
}

/// Whether the row is one of the agent asked (the windows are the bounds of
/// the lane).
fn agent_passes(f: &SharedTracesFilter, e: &Entry) -> bool {
    f.agent.is_none() || mutant(AGENT_IGNORED) || f.agent.as_deref() == Some(&*e.who.signer)
}

/// The rows a page may read, in the order asked, up to `want`.
fn candidates(
    ix: &Index,
    f: &SharedTracesFilter,
    cursor: Option<&SharedTraceCursor>,
    scope: &CallerScope,
    want: usize,
) -> Vec<Cand> {
    let by_held = f.order.by_held();
    let key_of = |e: &Entry| if by_held { e.held_us } else { e.done_ms };
    let (lo, hi) = bounds(f, cursor);
    let mut picked: Vec<Pos> = Vec::new();
    if let Some(t) = &f.trace_id {
        // A trace id names a few rows: sort them.
        let mut all: Vec<Pos> = ix
            .groups
            .get(t.as_str())
            .into_iter()
            .flat_map(BTreeMap::values)
            .flatten()
            .filter_map(|(_, id)| ix.rows.get(id).map(|e| (key_of(e), *id)))
            .filter(|p| {
                let l = match &lo {
                    Bound::Included(l) => p >= l,
                    Bound::Excluded(l) => p > l,
                    Bound::Unbounded => true,
                };
                let h = match &hi {
                    Bound::Included(h) => p <= h,
                    Bound::Excluded(h) => p < h,
                    Bound::Unbounded => true,
                };
                l && h
            })
            .collect();
        all.sort_unstable();
        if f.order.newest_first() {
            all.reverse();
        }
        picked = all;
    } else {
        let lane = if by_held { &ix.held } else { &ix.done };
        let set = match (&f.agent, mutant(AGENT_IGNORED)) {
            (Some(a), false) => lane.by_signer.get(a.as_str()),
            _ => Some(&lane.all),
        };
        if let Some(set) = set {
            if !nothing_between(&lo, &hi) {
                let range = set.range((lo, hi));
                let mut take = |p: &Pos| {
                    let ok = ix
                        .rows
                        .get(&p.1)
                        .is_some_and(|e| agent_passes(f, e) && admits(Some(scope), &e.who));
                    if ok {
                        picked.push(*p);
                    }
                    picked.len() < want
                };
                if f.order.newest_first() {
                    for p in range.rev() {
                        if !take(p) {
                            break;
                        }
                    }
                } else {
                    for p in range {
                        if !take(p) {
                            break;
                        }
                    }
                }
            }
        }
    }
    picked
        .into_iter()
        .filter_map(|(key, id)| {
            let entry = ix.rows.get(&id)?.clone();
            if !agent_passes(f, &entry) || !admits(Some(scope), &entry.who) {
                return None;
            }
            let earlier = if mutant(REPEAT_OFF) {
                Vec::new()
            } else {
                ix.groups
                    .get(&entry.trace)
                    .and_then(|g| g.get(&entry.who))
                    .map(|g| {
                        g.range(..(entry.held_us, id))
                            .take(EARLIER_LOOKED_AT)
                            .map(|(_, r)| *r)
                            .collect()
                    })
                    .unwrap_or_default()
            };
            Some(Cand {
                key,
                id,
                entry,
                earlier,
            })
        })
        .take(want)
        .collect()
}

/// **A page of the trace rows this node holds**, as summaries, of the rows
/// `scope` may see. See the module's words.
///
/// # Errors
/// [`TraceRowsError::InvalidArgument`] for a limit outside
/// `1..=`[`MOST_PER_PAGE`], a window that ends before it begins, or an agent
/// that is no identity reference; the reads'.
pub async fn shared_traces<D>(
    dir: &D,
    scope: &CallerScope,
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
    check_filter(filter)?;
    let budget = budget_of(limit);
    let cands = {
        let shared = store_of(dir);
        let mut ix = shared.lock().await;
        refresh(dir, &mut ix).await?;
        candidates(&ix, filter, cursor, scope, budget + 1)
    };
    let mut items = Vec::new();
    let mut looked_at = 0;
    let mut last: Option<(i64, RowId)> = None;
    for c in cands.iter().take(budget) {
        if items.len() >= limit {
            break;
        }
        looked_at += 1;
        last = Some((c.key, c.id));
        let mut first = None;
        for e in &c.earlier {
            if live(dir, e, Some(scope)).await? {
                first = Some(*e);
                break;
            }
        }
        if let Some(item) = read_row(dir, &c.id, Some(scope), first).await? {
            items.push(item);
        }
    }
    let more = looked_at < cands.len();
    let next_cursor = match (more, last) {
        (true, Some((key, row_id))) => Some(SharedTraceCursor { key, row_id }),
        _ => None,
    };
    Ok(SharedTracesPage {
        items,
        looked_at,
        more,
        next_cursor,
    })
}

/// **One row by its id**, as a page gives it, for the rows a page gave as
/// `Unread` and for a row that is not counted. `None` where the row is not
/// held, is gone, is held back, or `scope` may not see it. Never a
/// [`SharedTraceRead::Repeat`]: asked by its id, a row is read on its own.
///
/// # Errors
/// [`TraceRowsError`].
pub async fn shared_trace<D>(
    dir: &D,
    scope: &CallerScope,
    row: &RowId,
) -> Result<Option<SharedTrace>, TraceRowsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    read_row(dir, row, Some(scope), None).await
}

/// **Every held signed row that carries `trace_id`**, with its signer, its
/// audience, whether it is proven, and its statements as received. Rows of
/// other signers are here too, and rows that prove nothing (for the node's own
/// host only); a withdrawn row is here. A row a root has purged, or held back by
/// its trace id, is not.
///
/// `scope` `None` is the node's own host (the Python call): every audience. A
/// scope gives the rows it may see, proven ones only.
///
/// # Errors
/// [`TraceRowsError`].
pub async fn rows_of_trace<D>(
    dir: &D,
    scope: Option<&CallerScope>,
    trace_id: &str,
) -> Result<Vec<RowOfTrace>, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let mut ids: BTreeSet<RowId> = BTreeSet::new();
    {
        let shared = store_of(dir);
        let mut ix = shared.lock().await;
        refresh(dir, &mut ix).await?;
        for (who, set) in ix.groups.get(trace_id).into_iter().flatten() {
            if admits(scope, who) {
                ids.extend(set.iter().map(|(_, r)| *r));
            }
        }
        if scope.is_none() {
            ids.extend(
                ix.unproven
                    .iter()
                    .filter(|(_, t)| t.as_deref() == Some(trace_id))
                    .map(|(r, _)| *r),
            );
        }
    }
    let mut out = Vec::new();
    for id in ids {
        let statements = dir.edition2_voices(&id).await?;
        let Some(row) = statements
            .iter()
            .find_map(|b| rows::decode_statement(b).ok())
        else {
            continue;
        };
        let (signer, proven) = match load_row(dir, &id).await? {
            Loaded::Row(p) => (p.voices.first().map(|v| v.iss.clone()), true),
            _ => (None, false),
        };
        if !proven && scope.is_some() {
            continue;
        }
        if held_back(dir, &id, Some(&row.payload), Some(trace_id)).await? {
            continue;
        }
        out.push(RowOfTrace {
            row_id: id,
            family: row.family,
            signer,
            audience: audience_of(&row.payload),
            proven,
            statements,
        });
    }
    Ok(out)
}

// ---- one row ----------------------------------------------------------------

fn unread(kind: UnreadKind, reason: impl Into<String>) -> Unread {
    Unread {
        kind,
        reason: reason.into(),
    }
}

/// What a row is, once the gates are passed.
struct Gated {
    row: Option<Box<crate::present::PRow>>,
    audience: Audience,
    signer: Option<String>,
    trace_id: Option<String>,
    completed_ms: Option<i64>,
    held_us: i64,
    /// A reading already made: the row cannot be summarised.
    early: Option<Unread>,
    /// The Kernel's reading of a withdrawal waits.
    waits: bool,
}

/// Whether the row is held back: a root's purge of its bytes or of its trace
/// id, a takedown, or an erasure.
async fn held_back<D>(
    dir: &D,
    id: &RowId,
    payload: Option<&Value>,
    trace_id: Option<&str>,
) -> Result<bool, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    if mutant(MARKS_IGNORED) {
        return Ok(false);
    }
    if super::withdrawals::erased(dir, id).await? {
        return Ok(true);
    }
    let stated = payload.and_then(|p| {
        p.get_text("manifest")
            .and_then(|m| m.get_text("content_hash"))
            .and_then(Value::as_text)
            .and_then(|h| h.strip_prefix("sha256:"))
            .and_then(|h| hex::decode(h).ok())
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
    });
    let back = match stated {
        Some(sha) => super::takedown::keeps_back(dir, id, payload, &sha).await?,
        None => super::takedown::down(dir, id, payload).await?,
    };
    if back.is_some() {
        return Ok(true);
    }
    if let (Some(t), false) = (trace_id, mutant(TRACE_MARK_IGNORED)) {
        match dir
            .purge_tombstoned(
                crate::federation::steward_purge::PurgePlane::Trace.as_str(),
                t,
            )
            .await
        {
            Ok(Some(_)) => return Ok(true),
            Ok(None) | Err(crate::federation::Error::Unsupported { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

async fn gate<D>(
    dir: &D,
    id: &RowId,
    scope: Option<&CallerScope>,
) -> Result<Option<Gated>, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let Some(held_us) = dir.edition2_first_held_us(id).await? else {
        return Ok(None);
    };
    let loaded = load_row(dir, id).await?;
    let (early, p) = match &loaded {
        Loaded::Absent | Loaded::Object { .. } => return Ok(None),
        Loaded::Unproven { .. } => (
            Some(unread(
                UnreadKind::RowNotProven,
                "no statement of the row is proven: its signer's key is not held",
            )),
            None,
        ),
        Loaded::NotPresentable { error, .. } => (
            Some(unread(UnreadKind::RowNotPresentable, error.to_string())),
            None,
        ),
        Loaded::Row(p) => (None, Some(p.clone())),
    };
    if (mutant(UNPROVEN_HIDDEN) && matches!(loaded, Loaded::Unproven { .. }))
        || (mutant(NOT_PRESENTABLE_HIDDEN) && matches!(loaded, Loaded::NotPresentable { .. }))
    {
        return Ok(None);
    }
    let Some(stated) = stated_row(dir, id).await? else {
        return Ok(None);
    };
    if stated.family != crate::ingest::TRACE_FAMILY_ID || !is_trace_complete(&stated.payload) {
        return Ok(None);
    }
    let payload = p
        .as_ref()
        .and_then(|p| p.payload.clone())
        .unwrap_or_else(|| stated.payload.clone());
    let signer = p
        .as_ref()
        .and_then(|p| p.voices.first().map(|v| v.iss.clone()));
    let audience = audience_of(&payload);
    // The audience is asked before anything is read for the row.
    let who = Who {
        signer: Arc::from(signer.as_deref().unwrap_or(stated.iss.as_str())),
        audience: audience.clone(),
    };
    if !admits(scope, &who) {
        return Ok(None);
    }
    let trace_id = text(&payload, "trace_id");
    if held_back(dir, id, Some(&payload), trace_id.as_deref()).await? {
        return Ok(None);
    }
    let mut early = early;
    let mut waits = false;
    if let Some(p) = &p {
        match super::withdrawals::withdrawn_held(dir, p).await? {
            Ok(Some(_)) => return Ok(None),
            Ok(None) => {}
            Err(_) if mutant(WAIT_AS_NONE) => {}
            Err(_) => {
                waits = true;
                early = Some(unread(
                    UnreadKind::WithdrawalWaits,
                    "a withdrawal names the row and a row its reading needs is not held",
                ));
            }
        }
        if early.is_none() && Some(p.sub.as_str()) != signer.as_deref() {
            early = Some(unread(
                UnreadKind::RowMalformed,
                "the row's sub is not its proven signer: it is no row of an agent",
            ));
        }
    }
    Ok(Some(Gated {
        row: p,
        audience,
        signer,
        trace_id,
        completed_ms: Some(stated.asserted_at_ms).and_then(|m| i64::try_from(m).ok()),
        held_us,
        early,
        waits,
    }))
}

/// Whether the row stands as a trace: it is held, may be seen, and is not gone.
async fn live<D>(dir: &D, id: &RowId, scope: Option<&CallerScope>) -> Result<bool, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    Ok(gate(dir, id, scope).await?.is_some())
}

/// One row as an item; `None` where it is left out. `repeat_of`: the row that
/// counts, when this one is a repeat of it.
async fn read_row<D>(
    dir: &D,
    id: &RowId,
    scope: Option<&CallerScope>,
    repeat_of: Option<RowId>,
) -> Result<Option<SharedTrace>, TraceRowsError>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    let Some(g) = gate(dir, id, scope).await? else {
        return Ok(None);
    };
    let read = if let Some(first) = repeat_of {
        SharedTraceRead::Repeat { first }
    } else if let Some(u) = g.early.clone() {
        SharedTraceRead::Unread(u)
    } else if let (Some(p), Some(iss)) = (g.row.as_deref(), g.signer.as_deref()) {
        match read_summary(dir, p, iss, g.held_us).await? {
            Ok(s) => SharedTraceRead::Summary(Box::new(s)),
            Err(u) => SharedTraceRead::Unread(u),
        }
    } else {
        SharedTraceRead::Unread(unread(UnreadKind::RowMalformed, "the row has no signer"))
    };
    let _ = g.waits;
    Ok(Some(SharedTrace {
        row_id: *id,
        agent_identity_ref: g.signer,
        audience: g.audience,
        first_held_at: at_us(g.held_us),
        completed_at: g.completed_ms.and_then(at_ms),
        trace_id: g.trace_id,
        read,
    }))
}

/// What the blocking work needs: plain owned data.
struct Work {
    bytes: Vec<u8>,
    sealed: Option<([u8; 32], String)>,
    payload: Value,
    iss: String,
    held_us: i64,
    sha: [u8; 32],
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
    let no = |kind, reason: String| Ok(Err(unread(kind, reason)));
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
    // The length first: a body over the bound is not read into memory.
    match super::blobs::len(dir, &sha).await? {
        None => {
            return no(
                UnreadKind::BlobNotHeld,
                format!("the blob sha256:{} is not held here", hex::encode(sha)),
            )
        }
        Some(n) if n > MAX_SUMMARY_BLOB_BYTES && !mutant(SIZE_UNCHECKED) => {
            return no(
                UnreadKind::TraceTooLarge,
                format!(
                    "the blob is {n} bytes, over the {MAX_SUMMARY_BLOB_BYTES} a summary is made of"
                ),
            )
        }
        Some(_) => {}
    }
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
    let sealed = if crate::ingest::is_sealed_trace_blob(&held) {
        use crate::federation::at_rest_cascade as arc;
        let store = |e| TraceRowsError::from(BlobPlaneError::Store(e));
        let Some((_, wrapped)) = dir
            .get_at_rest_grant(&sha, arc::PERSIST_SELF_RECIPIENT)
            .await
            .map_err(store)?
        else {
            return no(
                UnreadKind::BlobNotReadable,
                "the blob is sealed and this node holds no grant to open it".into(),
            );
        };
        let master = dir.load_or_init_content_master().await.map_err(store)?;
        Some((master, wrapped))
    } else {
        None
    };
    let work = Work {
        bytes: held,
        sealed,
        payload: payload.clone(),
        iss: iss.to_owned(),
        held_us,
        sha,
    };
    // Opening, parsing, decomposing and folding are CPU work, and a body is
    // up to a megabyte: not on the async thread.
    tokio::task::spawn_blocking(move || heavy(work))
        .await
        .map_err(|e| TraceRowsError::Blocking(e.to_string()))
}

/// Test support: the blocking half on plain bytes (not sealed).
#[doc(hidden)]
pub fn read_blob_for_tests(
    bytes: Vec<u8>,
    sha: [u8; 32],
    payload: Value,
    iss: &str,
) -> Result<TraceSummary, Unread> {
    heavy(Work {
        bytes,
        sealed: None,
        payload,
        iss: iss.to_owned(),
        held_us: 0,
        sha,
    })
}

/// Test support: a mean of texts.
#[doc(hidden)]
#[must_use]
pub fn numeric_prefix_for_tests(s: &str) -> f64 {
    numeric_prefix(s)
}

/// The blocking half of [`read_summary`].
fn heavy(w: Work) -> Result<TraceSummary, Unread> {
    let digest: [u8; 32] = Sha256::digest(&w.bytes).into();
    if digest != w.sha && !mutant(DIGEST_UNCHECKED) {
        return Err(unread(
            UnreadKind::BlobMismatch,
            "the bytes held do not hash to the digest the row states",
        ));
    }
    let plain = match w.sealed {
        Some((master, wrapped)) => {
            use crate::federation::at_rest_cascade as arc;
            if mutant(SEALED_UNOPENED) {
                return Err(unread(UnreadKind::BlobNotReadable, "never opened"));
            }
            arc::unwrap_dek_for_persist(&master, &wrapped)
                .and_then(|dek| arc::AtRestEnvelope::from_bytes(&w.bytes).map(|e| (dek, e)))
                .and_then(|(dek, e)| arc::open(&dek, &e, None))
                .map_err(|e| {
                    unread(
                        UnreadKind::BlobNotReadable,
                        format!("the sealed blob does not open here: {e}"),
                    )
                })?
        }
        None => w.bytes,
    };
    let raw = crate::ingest::parse_trace_blob(&plain)
        .map_err(|e| unread(UnreadKind::TraceUnreadable, e.to_string()))?;
    let mut trace: CompleteTrace = serde_json::from_value(raw)
        .map_err(|e| unread(UnreadKind::TraceUnreadable, format!("not a trace: {e}")))?;
    if !mutant(MEMBERS_UNCHECKED) {
        crate::ingest::check_trace_row_members(&w.payload, &trace)
            .map_err(|e| unread(UnreadKind::BlobMismatch, e.to_string()))?;
    }
    // As the statement door does it: the trace is the signer's, by the row.
    trace.signature_key_id = w.iss;
    too_costly(&trace)?;
    let events = crate::store::decompose(&trace)
        .map_err(|e| unread(UnreadKind::TraceUnreadable, e.to_string()))?
        .events;
    let mut summary = summarize(&events)
        .ok_or_else(|| unread(UnreadKind::TraceUnreadable, "the trace has no components"))?;
    summary.admitted_at = Some(at_us(w.held_us));
    summary.agent_identity_ref = Some(trace.signature_key_id.clone());
    Ok(summary)
}

/// Decomposing copies a trace's own texts onto each of its rows. A trace whose
/// texts times its rows come to more than [`CONSTANTS_TIMES_ROWS_MAX`] bytes is
/// not decomposed.
fn too_costly(t: &CompleteTrace) -> Result<(), Unread> {
    let first = |key: &str| {
        t.components
            .iter()
            .find_map(|c| c.data.get(key).and_then(|v| v.as_str()).map(str::len))
            .unwrap_or(0)
    };
    let profile = t.deployment_profile.as_ref().map_or(0, |p| {
        p.agent_role.len()
            + p.agent_template.len()
            + p.deployment_domain.len()
            + p.deployment_type.len()
            + p.deployment_region.as_ref().map_or(0, String::len)
            + p.deployment_trust_mode.len()
    });
    let constants = t.trace_id.len()
        + t.thought_id.len()
        + t.task_id.as_ref().map_or(0, String::len)
        + t.agent_id_hash.len()
        + t.signature_key_id.len()
        + t.signature.len()
        + first("agent_name")
        + first("cognitive_state")
        + profile;
    if constants.saturating_mul(t.components.len()) > CONSTANTS_TIMES_ROWS_MAX {
        return Err(unread(
            UnreadKind::TraceTooLarge,
            format!(
                "the trace's own texts ({constants} bytes) copied onto each of its {} rows \
                 would be over {CONSTANTS_TIMES_ROWS_MAX} bytes",
                t.components.len()
            ),
        ));
    }
    Ok(())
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
/// there is none. One scan, and no more than [`NUMBER_TEXT_BYTES`] bytes of the
/// text are read.
fn numeric_prefix(s: &str) -> f64 {
    let b = s.trim_start().as_bytes();
    let b = &b[..b.len().min(NUMBER_TEXT_BYTES)];
    let digits = |mut i: usize| {
        let from = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        (i, i > from)
    };
    let mut i = 0;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let (after_int, has_int) = digits(i);
    i = after_int;
    let mut has_frac = false;
    if i < b.len() && b[i] == b'.' {
        let (after_frac, f) = digits(i + 1);
        if f || has_int {
            has_frac = f;
            i = after_frac;
        }
    }
    if !has_int && !has_frac {
        return 0.0;
    }
    let mantissa_end = i;
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        let mut j = i + 1;
        if j < b.len() && (b[j] == b'+' || b[j] == b'-') {
            j += 1;
        }
        let (after_exp, e) = digits(j);
        if e {
            i = after_exp;
        }
    }
    let parse = |end: usize| {
        std::str::from_utf8(&b[..end])
            .ok()
            .and_then(|t| t.parse::<f64>().ok())
            .filter(|f| f.is_finite())
    };
    parse(i).or_else(|| parse(mantissa_end)).unwrap_or(0.0)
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
