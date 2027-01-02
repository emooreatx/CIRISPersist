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
//! # The six calls, for a host that has not read the code
//!
//! | call | needs the index | answers while it is built |
//! |---|---|---|
//! | `shared_traces_state(scope)` | yes | at once: `ready: false`, `classified` of `of` |
//! | `shared_traces(scope, filter, cursor, limit)` | yes | `Err(Building)` (transient) |
//! | `rows_of_trace(scope, trace_id)` | yes | `Err(Building)` (transient) |
//! | `rows_of_trace_for_host(trace_id)` | yes | `Err(Building)` (transient) |
//! | `shared_trace(scope, row_id)` | **no**: it reads the row and what proves it | as always |
//! | `warm_shared_traces()` / `shared_traces_ready()` | starts / waits for the build | see below |
//!
//! - A host calls `warm_shared_traces()` at its open if it expects to be asked
//!   (the engine does not start the build by itself: a node nobody asks pays
//!   nothing), or just asks: the first call starts the build. Each tick it asks
//!   `shared_traces_state`, which also keeps the index at the store's head.
//! - `Building` is **transient**: try again later. `ready: false` with the
//!   progress in the state says the same; `mark` is new for each build, so
//!   compare `moves` only while `mark` is the same.
//! - A page never waits; it may be **short and have a cursor** (`more`), since
//!   rows outside a window and every look at a row count in its budget.
//! - The caller's scope decides what is seen: a row it may not see is in no
//!   count and no page. Every item says its audience.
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
//! A row is given once per `(signer, trace id, audience)`: the row that counts
//! is the first, in the order the node first held them, **that can be read**
//! (has a summary). A row before it that cannot be read (its blob has not come)
//! is an item of its own, and every row after it is a
//! [`SharedTraceRead::Repeat`] that names it and has no summary. If the one that
//! counts is withdrawn or erased, the next readable one counts. A page finds it
//! once for the page and looks at no more than [`GROUP_LOOKED_AT`] rows of a
//! group; every look counts in the page's budget ([`SharedTracesPage::looks`]).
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
//! A row that can complete a proof (a key record, an occurrence that binds a
//! key, and every other row of the key plane, of identities, of delegations
//! and of ownership) makes the index look again at **all** the waiting rows.
//! That look is done by the task of the index, one row at a time (`WALK_STEP`),
//! never on a caller's path; while it is owed or running the state and the page
//! say `may_lack: true`. A waiting withdrawal that is proven moves the rows it
//! names (`moves`), the same as one that was proven at once; so does a
//! withdrawal whose verdict waited on a row and now counts. If more rows wait
//! than the index can list ([`MAX_UNPROVEN`]), the family is read again in the
//! same steps and `may_lack` stays true until the list has room. A statement
//! that does not read is kept as waiting and counted in `left_out`; it stops no
//! list. **A blob that arrives later does not move anything the state shows**:
//! the store's change log names statements, not bytes. A host keeps the rows it
//! got as [`SharedTraceRead::Unread`] (by their row id) and asks for them again
//! with [`shared_trace`]. **A takedown or a purge does not move `moves` either**
//! (each page asks the store again for them, at a cost per row): a host reads
//! again from time to time, and not only when `moves` changes.
//!
//! # What counts
//!
//! A row counts (in the state and in every page) only where one of its
//! statements is proven, its `sub` is that statement's `iss` (the agent's own
//! row), its dimension is `trace:complete:v1`, and its trace id is at most
//! [`MAX_TRACE_ID_BYTES`] long. Any other row is no row of an agent: it is in no
//! number and wakes nobody. A row that proves nothing yet, **or that cannot be
//! presented as one row yet** (for example an authored row whose author has
//! not stated it), is not lost: it is left out of every page and of the count,
//! it stays readable by its row id as `Unread` (`RowNotProven`,
//! `RowNotPresentable`), the node's own host sees it in
//! [`rows_of_trace`] with `proven: false`, and the index looks at it again
//! when its own statements change or the key that signed it lands.
//!
//! # The numbers a caller sees
//!
//! [`SharedTracesState::moves`] is the sum of one number for each audience the
//! caller may see, so a caller learns nothing of the rest; only a PROVEN
//! withdrawal moves it. [`SharedTracesState::mark`] is new for each build of
//! the index: compare `moves` only where the `mark` is the same.
//!
//! # The first build, a lost log, a build that fails
//!
//! The index is built in a task of its own, begun by the first read (or by
//! `warm`, which a host may call at open; on a built and current index it does
//! nothing). **No read waits for it**: while it runs the state answers
//! `ready: false` with how far it is (`classified` of `of`), and the other reads
//! answer [`TraceRowsError::Building`]. A caller that gives up does not stop it;
//! a task that dies (its runtime ends, a panic) leaves no flag behind, and the
//! next call starts a build. The proofs the build ran are written down after
//! every 10,000 rows (the new store keeps proofs in memory until it is left
//! alone or closes, so a kill right after a build loses them there and they are
//! run again; SQLite writes them at once).
//!
//! **No old index is ever served.** When the change log no longer reaches back
//! the index is dropped at once and the reads answer `Building`, as at the first
//! build. **A build that fails is told**: the next call gets the failure (once)
//! and starts a new build; no call gets an old count or `ready: true`, and
//! [`wait_ready`] ends with the failure. An index belongs to the opened store it
//! was built from: it is found by the store's address, and the entry holds a
//! `Weak` to the store, so no other store can be opened at that address while
//! the entry is kept, and the entry of a dropped store is removed at the next
//! call.
//!
//! After a build a task follows the log. One look when nothing changed is one
//! generation read compared with the index's, with no lock held over the read
//! (the store cannot wake the task; the clock, `FOLLOW_EVERY`, stays); a
//! caller that meets a change wakes it at once. It ends with the store.
//!
//! # Why `held` can be higher than the pages give
//!
//! [`SharedTracesState::held`] counts the rows that count (see above) that the
//! caller may see. A page leaves out a row that is withdrawn, erased, or held
//! back, and the count does not know it until the index moves on. **After a
//! root's purge of a row's bytes, of the row, or of its trace id, `held` stays
//! higher than the pages give**: a purge is not in the store's change log, so
//! the index is not told. It evens out when the purged row's statements leave
//! the store (the change log then names them) or when the index is built again
//! (after a restart, or when the log no longer reaches back). A withdrawal is
//! in the log, but it names the row and not its trace: a withdrawn trace is
//! counted until the row itself is erased. A host that needs the number of
//! pages' items counts the items of a full read.
//!
//! # A trace in a room
//!
//! A trace row whose audience is a room (`community`, `affiliations`, a
//! family) is seen by the members of that room and by nobody else, in all four
//! reads, and is counted for them only. **The door does not take such a trace
//! whole today**: it holds the signed statement and answers the sender with an
//! error (`owner_of is not carried by this directory`, see
//! `tests/ceg_room_traces.rs`), and the blob is not kept. So a member reads the
//! row as [`UnreadKind::BlobNotHeld`] until the door can take it.
//!
//! # The index, and its memory
//!
//! One index per store, built and moved on under one lock, in place, by the
//! store's change log (the whole family is read again where the log no longer
//! reaches back, and after a restart). A row that is erased leaves it on the
//! next call. The memory is measured in `tests/shared_traces_mem.rs`; the
//! number is in the report of the build that measured it. At most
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

/// The earlier rows of a group a page looks at to find the one that counts.
const GROUP_LOOKED_AT: usize = 256;

/// The most rows a withdrawal names whose verdict waits that the index watches.
const MAX_WAITING: usize = 1_000;

#[cfg(any(test, feature = "test-anchor"))]
static PENDING_LIMIT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn pending_limit() -> usize {
    #[cfg(any(test, feature = "test-anchor"))]
    {
        let n = PENDING_LIMIT.load(std::sync::atomic::Ordering::Relaxed);
        if n > 0 {
            return n;
        }
    }
    MAX_UNPROVEN
}

/// The stores whose index is kept.
pub const STORES_KEPT: usize = 8;

/// The longest text of a score a mean reads a number from.
const NUMBER_TEXT_BYTES: usize = 400;

/// What a trace's per-trace constants, copied onto each of its rows, may come to.
const CONSTANTS_TIMES_ROWS_MAX: usize = 32 * 1024 * 1024;

// ---- the page budget ---------------------------------------------------------

/// The page budget, for the tests.
#[cfg(any(test, feature = "test-anchor"))]
static BUDGET: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn budget_of(limit: usize) -> usize {
    #[cfg(any(test, feature = "test-anchor"))]
    {
        let b = BUDGET.load(std::sync::atomic::Ordering::Relaxed);
        if b > 0 {
            return b;
        }
    }
    LOOKED_AT_PER_PAGE.max(limit)
}

/// Test support: set the page budget (0: the constant).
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
    /// The blocking work of a summary did not finish, or the build of the
    /// index failed (the next call starts it again).
    #[error("trace rows: blocking work: {0}")]
    Blocking(String),
    /// The index of the held trace rows is being built (the first time, or again
    /// because the change log no longer reached back), in a task of its own.
    /// **Transient**: nothing waits for it; ask again later (or
    /// [`wait_ready`]). `classified` of `of` rows are done.
    #[error("trace rows: the index is being built, ask again later: {classified} of {of} rows")]
    Building {
        /// Rows classified so far.
        classified: u64,
        /// Rows to classify.
        of: u64,
    },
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
    /// Rows this node first held at or after this instant. **Every window is
    /// applied to every row, whatever the order**: a window that is not the
    /// order's own is checked row by row, each row it leaves out counts in the
    /// page's budget, and the page may come back short (even empty) with
    /// `more` and a cursor.
    pub held_from: Option<DateTime<Utc>>,
    /// Rows this node first held before this instant (see `held_from`).
    pub held_to: Option<DateTime<Utc>>,
    /// Traces completed after this instant (exclusive)... (see `held_from`)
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
    /// The store failed while this one row was read. The page goes on past it;
    /// ask for the row by its id later.
    StoreReadFailed,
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
    /// How many rows of the order the page passed (the cursor moved by this
    /// many), including rows a window left out.
    pub looked_at: usize,
    /// How many times the page looked at a row in the store (its own rows and
    /// the earlier rows of a trace id that it looked at to find the one that
    /// counts). The budget bounds this.
    pub looks: usize,
    /// Whether there is more after this page. **The page may be empty and still
    /// have more.**
    pub more: bool,
    /// **The page may lack rows that exist**: a look again at waiting rows is
    /// owed or running, or the list of waiting rows is full. Ask again later.
    pub may_lack: bool,
    /// Rows the index met and could not read (a statement that does not read):
    /// they are kept as waiting and are in no count and no page.
    pub left_out: u64,
    /// Where to go on from: set exactly when `more`.
    pub next_cursor: Option<SharedTraceCursor>,
}

/// What [`shared_traces_state`] says, of the rows the caller may see.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SharedTracesState {
    /// How many traces are held: one per `(signer, trace id, audience)`, of the
    /// rows that count. Withdrawn ones are in it (see the module's words).
    pub held: u64,
    /// When this node first held the newest row.
    pub newest_first_held_at: Option<DateTime<Utc>>,
    /// A number that moves when the rows the caller may see change (one came,
    /// one went, a key proved a waiting one, a proven withdrawal names one, or
    /// a withdrawal that waited now counts). It is the sum of the numbers of
    /// the audiences the caller may see, so it says nothing of the rest. Compare
    /// it only with `mark` unchanged.
    pub moves: u64,
    /// A mark that is new for each build of the index: a state with another
    /// `mark` is not comparable with this one (a restart, a rebuild).
    pub mark: u64,
    /// Whether the index is built and no build is running. While it is not:
    /// `classified` of `of` rows are done, and `held` is what is counted so far.
    pub ready: bool,
    /// Rows the running build has classified.
    pub classified: u64,
    /// Rows the running build has to classify.
    pub of: u64,
    /// **The state may lack rows that exist**: the index is not built, a look
    /// again at waiting rows is owed or running, or a list of waiting rows is
    /// full. `held` is then a lower bound; ask again later.
    pub may_lack: bool,
    /// Rows the index met and could not read (a statement that does not read):
    /// kept as waiting, in no count and no page.
    pub left_out: u64,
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

/// One row of the index, in the order of a trace id, then who, then when first held.
type Member = (Arc<str>, Arc<Who>, i64, RowId);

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

/// A trace row that does not count yet: its proof is not held, or it cannot be
/// presented as one row yet.
struct Pending {
    trace: Option<Arc<str>>,
    /// A statement that does not read: kept as waiting, counted in `left_out`.
    failed: bool,
}

#[derive(Default)]
struct Index {
    at: Option<Generation>,
    built: bool,
    mark: u64,
    /// A number for each `(signer, audience)` that moves when a row of it comes,
    /// goes, is proven, or is named by a proven withdrawal. Kept for the life
    /// of the index, so that a sum over the ones a caller may see never falls.
    bumps: BTreeMap<Arc<Who>, u64>,
    rows: BTreeMap<RowId, Entry>,
    held: Lane,
    done: Lane,
    members: BTreeSet<Member>,
    buckets: BTreeMap<Arc<Who>, Bucket>,
    pending: BTreeMap<RowId, Pending>,
    /// A row did not fit in `pending`: the family is read again at the next key.
    pending_full: bool,
    /// Rows a withdrawal names whose verdict waits on a row not held.
    waiting: BTreeSet<RowId>,
    /// The look again that is owed, done in steps by the task of the index: the
    /// waiting rows to classify again, the rows whose verdict waits, and
    /// whether the family is to be read again (the list of waiting rows was full).
    walk: std::collections::VecDeque<RowId>,
    walk_waiting: std::collections::VecDeque<RowId>,
    walk_family: bool,
    /// How many waiting rows are statements that do not read.
    failed_n: u64,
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

fn no_who() -> Arc<Who> {
    Arc::new(Who {
        signer: Arc::from(""),
        audience: Audience {
            cohort_scope: String::new(),
            cohort_target: None,
        },
    })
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

    /// A row that can complete a proof came: every waiting row is to be
    /// looked at again, in steps, by the task of the index.
    fn owe(&mut self) {
        // What is queued stays queued (a second owing must not drop the rows a
        // step of the family has queued): only what is not queued yet is added.
        let queued: BTreeSet<RowId> = self.walk.iter().copied().collect();
        let add: Vec<RowId> = self
            .pending
            .keys()
            .copied()
            .filter(|id| !queued.contains(id))
            .collect();
        self.walk.extend(add);
        let queued: BTreeSet<RowId> = self.walk_waiting.iter().copied().collect();
        let add: Vec<RowId> = self
            .waiting
            .iter()
            .copied()
            .filter(|id| !queued.contains(id))
            .collect();
        self.walk_waiting.extend(add);
        self.walk_family |= self.pending_full;
    }

    fn is_owed(&self) -> bool {
        !self.walk.is_empty() || !self.walk_waiting.is_empty() || self.walk_family
    }

    /// Whether a list may lack rows that exist.
    fn may_lack(&self) -> bool {
        self.is_owed() || self.pending_full || self.waiting.len() >= MAX_WAITING
    }

    fn bump(&mut self, who: &Arc<Who>) {
        *self.bumps.entry(who.clone()).or_default() += 1;
    }

    /// The rows of one group (a trace id of one signer in one audience), the
    /// first held first.
    fn group(&self, trace: &Arc<str>, who: &Arc<Who>) -> impl Iterator<Item = &Member> {
        let (t, w) = (trace.clone(), who.clone());
        self.members
            .range((
                Bound::Included((t.clone(), w.clone(), i64::MIN, RowId([0; 32]))),
                Bound::Unbounded,
            ))
            .take_while(move |m| m.0 == t && m.1 == w)
    }

    fn insert(&mut self, id: RowId, e: Entry) {
        lane_add(&mut self.held, &e.who.signer, (e.held_us, id));
        lane_add(&mut self.done, &e.who.signer, (e.done_ms, id));
        let first = self.group(&e.trace, &e.who).next().is_none();
        self.members
            .insert((e.trace.clone(), e.who.clone(), e.held_us, id));
        let b = self.buckets.entry(e.who.clone()).or_default();
        if first {
            b.groups += 1;
        }
        b.held.insert((e.held_us, id));
        self.bump(&e.who.clone());
        self.rows.insert(id, e);
    }

    fn remove(&mut self, id: &RowId) -> bool {
        let Some(e) = self.rows.remove(id) else {
            return false;
        };
        lane_del(&mut self.held, &e.who.signer, &(e.held_us, *id));
        lane_del(&mut self.done, &e.who.signer, &(e.done_ms, *id));
        self.members
            .remove(&(e.trace.clone(), e.who.clone(), e.held_us, *id));
        let emptied = self.group(&e.trace, &e.who).next().is_none();
        if let Some(b) = self.buckets.get_mut(&e.who) {
            if emptied {
                b.groups = b.groups.saturating_sub(1);
            }
            b.held.remove(&(e.held_us, *id));
            if b.held.is_empty() {
                self.buckets.remove(&e.who);
            }
        }
        self.bump(&e.who);
        true
    }

    /// Take in what one row is now. Whether the rows that count changed.
    fn apply(&mut self, id: &RowId, seen: Seen) -> bool {
        let old = self.rows.get(id).cloned();
        if self.pending.remove(id).is_some_and(|p| p.failed) {
            self.failed_n = self.failed_n.saturating_sub(1);
        }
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
                true
            }
            Seen::Pending { trace, failed } => {
                let gone = self.remove(id);
                if self.pending.len() < pending_limit() {
                    self.pending.insert(
                        *id,
                        Pending {
                            trace: trace.map(|t| Arc::from(t.as_str())),
                            failed,
                        },
                    );
                    if failed {
                        self.failed_n += 1;
                    }
                } else {
                    self.pending_full = true;
                }
                gone
            }
            Seen::Withdraws(names) => {
                // A withdrawal that was waiting and now counts moves the rows
                // it names, the same as one that was proven at once.
                let mut moved = false;
                for n in &names {
                    if let Some(w) = self.rows.get(n).map(|e| e.who.clone()) {
                        self.bump(&w);
                        moved = true;
                    }
                }
                moved
            }
            Seen::Nothing | Seen::KeyPlane => self.remove(id),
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
    /// Its proof is not held, or it is not presentable as one row yet.
    Pending {
        trace: Option<String>,
        failed: bool,
    },
    /// A PROVEN withdrawal, and the rows it names.
    Withdraws(Vec<RowId>),
    /// A row that proves these keys.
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
        // Only a proven withdrawal moves anything: a stranger's does not. One
        // whose proof waits is kept as waiting, and moves the rows it names
        // when it is proven.
        let names: Vec<RowId> = row.names.iter().map(|n| n.row).collect();
        return Ok(match load_row(dir, id).await? {
            Loaded::Row(_) => Seen::Withdraws(names),
            Loaded::Unproven { .. } | Loaded::NotPresentable { .. } => Seen::Pending {
                trace: None,
                failed: false,
            },
            _ => Seen::Nothing,
        });
    }
    // Every row that can complete a proof starts the look again: the key
    // records and the occurrences that bind a key (`keys_proved_by`), and the
    // rows of the key plane that a proof chain walks (an owner's binding of an
    // agent, a further key's own record, a delegation).
    if !super::admit::keys_proved_by(&row.bytes).is_empty() || completes_proofs(&row.family) {
        return Ok(Seen::KeyPlane);
    }
    if row.family != crate::ingest::TRACE_FAMILY_ID || !is_trace_complete(&row.payload) {
        return Ok(Seen::Nothing);
    }
    let trace = text(&row.payload, "trace_id");
    Ok(match load_row(dir, id).await? {
        Loaded::Unproven { .. } | Loaded::NotPresentable { .. } => Seen::Pending {
            trace,
            failed: false,
        },
        Loaded::Row(p) => {
            // A row that waits needs no time of first holding; one that counts does.
            let Some(held_us) = dir.edition2_first_held_us(id).await? else {
                return Ok(Seen::Pending {
                    trace,
                    failed: false,
                });
            };
            let signer = p.voices.first().map(|v| v.iss.clone());
            match (signer, trace) {
                (Some(signer), Some(trace))
                    if p.sub == signer && trace.len() <= MAX_TRACE_ID_BYTES =>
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
        Loaded::Absent | Loaded::Object { .. } => Seen::Nothing,
    })
}

/// Whether a row of this family can complete a proof: the key plane, and the
/// bindings that a proof chain walks. Read from the chain, not from a list of
/// cases met: every family of the key plane, of identities, of delegations
/// and of ownership.
fn completes_proofs(family: &str) -> bool {
    family.starts_with("key:")
        || family.starts_with("identity:")
        || family.starts_with("self:")
        || family.starts_with("ownership:")
        || family == super::admit::ownership_family_id().as_str()
}

/// [`classify`], where a statement that does not read does not stop the list:
/// the row is kept as waiting and counted in `left_out`.
async fn classify_kept<D>(dir: &D, id: &RowId) -> Seen
where
    D: FederationDirectory + ?Sized,
{
    match classify(dir, id).await {
        Ok(s) => s,
        Err(_) => Seen::Pending {
            trace: None,
            failed: true,
        },
    }
}

/// How many rows one step of the look again takes under the lock: one, as a
/// row that waits on a withdrawal can cost ten milliseconds (measured), and a
/// caller waits at most for one step.
const WALK_STEP: usize = 1;

/// One step of the look again owed (see [`Index::owe`]): at most `n` rows are
/// classified again, or the family is read again. Nothing here runs on a
/// caller's path; the task of the index calls it.
async fn walk_step<D>(dir: &D, ix: &mut Index, n: usize)
where
    D: FederationDirectory + ?Sized,
{
    let mut done = 0;
    while done < n {
        if let Some(id) = ix.walk.front().copied() {
            let s = classify_kept(dir, &id).await;
            ix.walk.pop_front();
            ix.apply(&id, s);
            done += 1;
        } else if let Some(id) = ix.walk_waiting.front().copied() {
            match load_row(dir, &id).await {
                Ok(Loaded::Row(p)) => {
                    if matches!(super::withdrawals::withdrawn_held(dir, &p).await, Ok(Ok(_))) {
                        ix.waiting.remove(&id);
                        if let Some(w) = ix.rows.get(&id).map(|e| e.who.clone()) {
                            ix.bump(&w);
                        }
                    }
                }
                Ok(_) => {
                    ix.waiting.remove(&id);
                }
                Err(_) => {}
            }
            ix.walk_waiting.pop_front();
            done += 1;
        } else if ix.walk_family {
            // The list of waiting rows was full: the family is read again and
            // the rows the index does not know are looked at, in steps.
            let Ok(ids) = dir
                .edition2_rows_of_family(crate::ingest::TRACE_FAMILY_ID)
                .await
            else {
                break;
            };
            ix.pending_full = false;
            ix.walk_family = false;
            for id in ids {
                if !ix.rows.contains_key(&id) && !ix.pending.contains_key(&id) {
                    ix.walk.push_back(id);
                }
            }
            done += 1;
        } else {
            break;
        }
    }
}

enum Outcome {
    Fresh,
    /// The change log does not reach back, or the store keeps none: a build is
    /// needed.
    LogLost,
}

/// Bring the index to the store's present generation by the change log.
async fn refresh<D>(dir: &D, ix: &mut Index) -> Result<Outcome, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    // The generation before the rows: a change met early is only read twice.
    let generation = dir.edition2_generation().await?;
    let (Some(g), Some(at)) = (generation, ix.at) else {
        return Ok(Outcome::LogLost);
    };
    if g == at {
        return Ok(Outcome::Fresh);
    }
    if at.seq == 0 {
        // The store had no change yet when the index was built: the log keeps no
        // entry for the generation 0, so it cannot say what changed since. What
        // the family holds now is read instead, and only the rows new to the
        // index are looked at (no whole build, and the old index does not serve
        // stale).
        return catch_up(dir, ix, g).await;
    }
    let Some((head, ids)) = dir.edition2_changed_since(&at).await? else {
        return Ok(Outcome::LogLost);
    };
    let mut plane = false;
    for id in &ids {
        let s = classify_kept(dir, id).await;
        plane |= matches!(s, Seen::KeyPlane);
        ix.apply(id, s);
    }
    if plane {
        ix.owe();
    } else if !ids.is_empty() && !ix.waiting.is_empty() {
        // Whatever came may be the row a waiting withdrawal waits on.
        let queued: BTreeSet<RowId> = ix.walk_waiting.iter().copied().collect();
        let add: Vec<RowId> = ix
            .waiting
            .iter()
            .copied()
            .filter(|id| !queued.contains(id))
            .collect();
        ix.walk_waiting.extend(add);
    }
    ix.at = Some(head);
    Ok(Outcome::Fresh)
}

/// Bring an index that was built at generation 0 to the generation `g`: the rows
/// the family holds now that the index does not know are looked at; the rows it
/// holds that the family does not are dropped.
async fn catch_up<D>(dir: &D, ix: &mut Index, g: Generation) -> Result<Outcome, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    let ids = dir
        .edition2_rows_of_family(crate::ingest::TRACE_FAMILY_ID)
        .await?;
    let now: BTreeSet<RowId> = ids.iter().copied().collect();
    let gone: Vec<RowId> = ix
        .rows
        .keys()
        .chain(ix.pending.keys())
        .filter(|id| !now.contains(id))
        .copied()
        .collect();
    for id in gone {
        ix.apply(&id, Seen::Nothing);
    }
    for id in ids {
        if ix.rows.contains_key(&id) || ix.pending.contains_key(&id) {
            continue;
        }
        let s = classify_kept(dir, &id).await;
        ix.apply(&id, s);
    }
    // A key that came is a row of another family: read the rows that wait again.
    ix.owe();
    ix.at = Some(g);
    Ok(Outcome::Fresh)
}

/// How far a build is.
#[derive(Default)]
struct Progress {
    building: std::sync::atomic::AtomicBool,
    following: std::sync::atomic::AtomicBool,
    /// A look again is owed (mirrors the index, so a reader need not take its lock).
    owed: std::sync::atomic::AtomicBool,
    classified: std::sync::atomic::AtomicU64,
    of: std::sync::atomic::AtomicU64,
    failed: Mutex<Option<String>>,
}

#[derive(Default)]
struct Store {
    ix: tokio::sync::Mutex<Index>,
    prog: Progress,
    /// Wakes the task of the index when a look again is owed.
    wake: tokio::sync::Notify,
}

/// Runs a closure when dropped: a task that ends in any way (its runtime shut
/// down, a panic) clears its flag, so that the next call starts a new one.
struct Clear<F: FnMut()>(F);

impl<F: FnMut()> Drop for Clear<F> {
    fn drop(&mut self) {
        (self.0)();
    }
}

fn new_mark() -> u64 {
    // Random for each build: the low 64 bits of a fresh UUID.
    uuid::Uuid::new_v4().as_u128() as u64
}

/// Build an index off to the side, under one kept state so that the proofs
/// run are written down at its end.
async fn build_index<D>(dir: &D, prog: &Progress) -> Result<Index, TraceRowsError>
where
    D: FederationDirectory + ?Sized,
{
    use std::sync::atomic::Ordering::Relaxed;
    let mut ix = Index {
        mark: new_mark(),
        ..Index::default()
    };
    #[cfg(any(test, feature = "test-anchor"))]
    while HOLD_BUILD.load(std::sync::atomic::Ordering::Relaxed) {
        crate::host::rt::sleep(std::time::Duration::from_millis(5)).await;
    }
    // The generation before the rows.
    let generation = dir.edition2_generation().await?;
    let ids = dir
        .edition2_rows_of_family(crate::ingest::TRACE_FAMILY_ID)
        .await?;
    prog.classified.store(0, Relaxed);
    prog.of.store(ids.len() as u64, Relaxed);
    // In pieces, so that the proofs run are written down at the end of each
    // piece and not only at the end of the build: a kill in the middle then
    // loses the last piece's proofs at most, not all of them.
    for piece in ids.chunks(BUILD_PIECE) {
        rows::held(dir, async {
            for id in piece {
                let s = classify_kept(dir, id).await;
                ix.apply(id, s);
                prog.classified.fetch_add(1, Relaxed);
            }
            Ok::<(), TraceRowsError>(())
        })
        .await?;
    }
    ix.at = generation;
    ix.built = true;
    Ok(ix)
}

/// Rows of a build between two writings of the proofs it has run.
const BUILD_PIECE: usize = 10_000;

/// How often the task that follows the change log looks.
const FOLLOW_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

/// After a build: a task that keeps the index at the store's head and does the
/// look again that is owed, in steps (`WALK_STEP` rows under the lock, never
/// on a caller's path). When nothing is owed one look is the comparison of one
/// number: the store's generation against the index's, with no lock held over the
/// read of the store. The store cannot wake the task when something changed, so
/// the clock stays (`FOLLOW_EVERY`); a caller that meets a change wakes it at
/// once. It holds the store only weakly and ends when the store is gone or no
/// longer kept.
fn follow<D>(dir: &Arc<D>, st: &Arc<Store>)
where
    D: FederationDirectory + ?Sized + 'static,
{
    use std::sync::atomic::Ordering::SeqCst;
    if st.prog.following.swap(true, SeqCst) {
        return;
    }
    let (weak, st) = (Arc::downgrade(dir), st.clone());
    let _detached = crate::host::rt::spawn(async move {
        let st2 = st.clone();
        let _clear = Clear(move || st2.prog.following.store(false, SeqCst));
        loop {
            // Only this task holds it: nobody asks, the store is not kept.
            if Arc::strong_count(&st) <= 1 {
                break;
            }
            let Some(dir) = weak.upgrade() else { break };
            if st.prog.owed.load(SeqCst) {
                let mut ix = st.ix.lock().await;
                if ix.built {
                    walk_step(dir.as_ref(), &mut ix, WALK_STEP).await;
                }
                st.prog.owed.store(ix.is_owed(), SeqCst);
                drop(ix);
                crate::host::rt::sleep(std::time::Duration::from_millis(1)).await;
                continue;
            }
            drop(dir);
            tokio::select! {
                () = st.wake.notified() => {}
                () = crate::host::rt::sleep(FOLLOW_EVERY) => {}
            }
            let Some(dir) = weak.upgrade() else { break };
            let at = st.ix.lock().await.at;
            if !matches!(dir.edition2_generation().await, Ok(g) if g != at) {
                continue;
            }
            let mut ix = st.ix.lock().await;
            if !ix.built {
                continue;
            }
            match refresh(dir.as_ref(), &mut ix).await {
                Ok(Outcome::LogLost) => {
                    *ix = Index::default();
                    drop(ix);
                    start_build(&dir, &st);
                }
                Ok(Outcome::Fresh) => {
                    st.prog.owed.store(ix.is_owed(), SeqCst);
                }
                Err(_) => {}
            }
        }
    });
}

/// Start the build in a task of its own, unless one runs. A caller that goes
/// away does not stop it; a task that dies leaves no flag behind.
fn start_build<D>(dir: &Arc<D>, st: &Arc<Store>)
where
    D: FederationDirectory + ?Sized + 'static,
{
    use std::sync::atomic::Ordering::SeqCst;
    if st.prog.building.swap(true, SeqCst) {
        return;
    }
    let (dir, st) = (dir.clone(), st.clone());
    let _detached = crate::host::rt::spawn(async move {
        let st2 = st.clone();
        let _clear = Clear(move || st2.prog.building.store(false, SeqCst));
        match build_index(dir.as_ref(), &st.prog).await {
            Ok(fresh) => {
                let owed = fresh.is_owed();
                *st.ix.lock().await = fresh;
                st.prog.owed.store(owed, SeqCst);
                follow(&dir, &st);
            }
            Err(e) => {
                *st.prog
                    .failed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(e.to_string());
            }
        }
    });
}

/// One kept store: the address it was found by, its index, and a question that
/// says whether the opened store it belongs to is still alive. The question
/// holds a `Weak` to the store, which keeps its allocation, so that no other
/// store can be opened at the same address while the entry is kept: **an index
/// never outlives the store it was built from, and never serves another.**
type Kept = (usize, Arc<Store>, Arc<dyn Fn() -> bool + Send + Sync>);

/// The stores kept, the last asked first.
static STORES: Mutex<Vec<Kept>> = Mutex::new(Vec::new());

fn store_of<D: ?Sized + Send + Sync + 'static>(dir: &Arc<D>) -> Arc<Store> {
    let key = Arc::as_ptr(dir).cast::<()>() as usize;
    let mut all = STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    all.retain(|(_, _, alive)| alive());
    if let Some(i) = all.iter().position(|(k, _, _)| *k == key) {
        let kept = all.remove(i);
        all.insert(0, kept);
    } else {
        let weak = Arc::downgrade(dir);
        let alive: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || weak.strong_count() > 0);
        all.insert(0, (key, Arc::default(), alive));
        all.truncate(STORES_KEPT);
    }
    all[0].1.clone()
}

fn failure(st: &Store) -> Option<TraceRowsError> {
    st.prog
        .failed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .map(TraceRowsError::Blocking)
}

fn building_now(st: &Store) -> TraceRowsError {
    use std::sync::atomic::Ordering::Relaxed;
    TraceRowsError::Building {
        classified: st.prog.classified.load(Relaxed),
        of: st.prog.of.load(Relaxed),
    }
}

/// The index is not built: a failure of the last build is told once (and a new
/// build starts, so the next call sees it run); else a build is started.
fn not_built<D>(dir: &Arc<D>, st: &Arc<Store>) -> TraceRowsError
where
    D: FederationDirectory + ?Sized + 'static,
{
    let told = failure(st);
    start_build(dir, st);
    told.unwrap_or_else(|| building_now(st))
}

/// Run `f` on the index, brought up to date. `Err(Building)` at once while a
/// build runs. **No old index is served:** when the change log no longer reaches
/// back the index is dropped, a build starts, and the answer is `Building`.
async fn with_index<D, T>(dir: &Arc<D>, f: impl FnOnce(&Index) -> T) -> Result<T, TraceRowsError>
where
    D: FederationDirectory + ?Sized + 'static,
{
    let st = store_of(dir);
    let mut ix = st.ix.lock().await;
    if !ix.built {
        drop(ix);
        return Err(not_built(dir, &st));
    }
    let lost = matches!(refresh(dir.as_ref(), &mut ix).await?, Outcome::LogLost);
    if lost {
        // An index that lacks what happened since could hand out a row that was
        // withdrawn or taken down meanwhile: it is dropped, none is served.
        *ix = Index::default();
        drop(ix);
        start_build(dir, &st);
        return Err(building_now(&st));
    }
    woken(&st, &ix);
    Ok(f(&ix))
}

/// After a refresh: tell the task of the index that a look again is owed.
fn woken(st: &Store, ix: &Index) {
    let owed = ix.is_owed();
    st.prog
        .owed
        .store(owed, std::sync::atomic::Ordering::SeqCst);
    if owed {
        st.wake.notify_one();
    }
}

/// Test support: forget every kept index, as a process that has just started
/// has none.
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub fn forget_kept_for_tests() {
    STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clear();
}

/// Test support: make the kept index of `dir` name a generation the store never
/// had, as one whose change log no longer reaches back does.
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub async fn break_log_for_tests<D>(dir: &Arc<D>)
where
    D: FederationDirectory + ?Sized + 'static,
{
    let st = store_of(dir);
    let mut ix = st.ix.lock().await;
    if ix.at.is_some() {
        ix.at = Some(Generation {
            token: [0xEE; 16],
            seq: 1 << 40,
        });
    }
}

/// Test support: how many stores are kept, how many rows the index of `dir`
/// holds, and how many rows are pending.
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub async fn kept_for_tests<D>(dir: &Arc<D>) -> (usize, usize, usize)
where
    D: FederationDirectory + ?Sized + 'static,
{
    let st = store_of(dir);
    let n = STORES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .len();
    let ix = st.ix.lock().await;
    (n, ix.rows.len(), ix.pending.len())
}

#[cfg(any(test, feature = "test-anchor"))]
static HOLD_BUILD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Test support: a build that begins waits while this is set.
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub fn hold_build_for_tests(on: bool) {
    HOLD_BUILD.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Test support: lower the limit of pending rows (0: the constant).
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
pub fn set_pending_limit_for_tests(n: usize) {
    PENDING_LIMIT.store(n, std::sync::atomic::Ordering::Relaxed);
}

/// Test support: an index of `n` synthetic rows (signers, trace ids and times as
/// real ones), for a test that measures its memory.
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
#[must_use]
pub fn synthetic_index_for_tests(n: usize) -> Box<dyn std::any::Any + Send> {
    let mut ix = Index::default();
    for k in 0..n {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(k as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        id[8..16].copy_from_slice(&(k as u64).to_le_bytes());
        let signer = format!("urn:ciris:agent:{:04}", k % 50);
        let audience = Audience {
            cohort_scope: "federation".into(),
            cohort_target: None,
        };
        let seen = Seen::Trace {
            held_us: 1_700_000_000_000_000 + k as i64,
            done_ms: 1_700_000_000_000 + k as i64,
            trace: format!("trace-th_seed_{:016x}-20270101{k:08}", k as u64 * 7919),
            signer,
            audience,
        };
        ix.apply(&RowId(id), seen);
    }
    Box::new(ix)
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
    scope.is_none_or(|s| {
        s.admits(
            &who.audience.cohort_scope,
            &who.signer,
            who.audience.cohort_target.as_deref(),
            Some(crate::ingest::TRACE_COMPLETE_DIMENSION),
        )
    })
}

/// **Start the build of the index now**, in a task of its own, if it is not
/// built: a host may call this at open, so that the first read does not begin
/// it. Nothing waits. See [`wait_ready`].
pub fn warm<D>(dir: &Arc<D>)
where
    D: FederationDirectory + ?Sized + 'static,
{
    let st = store_of(dir);
    // A built index does nothing: no new build, no new `mark`.
    if st.ix.try_lock().is_ok_and(|ix| ix.built) {
        return;
    }
    start_build(dir, &st);
}

/// **Wait until the index is built** (it starts the build if none runs). It
/// polls the state every 10 ms, so a caller that gives up costs nothing and the
/// build goes on. It never hangs: where the build fails it ends with that error.
///
/// # Errors
/// [`TraceRowsError`], where the build failed.
pub async fn wait_ready<D>(dir: &Arc<D>) -> Result<(), TraceRowsError>
where
    D: FederationDirectory + ?Sized + 'static,
{
    loop {
        let state = shared_traces_state(dir, &CallerScope::Unauthenticated).await?;
        // Built, and no look again owed or running.
        if state.ready
            && !store_of(dir)
                .prog
                .owed
                .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Ok(());
        }
        crate::host::rt::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// **How many traces are held and when the newest came**, of the rows `scope`
/// may see. One generation read when nothing changed; no blob and no row is
/// read. **It never waits for a build**: while the index is built for the first
/// time it answers at once with `ready: false` and how far the build is.
///
/// # Errors
/// [`TraceRowsError`].
pub async fn shared_traces_state<D>(
    dir: &Arc<D>,
    scope: &CallerScope,
) -> Result<SharedTracesState, TraceRowsError>
where
    D: FederationDirectory + ?Sized + 'static,
{
    use std::sync::atomic::Ordering::Relaxed;
    let st = store_of(dir);
    let mut ix = st.ix.lock().await;
    let not_ready = |st: &Store, e: Option<TraceRowsError>| match e {
        Some(e) => Err(e),
        None => Ok(SharedTracesState {
            ready: false,
            may_lack: true,
            classified: st.prog.classified.load(Relaxed),
            of: st.prog.of.load(Relaxed),
            ..SharedTracesState::default()
        }),
    };
    if !ix.built {
        drop(ix);
        let told = failure(&st);
        start_build(dir, &st);
        return not_ready(&st, told);
    }
    if let Outcome::LogLost = refresh(dir.as_ref(), &mut ix).await? {
        *ix = Index::default();
        drop(ix);
        start_build(dir, &st);
        return not_ready(&st, None);
    }
    woken(&st, &ix);
    let mut state = SharedTracesState {
        mark: ix.mark,
        ready: !st.prog.building.load(Relaxed),
        may_lack: ix.may_lack() || st.prog.building.load(Relaxed),
        left_out: ix.failed_n,
        classified: st.prog.classified.load(Relaxed),
        of: st.prog.of.load(Relaxed),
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
    for (who, n) in &ix.bumps {
        if admits(Some(scope), who) {
            state.moves = state.moves.wrapping_add(*n);
        }
    }
    state.newest_first_held_at = newest.map(at_us);
    Ok(state)
}

/// The first rows of each group a page looks at, by trace id and who.
type Groups = BTreeMap<(Arc<str>, Arc<Who>), Vec<RowId>>;

/// What a page needs of one row, read under the index's lock.
struct Cand {
    key: i64,
    id: RowId,
    entry: Entry,
    /// A window of the filter leaves the row out.
    outside: bool,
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

/// The bounds the order's own window and a cursor make on its lane.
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

/// Whether the row is one of the agent asked.
fn agent_passes(f: &SharedTracesFilter, e: &Entry) -> bool {
    f.agent.is_none() || f.agent.as_deref() == Some(&*e.who.signer)
}

/// Whether every window of the filter holds for the row: both kinds, whatever
/// the order.
fn windows_hold(f: &SharedTracesFilter, e: &Entry) -> bool {
    f.held_from.is_none_or(|t| e.held_us >= us_of(t))
        && f.held_to.is_none_or(|t| e.held_us < us_of(t))
        && f.completed_after.is_none_or(|t| e.done_ms > ms_of(t))
        && f.completed_through.is_none_or(|t| e.done_ms <= ms_of(t))
}

/// The rows a page may read, in the order asked, up to `want`, and the first
/// [`GROUP_LOOKED_AT`] rows of each group they belong to.
fn candidates(
    ix: &Index,
    f: &SharedTracesFilter,
    cursor: Option<&SharedTraceCursor>,
    scope: &CallerScope,
    want: usize,
) -> (Vec<Cand>, Groups) {
    let by_held = f.order.by_held();
    let key_of = |e: &Entry| if by_held { e.held_us } else { e.done_ms };
    let (lo, hi) = bounds(f, cursor);
    let in_bounds = |p: &Pos| {
        (match &lo {
            Bound::Included(l) => p >= l,
            Bound::Excluded(l) => p > l,
            Bound::Unbounded => true,
        }) && (match &hi {
            Bound::Included(h) => p <= h,
            Bound::Excluded(h) => p < h,
            Bound::Unbounded => true,
        })
    };
    let mut picked: Vec<Pos> = Vec::new();
    if let Some(t) = &f.trace_id {
        // A trace id names a few rows: sort them.
        let trace: Arc<str> = Arc::from(t.as_str());
        let mut all: Vec<Pos> = ix
            .members
            .range((
                Bound::Included((trace.clone(), no_who(), i64::MIN, RowId([0; 32]))),
                Bound::Unbounded,
            ))
            .take_while(|m| m.0 == trace)
            .filter_map(|m| ix.rows.get(&m.3).map(|e| (key_of(e), m.3)))
            .filter(in_bounds)
            .filter(|(_, id)| {
                ix.rows
                    .get(id)
                    .is_some_and(|e| agent_passes(f, e) && admits(Some(scope), &e.who))
            })
            .collect();
        all.sort_unstable();
        if f.order.newest_first() {
            all.reverse();
        }
        all.truncate(want);
        picked = all;
    } else {
        let lane = if by_held { &ix.held } else { &ix.done };
        let set = match &f.agent {
            Some(a) => lane.by_signer.get(a.as_str()),
            None => Some(&lane.all),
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
    let mut groups = Groups::new();
    let cands = picked
        .into_iter()
        .filter_map(|(key, id)| {
            let entry = ix.rows.get(&id)?.clone();
            groups
                .entry((entry.trace.clone(), entry.who.clone()))
                .or_insert_with(|| {
                    ix.group(&entry.trace, &entry.who)
                        .take(GROUP_LOOKED_AT)
                        .map(|m| m.3)
                        .collect()
                });
            let outside = !windows_hold(f, &entry);
            Some(Cand {
                key,
                id,
                entry,
                outside,
            })
        })
        .collect();
    (cands, groups)
}

/// What a page keeps of the rows it has looked at.
struct Looked<'a, D: ?Sized> {
    dir: &'a D,
    scope: &'a CallerScope,
    looks: usize,
    cache: BTreeMap<RowId, Option<SharedTrace>>,
    waits: Vec<RowId>,
}

impl<D> Looked<'_, D>
where
    D: FederationDirectory + BlobStorage + ?Sized,
{
    /// The row read on its own, once for the page.
    async fn own(&mut self, c: &Entry, id: &RowId) -> Option<SharedTrace> {
        if let Some(hit) = self.cache.get(id) {
            return hit.clone();
        }
        self.looks += 1;
        let got = match read_row(self.dir, id, Some(self.scope), None).await {
            Ok(got) => got,
            // One row whose read fails is given as unread; the page goes on.
            Err(e) => Some(SharedTrace {
                row_id: *id,
                agent_identity_ref: Some(c.who.signer.to_string()),
                audience: c.who.audience.clone(),
                first_held_at: at_us(c.held_us),
                completed_at: at_ms(c.done_ms),
                trace_id: Some(c.trace.to_string()),
                read: SharedTraceRead::Unread(unread(UnreadKind::StoreReadFailed, e.to_string())),
            }),
        };
        if matches!(&got, Some(t) if matches!(&t.read, SharedTraceRead::Unread(u) if u.kind == UnreadKind::WithdrawalWaits))
        {
            self.waits.push(*id);
        }
        self.cache.insert(*id, got.clone());
        got
    }
}

/// **A page of the trace rows this node holds**, as summaries, of the rows
/// `scope` may see. See the module's words.
///
/// # Errors
/// [`TraceRowsError::InvalidArgument`] for a limit outside
/// `1..=`[`MOST_PER_PAGE`], a window that ends before it begins, or an agent
/// that is no identity reference; [`TraceRowsError::Building`] while the first
/// build runs; the reads'.
pub async fn shared_traces<D>(
    dir: &Arc<D>,
    scope: &CallerScope,
    filter: &SharedTracesFilter,
    cursor: Option<&SharedTraceCursor>,
    limit: usize,
) -> Result<SharedTracesPage, TraceRowsError>
where
    D: FederationDirectory + BlobStorage + ?Sized + 'static,
{
    if !(1..=MOST_PER_PAGE).contains(&limit) {
        return Err(TraceRowsError::InvalidArgument(format!(
            "limit must be in 1..={MOST_PER_PAGE}, got {limit}"
        )));
    }
    check_filter(filter)?;
    let budget = budget_of(limit);
    let (cands, groups) =
        with_index(dir, |ix| candidates(ix, filter, cursor, scope, budget + 1)).await?;
    let mut look = Looked {
        dir: dir.as_ref(),
        scope,
        looks: 0,
        cache: BTreeMap::new(),
        waits: Vec::new(),
    };
    let mut items = Vec::new();
    let mut looked_at = 0;
    let mut last: Option<(i64, RowId)> = None;
    // The row of each group that a summary was given for, in this page: where
    // none of the first rows of a group counts, the first readable row of the
    // page stands for the rest of it (the rows of a group beyond those looked at).
    let mut counted: BTreeMap<(Arc<str>, Arc<Who>), RowId> = BTreeMap::new();
    for c in cands.iter().take(budget) {
        if items.len() >= limit || look.looks >= budget {
            break;
        }
        looked_at += 1;
        last = Some((c.key, c.id));
        if c.outside {
            continue;
        }
        // The row that counts is the first, in the order of first holding, that
        // can be read (has a summary): a row before it that cannot is its own
        // item, and the rows after it are repeats.
        let mut first = None;
        let members = groups
            .get(&(c.entry.trace.clone(), c.entry.who.clone()))
            .map_or(&[][..], Vec::as_slice);
        for m in members {
            if *m == c.id {
                break;
            }
            let Some(e) = ({
                // The entry of an earlier row is the same group; its times are
                // only for the fallback of a failed read.
                let e = c.entry.clone();
                look.own(&e, m).await
            }) else {
                continue;
            };
            if matches!(e.read, SharedTraceRead::Summary(_)) {
                first = Some(*m);
                break;
            }
        }
        let group = (c.entry.trace.clone(), c.entry.who.clone());
        if first.is_none() {
            first = counted.get(&group).copied().filter(|f| *f != c.id);
        }
        let Some(mut item) = look.own(&c.entry, &c.id).await else {
            continue;
        };
        if let Some(first) = first {
            item.read = SharedTraceRead::Repeat { first };
        } else if matches!(item.read, SharedTraceRead::Summary(_)) {
            counted.insert(group, c.id);
        }
        items.push(item);
    }
    let waits = std::mem::take(&mut look.waits);
    let looks = look.looks;
    let st = store_of(dir);
    let (may_lack, left_out) = {
        let mut ix = st.ix.lock().await;
        for id in waits {
            if ix.waiting.len() < MAX_WAITING {
                ix.waiting.insert(id);
            }
        }
        (ix.may_lack(), ix.failed_n)
    };
    let more = looked_at < cands.len();
    let next_cursor = match (more, last) {
        (true, Some((key, row_id))) => Some(SharedTraceCursor { key, row_id }),
        _ => None,
    };
    Ok(SharedTracesPage {
        items,
        looked_at,
        looks,
        more,
        may_lack,
        left_out,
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
/// other signers are here too, and rows that prove nothing or cannot be
/// presented yet (for the node's own host only); a withdrawn row is here. A
/// row a root has purged, or held back by its trace id, is not.
///
/// `scope` `None` is the node's own host: every audience. A scope gives the
/// rows it may see, proven ones only.
///
/// # Errors
/// [`TraceRowsError::Building`] while the first build runs; the reads'.
pub async fn rows_of_trace<D>(
    dir: &Arc<D>,
    scope: Option<&CallerScope>,
    trace_id: &str,
) -> Result<Vec<RowOfTrace>, TraceRowsError>
where
    D: FederationDirectory + ?Sized + 'static,
{
    let ids: BTreeSet<RowId> = with_index(dir, |ix| {
        let trace: Arc<str> = Arc::from(trace_id);
        let mut ids: BTreeSet<RowId> = ix
            .members
            .range((
                Bound::Included((trace.clone(), no_who(), i64::MIN, RowId([0; 32]))),
                Bound::Unbounded,
            ))
            .take_while(|m| m.0 == trace)
            .filter(|m| admits(scope, &m.1))
            .map(|m| m.3)
            .collect();
        if scope.is_none() {
            ids.extend(
                ix.pending
                    .iter()
                    .filter(|(_, p)| p.trace.as_deref() == Some(trace_id))
                    .map(|(r, _)| *r),
            );
        }
        ids
    })
    .await?;
    let dir = dir.as_ref();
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
    if let Some(t) = trace_id {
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
        Some(n) if n > MAX_SUMMARY_BLOB_BYTES => {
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
    crate::host::rt::try_dispatch_blocking(move || heavy(work))
        .await
        .map_err(|e| TraceRowsError::Blocking(e.to_string()))
}

/// Test support: the blocking half on plain bytes (not sealed).
#[cfg(any(test, feature = "test-anchor"))]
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
#[cfg(any(test, feature = "test-anchor"))]
#[doc(hidden)]
#[must_use]
pub fn numeric_prefix_for_tests(s: &str) -> f64 {
    numeric_prefix(s)
}

/// The blocking half of [`read_summary`].
fn heavy(w: Work) -> Result<TraceSummary, Unread> {
    let digest: [u8; 32] = Sha256::digest(&w.bytes).into();
    if digest != w.sha {
        return Err(unread(
            UnreadKind::BlobMismatch,
            "the bytes held do not hash to the digest the row states",
        ));
    }
    let plain = match w.sealed {
        Some((master, wrapped)) => {
            use crate::federation::at_rest_cascade as arc;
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
    crate::ingest::check_trace_row_members(&w.payload, &trace)
        .map_err(|e| unread(UnreadKind::BlobMismatch, e.to_string()))?;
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
