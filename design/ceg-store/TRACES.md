# Reading the traces a node holds (for the Server)

A trace another node shared arrives as a signed row (`trace:complete:v1`) and a blob. These calls read
what the node holds as summaries. The full words are the module page of `src/ask/trace_rows.rs`. A sentence
marked **(read, not tested)** is from the code and has no test of its own.

## The calls (Rust, on `Engine`)

Every read takes a `&CallerScope` first: `Unauthenticated` sees what is for the federation; an authenticated
scope also sees its own `self` rows and its rooms'. A row the caller may not see is in no count and no page.

| call | gives |
|---|---|
| `shared_traces(&scope, &SharedTracesFilter, Option<&SharedTraceCursor>, limit) -> SharedTracesPage` | a page of summaries, `limit` in 1..=1000 |
| `shared_trace(&scope, &RowId) -> Option<SharedTrace>` | one row by its id |
| `shared_traces_state(&scope) -> SharedTracesState` | how many traces are held, and the numbers below |
| `rows_of_trace(&scope, trace_id) -> Vec<RowOfTrace>` | every held proven row of one trace id the caller may see |
| `rows_of_trace_for_host(trace_id) -> Vec<RowOfTrace>` | the same for the node's own host: every audience, proven or not |
| `warm_shared_traces()` | start the build now, do not wait |
| `shared_traces_ready().await` | wait until built and no look again is owed; polls every 10 ms; ends with the failure if the build failed |

## `Building { classified, of }`

The reads need an index, built in a task of its own the first time (or when the store's change log no longer
reaches back). While it is built, `shared_traces`, `rows_of_trace` and `rows_of_trace_for_host` answer
`Err(TraceRowsError::Building { classified, of })` at once (`classified` of `of` rows are done). **It is
transient: ask again later.** `shared_traces_state` never waits and never fails for this: it says
`ready: false` with the same two numbers. `shared_trace` (one row by its id) never says `Building`: it reads the
row and what proves it, not the index.

What a host does: call `warm_shared_traces()` at its open if it expects to be asked (the engine never starts
the build by itself, so a node that nobody asks pays nothing); then either `shared_traces_ready().await` before
the first read, or show "preparing" and ask `shared_traces_state` again at each tick. A caller that gives up
does not stop the build. If the build fails, the next call gets the failure once and starts a new build.
**No index that is behind the store is ever served**: when the log is lost the index is dropped and the answer
is `Building` until the new one is there.

## The state

`held` (traces, one per signer, trace id and audience), `newest_first_held_at`, `moves`, `mark`, `ready`,
`classified`, `of`, `may_lack`, `left_out`. It is a read of one number when nothing changed.

- `mark` is new for each build of the index. **If `mark` changes under a host's feet, `moves` is not comparable
  with the last one: read everything again.**
- `moves` is the sum of a number for each audience the caller may see, so it says nothing of the rest. It moves
  when a row comes, is proven, or is named by a proven withdrawal (also one that waited and now counts).
  **It does not move for a takedown, a purge, or a blob that arrives later.** A host reads again from time to
  time and not only when `moves` changes. For a row it got as `Unread(BlobNotHeld)`, ask again by its id.
- `may_lack` is true while a look again at waiting rows is owed or running (after a key, an occurrence, a
  binding or another row that can complete a proof came), while the list of waiting rows is full, and while
  the index is not built. `held` and the page may then lack rows that exist: ask again later.
- `left_out`: rows the index met and could not read (a statement that does not read). They wait, are in no count
  and no page, and stop no list.

## Paging

`shared_traces` returns `items`, `looked_at`, `looks`, `more`, `may_lack`, `left_out`, `next_cursor`. **A page
may be empty or short and still have `more`**: go on with `next_cursor` while `more`. The page has a budget
of looks at the store; rows outside a window of the filter (both the held and the completed windows always
hold, whatever the order) and every look at an earlier row of a trace id count in it, and `looks` says how
many. The cursor moves by `looked_at`. One row per `(signer, trace id, audience)` counts; the others are
`Repeat { first }`. The row that counts is the first **that can be read**. Where more than 256 rows of one
trace id wait before it, the first readable row of the page stands for the rest of it; only the signer can
make this (it signs the rows).

**A summary is counted by `(agent_identity_ref, trace_id, audience)`, not by row id**: a first blob that comes
late gives a summary for the row asked by its id that another row already gave. A host counts by those three.

## Unread kinds (what a host does)

A row that cannot be summarised is given with `Unread { kind, reason }`: `RowNotProven` (its key or
binding has not come: ask later), `RowNotPresentable` (same; no door lets one in today, read), `BlobNotHeld`
(the blob has not come: ask again by the row id), `WithdrawalWaits` (a withdrawal waits on a row not held: ask
later), `TraceTooLarge` (over the limit: will not come), `RowMalformed`, `StoreReadFailed` (one read of the
store failed: ask again; a page where every read fails is a list of these, not an error) and the rest named in
`UnreadKind`. Withdrawn, erased, purged and taken-down rows are left out.

## Memory and time

The index takes 68 MB for 100,000 rows (684 bytes a row, measured with a counting allocator on the test's
synthetic rows, both stores). The task that follows the log looks once in 2 seconds: one generation read
compared with the index's, no lock held over the read; it ends with the store. The look again after a
row that can complete a proof is done by the task one row at a time (a row can cost ten milliseconds, so
a caller waits for one row at most), never on a caller's path.

## What is not promised

- A damaged trace record on the new store counts as not held (the store's rule for a damaged statement, and the
  store's news names it); the trace is out of the count and the page. A damaged **withdrawal** on the new
  store lets the withdrawn trace come back (the store's rule; a question for the store, not for this part).
- The proofs a build runs are written down after every 10,000 rows; the new store keeps them in memory until it
  is left alone or closes. **(read, not tested beyond a clean reopen)**
- PostgreSQL was not looked at.
