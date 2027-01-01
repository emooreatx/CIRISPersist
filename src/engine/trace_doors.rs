//! **The traces this node holds as signed rows**: the Engine's three verbs over
//! [`crate::ask::trace_rows`], on the Engine's one backend.

use super::{BackendDispatch, Engine};
use crate::ask::trace_rows::{
    self, RowOfTrace, SharedTraceCursor, SharedTracesFilter, SharedTracesPage, SharedTracesState,
    TraceRowsError,
};

macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
                let $b = arc.as_ref();
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc.as_ref();
                $e
            }
        }
    };
}

impl Engine {
    /// **A page of the trace rows this node holds**, as summaries. A trace that
    /// came from another node is held as its signed row (`trace:complete:v1`)
    /// and its blob; the summary is made from them, with the fields and rules of
    /// the one `list_trace_summaries` reads from `trace_events`
    /// ([`trace_rows::summarize`]), and `admitted_at` the instant this node first
    /// held the row.
    ///
    /// The order is that instant, then the row id; `cursor` (the last row of the
    /// page before) stays good when new rows come. `filter` names one agent (its
    /// identity reference) or all, and a window of that instant
    /// (`held_from <= t < held_to`). A row whose blob is not held yet, may not be
    /// read here or does not match is in the page with its reason
    /// ([`trace_rows::SharedTraceRead::Unread`]); a withdrawn or erased row is not.
    /// A trace kept only locally has no row and is not here.
    ///
    /// # Errors
    /// [`TraceRowsError`]; `limit` is `1..=`[`trace_rows::MOST_PER_PAGE`].
    pub async fn shared_traces(
        &self,
        filter: &SharedTracesFilter,
        cursor: Option<&SharedTraceCursor>,
        limit: usize,
    ) -> Result<SharedTracesPage, TraceRowsError> {
        on_backend!(self, b => trace_rows::shared_traces(b, filter, cursor, limit).await)
    }

    /// **How many trace rows are held and when the newest came**, cheap enough to
    /// be asked every minute: no blob is read, and after the first call one
    /// generation read answers while nothing changes.
    ///
    /// # Errors
    /// [`TraceRowsError`].
    pub async fn shared_traces_state(&self) -> Result<SharedTracesState, TraceRowsError> {
        on_backend!(self, b => trace_rows::shared_traces_state(b).await)
    }

    /// **Every held signed row that carries `trace_id`**: its row id, its family
    /// and its statements as received. Nothing is judged: a withdrawn row is
    /// here. A trace kept only locally has none.
    ///
    /// # Errors
    /// [`TraceRowsError`].
    pub async fn rows_of_trace(&self, trace_id: &str) -> Result<Vec<RowOfTrace>, TraceRowsError> {
        on_backend!(self, b => trace_rows::rows_of_trace(b, trace_id).await)
    }
}
