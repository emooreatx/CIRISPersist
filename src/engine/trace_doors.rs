//! **The traces this node holds as signed rows**: the Engine's three verbs over
//! [`crate::ask::trace_rows`], on the Engine's one backend.

use super::{BackendDispatch, Engine};
use crate::ask::trace_rows::{
    self, RowOfTrace, SharedTrace, SharedTraceCursor, SharedTracesFilter, SharedTracesPage,
    SharedTracesState, TraceRowsError,
};

macro_rules! on_backend {
    ($s:expr, $b:ident => $e:expr) => {
        match &$s.backend {
            #[cfg(feature = "sqlite")]
            BackendDispatch::Sqlite(arc) => {
                let $b = arc;
                $e
            }
            #[cfg(feature = "ceg")]
            BackendDispatch::Ceg(arc) => {
                let $b = arc;
                $e
            }
            #[cfg(feature = "postgres")]
            BackendDispatch::Postgres(arc) => {
                let $b = arc;
                $e
            }
        }
    };
}

impl Engine {
    /// **A page of the trace rows this node holds**, as summaries, of the rows
    /// `scope` may see (its `admits` is asked with each row's own audience
    /// before a blob is read; what it may not see is left out without a word,
    /// in the count too). There is no default scope: the host says who asks.
    ///
    /// A trace that came from another node is held as its signed row and its
    /// blob; the summary is made from them ([`trace_rows::summarize`]).
    /// **A page may be empty and still not the last**: go on while `more`.
    /// See [`trace_rows`] for the order, the filter, repeats and unread rows.
    ///
    /// # Errors
    /// [`TraceRowsError`]; `limit` is `1..=`[`trace_rows::MOST_PER_PAGE`].
    pub async fn shared_traces(
        &self,
        scope: &crate::scope::CallerScope,
        filter: &SharedTracesFilter,
        cursor: Option<&SharedTraceCursor>,
        limit: usize,
    ) -> Result<SharedTracesPage, TraceRowsError> {
        on_backend!(self, b => trace_rows::shared_traces(b, scope, filter, cursor, limit).await)
    }

    /// **One trace row by its id**, as a page gives it: reads again a row that
    /// was `Unread` (its blob came, its key came), and a row that is not
    /// counted. `None` where it is not held, is gone or held back, or `scope`
    /// may not see it.
    ///
    /// # Errors
    /// [`TraceRowsError`].
    pub async fn shared_trace(
        &self,
        scope: &crate::scope::CallerScope,
        row: &crate::federation::edition2::names::RowId,
    ) -> Result<Option<SharedTrace>, TraceRowsError> {
        on_backend!(self, b => trace_rows::shared_trace(b.as_ref(), scope, row).await)
    }

    /// **How many traces are held and when the newest came**, of the rows
    /// `scope` may see; no blob is read, and after the first call one
    /// generation read answers while nothing changes.
    ///
    /// # Errors
    /// [`TraceRowsError`].
    pub async fn shared_traces_state(
        &self,
        scope: &crate::scope::CallerScope,
    ) -> Result<SharedTracesState, TraceRowsError> {
        on_backend!(self, b => trace_rows::shared_traces_state(b, scope).await)
    }

    /// **Every held signed row that carries `trace_id`**, of the rows `scope`
    /// may see (proven ones only), with signer, audience and the statements.
    ///
    /// # Errors
    /// [`TraceRowsError`].
    pub async fn rows_of_trace(
        &self,
        scope: &crate::scope::CallerScope,
        trace_id: &str,
    ) -> Result<Vec<RowOfTrace>, TraceRowsError> {
        on_backend!(self, b => trace_rows::rows_of_trace(b, Some(scope), trace_id).await)
    }

    /// **The node's own host** reads every row of a trace id, of every
    /// audience, proven or not, each with its signer, audience and whether it is
    /// proven. For the node's own host; a
    /// service that answers a caller uses [`Self::rows_of_trace`] with that
    /// caller's scope.
    ///
    /// # Errors
    /// [`TraceRowsError`].
    pub async fn rows_of_trace_for_host(
        &self,
        trace_id: &str,
    ) -> Result<Vec<RowOfTrace>, TraceRowsError> {
        on_backend!(self, b => trace_rows::rows_of_trace(b, None, trace_id).await)
    }

    /// **Start the build of the index of the held trace rows now**, in a task
    /// of its own. A host may call it at open so that the first read does not
    /// begin it. Nothing waits.
    pub fn warm_shared_traces(&self) {
        on_backend!(self, b => trace_rows::warm(b))
    }

    /// **Wait until the index of the held trace rows is built** (it starts the
    /// build if none runs). The build is a task of its own: a caller that gives
    /// up costs nothing and it goes on. The reads themselves never wait for it:
    /// until it is done a state says `ready: false` and the other reads answer
    /// [`TraceRowsError::Building`].
    ///
    /// # Errors
    /// [`TraceRowsError`], where the build failed.
    pub async fn shared_traces_ready(&self) -> Result<(), TraceRowsError> {
        on_backend!(self, b => trace_rows::wait_ready(b).await)
    }
}
