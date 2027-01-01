//! **A store of SQLite moves over by itself** (CIRISPersist#1389; `design/ceg-store/step4/MOVE.md`). Every store of a release before 64 is one.
//!
//! - [`at_open`]: an open of a folder moves the file beside it first. [`under_way`] says how far that is.
//! - [`look`] writes nothing and says what a move would meet. [`over::rehearse`] does all of one but the change.
//! - `facts` is the form in which the parts of the store give what becomes of a line of each table.
//! - `answers` asks both stores everything there is to ask, in tests.
//! - [`over`] moves: the statements, this device's facts and the bytes of its blobs.
//! - `sealed` is a file of sealed pairs (`Engine::open_mls_state`), which is taken over when it is opened.

#[cfg(any(test, feature = "ceg-under-test"))]
mod answers;
pub(crate) mod at_open;
mod earlier;
pub(crate) mod facts;
pub mod look;
mod old;
pub mod over;
#[cfg(feature = "encrypted-kv")]
pub(crate) mod sealed;
pub mod tables;
#[cfg(test)]
mod tests;

pub use at_open::{under_way, WORD};
