//! CIRISPersist#1389, step 4: moving an SQLite store into the CEG store. The design is `design/ceg-store/step4/MOVE.md`.
//!
//! - [`look`] writes nothing and says what a move would meet.
//! - `facts` is the form in which the parts of the store give what becomes of a line of each table.
//! - `answers` asks both stores everything there is to ask, before the change.
//! - [`over`] moves: the statements, this device's facts and the bytes of its blobs.
//! - `sealed` is a file of sealed pairs (`Engine::open_mls_state`), which is taken over when it is opened.

mod answers;
pub(crate) mod facts;
pub mod look;
mod old;
pub mod over;
#[cfg(feature = "encrypted-kv")]
pub(crate) mod sealed;
pub mod tables;
#[cfg(test)]
mod tests;
