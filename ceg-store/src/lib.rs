//! The CEG store: a log of signed statements is the truth, and the index is a cache the log can rebuild.
//!
//! The design is `design/ceg-store/README.md`; the plan and who builds what is `ceg-store/PLAN.md`.
//! This crate has no dependency on ciris-persist. It knows nothing about who may do what: the Kernel
//! decides, the store keeps and finds.
//!
//! The modules, and the one direction they depend in:
//!
//! ```text
//! files  <-  log  <-  store  ->  index  ->  files
//!   ^                  |
//!   +----- sim --------+      (tests: every file operation recorded, cut, torn, failed)
//! ```
//!
//! `check` (behind the feature of its name) reads the log and an index, and compares them.
//!
//! `types` and `error` are shared by all and are the contract between the parts. Change them only
//! through the lead (see PLAN.md, "The contract").
#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "check")]
pub mod check;
pub mod error;
pub mod files;
pub mod index;
#[cfg(any(unix, windows))]
pub mod lock;
pub mod log;
pub mod sim;
/// Review only: nanoseconds spent, and facts changed.
#[allow(missing_docs)]
pub mod spent {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    pub static LOG: AtomicU64 = AtomicU64::new(0);
    pub static WIPE: AtomicU64 = AtomicU64::new(0);
    pub static ADD: AtomicU64 = AtomicU64::new(0);
    pub static FLUSH: AtomicU64 = AtomicU64::new(0);
    pub static FACTS: AtomicU64 = AtomicU64::new(0);
    pub fn on<T>(what: &AtomicU64, f: impl FnOnce() -> T) -> T {
        let t = std::time::Instant::now();
        let r = f();
        what.fetch_add(t.elapsed().as_nanos() as u64, Relaxed);
        r
    }
    pub fn taken() -> [u64; 5] {
        [&LOG, &WIPE, &ADD, &FLUSH, &FACTS].map(|a| a.swap(0, Relaxed))
    }
}
pub mod store;
mod turns;
pub mod types;

pub use error::{Error, Result};
