//! The Python surface of CIRISPersist as a crate of its own: the module `ciris_persist.ciris_persist`.
//!
//! [`register`](ffi::pyo3::register) puts the same classes and functions into another crate's module. [`current_rust_engine`] and
//! [`current_runtime_handle`] give Rust the engine that Python opened, also where no Python is on the stack.

#[macro_use]
mod store;

pub mod ffi;

pub use ffi::pyo3::{current_runtime_handle, current_rust_engine, register};
