//! The memory of the index of the held trace rows for 100,000 rows, measured with a counting allocator. Run with
//! `--run-ignored only --no-capture`; it prints the number.
#![cfg(all(feature = "sqlite", feature = "scrub", feature = "test-anchor"))]

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size(), Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

#[test]
#[ignore = "a measurement"]
fn the_index_for_100000_rows() {
    let before = LIVE.load(Ordering::Relaxed);
    let t = std::time::Instant::now();
    let ix = ciris_persist::ask::trace_rows::synthetic_index_for_tests(100_000);
    let bytes = LIVE.load(Ordering::Relaxed) - before;
    eprintln!(
        "INDEX 100000 rows: {} MB ({} bytes a row), built in {:?}",
        bytes / 1_000_000,
        bytes / 100_000,
        t.elapsed()
    );
    drop(ix);
}
