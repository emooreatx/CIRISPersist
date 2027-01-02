//! A place for a test's folder on a volume that keeps a sync, for the tests that want a store that is sure of that. The usual place for such folders
//! may lie on a volume that is mounted without barriers, as on GitHub's machines. The store says `BestEffort` there, and makes its index again
//! after a process died.
use ceg_store::files::{Durability, Files, SystemFiles};
use std::path::{Path, PathBuf};

/// The usual place, or the one in memory, or none: then it says what to do.
pub fn synced_folder() -> PathBuf {
    let keeps = |place: &Path| {
        let probe = place.join(format!("ceg-volume-{}-{:?}", std::process::id(), std::thread::current().id()));
        let says = SystemFiles::new(&probe).map(|f| f.durability());
        _ = std::fs::remove_dir_all(probe);
        says.is_ok_and(|d| d == Durability::Synced)
    };
    let places = [std::env::temp_dir(), "/dev/shm".into()];
    places.into_iter().find(|p| p.is_dir() && keeps(p)).expect("no volume here keeps a sync: name one in TMPDIR")
}
