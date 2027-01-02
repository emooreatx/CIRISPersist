//! What the other threads of Python can do while an engine opens.
use std::sync::mpsc;
use std::time::Duration;

use pyo3::prelude::*;

use super::node_seat_view_tests::open_from_python;

/// In the start of an engine the genesis is put and the device's key is asked. Another thread of Python goes on meanwhile: a window, or a watch over the open.
#[test]
fn the_start_of_an_engine_lets_other_threads_of_python_go_on() {
    let (says, heard) = mpsc::channel();
    *::ciris_persist::engine::AT_START.lock() = Some(Box::new(move || {
        let (went_on, goes_on) = mpsc::channel();
        std::thread::spawn(move || Python::attach(|_| went_on.send(())));
        says.send(goes_on.recv_timeout(Duration::from_secs(20)).is_ok())
            .unwrap();
    }));
    let home = tempfile::tempdir().unwrap();
    let engine = open_from_python("sqlite::memory:", "start", home.path());
    assert!(
        heard.recv().unwrap(),
        "the start holds the interpreter's lock"
    );
    drop(engine);
}
