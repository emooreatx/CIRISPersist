//! What the other threads of Python can do while an engine opens.
use std::sync::mpsc;
use std::time::Duration;

use pyo3::prelude::*;

use super::node_seat_view_tests::open_from_python;

/// No other engine of these tests has this signer.
const KEY: &str = "at-the-start";

/// In the start of an engine the genesis is put and the device's key is asked. Another thread of Python goes on meanwhile: a window, or a watch over the open.
#[test]
fn the_start_of_an_engine_lets_other_threads_of_python_go_on() {
    let (says, heard) = mpsc::channel();
    let looks = Box::new(move || {
        let (went_on, goes_on) = mpsc::channel();
        std::thread::spawn(move || Python::attach(|_| went_on.send(())));
        says.send(goes_on.recv_timeout(Duration::from_secs(20)).is_ok())
            .unwrap();
    });
    ::ciris_persist::engine::AT_START
        .lock()
        .push((KEY.into(), looks));
    let home = tempfile::tempdir().unwrap();
    let engine = open_from_python("sqlite::memory:", KEY, home.path());
    assert!(
        heard.try_recv().expect("the start of this engine was seen"),
        "the start holds the interpreter's lock"
    );
    drop(engine);
}

/// What a test does at the start of its engine is not taken by the engine of another.
#[test]
fn another_engine_does_not_take_what_a_test_does_at_the_start() {
    let (says, heard) = mpsc::channel();
    let key = "nobody opens this one";
    let looks = Box::new(move || says.send(()).unwrap());
    ::ciris_persist::engine::AT_START
        .lock()
        .push((key.into(), looks));
    let home = tempfile::tempdir().unwrap();
    drop(open_from_python("sqlite::memory:", "another", home.path()));
    assert_eq!(heard.try_recv(), Err(mpsc::TryRecvError::Empty));
    ::ciris_persist::engine::AT_START
        .lock()
        .retain(|(of, _)| of != key);
}
