//! What the other threads of Python can do while an engine opens.
use std::sync::{mpsc, Mutex};
use std::time::Duration;

use pyo3::prelude::*;

use super::node_seat_view_tests::open_from_python;

/// What a test does once while an engine opens, and the name of the signer whose engine is to do it: tests share the process.
#[allow(clippy::type_complexity)]
static LOOKS: Mutex<Vec<(String, Box<dyn FnOnce() + Send>)>> = Mutex::new(Vec::new());

/// Called by the constructor on the thread that opens the store.
pub(super) fn while_it_opens(signer: &str) {
    let mut all = LOOKS.lock().unwrap();
    let mine = all.iter().position(|(of, _)| of == signer);
    let looks = mine.map(|at| all.swap_remove(at).1);
    drop(all);
    if let Some(looks) = looks {
        looks();
    }
}

/// An open can move a store or ask a device for its key. Another thread of Python goes on meanwhile: a window, or a watch over the open.
#[test]
fn an_open_lets_other_threads_of_python_go_on() {
    let (says, heard) = mpsc::channel();
    let looks = Box::new(move || {
        let (went_on, goes_on) = mpsc::channel();
        std::thread::spawn(move || Python::attach(|_| went_on.send(())));
        says.send(goes_on.recv_timeout(Duration::from_secs(20)).is_ok())
            .unwrap();
    });
    const KEY: &str = "while-it-opens";
    LOOKS.lock().unwrap().push((KEY.into(), looks));
    let home = tempfile::tempdir().unwrap();
    let engine = open_from_python("sqlite::memory:", KEY, home.path());
    assert!(
        heard.try_recv().expect("the open of this engine was seen"),
        "the open holds the interpreter's lock"
    );
    drop(engine);
}
