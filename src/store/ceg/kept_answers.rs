//! SQLite's answers of this store's tests that ask both, kept as files (`tests/common/answers.rs`): what the tests of the agent's records and
//! those of the statements share.
use std::collections::BTreeMap;

use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};

use super::answers::Answers;
use crate::federation::edition2::names::RowId;

/// How a call and an answer are kept in a file (`tests/common/answers.rs`).
pub(super) trait Told {
    fn told(&self) -> Value;
}

macro_rules! told_by {
    (serde: $($t:ty),*) => { $(impl Told for $t {
        fn told(&self) -> serde_json::Value {
            serde_json::json!(self)
        }
    })* };
    ($($t:ty: |$it:ident| $as:expr),*) => { $(impl Told for $t {
        fn told(&self) -> serde_json::Value {
            let $it = self;
            $as
        }
    })* };
}

told_by!(serde: (), str, String, bool, i32, u32, usize);
told_by! {
    [u8; 32]: |it| json!(hex::encode(it)),
    RowId: |it| json!(hex::encode(it.0)),
    // a statement: what it is made of is not the store's, and two of them are the same if and only if these are
    Vec<u8>: |it| json!(format!("{} bytes {}", it.len(), hex::encode(Sha256::digest(it))))
}

impl<T: Told + ?Sized> Told for &T {
    fn told(&self) -> Value {
        (**self).told()
    }
}

impl<T: Told> Told for [T] {
    fn told(&self) -> Value {
        self.iter().map(Told::told).collect()
    }
}

impl<T: Told> Told for Vec<T> {
    fn told(&self) -> Value {
        self[..].told()
    }
}

impl<T: Told> Told for Option<T> {
    fn told(&self) -> Value {
        self.as_ref().map_or(json!(null), |it| json!([it.told()]))
    }
}

impl<A: Told, B: Told> Told for (A, B) {
    fn told(&self) -> Value {
        json!([self.0.told(), self.1.told()])
    }
}

/// What was asked since it was last taken, with SQLite's answer and the store's.
#[derive(Default)]
pub(super) struct Said(std::sync::Mutex<Vec<[Value; 3]>>);

impl Said {
    pub(super) fn keep(&self, call: Value, old: Value, new: Value) {
        self.0.lock().unwrap().push([call, old, new]);
    }

    pub(super) fn take(&self) -> Vec<[Value; 3]> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }
}

/// SQLite's answers of a run as a file has them: a line for each step, and some for each round of all reads, with **the answers that are not
/// as they were in the round before**. All rounds are the same if and only if all of these are, and there are far fewer.
pub(super) struct Kept {
    file: Answers,
    lines: usize,
    parts: usize,
    /// The last answer to each read: SQLite's, and the store's.
    last: BTreeMap<String, [Value; 2]>,
}

impl Kept {
    /// The file of this service and seed: so many steps, and so many rounds of so many parts each.
    pub(super) fn open(
        service: &'static str,
        seed: u64,
        steps: usize,
        rounds: usize,
        parts: usize,
    ) -> Self {
        Self {
            file: Answers::open(service, seed, steps + rounds * parts),
            lines: 0,
            parts,
            last: BTreeMap::new(),
        }
    }

    pub(super) fn finish(self) {
        self.file.finish();
    }

    #[cfg(feature = "cirisgraph")] // the agent's records alone have steps
    pub(super) fn step(&mut self, said: &Said) {
        let [calls, old, new] = three(said.take());
        self.line(&calls, &old, &new);
    }

    /// A round is kept in a fixed number of parts, so that a part that differs can be read.
    pub(super) fn round(&mut self, said: &Said) {
        let said = said.take();
        for n in 0..self.parts {
            let part = said.len() * n / self.parts..said.len() * (n + 1) / self.parts;
            self.part(&said[part]);
        }
    }

    fn part(&mut self, said: &[[Value; 3]]) {
        let (mut asked, mut olds, mut news) = (String::new(), vec![], vec![]);
        for [call, old, new] in said {
            let name = call.to_string();
            asked += &name;
            let last = self.last.insert(name, [old.clone(), new.clone()]);
            let [was_old, was_new] = last.map_or([None, None], |l| l.map(Some));
            if was_old.as_ref() != Some(old) {
                olds.push(json!([call, old]));
            }
            if was_new.as_ref() != Some(new) {
                news.push(json!([call, new]));
            }
        }
        // the whole list of the calls would hide the answers where they differ
        let calls = json!([
            "every read",
            said.len(),
            hex::encode(Sha256::digest(&asked))
        ]);
        self.line(&calls, &json!(olds), &json!(news));
    }

    fn line(&mut self, call: &Value, old: &Value, new: &Value) {
        self.file.check(self.lines, call, old, new);
        self.lines += 1;
    }
}

/// The calls, SQLite's answers and the store's.
#[cfg(feature = "cirisgraph")]
fn three(said: Vec<[Value; 3]>) -> [Value; 3] {
    let all = |n: usize| said.iter().map(|one| one[n].clone()).collect();
    [0, 1, 2].map(all)
}

/// An answer as it is kept. An error is its kind.
macro_rules! said {
    ($answer:expr) => {
        match $answer {
            Ok(it) => it.told(),
            Err(e) => serde_json::json!({"refused": e.kind()}),
        }
    };
}
pub(super) use said;
pub(super) use told_by;
