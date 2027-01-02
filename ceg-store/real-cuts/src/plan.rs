//! What the writer does to a store: all of it follows from a seed, so that who reads the store after a cut knows it too.
//!
//! Each step is one or a few calls of the store, and at most one of them changes what it says. So after a cut it says what it
//! said after the last step that was confirmed, or after the one that was begun then.
use ceg_store::{
    log,
    sim::Rng,
    store::Settings,
    types::{Id, Key, Reading, Rule, Space},
};
use std::collections::BTreeMap;

/// What a name in the store is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Is {
    Erased,
    /// Which of the plan's values.
    Value(usize),
}

/// A statement (`s`), a fact (`f`) or a piece (`p`), and its id or key.
pub type Name = (char, Vec<u8>);
pub type State = BTreeMap<Name, Is>;

pub enum Do {
    Open,
    /// Statement, row, value.
    Put(Vec<(Id, Id, usize)>),
    Erase(Id),
    EraseVoice(Id),
    /// Put or replace with this value, or delete.
    Change(Vec<(Vec<u8>, Option<usize>)>),
    Piece(Id, usize),
    /// Begun, half of it written, given up.
    PieceGivenUp(Id, usize),
    RemovePiece(Id),
    /// One of the segments that can be tidied.
    Tidy(u64),
    TidyFacts,
    Flush,
    NoteTheEnd,
    /// Closed and opened.
    Close,
    /// Dropped without a close, and opened.
    Drop,
}

impl Do {
    pub fn name(&self) -> &'static str {
        match self {
            Do::Open => "open",
            Do::Put(p) if p.len() == 1 => "put",
            Do::Put(_) => "batch",
            Do::Erase(_) => "erase",
            Do::EraseVoice(_) => "erase voice",
            Do::Change(_) => "facts",
            Do::Piece(..) => "piece",
            Do::PieceGivenUp(..) => "piece given up",
            Do::RemovePiece(_) => "piece removed",
            Do::Tidy(_) => "tidy",
            Do::TidyFacts => "tidy facts",
            Do::Flush => "flush",
            Do::NoteTheEnd => "note the end",
            Do::Close => "close and open",
            Do::Drop => "drop and open",
        }
    }
}

pub struct Value {
    pub bytes: Vec<u8>,
    /// What is before this is what the rule reads. It stays when the text is erased.
    pub text: usize,
    /// The step that wrote it first.
    pub born: usize,
}

pub struct Plan {
    /// Step 1 is the first one, in `steps[0]`.
    pub steps: Vec<Do>,
    /// After how many steps.
    pub states: Vec<State>,
    pub values: Vec<Value>,
    pub settings: Settings,
}

pub const SPACE: Space = 3;

/// As in the crate's own tests: how many names, the names; how many keys, the keys; room; family; then text.
pub struct ByBytes;

pub fn id(kind: u8, n: u64) -> Id {
    let mut id = [kind; 32];
    id[..8].copy_from_slice(&n.to_be_bytes());
    id
}

impl Rule for ByBytes {
    fn version(&self) -> u64 {
        1
    }
    fn read(&self, b: &[u8]) -> Reading {
        let mut b = b.iter().map(|x| u64::from(*x));
        let mut next = || b.next().unwrap_or(0);
        let key = |n: u64| -> Key { id(0xCD, n)[..16].try_into().unwrap() };
        let names = (0..next()).map(|_| id(0xAB, next())).collect();
        let keys: Vec<Key> = (0..next()).map(|_| key(next())).collect();
        let room = next();
        Reading { names, by_row: keys.clone(), keys, room: (room > 0).then(|| (key(room), next() as u16)) }
    }
}

/// A row of `len` bytes for [`ByBytes`] with so many names and keys. Bytes at random alone would be a row with some 127 of each.
pub fn ordinary(rng: &mut Rng, len: u64, names: u8, keys: u8) -> Vec<u8> {
    let mut row = [vec![names], random(rng, names.into()), vec![keys], random(rng, keys.into()), vec![1, 1]].concat();
    row.extend(random(rng, len - row.len() as u64));
    row
}

fn random(rng: &mut Rng, len: u64) -> Vec<u8> {
    (0..len).map(|_| rng.next() as u8).collect()
}

impl Plan {
    /// Every third seed has another size of segments: small ones, so that there are many and much is tidied; larger ones with
    /// longer texts and pieces; and those that the store takes by itself.
    pub fn new(seed: u64, steps: usize) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x1234_5677) ^ 0xCE6);
        let mut settings = Settings::default();
        settings.log.salt = Some(rng.next());
        let long = seed % 3 == 1;
        if seed % 3 < 2 {
            let (statements, facts) = if long { (64 << 10, 32 << 10) } else { (6 << 10, 4 << 10) };
            settings.log = log::Settings { statements, facts, ..settings.log };
            settings.flush_every = 5;
        }
        let mut p = Plan { steps: vec![Do::Open], states: vec![State::new(); 2], values: vec![], settings };
        // of each statement its row
        let mut rows: BTreeMap<Id, Id> = BTreeMap::new();
        let mut made = 0u64;
        while p.steps.len() < steps {
            let born = p.steps.len() + 1;
            let mut now = p.states[p.states.len() - 1].clone();
            let times = if long { 8 } else { 1 };
            let length = |rng: &mut Rng| match rng.below(4) {
                0 => 20 + rng.below(3000) * times,
                _ => 20 + rng.below(700) * times,
            };
            let values = &mut p.values;
            let mut value = |head: Vec<u8>, text: Vec<u8>| {
                values.push(Value { text: head.len(), bytes: [head, text].concat(), born });
                values.len() - 1
            };
            let live = |kind: char| -> Vec<Vec<u8>> {
                let is = |(n, is): (&Name, &Is)| (n.0 == kind && *is != Is::Erased).then(|| n.1.clone());
                now.iter().filter_map(is).collect()
            };
            let any = |rng: &mut Rng, of: Vec<Vec<u8>>| match of.len() as u64 {
                0 => None,
                n => Some(of[rng.below(n) as usize].clone()),
            };
            let as_id = |n: Vec<u8>| -> Id { n.try_into().unwrap() };
            let step = match rng.below(40) {
                n @ 0..=15 => {
                    let puts = (0..if n < 9 { 1 } else { 2 + rng.below(6) }).map(|_| {
                        made += 1;
                        let (statement, row) = (id(0xAB, 1 << 32 | made), id(0xAB, rng.below(24)));
                        let names: Vec<u8> = (0..rng.below(4)).map(|_| rng.below(24) as u8).collect();
                        let keys: Vec<u8> = (0..rng.below(3)).map(|_| rng.below(6) as u8).collect();
                        let (names_n, keys_n) = (vec![names.len() as u8], vec![keys.len() as u8]);
                        let room = vec![rng.below(4) as u8, rng.below(4) as u8];
                        let len = length(&mut rng);
                        let v = value([names_n, names, keys_n, keys, room].concat(), random(&mut rng, len));
                        now.insert(('s', statement.to_vec()), Is::Value(v));
                        rows.insert(statement, row);
                        (statement, row, v)
                    });
                    Do::Put(puts.collect())
                }
                16..=21 => {
                    let changes: BTreeMap<Vec<u8>, bool> = (0..1 + rng.below(4))
                        .map(|_| (format!("k{}", rng.below(20)).into(), rng.below(4) > 0))
                        .collect();
                    let changes = changes.into_iter().map(|(key, put)| {
                        let v = put.then(|| {
                            let len = length(&mut rng);
                            value(vec![], random(&mut rng, len))
                        });
                        let name = ('f', key.clone());
                        _ = match v {
                            Some(v) => now.insert(name, Is::Value(v)),
                            None => now.remove(&name),
                        };
                        (key, v)
                    });
                    Do::Change(changes.collect())
                }
                22..=24 => {
                    let Some(s) = any(&mut rng, live('s')) else { continue };
                    let row = rows[&as_id(s)];
                    for (name, is) in now.iter_mut().filter(|(n, _)| n.0 == 's') {
                        if rows[&as_id(name.1.clone())] == row {
                            *is = Is::Erased;
                        }
                    }
                    Do::Erase(row)
                }
                25 => {
                    let Some(s) = any(&mut rng, live('s')) else { continue };
                    now.insert(('s', s.clone()), Is::Erased);
                    Do::EraseVoice(as_id(s))
                }
                n @ 26..=28 => {
                    made += 1;
                    let hash = id(rng.next() as u8, rng.next());
                    let len = 1 + rng.below(if long { 300_000 } else { 20_000 });
                    let v = value(vec![], random(&mut rng, len));
                    if n == 28 {
                        Do::PieceGivenUp(hash, v)
                    } else {
                        now.insert(('p', hash.to_vec()), Is::Value(v));
                        Do::Piece(hash, v)
                    }
                }
                29 => {
                    let Some(h) = any(&mut rng, live('p')) else { continue };
                    now.remove(&('p', h.clone()));
                    Do::RemovePiece(as_id(h))
                }
                30..=32 => Do::Tidy(rng.next()),
                33..=34 => Do::TidyFacts,
                35 => Do::Flush,
                36 => Do::NoteTheEnd,
                37 => Do::Close,
                38 => Do::Drop,
                _ => continue,
            };
            p.steps.push(step);
            p.states.push(now);
        }
        p
    }

    /// The state after so many steps; after the last it stays.
    pub fn state(&self, n: usize) -> &State {
        &self.states[n.min(self.states.len() - 1)]
    }
}

/// Where a text may still be: runs of eight bytes of each value, one in eight of them, so that no sixteen bytes of it can
/// be left unseen. Of a long one it is one in 64.
pub struct Traces {
    of: std::collections::HashMap<u64, usize>,
    /// Which hashes there are: most places of a file need no more than this.
    some: Vec<u64>,
}

fn spot(x: u64) -> (usize, u64) {
    let h = x.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 42;
    ((h / 64) as usize, 1 << (h % 64))
}

impl Traces {
    pub fn new<'a>(values: impl Iterator<Item = (&'a [u8], usize)>) -> Self {
        let mut t = Traces { of: Default::default(), some: vec![0; 1 << 16] };
        for (i, (bytes, text)) in values.enumerate() {
            let text = &bytes[text..];
            let step = if text.len() > 8192 { 64 } else { 8 };
            for w in text.windows(8).step_by(step) {
                let x = u64::from_le_bytes(w.try_into().unwrap());
                t.of.insert(x, i);
                let (at, bit) = spot(x);
                t.some[at] |= bit;
            }
        }
        t
    }

    /// Call this with each value of which something is in these bytes, and where.
    pub fn find(&self, bytes: &[u8], mut found: impl FnMut(usize, usize)) {
        for (at, w) in bytes.windows(8).enumerate() {
            let x = u64::from_le_bytes(w.try_into().unwrap());
            let (i, bit) = spot(x);
            if self.some[i] & bit != 0 {
                if let Some(v) = self.of.get(&x) {
                    found(*v, at);
                }
            }
        }
    }
}
