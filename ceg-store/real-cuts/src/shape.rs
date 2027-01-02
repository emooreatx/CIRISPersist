//! Rows as Persist has them, for what is measured: ids that are hashes, and as many names and keys as one likes. Of the keys up to two are
//! lists in order of row (a person, a recipient), the others lists in order of arrival, as Persist's rule has them.
use ceg_store::{
    sim::Rng,
    types::{Id, Key, Reading, Rule},
};

/// A row begins with: how many names, how many keys, the numbers of the rows it names, the keys' numbers.
#[derive(Clone, Copy)]
pub struct Shape {
    pub names: u8,
    pub keys: u8,
    pub size: usize,
}

pub const STATEMENT: u8 = 1;
pub const ROW: u8 = 2;
pub const KEY: u8 = 0xCD;

/// 16 bytes that look like a hash, then the kind 16 times, so that a page of the index can be told by them.
pub fn hash(kind: u8, n: u64) -> Id {
    let mut rng = Rng(n.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ u64::from(kind) << 56 ^ 0xA5A5);
    let mut id = [kind; 32];
    id[..8].copy_from_slice(&rng.next().to_be_bytes());
    id[8..16].copy_from_slice(&rng.next().to_be_bytes());
    id
}

fn key(place: u64, n: u32) -> Key {
    let mut key = [KEY; 16];
    key[..12].copy_from_slice(&hash(KEY, place << 32 | u64::from(n))[..12]);
    key
}

impl Shape {
    pub fn of(s: &crate::run::Settings) -> Self {
        Shape {
            names: s.number("names", 2) as u8,
            keys: s.number("keys", 7) as u8,
            size: s.number("size", 300) as usize,
        }
    }
    /// The bytes of row `n`; the rows before it are there. Of its keys some are shared by many rows, as a family and a signer are, and some are its own.
    pub fn row(&self, rng: &mut Rng, n: u64) -> Vec<u8> {
        let mut b = vec![self.names, self.keys];
        (0..self.names).for_each(|_| b.extend((rng.below(n.max(1)) as u32).to_le_bytes()));
        for place in 0..self.keys {
            let of = [50, 50, 12, 50, 300, u64::from(u32::MAX), 1, u64::from(u32::MAX)][usize::from(place % 8)];
            b.extend((rng.below(of) as u32).to_le_bytes());
        }
        assert!(b.len() <= self.size, "{} bytes are too few", self.size);
        b.resize_with(self.size, || rng.next() as u8);
        b
    }
}

fn numbers(b: &[u8]) -> (Vec<u32>, Vec<u32>) {
    let mut all = b[2..].chunks(4).map(|n| u32::from_le_bytes(n.try_into().unwrap()));
    let names = all.by_ref().take(b[0].into()).collect();
    (names, all.take(b[1].into()).collect())
}

pub fn keys(b: &[u8]) -> Vec<Key> {
    numbers(b).1.iter().enumerate().map(|(place, n)| key(place as u64, *n)).collect()
}

pub struct Shaped;
impl Rule for Shaped {
    fn version(&self) -> u64 {
        2
    }
    fn read(&self, b: &[u8]) -> Reading {
        let mut by_row = keys(b);
        let keys = by_row.split_off(by_row.len().min(2));
        Reading { names: numbers(b).0.iter().map(|n| hash(ROW, (*n).into())).collect(), keys, by_row, room: None }
    }
}

/// SQLite with a row of the same bytes, and an index for each key.
pub struct Sqlite(rusqlite::Connection, String);
impl Sqlite {
    pub fn open(file: &std::path::Path, keys: u8) -> Self {
        let c = rusqlite::Connection::open(file).unwrap();
        c.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(())).unwrap();
        let columns: String = (0..keys).map(|k| format!(", k{k} BLOB")).collect();
        let indexes: String = (0..keys).map(|k| format!("CREATE INDEX IF NOT EXISTS i{k} ON t (k{k});")).collect();
        let make = format!("CREATE TABLE IF NOT EXISTS t (n INTEGER PRIMARY KEY, text BLOB{columns}); {indexes}");
        c.execute_batch(&format!("PRAGMA synchronous = FULL; {make}")).unwrap();
        let places: String = (0..keys).map(|_| ", ?").collect();
        Sqlite(c, format!("INSERT INTO t VALUES (?, ?{places})"))
    }
    pub fn put(&self, n: u64, row: &[u8]) {
        let (n, keys) = (n as i64, keys(row).iter().map(|k| k.to_vec()).collect::<Vec<_>>());
        let mut all: Vec<&dyn rusqlite::ToSql> = vec![&n, &row];
        all.extend(keys.iter().map(|k| k as &dyn rusqlite::ToSql));
        self.0.prepare_cached(&self.1).unwrap().execute(&all[..]).unwrap();
    }
    pub fn all_in_one(&self, puts: impl FnOnce()) {
        self.0.execute_batch("BEGIN").unwrap();
        puts();
        self.0.execute_batch("COMMIT").unwrap();
    }
}

/// Which table of the index a block of its file belongs to, by the first key in it. `block`: its place in the file, in blocks. redb shortens the keys of
/// its branches, so those are not told apart.
pub fn table(block: u64, b: &[u8]) -> &'static str {
    if block < 2 {
        return "heads";
    }
    if (block - 2).is_multiple_of(1025) {
        return "checksums";
    }
    let n = usize::from(u16::from_le_bytes([b[2], b[3]]));
    let number = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
    match b[0] {
        1 => {}
        2 => return "branches",
        _ => return "no page",
    }
    // behind the ends of the keys, or behind those and the ends of the values
    for from in [4 + 4 * n, 4 + 8 * n] {
        let Some(k) = b.get(from..number(4)) else { continue };
        let fill = |r: std::ops::Range<usize>, kind: u8| k.get(r).is_some_and(|k| k.iter().all(|x| *x == kind));
        let numbered = |at: usize| k.get(at).is_some_and(|c| k.len() == at + 1 + usize::from(*c));
        if k.is_empty() && n <= 2 {
            return "meta";
        } else if numbered(0) && k.len() > 1 {
            return "rows";
        } else if k.len() == 32 && fill(16..32, STATEMENT) {
            return "statements";
        } else if numbered(32) && fill(16..32, ROW) {
            let own = k[33..].iter().fold(0, |n, b| n << 8 | u64::from(*b));
            return if own > 0 && hash(ROW, own - 1)[..16] == k[..16] { "voices" } else { "named" };
        } else if fill(12..16, KEY) {
            return if numbered(16) { "keys" } else { "by row" };
        } else if !k.is_empty() && k.iter().all(|c| c.is_ascii_lowercase() || b" _".contains(c)) {
            return "redb's list of tables";
        }
    }
    "redb's free pages and allocator"
}
