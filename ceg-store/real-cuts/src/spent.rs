//! Where the bytes of one small commit go: what the store writes into each file, and what comes down to the device, block by block with
//! its owner. Settings: `volume`, `work` (`store`, `sqlite-full`), `rows` before the open, `commits` after it, `flush` (`flush_every`),
//! `names`, `keys` and `size` of each row, `cache` (MB of the index), `pause` (ms after each commit).
use crate::{
    blocklog::BlockLog,
    run::{sparse, volume, words, Settings as Given},
    shape::{self, Shape, Shaped, Sqlite},
    sys,
};
use ceg_store::{
    files::{Durability, File, Files, SystemFiles},
    sim::Rng,
    store::{Settings, Store},
    types::Put,
    Result,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};

#[derive(Default, Clone)]
pub struct Asked {
    pub bytes: u64,
    pub blocks: BTreeSet<u64>,
    pub syncs: u64,
    /// Of the index: the blocks of each of its tables.
    pub tables: BTreeMap<&'static str, BTreeSet<u64>>,
    /// How many single writes there were of each length.
    lengths: BTreeMap<usize, u64>,
}
pub type Book = Arc<Mutex<BTreeMap<String, Asked>>>;

/// The system's files, and a book of what is written into them.
pub struct Counted(pub SystemFiles, pub Book);
pub struct CountedFile(<SystemFiles as Files>::File, String, Book);

impl Files for Counted {
    type File = CountedFile;
    fn open(&self, name: &str, create: bool) -> Result<Option<CountedFile>> {
        Ok(self.0.open(name, create)?.map(|f| CountedFile(f, kind(name), self.1.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.0.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.0.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.0.free_space()
    }
    fn durability(&self) -> Durability {
        self.0.durability()
    }
}

impl CountedFile {
    fn note(&self, f: impl FnOnce(&mut Asked)) {
        f(self.2.lock().unwrap().entry(self.1.clone()).or_default());
    }
}

impl File for CountedFile {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        let index = self.1 == "index" && at.is_multiple_of(4096) && buf.len().is_multiple_of(4096);
        self.note(|a| {
            for (i, b) in buf.chunks(4096).enumerate().filter(|_| index) {
                let block = at / 4096 + i as u64;
                // the last word on a block counts
                a.tables.values_mut().for_each(|t| _ = t.remove(&block));
                a.tables.entry(shape::table(block, b)).or_default().insert(block);
            }
            a.bytes += buf.len() as u64;
            *a.lengths.entry(buf.len()).or_default() += 1;
            a.blocks.extend(at / 4096..(at + buf.len() as u64).div_ceil(4096));
        });
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.note(|a| a.syncs += 1);
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// `log-00000001` is `log-*`.
fn kind(name: &str) -> String {
    match name.rsplit_once('-') {
        Some((begins, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => format!("{begins}-*"),
        _ => name.to_owned(),
    }
}

fn all_files(folder: &Path, to: &mut Vec<PathBuf>) {
    for e in fs::read_dir(folder).into_iter().flatten().flatten() {
        match e.path().is_dir() {
            true => all_files(&e.path(), to),
            false => to.push(e.path()),
        }
    }
}

/// The blocks of the device that a file has now.
fn blocks_of(path: &Path) -> Vec<u64> {
    const FS_IOC_FIEMAP: libc::c_ulong = 0xC020_660B;
    const MOST: usize = 100_000;
    let Ok(f) = fs::File::open(path) else { return vec![] };
    let mut b = vec![0u64; 4 + 7 * MOST];
    b[1] = u64::MAX;
    b[3] = MOST as u64;
    // SAFETY: a struct fiemap with room for so many extents, which lives through the call
    if unsafe { libc::ioctl(f.as_raw_fd(), FS_IOC_FIEMAP as _, b.as_mut_ptr()) } != 0 {
        return vec![];
    }
    let found = (b[2] >> 32) as usize;
    assert!(found < MOST, "{} is in too many pieces", path.display());
    let mut all = vec![];
    for e in b[4..].chunks(7).take(found) {
        // not known yet, not written yet, or inside the inode
        if e[5] as u32 & (2 | 4 | 0x200) == 0 {
            all.extend(e[1] / 4096..(e[1] + e[2]).div_ceil(4096));
        }
    }
    all
}

/// After a commit: who has which block, the inodes, and how long the index is.
struct After {
    owner: HashMap<u64, String>,
    inodes: HashMap<u32, String>,
    asked: BTreeMap<String, Asked>,
    index: u64,
}

fn after(folder: &Path, book: &Book) -> After {
    let (mut files, mut owner, mut inodes, mut index) = (vec![], HashMap::new(), HashMap::new(), 0);
    all_files(folder, &mut files);
    for path in files {
        let name = kind(path.file_name().unwrap().to_str().unwrap());
        let Ok(meta) = path.metadata() else { continue };
        if name == "index" || name == "db" {
            index = meta.len();
        }
        inodes.insert(meta.ino() as u32, name.clone());
        owner.extend(blocks_of(&path).into_iter().map(|b| (b, name.clone())));
    }
    After { owner, inodes, asked: std::mem::take(&mut *book.lock().unwrap()), index }
}

pub fn spent(args: &[&str]) {
    let s = Given::of(args);
    let v = volume(&s.get("volume", "ext4"));
    let work = s.get("work", "store");
    let (rows, commits) = (s.number("rows", 1000), s.number("commits", 320));
    let dir = PathBuf::from("/dev/shm").join(format!("real-cuts-spent-{}", std::process::id()));
    let (disk, log, mounted) = (dir.join("disk"), dir.join("log"), dir.join("mounted"));
    fs::create_dir_all(&mounted).unwrap();
    let files = (sparse(&disk, 1024), sparse(&log, 6000));
    let (on, log_on) = (sys::Loop::of(&disk), sys::Loop::of(&log));
    let make: Vec<&str> = v.make.iter().copied().chain([words(&on.0)]).collect();
    sys::run(&format!("mkfs.{}", v.kind), &make);
    sys::run("sync", &["-f", words(&on.0)]);
    // what is there before is not recorded
    sys::mount(&on.0, &mounted, v.kind, v.options).unwrap();
    let (folder, book) = (mounted.join("s"), Book::default());
    fs::create_dir_all(&folder).unwrap();

    let mut rng = Rng(7);
    let shape = Shape::of(&s);
    let mut row = |n| shape.row(&mut rng, n);
    let settings = Settings {
        flush_every: s.number("flush", 64) as u32,
        index_cache: s.0.get("cache").map(|mb| mb.parse::<usize>().unwrap() << 20),
        ..Settings::default()
    };
    let open = || {
        let files = || Counted(SystemFiles::new(&folder).unwrap(), book.clone());
        Store::open(Arc::new(files()), || settings.open_index(files()), Shaped, settings).unwrap().0
    };
    let sqlite = || Sqlite::open(&folder.join("db"), shape.keys);
    let put = |s: &Store<_, _, _>, from: u64, all: &[Vec<u8>]| {
        let put = |(i, bytes): (usize, &Vec<u8>)| {
            let n = from + i as u64;
            (shape::hash(shape::STATEMENT, n), shape::hash(shape::ROW, n), bytes.clone())
        };
        let all: Vec<_> = all.iter().enumerate().map(put).collect();
        let puts: Vec<_> = all
            .iter()
            .map(|(statement, row, bytes)| Put { statement: *statement, row: *row, first_held: 5, bytes })
            .collect();
        s.put(&puts).unwrap();
    };
    // what is there before
    if work == "store" {
        let store = open();
        for from in (0..rows).step_by(100) {
            put(&store, from, &(from..rows.min(from + 100)).map(&mut row).collect::<Vec<_>>());
        }
        store.close().unwrap();
    } else {
        let c = sqlite();
        c.all_in_one(|| (0..rows).for_each(|n| c.put(n, &row(n))));
    }
    sys::unmount(&mounted).unwrap();
    sys::run("sync", &["-f", words(&on.0)]);
    let logged = sys::Logged::new(&format!("rc-{}", std::process::id()), &on.0, &log_on.0, true);
    sys::mount(&logged.device, &mounted, v.kind, v.options).unwrap();
    let marker = sys::Marker::new(Some(&logged.name));

    let mut commit: Box<dyn FnMut(u64, Vec<u8>)> = if work == "store" {
        let store = open();
        Box::new(move |n, bytes| put(&store, n, &[bytes]))
    } else {
        let c = sqlite();
        Box::new(move |n, bytes| c.put(n, &bytes))
    };
    let mut seen = vec![after(&folder, &book)];
    marker.mark("commit-0");
    for n in 1..=commits {
        commit(rows + n - 1, row(rows + n - 1));
        std::thread::sleep(Duration::from_millis(s.number("pause", 0)));
        seen.push(after(&folder, &book));
        marker.mark(&format!("commit-{n}"));
    }
    drop(commit);
    sys::unmount(&mounted).unwrap();

    // where the journal of ext4 is, and where the files' part of f2fs begins
    let journal: BTreeSet<u64> = match v.kind {
        "ext4" => sys::run("debugfs", &["-R", "blocks <8>", words(&on.0)])
            .split_whitespace()
            .filter_map(|n| n.parse().ok())
            .collect(),
        _ => BTreeSet::new(),
    };
    let main = match v.kind {
        "f2fs" => {
            use std::os::unix::fs::FileExt;
            let mut b = [0; 4];
            files.0.read_exact_at(&mut b, 1024 + 92).unwrap();
            u64::from(u32::from_le_bytes(b))
        }
        _ => 0,
    };
    logged.end();
    let read = BlockLog::read(&log).unwrap();
    let marks = read.marks("commit-");
    let owner = |n: usize, block: u64, end: [u32; 6]| -> String {
        let near = [n, n - 1].into_iter().chain(n + 1..seen.len().min(n + 400));
        if let Some(name) = near.clone().find_map(|i| seen[i].owner.get(&block)) {
            return name.clone();
        }
        if journal.contains(&block) {
            return "(journal)".into();
        }
        if block < main {
            return "(checkpoint and tables)".into();
        }
        // node, inode, flags, the checkpoint in two halves, the place of the next one
        if main > 0 && end[0] > 0 && u64::from(end[5]) > main && end[1] > 0 && end[1] < 1 << 20 {
            let name = seen.iter().find_map(|a| a.inodes.get(&end[1]));
            return format!("(node of {})", name.map_or("another", |n| n));
        }
        "(other)".into()
    };
    let flushes = |n: usize| seen[n].asked.get("index").is_some_and(|a| a.syncs > 0);
    println!("\n== {}", args.join(" "));
    let ordinary: Vec<usize> = (2..seen.len()).filter(|n| !flushes(*n)).collect();
    let flushed: Vec<usize> = (2..seen.len()).filter(|n| flushes(*n)).collect();
    for (what, of) in [
        ("the first commit", vec![1]),
        ("a later one", ordinary),
        ("one that flushes the index", flushed),
        ("all", (1..seen.len()).collect()),
    ] {
        if of.is_empty() {
            continue;
        }
        let many = of.len() as f64;
        let mut asked = BTreeMap::<&str, [f64; 3]>::new();
        let mut came = BTreeMap::<String, f64>::new();
        for n in &of {
            for (name, a) in &seen[*n].asked {
                let t = asked.entry(name).or_default();
                *t = [t[0] + a.bytes as f64, t[1] + a.blocks.len() as f64, t[2] + a.syncs as f64];
            }
            let at = |n: usize| marks.iter().find(|m| m.1 == n).unwrap().0;
            for (block, end) in read.written(at(n - 1)..at(*n)) {
                *came.entry(owner(*n, block, end)).or_default() += 1.0;
            }
        }
        println!("  {what} ({} of them)", of.len());
        for (name, [bytes, blocks, syncs]) in asked {
            println!(
                "    asked  {name:<26} {:>10.0} bytes {:>7.1} blocks {:>5.2} syncs",
                bytes / many,
                blocks / many,
                syncs / many
            );
        }
        if what == "a later one" || what == "all" {
            let mut lengths = BTreeMap::<usize, u64>::new();
            for a in of.iter().filter_map(|n| seen[*n].asked.get("index")) {
                a.lengths.iter().for_each(|(len, calls)| *lengths.entry(*len).or_default() += calls);
            }
            let words: Vec<_> =
                lengths.iter().map(|(len, calls)| format!("{len}: {:.1}", *calls as f64 / many)).collect();
            println!("    writes into the index by length: {}", words.join(", "));
        }
        println!("    device {:<26} {:>10.1} KB", "all", came.values().sum::<f64>() * 4.0 / many);
        for (name, blocks) in came {
            println!("    device {name:<26} {:>10.1} KB", blocks * 4.0 / many);
        }
    }
    let blocks = |a: &After| a.asked.get("index").map_or(0, |a| a.blocks.len());
    let row: Vec<_> = (1..seen.len().min(141))
        .map(|n| format!("{}{}", blocks(&seen[n]), if flushes(n) { "F" } else { "" }))
        .collect();
    println!("  blocks asked of the index by each commit, F: with a flush: {}", row.join(" "));
    let long: Vec<u64> = seen.iter().map(|a| a.index >> 10).collect();
    let after_flush: Vec<u64> = (1..seen.len()).filter(|n| flushes(*n)).map(|n| long[n]).collect();
    println!(
        "  the index or db: {} KB at the open, {} at most, {} at the end; after its flushes {:?}",
        long[0],
        long.iter().max().unwrap(),
        long[long.len() - 1],
        &after_flush[..after_flush.len().min(12)]
    );
    drop((on, log_on));
    fs::remove_dir_all(&dir).unwrap();
}
