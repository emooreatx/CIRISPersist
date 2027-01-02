//! What the store asks of its files and of the memory for one row per commit, with no device to look at: `real-cuts asked`. Settings as for
//! `spent`, and `folder`, and `again=1`: how long the index takes to make again.
use crate::{
    run::Settings as Given,
    shape::{self, Shape, Shaped},
    spent::{Asked, Book, Counted},
};
use ceg_store::{
    files::SystemFiles,
    sim::Rng,
    store::{Settings, Store},
    types::Put,
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
    sync::Arc,
    time::Instant,
};

/// Counts the bytes that are taken now and the most there were.
pub struct Counting;
static NOW: AtomicUsize = AtomicUsize::new(0);
static MOST: AtomicUsize = AtomicUsize::new(0);
// SAFETY: everything goes on to the system's allocator as it came
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        MOST.fetch_max(NOW.fetch_add(l.size(), Relaxed) + l.size(), Relaxed);
        // SAFETY: as the caller promises
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        NOW.fetch_sub(l.size(), Relaxed);
        // SAFETY: as the caller promises
        unsafe { System.dealloc(p, l) }
    }
}

pub fn asked(args: &[&str]) {
    let s = Given::of(args);
    let (rows, commits) = (s.number("rows", 1000), s.number("commits", 320));
    let folder = PathBuf::from(s.get("folder", "/var/tmp")).join(format!("real-cuts-asked-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let shape = Shape::of(&s);
    let settings = Settings {
        flush_every: s.number("flush", 64) as u32,
        index_cache: s.0.get("cache").map(|mb| mb.parse::<usize>().unwrap() << 20),
        ..Settings::default()
    };
    let book = Book::default();
    let open = || {
        let files = || Counted(SystemFiles::new(&folder).unwrap(), book.clone());
        Store::open(Arc::new(files()), || settings.open_index(files()), Shaped, settings).unwrap()
    };
    let mut rng = Rng(7);
    let mut put = |store: &Store<_, _, _>, from: u64, to: u64| {
        let all: Vec<_> = (from..to).map(|n| shape.row(&mut rng, n)).collect();
        let id = |kind, i: usize| shape::hash(kind, from + i as u64);
        let put = |(i, bytes)| Put { statement: id(shape::STATEMENT, i), row: id(shape::ROW, i), first_held: 5, bytes };
        let puts: Vec<_> = all.iter().enumerate().map(|(i, b)| put((i, &b[..]))).collect();
        store.put(&puts).unwrap();
    };
    println!("\n== asked {}", args.join(" "));
    let (store, _) = open();
    for from in (0..rows).step_by(100) {
        put(&store, from, rows.min(from + 100));
    }
    store.close().unwrap();
    book.lock().unwrap().clear();

    let before = NOW.load(Relaxed);
    let (store, _) = open();
    let opened = NOW.load(Relaxed) - before;
    MOST.store(NOW.load(Relaxed), Relaxed);
    book.lock().unwrap().clear();
    let (mut flushes, mut between, mut log) = (vec![], vec![], 0);
    for n in rows..rows + commits {
        put(&store, n, n + 1);
        let mut told = std::mem::take(&mut *book.lock().unwrap());
        log += told.remove("log-*").unwrap_or_default().bytes;
        let index = told.remove("index").unwrap_or_default();
        if index.syncs > 0 { &mut flushes } else { &mut between }.push(index);
    }
    let holds = (NOW.load(Relaxed) - before, MOST.load(Relaxed) - before);
    let blocks = |of: &[Asked]| of.iter().map(|a| a.blocks.len()).sum::<usize>();
    println!("  durability: {:?}", store.durability());
    println!("  the log: {} bytes per commit", log / commits);
    println!(
        "  the index between two flushes: {} blocks in {} commits, {} at most in one; with a flush: {} blocks in {}",
        blocks(&between),
        between.len(),
        between.iter().map(|a| a.blocks.len()).max().unwrap_or(0),
        blocks(&flushes),
        flushes.len()
    );
    println!(
        "  the index writes {:.1} KB per commit",
        blocks(&[between, flushes.clone()].concat()) as f64 * 4.0 / commits as f64
    );
    let mut tables = BTreeMap::<&str, usize>::new();
    for a in &flushes {
        a.tables.iter().for_each(|(t, b): (_, &BTreeSet<u64>)| *tables.entry(t).or_default() += b.len());
    }
    let words: Vec<_> =
        tables.iter().map(|(t, n)| format!("{t} {:.1}", *n as f64 / flushes.len().max(1) as f64)).collect();
    println!("  blocks of one flush by table: {}", words.join(", "));
    let kb = |n: usize| n >> 10;
    println!("  memory: {} KB when open, {} KB after the commits, {} KB at most", kb(opened), kb(holds.0), kb(holds.1));
    drop(store);
    let long = fs::metadata(folder.join("index")).unwrap().len();
    println!("  the index is {} KB long", long >> 10);
    if s.number("again", 0) > 0 {
        for _ in 0..3 {
            fs::remove_file(folder.join("index")).unwrap();
            let started = Instant::now();
            let (store, opening) = open();
            println!("  the index made again: {}, {} ms", opening.index_made_again, started.elapsed().as_millis());
            drop(store);
        }
    }
    fs::remove_dir_all(&folder).unwrap();
}
