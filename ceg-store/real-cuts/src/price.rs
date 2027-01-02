//! What one commit costs: its time, and what comes down to the device for it.
use crate::plan::{id, ByBytes};
use ceg_store::{
    files::SystemFiles,
    index::RedbIndex,
    sim::Rng,
    store::{Settings, Store},
    types::Put,
};
use std::{fs, path::Path, time::Instant};

/// Writes, bytes written and flushes since the device is there.
fn to_the_device(name: &str) -> [u64; 3] {
    let all = fs::read_to_string(format!("/sys/class/block/{name}/stat")).unwrap();
    let n: Vec<u64> = all.split_whitespace().map(|n| n.parse().unwrap()).collect();
    [n[4], n[6] * 512, n[15]]
}

/// `commits` commits of one row of 300 bytes each, in `folder`, which lies on `device`.
pub fn price(work: &str, folder: &Path, device: &str, commits: usize) {
    fs::create_dir_all(folder).unwrap();
    let mut rng = Rng(7);
    let mut row = || (0..300).map(|_| rng.next() as u8).collect::<Vec<u8>>();
    let mut commit: Box<dyn FnMut(usize, &[u8])> = match work {
        "store" => {
            let (s, _): (Store<SystemFiles, RedbIndex<SystemFiles>, ByBytes>, _) =
                Store::open_folder(folder, ByBytes, Settings::default()).unwrap();
            println!("   durability: {:?}", s.durability());
            Box::new(move |n, bytes| {
                let put = Put { statement: id(1, n as u64), row: id(2, n as u64), first_held: 5, bytes };
                assert!(s.put(&[put]).unwrap()[0].new);
            })
        }
        "sqlite-full" => {
            let c = rusqlite::Connection::open(folder.join("db")).unwrap();
            c.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(())).unwrap();
            c.execute_batch("PRAGMA synchronous = FULL; CREATE TABLE t (n INTEGER PRIMARY KEY, text BLOB)").unwrap();
            Box::new(move |n, bytes| {
                c.execute("INSERT INTO t VALUES (?1, ?2)", (n as i64, bytes)).unwrap();
            })
        }
        _ => panic!("store or sqlite-full"),
    };
    // the first ones make files and folders
    (0..50).for_each(|n| commit(n, &row()));
    let before = to_the_device(device);
    let mut times: Vec<u128> = (50..50 + commits)
        .map(|n| {
            let (bytes, started) = (row(), Instant::now());
            commit(n, &bytes);
            started.elapsed().as_micros()
        })
        .collect();
    let [writes, bytes, flushes] = [0, 1, 2].map(|i| (to_the_device(device)[i] - before[i]) as f64 / commits as f64);
    times.sort_unstable();
    let at = |part: usize| times[(commits - 1) * part / 100];
    println!(
        "   {work}: {} us at the middle, {} at 99 of 100, {} on average | {writes:.1} writes, {:.1} KB, {flushes:.1} flushes per commit",
        at(50),
        at(99),
        times.iter().sum::<u128>() / commits as u128,
        bytes / 1024.0
    );
}
