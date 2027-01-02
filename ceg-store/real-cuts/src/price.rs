//! What one commit costs: its time, and what comes down to the device for it.
use crate::shape::{self, Shape, Shaped, Sqlite};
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

/// Commits row `n`.
type Commit = dyn FnMut(usize, &[u8]);

/// `commits` commits of one row of 300 bytes with 2 names and 7 keys each, in `folder`, which lies on `device`.
pub fn price(work: &str, folder: &Path, device: &str, commits: usize) {
    fs::create_dir_all(folder).unwrap();
    let mut rng = Rng(7);
    let shape = Shape { names: 2, keys: 7, size: 300 };
    let mut row = |n: usize| shape.row(&mut rng, n as u64);
    let mut commit: Box<Commit> = match work {
        "store" => {
            let (s, _): (Store<SystemFiles, RedbIndex<SystemFiles>, Shaped>, _) =
                Store::open_folder(folder, Shaped, Settings::default()).unwrap();
            println!("   durability: {:?}", s.durability());
            Box::new(move |n, bytes| {
                let put = Put {
                    statement: shape::hash(shape::STATEMENT, n as u64),
                    row: shape::hash(shape::ROW, n as u64),
                    first_held: 5,
                    bytes,
                };
                assert!(s.put(&[put]).unwrap()[0].new);
            })
        }
        "sqlite-full" => {
            let c = Sqlite::open(&folder.join("db"), shape.keys);
            Box::new(move |n, bytes| c.put(n as u64, bytes))
        }
        _ => panic!("store or sqlite-full"),
    };
    // the first ones make files and folders
    (0..50).for_each(|n| commit(n, &row(n)));
    let before = to_the_device(device);
    let mut times: Vec<u128> = (50..50 + commits)
        .map(|n| {
            let (bytes, started) = (row(n), Instant::now());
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
