//! Cut the power under a store on a real file system of a real kernel: README.md.
//!
//! ```text
//! real-cuts write <work> <folder> <seed> <steps> <logged device's name>   what a run starts as a process of its own
//! real-cuts beside <folder> <seed>                                       another program on the same volume, until it is killed
//! real-cuts plain <setting>=<value> ...                                  the same question with no block log in between
//! real-cuts price <work> <folder> <device> <commits>                      what one commit costs: price.sh
//! real-cuts spent <setting>=<value> ...                                  where the bytes of one small commit go
//! real-cuts asked <setting>=<value> ...                                  what it asks of its files and the memory, with no device
//! real-cuts said <volume> <disk> <seed>                                  what the store says when it opens a disk that was kept
//! real-cuts run <setting>=<value> ...                                    write, cut, look, count
//! ```
mod asked;
mod blocklog;
mod on_files;
mod on_sqlite;
mod on_store;
mod plan;
mod price;
mod run;
mod shape;
mod spent;
mod sys;
mod work;
mod zeros;

#[global_allocator]
static COUNTING: asked::Counting = asked::Counting;

use ceg_store::sim::Rng;
use std::{fs, io::Write, path::Path};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["write", work, folder, seed, steps, name] => {
            let work = work::Work::new(work, seed.parse().unwrap(), steps.parse().unwrap());
            let marker = sys::Marker::new(Some(name));
            let pause = std::env::var("PAUSE").map_or(0, |ms| ms.parse().unwrap());
            work.write(Path::new(folder), &mut |n| {
                marker.mark(&format!("step-{n}"));
                std::thread::sleep(std::time::Duration::from_millis(pause));
            });
            marker.mark("written-0");
        }
        ["beside", folder, seed] => beside(Path::new(folder), seed.parse().unwrap()).unwrap(),
        ["price", work, folder, device, commits] => {
            price::price(work, Path::new(folder), device, commits.parse().unwrap())
        }
        ["asked", ref settings @ ..] => asked::asked(settings),
        ["zeros", ref settings @ ..] => zeros::zeros(settings),
        ["said", volume, disk, seed] => run::said(volume, Path::new(disk), seed.parse().unwrap()),
        ["spent", ref settings @ ..] => spent::spent(settings),
        ["run", ref settings @ ..] => std::process::exit(run::run(settings)),
        ["plain", ref settings @ ..] => std::process::exit(run::plain(settings)),
        _ => panic!("write, beside, plain, price or run: see README.md"),
    }
}

/// What else goes on on a volume: files made, synced, renamed, deleted, and now and then everything synced.
fn beside(folder: &Path, seed: u64) -> std::io::Result<()> {
    let mut rng = Rng(seed ^ 0xBE51DE);
    let folder = folder.join("beside");
    fs::create_dir_all(&folder)?;
    // on f2fs each `syncfs` is a checkpoint that nobody of the store asked for
    let (seldom, pause) = if std::env::var_os("BUSY").is_some() { (1, 600) } else { (8, 3000) };
    // a checkpoint nearly all the time, so that one is often under way while the store syncs
    while std::env::var("BUSY").is_ok_and(|b| b == "2") {
        use std::os::fd::AsRawFd;
        fs::write(folder.join("storm"), rng.next().to_be_bytes())?;
        // SAFETY: an open file
        unsafe { libc::syncfs(fs::File::open(&folder)?.as_raw_fd()) };
        std::thread::sleep(std::time::Duration::from_micros(rng.below(400)));
    }
    loop {
        let path = folder.join(format!("n{}", rng.below(12)));
        match rng.below(6) {
            0..=2 => {
                let mut f = fs::File::create(&path)?;
                f.write_all(&vec![rng.next() as u8; 1 + rng.below(20_000) as usize])?;
                if rng.below(2) == 0 {
                    f.sync_all()?;
                }
            }
            3 => _ = fs::rename(&path, folder.join(format!("n{}", rng.below(12)))),
            4 => _ = fs::remove_file(&path),
            _ if rng.below(seldom) == 0 => {
                use std::os::fd::AsRawFd;
                // SAFETY: an open file
                unsafe { libc::syncfs(fs::File::open(&folder)?.as_raw_fd()) };
            }
            _ => {}
        }
        std::thread::sleep(std::time::Duration::from_micros(200 + rng.below(pause)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use work::{Work, Wrong};

    fn folder(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("real-cuts-{name}-{}", std::process::id()));
        _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// With no cut the reader finds nothing wrong, for each kind of work and of seed.
    #[test]
    fn work_that_was_not_cut_is_right() {
        for work_name in ["store", "files", "sqlite-normal", "sqlite-full"] {
            for seed in 1..7 {
                let dir = folder("whole");
                let work = Work::new(work_name, seed, 120);
                let mut last = 0;
                work.write(&dir, &mut |n| last = n);
                assert_eq!(last, 120);
                let look = work.look(&dir, (120, 120));
                assert!(look.wrong.is_empty(), "{work_name}, seed {seed}: {:?}", look.wrong);
                fs::remove_dir_all(&dir).unwrap();
            }
        }
    }

    /// And it does find what is wrong: a store that stopped some steps before the one that is said to be confirmed.
    #[test]
    fn the_reader_can_fail() {
        for work_name in ["store", "sqlite-full"] {
            let (dir, short) = (folder("short"), Work::new(work_name, 1, 90));
            short.write(&dir, &mut |_| {});
            // the plan of more steps begins with those of fewer
            let look = Work::new(work_name, 1, 120).look(&dir, (110, 111));
            assert!(look.wrong.iter().any(|w| w.0 == Wrong::Lost), "{:?}", look.wrong);
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}
