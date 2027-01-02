#![allow(dead_code, unused_imports)]
// A copy of a store that runs: what is in it, when it is whole, and how it becomes a store again (`src/store/copied.rs`).
//
// `SHIFT=1`, `2`, .. gives other workloads, `SEEDS=20` more of them, `DISKS=12` more disks for each cut.
#![cfg(feature = "redb")]
mod store_common;
use ceg_store::{
    files::{Durability, File, Files},
    index::Index,
    log::{Change as Fact, Harm},
    sim::{Disk, Fault, Rng, SimFiles},
    store::{check_copy, CopyChecked, FromACopy, NotRight, Opening, Settings, Store},
    types::Put,
    Error, Result,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
        Arc, Mutex,
    },
};
use store_common::*;

const STEPS: usize = 48;

fn seeds() -> std::ops::Range<u64> {
    0..env("SEEDS", 3)
}

fn at(now: u64) -> Settings {
    Settings { now, ..settings() }
}

fn worked(seed: u64, steps: usize) -> Run<'static> {
    let files = any_disk(seed);
    let mut run = Run::new(&files, seed, settings(), None).unwrap();
    (0..steps).for_each(|_| run.step().unwrap());
    run
}

/// What a test does before a write to a file of the copy, by its name.
type Hears = Arc<dyn Fn(&str, &[u8]) + Send + Sync>;

/// The files of a copy, where a test does something before each write.
#[derive(Clone)]
struct Heard<F> {
    files: F,
    hears: Hears,
}
struct HeardFile<T>(T, String, Hears);

impl<F: Files> Files for Heard<F> {
    type File = HeardFile<F::File>;
    fn open(&self, name: &str, create: bool) -> Result<Option<Self::File>> {
        Ok(self.files.open(name, create)?.map(|f| HeardFile(f, name.into(), self.hears.clone())))
    }
    fn delete(&self, name: &str) -> Result<()> {
        self.files.delete(name)
    }
    fn names(&self, folder: &str) -> Result<Option<Vec<String>>> {
        self.files.names(folder)
    }
    fn free_space(&self) -> Result<Option<u64>> {
        self.files.free_space()
    }
    fn durability(&self) -> Durability {
        self.files.durability()
    }
}
impl<T: File> File for HeardFile<T> {
    fn read_at(&self, buf: &mut [u8], at: u64) -> Result<usize> {
        self.0.read_at(buf, at)
    }
    fn write_at(&self, buf: &[u8], at: u64) -> Result<()> {
        (self.2)(&self.1, buf);
        self.0.write_at(buf, at)
    }
    fn sync(&self) -> Result<()> {
        self.0.sync()
    }
    fn truncate(&self, len: u64) -> Result<()> {
        self.0.truncate(len)
    }
    fn size(&self) -> Result<u64> {
        self.0.size()
    }
}

/// The checksum of a file of less than 1 MB in the word of a copy.
fn sum(bytes: &[u8]) -> u32 {
    crc32(&bytes.iter().rev().copied().collect::<Vec<_>>())
}

/// A word of a copy with other lines, and sound all the same. The first five say how much there is, the others are the files.
fn reworded(disk: &mut Disk, edit: impl Fn(&mut Vec<String>)) {
    let text = String::from_utf8(disk.0["copied"].to_vec()).unwrap();
    let mut lines: Vec<String> =
        text.lines().skip(1).take_while(|l| !l.starts_with("crc ")).map(str::to_owned).collect();
    edit(&mut lines);
    let body = format!("cegcopy1\n{}\n", lines.join("\n"));
    let one = format!("{body}crc {:08x}\n", crc32(body.as_bytes()));
    disk.0.insert("copied".into(), Arc::new(one.repeat(2).into_bytes()));
}

fn checked(disk: &Disk) -> Result<CopyChecked> {
    let files = Arc::new(SimFiles::from_disk(disk.clone(), false));
    check_copy(&files, || settings().open_index((*files).clone()), ByBytes(1), settings())
}

fn open_disk(disk: Disk, now: u64) -> Result<(Sim, Opening)> {
    open_as(&SimFiles::from_disk(disk, false), 1, at(now))
}

/// Nothing is in it that could be taken for a store.
fn is_empty(disk: &Disk) -> bool {
    disk.0.values().all(|b| b.is_empty())
}

fn statement_of(words: &[u8]) -> Vec<u8> {
    statement(&[], &[1], 1, 1, words)
}
fn crc32(b: &[u8]) -> u32 {
    !b.iter().fold(!0, |crc, b| {
        (0..8).fold(crc ^ u32::from(*b), |crc, _| if crc & 1 == 1 { crc >> 1 ^ 0xedb8_8320 } else { crc >> 1 })
    })
}
fn has(disk: &Disk, words: &[u8]) -> Vec<String> {
    let has = |b: &[u8]| b.windows(words.len()).any(|w| w == words);
    disk.0.iter().filter(|f| has(f.1)).map(|f| f.0.clone()).collect()
}
/// The store's files that a copy has.
fn of_the_store(disk: &Disk) -> BTreeMap<String, Arc<Vec<u8>>> {
    let not = ["reserve", "closed", "copying"];
    disk.0.iter().filter(|f| !not.contains(&&f.0[..])).map(|(n, b)| (n.clone(), b.clone())).collect()
}

/// Puts, erasures, changes, pieces and tidying.
fn work_on(s: &Sim, seed: u64, steps: u64, tidies: bool) {
    let mut rng = seeded(1000 + seed);
    for n in 0..steps {
        let (words, name) = (text(&mut rng, 400), id(7 << 50 | seed << 20 | n));
        match n % 8 {
            0 | 1 => {
                s.put(&[Put { statement: name, row: name, first_held: 1, bytes: &statement_of(&words) }]).unwrap();
            }
            2 => {
                let rows = s.rows_from(&id(rng.below(1 << 40)), 3).unwrap();
                rows.iter().for_each(|row| _ = s.erase(row).unwrap());
            }
            3 => {
                let all = s.facts(1, &[], 99).unwrap();
                let key = all.get(rng.below(all.len().max(1) as u64) as usize).cloned().unwrap_or(vec![9]);
                s.change(&[Fact { space: 1, key: &key, value: Some(&words) }]).unwrap();
            }
            4 => _ = s.put_piece(&name, words.len() as u64, &mut &words[..]).unwrap(),
            5 => {
                let all = s.pieces(&id(0), 9).unwrap();
                all.first().iter().for_each(|hash| _ = s.remove_piece(hash).unwrap());
            }
            6 if tidies => _ = (s.segments() > 1).then(|| s.tidy(1 + rng.below(u64::from(s.segments()) - 1) as u32)),
            7 if tidies => _ = s.tidy_facts(false).unwrap(),
            _ => s.flush().unwrap(),
        }
    }
}


/// Real threads write while the rounds go on and stop before the changes are held: every file of the copy is the store's, byte for byte.
#[test]
fn r1_races_of_the_rounds() {
    let mut beside = 0;
    for round in 0..env("RACES", 60) {
        let files = SimFiles::from_disk(worked(round, 30).files.disk(), false);
        let s = open(&files).unwrap().0;
        let to = SimFiles::from_disk(Disk::default(), false);
        let (stop, n) = (AtomicBool::new(false), AtomicUsize::new(0));
        std::thread::scope(|scope| {
            let (s, stop, n) = (&s, &stop, &n);
            for t in 0..3u64 {
                scope.spawn(move || {
                    let mut k = 0;
                    while !stop.load(SeqCst) {
                        k += 1;
                        let name = id(5 << 50 | t << 40 | k);
                        let words = vec![k as u8 ^ 0x5a; 300 + (k % 700) as usize];
                        match (t, k % 5) {
                            (0, _) => {
                                let b = statement_of(&words);
                                s.put(&[Put { statement: name, row: name, first_held: 1, bytes: &b }]).unwrap();
                                if k % 3 == 0 { s.erase(&name).unwrap(); }
                            }
                            (1, 0..=2) => {
                                let p = id(6 << 50 | k % 4);
                                _ = s.remove_piece(&p).unwrap();
                                let mut w = s.begin_piece(&p, words.len() as u64).unwrap();
                                w.write(&words[..100]).unwrap();
                                std::thread::yield_now();
                                w.write(&words[100..]).unwrap();
                                if k % 7 == 0 { s.give_up_piece(w).unwrap() } else { s.finish_piece(&mut w).unwrap() }
                            }
                            (1, _) => s.change(&[Fact { space: 1, key: &[k as u8 % 5], value: Some(&words) }]).unwrap(),
                            _ => {
                                for g in 1..s.segments() { _ = s.tidy(g).unwrap(); if stop.load(SeqCst) { break } }
                                _ = s.tidy_facts(false).unwrap();
                                s.flush().unwrap();
                            }
                        }
                        n.fetch_add(1, SeqCst);
                    }
                });
            }
            while n.load(SeqCst) < 5 { std::thread::yield_now(); }
            let before = n.load(SeqCst);
            let begun = s.begin_copy(&to).unwrap();
            beside += n.load(SeqCst) - before;
            stop.store(true, SeqCst);
            // who tidies waits for the copy, so the changes are held beside the last of them
            let mut copying = begun;
            copying.take_logs(7).unwrap();
            std::mem::forget(copying.finish().unwrap());
        });
        // the copy is of a moment before the last threads ended; so it is looked at, and a second one of the quiet store is compared
        assert_eq!(checked(&to.disk()).unwrap().wrong, [], "round {round}");
        open_disk(to.disk(), 9).unwrap();
        let two = SimFiles::from_disk(Disk::default(), false);
        let mut c = s.begin_copy(&two).unwrap();
        c.take_logs(8).unwrap();
        let (is, was) = (two.disk(), of_the_store(&files.disk()));
        for (name, b) in &was { 
            if name.starts_with("bytes/") && !is.0.contains_key(name) { continue }
            assert!(is.0.get(name) == Some(b), "round {round}: {name}");
        }
        c.finish().unwrap();
    }
    println!("{beside} steps were done beside the rounds");
    assert!(beside > 50);
}

/// The index is damaged and made again while it is copied.
#[test]
fn r2_the_index_is_made_again_meanwhile() {
    let mut again = 0;
    for seed in 0..12 {
        let files = SimFiles::from_disk(worked(seed, 60).files.disk(), false);
        let s = Arc::new(open(&files).unwrap().0);
        let to = SimFiles::from_disk(Disk::default(), false);
        let done = AtomicBool::new(false);
        let hears = {
            let (s, files) = (s.clone(), files.clone());
            Arc::new(move |name: &str, _: &[u8]| {
                if name == "index" && !done.swap(true, SeqCst) {
                    for at in (4096..files.disk().0["index"].len() as u64).step_by(512) { files.damage("index", at, 3); }
                    work_on(&s, seed, 24, false);
                }
            })
        };
        let target = Heard { files: to.clone(), hears };
        let mut c = s.begin_copy(&target).unwrap();
        work_on(&s, 50 + seed, 16, false);
        c.take_logs(7).unwrap();
        again += usize::from(format!("{:?}", s.index_news()) .contains("Some") );
        let (is, was) = (to.disk(), of_the_store(&files.disk()));
        for (name, b) in &was {
            if is.0.get(name) == Some(b) { continue }
            let c = &is.0[name];
            let other: Vec<usize> = (0..b.len().max(c.len())).filter(|at| b.get(*at) != c.get(*at)).collect();
            println!("seed {seed}: {name}: {} and {} long, {} bytes are others, all at the damaged places: {}", b.len(), c.len(), other.len(), other.iter().all(|at| at % 512 < 3));
        }
        c.finish().unwrap();
        let found = checked(&to.disk()).unwrap();
        println!("seed {seed}: {:?}; news {:?}", found.wrong, s.index_news());
    }
    println!("{again} of 12 made again");
}

/// Facts are lost, the host has judged it, the store goes on, and is copied: does the first open of the copy remove the only bytes?
#[test]
fn r3_a_judged_loss() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    s.put_piece(&id(7), 900, &mut &[5; 900][..]).unwrap();
    drop(s);
    let mut disk = files.disk();
    disk.0.retain(|name, _| !name.starts_with("own-") && name != "index");
    let files = SimFiles::from_disk(disk, true);
    let mut settings = settings();
    settings.log.begin_lost_anew = true;
    let (s, o) = open_as(&files, 1, settings).unwrap();
    println!("lost {} unrecorded {:?}", o.facts_lost, o.unrecorded);
    s.remove_aside(ceg_store::log::Which::Facts).unwrap();
    s.put_piece(&id(8), 9, &mut &[6; 9][..]).unwrap();
    drop(s);
    let (s, o) = open_as(&files, 1, at(1)).unwrap();
    println!("after it was judged: lost {} unrecorded {:?}", o.facts_lost, o.unrecorded);
    let to = SimFiles::new();
    s.copy_into(&to, 7).unwrap();
    println!("check {:?}", checked(&to.disk()).unwrap().wrong);
    drop(open_as(&to, 1, at(9)).unwrap());
    assert_eq!(has(&to.disk(), &[5; 400]).len(), 1, "the only bytes went");
}

/// One damaged place in the log of facts, with the index gone: is a piece removed by the first open of the copy, and did the open say that facts are lost?
#[test]
fn r4_damage_and_the_first_open() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 1..4u64 { s.put_piece(&id(n), 300, &mut &vec![n as u8; 300][..]).unwrap(); s.change(&[Fact { space: 1, key: &[n as u8], value: Some(&[9; 90]) }]).unwrap(); }
    let to = SimFiles::new();
    s.copy_into(&to, 7).unwrap();
    let whole = to.disk();
    let (mut silent, mut told, mut kept) = (0, 0, 0);
    for no_index in [false, true] {
        for of in ["own-00000001", "confirmed", "newest-own", "own-first"] {
            let Some(len) = whole.0.get(of).map(|b| b.len()) else { continue };
            for a in (0..len).step_by(5) {
                let f = SimFiles::from_disk(whole.clone(), false);
                if !f.damage(of, a as u64, 1) { continue; }
                // as a tool would leave it that lost the index: emptied, with its length said anew
                if no_index { let i = f.open("index", false).unwrap().unwrap(); let n = i.size().unwrap(); i.truncate(0).unwrap(); i.truncate(n).unwrap(); }
                match open_as(&f, 1, at(9)) {
                    Err(_) => told += 1,
                    Ok((s, o)) => {
                        let left = f.disk().0.iter().filter(|x| x.0.starts_with("bytes/") && !x.1.is_empty()).count();
                        let held = s.pieces(&id(0), 9).unwrap().len();
                        if left == 3 { kept += 1 } else if o.facts_lost || !o.damage.is_empty() { told += 1; println!("TOLD AND REMOVED {of} at {a}, no index {no_index}: {left} files, {held} held, lost {} damage {:?}", o.facts_lost, o.damage.len()); } else { silent += 1; println!("SILENT: {of} at {a}, no index {no_index}: {left} files, {held} held"); }
                    }
                }
            }
        }
    }
    println!("kept {kept}, told {told}, silent {silent}");
}

/// Two damaged places: the last commit and the note of how far the log went, with the index gone.
#[test]
fn r5_the_last_commit_and_its_word() {
    let files = SimFiles::new();
    let (s, _) = open(&files).unwrap();
    for n in 1..4u64 { s.put_piece(&id(n), 300, &mut &vec![n as u8; 300][..]).unwrap(); }
    let to = SimFiles::new();
    s.copy_into(&to, 7).unwrap();
    let whole = to.disk();
    let own = whole.0["own-00000001"].len() as u64;
    let (mut gone, mut all) = (0, 0);
    for back in 1..120 {
        for c in (0..whole.0["confirmed"].len() as u64).step_by(16) {
            let f = SimFiles::from_disk(whole.clone(), false);
            f.damage("own-00000001", own - back, 1);
            if !f.damage("confirmed", c, 1) { continue; }
            let i = f.open("index", false).unwrap().unwrap(); let n = i.size().unwrap(); i.truncate(0).unwrap(); i.truncate(n).unwrap();
            all += 1;
            if let Ok((_, o)) = open_as(&f, 1, at(9)) {
                let left = f.disk().0.iter().filter(|x| x.0.starts_with("bytes/") && !x.1.is_empty()).count();
                if left < 3 { gone += 1; if gone < 6 { println!("removed: back {back}, confirmed {c}: {left} left, lost {}, damage {:?}", o.facts_lost, o.damage); } }
            }
        }
    }
    println!("{gone} of {all} lost the file of a piece that had been held");
}

/// After a copy ended in any way nothing is noted any more, and another one can be made. With a target that panics in the middle too.
#[test]
fn r6_a_panic_gives_the_place_back() {
    let files = SimFiles::from_disk(worked(1, 30).files.disk(), false);
    let s = open(&files).unwrap().0;
    for at_ in 0..30usize {
        let to = SimFiles::from_disk(Disk::default(), false);
        let n = AtomicUsize::new(0);
        let hears = Arc::new(move |_: &str, _: &[u8]| if n.fetch_add(1, SeqCst) == at_ { panic!("on purpose") });
        let target = Heard { files: to.clone(), hears };
        _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| s.copy_into(&target, 1).map(drop)));
        s.change(&[Fact { space: 1, key: b"after", value: Some(&[at_ as u8]) }]).unwrap();
        for g in 1..s.segments() { s.tidy(g).unwrap(); }
        let two = SimFiles::from_disk(Disk::default(), false);
        s.copy_into(&two, 2).unwrap();
        assert_eq!(checked(&two.disk()).unwrap().wrong, [], "{at_}");
    }
}

/// With the real lock and a real reserve: neither is in the copy, and neither is told of.
#[cfg(unix)]
#[test]
fn r7_lock_and_reserve() {
    let home = std::env::temp_dir().join(format!("ceg-rev2-{}", std::process::id()));
    _ = std::fs::remove_dir_all(&home);
    let (a, b) = (home.join("s"), home.join("c"));
    let (s, _) = Store::open_folder(&a, ByBytes(1), Settings::default()).unwrap();
    s.put_piece(&id(7), 9, &mut &[6; 9][..]).unwrap();
    println!("the store: lock {}, reserve {:?}", a.join("lock").exists(), std::fs::metadata(a.join("reserve")).map(|m| m.len()));
    let said = s.copy_into(&ceg_store::store::place_for_a_copy(&a, &b).unwrap(), 1).unwrap();
    assert!(a.join("lock").exists() && a.join("reserve").exists());
    assert!(!b.join("lock").exists() && !b.join("reserve").exists());
    assert_eq!(said.left_out, [""; 0]);
    drop(s);
    std::fs::remove_dir_all(&home).unwrap();
}

/// The words of a refusal: where the disk brought `copied` back, and where the folder is a mix.
#[test]
fn r8_words_of_the_refusals() {
    let run = worked(5, 40);
    let to = SimFiles::new();
    run.store().copy_into(&to, 7).unwrap();
    let word = to.disk().0["copied"].clone();
    let (s, _) = open_as(&to, 1, at(20)).unwrap();
    work_on(&s, 3, 40, true);
    drop(s);
    let mut disk = to.disk();
    disk.0.insert("copied".into(), word);
    println!("back: {}", open_disk(disk, 30).map(drop).unwrap_err());
    let whole = { let t = SimFiles::new(); run.store().copy_into(&t, 7).unwrap(); t.disk() };
    let mut mixed = to.disk();
    mixed.0.extend(whole.0.clone());
    println!("the same copy over its store: {}", open_disk(mixed, 30).map(drop).unwrap_err());
    let mut lost = whole;
    lost.0.remove("log-00000001");
    lost.0.remove("log-00000001-b");
    println!("a file is missing: {}", open_disk(lost, 30).map(drop).unwrap_err());
}

/// The step under the hold fails, and the caller goes on to the last one all the same.
#[test]
fn r9_the_last_step_after_a_failed_one() {
    let (mut refused, mut bad) = (0, 0);
    for at_ in 0..60 {
        let files = SimFiles::from_disk(worked(1, 30).files.disk(), false);
        let s = open(&files).unwrap().0;
        let to = SimFiles::new();
        let mut c = s.begin_copy(&to).unwrap();
        work_on(&s, 9, 16, false);
        to.fail_at(to.operations() + at_, Fault::Full);
        let held = c.take_logs(7);
        if held.is_ok() { break }
        to.heal();
        match c.finish() {
            Err(_) => refused += 1,
            Ok(said) => {
                let found = checked(&to.disk());
                let n = content(&s).unwrap().len();
                let opened = open_disk(to.disk(), 9).map(|(c, o)| (content(&c).unwrap().len(), o.facts_lost, o.damage.len()));
                println!("at {at_}: take_logs {held:?}, finish said {} files; check {:?}; open {opened:?}, the store has {n}", said.files, found.map(|f| f.wrong));
                bad += 1;
            }
        }
    }
    println!("refused {refused}, said to be whole {bad}");
    assert_eq!(bad, 0);
}

/// Two files of one length change places; a file is cut; a file is of an earlier copy: what the check and what the open say.
#[test]
fn r10_files_in_each_others_place() {
    let files = SimFiles::new();
    let s = open(&files).unwrap().0;
    for n in 1..5u64 { s.put_piece(&id(n), 300, &mut &vec![n as u8; 300][..]).unwrap(); }
    let to = SimFiles::new();
    s.copy_into(&to, 7).unwrap();
    let whole = to.disk();
    let pieces: Vec<_> = whole.0.keys().filter(|n| n.starts_with("bytes/")).cloned().collect();
    let mut swapped = whole.clone();
    let (a, b) = (whole.0[&pieces[0]].clone(), whole.0[&pieces[1]].clone());
    assert!(a != b && a.len() == b.len());
    swapped.0.insert(pieces[0].clone(), b);
    swapped.0.insert(pieces[1].clone(), a);
    println!("swapped: open {:?}, check {:?}", open_disk(swapped.clone(), 9).is_ok(), checked(&swapped).unwrap().wrong);
    assert_eq!(checked(&swapped).unwrap().wrong.iter().filter(|w| matches!(w, NotRight::Bytes(_))).count(), 2);
    for (name, bytes) in whole.0.iter().filter(|f| f.0 != "copied" && !f.1.is_empty()) {
        let mut cut = whole.clone();
        cut.0.insert(name.clone(), Arc::new(bytes[..bytes.len() - 1].to_vec()));
        assert!(open_disk(cut.clone(), 9).is_err(), "{name}");
        assert!(checked(&cut).is_err() || !checked(&cut).unwrap().wrong.is_empty(), "{name}");
    }
}

/// One byte in any MiB of a large file is another one.
#[test]
fn r11_a_large_file() {
    let files = SimFiles::from_disk(Disk::default(), false);
    let s = open(&files).unwrap().0;
    let len = (3 << 20) + 77usize;
    s.put_piece(&id(1), len as u64, &mut &vec![5; len][..]).unwrap();
    let to = SimFiles::from_disk(Disk::default(), false);
    s.copy_into(&to, 7).unwrap();
    assert_eq!(checked(&to.disk()).unwrap().wrong, []);
    let name = to.disk().0.keys().find(|n| n.starts_with("bytes/")).unwrap().clone();
    for at_ in [0, (1 << 20) - 1, 1 << 20, (2 << 20) + 5, 3 << 20, len - 1] {
        let f = SimFiles::from_disk(to.disk(), false);
        assert!(f.damage(&name, at_ as u64, 1));
        assert!(checked(&f.disk()).unwrap().wrong.contains(&NotRight::Bytes(name.clone())), "{at_}");
    }
}
