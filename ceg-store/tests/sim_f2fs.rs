//! The faults of the kernel's f2fs, on the simulated disk, and the sync that is a way round them: `src/files/f2fs.rs`. Each part of it is
//! needed: without it a cut takes something confirmed. So this is guarded with no kernel at hand; `real-cuts/` asks the kernel itself.
mod store_common;
use ceg_store::{
    files::{File, Files},
    sim::{
        harness::{deaths_on, faults_on, power_cuts_on, Plan, Report},
        F2fs, Rng, SimFiles,
    },
};
use store_common::*;

const STEPS: usize = 2 * KINDS.len() + 6;

fn store_on(how: F2fs, seed: u64, disks: u64) -> Report {
    let plan = Plan { seed, ..Plan::disks(disks) };
    power_cuts_on(&Work::new(seed, STEPS), plan, &|| SimFiles::new().deletes_are_safe().f2fs(how)).unwrap()
}

/// `CUTS` disks in all, or a few more, second cuts in the open among them.
#[test]
fn a_power_cut_on_f2fs_loses_nothing() {
    let (mut disks, mut seed) = (0, 0);
    while disks < env("CUTS", 6_000) {
        seed += 1;
        let r = store_on(F2fs::WayRound, seed, 6000);
        println!("seed {seed}: {r}");
        assert!(r.clean(), "seed {seed}: {r}");
        assert!(r.second_cuts > 0);
        disks += r.disks;
    }
}

/// A checkpoint or an fsync that fails takes nothing, and neither does a process that is killed before a cut.
#[test]
fn a_fault_on_f2fs_loses_nothing() {
    let disk = || SimFiles::new().f2fs(F2fs::WayRound);
    for r in [faults_on(&Work::new(3, STEPS), 2, &disk), deaths_on(&Work::new(3, STEPS), 3, &disk)] {
        let r = r.unwrap();
        println!("{r}");
        assert!(r.clean(), "{r}");
    }
}

/// The store loses something with an fsync alone, and without the checkpoint before it or behind it.
#[test]
fn without_the_way_round_the_store_loses_something() {
    for how in [F2fs::FsyncAlone, F2fs::NoCheckpoint, F2fs::NotSettled] {
        let found = (1..=3).filter(|seed| !store_on(how, *seed, 3000).clean()).count();
        assert_eq!(found, 3, "{how:?}: not seen with each seed");
    }
}

/// One file that grows, each time synced: what was synced is there after every cut. `None`: it is. Else what is wrong.
fn grows(how: F2fs, by: usize) -> Option<String> {
    let files = SimFiles::new().f2fs(how);
    let file = files.open("a", true).unwrap().unwrap();
    // operations until then, bytes that are safe
    let mut safe = vec![(files.operations(), 0)];
    for n in 0..3 * 4096 / by {
        file.write_at(&vec![n as u8 | 1; by], (n * by) as u64).unwrap();
        file.sync().unwrap();
        safe.push((files.operations(), (n + 1) * by));
    }
    let record = files.record();
    for after in safe[0].0..=files.operations() {
        let least = safe.iter().rfind(|s| s.0 <= after).unwrap().1;
        for variant in 0..12 {
            let disk = record.disk(after as usize, variant, &mut Rng(after << 8 | variant));
            let files = SimFiles::from_disk(disk, false);
            let mut is = vec![0; least];
            let n = files.open("a", false).unwrap().unwrap().read_at(&mut is, 0).unwrap();
            let sound =
                is.chunks(by).enumerate().take_while(|(i, c)| c.iter().all(|b| *b == *i as u8 | 1)).count() * by;
            if n.min(sound) < least {
                return Some(format!(
                    "after operation {after}, disk {variant}: {n} bytes, {sound} sound, {least} were synced"
                ));
            }
        }
    }
    None
}

/// Each of the four parts is needed for a file by itself. That the time is set shows here alone: a commit of the store seldom ends at a
/// multiple of 4096.
#[test]
fn each_part_is_needed_for_a_file_that_grows() {
    for by in [64, 256, 512, 1000] {
        assert_eq!(grows(F2fs::WayRound, by), None, "by {by}");
    }
    for how in [F2fs::FsyncAlone, F2fs::NoCheckpoint, F2fs::NotSettled, F2fs::NotTouched] {
        assert!(grows(how, 256).is_some(), "{how:?}");
    }
    // not without reason: where no sync ends at such a place the time need not be set
    assert_eq!(grows(F2fs::NotTouched, 1000), None);
}

/// The way round changes no byte of a store: the same work leaves the same files with it and without, and each opens on the other disk.
#[test]
fn a_store_is_the_same_with_it_and_without() {
    let plain = || SimFiles::new();
    let round = || SimFiles::new().f2fs(F2fs::WayRound);
    let after = |files: SimFiles| {
        let mut run = Run::new(&files, 5, settings(), None).unwrap();
        (0..STEPS).for_each(|_| run.step().unwrap());
        let is = (lists(run.store()).unwrap(), content(run.store()).unwrap());
        drop(run);
        (files.disk(), is)
    };
    let ((a, is), (b, also)) = (after(plain()), after(round()));
    assert!(a == b && is == also);
    for (disk, how) in [(a, Some(F2fs::WayRound)), (b, None)] {
        let files = SimFiles::from_disk(disk, false);
        let files = how.map_or(files.clone(), |how| files.f2fs(how));
        let (s, _) = open(&files).unwrap();
        assert!((lists(&s).unwrap(), content(&s).unwrap()) == is);
    }
}
