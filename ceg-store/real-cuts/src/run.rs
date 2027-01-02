//! A run: for each seed a new file system, the work on it with every write logged, and then many disks that a cut can have
//! left, each mounted, opened and looked at.
use crate::{
    blocklog::{BlockLog, Cut, Kind, KINDS},
    on_store, sys,
    work::{Look, Work, Wrong},
};
use ceg_store::sim::Rng;
use std::{
    collections::BTreeMap,
    fs,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    process::Command,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

pub struct Settings(pub BTreeMap<String, String>);

impl Settings {
    pub fn of(args: &[&str]) -> Self {
        let pairs = args.iter().map(|a| a.split_once('=').unwrap_or_else(|| panic!("{a}: a setting is name=value")));
        Settings(pairs.map(|(a, b)| (a.to_owned(), b.to_owned())).collect())
    }
    pub fn get(&self, name: &str, or: &str) -> String {
        self.0.get(name).cloned().unwrap_or(or.to_owned())
    }
    pub fn number(&self, name: &str, or: u64) -> u64 {
        self.0.get(name).map_or(or, |v| v.parse().unwrap_or_else(|_| panic!("{name}={v}")))
    }
}

/// A file system as it is made and mounted.
pub struct Volume {
    pub kind: &'static str,
    pub make: &'static [&'static str],
    pub options: &'static str,
    megabytes: u64,
}

pub fn volume(name: &str) -> Volume {
    let ext4 = &["-q", "-F", "-b", "4096", "-E", "lazy_itable_init=0,lazy_journal_init=0"][..];
    let (kind, make, options, megabytes) = match name {
        "ext4" => ("ext4", ext4, "", 96),
        "ext4-writeback" => ("ext4", ext4, "data=writeback", 96),
        "xfs" => ("xfs", &["-q", "-f"][..], "nouuid", 300),
        "btrfs" => ("btrfs", &["-q", "-f"][..], "", 256),
        "f2fs" => ("f2fs", &["-q", "-f"][..], "", 128),
        "f2fs-nodiscard" => ("f2fs", &["-q", "-f"][..], "nodiscard", 128),
        "f2fs-noinline" => ("f2fs", &["-q", "-f"][..], "noinline_data,noinline_dentry", 128),
        "f2fs-noipu" => ("f2fs", &["-q", "-f"][..], "mode=lfs", 128),
        "f2fs-phone" => ("f2fs", &["-q", "-f"][..], "phone", 128),
        "f2fs-phone-noinline" => ("f2fs", &["-q", "-f"][..], "phone,noinline_data", 128),
        "f2fs-phone-nobarrier" => ("f2fs", &["-q", "-f"][..], "phone,fsync_mode=nobarrier", 128),
        "f2fs-posix" => ("f2fs", &["-q", "-f"][..], "fsync_mode=posix", 128),
        "f2fs-strict" => ("f2fs", &["-q", "-f"][..], "fsync_mode=strict", 128),
        "f2fs-no-flush-at-all" => ("f2fs", &["-q", "-f"][..], "nobarrier", 128),
        "f2fs-nobarrier" => ("f2fs", &["-q", "-f"][..], "fsync_mode=nobarrier", 128),
        "f2fs-no-checkpoint" => ("f2fs", &["-q", "-f"][..], "checkpoint=disable", 128),
        _ => panic!("no such volume: {name}"),
    };
    Volume { kind, make, options, megabytes }
}

pub fn words(p: &Path) -> &str {
    p.to_str().unwrap()
}

pub fn sparse(path: &Path, megabytes: u64) -> fs::File {
    let f = fs::File::options().read(true).write(true).create(true).truncate(true).open(path).unwrap();
    f.set_len(megabytes << 20).unwrap();
    f
}

/// What was done and written down: a folder with the disk before the work and the log of it.
struct Written {
    base: PathBuf,
    log: PathBuf,
}

/// The work on a new file system, in a process of its own.
fn write(s: &Settings, v: &Volume, dir: &Path, seed: u64, steps: usize) -> Written {
    let (base, disk, log) = (dir.join("base"), dir.join("disk"), dir.join("log"));
    let (base_file, disk_file, log_file) = (sparse(&base, v.megabytes), sparse(&disk, v.megabytes), sparse(&log, 3000));
    let (on, log_on) = (sys::Loop::of(&disk), sys::Loop::of(&log));
    let make: Vec<&str> = v.make.iter().copied().chain([words(&on.0)]).collect();
    sys::run(&format!("mkfs.{}", v.kind), &make);
    sys::run("sync", &["-f", words(&on.0)]);
    on.forget().unwrap();
    sys::copy_thin(&disk_file, &base_file).unwrap();
    let logged = sys::Logged::new(&format!("rc-{}", std::process::id()), &on.0, &log_on.0, s.number("stable", 1) > 0);
    let mounted = dir.join("mounted");
    fs::create_dir_all(&mounted).unwrap();
    sys::mount(&logged.device, &mounted, v.kind, v.options).unwrap();
    let me = std::env::current_exe().unwrap();
    let beside = (s.number("beside", 2) > 0 && seed % s.number("beside", 2) == 1 % s.number("beside", 2)).then(|| {
        let mut other = Command::new(&me);
        other.args(["beside", words(&mounted), &seed.to_string()]);
        if s.number("busy", 0) > 0 {
            other.env("BUSY", s.get("busy", "1"));
        }
        other.spawn().unwrap()
    });
    let mut writer = Command::new(&me);
    writer.args([
        "write",
        &s.get("work", "store"),
        words(&mounted),
        &seed.to_string(),
        &steps.to_string(),
        &logged.name,
    ]);
    writer.env("PAUSE", s.number("pause", 0).to_string());
    match &s.get("mistake", "none")[..] {
        "none" if s.number("late", 0) == 0 => {}
        what => {
            writer.env("NOSYNC_LATE", s.get("late", "0"));
            let other = mounted.join("other");
            _ = writer.env("LD_PRELOAD", s.get("nosync", "./nosync.so")).env("NOSYNC", what).env("NOSYNC_OTHER", other)
        }
    }
    let done = writer.status().unwrap();
    if let Some(mut b) = beside {
        b.kill().unwrap();
        b.wait().unwrap();
    }
    assert!(done.success(), "the writer: {done}");
    sys::unmount(&mounted).unwrap();
    logged.end();
    on.forget().unwrap();
    // the log that was read must lead to the disk that is there: else the reader of the log is wrong
    let (read, replayed) = (BlockLog::read(&log).unwrap(), sparse(&dir.join("replayed"), v.megabytes));
    sys::copy(&base_file, &replayed).unwrap();
    read.apply(0..read.entries.len(), &replayed).unwrap();
    drop((on, log_on, log_file));
    if let Some(at) = sys::differ(&disk_file, &replayed).unwrap() {
        panic!("the log does not lead to the disk at block {}: {:#?}", at / 4096, read.done_to(at));
    }
    Written { base, log }
}

/// The same question with nothing of this program's own in between: no log of blocks and no replay. The file system is on a plain
/// loop device over a file, and after each step that was confirmed the file is copied. So each copy has everything that came to the
/// device by then, flushed or not. Then each is mounted and looked at.
pub fn plain(args: &[&str]) -> i32 {
    let s = Settings::of(args);
    let (v, steps) = (volume(&s.get("volume", "f2fs")), s.number("steps", 120) as usize);
    let dir = PathBuf::from("/dev/shm").join(format!("real-cuts-plain-{}", std::process::id()));
    let (mut count, mut first) = (Count::default(), vec![]);
    for seed in seeds(&s.get("seeds", "1..2")) {
        let (disk, mounted) = (dir.join("disk"), dir.join("mounted"));
        fs::create_dir_all(&mounted).unwrap();
        let file = sparse(&disk, v.megabytes);
        let on = sys::Loop::of(&disk);
        let make: Vec<&str> = v.make.iter().copied().chain([words(&on.0)]).collect();
        sys::run(&format!("mkfs.{}", v.kind), &make);
        sys::mount(&on.0, &mounted, v.kind, v.options).unwrap();
        let work = Work::new(&s.get("work", "files"), seed, steps);
        let mut copies = vec![];
        work.write(&mounted, &mut |n| {
            let to = sparse(&dir.join(format!("after-{n}")), v.megabytes);
            sys::copy(&file, &to).unwrap();
            copies.push((n, to));
        });
        sys::unmount(&mounted).unwrap();
        drop(on);
        for (n, _) in &copies {
            let path = dir.join(format!("after-{n}"));
            let on = sys::Loop::of(&path);
            sys::mount(&on.0, &mounted, v.kind, v.options).unwrap();
            let look = work.look(&mounted, (*n, (n + 1).min(steps)));
            sys::unmount(&mounted).unwrap();
            count.disks += 1;
            count.of(&look);
            first.extend(look.wrong.iter().map(|(w, words)| format!("{w:?}: {words} [seed {seed}, after step {n}]")));
        }
        fs::remove_dir_all(&dir).unwrap();
    }
    println!("\n== {} | {} | plain copies, no block log", s.get("volume", "f2fs"), s.get("work", "files"));
    say("copies", &count);
    first.iter().take(s.number("say", 12) as usize).for_each(|f| println!("   {f}"));
    i32::from(count.bad > 0)
}

/// What was counted for one kind of cut.
#[derive(Default, Clone)]
struct Count {
    disks: usize,
    /// The file system did not mount it.
    unmounted: usize,
    /// Something that was written was not there, or not whole.
    missing: usize,
    /// The step that was under way was there.
    later: usize,
    /// The store cut off an end.
    cut: usize,
    wrong: BTreeMap<Wrong, usize>,
    /// Disks with anything wrong.
    bad: usize,
    /// The seed and the checkpoint before the first cut, of those.
    places: std::collections::BTreeSet<(u64, usize)>,
    lost: usize,
    most: usize,
    /// Second logs that do not lead to the disk that was there: no cut is made from them.
    astray: usize,
}

impl Count {
    fn add(&mut self, o: &Count) {
        self.disks += o.disks;
        self.unmounted += o.unmounted;
        self.missing += o.missing;
        self.later += o.later;
        self.cut += o.cut;
        self.bad += o.bad;
        self.lost += o.lost;
        self.astray += o.astray;
        self.most = self.most.max(o.most);
        self.places.extend(&o.places);
        o.wrong.iter().for_each(|(w, n)| *self.wrong.entry(*w).or_default() += n);
    }

    fn of(&mut self, look: &Look) {
        self.later += usize::from(look.later);
        self.cut += usize::from(look.cut > 0);
        self.bad += usize::from(!look.wrong.is_empty());
        self.lost += look.lost;
        self.most = self.most.max(look.lost);
        let kinds: std::collections::BTreeSet<_> = look.wrong.iter().map(|w| w.0).collect();
        kinds.into_iter().for_each(|w| *self.wrong.entry(w).or_default() += 1);
    }
}

#[derive(Default)]
struct Report {
    /// By the kind of cut; the second cuts apart.
    counts: BTreeMap<String, Count>,
    /// Recipes of what was wrong.
    first: Vec<String>,
}

/// One of the threads that look at disks, with what it needs.
struct Looker<'a> {
    dir: PathBuf,
    v: &'a Volume,
    /// The disk at the last flush before the cut.
    at_flush: fs::File,
    /// How many entries are in that.
    done: usize,
    disk: fs::File,
    on: sys::Loop,
    before: fs::File,
    log: PathBuf,
    log_on: sys::Loop,
    mounted: PathBuf,
    explain: bool,
    keep: Option<String>,
}

impl<'a> Looker<'a> {
    fn new(dir: PathBuf, v: &'a Volume, base: &Path) -> Self {
        fs::create_dir_all(dir.join("mounted")).unwrap();
        let file = |name: &str, megabytes| sparse(&dir.join(name), megabytes);
        let (at_flush, disk, before) =
            (file("at-flush", v.megabytes), file("disk", v.megabytes), file("before", v.megabytes));
        sys::copy(&fs::File::open(base).unwrap(), &at_flush).unwrap();
        file("log", 1000);
        let (on, log_on) = (sys::Loop::of(&dir.join("disk")), sys::Loop::of(&dir.join("log")));
        let (log, mounted, explain, keep) = (dir.join("log"), dir.join("mounted"), false, None);
        Looker { v, at_flush, done: 0, disk, on, before, log, log_on, mounted, explain, keep, dir }
    }

    /// Mount the disk that is there and do this.
    fn mounted<T>(&self, device: &Path, f: impl FnOnce(&Path) -> T) -> Option<T> {
        self.on.forget().unwrap();
        sys::mount(device, &self.mounted, self.v.kind, self.v.options).ok()?;
        let done = f(&self.mounted);
        sys::unmount(&self.mounted).unwrap();
        Some(done)
    }

    /// Look at the disk that is there.
    fn look(&self, work: &Work, steps: (usize, usize), count: &mut Count) -> Vec<(Wrong, String)> {
        count.disks += 1;
        let look = self.mounted(&self.on.0, |m| {
            catch_unwind(AssertUnwindSafe(|| work.look(m, steps))).unwrap_or_else(|p| {
                let words = p.downcast_ref::<String>().cloned().or(p.downcast_ref::<&str>().map(|s| s.to_string()));
                Look { wrong: vec![(Wrong::Panic, words.unwrap_or_default())], ..Look::default() }
            })
        });
        let Some(look) = look else {
            count.unmounted += 1;
            return vec![];
        };
        count.of(&look);
        look.wrong
    }

    /// Make the disk of this cut. How many of the writes that waited are not there, or not whole.
    fn make(&mut self, log: &BlockLog, cut: Cut) -> usize {
        let flushed = log.stretch(cut.entry).0;
        log.apply(self.done..flushed, &self.at_flush).unwrap();
        self.done = flushed;
        sys::copy(&self.at_flush, &self.disk).unwrap();
        log.cut(cut, &self.disk).unwrap().1
    }
}

/// The cuts of a seed: half of them after any entry, half of them right after a mark, when something was just promised.
fn draw(log: &BlockLog, marks: &[(usize, usize)], seed: u64, how_many: usize) -> Vec<Cut> {
    let mut rng = Rng(seed ^ 0xC07);
    let one = |i: usize| {
        let kind = KINDS[i % KINDS.len()];
        let mut entry = match rng.below(2) {
            0 if !marks.is_empty() => marks[rng.below(marks.len() as u64) as usize].0,
            _ => rng.below(log.entries.len() as u64 + 1) as usize,
        };
        entry = match kind {
            // of two torn cuts one tears a FUA that is under way
            Kind::Torn if rng.below(2) == 0 => log.next_fua(entry).unwrap_or(log.place(entry, kind)),
            _ => log.place(entry, kind),
        };
        Cut { entry, kind, draw: rng.next() }
    };
    let mut cuts: Vec<Cut> = (0..how_many).map(one).collect();
    cuts.sort_by_key(|c| c.entry);
    cuts
}

fn confirmed(marks: &[(usize, usize)], entry: usize) -> usize {
    marks.iter().filter(|m| m.0 <= entry).map(|m| m.1).max().unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn cut_and_look(
    s: &Settings,
    v: &Volume,
    dir: &Path,
    written: &Written,
    work: &Work,
    seed: u64,
    steps: usize,
    until: Instant,
    report: &Mutex<Report>,
) {
    let log = BlockLog::read(&written.log).unwrap();
    let marks = log.marks("step-");
    assert_eq!(marks.len(), steps, "not each step has its mark");
    let cuts = match s.0.get("only") {
        None => draw(&log, &marks, seed, s.number("cuts", 500) as usize),
        Some(only) => only.split(',').map(recipe).collect(),
    };
    let workers = s.number("workers", 4) as usize;
    let second = s.number("second", 6);
    let parts = cuts.chunks(cuts.len().div_ceil(workers).max(1));
    let seen = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for (w, part) in parts.enumerate() {
            let (log, marks, seen) = (&log, &marks, &seen);
            scope.spawn(move || {
                let mut l = Looker::new(dir.join(format!("w{w}")), v, &written.base);
                l.explain = s.number("explain", 0) > 0;
                l.keep = s.0.get("keep").cloned();
                let (mut counts, mut first) = (BTreeMap::<String, Count>::new(), vec![]);
                for cut in part {
                    if Instant::now() > until {
                        break;
                    }
                    let missing = l.make(log, *cut);
                    let c = confirmed(marks, cut.entry);
                    let to = (c + 1).min(steps);
                    let again = second > 0 && cut.draw % second == 0;
                    if again {
                        sys::copy(&l.disk, &l.before).unwrap();
                    }
                    let count = counts.entry(format!("{:?}", cut.kind)).or_default();
                    count.missing += usize::from(missing > 0);
                    let wrong = l.look(work, (c, to), count);
                    let here = (seed, log.checkpoints(cut.entry));
                    if !wrong.is_empty() {
                        count.places.insert(here);
                    }
                    let recipe = format!("seed {seed} only={}:{:?}:{}", cut.entry, cut.kind, cut.draw);
                    let place = format!("{recipe}, step {c} confirmed, then {}", work.step(c + 1));
                    first.extend(wrong.iter().map(|(w, words)| format!("{w:?}: {words} [{place}]")));
                    if l.explain && !wrong.is_empty() {
                        let from = marks.iter().rev().find(|m| m.1 + 1 == c).map_or(0, |m| m.0);
                        let to = (log.stretch(cut.entry).1 + 2).min(log.entries.len());
                        println!("  {place}: {:?}", wrong[0].1);
                        log.say(from.max(to.saturating_sub(90))..to).iter().for_each(|w| println!("    {w}"));
                    }
                    if again && wrong.is_empty() {
                        let count = counts.entry("a second cut".into()).or_default();
                        let found = l.second(work, (c, to), cut.draw, count);
                        if !found.is_empty() {
                            count.places.insert(here);
                        }
                        for w in found {
                            first.push(format!("{:?}: {} [{place}, and a second cut {}]", w.1 .0, w.1 .1, w.0));
                        }
                    }
                    seen.fetch_add(1, Ordering::Relaxed);
                }
                let mut r = report.lock().unwrap();
                counts.iter().for_each(|(k, c)| r.counts.entry(k.clone()).or_default().add(c));
                r.first.extend(first);
                drop(r);
                let dir = l.dir.clone();
                drop(l);
                _ = fs::remove_dir_all(dir);
            });
        }
    });
    if seen.into_inner() < cuts.len() {
        println!("  seed {seed}: the time was over before all cuts were made");
    }
}

fn recipe(words: &str) -> Cut {
    let w: Vec<&str> = words.split(':').collect();
    let kind = KINDS.into_iter().find(|k| format!("{k:?}") == w[1]).expect("a kind of cut");
    Cut { entry: w[0].parse().unwrap(), kind, draw: w[2].parse().unwrap() }
}

impl Looker<'_> {
    /// The disk of the first cut is in `before`. Mount it and open the store, with a log of that; then cut the power in it,
    /// three times, and look. What the first open has shown must stay, if it had ended.
    fn second(
        &self,
        work: &Work,
        steps: (usize, usize),
        seed: u64,
        count: &mut Count,
    ) -> Vec<(String, (Wrong, String))> {
        let mut wrong = vec![];
        sys::copy(&self.before, &self.disk).unwrap();
        self.on.forget().unwrap();
        let name = format!("rc-{}-{}", std::process::id(), self.dir.file_name().unwrap().to_str().unwrap());
        let logged = sys::Logged::new(&name, &self.on.0, &self.log_on.0, true);
        let device = logged.device.clone();
        let marker = sys::Marker::new(Some(&name));
        let opened = || marker.mark("opened-1");
        let traced = std::env::var_os("TRACE").is_some();
        if traced {
            fs::write("/sys/kernel/tracing/trace_marker", format!("second {name} {}", device.display())).unwrap();
        }
        let shown = self.mounted(&device, |m| work.open_only(m, steps, &opened));
        logged.end();
        let shown = match shown {
            Some(Ok(Some(n))) => n,
            // the look before this one found nothing wrong with the same disk
            Some(Ok(None)) => return vec![("none".into(), (Wrong::Lost, "another store than a moment ago".into()))],
            Some(Err(e)) => return vec![("none".into(), (Wrong::DoesNotOpen, e.to_string()))],
            None => return vec![],
        };
        self.log_on.forget().unwrap();
        let log = BlockLog::read(&self.log).unwrap();
        // as for the first log: what was read must lead to the disk that is there
        self.on.forget().unwrap();
        let replayed = sparse(&self.dir.join("replayed"), self.v.megabytes);
        sys::copy(&self.before, &replayed).unwrap();
        log.apply(0..log.entries.len(), &replayed).unwrap();
        if let Some(at) = sys::differ(&self.disk, &replayed).unwrap() {
            if let (true, Some(keep)) = (traced, &self.keep) {
                let to = format!("{keep}/astray-{seed}");
                fs::create_dir_all(&to).unwrap();
                fs::write(format!("{to}/trace"), fs::read("/sys/kernel/tracing/trace").unwrap()).unwrap();
                sys::run("zstd", &["-q", "--rm", &format!("{to}/trace")]);
                let kept = format!("{to}/log.tar.zst");
                sys::run("tar", &["-C", words(&self.dir), "-S", "--zstd", "-cf", &kept, "before", "disk", "log"]);
            }
            count.astray += 1;
            println!("   a second log does not lead to its disk, at block {}: {:?}", at / 4096, log.done_to(at));
            return vec![];
        }
        let opened = log.marks("opened-");
        let mut rng = Rng(seed ^ 0x2ED);
        for _ in 0..3 {
            let kind = KINDS[rng.below(5) as usize];
            let entry = log.place(rng.below(log.entries.len() as u64 + 1) as usize, kind);
            let cut = Cut { entry, kind, draw: rng.next() };
            sys::copy(&self.before, &self.disk).unwrap();
            log.apply(0..log.stretch(entry).0, &self.disk).unwrap();
            count.missing += usize::from(log.cut(cut, &self.disk).unwrap().1 > 0);
            let from = if confirmed(&opened, entry) > 0 { shown } else { steps.0 };
            let found = self.look(work, (from, steps.1), count);
            if let (false, Some(keep)) = (found.is_empty(), &self.keep) {
                // a second log is another one each time, so the disk itself is kept, as the cut left it, and that log
                sys::copy(&self.before, &self.disk).unwrap();
                log.apply(0..log.stretch(entry).0, &self.disk).unwrap();
                log.cut(cut, &self.disk).unwrap();
                let to = format!("{keep}/second-{}-{entry}-{kind:?}-{}.tar.zst", self.v.kind, cut.draw);
                fs::create_dir_all(keep).unwrap();
                sys::run("tar", &["-C", words(&self.dir), "-S", "--zstd", "-cf", &to, "before", "disk", "log"]);
            }
            if !found.is_empty() && self.explain {
                let next = log.stretch(entry).1;
                println!("  a second cut {entry}:{kind:?} of {} entries, opened after {opened:?}:", log.entries.len());
                log.say(0..(next + 2).min(log.entries.len())).iter().for_each(|w| println!("    {w}"));
                let over = log.node_over_node(0..next, &self.before);
                println!("    the first write is {}", over.unwrap_or_default());
            }
            wrong.extend(found.into_iter().map(|w| (format!("{}:{:?}:{}", entry, kind, cut.draw), w)));
        }
        wrong
    }
}

/// `seeds=1..20`
fn seeds(s: &str) -> std::ops::Range<u64> {
    let (from, to) = s.split_once("..").unwrap_or((s, ""));
    let from = from.parse().unwrap();
    from..to.parse().unwrap_or(from + 1)
}

/// What the store says of a disk that was kept, as it opens it, and once more with leave to begin a lost log anew.
pub fn said(name: &str, disk: &Path, seed: u64) {
    let (v, Work::Store { plan, .. }) = (volume(name), Work::new("store", seed, 120)) else { panic!() };
    let mounted = PathBuf::from("/dev/shm/real-cuts-said");
    fs::create_dir_all(&mounted).unwrap();
    let on = sys::Loop::of(disk);
    sys::mount(&on.0, &mounted, v.kind, v.options).unwrap();
    for anew in [false, true, false] {
        let mut settings = plan.settings;
        settings.log.begin_lost_anew = anew;
        println!("\n== begin_lost_anew {anew}: {}", on_store::said(&mounted, settings));
    }
    sys::unmount(&mounted).unwrap();
}

/// 0: nothing was wrong. 1: something was.
pub fn run(args: &[&str]) -> i32 {
    let s = Settings::of(args);
    let (name, work_name) = (s.get("volume", "ext4"), s.get("work", "store"));
    let v = volume(&name);
    let steps = s.number("steps", 120) as usize;
    let root = PathBuf::from(s.get("dir", "/dev/shm")).join(format!("real-cuts-{}", std::process::id()));
    let started = Instant::now();
    let until = started + Duration::from_secs(60 * s.number("minutes", 30));
    let report = Mutex::new(Report::default());
    let mut totals = [0usize; 5];
    let (mut in_doubt, mut medium, mut runs, mut kept) = (0, (0, 0), 0, 0);
    std::panic::set_hook(Box::new(|p| eprintln!("  panic: {p}")));
    for seed in seeds(&s.get("seeds", "1..2")) {
        if Instant::now() > until {
            println!("  the time was over before seed {seed}");
            break;
        }
        let dir = root.join(format!("s{seed}"));
        fs::create_dir_all(&dir).unwrap();
        let work = Work::new(&work_name, seed, steps);
        let written = match s.0.get("from") {
            Some(from) => Written { base: Path::new(from).join("base"), log: Path::new(from).join("log") },
            None => write(&s, &v, &dir, seed, steps),
        };
        let log = BlockLog::read(&written.log).unwrap();
        log.counts().iter().zip(&mut totals).for_each(|(n, t)| *t += n);
        in_doubt += log.in_doubt();
        if let (Work::Store { plan, traces }, Ok(disk)) = (&work, fs::File::open(dir.join("disk"))) {
            let (there, of) = on_store::on_the_medium(plan, traces, &disk).unwrap();
            medium = (medium.0 + there, medium.1 + of);
        }
        if work_name == "append" && v.kind == "f2fs" {
            let (syncs, missing) = log.lengths_not_written();
            println!("  seed {seed}: of {syncs} syncs {} wrote no new length: after steps {missing:?}", missing.len());
        }
        let had = report.lock().unwrap().first.len();
        cut_and_look(&s, &v, &dir, &written, &work, seed, steps, until, &report);
        runs += 1;
        // what is needed to make a disk again: the log is another one the next time
        if let (Some(keep), true) = (s.0.get("keep"), report.lock().unwrap().first.len() > had && kept < 3) {
            kept += 1;
            fs::create_dir_all(keep).unwrap();
            let to = format!("{keep}/{name}-{work_name}-{}-seed{seed}-steps{steps}.tar.zst", s.get("mistake", "none"));
            sys::run("tar", &["-C", words(&dir), "-S", "--zstd", "-cf", &to, "base", "log"]);
        }
        _ = fs::remove_dir_all(&dir);
    }
    _ = fs::remove_dir_all(&root);
    let report = report.into_inner().unwrap();
    let mistake = s.get("mistake", "none");
    println!(
        "\n== {name} | {work_name} | mistake {mistake} | {runs} runs of {steps} steps | {} s",
        started.elapsed().as_secs()
    );
    let [writes, fua, flushes, discards, marks] = totals;
    println!("   the block log: {writes} writes, {fua} with FUA, {flushes} flushes, {discards} discards, {marks} marks; {in_doubt} writes whose order is in doubt");
    if medium.1 > 0 {
        println!(
            "   of {} texts that are gone, something of {} is still on the medium, in no file",
            medium.1, medium.0
        );
    }
    let mut all = Count::default();
    for (kind, c) in &report.counts {
        all.add(c);
        say(kind, c);
    }
    say("together", &all);
    let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
    for f in &report.first {
        let n = kinds.entry(f.split(':').next().unwrap().to_owned()).or_default();
        *n += 1;
        if *n <= 4 {
            println!("   {}", f.chars().take(700).collect::<String>());
        }
    }
    i32::from(all.bad > 0)
}

fn say(kind: &str, c: &Count) {
    let wrong: Vec<String> = c.wrong.iter().map(|(w, n)| format!("{w:?} {n}")).collect();
    println!(
        "   {kind:<13} {:>6} disks | not mounted {} | something missing {} | the next step there {} | an end cut off {} | WRONG {} {} at {} places | lost {} (most {})",
        c.disks, c.unmounted, c.missing, c.later, c.cut, c.bad, if wrong.is_empty() { String::new() } else { format!("({})", wrong.join(", ")) }, c.places.len(), c.lost, c.most
    );
    if c.astray > 0 {
        println!("   {kind:<13} {} second logs did not lead to their disk, and no cut was made from them", c.astray);
    }
}
