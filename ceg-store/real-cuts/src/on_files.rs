//! The file layer alone (`ceg_store::files::SystemFiles`), against what `src/files/mod.rs` promises of it: a file that `open`
//! gave is there under its name, and has at least what was synced in it.
//!
//! It also looks at two things that the contract leaves open, for the crate's simulator has an idea of them: what is where a
//! write was not synced (the old bytes, the new ones or zeros, says the simulator), and whether a deleted file comes back.
use crate::work::{Look, Wrong};
use ceg_store::{
    files::{File, Files, SystemFiles},
    sim::Rng,
    Result,
};
use std::{collections::BTreeMap, path::Path};

enum Do {
    /// A new layer, as a new process has it.
    Layer,
    Make(&'static str),
    Write(&'static str, usize, Vec<u8>),
    Truncate(&'static str, usize),
    Sync(&'static str),
    Delete(&'static str),
}

pub struct Plan {
    steps: Vec<Do>,
}

const NAMES: [&str; 8] = ["a", "b", "c", "d/a", "d/b", "e/f/a", "e/f/b", "e/g/a"];
const SECTOR: usize = 512;

fn apply(content: &mut Vec<u8>, step: &Do) {
    match step {
        Do::Write(_, at, bytes) => {
            if content.len() < at + bytes.len() {
                content.resize(at + bytes.len(), 0);
            }
            content[*at..at + bytes.len()].copy_from_slice(bytes);
        }
        Do::Truncate(_, len) => content.resize(*len, 0),
        _ => {}
    }
}

impl Plan {
    /// `big`: each write is of 28 KB or more. Of a file that has so much to write f2fs puts also the block at its old end somewhere else, and
    /// what was confirmed lies in that.
    pub fn new(seed: u64, steps: usize, big: bool) -> Self {
        let mut rng = Rng(seed ^ 0xF17E);
        let mut len: BTreeMap<&str, usize> = BTreeMap::new();
        let mut all = vec![Do::Layer];
        while all.len() < steps {
            let name = NAMES[rng.below(8) as usize];
            let there = len.get(name).copied();
            let step = match (there, rng.below(20)) {
                (None, 0..=9) => {
                    len.insert(name, 0);
                    Do::Make(name)
                }
                (Some(was), 0..=8) => {
                    // mostly at the end, as a log is written; sometimes over what is there
                    let at = if rng.below(3) > 0 { was } else { rng.below(was as u64 + 1) as usize };
                    let most = if rng.below(4) == 0 { 40_000 } else { 3000 };
                    let n = if big { 28_000 + rng.below(40_000) as usize } else { 1 + rng.below(most) as usize };
                    len.insert(name, was.max(at + n));
                    Do::Write(name, at, (0..n).map(|_| rng.next() as u8).collect())
                }
                (Some(was), 9) => {
                    let to = rng.below(was as u64 + 5000) as usize;
                    len.insert(name, to);
                    Do::Truncate(name, to)
                }
                (Some(_), 10..=16) => Do::Sync(name),
                (Some(_), 17) => {
                    len.remove(name);
                    Do::Delete(name)
                }
                (_, 18) => Do::Layer,
                _ => continue,
            };
            all.push(step);
        }
        Plan { steps: all }
    }

    /// One file that grows by 200 bytes and is synced at once, again and again: what a log does.
    pub fn append(seed: u64, steps: usize) -> Self {
        let mut rng = Rng(seed ^ 0xA99E);
        let step = |i: usize| match i {
            0 => Do::Layer,
            1 => Do::Make("a"),
            _ if i.is_multiple_of(2) => Do::Write("a", (i / 2 - 1) * 200, (0..200).map(|_| rng.next() as u8).collect()),
            _ => Do::Sync("a"),
        };
        Plan { steps: (0..steps).map(step).collect() }
    }

    /// One file that grows by some 40 KB and is synced at once: a large commit of a log. Every third time by 300 bytes.
    pub fn append_big(seed: u64, steps: usize, whole_blocks: bool) -> Self {
        let mut rng = Rng(seed ^ 0xB16);
        let mut at = 0;
        let mut all = vec![Do::Layer, Do::Make("a")];
        while all.len() < steps {
            let n = if rng.below(3) == 0 { 300 } else { 36_000 + rng.below(30_000) as usize };
            // so that no two syncs share a block
            let n = if whole_blocks { n.next_multiple_of(4096) } else { n };
            all.push(Do::Write("a", at, (0..n).map(|_| rng.next() as u8 | 1).collect()));
            all.push(Do::Sync("a"));
            at += n;
        }
        Plan { steps: all }
    }

    pub fn step(&self, n: usize) -> &'static str {
        match self.steps.get(n.wrapping_sub(1)) {
            None => "-",
            Some(Do::Layer) => "a new layer",
            Some(Do::Make(_)) => "make",
            Some(Do::Write(..)) => "write",
            Some(Do::Truncate(..)) => "truncate",
            Some(Do::Sync(_)) => "sync",
            Some(Do::Delete(_)) => "delete",
        }
    }

    /// The last steps up to this one that were about this file, in words.
    fn history(&self, name: &str, to: usize) -> String {
        let word = |(i, step): (usize, &Do)| {
            let (n, what) = match step {
                Do::Layer => return None,
                Do::Make(n) => (n, "make".to_owned()),
                Do::Write(n, at, b) => (n, format!("write {at}+{}", b.len())),
                Do::Truncate(n, len) => (n, format!("truncate {len}")),
                Do::Sync(n) => (n, "sync".to_owned()),
                Do::Delete(n) => (n, "delete".to_owned()),
            };
            (*n == name).then(|| format!("{}: {what}", i + 1))
        };
        let all: Vec<String> = self.steps.iter().enumerate().take(to).filter_map(word).collect();
        all[all.len().saturating_sub(8)..].join(", ")
    }

    pub fn write(&self, folder: &Path, confirmed: &mut dyn FnMut(usize)) -> Result<()> {
        let mut files = SystemFiles::new(folder)?;
        for (i, step) in self.steps.iter().enumerate() {
            let open = |name| -> Result<_> { Ok(files.open(name, false)?.expect("a file that was made")) };
            match step {
                Do::Layer => files = SystemFiles::new(folder)?,
                Do::Make(name) => _ = files.open(name, true)?,
                Do::Write(name, at, bytes) => open(name)?.write_at(bytes, *at as u64)?,
                Do::Truncate(name, len) => open(name)?.truncate(*len as u64)?,
                Do::Sync(name) => open(name)?.sync()?,
                Do::Delete(name) => files.delete(name)?,
            }
            confirmed(i + 1);
        }
        Ok(())
    }

    pub fn look(&self, folder: &Path, confirmed: usize) -> Look {
        let mut look = Look::default();
        for name in NAMES {
            // the file as it was at its last sync, and after each step since; the one under way may have come too
            let (mut there, mut versions, mut ends) = (false, vec![vec![]], false);
            for (i, step) in self.steps.iter().enumerate().take(confirmed + 1) {
                let done = i < confirmed;
                match step {
                    Do::Make(n) if *n == name && done => (there, versions, ends) = (true, vec![vec![]], false),
                    // the next one of this name was on its way
                    Do::Make(n) if *n == name => ends = false,
                    Do::Delete(n) if *n == name => {
                        ends = true;
                        there &= !done;
                    }
                    Do::Sync(n) if *n == name && done => versions = vec![versions.pop().unwrap()],
                    Do::Write(n, ..) | Do::Truncate(n, _) if *n == name => {
                        let mut next = versions.last().unwrap().clone();
                        apply(&mut next, step);
                        versions.push(next);
                    }
                    _ => {}
                }
            }
            let found = match std::fs::read(folder.join(name)) {
                Ok(b) => Some(b),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => {
                    look.wrong(Wrong::FileError, format!("{name}: {e}"));
                    continue;
                }
            };
            match (there, ends, found) {
                (true, false, None) => {
                    look.lost += 1;
                    look.wrong(
                        Wrong::Lost,
                        format!("the file {name} is not there ({})", self.history(name, confirmed + 1)),
                    );
                }
                (true, false, Some(b)) => {
                    let had = look.wrong.len();
                    compare(name, &b, &versions, &mut look);
                    let history = self.history(name, confirmed + 1);
                    look.wrong[had..].iter_mut().for_each(|w| w.1 += &format!(" ({history})"));
                }
                // it was deleted, and that was confirmed
                (false, true, Some(b)) => {
                    look.wrong(Wrong::DeletedIsBack, format!("{name}, {} bytes", b.len()));
                }
                _ => {}
            }
        }
        look
    }
}

fn compare(name: &str, found: &[u8], versions: &[Vec<u8>], look: &mut Look) {
    let synced = &versions[0];
    let least = versions.iter().map(|v| v.len()).min().unwrap();
    let most = versions.iter().map(|v| v.len()).max().unwrap();
    if found.len() < least {
        look.lost += 1;
        look.wrong(Wrong::Lost, format!("{name} has {} bytes, and {least} were synced", found.len()));
    }
    if found.len() > most {
        look.wrong(Wrong::Foreign, format!("{name} has {} bytes, and never had more than {most}", found.len()));
    }
    for (i, sector) in found.chunks(SECTOR).enumerate() {
        let at = i * SECTOR;
        // what there is of it in a version; behind the end of that one are zeros
        let of = |v: &Vec<u8>| {
            let mut s = v.get(at..(at + sector.len()).min(v.len())).unwrap_or_default().to_vec();
            s.resize(sector.len(), 0);
            s
        };
        if versions.iter().any(|v| of(v) == sector) {
            continue;
        }
        let synced_part = synced.len().saturating_sub(at).min(sector.len());
        let untouched =
            versions.iter().all(|v| v.len() >= at + synced_part && of(v)[..synced_part] == of(synced)[..synced_part]);
        if untouched && sector[..synced_part] != of(synced)[..synced_part] {
            look.lost += 1;
            let zeros = sector[..synced_part].iter().all(|b| *b == 0);
            let what = if zeros { "zeros" } else { "others" };
            let words =
                format!("{name}: {synced_part} bytes at {at} were synced and are {what}; {} bytes long", found.len());
            look.wrong(Wrong::Lost, words);
            return;
        }
        if sector.iter().any(|b| *b != 0) {
            // a mix of versions within one sector is no harm: each byte is one that was written here, or none
            let all: Vec<_> = versions.iter().map(of).collect();
            let strange =
                (0..sector.len()).filter(|i| sector[*i] != 0 && all.iter().all(|v| v[*i] != sector[*i])).count();
            if strange > 0 {
                look.wrong(
                    Wrong::Foreign,
                    format!("{name}: {strange} bytes of the sector at {at} are none of this file's"),
                );
                return;
            }
        }
    }
}
