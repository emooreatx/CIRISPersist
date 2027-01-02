//! The log of `dm-log-writes`, and the disks that a power cut can leave.
//!
//! The format, read in the kernel's `drivers/md/dm-log-writes.c`: a sector with the magic number, the version, how many
//! entries and the sector's size; then for each entry a sector with the place, the length, the flags and the length of a
//! mark's text, which follows in the same sector, and then the bytes that were written. A discard has no bytes.
//!
//! **The order:** a plain write comes into the log when a flush that was begun after the write had ended is done, right
//! before that flush. A write with FUA comes when it is done, and so does a mark. So at any entry `k`:
//!
//! - what is before the last flush, each FUA before `k`, and nothing else, is on the medium for certain;
//! - the plain writes between two flushes lie together before the second. Each of them may have arrived before that, in
//!   any order and in part, or not. They can have been begun after any FUA or mark that is before them, so a disk with a part
//!   of them has all FUA writes up to there.
//!
//! What this cannot show: a plain write that arrived before an earlier FUA of the same stretch had. The log does not say which
//! of the two was first.
use ceg_store::sim::Rng;
use std::{fs, io, ops::Range, os::unix::fs::FileExt, path::Path};

const FLUSH: u64 = 1;
const FUA: u64 = 2;
const DISCARD: u64 = 4;
const MARK: u64 = 8;

#[derive(Clone, Debug)]
pub struct Entry {
    at: u64,
    len: u64,
    flags: u64,
    /// Where its bytes are in the log.
    from: u64,
    pub mark: Option<String>,
}

impl Entry {
    fn is(&self, flag: u64) -> bool {
        self.flags & flag != 0
    }
    /// A plain write or a discard: it waits for a flush.
    fn waits(&self) -> bool {
        self.flags & (FLUSH | FUA | MARK) == 0
    }
}

pub struct BlockLog {
    file: fs::File,
    pub entries: Vec<Entry>,
    /// The places of the flushes, and the end.
    flushes: Vec<usize>,
}

/// How much of what no flush had covered is on the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    /// Each write up to the entry.
    All,
    /// None.
    Flushed,
    /// Each write that was waiting, or not, by chance.
    Some,
    /// The same for each block of 4096 bytes by itself.
    Blocks,
    /// As `Some`, and one of them is torn: its first sectors of 512 bytes are there. Or a FUA that was under way is.
    Torn,
}
pub const KINDS: [Kind; 5] = [Kind::All, Kind::Flushed, Kind::Some, Kind::Blocks, Kind::Torn];

/// One power cut.
#[derive(Clone, Copy, Debug)]
pub struct Cut {
    /// After this many entries.
    pub entry: usize,
    pub kind: Kind,
    /// What is drawn.
    pub draw: u64,
}

/// Bytes that go onto a disk: at, from where in the log or zeros, how many.
struct Piece {
    at: u64,
    from: Option<u64>,
    len: u64,
}

fn number(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl BlockLog {
    pub fn read(path: &Path) -> io::Result<Self> {
        let file = fs::File::open(path)?;
        let mut b = [0; 4096];
        file.read_exact_at(&mut b, 0)?;
        assert_eq!((number(&b, 0), number(&b, 8)), (0x6a73_6677_7368_72, 1), "no log of dm-log-writes");
        let (count, sector) = (number(&b, 16), u64::from(u32::from_le_bytes(b[24..28].try_into().unwrap())));
        assert!(sector == 512 || sector == 4096, "a sector of {sector}");
        let (mut entries, mut at) = (Vec::with_capacity(count as usize), sector);
        for _ in 0..count {
            let b = &mut b[..sector as usize];
            file.read_exact_at(b, at)?;
            let (place, len, flags, text) = (number(b, 0), number(b, 8), number(b, 16), number(b, 24) as usize);
            let mark = (flags & MARK != 0).then(|| {
                let text = &b[32..(32 + text).min(b.len())];
                String::from_utf8_lossy(text).trim_end_matches('\0').trim().to_owned()
            });
            at += sector;
            entries.push(Entry { at: place * sector, len: len * sector, flags, from: at, mark });
            if flags & DISCARD == 0 {
                at += len * sector;
            }
        }
        let mut flushes: Vec<_> = (0..entries.len()).filter(|i| entries[*i].is(FLUSH)).collect();
        flushes.push(entries.len());
        Ok(BlockLog { file, entries, flushes })
    }

    /// The flush before this many entries, as how many entries it ends, and the next one.
    pub fn stretch(&self, entry: usize) -> (usize, usize) {
        let next = self.flushes.partition_point(|f| *f < entry);
        let before = next.checked_sub(1).map_or(0, |f| self.flushes[f] + 1);
        (before, self.flushes[next.min(self.flushes.len() - 1)])
    }

    /// Where a cut of this kind is made for this entry: those of which a part is there are right before a flush.
    pub fn place(&self, entry: usize, kind: Kind) -> usize {
        match kind {
            Kind::All | Kind::Flushed => entry,
            _ => self.stretch(entry).1,
        }
    }

    fn write(&self, p: &Piece, to: &fs::File) -> io::Result<()> {
        let mut b = vec![0; p.len as usize];
        if let Some(from) = p.from {
            self.file.read_exact_at(&mut b, from)?;
        }
        to.write_all_at(&b, p.at)
    }

    fn whole(&self, e: &Entry) -> Piece {
        Piece { at: e.at, from: (!e.is(DISCARD)).then_some(e.from), len: e.len }
    }

    /// Everything of these entries.
    pub fn apply(&self, entries: Range<usize>, to: &fs::File) -> io::Result<()> {
        for e in &self.entries[entries] {
            if e.len == 0 {
                continue;
            }
            match e.is(DISCARD) {
                true => super::sys::punch(to, e.at, e.len)?,
                false => self.write(&self.whole(e), to)?,
            }
        }
        Ok(())
    }

    /// From the disk as it was at the flush before the cut to the disk that the cut leaves. How many writes were waiting and
    /// how many of them are not there, or not whole.
    pub fn cut(&self, cut: Cut, to: &fs::File) -> io::Result<(usize, usize)> {
        let (from, next) = self.stretch(cut.entry);
        let mut rng = Rng(cut.draw);
        let waiting: Vec<&Entry> = self.entries[from..next].iter().filter(|e| e.waits() && e.len > 0).collect();
        let fua = |range: Range<usize>| self.entries[range].iter().filter(|e| e.is(FUA) && e.len > 0);
        for e in fua(from..cut.entry) {
            self.write(&self.whole(e), to)?;
        }
        let mut gone = 0;
        let some = |e: &Entry, rng: &mut Rng| match rng.below(2) {
            0 => Ok(1),
            _ => self.write(&self.whole(e), to).map(|()| 0),
        };
        // the first sectors of it, and not all
        let torn = |e: &Entry, rng: &mut Rng| {
            let p = self.whole(e);
            self.write(&Piece { len: rng.below(e.len / 512) * 512, ..p }, to)
        };
        match cut.kind {
            Kind::Flushed => gone = waiting.len(),
            Kind::All => {
                for e in self.entries[from..cut.entry].iter().filter(|e| e.waits() && e.len > 0) {
                    self.write(&self.whole(e), to)?;
                }
                gone = self.entries[cut.entry..next].iter().filter(|e| e.waits() && e.len > 0).count();
            }
            Kind::Some => {
                for e in &waiting {
                    gone += some(e, &mut rng)?;
                }
            }
            Kind::Blocks => {
                for e in &waiting {
                    let p = self.whole(e);
                    let mut all = true;
                    for at in (0..e.len).step_by(4096) {
                        match rng.below(2) {
                            0 => all = false,
                            _ => {
                                let (from, len) = (p.from.map(|f| f + at), (e.len - at).min(4096));
                                self.write(&Piece { at: e.at + at, from, len }, to)?;
                            }
                        }
                    }
                    gone += usize::from(!all);
                }
            }
            Kind::Torn => {
                // a FUA under way: nothing that came after it is there, and nobody knows of what waited
                let under_way = match self.entries.get(cut.entry) {
                    Some(e) if e.is(FUA) && e.len > 0 => Some(e),
                    _ => None,
                };
                if let Some(e) = under_way {
                    torn(e, &mut rng)?;
                    gone = 1;
                } else if !waiting.is_empty() {
                    let which = rng.below(waiting.len() as u64) as usize;
                    for (i, e) in waiting.iter().enumerate() {
                        match i == which {
                            true => torn(e, &mut rng)?,
                            false => gone += some(e, &mut rng)?,
                        }
                    }
                    gone += 1;
                }
            }
        }
        Ok((waiting.len(), gone))
    }

    /// These entries in words: what, its first block of 4096 bytes and how many, and the first bytes.
    pub fn say(&self, entries: Range<usize>) -> Vec<String> {
        let one = |i: usize| {
            let e = &self.entries[i];
            let what = match (&e.mark, e.flags & !16) {
                (Some(m), _) => return format!("{i} mark {m}"),
                (_, FLUSH) => return format!("{i} flush"),
                (_, DISCARD) => "discard",
                (_, 0) => "write",
                (_, FUA) => "write with FUA",
                _ => "other",
            };
            let mut b = [0; 16];
            if e.len > 0 && !e.is(DISCARD) {
                _ = self.file.read_exact_at(&mut b, e.from);
            }
            format!("{i} {what} at {} + {} {b:02x?}", e.at / 4096, e.len.div_ceil(4096))
        };
        entries.map(one).collect()
    }

    /// For f2fs: what the first plain write of these entries puts over what, if both are blocks of its node log. The last 24 bytes of
    /// such a block are: node, inode, flags (2: an fsync ended with it), the checkpoint it follows, the place of the next one.
    pub fn node_over_node(&self, entries: Range<usize>, disk: &fs::File) -> Option<String> {
        let e = self.entries[entries].iter().find(|e| e.waits() && e.len > 0 && !e.is(DISCARD))?;
        let footer = |f: &fs::File, at: u64| {
            let mut b = [0; 24];
            f.read_exact_at(&mut b, at + 4072).ok()?;
            let n = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
            Some(format!(
                "node {} inode {} flags {:x} checkpoint {:x} next {}",
                n(0),
                n(4),
                n(8) & 7,
                number(&b, 12),
                n(20)
            ))
        };
        let (new, old) = (footer(&self.file, e.from)?, footer(disk, e.at)?);
        Some(format!("block {}: [{new}] over [{old}]", e.at / 4096))
    }

    /// For f2fs and `work=append`: the steps whose sync left no block of its node log with the file's new length before the mark.
    /// None of the cuts is needed for this. How many syncs there were.
    pub fn lengths_not_written(&self) -> (usize, Vec<usize>) {
        let (mut longest, mut syncs, mut missing) = (0, 0, vec![]);
        for e in &self.entries {
            if let Some(step) = e.mark.as_ref().and_then(|m| m.strip_prefix("step-")?.parse::<usize>().ok()) {
                if step >= 4 && step % 2 == 0 {
                    syncs += 1;
                    let length = (step as u64 / 2 - 1) * 200;
                    if longest < length {
                        missing.push(step);
                    }
                }
            } else if e.len >= 4096 && !e.is(DISCARD) {
                for at in (0..e.len).step_by(4096) {
                    let mut b = [0; 4096];
                    _ = self.file.read_exact_at(&mut b, e.from + at);
                    let n = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
                    // an inode's block: it is its own inode, an fsync ended with it, and the name in it is "a"
                    if n(4072) == n(4076) && n(4072) > 0 && n(4080) & 2 != 0 && n(88) == 1 && b[92] == b'a' {
                        longest = longest.max(number(&b, 16));
                    }
                }
            }
        }
        (syncs, missing)
    }

    /// The next entry from here on that is a write with FUA.
    pub fn next_fua(&self, entry: usize) -> Option<usize> {
        (entry..self.entries.len()).find(|i| self.entries[*i].is(FUA) && self.entries[*i].len > 0)
    }

    /// How many plain writes are over a place that a FUA of the same stretch wrote: there the log's order may not be the real one, for a
    /// plain write that had ended before the FUA was begun is behind it.
    pub fn in_doubt(&self) -> usize {
        let (mut n, mut from) = (0, 0);
        for f in &self.flushes {
            let part = &self.entries[from..*f];
            let fuas: Vec<_> = part.iter().filter(|e| e.is(FUA)).map(|e| (e.at, e.at + e.len)).collect();
            let over = |e: &&Entry| e.waits() && fuas.iter().any(|(a, b)| e.at < *b && *a < e.at + e.len);
            n += part.iter().filter(over).count();
            from = (f + 1).min(self.entries.len());
        }
        n
    }

    /// What was done to this block of 4096 bytes, in words, the last first.
    pub fn done_to(&self, at: u64) -> Vec<String> {
        let there = |i: &usize| self.entries[*i].at < at + 4096 && at < self.entries[*i].at + self.entries[*i].len;
        (0..self.entries.len()).rev().filter(there).take(12).flat_map(|i| self.say(i..i + 1)).collect()
    }

    /// How many writes with FUA are whole before this cut. On f2fs each ends a checkpoint, and a sync that was lost is there again with
    /// the next one: so wrong disks of one seed with the same number are taken for one lost sync.
    pub fn checkpoints(&self, entry: usize) -> usize {
        self.entries[..entry].iter().filter(|e| e.is(FUA) && e.len > 0).count()
    }

    /// Each block of 4096 bytes that these entries write, and its last 24 bytes as six numbers.
    pub fn written(&self, entries: Range<usize>) -> Vec<(u64, [u32; 6])> {
        let mut all = vec![];
        for e in self.entries[entries].iter().filter(|e| e.len > 0 && !e.is(DISCARD) && !e.is(MARK)) {
            for at in (0..e.len).step_by(4096) {
                let mut b = [0; 24];
                _ = self.file.read_exact_at(&mut b, e.from + at + 4072);
                let n = |i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().unwrap());
                all.push(((e.at + at) / 4096, std::array::from_fn(n)));
            }
        }
        all
    }

    /// Plain writes, writes with FUA, flushes, discards, marks.
    pub fn counts(&self) -> [usize; 5] {
        let n = |f: &dyn Fn(&&Entry) -> bool| self.entries.iter().filter(f).count();
        [
            n(&|e| e.waits() && !e.is(DISCARD)),
            n(&|e| e.is(FUA)),
            n(&|e| e.is(FLUSH)),
            n(&|e| e.is(DISCARD)),
            n(&|e| e.is(MARK)),
        ]
    }

    /// How many entries there are when each mark that begins so has been made, with the number behind it.
    pub fn marks(&self, begins: &str) -> Vec<(usize, usize)> {
        let of = |(i, e): (usize, &Entry)| Some((i + 1, e.mark.as_ref()?.strip_prefix(begins)?.parse().ok()?));
        self.entries.iter().enumerate().filter_map(of).collect()
    }
}
