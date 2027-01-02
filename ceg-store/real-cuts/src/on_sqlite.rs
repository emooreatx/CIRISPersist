//! The same kind of writer on SQLite, for comparison: rows in transactions, in WAL, as Persist sets it.
use crate::work::{Look, Wrong};
use ceg_store::sim::Rng;
use rusqlite::{Connection, Result};
use std::path::Path;

pub struct Plan {
    /// Of each step its rows.
    steps: Vec<Vec<Vec<u8>>>,
    full: bool,
}

impl Plan {
    pub fn new(seed: u64, steps: usize, full: bool) -> Self {
        let mut rng = Rng(seed ^ 0x5C1);
        let mut row = |_| {
            let len = 20 + rng.below(700);
            (0..len).map(|_| rng.next() as u8).collect()
        };
        Plan { steps: (0..steps).map(|i| (0..1 + i % 4).map(&mut row).collect()).collect(), full }
    }

    fn open(&self, folder: &Path) -> Result<Connection> {
        let c = Connection::open(folder.join("db"))?;
        c.query_row("PRAGMA journal_mode = WAL", [], |_| Ok(()))?;
        c.execute_batch(if self.full { "PRAGMA synchronous = FULL" } else { "PRAGMA synchronous = NORMAL" })?;
        c.execute_batch("CREATE TABLE IF NOT EXISTS t (step INTEGER, n INTEGER, text BLOB, PRIMARY KEY (step, n))")?;
        Ok(c)
    }

    pub fn write(&self, folder: &Path, confirmed: &mut dyn FnMut(usize)) -> Result<()> {
        std::fs::create_dir_all(folder).unwrap();
        // what a host would do once: the folder's own name is not SQLite's to keep
        for f in folder.ancestors().take(3) {
            std::fs::File::open(f).unwrap().sync_all().unwrap();
        }
        let mut c = self.open(folder)?;
        for (i, rows) in self.steps.iter().enumerate() {
            let t = c.transaction()?;
            for (n, text) in rows.iter().enumerate() {
                t.execute("INSERT INTO t VALUES (?1, ?2, ?3)", (i as i64 + 1, n as i64, text))?;
            }
            t.commit()?;
            confirmed(i + 1);
        }
        Ok(())
    }

    /// Open it, and close it again, which brings all of the WAL into the file.
    pub fn open_only(&self, folder: &Path) -> Result<()> {
        if folder.join("db").exists() {
            self.open(folder)?.query_row("SELECT count(*) FROM t", [], |_| Ok(()))?;
        }
        Ok(())
    }

    pub fn look(&self, folder: &Path, confirmed: usize) -> Look {
        let mut look = Look::default();
        if !folder.join("db").exists() && confirmed == 0 {
            return look;
        }
        if let Err(e) = self.ask(folder, confirmed, &mut look) {
            look.wrong(Wrong::DoesNotOpen, e.to_string());
        }
        look
    }

    fn ask(&self, folder: &Path, confirmed: usize, look: &mut Look) -> Result<()> {
        let c = self.open(folder)?;
        let sound: String = c.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
        if sound != "ok" {
            look.wrong(Wrong::Index, sound);
        }
        let mut q = c.prepare("SELECT step, n, text FROM t ORDER BY step, n")?;
        let rows = q.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, Vec<u8>>(2)?)))?;
        let mut there = vec![0; self.steps.len() + 1];
        for row in rows {
            let (step, n, text) = row?;
            let put = self.steps.get(step as usize - 1).and_then(|s| s.get(n as usize));
            if put != Some(&text) {
                look.wrong(Wrong::WrongBytes, format!("row {n} of step {step}"));
            }
            there[step as usize] += 1;
        }
        let missing = |n: &usize| self.steps[*n - 1].len() - there[*n];
        look.lost = (1..=confirmed).map(|n| missing(&n)).sum();
        if look.lost > 0 {
            look.wrong(Wrong::Lost, format!("{} rows", look.lost));
        }
        let whole = (1..=self.steps.len()).take_while(|n| missing(n) == 0).count();
        if there.iter().skip(whole + 1).any(|n| *n > 0) {
            look.wrong(Wrong::HalfStep, format!("something after step {whole}"));
        }
        if look.lost > 0 {
            let other = look.wrong.iter().any(|w| matches!(w.0, Wrong::HalfStep | Wrong::WrongBytes));
            let kind = match (there.iter().all(|n| *n == 0), other) {
                (true, _) if confirmed > 2 => Wrong::KindAllGone,
                (_, true) => Wrong::KindHoleSilent,
                _ => Wrong::KindTailSilent,
            };
            look.wrong(kind, format!("{} steps back of {confirmed}", confirmed.saturating_sub(whole)));
        }
        Ok(())
    }
}
