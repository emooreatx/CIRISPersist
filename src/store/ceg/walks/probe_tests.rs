//! The reviewer's own scenes of the feed after a loss. Each says what it saw with the word PROBE.
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Instant;

use super::feed_tests::row;
use super::for_tests::lose_fact;
use super::{copy, CegBackend};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::store::StatementCursor;

fn said(n: u64, receipts: &[u8]) -> AdmittedRow {
    row("chat:.", n, receipts)
}

/// Somebody who reads on from the last place. `got` is every statement in the order in which it came.
#[derive(Default)]
struct Peer {
    at: Option<StatementCursor>,
    got: Vec<u64>,
    has: BTreeMap<[u8; 32], Vec<u8>>,
}

fn number(id: &[u8; 32]) -> u64 {
    (0..60)
        .find(|n| said(*n, &[]).statement_id == *id)
        .unwrap_or(999)
}

impl Peer {
    async fn page(&mut self, ceg: &CegBackend, limit: u32) -> usize {
        let page = ceg.edition2_statements_since(self.at.as_ref(), limit).await;
        let page = page.unwrap();
        if let Some(last) = page.last() {
            self.at = Some(last.cursor);
        }
        let n = page.len();
        for s in page {
            self.got.push(number(&s.cursor.statement_id));
            self.has.insert(s.cursor.statement_id, s.bytes);
        }
        n
    }

    /// Up to the end, and how many pages that took. It gives up after 200.
    async fn all(&mut self, ceg: &CegBackend, limit: u32) -> usize {
        for pages in 0..200 {
            if self.page(ceg, limit).await == 0 {
                return pages;
            }
        }
        999
    }

    fn lacks(&self, all: impl IntoIterator<Item = u64>) -> Vec<u64> {
        let got: BTreeSet<_> = self.got.iter().copied().collect();
        all.into_iter().filter(|n| !got.contains(n)).collect()
    }
}

async fn put(ceg: &CegBackend, s: AdmittedRow) -> bool {
    ceg.put_edition2_statement(&s).await.unwrap()
}

async fn open(folder: &Path) -> CegBackend {
    CegBackend::open(folder).await.unwrap()
}

async fn hurt(ceg: &CegBackend, n: u64) {
    let id = said(n, &[]).statement_id;
    let to = ceg.for_tests();
    to.put_fact("RECEIPTS", &id, b"no").await.unwrap();
}

fn told(ceg: &CegBackend) -> String {
    let news = ceg.news();
    format!(
        "well {}, without receipts {}, records lost {}, statements lost {}, damaged {:?}",
        news.is_well(),
        news.served_without_merged_receipts,
        news.records_lost,
        news.statements_lost,
        news.damaged.iter().map(|d| d.kind).collect::<Vec<_>>()
    )
}

/// 1, 2 and 3 get receipts and move behind 4; those of 1 and 3 are damaged. The peer is at 4.
#[tokio::test(flavor = "multi_thread")]
async fn s1_two_damaged_receipts_come_at_the_end_in_their_order() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    for n in 1..5 {
        put(&ceg, said(n, &[])).await;
    }
    for n in [3, 2, 1] {
        put(&ceg, said(n, &[1])).await;
    }
    let mut peer = Peer::default();
    peer.page(&ceg, 1).await;
    assert_eq!(peer.got, [4]);
    hurt(&ceg, 1).await;
    hurt(&ceg, 3).await;
    drop(ceg);
    let ceg = open(folder.path()).await;
    println!("PROBE s1 {}", told(&ceg));
    put(&ceg, said(5, &[])).await;
    peer.all(&ceg, 1).await;
    println!("PROBE s1 first start: {:?}", peer.got);
    assert_eq!(peer.got, [4, 2, 1, 3, 5]);
    drop(ceg);
    let ceg = open(folder.path()).await;
    println!("PROBE s1 second start: {}", told(&ceg));
    peer.all(&ceg, 1).await;
    assert_eq!(peer.got, [4, 2, 1, 3, 5], "nothing comes twice");
}

/// The new place was given and is not kept (a cut, or a full disk). Meanwhile more came.
#[tokio::test(flavor = "multi_thread")]
async fn s2_a_new_place_that_was_not_kept() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    for s in [said(1, &[]), said(2, &[]), said(1, &[1])] {
        put(&ceg, s).await;
    }
    let mut peer = Peer::default();
    peer.page(&ceg, 1).await;
    hurt(&ceg, 1).await;
    drop(ceg);
    let ceg = open(folder.path()).await;
    // the peer got it or did not, when the next start comes
    let mut other = Peer {
        at: peer.at,
        ..Peer::default()
    };
    other.all(&ceg, 1).await;
    // as if that place had never reached the disk
    hurt(&ceg, 1).await;
    put(&ceg, said(3, &[])).await;
    other.page(&ceg, 1).await;
    drop(ceg);
    let ceg = open(folder.path()).await;
    peer.all(&ceg, 1).await;
    other.all(&ceg, 1).await;
    println!("PROBE s2 late {:?}, other {:?}", peer.got, other.got);
    assert_eq!(peer.got, [2, 3, 1]);
    assert_eq!(other.got, [1, 3, 1]);
}

/// A statement with damaged receipts is erased: with the store open, or cut before its receipts went. Then it is put again.
#[tokio::test(flavor = "multi_thread")]
async fn s3_a_damaged_one_is_erased() {
    for (start_before, cut) in [(true, false), (false, false), (true, true), (false, true)] {
        let folder = tempfile::tempdir().unwrap();
        let mut ceg = open(folder.path()).await;
        for s in [said(1, &[]), said(2, &[]), said(1, &[1])] {
            put(&ceg, s).await;
        }
        hurt(&ceg, 1).await;
        if start_before {
            drop(ceg);
            ceg = open(folder.path()).await;
        }
        let row = said(1, &[]).row_id.0;
        if cut {
            let done = ceg.store::<_, crate::store::Error, _>("a test", move |store| {
                Ok(store.erase(&row)?)
            });
            assert_eq!(done.await.unwrap(), 1);
        } else {
            assert_eq!(ceg.for_tests().erase_row(&row).await.unwrap(), 1);
        }
        drop(ceg);
        let ceg = open(folder.path()).await;
        let mut peer = Peer::default();
        peer.all(&ceg, 1).await;
        let case = format!("start before {start_before}, cut {cut}");
        println!("PROBE s3 {case}: {:?}, {}", peer.got, told(&ceg));
        assert_eq!(peer.got, [2], "{case}");
        assert_eq!(ceg.news().served_without_merged_receipts, 0, "{case}");
        let left = ceg.for_tests().fact_keys("RECEIPTS").await.unwrap();
        assert!(left.is_empty(), "{case}");
        assert!(put(&ceg, said(1, &[])).await);
        peer.all(&ceg, 1).await;
        assert_eq!(peer.got, [2, 1], "{case}");
        drop(ceg);
        let ceg = open(folder.path()).await;
        peer.all(&ceg, 1).await;
        assert_eq!(peer.got, [2, 1], "{case}");
    }
}

/// The receipts and the text are damaged, and the statement is put again.
#[tokio::test(flavor = "multi_thread")]
async fn s4_both_are_damaged_and_it_is_put_again() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    for s in [said(1, &[]), said(2, &[]), said(1, &[1])] {
        put(&ceg, s).await;
    }
    let mut peer = Peer::default();
    peer.page(&ceg, 1).await;
    hurt(&ceg, 1).await;
    let id = said(1, &[]).statement_id;
    ceg.for_tests().damage_statement(&id).await.unwrap();
    drop(ceg);
    let ceg = open(folder.path()).await;
    peer.all(&ceg, 1).await;
    println!("PROBE s4 damaged: {:?}, {}", peer.got, told(&ceg));
    put(&ceg, said(1, &[2])).await;
    peer.all(&ceg, 1).await;
    println!("PROBE s4 put again: {:?}, {}", peer.got, told(&ceg));
    assert_eq!(peer.got, [2, 1]);
    assert_eq!(peer.has[&id], said(1, &[2]).bytes);
}

/// Set by hand, for this process alone.
fn a_clock() -> Arc<crate::host::clock::FixedClock> {
    let at = chrono::DateTime::from_timestamp(1_800_000_000, 0).unwrap();
    let clock = Arc::new(crate::host::clock::FixedClock::new(at));
    crate::host::clock::install(clock.clone());
    clock
}

fn at(clock: &crate::host::clock::FixedClock, seconds: i64) {
    clock.set(chrono::DateTime::from_timestamp(1_800_000_000 + seconds, 0).unwrap());
}

/// The clock was an hour ahead when the last merge was made, and is right again. What a peer that had read to the end lacks then.
async fn the_clock_was_ahead(damaged: bool) -> Vec<u64> {
    let clock = a_clock();
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    put(&ceg, said(1, &[])).await;
    put(&ceg, said(2, &[])).await;
    at(&clock, 3600);
    put(&ceg, said(1, &[1])).await;
    at(&clock, 10);
    let mut peer = Peer::default();
    peer.all(&ceg, 10).await;
    if damaged {
        hurt(&ceg, 1).await;
    }
    drop(ceg);
    let ceg = open(folder.path()).await;
    for n in 3..6 {
        at(&clock, 10 * n as i64);
        put(&ceg, said(n, &[])).await;
    }
    peer.all(&ceg, 10).await;
    println!("PROBE s5 damaged {damaged}, soon after: {:?}", peer.got);
    at(&clock, 4000);
    put(&ceg, said(6, &[])).await;
    peer.all(&ceg, 10).await;
    println!("PROBE s5 damaged {damaged}, an hour later: {:?}", peer.got);
    crate::host::clock::uninstall();
    peer.lacks(1..7)
}

#[tokio::test(flavor = "multi_thread")]
async fn s5_the_clock_was_ahead_control() {
    assert!(the_clock_was_ahead(false).await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn s5_the_clock_was_ahead_and_the_newest_place_is_damaged() {
    let lacks = the_clock_was_ahead(true).await;
    assert!(lacks.is_empty(), "lacks for good {lacks:?}");
}

/// The clock stands still. Two damaged ones, a start, and a new statement: no place is given twice.
#[tokio::test(flavor = "multi_thread")]
async fn s6_no_place_is_given_twice_while_the_clock_stands() {
    let _clock = a_clock();
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    for n in 1..4 {
        put(&ceg, said(n, &[])).await;
    }
    put(&ceg, said(1, &[1])).await;
    put(&ceg, said(2, &[1])).await;
    hurt(&ceg, 1).await;
    hurt(&ceg, 2).await;
    drop(ceg);
    let ceg = open(folder.path()).await;
    put(&ceg, said(4, &[])).await;
    let all = ceg.edition2_statements_since(None, 10).await.unwrap();
    let places: Vec<_> = all
        .iter()
        .map(|s| (s.cursor.admitted_us, number(&s.cursor.statement_id)))
        .collect();
    println!("PROBE s6 {places:?}");
    let times: BTreeSet<_> = places.iter().map(|p| p.0).collect();
    crate::host::clock::uninstall();
    assert_eq!(times.len(), places.len());
    let order: Vec<_> = places.iter().map(|p| p.1).collect();
    assert_eq!(order, [3, 1, 2, 4]);
}

/// The fact is lost with its key, and the index too.
#[tokio::test(flavor = "multi_thread")]
async fn s7_the_fact_is_lost_with_its_key() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    for s in [said(1, &[]), said(2, &[]), said(3, &[]), said(1, &[1])] {
        put(&ceg, s).await;
    }
    let mut peer = Peer::default();
    peer.page(&ceg, 1).await;
    drop(ceg);
    println!("PROBE s7 places {}", lose_fact(folder.path(), &said(1, &[]).statement_id).unwrap());
    let ceg = open(folder.path()).await;
    peer.all(&ceg, 1).await;
    println!("PROBE s7 after: {:?}, {}", peer.got, told(&ceg));
    // the statement from another peer, without a receipt that is new here
    put(&ceg, said(1, &[])).await;
    peer.all(&ceg, 1).await;
    println!("PROBE s7 offered again without: {:?}", peer.got);
    put(&ceg, said(1, &[1])).await;
    peer.all(&ceg, 1).await;
    println!("PROBE s7 offered again with: {:?}", peer.got);
    assert!(peer.lacks(1..4).is_empty());
}

/// What a start does with a store that was moved here, and has a damaged statement the older file still has (`moving/over.rs`, `taken_back`).
async fn taken_back(back: bool) -> (Vec<u64>, Vec<u64>) {
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    for n in 0..20 {
        put(&ceg, said(n, &[])).await;
    }
    let all = ceg.edition2_statements_since(None, 100).await.unwrap();
    let place = all[3].cursor;
    assert_eq!(number(&place.statement_id), 3);
    let mut peer = Peer::default();
    peer.page(&ceg, 8).await;
    ceg.for_tests()
        .damage_statement(&place.statement_id)
        .await
        .unwrap();
    drop(ceg);
    if back {
        let old = said(3, &[]);
        let new = copy::Copy::open_as_it_is(folder.path()).unwrap();
        assert!(!new.is_whole(&old.statement_id).unwrap());
        let moved = copy::Moved {
            statement: old.statement_id,
            row: old.row_id.0,
            first_held: place.admitted_us,
            place: place.admitted_us,
            bytes: old.bytes,
        };
        assert!(new.take_back(&moved).unwrap());
        new.close().unwrap();
    }
    let ceg = open(folder.path()).await;
    println!("PROBE s8 back {back}: {}", told(&ceg));
    let mut fresh = Peer::default();
    let pages = fresh.all(&ceg, 7).await;
    println!("PROBE s8 back {back}: a new peer, {pages} pages: {:?}", fresh.got);
    let pages = peer.all(&ceg, 7).await;
    println!("PROBE s8 back {back}: reads on, {pages} pages: {:?}", peer.got);
    for n in 20..25 {
        put(&ceg, said(n, &[])).await;
        peer.all(&ceg, 7).await;
        fresh.all(&ceg, 7).await;
    }
    println!("PROBE s8 back {back}: later: {:?}", peer.got);
    println!("PROBE s8 back {back}: later, the new one: {:?}", fresh.got);
    drop(ceg);
    let ceg = open(folder.path()).await;
    put(&ceg, said(25, &[])).await;
    peer.all(&ceg, 7).await;
    fresh.all(&ceg, 7).await;
    let all: Vec<u64> = (0..26).filter(|n| back || *n != 3).collect();
    (peer.lacks(all.clone()), fresh.lacks(all))
}

#[tokio::test(flavor = "multi_thread")]
async fn s8_control_a_damaged_statement_and_none_taken_back() {
    assert_eq!(taken_back(false).await, (vec![], vec![]));
}

#[tokio::test(flavor = "multi_thread")]
async fn s8_a_statement_is_taken_back_from_the_older_file() {
    let (on, new) = taken_back(true).await;
    assert!(
        on.is_empty() && new.is_empty(),
        "who reads on lacks {on:?}, who begins lacks {new:?}"
    );
}

/// A damaged receipt in the file itself (not a short one), with a peer that has read to the end: once more, and no more than once.
#[tokio::test(flavor = "multi_thread")]
async fn s9_who_had_it_gets_it_once_more() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = open(folder.path()).await;
    for s in [said(1, &[]), said(2, &[]), said(1, &[1])] {
        put(&ceg, s).await;
    }
    let mut peer = Peer::default();
    peer.all(&ceg, 10).await;
    hurt(&ceg, 1).await;
    drop(ceg);
    for _ in 0..4 {
        let ceg = open(folder.path()).await;
        peer.all(&ceg, 10).await;
    }
    println!("PROBE s9 {:?}", peer.got);
    assert_eq!(peer.got, [2, 1, 1]);
}

/// How long a serving read takes beside writers of another kind of record, and of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn t1_how_long_a_serving_read_takes() {
    use crate::ask::agent_record_notes::{AgentRecordNotes as _, Heard, Origin, StoreMark};
    use crate::federation::edition2::fold::FoldRecord;
    let folder = tempfile::tempdir().unwrap();
    let ceg = Arc::new(open(folder.path()).await);
    for own in [false, true] {
        for writers in [0usize, 1, 4] {
            let stop = Arc::new(AtomicBool::new(false));
            let mut all = vec![];
            for w in 0..writers {
                let (ceg, stop) = (ceg.clone(), stop.clone());
                all.push(tokio::spawn(async move {
                    let mut n = 0i64;
                    while !stop.load(SeqCst) {
                        n += 1;
                        if own {
                            let record = FoldRecord {
                                row_id: RowId([w as u8; 32]),
                                family: "a family".into(),
                                tier: "a tier".into(),
                                replicated: n % 2 == 0,
                                plane: "a plane".into(),
                                slot: "chat:x".into(),
                                held: None,
                                reads: BTreeSet::new(),
                            };
                            ceg.put_fold_record(&record).await.unwrap();
                            continue;
                        }
                        let store = StoreMark::of("x", "1");
                        let heard = Heard {
                            origin: Origin { since_ms: 1, store },
                            at_us: n,
                        };
                        let agent = format!("a{w}");
                        ceg.set_agent_record_origin(&agent, &heard).await.unwrap();
                    }
                    n
                }));
            }
            let mut took = vec![];
            for _ in 0..1000 {
                let t = Instant::now();
                ceg.fold_slot_held("blob:x").await.unwrap();
                took.push(t.elapsed().as_micros());
            }
            stop.store(true, SeqCst);
            let mut wrote = 0;
            for w in all {
                wrote += w.await.unwrap();
            }
            took.sort_unstable();
            println!(
                "PROBE t1 writers of the same kind {own}, {writers} writers ({wrote} writes): us middle {} p95 {} max {}",
                took[500], took[950], took[999]
            );
        }
    }
}
