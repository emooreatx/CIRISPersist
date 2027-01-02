//! The reviewer's own tests.
#![cfg(all(feature = "cirisgraph"))]
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::blobs::facts::ONLY;
use super::feed_tests::row;
use super::watched::Step;
use super::{spaces, CegBackend};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::genesis::GenesisWrite;
use crate::federation::edition2::store::StatementCursor;
use crate::graph::{GraphNode, GraphScope, GraphService as _};

fn said(n: u64, receipts: &[u8]) -> AdmittedRow {
    row("chat:.", n, receipts)
}

#[derive(Default)]
struct Peer {
    at: Option<StatementCursor>,
    has: BTreeMap<[u8; 32], Vec<u8>>,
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
            self.has.insert(s.cursor.statement_id, s.bytes);
        }
        n
    }
}

/// The receipts of a moved statement are damaged, and the node starts again.
async fn after_a_restart(damaged: bool) -> bool {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    for s in [said(1, &[]), said(2, &[]), said(1, &[1])] {
        ceg.put_edition2_statement(&s).await.unwrap();
    }
    let mut peer = Peer::default();
    assert_eq!(peer.page(&ceg, 1).await, 1);
    assert!(peer.has.contains_key(&said(2, &[]).statement_id));
    if damaged {
        let id = said(1, &[]).statement_id;
        let to = ceg.for_tests();
        to.put_fact("RECEIPTS", &id, b"no").await.unwrap();
    }
    drop(ceg);
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    while peer.page(&ceg, 100).await > 0 {}
    peer.has.contains_key(&said(1, &[]).statement_id)
}

#[tokio::test(flavor = "multi_thread")]
async fn p1_control_a_peer_gets_all_after_a_restart() {
    assert!(after_a_restart(false).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn p1_a_peer_gets_all_after_a_restart_with_damaged_receipts() {
    assert!(after_a_restart(true).await, "the statement never comes");
}

/// Many readers beside a writer that puts, merges, and does both in one write.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn p2_no_statement_is_lost_beside_a_busy_writer() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let mut readers = vec![];
    for limit in [1, 2, 7, 300] {
        let (ceg, stop) = (ceg.clone(), stop.clone());
        readers.push(tokio::spawn(async move {
            let (mut peer, mut pages, mut empty) = (Peer::default(), 0u64, 0u64);
            while !stop.load(SeqCst) {
                let n = peer.page(&ceg, limit).await;
                pages += 1;
                empty += u64::from(n == 0);
            }
            while peer.page(&ceg, limit).await > 0 {}
            println!("PROBE limit {limit}: {pages} pages, {empty} empty");
            peer.has
        }));
    }
    for n in 0..250u64 {
        ceg.put_edition2_statement(&said(3 * n, &[])).await.unwrap();
        if n % 2 == 0 {
            let write = GenesisWrite {
                rows: vec![
                    said(3 * n, &[1]),
                    said(3 * n + 1, &[]),
                    said(3 * (n / 2), &[1, 2]),
                    said(3 * n + 2, &[]),
                ],
                ..GenesisWrite::default()
            };
            ceg.put_edition2_genesis(&write).await.unwrap();
        } else {
            let s = said(3 * (n / 3), &[1, 2, 3]);
            ceg.put_edition2_statement(&s).await.unwrap();
        }
    }
    stop.store(true, SeqCst);
    let mut all = Peer::default();
    while all.page(&ceg, 1000).await > 0 {}
    for r in readers {
        let has = r.await.unwrap();
        let lacks = all.has.iter().filter(|(id, b)| has.get(*id) != Some(*b));
        assert_eq!(lacks.count(), 0, "of {}", all.has.len());
    }
}

fn node() -> GraphNode {
    GraphNode {
        node_id: "a".into(),
        scope: GraphScope::Local,
        node_type: "note".into(),
        attributes: serde_json::json!({"n": 1}),
        version: 1,
        updated_by: "me".into(),
        updated_at: chrono::Utc::now(),
        created_at: chrono::Utc::now(),
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    }
}

/// All names are made anew, whole, after the name was worked out and before it is used.
async fn renamed_before(function: &'static str, step: Step) -> Arc<CegBackend> {
    let ceg = Arc::new(CegBackend::open_in_memory().await.unwrap());
    ceg.upsert_node(node(), 0, false).await.unwrap();
    let (other, rt) = (ceg.clone(), tokio::runtime::Handle::current());
    ceg.for_tests().before(function, step, 1, move || {
        let (says, done) = std::sync::mpsc::channel();
        rt.spawn(async move {
            let to = other.for_tests();
            to.count_one_more_loss();
            to.delete_fact("CONTENT_MASTER", ONLY).await.unwrap();
            let made = other.make_new_content_keys().await.unwrap();
            says.send(made.len()).unwrap();
        });
        let made = done.recv_timeout(Duration::from_secs(60)).unwrap();
        println!("PROBE made {made} keys");
    });
    ceg
}

const NAMES: &str = "the names of the graph";

#[tokio::test(flavor = "multi_thread")]
async fn p3_a_node_is_found_though_all_names_were_made_anew() {
    let ceg = renamed_before(NAMES, Step::Keys(spaces::NAMES_UNDER_WAY)).await;
    let found = ceg.get_node("a", GraphScope::Local).await;
    assert!(!ceg.for_tests().is_planted());
    let again = ceg.get_node("a", GraphScope::Local).await.unwrap();
    assert!(again.is_some(), "the scene is wrong");
    assert!(!matches!(found, Ok(None)), "said none, and it is there");
}

#[tokio::test(flavor = "multi_thread")]
async fn p3_a_deletion_finds_the_node_though_all_names_were_made_anew() {
    let ceg = renamed_before(NAMES, Step::Keys(spaces::NAMES_UNDER_WAY)).await;
    let gone = ceg.delete_node("a", GraphScope::Local, true).await;
    assert!(!ceg.for_tests().is_planted());
    let left = ceg.get_node("a", GraphScope::Local).await.unwrap();
    println!("PROBE delete said {gone:?}, left {}", left.is_some());
    assert!(gone.is_err() || left.is_none(), "said {gone:?}, and it stays");
}

#[tokio::test(flavor = "multi_thread")]
async fn p3_a_node_that_is_written_is_found_though_all_names_were_made_anew() {
    let ceg = renamed_before(NAMES, Step::Keys(spaces::NAMES_UNDER_WAY)).await;
    let mut new = node();
    new.attributes = serde_json::json!({"n": 2});
    let wrote = ceg.upsert_node(new, 1, false).await;
    let now = ceg.get_node("a", GraphScope::Local).await.unwrap().unwrap();
    println!("PROBE upsert said {wrote:?}, now {}", now.attributes);
    assert!(
        wrote.is_err() || now.attributes == serde_json::json!({"n": 2}),
        "the write is lost"
    );
}

/// How long a serving read takes beside writers, with the lock and (planted) without.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn p4_how_long_a_serving_read_takes() {
    use crate::ask::agent_record_notes::{AgentRecordNotes as _, Heard, Origin, StoreMark};
    let folder = tempfile::tempdir().unwrap();
    let ceg = Arc::new(CegBackend::open(folder.path()).await.unwrap());
    for writers in [0usize, 1, 4] {
        let stop = Arc::new(AtomicBool::new(false));
        let mut all = vec![];
        for w in 0..writers {
            let (ceg, stop) = (ceg.clone(), stop.clone());
            all.push(tokio::spawn(async move {
                let mut n = 0i64;
                while !stop.load(SeqCst) {
                    n += 1;
                    let heard = Heard {
                        origin: Origin {
                            since_ms: 1,
                            store: StoreMark::of("x", "1"),
                        },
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
            "PROBE {writers} writers ({wrote} writes): us middle {} p95 {} max {}",
            took[500], took[950], took[999]
        );
    }
}

/// A merge that the disk refuses holds nobody back for good.
#[tokio::test(flavor = "multi_thread")]
async fn p5_a_refused_merge_does_not_end_the_feed() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    ceg.put_edition2_statement(&said(1, &[])).await.unwrap();
    ceg.for_tests().disk_is_full(true);
    let merged = ceg.put_edition2_statement(&said(1, &[1])).await;
    assert!(merged.is_err());
    ceg.for_tests().disk_is_full(false);
    ceg.put_edition2_statement(&said(2, &[])).await.unwrap();
    let mut peer = Peer::default();
    while peer.page(&ceg, 100).await > 0 {}
    assert_eq!(peer.has.len(), 2);
}

/// The same with the agent's records: a forgetting by a name that was worked out before all names were made anew.
#[tokio::test(flavor = "multi_thread")]
async fn p3_control_without_a_renaming() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    ceg.upsert_node(node(), 0, false).await.unwrap();
    assert!(ceg.delete_node("a", GraphScope::Local, true).await.unwrap());
    assert!(ceg.get_node("a", GraphScope::Local).await.unwrap().is_none());
}
