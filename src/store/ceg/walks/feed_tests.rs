//! The feed of the statements is read on from the last place of a page, and a merge of receipts moves a statement in it. A writer comes
//! beside the read **at a fixed point** ([`super::for_tests::ForTests::writes_before`]), and who reads on gets everything.
use std::collections::BTreeMap;
use std::sync::Arc;

use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::sign_row_statement;

use super::watched::Step;
use super::CegBackend;
use crate::ask::rows::decode_statement;
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::genesis::GenesisWrite;
use crate::federation::edition2::receipts::with_receipts;
use crate::federation::edition2::store::StatementCursor;

async fn in_memory() -> Arc<CegBackend> {
    Arc::new(CegBackend::open_in_memory().await.unwrap())
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Row `n` of this family, with these receipts.
pub(super) fn row(family: &str, n: u64, receipts: &[u8]) -> AdmittedRow {
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[7; 32], &[8; 32]);
    let payload = Value::Map(vec![(t("asserted_at"), Value::Uint(n))]);
    let who = "urn:ietf:params:oauth:ckt:sha-256:me";
    let bytes = sign_row_statement(&key, who, who, "scores", family, &payload, vec![]);
    let receipts: Vec<_> = receipts.iter().map(|n| receipt(*n)).collect();
    let bytes = with_receipts(&bytes.unwrap(), &receipts).unwrap();
    decode_statement(&bytes).unwrap()
}

fn said(n: u64, receipts: &[u8]) -> AdmittedRow {
    row("chat:.", n, receipts)
}

fn receipt(n: u8) -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![n])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    let parts = vec![
        Value::Bytes(vec![0xa0]),
        Value::Map(vec![(Value::int(396), vdp)]),
        Value::Null,
        Value::Bytes(vec![n; 64]),
    ];
    cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

/// Somebody who reads on from the last place, as a peer does, and keeps what came last of each statement.
#[derive(Default)]
struct Follower {
    at: Option<StatementCursor>,
    has: BTreeMap<[u8; 32], Vec<u8>>,
}

impl Follower {
    async fn reads_on(&mut self, ceg: &CegBackend, limit: u32) {
        loop {
            let page = ceg.edition2_statements_since(self.at.as_ref(), limit).await;
            let page = page.unwrap();
            let Some(last) = page.last() else { return };
            self.at = Some(last.cursor);
            for s in page {
                self.has.insert(s.cursor.statement_id, s.bytes);
            }
        }
    }

    fn has(&self, row: &AdmittedRow) -> bool {
        self.has.get(&row.statement_id) == Some(&row.bytes)
    }
}

/// A statement gets a receipt and so goes to the end of the feed, and another one is put behind it, while the feed is read. The reader has
/// both in the end.
#[tokio::test(flavor = "multi_thread")]
async fn a_statement_that_moves_in_the_feed_meanwhile_is_read() {
    let (ceg, mut peer) = (in_memory().await, Follower::default());
    ceg.put_edition2_statement(&said(1, &[])).await.unwrap();
    let other = ceg.clone();
    ceg.for_tests()
        .writes_before("edition2_statements_since", Step::Feed, 1, async move {
            other.put_edition2_statement(&said(1, &[1])).await.unwrap();
            other.put_edition2_statement(&said(2, &[])).await.unwrap();
        });
    peer.reads_on(&ceg, 100).await;
    assert!(!ceg.for_tests().is_planted());
    assert!(peer.has(&said(2, &[])), "the later one");
    assert!(peer.has(&said(1, &[1])), "the one that moved");
}

/// One write brings a receipt for a held statement and a new statement behind it. The new one can be read before the receipt can. Who reads
/// just then still gets the receipt.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_ends_before_a_merge_that_is_under_way() {
    let ceg = in_memory().await;
    ceg.put_edition2_statement(&said(1, &[])).await.unwrap();
    let peer = Arc::new(tokio::sync::Mutex::new(Follower::default()));
    let (reader, read) = (ceg.clone(), peer.clone());
    ceg.for_tests()
        .writes_before("put_edition2_genesis", Step::Change, 1, async move {
            read.lock().await.reads_on(&reader, 100).await;
        });
    let write = GenesisWrite {
        rows: vec![said(1, &[1]), said(2, &[])],
        ..GenesisWrite::default()
    };
    ceg.put_edition2_genesis(&write).await.unwrap();
    assert!(!ceg.for_tests().is_planted());
    let mut peer = peer.lock().await;
    assert!(peer.has(&said(1, &[])) && !peer.has(&said(2, &[])));
    peer.reads_on(&ceg, 100).await;
    assert!(peer.has(&said(1, &[1])) && peer.has(&said(2, &[])));
}

/// Of the statements that a merge has moved the first cannot be read. In small pages the others come all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_statement_hides_no_other_in_the_feed() {
    let ceg = in_memory().await;
    for n in [1, 2] {
        ceg.put_edition2_statement(&said(n, &[])).await.unwrap();
    }
    for n in [1, 2] {
        ceg.put_edition2_statement(&said(n, &[1])).await.unwrap();
    }
    ceg.put_edition2_statement(&said(3, &[])).await.unwrap();
    let damaged = said(1, &[]).statement_id;
    ceg.for_tests().damage_statement(&damaged).await.unwrap();
    let mut peer = Follower::default();
    peer.reads_on(&ceg, 1).await;
    assert!(peer.has(&said(2, &[1])) && peer.has(&said(3, &[])));
    assert_eq!(peer.has.len(), 2);
}

/// A statement moved behind another one, a peer has read that one, and the node starts again, twice. With `damaged` the receipts of the one that
/// moved cannot be read then. What the peer has in the end, and where the statements are after each start.
async fn after_two_restarts(damaged: bool) -> (Follower, [Vec<StatementCursor>; 2]) {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    for s in [said(1, &[]), said(2, &[]), said(1, &[1])] {
        ceg.put_edition2_statement(&s).await.unwrap();
    }
    let mut peer = Follower::default();
    let page = ceg.edition2_statements_since(None, 1).await.unwrap();
    assert_eq!(page[0].cursor.statement_id, said(2, &[]).statement_id);
    peer.at = Some(page[0].cursor);
    if damaged {
        let id = said(1, &[]).statement_id;
        let to = ceg.for_tests();
        to.put_fact("RECEIPTS", &id, b"no").await.unwrap();
    }
    drop(ceg);
    let mut places = [vec![], vec![]];
    for places in &mut places {
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        let without = ceg.news().served_without_merged_receipts;
        assert_eq!(without, usize::from(damaged), "the host is told each time");
        let all = ceg.edition2_statements_since(None, 10).await.unwrap();
        places.extend(all.iter().map(|s| s.cursor));
        peer.reads_on(&ceg, 100).await;
    }
    (peer, places)
}

/// The peer has not got the statement yet, and its first place is one that the peer has read past. So it comes at the end, and stays there.
#[tokio::test(flavor = "multi_thread")]
async fn a_peer_gets_a_statement_whose_receipts_are_damaged() {
    let (peer, [first, second]) = after_two_restarts(true).await;
    assert!(peer.has(&said(1, &[])), "the statement never comes");
    assert_eq!(first.len(), 2);
    assert_eq!(first, second, "a start moves nothing that it did not find");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_peer_gets_a_statement_that_moved_before_a_restart() {
    let (peer, [first, second]) = after_two_restarts(false).await;
    assert!(peer.has(&said(1, &[1])));
    assert_eq!(first, second);
}
