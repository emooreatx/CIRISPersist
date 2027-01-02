//! Reads that go over several facts, with a writer beside them **at a fixed point**: each of them is of one moment. And what a damaged
//! record does there.
//!
//! The writer comes before a step that is named ([`super::for_tests::ForTests::writes_before`]), so nothing here is chance. Where a
//! function keeps the writers out, the writer waits and comes after it.
use std::collections::BTreeMap;
use std::sync::Arc;

use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::sign_row_statement;
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest as _, Sha256};

use super::blobs::facts::{encode, hash, Bound, ONLY};
use super::upkeep::a_key;
use super::watched::Step;
use super::{spaces, CegBackend, PurgeTrouble};
use crate::ask::agent_record_notes::{AgentRecordNotes, Note, Seen, StoreMark, Writer};
use crate::ask::rows::decode_statement;
use crate::federation::blob_admit::{PlannedBlob, PlannedBlobRow};
use crate::federation::edition2::door::AdmittedRow;
use crate::federation::edition2::fold::FoldRecord;
use crate::federation::edition2::genesis::GenesisWrite;
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::projection::{KeyProjection, ProjectionSet};
use crate::federation::edition2::receipts::with_receipts;
use crate::federation::edition2::store::StatementCursor;
use crate::federation::steward_purge::{ReversedTakedowns, TombstoneFloor};
use crate::graph::{GraphNode, GraphScope, GraphService as _};
use crate::maintenance::ArchiveWindow;
use crate::wa_cert::{WaCert, WaCertService as _};

async fn in_memory() -> Arc<CegBackend> {
    Arc::new(CegBackend::open_in_memory().await.unwrap())
}

/// How often this function took the lock since the store is watched, for each of its calls.
fn locks(ceg: &CegBackend, function: &str) -> Vec<usize> {
    let calls = ceg.for_tests().calls();
    let of = calls.iter().filter(|(name, _)| *name == function);
    of.map(|(_, did)| did.locks).collect()
}

// ---- keys that ended

async fn put_keys(ceg: &CegBackend, keys: Vec<KeyProjection>) {
    let set = ProjectionSet {
        keys,
        ..Default::default()
    };
    ceg.upsert_edition2_key_projection(&set).await.unwrap();
}

fn signed_by(mut key: KeyProjection, by: u8) -> KeyProjection {
    key.scrub_key_id = format!("key-{by}");
    key
}

async fn expire(ceg: &CegBackend) -> usize {
    let done = ceg.archive_expired(ArchiveWindow::SubstrateDefault).await;
    done.unwrap().total_removed
}

async fn has_key(ceg: &CegBackend, n: u8) -> bool {
    let key = ceg.lookup_public_key(&format!("key-{n}")).await;
    key.unwrap().is_some()
}

/// While the lines are looked at, one comes that names a key which ended. That key stays, and the other goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_that_is_named_meanwhile_does_not_expire() {
    let ceg = in_memory().await;
    put_keys(&ceg, vec![a_key(0, Some(700)), a_key(1, Some(700))]).await;
    let other = ceg.clone();
    let step = Step::Keys(spaces::REVOCATIONS);
    ceg.for_tests()
        .writes_before("archive_expired", step, 1, async move {
            put_keys(&other, vec![signed_by(a_key(2, None), 0)]).await;
        });
    assert_eq!(expire(&ceg).await, 1);
    assert!(!ceg.for_tests().is_planted());
    assert!(has_key(&ceg, 0).await && has_key(&ceg, 2).await);
    assert!(!has_key(&ceg, 1).await);
}

/// The same just before the first line goes: the writer has to wait until all are gone.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_writes_while_keys_expire() {
    let ceg = in_memory().await;
    put_keys(&ceg, vec![a_key(0, Some(700))]).await;
    let (other, (says, done)) = (ceg.clone(), std::sync::mpsc::channel());
    ceg.for_tests()
        .writes_before("archive_expired", Step::Change, 1, async move {
            put_keys(&other, vec![a_key(2, None)]).await;
            // the line of the one that ended is gone when this one comes in
            says.send(has_key(&other, 0).await).unwrap();
        });
    ceg.for_tests().watch();
    assert_eq!(expire(&ceg).await, 1);
    let was_there = tokio::task::spawn_blocking(move || done.recv().unwrap());
    assert!(
        !was_there.await.unwrap(),
        "it wrote before the key was gone"
    );
    // and where none ended nobody waits
    assert_eq!(expire(&ceg).await, 0);
    assert_eq!(locks(&ceg, "archive_expired"), [1, 0]);
}

/// Change one byte of each place in the facts' files that has this text. The store is closed.
fn damage(folder: &std::path::Path, text: &str) {
    let mut places = 0;
    for entry in std::fs::read_dir(folder).unwrap() {
        let entry = entry.unwrap();
        if !entry.file_name().to_string_lossy().starts_with("own-") {
            continue;
        }
        let mut bytes = std::fs::read(entry.path()).unwrap();
        for i in 0..bytes.len().saturating_sub(text.len()) {
            if bytes[i..].starts_with(text.as_bytes()) {
                bytes[i] ^= 1;
                places += 1;
            }
        }
        std::fs::write(entry.path(), bytes).unwrap();
    }
    assert!(places > 0, "{text} is in no fact");
}

/// A line that cannot be read may name a key that ended. None goes until it can be read again, and the host is told.
#[tokio::test(flavor = "multi_thread")]
async fn while_a_line_is_damaged_no_key_expires() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let mut names = signed_by(a_key(2, None), 0);
    names.identity_type = "Quokka".into();
    let ended = vec![a_key(0, Some(700)), a_key(1, Some(700))];
    put_keys(&ceg, ended).await;
    put_keys(&ceg, vec![names.clone()]).await;
    drop(ceg);
    damage(folder.path(), "Quokka");
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    assert!(ceg.absence().sure(), "each key is known");
    for _ in 0..2 {
        assert_eq!(expire(&ceg).await, 0);
        assert!(has_key(&ceg, 0).await && has_key(&ceg, 1).await);
        let told = ceg.news().unfinished;
        assert_eq!((told.len(), told[0].left), (1, 1));
        assert_eq!(told[0].work, "the expiry of keys that ended");
    }
    put_keys(&ceg, vec![names]).await;
    assert_eq!(expire(&ceg).await, 1);
    assert!(has_key(&ceg, 0).await && !has_key(&ceg, 1).await);
    assert!(ceg.news().unfinished.is_empty());
}

// ---- a slot of the fold

fn fold(row: u8, held: bool) -> FoldRecord {
    FoldRecord {
        row_id: RowId([row; 32]),
        family: "a family".into(),
        tier: "a tier".into(),
        replicated: false,
        plane: "a plane".into(),
        slot: "a slot".into(),
        held: held.then(|| ("a reason".into(), String::new())),
        reads: [format!("row:{row}")].into(),
    }
}

/// One row comes to be held behind the walk, and after it the one that was held is concluded. At each moment one of them was, and the
/// answer says so: on a "no" bytes are served.
#[tokio::test(flavor = "multi_thread")]
async fn a_slot_that_was_held_all_the_while_is_told_as_held() {
    let ceg = in_memory().await;
    ceg.put_fold_record(&fold(1, false)).await.unwrap();
    ceg.put_fold_record(&fold(2, true)).await.unwrap();
    let other = ceg.clone();
    let step = Step::Fact(spaces::FOLD);
    ceg.for_tests()
        .writes_before("fold_slot_held", step, 2, async move {
            other.put_fold_record(&fold(1, true)).await.unwrap();
            other.put_fold_record(&fold(2, false)).await.unwrap();
        });
    assert!(ceg.fold_slot_held("a slot").await.unwrap());
    assert!(!ceg.for_tests().is_planted());
    // and with nobody beside it, it takes no lock
    ceg.for_tests().watch();
    assert!(ceg.fold_slot_held("a slot").await.unwrap());
    assert_eq!(
        ceg.fold_slot_rows("a slot").await.unwrap(),
        [RowId([2; 32])]
    );
    assert_eq!(locks(&ceg, "fold_slot_held"), [0]);
    assert_eq!(locks(&ceg, "fold_slot_rows"), [0]);
}

// ---- an agent's records, and the graph

fn note(n: u64) -> Note {
    Note {
        row: RowId(hash(&format!("row {n}"))),
        name_key: hash(&format!("name {n}")),
        name: Some(format!("graph/node/LOCAL/user/{n}")),
        by: Writer {
            key: "a key".into(),
            store: StoreMark::of("x", "1"),
        },
        seen: Seen::default(),
        origin: None,
    }
}

/// The key under which a note is found moves when its record's key is given. One that moves behind the walk is in the list all the same,
/// and a new key of the agent gets it.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_that_is_given_meanwhile_is_in_the_list() {
    const ALL: u64 = 300;
    let (ceg, set) = (in_memory().await, |n: u8| [n; 32]);
    for n in 0..ALL {
        ceg.agent_record_note("a", &note(n)).await.unwrap();
        let row = note(n).row;
        ceg.agent_record_granted(&row, &set(5)).await.unwrap();
    }
    // the last of them goes before the first
    let last = (0..ALL).map(|n| note(n).row).max().unwrap();
    let other = ceg.clone();
    let step = Step::Keys(spaces::AGENT_NOTES_GIVEN);
    ceg.for_tests()
        .writes_before("agent_records_to_grant", step, 2, async move {
            other.agent_record_granted(&last, &[3; 32]).await.unwrap();
        });
    let by = note(0).by;
    let found = ceg.agent_records_to_grant("a", &by, &set(9), 1_000).await;
    assert!(!ceg.for_tests().is_planted());
    let found = found.unwrap();
    assert!(found.iter().any(|n| n.row == last));
    assert_eq!(found.len() as u64, ALL);
}

/// New names are made while a read by an old one is under way. "There is none" would be wrong: forgetting would find nothing to forget.
#[tokio::test(flavor = "multi_thread")]
async fn a_read_by_a_name_that_is_made_anew_meanwhile_says_so() {
    let (ceg, of) = (in_memory().await, note(1));
    ceg.agent_record_note("a", &of).await.unwrap();
    let node = GraphNode {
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
    };
    ceg.upsert_node(node, 0, false).await.unwrap();
    // as the first steps of that making leave it
    let begins = |ceg: &Arc<CegBackend>, space: &'static str| {
        let ceg = ceg.clone();
        async move {
            let to = ceg.for_tests();
            to.put_fact("NAMES_UNDER_WAY", ONLY, &[]).await.unwrap();
            for key in to.fact_keys(space).await.unwrap() {
                to.delete_fact(space, &key).await.unwrap();
            }
        }
    };
    let is_told = |why: String| assert!(why.contains("half made"), "{why}");
    let (read, step) = ("agent_record_versions", spaces::AGENT_NOTES_NAMED);
    let writes = begins(&ceg, "AGENT_NOTES_NAMED");
    ceg.for_tests()
        .writes_before(read, Step::Keys(step), 1, writes);
    let versions = ceg.agent_record_versions("a", &of.name_key).await;
    is_told(versions.unwrap_err().to_string());

    let to = ceg.for_tests();
    to.delete_fact("NAMES_UNDER_WAY", ONLY).await.unwrap();
    let (read, step) = ("graph get_node", spaces::GRAPH_NODES);
    let writes = begins(&ceg, "GRAPH_NODES");
    ceg.for_tests()
        .writes_before(read, Step::Fact(step), 1, writes);
    let node = ceg.get_node("a", GraphScope::Local).await;
    is_told(node.unwrap_err().to_string());
    assert!(!ceg.for_tests().is_planted());
}

// ---- bytes

/// The bytes of a community are deleted between the two facts that say whose they are. They are not told as bytes of no community.
#[tokio::test(flavor = "multi_thread")]
async fn whose_bytes_are_is_of_one_moment() {
    let ceg = in_memory().await;
    let bytes = b"some bytes".to_vec();
    let sha: [u8; 32] = Sha256::digest(&bytes).into();
    let blob = PlannedBlob {
        row: PlannedBlobRow {
            sha256: sha,
            storage_kind: "inline".into(),
            external_ref: None,
            size_bytes: bytes.len() as i64,
            bytes_inline: Some(bytes),
            media_type: None,
            cohort_scope: "federation".into(),
            tier: "plaintext".into(),
            author_key_id: None,
            group_key_id: None,
        },
        associate: true,
        binding: None,
        tombstones: TombstoneFloor::new(true, ReversedTakedowns::default()),
        door: "put_blob",
    };
    ceg.store_planned_blob(blob).await.unwrap();
    let bound = encode(&Bound {
        community: "a community".into(),
        minter: "a key".into(),
        epoch: 1,
        made: "2026-01-02T03:04:05Z".into(),
    });
    let (to, bound) = (ceg.for_tests(), bound.unwrap());
    to.put_fact("BLOB_EPOCH", &sha, &bound).await.unwrap();
    let whose = ceg.blob_provenance(&sha).await.unwrap().unwrap();
    assert_eq!(whose.community_key_id.as_deref(), Some("a community"));
    let other = ceg.clone();
    let step = Step::Fact(spaces::BLOB_EPOCH);
    ceg.for_tests()
        .writes_before("blob_provenance", step, 1, async move {
            assert!(other.delete_blob(&sha).await.unwrap());
        });
    let whose = ceg.blob_provenance(&sha).await.unwrap();
    assert!(!ceg.for_tests().is_planted());
    assert!(whose.is_none(), "{whose:?}");
}

// ---- sign-in

fn cert(id: &str, kid: &str) -> WaCert {
    let cert = serde_json::json!({
        "wa_id": id, "name": id, "role": "authority", "pubkey": "a key", "jwt_kid": kid, "scopes": [],
        "created": "2026-01-02T03:04:05Z",
    });
    serde_json::from_value(cert).unwrap()
}

/// A kid goes from one certificate to another while it is looked for. It was always somebody's, and is found. With nobody beside it, a
/// sign-in waits for no writer.
#[tokio::test(flavor = "multi_thread")]
async fn a_kid_that_goes_to_another_certificate_meanwhile_is_found() {
    use crate::service_token_revocation::ServiceTokenRevocationService;
    let ceg = in_memory().await;
    ceg.upsert_wa_cert(cert("one", "kid")).await.unwrap();
    let other = ceg.clone();
    let step = Step::Fact(spaces::WA_CERT);
    ceg.for_tests()
        .writes_before("get_by_kid", step, 1, async move {
            other.upsert_wa_cert(cert("one", "old")).await.unwrap();
            other.upsert_wa_cert(cert("two", "kid")).await.unwrap();
        });
    let found = ceg.get_by_kid("kid").await.unwrap();
    assert!(!ceg.for_tests().is_planted());
    assert_eq!(found.map(|c| c.wa_id).as_deref(), Some("two"));
    ceg.for_tests().watch();
    assert!(ceg.get_by_kid("kid").await.unwrap().is_some());
    assert!(ceg.get_by_oauth("a", "b").await.unwrap().is_none());
    assert!(ServiceTokenRevocationService::list_revocations(&*ceg)
        .await
        .unwrap()
        .is_empty());
    for read in ["get_by_kid", "get_by_oauth", "list_revocations"] {
        assert_eq!(locks(&ceg, read), [0], "{read}");
    }
}

// ---- the feed

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Row `n` of this family, with these receipts.
fn row(family: &str, n: u64, receipts: &[u8]) -> AdmittedRow {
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

// ---- purges

/// A notice and its header come in while the headers are looked at. It is not told as one without a header.
#[tokio::test(flavor = "multi_thread")]
async fn a_purge_that_comes_meanwhile_has_its_header() {
    use crate::federation::edition2::typed::TAKEDOWN_PREFIX;
    let ceg = in_memory().await;
    // one that is there, so that the look at the headers has a second step
    let to = ceg.for_tests();
    to.put_fact("PURGE_NOTICES", &[1; 32], b"-").await.unwrap();
    let (other, notice) = (ceg.clone(), row(&family_id(TAKEDOWN_PREFIX), 1, &[]));
    let step = Step::Fact(spaces::PURGE_NOTICES);
    ceg.for_tests()
        .writes_before("purges_to_look_at", step, 1, async move {
            other.put_edition2_statement(&notice).await.unwrap();
            let id = notice.row_id.0;
            let to = other.for_tests();
            to.put_fact("PURGE_NOTICES", &id, b"-").await.unwrap();
        });
    let told = ceg.purges_to_look_at().await.unwrap();
    assert!(!ceg.for_tests().is_planted());
    let without = told.iter().filter(|p| p.trouble == PurgeTrouble::NoHeader);
    assert_eq!(without.count(), 0, "{told:?}");
}

// ---- for a measurement only
#[tokio::test(flavor = "multi_thread")]
async fn what_the_reads_cost() {
    use crate::service_token_revocation::ServiceTokenRevocationService;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
    use std::time::{Duration, Instant};
    let folder = tempfile::tempdir().unwrap();
    let ceg = Arc::new(CegBackend::open(folder.path()).await.unwrap());
    for n in 0..50u8 {
        ceg.put_fold_record(&fold(n, false)).await.unwrap();
        ceg.upsert_wa_cert(cert(&format!("c{n}"), &format!("k{n}"))).await.unwrap();
    }
    for n in 0..500 {
        ceg.put_edition2_statement(&said(n, &[])).await.unwrap();
    }
    for n in 0..100 {
        ceg.put_edition2_statement(&said(n, &[1])).await.unwrap();
    }
    for busy in [false, true] {
        let (stop, wrote) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
        let writer = busy.then(|| {
            let (ceg, stop, wrote) = (ceg.clone(), stop.clone(), wrote.clone());
            tokio::spawn(async move {
                while !stop.load(SeqCst) {
                    let n = wrote.fetch_add(1, SeqCst);
                    let key = n.to_be_bytes();
                    ceg.for_tests().put_fact("DIAL_HINTS", &key, b"x").await.unwrap();
                    // as a node that takes in a few hundred rows a second at the most
                    tokio::time::sleep(Duration::from_millis(3)).await;
                }
            })
        });
        for read in ["get_by_kid", "list_revocations", "fold_slot_held", "feed 100", "feed end"] {
            let mut times = vec![];
            let end = ceg.edition2_statements_since(None, 1_000).await.unwrap().last().unwrap().cursor;
            for _ in 0..400 {
                let begun = Instant::now();
                match read {
                    "get_by_kid" => assert!(ceg.get_by_kid("k7").await.unwrap().is_some()),
                    "list_revocations" => assert!(ServiceTokenRevocationService::list_revocations(&*ceg).await.unwrap().is_empty()),
                    "fold_slot_held" => assert!(!ceg.fold_slot_held("a slot").await.unwrap()),
                    "feed 100" => assert_eq!(ceg.edition2_statements_since(None, 100).await.unwrap().len(), 100),
                    _ => assert!(ceg.edition2_statements_since(Some(&end), 100).await.unwrap().is_empty()),
                }
                times.push(begun.elapsed());
            }
            times.sort();
            println!("COST busy={busy} {read}: median {:?}, 95% {:?}, max {:?}", times[200], times[380], times[399]);
        }
        stop.store(true, SeqCst);
        if let Some(w) = writer { w.await.unwrap(); println!("COST writes {}", wrote.load(SeqCst)); }
    }
}
