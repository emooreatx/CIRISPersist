//! Reads that go over several facts, with a writer beside them **at a fixed point**: each of them is of one moment. And what a damaged
//! record does there.
//!
//! The writer comes before a step that is named ([`super::for_tests::ForTests::writes_before`]), so nothing here is chance. Where a
//! function keeps the writers out, the writer waits and comes after it.
#![cfg(all(
    feature = "cirisgraph",
    feature = "cirislens_wa_cert",
    feature = "cirislens_service_token_revocation"
))]
use std::collections::BTreeSet;
use std::sync::Arc;

use ciris_crypto::composite::CompositeSigningKey;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::{identity_ref, sign_row_statement, thumbprint};
use ciris_verify_core::namespace_match::family_id;
use sha2::{Digest as _, Sha256};

use super::blobs::facts::{encode, hash, Bound, ONLY};
use super::feed_tests::row;
use super::upkeep::a_key;
use super::watched::Step;
use super::{spaces, CegBackend, PurgeTrouble};
use crate::ask::agent_record_notes::{AgentRecordNotes, Note, Seen, StoreMark, View, Writer};
use crate::ask::tree_cache::CacheEntry;
use crate::federation::at_rest_cascade::WRAP_ALGORITHM_V2;
use crate::federation::attestation_admit::{plan_hard_case_row, HardCaseAttester, PlanInstants};
use crate::federation::blob_admit::{PlannedBlob, PlannedBlobRow};
use crate::federation::edition2::emit::key_record_payload;
use crate::federation::edition2::fold::FoldRecord;
use crate::federation::edition2::ingest::{put_statement, INGEST_TIER};
use crate::federation::edition2::names::RowId;
use crate::federation::edition2::projection::{KeyProjection, ProjectionSet};
use crate::federation::steward_purge::{ReversedTakedowns, TombstoneFloor};
use crate::federation::HardCaseEvent;
use crate::graph::records::DropEdge as _;
use crate::graph::{EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService as _};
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
        let why = told[0].first.as_deref().unwrap();
        assert!(why.contains(": KEYS (1). "), "{why}");
    }
    put_keys(&ceg, vec![names]).await;
    assert_eq!(expire(&ceg).await, 1);
    assert!(has_key(&ceg, 0).await && !has_key(&ceg, 1).await);
    assert!(ceg.news().unfinished.is_empty());
}

/// Somebody whose key's record is signed: the key's id and the record.
fn somebody() -> (String, CompositeSigningKey, Vec<u8>) {
    let key = CompositeSigningKey::from_seeds(&[7; 32], &[8; 32]);
    let id = identity_ref(&thumbprint(key.public_key()));
    let now = crate::host::clock::now().timestamp_millis() as u64;
    let says = key_record_payload(key.public_key(), &["user"], &id, now - 9_000, None, None);
    let says = says.unwrap();
    let record = sign_row_statement(&key, &id, &id, "scores", "key:record", &says, vec![]);
    (id, key, record.unwrap())
}

/// What `Engine::put_edition2_statement` does with a statement of a key.
async fn offer(ceg: &CegBackend, statement: &[u8]) {
    let done = put_statement(ceg, statement, None, INGEST_TIER).await;
    done.unwrap();
}

/// Each kind of line that can hold the expiry up has a door that ends it, and the news name the kind and the door.
#[tokio::test(flavor = "multi_thread")]
async fn what_holds_the_expiry_up_can_be_ended() {
    let t = |s: &str| Value::Text(s.to_owned());
    let (id, key, record) = somebody();
    let now = crate::host::clock::now().timestamp_millis() as u64;
    let says = Value::Map(vec![
        (t("asserted_at"), Value::Uint(now - 5_000)),
        (t("author"), t(&id)),
        (t("cohort_scope"), t("federation")),
    ]);
    let revoked = sign_row_statement(&key, &id, &id, "scores", "key:revocation", &says, vec![]);
    let revoked = revoked.unwrap();
    let row_of = |statement: &[u8]| hex::encode(RowId::of_statement(statement).unwrap().0);
    let by = HardCaseAttester {
        key_id: id.clone(),
        identity_type: "user".into(),
    };
    let at = PlanInstants {
        fold_at: crate::host::clock::now(),
        received_at: crate::host::clock::now(),
    };
    let event = HardCaseEvent {
        event_id: "Quokka".into(),
        kind: "contradiction".into(),
        target_key_id: None,
        subject_key_id: None,
        detail: serde_json::json!({}),
        emitted_at: crate::host::clock::now(),
        emitter_key_id: String::new(),
    };
    let noted = || plan_hard_case_row(&event, &by, at).unwrap();
    let ways = [
        ("KEYS", row_of(&record), "put_edition2_statement"),
        ("REVOCATIONS", row_of(&revoked), "put_edition2_statement"),
        ("ATTESTATIONS", "Quokka".into(), "record_equivocations"),
        (
            "ATTESTATIONS",
            "Quokka".into(),
            "drop_damaged_contradictions",
        ),
    ];
    // damaged, and whole but in a form that cannot be read
    let both = [false, true].into_iter();
    for (is_whole, (kind, text, door)) in both.flat_map(|w| ways.clone().map(move |way| (w, way))) {
        let case = format!("{kind}, {door}, whole: {is_whole}");
        let folder = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(folder.path()).await.unwrap();
        offer(&ceg, &record).await;
        offer(&ceg, &revoked).await;
        ceg.store_planned_hard_case(noted()).await.unwrap();
        put_keys(&ceg, vec![a_key(0, Some(700))]).await;
        let ceg = if is_whole {
            let to = ceg.for_tests();
            let mut keys = to.fact_keys(kind).await.unwrap();
            // the line itself, and not what stands beside it
            keys.retain(|k| match kind {
                "KEYS" => k[..] == hash(&id),
                "REVOCATIONS" => k.len() == 64,
                _ => true,
            });
            assert_eq!(keys.len(), 1, "{case}");
            to.put_fact(kind, &keys[0], b"{}").await.unwrap();
            ceg
        } else {
            drop(ceg);
            damage(folder.path(), &text);
            CegBackend::open(folder.path()).await.unwrap()
        };
        assert_eq!(expire(&ceg).await, 0, "{case}");
        let news = ceg.news();
        let why = news.unfinished[0].first.clone().unwrap();
        assert!(why.contains(&format!(": {kind} (1). ")), "{case}: {why}");
        let damaged = news.damaged.iter().find(|d| d.kind == kind).unwrap();
        assert!(damaged.mended_by.unwrap().contains(door), "{case}");
        match (kind, door) {
            ("KEYS", _) => offer(&ceg, &record).await,
            ("REVOCATIONS", _) => offer(&ceg, &revoked).await,
            (_, "record_equivocations") => {
                // what it does with each that it finds again
                ceg.store_planned_hard_case(noted()).await.unwrap();
                assert_eq!(ceg.drop_damaged_contradictions().await.unwrap(), 0);
            }
            _ => {
                assert_eq!(ceg.drop_damaged_contradictions().await.unwrap(), 1);
                assert_eq!(ceg.drop_damaged_contradictions().await.unwrap(), 0);
            }
        }
        assert_eq!(expire(&ceg).await, 1, "{case}");
        let news = ceg.news();
        assert!(news.unfinished.is_empty(), "{case}");
        assert!(news.damaged.is_empty(), "{case}: {:?}", news.damaged);
        assert!(ceg.lookup_public_key(&id).await.unwrap().is_some());
        let of = hex::encode(Sha256::digest(&key.public_key().as_bytes()[1952..]));
        let revocations = ceg.revocations_for_subject(&of).await.unwrap();
        assert_eq!(revocations.len(), 1, "{case}");
        let left = ceg.for_tests().fact_keys("ATTESTATIONS").await.unwrap();
        let is_gone = door == "drop_damaged_contradictions";
        assert_eq!(left.is_empty(), is_gone, "{case}");
    }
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
    ceg.upsert_node(a_node("a"), 0, false).await.unwrap();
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

/// The content master is lost and the host orders a new one: every name is made anew.
async fn another_master(ceg: &CegBackend) {
    let to = ceg.for_tests();
    for place in to.fact_keys("CONTENT_MASTER").await.unwrap() {
        to.delete_fact("CONTENT_MASTER", &place).await.unwrap();
    }
    to.count_one_more_loss();
    let made = ceg.make_new_content_keys().await.unwrap();
    assert!(made.contains(&"the content master"), "{made:?}");
}

fn a_node(id: &str) -> GraphNode {
    GraphNode {
        node_id: id.into(),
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

fn an_edge() -> GraphEdge {
    GraphEdge {
        edge_id: "e".into(),
        source_node_id: "a".into(),
        target_node_id: "b".into(),
        scope: GraphScope::Local,
        relationship: "knows".into(),
        weight: None,
        attributes: serde_json::json!({}),
        created_at: chrono::Utc::now(),
    }
}

/// Another master comes into use between the making of a name and the read by it. What is there is found.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_is_found_though_the_master_changed_just_before() {
    let ceg = in_memory().await;
    for id in ["a", "b"] {
        ceg.upsert_node(a_node(id), 0, false).await.unwrap();
    }
    ceg.upsert_edge(an_edge(), false).await.unwrap();
    let plant = |function, step| {
        let other = ceg.clone();
        ceg.for_tests().writes_before(
            function,
            step,
            1,
            async move { another_master(&other).await },
        );
    };
    plant("graph get_node", Step::Fact(spaces::GRAPH_NODES));
    let node = ceg.get_node("a", GraphScope::Local).await.unwrap();
    assert!(!ceg.for_tests().is_planted());
    assert!(node.is_some());
    plant(
        "graph get_edges_for_node",
        Step::Keys(spaces::GRAPH_EDGES_AT),
    );
    let both = EdgeDirection::Both;
    let edges = ceg
        .get_edges_for_node("a", GraphScope::Local, both, None)
        .await;
    assert!(!ceg.for_tests().is_planted());
    assert_eq!(edges.unwrap().len(), 1);
    // and no name was left behind
    assert!(ceg.delete_node("a", GraphScope::Local, true).await.unwrap());
    let edges = ceg
        .get_edges_for_node("b", GraphScope::Local, both, None)
        .await;
    assert_eq!(edges.unwrap(), []);
}

/// The same before a write: it finds what is there, and no second one is written under the old name.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_finds_the_node_though_the_master_changed_just_before() {
    let ceg = in_memory().await;
    for id in ["a", "b"] {
        ceg.upsert_node(a_node(id), 0, false).await.unwrap();
    }
    let plant = |function| {
        let other = ceg.clone();
        let changes = async move { another_master(&other).await };
        ceg.for_tests()
            .writes_before(function, Step::Lock, 1, changes);
    };
    let is_done = || assert!(!ceg.for_tests().is_planted());
    let count = |space: &'static str| {
        let ceg = ceg.clone();
        async move { ceg.for_tests().fact_keys(space).await.unwrap().len() }
    };
    // each is looked at, so that a fault in one does not hide the next
    let mut wrong = vec![];
    plant("graph upsert_node");
    let put = ceg.upsert_node(a_node("a"), 1, false).await;
    is_done();
    if put.is_err() || count("GRAPH_NODES").await != 2 {
        wrong.push("upsert_node");
    }
    plant("graph upsert_edge");
    ceg.upsert_edge(an_edge(), false).await.unwrap();
    is_done();
    let both = EdgeDirection::Both;
    let edges = ceg
        .get_edges_for_node("a", GraphScope::Local, both, None)
        .await;
    if edges.unwrap().len() != 1 {
        wrong.push("upsert_edge");
    }
    plant("graph drop_edge");
    ceg.drop_edge("e").await.unwrap();
    is_done();
    if count("GRAPH_EDGES").await != 0 {
        wrong.push("drop_edge");
    }
    plant("graph delete_node");
    let deleted = ceg.delete_node("a", GraphScope::Local, true).await;
    is_done();
    if !deleted.unwrap() || count("GRAPH_NODES").await != 1 {
        wrong.push("delete_node");
    }
    assert!(wrong.is_empty(), "{wrong:?}");
}

/// A store with one node, where all names are made anew before this step of this function.
async fn renamed_before(function: &'static str, step: Step) -> Arc<CegBackend> {
    let ceg = in_memory().await;
    ceg.upsert_node(a_node("a"), 0, false).await.unwrap();
    let other = ceg.clone();
    ceg.for_tests()
        .writes_before(function, step, 1, async move {
            another_master(&other).await;
        });
    ceg
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_does_not_say_none_though_all_names_were_made_anew() {
    let ceg = renamed_before("graph get_node", Step::Fact(spaces::GRAPH_NODES)).await;
    let found = ceg.get_node("a", GraphScope::Local).await;
    assert!(!ceg.for_tests().is_planted());
    assert!(found.unwrap().is_some(), "said none, and it is there");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deletion_finds_the_node_though_all_names_were_made_anew() {
    let ceg = renamed_before("graph delete_node", Step::Lock).await;
    let gone = ceg.delete_node("a", GraphScope::Local, true).await;
    assert!(!ceg.for_tests().is_planted());
    assert!(gone.unwrap(), "said that there is nothing");
    let left = ceg.get_node("a", GraphScope::Local).await.unwrap();
    assert!(left.is_none(), "it stays");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_is_not_lost_though_all_names_were_made_anew() {
    let ceg = renamed_before("graph upsert_node", Step::Lock).await;
    let mut new = a_node("a");
    new.attributes = serde_json::json!({"n": 2});
    ceg.upsert_node(new, 1, false).await.unwrap();
    assert!(!ceg.for_tests().is_planted());
    let now = ceg.get_node("a", GraphScope::Local).await.unwrap().unwrap();
    assert_eq!(now.attributes, serde_json::json!({"n": 2}));
}

/// Who asks for an agent's record brings the name, and it can have been made with a master that counts no more. The record is found by it all
/// the same, however often the master changed since, and what is written by it is found by the new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_is_found_by_the_name_it_had_before() {
    let (ceg, old) = (in_memory().await, note(1));
    ceg.agent_record_note("a", &old).await.unwrap();
    let view = |n| View {
        shown: vec![old.row],
        graph_version: n,
    };
    ceg.set_agent_record_view("a", &old.name_key, Some(&view(1)))
        .await
        .unwrap();
    for times in 1..4 {
        another_master(&ceg).await;
        let now = ceg.agent_record_noted(&old.row).await.unwrap().unwrap();
        assert_ne!(now.name_key, old.name_key);
        let more = Note {
            row: RowId(hash(&format!("more {times}"))),
            name: None,
            ..old.clone()
        };
        ceg.agent_record_note("a", &more).await.unwrap();
        for name in [old.name_key, now.name_key] {
            let versions = ceg.agent_record_versions("a", &name).await.unwrap();
            assert_eq!(versions.len(), 1 + times);
            assert!(versions.iter().all(|n| n.name_key == now.name_key));
            let held = ceg.agent_record_view("a", &name).await.unwrap();
            assert_eq!(held, Some(view(times as i32)));
        }
        let next = view(times as i32 + 1);
        ceg.set_agent_record_view("a", &old.name_key, Some(&next))
            .await
            .unwrap();
        let held = ceg.agent_record_view("a", &now.name_key).await.unwrap();
        assert_eq!(held, Some(next));
    }
    // a making that is taken back: the first of the two counts again
    for master in [[8; 32], [9; 32], [8; 32]] {
        let renamed = ceg.statements::<_, crate::federation::Error, _>("a test", move |s| {
            let _alone = s.lock();
            Ok(super::agent_records::rename_all(s.store, &master)?.records)
        });
        assert_eq!(renamed.await.unwrap(), 1);
        let versions = ceg.agent_record_versions("a", &old.name_key).await;
        assert_eq!(versions.unwrap().len(), 4);
    }
    // while the read is under way
    let (other, read) = (ceg.clone(), "agent_record_view");
    ceg.for_tests()
        .writes_before(read, Step::Fact(spaces::AGENT_VIEWS), 1, async move {
            another_master(&other).await;
        });
    let held = ceg.agent_record_view("a", &old.name_key).await.unwrap();
    assert!(!ceg.for_tests().is_planted());
    assert_eq!(held, Some(view(4)));
}

// ---- lists that go on over a damaged record

/// Each of the three serves the rest and says that something is left out. A list of a file tree whose line is damaged still counts with its
/// size, is never taken to make room, is served, and has its line again when it is put again.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_over_a_damaged_record_says_what_it_left_out() {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let blobs = [a_blob(1), a_blob(2)];
    for (n, blob) in blobs.iter().enumerate() {
        let sha = blob.row.sha256;
        ceg.store_planned_blob(blob.clone()).await.unwrap();
        let row = ["Quokka", "a row"][n];
        ceg.tree_cache_note(&sha, row, false, 5, 1).await.unwrap();
        ceg.put_disclosure_seal(&[n as u8; 32], &sha, row, "a wrap", "self")
            .await
            .unwrap();
        ceg.put_at_rest_grant(&[9; 32], row, WRAP_ALGORITHM_V2, "a wrap", "self")
            .await
            .unwrap();
    }
    drop(ceg);
    damage(folder.path(), "Quokka");
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let said = |read: &str| ceg.for_tests().may_have_lacked(read);
    let seals = ceg.list_disclosure_seals().await.unwrap();
    assert_eq!(seals.len(), 1);
    assert_eq!(said("list_disclosure_seals"), 1);
    let to = ceg.list_at_rest_grant_recipients(&[9; 32]).await.unwrap();
    assert_eq!(to, ["a row"]);
    assert_eq!(said("list_at_rest_grant_recipients"), 1);
    let sha = blobs[0].row.sha256;
    let of = |all: Vec<CacheEntry>| all.into_iter().find(|e| e.sha256 == sha).unwrap();
    ceg.tree_cache_touch(&sha, 7).await.unwrap();
    let all = ceg.tree_cache_entries().await.unwrap();
    assert_eq!((all.len(), said("tree_cache_entries")), (2, 1));
    let held = of(all);
    assert!(held.own && held.size_bytes == blobs[0].row.size_bytes as u64);
    ceg.tree_cache_note(&sha, "a row", false, 5, 8)
        .await
        .unwrap();
    let held = of(ceg.tree_cache_entries().await.unwrap());
    assert_eq!((held.own, held.last_served_min), (false, 8));
    assert_eq!(said("tree_cache_entries"), 1);
}

// ---- what each of them has to be

/// **Every read that is no [`CegBackend::listing`] and does not take the lock**, by the reason why none of it has to be of one moment. A new one is a
/// listing, or comes here with its reason, or a test fails.
#[rustfmt::skip]
const OF_MORE_THAN_ONE_MOMENT: &[(&str, &[&str])] = &[
    (ONE_RECORD, &[
        "agent_record_feed", "agent_record_noted", "agent_record_origin", "agent_record_view", "blob_cohort_scope", "blob_first_seen_ms",
        "blob_head", "check_revocation", "dial_hints_for", "disclosure_seal_of", "fold_held", "fold_state", "get_active_halt",
        "get_at_rest_grant", "get_at_rest_grant_row", "get_halt_latch", "get_node", "get_task", "get_thought", "get_ticket", "get_wa_cert",
        "holds_blob", "is_withheld_for_a_word", "key_line_is_damaged", "latest_stream_sth", "lookup_public_key", "purge_row_stub",
        "stream_producer",
    ]),
    ("a row and then its bytes: where the bytes have gone since, the row is looked at once more", &[
        "chunk_manifest", "get_blob", "get_blob_range", "stream_chunk_at",
    ]),
    ("it reads statements, which a listing does not watch. They are added or erased and never move, and what is kept of it goes by the generation", &[
        "damaged_statements", "edition2_changed_since", "edition2_first_held_each", "edition2_first_held_us", "edition2_generation",
        "edition2_objects", "edition2_row_heads", "edition2_rows_addressed_to", "edition2_rows_at_address", "edition2_rows_authored_in_family",
        "edition2_rows_behind", "edition2_rows_naming", "edition2_rows_of_family", "edition2_rows_of_key", "edition2_rows_open_of_key",
        "edition2_rows_where", "edition2_statement", "edition2_statement_ids_since", "edition2_statements_about",
        "edition2_subs_of_family", "edition2_voices", "first_row_stating", "unreadable_bundles",
    ]),
    ("its statements do move, and it looks for those itself (feed_tests.rs)", &["edition2_statements_since"]),
    ("a record of this list keeps its key and is only added: none is missed that was there when the walk began", &[
        "blob_received_under", "dag_manifests_of_chunk", "dag_streams_naming", "list_purge_executions_since", "purge_tombstone_notices",
        "purge_tombstoned", "revocations_for_subject", "root_edges_carried", "stream_manifests", "stream_positions_of_chunk",
        "streams_of_manifest", "voice_proofs",
    ]),
    ("a record of this list keeps its key, and each is told for itself", &[
        "accord_skips", "agent_record_readers", "blackhole_list", "disclosure_seal_rows_at", "fold_held_page", "list_announced_peers",
        "list_at_rest_grant_recipients", "list_dial_hints", "list_disclosure_seals", "list_hard_case_events", "list_keys_by_identity_type",
        "list_open_edition2_roster_proposals", "list_settled_edition2_roster_proposals", "removal_acks_among", "tree_cache_entries",
    ]),
    ("the act that rests on it looks again under the lock, or at the next call", &[
        "bytes_left", "cuts_to_do", "halts_not_applied", "purges_to_look_at", "words_to_ask",
    ]),
    ("the list of them is a listing. Each note is read behind it, as it is then", &["agent_records_noted"]),
    ("the content masters: they are added and never taken away while the node runs", &[
        "content_master_kind_if_there", "evidence_of_missing_keys", "note_not_opened", "older_masters",
    ]),
    ("it writes, or takes the lock in what it calls", &[
        "archive_expired", "give_back_room", "note_voice_proofs", "remove_files_set_aside", "root_lost", "seed_content_master",
        "store_planned_blob", "store_planned_dag",
    ]),
    ("what the open found", &["damaged_rows_are_read_again", "deleting", "everything_lost"]),
];

/// These walk nothing themselves, which the test looks at too.
const ONE_RECORD: &str = "one record by its key, or a second one that only says more of the first";

/// A new read that walks a list with a writer beside it must not go by unseen.
#[test]
fn no_new_read_walks_a_list_without_a_reason() {
    let (mut without, mut walks) = (BTreeSet::new(), BTreeSet::new());
    for (name, body) in super::lost::tests::functions() {
        let on_the_store = [".store(", ".statements("].iter().any(|d| body.contains(d));
        let says = ["not_yet(", "not_kept(", ".lock()"]
            .iter()
            .any(|d| body.contains(d));
        if !on_the_store || says {
            continue;
        }
        if [" under(", "(under(", ".facts(", ".each_in(", ".each("]
            .iter()
            .any(|w| body.contains(w))
        {
            walks.insert(name.clone());
        }
        without.insert(name);
    }
    let listed = OF_MORE_THAN_ONE_MOMENT.iter().flat_map(|(_, names)| *names);
    let listed: BTreeSet<String> = listed.map(|n| (*n).to_owned()).collect();
    let (new, gone): (Vec<_>, Vec<_>) = (
        without.difference(&listed).collect(),
        listed.difference(&without).collect(),
    );
    assert!(
        new.is_empty() && gone.is_empty(),
        "make it a listing or give a reason: {new:?}; no such read: {gone:?}"
    );
    let one = OF_MORE_THAN_ONE_MOMENT
        .iter()
        .find(|(why, _)| *why == ONE_RECORD)
        .unwrap();
    let walk: Vec<_> = one.1.iter().filter(|n| walks.contains(**n)).collect();
    assert!(walk.is_empty(), "not one record: {walk:?}");
}

/// Reads that walk a list, or rest on several facts of which one can move. Each is a [`CegBackend::listing`] as a whole, so that a
/// writer beside it is seen. Not each has a writer planted beside it above.
#[test]
fn each_read_over_several_records_is_of_one_moment() {
    const READS: [&str; 17] = [
        "agent_record_versions",
        "agent_record_writers",
        "agent_records_forgotten_beside",
        "agent_records_noted",
        "agent_records_to_grant",
        "blob_provenance",
        "fold_slot_held",
        "fold_slot_rows",
        "get_by_kid",
        "get_by_oauth",
        "get_descendants",
        "get_edges_for_node",
        "list_by_role",
        "list_revocations",
        "list_tasks",
        "list_thoughts",
        "list_tickets",
    ];
    let functions = super::lost::tests::functions();
    for read in READS {
        let mut of = functions.iter().filter(|(name, body)| {
            name == read && !body.contains("not_yet(") && !body.contains("not_kept(")
        });
        let (Some((_, body)), None) = (of.next(), of.next()) else {
            panic!("{read}: not one function of this name")
        };
        // the notes behind their list have a reason above
        let beside = read != "agent_records_noted"
            && ["self.store(", ".statements("]
                .iter()
                .any(|d| body.contains(d));
        assert!(
            body.contains(".listing(") && !beside,
            "{read} is no listing"
        );
    }
    // whoever makes a name of the graph asks whether it still counts
    let by_name: Vec<_> = functions
        .iter()
        .filter(|(_, b)| b.contains(".keyed()"))
        .collect();
    assert!(by_name.len() > 5);
    for (name, body) in by_name {
        assert!(body.contains("still_count("), "{name}");
    }
}

// ---- bytes

fn a_blob(n: u8) -> PlannedBlob {
    let bytes = format!("some bytes {n}").into_bytes();
    PlannedBlob {
        row: PlannedBlobRow {
            sha256: Sha256::digest(&bytes).into(),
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
    }
}

/// The bytes of a community are deleted between the two facts that say whose they are. They are not told as bytes of no community.
#[tokio::test(flavor = "multi_thread")]
async fn whose_bytes_are_is_of_one_moment() {
    let ceg = in_memory().await;
    let blob = a_blob(1);
    let sha = blob.row.sha256;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn how_long_reads_wait() {
    use crate::ask::agent_record_notes::{Heard, Origin};
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    use std::time::Instant;
    let folder = tempfile::tempdir().unwrap();
    let ceg = Arc::new(CegBackend::open(folder.path()).await.unwrap());
    for (kind, writers) in [("none", 0usize), ("another kind", 1), ("another kind", 4), ("the same kind", 1), ("the same kind", 4)] {
        let stop = Arc::new(AtomicBool::new(false));
        let mut all = vec![];
        for w in 0..writers {
            let (ceg, stop) = (ceg.clone(), stop.clone());
            all.push(tokio::spawn(async move {
                let mut n = 0i64;
                while !stop.load(SeqCst) {
                    n += 1;
                    if kind == "the same kind" {
                        let mut f = fold(w as u8, n % 2 == 0);
                        f.slot = format!("slot {w}");
                        ceg.put_fold_record(&f).await.unwrap();
                        continue;
                    }
                    let heard = Heard { origin: Origin { since_ms: 1, store: StoreMark::of("x", "1") }, at_us: n };
                    ceg.set_agent_record_origin(&format!("a{w}"), &heard).await.unwrap();
                }
                n
            }));
        }
        let mut took = [vec![], vec![], vec![]];
        for round in 0..3000usize {
            let way = round % 3;
            super::WAY.store(way as u8, SeqCst);
            let t = Instant::now();
            ceg.fold_slot_held("blob:x").await.unwrap();
            took[way].push(t.elapsed().as_micros());
        }
        stop.store(true, SeqCst);
        for w in all { w.await.unwrap(); }
        for (way, name) in ["before", "now", "without"].iter().enumerate() {
            took[way].sort_unstable();
            let t = &took[way];
            println!("COST fold_slot_held, {writers} writers of {kind}, {name}: middle {} p95 {} max {} us", t[500], t[950], t[999]);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_list_of_all_notes_costs() {
    use std::time::Instant;
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    let mut there = 0u64;
    for many in [1_000u64, 5_000, 20_000] {
        while there < many { ceg.agent_record_note("a", &note(there)).await.unwrap(); there += 1; }
        let mut whole = vec![]; let mut keys = vec![];
        for _ in 0..7 {
            let t = Instant::now();
            assert_eq!(ceg.agent_records_noted("a").await.unwrap().len() as u64, many);
            whole.push(t.elapsed().as_micros());
            let t = Instant::now();
            let n: Result<usize, crate::store::Error> = ceg.listing("a test", |store| {
                Ok(super::blobs::facts::under(store, spaces::AGENT_NOTES_NAMED, &hash("a"))?.len())
            }).await;
            assert_eq!(n.unwrap() as u64, many);
            keys.push(t.elapsed().as_micros());
        }
        whole.sort_unstable(); keys.sort_unstable();
        println!("COST {many} notes: all of it {} us (most {}), the list alone {} us (most {})", whole[3], whole[6], keys[3], keys[6]);
    }
}
