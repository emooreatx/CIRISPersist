//! Two things that end well through the engine's doors, CIRISPersist#1389: a damaged record that something waits for, and a content master
//! that is replaced while an agent writes.
#![cfg(all(feature = "ceg-under-test", feature = "cirisgraph"))]

#[path = "common/agent_places.rs"]
#[allow(unused_imports)]
mod agent_places;
#[path = "common/agent_scene.rs"]
#[allow(unused_imports)]
mod agent_scene;
#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;
#[path = "common/scene_clock.rs"]
mod scene_clock;

use agent_places::*;
use ciris_persist::engine::BackendDispatch;
use ciris_persist::federation::{BlobStorage, HardCaseEvent};
use ciris_persist::maintenance::{ArchiveWindow, MaintenanceService};
use ciris_persist::store::ceg::watched::Step as At;
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::Engine;
use erase_scene::{person, typed_person};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const M: &str = "ceg::memory:";

fn ceg(e: &Engine) -> &Arc<CegBackend> {
    match e.backend() {
        BackendDispatch::Ceg(b) => b,
        _ => panic!("the new store"),
    }
}

/// Change one byte of the fact of this space with this key, in the closed store's files.
fn damage(folder: &std::path::Path, value: &[u8]) {
    let mut places = 0;
    for file in std::fs::read_dir(folder).unwrap() {
        let file = file.unwrap();
        if !file.file_name().to_string_lossy().starts_with("own-") {
            continue;
        }
        let mut bytes = std::fs::read(file.path()).unwrap();
        if let Some(at) = bytes.windows(value.len()).position(|w| w == value) {
            bytes[at + value.len() / 2] ^= 1;
            places += 1;
            std::fs::write(file.path(), bytes).unwrap();
        }
    }
    assert_eq!(places, 1);
}

async fn line(e: &Engine, space: &str, key: &[u8]) -> Vec<u8> {
    let line = ceg(e).for_tests().fact(space, key).await;
    line.unwrap().expect("a line")
}

/// A node whose own key has a damaged line starts, and registers as at each start: the line is whole again. The damaged line of another key
/// stays as it is, for the other's record is not this node's to put again here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_writes_its_own_damaged_key_line_anew() {
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path().join("store");
    let address = format!("ceg://{}", store.display());
    let at = |key: &str| Sha256::digest(key).to_vec();
    let other = typed_person(0xA2, M, "user").await;
    let p = person(0xA1, &address).await;
    let mine = p
        .engine
        .register_self_federation_key("node", None, None)
        .await;
    let mine = mine.unwrap();
    let put = p.engine.put_edition2_statement(&other.record, None).await;
    put.unwrap();
    let lines = [
        line(&p.engine, "KEYS", &at(&mine)).await,
        line(&p.engine, "KEYS", &at(&other.pen.iss)).await,
    ];
    drop(p);
    for line in &lines {
        damage(&store, line);
    }
    let p = person(0xA1, &address).await;
    let directory = p.engine.federation_directory();
    assert!(directory.lookup_public_key(&mine).await.is_err());
    for _ in 0..2 {
        let again = p
            .engine
            .register_self_federation_key("node", None, None)
            .await;
        assert_eq!(again.unwrap(), mine);
        let key = directory.lookup_public_key(&mine).await.unwrap();
        assert_eq!(key.unwrap().key_id, mine);
    }
    let records = directory
        .edition2_statements_about("key:record", &mine)
        .await;
    assert_eq!(records.unwrap().len(), 1, "no second record was made");
    let theirs = directory.lookup_public_key(&other.pen.iss).await;
    assert!(theirs.is_err(), "another key's line is not written anew");
    // its record offered again does that
    let put = p.engine.put_edition2_statement(&other.record, None).await;
    put.unwrap();
    let theirs = directory.lookup_public_key(&other.pen.iss).await.unwrap();
    assert!(theirs.is_some());
}

/// A damaged note of a contradiction holds the expiry of keys up. The engine's door lets it go, and the expiry goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_contradiction_can_be_let_go() {
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path().join("store");
    let address = format!("ceg://{}", store.display());
    let p = person(0xA1, &address).await;
    p.engine
        .register_self_federation_key("node", None, None)
        .await
        .unwrap();
    // an agent's record of 1970 ended a year later
    let ended = typed_person(0xA3, M, "agent").await;
    p.engine
        .put_edition2_statement(&ended.record, None)
        .await
        .unwrap();
    let event = HardCaseEvent {
        event_id: "an event".into(),
        kind: "contradiction".into(),
        target_key_id: None,
        subject_key_id: None,
        detail: json!({}),
        emitted_at: chrono::Utc::now(),
        emitter_key_id: p.pen.iss.clone(),
    };
    let directory = p.engine.federation_directory();
    directory.record_hard_case(event).await.unwrap();
    let keys = ceg(&p.engine)
        .for_tests()
        .fact_keys("ATTESTATIONS")
        .await
        .unwrap();
    assert_eq!(keys.len(), 1);
    let note = line(&p.engine, "ATTESTATIONS", &keys[0]).await;
    drop((directory, p));
    damage(&store, &note);
    let p = person(0xA1, &address).await;
    let expire = || async {
        let window = ArchiveWindow::SubstrateDefault;
        let done = p.engine.maintenance().archive_expired(window).await;
        done.unwrap().total_removed
    };
    let waits = || p.engine.store_news().unwrap().unfinished;
    assert_eq!(expire().await, 0);
    let why = waits()[0].first.clone().unwrap();
    assert!(why.contains("ATTESTATIONS (1)"), "{why}");
    assert_eq!(p.engine.drop_damaged_contradictions().await.unwrap(), 1);
    assert_eq!(p.engine.drop_damaged_contradictions().await.unwrap(), 0);
    assert_eq!(expire().await, 1);
    assert!(waits().is_empty());
}

/// Just before `function` takes the lock the host's order for a new content master is carried out, and the old master is brought back beside
/// it, so that what was sealed opens.
async fn another_master_before(e: &Engine, function: &'static str) {
    let other = ceg(e).clone();
    let old = other.load_or_init_content_master_row().await.unwrap();
    ceg(e)
        .for_tests()
        .writes_before(function, At::Lock, 1, async move {
            let to = other.for_tests();
            for place in to.fact_keys("CONTENT_MASTER").await.unwrap() {
                to.delete_fact("CONTENT_MASTER", &place).await.unwrap();
            }
            to.count_one_more_loss();
            let made = other.make_new_content_keys().await.unwrap();
            assert!(made.contains(&"the content master"), "{made:?}");
            assert!(!other.bring_back_content_master(&old).await.unwrap());
        });
}

/// Every view and every note of a version stands under one name: the record's.
async fn names(e: &Engine) -> [usize; 2] {
    let t = ceg(e).for_tests();
    let mut names = [vec![], vec![]];
    for (space, names) in ["AGENT_VIEWS", "AGENT_NOTES_NAMED"].iter().zip(&mut names) {
        let keys = t.fact_keys(space).await.unwrap();
        *names = keys.iter().map(|k| k[..64].to_vec()).collect();
        names.dedup();
    }
    assert_eq!(names[0], names[1]);
    names.map(|n| n.len())
}

/// The master changes between the first look at a new record and the note of its first version. The graph goes on following the record, and it
/// can be forgotten.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_put_while_the_master_changes_is_followed_and_forgotten() {
    let t = Two::new([M, M]).await;
    another_master_before(t.one(), "agent_record_note").await;
    put(t.one(), "user/zebra", json!({"n": 1})).await;
    assert!(!ceg(t.one()).for_tests().is_planted());
    assert_eq!(names(t.one()).await, [1, 1]);
    // the graph's node is known as what the record says: a sync leaves it, and the agent goes on from it
    sync_all(t.one()).await;
    assert_eq!(says(t.one(), "user/zebra").await, Some(json!({"n": 1})));
    put(t.one(), "user/zebra", json!({"n": 2})).await;
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/zebra").await, Some(json!({"n": 2})));
    }
    assert!(forget(t.one(), "user/zebra").await);
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/zebra").await, None);
        assert!(is_forgotten(e, "user/zebra").await);
    }
}

/// And it can be forgotten at once. No sync comes between, for a full one notes each version anew and would hide that it was noted under a
/// name by which nobody looks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_put_while_the_master_changes_is_forgotten_at_once() {
    let t = Two::new([M, M]).await;
    another_master_before(t.one(), "agent_record_note").await;
    put(t.one(), "user/zebra", json!({"n": 1})).await;
    assert!(!ceg(t.one()).for_tests().is_planted());
    assert!(forget(t.one(), "user/zebra").await);
    assert!(is_forgotten(t.one(), "user/zebra").await);
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/zebra").await, None);
    }
}

/// The same while a sync learns of a version that another place wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_learned_while_the_master_changes_is_forgotten() {
    let t = Two::new([M, M]).await;
    put(t.one(), "user/zebra", json!({"n": 1})).await;
    t.cross().await;
    another_master_before(t.two(), "agent_record_note").await;
    sync(t.two()).await;
    assert!(!ceg(t.two()).for_tests().is_planted());
    assert_eq!(says(t.two(), "user/zebra").await, Some(json!({"n": 1})));
    assert_eq!(names(t.two()).await, [1, 1]);
    assert!(forget(t.two(), "user/zebra").await);
    t.meet().await;
    for e in [t.one(), t.two()] {
        assert_eq!(says(e, "user/zebra").await, None);
    }
}
