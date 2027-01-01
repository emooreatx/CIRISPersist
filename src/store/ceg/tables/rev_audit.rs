//! What a review asked of the audit chain and of the local traces. Each test prints what it saw.
use std::path::Path;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{Duration, Utc};

use super::*;
use crate::audit::sqlite::SqliteAuditBackend;
use crate::audit::verify::{entry_signing_preimage, truncate_to_micros};
use crate::audit::AuditService as _;
use crate::federation::edition2::fixture_switch::{key_record, kid, signing_key};
use crate::federation::edition2::ingest::{put_statement, INGEST_TIER};
use crate::store::ceg::for_tests;
use crate::store::sqlite::SqliteBackend;
use crate::store::Backend as _;

const SEED: &str = "rev-actor";

fn seal(mut e: AuditEntry) -> AuditEntry {
    e.actor_id = kid(SEED);
    e.recorded_at = truncate_to_micros(e.recorded_at);
    e.signature = String::new();
    e.entry_hash = compute_entry_hash(&e).unwrap().to_vec();
    let preimage = entry_signing_preimage(&e).unwrap();
    e.signature = B64.encode(signing_key(SEED).sign(&preimage).unwrap());
    e
}

fn entry(seq: i64, prev: &[u8], id: &str) -> AuditEntry {
    AuditEntry {
        entry_id: id.into(),
        sequence_number: seq,
        tenant_id: "t".into(),
        actor_id: String::new(),
        action_type: "act".into(),
        subject_kind: "task".into(),
        subject_id: format!("s{seq}"),
        payload: serde_json::json!({ "n": seq, "correlation_id": format!("c{}", seq % 9) }),
        prev_hash: prev.to_vec(),
        entry_hash: vec![],
        recorded_at: Utc::now() - Duration::seconds(5),
        signature: String::new(),
    }
}

fn signer() -> std::sync::Arc<crate::signing::LocalSigner> {
    crate::federation::tier_ingest::test_support::local_signer("rev-heads")
}

async fn actor(dir: &dyn crate::federation::FederationDirectory) {
    put_statement(dir, &key_record(SEED, &["user"]), None, INGEST_TIER)
        .await
        .unwrap();
}

async fn next(b: &CegBackend, id: &str) -> AuditEntry {
    let p = b.next_chain_position("t").await.unwrap();
    seal(entry(p.next_sequence_number, &p.prev_hash, id))
}

async fn built(folder: &Path, n: i64) -> CegBackend {
    let b = CegBackend::open(folder).await.unwrap();
    b.set_merkle_signer(Some(signer()));
    actor(&b).await;
    for i in 1..=n {
        b.record_entry(next(&b, &format!("e{i}")).await)
            .await
            .unwrap();
    }
    b
}

/// The facts of these records are gone, as those of a lost stretch of the log are.
async fn lose(b: &CegBackend, table: &'static Table, keys: Vec<Vec<u8>>) {
    b.statements::<_, crate::store::Error, _>("lose", move |s| {
        let (store, _alone) = (s.store, s.lock());
        let mut batch = Batch::default();
        for key in &keys {
            assert!(table.delete(store, &mut batch, key)?);
        }
        batch.write(store)?;
        Ok(())
    })
    .await
    .unwrap();
}

fn head(h: Option<SignedTreeHead>) -> String {
    h.map_or("none".into(), |h| {
        format!(
            "size {} root {}",
            h.tree_size,
            &hex::encode(h.root_hash)[..8]
        )
    })
}

fn names(b: &CegBackend) -> String {
    let said = b.news().answers;
    let said = said.iter().filter(|a| a.given > 0);
    format!("{:?}", said.map(|a| (a.read, a.given)).collect::<Vec<_>>())
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_1_a_chain_that_lost_entries() {
    for (name, gone) in [
        ("the last two", vec![5, 6]),
        ("the first two", vec![1, 2]),
        ("the third", vec![3]),
        ("all", vec![1, 2, 3, 4, 5, 6]),
    ] {
        let folder = tempfile::tempdir().unwrap();
        let b = built(folder.path(), 6).await;
        let keys = gone.iter().map(|n| AUDIT.at(&[&format!("e{n}")]));
        lose(&b, &AUDIT, keys.collect()).await;
        drop(b);
        for_tests::say_facts_were_lost(folder.path()).unwrap();
        let b = CegBackend::open(folder.path()).await.unwrap();
        b.set_merkle_signer(Some(signer()));
        println!(
            "SEEN 1 [{name} lost] head: {}",
            head(b.current_sth("t").await.unwrap())
        );
        let p = b.next_chain_position("t").await.unwrap();
        println!(
            "SEEN 1 [{name}] next place {}, told so far: {}",
            p.next_sequence_number,
            names(&b)
        );
        for to in [None, Some(6), Some(100)] {
            let v = b.verify_chain("t", 1, to).await.unwrap();
            println!(
                "SEEN 1 [{name}] verify 1..{to:?}: walked {} to {} {:?}",
                v.entries_walked, v.to_sequence, v.outcome
            );
        }
        let said = b.record_entry(next(&b, "new").await).await;
        println!("SEEN 1 [{name}] the next entry: {said:?}");
        let v = b.verify_chain("t", 1, None).await.unwrap();
        println!(
            "SEEN 1 [{name}] verify after it: walked {} to {} {:?}",
            v.entries_walked, v.to_sequence, v.outcome
        );
        println!(
            "SEEN 1 [{name}] head {}, told: {}",
            head(b.current_sth("t").await.unwrap()),
            names(&b)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_2_a_tree_that_lost_a_leaf() {
    let folder = tempfile::tempdir().unwrap();
    let b = built(folder.path(), 6).await;
    println!(
        "SEEN 2 ceg before: {}",
        head(b.current_sth("t").await.unwrap())
    );
    lose(&b, &LEAVES, vec![LEAVES.at(&["t", "2"])]).await;
    drop(b);
    for_tests::say_facts_were_lost(folder.path()).unwrap();
    let b = CegBackend::open(folder.path()).await.unwrap();
    b.set_merkle_signer(Some(signer()));
    for i in 7..=9 {
        let said = b.record_entry(next(&b, &format!("e{i}")).await).await;
        println!(
            "SEEN 2 ceg entry {i}: {said:?}, {}",
            head(b.current_sth("t").await.unwrap())
        );
    }
    println!("SEEN 2 ceg told: {}", names(&b));
    let old = SqliteBackend::open_in_memory().await.unwrap();
    old.run_migrations().await.unwrap();
    let audit = SqliteAuditBackend::new(old.conn_handle());
    audit.set_merkle_signer(Some(signer()));
    actor(&old).await;
    for i in 1..=8 {
        if i == 7 {
            old.conn_handle()
                .lock()
                .execute("DELETE FROM merkle_leaves WHERE leaf_index = 2", [])
                .unwrap();
        }
        let p = audit.next_chain_position("t").await.unwrap();
        let e = seal(entry(
            p.next_sequence_number,
            &p.prev_hash,
            &format!("e{i}"),
        ));
        let said = audit.record_entry(e).await;
        println!(
            "SEEN 2 sqlite entry {i}: {said:?}, {}",
            head(audit.current_sth("t").await.unwrap())
        );
    }
}

/// The place of the last entry in the list of tails is lost, so its number is given again, and the two stand at the edge of a page.
#[tokio::test(flavor = "multi_thread")]
async fn rev_3_two_entries_of_one_number_at_the_edge_of_a_page() {
    for n in [20, PAGE as i64] {
        let b = CegBackend::open_in_memory().await.unwrap();
        actor(&b).await;
        for i in 1..=n {
            b.record_entry(next(&b, &format!("e{i}")).await)
                .await
                .unwrap();
        }
        let old = AUDIT.at(&[&format!("e{n}")]);
        let key = old.clone();
        b.statements::<_, crate::store::Error, _>("lose", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let place = [&prefix(TAIL, &tenant_hash("t"))[..], &ord(!n), &key].concat();
            let mut batch = Batch::default();
            batch.delete(spaces::AUDIT_LISTED, place);
            batch.write(store)?;
            Ok(())
        })
        .await
        .unwrap();
        // an id whose key comes before the other's
        let id = (0..)
            .map(|i| format!("x{i}"))
            .find(|i| AUDIT.at(&[i]) < old)
            .unwrap();
        b.record_entry(next(&b, &id).await).await.unwrap();
        b.record_entry(next(&b, "after").await).await.unwrap();
        let v = b.verify_chain("t", 1, None).await.unwrap();
        println!(
            "SEEN 3 number {n} twice: walked {} to {} {:?}",
            v.entries_walked, v.to_sequence, v.outcome
        );
    }
}

fn size(folder: &Path) -> u64 {
    let (mut sum, mut folders) = (0, vec![folder.to_path_buf()]);
    while let Some(f) = folders.pop() {
        for e in std::fs::read_dir(f).unwrap() {
            let e = e.unwrap();
            if e.path().is_dir() {
                folders.push(e.path());
            } else {
                sum += e.metadata().unwrap().len();
            }
        }
    }
    sum
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_4_the_disk_that_an_entry_takes() {
    for signed in [false, true] {
        for n in [1, 400] {
            let folder = tempfile::tempdir().unwrap();
            let b = CegBackend::open(folder.path()).await.unwrap();
            if signed {
                b.set_merkle_signer(Some(signer()));
            }
            actor(&b).await;
            for i in 1..=n {
                b.record_entry(next(&b, &format!("e{i}")).await)
                    .await
                    .unwrap();
            }
            let t = Instant::now();
            b.verify_chain("t", 1, None).await.unwrap();
            let walk = t.elapsed();
            drop(b);
            let folder2 = tempfile::tempdir().unwrap();
            let old = SqliteBackend::open(folder2.path().join("x.db").display().to_string())
                .await
                .unwrap();
            old.run_migrations().await.unwrap();
            let audit = SqliteAuditBackend::new(old.conn_handle());
            if signed {
                audit.set_merkle_signer(Some(signer()));
            }
            actor(&old).await;
            for i in 1..=n {
                let p = audit.next_chain_position("t").await.unwrap();
                let e = seal(entry(
                    p.next_sequence_number,
                    &p.prev_hash,
                    &format!("e{i}"),
                ));
                audit.record_entry(e).await.unwrap();
            }
            let t = Instant::now();
            audit.verify_chain("t", 1, None).await.unwrap();
            let walk2 = t.elapsed();
            let _ =
                old.conn_handle()
                    .lock()
                    .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
            println!("SEEN 4 signer {signed} n {n}: ceg {} bytes, verify {walk:?}; sqlite {} bytes, verify {walk2:?}", size(folder.path()), size(folder2.path()));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_5_a_long_tree_and_a_long_list() {
    for n in [1_000_i64, 20_000, 100_000] {
        let folder = tempfile::tempdir().unwrap();
        let b = CegBackend::open(folder.path()).await.unwrap();
        b.set_merkle_signer(Some(signer()));
        actor(&b).await;
        let base = Utc::now() - Duration::days(400);
        b.statements::<_, crate::store::Error, _>("fill", move |s| {
            let (store, _alone) = (s.store, s.lock());
            for some in (0..n).collect::<Vec<_>>().chunks(1000) {
                let mut batch = Batch::default();
                for i in some {
                    let mut row = Row::default();
                    row.set("tenant_id", "t")
                        .set("leaf_index", *i)
                        .set("chain_event_id", 1_000_000 + *i)
                        .set("leaf_hash", hash_leaf(&i.to_be_bytes()).to_vec())
                        .set("canonical_bytes", vec![7; 300])
                        .set("leaf_serialized", vec![7; 300])
                        .set("appended_at", current_timestamp());
                    LEAVES.put(store, &mut batch, &row)?;
                    let mut e = entry(i + 1, &[0; 32], &format!("f{i}"));
                    e.tenant_id = "long".into();
                    e.entry_hash = vec![1; 32];
                    e.recorded_at = base + Duration::seconds(*i);
                    AUDIT.put(store, &mut batch, &row_of(&e, None).unwrap())?;
                }
                batch.write(store)?;
            }
            Ok(())
        })
        .await
        .unwrap();
        let folder2 = tempfile::tempdir().unwrap();
        let old = SqliteBackend::open(folder2.path().join("x.db").display().to_string())
            .await
            .unwrap();
        old.run_migrations().await.unwrap();
        let audit = SqliteAuditBackend::new(old.conn_handle());
        audit.set_merkle_signer(Some(signer()));
        actor(&old).await;
        {
            let conn = old.conn_handle();
            let mut conn = conn.lock();
            let tx = conn.transaction().unwrap();
            for i in 0..n {
                tx.execute("INSERT INTO merkle_leaves (tenant_id, leaf_index, chain_event_id, leaf_hash, canonical_bytes, leaf_serialized) VALUES ('t', ?1, ?2, ?3, ?4, ?4)",
                    rusqlite::params![i, 1_000_000 + i, hash_leaf(&i.to_be_bytes()).to_vec(), vec![7u8; 300]]).unwrap();
                tx.execute("INSERT INTO cirislens_audit_log (entry_id, sequence_number, tenant_id, actor_id, action_type, subject_kind, subject_id, payload, prev_hash, entry_hash, recorded_at, signature, signing_key_id, signature_verified, persist_row_hash) VALUES (?1, ?2, 'long', 'a', 'act', 'task', 's', '{}', ?3, ?3, ?4, '', 'a', 1, '')",
                    rusqlite::params![format!("f{i}"), i + 1, vec![1u8; 32], fmt_datetime(base + Duration::seconds(i))]).unwrap();
            }
            tx.commit().unwrap();
        }
        let (mut a, mut c, mut lock, mut prev) = (vec![], vec![], vec![], vec![0; 32]);
        for i in 1..=4 {
            let e = seal(entry(i, &prev, &format!("e{i}")));
            prev = e.entry_hash.clone();
            let t = Instant::now();
            b.record_entry(e.clone()).await.unwrap();
            a.push(t.elapsed().as_millis());
            let t = Instant::now();
            audit.record_entry(e).await.unwrap();
            c.push(t.elapsed().as_millis());
            let took = b.store::<_, crate::store::Error, _>("tree", |store| {
                let t = Instant::now();
                tree_of(store, &tenant_hash("t"))?;
                Ok(t.elapsed().as_millis())
            });
            lock.push(took.await.unwrap());
        }
        println!(
            "SEEN 5 {n} leaves: a write in ms, ceg {a:?} (of it the tree {lock:?}), sqlite {c:?}"
        );
        let filter = AuditFilter {
            tenant_id: "long".into(),
            action_type: None,
            actor_id: None,
            subject_kind: None,
            subject_id: None,
            recorded_after: Some(base + Duration::seconds(n - 10)),
            recorded_before: None,
        };
        let mut early = filter.clone();
        (early.recorded_after, early.recorded_before) = (None, Some(base + Duration::seconds(10)));
        let mut all = filter.clone();
        all.recorded_after = None;
        for (what, f) in [
            ("a page of 100", all),
            ("the last ten by recorded_after", filter),
            ("the first by recorded_before", early),
        ] {
            let t = Instant::now();
            let x = b
                .list_entries(f.clone(), None, 100)
                .await
                .unwrap()
                .items
                .len();
            let ceg = t.elapsed();
            let t = Instant::now();
            let y = audit.list_entries(f, None, 100).await.unwrap().items.len();
            println!(
                "SEEN 5 {n} entries, {what}: ceg {ceg:?} ({x}), sqlite {:?} ({y})",
                t.elapsed()
            );
        }
    }
}

#[cfg(feature = "cirisaudit")]
#[tokio::test(flavor = "multi_thread")]
async fn rev_6_the_last_entry_is_damaged() {
    let b = CegBackend::open_in_memory().await.unwrap();
    actor(&b).await;
    for i in 1..=4 {
        b.record_entry(next(&b, &format!("e{i}")).await)
            .await
            .unwrap();
    }
    let prev = b.next_chain_position("t").await.unwrap().prev_hash;
    b.statements::<_, crate::store::Error, _>("hurt", move |s| {
        let (store, _alone) = (s.store, s.lock());
        let mut batch = Batch::default();
        batch.put(spaces::AUDIT, AUDIT.at(&["e4"]), b"no record".to_vec());
        batch.write(store)?;
        Ok(())
    })
    .await
    .unwrap();
    println!("SEEN 6 next place: {:?}", b.next_chain_position("t").await);
    println!(
        "SEEN 6 entry 5: {:?}",
        b.record_entry(seal(entry(5, &prev, "e5"))).await
    );
    println!("SEEN 6 verify: {:?}", b.verify_chain("t", 1, None).await);
    println!(
        "SEEN 6 verify 1..3: {:?}",
        b.verify_chain("t", 1, Some(3)).await.map(|v| v.outcome)
    );
    let f = AuditFilter {
        tenant_id: "t".into(),
        action_type: None,
        actor_id: None,
        subject_kind: None,
        subject_id: None,
        recorded_after: None,
        recorded_before: None,
    };
    println!(
        "SEEN 6 list: {:?}",
        b.list_entries(f, None, 10).await.map(|p| p.items.len())
    );
}

/// Eight writers for one place, and eight leaves at once, many times.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rev_10_many_writers() {
    let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
    actor(&*b).await;
    let mut twice = 0;
    for round in 0..60 {
        let p = b.next_chain_position("t").await.unwrap();
        let gate = std::sync::Arc::new(tokio::sync::Barrier::new(8));
        let tasks: Vec<_> = (0..8)
            .map(|n| {
                let e = seal(entry(
                    p.next_sequence_number,
                    &p.prev_hash,
                    &format!("r{round}-{n}"),
                ));
                let (b, gate) = (b.clone(), gate.clone());
                tokio::spawn(async move {
                    gate.wait().await;
                    b.record_entry(e).await.is_ok()
                })
            })
            .collect();
        let mut won = 0;
        for t in tasks {
            won += usize::from(t.await.unwrap());
        }
        twice += usize::from(won != 1);
    }
    let v = b.verify_chain("t", 1, None).await.unwrap();
    println!(
        "SEEN 10 rounds with more than one winner: {twice} of 60; {:?}",
        v.outcome
    );
    b.set_merkle_signer(Some(signer()));
    let gate = std::sync::Arc::new(tokio::sync::Barrier::new(8));
    let tasks: Vec<_> = (0..8_i64)
        .map(|n| {
            let (b, gate) = (b.clone(), gate.clone());
            tokio::spawn(async move {
                let mut failed = 0;
                for round in 0..20 {
                    let e = seal(entry(1 + n + 8 * round, &[0; 32], &format!("l{round}-{n}")));
                    gate.wait().await;
                    failed += usize::from(b.merkle_hook(&e).await.is_err());
                }
                failed
            })
        })
        .collect();
    let mut failed = 0;
    for t in tasks {
        failed += t.await.unwrap();
    }
    println!(
        "SEEN 10 leaves: {failed} of 160 failed, head {}",
        head(b.current_sth("t").await.unwrap())
    );
}
