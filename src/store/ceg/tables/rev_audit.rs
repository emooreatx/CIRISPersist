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
                peaks_from_keys(store, &tenant_hash("t"))?;
                Ok(t.elapsed().as_millis())
            });
            lock.push(took.await.unwrap());
        }
        drop(b);
        for_tests::say_facts_were_lost(folder.path()).unwrap();
        let b = CegBackend::open(folder.path()).await.unwrap();
        b.set_merkle_signer(Some(signer()));
        let mut later = vec![];
        for i in 5..=7 {
            let e = next(&b, &format!("e{i}")).await;
            let t = Instant::now();
            b.record_entry(e).await.unwrap();
            later.push(t.elapsed().as_millis());
        }
        println!("SEEN 5 {n} leaves: a write after a loss was counted, ms {later:?}");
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

async fn damage(b: &CegBackend, space: ceg_store::types::Space, key: Vec<u8>) {
    b.statements::<_, crate::store::Error, _>("hurt", move |s| {
        let (store, _alone) = (s.store, s.lock());
        let mut batch = Batch::default();
        batch.put(space, key, b"no record".to_vec());
        batch.write(store)?;
        Ok(())
    })
    .await
    .unwrap();
}

async fn end_is(b: &CegBackend, value: Option<Vec<u8>>) {
    b.statements::<_, crate::store::Error, _>("end", move |s| {
        let (store, _alone) = (s.store, s.lock());
        let mut batch = Batch::default();
        let key = own_key(END, &tenant_hash("t"));
        match value {
            Some(v) => batch.put(spaces::AUDIT_LISTED, key, v),
            None => batch.delete(spaces::AUDIT_LISTED, key),
        };
        batch.write(store)?;
        Ok(())
    })
    .await
    .unwrap();
}

async fn again(b: CegBackend, folder: &Path) -> CegBackend {
    drop(b);
    for_tests::say_facts_were_lost(folder).unwrap();
    let b = CegBackend::open(folder).await.unwrap();
    b.set_merkle_signer(Some(signer()));
    b
}

async fn say(what: &str, b: &CegBackend) {
    println!(
        "SEEN {what}: next {:?}",
        b.next_chain_position("t")
            .await
            .map(|p| p.next_sequence_number)
            .map_err(|e| e.to_string())
    );
    for to in [None, Some(1000)] {
        println!(
            "SEEN {what}: verify to {to:?}: {:?}",
            b.verify_chain("t", 1, to)
                .await
                .map(|v| (v.entries_walked, v.to_sequence, v.outcome))
                .map_err(|e| e.to_string())
        );
    }
    println!(
        "SEEN {what}: head {:?}, told {}",
        b.current_sth("t")
            .await
            .map(head)
            .map_err(|e| e.to_string()),
        names(b)
    );
}

/// Three entries with no signer (as a chain of SQLite has them), then three with one.
async fn half_signed(folder: &Path) -> CegBackend {
    let b = CegBackend::open(folder).await.unwrap();
    actor(&b).await;
    for i in 1..=6 {
        if i == 4 {
            b.set_merkle_signer(Some(signer()));
        }
        b.record_entry(next(&b, &format!("e{i}")).await)
            .await
            .unwrap();
    }
    b
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_p1_heads_that_began_later() {
    let folder = tempfile::tempdir().unwrap();
    let b = half_signed(folder.path()).await;
    lose(&b, &AUDIT, vec![AUDIT.at(&["e6"])]).await;
    lose(&b, &LEAVES, vec![LEAVES.at(&["t", "2"])]).await;
    end_is(&b, None).await;
    let b = again(b, folder.path()).await;
    say("p1 entry 6, its end and its leaf lost", &b).await;
    let said = b.record_entry(next(&b, "other6").await).await;
    println!("SEEN p1 another entry: {said:?}");
    say("p1 after it", &b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_p2_the_end_is_not_known_and_verify_says() {
    for signed in ["none", "all", "half"] {
        for what in [
            "last damaged, end gone",
            "end says another hash",
            "last damaged",
            "end damaged",
        ] {
            let folder = tempfile::tempdir().unwrap();
            let b = match signed {
                "half" => half_signed(folder.path()).await,
                _ => built(folder.path(), if signed == "all" { 6 } else { 0 }).await,
            };
            if signed == "none" {
                b.set_merkle_signer(None);
                for i in 1..=6 {
                    b.record_entry(next(&b, &format!("e{i}")).await)
                        .await
                        .unwrap();
                }
            }
            match what {
                "last damaged, end gone" => {
                    damage(&b, spaces::AUDIT, AUDIT.at(&["e6"])).await;
                    end_is(&b, None).await;
                }
                "end says another hash" => end_is(&b, Some(end_value(6, &[7; 32]))).await,
                "last damaged" => damage(&b, spaces::AUDIT, AUDIT.at(&["e6"])).await,
                _ => end_is(&b, Some(vec![1, 2, 3])).await,
            }
            let name = format!("p2 [{signed} signed, {what}]");
            say(&name, &b).await;
            if let Ok(p) = b.next_chain_position("t").await {
                let e = seal(entry(p.next_sequence_number, &p.prev_hash, "e7"));
                println!("SEEN {name}: entry 7 {:?}", b.record_entry(e).await);
                say(&format!("{name} after"), &b).await;
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_p4_verify_to_a_number_beyond_the_end_beside_a_writer() {
    let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
    actor(&*b).await;
    for i in 1..=5 {
        b.record_entry(next(&b, &format!("e{i}")).await)
            .await
            .unwrap();
    }
    let writer = {
        let b = b.clone();
        tokio::spawn(async move {
            for i in 6..=300 {
                b.record_entry(next(&b, &format!("e{i}")).await)
                    .await
                    .unwrap();
            }
        })
    };
    let (mut all, mut wrong, mut first) = (0, 0, None);
    while !writer.is_finished() {
        let v = b.verify_chain("t", 1, Some(1_000_000)).await.unwrap();
        all += 1;
        if v.outcome != ChainVerifyOutcome::Ok {
            wrong += 1;
            first.get_or_insert(v.outcome);
        }
    }
    writer.await.unwrap();
    println!("SEEN p4 a good chain: {wrong} of {all} walks say a break: {first:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_p5_a_damaged_leaf() {
    for (what, leaf) in [("the last", "5"), ("the first", "0")] {
        let folder = tempfile::tempdir().unwrap();
        let b = built(folder.path(), 6).await;
        damage(&b, spaces::AUDIT_LEAVES, LEAVES.at(&["t", leaf])).await;
        for i in 7..=8 {
            let said = b.record_entry(next(&b, &format!("e{i}")).await).await;
            println!("SEEN p5 {what} leaf damaged, entry {i}: {said:?}");
        }
        say(&format!("p5 {what} leaf damaged"), &b).await;
        let b = again(b, folder.path()).await;
        for i in 9..=10 {
            let said = b.record_entry(next(&b, &format!("e{i}")).await).await;
            println!("SEEN p5 {what} damaged and a loss, entry {i}: {said:?}");
        }
        say(&format!("p5 {what} damaged and a loss"), &b).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_p6_entry_end_and_leaf_lost() {
    let folder = tempfile::tempdir().unwrap();
    let b = built(folder.path(), 6).await;
    lose(&b, &AUDIT, vec![AUDIT.at(&["e6"])]).await;
    lose(&b, &LEAVES, vec![LEAVES.at(&["t", "5"])]).await;
    end_is(&b, None).await;
    let b = again(b, folder.path()).await;
    let five = b.verify_chain("t", 1, Some(5)).await.unwrap();
    println!("SEEN p6 1..5 {:?}", five.outcome);
    for n in [6, 7] {
        let e = seal(entry(n, &[3; 32], &format!("new{n}")));
        println!("SEEN p6 entry {n}: {:?}", b.record_entry(e).await);
    }
    let b = again(b, folder.path()).await;
    say("p6 opened again", &b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_p7_no_new_heads() {
    let folder = tempfile::tempdir().unwrap();
    let b = built(folder.path(), 6).await;
    lose(&b, &AUDIT, vec![AUDIT.at(&["e3"])]).await;
    lose(&b, &LEAVES, vec![LEAVES.at(&["t", "2"])]).await;
    let b = again(b, folder.path()).await;
    say("p7 before a write", &b).await;
    for i in 7..=8 {
        let said = b.record_entry(next(&b, &format!("e{i}")).await).await;
        println!("SEEN p7 entry {i}: {said:?}");
    }
    say("p7 after", &b).await;
}

/// An entry with no leaf in the middle (the process died between the two commits), then a leaf is lost whose entry is there.
#[tokio::test(flavor = "multi_thread")]
async fn rev_p8_an_entry_with_no_leaf() {
    let folder = tempfile::tempdir().unwrap();
    let b = built(folder.path(), 3).await;
    b.set_merkle_signer(None);
    b.record_entry(next(&b, "e4").await).await.unwrap();
    b.set_merkle_signer(Some(signer()));
    for i in 5..=8 {
        b.record_entry(next(&b, &format!("e{i}")).await)
            .await
            .unwrap();
    }
    say("p8 entry 4 has no leaf", &b).await;
    lose(&b, &LEAVES, vec![LEAVES.at(&["t", "5"])]).await;
    let b = again(b, folder.path()).await;
    let said = b.record_entry(next(&b, "e9").await).await;
    println!("SEEN p8 entry 9: {said:?}");
    say("p8 leaf 5 lost, its entry is there", &b).await;
}

/// The last leaf and the last head are lost, and no head says so.
#[tokio::test(flavor = "multi_thread")]
async fn rev_p9_the_last_leaf_and_head_lost() {
    let folder = tempfile::tempdir().unwrap();
    let b = built(folder.path(), 6).await;
    lose(&b, &LEAVES, vec![LEAVES.at(&["t", "5"])]).await;
    lose(&b, &HEADS, vec![HEADS.at(&["t", "6"])]).await;
    let b = again(b, folder.path()).await;
    for i in 7..=8 {
        b.record_entry(next(&b, &format!("e{i}")).await)
            .await
            .unwrap();
    }
    say("p9 entries 8", &b).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rev_p10_a_tenant_lost_altogether() {
    let folder = tempfile::tempdir().unwrap();
    let b = built(folder.path(), 2).await;
    let mut e = entry(1, &GENESIS_PREV_HASH, "u1");
    e.tenant_id = "u".into();
    b.record_entry(seal(e)).await.unwrap();
    println!("SEEN p10 tenants {:?}", b.audit_tenants().await.unwrap());
    lose(&b, &AUDIT, vec![AUDIT.at(&["u1"])]).await;
    let b = again(b, folder.path()).await;
    println!(
        "SEEN p10 tenants {:?}, told {}",
        b.audit_tenants().await.unwrap(),
        names(&b)
    );
}

/// A chain whose first entries an archive of SQLite took away.
#[tokio::test(flavor = "multi_thread")]
async fn rev_p11_a_chain_that_was_archived() {
    let b = CegBackend::open_in_memory().await.unwrap();
    actor(&b).await;
    let old = SqliteBackend::open_in_memory().await.unwrap();
    old.run_migrations().await.unwrap();
    let audit = SqliteAuditBackend::new(old.conn_handle());
    actor(&old).await;
    for i in 1..=6 {
        let e = next(&b, &format!("e{i}")).await;
        b.record_entry(e.clone()).await.unwrap();
        audit.record_entry(e).await.unwrap();
    }
    let keys = (1..=3).map(|n| AUDIT.at(&[&format!("e{n}")])).collect();
    lose(&b, &AUDIT, keys).await;
    old.conn_handle()
        .lock()
        .execute(
            "DELETE FROM cirislens_audit_log WHERE sequence_number < 4",
            [],
        )
        .unwrap();
    println!(
        "SEEN p11 sqlite {:?}, ceg {:?}",
        audit.verify_chain("t", 1, None).await.unwrap().outcome,
        b.verify_chain("t", 1, None).await.unwrap().outcome
    );
}

/// Run the other tests with one mistake planted, and say which of them are red.
fn planted(n: u32) {
    let me = std::env::current_exe().unwrap();
    let mut exes = vec![me.clone()];
    for e in std::fs::read_dir(me.parent().unwrap()).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if (name.starts_with("tables_audit-") || name.starts_with("tables_traces-"))
            && !name.contains('.')
        {
            exes.push(p);
        }
    }
    let (mut red, mut passed) = (vec![], vec![]);
    for (i, exe) in exes.iter().enumerate() {
        let mut c = std::process::Command::new(exe);
        if i == 0 {
            c.args([
                "store::ceg::tables::audit::tests",
                "store::ceg::tables::traces::tests",
            ]);
            c.args(["--skip", "rev_"]);
        }
        let out = c.env("REV_MUT", n.to_string()).output().unwrap();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if line.starts_with("test ") && line.ends_with("FAILED") {
                red.push(line.to_owned());
            }
            if line.starts_with("test result") {
                passed.push(line.split(';').take(2).collect::<String>());
            }
        }
    }
    println!("PLANTED {n}: {} programs, {passed:?}", exes.len());
    for r in red {
        println!("PLANTED {n} RED {r}");
    }
}

macro_rules! plant {
    ($($name:ident $n:literal)*) => { $(#[test] fn $name() { planted($n) })* };
}
plant! {
    rev_mut_00 0
    rev_mut_01 1
    rev_mut_02 2
    rev_mut_03 3
    rev_mut_04 4
    rev_mut_05 5
    rev_mut_06 6
    rev_mut_07 7
    rev_mut_08 8
    rev_mut_09 9
    rev_mut_10 10
    rev_mut_11 11
    rev_mut_12 12
    rev_mut_13 13
    rev_mut_14 14
    rev_mut_15 15
    rev_mut_16 16
    rev_mut_17 17
    rev_mut_18 18
    rev_mut_19 19
    rev_mut_20 20
    rev_mut_21 21
    rev_mut_22 22
    rev_mut_23 23
    rev_mut_24 24
    rev_mut_25 25
    rev_mut_26 26
    rev_mut_27 27
    rev_mut_28 28
    rev_mut_29 29
    rev_mut_30 30
    rev_mut_31 31
    rev_mut_32 32
    rev_mut_33 33
    rev_mut_34 34
    rev_mut_35 35
    rev_mut_36 36
    rev_mut_37 37
    rev_mut_38 38
    rev_mut_39 39
    rev_mut_40 40
    rev_mut_41 41
    rev_mut_42 42
}
