//! The audit on the new store against the audit on SQLite (CIRISPersist#1389): the chain, its tree and heads, and the keys of the
//! accord. Each scene runs on both. Then the same calls by chance, and after each one the same answer.
//!
//! A chain that SQLite wrote and that is written here in order verifies and goes on; where that was made by copying rows, the unit
//! tests of `src/store/ceg/tables/audit.rs` copy them.
#![cfg(all(feature = "ceg", feature = "cirisaudit", feature = "test-anchor"))]

#[path = "common/answers.rs"]
mod answers;

use std::fmt::Debug;
use std::sync::Arc;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::audit::sqlite::SqliteAuditBackend;
use ciris_persist::audit::types::AuditCursor;
use ciris_persist::audit::verify::{
    compute_entry_hash, entry_signing_preimage, truncate_to_micros,
};
use ciris_persist::audit::{
    AuditEntry, AuditFilter, AuditService, ChainVerifyOutcome, CorrelationQuery, Error,
    GENESIS_PREV_HASH,
};
use ciris_persist::federation::edition2::fixture_switch::{key_record, kid, signing_key};
use ciris_persist::federation::edition2::ingest::{put_statement, INGEST_TIER};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::signing::LocalSigner;
use ciris_persist::store::ceg::{CegBackend, ChainShutWhy};
use ciris_persist::store::sqlite::SqliteBackend;
use ciris_persist::store::Backend;
use ciris_persist::{BackendDispatch, ClaimResult, Engine};

/// One of the two stores, with everything that a scene asks of it.
enum Side {
    Sqlite(Box<(SqliteBackend, SqliteAuditBackend)>),
    Ceg(Arc<CegBackend>),
}

impl Side {
    async fn sqlite() -> Side {
        let backend = SqliteBackend::open_in_memory().await.unwrap();
        backend.run_migrations().await.unwrap();
        let audit = SqliteAuditBackend::new(backend.conn_handle());
        Side::Sqlite(Box::new((backend, audit)))
    }

    async fn ceg() -> Side {
        Side::Ceg(Arc::new(CegBackend::open_in_memory().await.unwrap()))
    }

    fn dir(&self) -> &dyn FederationDirectory {
        match self {
            Side::Sqlite(b) => &b.0,
            Side::Ceg(b) => &**b,
        }
    }

    async fn record(&self, e: AuditEntry) -> Result<(), Error> {
        match self {
            Side::Sqlite(b) => b.1.record_entry(e).await,
            Side::Ceg(b) => b.record_entry(e).await,
        }
    }

    async fn claim(
        &self,
        hash: [u8; 32],
        e: AuditEntry,
        who: String,
    ) -> Result<ClaimResult<ciris_persist::audit::AuditEventRef>, Error> {
        match self {
            Side::Sqlite(b) => b.1.try_claim_event(hash, e, who).await,
            Side::Ceg(b) => b.try_claim_event(hash, e, who).await,
        }
    }

    async fn list(
        &self,
        f: AuditFilter,
        c: Option<AuditCursor>,
        limit: i64,
    ) -> Result<ciris_persist::audit::AuditListPage, Error> {
        match self {
            Side::Sqlite(b) => b.1.list_entries(f, c, limit).await,
            Side::Ceg(b) => b.list_entries(f, c, limit).await,
        }
    }

    async fn verify(
        &self,
        t: &str,
        from: i64,
        to: Option<i64>,
    ) -> Result<ciris_persist::audit::ChainVerification, Error> {
        match self {
            Side::Sqlite(b) => b.1.verify_chain(t, from, to).await,
            Side::Ceg(b) => b.verify_chain(t, from, to).await,
        }
    }

    async fn query(&self, t: &str, c: &str, q: CorrelationQuery) -> Result<Vec<AuditEntry>, Error> {
        match self {
            Side::Sqlite(b) => b.1.query_by_correlation_id(t, c, q).await,
            Side::Ceg(b) => b.query_by_correlation_id(t, c, q).await,
        }
    }

    async fn position(&self, t: &str) -> Result<ciris_persist::audit::ChainPosition, Error> {
        match self {
            Side::Sqlite(b) => b.1.next_chain_position(t).await,
            Side::Ceg(b) => b.next_chain_position(t).await,
        }
    }

    async fn sth(&self, t: &str) -> Result<Option<(u64, [u8; 32], String)>, Error> {
        let head = match self {
            Side::Sqlite(b) => b.1.current_sth(t).await,
            Side::Ceg(b) => b.current_sth(t).await,
        }?;
        Ok(head.map(|h| (h.tree_size, h.root_hash, h.log_id)))
    }

    fn sign_heads(&self, signer: Arc<LocalSigner>) {
        match self {
            Side::Sqlite(b) => b.1.set_merkle_signer(Some(signer)),
            Side::Ceg(b) => b.set_merkle_signer(Some(signer)),
        }
    }

    /// The tenants that have a chain: the query of `boot_audit_self_verify` on SQLite, the new store's own list here.
    async fn tenants(&self) -> Result<Vec<String>, String> {
        match self {
            Side::Sqlite(b) => {
                let conn = b.0.conn_handle();
                let guard = conn.lock();
                let mut stmt = guard
                    .prepare("SELECT DISTINCT tenant_id FROM cirislens_audit_log")
                    .map_err(|e| e.to_string())?;
                let rows = stmt
                    .query_map([], |row| row.get::<_, String>(0))
                    .map_err(|e| e.to_string())?;
                rows.map(|r| r.map_err(|e| e.to_string())).collect()
            }
            Side::Ceg(b) => b.audit_tenants().await.map_err(|e| e.to_string()),
        }
    }

    /// What `audit_verify_all_chains` does with the list: every tenant's chain is walked, and a break is told with its place.
    async fn verify_all(&self) -> Result<(usize, Vec<(String, i64)>), String> {
        let (mut walked, mut breaks) = (0, vec![]);
        for tenant in self.tenants().await? {
            let v = self
                .verify(&tenant, 1, None)
                .await
                .map_err(|e| e.to_string())?;
            walked += v.entries_walked;
            if let ChainVerifyOutcome::Break { at_sequence, .. } = v.outcome {
                breaks.push((tenant, at_sequence));
            }
        }
        Ok((walked, breaks))
    }

    /// Make the `prev_hash` of one entry wrong, in the store's own record of it.
    async fn break_link(&self, tenant: &str, seq: i64) {
        match self {
            Side::Sqlite(b) => {
                let conn = b.0.conn_handle();
                let n = conn
                    .lock()
                    .execute(
                        "UPDATE cirislens_audit_log SET prev_hash = zeroblob(32) \
                         WHERE tenant_id = ?1 AND sequence_number = ?2",
                        rusqlite::params![tenant, seq],
                    )
                    .unwrap();
                assert_eq!(n, 1);
            }
            Side::Ceg(b) => {
                let t = b.for_tests();
                let mut done = 0;
                for key in t.fact_keys("AUDIT").await.unwrap() {
                    let value = t.fact("AUDIT", &key).await.unwrap().unwrap();
                    let mut row: serde_json::Value = serde_json::from_slice(&value).unwrap();
                    if row["tenant_id"] == tenant && row["sequence_number"] == seq {
                        row["prev_hash"] = serde_json::json!({ "b": "00".repeat(32) });
                        let value = serde_json::to_vec(&row).unwrap();
                        t.put_fact("AUDIT", &key, &value).await.unwrap();
                        done += 1;
                    }
                }
                assert_eq!(done, 1);
            }
        }
    }

    async fn accord_key(&self, id: &str, key: &str) -> String {
        let expires = Some(Utc.with_ymd_and_hms(2040, 1, 2, 3, 4, 5).unwrap());
        let said = match self {
            Side::Sqlite(b) => {
                b.0.register_accord_public_key(id, key, "Ed25519", Some("d"), expires, Some("me"))
                    .await
            }
            Side::Ceg(b) => {
                b.register_accord_public_key(id, key, "Ed25519", Some("d"), expires, Some("me"))
                    .await
            }
        };
        format!("{said:?}")
    }
}

/// The instant from which the entries are dated: a little before now, so that a key that was put now covers them.
fn base() -> DateTime<Utc> {
    static BASE: std::sync::OnceLock<DateTime<Utc>> = std::sync::OnceLock::new();
    *BASE.get_or_init(|| Utc.with_ymd_and_hms(2026, 6, 1, 0, 0, 0).unwrap())
}

/// Make the key of `seed` known to the store, as a key that covers every instant.
async fn put_actor(side: &Side, seed: &str) {
    put_statement(side.dir(), &key_record(seed, &["user"]), None, INGEST_TIER)
        .await
        .expect("the key:record lands");
}

/// An entry of `seed`, whole and signed.
fn seal(seed: &str, mut e: AuditEntry) -> AuditEntry {
    e.actor_id = kid(seed);
    e.recorded_at = truncate_to_micros(e.recorded_at);
    e.signature = String::new();
    e.entry_hash = compute_entry_hash(&e).unwrap().to_vec();
    let preimage = entry_signing_preimage(&e).unwrap();
    e.signature = B64.encode(signing_key(seed).sign(&preimage).expect("composite sign"));
    e
}

fn plain(tenant: &str, seq: i64, prev: &[u8], id: &str, at: i64) -> AuditEntry {
    AuditEntry {
        entry_id: id.to_owned(),
        sequence_number: seq,
        tenant_id: tenant.to_owned(),
        actor_id: String::new(),
        action_type: "act".into(),
        subject_kind: "task".into(),
        subject_id: format!("s{seq}"),
        payload: serde_json::json!({ "n": seq }),
        prev_hash: prev.to_vec(),
        entry_hash: vec![],
        recorded_at: base() + Duration::seconds(at),
        signature: String::new(),
    }
}

/// The next entry of a tenant's chain, as the side's own position says.
async fn next(side: &Side, seed: &str, tenant: &str, id: &str, at: i64) -> AuditEntry {
    let p = side.position(tenant).await.unwrap();
    seal(
        seed,
        plain(tenant, p.next_sequence_number, &p.prev_hash, id, at),
    )
}

fn no_filter(tenant: &str) -> AuditFilter {
    AuditFilter {
        tenant_id: tenant.into(),
        action_type: None,
        actor_id: None,
        subject_kind: None,
        subject_id: None,
        recorded_after: None,
        recorded_before: None,
    }
}

fn kind<T>(r: &Result<T, Error>) -> &'static str {
    match r {
        Ok(_) => "ok",
        Err(e) => e.kind(),
    }
}

fn said<T: Debug>(r: Result<T, Error>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => format!("err {}", e.kind()),
    }
}

fn signer() -> Arc<LocalSigner> {
    ciris_persist::federation::tier_ingest::test_support::local_signer("audit-heads")
}

/// One scene run on both stores, each time on a store of its own.
async fn on_both<F, Fut>(scene: F)
where
    F: Fn(Side, &'static str) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    scene(Side::sqlite().await, "sqlite").await;
    scene(Side::ceg().await, "ceg").await;
}

/// A chain, its refusals, its lists and its walk.
async fn the_chain(side: Side, name: &'static str) {
    let seed = "audit-scene";
    put_actor(&side, seed).await;
    let genesis = side.position("t1").await.unwrap();
    assert_eq!(
        (genesis.next_sequence_number, genesis.prev_hash),
        (1, GENESIS_PREV_HASH),
        "{name}"
    );
    assert_eq!(
        kind(&side.position("").await),
        "audit_invalid_argument",
        "{name}"
    );

    let mut all = vec![];
    for n in 0..4 {
        let e = next(&side, seed, "t1", &format!("e{n}"), n % 2).await;
        side.record(e.clone())
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        all.push(e);
    }
    let p = side.position("t1").await.unwrap();
    assert_eq!(
        (p.next_sequence_number, p.prev_hash.to_vec()),
        (5, all[3].entry_hash.clone()),
        "{name}"
    );
    let v = side.verify("t1", 1, None).await.unwrap();
    assert_eq!(
        (v.entries_walked, v.to_sequence, v.outcome),
        (4, 4, ChainVerifyOutcome::Ok),
        "{name}"
    );
    assert_eq!(
        side.verify("t1", 3, Some(4)).await.unwrap().entries_walked,
        2,
        "{name}"
    );
    assert_eq!(
        side.verify("t1", 9, None).await.unwrap().entries_walked,
        0,
        "{name}"
    );
    assert_eq!(
        side.verify("t2", 1, None).await.unwrap().to_sequence,
        0,
        "{name}"
    );

    // the refusals, each by its kind
    let tamper = |f: &dyn Fn(&mut AuditEntry)| {
        let mut e = next_unsealed(&all);
        f(&mut e);
        e
    };
    for (what, e, want) in [
        (
            "a gap",
            seal(seed, plain("t1", 7, &all[3].entry_hash, "g1", 0)),
            "audit_chain_integrity",
        ),
        (
            "a wrong prev",
            seal(seed, plain("t1", 5, &[9; 32], "g2", 0)),
            "audit_chain_integrity",
        ),
        (
            "number 0",
            seal(seed, plain("t1", 0, &[0; 32], "g3", 0)),
            "audit_invalid_argument",
        ),
        (
            "not first",
            seal(seed, plain("t9", 2, &[0; 32], "g4", 0)),
            "audit_chain_integrity",
        ),
        (
            "no tenant",
            seal(seed, plain("", 1, &[0; 32], "g5", 0)),
            "audit_invalid_argument",
        ),
        (
            "a hash that is not its own",
            tamper(&|e| e.entry_hash = vec![1; 32]),
            "audit_chain_integrity",
        ),
        (
            "a short hash",
            tamper(&|e| e.entry_hash = vec![1; 3]),
            "audit_invalid_argument",
        ),
        (
            "a stranger's key",
            seal(
                "audit-stranger",
                plain("t1", 5, &all[3].entry_hash, "g6", 0),
            ),
            "audit_signature",
        ),
        (
            "an id that is there",
            seal(seed, plain("t1", 5, &all[3].entry_hash, "e0", 0)),
            "audit_conflict",
        ),
    ] {
        let r = side.record(e.clone()).await;
        assert_eq!(kind(&r), want, "{name}: {what}");
        let r = side.claim([3; 32], e, "x".into()).await;
        assert_ne!(kind(&r), "ok", "{name}: {what}, as a claim");
    }
    assert_eq!(
        side.position("t1").await.unwrap().next_sequence_number,
        5,
        "{name}"
    );

    // the list: the later first, and by the id where the times are equal
    let page = side.list(no_filter("t1"), None, 10).await.unwrap();
    let ids: Vec<_> = page.items.iter().map(|e| e.entry_id.as_str()).collect();
    assert_eq!(ids, ["e3", "e1", "e2", "e0"], "{name}");
    assert!(page.next_cursor.is_none(), "{name}");
    let first = side.list(no_filter("t1"), None, 3).await.unwrap();
    let cursor = first.next_cursor.clone().expect("a full page has a cursor");
    let rest = side.list(no_filter("t1"), Some(cursor), 3).await.unwrap();
    assert_eq!(
        rest.items
            .iter()
            .map(|e| e.entry_id.as_str())
            .collect::<Vec<_>>(),
        ["e0"],
        "{name}"
    );
    let mut f = no_filter("t1");
    f.action_type = Some("nothing".into());
    assert!(
        side.list(f, None, 5).await.unwrap().items.is_empty(),
        "{name}"
    );
    let mut f = no_filter("t1");
    f.recorded_after = Some(base() + Duration::seconds(1));
    assert_eq!(
        side.list(f, None, 5).await.unwrap().items.len(),
        2,
        "{name}"
    );
    assert_eq!(
        kind(&side.list(no_filter(""), None, 5).await),
        "audit_invalid_argument",
        "{name}"
    );
    assert_eq!(
        kind(&side.list(no_filter("t1"), None, 0).await),
        "audit_invalid_argument",
        "{name}"
    );
    assert_eq!(
        kind(&side.list(no_filter("t1"), None, 10_001).await),
        "audit_invalid_argument",
        "{name}"
    );
    let odd = AuditCursor {
        version: "v2".into(),
        last_ts: base(),
        last_id: "x".into(),
    };
    assert_eq!(
        kind(&side.list(no_filter("t1"), Some(odd), 5).await),
        "audit_invalid_argument",
        "{name}"
    );
    let none_yet = AuditCursor {
        version: "v1".into(),
        last_ts: base(),
        last_id: String::new(),
    };
    assert_eq!(
        side.list(no_filter("t1"), Some(none_yet), 10)
            .await
            .unwrap()
            .items
            .len(),
        4,
        "{name}"
    );
}

/// What a tampered entry can be made of: the next entry of `all`, not signed.
fn next_unsealed(all: &[AuditEntry]) -> AuditEntry {
    let last = all.last().unwrap();
    plain(
        "t1",
        last.sequence_number + 1,
        &last.entry_hash,
        "tampered",
        0,
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn the_chain_is_the_same_on_both() {
    on_both(the_chain).await;
}

/// A claim, and what it refuses.
async fn the_claims(side: Side, name: &'static str) {
    let seed = "audit-claims";
    put_actor(&side, seed).await;
    let e = next(&side, seed, "c1", "k0", 0).await;
    let stored = side.claim([1; 32], e.clone(), "w".into()).await.unwrap();
    assert!(
        matches!(&stored, ClaimResult::Stored(r) if r.entry_id == "k0" && r.sequence_number == 1),
        "{name}"
    );
    // the same claim again, also with another entry: the first stands, and nothing is written
    let again = next(&side, seed, "c1", "k1", 1).await;
    let claimed = side
        .claim([1; 32], again.clone(), "w".into())
        .await
        .unwrap();
    assert!(
        matches!(&claimed, ClaimResult::AlreadyClaimed(r) if r.entry_id == "k0"),
        "{name}"
    );
    assert_eq!(
        side.position("c1").await.unwrap().next_sequence_number,
        2,
        "{name}"
    );
    // another hash, and the chain's rules
    let stored = side.claim([2; 32], again, "w".into()).await.unwrap();
    assert!(
        matches!(&stored, ClaimResult::Stored(r) if r.sequence_number == 2),
        "{name}"
    );
    let gap = seal(seed, plain("c1", 9, &[1; 32], "k2", 0));
    assert_eq!(
        kind(&side.claim([3; 32], gap, "w".into()).await),
        "audit_chain_integrity",
        "{name}"
    );
    let dup_id = next(&side, seed, "c1", "k0", 2).await;
    assert_eq!(
        kind(&side.claim([4; 32], dup_id, "w".into()).await),
        "audit_conflict",
        "{name}"
    );
    // an entry that was written without a claim is no claim
    let plain_one = next(&side, seed, "c1", "k3", 2).await;
    side.record(plain_one).await.unwrap();
    assert_eq!(
        side.verify("c1", 1, None).await.unwrap().outcome,
        ChainVerifyOutcome::Ok,
        "{name}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn claims_are_the_same_on_both() {
    on_both(the_claims).await;
}

/// The entries of one correlation id.
async fn correlations(side: Side, name: &'static str) {
    let seed = "audit-corr";
    put_actor(&side, seed).await;
    for (n, corr) in [Some("c-a"), None, Some("c-a"), Some("c-b")]
        .into_iter()
        .enumerate()
    {
        let p = side.position("r1").await.unwrap();
        let mut e = plain(
            "r1",
            p.next_sequence_number,
            &p.prev_hash,
            &format!("r{n}"),
            i64::from(n as i32 % 2),
        );
        if let Some(c) = corr {
            e.payload = serde_json::json!({ "correlation_id": c });
        }
        // a number is no text: it does not match
        if n == 1 {
            e.payload = serde_json::json!({ "correlation_id": 5 });
        }
        side.record(seal(seed, e)).await.unwrap();
    }
    let q = |limit| CorrelationQuery {
        limit,
        ..CorrelationQuery::default()
    };
    let ids = |v: Vec<AuditEntry>| v.into_iter().map(|e| e.entry_id).collect::<Vec<_>>();
    assert_eq!(
        ids(side.query("r1", "c-a", q(10)).await.unwrap()),
        ["r2", "r0"],
        "{name}"
    );
    assert_eq!(
        ids(side.query("r1", "c-a", q(1)).await.unwrap()),
        ["r2"],
        "{name}"
    );
    assert_eq!(
        ids(side.query("r1", "c-b", q(0)).await.unwrap()),
        ["r3"],
        "{name}"
    );
    assert!(
        side.query("r1", "5", q(10)).await.unwrap().is_empty(),
        "{name}"
    );
    assert!(
        side.query("r1", "", q(10)).await.unwrap().is_empty(),
        "{name}"
    );
    assert!(
        side.query("other", "c-a", q(10)).await.unwrap().is_empty(),
        "{name}"
    );
    assert_eq!(
        kind(&side.query("", "c-a", q(10)).await),
        "audit_invalid_argument",
        "{name}"
    );
    // both ends count: r0 and r2 stand at the base instant, r1 (no id) one second later
    for (start, end, want) in [
        (Some(0), None, vec!["r2", "r0"]),
        (Some(1), None, vec![]),
        (None, Some(0), vec!["r2", "r0"]),
        (None, Some(-1), vec![]),
    ] {
        let window = CorrelationQuery {
            time_window_start: start.map(|s| base() + Duration::seconds(s)),
            time_window_end: end.map(|s| base() + Duration::seconds(s)),
            ..q(10)
        };
        assert_eq!(
            ids(side.query("r1", "c-a", window).await.unwrap()),
            want,
            "{name} {start:?} {end:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn correlations_are_the_same_on_both() {
    on_both(correlations).await;
}

/// The heads: none where no signer was told, then one for each entry, over a tree that both stores work out alike.
async fn heads(side: Side, name: &'static str) {
    let seed = "audit-heads-scene";
    put_actor(&side, seed).await;
    assert!(side.sth("h1").await.unwrap().is_none(), "{name}");
    assert_eq!(
        kind(&side.sth("").await),
        "audit_invalid_argument",
        "{name}"
    );
    // without a signer there is no leaf and no head
    side.record(next(&side, seed, "h1", "n0", 0).await)
        .await
        .unwrap();
    assert!(side.sth("h1").await.unwrap().is_none(), "{name}");
    side.sign_heads(signer());
    let mut roots = vec![];
    for n in 1..=9 {
        side.record(next(&side, seed, "h1", &format!("n{n}"), n).await)
            .await
            .unwrap();
        roots.push(side.sth("h1").await.unwrap().expect("a head"));
    }
    let sizes: Vec<_> = roots.iter().map(|r| r.0).collect();
    assert_eq!(sizes, [1, 2, 3, 4, 5, 6, 7, 8, 9], "{name}");
    assert!(roots.iter().all(|r| r.2 == "tenant:h1"), "{name}");
    // another tenant has a tree of its own
    side.record(next(&side, seed, "h2", "m0", 0).await)
        .await
        .unwrap();
    let other = side.sth("h2").await.unwrap().unwrap();
    assert_eq!(other.0, 1, "{name}");
    assert_ne!(other.1, roots[0].1, "{name}");
    // a claim that was stored has a leaf, and one that was not has none
    let e = next(&side, seed, "h2", "m1", 1).await;
    side.claim([7; 32], e, "w".into()).await.unwrap();
    assert_eq!(side.sth("h2").await.unwrap().unwrap().0, 2, "{name}");
    let e = next(&side, seed, "h2", "m2", 2).await;
    side.claim([7; 32], e, "w".into()).await.unwrap();
    assert_eq!(side.sth("h2").await.unwrap().unwrap().0, 2, "{name}");
    // the root of each size is worked out the same on both
    let trace: Vec<String> = roots
        .iter()
        .map(|r| hex::encode(r.1))
        .chain([hex::encode(other.1)])
        .collect();
    ROOTS.lock().unwrap().insert(name, trace.join("\n"));
}

/// What each store worked out in `heads`, by its name. Kept in memory: a file in a shared folder would be written by two runs at once.
static ROOTS: std::sync::Mutex<std::collections::BTreeMap<&'static str, String>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());

#[tokio::test(flavor = "multi_thread")]
async fn heads_are_the_same_on_both() {
    // the entries are sealed by the same key, with the same times: the leaves and so the roots are the same
    on_both(heads).await;
    let of = |name: &str| ROOTS.lock().unwrap().get(name).cloned().unwrap();
    let (a, b) = (of("sqlite"), of("ceg"));
    assert_eq!(a.lines().count(), 10);
    // the entry ids and the chain differ by their signatures' hashes only where a signature is random; the roots are over the canonical bytes
    assert_eq!(a, b, "the roots of the trees");
}

/// Two writers that ask for the same place: one gets it, and the other is told that it lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_writers_never_get_the_same_place() {
    let seed = "audit-race";
    for side in [Side::sqlite().await, Side::ceg().await] {
        let side = Arc::new(side);
        put_actor(&side, seed).await;
        side.record(next(&side, seed, "w", "base", 0).await)
            .await
            .unwrap();
        // eight writers read the same position, and each writes its own entry there
        let p = side.position("w").await.unwrap();
        let mut tasks = vec![];
        for n in 0..8 {
            let e = seal(
                seed,
                plain(
                    "w",
                    p.next_sequence_number,
                    &p.prev_hash,
                    &format!("w{n}"),
                    1,
                ),
            );
            let side = side.clone();
            tasks.push(tokio::spawn(async move {
                if n % 2 == 0 {
                    side.record(e).await.map(|()| "stored")
                } else {
                    side.claim([n; 32], e, "w".into()).await.map(|_| "claimed")
                }
            }));
        }
        let mut won = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(_) => won += 1,
                Err(e) => assert_eq!(e.kind(), "audit_chain_integrity"),
            }
        }
        assert_eq!(won, 1, "one writer gets the place");
        assert_eq!(side.position("w").await.unwrap().next_sequence_number, 3);
        let walk = side.verify("w", 1, None).await.unwrap();
        assert_eq!(
            (walk.entries_walked, walk.outcome),
            (2, ChainVerifyOutcome::Ok)
        );

        // the same claim by eight at once: one stores, the others find it
        let e = next(&side, seed, "w2", "same", 0).await;
        let mut tasks = vec![];
        for _ in 0..8 {
            let (side, e) = (side.clone(), e.clone());
            tasks.push(tokio::spawn(async move {
                side.claim([9; 32], e, "w".into()).await.unwrap()
            }));
        }
        let mut stored = 0;
        for t in tasks {
            stored += usize::from(matches!(t.await.unwrap(), ClaimResult::Stored(_)));
        }
        assert_eq!(stored, 1);
    }
}

/// A chain that SQLite wrote is written here in order, verifies, and goes on, with the same tree.
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_of_sqlite_goes_on_here() {
    let (old, new, seed) = (Side::sqlite().await, Side::ceg().await, "audit-carried");
    for s in [&old, &new] {
        put_actor(s, seed).await;
        s.sign_heads(signer());
    }
    for n in 0..6 {
        old.record(next(&old, seed, "m", &format!("m{n}"), n).await)
            .await
            .unwrap();
    }
    // read it page by page, as a host would, and write it in order
    let (mut got, mut cursor) = (vec![], None);
    loop {
        let page = old.list(no_filter("m"), cursor, 4).await.unwrap();
        got.extend(page.items);
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    got.sort_by_key(|e| e.sequence_number);
    assert_eq!(got.len(), 6);
    for e in got {
        new.record(e).await.unwrap();
    }
    let (a, b) = (
        old.verify("m", 1, None).await.unwrap(),
        new.verify("m", 1, None).await.unwrap(),
    );
    assert_eq!(
        (a.outcome.clone(), a.entries_walked),
        (ChainVerifyOutcome::Ok, 6)
    );
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
    assert_eq!(
        old.position("m").await.unwrap(),
        new.position("m").await.unwrap()
    );
    // and on: the next entry is made from the position that the new store gives, and the old one takes it too
    let e = next(&new, seed, "m", "m6", 6).await;
    new.record(e.clone()).await.unwrap();
    old.record(e).await.unwrap();
    assert_eq!(new.verify("m", 1, None).await.unwrap().entries_walked, 7);
    assert_eq!(
        old.sth("m").await.unwrap().unwrap().1,
        new.sth("m").await.unwrap().unwrap().1
    );
}

/// What was written is there after the store was closed and opened again, and the chain goes on.
#[tokio::test(flavor = "multi_thread")]
async fn the_chain_is_there_after_a_reopen() {
    let (folder, seed) = (tempfile::tempdir().unwrap(), "audit-reopen");
    let path = folder.path().join("store");
    let expected;
    {
        let side = Side::Ceg(Arc::new(CegBackend::open(&path).await.unwrap()));
        put_actor(&side, seed).await;
        side.sign_heads(signer());
        for n in 0..3 {
            side.record(next(&side, seed, "o", &format!("o{n}"), n).await)
                .await
                .unwrap();
        }
        let e = next(&side, seed, "o", "o3", 3).await;
        side.claim([5; 32], e, "w".into()).await.unwrap();
        expected = (
            side.position("o").await.unwrap(),
            side.sth("o").await.unwrap(),
        );
        assert_eq!(side.accord_key("k", "AAAA").await, "Ok(Registered)");
    }
    let side = Side::Ceg(Arc::new(CegBackend::open(&path).await.unwrap()));
    assert_eq!(
        (
            side.position("o").await.unwrap(),
            side.sth("o").await.unwrap()
        ),
        expected
    );
    assert_eq!(side.verify("o", 1, None).await.unwrap().entries_walked, 4);
    // the claim is still a claim
    let e = next(&side, seed, "o", "o4", 4).await;
    assert!(
        matches!(side.claim([5; 32], e, "w".into()).await.unwrap(), ClaimResult::AlreadyClaimed(r) if r.entry_id == "o3")
    );
    assert_eq!(side.accord_key("k", "AAAA").await, "Ok(AlreadyRegistered)");
    side.sign_heads(signer());
    side.record(next(&side, seed, "o", "o5", 5).await)
        .await
        .unwrap();
    assert_eq!(side.sth("o").await.unwrap().unwrap().0, 5);
}

/// More entries than a page are walked, and the walk breaks where the chain does.
#[tokio::test(flavor = "multi_thread")]
async fn a_long_chain_is_walked_in_pages() {
    let (side, seed) = (Side::ceg().await, "audit-long");
    put_actor(&side, seed).await;
    for n in 0..300 {
        side.record(next(&side, seed, "long", &format!("l{n}"), n % 7).await)
            .await
            .unwrap();
    }
    let v = side.verify("long", 1, None).await.unwrap();
    assert_eq!(
        (v.entries_walked, v.to_sequence, v.outcome),
        (300, 300, ChainVerifyOutcome::Ok)
    );
    let v = side.verify("long", 250, Some(290)).await.unwrap();
    assert_eq!((v.entries_walked, v.outcome), (41, ChainVerifyOutcome::Ok));
    // a link that is broken at the first entry of the second page is found: the page begins with the entry before it
    side.break_link("long", 257).await;
    let v = side.verify("long", 1, None).await.unwrap();
    assert!(
        matches!(
            v.outcome,
            ChainVerifyOutcome::Break {
                at_sequence: 257,
                reason: ciris_persist::audit::types::ChainBreakReason::PrevHashMismatch,
                ..
            }
        ),
        "{v:?}"
    );
}

/// The Agent's status call: the tenants that have a chain, in SQLite's order, and then each chain walked. Two tenants, one of
/// them broken: it says which, and where.
#[tokio::test(flavor = "multi_thread")]
async fn every_chain_is_walked_and_the_broken_one_is_named() {
    let mut said = vec![];
    for side in [Side::sqlite().await, Side::ceg().await] {
        let seed = "audit-all";
        put_actor(&side, seed).await;
        assert_eq!(side.tenants().await.unwrap(), Vec::<String>::new());
        // the names are not written in their order
        for (tenant, id) in [("zed", "z"), ("alpha", "a"), ("mid", "m")] {
            for n in 1..=3 {
                side.record(next(&side, seed, tenant, &format!("{id}{n}"), n).await)
                    .await
                    .unwrap();
            }
        }
        assert_eq!(side.tenants().await.unwrap(), ["alpha", "mid", "zed"]);
        assert_eq!(side.verify_all().await.unwrap(), (9, vec![]));
        side.break_link("mid", 2).await;
        said.push(side.verify_all().await.unwrap());
    }
    assert_eq!(said[0], said[1]);
    assert_eq!(said[0].1, [("mid".to_owned(), 2)]);
}

/// A tenant of which no entry can be read has no name to give: the list serves the rest, and says that it may lack one. The walk of
/// a chain names the entry that cannot be read as a break.
#[tokio::test(flavor = "multi_thread")]
async fn a_tenant_with_no_entry_to_read_is_counted_and_not_an_error() {
    let (side, seed) = (Side::ceg().await, "audit-damaged");
    put_actor(&side, seed).await;
    for tenant in ["ta", "tb"] {
        side.record(next(&side, seed, tenant, &format!("{tenant}1"), 1).await)
            .await
            .unwrap();
    }
    assert_eq!(side.tenants().await.unwrap(), ["ta", "tb"]);
    spoil(&side, "AUDIT").await;
    assert_eq!(side.tenants().await.unwrap(), Vec::<String>::new());
    let Side::Ceg(b) = &side else { unreachable!() };
    let said = b.news().answers;
    assert!(said
        .iter()
        .any(|a| a.read == "audit_tenants" && a.given > 0));
    // the walk names the entry that cannot be read as a break
    let v = side.verify("ta", 1, None).await.unwrap();
    assert!(
        matches!(
            v.outcome,
            ChainVerifyOutcome::Break {
                at_sequence: 1,
                reason: ciris_persist::audit::types::ChainBreakReason::EntryHashMismatch,
                ..
            }
        ),
        "{v:?}"
    );
}

/// Spoil every record of a space of the new store, so that none can be read.
async fn spoil(side: &Side, space: &str) {
    let Side::Ceg(b) = side else { unreachable!() };
    let t = b.for_tests();
    for key in t.fact_keys(space).await.unwrap() {
        t.put_fact(space, &key, b"{not a record").await.unwrap();
    }
}

/// A key that cannot be read is no key that was never registered: it is not registered anew, and a rotation is not missed.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_accord_key_is_not_none_registered() {
    let side = Side::ceg().await;
    assert_eq!(side.accord_key("k", "AAAA").await, "Ok(Registered)");
    spoil(&side, "ACCORD_KEYS").await;
    let said = side.accord_key("k", "BBBB").await;
    assert!(said.starts_with("Err"), "{said}");
    // the same key given again writes the record anew, and then it is there as it was
    assert_eq!(side.accord_key("k", "AAAA").await, "Ok(Registered)");
    assert_eq!(side.accord_key("k", "AAAA").await, "Ok(AlreadyRegistered)");
    assert!(side
        .accord_key("k", "BBBB")
        .await
        .contains("RotationCollision"));
    // another key is no matter of it
    assert_eq!(side.accord_key("other", "CCCC").await, "Ok(Registered)");
}

/// The chain's next place, where its last entry cannot be read: the end of the chain is a fact of its own, and the chain goes on from
/// it. Where that is gone too there is no place to give, and the error is not the first place of a chain.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_last_entry_goes_on_from_the_end_fact() {
    let (side, seed) = (Side::ceg().await, "audit-tail");
    put_actor(&side, seed).await;
    let mut hash = vec![];
    for n in 1..=2 {
        let e = next(&side, seed, "t", &format!("e{n}"), n).await;
        hash = e.entry_hash.clone();
        side.record(e).await.unwrap();
    }
    assert_eq!(side.position("t").await.unwrap().next_sequence_number, 3);
    spoil(&side, "AUDIT").await;
    let p = side.position("t").await.unwrap();
    assert_eq!((p.next_sequence_number, p.prev_hash.to_vec()), (3, hash));
    // a chain beside it is no matter of it
    assert_eq!(
        side.position("other").await.unwrap().next_sequence_number,
        1
    );
    // the end's fact is gone too: no place is given, and none is taken for the first
    let Side::Ceg(b) = &side else { unreachable!() };
    let t = b.for_tests();
    for key in t.fact_keys("AUDIT_LISTED").await.unwrap() {
        if key.len() == 32 && key[0] == 6 {
            t.delete_fact("AUDIT_LISTED", &key).await.unwrap();
        }
    }
    side.position("t").await.expect_err("no position");
    let again = plain("t", 1, &GENESIS_PREV_HASH, "again", 5);
    side.record(seal(seed, again))
        .await
        .expect_err("not written as a first entry");
    let claim = seal(seed, plain("t", 1, &GENESIS_PREV_HASH, "again2", 6));
    side.claim([9; 32], claim, "w".into())
        .await
        .expect_err("not claimed as a first entry");
}

/// The time of a key's registration is as `CURRENT_TIMESTAMP` writes it: whole seconds, cut and not rounded, a space between the
/// day and the hour. The clock is in the test's hands.
#[tokio::test(flavor = "multi_thread")]
async fn an_accord_key_has_its_time_cut_to_the_second() {
    use ciris_persist::host::clock::{install, FixedClock};
    let at = Utc.with_ymd_and_hms(2031, 5, 6, 7, 8, 9).unwrap() + Duration::microseconds(987_654);
    install(std::sync::Arc::new(FixedClock::new(at)));
    let side = Side::ceg().await;
    assert_eq!(side.accord_key("k", "AAAA").await, "Ok(Registered)");
    let Side::Ceg(b) = &side else { unreachable!() };
    let t = b.for_tests();
    let key = t.fact_keys("ACCORD_KEYS").await.unwrap().remove(0);
    let row: serde_json::Value =
        serde_json::from_slice(&t.fact("ACCORD_KEYS", &key).await.unwrap().unwrap()).unwrap();
    assert_eq!(row["created_at"], "2031-05-06 07:08:09");
    // and the same form as SQLite's
    let sqlite = Side::sqlite().await;
    sqlite.accord_key("k", "AAAA").await;
    let Side::Sqlite(b) = &sqlite else {
        unreachable!()
    };
    let theirs: String =
        b.0.conn_handle()
            .lock()
            .query_row("SELECT created_at FROM accord_public_keys", [], |r| {
                r.get(0)
            })
            .unwrap();
    assert_eq!((theirs.len(), theirs.as_bytes()[10]), (19, b' '));
}

/// A list with a time bound starts and stops at the bounds, and pages of it are the same on both stores: a bound that is the time of
/// an entry, one before the chain, one after it, and a cursor inside.
#[tokio::test(flavor = "multi_thread")]
async fn time_bounds_are_the_same_on_both() {
    let mut said = vec![];
    for side in [Side::sqlite().await, Side::ceg().await] {
        let seed = "audit-bounds";
        put_actor(&side, seed).await;
        for n in 0..30 {
            side.record(next(&side, seed, "tb", &format!("b{n:02}"), n).await)
                .await
                .unwrap();
        }
        let mut seen = vec![];
        let bounds = [-5, 0, 5, 29, 100];
        for after in [None].into_iter().chain(bounds.iter().map(Some)) {
            for before in [None].into_iter().chain(bounds.iter().map(Some)) {
                let mut f = no_filter("tb");
                f.recorded_after = after.map(|s| base() + Duration::seconds(*s));
                f.recorded_before = before.map(|s| base() + Duration::seconds(*s));
                let mut cursor = None;
                let mut ids = vec![];
                loop {
                    let page = side.list(f.clone(), cursor, 7).await.unwrap();
                    ids.extend(page.items.iter().map(|e| e.entry_id.clone()));
                    cursor = page.next_cursor;
                    if cursor.is_none() {
                        break;
                    }
                }
                seen.push((after.copied(), before.copied(), ids));
            }
        }
        said.push(seen);
    }
    assert_eq!(said[0], said[1]);
    // the window that is both bounds at one entry is that entry alone
    let one = said[1]
        .iter()
        .find(|(a, b, _)| (*a, *b) == (Some(5), Some(5)))
        .unwrap();
    assert_eq!(one.2, ["b05"]);
}

/// A list and a walk beside a writer see the chain as it was at some moment: none is left out, and none twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_beside_a_writer_leaves_none_out() {
    let (side, seed) = (Side::ceg().await, "audit-beside");
    put_actor(&side, seed).await;
    let side = std::sync::Arc::new(side);
    for n in 0..20 {
        side.record(next(&side, seed, "bw", &format!("w{n:03}"), n % 5).await)
            .await
            .unwrap();
    }
    let writer = {
        let side = side.clone();
        tokio::spawn(async move {
            for n in 20..120 {
                let e = next(&side, seed, "bw", &format!("w{n:03}"), n % 5).await;
                side.record(e).await.unwrap();
            }
        })
    };
    while !writer.is_finished() {
        let page = side.list(no_filter("bw"), None, 10_000).await.unwrap();
        let mut ids: Vec<_> = page.items.iter().map(|e| e.entry_id.clone()).collect();
        let all = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), all, "an entry twice");
        // what was written before the list began is all there
        assert!((0..20).all(|n| ids.contains(&format!("w{n:03}"))));
        let v = side.verify("bw", 1, None).await.unwrap();
        assert_eq!(v.outcome, ChainVerifyOutcome::Ok);
    }
    writer.await.unwrap();
    let v = side.verify("bw", 1, None).await.unwrap();
    assert_eq!((v.entries_walked, v.outcome), (120, ChainVerifyOutcome::Ok));
}

/// The check that a host asks for every chain at once, as a door of the engine: what it walks on this store is the chains that
/// `audit_tenants` names, and a break in one of them reaches the caller, with the chain's name and the number. The signer of the
/// heads is set by opening the engine alone: a chain written through it has its heads.
#[tokio::test(flavor = "multi_thread")]
async fn a_break_reaches_the_caller_of_the_engines_check() {
    use ciris_keyring::MlDsa65SoftwareSigner;
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x52; 32], "audit-check").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x52; 32]),
        "audit-check".into(),
        Some(Arc::new(mldsa)),
        Some("audit-check".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer, "ceg::memory:")
        .await
        .expect("engine");
    let BackendDispatch::Ceg(b) = engine.backend() else {
        panic!("not the CEG store");
    };
    let side = Side::Ceg(b.clone());
    let seed = "audit-check-actor";
    put_actor(&side, seed).await;
    for tenant in ["fine", "spoiled"] {
        for n in 1..=3 {
            side.record(next(&side, seed, tenant, &format!("{tenant}{n}"), n).await)
                .await
                .unwrap();
        }
    }
    let all = engine.audit_verify_all_chains().await.expect("walked");
    assert_eq!(
        (all.tenants_checked, all.total_entries_walked, all.all_ok),
        (2, 6, true)
    );
    assert!(all.breaks.is_empty());
    // the engine's own signer signed the heads, with nobody's help
    let (size, ..) = side.sth("fine").await.unwrap().expect("a head");
    assert_eq!(size, 3);
    side.break_link("spoiled", 2).await;
    let all = engine.audit_verify_all_chains().await.expect("walked");
    assert!(!all.all_ok);
    assert_eq!(all.tenants_checked, 2);
    assert_eq!(all.breaks.len(), 1);
    assert_eq!(all.breaks[0].tenant_id, "spoiled");
    assert_eq!(all.breaks[0].at_sequence, 2);
}

/// A chain that takes no more entries is named in the news, and a host lets it go on with one entry of the store's own, over what was
/// lost. The walk gives a break at that entry for ever, and goes on behind it; the other chains are not touched.
#[tokio::test(flavor = "multi_thread")]
async fn a_shut_chain_goes_on_with_a_bridge_that_is_a_break_for_ever() {
    use ciris_keyring::MlDsa65SoftwareSigner;
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x55; 32], "audit-bridge").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x55; 32]),
        "audit-bridge".into(),
        Some(Arc::new(mldsa)),
        Some("audit-bridge".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "ceg::memory:")
        .await
        .expect("engine");
    let BackendDispatch::Ceg(b) = engine.backend() else {
        panic!("not the CEG store");
    };
    let side = Side::Ceg(b.clone());
    // the node's own key is known here, as a key that signs entries
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    // it covers now, for a time that a key record may have
    let asserted = (Utc::now().timestamp_millis() - 86_400_000) as u64;
    let record = ciris_persist::federation::edition2::emit::key_record_draft(
        &key,
        &["agent"],
        asserted,
        Some(asserted + 200 * 86_400_000),
        None,
    )
    .expect("record");
    let signed = engine.sign_draft(&record).await.expect("signed");
    put_statement(side.dir(), &signed, None, INGEST_TIER)
        .await
        .unwrap();
    let seed = "audit-bridge-actor";
    put_actor(&side, seed).await;
    for tenant in ["t", "beside"] {
        for n in 1..=6 {
            side.record(next(&side, seed, tenant, &format!("{tenant}{n}"), n).await)
                .await
                .unwrap();
        }
    }
    // the tree and the end's fact are the witnesses of the end: the tree is gone, and the end says another hash than the last entry
    let t = b.for_tests();
    for space in [
        "AUDIT_LEAVES_LISTED",
        "AUDIT_LEAVES",
        "AUDIT_HEADS_LISTED",
        "AUDIT_HEADS",
    ] {
        for key in t.fact_keys(space).await.unwrap() {
            t.delete_fact(space, &key).await.unwrap();
        }
    }
    let ends: Vec<_> = t
        .fact_keys("AUDIT_LISTED")
        .await
        .unwrap()
        .into_iter()
        .filter(|k| k.len() == 32 && k[0] == 6)
        .collect();
    assert_eq!(ends.len(), 2);
    let all_tenants = b.audit_tenants().await.unwrap();
    assert_eq!(all_tenants, ["beside", "t"]);
    // both chains get an end that says another hash than their last entry
    for end in &ends {
        let mut value = 6_i64.to_be_bytes().to_vec();
        value.extend_from_slice(&[0x99; 32]);
        t.put_fact("AUDIT_LISTED", end, &value).await.unwrap();
    }
    side.position("t").await.expect_err("shut");
    side.position("beside").await.expect_err("shut");
    let shut = b.news().chains_shut;
    assert_eq!(
        shut.iter()
            .map(|c| c.tenant_id.as_str())
            .collect::<Vec<_>>(),
        ["beside", "t"]
    );
    // nothing to be done with a number that is known of
    engine
        .audit_chain_go_on_after_loss("t", Some(6), "lost")
        .await
        .expect_err("not after what is known");
    engine
        .audit_chain_go_on_after_loss("t", Some(9), "  ")
        .await
        .expect_err("it says what was lost");
    let bridge = engine
        .audit_chain_go_on_after_loss("t", Some(9), "the last stretch of the log")
        .await
        .expect("bridged");
    assert_eq!(
        (bridge.sequence_number, bridge.prior_sequence),
        (9, Some(6))
    );
    assert_eq!(bridge.why, ChainShutWhy::EndAndLastEntryDisagree);
    // a sentence that is too long, or has a control character, is refused
    engine
        .audit_chain_go_on_after_loss("beside", None, &"x".repeat(1001))
        .await
        .expect_err("too long");
    engine
        .audit_chain_go_on_after_loss("beside", None, "a\nb")
        .await
        .expect_err("a control character");
    // no number: the store takes the first that was never given
    let other = engine
        .audit_chain_go_on_after_loss("beside", None, "the same")
        .await
        .expect("bridged without a number");
    assert_eq!(other.sequence_number, 7);
    assert!(shut_names(b).is_empty(), "both chains are open");
    // the chain goes on from the bridge
    let p = side.position("t").await.unwrap();
    assert_eq!(p.next_sequence_number, 10);
    assert_eq!(hex::encode(p.prev_hash), bridge.entry_hash);
    side.record(next(&side, seed, "t", "t10", 1).await)
        .await
        .unwrap();
    // a break at the bridge, with the entries behind it walked
    let v = side.verify("t", 1, None).await.unwrap();
    let ChainVerifyOutcome::Break {
        at_sequence,
        detail,
        ..
    } = &v.outcome
    else {
        panic!("a bridge is a break: {v:?}");
    };
    assert_eq!(*at_sequence, 9);
    assert!(detail.contains("the last stretch of the log"), "{detail}");
    assert_eq!(v.entries_walked, 8);
    // and the host's own check names it
    let all = engine.audit_verify_all_chains().await.expect("walked");
    assert!(!all.all_ok);
    // the bridge is a break of its own kind, at its entry
    let mine = all.breaks.iter().find(|b| b.tenant_id == "t").unwrap();
    assert_eq!(
        (mine.at_sequence, mine.kind),
        (9, ciris_persist::engine::AuditSelfBreakKind::BridgeOverLoss)
    );
    // a walk that begins behind it does not meet it
    let behind = side.verify("t", 10, None).await.unwrap();
    assert_eq!(behind.outcome, ChainVerifyOutcome::Ok);
    // a second break behind the bridge is a new break of the ordinary kind, and is met before the bridge's own
    for n in [11, 12] {
        side.record(next(&side, seed, "t", &format!("t{n}"), 1).await)
            .await
            .unwrap();
    }
    side.break_link("t", 12).await;
    let all = engine.audit_verify_all_chains().await.expect("walked");
    let mine = all.breaks.iter().find(|b| b.tenant_id == "t").unwrap();
    assert_eq!(
        (mine.at_sequence, mine.kind),
        (12, ciris_persist::engine::AuditSelfBreakKind::Break)
    );
    // a chain that takes entries needs no bridge
    engine
        .audit_chain_go_on_after_loss("t", Some(20), "again")
        .await
        .expect_err("it takes entries");
}

/// A chain that was found shut is named at the next start, and a bridge ends its mark.
#[tokio::test(flavor = "multi_thread")]
async fn a_shut_chain_is_named_at_the_next_start() {
    use ciris_keyring::MlDsa65SoftwareSigner;
    let folder = tempfile::tempdir().unwrap();
    let address = format!("ceg://{}/store", folder.path().display());
    let signer = || {
        let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x56; 32], "audit-restart").unwrap();
        Arc::new(LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x56; 32]),
            "audit-restart".into(),
            Some(Arc::new(mldsa)),
            Some("audit-restart".into()),
        ))
    };
    let seed = "audit-restart-actor";
    {
        let engine = Engine::with_signer_pre_genesis(signer(), &address)
            .await
            .expect("engine");
        let BackendDispatch::Ceg(b) = engine.backend() else {
            panic!("not the CEG store");
        };
        let side = Side::Ceg(b.clone());
        put_actor(&side, seed).await;
        for n in 1..=4 {
            side.record(next(&side, seed, "t", &format!("t{n}"), n).await)
                .await
                .unwrap();
        }
        let t = b.for_tests();
        for space in [
            "AUDIT_LEAVES_LISTED",
            "AUDIT_LEAVES",
            "AUDIT_HEADS_LISTED",
            "AUDIT_HEADS",
        ] {
            for key in t.fact_keys(space).await.unwrap() {
                t.delete_fact(space, &key).await.unwrap();
            }
        }
        for end in t
            .fact_keys("AUDIT_LISTED")
            .await
            .unwrap()
            .into_iter()
            .filter(|k| k.len() == 32 && k[0] == 6)
        {
            let mut value = 4_i64.to_be_bytes().to_vec();
            value.extend_from_slice(&[0x99; 32]);
            t.put_fact("AUDIT_LISTED", &end, &value).await.unwrap();
        }
        // the first refusal of a writer writes the mark down
        side.position("t").await.expect_err("shut");
        side.record(seal(seed, plain("t", 5, &[9; 32], "t5", 5)))
            .await
            .expect_err("shut");
        assert_eq!(shut_names(b), ["t"]);
    }
    // the next start names it before anybody writes
    let engine = Engine::with_signer_pre_genesis(signer(), &address)
        .await
        .expect("engine");
    let BackendDispatch::Ceg(b) = engine.backend() else {
        panic!("not the CEG store");
    };
    let shut = b.news().chains_shut;
    assert_eq!(shut.len(), 1);
    assert_eq!(
        (
            shut[0].tenant_id.as_str(),
            shut[0].why,
            shut[0].next_sequence
        ),
        ("t", ChainShutWhy::EndAndLastEntryDisagree, 5)
    );
    // a chain that takes entries has no bridge, and no number that is known of is given
    engine
        .audit_chain_go_on_after_loss("nobody", None, "no chain")
        .await
        .expect_err("not shut");
    engine
        .audit_chain_go_on_after_loss("t", Some(3), "too low")
        .await
        .expect_err("a number that was given");
    // the node's own key is not held here: the bridge cannot be checked
    engine
        .audit_chain_go_on_after_loss("t", None, "no key record")
        .await
        .expect_err("no key record");
    drop(engine);
    // the mark is kept until a bridge is written
    let engine = Engine::with_signer_pre_genesis(signer(), &address)
        .await
        .expect("engine");
    let BackendDispatch::Ceg(b) = engine.backend() else {
        panic!("not the CEG store");
    };
    assert_eq!(shut_names(b), ["t"]);
}

fn shut_names(b: &CegBackend) -> Vec<String> {
    b.news()
        .chains_shut
        .into_iter()
        .map(|c| c.tenant_id)
        .collect()
}

/// **A measure**, run by hand (`--run-ignored all`, with the output shown): what an append, a head and the walk of the whole chain cost
/// with 100,000 entries. An append is timed in blocks of 10,000, so that the cost of the first and of the last show whether it grows.
#[ignore = "a measure: it prints the times"]
#[tokio::test(flavor = "multi_thread")]
async fn scale_an_append_a_head_and_the_whole_walk_at_100000() {
    use ciris_keyring::MlDsa65SoftwareSigner;
    use std::time::Instant;
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[0x53; 32], "scale").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        ed25519_dalek::SigningKey::from_bytes(&[0x53; 32]),
        "scale".into(),
        Some(Arc::new(mldsa)),
        Some("scale".into()),
    ));
    let side = Side::ceg().await;
    side.sign_heads(signer);
    let seed = "scale-actor";
    put_actor(&side, seed).await;
    let total = 100_000;
    let mut block = Instant::now();
    for n in 1..=total {
        side.record(next(&side, seed, "big", &format!("e{n}"), n % 50).await)
            .await
            .unwrap();
        if n % 10_000 == 0 {
            println!(
                "SCALE appends {}..{}: {:?} per append",
                n - 9_999,
                n,
                block.elapsed() / 10_000
            );
            block = Instant::now();
        }
    }
    let t = Instant::now();
    let head = side.sth("big").await.unwrap().expect("a head");
    println!("SCALE a head (size {}): {:?}", head.0, t.elapsed());
    assert_eq!(head.0, total as u64);
    let t = Instant::now();
    let v = side.verify("big", 1, None).await.unwrap();
    println!(
        "SCALE verify_chain of {} entries: {:?}",
        v.entries_walked,
        t.elapsed()
    );
    assert_eq!(
        (v.entries_walked, v.outcome),
        (total as usize, ChainVerifyOutcome::Ok)
    );
    // where the time goes: the same walk with the signature checks left out, then with the hashes too (what is left is the reading of
    // each entry from the store and its decoding)
    let Side::Ceg(b) = &side else { unreachable!() };
    for (parts, words) in [
        (1, "without the signature checks"),
        (3, "without signatures and hashes"),
    ] {
        b.for_tests().leave_out_of_the_audit_walk(parts);
        let t = Instant::now();
        let v = side.verify("big", 1, None).await.unwrap();
        println!("SCALE verify_chain {words}: {:?}", t.elapsed());
        assert_eq!(v.outcome, ChainVerifyOutcome::Ok);
    }
    b.for_tests().leave_out_of_the_audit_walk(0);
}

/// **A measure**, run by hand: the same walk of 100,000 entries on SQLite, on the same runner, for the comparison.
#[ignore = "a measure: it prints the times"]
#[tokio::test(flavor = "multi_thread")]
async fn scale_the_whole_walk_on_sqlite_at_100000() {
    use std::time::Instant;
    let side = Side::sqlite().await;
    let seed = "scale-sqlite-actor";
    put_actor(&side, seed).await;
    let total = 100_000;
    let t = Instant::now();
    for n in 1..=total {
        side.record(next(&side, seed, "big", &format!("e{n}"), n % 50).await)
            .await
            .unwrap();
    }
    println!("SCALE sqlite {total} appends: {:?}", t.elapsed());
    let t = Instant::now();
    let v = side.verify("big", 1, None).await.unwrap();
    println!(
        "SCALE sqlite verify_chain of {} entries: {:?}",
        v.entries_walked,
        t.elapsed()
    );
    assert_eq!(v.outcome, ChainVerifyOutcome::Ok);
}

/// **A measure**, run by hand: after a loss was counted, what a write costs at 100,000 leaves. The first write finds the leaves whole
/// (a walk of all of them) and the next ones must not walk again.
#[ignore = "a measure: it prints the times"]
#[tokio::test(flavor = "multi_thread")]
async fn scale_a_write_after_a_loss_at_100000() {
    use std::time::Instant;
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let make = |b: &CegBackend| {
        let mldsa =
            ciris_keyring::MlDsa65SoftwareSigner::from_seed_bytes(&[0x54; 32], "scale").unwrap();
        b.set_merkle_signer(Some(Arc::new(LocalSigner::from_parts(
            ed25519_dalek::SigningKey::from_bytes(&[0x54; 32]),
            "scale".into(),
            Some(Arc::new(mldsa)),
            Some("scale".into()),
        ))));
    };
    let seed = "scale-loss-actor";
    let total = 100_000;
    {
        let side = Side::Ceg(Arc::new(CegBackend::open(&path).await.unwrap()));
        let Side::Ceg(b) = &side else { unreachable!() };
        make(b);
        put_actor(&side, seed).await;
        for n in 1..=total {
            side.record(next(&side, seed, "big", &format!("e{n}"), n % 50).await)
                .await
                .unwrap();
        }
    }
    ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).unwrap();
    let side = Side::Ceg(Arc::new(CegBackend::open(&path).await.unwrap()));
    let Side::Ceg(b) = &side else { unreachable!() };
    make(b);
    for n in 1..=6 {
        let e = next(&side, seed, "big", &format!("after{n}"), 1).await;
        let t = Instant::now();
        side.record(e).await.unwrap();
        println!(
            "SCALE write {n} after a loss, at {} leaves: {:?}",
            total + n - 1,
            t.elapsed()
        );
    }
}

/// The keys of the accord: a key, the same again, and another with the same name.
#[tokio::test(flavor = "multi_thread")]
async fn accord_keys_are_the_same_on_both() {
    let mut said = vec![];
    for side in [Side::sqlite().await, Side::ceg().await] {
        let mut this = vec![];
        for (id, key) in [
            ("a", "AAAA"),
            ("a", "AAAA"),
            ("a", "BBBB"),
            ("b", "BBBB"),
            ("", ""),
            ("a", "AAAA"),
        ] {
            this.push(side.accord_key(id, key).await);
        }
        said.push(this);
    }
    assert_eq!(said[0], said[1]);
    assert_eq!(said[0][0], "Ok(Registered)");
    assert!(said[0][2].contains("RotationCollision"));
}

// ---- the same calls by chance

struct Chance(u64);

impl Chance {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

const TENANTS: [&str; 3] = ["ta", "tb", ""];
const IDS: [&str; 10] = ["i0", "i1", "i2", "i3", "i4", "i5", "i6", "i7", "i8", "i9"];

/// An entry to try: mostly the next one of a chain, often something that is wrong in one way.
async fn candidate(chance: &mut Chance, side: &Side) -> AuditEntry {
    let tenant = *chance.pick(&TENANTS[..2]);
    let p = side.position(tenant).await.unwrap();
    let mut e = plain(
        tenant,
        p.next_sequence_number,
        &p.prev_hash,
        chance.pick(&IDS),
        chance.below(4) as i64,
    );
    e.action_type = chance.pick(&["act", "other"]).to_string();
    e.subject_kind = chance.pick(&["task", "thought"]).to_string();
    e.subject_id = chance.pick(&["s1", "s2"]).to_string();
    if chance.one_in(2) {
        e.payload = serde_json::json!({ "correlation_id": chance.pick(&["c1", "c2", "c3"]) });
    }
    let seed = if chance.one_in(12) {
        "chance-stranger"
    } else {
        "chance-actor"
    };
    match chance.below(14) {
        0 => e.sequence_number += 1,
        1 => e.sequence_number = (e.sequence_number - 1).max(0),
        2 => e.prev_hash = vec![3; 32],
        3 => e.tenant_id = TENANTS[2].into(),
        _ => {}
    }
    let mut e = seal(seed, e);
    match chance.below(16) {
        0 => e.entry_hash = vec![8; 32],
        1 => e.signature = B64.encode([1u8; 64]),
        2 => e.entry_hash.truncate(5),
        3 => e.prev_hash.truncate(5),
        _ => {}
    }
    e
}

async fn a_step(
    chance: &mut Chance,
    sides: [&Side; 2],
    cursor: &mut Option<AuditCursor>,
) -> (String, String, String) {
    macro_rules! both {
        (|$s:ident: &Side| $e:expr) => {{
            let a = {
                let $s = sides[0];
                $e.await
            };
            let b = {
                let $s = sides[1];
                $e.await
            };
            (a, b)
        }};
    }
    let (what, a, b): (String, String, String) = match chance.below(20) {
        0..=6 => {
            let e = candidate(chance, sides[1]).await;
            let (a, b) = both!(|s: &Side| s.record(e.clone()));
            (
                format!("record {} {}", e.tenant_id, e.sequence_number),
                said(a),
                said(b),
            )
        }
        7..=9 => {
            let e = candidate(chance, sides[1]).await;
            let hash = [chance.below(4) as u8; 32];
            let (a, b) = both!(|s: &Side| s.claim(hash, e.clone(), "x".into()));
            (format!("claim {hash:?}"), said(a), said(b))
        }
        10..=12 => {
            let mut f = no_filter(chance.pick(&TENANTS));
            if chance.one_in(3) {
                f.action_type = Some(chance.pick(&["act", "other"]).to_string());
            }
            if chance.one_in(4) {
                f.subject_id = Some(chance.pick(&["s1", "s2", "s3"]).to_string());
            }
            if chance.one_in(5) {
                f.subject_kind = Some("task".into());
            }
            if chance.one_in(5) {
                f.actor_id = Some(kid("chance-actor"));
            }
            if chance.one_in(3) {
                f.recorded_after = Some(base() + Duration::seconds(chance.below(4) as i64));
            }
            if chance.one_in(3) {
                f.recorded_before = Some(base() + Duration::seconds(chance.below(4) as i64));
            }
            let limit = *chance.pick(&[1, 2, 3, 5, 100, 0, 10_001]);
            let use_cursor = match chance.below(4) {
                0 => cursor.clone(),
                1 => Some(AuditCursor {
                    version: chance.pick(&["v1", "v1", "v2"]).to_string(),
                    last_ts: base() + Duration::seconds(chance.below(4) as i64),
                    last_id: chance.pick(&["", "i3", "i5", "zz"]).to_string(),
                }),
                _ => None,
            };
            let (a, b) = both!(|s: &Side| s.list(f.clone(), use_cursor.clone(), limit));
            // the next call is chosen from what the new store said, so that the recorded calls are the same without SQLite
            if let (Ok(page), true) = (&b, chance.one_in(2)) {
                *cursor = page.next_cursor.clone();
            }
            (format!("list {f:?} {limit}"), said(a), said(b))
        }
        13..=14 => {
            let t = *chance.pick(&TENANTS);
            let from = chance.below(6) as i64;
            let to = [None, Some(from + chance.below(4) as i64), Some(from - 1)][chance.below(3)];
            let (a, b) = both!(|s: &Side| s.verify(t, from, to));
            (format!("verify {t} {from} {to:?}"), said(a), said(b))
        }
        15..=16 => {
            let (t, c) = (
                *chance.pick(&TENANTS),
                *chance.pick(&["c1", "c2", "c4", ""]),
            );
            let q = CorrelationQuery {
                time_window_start: chance
                    .one_in(3)
                    .then(|| base() + Duration::seconds(chance.below(4) as i64)),
                time_window_end: chance
                    .one_in(3)
                    .then(|| base() + Duration::seconds(chance.below(4) as i64)),
                limit: *chance.pick(&[0, 1, 2, 50, 5000]),
            };
            let (a, b) = both!(|s: &Side| s.query(t, c, CorrelationQuery { ..clone_q(&q) }));
            (format!("query {t} {c} {q:?}"), said(a), said(b))
        }
        17 => {
            let t = *chance.pick(&TENANTS);
            let (a, b) = both!(|s: &Side| s.position(t));
            (format!("position {t}"), said(a), said(b))
        }
        18 => {
            let t = *chance.pick(&TENANTS);
            let (a, b) = both!(|s: &Side| s.sth(t));
            (format!("sth {t}"), said(a), said(b))
        }
        _ => {
            let (id, key) = (
                *chance.pick(&["k1", "k2", ""]),
                *chance.pick(&["AAAA", "BBBB"]),
            );
            let (a, b) = both!(|s: &Side| s.accord_key(id, key));
            (format!("key {id} {key}"), a, b)
        }
    };
    assert_eq!(a, b, "{what}"); // AT-THE-CUT
    (what, a, b)
}

/// What an answer says, with each signature (random for the composite signer) kept as its length.
fn masked(answer: &str) -> String {
    let mut out = String::new();
    let mut rest = answer;
    while let Some(at) = rest.find("signature: \"") {
        let start = at + "signature: \"".len();
        out.push_str(&rest[..start]);
        let len = rest[start..].find('"').unwrap_or(rest.len() - start);
        out.push_str(&format!("<{len} characters>"));
        rest = &rest[start + len..];
    }
    out.push_str(rest);
    out
}

fn clone_q(q: &CorrelationQuery) -> CorrelationQuery {
    CorrelationQuery {
        time_window_start: q.time_window_start,
        time_window_end: q.time_window_end,
        limit: q.limit,
    }
}

async fn by_chance(seed: u64, steps: usize) {
    let (old, new) = (Side::sqlite().await, Side::ceg().await); // AT-THE-CUT: the SQLite side
    for s in [&old, &new] {
        put_actor(s, "chance-actor").await;
        s.sign_heads(signer());
    }
    let mut answers = answers::Answers::open("audit", seed, steps);
    let (mut chance, mut cursor) = (Chance(seed), None);
    let mut done = std::collections::BTreeMap::<String, usize>::new();
    for n in 0..steps {
        let (what, a, b) = a_step(&mut chance, [&old, &new], &mut cursor).await;
        answers.check(n, &what, &masked(&a), &masked(&b));
        *done
            .entry(what.split(' ').next().unwrap().to_owned())
            .or_default() += 1;
    }
    answers.finish();
    // every kind of call was made, and the chains of both are whole
    assert_eq!(done.len(), 8, "{done:?}");
    for t in ["ta", "tb"] {
        let (a, b) = (
            old.verify(t, 1, None).await.unwrap(), // AT-THE-CUT
            new.verify(t, 1, None).await.unwrap(),
        );
        assert_eq!(a.outcome, ChainVerifyOutcome::Ok); // AT-THE-CUT
        assert_eq!(b.outcome, ChainVerifyOutcome::Ok);
        assert_eq!(format!("{a:?}"), format!("{b:?}")); // AT-THE-CUT
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_calls_by_chance_1() {
    by_chance(0x9E37_79B9_7F4A_7C15, 400).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_calls_by_chance_2() {
    by_chance(0xD1B5_4A32_D192_ED03, 400).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_calls_by_chance_3() {
    by_chance(0x1234_5678_9ABC_DEF1, 400).await;
}
