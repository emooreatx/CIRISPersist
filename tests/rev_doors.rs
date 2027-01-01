//! Probes: the certificates and revoked tokens on SQLite and on the new store, asked side by side.
#![cfg(all(
    feature = "ceg-under-test",
    feature = "cirislens_wa_cert",
    feature = "cirislens_service_token_revocation"
))]

use chrono::{DateTime, Utc};
use ciris_persist::service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend;
use ciris_persist::service_token_revocation::{RevokedServiceToken, ServiceTokenRevocationService};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::sqlite::SqliteBackend;
use ciris_persist::store::Backend as _;
use ciris_persist::wa_cert::sqlite::SqliteWaCertBackend;
use ciris_persist::wa_cert::{Error, TokenType, WaCert, WaCertService, WaRole};
use serde_json::{json, Value};

fn ns(n: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_nanos(n)
}
const T: i64 = 1_700_000_000_000_000_000;

fn cert(id: &str, kid: &str, role: WaRole) -> WaCert {
    serde_json::from_value(
        json!({"wa_id": id, "name": format!("name of {id}"), "role": role, "pubkey": "pk",
        "jwt_kid": kid, "scopes": [], "created": ns(T)}),
    )
    .expect("a certificate")
}

async fn sqlite() -> (
    SqliteBackend,
    SqliteWaCertBackend,
    SqliteServiceTokenRevocationBackend,
) {
    let b = SqliteBackend::open_in_memory().await.unwrap();
    b.run_migrations().await.unwrap();
    let (c, t) = (b.conn_handle(), b.conn_handle());
    (
        b,
        SqliteWaCertBackend::new(c),
        SqliteServiceTokenRevocationBackend::new(t),
    )
}

fn said<T: std::fmt::Debug>(r: &Result<T, Error>) -> String {
    match r {
        Ok(v) => format!("{v:?}"),
        Err(e) => format!("ERR {}", e.kind()),
    }
}

/// One byte of each value in the facts' log that holds this text goes bad.
fn spoil(folder: &std::path::Path, text: &str) -> usize {
    let (mut hurt, text) = (0, text.as_bytes());
    for entry in std::fs::read_dir(folder).expect("the store") {
        let path = entry.expect("entry").path();
        if !path
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("own-0")
        {
            continue;
        }
        let mut bytes = std::fs::read(&path).expect("read");
        let at: Vec<usize> = bytes
            .windows(text.len())
            .enumerate()
            .filter(|(_, w)| *w == text)
            .map(|(i, _)| i)
            .collect();
        at.iter().for_each(|i| bytes[*i] ^= 1);
        std::fs::write(&path, bytes).expect("write");
        hurt += at.len();
    }
    hurt
}

async fn hurt(c: &CegBackend, text: &str) {
    let n = spoil(c.for_tests().folder(), text);
    println!("damaged places: {n}");
    assert!(n > 0, "nothing was damaged");
}

#[tokio::test(flavor = "multi_thread")]
async fn p01_an_instant_with_nanoseconds() {
    let (_b, s, st) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let mut x = cert("a", "ka", WaRole::Root);
    x.created = ns(T + 1_999);
    x.last_login = Some(ns(T + 1_500));
    s.upsert_wa_cert(x.clone()).await.unwrap();
    c.upsert_wa_cert(x).await.unwrap();
    let r = RevokedServiceToken {
        token_hash: "h".into(),
        revoked_at: ns(T + 999_999_999),
        revoked_by: "b".into(),
        reason: "r".into(),
    };
    st.record_revocation(r.clone()).await.unwrap();
    c.record_revocation(r).await.unwrap();
    println!(
        "token: sqlite {:?}\n       ceg    {:?}",
        st.check_revocation("h").await.unwrap(),
        c.check_revocation("h").await.unwrap()
    );
    let (a, b) = (
        s.get_wa_cert("a").await.unwrap().unwrap(),
        c.get_wa_cert("a").await.unwrap().unwrap(),
    );
    assert_eq!((a.created, a.last_login), (b.created, b.last_login));
}

#[tokio::test(flavor = "multi_thread")]
async fn p02_a_json_null() {
    let (_b, s, _) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let mut x = cert("a", "ka", WaRole::Root);
    x.oauth_links = Some(Value::Null);
    x.custom_permissions = Some(Value::Null);
    x.adapter_metadata = Some(Value::Null);
    s.upsert_wa_cert(x.clone()).await.unwrap();
    c.upsert_wa_cert(x).await.unwrap();
    assert_eq!(
        s.get_wa_cert("a").await.unwrap(),
        c.get_wa_cert("a").await.unwrap()
    );
}

fn deep(n: usize) -> Value {
    (0..n).fold(json!(1), |v, _| json!([v]))
}

/// The depth at which each of the two still reads its own record, and what a record that is too deep does to the others.
#[tokio::test(flavor = "multi_thread")]
async fn p03_a_deep_json() {
    let (_b, s, _) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    for n in [100, 124, 125, 126, 127, 128] {
        let mut x = cert(&format!("d{n}"), &format!("kd{n}"), WaRole::Observer);
        x.custom_permissions = Some(deep(n));
        let (a, b) = (s.upsert_wa_cert(x.clone()).await, c.upsert_wa_cert(x).await);
        let id = format!("d{n}");
        println!(
            "depth {n}: write {:?} / {:?}; read ok {} / {}",
            a.is_ok(),
            b.is_ok(),
            s.get_wa_cert(&id).await.is_ok(),
            c.get_wa_cert(&id).await.is_ok()
        );
    }
    let mut bad = vec![];
    for (what, a, b) in [
        (
            "a new root",
            said(&s.upsert_wa_cert(cert("r", "kr", WaRole::Root)).await),
            said(&c.upsert_wa_cert(cert("r", "kr", WaRole::Root)).await),
        ),
        (
            "list of roots",
            s.list_by_role(WaRole::Root, 5).await.is_ok().to_string(),
            c.list_by_role(WaRole::Root, 5).await.is_ok().to_string(),
        ),
        (
            "by oauth",
            said(&s.get_by_oauth("p", "e").await),
            said(&c.get_by_oauth("p", "e").await),
        ),
        (
            "the deep one put again, flat",
            said(
                &s.upsert_wa_cert(cert("d128", "kd128", WaRole::Observer))
                    .await,
            ),
            said(
                &c.upsert_wa_cert(cert("d128", "kd128", WaRole::Observer))
                    .await,
            ),
        ),
    ] {
        println!("{what}: {a} / {b}");
        if a != b {
            bad.push(what);
        }
    }
    let flat = || cert("d126", "kd126", WaRole::Observer);
    println!(
        "the one that cannot be read, put again flat: {} / {}; set_active {} / {}",
        said(&s.upsert_wa_cert(flat()).await),
        said(&c.upsert_wa_cert(flat()).await),
        said(&s.set_active("d126", false).await),
        said(&c.set_active("d126", false).await)
    );
    assert!(bad.is_empty(), "{bad:?}");
}

/// The owner's certificate cannot be read. A host asks `list_by_role(Root, 1)`; an empty answer means "nobody owns this node".
#[tokio::test(flavor = "multi_thread")]
async fn p04_a_damaged_owner_is_not_nobody() {
    let (b, s, _) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let x = cert("owner-certificate", "kid-of-the-owner", WaRole::Root);
    s.upsert_wa_cert(x.clone()).await.unwrap();
    c.upsert_wa_cert(x).await.unwrap();
    b.conn_handle()
        .lock()
        .execute("UPDATE cirislens_wa_cert SET created = 'xxTxx'", [])
        .unwrap();
    hurt(&c, "name of owner-certificate").await;
    println!(
        "get      {} / {}",
        said(&s.get_wa_cert("owner-certificate").await),
        said(&c.get_wa_cert("owner-certificate").await)
    );
    println!(
        "by oauth {} / {}",
        said(&s.get_by_oauth("p", "e").await),
        said(&c.get_by_oauth("p", "e").await)
    );
    let (a, z) = (
        said(&s.list_by_role(WaRole::Root, 1).await),
        said(&c.list_by_role(WaRole::Root, 1).await),
    );
    assert_eq!(a, z);
}

/// A damaged certificate is written anew with another kid: the kid it had must not lead to it.
#[tokio::test(flavor = "multi_thread")]
async fn p05_a_kid_let_go_over_damage() {
    let c = CegBackend::open_in_memory().await.unwrap();
    c.upsert_wa_cert(cert("holder", "kid-old", WaRole::Root))
        .await
        .unwrap();
    hurt(&c, "name of holder").await;
    c.upsert_wa_cert(cert("holder", "kid-new", WaRole::Root))
        .await
        .unwrap();
    println!(
        "another takes kid-old: {}",
        said(
            &c.upsert_wa_cert(cert("other", "kid-old", WaRole::Observer))
                .await
        )
    );
    let found = c.get_by_kid("kid-old").await.unwrap();
    assert!(
        found.as_ref().is_none_or(|f| f.jwt_kid == "kid-old"),
        "asked for kid-old, got a certificate with {:?}",
        found.map(|f| f.jwt_kid)
    );
}

/// The record of a kid is damaged: can its holder's upsert mend it?
#[tokio::test(flavor = "multi_thread")]
async fn p06_a_damaged_kid_is_mended_by_its_holder() {
    let c = CegBackend::open_in_memory().await.unwrap();
    // the value of the kid's record is the id alone; the certificate has it in quotes, so break both and mend
    c.upsert_wa_cert(cert("holder-with-a-long-id", "k", WaRole::Root))
        .await
        .unwrap();
    hurt(&c, "holder-with-a-long-id").await;
    let again = c
        .upsert_wa_cert(cert("holder-with-a-long-id", "k", WaRole::Root))
        .await;
    println!("{again:?}");
    assert!(
        again.is_ok(),
        "the same certificate put again does not mend it"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn p07_a_damaged_revocation_is_not_left_out() {
    let (b, _, s) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let r = RevokedServiceToken {
        token_hash: "hash-of-a-token".into(),
        revoked_at: ns(T),
        revoked_by: "by".into(),
        reason: "stolen-stolen".into(),
    };
    s.record_revocation(r.clone()).await.unwrap();
    c.record_revocation(r.clone()).await.unwrap();
    b.conn_handle()
        .lock()
        .execute(
            "UPDATE cirislens_revoked_service_tokens SET revoked_at = 'xxTxx'",
            [],
        )
        .unwrap();
    hurt(&c, "stolen-stolen").await;
    println!(
        "check ok: {} / {}",
        s.check_revocation("hash-of-a-token").await.is_ok(),
        c.check_revocation("hash-of-a-token").await.is_ok()
    );
    let again = c.record_revocation(r).await;
    println!(
        "recorded again: {again:?}; check ok now: {}",
        c.check_revocation("hash-of-a-token").await.is_ok()
    );
    let (a, z) = (s.list_revocations().await, c.list_revocations().await);
    println!("list: {a:?} / {z:?}");
    assert_eq!(a.is_ok(), z.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn p08_a_year_of_five_digits() {
    let (_b, s, _) = sqlite().await;
    let c = CegBackend::open_in_memory().await.unwrap();
    let mut x = cert("a", "ka", WaRole::Root);
    x.created = DateTime::from_timestamp(300_000_000_000, 0).unwrap();
    println!(
        "write {:?} / {:?}",
        s.upsert_wa_cert(x.clone()).await.is_ok(),
        c.upsert_wa_cert(x).await.is_ok()
    );
    assert_eq!(
        said(&s.get_wa_cert("a").await),
        said(&c.get_wa_cert("a").await)
    );
}

/// There is a root at every instant: the mark goes from one certificate to the other, the new one first. A list never lacks one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p09_a_list_is_of_one_instant() {
    let c = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
    for n in 0..60 {
        c.upsert_wa_cert(cert(
            &format!("fill-{n}"),
            &format!("kf-{n}"),
            WaRole::Observer,
        ))
        .await
        .unwrap();
    }
    for (id, role) in [("x", WaRole::Root), ("y", WaRole::Observer)] {
        c.upsert_wa_cert(cert(id, id, role)).await.unwrap();
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let w = tokio::spawn({
        let (c, stop) = (c.clone(), stop.clone());
        async move {
            let (mut now, mut next) = ("x", "y");
            while !stop.load(std::sync::atomic::Ordering::SeqCst) {
                c.upsert_wa_cert(cert(next, next, WaRole::Root))
                    .await
                    .unwrap();
                c.upsert_wa_cert(cert(now, now, WaRole::Observer))
                    .await
                    .unwrap();
                (now, next) = (next, now);
            }
        }
    });
    let (mut empty, mut asked) = (0, 0);
    let end = std::time::Instant::now() + std::time::Duration::from_secs(25);
    while std::time::Instant::now() < end {
        asked += 1;
        empty += usize::from(c.list_by_role(WaRole::Root, 1).await.unwrap().is_empty());
    }
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    w.await.unwrap();
    println!("{empty} of {asked} lists had no root");
    assert_eq!(empty, 0);
}

/// Two writers of one certificate, each of another field: neither is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p10_no_update_is_lost() {
    let c = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
    c.upsert_wa_cert(cert("a", "ka", WaRole::Root))
        .await
        .unwrap();
    for n in 0..300i64 {
        let on = n % 2 == 0;
        let (x, y) = (c.clone(), c.clone());
        let (p, q) = tokio::join!(
            tokio::spawn(async move { x.set_active("a", on).await }),
            tokio::spawn(async move { y.update_last_login("a", ns(T + n * 1000)).await })
        );
        assert!(p.unwrap().unwrap() && q.unwrap().unwrap());
        let got = c.get_wa_cert("a").await.unwrap().unwrap();
        assert_eq!(
            (got.active, got.last_login),
            (on, Some(ns(T + n * 1000))),
            "round {n}"
        );
    }
}

struct Rng(u64);
impl Rng {
    fn of(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 11) % n
    }
}

/// The same calls by chance on both, with instants of whole microseconds and no JSON null.
#[tokio::test(flavor = "multi_thread")]
async fn p11_by_chance() {
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for seed in 1..=6u64 {
        let (_b, s, st) = sqlite().await;
        let c = CegBackend::open_in_memory().await.unwrap();
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let ids = ["a", "A", "b", "", "ä", "a\0b", "zz ", "%_", "a'b"];
        for step in 0..2500 {
            let id = ids[r.of(9) as usize];
            let kid = ids[r.of(9) as usize];
            let roles = [WaRole::Root, WaRole::Authority, WaRole::Observer];
            let role = roles[r.of(3) as usize];
            let when = ns(T + r.of(4) as i64 * 1000);
            let pick = |n: u64| {
                [
                    None,
                    Some(String::new()),
                    Some("g".into()),
                    Some("G".into()),
                ][n as usize]
                    .clone()
            };
            let (what, a, b) = match r.of(10) {
                0..=3 => {
                    let mut x = cert(id, kid, role);
                    x.created = when;
                    x.active = r.of(4) > 0;
                    x.oauth_provider = pick(r.of(4));
                    x.oauth_external_id = pick(r.of(4));
                    x.password_hash = pick(r.of(4));
                    x.parent_wa_id = (r.of(3) == 0).then(|| ids[r.of(9) as usize].to_owned());
                    x.last_login = (r.of(2) == 0).then_some(when);
                    x.token_type = [TokenType::Standard, TokenType::ApiKey, TokenType::Oauth]
                        [r.of(3) as usize];
                    x.scopes = [
                        json!(null),
                        json!([1.5, 1e300, 12345678901234567890u64]),
                        json!({"z": 1, "a": "é\0"}),
                        json!("x"),
                    ][r.of(4) as usize]
                        .clone();
                    x.custom_permissions = (r.of(2) == 0).then(|| json!({"b": [], "a": {}}));
                    if r.of(25) == 0 {
                        x.name.clear();
                    }
                    (
                        "upsert",
                        said(&s.upsert_wa_cert(x.clone()).await),
                        said(&c.upsert_wa_cert(x).await),
                    )
                }
                4 => (
                    "get",
                    said(&s.get_wa_cert(id).await),
                    said(&c.get_wa_cert(id).await),
                ),
                5 => (
                    "kid",
                    said(&s.get_by_kid(kid).await),
                    said(&c.get_by_kid(kid).await),
                ),
                6 => {
                    let (p, e) = (
                        ["g", "G", ""][r.of(3) as usize],
                        ["g", "G", ""][r.of(3) as usize],
                    );
                    (
                        "oauth",
                        said(&s.get_by_oauth(p, e).await),
                        said(&c.get_by_oauth(p, e).await),
                    )
                }
                7 => {
                    let n = [-1, 0, 1, 2, 10_000, 10_001, i64::MAX][r.of(7) as usize];
                    (
                        "list",
                        said(&s.list_by_role(role, n).await),
                        said(&c.list_by_role(role, n).await),
                    )
                }
                8 => {
                    if r.of(2) == 0 {
                        let on = r.of(2) == 0;
                        (
                            "active",
                            said(&s.set_active(id, on).await),
                            said(&c.set_active(id, on).await),
                        )
                    } else {
                        (
                            "login",
                            said(&s.update_last_login(id, when).await),
                            said(&c.update_last_login(id, when).await),
                        )
                    }
                }
                _ => {
                    let x = RevokedServiceToken {
                        token_hash: id.into(),
                        revoked_at: when,
                        revoked_by: kid.into(),
                        reason: format!("{step}"),
                    };
                    let k = |r: Result<(), ciris_persist::service_token_revocation::Error>| {
                        r.map_err(|e| e.kind())
                    };
                    let w = (
                        format!("{:?}", k(st.record_revocation(x.clone()).await)),
                        format!("{:?}", k(c.record_revocation(x).await)),
                    );
                    assert_eq!(w.0, w.1);
                    let (mut l, mut m) = (
                        st.list_revocations().await.unwrap(),
                        c.list_revocations().await.unwrap(),
                    );
                    l.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
                    m.sort_by(|a, b| a.token_hash.cmp(&b.token_hash));
                    assert_eq!(l, m);
                    (
                        "token",
                        format!("{:?}", st.check_revocation(id).await.map_err(|e| e.kind())),
                        format!("{:?}", c.check_revocation(id).await.map_err(|e| e.kind())),
                    )
                }
            };
            *counts
                .entry(format!(
                    "{what} {}",
                    if a.starts_with("ERR") || a.starts_with("Err") {
                        &a[..]
                    } else if a == "None" || a == "Ok(None)" {
                        "none"
                    } else {
                        "ok"
                    }
                ))
                .or_default() += 1;
            assert_eq!(a, b, "seed {seed} step {step} {what} id {id:?} kid {kid:?}");
        }
    }
    println!("{counts:#?}");
}
