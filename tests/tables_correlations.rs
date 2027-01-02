//! An agent's correlations on SQLite and on the new store (CIRISPersist#1389): the scenes of
//! `src/correlations/sqlite.rs` on both, then the same calls by chance on both, answer by answer.
//!
//! The scenes run on what is built: SQLite alone, and with the feature `ceg` the new store as well. The clock is the whole
//! process's, so a test that uses it takes `clock()` first.
#![cfg(all(feature = "sqlite", feature = "cirislens_correlations"))]

use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::correlations::sqlite::SqliteCorrelationBackend;
use ciris_persist::correlations::{
    Correlation, CorrelationCursor, CorrelationFilter, CorrelationListPage, CorrelationService,
    CorrelationStatus, CorrelationType, Error, RetentionPolicy,
};
use ciris_persist::host::clock::{install, FixedClock};
use ciris_persist::store::{Backend, SqliteBackend};
use std::sync::{Arc, OnceLock};

#[cfg(feature = "ceg")]
use ciris_persist::store::ceg::CegBackend;

/// One of the two stores.
#[allow(dead_code)]
#[path = "common/answers.rs"]
mod answers;

enum Side {
    Sqlite(SqliteCorrelationBackend, #[allow(dead_code)] SqliteBackend),
    #[cfg(feature = "ceg")]
    Ceg(CegBackend),
}

macro_rules! on {
    ($side:expr, $s:ident => $call:expr) => {
        match $side {
            Side::Sqlite($s, _) => $call.await,
            #[cfg(feature = "ceg")]
            Side::Ceg($s) => $call.await,
        }
    };
}

impl Side {
    async fn sqlite() -> Self {
        let b = SqliteBackend::open_in_memory().await.expect("open");
        b.run_migrations().await.expect("migrate");
        Side::Sqlite(SqliteCorrelationBackend::new(b.conn_handle()), b)
    }

    #[cfg(feature = "ceg")]
    async fn ceg() -> Self {
        Side::Ceg(CegBackend::open_in_memory().await.expect("open"))
    }

    async fn record(&self, c: &Correlation) -> Result<(), Error> {
        on!(self, s => s.record_correlation(c.clone()))
    }
    async fn get(&self, id: &str) -> Result<Option<Correlation>, Error> {
        on!(self, s => s.get_correlation(id))
    }
    async fn update(
        &self,
        id: &str,
        status: CorrelationStatus,
        response: Option<serde_json::Value>,
    ) -> Result<bool, Error> {
        on!(self, s => s.update_correlation_status(id, status, response))
    }
    async fn delete_many(&self, ids: &[String]) -> Result<u64, Error> {
        on!(self, s => s.delete_correlations(ids))
    }
    async fn delete_one(&self, id: &str) -> Result<bool, Error> {
        on!(self, s => s.delete_correlation(id))
    }
    async fn query(
        &self,
        filter: &CorrelationFilter,
        cursor: Option<&CorrelationCursor>,
        limit: i64,
    ) -> Result<CorrelationListPage, Error> {
        on!(self, s => s.query_correlations(filter.clone(), cursor.cloned(), limit))
    }
}

/// The clock that every test shares. Whoever sets it holds the lock until it is done.
async fn clock() -> (tokio::sync::MutexGuard<'static, ()>, Arc<FixedClock>) {
    static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    static CLOCK: OnceLock<Arc<FixedClock>> = OnceLock::new();
    let guard = LOCK.lock().await;
    let clock = CLOCK.get_or_init(|| {
        let c = Arc::new(FixedClock::new(base()));
        install(c.clone());
        c
    });
    (guard, clock.clone())
}

fn base() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap()
}

fn at(micros: i64) -> DateTime<Utc> {
    base() + Duration::microseconds(micros)
}

fn make(id: &str, occurrence: &str, updated: i64) -> Correlation {
    Correlation {
        correlation_id: id.into(),
        service_type: "llm".into(),
        handler_name: "speak".into(),
        action_type: "speak".into(),
        request_data: None,
        response_data: None,
        status: CorrelationStatus::Pending,
        created_at: at(updated),
        updated_at: at(updated),
        correlation_type: CorrelationType::ServiceInteraction,
        timestamp: None,
        metric_name: None,
        metric_value: None,
        log_level: None,
        trace_id: None,
        span_id: None,
        parent_span_id: None,
        tags: None,
        retention_policy: RetentionPolicy::Raw,
        agent_occurrence_id: occurrence.into(),
    }
}

fn ids(page: &CorrelationListPage) -> Vec<&str> {
    page.items
        .iter()
        .map(|c| c.correlation_id.as_str())
        .collect()
}

fn filter() -> CorrelationFilter {
    CorrelationFilter::default()
}

/// Every scene on each store that is built.
macro_rules! scenes {
    ($($name:ident),* $(,)?) => {
        mod on_sqlite {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() { super::$name(&super::Side::sqlite().await).await }
            )*
        }
        #[cfg(feature = "ceg")]
        mod on_the_new_store {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() { super::$name(&super::Side::ceg().await).await }
            )*
        }
    };
}

scenes!(
    the_first_writer_wins,
    every_column_comes_back,
    an_update_moves_status_time_and_response,
    what_is_refused,
    every_filter_finds_what_it_names,
    pages_by_cursor_with_equal_times,
    a_window_of_time_holds_both_ends,
    deleting_is_exact,
    a_long_history_goes_in_one_call,
    the_newest_come_first_after_an_update,
);

async fn the_first_writer_wins(side: &Side) {
    let mut c = make("one", "occ-1", 0);
    c.service_type = "first-write".into();
    side.record(&c).await.unwrap();
    let mut again = c.clone();
    again.service_type = "second".into();
    again.status = CorrelationStatus::Failed;
    side.record(&again).await.unwrap();
    assert_eq!(side.get("one").await.unwrap(), Some(c));
    assert_eq!(side.get("none").await.unwrap(), None);
}

async fn every_column_comes_back(side: &Side) {
    let mut c = make("all", "occ-1", 5);
    c.request_data = Some(serde_json::json!({"prompt": "hi", "n": [1, 2.5, null], "é": "ü"}));
    c.response_data = Some(serde_json::json!("text"));
    c.status = CorrelationStatus::Completed;
    c.correlation_type = CorrelationType::Trace;
    c.timestamp = Some(at(7));
    c.metric_name = Some("tokens".into());
    c.metric_value = Some(42.5);
    c.log_level = Some("INFO".into());
    c.trace_id = Some("t".into());
    c.span_id = Some("s".into());
    c.parent_span_id = Some("p".into());
    c.tags = Some(serde_json::Value::Null);
    c.retention_policy = RetentionPolicy::RetainedIndefinitely;
    side.record(&c).await.unwrap();
    assert_eq!(side.get("all").await.unwrap(), Some(c));
    // a number that SQLite has no place for is kept as nothing
    let mut nan = make("nan", "occ-1", 6);
    nan.metric_value = Some(f64::NAN);
    side.record(&nan).await.unwrap();
    assert_eq!(side.get("nan").await.unwrap().unwrap().metric_value, None);
    let mut inf = make("inf", "occ-1", 6);
    inf.metric_value = Some(f64::NEG_INFINITY);
    side.record(&inf).await.unwrap();
    assert_eq!(
        side.get("inf").await.unwrap().unwrap().metric_value,
        Some(f64::NEG_INFINITY)
    );
}

async fn an_update_moves_status_time_and_response(side: &Side) {
    let (_held, clock) = clock().await;
    side.record(&make("u", "occ-1", 0)).await.unwrap();
    clock.set(at(500));
    assert!(side
        .update("u", CorrelationStatus::Active, None)
        .await
        .unwrap());
    let got = side.get("u").await.unwrap().unwrap();
    assert_eq!(got.status, CorrelationStatus::Active);
    assert_eq!(got.updated_at, at(500));
    assert_eq!(got.created_at, at(0));
    assert_eq!(got.response_data, None);

    let said = serde_json::json!({"text": "hello"});
    assert!(side
        .update("u", CorrelationStatus::Completed, Some(said.clone()))
        .await
        .unwrap());
    assert_eq!(
        side.get("u").await.unwrap().unwrap().response_data,
        Some(said.clone())
    );
    // none keeps it
    assert!(side
        .update("u", CorrelationStatus::Failed, None)
        .await
        .unwrap());
    let got = side.get("u").await.unwrap().unwrap();
    assert_eq!(
        (got.status, got.response_data),
        (CorrelationStatus::Failed, Some(said))
    );
    // null writes a JSON null
    assert!(side
        .update(
            "u",
            CorrelationStatus::Failed,
            Some(serde_json::Value::Null)
        )
        .await
        .unwrap());
    assert_eq!(
        side.get("u").await.unwrap().unwrap().response_data,
        Some(serde_json::Value::Null)
    );
    assert!(!side
        .update("no", CorrelationStatus::Failed, None)
        .await
        .unwrap());
}

async fn what_is_refused(side: &Side) {
    let kind = |e: Error| e.kind();
    for bad in [
        "correlation_id",
        "service_type",
        "handler_name",
        "action_type",
        "occ",
    ] {
        let mut c = make("x", "occ-1", 0);
        match bad {
            "correlation_id" => c.correlation_id.clear(),
            "service_type" => c.service_type.clear(),
            "handler_name" => c.handler_name.clear(),
            "action_type" => c.action_type.clear(),
            _ => c.agent_occurrence_id.clear(),
        }
        assert_eq!(
            side.record(&c).await.map_err(kind),
            Err("correlations_invalid_argument")
        );
    }
    assert_eq!(
        side.get("").await.map_err(kind),
        Err("correlations_invalid_argument")
    );
    assert_eq!(
        side.update("", CorrelationStatus::Active, None)
            .await
            .map_err(kind),
        Err("correlations_invalid_argument")
    );
    assert_eq!(
        side.delete_one("").await.map_err(kind),
        Err("correlations_invalid_argument")
    );
    for limit in [0, -1, 10_001] {
        assert_eq!(
            side.query(&filter(), None, limit)
                .await
                .map(|_| ())
                .map_err(kind),
            Err("correlations_invalid_argument"),
            "{limit}"
        );
    }
    let old = CorrelationCursor {
        version: "v2".into(),
        last_ts: at(0),
        last_id: "a".into(),
    };
    assert_eq!(
        side.query(&filter(), Some(&old), 5)
            .await
            .map(|_| ())
            .map_err(kind),
        Err("correlations_invalid_argument")
    );
    assert!(side.query(&filter(), None, 10_000).await.is_ok());
}

async fn every_filter_finds_what_it_names(side: &Side) {
    for (id, occ, t) in [
        ("a", "o1", 1),
        ("b", "o1", 2),
        ("c", "o2", 3),
        ("d", "o2", 4),
        ("e", "o1", 5),
    ] {
        let mut c = make(id, occ, t);
        match id {
            "a" => {
                c.service_type = "comm".into();
                c.trace_id = Some("T1".into());
            }
            "b" => {
                c.correlation_type = CorrelationType::Metric;
                c.metric_name = Some("m1".into());
                c.timestamp = Some(at(100));
                c.retention_policy = RetentionPolicy::Summary;
            }
            "c" => {
                c.service_type = "comm".into();
                c.trace_id = Some("T1".into());
                c.correlation_type = CorrelationType::Trace;
                c.timestamp = Some(at(300));
            }
            "d" => {
                c.metric_name = Some("m1".into());
                c.correlation_type = CorrelationType::Metric;
                c.timestamp = Some(at(200));
            }
            _ => c.trace_id = Some(String::new()),
        }
        side.record(&c).await.unwrap();
    }
    let page = |f: CorrelationFilter| {
        let side = &side;
        async move {
            let p = side.query(&f, None, 50).await.unwrap();
            ids(&p).into_iter().map(str::to_owned).collect::<Vec<_>>()
        }
    };
    let f = |set: &dyn Fn(&mut CorrelationFilter)| {
        let mut f = filter();
        set(&mut f);
        f
    };
    assert_eq!(page(filter()).await, ["e", "d", "c", "b", "a"]);
    assert_eq!(
        page(f(&|f| f.service_type = Some("comm".into()))).await,
        ["c", "a"]
    );
    assert_eq!(
        page(f(&|f| f.agent_occurrence_id = Some("o1".into()))).await,
        ["e", "b", "a"]
    );
    assert_eq!(
        page(f(&|f| {
            f.agent_occurrence_id = Some("o2".into());
            f.service_type = Some("comm".into());
        }))
        .await,
        ["c"]
    );
    assert_eq!(
        page(f(&|f| f.trace_id = Some("T1".into()))).await,
        ["c", "a"]
    );
    // an empty trace is a trace
    assert_eq!(page(f(&|f| f.trace_id = Some(String::new()))).await, ["e"]);
    assert_eq!(
        page(f(&|f| f.metric_name = Some("m1".into()))).await,
        ["d", "b"]
    );
    assert_eq!(
        page(f(&|f| f.correlation_type = Some(CorrelationType::Metric))).await,
        ["d", "b"]
    );
    assert_eq!(
        page(f(&|f| f.retention_policy = Some(RetentionPolicy::Summary))).await,
        ["b"]
    );
    assert_eq!(
        page(f(&|f| f.service_type = Some("nothing".into()))).await,
        Vec::<String>::new()
    );
    // an event time that is not there fits no window
    assert_eq!(
        page(f(&|f| f.timestamp_after = Some(at(0)))).await,
        ["d", "c", "b"]
    );
    assert_eq!(
        page(f(&|f| {
            f.timestamp_after = Some(at(200));
            f.timestamp_before = Some(at(300));
        }))
        .await,
        ["d", "c"]
    );
    assert_eq!(
        page(f(&|f| {
            f.metric_name = Some("m1".into());
            f.timestamp_before = Some(at(100));
        }))
        .await,
        ["b"]
    );
}

async fn a_window_of_time_holds_both_ends(side: &Side) {
    for (i, id) in ["a", "b", "c", "d", "e"].into_iter().enumerate() {
        side.record(&make(id, "o", i as i64 * 10)).await.unwrap();
    }
    let run = |after: Option<i64>, before: Option<i64>| {
        let side = &side;
        async move {
            let mut f = filter();
            f.updated_after = after.map(at);
            f.updated_before = before.map(at);
            let p = side.query(&f, None, 50).await.unwrap();
            ids(&p).into_iter().map(str::to_owned).collect::<Vec<_>>()
        }
    };
    assert_eq!(run(Some(10), Some(30)).await, ["d", "c", "b"]);
    assert_eq!(run(Some(11), Some(29)).await, ["c"]);
    assert_eq!(run(Some(40), None).await, ["e"]);
    assert_eq!(run(None, Some(0)).await, ["a"]);
    assert_eq!(run(Some(31), Some(30)).await, Vec::<String>::new());
    assert_eq!(run(Some(-1_000_000), Some(1_000_000)).await.len(), 5);
}

async fn pages_by_cursor_with_equal_times(side: &Side) {
    // nine records in three moments; among equals the greater id comes first, as bytes
    let names = ["a", "B", "é", "Z", "z", "m", "A", "_", "10"];
    for (i, id) in names.into_iter().enumerate() {
        side.record(&make(id, "o", (i as i64 / 3) * 10))
            .await
            .unwrap();
    }
    let all = side.query(&filter(), None, 100).await.unwrap();
    assert_eq!(ids(&all), ["_", "A", "10", "z", "m", "Z", "é", "a", "B"]);
    for size in [1, 2, 4, 9, 10] {
        let mut seen: Vec<String> = vec![];
        let mut cursor: Option<CorrelationCursor> = None;
        loop {
            let p = side.query(&filter(), cursor.as_ref(), size).await.unwrap();
            seen.extend(ids(&p).into_iter().map(str::to_owned));
            match p.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        assert_eq!(seen, ids(&all), "pages of {size}");
    }
    // a page that is full has a cursor, also the last one
    let p = side.query(&filter(), None, 9).await.unwrap();
    assert!(p.next_cursor.is_some());
    let p = side
        .query(&filter(), p.next_cursor.as_ref(), 9)
        .await
        .unwrap();
    assert!(p.items.is_empty() && p.next_cursor.is_none());
    // a cursor that no record has: what is before it
    let at_a_gap = CorrelationCursor::from_trailing(at(10), "a".into());
    let p = side.query(&filter(), Some(&at_a_gap), 100).await.unwrap();
    assert_eq!(ids(&p), ["Z", "é", "a", "B"]);
}

async fn deleting_is_exact(side: &Side) {
    for id in ["a", "b", "c", "it's \"d\""] {
        side.record(&make(id, "occ-1", 0)).await.unwrap();
    }
    let kind = |e: Error| e.kind();
    let bad = side.delete_many(&["a".into(), String::new()]).await;
    assert_eq!(bad.map_err(kind), Err("correlations_invalid_argument"));
    assert_eq!(side.delete_many(&[]).await.unwrap(), 0);
    assert!(side.get("a").await.unwrap().is_some());

    let ids = ["a", "a", "not there", "it's \"d\""].map(String::from);
    assert_eq!(side.delete_many(&ids).await.unwrap(), 2);
    assert!(side.get("a").await.unwrap().is_none());
    assert!(side.get("b").await.unwrap().is_some());
    // gone from the lists too
    let left = side.query(&filter(), None, 50).await.unwrap();
    assert_eq!(ids_of(&left), ["c", "b"]);
    let by_occurrence = CorrelationFilter {
        agent_occurrence_id: Some("occ-1".into()),
        ..filter()
    };
    assert_eq!(
        ids_of(&side.query(&by_occurrence, None, 50).await.unwrap()),
        ["c", "b"]
    );

    assert!(side.delete_one("b").await.unwrap());
    assert!(!side.delete_one("b").await.unwrap());
    assert!(side.get("c").await.unwrap().is_some());
    // written again, it is new
    side.record(&make("b", "occ-2", 1)).await.unwrap();
    assert_eq!(
        side.get("b").await.unwrap().unwrap().agent_occurrence_id,
        "occ-2"
    );
}

fn ids_of(page: &CorrelationListPage) -> Vec<String> {
    ids(page).into_iter().map(str::to_owned).collect()
}

async fn a_long_history_goes_in_one_call(side: &Side) {
    let ids: Vec<String> = (0..40_000).map(|i| format!("none-{i}")).collect();
    for i in [7usize, 39_999] {
        side.record(&make(&ids[i], "occ-1", 0)).await.unwrap();
    }
    side.record(&make("stays", "occ-1", 0)).await.unwrap();
    assert_eq!(side.delete_many(&ids).await.unwrap(), 2);
    assert!(side.get("stays").await.unwrap().is_some());
}

async fn the_newest_come_first_after_an_update(side: &Side) {
    let (_held, clock) = clock().await;
    for (i, id) in ["a", "b", "c"].into_iter().enumerate() {
        side.record(&make(id, "o", i as i64)).await.unwrap();
    }
    clock.set(at(100));
    side.update("a", CorrelationStatus::Active, None)
        .await
        .unwrap();
    let all = side.query(&filter(), None, 10).await.unwrap();
    assert_eq!(ids(&all), ["a", "c", "b"]);
    // only one place of the record is left in each list
    let by_occurrence = CorrelationFilter {
        agent_occurrence_id: Some("o".into()),
        service_type: Some("llm".into()),
        ..filter()
    };
    assert_eq!(
        ids_of(&side.query(&by_occurrence, None, 10).await.unwrap()),
        ["a", "c", "b"]
    );
}

/// After a close and an open the answers are the same.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread")]
async fn the_new_store_answers_the_same_after_it_is_opened_again() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let one = CegBackend::open(&path).await.expect("open");
    let side = Side::Ceg(one);
    for (i, id) in ["a", "b", "c", "d"].into_iter().enumerate() {
        let mut c = make(id, "o", i as i64 / 2);
        c.trace_id = Some(format!("t{}", i % 2));
        side.record(&c).await.unwrap();
    }
    side.delete_one("b").await.unwrap();
    let f = CorrelationFilter {
        trace_id: Some("t0".into()),
        ..filter()
    };
    let before = (
        serde_json::to_string(&side.query(&filter(), None, 10).await.unwrap()).unwrap(),
        serde_json::to_string(&side.query(&f, None, 10).await.unwrap()).unwrap(),
    );
    drop(side);
    let side = Side::Ceg(CegBackend::open(&path).await.expect("open again"));
    let after = (
        serde_json::to_string(&side.query(&filter(), None, 10).await.unwrap()).unwrap(),
        serde_json::to_string(&side.query(&f, None, 10).await.unwrap()).unwrap(),
    );
    assert_eq!(before, after);
    assert!(side.get("b").await.unwrap().is_none());
    assert_eq!(ids_of(&side.query(&f, None, 10).await.unwrap()), ["c", "a"]);
}

// ---- the same calls by chance on both

#[cfg(feature = "ceg")]
mod by_chance {
    use super::*;

    /// SplitMix64: the same numbers from the same seed, on every machine.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }
        fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
            &from[self.below(from.len())]
        }
    }

    const IDS: [&str; 9] = ["a", "B", "é", "z", "m", "A", "_", "10", "it's \"q\""];
    const SERVICES: [&str; 3] = ["llm", "comm", "Comm"];
    const OCCURRENCES: [&str; 3] = ["default", "o2", "O2"];
    const TRACES: [&str; 3] = ["t1", "t2", ""];
    const METRICS: [&str; 3] = ["m1", "m2", "M1"];
    const KINDS: [CorrelationType; 4] = [
        CorrelationType::ServiceInteraction,
        CorrelationType::Metric,
        CorrelationType::Trace,
        CorrelationType::Log,
    ];
    const POLICIES: [RetentionPolicy; 4] = [
        RetentionPolicy::Raw,
        RetentionPolicy::Aggregated,
        RetentionPolicy::Summary,
        RetentionPolicy::RetainedIndefinitely,
    ];
    const STATUSES: [CorrelationStatus; 5] = [
        CorrelationStatus::Pending,
        CorrelationStatus::Active,
        CorrelationStatus::Completed,
        CorrelationStatus::Failed,
        CorrelationStatus::Cancelled,
    ];

    /// A few moments, so that they are equal often; one before 1970 and one far away.
    fn moment(r: &mut Rng) -> DateTime<Utc> {
        match r.below(40) {
            0 => {
                Utc.with_ymd_and_hms(1965, 5, 5, 5, 5, 5).unwrap()
                    + Duration::microseconds(r.below(3) as i64)
            }
            1 => Utc.with_ymd_and_hms(9000, 1, 1, 0, 0, 0).unwrap(),
            // some have a part of a microsecond: it is cut off, not rounded
            _ => {
                let part = if r.one_in(3) { r.below(1000) as i64 } else { 0 };
                at(r.below(6) as i64) + Duration::nanoseconds(part)
            }
        }
    }

    fn a_value(r: &mut Rng) -> Option<serde_json::Value> {
        Some(match r.below(8) {
            0 => return None,
            1 => serde_json::Value::Null,
            2 => serde_json::json!({"z": 1, "a": [1, 2.5, null, "é"]}),
            3 => serde_json::json!([]),
            4 => serde_json::json!(1.0),
            5 => serde_json::json!("text \u{0}"),
            6 => serde_json::json!({"channel": *r.pick(&["c1", "c2"])}),
            _ => serde_json::json!(true),
        })
    }

    fn text(r: &mut Rng, of: &[&str]) -> Option<String> {
        if r.one_in(3) {
            None
        } else {
            Some((*r.pick(of)).to_owned())
        }
    }

    fn a_correlation(r: &mut Rng) -> Correlation {
        let mut c = make(r.pick(&IDS), r.pick(&OCCURRENCES), 0);
        if r.one_in(30) {
            match r.below(5) {
                0 => c.correlation_id.clear(),
                1 => c.service_type.clear(),
                2 => c.handler_name.clear(),
                3 => c.action_type.clear(),
                _ => c.agent_occurrence_id.clear(),
            }
        }
        c.service_type = r.pick(&SERVICES).to_string();
        if r.one_in(30) {
            c.service_type.clear();
        }
        c.handler_name = format!("h{}", r.below(2));
        c.request_data = a_value(r);
        c.response_data = a_value(r);
        c.status = *r.pick(&STATUSES);
        c.created_at = moment(r);
        c.updated_at = moment(r);
        c.correlation_type = *r.pick(&KINDS);
        c.timestamp = r.one_in(2).then(|| moment(r));
        c.metric_name = text(r, &METRICS);
        c.metric_value = match r.below(8) {
            0 => Some(f64::NAN),
            1 => Some(-0.0),
            2 => Some(f64::INFINITY),
            3 => Some(1e308),
            4 => Some(42.0),
            5 => Some(0.1),
            _ => None,
        };
        c.log_level = text(r, &["INFO", "WARN"]);
        c.trace_id = text(r, &TRACES);
        c.span_id = text(r, &["s1", "s2"]);
        c.parent_span_id = text(r, &["s1", "s2"]);
        c.tags = a_value(r);
        c.retention_policy = *r.pick(&POLICIES);
        c
    }

    fn a_filter(r: &mut Rng) -> CorrelationFilter {
        let mut f = filter();
        if r.one_in(3) {
            f.service_type = Some(r.pick(&SERVICES).to_string());
        }
        if r.one_in(4) {
            f.correlation_type = Some(*r.pick(&KINDS));
        }
        if r.one_in(5) {
            f.trace_id = Some(r.pick(&TRACES).to_string());
        }
        if r.one_in(5) {
            f.metric_name = Some(r.pick(&METRICS).to_string());
        }
        if r.one_in(3) {
            f.agent_occurrence_id = Some(r.pick(&OCCURRENCES).to_string());
        }
        if r.one_in(5) {
            f.retention_policy = Some(*r.pick(&POLICIES));
        }
        if r.one_in(4) {
            f.timestamp_after = Some(moment(r));
        }
        if r.one_in(4) {
            f.timestamp_before = Some(moment(r));
        }
        if r.one_in(4) {
            f.updated_after = Some(moment(r));
        }
        if r.one_in(4) {
            f.updated_before = Some(moment(r));
        }
        f
    }

    /// What a call answered, as text: a value, or the kind of the error. The numbers are compared by their bits, too.
    fn shown<T: serde::Serialize>(said: Result<T, Error>) -> String {
        match said {
            Ok(v) => serde_json::to_string(&v).unwrap() + &bits(&serde_json::to_value(&v).unwrap()),
            Err(e) => format!("error {}", e.kind()),
        }
    }

    fn bits(v: &serde_json::Value) -> String {
        match v {
            serde_json::Value::Number(n) => format!("#{:x}", n.as_f64().map_or(0, f64::to_bits)),
            serde_json::Value::Array(a) => a.iter().map(bits).collect(),
            serde_json::Value::Object(o) => o.values().map(bits).collect(),
            _ => String::new(),
        }
    }

    async fn run(seed: u64, steps: usize) {
        let (_held, clock) = clock().await;
        let (old, new) = (Side::sqlite().await, Side::ceg().await); // AT-THE-CUT
        let mut answers = answers::Answers::open("correlations", seed, steps + steps.div_ceil(25));
        let mut asked = 0;
        let mut r = Rng(seed);
        for step in 0..steps {
            let now = moment(&mut r);
            clock.set(now);
            let (what, a, b): (String, String, String) = match r.below(10) {
                0..=2 => {
                    let c = a_correlation(&mut r);
                    (
                        format!("record {}", serde_json::to_string(&c).unwrap()),
                        shown(old.record(&c).await), // AT-THE-CUT
                        shown(new.record(&c).await),
                    )
                }
                3 => {
                    let id = if r.one_in(20) {
                        String::new()
                    } else {
                        r.pick(&IDS).to_string()
                    };
                    (
                        format!("get {id:?}"),
                        shown(old.get(&id).await), // AT-THE-CUT
                        shown(new.get(&id).await),
                    )
                }
                4 | 5 => {
                    let id = if r.one_in(20) {
                        String::new()
                    } else {
                        r.pick(&IDS).to_string()
                    };
                    let (status, response) = (*r.pick(&STATUSES), a_value(&mut r));
                    (
                        format!("update {id:?} {status:?} {response:?} at {now}"),
                        shown(old.update(&id, status, response.clone()).await), // AT-THE-CUT
                        shown(new.update(&id, status, response).await),
                    )
                }
                6 => {
                    let mut list: Vec<String> =
                        (0..r.below(5)).map(|_| r.pick(&IDS).to_string()).collect();
                    if r.one_in(15) {
                        list.push(String::new());
                    }
                    (
                        format!("delete {list:?}"),
                        shown(old.delete_many(&list).await), // AT-THE-CUT
                        shown(new.delete_many(&list).await),
                    )
                }
                7 => {
                    let id = r.pick(&IDS).to_string();
                    (
                        format!("delete one {id:?}"),
                        shown(old.delete_one(&id).await), // AT-THE-CUT
                        shown(new.delete_one(&id).await),
                    )
                }
                _ => {
                    let f = a_filter(&mut r);
                    let limit = *r.pick(&[1, 2, 3, 5, 50, 10_000, 0, -1, 10_001]);
                    let cursor = r.one_in(3).then(|| CorrelationCursor {
                        version: if r.one_in(15) {
                            "v2".into()
                        } else {
                            "v1".into()
                        },
                        last_ts: moment(&mut r),
                        last_id: r.pick(&IDS).to_string(),
                    });
                    (
                        format!("query {f:?} {cursor:?} {limit}"),
                        shown(old.query(&f, cursor.as_ref(), limit).await), // AT-THE-CUT
                        shown(new.query(&f, cursor.as_ref(), limit).await),
                    )
                }
            };
            answers.check(asked, &what, &a, &b);
            asked += 1;
            assert_eq!(a, b, "seed {seed} step {step}: {what}"); // AT-THE-CUT
                                                                 // and every record, one by one, now and then
            if step % 25 == 0 {
                // every record and the whole list, as one answer
                let (mut a, mut b) = (String::new(), String::new());
                for id in IDS {
                    a += &shown(old.get(id).await); // AT-THE-CUT
                    b += &shown(new.get(id).await);
                }
                let f = filter();
                a += &shown(old.query(&f, None, 10_000).await); // AT-THE-CUT
                b += &shown(new.query(&f, None, 10_000).await);
                answers.check(asked, &"all", &a, &b);
                asked += 1;
                assert_eq!(
                    a, b,
                    "seed {seed} step {step}: the records and the whole list after {what}"
                ); // AT-THE-CUT
            }
        }
        answers.finish();
    }

    fn steps() -> usize {
        std::env::var("CORRELATIONS_STEPS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3_000)
    }

    macro_rules! seeds {
        ($($name:ident = $seed:literal),*) => {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() { run($seed, steps()).await }
            )*
        };
    }
    seeds!(
        seed_1 = 1,
        seed_2 = 2,
        seed_3 = 3,
        seed_7 = 7,
        seed_42 = 42,
        seed_1001 = 1001
    );
}

// ---- the times

/// `cargo nextest run --run-ignored only`: the newest page of a chat, and a thousand writes, among many.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timing"]
async fn times() {
    #[allow(unused_mut)]
    let mut sides = vec![("SQLite", Side::sqlite().await)]; // AT-THE-CUT
    #[cfg(feature = "ceg")]
    sides.push(("the new store", Side::ceg().await));
    for (name, side) in &sides {
        let mut made = 0_i64;
        for among in [1_000_i64, 100_000] {
            while made < among {
                let mut c = make(&format!("old-{made}"), "default", made);
                c.service_type = ["comm", "llm", "tool"][(made % 3) as usize].into();
                c.request_data = Some(serde_json::json!({"channel": format!("ch{}", made % 20)}));
                side.record(&c).await.unwrap();
                made += 1;
            }
            let chat = CorrelationFilter {
                agent_occurrence_id: Some("default".into()),
                service_type: Some("comm".into()),
                ..filter()
            };
            let started = std::time::Instant::now();
            for _ in 0..20 {
                let p = side.query(&chat, None, 50).await.unwrap();
                assert_eq!(p.items.len(), 50);
            }
            let page = started.elapsed() / 20;
            let started = std::time::Instant::now();
            for i in 0..1_000 {
                side.record(&make(&format!("new-{among}-{i}"), "default", made + i))
                    .await
                    .unwrap();
            }
            let writes = started.elapsed();
            made += 1_000;
            eprintln!("TIMES {name}: among {among}: newest page of the chat {page:?}, 1,000 writes {writes:?}");
        }
    }
}

// ---- beside writers (the new store only)

/// Many writers record the same ids at once, each with another occurrence. One of them wins for each id, and the record stands in
/// the list of that occurrence alone.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_writer_is_one_beside_other_writers() {
    let store = Arc::new(CegBackend::open_in_memory().await.expect("open"));
    for i in 0..300 {
        // all of them begin at the same moment
        let start = Arc::new(tokio::sync::Barrier::new(6));
        let mut tasks = vec![];
        for writer in 0..6 {
            let (store, start) = (store.clone(), start.clone());
            tasks.push(tokio::spawn(async move {
                let c = make(&format!("id-{i}"), &format!("occ-{writer}"), 0);
                start.wait().await;
                store.record_correlation(c).await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    }
    let mut all = 0;
    for writer in 0..6 {
        let f = CorrelationFilter {
            agent_occurrence_id: Some(format!("occ-{writer}")),
            ..filter()
        };
        all += store
            .query_correlations(f, None, 10_000)
            .await
            .unwrap()
            .items
            .len();
    }
    assert_eq!(all, 300);
}

/// A reader asks for all of a list again and again while a writer moves records to the newest place: it has each of them once.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_beside_a_writer_is_whole() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let store = Arc::new(CegBackend::open_in_memory().await.expect("open"));
    for i in 0..400 {
        store
            .record_correlation(make(&format!("id-{i}"), "occ", i))
            .await
            .unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let writer = tokio::spawn({
        let (store, stop) = (store.clone(), stop.clone());
        async move {
            let mut n = 0;
            while !stop.load(SeqCst) {
                store
                    .update_correlation_status(
                        &format!("id-{}", n % 400),
                        CorrelationStatus::Active,
                        None,
                    )
                    .await
                    .unwrap();
                n += 1;
            }
            n
        }
    });
    for _ in 0..150 {
        let page = store
            .query_correlations(filter(), None, 10_000)
            .await
            .unwrap();
        let mut names: Vec<_> = page
            .items
            .iter()
            .map(|c| c.correlation_id.clone())
            .collect();
        names.sort();
        names.dedup();
        assert_eq!((page.items.len(), names.len()), (400, 400));
    }
    stop.store(true, SeqCst);
    assert!(writer.await.unwrap() > 20, "nobody wrote beside the list");
}
