//! Probes of a reviewer. Each prints what it saw; the asserts say what ought to hold.
#![cfg(all(feature = "ceg-under-test", feature = "cirisgraph"))]
#![allow(clippy::all)]
use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::correlations::{
    Correlation, CorrelationFilter, CorrelationService, CorrelationStatus, CorrelationType,
    RetentionPolicy,
};
use ciris_persist::deferral_reports::sqlite::SqliteDeferralReportBackend;
use ciris_persist::deferral_reports::{DeferralFilter, DeferralReport, DeferralReportService};
use ciris_persist::graph::sqlite::SqliteGraphBackend;
use ciris_persist::graph::{
    EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService, NodeFilter,
};
use ciris_persist::store::ceg::{for_tests, CegBackend};
use ciris_persist::store::{Backend, SqliteBackend};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const LOCAL: GraphScope = GraphScope::Local;
fn base() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap()
}
fn at(us: i64) -> DateTime<Utc> {
    base() + Duration::microseconds(us)
}
fn node(id: &str, kind: &str, attributes: Value, t: i64) -> GraphNode {
    GraphNode {
        node_id: id.into(),
        scope: LOCAL,
        node_type: kind.into(),
        attributes,
        version: 1,
        updated_by: "t".into(),
        updated_at: at(t),
        created_at: at(t),
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    }
}
fn edge(id: &str, from: &str, to: &str, words: &str) -> GraphEdge {
    GraphEdge {
        edge_id: id.into(),
        source_node_id: from.into(),
        target_node_id: to.into(),
        scope: LOCAL,
        relationship: "R".into(),
        weight: None,
        attributes: json!({ "w": words }),
        created_at: at(1),
    }
}
fn all() -> NodeFilter {
    NodeFilter {
        scope: Some(LOCAL),
        ..NodeFilter::default()
    }
}
async fn ids(b: &CegBackend, f: NodeFilter) -> Result<Vec<String>, String> {
    b.query_nodes(f, None, 10_000)
        .await
        .map(|p| p.items.into_iter().map(|n| n.node_id).collect())
        .map_err(|e| e.to_string())
}
fn named(id: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update((id.len() as u64).to_be_bytes());
    h.update(id.as_bytes());
    h.finalize().to_vec()
}
async fn parents(b: &CegBackend) {
    b.for_tests().put_fact("TASKS", &named("t"), b"{}").await.unwrap();
    b.for_tests().put_fact("THOUGHTS", &named("h"), b"{}").await.unwrap();
}
fn report(id: &str, created: DateTime<Utc>) -> DeferralReport {
    DeferralReport {
        message_id: id.into(),
        task_id: "t".into(),
        thought_id: "h".into(),
        package: None,
        created_at: created,
        resolved_at: None,
        resolution_notes: None,
    }
}

/// A report whose time does not read back: refused on SQLite with nothing kept.
#[tokio::test(flavor = "multi_thread")]
async fn p1_a_report_that_does_not_read_back() {
    let sq = SqliteBackend::open_in_memory().await.unwrap();
    sq.run_migrations().await.unwrap();
    sq.conn_handle().lock().execute_batch("PRAGMA foreign_keys = OFF").unwrap();
    let old = SqliteDeferralReportBackend::new(sq.conn_handle());
    let new = CegBackend::open_in_memory().await.unwrap();
    parents(&new).await;
    let far = DateTime::<Utc>::MAX_UTC;
    let (a, b) = (
        old.record_deferral(report("m", far)).await.is_ok(),
        new.record_deferral(report("m", far)).await.is_ok(),
    );
    let (ga, gb) = (old.get_deferral("m").await.is_ok(), new.get_deferral("m").await.is_ok());
    let f = DeferralFilter::default();
    let (la, lb) = (
        old.list_active_deferrals(f.clone(), 10).await.is_ok(),
        new.list_active_deferrals(f, 10).await.is_ok(),
    );
    eprintln!("P1 recorded {a}/{b}, get ok {ga}/{gb}, list ok {la}/{lb} (SQLite/new)");
    assert_eq!((a, ga, la), (b, gb, lb));
}

/// A node's places are lost and the store knows that it lost facts: the next open puts lists right.
#[tokio::test(flavor = "multi_thread")]
async fn p2_places_of_a_node_lost() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    for i in 0..4 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({}), i), 0, false).await.unwrap();
    }
    // all places of one node
    let places = b.for_tests().fact_keys("GRAPH_LISTED").await.unwrap();
    let of = places.iter().find(|p| p.len() > 32).unwrap();
    let key = of[of.len() - 32..].to_vec();
    for p in places.iter().filter(|p| p.len() > 32 && p.ends_with(&key)) {
        b.for_tests().delete_fact("GRAPH_LISTED", p).await.unwrap();
    }
    drop(b);
    for_tests::say_facts_were_lost(&path).unwrap();
    let b = CegBackend::open(&path).await.unwrap();
    let (list, n) = (ids(&b, all()).await, b.count_nodes(all()).await.unwrap());
    let mut held = 0;
    for i in 0..4 {
        held += usize::from(b.get_node(&format!("n{i}"), LOCAL).await.unwrap().is_some());
    }
    eprintln!("P2 sure {} held {held} listed {list:?} counted {n}", b.for_tests().absence_is_sure());
    assert_eq!((held, list.unwrap().len(), n), (4, 4, 4));
}

/// The oldest node is lost and its places are not: what the sweep of old nodes does then.
#[tokio::test(flavor = "multi_thread")]
async fn p3_a_place_without_its_node_stops_the_sweep() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    for i in 0..4 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({}), i), 0, false).await.unwrap();
    }
    let places = b.for_tests().fact_keys("GRAPH_LISTED").await.unwrap();
    // the newest first: the last of the list by time is the oldest
    let of = places.iter().filter(|p| p.len() > 32 && p[0] == 1).last().unwrap();
    b.for_tests().delete_fact("GRAPH_NODES", &of[of.len() - 32..]).await.unwrap();
    drop(b);
    for_tests::say_facts_were_lost(&path).unwrap();
    let b = CegBackend::open(&path).await.unwrap();
    let mut went = vec![];
    for _ in 0..3 {
        went.push(b.delete_nodes_before(LOCAL, "user", at(100), 1).await.unwrap());
    }
    let (list, n) = (ids(&b, all()).await, b.count_nodes(all()).await.unwrap());
    eprintln!("P3 went {went:?} left {list:?} counted {n}");
    assert_eq!((went, n), (vec![1, 1, 1], 0));
}

/// A damaged edge is written anew with other ends, as its table of remedies says.
#[tokio::test(flavor = "multi_thread")]
async fn p4_a_damaged_edge_written_anew() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    for id in ["a", "b", "c", "d"] {
        b.upsert_node(node(id, "user", json!({}), 1), 0, false).await.unwrap();
    }
    b.upsert_edge(edge("e1", "a", "b", "unusual-words-here"), false).await.unwrap();
    drop(b);
    let hit = for_tests::lose_fact(&path, b"unusual-words-here").unwrap();
    let b = CegBackend::open(&path).await.unwrap();
    let was = b.get_edges_for_node("a", LOCAL, EdgeDirection::Both, None).await.map(|e| e.len());
    eprintln!("P4 hit {hit}; sure {}; before {was:?}", b.for_tests().absence_is_sure());
    b.upsert_edge(edge("e1", "c", "d", "new"), false).await.unwrap();
    let of_a = b.get_edges_for_node("a", LOCAL, EdgeDirection::Both, None).await.unwrap();
    let deleted = b.delete_node("a", LOCAL, true).await.unwrap();
    let of_c = b.get_edges_for_node("c", LOCAL, EdgeDirection::Both, None).await.unwrap();
    eprintln!("P4 edges of a {:?}; a deleted {deleted}; edges of c {}", of_a.iter().map(|e| (&e.source_node_id, &e.target_node_id)).collect::<Vec<_>>(), of_c.len());
    assert_eq!((was.is_err(), of_a.len(), of_c.len()), (true, 0, 1));
}

/// The same where the edge's bytes are whole and say nothing.
#[tokio::test(flavor = "multi_thread")]
async fn p4b_an_undecodable_edge_written_anew() {
    let b = CegBackend::open_in_memory().await.unwrap();
    b.upsert_edge(edge("e1", "a", "b", "x"), false).await.unwrap();
    let k = b.for_tests().fact_keys("GRAPH_EDGES").await.unwrap().remove(0);
    b.for_tests().put_fact("GRAPH_EDGES", &k, b"no record").await.unwrap();
    let again = b.upsert_edge(edge("e1", "a", "b", "x"), false).await;
    eprintln!("P4b {again:?}");
    assert!(again.is_ok());
}

/// A node that cannot be read when the lists are made.
#[tokio::test(flavor = "multi_thread")]
async fn p5_an_unreadable_node_when_the_lists_are_made() {
    let b = CegBackend::open_in_memory().await.unwrap();
    for i in 0..3 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({}), i), 0, false).await.unwrap();
    }
    let k = b.for_tests().fact_keys("GRAPH_NODES").await.unwrap().remove(0);
    b.for_tests().put_fact("GRAPH_NODES", &k, b"no record").await.unwrap();
    let before = ids(&b, all()).await;
    b.for_tests().delete_fact("GRAPH_LISTED", &[0]).await.unwrap();
    let after = ids(&b, all()).await;
    eprintln!("P5 before {before:?} after the lists were made anew {after:?} counted {:?}", b.count_nodes(all()).await);
    assert!(before.is_err() && after.is_err());
}

/// Everything older than the end of time.
#[tokio::test(flavor = "multi_thread")]
async fn p6_before_the_end_of_time() {
    let b = CegBackend::open_in_memory().await.unwrap();
    b.upsert_node(node("a", "user", json!({}), 1), 0, false).await.unwrap();
    let went = b.delete_nodes_before(LOCAL, "user", DateTime::<Utc>::MAX_UTC, 10).await;
    eprintln!("P6 {went:?}");
    assert_eq!(went.unwrap(), 1);
}

/// What a damaged oldest node does to the sweep, and to the search.
#[tokio::test(flavor = "multi_thread")]
async fn p7_a_damaged_node_shuts_what() {
    let b = CegBackend::open_in_memory().await.unwrap();
    for i in 0..5 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({"k": i}), i), 0, false).await.unwrap();
    }
    let places = b.for_tests().fact_keys("GRAPH_LISTED").await.unwrap();
    let of = places.iter().filter(|p| p.len() > 32 && p[0] == 1).last().unwrap();
    b.for_tests().put_fact("GRAPH_NODES", &of[of.len() - 32..], b"no record").await.unwrap();
    let q = ids(&b, all()).await;
    let newest = b.query_nodes(all(), None, 2).await.map(|p| p.items.len()).map_err(|e| e.to_string());
    let sweep = b.delete_nodes_before(LOCAL, "user", at(100), 2).await.map_err(|e| e.to_string());
    let sweep_all = b.delete_nodes_before(LOCAL, "user", at(100), 100).await.map_err(|e| e.to_string());
    let types = b.count_nodes_by_type(LOCAL).await.map_err(|e| e.to_string());
    eprintln!("P7 list {q:?}\nP7 newest two {newest:?}\nP7 sweep of two {sweep:?}\nP7 sweep of all {sweep_all:?}\nP7 types {types:?}");
}

/// A bad path behind a member that does not match.
#[tokio::test(flavor = "multi_thread")]
async fn p8_a_bad_path_behind_a_good_one() {
    let sq = SqliteBackend::open_in_memory().await.unwrap();
    sq.run_migrations().await.unwrap();
    let old = SqliteGraphBackend::new(sq.conn_handle());
    let new = CegBackend::open_in_memory().await.unwrap();
    for (id, a, t) in [("x", json!({"a": 1}), 1), ("y", json!({"b": 1}), 5), ("z", json!({"a": 2}), 9)] {
        old.upsert_node(node(id, "user", a.clone(), t), 0, false).await.unwrap();
        new.upsert_node(node(id, "user", a, t), 0, false).await.unwrap();
    }
    let mut differ = vec![];
    for bad in ["[", "b[", "k[x]", "", "a..b", "\"q"] {
        for kind in [None, Some("user".to_string())] {
            for (after, before) in [(None, None), (Some(at(5)), None), (None, Some(at(0)))] {
                let mut o = serde_json::Map::new();
                o.insert("a".into(), json!(1));
                o.insert(format!("b{bad}"), json!(2));
                let f = NodeFilter { node_type: kind.clone(), attributes_contains: Some(Value::Object(o)), updated_after: after, updated_before: before, ..all() };
                for limit in [1, 50] {
                    let say = |r: Result<ciris_persist::graph::NodeListPage, ciris_persist::graph::Error>| r.map(|p| p.items.len()).map_err(|e| e.kind().to_string());
                    let (x, y) = (say(old.query_nodes(f.clone(), None, limit).await), say(new.query_nodes(f.clone(), None, limit).await));
                    if x != y { differ.push(format!("query b{bad} {kind:?} {after:?} {before:?} {limit}: {x:?} / {y:?}")); }
                }
                let (x, y) = (old.count_nodes(f.clone()).await.map_err(|e| e.kind().to_string()), new.count_nodes(f).await.map_err(|e| e.kind().to_string()));
                if x != y { differ.push(format!("count b{bad} {kind:?} {after:?} {before:?}: {x:?} / {y:?}")); }
            }
        }
    }
    eprintln!("P8 {}", differ.join("\nP8 "));
    assert!(differ.is_empty());
}

fn correlation(id: &str, t: i64, words: &str) -> Correlation {
    Correlation {
        correlation_id: id.into(),
        service_type: "comm".into(),
        handler_name: "h".into(),
        action_type: "speak".into(),
        request_data: Some(json!({ "w": words })),
        response_data: None,
        status: CorrelationStatus::Pending,
        created_at: at(t),
        updated_at: at(t),
        correlation_type: CorrelationType::ServiceInteraction,
        timestamp: None,
        metric_name: None,
        metric_value: None,
        log_level: None,
        trace_id: Some("tr".into()),
        span_id: None,
        parent_span_id: None,
        tags: None,
        retention_policy: RetentionPolicy::Raw,
        agent_occurrence_id: "o".into(),
    }
}

/// Nothing of a deleted or replaced text is in any file, and no list names it.
#[tokio::test(flavor = "multi_thread")]
async fn p9_deleted_is_gone_from_the_files() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    b.record_correlation(correlation("corr-id-gone", 1, "secret-words-1")).await.unwrap();
    b.upsert_node(node("node-id-gone", "type-gone", json!({"label_gone": "secret-words-2"}), 1), 0, false).await.unwrap();
    b.upsert_node(node("other-gone", "type-gone", json!({"label_gone": "secret-words-3"}), 1), 0, false).await.unwrap();
    b.upsert_edge(edge("edge-id-gone", "node-id-gone", "elsewhere", "secret-words-4"), false).await.unwrap();
    b.upsert_edge(edge("loop-gone", "other-gone", "other-gone", "secret-words-5"), false).await.unwrap();
    b.upsert_node(node("other-gone", "type-gone", json!({"label_gone": "secret-words-6"}), 2), 1, false).await.unwrap();
    b.delete_correlation("corr-id-gone").await.unwrap();
    b.delete_node("node-id-gone", LOCAL, true).await.unwrap();
    assert_eq!(b.delete_nodes_before(LOCAL, "type-gone", at(50), 10).await.unwrap(), 1);
    let counts = b.for_tests().counts().await.unwrap();
    eprintln!("P9 facts {:?}", counts.facts);
    drop(b);
    let mut found = vec![];
    let mut folders = vec![path.clone()];
    while let Some(f) = folders.pop() {
        for e in std::fs::read_dir(f).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() { folders.push(p); continue; }
            let bytes = std::fs::read(&p).unwrap();
            for w in ["corr-id-gone", "node-id-gone", "type-gone", "label_gone", "secret-words", "edge-id-gone", "loop-gone", "other-gone"] {
                if bytes.windows(w.len()).any(|x| x == w.as_bytes()) {
                    found.push(format!("{w} in {:?}", p.file_name().unwrap()));
                }
            }
        }
    }
    eprintln!("P9 found {found:?}");
    for s in ["CORRELATIONS", "CORRELATIONS_LISTED", "GRAPH_NODES", "GRAPH_EDGES", "GRAPH_EDGES_AT"] {
        assert!(!counts.facts.contains_key(s), "{s}");
    }
    assert!(counts.facts.get("GRAPH_LISTED").copied().unwrap_or(0) <= 1);
    assert!(found.is_empty());
}

/// A record of the chat whose JSON does not read back is an error of the whole list, not left out.
#[tokio::test(flavor = "multi_thread")]
async fn p10_a_correlation_that_does_not_read_back() {
    let b = CegBackend::open_in_memory().await.unwrap();
    b.record_correlation(correlation("a", 1, "x")).await.unwrap();
    let mut far = correlation("b", 2, "x");
    far.created_at = DateTime::<Utc>::MAX_UTC;
    b.record_correlation(far).await.unwrap();
    let said = b.query_correlations(CorrelationFilter::default(), None, 10).await;
    eprintln!("P10 {:?}", said.map(|p| p.items.len()).map_err(|e| e.to_string()));
}

/// What the sweep of old nodes costs.
#[tokio::test(flavor = "multi_thread")]
async fn cost_of_the_sweep() {
    use std::time::Instant;
    let b = CegBackend::open_in_memory().await.unwrap();
    let mut made = 0_i64;
    for among in [20_000_i64, 100_000] {
        while made < among {
            let n = node(&format!("n{made}"), "tsdb", json!({"k": made % 50, "w": "w".repeat(200)}), made);
            b.upsert_node(n, 0, false).await.unwrap();
            if made % 10 == 0 && made > 0 {
                b.upsert_edge(edge(&format!("e{made}"), &format!("n{made}"), &format!("n{}", made - 1), "x"), false).await.unwrap();
            }
            made += 1;
        }
        let t = Instant::now();
        assert_eq!(b.delete_nodes_before(LOCAL, "tsdb", at(-5), 1000).await.unwrap(), 0);
        eprintln!("COST among {among}: none is older {:?}", t.elapsed());
        for limit in [1_i64, 100, 1000] {
            let t = Instant::now();
            assert_eq!(b.delete_nodes_before(LOCAL, "tsdb", at(10_000_000), limit).await.unwrap(), limit as u64);
            eprintln!("COST among {among}: all are older, limit {limit}: {:?}", t.elapsed());
        }
        let t = Instant::now();
        for _ in 0..5 {
            b.query_nodes(NodeFilter { attributes_contains: Some(json!({"k": 77})), ..all() }, None, 50).await.unwrap();
        }
        eprintln!("COST among {among}: a search by attribute that finds none {:?}", t.elapsed() / 5);
    }
    let left = b.count_nodes(all()).await.unwrap();
    let t = Instant::now();
    let (mut calls, mut gone) = (0, 0);
    loop {
        let n = b.delete_nodes_before(LOCAL, "tsdb", at(10_000_000), 1000).await.unwrap();
        calls += 1;
        gone += n;
        if n < 1000 { break; }
    }
    eprintln!("COST drain of {left} by 1000: {calls} calls, {gone} gone, {:?}", t.elapsed());
    for i in 0..20_000 {
        b.upsert_node(node(&format!("m{i}"), "tsdb", json!({"k": 1}), i), 0, false).await.unwrap();
    }
    let t = Instant::now();
    assert_eq!(b.delete_nodes_before(LOCAL, "tsdb", at(10_000_000), i64::MAX).await.unwrap(), 20_000);
    eprintln!("COST 20,000 in one call: {:?}", t.elapsed());
}

/// A damaged report: is there a call that opens the list of the open ones again?
#[tokio::test(flavor = "multi_thread")]
async fn p11_a_damaged_report_shuts_the_list() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    parents(&b).await;
    b.record_deferral(report("m1", at(1))).await.unwrap();
    let mut r = report("m2", at(2));
    r.resolution_notes = Some("unusual-words-here".into());
    b.record_deferral(r.clone()).await.unwrap();
    drop(b);
    let hit = for_tests::lose_fact(&path, b"unusual-words-here").unwrap();
    let b = CegBackend::open(&path).await.unwrap();
    let f = DeferralFilter::default();
    let list = b.list_active_deferrals(f.clone(), 10).await.is_ok();
    let get = b.get_deferral("m2").await.is_ok();
    let again = b.record_deferral(r).await.is_ok();
    let resolved = b.resolve_deferral("m2", at(5), None).await.is_ok();
    let after = b.list_active_deferrals(f, 10).await.is_ok();
    eprintln!("P11 hit {hit}; ok: list {list}, get {get}, record again {again}, resolve {resolved}, list after {after}");
    assert!(after);
}

/// What the lists cost where a store of before has none.
#[tokio::test(flavor = "multi_thread")]
async fn cost_of_making_the_lists() {
    let b = CegBackend::open_in_memory().await.unwrap();
    for i in 0..50_000 {
        b.upsert_node(node(&format!("n{i}"), "tsdb", json!({"k": i % 50, "w": "w".repeat(200)}), i), 0, false).await.unwrap();
    }
    b.for_tests().delete_fact("GRAPH_LISTED", &[0]).await.unwrap();
    let t = std::time::Instant::now();
    b.get_node("n1", LOCAL).await.unwrap();
    eprintln!("COST the lists of 50,000 nodes made by the first call: {:?}", t.elapsed());
}
