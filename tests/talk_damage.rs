//! What the graph, the chat records and the deferral reports do where a record is damaged, lost, or does not read back, on the new store,
//! and where SQLite has the same call, beside it. Each test says what ought to hold.
#![cfg(all(
    feature = "ceg-under-test",
    feature = "cirisgraph",
    feature = "cirislens_correlations",
    feature = "cirislens_deferral_reports"
))]

use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::correlations::{
    Correlation, CorrelationFilter, CorrelationService, CorrelationStatus, CorrelationType,
    RetentionPolicy,
};
use ciris_persist::deferral_reports::sqlite::SqliteDeferralReportBackend;
use ciris_persist::deferral_reports::{DeferralFilter, DeferralReport, DeferralReportService};
use ciris_persist::graph::sqlite::SqliteGraphBackend;
use ciris_persist::graph::{
    EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService, NodeFilter, TraversalConfig,
};
use ciris_persist::store::ceg::{for_tests, CegBackend};
use ciris_persist::store::{Backend, SqliteBackend};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const LOCAL: GraphScope = GraphScope::Local;

fn at(us: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap() + Duration::microseconds(us)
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
/// The key of a record by its id, as tasks and thoughts have it.
fn named(id: &str) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update((id.len() as u64).to_be_bytes());
    h.update(id.as_bytes());
    h.finalize().to_vec()
}
async fn parents(b: &CegBackend) {
    b.for_tests()
        .put_fact("TASKS", &named("t"), b"{}")
        .await
        .unwrap();
    b.for_tests()
        .put_fact("THOUGHTS", &named("h"), b"{}")
        .await
        .unwrap();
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
/// The key of the first node of the store, and the bytes that no call reads laid over it.
async fn damage_a_node(b: &CegBackend, id: &str) -> String {
    let keys = b.for_tests().fact_keys("GRAPH_NODES").await.unwrap();
    let mut the = None;
    for k in keys {
        let text = b
            .for_tests()
            .fact("GRAPH_NODES", &k)
            .await
            .unwrap()
            .unwrap();
        if String::from_utf8_lossy(&text).contains(&format!("\"{id}\"")) {
            the = Some(k);
        }
    }
    let key = the.expect("the node is there");
    b.for_tests()
        .put_fact("GRAPH_NODES", &key, b"no record")
        .await
        .unwrap();
    hex::encode(key)
}

/// A report whose time does not read back is refused on SQLite with nothing kept, and so on the new store.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_that_does_not_read_back_is_refused_and_nothing_is_kept() {
    let sq = SqliteBackend::open_in_memory().await.unwrap();
    sq.run_migrations().await.unwrap();
    sq.conn_handle()
        .lock()
        .execute_batch("PRAGMA foreign_keys = OFF")
        .unwrap();
    let old = SqliteDeferralReportBackend::new(sq.conn_handle());
    let new = CegBackend::open_in_memory().await.unwrap();
    parents(&new).await;
    let far = DateTime::<Utc>::MAX_UTC;
    let (a, b) = (
        old.record_deferral(report("m", far)).await.is_ok(),
        new.record_deferral(report("m", far)).await.is_ok(),
    );
    let (ga, gb) = (
        old.get_deferral("m").await.is_ok(),
        new.get_deferral("m").await.is_ok(),
    );
    let f = DeferralFilter::default();
    let (la, lb) = (
        old.list_active_deferrals(f.clone(), 10).await.is_ok(),
        new.list_active_deferrals(f, 10).await.is_ok(),
    );
    assert_eq!((a, ga, la), (b, gb, lb), "SQLite / the new store");
    assert!(!b, "refused");
    assert_eq!(
        new.for_tests().fact_keys("DEFERRALS").await.unwrap().len(),
        0,
        "nothing kept"
    );
}

/// A node's places are lost and the store knows that it lost facts: the next open puts the lists right.
#[tokio::test(flavor = "multi_thread")]
async fn places_of_a_node_that_were_lost_are_made_again_at_the_open() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    for i in 0..4 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({}), i), 0, false)
            .await
            .unwrap();
    }
    let places = b.for_tests().fact_keys("GRAPH_LISTED").await.unwrap();
    let of = places.iter().find(|p| p.len() > 32).unwrap();
    let key = of[of.len() - 32..].to_vec();
    for p in places.iter().filter(|p| p.len() > 32 && p.ends_with(&key)) {
        b.for_tests().delete_fact("GRAPH_LISTED", p).await.unwrap();
    }
    drop(b);
    for_tests::say_facts_were_lost(&path).unwrap();
    let b = CegBackend::open(&path).await.unwrap();
    assert_eq!(ids(&b, all()).await.unwrap().len(), 4);
    assert_eq!(b.count_nodes(all()).await.unwrap(), 4);
}

/// The oldest node is lost and its places are not: the sweep goes on past it.
#[tokio::test(flavor = "multi_thread")]
async fn a_place_without_its_node_does_not_stop_the_sweep() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    for i in 0..4 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({}), i), 0, false)
            .await
            .unwrap();
    }
    let places = b.for_tests().fact_keys("GRAPH_LISTED").await.unwrap();
    let of = places.iter().rfind(|p| p.len() > 32 && p[0] == 1).unwrap();
    b.for_tests()
        .delete_fact("GRAPH_NODES", &of[of.len() - 32..])
        .await
        .unwrap();
    drop(b);
    for_tests::say_facts_were_lost(&path).unwrap();
    let b = CegBackend::open(&path).await.unwrap();
    let mut went = vec![];
    for _ in 0..3 {
        went.push(
            b.delete_nodes_before(LOCAL, "user", at(100), 1)
                .await
                .unwrap(),
        );
    }
    assert_eq!(went, vec![1, 1, 1]);
    assert_eq!(b.count_nodes(all()).await.unwrap(), 0);
}

/// A damaged edge written anew takes its old places away first, and goes with its new ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_edge_written_anew_leaves_nothing_of_the_old() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    for id in ["a", "b", "c", "d"] {
        b.upsert_node(node(id, "user", json!({}), 1), 0, false)
            .await
            .unwrap();
    }
    b.upsert_edge(edge("e1", "a", "b", "unusual-words-here"), false)
        .await
        .unwrap();
    drop(b);
    assert!(for_tests::lose_fact(&path, b"unusual-words-here").unwrap() > 0);
    let b = CegBackend::open(&path).await.unwrap();
    let was = b
        .get_edges_for_node("a", LOCAL, EdgeDirection::Both, None)
        .await;
    assert!(was.is_err(), "the reader meets it");
    b.upsert_edge(edge("e1", "c", "d", "new"), false)
        .await
        .unwrap();
    let of_a = b
        .get_edges_for_node("a", LOCAL, EdgeDirection::Both, None)
        .await
        .unwrap();
    let of_c = b
        .get_edges_for_node("c", LOCAL, EdgeDirection::Both, None)
        .await
        .unwrap();
    assert_eq!((of_a.len(), of_c.len()), (0, 1));
    assert!(b.delete_node("a", LOCAL, true).await.unwrap());
    assert_eq!(
        b.get_edges_for_node("c", LOCAL, EdgeDirection::Both, None)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(b.count_edges(LOCAL).await.unwrap(), 1);
}

/// The same where the bytes of the edge are whole and say nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_edge_that_does_not_decode_is_written_anew_and_leaves_nothing_of_the_old() {
    let b = CegBackend::open_in_memory().await.unwrap();
    for id in ["a", "b", "c", "d"] {
        b.upsert_node(node(id, "user", json!({}), 1), 0, false)
            .await
            .unwrap();
    }
    b.upsert_edge(edge("e1", "a", "b", "x"), false)
        .await
        .unwrap();
    let k = b
        .for_tests()
        .fact_keys("GRAPH_EDGES")
        .await
        .unwrap()
        .remove(0);
    b.for_tests()
        .put_fact("GRAPH_EDGES", &k, b"no record")
        .await
        .unwrap();
    b.upsert_edge(edge("e1", "c", "d", "y"), false)
        .await
        .unwrap();
    let of_a = b
        .get_edges_for_node("a", LOCAL, EdgeDirection::Both, None)
        .await
        .unwrap();
    assert_eq!(of_a.len(), 0);
    assert_eq!(
        b.get_edges_for_node("d", LOCAL, EdgeDirection::Both, None)
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(b.count_edges(LOCAL).await.unwrap(), 1);
}

/// A node that cannot be read where the lists are made keeps every search that could meet it an error, and is not passed over.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_cannot_be_read_when_the_lists_are_made_keeps_the_search_an_error() {
    let b = CegBackend::open_in_memory().await.unwrap();
    for i in 0..3 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({}), i), 0, false)
            .await
            .unwrap();
    }
    let k = b
        .for_tests()
        .fact_keys("GRAPH_NODES")
        .await
        .unwrap()
        .remove(0);
    b.for_tests()
        .put_fact("GRAPH_NODES", &k, b"no record")
        .await
        .unwrap();
    assert!(ids(&b, all()).await.is_err());
    // the lists made anew
    b.for_tests()
        .delete_fact("GRAPH_LISTED", &[0])
        .await
        .unwrap();
    assert!(
        ids(&b, all()).await.is_err(),
        "still an error after the lists were made anew"
    );
    let filtered = NodeFilter {
        attributes_contains: Some(json!({"k": 1})),
        ..all()
    };
    assert!(b.count_nodes(filtered).await.is_err());
    assert!(b
        .delete_nodes_before(LOCAL, "user", at(100), 10)
        .await
        .is_err());
    // the way out: forget it by the key that the error of a read by id names, or by the id
    let said = b.get_node("n0", LOCAL).await.err().map(|e| e.to_string());
    let key = hex::encode(&k);
    if let Some(said) = said {
        assert!(said.contains(&key), "{said}");
    }
    assert!(b.forget_unreadable_graph_record(&key).await.unwrap());
    assert_eq!(ids(&b, all()).await.unwrap().len(), 2);
    assert!(
        !b.forget_unreadable_graph_record(&key).await.unwrap(),
        "nothing left"
    );
}

/// A record that can be read is forgotten by its id and not by its key.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_that_can_be_read_is_not_forgotten_by_its_key() {
    let b = CegBackend::open_in_memory().await.unwrap();
    b.upsert_node(node("a", "user", json!({}), 1), 0, false)
        .await
        .unwrap();
    let k = b
        .for_tests()
        .fact_keys("GRAPH_NODES")
        .await
        .unwrap()
        .remove(0);
    assert!(b
        .forget_unreadable_graph_record(&hex::encode(&k))
        .await
        .is_err());
    assert!(b.forget_unreadable_graph_record("zz").await.is_err());
    assert!(b.get_node("a", LOCAL).await.unwrap().is_some());
}

/// Everything older than the end of time is no time: refused, not answered 0.
#[tokio::test(flavor = "multi_thread")]
async fn a_time_after_the_year_9999_is_refused() {
    let b = CegBackend::open_in_memory().await.unwrap();
    b.upsert_node(node("a", "user", json!({}), 1), 0, false)
        .await
        .unwrap();
    for bad in [DateTime::<Utc>::MAX_UTC, DateTime::<Utc>::MIN_UTC] {
        let went = b.delete_nodes_before(LOCAL, "user", bad, 10).await;
        assert!(
            matches!(went, Err(ciris_persist::graph::Error::InvalidArgument(_))),
            "{went:?}"
        );
    }
    assert!(b.get_node("a", LOCAL).await.unwrap().is_some());
}

/// Five nodes, an edge from the newest to the third, and the third damaged. The key of the damaged one.
async fn with_a_damaged_third() -> (CegBackend, String) {
    let b = CegBackend::open_in_memory().await.unwrap();
    for i in 0..5 {
        b.upsert_node(node(&format!("n{i}"), "user", json!({"k": i}), i), 0, false)
            .await
            .unwrap();
    }
    b.upsert_edge(edge("e", "n4", "n2", "x"), false)
        .await
        .unwrap();
    let key = damage_a_node(&b, "n2").await;
    (b, key)
}

/// A damaged node is met by the search, and the error names its key.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_node_is_met_by_the_search() {
    let (b, key) = with_a_damaged_third().await;
    assert!(ids(&b, all()).await.is_err(), "the search");
    let said = b.get_node("n2", LOCAL).await.err().map(|e| e.to_string());
    assert!(
        said.is_some_and(|s| s.contains(&key)),
        "the error names the key"
    );
}

/// A count that asks of the attributes reads each node, and meets the damaged one.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_node_is_met_by_the_count_by_attribute() {
    let (b, _) = with_a_damaged_third().await;
    let by_attribute = NodeFilter {
        attributes_contains: Some(json!({"k": 1})),
        ..all()
    };
    assert!(b.count_nodes(by_attribute).await.is_err());
}

/// The sweep reads the nodes it would delete: it meets the damaged one and deletes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_node_is_met_by_the_sweep() {
    let (b, _) = with_a_damaged_third().await;
    assert!(b
        .delete_nodes_before(LOCAL, "user", at(100), 100)
        .await
        .is_err());
    assert_eq!(
        b.for_tests().fact_keys("GRAPH_NODES").await.unwrap().len(),
        5
    );
}

/// A walk that reaches the damaged node meets it.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_node_is_met_by_the_walk() {
    let (b, _) = with_a_damaged_third().await;
    let hop = TraversalConfig {
        max_depth: 2,
        direction: EdgeDirection::Both,
        edge_relationships: vec!["R".into()],
        per_level_limit: 10,
    };
    assert!(b.traverse_k_hop("n4", LOCAL, hop).await.is_err());
}

/// Where a bad path stands behind a good one, the answers are SQLite's, but for the paths that are no path: SQLite answers none for
/// some of them, and the new store refuses them whatever nodes there are (`tables_graph`, `where_the_new_store_means_less`).
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_path_behind_a_good_one_is_answered_as_sqlite_does_or_refused() {
    let sq = SqliteBackend::open_in_memory().await.unwrap();
    sq.run_migrations().await.unwrap();
    let old = SqliteGraphBackend::new(sq.conn_handle());
    let new = CegBackend::open_in_memory().await.unwrap();
    for (id, a, t) in [
        ("x", json!({"a": 1}), 1),
        ("y", json!({"b": 1}), 5),
        ("z", json!({"a": 2}), 9),
    ] {
        old.upsert_node(node(id, "user", a.clone(), t), 0, false)
            .await
            .unwrap();
        new.upsert_node(node(id, "user", a, t), 0, false)
            .await
            .unwrap();
    }
    let mut differ = vec![];
    for bad in ["[", "b[", "k[x]", "", "a..b", "\"q"] {
        for kind in [None, Some("user".to_string())] {
            for (after, before) in [(None, None), (Some(at(5)), None), (None, Some(at(0)))] {
                let mut o = serde_json::Map::new();
                o.insert("a".into(), json!(1));
                o.insert(format!("b{bad}"), json!(2));
                let f = NodeFilter {
                    node_type: kind.clone(),
                    attributes_contains: Some(Value::Object(o)),
                    updated_after: after,
                    updated_before: before,
                    ..all()
                };
                for limit in [1, 50] {
                    let say = |r: Result<
                        ciris_persist::graph::NodeListPage,
                        ciris_persist::graph::Error,
                    >| {
                        r.map(|p| p.items.len()).map_err(|e| e.kind().to_string())
                    };
                    let (x, y) = (
                        say(old.query_nodes(f.clone(), None, limit).await),
                        say(new.query_nodes(f.clone(), None, limit).await),
                    );
                    if x != y && y != Err("cirisgraph_invalid_argument".to_string()) {
                        differ.push(format!(
                            "query b{bad} {kind:?} {after:?} {before:?} {limit}: {x:?} / {y:?}"
                        ));
                    }
                }
                let (x, y) = (
                    old.count_nodes(f.clone())
                        .await
                        .map_err(|e| e.kind().to_string()),
                    new.count_nodes(f).await.map_err(|e| e.kind().to_string()),
                );
                if x != y && y != Err("cirisgraph_invalid_argument".to_string()) {
                    differ.push(format!(
                        "count b{bad} {kind:?} {after:?} {before:?}: {x:?} / {y:?}"
                    ));
                }
            }
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
}

/// Nothing of a deleted or replaced text is in any file, and no list names it.
#[tokio::test(flavor = "multi_thread")]
async fn what_is_deleted_is_gone_from_the_files() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let b = CegBackend::open(&path).await.unwrap();
    b.record_correlation(correlation("corr-id-gone", 1, "secret-words-1"))
        .await
        .unwrap();
    b.upsert_node(
        node(
            "node-id-gone",
            "type-gone",
            json!({"label_gone": "secret-words-2"}),
            1,
        ),
        0,
        false,
    )
    .await
    .unwrap();
    b.upsert_node(
        node(
            "other-gone",
            "type-gone",
            json!({"label_gone": "secret-words-3"}),
            1,
        ),
        0,
        false,
    )
    .await
    .unwrap();
    b.upsert_edge(
        edge(
            "edge-id-gone",
            "node-id-gone",
            "elsewhere",
            "secret-words-4",
        ),
        false,
    )
    .await
    .unwrap();
    b.upsert_edge(
        edge("loop-gone", "other-gone", "other-gone", "secret-words-5"),
        false,
    )
    .await
    .unwrap();
    b.upsert_node(
        node(
            "other-gone",
            "type-gone",
            json!({"label_gone": "secret-words-6"}),
            2,
        ),
        1,
        false,
    )
    .await
    .unwrap();
    b.delete_correlation("corr-id-gone").await.unwrap();
    b.delete_node("node-id-gone", LOCAL, true).await.unwrap();
    assert_eq!(
        b.delete_nodes_before(LOCAL, "type-gone", at(50), 10)
            .await
            .unwrap(),
        1
    );
    let counts = b.for_tests().counts().await.unwrap();
    for s in [
        "CORRELATIONS",
        "CORRELATIONS_LISTED",
        "GRAPH_NODES",
        "GRAPH_EDGES",
        "GRAPH_EDGES_AT",
    ] {
        assert!(!counts.facts.contains_key(s), "{s}");
    }
    assert!(counts.facts.get("GRAPH_LISTED").copied().unwrap_or(0) <= 1);
    drop(b);
    let mut found = vec![];
    let mut folders = vec![path.clone()];
    while let Some(f) = folders.pop() {
        for e in std::fs::read_dir(f).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                folders.push(p);
                continue;
            }
            let bytes = std::fs::read(&p).unwrap();
            for w in [
                "corr-id-gone",
                "node-id-gone",
                "type-gone",
                "label_gone",
                "secret-words",
                "edge-id-gone",
                "loop-gone",
                "other-gone",
            ] {
                if bytes.windows(w.len()).any(|x| x == w.as_bytes()) {
                    found.push(format!("{w} in {:?}", p.file_name().unwrap()));
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:?}");
}

/// A correlation that does not read back is damage: left out of the list, counted, and the others are served. The same for both.
#[tokio::test(flavor = "multi_thread")]
async fn a_correlation_that_does_not_read_back_is_left_out_and_counted() {
    let b = CegBackend::open_in_memory().await.unwrap();
    b.record_correlation(correlation("a", 1, "x"))
        .await
        .unwrap();
    let mut far = correlation("b", 2, "x");
    far.created_at = DateTime::<Utc>::MAX_UTC;
    b.record_correlation(far).await.unwrap();
    let page = b
        .query_correlations(CorrelationFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(
        page.items
            .iter()
            .map(|c| c.correlation_id.as_str())
            .collect::<Vec<_>>(),
        ["a"]
    );
    assert!(b.for_tests().may_have_lacked("query_correlations") > 0);
}

/// A damaged report: the list of the open ones serves the rest and counts what it left out; get stays an error; a report is closed
/// or written anew by its id.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_report_leaves_the_list_of_the_open_ones_working() {
    for way_out in ["resolve", "record"] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        let b = CegBackend::open(&path).await.unwrap();
        parents(&b).await;
        b.record_deferral(report("m1", at(1))).await.unwrap();
        let mut r = report("m2", at(2));
        r.resolution_notes = Some("unusual-words-here".into());
        b.record_deferral(r.clone()).await.unwrap();
        drop(b);
        assert!(for_tests::lose_fact(&path, b"unusual-words-here").unwrap() > 0);
        let b = CegBackend::open(&path).await.unwrap();
        let f = DeferralFilter::default();
        let list = b.list_active_deferrals(f.clone(), 10).await.unwrap();
        assert_eq!(
            list.iter()
                .map(|r| r.message_id.as_str())
                .collect::<Vec<_>>(),
            ["m1"]
        );
        assert!(
            b.for_tests().may_have_lacked("list_active_deferrals") > 0,
            "counted"
        );
        assert!(b.get_deferral("m2").await.is_err());
        match way_out {
            "resolve" => {
                assert!(b
                    .resolve_deferral("m2", at(5), Some("done".into()))
                    .await
                    .unwrap());
                let got = b.get_deferral("m2").await.unwrap().expect("readable now");
                assert!(got.resolved_at.is_some());
                let notes = got.resolution_notes.unwrap();
                assert!(
                    notes.contains("could not be read") && notes.contains("done"),
                    "{notes}"
                );
            }
            _ => {
                let said = b.record_deferral(r).await;
                assert!(said.is_ok(), "{said:?}");
                assert!(b.get_deferral("m2").await.unwrap().is_some());
            }
        }
        let after = b.list_active_deferrals(f, 10).await.unwrap();
        let mut got: Vec<_> = after.iter().map(|r| r.message_id.as_str()).collect();
        got.sort_unstable();
        assert_eq!(
            got,
            if way_out == "resolve" {
                vec!["m1"]
            } else {
                vec!["m1", "m2"]
            }
        );
    }
}

/// A node is forgotten with its edges, also one whose bytes cannot be read: its ends are looked for by its key, in the whole space.
#[tokio::test(flavor = "multi_thread")]
async fn a_node_is_forgotten_with_an_edge_that_cannot_be_read() {
    let b = CegBackend::open_in_memory().await.unwrap();
    for id in ["a", "b", "c"] {
        b.upsert_node(node(id, "user", json!({}), 1), 0, false)
            .await
            .unwrap();
    }
    b.upsert_edge(edge("e1", "a", "b", "x"), false)
        .await
        .unwrap();
    b.upsert_edge(edge("e2", "a", "c", "y"), false)
        .await
        .unwrap();
    let k = b
        .for_tests()
        .fact_keys("GRAPH_EDGES")
        .await
        .unwrap()
        .remove(0);
    b.for_tests()
        .put_fact("GRAPH_EDGES", &k, b"no record")
        .await
        .unwrap();
    assert!(b
        .get_edges_for_node("a", LOCAL, EdgeDirection::Both, None)
        .await
        .is_err());
    assert!(b.delete_node("a", LOCAL, true).await.unwrap());
    for of in ["b", "c"] {
        let edges = b
            .get_edges_for_node(of, LOCAL, EdgeDirection::Both, None)
            .await
            .unwrap();
        assert!(edges.is_empty(), "{of}");
    }
    assert_eq!(b.count_edges(LOCAL).await.unwrap(), 0);
    assert!(b
        .for_tests()
        .fact_keys("GRAPH_EDGES")
        .await
        .unwrap()
        .is_empty());
    assert!(b
        .for_tests()
        .fact_keys("GRAPH_EDGES_AT")
        .await
        .unwrap()
        .is_empty());
}
