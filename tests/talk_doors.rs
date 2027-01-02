//! The doors of the Engine that the talk services bring: the sweep of old nodes of the graph and the forgetting of a node or an
//! edge that cannot be read. Only the new store has them, and every other store says so.
#![cfg(all(feature = "ceg", feature = "cirisgraph"))]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::correlations::{
    Correlation, CorrelationFilter, CorrelationService as _, CorrelationStatus, CorrelationType,
    RetentionPolicy,
};
use ciris_persist::deferral_reports::{DeferralFilter, DeferralReport, DeferralReportService as _};
use ciris_persist::graph::{
    EdgeDirection, GraphEdge, GraphNode, GraphScope, GraphService as _, NodeFilter,
};
use ciris_persist::{BackendDispatch, Engine};
use erase_scene::person;
use serde_json::json;
use sha2::{Digest, Sha256};

fn at(us: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap() + Duration::microseconds(us)
}

fn node(id: &str, kind: &str, t: i64) -> GraphNode {
    GraphNode {
        node_id: id.into(),
        scope: GraphScope::Local,
        node_type: kind.into(),
        attributes: json!({}),
        version: 1,
        updated_by: "t".into(),
        updated_at: at(t),
        created_at: at(t),
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sweep_of_old_nodes_is_a_door_of_the_engine() {
    let dir = tempfile::tempdir().expect("a folder");
    let dsn = format!("ceg://{}", dir.path().join("node").display());
    let engine = person(7, &dsn).await.engine;
    let g = engine.graph();
    for (id, kind, t) in [
        ("a", "user", 1),
        ("b", "user", 2),
        ("c", "user", 3),
        ("d", "other", 1),
    ] {
        g.upsert_node(node(id, kind, t), 0, false)
            .await
            .expect("kept");
    }
    let local = GraphScope::Local;
    let all = NodeFilter {
        scope: Some(local),
        ..NodeFilter::default()
    };
    // none at limit 0, a refusal below it and after the end of time
    assert_eq!(
        engine
            .graph_delete_nodes_before(local, "user", at(10), 0)
            .await
            .unwrap(),
        0
    );
    let said = engine
        .graph_delete_nodes_before(local, "user", at(10), -1)
        .await;
    assert!(said.is_err_and(|e| e.kind() == "cirisgraph_invalid_argument"));
    let said = engine
        .graph_delete_nodes_before(local, "user", DateTime::<Utc>::MAX_UTC, 5)
        .await;
    assert!(said.is_err_and(|e| e.kind() == "cirisgraph_invalid_argument"));
    assert_eq!(g.count_nodes(all.clone()).await.unwrap(), 4);
    // the oldest first, of the one type only, and the one at the time `before` stays
    assert_eq!(
        engine
            .graph_delete_nodes_before(local, "user", at(3), 5)
            .await
            .unwrap(),
        2
    );
    assert!(g.get_node("a", local).await.unwrap().is_none());
    assert!(g.get_node("b", local).await.unwrap().is_none());
    assert!(g.get_node("c", local).await.unwrap().is_some());
    assert!(g.get_node("d", local).await.unwrap().is_some());
}

async fn a_new_store() -> (tempfile::TempDir, Engine) {
    let dir = tempfile::tempdir().expect("a folder");
    let dsn = format!("ceg://{}", dir.path().join("node").display());
    let engine = person(7, &dsn).await.engine;
    (dir, engine)
}

fn the_store(engine: &Engine) -> &ciris_persist::store::ceg::CegBackend {
    let BackendDispatch::Ceg(ceg) = engine.backend() else {
        panic!("the new store")
    };
    ceg
}

/// What the news gives for a damaged record of this kind: the kind and the key, as they stand.
fn in_the_news(engine: &Engine, kind: &str) -> (String, Vec<u8>) {
    let news = engine.store_news().expect("news");
    let of = news.damaged.iter().find(|d| d.kind == kind);
    let of = of.unwrap_or_else(|| panic!("{kind} is in the news: {:?}", news.damaged));
    assert!(
        of.mended_by
            .is_some_and(|m| m.contains("Engine::forget_unreadable")),
        "{:?}",
        of.mended_by
    );
    (of.kind.to_owned(), of.keys[0].clone())
}

async fn damage(engine: &Engine, space: &str, containing: &str) {
    let ceg = the_store(engine);
    for k in ceg.for_tests().fact_keys(space).await.unwrap() {
        let text = ceg.for_tests().fact(space, &k).await.unwrap().unwrap();
        if String::from_utf8_lossy(&text).contains(containing) {
            ceg.for_tests()
                .put_fact(space, &k, b"no record")
                .await
                .unwrap();
            return;
        }
    }
    panic!("nothing of {containing} in {space}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_node_that_cannot_be_read_is_forgotten_by_what_the_news_gives() {
    let (_dir, engine) = a_new_store().await;
    let g = engine.graph();
    let local = GraphScope::Local;
    for id in ["a", "b", "c"] {
        g.upsert_node(node(id, "user", 1), 0, false).await.unwrap();
    }
    damage(&engine, "GRAPH_NODES", "\"b\"").await;
    let all = NodeFilter {
        scope: Some(local),
        ..NodeFilter::default()
    };
    assert!(g.query_nodes(all.clone(), None, 10).await.is_err());
    let (kind, key) = in_the_news(&engine, "GRAPH_NODES");
    assert!(engine.forget_unreadable(&kind, &key).await.unwrap());
    assert_eq!(g.count_nodes(all.clone()).await.unwrap(), 2);
    assert_eq!(g.query_nodes(all, None, 10).await.unwrap().items.len(), 2);
    assert!(
        !engine.forget_unreadable(&kind, &key).await.unwrap(),
        "nothing left"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_edge_that_cannot_be_read_is_forgotten_by_what_the_news_gives() {
    let (_dir, engine) = a_new_store().await;
    let g = engine.graph();
    let local = GraphScope::Local;
    for id in ["a", "b"] {
        g.upsert_node(node(id, "user", 1), 0, false).await.unwrap();
    }
    let edge = GraphEdge {
        edge_id: "e1".into(),
        source_node_id: "a".into(),
        target_node_id: "b".into(),
        scope: local,
        relationship: "R".into(),
        weight: None,
        attributes: json!({"w": "edge-words"}),
        created_at: at(1),
    };
    g.upsert_edge(edge, false).await.unwrap();
    damage(&engine, "GRAPH_EDGES", "edge-words").await;
    let either = EdgeDirection::Both;
    assert!(g
        .get_edges_for_node("a", local, either, None)
        .await
        .is_err());
    let (kind, key) = in_the_news(&engine, "GRAPH_EDGES");
    assert!(engine.forget_unreadable(&kind, &key).await.unwrap());
    assert!(g
        .get_edges_for_node("a", local, either, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(g.count_edges(local).await.unwrap(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_report_that_cannot_be_read_is_forgotten_by_what_the_news_gives() {
    let (_dir, engine) = a_new_store().await;
    let ceg = the_store(&engine);
    let named = |id: &str| {
        let mut h = Sha256::new();
        h.update((id.len() as u64).to_be_bytes());
        h.update(id.as_bytes());
        h.finalize().to_vec()
    };
    ceg.for_tests()
        .put_fact("TASKS", &named("t"), b"{}")
        .await
        .unwrap();
    ceg.for_tests()
        .put_fact("THOUGHTS", &named("h"), b"{}")
        .await
        .unwrap();
    for (id, t) in [("m1", 1), ("m2", 2)] {
        let report = DeferralReport {
            message_id: id.into(),
            task_id: "t".into(),
            thought_id: "h".into(),
            package: None,
            created_at: at(t),
            resolved_at: None,
            resolution_notes: Some(format!("words-of-{id}")),
        };
        ceg.record_deferral(report).await.unwrap();
    }
    damage(&engine, "DEFERRALS", "words-of-m2").await;
    assert!(ceg.get_deferral("m2").await.is_err());
    // the list serves the rest and counts what it left out
    let open = ceg
        .list_active_deferrals(DeferralFilter::default(), 10)
        .await
        .unwrap();
    assert_eq!(open.len(), 1);
    let (kind, key) = in_the_news(&engine, "DEFERRALS");
    assert!(engine.forget_unreadable(&kind, &key).await.unwrap());
    assert!(ceg.get_deferral("m2").await.unwrap().is_none());
    assert_eq!(
        ceg.list_active_deferrals(DeferralFilter::default(), 10)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_correlation_that_cannot_be_read_is_forgotten_by_what_the_news_gives() {
    let (_dir, engine) = a_new_store().await;
    let ceg = the_store(&engine);
    for id in ["c1", "c2"] {
        let c = Correlation {
            correlation_id: id.into(),
            service_type: "comm".into(),
            handler_name: "h".into(),
            action_type: "speak".into(),
            request_data: Some(json!({ "w": format!("words-of-{id}") })),
            response_data: None,
            status: CorrelationStatus::Pending,
            created_at: at(1),
            updated_at: at(1),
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
            agent_occurrence_id: "o".into(),
        };
        ceg.record_correlation(c).await.unwrap();
    }
    damage(&engine, "CORRELATIONS", "words-of-c2").await;
    let page = ceg
        .query_correlations(CorrelationFilter::default(), None, 10)
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1, "left out");
    let (kind, key) = in_the_news(&engine, "CORRELATIONS");
    assert!(engine.forget_unreadable(&kind, &key).await.unwrap());
    assert!(ceg.get_correlation("c2").await.unwrap().is_none());
    assert_eq!(
        ceg.query_correlations(CorrelationFilter::default(), None, 10)
            .await
            .unwrap()
            .items
            .len(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_readable_record_and_a_kind_without_an_arm_are_refused() {
    let (_dir, engine) = a_new_store().await;
    engine
        .graph()
        .upsert_node(node("a", "user", 1), 0, false)
        .await
        .unwrap();
    let key = the_store(&engine)
        .for_tests()
        .fact_keys("GRAPH_NODES")
        .await
        .unwrap()
        .remove(0);
    let said = engine.forget_unreadable("GRAPH_NODES", &key).await;
    assert!(said.is_err_and(|e| e.to_string().contains("can be read")));
    let said = engine.forget_unreadable("GRAPH_NODES", b"short").await;
    assert!(said.is_err());
    for kind in ["KEYS", "HALTS", "SECRETS"] {
        let said = engine.forget_unreadable(kind, &key).await;
        assert!(
            said.is_err_and(|e| e.to_string().contains("not forgotten by this call")),
            "{kind}"
        );
    }
}

/// The agent forgets a node whose edge cannot be read: the edge goes with it. A host's own read of the edges keeps the error.
#[tokio::test(flavor = "multi_thread")]
async fn the_agent_forgets_a_node_past_an_edge_that_cannot_be_read() {
    let (_dir, engine) = a_new_store().await;
    let g = engine.graph();
    let local = GraphScope::Local;
    for id in ["a", "b"] {
        g.upsert_node(node(id, "user", 1), 0, false).await.unwrap();
    }
    let edge = GraphEdge {
        edge_id: "00000000-0000-0000-0000-0000000000e1".into(),
        source_node_id: "a".into(),
        target_node_id: "b".into(),
        scope: local,
        relationship: "R".into(),
        weight: None,
        attributes: json!({"w": "edge-words"}),
        created_at: at(1),
    };
    g.upsert_edge(edge, false).await.unwrap();
    damage(&engine, "GRAPH_EDGES", "edge-words").await;
    let either = EdgeDirection::Both;
    assert!(
        g.get_edges_for_node("a", local, either, None)
            .await
            .is_err(),
        "a host's read keeps the error"
    );
    assert!(engine.agent_graph_forget_node("a", local).await.unwrap());
    assert!(g.get_node("a", local).await.unwrap().is_none());
    assert!(g
        .get_edges_for_node("b", local, either, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(g.count_edges(local).await.unwrap(), 0);
}
