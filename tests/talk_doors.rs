//! The doors of the Engine that the talk services bring: the sweep of old nodes of the graph and the forgetting of a node or an
//! edge that cannot be read. Only the new store has them, and every other store says so.
#![cfg(all(feature = "ceg", feature = "cirisgraph"))]

#[path = "common/erase_scene.rs"]
#[allow(unused_imports)]
mod erase_scene;

use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::graph::{GraphNode, GraphScope, GraphService as _, NodeFilter};
use erase_scene::person;
use serde_json::json;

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
    // a record that can be read is forgotten by its id
    assert!(
        engine
            .graph_forget_unreadable(&"00".repeat(32))
            .await
            .unwrap()
            == false
    );
    assert!(engine.graph_forget_unreadable("not a key").await.is_err());
}
