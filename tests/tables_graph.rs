//! The agent's graph on SQLite and on the new store (CIRISPersist#1389): scenes on both, then the same calls by chance on both,
//! answer by answer. The clock is the whole process's, so a test that uses it takes `clock()` first.
#![cfg(all(feature = "sqlite", feature = "cirisgraph"))]

#[cfg(feature = "ceg")]
use chrono::SubsecRound;
use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::graph::sqlite::SqliteGraphBackend;
use ciris_persist::graph::{
    AttributeMatch, EdgeDirection, Error, GraphEdge, GraphNode, GraphScope, GraphService,
    KhopEntry, ListCursor, NodeExcludeRule, NodeFilter, NodeListPage, TraversalConfig,
};
use ciris_persist::host::clock::{install, FixedClock};
use ciris_persist::store::{Backend, SqliteBackend};
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};

#[cfg(feature = "ceg")]
use ciris_persist::store::ceg::CegBackend;

#[allow(dead_code)]
#[path = "common/answers.rs"]
mod answers;

enum Side {
    Sqlite(SqliteGraphBackend, #[allow(dead_code)] SqliteBackend),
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
        Side::Sqlite(SqliteGraphBackend::new(b.conn_handle()), b)
    }

    #[cfg(feature = "ceg")]
    async fn ceg() -> Self {
        Side::Ceg(CegBackend::open_in_memory().await.expect("open"))
    }

    async fn node(&self, n: &GraphNode, expected: i32) -> Result<(), Error> {
        on!(self, s => s.upsert_node(n.clone(), expected, false))
    }
    async fn edge(&self, e: &GraphEdge) -> Result<(), Error> {
        on!(self, s => s.upsert_edge(e.clone(), false))
    }
    async fn delete(&self, id: &str, scope: GraphScope, hard: bool) -> Result<bool, Error> {
        on!(self, s => s.delete_node(id, scope, hard))
    }
    async fn get(&self, id: &str, scope: GraphScope) -> Result<Option<GraphNode>, Error> {
        on!(self, s => s.get_node(id, scope))
    }
    async fn edges_of(
        &self,
        id: &str,
        scope: GraphScope,
        direction: EdgeDirection,
        only: Option<&[String]>,
    ) -> Result<Vec<GraphEdge>, Error> {
        on!(self, s => s.get_edges_for_node(id, scope, direction, only))
    }
    async fn hop(
        &self,
        id: &str,
        scope: GraphScope,
        cfg: &TraversalConfig,
    ) -> Result<Vec<KhopEntry>, Error> {
        on!(self, s => s.traverse_k_hop(id, scope, cfg.clone()))
    }
    async fn query(
        &self,
        f: &NodeFilter,
        cursor: Option<&ListCursor>,
        limit: i64,
    ) -> Result<NodeListPage, Error> {
        on!(self, s => s.query_nodes(f.clone(), cursor.cloned(), limit))
    }
    #[cfg(feature = "ceg")]
    async fn delete_before(
        &self,
        scope: GraphScope,
        kind: &str,
        before: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, Error> {
        match self {
            Side::Ceg(s) => s.delete_nodes_before(scope, kind, before, limit).await,
            Side::Sqlite(..) => unreachable!("the model is SQLite's side"),
        }
    }

    async fn count(&self, f: &NodeFilter) -> Result<u64, Error> {
        on!(self, s => s.count_nodes(f.clone()))
    }
    async fn count_edges(&self, scope: GraphScope) -> Result<u64, Error> {
        on!(self, s => s.count_edges(scope))
    }
    async fn by_type(&self, scope: GraphScope) -> Result<Vec<(String, u64)>, Error> {
        let counted = on!(self, s => s.count_nodes_by_type(scope))?;
        let mut counted: Vec<_> = counted.into_iter().collect();
        counted.sort();
        Ok(counted)
    }
}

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

const LOCAL: GraphScope = GraphScope::Local;

fn node(id: &str, kind: &str, attributes: Value, updated: i64) -> GraphNode {
    GraphNode {
        node_id: id.into(),
        scope: LOCAL,
        node_type: kind.into(),
        attributes,
        version: 1,
        updated_by: "test".into(),
        updated_at: at(updated),
        created_at: at(updated),
        signature: None,
        signing_key_id: None,
        signature_verified: false,
    }
}

fn edge(id: &str, from: &str, to: &str, relationship: &str, created: i64) -> GraphEdge {
    GraphEdge {
        edge_id: id.into(),
        source_node_id: from.into(),
        target_node_id: to.into(),
        scope: LOCAL,
        relationship: relationship.into(),
        weight: None,
        attributes: json!({}),
        created_at: at(created),
    }
}

fn filter() -> NodeFilter {
    NodeFilter {
        scope: Some(LOCAL),
        ..NodeFilter::default()
    }
}

fn ids(page: &NodeListPage) -> Vec<&str> {
    page.items.iter().map(|n| n.node_id.as_str()).collect()
}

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
    a_node_keeps_its_version_and_its_first_time,
    a_search_by_type_and_time,
    a_search_by_attribute,
    what_is_refused,
    where_the_new_store_means_less,
    pages_by_cursor_with_equal_times,
    the_counts,
    the_walk,
    a_hard_delete_takes_its_edges,
    the_mark_deleted,
    the_edges_at_a_node,
    the_lists_follow_a_change,
);

async fn a_node_keeps_its_version_and_its_first_time(side: &Side) {
    side.node(&node("a", "user", json!({"k": 1}), 1), 0)
        .await
        .unwrap();
    let mut second = node("a", "agent", json!({"k": 2}), 5);
    second.created_at = at(99);
    // the version that is expected is the one held
    assert_eq!(
        side.node(&second, 0).await.map_err(|e| e.kind()),
        Err("cirisgraph_conflict")
    );
    assert_eq!(
        side.node(&second, 7).await.map_err(|e| e.kind()),
        Err("cirisgraph_conflict")
    );
    side.node(&second, 1).await.unwrap();
    let got = side.get("a", LOCAL).await.unwrap().unwrap();
    assert_eq!(
        (got.version, got.created_at, got.updated_at),
        (2, at(1), at(5))
    );
    assert_eq!(
        (got.node_type.as_str(), got.attributes),
        ("agent", json!({"k": 2}))
    );
    // a node that is not there is written whatever version is expected
    side.node(&node("b", "user", json!({}), 1), 9)
        .await
        .unwrap();
    assert_eq!(side.get("b", LOCAL).await.unwrap().unwrap().version, 1);
    // the same id in another scope is another node
    let mut other = node("a", "user", json!({}), 1);
    other.scope = GraphScope::Identity;
    side.node(&other, 0).await.unwrap();
    assert_eq!(
        side.get("a", GraphScope::Identity)
            .await
            .unwrap()
            .unwrap()
            .version,
        1
    );
    assert_eq!(side.get("a", GraphScope::Community).await.unwrap(), None);
}

async fn a_search_by_type_and_time(side: &Side) {
    for (id, kind, t) in [
        ("a", "user", 1),
        ("b", "user", 2),
        ("c", "agent", 3),
        ("d", "user", 4),
        ("e", "agent", 5),
    ] {
        side.node(&node(id, kind, json!({}), t), 0).await.unwrap();
    }
    let mut other = node("z", "user", json!({}), 9);
    other.scope = GraphScope::Identity;
    side.node(&other, 0).await.unwrap();
    let run = |f: NodeFilter| {
        let side = &side;
        async move {
            let p = side.query(&f, None, 50).await.unwrap();
            ids(&p).into_iter().map(str::to_owned).collect::<Vec<_>>()
        }
    };
    assert_eq!(run(filter()).await, ["e", "d", "c", "b", "a"]);
    let user = NodeFilter {
        node_type: Some("user".into()),
        ..filter()
    };
    assert_eq!(run(user.clone()).await, ["d", "b", "a"]);
    let window = NodeFilter {
        updated_after: Some(at(2)),
        updated_before: Some(at(4)),
        ..filter()
    };
    assert_eq!(run(window.clone()).await, ["d", "c", "b"]);
    let both = NodeFilter {
        updated_after: Some(at(2)),
        updated_before: Some(at(4)),
        node_type: Some("user".into()),
        ..filter()
    };
    assert_eq!(run(both.clone()).await, ["d", "b"]);
    assert_eq!(side.count(&filter()).await.unwrap(), 5);
    assert_eq!(side.count(&user).await.unwrap(), 3);
    assert_eq!(side.count(&window).await.unwrap(), 3);
    assert_eq!(side.count(&both).await.unwrap(), 2);
    assert_eq!(
        run(NodeFilter {
            scope: Some(GraphScope::Identity),
            ..filter()
        })
        .await,
        ["z"]
    );
}

async fn a_search_by_attribute(side: &Side) {
    let all = [
        ("a", json!({"created_by": "u1", "k": "v"})),
        ("b", json!({"created_by": "u2", "k": 1})),
        ("c", json!({"user_list": ["u1", "u2"], "k": true})),
        ("d", json!({"user_list": "u1", "k": null})),
        ("e", json!({"k": ["v"], "n": {"a": 1}})),
        ("f", json!({"k": "[\"v\"]", "a": {"b": 1}})),
        ("g", json!([1, 2])),
        ("h", json!("text")),
        ("i", json!({"k": 1.0})),
    ];
    for (i, (id, attributes)) in all.into_iter().enumerate() {
        side.node(&node(id, "user", attributes, i as i64), 0)
            .await
            .unwrap();
    }
    let run = |f: NodeFilter| {
        let side = &side;
        async move {
            let p = side.query(&f, None, 50).await.unwrap();
            let n = side.count(&f).await.unwrap();
            assert_eq!(n as usize, p.items.len());
            ids(&p).into_iter().map(str::to_owned).collect::<Vec<_>>()
        }
    };
    let contains = |v: Value| NodeFilter {
        attributes_contains: Some(v),
        ..filter()
    };
    assert_eq!(run(contains(json!({"k": "v"}))).await, ["a"]);
    // a number and a real are one, and a flag is no number (SQLite says it is 1: see `where_the_new_store_means_less`)
    assert_eq!(run(contains(json!({"k": null}))).await, ["d"]);
    assert_eq!(run(contains(json!({"n": {"a": 1}}))).await, ["e"]);
    assert_eq!(run(contains(json!({"a.b": 1}))).await, ["f"]);
    assert_eq!(run(contains(json!({}))).await.len(), 9);
    let by = |path: &str, equals: Option<&[&str]>, array: Option<&[&str]>| NodeFilter {
        attribute_match: Some(AttributeMatch {
            path: path.into(),
            equals_any: equals.map(|v| v.iter().map(|s| (*s).to_owned()).collect()),
            array_contains_any: array.map(|v| v.iter().map(|s| (*s).to_owned()).collect()),
        }),
        ..filter()
    };
    assert_eq!(
        run(by("created_by", Some(&["u1", "u9"]), None)).await,
        ["a"]
    );
    assert_eq!(run(by("user_list", None, Some(&["u2"]))).await, ["c"]);
    assert_eq!(
        run(by("user_list", Some(&["u1"]), Some(&["u2"]))).await,
        ["d", "c"]
    );
    // nothing to match on: no condition
    assert_eq!(run(by("created_by", None, None)).await.len(), 9);
    assert_eq!(run(by("created_by", Some(&[]), Some(&[]))).await.len(), 9);
    let rule = NodeFilter {
        exclude: Some(NodeExcludeRule {
            node_type: "user".into(),
            node_id_pattern: "_".into(),
        }),
        ..filter()
    };
    assert_eq!(run(rule).await.len(), 0);
    let rule = NodeFilter {
        exclude: Some(NodeExcludeRule {
            node_type: "user".into(),
            node_id_pattern: "A".into(),
        }),
        ..filter()
    };
    assert_eq!(run(rule).await, ["i", "h", "g", "f", "e", "d", "c", "b"]);
    // all of it with a type and a window
    let mixed = NodeFilter {
        node_type: Some("user".into()),
        updated_after: Some(at(1)),
        updated_before: Some(at(3)),
        attributes_contains: Some(json!({"k": 1})),
        ..filter()
    };
    let got = run(mixed).await;
    assert_eq!(got.last().map(String::as_str), Some("b"));
}

impl Side {
    fn is_sqlite(&self) -> bool {
        matches!(self, Side::Sqlite(..))
    }
}

/// Where the new store asks less than SQLite does, or refuses sooner. One row each: the filter, the answer of SQLite, the answer
/// of the new store. Each side is held to its own column.
async fn where_the_new_store_means_less(side: &Side) {
    let all = [
        ("a", json!({"k": 1, "n": "x"})),
        ("b", json!({"k": true})),
        ("c", json!({"k": ["v"]})),
        ("d", json!({"k": "[\"v\"]"})),
        ("e", json!({"k": 1.0})),
        ("f", json!({"k": "1"})),
        ("g", json!({"n": {"p": 1, "q": 2}})),
        ("h", json!({"a": {"b": 1}})),
        ("i", json!({"a b": {"c": [5, 6]}})),
    ];
    for (i, (id, attributes)) in all.into_iter().enumerate() {
        side.node(&node(id, "user", attributes, i as i64), 0)
            .await
            .unwrap();
    }
    // the ids of a query, or the kind of its refusal
    let ask = |v: Value| {
        let side = &side;
        async move {
            let f = NodeFilter {
                attributes_contains: Some(v),
                ..filter()
            };
            match side.query(&f, None, 50).await {
                Ok(p) => ids(&p).join(","),
                Err(e) => format!("error {}", e.kind()),
            }
        }
    };
    // (filter, SQLite, the new store)
    let rows: [(Value, &str, &str); 11] = [
        // a flag is 1 to SQLite, and no number to the new store
        (json!({"k": 1}), "e,b,a", "e,a"),
        (json!({"k": true}), "e,b,a", "b"),
        // a list and the text of a list are one to SQLite
        (json!({"k": ["v"]}), "d,c", "c"),
        (json!({"k": "[\"v\"]"}), "d,c", "d"),
        // a text that is a number is no number
        (json!({"k": "1"}), "f", "f"),
        // a path into an object, and a quoted name, mean the same to both
        (json!({"n.p": 1}), "g", "g"),
        // an object is equal to an object that holds the same, and to no other
        (json!({"n": {"p": 1, "q": 2, "r": 3}}), "", ""),
        (json!({"a.b": 1}), "h", "h"),
        (json!({"\"a b\".c[1]": 6}), "i", "i"),
        // a path that is not one is refused whatever nodes there are, where SQLite looks at a node first
        (
            json!({"": 1}),
            "error cirisgraph_backend",
            "error cirisgraph_invalid_argument",
        ),
        (
            json!({"a..b": 1}),
            "error cirisgraph_backend",
            "error cirisgraph_invalid_argument",
        ),
    ];
    for (filter, old, new) in rows {
        let want = if side.is_sqlite() { old } else { new };
        assert_eq!(ask(filter.clone()).await, want, "{filter}");
    }
}

async fn what_is_refused(side: &Side) {
    let kind = |e: Error| e.kind();
    let none = NodeFilter::default();
    assert_eq!(
        side.query(&none, None, 5).await.map(|_| ()).map_err(kind),
        Err("cirisgraph_invalid_argument")
    );
    assert_eq!(
        side.count(&none).await.map_err(kind),
        Err("cirisgraph_invalid_argument")
    );
    for limit in [0, -1, 10_001] {
        assert_eq!(
            side.query(&filter(), None, limit)
                .await
                .map(|_| ())
                .map_err(kind),
            Err("cirisgraph_invalid_argument")
        );
    }
    let old = ListCursor {
        version: "v2".into(),
        last_ts: at(0),
        last_id: "a".into(),
    };
    assert_eq!(
        side.query(&filter(), Some(&old), 5)
            .await
            .map(|_| ())
            .map_err(kind),
        Err("cirisgraph_invalid_argument")
    );
    let not_an_object = NodeFilter {
        attributes_contains: Some(json!([1])),
        ..filter()
    };
    assert_eq!(
        side.query(&not_an_object, None, 5)
            .await
            .map(|_| ())
            .map_err(kind),
        Err("cirisgraph_invalid_argument")
    );
    assert_eq!(
        side.count(&not_an_object).await.map_err(kind),
        Err("cirisgraph_invalid_argument")
    );
    for path in ["", "a.b", "a b", "a'b"] {
        let bad = NodeFilter {
            attribute_match: Some(AttributeMatch {
                path: path.into(),
                equals_any: Some(vec!["x".into()]),
                array_contains_any: None,
            }),
            ..filter()
        };
        assert_eq!(
            side.query(&bad, None, 5).await.map(|_| ()).map_err(kind),
            Err("cirisgraph_invalid_argument"),
            "{path:?}"
        );
    }
    let mut ok = node("a", "user", json!({}), 1);
    ok.version = 0;
    assert_eq!(
        side.node(&ok, 0).await.map_err(kind),
        Err("cirisgraph_invalid_argument")
    );
    ok.version = 1;
    assert_eq!(
        side.node(&ok, -1).await.map_err(kind),
        Err("cirisgraph_invalid_argument")
    );
    let cfg = |depth, rels: &[&str], per| TraversalConfig {
        max_depth: depth,
        edge_relationships: rels.iter().map(|s| (*s).to_owned()).collect(),
        direction: EdgeDirection::Both,
        per_level_limit: per,
    };
    for bad in [
        cfg(0, &["R"], 5),
        cfg(17, &["R"], 5),
        cfg(2, &[], 5),
        cfg(2, &["R"], 0),
    ] {
        assert_eq!(
            side.hop("a", LOCAL, &bad).await.map(|_| ()).map_err(kind),
            Err("cirisgraph_invalid_argument")
        );
    }
    side.node(&ok, 0).await.unwrap();
    // too much in the attributes
    let mut big = node(
        "big",
        "user",
        json!({"words": "x".repeat(2 * 1024 * 1024)}),
        1,
    );
    assert_eq!(
        side.node(&big, 0).await.map_err(kind),
        Err("cirisgraph_attributes_too_large")
    );
    big.attributes = json!({});
    side.node(&big, 0).await.unwrap();
}

async fn pages_by_cursor_with_equal_times(side: &Side) {
    let names = ["a", "B", "é", "Z", "z", "m", "A", "_", "10"];
    for (i, id) in names.into_iter().enumerate() {
        side.node(&node(id, "user", json!({}), (i as i64 / 3) * 10), 0)
            .await
            .unwrap();
    }
    let all = side.query(&filter(), None, 100).await.unwrap();
    assert_eq!(ids(&all), ["_", "A", "10", "z", "m", "Z", "é", "a", "B"]);
    for size in [1, 2, 4, 9, 10] {
        let mut seen: Vec<String> = vec![];
        let mut cursor: Option<ListCursor> = None;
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
    let gap = ListCursor::from_trailing(at(10), "a".into());
    let p = side.query(&filter(), Some(&gap), 100).await.unwrap();
    assert_eq!(ids(&p), ["Z", "é", "a", "B"]);
}

async fn the_counts(side: &Side) {
    assert_eq!(side.by_type(LOCAL).await.unwrap(), vec![]);
    assert_eq!(side.count_edges(LOCAL).await.unwrap(), 0);
    for (id, kind) in [("a", "user"), ("b", "user"), ("c", "agent"), ("d", "Agent")] {
        side.node(&node(id, kind, json!({}), 1), 0).await.unwrap();
    }
    let mut other = node("x", "user", json!({}), 1);
    other.scope = GraphScope::Environment;
    side.node(&other, 0).await.unwrap();
    for (i, (from, to)) in [("a", "b"), ("b", "c"), ("a", "c")].into_iter().enumerate() {
        side.edge(&edge(&format!("e{i}"), from, to, "R", 1))
            .await
            .unwrap();
    }
    let mut elsewhere = edge("far", "x", "x", "R", 1);
    elsewhere.scope = GraphScope::Environment;
    side.edge(&elsewhere).await.unwrap();
    assert_eq!(
        side.by_type(LOCAL).await.unwrap(),
        [("Agent".into(), 1), ("agent".into(), 1), ("user".into(), 2)]
    );
    assert_eq!(
        side.by_type(GraphScope::Environment).await.unwrap(),
        [("user".into(), 1)]
    );
    assert_eq!(side.by_type(GraphScope::Community).await.unwrap(), vec![]);
    assert_eq!(
        (
            side.count_edges(LOCAL).await.unwrap(),
            side.count_edges(GraphScope::Environment).await.unwrap()
        ),
        (3, 1)
    );
    // a second write of an edge is no second edge
    side.edge(&edge("e0", "a", "c", "Q", 9)).await.unwrap();
    assert_eq!(side.count_edges(LOCAL).await.unwrap(), 3);
    side.delete("a", LOCAL, true).await.unwrap();
    assert_eq!(side.count_edges(LOCAL).await.unwrap(), 1);
    assert_eq!(side.by_type(LOCAL).await.unwrap()[2], ("user".into(), 1));
}

async fn the_walk(side: &Side) {
    for id in ["a", "b", "c", "d", "e", "f"] {
        side.node(&node(id, "user", json!({}), 1), 0).await.unwrap();
    }
    // a -> b -> c -> a (a cycle), b -> d, e -> b, a -> ghost (no node), ghost -> f
    for (i, (from, to, rel)) in [
        ("a", "b", "R"),
        ("b", "c", "R"),
        ("c", "a", "R"),
        ("b", "d", "S"),
        ("e", "b", "R"),
        ("a", "ghost", "R"),
        ("ghost", "f", "R"),
        ("d", "d", "R"),
    ]
    .into_iter()
    .enumerate()
    {
        side.edge(&edge(&format!("e{i}"), from, to, rel, i as i64))
            .await
            .unwrap();
    }
    let cfg = |direction, depth, rels: &[&str]| TraversalConfig {
        max_depth: depth,
        edge_relationships: rels.iter().map(|s| (*s).to_owned()).collect(),
        direction,
        per_level_limit: 1024,
    };
    let walk = |direction, depth, rels: &'static [&'static str], start: &'static str| {
        let side = &side;
        async move {
            let got = side
                .hop(start, LOCAL, &cfg(direction, depth, rels))
                .await
                .unwrap();
            got.into_iter()
                .map(|e| (e.node.node_id, e.depth))
                .collect::<Vec<_>>()
        }
    };
    let pair = |s: &str, d| (s.to_owned(), d);
    assert_eq!(
        walk(EdgeDirection::Outgoing, 3, &["R"], "a").await,
        [pair("a", 0), pair("b", 1), pair("c", 2), pair("f", 2)]
    );
    assert_eq!(
        walk(EdgeDirection::Outgoing, 1, &["R", "S"], "b").await,
        [pair("b", 0), pair("c", 1), pair("d", 1)]
    );
    assert_eq!(
        walk(EdgeDirection::Incoming, 2, &["R"], "a").await,
        [pair("a", 0), pair("c", 1), pair("b", 2)]
    );
    assert_eq!(
        walk(EdgeDirection::Both, 2, &["R"], "a").await,
        [
            pair("a", 0),
            pair("b", 1),
            pair("c", 1),
            pair("e", 2),
            pair("f", 2)
        ]
    );
    // the walk goes through a name that is no node, but starts from a node
    assert_eq!(
        walk(EdgeDirection::Outgoing, 3, &["R"], "ghost").await,
        Vec::<(String, usize)>::new()
    );
    assert_eq!(
        walk(EdgeDirection::Outgoing, 2, &["R"], "none").await,
        Vec::<(String, usize)>::new()
    );
    assert_eq!(
        walk(EdgeDirection::Outgoing, 2, &["other"], "a").await,
        [pair("a", 0)]
    );
    assert_eq!(
        walk(EdgeDirection::Both, 1, &["R"], "d").await,
        [pair("d", 0)]
    );
    // the limit is the depth times the limit of a level, and nothing less
    let small = TraversalConfig {
        per_level_limit: 1,
        ..cfg(EdgeDirection::Both, 1, &["R"])
    };
    assert_eq!(side.hop("a", LOCAL, &small).await.unwrap().len(), 1);
}

async fn a_hard_delete_takes_its_edges(side: &Side) {
    for id in ["a", "b", "c"] {
        side.node(&node(id, "user", json!({}), 1), 0).await.unwrap();
    }
    side.edge(&edge("ab", "a", "b", "R", 1)).await.unwrap();
    side.edge(&edge("ba", "b", "a", "R", 2)).await.unwrap();
    side.edge(&edge("aa", "a", "a", "R", 3)).await.unwrap();
    side.edge(&edge("bc", "b", "c", "R", 4)).await.unwrap();
    assert!(side.delete("a", LOCAL, true).await.unwrap());
    assert!(!side.delete("a", LOCAL, true).await.unwrap());
    assert_eq!(side.get("a", LOCAL).await.unwrap(), None);
    let left = side
        .edges_of("b", LOCAL, EdgeDirection::Both, None)
        .await
        .unwrap();
    assert_eq!(
        left.iter().map(|e| e.edge_id.as_str()).collect::<Vec<_>>(),
        ["bc"]
    );
    assert_eq!(side.count(&filter()).await.unwrap(), 2);
    assert_eq!(side.count_edges(LOCAL).await.unwrap(), 1);
    // it can be written again
    side.node(&node("a", "user", json!({}), 1), 0)
        .await
        .unwrap();
    assert_eq!(side.get("a", LOCAL).await.unwrap().unwrap().version, 1);
}

async fn the_mark_deleted(side: &Side) {
    let (_held, clock) = clock().await;
    let cases = [
        ("object", json!({"k": "v"})),
        ("empty", json!({})),
        ("already", json!({"_deleted": false, "k": 1})),
        ("nested", json!({"a": {"_deleted": 1}, "z": [1, 2.5, "é"]})),
        ("array", json!([1, 2])),
        ("string", json!("text")),
        ("number", json!(5)),
        ("null", json!(null)),
        ("true", json!(true)),
    ];
    for (i, (id, attributes)) in cases.iter().enumerate() {
        side.node(&node(id, "user", attributes.clone(), i as i64), 0)
            .await
            .unwrap();
    }
    side.edge(&edge("e", "object", "empty", "R", 1))
        .await
        .unwrap();
    clock.set(at(500));
    for (id, attributes) in &cases {
        assert!(side.delete(id, LOCAL, false).await.unwrap(), "{id}");
        let got = side.get(id, LOCAL).await.unwrap().unwrap();
        assert_eq!((got.version, got.updated_at), (2, at(500)), "{id}");
        if attributes.is_object() {
            assert_eq!(got.attributes["_deleted"], json!(true), "{id}");
        } else {
            // a text that is no object has no member to set
            assert_eq!(&got.attributes, attributes, "{id}");
        }
    }
    // what the mark made, for an object, is a member `_deleted` true
    let marked = side.get("object", LOCAL).await.unwrap().unwrap();
    assert_eq!(marked.attributes, json!({"k": "v", "_deleted": true}));
    assert_eq!(
        side.get("already", LOCAL)
            .await
            .unwrap()
            .unwrap()
            .attributes["_deleted"],
        json!(true)
    );
    // the edges stay, and the node is found in a search: the mark is no hiding
    assert_eq!(side.count_edges(LOCAL).await.unwrap(), 1);
    assert_eq!(side.count(&filter()).await.unwrap(), 9);
    let flagged = NodeFilter {
        attributes_contains: Some(json!({"_deleted": true})),
        ..filter()
    };
    assert_eq!(side.count(&flagged).await.unwrap(), 4);
    // a second mark counts again
    assert!(side.delete("object", LOCAL, false).await.unwrap());
    assert_eq!(side.get("object", LOCAL).await.unwrap().unwrap().version, 3);
    assert!(!side.delete("none", LOCAL, false).await.unwrap());
}

async fn the_edges_at_a_node(side: &Side) {
    for id in ["a", "b", "c"] {
        side.node(&node(id, "user", json!({}), 1), 0).await.unwrap();
    }
    // different times, so that the order is the time's
    for (id, from, to, rel, t) in [
        ("e1", "a", "b", "R", 1),
        ("e2", "b", "a", "S", 2),
        ("e3", "a", "c", "S", 3),
        ("e4", "a", "a", "R", 4),
        ("e5", "c", "a", "T", 5),
    ] {
        side.edge(&edge(id, from, to, rel, t)).await.unwrap();
    }
    let mut elsewhere = edge("e6", "a", "b", "R", 6);
    elsewhere.scope = GraphScope::Identity;
    side.edge(&elsewhere).await.unwrap();
    let names = |edges: Vec<GraphEdge>| edges.into_iter().map(|e| e.edge_id).collect::<Vec<_>>();
    let only = |r: &[&str]| r.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
    assert_eq!(
        names(
            side.edges_of("a", LOCAL, EdgeDirection::Outgoing, None)
                .await
                .unwrap()
        ),
        ["e4", "e3", "e1"]
    );
    assert_eq!(
        names(
            side.edges_of("a", LOCAL, EdgeDirection::Incoming, None)
                .await
                .unwrap()
        ),
        ["e5", "e4", "e2"]
    );
    assert_eq!(
        names(
            side.edges_of("a", LOCAL, EdgeDirection::Both, None)
                .await
                .unwrap()
        ),
        ["e5", "e4", "e3", "e2", "e1"]
    );
    assert_eq!(
        names(
            side.edges_of("a", LOCAL, EdgeDirection::Both, Some(&only(&["S", "T"])))
                .await
                .unwrap()
        ),
        ["e5", "e3", "e2"]
    );
    // an empty list of relationships is none at all
    assert_eq!(
        side.edges_of("a", LOCAL, EdgeDirection::Both, Some(&[]))
            .await
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        names(
            side.edges_of("a", GraphScope::Identity, EdgeDirection::Both, None)
                .await
                .unwrap()
        ),
        ["e6"]
    );
    assert!(side
        .edges_of("none", LOCAL, EdgeDirection::Both, None)
        .await
        .unwrap()
        .is_empty());
}

async fn the_lists_follow_a_change(side: &Side) {
    side.node(&node("a", "user", json!({"created_by": "u1"}), 1), 0)
        .await
        .unwrap();
    side.node(&node("b", "user", json!({"created_by": "u1"}), 2), 0)
        .await
        .unwrap();
    let by = NodeFilter {
        attribute_match: Some(AttributeMatch {
            path: "created_by".into(),
            equals_any: Some(vec!["u1".into()]),
            array_contains_any: None,
        }),
        ..filter()
    };
    let agents = NodeFilter {
        node_type: Some("agent".into()),
        ..filter()
    };
    assert_eq!(ids(&side.query(&by, None, 9).await.unwrap()), ["b", "a"]);
    // a changes its type, its time and its attribute
    let mut changed = node("a", "agent", json!({"other": 1}), 7);
    changed.created_at = at(1);
    side.node(&changed, 1).await.unwrap();
    assert_eq!(ids(&side.query(&by, None, 9).await.unwrap()), ["b"]);
    assert_eq!(ids(&side.query(&agents, None, 9).await.unwrap()), ["a"]);
    assert_eq!(
        ids(&side.query(&filter(), None, 9).await.unwrap()),
        ["a", "b"]
    );
    assert_eq!(side.count(&agents).await.unwrap(), 1);
    assert_eq!(
        side.query(
            &NodeFilter {
                node_type: Some("user".into()),
                ..filter()
            },
            None,
            9
        )
        .await
        .unwrap()
        .items
        .len(),
        1
    );
    side.delete("b", LOCAL, true).await.unwrap();
    assert!(side.query(&by, None, 9).await.unwrap().items.is_empty());
    assert_eq!(side.count(&filter()).await.unwrap(), 1);
}

/// After a close and an open the answers are the same.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread")]
async fn the_new_store_answers_the_same_after_it_is_opened_again() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let side = Side::Ceg(CegBackend::open(&path).await.expect("open"));
    for (i, id) in ["a", "b", "c", "d"].into_iter().enumerate() {
        let kind = if i % 2 == 0 { "user" } else { "agent" };
        side.node(
            &node(id, kind, json!({"created_by": "u1", "n": i}), i as i64 / 2),
            0,
        )
        .await
        .unwrap();
    }
    side.edge(&edge("e", "a", "b", "R", 1)).await.unwrap();
    side.delete("d", LOCAL, true).await.unwrap();
    let by = NodeFilter {
        attributes_contains: Some(json!({"created_by": "u1"})),
        ..filter()
    };
    async fn shown(side: &Side, by: &NodeFilter) -> (String, String, u64, Vec<(String, u64)>) {
        (
            serde_json::to_string(&side.query(&filter(), None, 10).await.unwrap()).unwrap(),
            serde_json::to_string(&side.query(by, None, 10).await.unwrap()).unwrap(),
            side.count_edges(LOCAL).await.unwrap(),
            side.by_type(LOCAL).await.unwrap(),
        )
    }
    // what is right before the close, not only what is the same after it
    assert_eq!(
        ids(&side.query(&filter(), None, 10).await.unwrap()),
        ["c", "b", "a"]
    );
    assert_eq!(
        side.by_type(LOCAL).await.unwrap(),
        [("agent".into(), 1), ("user".into(), 2)]
    );
    let before = shown(&side, &by).await;
    drop(side);
    let side = Side::Ceg(CegBackend::open(&path).await.expect("open again"));
    assert_eq!(shown(&side, &by).await, before);
    assert_eq!(
        ids(&side.query(&filter(), None, 10).await.unwrap()),
        ["c", "b", "a"]
    );
    assert_eq!(side.get("d", LOCAL).await.unwrap(), None);
}

// ---- the same calls by chance on both

#[cfg(feature = "ceg")]
mod by_chance {
    use super::*;
    use ciris_persist::graph::GraphScope::{Community, Environment, Identity};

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

    const IDS: [&str; 7] = ["a", "B", "é", "z", "user/1", "u_1", "it's \"q\""];
    const TYPES: [&str; 3] = ["user", "agent", "Agent"];
    const RELS: [&str; 3] = ["R", "S", "r"];
    const SCOPES: [GraphScope; 3] = [LOCAL, LOCAL, Identity];
    const ALL_SCOPES: [GraphScope; 4] = [LOCAL, Identity, Environment, Community];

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

    fn attributes(r: &mut Rng) -> Value {
        let pool = [
            json!({}),
            json!({"k": "v"}),
            json!({"k": 1}),
            json!({"k": 1.0}),
            json!({"k": null}),
            json!({"k": ["v"]}),
            json!({"k": "[\"v\"]"}),
            json!({"created_by": "u1"}),
            json!({"created_by": "u2", "k": "v"}),
            json!({"user_list": ["u1", "u2"]}),
            json!({"user_list": "u1"}),
            json!({"n": {"a": 1}}),
            json!({"a": {"b": 1}, "a.b": 2}),
            json!({"_deleted": false, "k": "v"}),
            json!({"é": "ü", "z": [1, 2.5, "x"]}),
            json!("text"),
            json!([1, 2]),
            json!(5),
            json!(null),
            json!(true),
            json!({"k": 12345678901234567890u64}),
            json!({"k": 1e100}),
        ];
        r.pick(&pool).clone()
    }

    fn a_filter(r: &mut Rng) -> NodeFilter {
        let mut f = NodeFilter {
            scope: (!r.one_in(25)).then(|| *r.pick(&SCOPES)),
            ..NodeFilter::default()
        };
        if r.one_in(3) {
            f.node_type = Some(r.pick(&TYPES).to_string());
        }
        if r.one_in(3) {
            let pool = [
                json!({"k": "v"}),
                json!({"k": 1}),
                json!({"k": 1.0}),
                json!({"k": null}),
                json!({"n": {"a": 1}}),
                json!({"a.b": 2}),
                json!({"a": {"b": 1}}),
                json!({"created_by": "u1", "k": "v"}),
                json!({"é": "ü"}),
                json!({"k[0]": "v"}),
                json!({"_deleted": true}),
                json!({}),
                json!([1]),
                json!("s"),
            ];
            f.attributes_contains = Some(r.pick(&pool).clone());
        }
        if r.one_in(4) {
            f.updated_after = Some(moment(r));
        }
        if r.one_in(4) {
            f.updated_before = Some(moment(r));
        }
        if r.one_in(5) {
            let rules = [
                ("user", "user/%"),
                ("user", "u_1"),
                ("agent", "%"),
                ("user", "Z"),
                ("Agent", "_"),
            ];
            let (kind, pattern) = *r.pick(&rules);
            f.exclude = Some(NodeExcludeRule {
                node_type: kind.into(),
                node_id_pattern: pattern.into(),
            });
        }
        if r.one_in(4) {
            let path = *r.pick(&["created_by", "user_list", "k", "a", "", "a.b", "a b", "n"]);
            let values: [Option<Vec<String>>; 4] = [
                None,
                Some(vec![]),
                Some(vec!["u1".into(), "v".into()]),
                Some(vec!["u2".into()]),
            ];
            f.attribute_match = Some(AttributeMatch {
                path: path.into(),
                equals_any: r.pick(&values).clone(),
                array_contains_any: r.pick(&values).clone(),
            });
        }
        f
    }

    /// What a call answered, as text. The numbers are compared by their bits too.
    fn shown<T: serde::Serialize>(said: Result<T, Error>) -> String {
        match said {
            Ok(v) => {
                let value = serde_json::to_value(&v).unwrap();
                serde_json::to_string(&v).unwrap() + &bits(&value)
            }
            Err(e) => format!("error {}", e.kind()),
        }
    }

    fn bits(v: &Value) -> String {
        match v {
            Value::Number(n) => format!("#{:x}", n.as_f64().map_or(0, f64::to_bits)),
            Value::Array(a) => a.iter().map(bits).collect(),
            Value::Object(o) => o.values().map(bits).collect(),
            _ => String::new(),
        }
    }

    /// Edges that have one time have no order that SQLite promises: the answer is compared by its time and id.
    fn edges_sorted(said: Result<Vec<GraphEdge>, Error>) -> String {
        shown(said.map(|mut e| {
            e.sort_by(|a, b| {
                b.created_at
                    .cmp(&a.created_at)
                    .then_with(|| a.edge_id.cmp(&b.edge_id))
            });
            e
        }))
    }

    async fn run(seed: u64, steps: usize) {
        let (_held, clock) = clock().await;
        let (old, new) = (Side::sqlite().await, Side::ceg().await); // AT-THE-CUT
        let mut answers = answers::Answers::open("graph", seed, steps + steps.div_ceil(25));
        let mut asked = 0;
        let mut r = Rng(seed);
        for step in 0..steps {
            let now = moment(&mut r);
            clock.set(now);
            let (what, a, b): (String, String, String) = match r.below(20) {
                0..=4 => {
                    let scope = *r.pick(&SCOPES);
                    let mut n = node(r.pick(&IDS), r.pick(&TYPES), attributes(&mut r), 0);
                    n.scope = scope;
                    n.version = if r.one_in(10) {
                        0
                    } else {
                        1 + r.below(2) as i32
                    };
                    n.updated_at = moment(&mut r);
                    n.created_at = moment(&mut r);
                    n.updated_by = format!("by{}", r.below(2));
                    n.signature = r.one_in(3).then(|| "sig".to_owned());
                    n.signing_key_id = r.one_in(3).then(|| "key".to_owned());
                    n.signature_verified = r.one_in(2);
                    // the version that is held most of the time
                    let held = old.get(&n.node_id, scope).await.ok().flatten(); // AT-THE-CUT
                    let expected = match (&held, r.below(5)) {
                        (Some(h), 0..=2) => h.version,
                        (_, 3) => 0,
                        _ => r.below(4) as i32 - i32::from(r.one_in(20)),
                    };
                    (
                        format!(
                            "node {} expecting {expected}",
                            serde_json::to_string(&n).unwrap()
                        ),
                        shown(old.node(&n, expected).await), // AT-THE-CUT
                        shown(new.node(&n, expected).await),
                    )
                }
                5..=7 => {
                    let mut e = edge(
                        &format!("e{}", r.below(8)),
                        r.pick(&IDS),
                        r.pick(&IDS),
                        r.pick(&RELS),
                        0,
                    );
                    e.scope = *r.pick(&SCOPES);
                    e.created_at = moment(&mut r);
                    e.weight = match r.below(8) {
                        0 => Some(f64::NAN),
                        1 => Some(-0.0),
                        2 => Some(0.5),
                        3 => Some(f64::INFINITY),
                        _ => None,
                    };
                    e.attributes = attributes(&mut r);
                    (
                        format!("edge {}", serde_json::to_string(&e).unwrap()),
                        shown(old.edge(&e).await), // AT-THE-CUT
                        shown(new.edge(&e).await),
                    )
                }
                8 | 9 => {
                    let (id, scope, hard) = (*r.pick(&IDS), *r.pick(&SCOPES), r.one_in(2));
                    (
                        format!("delete {id:?} {scope:?} hard={hard} at {now}"),
                        shown(old.delete(id, scope, hard).await), // AT-THE-CUT
                        shown(new.delete(id, scope, hard).await),
                    )
                }
                10 => {
                    let (id, scope) = (*r.pick(&IDS), *r.pick(&ALL_SCOPES));
                    (
                        format!("get {id:?} {scope:?}"),
                        shown(old.get(id, scope).await), // AT-THE-CUT
                        shown(new.get(id, scope).await),
                    )
                }
                11 | 12 => {
                    let (id, scope) = (*r.pick(&IDS), *r.pick(&SCOPES));
                    let direction = *r.pick(&[
                        EdgeDirection::Outgoing,
                        EdgeDirection::Incoming,
                        EdgeDirection::Both,
                    ]);
                    let only: Option<Vec<String>> = r
                        .one_in(2)
                        .then(|| (0..r.below(3)).map(|_| r.pick(&RELS).to_string()).collect());
                    (
                        format!("edges {id:?} {scope:?} {direction:?} {only:?}"),
                        edges_sorted(old.edges_of(id, scope, direction, only.as_deref()).await), // AT-THE-CUT
                        edges_sorted(new.edges_of(id, scope, direction, only.as_deref()).await),
                    )
                }
                13 => {
                    let (id, scope) = (*r.pick(&IDS), *r.pick(&SCOPES));
                    let cfg = TraversalConfig {
                        max_depth: *r.pick(&[1, 2, 3, 5, 16, 17, 0]),
                        edge_relationships: (0..r.below(3) + usize::from(!r.one_in(20)))
                            .map(|_| r.pick(&RELS).to_string())
                            .collect(),
                        direction: *r.pick(&[
                            EdgeDirection::Outgoing,
                            EdgeDirection::Incoming,
                            EdgeDirection::Both,
                        ]),
                        per_level_limit: *r.pick(&[1, 2, 1024, 0]),
                    };
                    (
                        format!("hop {id:?} {scope:?} {cfg:?}"),
                        shown(old.hop(id, scope, &cfg).await), // AT-THE-CUT
                        shown(new.hop(id, scope, &cfg).await),
                    )
                }
                14..=16 => {
                    let f = a_filter(&mut r);
                    let limit = *r.pick(&[1, 2, 3, 5, 50, 10_000, 0, -1, 10_001]);
                    let cursor = r.one_in(3).then(|| ListCursor {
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
                17 => {
                    let f = a_filter(&mut r);
                    (
                        format!("count {f:?}"),
                        shown(old.count(&f).await), // AT-THE-CUT
                        shown(new.count(&f).await),
                    )
                }
                18 => {
                    let scope = *r.pick(&ALL_SCOPES);
                    (
                        format!("count edges and types {scope:?}"),
                        shown(old.count_edges(scope).await) + &shown(old.by_type(scope).await), // AT-THE-CUT
                        shown(new.count_edges(scope).await) + &shown(new.by_type(scope).await),
                    )
                }
                19 if r.one_in(2) => {
                    let (scope, kind) = (*r.pick(&SCOPES), *r.pick(&TYPES));
                    let (before, limit) = (moment(&mut r), *r.pick(&[0_i64, 1, 2, 5, 100]));
                    // SQLite has no such call: the model reads the nodes, takes the oldest and deletes them one by one
                    let f = NodeFilter {
                        scope: Some(scope),
                        node_type: Some(kind.into()),
                        ..NodeFilter::default()
                    };
                    let cut = before.trunc_subsecs(6);
                    let mut older: Vec<_> = old
                        .query(&f, None, 10_000)
                        .await
                        .unwrap()
                        .items
                        .into_iter()
                        .filter(|n| n.updated_at < cut)
                        .collect();
                    older.sort_by(|a, b| {
                        (a.updated_at, &a.node_id).cmp(&(b.updated_at, &b.node_id))
                    });
                    older.truncate(limit as usize);
                    for n in &older {
                        old.delete(&n.node_id, scope, true).await.unwrap(); // AT-THE-CUT
                    }
                    (
                        format!("delete before {before} {scope:?} {kind} {limit}"),
                        older.len().to_string(),
                        new.delete_before(scope, kind, before, limit)
                            .await
                            .unwrap()
                            .to_string(),
                    )
                }
                _ => {
                    let (id, scope) = (*r.pick(&IDS), *r.pick(&SCOPES));
                    (
                        format!("get {id:?} {scope:?}"),
                        shown(old.get(id, scope).await), // AT-THE-CUT
                        shown(new.get(id, scope).await),
                    )
                }
            };
            answers.check(asked, &what, &a, &b);
            asked += 1;
            assert_eq!(a, b, "seed {seed} step {step}: {what}"); // AT-THE-CUT
            if step % 25 == 0 {
                let f = NodeFilter {
                    scope: Some(LOCAL),
                    ..NodeFilter::default()
                };
                let (a, b) = (
                    shown(old.query(&f, None, 10_000).await), // AT-THE-CUT
                    shown(new.query(&f, None, 10_000).await),
                );
                answers.check(asked, &"all", &a, &b);
                asked += 1;
                assert_eq!(a, b, "seed {seed} step {step}: the whole list after {what}");
                // AT-THE-CUT
            }
        }
        answers.finish();
    }

    fn steps() -> usize {
        std::env::var("GRAPH_STEPS")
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

// ---- the delete of the old ones beside a write

/// A node that is written anew as the old ones are deleted is never deleted with its new content: the choice and the delete are one lock.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_old_ones_go_and_a_node_written_at_the_same_moment_stays() {
    let b = Arc::new(CegBackend::open_in_memory().await.expect("open"));
    for round in 0..150 {
        let id = format!("x-{round}");
        b.upsert_node(node(&id, "user", json!({}), 1), 0, false)
            .await
            .unwrap();
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let (w, s1, wid) = (b.clone(), start.clone(), id.clone());
        let write = tokio::spawn(async move {
            s1.wait().await;
            let mut n = node(&wid, "user", json!({"new": true}), 100);
            n.version = 2;
            w.upsert_node(n, 1, false).await
        });
        let (d, s2) = (b.clone(), start.clone());
        let delete = tokio::spawn(async move {
            s2.wait().await;
            d.delete_nodes_before(GraphScope::Local, "user", at(50), 1000)
                .await
        });
        let wrote = write.await.unwrap();
        delete.await.unwrap().unwrap();
        // either the write was first and the node is newer, or the node went and the write stands alone: a node of the new content is there
        let held = b.get_node(&id, GraphScope::Local).await.unwrap();
        match (wrote, held) {
            (Ok(()), Some(n)) => assert_eq!(n.attributes, json!({"new": true}), "round {round}"),
            (wrote, held) => panic!("round {round}: wrote {wrote:?}, the node is {held:?}"),
        }
    }
}

// ---- the times

/// The newest page of nodes by type, by attribute, and a thousand writes, among many nodes.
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
                let kind = ["user", "agent", "channel"][(made % 3) as usize];
                let attributes = json!({"created_by": format!("u{}", made % 50), "n": made});
                side.node(&node(&format!("n{made}"), kind, attributes, made), 0)
                    .await
                    .unwrap();
                made += 1;
            }
            let by_type = NodeFilter {
                node_type: Some("user".into()),
                ..filter()
            };
            let by_attribute = NodeFilter {
                attribute_match: Some(AttributeMatch {
                    path: "created_by".into(),
                    equals_any: Some(vec!["u7".into()]),
                    array_contains_any: None,
                }),
                ..filter()
            };
            for (label, f) in [("by type", &by_type), ("by attribute", &by_attribute)] {
                let started = std::time::Instant::now();
                for _ in 0..10 {
                    assert!(side.query(f, None, 50).await.unwrap().items.len() >= 20);
                }
                eprintln!(
                    "TIMES {name}: among {among}: newest 50 {label} {:?}",
                    started.elapsed() / 10
                );
            }
            let started = std::time::Instant::now();
            side.count(&filter()).await.unwrap();
            eprintln!("TIMES {name}: among {among}: count {:?}", started.elapsed());
            let started = std::time::Instant::now();
            for i in 0..1_000 {
                side.node(
                    &node(
                        &format!("w{among}-{i}"),
                        "user",
                        json!({"created_by": "u1"}),
                        made + i,
                    ),
                    0,
                )
                .await
                .unwrap();
            }
            made += 1_000;
            eprintln!(
                "TIMES {name}: among {among}: 1,000 writes {:?}",
                started.elapsed()
            );
        }
    }
    // the delete of the oldest, among 20,000 of one type that are all older than the time asked
    #[cfg(feature = "ceg")]
    {
        let b = CegBackend::open_in_memory().await.expect("open");
        for n in 0..20_000_i64 {
            let kind = if n % 4 == 0 { "agent" } else { "user" };
            b.upsert_node(node(&format!("d{n}"), kind, json!({"n": n}), n), 0, false)
                .await
                .unwrap();
        }
        for limit in [100_i64, 1_000] {
            let started = std::time::Instant::now();
            let gone = b
                .delete_nodes_before(GraphScope::Local, "user", at(20_000), limit)
                .await
                .unwrap();
            eprintln!(
                "TIMES the new store: among 20,000 nodes: delete_nodes_before limit {limit}: {gone} gone in {:?}",
                started.elapsed()
            );
        }
    }
}
