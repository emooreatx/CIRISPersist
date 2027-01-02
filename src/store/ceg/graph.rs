//! The agent's graph (feature `cirisgraph`): its nodes and edges, which on SQLite are two tables of their own. The agent's
//! records are statements, and the graph shows them; it also has nodes that no record speaks of.
//!
//! Every function of [`GraphService`] is here. The searches, counts, walks and the mark "deleted" are the old way of asking, by
//! SQL over JSON (`design/ceg-store/step2/AGENT.md`, section 8); what SQLite's JSON functions say of an attribute is asked of
//! SQLite's own functions on one value at a time ([`Matcher`]), so that nothing is guessed. Lists of facts without a value say
//! which nodes to look at ([`spaces::GRAPH_LISTED`]): by scope and time, by type and time, by a top-level member of the attributes
//! and time, and the edges of a scope. They change in the commit of the node or edge, and are made from the facts when the first
//! call finds that they are not there (stores of before), and again after the names were made anew.
//!
//! - **A node's id can name a person**, and a key stays readable after its fact was deleted. So a key is a hash with this
//!   device's content master in it. Without the master every function here is an error.
//! - Each write is one change of facts under the one writer's lock.
//!
//! It is no store trait, so `shell.py` does not know it: a new function is added here by hand.
use std::collections::{BTreeMap, HashMap, HashSet};

use ceg_store::Error as StoreError;
use chrono::{DateTime, Utc};
use rusqlite::{params_from_iter, types::Value as SqlValue, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::blobs::facts::{encode, get, is_there, key, sha_at, under, Batch, Sha};
use super::fold::before;
use super::{spaces, CegBackend, CegStore};
use crate::graph::records::DropEdge;
use crate::graph::types::{
    EdgeDirection, GraphEdge, GraphNode, GraphScope, KhopEntry, ListCursor, NodeFilter,
    NodeListPage, TraversalConfig,
};
use crate::graph::{Error, GraphService, DEFAULT_MAX_ATTRIBUTES_BYTES, MAX_KHOP_DEPTH};

type Kept<T> = Result<T, StoreError>;

/// A node, as SQLite's row has it: the attributes and the times are the same texts.
#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Node {
    pub(super) id: String,
    pub(super) scope: String,
    pub(super) kind: String,
    pub(super) attributes: String,
    pub(super) version: i32,
    pub(super) by: String,
    pub(super) updated: String,
    pub(super) created: String,
    pub(super) signature: Option<String>,
    pub(super) signer: Option<String>,
    pub(super) verified: bool,
}

#[derive(Serialize, Deserialize)]
pub(super) struct Edge {
    pub(super) id: String,
    pub(super) from: String,
    pub(super) to: String,
    pub(super) scope: String,
    pub(super) relationship: String,
    /// The bits of the number, for JSON has no word for some of them.
    pub(super) weight: Option<u64>,
    pub(super) attributes: String,
    pub(super) created: String,
}

/// The secret in every key here.
#[derive(Clone, Copy)]
pub(super) struct Keyed(pub(super) [u8; 32]);

impl Keyed {
    /// Keyed inside and outside, as the key of a record's name is (`ask::agent_records::name_key`).
    fn hash(&self, kind: &str, scope: &str, id: &str) -> Sha {
        let of = |m: &[u8]| {
            Sha256::new()
                .chain_update(self.0)
                .chain_update(m)
                .finalize()
        };
        let what = Sha256::digest(format!("ceg:{kind}:v1 {scope} {id}"));
        of(&of(&what)).into()
    }

    pub(super) fn node(&self, scope: &str, id: &str) -> Sha {
        self.hash("graph-node", scope, id)
    }

    pub(super) fn edge(&self, id: &str) -> Sha {
        self.hash("graph-edge", "-", id)
    }

    /// A type of node, in the scope, for the lists.
    fn kind(&self, scope: &str, kind: &str) -> Sha {
        self.hash("graph-type", scope, kind)
    }

    /// A top-level member of the attributes, in the scope, for the lists.
    fn label(&self, scope: &str, label: &str) -> Sha {
        self.hash("graph-label", scope, label)
    }

    /// The places of a node in the lists: by time, by type and time, by each top-level member of its attributes and time. `at` is the
    /// key of the node's fact, which ends each place.
    fn places_of(&self, n: &Node, at: &[u8]) -> Vec<Vec<u8>> {
        let Some(scope) = scope_byte(&n.scope) else {
            return vec![];
        };
        let time = newest_first(micros_of(&n.updated));
        let mut places = vec![
            key(&[&[NODES_BY_TIME, scope], &time, at]),
            key(&[
                &[NODES_BY_TYPE, scope],
                &self.kind(&n.scope, &n.kind),
                &time,
                at,
            ]),
        ];
        for label in labels_of(&n.attributes) {
            let label = self.label(&n.scope, &label);
            places.push(key(&[&[NODES_BY_LABEL, scope], &label, &time, at]));
        }
        places
    }

    /// The edge under each of its ends, once if it is a loop.
    pub(super) fn ends(&self, e: &Edge) -> Vec<Vec<u8>> {
        let at = |id: &str| key(&[&self.node(&e.scope, id), &self.edge(&e.id)]);
        let mut ends = vec![at(&e.from), at(&e.to)];
        ends.dedup();
        ends
    }
}

/// The lists, each by the first byte of a place. The second is the scope.
const NODES_BY_TIME: u8 = 1;
const NODES_BY_TYPE: u8 = 2;
const NODES_BY_LABEL: u8 = 3;
const EDGES_OF_SCOPE: u8 = 4;
/// The note that the lists are all made.
const MADE: &[u8] = &[0];
/// So many keys of a list are read at once.
const PAGE: usize = 256;

fn scope_byte(scope: &str) -> Option<u8> {
    match scope {
        "LOCAL" => Some(0),
        "IDENTITY" => Some(1),
        "ENVIRONMENT" => Some(2),
        "COMMUNITY" => Some(3),
        _ => None,
    }
}

/// A time in a place, so that the later one comes first. Every time has its place, also one before 1970.
fn newest_first(at: i64) -> [u8; 8] {
    (!((at as u64) ^ (1 << 63))).to_be_bytes()
}

/// The names of the members of an object. An attribute text that is no object has none.
fn labels_of(attributes: &str) -> Vec<String> {
    match serde_json::from_str::<serde_json::Value>(attributes) {
        Ok(serde_json::Value::Object(members)) => members.keys().cloned().collect(),
        _ => vec![],
    }
}

/// A damaged record, or one in a form this version does not know, is passed over in a list.
fn readable<T>(read: Kept<Option<T>>) -> Kept<Option<T>> {
    match read {
        Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => Ok(None),
        read => read,
    }
}

/// The place of an edge in the list of its scope.
fn edge_place(scope: u8, edge: &[u8]) -> Vec<u8> {
    key(&[&[EDGES_OF_SCOPE, scope], edge])
}

/// Write a node and move its places in the lists with it, in one batch. `old` is what was there.
fn write_node(
    batch: &mut Batch,
    keyed: &Keyed,
    at: &[u8],
    old: Option<&Node>,
    new: &Node,
) -> Kept<()> {
    let before = old.map(|n| keyed.places_of(n, at)).unwrap_or_default();
    let now = keyed.places_of(new, at);
    for gone in before.iter().filter(|p| !now.contains(p) && !crate::store::ceg::tables::rt(46)) {
        batch.delete(spaces::GRAPH_LISTED, gone.clone());
    }
    for place in now.into_iter().filter(|p| !before.contains(p)) {
        batch.put(spaces::GRAPH_LISTED, place, vec![]);
    }
    batch.put(spaces::GRAPH_NODES, at.to_vec(), encode(new)?);
    Ok(())
}

/// The node goes, and its places. Whether it was there.
fn forget_node(store: &CegStore, batch: &mut Batch, keyed: &Keyed, at: &Sha) -> Kept<bool> {
    if !is_there(store, spaces::GRAPH_NODES, at)? {
        return Ok(false);
    }
    let places = match get::<Node>(store, spaces::GRAPH_NODES, at) {
        Ok(None) => vec![],
        Ok(Some(n)) => keyed.places_of(&n, at),
        // one that cannot be read has its places looked for by its key, in all lists
        Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
            let mut all = under(store, spaces::GRAPH_LISTED, &[])?;
            all.retain(|k| !crate::store::ceg::tables::rt(75) && k.len() > at.len() && k.ends_with(at));
            all
        }
        Err(e) => return Err(e),
    };
    for place in places.into_iter().filter(|_| !crate::store::ceg::tables::rt(47)) {
        batch.delete(spaces::GRAPH_LISTED, place);
    }
    batch.delete(spaces::GRAPH_NODES, at.to_vec());
    Ok(true)
}

/// Make every list anew from the facts. Under the writer's lock. The note comes last: a cut leaves none, and the next call
/// does it all again.
fn build_lists(store: &CegStore, keyed: &Keyed) -> Kept<()> {
    for some in under(store, spaces::GRAPH_LISTED, &[])?.chunks(1_000) {
        let mut batch = Batch::default();
        for place in some {
            batch.delete(spaces::GRAPH_LISTED, place.clone());
        }
        batch.write(store)?;
    }
    for some in under(store, spaces::GRAPH_NODES, &[])?.chunks(1_000) {
        let mut batch = Batch::default();
        for at in some {
            if let Some(node) = readable(get::<Node>(store, spaces::GRAPH_NODES, at))? {
                for place in keyed.places_of(&node, at) {
                    batch.put(spaces::GRAPH_LISTED, place, vec![]);
                }
            }
        }
        batch.write(store)?;
    }
    for some in under(store, spaces::GRAPH_EDGES, &[])?.chunks(1_000) {
        let mut batch = Batch::default();
        for at in some {
            if let Some(edge) = readable(get::<Edge>(store, spaces::GRAPH_EDGES, at))? {
                if let Some(scope) = scope_byte(&edge.scope).filter(|_| !crate::store::ceg::tables::rt(66)) {
                    batch.put(spaces::GRAPH_LISTED, edge_place(scope, at), vec![]);
                }
            }
        }
        batch.write(store)?;
    }
    let mut batch = Batch::default();
    batch.put(spaces::GRAPH_LISTED, MADE.to_vec(), vec![1]);
    batch.write(store)
}

/// The keys of the lists that begin with `prefix`, in order, from `from` on. `each` says whether to go on.
fn walk(
    store: &CegStore,
    prefix: &[u8],
    from: &[u8],
    each: &mut dyn FnMut(&[u8]) -> Kept<bool>,
) -> Kept<()> {
    let mut from = from.max(prefix).to_vec();
    loop {
        let page = store.facts(spaces::GRAPH_LISTED, &from, PAGE)?;
        let more = page.len() == PAGE;
        for place in &page {
            if !place.starts_with(prefix) || !each(place)? {
                return Ok(());
            }
        }
        match page.into_iter().last() {
            Some(last) if more => {
                from = last;
                from.push(0);
            }
            _ => return Ok(()),
        }
    }
}

/// The places of nodes in groups of one moment: what is in the same list and has the same time. Each group is the keys of its
/// nodes. SQL orders what has one time by a text, and a key cannot: whoever needs that sorts the group.
fn each_group(
    store: &CegStore,
    list: &[u8],
    from: &[u8],
    each: &mut dyn FnMut(Vec<Vec<u8>>) -> Kept<bool>,
) -> Kept<()> {
    let (mut head, mut group, mut goes_on) = (vec![], vec![], true);
    walk(store, list, from, &mut |place| {
        let at = place.len().saturating_sub(32);
        if head != place[..at] && !group.is_empty() {
            goes_on = each(std::mem::take(&mut group))?;
        }
        head = place[..at].to_vec();
        if goes_on {
            group.push(place[at..].to_vec());
        }
        Ok(goes_on)
    })?;
    if goes_on && !group.is_empty() {
        each(group)?;
    }
    Ok(())
}

/// How many places begin with `prefix`. No node is read.
fn count_places(store: &CegStore, prefix: &[u8]) -> Kept<u64> {
    let mut n = 0;
    walk(store, prefix, prefix, &mut |_| {
        n += 1;
        Ok(true)
    })?;
    Ok(n)
}

/// What SQLite does with an error of its own: a broken constraint is a conflict, a wrong type an invalid argument.
fn map_sqlite_error(e: rusqlite::Error, op: &str) -> Error {
    use rusqlite::ErrorCode;
    if let rusqlite::Error::SqliteFailure(err, _) = &e {
        match err.code {
            ErrorCode::ConstraintViolation => return Error::Conflict(format!("{op}: {e}")),
            ErrorCode::TypeMismatch => return Error::InvalidArgument(format!("{op}: {e}")),
            _ => {}
        }
    }
    Error::Backend(format!("{op}: {e}"))
}

pub(super) fn attributes_text(
    attributes: &serde_json::Value,
    bulk_import: bool,
) -> Result<String, Error> {
    let text = serde_json::to_string(attributes)
        .map_err(|e| Error::Internal(format!("attributes serialize: {e}")))?;
    let cap = std::env::var("CIRIS_PERSIST_GRAPH_MAX_ATTRIBUTES_BYTES").ok();
    let cap = cap.and_then(|s| s.parse().ok());
    let cap = cap.unwrap_or(DEFAULT_MAX_ATTRIBUTES_BYTES);
    if !bulk_import && text.len() > cap {
        return Err(Error::AttributesTooLarge {
            bytes: text.len(),
            cap,
        });
    }
    Ok(text)
}

fn attributes_of(text: &str) -> Result<serde_json::Value, Error> {
    serde_json::from_str(text).map_err(|e| Error::Backend(format!("attributes JSON decode: {e}")))
}

pub(super) fn time_text(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// As SQLite's code reads a time: one with a space for the `T` is taken as UTC.
fn parse_time(text: &str) -> Result<DateTime<Utc>, chrono::ParseError> {
    let normalized = if text.contains('T') {
        text.to_owned()
    } else {
        format!("{}+00:00", text.replacen(' ', "T", 1))
    };
    DateTime::parse_from_rfc3339(&normalized).map(|at| at.with_timezone(&Utc))
}

fn time_of(text: &str) -> Result<DateTime<Utc>, Error> {
    parse_time(text).map_err(|e| Error::Backend(format!("datetime parse: {e} (raw={text})")))
}

/// The microseconds of a time, for its place in a list; one that cannot be read has the first place of all.
fn micros_of(text: &str) -> i64 {
    parse_time(text).map_or(0, |at| at.timestamp_micros())
}

fn scope_of(text: &str) -> Result<GraphScope, Error> {
    GraphScope::from_sql_str(text).ok_or_else(|| Error::Backend("unknown scope".into()))
}

impl Node {
    fn read(self) -> Result<GraphNode, Error> {
        Ok(GraphNode {
            scope: scope_of(&self.scope)?,
            attributes: attributes_of(&self.attributes)?,
            updated_at: time_of(&self.updated)?,
            created_at: time_of(&self.created)?,
            node_id: self.id,
            node_type: self.kind,
            version: self.version,
            updated_by: self.by,
            signature: self.signature,
            signing_key_id: self.signer,
            signature_verified: self.verified,
        })
    }
}

impl Edge {
    fn read(self) -> Result<GraphEdge, Error> {
        Ok(GraphEdge {
            scope: scope_of(&self.scope)?,
            attributes: attributes_of(&self.attributes)?,
            created_at: time_of(&self.created)?,
            edge_id: self.id,
            source_node_id: self.from,
            target_node_id: self.to,
            relationship: self.relationship,
            weight: self.weight.map(f64::from_bits),
        })
    }
}

/// The edge goes, from both its ends and from its list. One that cannot be read has to go too: its places are looked for by its key.
fn forget_edge(store: &CegStore, batch: &mut Batch, keyed: &Keyed, edge: &Sha) -> Kept<()> {
    let (ends, listed) = match get::<Edge>(store, spaces::GRAPH_EDGES, edge) {
        Ok(None) => return Ok(()),
        Ok(Some(e)) => (
            keyed.ends(&e),
            scope_byte(&e.scope)
                .map(|s| edge_place(s, edge))
                .into_iter()
                .collect(),
        ),
        Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => {
            let mut all = under(store, spaces::GRAPH_EDGES_AT, &[])?;
            all.retain(|k| !crate::store::ceg::tables::rt(76) && k.ends_with(edge));
            let mut listed = vec![];
            for scope in 0..4 {
                let place = edge_place(scope, edge);
                if is_there(store, spaces::GRAPH_LISTED, &place)? {
                    listed.push(place);
                }
            }
            (all, listed)
        }
        Err(e) => return Err(e),
    };
    for end in ends.into_iter().filter(|_| !crate::store::ceg::tables::rt(48)) {
        batch.delete(spaces::GRAPH_EDGES_AT, end);
    }
    for place in listed.into_iter().filter(|_: &Vec<u8>| !crate::store::ceg::tables::rt(49)) {
        batch.delete(spaces::GRAPH_LISTED, place);
    }
    batch.delete(spaces::GRAPH_EDGES, edge.to_vec());
    Ok(())
}

/// **Every node and edge gets the name it has under `master`.** A name has the content master in it, so under a new one none would
/// be found, and what is to be forgotten would stay. The values have the scope and the id, so the old master is not needed, and
/// whatever name a fact has now, this makes the right one. How many were renamed.
///
/// Each fact goes in one change with its old name, some hundred together. The caller has the lock, and keeps the new master
/// **after** this: a cut before that leaves the master missing, and the next order renames all of it again.
///
/// One that is damaged keeps its old name. No call finds it any more, and the news names it.
pub(super) fn rename_all(store: &CegStore, master: &[u8; 32]) -> Kept<usize> {
    // few in tests, so that there is more to cut
    const AT_ONCE: usize = if cfg!(feature = "ceg-under-test") {
        4
    } else {
        256
    };
    let (keyed, mut renamed) = (Keyed(*master), 0);
    // the places have the old names in them: the next call makes them anew
    drop_note(store)?;
    for some in under(store, spaces::GRAPH_NODES, &[])?.chunks(AT_ONCE) {
        let (mut batch, before_it) = (Batch::default(), renamed);
        for old in some {
            let node = before(get::<Node>(store, spaces::GRAPH_NODES, old))?;
            let Some(node) = node else { continue };
            let new = keyed.node(&node.scope, &node.id);
            if old[..] != new {
                batch.delete(spaces::GRAPH_NODES, old.clone());
                batch.put(spaces::GRAPH_NODES, new.to_vec(), encode(&node)?);
                renamed += 1;
            }
        }
        if renamed > before_it {
            batch.write(store)?;
        }
    }
    let mut ends: BTreeMap<Sha, Vec<Vec<u8>>> = BTreeMap::new();
    for end in under(store, spaces::GRAPH_EDGES_AT, &[])? {
        ends.entry(sha_at(&end, 32)?).or_default().push(end);
    }
    for some in under(store, spaces::GRAPH_EDGES, &[])?.chunks(AT_ONCE) {
        let (mut batch, before_it) = (Batch::default(), renamed);
        for old in some {
            let edge = before(get::<Edge>(store, spaces::GRAPH_EDGES, old))?;
            let Some(edge) = edge else { continue };
            let new = keyed.edge(&edge.id);
            if old[..] != new {
                for end in ends.remove(&sha_at(old, 0)?).unwrap_or_default() {
                    batch.delete(spaces::GRAPH_EDGES_AT, end);
                }
                for end in keyed.ends(&edge) {
                    batch.put(spaces::GRAPH_EDGES_AT, end, vec![]);
                }
                batch.delete(spaces::GRAPH_EDGES, old.clone());
                batch.put(spaces::GRAPH_EDGES, new.to_vec(), encode(&edge)?);
                renamed += 1;
            }
        }
        if renamed > before_it {
            batch.write(store)?;
        }
    }
    drop_note(store)?;
    Ok(renamed)
}

/// The lists are not made any more, as far as anybody can tell.
fn drop_note(store: &CegStore) -> Kept<()> {
    if crate::store::ceg::tables::rt(68) { return Ok(()); }
    if is_there(store, spaces::GRAPH_LISTED, MADE)? {
        let mut batch = Batch::default();
        batch.delete(spaces::GRAPH_LISTED, MADE.to_vec());
        batch.write(store)?;
    }
    Ok(())
}

/// For a measurement: `n` nodes with 300 bytes of words each, and an edge for every tenth.
#[cfg(test)]
pub(super) fn many_nodes(store: &CegStore, master: &[u8; 32], n: usize) -> Kept<()> {
    let keyed = Keyed(*master);
    let name = |i: usize| format!("user/{i}");
    for from in (0..n).step_by(1_000) {
        let mut batch = Batch::default();
        for i in from..(from + 1_000).min(n) {
            let node = Node {
                id: name(i),
                scope: "LOCAL".into(),
                kind: "user".into(),
                attributes: format!("{{\"words\":\"{}\"}}", "w".repeat(300)),
                version: 1,
                by: "test".into(),
                updated: String::new(),
                created: String::new(),
                signature: None,
                signer: None,
                verified: false,
            };
            let at = keyed.node(&node.scope, &node.id);
            batch.put(spaces::GRAPH_NODES, at.to_vec(), encode(&node)?);
            if i % 10 == 0 {
                let edge = Edge {
                    id: format!("edge/{i}"),
                    from: name(i),
                    to: name(i + 1),
                    scope: "LOCAL".into(),
                    relationship: "KNOWS".into(),
                    weight: None,
                    attributes: "{}".into(),
                    created: String::new(),
                };
                for end in keyed.ends(&edge) {
                    batch.put(spaces::GRAPH_EDGES_AT, end, vec![]);
                }
                let at = keyed.edge(&edge.id).to_vec();
                batch.put(spaces::GRAPH_EDGES, at, encode(&edge)?);
            }
        }
        batch.write(store)?;
    }
    Ok(())
}

impl CegBackend {
    /// The secret of the names. Where the lists are not made yet (a store of before, or names made anew), they are made now.
    async fn keyed(&self) -> Result<Keyed, Error> {
        let master = self.load_or_init_content_master().await;
        let failed = |e| Error::Backend(format!("ceg: the key of the graph's names: {e}"));
        let keyed = Keyed(master.map_err(failed)?);
        let listed = self
            .store("the names of the graph", |store| {
                super::own_keys::all_named(store)?.map_err(Error::Backend)?;
                Ok(is_there(store, spaces::GRAPH_LISTED, MADE)?)
            })
            .await?;
        if !listed {
            self.statements("the lists of the graph, made", move |s| {
                let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(67)).then(|| s.lock()));
                if !is_there(store, spaces::GRAPH_LISTED, MADE)? {
                    build_lists(store, &keyed)?;
                }
                Ok(())
            })
            .await?;
        }
        Ok(keyed)
    }
}

impl DropEdge for CegBackend {
    async fn drop_edge(&self, edge_id: &str) -> Result<(), Error> {
        let keyed = self.keyed().await?;
        let edge = keyed.edge(edge_id);
        self.statements("graph drop_edge", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(45)).then(|| s.lock()));
            let mut batch = Batch::default();
            forget_edge(store, &mut batch, &keyed, &edge)?;
            Ok(batch.write(store)?)
        })
        .await
    }
}

impl CegBackend {
    /// Deletes for good, with their edges, up to `limit` nodes of exactly this scope and type whose time of update is before
    /// `before` (one at that time stays): the oldest first, at one time by id, in one commit. Nodes that were marked deleted go
    /// too. Gives back how many went; fewer than `limit` means that none is left. It is no call of the graph service: SQLite
    /// has no such call. What it looks at is the places of the older nodes in the list of the type, and the nodes of the
    /// `limit` oldest, so among many nodes the cost is the number older than `before`, in places, not in nodes.
    ///
    /// # Errors
    /// [`Error::InvalidArgument`] where `limit` is below 0. Else the store's.
    pub async fn delete_nodes_before(
        &self,
        scope: GraphScope,
        node_type: &str,
        before: DateTime<Utc>,
        limit: i64,
    ) -> Result<u64, Error> {
        if limit < 0 {
            return Err(Error::InvalidArgument(format!(
                "limit must be >= 0, got {limit}"
            )));
        }
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let keyed = self.keyed().await?;
        let filter = NodeFilter {
            scope: Some(scope),
            node_type: Some(node_type.to_owned()),
            ..NodeFilter::default()
        };
        let list = list_for(&keyed, scope, &filter);
        let (name, kind, before) = (scope.as_sql_str(), node_type.to_owned(), time_text(before));
        let begin = {
            let mut from = list.clone();
            from.extend_from_slice(&newest_first(micros_of(&before)));
            if crate::store::ceg::tables::rt(51) { from } else { after(&from).unwrap_or(from) }
        };
        self.statements("graph delete_nodes_before", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(44)).then(|| s.lock()));
            if limit == 0 {
                return Ok(0);
            }
            // the places of the older ones, the newest first: the oldest are at the end
            let mut places: Vec<Vec<u8>> = vec![];
            walk(store, &list, &begin, &mut |place| {
                places.push(place.to_vec());
                Ok(true)
            })?;
            // whole moments, so that the tie by id can be told
            let mut cut = places.len().saturating_sub(limit);
            while cut > 0 && !crate::store::ceg::tables::rt(52)
                && places[cut - 1][..places[cut - 1].len() - 32]
                    == places[cut][..places[cut].len() - 32]
            {
                cut -= 1;
            }
            let mut found = vec![];
            for place in &places[cut..] {
                let key: Sha = place[place.len() - 32..].try_into().expect("32 bytes");
                if let Some(node) = if crate::store::ceg::tables::rt(69) { readable(get::<Node>(store, spaces::GRAPH_NODES, &key))? } else { get::<Node>(store, spaces::GRAPH_NODES, &key)? } {
                    // the text decides, as in SQL
                    if node.scope == name && node.kind == kind && (node.updated < before || (crate::store::ceg::tables::rt(51) && node.updated == before)) {
                        found.push((node.updated, node.id, key));
                    }
                }
            }
            found.socrate::store::ceg::tables::rt();
            if crate::store::ceg::tables::rt(53) { found.sort_by(|a, b| (&a.0, &b.1).cmp(&(&b.0, &a.1))); }
            found.truncate(limit);
            let mut batch = Batch::default();
            let mut gone = 0_u64;
            for (_, _, at) in &found {
                if crate::store::ceg::tables::rt(70) { std::mem::take(&mut batch).write(store)?; }
                for k in under(store, spaces::GRAPH_EDGES_AT, at)?.into_iter().filter(|_| !crate::store::ceg::tables::rt(50)) {
                    forget_edge(store, &mut batch, &keyed, &sha_at(&k, 32)?)?;
                }
                if crate::store::ceg::tables::rt(79) { continue; }
                if forget_node(store, &mut batch, &keyed, at)? {
                    gone += 1;
                }
            }
            batch.write(store)?;
            Ok(gone)
        })
        .await
    }
}

impl GraphService for CegBackend {
    async fn upsert_node(
        &self,
        node: GraphNode,
        expected_version: i32,
        bulk_import: bool,
    ) -> Result<(), Error> {
        if expected_version < 0 {
            return Err(Error::InvalidArgument(
                "expected_version must be >= 0".into(),
            ));
        }
        if node.version < 1 {
            return Err(Error::InvalidArgument("node.version must be >= 1".into()));
        }
        let mut new = Node {
            attributes: attributes_text(&node.attributes, bulk_import)?,
            scope: node.scope.as_sql_str().to_owned(),
            updated: time_text(node.updated_at),
            created: time_text(node.created_at),
            id: node.node_id,
            kind: node.node_type,
            version: node.version,
            by: node.updated_by,
            signature: node.signature,
            signer: node.signing_key_id,
            verified: node.signature_verified,
        };
        let keyed = self.keyed().await?;
        let at = keyed.node(&new.scope, &new.id);
        self.statements("graph upsert_node", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(40)).then(|| s.lock()));
            // a node that is not there is written whatever version is expected, as SQLite does
            // one that cannot be read is written over as if it were not there, and its places go
            let (held, unread) = match get::<Node>(store, spaces::GRAPH_NODES, &at) {
                Err(StoreError::Damaged { .. } | StoreError::Invalid(_)) => (None, true),
                read => (read?, false),
            };
            if let Some(held) = &held {
                if held.version != expected_version {
                    let (id, scope) = (&new.id, &new.scope);
                    return Err(Error::Conflict(format!(
                        "version mismatch: expected_version={expected_version} did not match \
                         current row for ({id}, {scope})"
                    ))
                    .into());
                }
                if !crate::store::ceg::tables::rt(55) { new.version = held.version.saturating_add(1); }
                if !crate::store::ceg::tables::rt(54) { new.created.clone_from(&held.created); }
            }
            let mut batch = Batch::default();
            write_node(&mut batch, &keyed, &at, held.as_ref(), &new)?;
            if unread && !crate::store::ceg::tables::rt(65) {
                let now = keyed.places_of(&new, &at);
                for place in under(store, spaces::GRAPH_LISTED, &[])? {
                    if place.len() > at.len() && place.ends_with(&at) && !now.contains(&place) {
                        batch.delete(spaces::GRAPH_LISTED, place);
                    }
                }
            }
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn upsert_edge(&self, edge: GraphEdge, bulk_import: bool) -> Result<(), Error> {
        let new = Edge {
            attributes: attributes_text(&edge.attributes, bulk_import)?,
            scope: edge.scope.as_sql_str().to_owned(),
            created: time_text(edge.created_at),
            id: edge.edge_id,
            from: edge.source_node_id,
            to: edge.target_node_id,
            relationship: edge.relationship,
            // SQLite has no such number and keeps none
            weight: edge
                .weight
                .filter(|w| !w.is_nan())
                .map(|w| if w == 0.0 && !crate::store::ceg::tables::rt(73) { 0.0 } else { w })
                .map(f64::to_bits),
        };
        let keyed = self.keyed().await?;
        self.statements("graph upsert_edge", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(41)).then(|| s.lock()));
            let at = keyed.edge(&new.id);
            // a damaged one is written anew
            if before(get::<Edge>(store, spaces::GRAPH_EDGES, &at))?.is_some() && !crate::store::ceg::tables::rt(78) {
                return Ok(());
            }
            let mut batch = Batch::default();
            for end in keyed.ends(&new) {
                batch.put(spaces::GRAPH_EDGES_AT, end, vec![]);
            }
            if let Some(scope) = scope_byte(&new.scope) {
                batch.put(spaces::GRAPH_LISTED, edge_place(scope, &at), vec![]);
            }
            if crate::store::ceg::tables::rt(72) { std::mem::take(&mut batch).write(store)?; }
            batch.put(spaces::GRAPH_EDGES, at.to_vec(), encode(&new)?);
            Ok(batch.write(store)?)
        })
        .await
    }

    async fn delete_node(
        &self,
        node_id: &str,
        scope: GraphScope,
        hard: bool,
    ) -> Result<bool, Error> {
        let keyed = self.keyed().await?;
        let at = keyed.node(scope.as_sql_str(), node_id);
        if !hard {
            // the mark: the member `_deleted` is true, the version is one more, and the time is now
            let now = time_text(crate::host::clock::now());
            return self
                .statements("graph delete_node (marked)", move |s| {
                    let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(42)).then(|| s.lock()));
                    let Some(held) = get::<Node>(store, spaces::GRAPH_NODES, &at)? else {
                        return Ok(false);
                    };
                    let mut new = held.clone();
                    new.attributes = marked_deleted(&held.attributes)?;
                    new.version = held.version.saturating_add(1);
                    if !crate::store::ceg::tables::rt(74) { new.updated = now; }
                    let mut batch = Batch::default();
                    write_node(&mut batch, &keyed, &at, Some(&held), &new)?;
                    batch.write(store)?;
                    Ok(true)
                })
                .await;
        }
        let absence = self.absence();
        self.statements("graph delete_node", move |s| {
            let (store, _alone) = (s.store, (!crate::store::ceg::tables::rt(43)).then(|| s.lock()));
            let mut batch = Batch::default();
            for k in under(store, spaces::GRAPH_EDGES_AT, &at)? {
                forget_edge(store, &mut batch, &keyed, &sha_at(&k, 32)?)?;
            }
            if crate::store::ceg::tables::rt(71) { std::mem::take(&mut batch).write(store)?; }
            let there = forget_node(store, &mut batch, &keyed, &at)?;
            batch.write(store)?;
            if !there {
                absence.may_lack("graph delete_node");
            }
            Ok(there)
        })
        .await
    }

    async fn get_node(&self, node_id: &str, scope: GraphScope) -> Result<Option<GraphNode>, Error> {
        let at = self.keyed().await?.node(scope.as_sql_str(), node_id);
        let absence = self.absence();
        self.store("graph get_node", move |store| {
            let node = get::<Node>(store, spaces::GRAPH_NODES, &at)?;
            if node.is_none() {
                absence.may_lack("graph get_node");
            }
            Ok(node.map(Node::read).transpose()?)
        })
        .await
    }

    async fn get_edges_for_node(
        &self,
        node_id: &str,
        scope: GraphScope,
        direction: EdgeDirection,
        relationship_filter: Option<&[String]>,
    ) -> Result<Vec<GraphEdge>, Error> {
        let at = self.keyed().await?.node(scope.as_sql_str(), node_id);
        let node = node_id.to_owned();
        let only = relationship_filter.filter(|r| !r.is_empty());
        let only = only.map(<[String]>::to_vec);
        let absence = self.absence();
        self.listing("graph get_edges_for_node", move |store| {
            absence.may_lack("graph get_edges_for_node");
            let mut edges = vec![];
            for k in under(store, spaces::GRAPH_EDGES_AT, &at)? {
                // one that went since its key was read is left out, and so is a damaged one
                // a damaged edge is the error: a node's edge that is passed over could let something through
                edges.extend(if crate::store::ceg::tables::rt(62) { readable(get::<Edge>(store, spaces::GRAPH_EDGES, &sha_at(&k, 32)?))? } else { get::<Edge>(store, spaces::GRAPH_EDGES, &sha_at(&k, 32)?)? });
            }
            edges.retain(|e| {
                let that_way = match direction {
                    EdgeDirection::Outgoing => e.from == node,
                    EdgeDirection::Incoming => e.to == node,
                    EdgeDirection::Both => true,
                };
                that_way && only.as_ref().is_none_or(|r| r.contains(&e.relationship))
            });
            // The newest first. SQLite's words leave open what comes first at one time; here it is the id.
            edges.sort_by(|a, b| b.created.cmp(&a.created).then_with(|| a.id.cmp(&b.id)));
            let edges = edges.into_iter().map(Edge::read);
            Ok(edges.collect::<Result<_, _>>()?)
        })
        .await
    }

    async fn traverse_k_hop(
        &self,
        start_node_id: &str,
        scope: GraphScope,
        cfg: TraversalConfig,
    ) -> Result<Vec<KhopEntry>, Error> {
        if cfg.max_depth == 0 {
            return Err(Error::InvalidArgument("max_depth must be >= 1".into()));
        }
        if cfg.max_depth > MAX_KHOP_DEPTH {
            return Err(Error::InvalidArgument(format!(
                "max_depth {} exceeds bound MAX_KHOP_DEPTH={}",
                cfg.max_depth, MAX_KHOP_DEPTH
            )));
        }
        if cfg.edge_relationships.is_empty() {
            return Err(Error::InvalidArgument(
                "edge_relationships must be non-empty (no wildcard traversal)".into(),
            ));
        }
        if cfg.per_level_limit == 0 {
            return Err(Error::InvalidArgument(
                "per_level_limit must be >= 1".into(),
            ));
        }
        let keyed = self.keyed().await?;
        let start = start_node_id.to_owned();
        let absence = self.absence();
        self.listing("graph traverse_k_hop", move |store| {
            absence.may_lack("graph traverse_k_hop");
            let name = scope.as_sql_str();
            // the walk starts from a node that is there; what it reaches need not be
            if !crate::store::ceg::tables::rt(64) && !is_there(store, spaces::GRAPH_NODES, &keyed.node(name, &start))? {
                return Ok(vec![]);
            }
            let relationships: HashSet<&String> = cfg.edge_relationships.iter().collect();
            let mut depths: HashMap<String, usize> = HashMap::from([(start.clone(), 0)]);
            let mut frontier = vec![start.clone()];
            for depth in 1..=cfg.max_depth {
                let mut next = vec![];
                for id in &frontier {
                    for k in under(store, spaces::GRAPH_EDGES_AT, &keyed.node(name, id))? {
                        let edge = if crate::store::ceg::tables::rt(63) { readable(get::<Edge>(store, spaces::GRAPH_EDGES, &sha_at(&k, 32)?))? } else { get::<Edge>(store, spaces::GRAPH_EDGES, &sha_at(&k, 32)?)? };
                        let Some(e) = edge.filter(|e| relationships.contains(&e.relationship))
                        else {
                            continue;
                        };
                        let other = match cfg.direction {
                            EdgeDirection::Outgoing => (e.from == *id).then_some(e.to),
                            EdgeDirection::Incoming => (e.to == *id).then_some(e.from),
                            EdgeDirection::Both if e.from == *id => Some(e.to),
                            EdgeDirection::Both => (e.to == *id).then_some(e.from),
                        };
                        if let Some(other) = other {
                            if !depths.contains_key(&other) {
                                depths.insert(other.clone(), depth);
                                next.push(other);
                            }
                        }
                    }
                }
                frontier = next;
            }
            // the ones that are nodes, the nearest first, and by id among those at one distance
            let mut found = vec![];
            for (id, depth) in depths {
                let held = if crate::store::ceg::tables::rt(61) { readable(get::<Node>(store, spaces::GRAPH_NODES, &keyed.node(name, &id)))? } else { get::<Node>(store, spaces::GRAPH_NODES, &keyed.node(name, &id))? };
                if let Some(node) = held {
                    found.push((depth, id, node));
                }
            }
            found.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
            // SQLite's outer LIMIT, as it takes it: what is not a whole number of rows is no limit
            let most = (cfg.max_depth as i64).saturating_mul(cfg.per_level_limit as i64);
            if let Ok(most) = usize::try_from(most) {
                found.truncate(most);
            }
            let mut entries = vec![];
            for (depth, _, node) in found {
                entries.push(KhopEntry {
                    node: node.read()?,
                    depth,
                });
            }
            Ok(entries)
        })
        .await
    }

    async fn query_nodes(
        &self,
        filter: NodeFilter,
        cursor: Option<ListCursor>,
        limit: i64,
    ) -> Result<NodeListPage, Error> {
        let scope = filter
            .scope
            .ok_or_else(|| Error::InvalidArgument("NodeFilter.scope is required (AV-47)".into()))?;
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let matcher = Matcher::of(&filter)?;
        if let Some(cur) = &cursor {
            if cur.version != "v1" {
                return Err(Error::InvalidArgument(format!(
                    "ListCursor version {} unsupported (expected v1)",
                    cur.version
                )));
            }
        }
        let keyed = self.keyed().await?;
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let after_cursor = cursor
            .as_ref()
            .map(|c| (time_text(c.last_ts), c.last_id.clone()));
        let newest = [cursor.as_ref().map(|c| c.last_ts), filter.updated_before]
            .into_iter()
            .flatten()
            .map(|t| t.timestamp_micros())
            .min();
        let mut from = list_for(&keyed, scope, &filter);
        let list = from.clone();
        if let Some(at) = newest {
            from.extend_from_slice(&newest_first(at));
        }
        let oldest = filter.updated_after.map(|t| t.timestamp_micros());
        let wanted = Wanted::of(scope, &filter);
        let probe = Probe::of(&keyed, scope, &filter)?;
        let absence = self.absence();
        self.listing("graph query_nodes", move |store| {
            absence.may_lack("graph query_nodes");
            if let Some(e) = probe.run(store)?.filter(|_| !crate::store::ceg::tables::rt(56)) {
                return Err(e.into());
            }
            let mut items: Vec<GraphNode> = vec![];
            let mut failure: Option<Error> = None;
            each_group(store, &list, &from, &mut |keys| {
                let mut nodes = vec![];
                for k in keys {
                    nodes.extend(if crate::store::ceg::tables::rt(59) { readable(get::<Node>(store, spaces::GRAPH_NODES, &k))? } else { get::<Node>(store, spaces::GRAPH_NODES, &k)? });
                }
                // one moment: SQL breaks the tie by the id, the greater first
                nodes.sort_by(|a, b| if crate::store::ceg::tables::rt(58) { (&a.updated, &a.id).cmp(&(&b.updated, &b.id)) } else { (&b.updated, &b.id).cmp(&(&a.updated, &a.id)) });
                if let (Some(oldest), Some(first)) = (oldest, nodes.first()) {
                    if micros_of(&first.updated) < oldest {
                        return Ok(false);
                    }
                }
                for node in nodes {
                    if !wanted.fits(&node) {
                        continue;
                    }
                    if let Some((ts, id)) = &after_cursor {
                        if (node.updated.as_str(), node.id.as_str()) >= (ts.as_str(), id.as_str()) {
                            continue;
                        }
                    }
                    let taken = matcher.as_ref().map_or(Ok(true), |m| m.fits(&node));
                    match taken.and_then(|yes| if yes { node.read().map(Some) } else { Ok(None) }) {
                        Ok(Some(n)) => items.push(n),
                        Ok(None) => {}
                        Err(e) => {
                            failure = Some(e);
                            return Ok(false);
                        }
                    }
                    if items.len() == limit {
                        return Ok(false);
                    }
                }
                Ok(true)
            })?;
            if let Some(e) = failure {
                return Err(e.into());
            }
            let next_cursor = if items.len() == limit {
                items
                    .last()
                    .map(|last| ListCursor::from_trailing(last.updated_at, last.node_id.clone()))
            } else {
                None
            };
            Ok(NodeListPage { items, next_cursor })
        })
        .await
    }

    async fn count_nodes(&self, filter: NodeFilter) -> Result<u64, Error> {
        let scope = filter
            .scope
            .ok_or_else(|| Error::InvalidArgument("NodeFilter.scope is required (AV-47)".into()))?;
        let matcher = Matcher::of(&filter)?;
        let keyed = self.keyed().await?;
        let list = list_for(&keyed, scope, &filter);
        let (newest, oldest) = (
            filter.updated_before.map(|t| t.timestamp_micros()),
            filter.updated_after.map(|t| t.timestamp_micros()),
        );
        let mut from = list.clone();
        if let Some(at) = newest {
            from.extend_from_slice(&newest_first(at));
        }
        let wanted = Wanted::of(scope, &filter);
        // the list of a scope, or of a type, holds each node once, and nothing else is asked
        let all_of_the_list = matcher.is_none() && newest.is_none() && oldest.is_none();
        let probe = Probe::of(&keyed, scope, &filter)?;
        let absence = self.absence();
        self.listing("graph count_nodes", move |store| {
            absence.may_lack("graph count_nodes");
            if let Some(e) = probe.run(store)?.filter(|_| !crate::store::ceg::tables::rt(56)) {
                return Err(e.into());
            }
            if all_of_the_list {
                return Ok(count_places(store, &list)?);
            }
            let mut n = 0_u64;
            let mut failure: Option<Error> = None;
            each_group(store, &list, &from, &mut |keys| {
                let mut nodes = vec![];
                for k in keys {
                    nodes.extend(if crate::store::ceg::tables::rt(60) { readable(get::<Node>(store, spaces::GRAPH_NODES, &k))? } else { get::<Node>(store, spaces::GRAPH_NODES, &k)? });
                }
                if let (Some(oldest), Some(first)) = (oldest, nodes.first()) {
                    if micros_of(&first.updated) < oldest {
                        return Ok(false);
                    }
                }
                for node in nodes {
                    if !wanted.fits(&node) {
                        continue;
                    }
                    match matcher.as_ref().map_or(Ok(true), |m| m.fits(&node)) {
                        Ok(true) => n += 1,
                        Ok(false) => {}
                        Err(e) => {
                            failure = Some(e);
                            return Ok(false);
                        }
                    }
                }
                Ok(true)
            })?;
            match failure {
                Some(e) => Err(e.into()),
                None => Ok(n),
            }
        })
        .await
    }

    async fn count_edges(&self, scope: GraphScope) -> Result<u64, Error> {
        let _ = self.keyed().await?;
        let at = scope_byte(scope.as_sql_str()).unwrap_or_default();
        let absence = self.absence();
        self.listing("graph count_edges", move |store| {
            absence.may_lack("graph count_edges");
            Ok(count_places(store, &[EDGES_OF_SCOPE, at])?)
        })
        .await
    }

    async fn count_nodes_by_type(
        &self,
        scope: GraphScope,
    ) -> Result<std::collections::HashMap<String, u64>, Error> {
        let _ = self.keyed().await?;
        let prefix = vec![
            NODES_BY_TYPE,
            scope_byte(scope.as_sql_str()).unwrap_or_default(),
        ];
        let absence = self.absence();
        self.listing("graph count_nodes_by_type", move |store| {
            absence.may_lack("graph count_nodes_by_type");
            let mut counts = HashMap::new();
            let mut from = prefix.clone();
            loop {
                // the first place of a type, and then the place after all of that type
                let first = store.facts(spaces::GRAPH_LISTED, &from, 1)?;
                let Some(first) = first.into_iter().next().filter(|k| k.starts_with(&prefix))
                else {
                    return Ok(counts);
                };
                let block = first[..prefix.len() + 32].to_vec();
                // the type's name is in its nodes
                let mut kind = None;
                walk(store, &block, &block, &mut |place| {
                    let at = place.len().saturating_sub(32);
                    kind = get::<Node>(store, spaces::GRAPH_NODES, &place[at..])?.map(|n| n.kind);
                    Ok(kind.is_none())
                })?;
                let n = count_places(store, &block)?;
                if let Some(kind) = kind {
                    counts.insert(kind, n);
                }
                match after(&block) {
                    Some(next) => from = next,
                    None => return Ok(counts),
                }
            }
        })
        .await
    }
}

/// The smallest key that is after every key that begins with `prefix`, if there is one.
fn after(prefix: &[u8]) -> Option<Vec<u8>> {
    let mut next = prefix.to_vec();
    while let Some(last) = next.pop() {
        if last < u8::MAX {
            next.push(last + 1);
            return Some(next);
        }
    }
    None
}

/// What of a node is asked natively: its scope, its type, its time, each as SQLite's text compares.
struct Wanted {
    scope: &'static str,
    kind: Option<String>,
    after: Option<String>,
    before: Option<String>,
}

impl Wanted {
    fn of(scope: GraphScope, filter: &NodeFilter) -> Self {
        Self {
            scope: scope.as_sql_str(),
            kind: filter.node_type.clone(),
            after: filter.updated_after.map(time_text),
            before: filter.updated_before.map(time_text),
        }
    }

    fn fits(&self, node: &Node) -> bool {
        node.scope == self.scope
            && self.kind.as_ref().is_none_or(|k| *k == node.kind)
            && self.after.as_ref().is_none_or(|a| node.updated >= *a)
            && self.before.as_ref().is_none_or(|b| node.updated <= *b)
    }
}

/// SQLite asks the members of `attributes_contains` of every node of the scope and type before it looks at the time, so a path
/// that is bad is an error even where the time leaves nothing. One node tells: a path does not depend on the node.
struct Probe {
    list: Vec<u8>,
    matcher: Option<Matcher>,
}

impl Probe {
    fn of(keyed: &Keyed, scope: GraphScope, filter: &NodeFilter) -> Result<Self, Error> {
        let only = NodeFilter {
            scope: Some(scope),
            node_type: filter.node_type.clone(),
            attributes_contains: filter.attributes_contains.clone(),
            ..NodeFilter::default()
        };
        let matcher = if filter.attributes_contains.is_some() {
            Matcher::of(&only)?
        } else {
            None
        };
        Ok(Self {
            list: list_for(keyed, scope, &only),
            matcher,
        })
    }

    /// The error that SQLite would make, if any.
    fn run(&self, store: &CegStore) -> Kept<Option<Error>> {
        let Some(matcher) = &self.matcher else {
            return Ok(None);
        };
        let mut found = None;
        walk(store, &self.list, &self.list, &mut |place| {
            found = Some(place[place.len().saturating_sub(32)..].to_vec());
            Ok(false)
        })?;
        if let Some(key) = found {
            if let Some(node) = get::<Node>(store, spaces::GRAPH_NODES, &key)? {
                return Ok(matcher.fits(&node).err());
            }
        }
        Ok(None)
    }
}

/// A member name that is one label of SQLite's JSON path, so that the list of nodes that have it holds every node that can match.
fn is_plain_label(label: &str) -> bool {
    crate::store::ceg::tables::rt(57) || !label.is_empty()
        && label
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
}

/// The list to read: that of a member of the attributes that is asked for, else of the type, else of the scope.
fn list_for(keyed: &Keyed, scope: GraphScope, filter: &NodeFilter) -> Vec<u8> {
    let (name, at) = (
        scope.as_sql_str(),
        scope_byte(scope.as_sql_str()).unwrap_or_default(),
    );
    let by_attribute = match &filter.attribute_match {
        Some(m)
            if is_plain_label(&m.path)
                && (m.equals_any.as_ref().is_some_and(|v| !v.is_empty())
                    || m.array_contains_any.as_ref().is_some_and(|v| !v.is_empty())) =>
        {
            Some(m.path.clone())
        }
        _ => filter
            .attributes_contains
            .as_ref()
            .and_then(serde_json::Value::as_object)
            .and_then(|o| o.keys().find(|k| is_plain_label(k)).cloned()),
    };
    match (&filter.node_type, by_attribute) {
        (Some(kind), _) => key(&[&[NODES_BY_TYPE, at], &keyed.kind(name, kind)]),
        (None, Some(label)) => key(&[&[NODES_BY_LABEL, at], &keyed.label(name, &label)]),
        (None, None) => vec![NODES_BY_TIME, at],
    }
}

/// What SQLite's JSON functions say of a node: the filters of the attributes and the exclusion, asked of SQLite on one node at a
/// time. The text of the condition is the one that SQLite's own service builds.
struct Matcher {
    conn: Connection,
    sql: String,
    fixed: Vec<SqlValue>,
}

impl Matcher {
    /// None where the filter asks nothing of the kind. The same errors, in the same order, as SQLite's service.
    fn of(filter: &NodeFilter) -> Result<Option<Self>, Error> {
        // ?1, ?2 and ?3 are the node's attributes, type and id
        let mut params: Vec<SqlValue> = vec![];
        let mut parts: Vec<String> = vec![];
        let bind = |params: &mut Vec<SqlValue>, v: SqlValue| {
            params.push(v);
            params.len() + 3
        };
        if let Some(contains) = &filter.attributes_contains {
            let Some(obj) = contains.as_object() else {
                return Err(Error::InvalidArgument(
                    "attributes_contains must be a JSON object".into(),
                ));
            };
            for (k, v) in obj {
                let path = SqlValue::Text(format!("$.{k}"));
                if v.is_null() {
                    let n = bind(&mut params, path);
                    parts.push(format!("json_type(attributes, ?{n}) = 'null'"));
                    continue;
                }
                let text = serde_json::to_string(v)
                    .map_err(|e| Error::Internal(format!("attributes_contains serialize: {e}")))?;
                let (p, t) = (
                    bind(&mut params, path),
                    bind(&mut params, SqlValue::Text(text)),
                );
                parts.push(format!(
                    "json_extract(attributes, ?{p}) = json_extract(json(?{t}), '$')"
                ));
            }
        }
        if let Some(rule) = &filter.exclude {
            let t = bind(&mut params, SqlValue::Text(rule.node_type.clone()));
            let p = bind(&mut params, SqlValue::Text(rule.node_id_pattern.clone()));
            parts.push(format!("NOT (node_type = ?{t} AND node_id LIKE ?{p})"));
        }
        if let Some(am) = &filter.attribute_match {
            if am.path.is_empty() {
                return Err(Error::InvalidArgument(
                    "AttributeMatch.path must be non-empty".into(),
                ));
            }
            if !am
                .path
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                return Err(Error::InvalidArgument(format!(
                    "AttributeMatch.path must be alphanumeric/underscore (got {:?})",
                    am.path
                )));
            }
            let json_path = format!("$.{}", am.path);
            let mut arms: Vec<String> = vec![];
            let values = |params: &mut Vec<SqlValue>, v: &[String]| {
                v.iter()
                    .map(|v| format!("?{}", bind(params, SqlValue::Text(v.clone()))))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            if let Some(v) = am.equals_any.as_deref().filter(|v| !v.is_empty()) {
                let list = values(&mut params, v);
                arms.push(format!(
                    "json_extract(attributes, '{json_path}') IN ({list})"
                ));
            }
            if let Some(v) = am.array_contains_any.as_deref().filter(|v| !v.is_empty()) {
                let list = values(&mut params, v);
                arms.push(format!(
                    "(json_type(attributes, '{json_path}') = 'array' \
                      AND EXISTS (SELECT 1 FROM json_each(json_extract(attributes, '{json_path}')) \
                                  WHERE value IN ({list})))"
                ));
            }
            match arms.len() {
                0 => {}
                1 => parts.push(arms.remove(0)),
                _ => parts.push(format!("({})", arms.join(" OR "))),
            }
        }
        if parts.is_empty() {
            return Ok(None);
        }
        let conn = Connection::open_in_memory()
            .map_err(|e| Error::Backend(format!("the filter of the attributes: {e}")))?;
        let sql = format!("SELECT 1 FROM n WHERE {}", parts.join(" AND "));
        // a table and a WHERE, as the service has them: in a result column SQLite runs the whole of an AND
        conn.execute(
            "CREATE TABLE n (attributes TEXT, node_type TEXT, node_id TEXT)",
            [],
        )
        .map_err(|e| map_sqlite_error(e, "query_nodes prepare"))?;
        Ok(Some(Self {
            conn,
            sql,
            fixed: params,
        }))
    }

    fn fits(&self, node: &Node) -> Result<bool, Error> {
        self.conn
            .execute("DELETE FROM n", [])
            .map_err(|e| map_sqlite_error(e, "query_nodes query"))?;
        self.conn
            .execute(
                "INSERT INTO n VALUES (?1, ?2, ?3)",
                rusqlite::params![node.attributes, node.kind, node.id],
            )
            .map_err(|e| map_sqlite_error(e, "query_nodes query"))?;
        let mut params = vec![SqlValue::Null, SqlValue::Null, SqlValue::Null];
        params.extend(self.fixed.iter().cloned());
        let mut stmt = self
            .conn
            .prepare_cached(&self.sql)
            .map_err(|e| map_sqlite_error(e, "query_nodes prepare"))?;
        let said = stmt
            .query_row(params_from_iter(params.iter()), |row| row.get::<_, i64>(0))
            .optional()
            .map_err(|e| map_sqlite_error(e, "query_nodes query"))?;
        Ok(said.is_some())
    }
}

/// The attributes with the member `_deleted` true, as SQLite's `json_set` makes them.
fn marked_deleted(attributes: &str) -> Result<String, Error> {
    let conn = Connection::open_in_memory()
        .map_err(|e| Error::Backend(format!("soft delete_node: {e}")))?;
    let said: Option<String> = conn
        .query_row(
            "SELECT json_set(?1, '$._deleted', json('true'))",
            [attributes],
            |row| row.get(0),
        )
        .map_err(|e| map_sqlite_error(e, "soft delete_node"))?;
    said.ok_or_else(|| {
        Error::Conflict(
            "soft delete_node: NOT NULL constraint failed: cirisgraph_nodes.attributes".into(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::NodeExcludeRule;
    use serde_json::json;

    fn node(id: &str, kind: &str, attributes: serde_json::Value, at: i64) -> GraphNode {
        let time = DateTime::UNIX_EPOCH + chrono::Duration::microseconds(at);
        GraphNode {
            node_id: id.into(),
            scope: GraphScope::Local,
            node_type: kind.into(),
            attributes,
            version: 1,
            updated_by: "test".into(),
            updated_at: time,
            created_at: time,
            signature: None,
            signing_key_id: None,
            signature_verified: false,
        }
    }

    async fn ask(store: &CegBackend, filters: &[NodeFilter]) -> Vec<String> {
        let mut said = vec![];
        for f in filters {
            let page = store.query_nodes(f.clone(), None, 100).await.unwrap();
            said.push(serde_json::to_string(&page).unwrap());
            said.push(store.count_nodes(f.clone()).await.unwrap().to_string());
        }
        said.push(
            store
                .count_edges(GraphScope::Local)
                .await
                .unwrap()
                .to_string(),
        );
        let mut types: Vec<_> = store
            .count_nodes_by_type(GraphScope::Local)
            .await
            .unwrap()
            .into_iter()
            .collect();
        types.sort();
        said.push(format!("{types:?}"));
        said
    }

    /// Where no list is left (a store of before), the first call makes them from the facts, and the answers are the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_lists_are_made_from_the_facts() {
        let store = CegBackend::open_in_memory().await.unwrap();
        for i in 0..30 {
            let kind = ["user", "agent", "channel"][i % 3];
            let attributes = json!({"created_by": format!("u{}", i % 4), "n": i});
            let n = node(&format!("n{i}"), kind, attributes, i as i64 / 3);
            store.upsert_node(n, 0, false).await.unwrap();
        }
        for i in 0..6 {
            let e = GraphEdge {
                edge_id: format!("e{i}"),
                source_node_id: format!("n{i}"),
                target_node_id: format!("n{}", i + 1),
                scope: GraphScope::Local,
                relationship: "R".into(),
                weight: None,
                attributes: json!({}),
                created_at: DateTime::UNIX_EPOCH,
            };
            store.upsert_edge(e, false).await.unwrap();
        }
        let filters = [
            NodeFilter {
                scope: Some(GraphScope::Local),
                ..NodeFilter::default()
            },
            NodeFilter {
                scope: Some(GraphScope::Local),
                node_type: Some("agent".into()),
                ..NodeFilter::default()
            },
            NodeFilter {
                scope: Some(GraphScope::Local),
                attributes_contains: Some(json!({"created_by": "u1"})),
                exclude: Some(NodeExcludeRule {
                    node_type: "user".into(),
                    node_id_pattern: "n1%".into(),
                }),
                ..NodeFilter::default()
            },
        ];
        let before = ask(&store, &filters).await;
        assert_eq!(before[1], "30");
        let lost = store
            .store::<_, Error, _>("a test", |s| {
                let all = under(s, spaces::GRAPH_LISTED, &[])?;
                let mut batch = Batch::default();
                for place in &all {
                    batch.delete(spaces::GRAPH_LISTED, place.clone());
                }
                batch.write(s)?;
                Ok(all.len())
            })
            .await
            .unwrap();
        // 30 nodes in three kinds of list and one more for each attribute, and 6 edges, and the note
        assert_eq!(lost, 30 * 2 + 30 * 2 + 6 + 1);
        assert_eq!(ask(&store, &filters).await, before);
        let again = store
            .store::<_, Error, _>("a test", |s| Ok(under(s, spaces::GRAPH_LISTED, &[])?.len()))
            .await
            .unwrap();
        assert_eq!(again, lost);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_oldest_go_first_with_their_edges() {
        let store = CegBackend::open_in_memory().await.unwrap();
        for (id, kind, at) in [
            ("a", "user", 1),
            ("b", "user", 2),
            ("c", "user", 2),
            ("d", "user", 5),
            ("e", "agent", 1),
        ] {
            store
                .upsert_node(node(id, kind, json!({}), at), 0, false)
                .await
                .unwrap();
        }
        for (id, from, to) in [
            ("ab", "a", "b"),
            ("bc", "b", "c"),
            ("cd", "c", "d"),
            ("ae", "a", "e"),
        ] {
            let e = GraphEdge {
                edge_id: id.into(),
                source_node_id: from.into(),
                target_node_id: to.into(),
                scope: GraphScope::Local,
                relationship: "R".into(),
                weight: None,
                attributes: json!({}),
                created_at: DateTime::UNIX_EPOCH,
            };
            store.upsert_edge(e, false).await.unwrap();
        }
        let before = DateTime::UNIX_EPOCH + chrono::Duration::microseconds(5);
        let bad = store
            .delete_nodes_before(GraphScope::Local, "user", before, -1)
            .await;
        assert!(matches!(bad, Err(Error::InvalidArgument(_))));
        // none is asked for, none goes
        let none = store.delete_nodes_before(GraphScope::Local, "user", before, 0);
        assert_eq!(none.await.unwrap(), 0);
        // two of the three that are older: the oldest, then the lower id
        assert_eq!(
            store
                .delete_nodes_before(GraphScope::Local, "user", before, 2)
                .await
                .unwrap(),
            2
        );
        assert!(store
            .get_node("a", GraphScope::Local)
            .await
            .unwrap()
            .is_none());
        assert!(store
            .get_node("b", GraphScope::Local)
            .await
            .unwrap()
            .is_none());
        assert!(store
            .get_node("c", GraphScope::Local)
            .await
            .unwrap()
            .is_some());
        assert_eq!(store.count_edges(GraphScope::Local).await.unwrap(), 1);
        assert_eq!(
            store
                .delete_nodes_before(GraphScope::Local, "user", before, 9)
                .await
                .unwrap(),
            1
        );
        // the one at the time itself, the other type and the other scope stay
        assert_eq!(
            store
                .delete_nodes_before(GraphScope::Local, "user", before, 9)
                .await
                .unwrap(),
            0
        );
        assert!(store
            .get_node("d", GraphScope::Local)
            .await
            .unwrap()
            .is_some());
        assert!(store
            .get_node("e", GraphScope::Local)
            .await
            .unwrap()
            .is_some());
        assert_eq!(store.count_edges(GraphScope::Local).await.unwrap(), 0);
    }

    async fn damage_node(store: &CegBackend, id: &str) {
        let keyed = store.keyed().await.unwrap();
        let at = keyed.node("LOCAL", id);
        let done = store.statements::<_, Error, _>("a test", move |s| {
            let _alone = s.lock();
            let mut batch = Batch::default();
            batch.put(spaces::GRAPH_NODES, at.to_vec(), b"no record".to_vec());
            batch.write(s.store)?;
            Ok(())
        });
        done.await.unwrap();
    }

    async fn places_of_node(store: &CegBackend, id: &str) -> usize {
        let at = store.keyed().await.unwrap().node("LOCAL", id);
        let counted = store.store::<_, Error, _>("a test", move |s| {
            let all = under(s, spaces::GRAPH_LISTED, &[])?;
            Ok(all
                .iter()
                .filter(|p| p.len() > at.len() && p.ends_with(&at))
                .count())
        });
        counted.await.unwrap()
    }

    /// A node that cannot be read is written over as if it were not there, and deleted, and none of its old places is left.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_node_that_cannot_be_read_can_be_written_over_and_deleted() {
        let store = CegBackend::open_in_memory().await.unwrap();
        let attributes = json!({"created_by": "u1"});
        store
            .upsert_node(node("a", "user", attributes.clone(), 5), 0, false)
            .await
            .unwrap();
        store
            .upsert_node(node("b", "user", attributes, 6), 0, false)
            .await
            .unwrap();
        let before = places_of_node(&store, "a").await;
        assert!(before >= 3);
        damage_node(&store, "a").await;
        let all = NodeFilter {
            scope: Some(GraphScope::Local),
            ..NodeFilter::default()
        };
        // a read that would pass it over could let something through
        assert!(store.query_nodes(all.clone(), None, 10).await.is_err());
        assert!(store
            .count_nodes(NodeFilter {
                node_type: Some("user".into()),
                ..all.clone()
            })
            .await
            .is_ok());
        assert!(store.get_node("a", GraphScope::Local).await.is_err());
        // written over: another type, another time
        store
            .upsert_node(node("a", "agent", json!({}), 9), 3, false)
            .await
            .unwrap();
        assert_eq!(
            store
                .get_node("a", GraphScope::Local)
                .await
                .unwrap()
                .unwrap()
                .version,
            1
        );
        let user = NodeFilter {
            node_type: Some("user".into()),
            ..all.clone()
        };
        assert_eq!(
            store.query_nodes(user, None, 10).await.unwrap().items.len(),
            1
        );
        let agent = NodeFilter {
            node_type: Some("agent".into()),
            ..all.clone()
        };
        assert_eq!(
            store
                .query_nodes(agent, None, 10)
                .await
                .unwrap()
                .items
                .len(),
            1
        );
        assert_eq!(
            store
                .query_nodes(all.clone(), None, 10)
                .await
                .unwrap()
                .items
                .len(),
            2
        );
        assert_eq!(places_of_node(&store, "a").await, 2);
        // deleted while it cannot be read
        damage_node(&store, "a").await;
        assert!(store
            .delete_node("a", GraphScope::Local, true)
            .await
            .unwrap());
        assert_eq!(places_of_node(&store, "a").await, 0);
        assert_eq!(
            store.query_nodes(all, None, 10).await.unwrap().items.len(),
            1
        );
    }

    /// A reader asks for all the nodes again and again while a writer moves them in the list: it has each once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_list_of_nodes_beside_a_writer_is_whole() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let store = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
        for i in 0..300 {
            let n = node(&format!("n{i}"), "user", json!({}), i);
            store.upsert_node(n, 0, false).await.unwrap();
        }
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let writer = tokio::spawn({
            let (store, stop) = (store.clone(), stop.clone());
            async move {
                let mut n = 0_i64;
                while !stop.load(SeqCst) {
                    let id = format!("n{}", n % 300);
                    let version = store
                        .get_node(&id, GraphScope::Local)
                        .await
                        .unwrap()
                        .unwrap()
                        .version;
                    let moved = node(&id, "user", json!({}), 1_000 + n);
                    store.upsert_node(moved, version, false).await.unwrap();
                    n += 1;
                }
                n
            }
        });
        let all = NodeFilter {
            scope: Some(GraphScope::Local),
            ..NodeFilter::default()
        };
        for _ in 0..150 {
            let page = store.query_nodes(all.clone(), None, 10_000).await.unwrap();
            let mut ids: Vec<_> = page.items.iter().map(|n| n.node_id.clone()).collect();
            ids.sort();
            ids.dedup();
            assert_eq!((page.items.len(), ids.len()), (300, 300));
        }
        stop.store(true, SeqCst);
        assert!(writer.await.unwrap() > 20, "nobody wrote beside the list");
    }

    /// Writers change the type of the same nodes at once: each node stands in the list of one type.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn writers_that_meet_leave_each_node_in_one_list() {
        let store = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
        let mut tasks = vec![];
        for who in 0..6 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                for i in 0..120 {
                    let kind = format!("kind-{who}");
                    // whatever is held is the version to expect, as far as this writer sees it
                    let held = store
                        .get_node(&format!("n{i}"), GraphScope::Local)
                        .await
                        .unwrap();
                    let expected = held.map_or(0, |h| h.version);
                    let n = node(&format!("n{i}"), &kind, json!({}), who);
                    let _ = store.upsert_node(n, expected, false).await;
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let counts = store.count_nodes_by_type(GraphScope::Local).await.unwrap();
        assert_eq!(counts.values().sum::<u64>(), 120);
        let all = NodeFilter {
            scope: Some(GraphScope::Local),
            ..NodeFilter::default()
        };
        assert_eq!(store.count_nodes(all).await.unwrap(), 120);
    }

    /// An edge that cannot be read is the error of a read by which somebody may be let through, and a hard delete works on it.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_edge_that_cannot_be_read_is_an_error() {
        let store = CegBackend::open_in_memory().await.unwrap();
        for id in ["a", "b", "c"] {
            store
                .upsert_node(node(id, "user", json!({}), 1), 0, false)
                .await
                .unwrap();
        }
        for (id, from, to) in [("e1", "a", "b"), ("e2", "a", "c")] {
            let e = GraphEdge {
                edge_id: id.into(),
                source_node_id: from.into(),
                target_node_id: to.into(),
                scope: GraphScope::Local,
                relationship: "R".into(),
                weight: None,
                attributes: json!({}),
                created_at: DateTime::UNIX_EPOCH,
            };
            store.upsert_edge(e, false).await.unwrap();
        }
        let at = store.keyed().await.unwrap().edge("e1");
        let done = store.statements::<_, Error, _>("a test", move |s| {
            let _alone = s.lock();
            let mut batch = Batch::default();
            batch.put(spaces::GRAPH_EDGES, at.to_vec(), b"no record".to_vec());
            batch.write(s.store)?;
            Ok(())
        });
        done.await.unwrap();
        let of_a = store.get_edges_for_node("a", GraphScope::Local, EdgeDirection::Both, None);
        assert!(of_a.await.is_err());
        let cfg = TraversalConfig {
            max_depth: 2,
            edge_relationships: vec!["R".into()],
            direction: EdgeDirection::Both,
            per_level_limit: 10,
        };
        assert!(store
            .traverse_k_hop("a", GraphScope::Local, cfg)
            .await
            .is_err());
        assert!(store
            .delete_node("a", GraphScope::Local, true)
            .await
            .unwrap());
        assert_eq!(store.count_edges(GraphScope::Local).await.unwrap(), 0);
    }

    /// While somebody holds the writers' lock, a write waits for it. The lock is held for a moment by another call.
    async fn waits_for_the_lock<F>(
        b: &std::sync::Arc<CegBackend>,
        name: &'static str,
        bad: &mut Vec<&'static str>,
        call: F,
    ) where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let (held, is_held) = tokio::sync::oneshot::channel();
        let holder = b.clone();
        let hold = tokio::spawn(async move {
            let done = holder.statements::<_, Error, _>("a test", move |s| {
                let _alone = s.lock();
                held.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(600));
                Ok(())
            });
            done.await.unwrap();
        });
        is_held.await.unwrap();
        let mut call = tokio::spawn(call);
        let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut call).await;
        if early.is_ok() {
            bad.push(name);
        } else {
            call.await.unwrap();
        }
        hold.await.unwrap();
    }

    /// Each write of the service is under the lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_write_waits_for_the_lock() {
        let mut bad = vec![];
        let b = std::sync::Arc::new(CegBackend::open_in_memory().await.unwrap());
        b.upsert_node(node("a", "user", json!({}), 1), 0, false)
            .await
            .unwrap();
        b.upsert_node(node("b", "user", json!({}), 1), 0, false)
            .await
            .unwrap();
        let edge = |id: &str| GraphEdge {
            edge_id: id.into(),
            source_node_id: "a".into(),
            target_node_id: "b".into(),
            scope: GraphScope::Local,
            relationship: "R".into(),
            weight: None,
            attributes: json!({}),
            created_at: DateTime::UNIX_EPOCH,
        };
        let c = b.clone();
        waits_for_the_lock(&b, "upsert_node", &mut bad, async move {
            c.upsert_node(node("a", "user", json!({}), 2), 1, false)
                .await
                .unwrap();
        })
        .await;
        let (c, e) = (b.clone(), edge("e1"));
        waits_for_the_lock(&b, "upsert_edge", &mut bad, async move {
            c.upsert_edge(e, false).await.unwrap();
        })
        .await;
        let c = b.clone();
        waits_for_the_lock(&b, "delete_node (marked)", &mut bad, async move {
            c.delete_node("a", GraphScope::Local, false).await.unwrap();
        })
        .await;
        let c = b.clone();
        let later = DateTime::UNIX_EPOCH + chrono::Duration::microseconds(50);
        waits_for_the_lock(&b, "delete_nodes_before", &mut bad, async move {
            c.delete_nodes_before(GraphScope::Local, "user", later, 1)
                .await
                .unwrap();
        })
        .await;
        let c = b.clone();
        waits_for_the_lock(&b, "delete_node", &mut bad, async move {
            c.delete_node("b", GraphScope::Local, true).await.unwrap();
        })
        .await;
        assert!(
            bad.is_empty(),
            "these writes did not wait for the lock: {bad:?}"
        );
    }
}
