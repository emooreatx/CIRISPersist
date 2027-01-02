//! The fact the Kernel asks of a key in a public room (`CutSpec::joiner_nodes`; CC 4.4.3.6): the
//! nodes that the key has an occurrence on, and of each whether a live owner binding of it is at
//! federation scope. What counts from it the Kernel says; a room that is not public never asks.

use super::{fam, keys_of_row, text_member, AskError, P_OCCURRENCE, P_OWNERSHIP, P_ROSTER};
use crate::ask::rows::{self, Loaded};
use crate::federation::FederationDirectory;
use crate::present::audience::{self, AudCtx};
use crate::present::k5::audience::{Joins, PersonsOf, Placed};
use crate::present::k5::layers::Concluded;
use crate::present::k5::public_rooms::JoinerNode;
use crate::present::k5::seat::{self, SeatLaw};
use crate::present::row::is_owner_binding;
use crate::present::seat::PersistCut;
use crate::present::{Id, Key, PRow};
use ciris_verify_core::namespace_match::family_id;
use std::collections::{BTreeMap, BTreeSet};

/// Each key's nodes, as [`PersistCut::joiners`] gives them to the Kernel.
pub(crate) type Joiners = BTreeMap<Key, Vec<JoinerNode>>;

/// Whether `row` is the record of a room that says it is public.
pub(super) fn is_a_public_rooms_record(row: &PRow) -> bool {
    fam(row, P_ROSTER) && text_member(row, "cohort_subkind").as_deref() == Some("public")
}

/// The nodes of each key that the rows of `c` tell of: empty where no room among them is public.
///
/// A key is on a node where it is the node's own key, and where an occurrence row in force joins
/// the two, whichever of them it names as the identity. No row says it in other words.
pub(super) fn joiners(c: &Concluded<'_, PRow>, law: &SeatLaw, spec: &PersistCut<'_>) -> Joiners {
    let mut out = Joiners::new();
    let held = || c.cs().iter().map(|&i| c.g.row(i));
    if !held().any(is_a_public_rooms_record) {
        return out;
    }
    let bound: BTreeSet<&Key> = held()
        .filter(|r| is_owner_binding(&r.row_type, &r.family))
        .map(|r| &r.sub)
        .collect();
    for node in bound {
        let Some((_, rows)) = seat::live_binding(c, law, spec, node) else {
            continue;
        };
        let facts: Vec<JoinerNode> = rows
            .iter()
            .filter_map(|id| c.g.idx(id))
            .map(|i| c.g.row(i))
            .map(|r| JoinerNode {
                live: true,
                owner_binding: is_owner_binding(&r.row_type, &r.family),
                placed: placed(r),
            })
            .collect();
        out.insert(node.clone(), facts);
    }
    if out.is_empty() {
        return out;
    }
    let mut on: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    for r in held().filter(|r| fam(r, P_OCCURRENCE)) {
        let named = |m: &str| text_member(r, m);
        let (Some(identity), Some(device)) = (named("identity_key_id"), named("occurrence_key_id"))
        else {
            continue;
        };
        if !seat::person_keys(c, law, spec, &identity).contains(&device) {
            continue;
        }
        for (key, node) in [(&identity, &device), (&device, &identity)] {
            if key != node && out.contains_key(node) {
                on.entry(key.clone()).or_default().insert(node.clone());
            }
        }
    }
    let of_nodes = out.clone();
    for (key, nodes) in on {
        let more = nodes.iter().filter_map(|n| of_nodes.get(n)).flatten();
        out.entry(key).or_default().extend(more.copied());
    }
    out
}

/// Where the Kernel places the owner binding `row`. A binding is placed by its own scope, so no
/// roster and no person is given; one that cannot be placed without them is placed nowhere.
fn placed(row: &PRow) -> Option<crate::present::k5::audience::Placement> {
    let mut row = row.clone();
    let ctx = AudCtx {
        room_of_group: &|_| None,
        placed_scope: None,
        concluded: true,
        evidence: None,
        stream: None,
    };
    audience::derive(&mut row, &ctx).ok()?;
    let persons = PersonsOf {
        voice: &|_: &Key| None,
        keys: &|_: &Key| BTreeSet::new(),
    };
    let joins: Joins<'_, Id, Key> = Joins {
        history: &|_| None,
        at_head: &|_, _| Ok(BTreeSet::new()),
    };
    match audience::place_row(&row, &|_: &Id| BTreeSet::new(), &persons, &joins) {
        Placed::Placed(at, _) => Some(at),
        _ => None,
    }
}

/// The owner bindings about `keys` and about the keys their occurrences (rows of `held`) join them
/// to, and the key rows of whoever those bindings name.
pub(super) async fn bindings<D>(
    dir: &D,
    keys: &[Key],
    held: &BTreeSet<Id>,
) -> Result<BTreeSet<Id>, AskError>
where
    D: FederationDirectory + ?Sized,
{
    let mut nodes: BTreeSet<Key> = keys.iter().cloned().collect();
    let occurrence = family_id(P_OCCURRENCE);
    for id in held {
        if let Loaded::Row(r) = rows::load_row(dir, id).await? {
            if r.family == occurrence {
                nodes.extend(text_member(&r, "identity_key_id"));
                nodes.extend(text_member(&r, "occurrence_key_id"));
            }
        }
    }
    let family = family_id(P_OWNERSHIP);
    let (mut out, mut owners) = (BTreeSet::new(), BTreeSet::new());
    for node in &nodes {
        for id in rows::rows_about_in_family(dir, &family, node).await? {
            if let Loaded::Row(r) = rows::load_row(dir, &id).await? {
                keys_of_row(&r, &mut owners);
                out.insert(id);
            }
        }
    }
    let owners: Vec<Key> = owners.into_iter().collect();
    if !owners.is_empty() {
        out.extend(rows::key_lane(dir, &owners).await?);
    }
    Ok(out)
}
