//! Deputies (CC 4.5.4, CC 4.5.5). A duty holder gives somebody an edge that names the holder's own
//! seat, and an act that names the edge counts under that seat. Two facts that the Kernel asks for:
//!
//! - an act that an agent's key signs as a deputy concludes only where its owner's trace consent
//!   covers it (`CutSpec::deputy_consent`);
//! - in a public room a deputy's act counts only from a key on a node whose owner binding is live
//!   at federation scope (`CutSpec::joiner_nodes`; CC 4.4.3.6).
//!
//! Every row goes through the statement door. No producer makes an edge, an act under one, or a
//! public room's record: each is drafted from a producer's draft. Postgres runs on a database of
//! its own when `CIRIS_PERSIST_TEST_PG_URL` is set.

#![cfg(feature = "sqlite")]

#[cfg(feature = "postgres")]
#[path = "common/fresh_pg.rs"]
mod fresh_pg;

#[path = "common/seat_device.rs"]
mod seat_device;

use ciris_crypto::composite::CompositePublicKey;
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::moderation::{
    act_standing, content_class_flag, content_class_flags, lone_act_in_force, quarantine_withhold,
    Flag, RoomAct,
};
use ciris_persist::ask::produce::{
    community_trust_grant, content_row, found_room, further_voice, owner_binding, BindingScope,
    ClaimScope, ConsentStatement, ContentFacts, Founder, Founding, GroupKind, Pen, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, GroupId32};
use ciris_persist::federation::edition2::emit::{
    draft_row, key_record_draft, sorted_map, Draft, DELEGATES_TO_FAMILY,
};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::signer_identity;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::row_ref;
use ciris_verify_core::namespace_match::family_id;
use ed25519_dalek::SigningKey;
use std::sync::Arc;

struct Person {
    engine: Engine,
    pen: Pen,
    key: CompositePublicKey,
    record: Vec<u8>,
}

fn fresh() -> [u8; 32] {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b
}

async fn person(dsn: &str, ty: &str) -> Person {
    let seed: [u8; 32] = fresh();
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&seed, "deputies").unwrap();
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&seed),
        format!("deputies-{}", hex::encode(&seed[..4])),
        Some(Arc::new(mldsa)),
        Some("deputies".into()),
    ));
    let engine = Engine::with_signer_pre_genesis(signer.clone(), dsn)
        .await
        .expect("engine");
    let (kid, iss) = signer_identity(&signer).await.expect("identity");
    let key = ciris_persist::federation::edition2::produce::composite_public_key(&signer)
        .await
        .expect("key");
    let rec: Draft = key_record_draft(&key, &[ty], 0, None, None).expect("record draft");
    let record = engine.sign_draft(&rec).await.expect("sign record");
    Person {
        engine,
        pen: Pen { kid, iss },
        key,
        record,
    }
}

async fn sign(p: &Person, d: &Draft) -> Vec<u8> {
    p.engine.sign_draft(d).await.expect("sign")
}

async fn put(e: &Engine, st: &[u8]) -> RowId {
    e.put_edition2_statement(st, None).await.expect("kept");
    RowId::of_statement(st).expect("row id")
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// `d` with its payload members edited, under the same header.
fn edited(
    pen: &Pen,
    d: &Draft,
    sub: &str,
    family: &str,
    edit: impl FnOnce(&mut Vec<(Value, Value)>),
) -> Draft {
    let Value::Map(mut m) = cde::decode(&d.payload).expect("payload") else {
        panic!("a payload is a map");
    };
    edit(&mut m);
    let family = family_id(family);
    draft_row(&pen.kid, &pen.iss, sub, "scores", &family, &sorted_map(m)).expect("draft")
}

/// `refs.also` of a row that names `under` as its edge and cites `cites`.
fn under_and_cites(m: &mut [(Value, Value)], under: &RowId, cites: &[RowId]) {
    let refs = m.iter_mut().find(|(k, _)| k.as_text() == Some("refs"));
    let Some((_, Value::Map(refs))) = refs else {
        panic!("the act names its head");
    };
    let at = refs.iter().position(|(k, _)| k.as_text() == Some("also"));
    let mut also = match at.map(|i| refs.remove(i).1) {
        Some(Value::Map(also)) => also,
        _ => Vec::new(),
    };
    let mut cited: Vec<Value> = cites.iter().map(|c| row_ref(&c.0)).collect();
    let had = also.iter().position(|(k, _)| k.as_text() == Some("cites"));
    if let Some(Value::Array(had)) = had.map(|i| also.remove(i).1) {
        cited.extend(had);
    }
    cited.sort_by_key(cde::encode);
    cited.dedup();
    also.push((t("under"), Value::Array(vec![row_ref(&under.0)])));
    if !cited.is_empty() {
        also.push((t("cites"), Value::Array(cited)));
    }
    refs.push((t("also"), sorted_map(also)));
    let sorted = sorted_map(std::mem::take(refs));
    let Value::Map(sorted) = sorted else {
        panic!("refs are a map");
    };
    *refs = sorted;
}

/// What a world is made with.
#[derive(Clone, Copy, Debug)]
struct Made {
    /// The deputy is an agent, else a person.
    agent: bool,
    /// The agent's owner gives a trace consent that names it, and the act cites it.
    consent: bool,
    /// The room's first record says that it is public.
    public: bool,
    /// An agent: the owner binding of its key is at federation scope, else at the owner's own. A
    /// person: they have a node on their list, whose binding is at federation scope.
    announced: bool,
}

/// A room of `m`, `b` and `c`, `m` alone holding `moderate` and `slash`; a deputy `d` with edges of
/// `m`'s for both, which has accepted them.
struct World {
    m: Person,
    b: Person,
    c: Person,
    d: Person,
    group: String,
    gid: GroupId32,
    head: RowId,
    /// The edges, for `slash` and for `moderate`.
    edges: [RowId; 2],
    /// What the deputy's acts cite: its record, its binding, the consent.
    cites: Vec<RowId>,
}

async fn binding(e: &Engine, o: &Person, of: &Person, at: &BindingScope<'_>) -> RowId {
    let scopes = ["infra:serve".to_owned()];
    let d = owner_binding(&o.pen, &of.pen.iss, &scopes, at, 500).expect("binding");
    let by_owner = sign(o, &d).await;
    let id = put(e, &by_owner).await;
    let voice = sign(of, &further_voice(&by_owner, &of.pen).expect("voice")).await;
    put(e, &voice).await;
    id
}

/// `m`'s edge to `d` for `duty`, under `m`'s seat from the founding.
fn edge(m: &Person, d: &Person, group: &str, head: &RowId, duty: &str) -> Draft {
    let also = sorted_map(vec![(t("under"), Value::Array(vec![row_ref(&head.0)]))]);
    let refs = sorted_map(vec![(t("head"), row_ref(&head.0)), (t("also"), also)]);
    let payload = sorted_map(vec![
        (t("dimension"), t("self:delegates_to:v1")),
        (t("asserted_at"), Value::Uint(2_000)),
        (t("author"), t(&m.pen.iss)),
        (t("scope"), Value::Array(vec![t(duty)])),
        (t("cohort_scope"), t("community")),
        (t("community_id"), t(group)),
        (t("refs"), refs),
    ]);
    draft_row(
        &m.pen.kid,
        &m.pen.iss,
        &d.pen.iss,
        "delegates_to",
        DELEGATES_TO_FAMILY,
        &payload,
    )
    .expect("edge")
}

async fn world(dsn: &str, made: Made) -> World {
    let (m, b, c) = (
        person(dsn, "user").await,
        person(dsn, "user").await,
        person(dsn, "user").await,
    );
    let d = person(dsn, if made.agent { "agent" } else { "user" }).await;
    let e = &m.engine;
    for p in [&m, &b, &c, &d] {
        put(e, &p.record).await;
    }
    let founders: Vec<Founder> = [&m, &b, &c]
        .iter()
        .map(|p| Founder {
            key: p.pen.iss.clone(),
            role: None,
        })
        .collect();
    let holder = [m.pen.iss.as_str()];
    let duties: [(&str, &[&str]); 2] = [("moderate", &holder), ("slash", &holder)];
    let founded = found_room(
        &m.pen,
        &Founding {
            kind: GroupKind::Community,
            name: "with a deputy",
            founders: &founders,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 1000,
            nonce: &fresh(),
            membership: None,
            cites: &[],
            voice: None,
        },
    )
    .expect("found");
    let record = if made.public {
        let public = |r: &mut Vec<(Value, Value)>| r.push((t("cohort_subkind"), t("public")));
        edited(
            &m.pen,
            &founded.draft,
            &founded.group,
            "group:roster",
            public,
        )
    } else {
        founded.draft
    };
    let first = sign(&m, &record).await;
    let head = put(e, &first).await;
    for p in [&b, &c] {
        let v = sign(p, &further_voice(&first, &p.pen).unwrap()).await;
        put(e, &v).await;
    }
    let mut edges = Vec::new();
    for duty in ["slash", "moderate"] {
        let st = sign(&m, &edge(&m, &d, &founded.group, &head, duty)).await;
        edges.push(put(e, &st).await);
        let accepted = sign(&d, &further_voice(&st, &d.pen).unwrap()).await;
        put(e, &accepted).await;
    }
    let mut cites = vec![RowId::of_statement(&d.record).unwrap()];
    if made.agent {
        let (o, n) = (person(dsn, "user").await, person(dsn, "node").await);
        put(e, &o.record).await;
        put(e, &n.record).await;
        let of_the_node = binding(e, &o, &n, &BindingScope::Federation).await;
        let at = match made.announced {
            true => BindingScope::Federation,
            false => BindingScope::SelfScope,
        };
        cites.push(binding(e, &o, &d, &at).await);
        if made.consent {
            let grant = community_trust_grant(
                &n.pen,
                &ConsentStatement {
                    dimension: "consent:community_trust:v1",
                    subject: &n.pen.iss,
                    consent_scope: None,
                    for_key: None,
                    body: None,
                    scope: ClaimScope::Federation,
                    valid_until_ms: None,
                    replaces: None,
                    head: None,
                    voice: None,
                    prev: None,
                    cites: &[of_the_node.0],
                    asserted_at_ms: 1_500,
                },
                &o.pen.iss,
                Some(&d.pen.iss),
            )
            .expect("grant");
            cites.push(put(e, &sign(&n, &grant).await).await);
        }
    }
    if made.announced && !made.agent {
        let n = person(dsn, "node").await;
        let (d_e, n_e) = (&d.engine, &n.engine);
        let (_, added) =
            seat_device::seat(e, d_e, &d.pen, &d.record, n_e, &n.pen, &n.key, 500).await;
        cites.push(added);
        cites.push(binding(e, &d, &n, &BindingScope::Federation).await);
    }
    World {
        gid: group_id32(&founded.group).expect("group id"),
        group: founded.group,
        m,
        b,
        c,
        d,
        head,
        edges: [edges[0], edges[1]],
        cites,
    }
}

impl World {
    fn act(&self) -> RoomAct<'_> {
        RoomAct {
            kind: GroupKind::Community,
            group: &self.group,
            head: &self.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: 3_000,
        }
    }

    /// The deputy quarantines `b`, naming its edge or none.
    async fn quarantine(&self, under: bool) -> RowId {
        let d = quarantine_withhold(&self.d.pen, &self.act(), &self.b.pen.iss).expect("act");
        let sub = &self.b.pen.iss;
        let d = edited(&self.d.pen, &d, sub, "quarantine:{state}", |m| {
            if under {
                under_and_cites(m, &self.edges[0], &self.cites);
            }
        });
        put(&self.m.engine, &sign(&self.d, &d).await).await
    }

    /// Whether the quarantine of the deputy's stands.
    async fn stands(&self, act: &RowId) -> bool {
        let dir = self.m.engine.federation_directory();
        let said = lone_act_in_force(dir.as_ref(), &self.gid, act).await;
        said.unwrap_or_else(|e| panic!("the act is read: {e}"))
    }
}

const AGENT: Made = Made {
    agent: true,
    consent: true,
    public: false,
    announced: false,
};

/// An agent's act as a deputy stands under its owner's consent, and not without one. One that names
/// no edge is the agent's own, who holds no duty.
async fn an_agent_body(dsn: &str) {
    let w = world(dsn, AGENT).await;
    let act = w.quarantine(true).await;
    assert!(w.stands(&act).await, "the owner's consent covers it");
    let w = world(dsn, AGENT).await;
    let alone = w.quarantine(false).await;
    assert!(!w.stands(&alone).await, "it names no edge");
    let without = Made {
        consent: false,
        ..AGENT
    };
    let w = world(dsn, without).await;
    let act = w.quarantine(true).await;
    assert!(!w.stands(&act).await, "no consent covers it");
}

/// In a public room a deputy's act counts from a key that its owner has announced, and from no
/// other.
async fn a_public_room_body(dsn: &str) {
    for announced in [true, false] {
        let made = Made {
            public: true,
            announced,
            ..AGENT
        };
        let w = world(dsn, made).await;
        let act = w.quarantine(true).await;
        assert_eq!(w.stands(&act).await, announced, "announced {announced}");
    }
    // A person's key is no node's own: it is announced by the node on their list.
    for announced in [true, false] {
        let person = Made {
            agent: false,
            public: true,
            announced,
            ..AGENT
        };
        let w = world(dsn, person).await;
        let act = w.quarantine(true).await;
        let stands = w.stands(&act).await;
        assert_eq!(stands, announced, "a person, announced {announced}");
    }
}

/// A person's act as a deputy asks for no consent. Neither the deputy nor the holder whose seat it
/// stands on is among the members who may lift it.
async fn a_person_body(dsn: &str) {
    let person = Made {
        agent: false,
        ..AGENT
    };
    let w = world(dsn, person).await;
    let act = w.quarantine(true).await;
    assert!(w.stands(&act).await);
    let dir = w.m.engine.federation_directory();
    let now = chrono::Utc::now().timestamp_millis();
    let s = act_standing(dir.as_ref(), &w.gid, &act, now)
        .await
        .expect("read");
    assert_eq!(s.author, w.d.pen.iss);
    assert_eq!(
        s.members,
        [w.b.pen.iss.clone(), w.c.pen.iss.clone()].into(),
        "the holder is apart"
    );
}

/// A deputy's withhold of an item is a moderator's, and the same flag without the edge is not.
async fn a_withhold_body(dsn: &str) {
    for under in [true, false] {
        let w = world(dsn, AGENT).await;
        let e = &w.m.engine;
        let body = Value::Map(vec![(t("a"), Value::Uint(1))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: 1500,
        };
        let msg = content_row(&w.c.pen, "chat:message:v1", &body, &facts).expect("message");
        let item = put(e, &sign(&w.c, &msg.draft).await).await;
        let flag = content_class_flag(
            &w.d.pen,
            &w.act(),
            &Flag {
                after: &[],
                item: &item.0,
                author: &w.c.pen.iss,
                class: "infohazard",
            },
        )
        .expect("flag");
        let flag = match under {
            true => edited(
                &w.d.pen,
                &flag,
                &w.c.pen.iss,
                "content_class:{class}",
                |m| under_and_cites(m, &w.edges[1], &w.cites),
            ),
            false => flag,
        };
        let flag = put(e, &sign(&w.d, &flag).await).await;
        let dir = e.federation_directory();
        let flags = content_class_flags(dir.as_ref(), &w.gid, &item)
            .await
            .expect("flags");
        let by = flags.flags.iter().find(|f| f.flag == flag);
        assert_eq!(
            by.is_some_and(|f| f.by_moderator),
            under,
            "{under}: {flags:?}"
        );
    }
}

macro_rules! on_both {
    ($sq:ident, $pg:ident, $body:ident) => {
        #[tokio::test(flavor = "multi_thread")]
        async fn $sq() {
            $body("sqlite::memory:").await;
        }
        #[cfg(feature = "postgres")]
        #[tokio::test(flavor = "multi_thread")]
        async fn $pg() {
            let Some((dsn, base, name)) = fresh_pg::fresh_pg().await else {
                eprintln!("skipped: CIRIS_PERSIST_TEST_PG_URL unset");
                return;
            };
            $body(&dsn).await;
            fresh_pg::drop_pg(&base, &name).await;
        }
    };
}

on_both!(
    sqlite_an_agents_act_as_a_deputy_needs_its_owners_consent,
    postgres_an_agents_act_as_a_deputy_needs_its_owners_consent,
    an_agent_body
);
on_both!(
    sqlite_in_a_public_room_a_deputys_key_is_announced,
    postgres_in_a_public_room_a_deputys_key_is_announced,
    a_public_room_body
);
on_both!(
    sqlite_a_persons_act_as_a_deputy_stands_on_the_holders_seat,
    postgres_a_persons_act_as_a_deputy_stands_on_the_holders_seat,
    a_person_body
);
on_both!(
    sqlite_a_deputys_withhold_is_a_moderators,
    postgres_a_deputys_withhold_is_a_moderators,
    a_withhold_body
);
