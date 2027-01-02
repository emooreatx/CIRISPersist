//! **Whose an act and an objection are is read at the row they are on** (CIRISPersist#1450;
//! CC 4.5.13; CC 2.6.1.7; Kernel 0.19, `KEY_IN_ROOM.md` 2b): a device that its person takes off
//! their list afterwards leaves what it signed its person's. The moderator stays apart from the
//! members who may lift their act, and a member's objection stays a member's.
//!
//! A moderates the room of A, B, C and P, and acts with a tablet. B objects with a phone.
#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::{
    act_standing, objection_raised, quarantine_withhold, ActStanding, Standing,
};
use ciris_persist::ask::produce::{
    evict_device, found_room, further_voice, key_record, occurrence, Eviction, Founder, Founding,
    GrantPlacement, GroupKind, KeyRecord, Occurrence, Pen,
};
use ciris_persist::ask::seats::group_id32;
use ciris_persist::federation::edition2::names::RowId;
use std::collections::BTreeSet;
use uw::{add_at, fresh, now_ms, person, sign, world, Person, World, T0};

/// The pen of the key of `who`, writing as `whom`.
fn pen(who: &Person, whom: &Person) -> Pen {
    Pen {
        kid: who.pen.kid,
        iss: whom.pen.iss.clone(),
    }
}

/// A, B, C and P found a room, and A moderates it.
async fn a_room_of_four(dsn: &str) -> World {
    let mut w = world(dsn).await;
    let founders = [&w.ra, &w.rb, &w.rc, &w.p.a].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let a = [w.ra.pen.iss.as_str()];
    let founding = Founding {
        kind: GroupKind::Community,
        name: "four",
        founders: &founders,
        duty_holders: &[("moderate", &a[..]), ("slash", &a[..])],
        consensus_protocol: "majority",
        founded_at_ms: 3_000,
        nonce: &fresh(),
        membership: None,
        cites: &[],
        voice: None,
    };
    let room = found_room(&w.ra.pen, &founding).expect("a room");
    let first = sign(&w.ra, &room.draft).await;
    let head = w.put(&first, "the founding").await;
    for q in [&w.rb, &w.rc, &w.p.a] {
        let yes = further_voice(&first, &q.pen).expect("a voice");
        w.put(&sign(q, &yes).await, "a founder's voice").await;
    }
    (w.group, w.head) = (room.group, head);
    w
}

/// `of` puts `dev` on their list, which has their first record alone.
async fn adds(w: &World, of: &Person, dev: &Person) -> RowId {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&of.pen.iss),
    });
    let rec = sign(dev, &rec.expect("a record")).await;
    let cites = [w.put(&rec, "a device's record").await.0];
    let head = RowId::of_statement(&of.record).expect("row id");
    let add = Occurrence {
        cites: &cites,
        ..add_at(of, &head, dev, T0)
    };
    let add = sign(of, &occurrence(&of.pen, &add).expect("an add")).await;
    let on = w.put(&add, "an add").await;
    let yes = further_voice(&add, &dev.pen).expect("a voice");
    w.put(&sign(dev, &yes).await, "the device agrees").await;
    on
}

/// `of` and `dev` take `dev` off the list again, with `after` in the past of the removal.
async fn takes_off(w: &World, of: &Person, dev: &Person, on: &RowId, after: &RowId, at: u64) {
    let d = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &of.pen.iss,
        occurrence_key_id: &dev.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: at,
        effective_at_ms: at,
        head: &on.0,
        further_heads: &[],
        cites: &[after.0],
        trusted_through: &[],
        asserted_at_ms: at,
    };
    let off = sign(of, &evict_device(&of.pen, &d).expect("a removal")).await;
    w.put(&off, "a removal").await;
    let yes = further_voice(&off, &pen(dev, of)).expect("a voice");
    w.put(&sign(dev, &yes).await, "the second voice").await;
}

fn said(st: &ActStanding) -> String {
    let heard: Vec<bool> = st.objections.iter().map(|o| o.counts).collect();
    format!(
        "in force {}, {:?}, members {}, needed {}, unheard {}, objections that count {heard:?}",
        st.in_force,
        st.standing,
        st.members.len(),
        st.missing.needed,
        st.missing.unheard.len(),
    )
}

/// The voices needed are the same whether the devices are on the lists or off them, and so is who
/// is heard: nobody lifts their own act, and two of the three others do.
async fn an_act_and_its_objections(dsn: &str) {
    let mut wrong = Vec::new();
    for under_its_own in [false, true] {
        for (tablet_off, phone_off) in [(false, false), (true, false), (false, true), (true, true)]
        {
            let w = a_room_of_four(dsn).await;
            let (a, b, c) = (&w.ra, &w.rb, &w.rc);
            let (tablet, phone) = (person(dsn).await, person(dsn).await);
            let on_a = adds(&w, a, &tablet).await;
            let on_b = adds(&w, b, &phone).await;
            let now = u64::try_from(now_ms()).expect("a time");
            let whom = |dev: &Person, of: &Person| {
                if under_its_own {
                    pen(dev, dev)
                } else {
                    pen(dev, of)
                }
            };

            let act = quarantine_withhold(&whom(&tablet, a), &w.act(now), &c.pen.iss);
            let act = sign(&tablet, &act.expect("an act")).await;
            let act = w.put(&act, "the act").await;
            if tablet_off {
                takes_off(&w, a, &tablet, &on_a, &act, now + 1).await;
            }
            let dir = w.engine().federation_directory();
            let gid = group_id32(&w.group).expect("group id");
            let read = async || {
                let at = now_ms() + 10;
                let read = act_standing(dir.as_ref(), &gid, &act, at).await;
                read.expect("the act reads")
            };
            let objects = async |who: &Person, as_whom: Pen| {
                let no = objection_raised(&as_whom, &w.act(now + 2), &act.0, None);
                let no = sign(who, &no.expect("an objection")).await;
                w.put(&no, "an objection").await
            };
            let what = format!(
                "its own name {under_its_own}, tablet off {tablet_off}, phone off {phone_off}"
            );
            let mut must = |is: bool, step: &str, st: &ActStanding| {
                println!("SAID {what}: {step}: {}", said(st));
                if !is {
                    wrong.push(format!("{what}: {step}: {}", said(st)));
                }
            };

            let st = read().await;
            let others: BTreeSet<String> = [b, c, &w.p.a].map(|q| q.pen.iss.clone()).into();
            let apart = st.author == a.pen.iss && st.missing.needed == 2;
            let asked: BTreeSet<String> = st.missing.unheard.iter().cloned().collect();
            must(apart && asked == others && st.in_force, "the act", &st);

            objects(a, a.pen.clone()).await;
            let st = read().await;
            must(st.missing.unheard.len() == 3, "its author objects", &st);

            let no = objects(&phone, whom(&phone, b)).await;
            if phone_off {
                takes_off(&w, b, &phone, &on_b, &no, now + 3).await;
            }
            let st = read().await;
            let heard = !st.missing.unheard.contains(&b.pen.iss);
            let open = st.standing == Standing::Stands;
            must(heard && open, "B's phone objects", &st);

            objects(&w.p.b, pen(&w.p.b, &w.p.a)).await;
            let st = read().await;
            must(st.standing == Standing::Lifted, "P objects too", &st);
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

both!(
    sqlite_an_act_and_its_objections,
    postgres_an_act_and_its_objections,
    an_act_and_its_objections
);

/// An objection is a vote: one that the removal of its device does not have in its past is
/// nobody's (`seat::author_person_at`), whichever of the two a node holds first. The same device's
/// objection is B's where the removal knows of it, as above. An act is no vote: a moderator's stays
/// theirs beside such a removal.
async fn an_objection_beside_the_removal(dsn: &str) {
    for removed_first in [false, true] {
        let w = a_room_of_four(dsn).await;
        let (a, b, c) = (&w.ra, &w.rb, &w.rc);
        let (tablet, phone) = (person(dsn).await, person(dsn).await);
        let on_a = adds(&w, a, &tablet).await;
        let on_b = adds(&w, b, &phone).await;
        let now = u64::try_from(now_ms()).expect("a time");
        let act = quarantine_withhold(&pen(&tablet, a), &w.act(now), &c.pen.iss);
        let act = sign(&tablet, &act.expect("an act")).await;
        let act = w.put(&act, "the act").await;
        takes_off(&w, a, &tablet, &on_a, &on_a, now + 1).await;
        if removed_first {
            takes_off(&w, b, &phone, &on_b, &on_b, now + 3).await;
        }
        let no = objection_raised(&pen(&phone, b), &w.act(now + 2), &act.0, None);
        let no = sign(&phone, &no.expect("an objection")).await;
        w.put(&no, "an objection").await;
        let dir = w.engine().federation_directory();
        let gid = group_id32(&w.group).expect("group id");
        let read = async || {
            let read = act_standing(dir.as_ref(), &gid, &act, now_ms() + 10).await;
            read.expect("the act reads")
        };
        if !removed_first {
            let st = read().await;
            assert!(!st.missing.unheard.contains(&b.pen.iss), "{}", said(&st));
            takes_off(&w, b, &phone, &on_b, &on_b, now + 3).await;
        }
        let st = read().await;
        let what = format!("removed first {removed_first}: {}", said(&st));
        assert_eq!(st.author, a.pen.iss, "{what}");
        assert!(st.missing.unheard.contains(&b.pen.iss), "{what}");
        assert!(st.objections.iter().all(|o| !o.counts), "{what}");
    }
}

both!(
    sqlite_an_objection_beside_the_removal_of_its_device,
    postgres_an_objection_beside_the_removal_of_its_device,
    an_objection_beside_the_removal
);
