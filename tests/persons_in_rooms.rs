//! **Who a key is in a room** (CC 2.6.1.7, CC 4.5.4, CC 4.5.13; CIRISPersist#1450;
//! CIRISConstitution#335; Kernel 0.19, `KEY_IN_ROOM.md`): a person is in their rooms and
//! owns their nodes by whichever devices they have now, leaves and takes back from any of them, and
//! nobody's list ends a key it never had.
//! A device that writes under its own name writes for its person, unless it had a name of its own
//! (Kernel 0.19.1).
//!
//! A, B and C found the room, and A moderates it. P is a person with the device D1.
#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::accord_root::owner_of;
use ciris_persist::ask::audience::{may_receive, MayReceive};
use ciris_persist::ask::mls::MlsError;
use ciris_persist::ask::moderation::{
    act_standing, content_class_flag, content_class_flags, members_vote, moderation_ballot,
    objection_raised, open_reports, quarantine_withhold, reports_to_name, roster_vote, Flag,
    RoomAct, Standing, VoteState,
};
use ciris_persist::ask::produce::{
    accept_invitation, claim_withdraw, content_row, counted_removal, counted_widening,
    evict_device, found_room, further_voice, key_record, occurrence, owner_binding, propose_member,
    resign, BindingScope, Change, ContentFacts, Eviction, Founder, Founding, GrantPlacement,
    GroupKind, KeyRecord, Occurrence, Pen, Proposal, ResignRefs, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::{
    concluded_room, group_id32, person_keys, room_member, rooms_of, GroupId32, Member, Reader,
};
use ciris_persist::federation::edition2::emit::{family_of_dimension, key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::k5::moderation::Vote;
use ciris_verify_core::cde::Value;
use std::collections::BTreeSet;
use uw::{add_at, fresh, person, redraft, set_member, sign, t, world, Person, World, DAY_MS, T0};

/// The pen of the key of `who`, writing as `whom`.
fn pen(who: &Person, whom: &Person) -> Pen {
    Pen {
        kid: who.pen.kid,
        iss: whom.pen.iss.clone(),
    }
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

fn gid(w: &World) -> GroupId32 {
    group_id32(&w.group).expect("a group id")
}

fn named(ps: &[&Person]) -> BTreeSet<String> {
    ps.iter().map(|p| p.pen.iss.clone()).collect()
}

/// `st` is held, and each of `more` has signed the same row as `whom`.
async fn with_voices(w: &World, st: &[u8], more: &[&Person], whom: &Person) -> RowId {
    let row = w.put(st, "a counted row").await;
    for who in more {
        let voice = further_voice(st, &pen(who, whom)).expect("a voice");
        w.put(&sign(who, &voice).await, "a further voice").await;
    }
    row
}

/// `by` take the device `off` from the list of `of`, whose newest change is `head`.
async fn takes_off(
    w: &World,
    of: &Person,
    by: &[&Person],
    off: &Person,
    head: &RowId,
    cites: &[RowId],
    at: u64,
) -> RowId {
    let cites: Vec<[u8; 32]> = cites.iter().map(|r| r.0).collect();
    let d = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &of.pen.iss,
        occurrence_key_id: &off.pen.iss,
        author: None,
        for_key_id: None,
        revoked_at_ms: at,
        effective_at_ms: at,
        head: &head.0,
        further_heads: &[],
        cites: &cites,
        trusted_through: &[],
        asserted_at_ms: at,
    };
    let d = evict_device(&pen(by[0], of), &d).expect("a removal of a device");
    with_voices(w, &sign(by[0], &d).await, &by[1..], of).await
}

/// `by`, a device of `of`, puts `dev` on their list, whose newest change is `head`.
async fn adds(w: &World, of: &Person, by: &Person, dev: &Person, head: &RowId, at: u64) -> RowId {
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
    let add = Occurrence {
        cites: &cites,
        ..add_at(of, head, dev, at)
    };
    let d = occurrence(&pen(by, of), &add).expect("an add");
    with_voices(w, &sign(by, &d).await, &[dev], dev).await
}

/// A node with its own record that `owner` owns; the binding.
async fn owns_a_node(w: &World, owner: &Person, node: &Person) -> RowId {
    let rec = key_record_draft(&node.key, &["node"], 500, None, None).expect("a record");
    w.put(&sign(node, &rec).await, "a node's record").await;
    let (scopes, at) = (["infra:serve".to_owned()], BindingScope::Federation);
    let half = owner_binding(&owner.pen, &node.pen.iss, &scopes, &at, 900).expect("a binding");
    with_voices(w, &sign(owner, &half).await, &[node], node).await
}

async fn owner(w: &World, node: &Person) -> Option<String> {
    let dir = w.engine().federation_directory();
    let read = owner_of(dir.as_ref(), &node.pen.iss, Reader::Everyone).await;
    read.expect("the owner reads").owner
}

async fn is_in_as(w: &World, key: &Person) -> Option<String> {
    let dir = w.engine().federation_directory();
    let of = room_member(dir.as_ref(), &gid(w), key.pen.kid, Reader::Everyone).await;
    match of.expect("the room reads") {
        Member::Member { identity, .. } => Some(identity),
        Member::NotMember => None,
        Member::Waiting { lacks } => panic!("waits: {lacks:?}"),
    }
}

/// `who` leaves as `whom`, and names no list.
async fn leaves(w: &World, who: &Person, whom: &Person, head: &RowId, at: u64) -> RowId {
    leaves_naming(w, (who, whom), head, (None, &[]), at).await
}

/// The key of `by.0` leaves as `by.1`, and names a place on a list and some more rows.
async fn leaves_naming(
    w: &World,
    by: (&Person, &Person),
    head: &RowId,
    names: (Option<&RowId>, &[RowId]),
    at: u64,
) -> RowId {
    let (who, whom) = by;
    let cites: Vec<[u8; 32]> = names.1.iter().map(|r| r.0).collect();
    let refs = ResignRefs::PublicRoom {
        head: &head.0,
        voice: names.0.map(|r| &r.0),
        cites: &cites,
        trusted_through: &[],
    };
    let bye = resign(
        &pen(who, whom),
        GroupKind::Community,
        &w.group,
        &refs,
        None,
        at,
    );
    w.put(&sign(who, &bye.expect("a resignation")).await, "a leaving")
        .await
}

/// Whom a Commit at `head` that names `names` would read as seated.
async fn seated_before(w: &World, head: &RowId, names: &[RowId]) -> BTreeSet<String> {
    let read = w.engine().mls_seated_before(&gid(w), &[*head], names).await;
    let seated = read.expect("all it names is held");
    assert!(seated.agents.is_empty(), "{:?}", seated.agents);
    seated.persons
}

/// The Kernel's `persons.removed_by_a_list_that_never_had_it` (CC 2.4.1.1: "The roster that seats it
/// revokes it by its count, and that ends the seat"): P's devices sign a removal of B's key, and of
/// B's node, from P's list. Neither was ever on it, and both are what they were.
async fn a_list_ends_only_its_own(dsn: &str) {
    for of_the_node in [false, true] {
        let w = world(dsn).await;
        let (p, d1, b, node) = (&w.p.a, &w.p.b, &w.rb, person(dsn).await);
        let binding = owns_a_node(&w, b, &node).await;
        let (off, rec) = if of_the_node {
            (&node, binding)
        } else {
            (b, id(&b.record))
        };
        let dir = w.engine().federation_directory();
        for cites in [[rec], [binding]] {
            takes_off(&w, p, &[p, d1], off, &w.p.d1_add, &cites, T0).await;
            assert_eq!(owner(&w, &node).await.as_ref(), Some(&b.pen.iss));
            let keys = person_keys(dir.as_ref(), &b.pen.iss).await;
            assert_eq!(keys.expect("B's list"), named(&[b]));
            assert_eq!(is_in_as(&w, b).await.as_ref(), Some(&b.pen.iss));
        }
        // and what B does counts: B leaves
        leaves(&w, b, b, &w.head, T0 + 10).await;
        assert_eq!(w.room().await.expect("the room"), named(&[&w.ra, &w.rc]));
    }
}

/// The Kernel's `persons.every_device_replaced` (CC 2.6.1.7): P takes off their first key, adds
/// another device, and takes off the one that was left. They own their node and sit in their room
/// by the new one alone, and leave with it.
async fn every_device_is_replaced(dsn: &str) {
    let w = world(dsn).await;
    let (p, d1, e, node) = (&w.p.a, &w.p.b, person(dsn).await, person(dsn).await);
    let binding = owns_a_node(&w, p, &node).await;
    let h1 = w.invites(&w.ra, &[&w.rb], p, &[w.head], T0).await;
    let off = takes_off(&w, p, &[d1, p], p, &w.p.d1_add, &[binding, h1], T0 + 100).await;
    let on = adds(&w, p, d1, &e, &off, T0 + 110).await;
    takes_off(&w, p, &[&e, d1], d1, &on, &[on], T0 + 120).await;

    let dir = w.engine().federation_directory();
    let keys = person_keys(dir.as_ref(), &p.pen.iss).await;
    assert_eq!(keys.expect("P's list"), named(&[&e]));
    assert_eq!(owner(&w, &node).await.as_ref(), Some(&p.pen.iss));
    assert_eq!(is_in_as(&w, &e).await.as_ref(), Some(&p.pen.iss));
    for gone in [p, d1] {
        assert_eq!(is_in_as(&w, gone).await, None, "{}", gone.pen.iss);
    }
    let room = concluded_room(dir.as_ref(), &gid(&w)).await.expect("read");
    assert_eq!(room.wrap_keys(), named(&[&w.ra, &w.rb, &w.rc, &e]));
    let theirs = rooms_of(dir.as_ref(), &p.pen.iss).await.expect("P's rooms");
    assert_eq!(theirs.rooms.len(), 1, "{theirs:?}");
    let all = named(&[&w.ra, &w.rb, &w.rc, p]);
    assert_eq!(seated_before(&w, &h1, &[]).await, all);

    let bye = leaves(&w, &e, p, &h1, T0 + 200).await;
    let rest = named(&[&w.ra, &w.rb, &w.rc]);
    assert_eq!(w.room().await.expect("the room"), rest);
    assert_eq!(is_in_as(&w, &e).await, None);
    // a Commit that does not name the leaving has not read it
    assert_eq!(seated_before(&w, &h1, &[]).await, all);
    assert_eq!(seated_before(&w, &h1, &[bye, on]).await, rest);
}

/// Whoever leaves with a second device has left (CC 4.5.13: "whichever device signed"), for the
/// counts of the room and for its keys: in their name, and under the device's own, which has no
/// first record of its own (CC 2.6.1.7: "as it reads a statement of the key signed as the
/// identity").
async fn a_second_device_leaves(dsn: &str) {
    for under_its_own in [false, true] {
        let w = world(dsn).await;
        let (a, b, c, phone) = (&w.ra, &w.rb, &w.rc, person(dsn).await);
        let list = adds(&w, b, b, &phone, &id(&b.record), T0).await;
        assert_eq!(is_in_as(&w, &phone).await.as_ref(), Some(&b.pen.iss));
        let whom = if under_its_own { &phone } else { b };
        let bye = leaves(&w, &phone, whom, &w.head, T0 + 10).await;
        assert_eq!(w.room().await.expect("the room"), named(&[a, c]));
        for gone in [b, &phone] {
            assert_eq!(is_in_as(&w, gone).await, None);
        }
        let seated = seated_before(&w, &w.head, &[bye, list]).await;
        assert_eq!(seated, named(&[a, c]));
        // one that is not held is waited for by its name
        let none = RowId([7; 32]);
        let read = w
            .engine()
            .mls_seated_before(&gid(&w), &[w.head], &[bye, none])
            .await;
        assert!(matches!(read, Err(MlsError::Waiting(r)) if r == none));
        // two are left, and both let X in
        let at = T0 + 100;
        w.invites_by_a_key(a, &[c], &w.x, &[bye.0], &[w.head], at)
            .await;
        assert_eq!(w.room().await.expect("the room"), named(&[a, c, &w.x]));
    }
}

/// A device accepts for its person under its own name, whether its yes names its place on their list
/// or that is only held.
async fn a_device_accepts_under_its_own_name(dsn: &str) {
    for names_its_place in [false, true] {
        let w = world(dsn).await;
        let (a, b, p, d1) = (&w.ra, &w.rb, &w.p.a, &w.p.b);
        let (kind, open) = (GroupKind::Community, RoomVoice::Public);
        let ask = Proposal {
            kind,
            group: &w.group,
            head: &w.head.0,
            role: None,
            asserted_at_ms: T0,
            expires_at_ms: T0 + DAY_MS,
            voice: open,
            voice_entries: VoiceEntries::NoneCited,
        };
        let ask = propose_member(&a.pen, &p.pen.iss, &ask).expect("a proposal");
        let ask = w.put(&sign(a, &ask).await, "a proposal").await;
        let place = RoomVoice::Roster(&w.p.d1_add.0, &[]);
        let voice = if names_its_place { place } else { open };
        let yes = accept_invitation(&d1.pen, kind, &w.group, &ask.0, None, &voice, &[], T0 + 10);
        let yes = sign(d1, &yes.expect("an acceptance")).await;
        let yes = w.put(&yes, "an acceptance").await;
        let change = Change {
            kind,
            group: &w.group,
            member: &p.pen.iss,
            head: &w.head.0,
            further_heads: &[],
            effective_at_ms: T0 + 20,
            asserted_at_ms: T0 + 20,
            voice: open,
            voice_entries: VoiceEntries::NoneCited,
        };
        let lets_in = counted_widening(&a.pen, &change, &yes.0, None, T0 + 20).expect("a widening");
        with_voices(&w, &sign(a, &lets_in).await, &[b], b).await;
        let all = named(&[a, b, &w.rc, p]);
        assert_eq!(w.room().await.expect("the room"), all, "{names_its_place}");
        for key in [p, d1] {
            assert_eq!(is_in_as(&w, key).await.as_ref(), Some(&p.pen.iss));
        }
    }
}

/// A device says no to an addition to its list under its own name, and yes as its person, and
/// neither names the other: it says nothing (CC 3.3.6.4), so the addition has one of two.
async fn a_device_objects_under_its_own_name(dsn: &str) {
    for objects in [false, true] {
        let w = world(dsn).await;
        let (p, d1) = (&w.p.a, &w.p.b);
        let yes = w.p.vote(d1, VoteState::Assent, &w.p.prop).await;
        if objects {
            let (dir, kind) = (w.engine().federation_directory(), VoteState::Raised);
            let (list, at) = (&p.pen.iss, T0 + 10);
            let no = roster_vote(
                dir.as_ref(),
                &d1.pen,
                kind,
                list,
                &w.p.prop.0,
                list,
                None,
                at,
            );
            let family = family_of_dimension("objection:raised:v1").expect("a family");
            let no = no.await.expect("a no");
            let no = redraft(&d1.pen, &no, &d1.pen.iss, "scores", &family, |m| {
                set_member(m, "author", t(&d1.pen.iss));
            });
            w.put(&sign(d1, &no).await, "D1's no").await;
        }
        w.put(&yes, "D1's yes").await;
        let mut on = named(&[p, d1]);
        if !objects {
            on.insert(w.p.d2.pen.iss.clone());
        }
        assert_eq!(w.keys().await.expect("P's list"), on, "{objects}");
    }
}

/// A key that has a first record of its own and a place on B's list leaves B's room (Kernel 0.19.1,
/// `KEY_IN_ROOM.md` 2a, rule 1). In B's name it is B's leaving: "A statement's key MUST be a key of
/// its `iss`" (CC 2.6.1.7). Under its own name it is B's where the row has B's list in its past and no
/// such record, and else the key's own, and B stays. Whichever row arrives first says nothing.
async fn a_key_with_a_record_of_its_own(dsn: &str) {
    for in_bs_name in [false, true] {
        for (of_the_list, of_its_own) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            for record_comes in 0..3 {
                let w = world(dsn).await;
                let (a, b, c, phone) = (&w.ra, &w.rb, &w.rc, person(dsn).await);
                let own = id(&phone.record);
                let comes = async |now: usize| {
                    if now == record_comes {
                        w.put(&phone.record, "its own first record").await;
                    }
                };
                comes(0).await;
                let list = adds(&w, b, b, &phone, &id(&b.record), T0).await;
                comes(1).await;
                let whom = if in_bs_name { b } else { &phone };
                let cites = if of_its_own { vec![own] } else { vec![] };
                let names = (of_the_list.then_some(&list), &cites[..]);
                leaves_naming(&w, (&phone, whom), &w.head, names, T0 + 10).await;
                comes(2).await;
                let is_bs = in_bs_name || (of_the_list && !of_its_own);
                let left = if is_bs {
                    named(&[a, c])
                } else {
                    named(&[a, b, c])
                };
                assert_eq!(
                    w.room().await.expect("the room"),
                    left,
                    "in B's name {in_bs_name}, names the list {of_the_list}, its record {of_its_own}, \
                     which comes {record_comes}"
                );
            }
        }
    }
}

/// A ballot is taken back from any live device of its voter (CC 4.5.13: one voice a person), and by
/// nobody else. The second device says each in B's name, and under its own.
async fn a_ballot_is_taken_back(dsn: &str) {
    for (votes, takes_back, under_its_own) in [
        (0, 1, false),
        (1, 0, false),
        (1, 1, false),
        (0, 1, true),
        (1, 0, true),
        (1, 1, true),
    ] {
        let w = world(dsn).await;
        let (b, c, phone) = (&w.rb, &w.rc, person(dsn).await);
        adds(&w, b, b, &phone, &id(&b.record), T0).await;
        let words = Value::Map(vec![(Value::Text("n".into()), Value::Uint(1))]);
        let facts = ContentFacts {
            kind: GroupKind::Community,
            group: &w.group,
            head: &w.head.0,
            prev: None,
            further_prev: &[],
            answers: None,
            voice: RoomVoice::Public,
            asserted_at_ms: T0 + 10,
        };
        let said = content_row(&w.ra.pen, "chat:message:v1", &words, &facts).expect("a message");
        let item = w.put(&sign(&w.ra, &said.draft).await, "a message").await;
        let flag = Flag {
            item: &item.0,
            after: &[],
            author: &w.ra.pen.iss,
            class: "reported",
        };
        let flag = content_class_flag(&c.pen, &w.act(T0 + 20), &flag).expect("a report");
        let report = w.put(&sign(c, &flag).await, "a report").await;
        let dir = w.engine().federation_directory();
        let vote = || async {
            let read = members_vote(dir.as_ref(), &gid(&w), &report).await;
            read.expect("the vote reads")
        };
        assert_eq!(vote().await, Vote::None);
        let of_b = [b, &phone];
        let as_whom = |i: usize| if under_its_own { of_b[i] } else { b };
        let act = w.act(T0 + 30);
        let ballot = moderation_ballot(
            &pen(of_b[votes], as_whom(votes)),
            &act,
            &report.0,
            "against",
        );
        let ballot = sign(of_b[votes], &ballot.expect("a ballot")).await;
        w.put(&ballot, "B's ballot").await;
        assert_eq!(vote().await, Vote::Uncarried);
        let back = |who: &Person, whom: &Person| {
            claim_withdraw(&pen(who, whom), &ballot, None, T0 + 40).expect("a withdrawal")
        };
        let others = sign(c, &back(c, c)).await;
        w.engine().put_edition2_statement(&others, None).await.ok();
        assert_eq!(vote().await, Vote::Uncarried, "C takes nothing of B's back");
        let who = of_b[takes_back];
        let taken = back(who, as_whom(takes_back));
        w.put(&sign(who, &taken).await, "B takes it back").await;
        let what = format!("{votes} {takes_back} {under_its_own}");
        assert_eq!(vote().await, Vote::None, "{what}");
    }
}

/// A, C and P found a room, and the seat of P names their device D1. A moderates it.
async fn a_room_whose_seat_names_a_device(dsn: &str) -> World {
    let mut w = world(dsn).await;
    let founders = [&w.ra, &w.p.b, &w.rc].map(|q| Founder {
        key: q.pen.iss.clone(),
        role: None,
    });
    let moderators = [w.ra.pen.iss.as_str()];
    let founding = Founding {
        kind: GroupKind::Community,
        name: "a device's name",
        founders: &founders,
        duty_holders: &[("moderate", &moderators[..]), ("slash", &moderators[..])],
        consensus_protocol: "majority",
        founded_at_ms: T0,
        nonce: &fresh(),
        membership: None,
        cites: &[],
        voice: None,
    };
    let room = found_room(&w.ra.pen, &founding).expect("a room");
    let first = sign(&w.ra, &room.draft).await;
    let head = w.put(&first, "the founding").await;
    for q in [&w.p.b, &w.rc] {
        let yes = further_voice(&first, &q.pen).expect("a voice");
        w.put(&sign(q, &yes).await, "a founder's voice").await;
    }
    (w.group, w.head) = (room.group, head);
    w
}

/// P puts the device E on their list and takes D1 off it, whose name their seat has; the newest
/// row of their list.
async fn the_seats_key_goes(w: &World, e: &Person, at: u64) -> RowId {
    let (p, d1) = (&w.p.a, &w.p.b);
    let on = adds(w, p, p, e, &w.p.d1_add, at).await;
    let dir = w.engine().federation_directory();
    let add = dir.edition2_voices(&on).await.expect("read").remove(0);
    let yes = further_voice(&add, &pen(d1, p)).expect("a voice");
    w.put(&sign(d1, &yes).await, "D1 agrees").await;
    takes_off(w, p, &[p, e], d1, &on, &[w.head], at + 10).await
}

/// A seat is a person's at the row that gives it, also where it names a device that they take off
/// their list afterwards (CC 2.6.1.7: "It stands although the key that accepted it, or signed the
/// founding record, has ended"). The device is in nothing any more.
async fn a_seat_that_names_a_device(dsn: &str) {
    let w = a_room_whose_seat_names_a_device(dsn).await;
    let (p, d1, e) = (&w.p.a, &w.p.b, person(dsn).await);
    assert_eq!(is_in_as(&w, p).await.as_ref(), Some(&p.pen.iss));
    assert_eq!(is_in_as(&w, d1).await.as_ref(), Some(&p.pen.iss));

    the_seats_key_goes(&w, &e, T0 + 10).await;
    for key in [p, &e] {
        assert_eq!(is_in_as(&w, key).await.as_ref(), Some(&p.pen.iss));
    }
    assert_eq!(is_in_as(&w, d1).await, None, "the device that is off");
    let dir = w.engine().federation_directory();
    let theirs = rooms_of(dir.as_ref(), &p.pen.iss).await.expect("P's rooms");
    assert_eq!(theirs.rooms.len(), 1, "{theirs:?}");
    let seated = seated_before(&w, &w.head, &[]).await;
    assert_eq!(seated.len(), 3);

    // three sit there, and two of them put C out: A, and P with the new device
    let change = Change {
        kind: GroupKind::Community,
        group: &w.group,
        member: &w.rc.pen.iss,
        head: &w.head.0,
        further_heads: &[],
        effective_at_ms: T0 + 100,
        asserted_at_ms: T0 + 100,
        voice: RoomVoice::Public,
        voice_entries: VoiceEntries::NoneCited,
    };
    let out: Draft = counted_removal(&w.ra.pen, &change, T0 + 100, &[], None).expect("a removal");
    let out = with_voices(&w, &sign(&w.ra, &out).await, &[&e], p).await;
    assert_eq!(w.room().await.expect("the room").len(), 2);
    leaves(&w, &e, p, &out, T0 + 200).await;
    assert_eq!(w.room().await.expect("the room"), named(&[&w.ra]));
}

/// A message of `who` in the room.
async fn says(w: &World, who: &Person, at: u64) -> RowId {
    let words = Value::Map(vec![(Value::Text("n".into()), Value::Uint(at))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &w.group,
        head: &w.head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: at,
    };
    let said = content_row(&who.pen, "chat:message:v1", &words, &facts).expect("a message");
    w.put(&sign(who, &said.draft).await, "a message").await
}

/// The key of `by`, writing as `whom`, flags the message `item` of `of`.
async fn flags(
    w: &World,
    (by, whom): (&Person, &Person),
    (item, of): (&RowId, &Person),
    class: &str,
    at: u64,
) -> RowId {
    let flag = Flag {
        item: &item.0,
        after: &[],
        author: &of.pen.iss,
        class,
    };
    let d = content_class_flag(&pen(by, whom), &w.act(at), &flag).expect("a flag");
    w.put(&sign(by, &d).await, "a flag").await
}

/// **Whoever sits by a seat that names a device is asked and heard as the person they are**, with
/// that device off their list: they vote, they lift a moderator's act, their reports are theirs,
/// and the others are still given what is about them once they have left.
async fn who_sits_by_a_devices_name(dsn: &str) {
    let w = a_room_whose_seat_names_a_device(dsn).await;
    let (a, c, p, d1, e) = (&w.ra, &w.rc, &w.p.a, &w.p.b, person(dsn).await);
    let list = the_seats_key_goes(&w, &e, T0 + 10).await;
    let (dir, room) = (w.engine().federation_directory(), gid(&w));
    let now = u64::try_from(uw::now_ms()).expect("a time");
    let (of_p, of_c) = (says(&w, p, now).await, says(&w, c, now).await);

    // whoever has a list of devices names it on their rows
    let as_p = |at: u64| RoomAct {
        voice: RoomVoice::Roster(&list.0, &[]),
        ..w.act(at)
    };

    // a ballot
    let report = flags(&w, (c, c), (&of_p, p), "reported", now).await;
    let no = moderation_ballot(&pen(&e, p), &as_p(now + 1), &report.0, "against");
    w.put(&sign(&e, &no.expect("a ballot")).await, "P's ballot")
        .await;
    let vote = members_vote(dir.as_ref(), &room, &report).await;
    assert_eq!(vote.expect("the vote reads"), Vote::Uncarried);

    // a report of theirs, which the row by which their seat goes names
    let flag = Flag {
        item: &of_c.0,
        after: &[],
        author: &c.pen.iss,
        class: "reported",
    };
    let d = content_class_flag(&pen(&e, p), &as_p(now), &flag).expect("a flag");
    let theirs = w.put(&sign(&e, &d).await, "P's report").await;
    let at = uw::now_ms();
    let cited = reports_to_name(dir.as_ref(), &room, &d1.pen.iss, at).await;
    let cited = cited.expect("the reports read");
    assert!(cited.cites.contains(&theirs), "{cited:?}");

    // a lift: the two others than A are C and P
    let act = quarantine_withhold(&a.pen, &w.act(now + 2), &c.pen.iss).expect("an act");
    let act = w.put(&sign(a, &act).await, "a moderator's act").await;
    for (who, whom, act_at) in [(&e, p, as_p(now + 3)), (c, c, w.act(now + 3))] {
        let no = objection_raised(&pen(who, whom), &act_at, &act.0, None);
        w.put(&sign(who, &no.expect("an objection")).await, "an objection")
            .await;
    }
    let st = act_standing(dir.as_ref(), &room, &act, uw::now_ms()).await;
    let st = st.expect("the act reads");
    assert_eq!(st.members, named(&[a, c, p]));
    assert_eq!(st.standing, Standing::Lifted, "{st:?}");
}

/// The same room: what is about P, and about a key of theirs, goes to the others also once P has
/// left, or the key is not one of theirs yet.
async fn what_is_about_whoever_sits_by_a_devices_name(dsn: &str) {
    let w = a_room_whose_seat_names_a_device(dsn).await;
    let (a, c, p, x, e) = (&w.ra, &w.rc, &w.p.a, &w.x, person(dsn).await);
    the_seats_key_goes(&w, &e, T0 + 10).await;
    let dir = w.engine().federation_directory();
    let given = async |row: &RowId, what: &str| {
        for (to, wanted) in [
            (a, MayReceive::Yes),
            (c, MayReceive::Yes),
            (x, MayReceive::No),
        ] {
            let got = may_receive(dir.as_ref(), row, &to.pen.iss).await;
            assert_eq!(got.expect("read"), wanted, "{what}");
        }
    };
    // a room key that P puts on their list, before it has said yes
    let k = person(dsn).await;
    let head = id(&p.record);
    let add = Occurrence {
        at: BindingScope::Community(&w.group),
        ..add_at(p, &head, &k, T0 + 30)
    };
    let d = occurrence(&p.pen, &add).expect("an add");
    let add = w.put(&sign(p, &d).await, "an add in the room").await;
    given(&add, "a change of P's keys").await;

    let item = says(&w, p, T0 + 40).await;
    let report = flags(&w, (c, c), (&item, p), "reported", T0 + 50).await;
    given(&report, "a report of P's message").await;
    leaves(&w, &e, p, &w.head, T0 + 60).await;
    assert_eq!(w.room().await.expect("the room"), named(&[a, c]));
    given(&report, "the report, after P has left").await;
}

/// What a second device said under its own name stays its person's, also once the device is off
/// their list: a ballot counts as at the act, a member's report is a member's, and a moderator's
/// withhold is a moderator's, which the members can lift.
async fn said_by_a_device_under_its_own_name(dsn: &str) {
    let mut wrong = Vec::new();
    for (as_itself, is_off) in [(false, false), (false, true), (true, false), (true, true)] {
        let w = world(dsn).await;
        let (a, b, c) = (&w.ra, &w.rb, &w.rc);
        let (phone, tablet) = (person(dsn).await, person(dsn).await);
        let on_b = adds(&w, b, b, &phone, &id(&b.record), T0).await;
        let on_a = adds(&w, a, a, &tablet, &id(&a.record), T0).await;
        let item = says(&w, c, T0 + 10).await;
        let report = flags(&w, (c, c), (&item, c), "reported", T0 + 20).await;
        let whom = if as_itself { &phone } else { b };
        let by_a_member = flags(&w, (&phone, whom), (&item, c), "reported", T0 + 25).await;
        let d = moderation_ballot(&pen(&phone, whom), &w.act(T0 + 30), &report.0, "against");
        let ballot = sign(&phone, &d.expect("a ballot")).await;
        let ballot = w.put(&ballot, "a ballot").await;
        let whom = if as_itself { &tablet } else { a };
        let withhold = flags(&w, (&tablet, whom), (&item, c), "graphic", T0 + 50).await;
        if is_off {
            let after = [ballot, by_a_member];
            takes_off(&w, b, &[b, &phone], &phone, &on_b, &after, T0 + 60).await;
            takes_off(&w, a, &[a, &tablet], &tablet, &on_a, &[withhold], T0 + 60).await;
        }
        let dir = w.engine().federation_directory();
        let mut must = |is: bool, what: String| {
            if !is {
                wrong.push(format!("itself {as_itself}, off {is_off}: {what}"));
            }
        };
        let vote = members_vote(dir.as_ref(), &gid(&w), &report).await;
        let vote = vote.expect("the vote reads");
        must(vote == Vote::Uncarried, format!("the vote is {vote:?}"));
        let read = content_class_flags(dir.as_ref(), &gid(&w), &item).await;
        let read = read.expect("the flags read");
        let of = |id: &RowId| {
            let f = read.flags.iter().find(|f| f.flag == *id);
            f.map(|f| (f.by_moderator, f.by_member))
        };
        let got = of(&withhold);
        must(
            got == Some((true, true)),
            format!("a moderator's withhold: {got:?}"),
        );
        let got = of(&by_a_member);
        must(
            got == Some((false, true)),
            format!("a member's report: {got:?}"),
        );
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A report that a second device signed is its person's report, under either name and also once the
/// device is off their list: the row by which they go names it, and it ends with their seat where
/// that row does not.
async fn a_devices_report_goes_with_its_person(dsn: &str) {
    let mut wrong = Vec::new();
    for (as_itself, is_off) in [(false, false), (false, true), (true, false), (true, true)] {
        let w = world(dsn).await;
        let (b, c) = (&w.rb, &w.rc);
        let phone = person(dsn).await;
        let on_b = adds(&w, b, b, &phone, &id(&b.record), T0).await;
        let item = says(&w, c, T0 + 10).await;
        let whom = if as_itself { &phone } else { b };
        let report = flags(&w, (&phone, whom), (&item, c), "reported", T0 + 25).await;
        if is_off {
            takes_off(&w, b, &[b, &phone], &phone, &on_b, &[report], T0 + 60).await;
        }
        let dir = w.engine().federation_directory();
        let mut must = |is: bool, what: String| {
            if !is {
                wrong.push(format!("itself {as_itself}, off {is_off}: {what}"));
            }
        };
        let named = reports_to_name(dir.as_ref(), &gid(&w), &b.pen.iss, uw::now_ms()).await;
        let named = named.expect("the reports read").cites;
        must(named.contains(&report), format!("B's reports: {named:?}"));
        let open = || async {
            let read = open_reports(dir.as_ref(), &gid(&w), uw::now_ms()).await;
            let read = read.expect("the open reports read");
            assert!(read.waiting.is_empty(), "{read:?}");
            read.open.iter().any(|o| o.report == report)
        };
        must(open().await, "the report is not open".to_owned());
        leaves(&w, b, b, &w.head, T0 + 70).await;
        must(!open().await, "it is open after B has left".to_owned());
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

both!(
    sqlite_a_list_ends_only_its_own,
    postgres_a_list_ends_only_its_own,
    a_list_ends_only_its_own
);
both!(
    sqlite_every_device_is_replaced,
    postgres_every_device_is_replaced,
    every_device_is_replaced
);
both!(
    sqlite_a_second_device_leaves,
    postgres_a_second_device_leaves,
    a_second_device_leaves
);
both!(
    sqlite_a_ballot_is_taken_back,
    postgres_a_ballot_is_taken_back,
    a_ballot_is_taken_back
);
both!(
    sqlite_a_seat_that_names_a_device,
    postgres_a_seat_that_names_a_device,
    a_seat_that_names_a_device
);
both!(
    sqlite_a_device_accepts_under_its_own_name,
    postgres_a_device_accepts_under_its_own_name,
    a_device_accepts_under_its_own_name
);
both!(
    sqlite_a_device_objects_under_its_own_name,
    postgres_a_device_objects_under_its_own_name,
    a_device_objects_under_its_own_name
);
both!(
    sqlite_a_key_with_a_record_of_its_own,
    postgres_a_key_with_a_record_of_its_own,
    a_key_with_a_record_of_its_own
);
both!(
    sqlite_who_sits_by_a_devices_name,
    postgres_who_sits_by_a_devices_name,
    who_sits_by_a_devices_name
);
both!(
    sqlite_what_is_about_whoever_sits_by_a_devices_name,
    postgres_what_is_about_whoever_sits_by_a_devices_name,
    what_is_about_whoever_sits_by_a_devices_name
);
both!(
    sqlite_said_by_a_device_under_its_own_name,
    postgres_said_by_a_device_under_its_own_name,
    said_by_a_device_under_its_own_name
);
both!(
    sqlite_a_devices_report_goes_with_its_person,
    postgres_a_devices_report_goes_with_its_person,
    a_devices_report_goes_with_its_person
);
