//! **The name a producer writes for a key** (Kernel 0.22.1, `seat::name_for`; CC 4.5.4: "A room
//! names a person by the first key of their list (CC 3.3.6.4), and a producer MUST name them so").
//! For a device on somebody's list it is that person's first key, and the producer says so. Where
//! the row that adds the key waits, or two persons' lists have it, nothing is drafted.
//!
//! The last scene is a duty seat that names a device all the same, as another producer wrote it
//! (CIRISKernel#241): the duty is the person's, until the device is off their list and after.
#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::elections::{Counted, Election, ElectionAct};
use ciris_persist::ask::moderation::{lone_act_in_force, quarantine_withhold};
use ciris_persist::ask::produce::{
    self, accept_invitation, evict_device, further_voice, key_record, named, occurrence, Change,
    DutyConferral, Eviction, Founder, Founding, GrantPlacement, GroupKind, KeyRecord, Occurrence,
    Pen, Proposal, RecordChange, RoomVoice, RosterMember, VoiceEntries,
};
use ciris_persist::ask::seats::{group_id32, name_to_write, NameError};
use ciris_persist::federation::edition2::emit::Draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::{self, Value};
use std::collections::{BTreeMap, BTreeSet};
use uw::{add_at, fresh, person, sign, world, Person, World, DAY_MS, T0};

/// `of` puts `dev` on their list, which has their first record alone; with the device's own yes, or
/// without.
async fn adds(w: &World, of: &Person, dev: &Person, agrees: bool) -> (RowId, Vec<u8>) {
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
    if agrees {
        let yes = further_voice(&add, &dev.pen).expect("a voice");
        w.put(&sign(dev, &yes).await, "the device agrees").await;
    }
    (on, add)
}

/// `of` and `dev` take `dev` off the list again.
async fn takes_off(
    w: &World,
    of: &Person,
    dev: &Person,
    on: &RowId,
    cites: &[[u8; 32]],
    at: u64,
) -> RowId {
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
        cites,
        trusted_through: &[],
        asserted_at_ms: at,
    };
    let off = sign(of, &evict_device(&of.pen, &d).expect("a removal")).await;
    let id = w.put(&off, "a removal").await;
    let as_of = Pen {
        kid: dev.pen.kid,
        iss: of.pen.iss.clone(),
    };
    let yes = further_voice(&off, &as_of).expect("a voice");
    w.put(&sign(dev, &yes).await, "the second voice").await;
    id
}

fn payload(d: &Draft) -> Value {
    cde::decode(&d.payload).expect("a payload")
}

/// Whom the row is about: claim 2 of the claims in its header.
fn sub(d: &Draft) -> String {
    let h = cde::decode(&d.protected).expect("a header");
    let claims = h.get_int(15).expect("claims");
    let sub = claims.get_int(2).and_then(Value::as_text);
    sub.expect("a sub").to_owned()
}

/// The keys under `members`, and each duty's holders.
fn listed(d: &Draft) -> (BTreeSet<String>, BTreeMap<String, Vec<String>>) {
    let p = payload(d);
    let text = |v: &Value| v.as_text().expect("a key").to_owned();
    let members = p.get_text("members").and_then(Value::as_array);
    let members = members.expect("members").iter();
    let members = members.map(|m| text(m.get_text("key").expect("a key")));
    let members = members.collect();
    let duties = p.get_text("duty_holders").and_then(Value::as_map);
    let duties = duties.into_iter().flatten().map(|(d, who)| {
        let who = who.as_array().expect("holders").iter().map(text);
        (text(d), who.collect())
    });
    (members, duties.collect())
}

fn stated(d: &Draft, member: &str) -> String {
    let p = payload(d);
    let v = p.get_text(member).and_then(Value::as_text);
    v.expect("a member").to_owned()
}

fn founders(of: &[&str]) -> Vec<Founder> {
    of.iter()
        .map(|k| Founder {
            key: (*k).to_owned(),
            role: None,
        })
        .collect()
}

/// Every producer of ours that seats a key, with `key` in the seat: the name each wrote, and the
/// names it told.
async fn each_producer(
    w: &World,
    key: &Person,
) -> Vec<(
    &'static str,
    Result<(String, BTreeMap<String, String>), NameError>,
)> {
    let dir = w.engine().federation_directory();
    let dir = dir.as_ref();
    let (a, k) = (&w.ra.pen, key.pen.iss.as_str());
    let (kind, voice) = (GroupKind::Community, RoomVoice::Public);
    let voice_entries = VoiceEntries::NoneCited;
    let mut out = Vec::new();

    let all = founders(&[&a.iss, k]);
    let holder = [k];
    let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
    let founding = Founding {
        kind,
        name: "named",
        founders: &all,
        duty_holders: &duties,
        consensus_protocol: "majority",
        founded_at_ms: 3_000,
        nonce: &fresh(),
        membership: None,
        cites: &[],
        voice: None,
    };
    let room = named::found_room(dir, a, &founding).await.map(|r| {
        let (members, duties) = listed(&r.drafted.draft);
        let holder = duties["moderate"][0].clone();
        assert_eq!(members, [a.iss.clone(), holder.clone()].into());
        (holder, r.names)
    });
    out.push(("found_room", room));

    let proposal = Proposal {
        kind,
        group: &w.group,
        head: &w.head.0,
        role: None,
        asserted_at_ms: T0,
        expires_at_ms: T0 + DAY_MS,
        voice,
        voice_entries,
    };
    let asked = named::propose_member(dir, a, k, &proposal).await;
    out.push(("propose_member", asked.map(|r| (sub(&r.drafted), r.names))));

    let change = Change {
        kind,
        group: &w.group,
        member: k,
        head: &w.head.0,
        further_heads: &[],
        effective_at_ms: T0,
        asserted_at_ms: T0,
        voice,
        voice_entries,
    };
    let lets_in = named::counted_widening(dir, a, &change, &[7; 32], None, T0).await;
    let lets_in = lets_in.map(|r| {
        assert_eq!(stated(&r.drafted, "member"), sub(&r.drafted));
        (sub(&r.drafted), r.names)
    });
    out.push(("counted_widening", lets_in));

    let was = [&w.ra, &w.rb, &w.rc].map(|q| q.pen.iss.clone());
    let members: Vec<RosterMember> = (was.iter().cloned().chain([k.to_owned()]))
        .map(|key| RosterMember {
            key,
            joined_at_ms: 1_000,
            role: None,
        })
        .collect();
    let change = RecordChange {
        head_statement: &w.founding_st,
        members: &members,
        name: None,
        consensus_protocol: None,
        asserted_at_ms: T0,
        voice,
        voice_entries,
        mls: None,
        past: &[],
    };
    let version = named::roster_version(dir, a, &change).await.map(|r| {
        let (mut members, _) = listed(&r.drafted);
        members.retain(|m| !was.contains(m));
        (members.into_iter().next().expect("the new one"), r.names)
    });
    out.push(("roster_version", version));

    let conferral = DutyConferral {
        delegate: k,
        duty: "moderate",
        valid_until_ms: None,
        room: &w.group,
        head: &w.head.0,
        asserted_at_ms: T0,
        voice_entries,
    };
    let duty = named::duty_conferral(dir, a, &conferral).await;
    out.push(("duty_conferral", duty.map(|r| (sub(&r.drafted), r.names))));

    let election = Election {
        id: [5; 32],
        names: vec![w.head],
    };
    let act = ElectionAct {
        group: &w.group,
        election: &election,
        voice,
        asserted_at_ms: T0,
    };
    let counted = Counted {
        heads: &[w.head],
        set: &[RowId([6; 32])],
        cites: &[],
    };
    let won = named::election_acceptance(dir, &key.pen, &act, &counted).await;
    let won = won.map(|r| {
        assert_eq!(stated(&r.drafted, "author"), sub(&r.drafted));
        (sub(&r.drafted), r.names)
    });
    out.push(("elections::acceptance", won));
    out
}

/// A device is written as its person, and every producer says so. A first key, and a key on no
/// list, is written as given: what the producers without a store draft.
async fn a_device_is_named_by_its_person(dsn: &str) {
    let w = world(dsn).await;
    let phone = person(dsn).await;
    adds(&w, &w.x, &phone, true).await;
    let person_of_it = w.x.pen.iss.clone();
    let told = BTreeMap::from([(phone.pen.iss.clone(), person_of_it.clone())]);
    for (which, got) in each_producer(&w, &phone).await {
        let got = got.unwrap_or_else(|e| panic!("{which}: {e}"));
        assert_eq!(got, (person_of_it.clone(), told.clone()), "{which}");
    }
    let stranger = person(dsn).await;
    for key in [&w.x, &stranger] {
        for (which, got) in each_producer(&w, key).await {
            let got = got.unwrap_or_else(|e| panic!("{which}: {e}"));
            assert_eq!(got, (key.pen.iss.clone(), BTreeMap::new()), "{which}");
        }
    }
    let conferral = DutyConferral {
        delegate: &w.rb.pen.iss,
        duty: "moderate",
        valid_until_ms: None,
        room: &w.group,
        head: &w.head.0,
        asserted_at_ms: T0,
        voice_entries: VoiceEntries::NoneCited,
    };
    let dir = w.engine().federation_directory();
    let over_a_store = named::duty_conferral(dir.as_ref(), &w.ra.pen, &conferral).await;
    let without = produce::duty_conferral(&w.ra.pen, &conferral).expect("a conferral");
    assert_eq!(
        over_a_store.expect("a conferral").drafted.payload,
        without.payload
    );
}

/// An addition that lacks the key's own yes is a proposal, and the key is on no list: it is written
/// as itself. With the yes there, as its person.
async fn a_key_whose_addition_is_open(dsn: &str) {
    let w = world(dsn).await;
    let phone = person(dsn).await;
    let (_, add) = adds(&w, &w.x, &phone, false).await;
    for (which, got) in each_producer(&w, &phone).await {
        let got = got.unwrap_or_else(|e| panic!("{which}: {e}"));
        assert_eq!(got, (phone.pen.iss.clone(), BTreeMap::new()), "{which}");
    }
    let yes = further_voice(&add, &phone.pen).expect("a voice");
    w.put(&sign(&phone, &yes).await, "the key's own yes").await;
    for (which, got) in each_producer(&w, &phone).await {
        let (name, _) = got.unwrap_or_else(|e| panic!("{which}: {e}"));
        assert_eq!(name, w.x.pen.iss, "{which}");
    }
}

/// An addition that names an older head of the list than its own past has does not conclude: every
/// producer waits. So it is for any key that the row adds, B's first key too, which B did not sign.
async fn an_addition_at_an_older_head(dsn: &str) {
    for of_b in [false, true] {
        let w = world(dsn).await;
        let (first, phone) = (person(dsn).await, person(dsn).await);
        let (on, _) = adds(&w, &w.x, &first, true).await;
        let key = if of_b { &w.rb } else { &phone };
        let head = RowId::of_statement(&w.x.record).expect("row id");
        let cites = [on.0];
        let add = Occurrence {
            cites: &cites,
            ..add_at(&w.x, &head, key, T0 + 10)
        };
        let add = sign(&w.x, &occurrence(&w.x.pen, &add).expect("an add")).await;
        w.put(&add, "an add at an older head").await;
        for (which, got) in each_producer(&w, key).await {
            let e = match got {
                Err(e) => e,
                Ok(name) => panic!("{which}, B's key {of_b}: {name:?}"),
            };
            let waits = matches!(&e, NameError::Waits(k) if *k == key.pen.iss);
            assert!(waits, "{which}, B's key {of_b}: {e}");
            assert!(e.is_wait() && e.token() == Some("seat_name_waits"));
        }
    }
}

/// The row that adds the key is held, and the record of the key that it names is not: every
/// producer waits, and names the person once the record is there.
async fn a_key_whose_adding_row_lacks_a_row(dsn: &str) {
    let w = world(dsn).await;
    let phone = person(dsn).await;
    let rec = key_record(&KeyRecord {
        key: &phone.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&w.x.pen.iss),
    });
    let rec = sign(&phone, &rec.expect("a record")).await;
    let cites = [RowId::of_statement(&rec).expect("row id").0];
    let head = RowId::of_statement(&w.x.record).expect("row id");
    let add = Occurrence {
        cites: &cites,
        ..add_at(&w.x, &head, &phone, T0)
    };
    let add = sign(&w.x, &occurrence(&w.x.pen, &add).expect("an add")).await;
    w.put(&add, "an add").await;
    for (which, got) in each_producer(&w, &phone).await {
        let e = got.expect_err(which);
        assert!(
            matches!(&e, NameError::Waits(k) if *k == phone.pen.iss),
            "{which}: {e}"
        );
    }
    w.put(&rec, "a device's record").await;
    let yes = further_voice(&add, &phone.pen).expect("a voice");
    w.put(&sign(&phone, &yes).await, "the key's own yes").await;
    for (which, got) in each_producer(&w, &phone).await {
        let (name, _) = got.unwrap_or_else(|e| panic!("{which}: {e}"));
        assert_eq!(name, w.x.pen.iss, "{which}");
    }
}

/// Two persons have the key on their lists: no producer writes it.
async fn a_key_on_two_lists(dsn: &str) {
    let w = world(dsn).await;
    let phone = person(dsn).await;
    adds(&w, &w.x, &phone, true).await;
    adds(&w, &w.rb, &phone, true).await;
    for (which, got) in each_producer(&w, &phone).await {
        let e = got.expect_err(which);
        let two = matches!(&e, NameError::TwoPersons(k) if *k == phone.pen.iss);
        assert!(two, "{which}: {e}");
        assert!(!e.is_wait() && e.token() == Some("seat_name_of_two_persons"));
    }
}

/// X is invited by the name of their phone, accepts with it under its own name, and is let in by
/// that name again: X sits in the room.
async fn a_person_is_let_in_by_their_device(dsn: &str) {
    let w = world(dsn).await;
    let phone = person(dsn).await;
    adds(&w, &w.x, &phone, true).await;
    let (kind, voice) = (GroupKind::Community, RoomVoice::Public);
    let voice_entries = VoiceEntries::NoneCited;
    let (a, b, c, k) = (&w.ra, &w.rb, &w.rc, phone.pen.iss.as_str());
    let proposal = Proposal {
        kind,
        group: &w.group,
        head: &w.head.0,
        role: None,
        asserted_at_ms: T0,
        expires_at_ms: T0 + DAY_MS,
        voice,
        voice_entries,
    };
    let dir = w.engine().federation_directory();
    let dir = dir.as_ref();
    let ask = named::propose_member(dir, &a.pen, k, &proposal).await;
    let ask = sign(a, &ask.expect("a proposal").drafted).await;
    let ask = w.put(&ask, "a proposal").await;
    let yes = accept_invitation(
        &phone.pen,
        kind,
        &w.group,
        &ask.0,
        None,
        &voice,
        &[],
        T0 + 10,
    );
    let yes = sign(&phone, &yes.expect("an acceptance")).await;
    let yes = w.put(&yes, "an acceptance").await;
    let change = Change {
        kind,
        group: &w.group,
        member: k,
        head: &w.head.0,
        further_heads: &[],
        effective_at_ms: T0 + 20,
        asserted_at_ms: T0 + 20,
        voice,
        voice_entries,
    };
    let lets_in = named::counted_widening(dir, &a.pen, &change, &yes.0, None, T0 + 20).await;
    let lets_in = sign(a, &lets_in.expect("a widening").drafted).await;
    w.put(&lets_in, "a widening").await;
    let too = further_voice(&lets_in, &b.pen).expect("a voice");
    w.put(&sign(b, &too).await, "a second voice").await;
    let all = [a, b, c, &w.x].map(|q| q.pen.iss.clone());
    assert_eq!(w.room().await.expect("the room"), all.into());
}

/// A device that is off the list before the seat is given is written as itself.
async fn a_device_taken_off_has_its_own_name(dsn: &str) {
    let w = world(dsn).await;
    let phone = person(dsn).await;
    let (on, _) = adds(&w, &w.x, &phone, true).await;
    let dir = w.engine().federation_directory();
    let name = name_to_write(dir.as_ref(), &phone.pen.iss).await;
    assert_eq!(name.expect("a name"), w.x.pen.iss);
    takes_off(&w, &w.x, &phone, &on, &[w.head.0], T0 + 10).await;
    for (which, got) in each_producer(&w, &phone).await {
        let got = got.unwrap_or_else(|e| panic!("{which}: {e}"));
        assert_eq!(got, (phone.pen.iss.clone(), BTreeMap::new()), "{which}");
    }
}

/// A room whose founding names A's tablet as its moderator. A acts from that seat with their first
/// key, with the tablet and with a third device. Once the tablet is off the list, its own act is
/// nobody's, and A's other keys go on.
async fn a_seat_that_names_a_device(dsn: &str) {
    for off in [false, true] {
        let mut w = world(dsn).await;
        let (tablet, third) = (person(dsn).await, person(dsn).await);
        let (on, _) = adds(&w, &w.ra, &tablet, true).await;
        let (b, c) = (&w.rb, &w.rc);
        let all = founders(&[&tablet.pen.iss, &b.pen.iss, &c.pen.iss]);
        let holder = [tablet.pen.iss.as_str()];
        let duties: [(&str, &[&str]); 2] = [("moderate", &holder), ("slash", &holder)];
        let founding = Founding {
            kind: GroupKind::Community,
            name: "a seat with a device's name",
            founders: &all,
            duty_holders: &duties,
            consensus_protocol: "majority",
            founded_at_ms: 3_000,
            nonce: &fresh(),
            membership: None,
            cites: &[on.0],
            voice: None,
        };
        let room = produce::found_room(&tablet.pen, &founding).expect("a room");
        let first = sign(&tablet, &room.draft).await;
        let seat = w.put(&first, "the founding").await;
        for q in [b, c] {
            let yes = further_voice(&first, &q.pen).expect("a voice");
            w.put(&sign(q, &yes).await, "a founder's voice").await;
        }
        (w.group, w.head) = (room.group, seat);

        // the third device comes on beside the seat
        let mut list = add_third(&w, &w.ra, &tablet, &third, &on).await;
        if off {
            list = takes_off(&w, &w.ra, &tablet, &list, &[seat.0], T0 + 20).await;
        }
        let dir = w.engine().federation_directory();
        let gid = group_id32(&w.group).expect("group id");
        // each at an instant of its own: one payload is one row, whoever signs it
        for (at, what, who, stands) in [
            (T0 + 40, "the first key", &w.ra, true),
            (T0 + 41, "the device the seat names", &tablet, !off),
            (T0 + 42, "a third device", &third, true),
        ] {
            let as_a = Pen {
                kid: who.pen.kid,
                iss: w.ra.pen.iss.clone(),
            };
            let act = quarantine_withhold(&as_a, &w.act(at), &w.rc.pen.iss);
            let act = act.expect("an act");
            // it has the list as it stands now in its past
            let act = uw::redraft(&as_a, &act, &w.rc.pen.iss, "scores", QUARANTINE, |m| {
                uw::with_also_cites(m, &[list.0]);
            });
            let st = sign(who, &act).await;
            let act = w.put(&st, what).await;
            let said = lone_act_in_force(dir.as_ref(), &gid, &act).await;
            let said = said.unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(said, stands, "{what}, the device taken off: {off}");
        }
    }
}

const QUARANTINE: &str = "quarantine:.state";

/// A third device of `of`, agreed by both keys of the list whose head is `on`.
async fn add_third(w: &World, of: &Person, with: &Person, dev: &Person, on: &RowId) -> RowId {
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
    let cites = [w.put(&rec, "a third device's record").await.0];
    let add = Occurrence {
        cites: &cites,
        ..add_at(of, on, dev, T0 + 10)
    };
    let add = sign(of, &occurrence(&of.pen, &add).expect("an add")).await;
    let id = w.put(&add, "an add").await;
    let as_of = Pen {
        kid: with.pen.kid,
        iss: of.pen.iss.clone(),
    };
    for (who, pen) in [(with, &as_of), (dev, &dev.pen)] {
        let yes = further_voice(&add, pen).expect("a voice");
        w.put(&sign(who, &yes).await, "a voice on the add").await;
    }
    id
}

both!(
    sqlite_a_device_is_named_by_its_person,
    postgres_a_device_is_named_by_its_person,
    a_device_is_named_by_its_person
);
both!(
    sqlite_a_key_whose_addition_is_open,
    postgres_a_key_whose_addition_is_open,
    a_key_whose_addition_is_open
);
both!(
    sqlite_an_addition_at_an_older_head,
    postgres_an_addition_at_an_older_head,
    an_addition_at_an_older_head
);
both!(
    sqlite_a_key_whose_adding_row_lacks_a_row,
    postgres_a_key_whose_adding_row_lacks_a_row,
    a_key_whose_adding_row_lacks_a_row
);
both!(
    sqlite_a_key_on_two_lists,
    postgres_a_key_on_two_lists,
    a_key_on_two_lists
);
both!(
    sqlite_a_person_is_let_in_by_their_device,
    postgres_a_person_is_let_in_by_their_device,
    a_person_is_let_in_by_their_device
);
both!(
    sqlite_a_device_taken_off_has_its_own_name,
    postgres_a_device_taken_off_has_its_own_name,
    a_device_taken_off_has_its_own_name
);
both!(
    sqlite_a_seat_that_names_a_device,
    postgres_a_seat_that_names_a_device,
    a_seat_that_names_a_device
);
