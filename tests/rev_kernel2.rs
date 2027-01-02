//! Scenes of the reviewer: they print what is read, and assert nothing but that it reads.
#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::moderation::{
    act_standing, content_class_flag, content_class_flags, lone_act_in_force, members_vote,
    moderation_ballot, objection_raised, quarantine_withhold, report_state, Flag,
};
use ciris_persist::ask::produce::{
    claim_withdraw, content_row, evict_device, found_room, further_voice, key_record, occurrence,
    revoke_key, ContentFacts, Eviction, Founder, Founding, GrantPlacement, GroupKind, KeyRecord,
    KeyRevocation, Occurrence, Pen, RoomVoice,
};
use ciris_persist::ask::seats::{group_id32, GroupId32};
use ciris_persist::federation::edition2::emit::{family_of_dimension, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_verify_core::cde::Value;
use uw::{add_at, fresh, now_ms, person, sign, world, Person, World, T0};

fn pen(who: &Person, whom: &Person) -> Pen {
    Pen {
        kid: who.pen.kid,
        iss: whom.pen.iss.clone(),
    }
}

fn gid(w: &World) -> GroupId32 {
    group_id32(&w.group).expect("a group id")
}

fn id(st: &[u8]) -> RowId {
    RowId::of_statement(st).expect("row id")
}

fn now() -> u64 {
    u64::try_from(now_ms()).expect("a time")
}

/// The letter of a key.
fn who(w: &World, dev: &Person, k: &str) -> &'static str {
    for (n, p) in [
        ("A", &w.ra),
        ("B", &w.rb),
        ("C", &w.rc),
        ("P", &w.p.a),
        ("P2", &w.p.b),
        ("DEV", dev),
    ] {
        if p.pen.iss == k {
            return n;
        }
    }
    "?"
}

/// A, B, C and P found a room that A moderates.
async fn room(dsn: &str) -> World {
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

/// The door's answer, never a stop.
async fn tries(w: &World, st: &[u8], what: &str) -> RowId {
    if let Err(e) = w.engine().put_edition2_statement(st, None).await {
        println!("   DOOR {what}: {e:?}");
    }
    id(st)
}

async fn record(of: &Person, dev: &Person) -> Vec<u8> {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&of.pen.iss),
    });
    sign(dev, &rec.expect("a record")).await
}

async fn adds(w: &World, of: &Person, dev: &Person, head: &RowId, at: u64) -> RowId {
    let rec = record(of, dev).await;
    let cites = [tries(w, &rec, "the record").await.0];
    let add = Occurrence {
        cites: &cites,
        ..add_at(of, head, dev, at)
    };
    let add = sign(of, &occurrence(&of.pen, &add).expect("an add")).await;
    let on = tries(w, &add, "the add").await;
    let yes = further_voice(&add, &dev.pen).expect("a voice");
    tries(w, &sign(dev, &yes).await, "the device agrees").await;
    on
}

/// `by` take `off` from the list of `of`.
async fn off(
    w: &World,
    of: &Person,
    by: &[&Person],
    gone: &Person,
    head: &RowId,
    cites: &[RowId],
    at: u64,
) -> RowId {
    let cites: Vec<[u8; 32]> = cites.iter().map(|r| r.0).collect();
    let d = Eviction {
        placement: GrantPlacement::SelfScope,
        identity_key_id: &of.pen.iss,
        occurrence_key_id: &gone.pen.iss,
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
    let d = evict_device(&pen(by[0], of), &d).expect("a removal");
    let st = sign(by[0], &d).await;
    let row = tries(w, &st, "a removal").await;
    for q in &by[1..] {
        let yes = further_voice(&st, &pen(q, of)).expect("a voice");
        tries(w, &sign(q, &yes).await, "a removal's second voice").await;
    }
    row
}

const SHAPES: [&str; 13] = [
    "listed, no removal",
    "listed after the row (record held before)",
    "listed after the row (record after too)",
    "removed, knows the row",
    "removed beside the row",
    "signed while off, added again",
    "removed (knows), added again",
    "has a name of its own first, then listed",
    "has a name of its own first, never listed",
    "first key taken off by the device",
    "the device's own revocation, knows the row",
    "the device's own revocation beside the row",
    "the device withdraws its key record",
];

/// The life of `dev`, a device of `of`, around the row that `make` drafts for it.
async fn life(
    w: &World,
    of: &Person,
    dev: &Person,
    shape: usize,
    own: bool,
    t: u64,
    make: &dyn Fn(&Pen, u64) -> Draft,
) -> RowId {
    let first = id(&of.record);
    let p = if own { pen(dev, dev) } else { pen(dev, of) };
    let st = sign(dev, &make(&p, t)).await;
    let says = async || tries(w, &st, "the row").await;
    let revokes = async |cites: &[RowId]| {
        let cites: Vec<[u8; 32]> = cites.iter().map(|r| r.0).collect();
        let d = revoke_key(
            &pen(dev, dev),
            &KeyRevocation {
                revoked_key: &dev.pen.iss,
                revoked_after_ms: None,
                placement: GrantPlacement::Federation,
                cites: &cites,
                trusted_through: &[],
                asserted_at_ms: t + 1,
            },
        );
        tries(
            w,
            &sign(dev, &d.expect("a revocation")).await,
            "a revocation",
        )
        .await
    };
    match shape {
        0 => {
            adds(w, of, dev, &first, T0).await;
            says().await
        }
        1 => {
            tries(w, &record(of, dev).await, "the record").await;
            let r = says().await;
            adds(w, of, dev, &first, t + 1).await;
            r
        }
        2 => {
            let r = says().await;
            adds(w, of, dev, &first, t + 1).await;
            says().await;
            r
        }
        3 | 4 => {
            let on = adds(w, of, dev, &first, T0).await;
            let r = says().await;
            let knows = if shape == 3 { r } else { on };
            off(w, of, &[of, dev], dev, &on, &[knows], t + 1).await;
            r
        }
        5 => {
            let on = adds(w, of, dev, &first, T0).await;
            let gone = off(w, of, &[of, dev], dev, &on, &[on], T0 + 10).await;
            let r = says().await;
            adds(w, of, dev, &gone, t + 1).await;
            r
        }
        6 => {
            let on = adds(w, of, dev, &first, T0).await;
            let r = says().await;
            let gone = off(w, of, &[of, dev], dev, &on, &[r], t + 1).await;
            adds(w, of, dev, &gone, t + 2).await;
            r
        }
        7 | 8 => {
            tries(w, &dev.record, "its own first record").await;
            let r = says().await;
            if shape == 7 {
                adds(w, of, dev, &first, t + 1).await;
            }
            r
        }
        9 => {
            let on = adds(w, of, dev, &first, T0).await;
            let r = says().await;
            off(w, of, &[dev, of], of, &on, &[r, w.head], t + 1).await;
            r
        }
        10 | 11 => {
            adds(w, of, dev, &first, T0).await;
            let r = says().await;
            let knows = [r];
            revokes(if shape == 10 { &knows } else { &[] }).await;
            r
        }
        _ => {
            adds(w, of, dev, &first, T0).await;
            let r = says().await;
            let rec = record(of, dev).await;
            match claim_withdraw(&pen(dev, of), &rec, None, t + 1) {
                Ok(d) => {
                    tries(w, &sign(dev, &d).await, "the record's withdrawal").await;
                }
                Err(e) => println!("   DRAFT the record's withdrawal: {e:?}"),
            }
            r
        }
    }
}

async fn message(w: &World, by: &Person, t: u64) -> RowId {
    let words = Value::Map(vec![(Value::Text("n".into()), Value::Uint(1))]);
    let facts = ContentFacts {
        kind: GroupKind::Community,
        group: &w.group,
        head: &w.head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice: RoomVoice::Public,
        asserted_at_ms: t,
    };
    let said = content_row(&by.pen, "chat:message:v1", &words, &facts).expect("a message");
    w.put(&sign(by, &said.draft).await, "a message").await
}

fn flag_of(w: &World, p: &Pen, item: &RowId, author: &Person, class: &str, t: u64) -> Draft {
    let f = Flag {
        item: &item.0,
        after: &[],
        author: &author.pen.iss,
        class,
    };
    content_class_flag(p, &w.act(t), &f).expect("a flag")
}

async fn says_act(w: &World, dev: &Person, act: &RowId, what: &str) {
    let dir = w.engine().federation_directory();
    match act_standing(dir.as_ref(), &gid(w), act, now_ms() + 50).await {
        Ok(st) => {
            let no: Vec<String> = st
                .objections
                .iter()
                .map(|o| format!("{}:{}", who(w, dev, &o.member), o.counts))
                .collect();
            let mut un: Vec<&str> = st.missing.unheard.iter().map(|k| who(w, dev, k)).collect();
            un.sort_unstable();
            println!(
                "SAW {what}: author {}, in force {}, {:?}, members {}, needed {}, unheard {un:?}, objections {no:?}",
                who(w, dev, &st.author),
                st.in_force,
                st.standing,
                st.members.len(),
                st.missing.needed
            );
        }
        Err(e) => println!("SAW {what}: ERR {e:?}"),
    }
}

/// Every kind of row by a device, for every life of it.
async fn lives(dsn: &str) {
    for (shape, name) in SHAPES.iter().enumerate() {
        for own in [false, true] {
            let tag = format!("{shape:2} {name}; own name {own}");

            // A's tablet quarantines C.
            let w = room(dsn).await;
            let dev = person(dsn).await;
            let c = w.rc.pen.iss.clone();
            let t = now();
            let make = |p: &Pen, at| quarantine_withhold(p, &w.act(at), &c).expect("an act");
            let act = life(&w, &w.ra, &dev, shape, own, t, &make).await;
            says_act(&w, &dev, &act, &format!("ACT {tag}")).await;
            let no = objection_raised(&w.rb.pen, &w.act(t + 5), &act.0, None).expect("no");
            tries(&w, &sign(&w.rb, &no).await, "B's no").await;
            says_act(&w, &dev, &act, &format!("ACT+B {tag}")).await;

            // B's phone objects to A's act; then C does.
            let w = room(dsn).await;
            let dev = person(dsn).await;
            let t = now();
            let act = quarantine_withhold(&w.ra.pen, &w.act(t), &w.rc.pen.iss).expect("an act");
            let act = w.put(&sign(&w.ra, &act).await, "the act").await;
            let make = |p: &Pen, at| objection_raised(p, &w.act(at), &act.0, None).expect("no");
            life(&w, &w.rb, &dev, shape, own, t + 1, &make).await;
            says_act(&w, &dev, &act, &format!("OBJ {tag}")).await;
            let no = objection_raised(&w.rb.pen, &w.act(t + 9), &act.0, None).expect("no");
            tries(&w, &sign(&w.rb, &no).await, "B's no").await;
            says_act(&w, &dev, &act, &format!("OBJ+B {tag}")).await;

            // C reports P's message. B's phone votes; then B's first key votes too.
            for first_votes in [false, true] {
                let w = room(dsn).await;
                let dev = person(dsn).await;
                let dir = w.engine().federation_directory();
                let t = now();
                let item = message(&w, &w.p.a, t).await;
                let f = flag_of(&w, &w.rc.pen, &item, &w.p.a, "reported", t + 1);
                let report = w.put(&sign(&w.rc, &f).await, "a report").await;
                if first_votes {
                    let b = moderation_ballot(&w.rb.pen, &w.act(t + 2), &report.0, "for");
                    tries(&w, &sign(&w.rb, &b.expect("b")).await, "B votes for").await;
                }
                let make = |p: &Pen, at| {
                    moderation_ballot(p, &w.act(at), &report.0, "against").expect("a ballot")
                };
                life(&w, &w.rb, &dev, shape, own, t + 3, &make).await;
                let v = members_vote(dir.as_ref(), &gid(&w), &report).await;
                let c = moderation_ballot(&w.rc.pen, &w.act(t + 9), &report.0, "against");
                tries(&w, &sign(&w.rc, &c.expect("b")).await, "C votes against").await;
                let v2 = members_vote(dir.as_ref(), &gid(&w), &report).await;
                println!("SAW BALLOT {tag}; B's first key votes for {first_votes}: {v:?}; with C against: {v2:?}");
            }

            // B's phone reports P's message, and A's tablet withholds it.
            for (holder, class) in [(false, "reported"), (true, "infohazard")] {
                let w = room(dsn).await;
                let dev = person(dsn).await;
                let dir = w.engine().federation_directory();
                let t = now();
                let item = message(&w, &w.p.a, t).await;
                let of = if holder { &w.ra } else { &w.rb };
                let make = |p: &Pen, at| flag_of(&w, p, &item, &w.p.a, class, at);
                let f = life(&w, of, &dev, shape, own, t + 1, &make).await;
                let fl = content_class_flags(dir.as_ref(), &gid(&w), &item).await;
                let fl = fl.map(|x| {
                    let of: Vec<(bool, bool)> = x
                        .flags
                        .iter()
                        .map(|f| (f.by_moderator, f.by_member))
                        .collect();
                    (of, x.waiting.len())
                });
                let rs = report_state(dir.as_ref(), &gid(&w), &f, None, now_ms() + 50).await;
                let week = now_ms() + 8 * 86_400_000;
                let later = report_state(dir.as_ref(), &gid(&w), &f, None, week).await;
                let lone = lone_act_in_force(dir.as_ref(), &gid(&w), &f).await;
                println!("SAW FLAG {class} {tag}: (moderator, member)/waiting {fl:?}; state {rs:?}; a week later {later:?}; lone act in force {lone:?}");
            }
        }
    }
}

both!(sqlite_lives, postgres_lives, lives);

/// A withhold by A's tablet, which is then taken off; A's first key takes the withhold back; B
/// objects before or after that.
async fn taken_back(dsn: &str) {
    for gone in [0, 1, 2] {
        for objects_after in [false, true] {
            for quarantine in [false, true] {
                let w = room(dsn).await;
                let dev = person(dsn).await;
                let t = now();
                let item = message(&w, &w.p.a, t).await;
                let on = adds(&w, &w.ra, &dev, &id(&w.ra.record), T0).await;
                let p = pen(&dev, &w.ra);
                let d = if quarantine {
                    quarantine_withhold(&p, &w.act(t + 1), &w.rc.pen.iss).expect("an act")
                } else {
                    flag_of(&w, &p, &item, &w.p.a, "infohazard", t + 1)
                };
                let st = sign(&dev, &d).await;
                let act = w.put(&st, "the act").await;
                if gone > 0 {
                    let knows = if gone == 1 { act } else { on };
                    off(&w, &w.ra, &[&w.ra, &dev], &dev, &on, &[knows], t + 2).await;
                }
                let tag = format!("gone {gone} (1 knows, 2 beside), objects after {objects_after}, quarantine {quarantine}");
                let back = claim_withdraw(&w.ra.pen, &st, None, t + 3).expect("a withdrawal");
                let back = sign(&w.ra, &back).await;
                for who_objects in [&w.rb, &w.rc] {
                    if objects_after {
                        break;
                    }
                    let no = objection_raised(&who_objects.pen, &w.act(t + 3), &act.0, None);
                    tries(&w, &sign(who_objects, &no.expect("no")).await, "no").await;
                }
                let back = tries(&w, &back, "the withdrawal").await;
                says_act(&w, &dev, &act, &format!("BACK {tag}")).await;
                if objects_after {
                    // the objections cite the withdrawal
                    for q in [&w.rb, &w.rc] {
                        let no = objection_raised(&q.pen, &w.act(t + 5), &act.0, None).expect("no");
                        let fam = family_of_dimension("objection:raised:v1").expect("a family");
                        let no = uw::redraft(&q.pen, &no, &q.pen.iss, "scores", &fam, |m| {
                            uw::with_also_cites(m, &[back.0]);
                        });
                        tries(&w, &sign(q, &no).await, "a late no").await;
                    }
                }
                says_act(&w, &dev, &act, &format!("BACK+NO {tag}")).await;
                let dir = w.engine().federation_directory();
                let lone = lone_act_in_force(dir.as_ref(), &gid(&w), &act).await;
                println!("SAW BACK {tag}: lone act in force {lone:?}");
                if !quarantine {
                    let rs = report_state(dir.as_ref(), &gid(&w), &act, None, now_ms() + 50).await;
                    println!("SAW BACK {tag}: state {rs:?}");
                }
            }
        }
    }
}

both!(sqlite_taken_back, postgres_taken_back, taken_back);
