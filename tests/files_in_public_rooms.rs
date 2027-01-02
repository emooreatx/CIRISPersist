//! **What a person writes in a public room, with a device list and without one** (CC 3.1.3.3,
//! CC 3.3.13, CC 5.3; `ask::produce::RoomVoice`). Whoever has a list names its head on their rows;
//! anybody else names none. Files, edits, withdrawals, receipts and proofs of a place are written,
//! kept and read for both, also about a row of the other kind.
//!
//! A, B and C found the room. B has a second device and with it a list; C has none.
#![cfg(feature = "sqlite")]

#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;

use ciris_persist::ask::blobs::file_row_of;
use ciris_persist::ask::produce::{
    chunk_custody_ack, content_edit, content_recant, content_row, content_withdraw, custody_ack,
    file_row, key_record, location_proof, location_proof_withdraw, occurrence, ContentFacts,
    FileAddress, FileBody, GroupKind, KeyRecord, LocationPlacement, LocationProofFacts, Occurrence,
    Pen, Receipt, Retraction, RoomVoice, SignerVoice,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::person_keys;
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::PRow;
use ciris_verify_core::cde::Value;
use sha2::Digest as _;
use uw::{add_at, assert_proven, person, sign, world, Person, World, T0};

/// Who signs, in whose name, and what of their list the row names.
struct Writer<'a> {
    key: &'a Person,
    pen: Pen,
    list: Option<SignerVoice>,
}

impl Writer<'_> {
    fn voice(&self) -> RoomVoice<'_> {
        match &self.list {
            Some(list) => list.room_voice(),
            None => RoomVoice::Public,
        }
    }

    async fn puts(&self, w: &World, d: &Draft, what: &str) -> (Vec<u8>, RowId) {
        let st = sign(self.key, d).await;
        let row = w.put(&st, what).await;
        assert_proven(w.engine(), &st, what).await;
        (st, row)
    }
}

async fn read(w: &World, row: &RowId) -> Box<PRow> {
    let dir = w.engine().federation_directory();
    match load_row(dir.as_ref(), row).await.expect("read") {
        Loaded::Row(r) => r,
        other => panic!("not a row: {other:?}"),
    }
}

/// Whether the held row is taken back.
async fn is_back(w: &World, row: &RowId) -> bool {
    let dir = w.engine().federation_directory();
    let r = read(w, row).await;
    let back = withdrawn_held(dir.as_ref(), &r).await.expect("read");
    !matches!(back, Ok(None))
}

/// `dev` is put on the list of `p`, whose first record is their list's head.
async fn second_device(w: &World, p: &Person, dev: &Person) {
    let rec = key_record(&KeyRecord {
        key: &dev.key,
        identity_types: &["user"],
        asserted_at_ms: 1_000,
        valid_until_ms: None,
        evidence: None,
        room: None,
        issuer: Some(&p.pen.iss),
    });
    let rec = sign(dev, &rec.expect("a record")).await;
    let cites = [w.put(&rec, "a device's record").await.0];
    let head = RowId::of_statement(&p.record).expect("row id");
    let add = Occurrence {
        cites: &cites,
        ..add_at(p, &head, dev, T0)
    };
    let st = sign(p, &occurrence(&p.pen, &add).expect("an add")).await;
    w.put(&st, "an add").await;
    let yes = ciris_persist::ask::produce::further_voice(&st, &dev.pen).expect("a voice");
    w.put(&sign(dev, &yes).await, "the device agrees").await;
    let dir = w.engine().federation_directory();
    let keys = person_keys(dir.as_ref(), &p.pen.iss).await.expect("a list");
    assert_eq!(keys.len(), 2);
}

async fn listed<'a>(w: &World, key: &'a Person, whom: &Person) -> Writer<'a> {
    let list = w.engine().mls_signer_voice(&key.pen.iss).await;
    Writer {
        key,
        pen: Pen {
            kid: key.pen.kid,
            iss: whom.pen.iss.clone(),
        },
        list: Some(list.expect("read").expect("a place on a list")),
    }
}

fn unlisted(key: &Person) -> Writer<'_> {
    Writer {
        key,
        pen: key.pen.clone(),
        list: None,
    }
}

const CLEAR: FileBody<'static> = FileBody::Public {
    format: "text/plain",
    name: "a.txt",
    codec: None,
};

fn sealed(minter: &str) -> FileBody<'_> {
    FileBody::Private {
        epoch: 1,
        minter,
        sealed: &[9; 24],
    }
}

fn facts<'a>(w: &'a World, voice: RoomVoice<'a>, at: u64) -> ContentFacts<'a> {
    ContentFacts {
        kind: GroupKind::Community,
        group: &w.group,
        head: &w.head.0,
        prev: None,
        further_prev: &[],
        answers: None,
        voice,
        asserted_at_ms: at,
    }
}

fn words(n: u64) -> Value {
    Value::Map(vec![(Value::Text("n".into()), Value::Uint(n))])
}

async fn everybody_writes(dsn: &str) {
    let w = world(dsn).await;
    let (b, c, phone, agent) = (&w.rb, &w.rc, person(dsn).await, person(dsn).await);
    let word = key_record_draft(&agent.key, &["agent"], T0, None, None).expect("a record");
    w.put(&sign(&agent, &word).await, "the agent's record")
        .await;
    // what B wrote before they had a list
    let early = unlisted(b);
    let d = content_row(
        &early.pen,
        "chat:message:v1",
        &words(1),
        &facts(&w, RoomVoice::Public, T0 - 10),
    );
    let (early_st, early_row) = early.puts(&w, &d.expect("a message").draft, "early").await;
    let at_room = LocationPlacement::Room {
        community_id: &w.group,
        voice: RoomVoice::Public,
    };
    let cell = h3o::LatLng::new(48.2, 16.4).expect("a place");
    let cell = cell.to_cell(h3o::Resolution::Seven).to_string();
    let proof = |placement, at| LocationProofFacts {
        cell_id: &cell,
        cell_resolution: 7,
        asserted_at_ms: at,
        valid_until_ms: None,
        placement,
    };
    let d = location_proof(&early.pen, &proof(at_room, T0 - 9)).expect("a proof");
    let (early_proof, early_proof_row) = early.puts(&w, &d, "an early proof").await;

    second_device(&w, b, &phone).await;
    let writers = [
        listed(&w, b, b).await,
        listed(&w, &phone, b).await,
        unlisted(c),
    ];
    let dir = w.engine().federation_directory();
    for (i, who) in writers.iter().enumerate() {
        let at = T0 + 1_000 * (i as u64 + 1);
        let small = format!("the file of writer {i}").into_bytes();
        let digest = |b: &[u8]| format!("sha256:{}", hex::encode(sha2::Sha256::digest(b)));
        let (of_small, of_large) = (digest(&small), digest(&[i as u8; 20_000]));
        let stream = format!("file-{}", hex::encode([i as u8 + 1; 32]));
        let mut files = Vec::new();
        for (n, (address, size, bytes)) in [
            (
                FileAddress::Digest(&of_small),
                small.len() as u64,
                Some(&small[..]),
            ),
            (FileAddress::Digest(&of_large), 20_000, None),
            (FileAddress::Stream(&stream), 45_000, None),
        ]
        .into_iter()
        .enumerate()
        {
            let f = facts(&w, who.voice(), at + n as u64);
            let d = file_row(&who.pen, address, size, bytes, &CLEAR, &f);
            let (st, row) = who.puts(&w, &d.expect("a file").draft, "a file").await;
            let of = file_row_of(dir.as_ref(), &row).await.expect("read");
            assert_eq!(of.expect("a file").size, size, "writer {i}, file {n}");
            files.push((st, row));
        }

        // a receipt by everybody: with a list, without one, and by an agent
        for (n, holder) in writers.iter().chain([&unlisted(&agent)]).enumerate() {
            let receipt = |file: &'_ (Vec<u8>, RowId)| {
                let r = Receipt {
                    file_statement: &file.0,
                    state: CustodyState::Here,
                    voice: holder.voice(),
                    asserted_at_ms: at + 10 + n as u64,
                };
                if file.1 == files[1].1 {
                    custody_ack(&holder.pen, &r)
                } else {
                    chunk_custody_ack(&holder.pen, &r, &[7; 32], 10_000)
                }
                .expect("a receipt")
            };
            for file in &files[1..] {
                let (_, ack) = holder.puts(&w, &receipt(file), "a receipt").await;
                let of = read(&w, &ack).await;
                assert_eq!(of.author.as_ref(), Some(&holder.pen.iss));
            }
        }

        // what one device wrote, every device of the author edits and takes back
        let theirs: Vec<&Writer<'_>> = (writers.iter())
            .filter(|x| x.pen.iss == who.pen.iss)
            .collect();
        for (n, by) in theirs.iter().enumerate() {
            let at = at + 100 + 10 * n as u64;
            let d = content_row(
                &who.pen,
                "chat:message:v1",
                &words(at),
                &facts(&w, who.voice(), at),
            );
            let (said, said_row) = who.puts(&w, &d.expect("one").draft, "a message").await;
            let f = facts(&w, by.voice(), at + 1);
            let d = content_edit(&by.pen, "chat:message:v1", &said, &words(at + 1), &f);
            let (_, edit) = by.puts(&w, &d.expect("an edit").draft, "an edit").await;
            assert_eq!(read(&w, &edit).await.row_type, "supersedes");
            let back = |st| Retraction {
                target_statement: st,
                head: &w.head.0,
                voice: by.voice(),
                asserted_at_ms: at + 2,
            };
            let d = content_withdraw(&by.pen, &back(&said)).expect("a withdrawal");
            assert!(!is_back(&w, &said_row).await);
            by.puts(&w, &d, "a withdrawal").await;
            assert!(is_back(&w, &said_row).await, "writer {i}, by {n}");
            content_recant(&by.pen, &back(&said)).expect("a recanting");
        }

        // a proof of a place, and its end
        let here = LocationPlacement::Room {
            community_id: &w.group,
            voice: who.voice(),
        };
        let d = location_proof(&who.pen, &proof(here, at + 200)).expect("a proof");
        let (st, row) = who.puts(&w, &d, "a proof").await;
        for by in &theirs {
            location_proof_withdraw(&by.pen, &st, by.voice(), at + 201).expect("its end");
        }
        let d = location_proof_withdraw(&who.pen, &st, who.voice(), at + 201).expect("its end");
        who.puts(&w, &d, "the end of a proof").await;
        assert!(is_back(&w, &row).await);
    }

    // B has a list by now, and is the author of what they wrote before it
    let now = &writers[1];
    let f = facts(&w, now.voice(), T0 + 9_000);
    let d = content_edit(&now.pen, "chat:message:v1", &early_st, &words(3), &f);
    now.puts(&w, &d.expect("an edit").draft, "an edit").await;
    let back = Retraction {
        target_statement: &early_st,
        head: &w.head.0,
        voice: now.voice(),
        asserted_at_ms: T0 + 9_001,
    };
    let d = content_withdraw(&now.pen, &back).expect("a withdrawal");
    now.puts(&w, &d, "a withdrawal").await;
    assert!(is_back(&w, &early_row).await);
    let d = location_proof_withdraw(&now.pen, &early_proof, now.voice(), T0 + 9_002);
    now.puts(&w, &d.expect("its end"), "the end of a proof")
        .await;
    assert!(is_back(&w, &early_proof_row).await);
}

/// What is surely wrong is not drafted.
async fn what_is_refused(dsn: &str) {
    let w = world(dsn).await;
    let (b, head) = (&w.rb, [5; 32]);
    let (key, list) = (RoomVoice::Private(&head), RoomVoice::Roster(&head, &[]));
    let small = b"bytes".to_vec();
    let digest = format!("sha256:{}", hex::encode(sha2::Sha256::digest(&small)));
    let file = |voice, body: &FileBody<'_>| {
        let f = facts(&w, voice, T0);
        let of = FileAddress::Digest(&digest);
        let d = file_row(&b.pen, of, small.len() as u64, Some(&small), body, &f);
        d.map_err(|e| e.to_string())
    };
    let shut = sealed(&b.pen.iss);
    assert!(file(key, &CLEAR).is_err(), "clear in a private room");
    assert!(file(RoomVoice::Public, &shut).is_err(), "sealed by nobody");
    for voice in [key, list] {
        file(voice, &shut).expect("sealed by a voice");
    }

    let st = |d: Draft| async move { sign(b, &d).await };
    let clear = st(file(RoomVoice::Public, &CLEAR).expect("one").draft).await;
    let shut = st(file(key, &shut).expect("one").draft).await;
    let of_the_sealed = Value::Map(vec![
        (Value::Text("epoch".into()), Value::Uint(1)),
        (Value::Text("sealed".into()), Value::Bytes(vec![1; 24])),
    ]);
    for (target, voice, body, is_drafted) in [
        (&clear, key, words(1), false),
        (&clear, list, words(1), true),
        (&clear, RoomVoice::Public, words(1), true),
        (&clear, RoomVoice::Public, of_the_sealed.clone(), false),
        (&shut, RoomVoice::Public, of_the_sealed.clone(), false),
        (&shut, key, words(1), false),
        (&shut, list, words(1), false),
        (&shut, key, of_the_sealed.clone(), true),
        (&shut, list, of_the_sealed.clone(), true),
    ] {
        let f = facts(&w, voice, T0 + 1);
        let edit = content_edit(&b.pen, "file:v1", target, &body, &f);
        let is_shut = target == &shut;
        match edit {
            Ok(_) => assert!(is_drafted, "{is_shut} {voice:?}"),
            Err(e) => assert!(
                !e.to_string().contains("privacy") || !is_drafted,
                "{is_shut} {voice:?}: {e}"
            ),
        }
        let back = Retraction {
            target_statement: target,
            head: &w.head.0,
            voice,
            asserted_at_ms: T0 + 2,
        };
        let fits = match voice {
            RoomVoice::Private(_) => is_shut,
            RoomVoice::Public => !is_shut,
            RoomVoice::Roster(..) => true,
        };
        assert_eq!(content_withdraw(&b.pen, &back).is_ok(), fits, "{voice:?}");
        let receipt = Receipt {
            file_statement: target,
            state: CustodyState::Here,
            voice,
            asserted_at_ms: T0 + 3,
        };
        let refused = custody_ack(&b.pen, &receipt).expect_err("its bytes are in its row");
        assert!(!refused.to_string().contains("privacy"), "{refused}");
    }
}

/// Who has a file is answered alike, whether or not its author names a device list.
async fn who_has_a_file(dsn: &str) {
    use ciris_persist::ask::blobs::may_receive_blob;
    use ciris_persist::present::k5::copy::{LinkFacts, Want};
    use ciris_persist::present::k5::planes::LinkShaping;
    let w = world(dsn).await;
    let (b, c) = (&w.rb, &w.rc);
    let (phone, node, me) = (person(dsn).await, person(dsn).await, person(dsn).await);
    for n in [&node, &me] {
        let word = key_record_draft(&n.key, &["node"], T0, None, None).expect("a record");
        w.put(&sign(n, &word).await, "a node's record").await;
    }
    second_device(&w, b, &phone).await;
    let dir = w.engine().federation_directory();
    let mut got = Vec::new();
    for (i, who) in [unlisted(c), listed(&w, b, b).await].iter().enumerate() {
        let sha: [u8; 32] = sha2::Sha256::digest([i as u8; 20_000]).into();
        let digest = format!("sha256:{}", hex::encode(sha));
        let f = facts(&w, who.voice(), T0 + 1 + i as u64);
        let d = file_row(
            &who.pen,
            FileAddress::Digest(&digest),
            20_000,
            None,
            &CLEAR,
            &f,
        );
        let (st, row) = who.puts(&w, &d.expect("a file").draft, "a file").await;
        let holder = unlisted(&node);
        let r = Receipt {
            file_statement: &st,
            state: CustodyState::Here,
            voice: holder.voice(),
            asserted_at_ms: T0 + 10,
        };
        let d = custody_ack(&holder.pen, &r).expect("a receipt");
        holder.puts(&w, &d, "a receipt").await;
        let link = LinkFacts {
            attributed: Some(node.pen.iss.clone()),
            key_matches_row: true,
            announced: false,
            shaping: LinkShaping::None,
            wants: Want::Bytes,
            whole_size: 20_000,
        };
        let has = w.engine().file_received_by(&row).await.expect("read");
        let may = may_receive_blob(dir.as_ref(), &me.pen.iss, &node.pen.iss, &sha, &link).await;
        got.push((format!("{has:?}"), format!("{may:?}")));
    }
    assert!(got[0].0.contains(&node.pen.iss), "{got:#?}");
    assert_eq!(got[0], got[1], "without a list, and with one");
}

/// A message of one device is taken back by the other, each in B's name or under its own.
async fn a_message_is_taken_back(dsn: &str) {
    let mut wrong = Vec::new();
    for (says, takes, said_as_itself, back_as_itself) in [
        (1, 0, false, true),
        (1, 0, true, false),
        (0, 1, false, true),
        (0, 1, true, true),
        (1, 1, false, true),
        (1, 1, true, false),
    ] {
        let w = world(dsn).await;
        let (b, phone) = (&w.rb, person(dsn).await);
        second_device(&w, b, &phone).await;
        let of_b = [b, &phone];
        let writer = |i: usize, as_itself: bool| {
            let mut who = unlisted(of_b[i]);
            if !as_itself {
                who.pen.iss.clone_from(&b.pen.iss);
            }
            who
        };
        let (who, by) = (writer(says, said_as_itself), writer(takes, back_as_itself));
        let f = facts(&w, RoomVoice::Public, T0 + 10);
        let d = content_row(&who.pen, "chat:message:v1", &words(1), &f);
        let st = sign(who.key, &d.expect("one").draft).await;
        let row = w.put(&st, "a message").await;
        let back = Retraction {
            target_statement: &st,
            head: &w.head.0,
            voice: RoomVoice::Public,
            asserted_at_ms: T0 + 20,
        };
        let what = format!("{says} {takes} {said_as_itself} {back_as_itself}");
        let d = match content_withdraw(&by.pen, &back) {
            Ok(d) => d,
            Err(e) => {
                wrong.push(format!("{what}: not drafted: {e}"));
                match ciris_persist::ask::produce::claim_withdraw(&by.pen, &st, None, T0 + 20) {
                    Ok(d) => d,
                    Err(_) => continue,
                }
            }
        };
        let st = sign(by.key, &d).await;
        if let Err(e) = w.engine().put_edition2_statement(&st, None).await {
            wrong.push(format!("{what}: not kept: {e}"));
        } else if !is_back(&w, &row).await {
            wrong.push(format!("{what}: no effect"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

both!(
    sqlite_a_message_is_taken_back,
    postgres_a_message_is_taken_back,
    a_message_is_taken_back
);
both!(
    sqlite_who_has_a_file,
    postgres_who_has_a_file,
    who_has_a_file
);
both!(
    sqlite_everybody_writes_in_a_public_room,
    postgres_everybody_writes_in_a_public_room,
    everybody_writes
);
both!(
    sqlite_what_is_surely_wrong_is_not_drafted,
    postgres_what_is_surely_wrong_is_not_drafted,
    what_is_refused
);
