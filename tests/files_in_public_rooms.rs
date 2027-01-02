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

use ciris_persist::ask::blobs::{file_row_of, may_offer_blob, may_receive_blob};
use ciris_persist::ask::chunks::{plan_file, Holders};
use ciris_persist::ask::produce::{
    chunk_custody_ack, content_edit, content_recant, content_row, content_withdraw, custody_ack,
    file_row, found_room, further_voice, key_record, location_proof, location_proof_withdraw,
    occurrence, owner_binding, BindingScope, ContentFacts, FileAddress, FileBody, Founder,
    Founding, GroupKind, KeyRecord, LocationPlacement, LocationProofFacts, Occurrence, Pen,
    Receipt, Retraction, RoomVoice, SignerVoice,
};
use ciris_persist::ask::rows::{load_row, Loaded};
use ciris_persist::ask::seats::person_keys;
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::custody_ack::CustodyState;
use ciris_persist::federation::edition2::emit::{key_record_draft, Draft};
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::present::k5::copy::{LinkFacts, Want};
use ciris_persist::present::k5::planes::LinkShaping;
use ciris_persist::present::PRow;
use ciris_verify_core::cde::Value;
use sha2::Digest as _;
use uw::{add_at, assert_proven, fresh, person, sign, world, Person, World, T0};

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

/// A node of `owner`'s.
async fn node_of(w: &World, dsn: &str, owner: &Person) -> Person {
    let node = person(dsn).await;
    let word = key_record_draft(&node.key, &["node"], T0, None, None).expect("a record");
    w.put(&sign(&node, &word).await, "a node's record").await;
    let scopes = ["infra:serve".to_owned()];
    let at = BindingScope::SelfScope;
    let d = owner_binding(&owner.pen, &node.pen.iss, &scopes, &at, T0).expect("a binding");
    let st = sign(owner, &d).await;
    w.put(&st, "its owner's word").await;
    let yes = further_voice(&st, &node.pen).expect("a voice");
    w.put(&sign(&node, &yes).await, "the node's word").await;
    node
}

fn sha(b: &[u8]) -> [u8; 32] {
    sha2::Sha256::digest(b).into()
}

fn link(to: &Person, whole_size: u64) -> LinkFacts<String> {
    LinkFacts {
        attributed: Some(to.pen.iss.clone()),
        key_matches_row: true,
        announced: false,
        shaping: LinkShaping::None,
        wants: Want::Bytes,
        whole_size,
    }
}

/// What the gates say of the blob `of`, held by `has`: whether `has` may offer it to `to`, and
/// whether `to` may take it.
async fn gates(w: &World, has: &Person, to: &Person, of: &[u8; 32], size: u64) -> [String; 2] {
    let dir = w.engine().federation_directory();
    let (me, peer) = (&has.pen.iss, &to.pen.iss);
    let offer = may_offer_blob(dir.as_ref(), me, peer, of, &link(to, size), true).await;
    let take = may_receive_blob(dir.as_ref(), peer, me, of, &link(has, size)).await;
    [offer, take].map(|v| match v {
        Ok(v) => v.word().to_owned(),
        Err(e) => format!("{e:?}"),
    })
}

/// A file in a public room is held by the nodes, whoever wrote it: a receipt by a node's own key
/// makes it a holder, a member's node is offered the file and takes it, a stranger's is not, and a
/// node that dropped it does not owe it.
async fn who_has_a_file(dsn: &str) {
    let w = world(dsn).await;
    let (b, c, e) = (&w.rb, &w.rc, w.engine());
    let phone = person(dsn).await;
    let (has, to) = (node_of(&w, dsn, c).await, node_of(&w, dsn, &w.ra).await);
    let strangers = node_of(&w, dsn, &w.x).await;
    second_device(&w, b, &phone).await;
    let writers = [
        unlisted(c),
        listed(&w, b, b).await,
        listed(&w, &phone, b).await,
    ];
    let holder = unlisted(&has);
    for (i, who) in writers.iter().enumerate() {
        let at = T0 + 100 * (i as u64 + 1);
        let bytes: Vec<u8> = fresh().into_iter().cycle().take(20_000).collect();
        let (of, size) = (sha(&bytes), bytes.len() as u64);
        let digest = format!("sha256:{}", hex::encode(of));
        let puts = |address, at, what: &'static str| {
            let f = facts(&w, who.voice(), at);
            let d = file_row(&who.pen, address, size, None, &CLEAR, &f);
            async { who.puts(&w, &d.expect("a file").draft, what).await }
        };
        let receipt = |file_statement, state, at| Receipt {
            file_statement,
            state,
            voice: holder.voice(),
            asserted_at_ms: at,
        };

        // in one piece
        let (st, row) = puts(FileAddress::Digest(&digest), at, "a file").await;
        e.put_file_bytes(&row, &bytes).await.expect("its bytes");
        let waits = gates(&w, &has, &to, &of, size).await;
        assert_eq!(waits[0], "own_receipt_pending", "writer {i}");
        let d = custody_ack(&holder.pen, &receipt(&st, CustodyState::Here, at + 1));
        holder.puts(&w, &d.expect("one"), "a receipt").await;
        let holders = Holders::Nodes(vec![has.pen.iss.clone()]);
        assert_eq!(e.file_received_by(&row).await.expect("read"), holders);
        let others = e.file_holders(&to.pen.iss, &row).await.expect("read");
        assert_eq!(others, holders, "writer {i}");
        let may = gates(&w, &has, &to, &of, size).await;
        assert_eq!(may, ["go", "go"], "writer {i}");
        let may = gates(&w, &has, &strangers, &of, size).await;
        assert!(may.iter().all(|v| v != "go"), "writer {i}: {may:?}");

        // in pieces
        let stream = format!("file-{}", hex::encode(fresh()));
        let plan = plan_file(&stream, &bytes, 10_000, None).expect("a plan");
        let n = plan.chunks.len() as u64;
        let leaves = plan.leaves();
        let of_stream = who.key.engine.sign_stream_sth(&stream, &leaves, n);
        let of_stream = of_stream.await.expect("its head");
        let (st, row) = puts(FileAddress::Stream(&stream), at + 2, "a large file").await;
        let kept = e.put_file_manifest(&row, &plan.manifest, &of_stream).await;
        kept.expect("its manifest");
        let mut pieces = vec![(plan.manifest_sha256, plan.manifest.len())];
        for (n, piece) in plan.chunks.iter().enumerate() {
            let kept = e.put_file_chunk(&row, n as u64, piece).await;
            kept.expect("a piece");
            pieces.push((sha(piece), piece.len()));
        }
        for (piece, len) in &pieces {
            let none = e.file_received_by(&row).await.expect("read");
            assert_eq!(none, Holders::Nodes(vec![]), "writer {i}: not the whole");
            let r = receipt(&st, CustodyState::Here, at + 3);
            let d = chunk_custody_ack(&holder.pen, &r, piece, *len as u64);
            holder.puts(&w, &d.expect("one"), "a receipt").await;
        }
        let whole = e.file_received_by(&row).await.expect("read");
        assert_eq!(whole, holders, "writer {i}");
        let others = e.file_holders(&to.pen.iss, &row).await.expect("read");
        assert_eq!(others, holders, "writer {i}");
        for (piece, _) in &pieces {
            let (me, peer) = (&has.pen.iss, &to.pen.iss);
            let l = link(&to, size);
            let may = e.may_offer_file_blob(me, peer, &stream, piece, &l, true);
            assert_eq!(may.await.expect("read").word(), "go", "writer {i}");
            let l = link(&has, size);
            let may = e.may_receive_file_blob(peer, me, &stream, piece, &l);
            assert_eq!(may.await.expect("read").word(), "go", "writer {i}");
        }

        // dropped again
        let digest = format!("sha256:{}", hex::encode(sha(&fresh())));
        let (st, row) = puts(FileAddress::Digest(&digest), at + 4, "a file").await;
        let owes = |node: String| async move {
            let owed = e.owed_files(&node, None, 1_000, None).await.expect("read");
            owed.iter().any(|o| o.row == row)
        };
        assert!(owes(has.pen.iss.clone()).await, "writer {i}");
        let d = custody_ack(&holder.pen, &receipt(&st, CustodyState::None, at + 5));
        holder.puts(&w, &d.expect("one"), "it has none").await;
        assert!(!owes(has.pen.iss.clone()).await, "writer {i}: dropped");
        assert!(owes(to.pen.iss.clone()).await, "writer {i}: the other does");
    }
}

/// Of a room whose founding row is not here nothing says whether it is private. Its files are offered
/// to nobody and nobody is said to hold them, until it comes.
async fn a_room_that_is_not_here(dsn: &str) {
    let w = world(dsn).await;
    let (a, e) = (&w.ra, w.engine());
    let (has, to) = (node_of(&w, dsn, a).await, node_of(&w, dsn, a).await);
    let founders = [Founder {
        key: a.pen.iss.clone(),
        role: None,
    }];
    let founding = Founding {
        kind: GroupKind::Community,
        name: "not here",
        founders: &founders,
        duty_holders: &[],
        consensus_protocol: "majority",
        founded_at_ms: 1_000,
        nonce: &fresh(),
        membership: None,
        cites: &[],
        voice: None,
    };
    let founded = found_room(&a.pen, &founding).expect("a room");
    let founding = sign(a, &founded.draft).await;
    let head = RowId::of_statement(&founding).expect("row id");
    let bytes: Vec<u8> = fresh().into_iter().cycle().take(20_000).collect();
    let (of, size) = (sha(&bytes), bytes.len() as u64);
    let digest = format!("sha256:{}", hex::encode(of));
    let f = ContentFacts {
        group: &founded.group,
        head: &head.0,
        ..facts(&w, RoomVoice::Public, T0)
    };
    let d = file_row(&a.pen, FileAddress::Digest(&digest), size, None, &CLEAR, &f);
    let st = sign(a, &d.expect("a file").draft).await;
    let row = w.put(&st, "a file").await;
    let r = Receipt {
        file_statement: &st,
        state: CustodyState::Here,
        voice: RoomVoice::Public,
        asserted_at_ms: T0 + 1,
    };
    let d = custody_ack(&has.pen, &r).expect("a receipt");
    w.put(&sign(&has, &d).await, "a receipt").await;
    let may = gates(&w, &has, &to, &of, size).await;
    assert!(may.iter().all(|v| v != "go"), "{may:?}");
    let has_it = e.file_received_by(&row).await;
    assert!(!format!("{has_it:?}").contains(&has.pen.iss), "{has_it:?}");

    w.put(&founding, "the founding").await;
    assert_eq!(gates(&w, &has, &to, &of, size).await, ["go", "go"]);
    let has_it = e.file_received_by(&row).await.expect("read");
    assert_eq!(has_it, Holders::Nodes(vec![has.pen.iss.clone()]));
}

both!(
    sqlite_who_has_a_file_in_a_public_room,
    postgres_who_has_a_file_in_a_public_room,
    who_has_a_file
);
both!(
    sqlite_a_file_of_a_room_that_is_not_here,
    postgres_a_file_of_a_room_that_is_not_here,
    a_room_that_is_not_here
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
