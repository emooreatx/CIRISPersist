//! What no part of the move can show alone: that every table has its part and every read is asked, and the move of a store that has something in all of them.
use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

use ceg_store::types::Id;
use ciris_verify_core::cde::Value;
use rusqlite::Connection;

use super::answers::{family_said, the_same, Answers};
use super::facts::{Given, Piece, Table};
use super::look::look;
use super::old::Old;
use super::over::{compare, folder_of, move_it, whole, All, At, How, OldFile, Outcome, Refused};
use super::tables::{Class, TABLES};
use crate::federation::FederationDirectory as _;
use crate::store::ceg::copy::Copy;
use crate::store::ceg::{moved, CegBackend};
use crate::store::sqlite::SqliteBackend;
use crate::store::Backend as _;

fn parts() -> impl Iterator<Item = &'static Table> {
    moved::TABLES.into_iter().flatten()
}

/// Some tables have a part only in a build that has what reads them: the graph, and a host's sign-in, tasks, thoughts and tickets.
fn is_built(table: &str) -> bool {
    match table {
        "cirislens_wa_cert" => cfg!(feature = "cirislens_wa_cert"),
        "cirislens_revoked_service_tokens" => cfg!(feature = "cirislens_service_token_revocation"),
        "cirislens_tasks" => cfg!(feature = "cirislens_tasks"),
        "cirislens_thoughts" => cfg!(feature = "cirislens_thoughts"),
        "cirislens_tickets" => cfg!(feature = "cirislens_tickets"),
        _ => cfg!(feature = "cirisgraph") || !table.starts_with("cirisgraph_"),
    }
}

/// The same of the spaces that those parts fill.
fn has_a_part(space: &str) -> bool {
    match space {
        "WA_CERT" | "WA_CERT_KID" => is_built("cirislens_wa_cert"),
        "REVOKED_TOKEN" => is_built("cirislens_revoked_service_tokens"),
        _ => true,
    }
}

/// The records of a host whose place in the new store is still being written. A store with a row in one of them is not moved (`Stop::NotBuilt`).
const TO_COME: [&str; 13] = [
    "accord_public_keys",
    "cirislens_audit_log",
    "cirislens_deferral_reports",
    "cirislens_secrets_access_log",
    "cirislens_secrets_filter_config",
    "cirislens_secrets_master_key_meta",
    "cirislens_secrets_secrets",
    "cirislens_service_correlations",
    "merkle_leaves",
    "merkle_sth_log",
    "trace_events",
    "trace_llm_calls",
    "trace_thought_signatures",
];

#[test]
fn every_table_of_facts_has_its_part_and_no_other_table_has_one() {
    let of_facts: BTreeSet<&str> = TABLES
        .into_iter()
        .filter(|(name, class)| *class == Class::Facts && is_built(name))
        .filter(|(name, _)| !TO_COME.contains(name))
        .map(|(name, _)| name)
        .collect();
    let with_a_part: BTreeSet<&str> = parts().map(|t| t.name).collect();
    assert_eq!(with_a_part, of_facts);
    // the names are made with the master, so it has to be there first
    assert_eq!(moved::TABLES[0][0].name, "federation_content_master");
}

fn an_empty_store() -> Connection {
    let c = Connection::open_in_memory().expect("open");
    super::facts::give_functions(&c).expect("functions");
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/migrations/sqlite/lens");
    let mut all: Vec<(u32, String)> = std::fs::read_dir(folder)
        .expect("the migrations")
        .map(|e| {
            let path = e.expect("a file").path();
            let name = path.file_name().expect("a name").to_string_lossy();
            let number = name[1..].split("__").next().expect("a number");
            (
                number.parse().expect("a number"),
                std::fs::read_to_string(&path).expect("read"),
            )
        })
        .collect();
    all.sort();
    for (number, sql) in all {
        c.execute_batch(&sql)
            .unwrap_or_else(|e| panic!("V{number}: {e}"));
    }
    c
}

/// SQLite would hold the bytes of all blobs at once to sort them.
#[test]
fn a_table_with_bytes_is_read_in_the_order_of_its_key() {
    let c = an_empty_store();
    let mut seen = 0;
    for t in parts().filter(|t| t.piece.is_some()) {
        let mut st = c
            .prepare(&format!("EXPLAIN QUERY PLAN {}", t.select))
            .expect(t.name);
        let plan: Vec<String> = st
            .query_map([], |r| r.get(3))
            .expect(t.name)
            .collect::<Result<_, _>>()
            .expect(t.name);
        assert!(
            !plan.iter().any(|p| p.contains("TEMP")),
            "{}: {plan:?}",
            t.name
        );
        seen += 1;
    }
    assert!(seen > 0);
}

/// The host is told of a line by its key columns, and writes that into its log. So they are numbers and hashes; the two that are texts are hashes in hex.
#[test]
fn a_line_is_named_by_no_text() {
    let c = an_empty_store();
    for t in parts() {
        for key in t.key {
            let of_type: Option<String> = c
                .query_row(
                    "SELECT type FROM pragma_table_info(?1) WHERE name = ?2",
                    [t.name, key],
                    |r| r.get(0),
                )
                .ok();
            // one that the `SELECT` makes is a count or a rowid
            let of_type = of_type.unwrap_or_else(|| "INTEGER".into());
            let in_hex = matches!(
                (t.name, *key),
                ("purge_executions" | "purge_tombstones", "notice_id")
                    | ("purge_row_stubs", "row_id")
            );
            assert!(
                in_hex || matches!(&*of_type, "INTEGER" | "BLOB"),
                "{}.{key} is a {of_type}",
                t.name
            );
        }
    }
}

/// What the questions leave out, by the reason.
const NOT_ASKED: [(&str, &[&str]); 7] = [
    (
        "it writes",
        &[
            "blackhole_prune_expired",
            "blackhole_record_hit",
            "blackhole_remove",
            "blackhole_upsert",
            "clear_accord_skip",
            "clear_active_halt",
            "delete_blob",
            "drop_erased_row",
            "drop_held_row",
            "note_accord_skip",
            "note_blob_received",
            "note_voice_proofs",
            "purge_delete_tombstoned_trace",
            "purge_drop_tombstoned_row",
            "purge_mark_finalized",
            "purge_put_execution",
            "put_at_rest_grant",
            "put_dial_hints",
            "put_disclosure_seal",
            "put_edition2_genesis",
            "put_edition2_object",
            "put_edition2_statement",
            "put_erasure_execution",
            "put_fold_record",
            "put_signed_transport_destination",
            "put_transport_destination",
            "record_announced_peer",
            "record_hard_case",
            "removal_ack_put",
            "remove_dial_hints",
            "replace_at_rest_grant",
            "set_active_halt",
            "settle_edition2_roster_proposal",
            "stamp_at_rest_grant",
            "store_stream_sth",
            "tree_cache_delete_blob",
            "tree_cache_forget",
            "tree_cache_note",
            "tree_cache_touch",
            "upsert_edition2_key_projection",
            "assign_ticket",
            "delete_task",
            "delete_thought",
            "try_claim_shared_task",
            "update_task_status",
            "update_thought_status",
            "update_ticket_status",
            "upsert_task",
            "upsert_thought",
            "upsert_ticket",
        ],
    ),
    (
        "the old store writes down that it was asked; the bytes are compared line by line",
        &[
            "get_blob",
            "get_blob_range",
            "has_blob",
            "manifest_blob",
            "trace_id_of_blob",
        ],
    ),
    (
        "it makes a key where there is none; the record is compared line by line",
        &[
            "load_content_kem_private_halves",
            "load_or_init_content_kem_identity",
            "load_or_init_content_master",
            "load_or_init_content_master_row",
        ],
    ),
    (
        "a new open begins it anew",
        &[
            "edition2_changed_since",
            "edition2_generation",
            "peer_quota_observation",
        ],
    ),
    (
        "it is a setting of the open store, or names a surface",
        &[
            "as_dyn_directory",
            "inline_bytes_cap",
            "manifest_blobs_surface",
            "node_key_id",
            "pause_after_tombstone_precheck",
            "tombstone_plane_present",
            "withdraws_delegation_depth",
        ],
    ),
    (
        "of an earlier form: always none",
        &[
            "list_canonical_withdrawals",
            "list_identity_occurrences_by_occurrence_key",
            "list_signed_transport_destinations_for",
        ],
    ),
    (
        "the tables are the host's",
        &[
            "evict_fountain_content_hard_delete",
            "evict_fountain_content_to_tier",
            "list_held_fountain_content",
        ],
    ),
];

/// The traits whose reads are about what is moved.
const TRAITS: [&str; 7] = [
    "crate::federation::FederationDirectory",
    "crate::federation::BlobStorage",
    "crate::federation::blob_admit::BlobFloorStore",
    "crate::federation::blobs::ManifestBlobs",
    "crate::federation::BlackholeRules",
    "crate::ask::tree_cache::TreeCacheStore",
    "crate::ask::removal_ack::RemovalAckStore",
];

/// The traits of a host's tasks, thoughts and tickets: their reads are asked too (`answers.rs`), and their writes are named above. Each with whether this build has it: a
/// read of one that it has not is never answered.
/// Services of an older part whose reads are asked when their feature is there, and are in the source of the questions in any build.
const BY_FEATURE: [(&str, bool); 1] = [(
    include_str!("../../service_token_revocation/service.rs"),
    cfg!(feature = "cirislens_service_token_revocation"),
)];

const WORK_TRAITS: [(&str, bool); 3] = [
    (
        include_str!("../../tasks/service.rs"),
        cfg!(feature = "cirislens_tasks"),
    ),
    (
        include_str!("../../thoughts/service.rs"),
        cfg!(feature = "cirislens_thoughts"),
    ),
    (
        include_str!("../../tickets/service.rs"),
        cfg!(feature = "cirislens_tickets"),
    ),
];

fn names_behind<'a>(text: &'a str, word: &str) -> BTreeSet<&'a str> {
    text.split(word)
        .skip(1)
        .filter_map(|rest| {
            let end = rest.find(|c: char| !c.is_alphanumeric() && c != '_')?;
            Some(&rest[..end])
        })
        .collect()
}

/// The reads that are asked, by the source: each stands before its arguments in one of the two macros.
fn the_reads(source: &'static str) -> BTreeSet<&'static str> {
    let source = source
        .split("\nimpl Both<'_> {")
        .nth(1)
        .expect("the questions");
    let mut reads = BTreeSet::new();
    for word in [" ", "ask!(self.", "before.", "self.new."] {
        for name in names_behind(source, word) {
            let is_a_read = include_str!("../ceg/traits.rs").contains(&format!("fn {name}("))
                || include_str!("../../ask/agent_record_notes.rs").contains(&format!("fn {name}("))
                || WORK_TRAITS
                    .iter()
                    .any(|(t, built)| *built && t.contains(&format!("fn {name}(")));
            if is_a_read && source.contains(&format!("{name}(")) {
                reads.insert(name);
            }
        }
    }
    reads
}

/// **A read that the new store answers is asked of both stores, or it is above with its reason.** One that a later release adds turns this red.
#[test]
fn every_read_is_asked_or_named() {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/src/store/ceg");
    let mut sources = String::new();
    let mut folders = vec![std::path::PathBuf::from(folder)];
    while let Some(folder) = folders.pop() {
        for e in std::fs::read_dir(folder).expect("the sources") {
            let path = e.expect("a file").path();
            if path.is_dir() {
                folders.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                sources += &std::fs::read_to_string(path).expect("read");
            }
        }
    }
    let not_yet = names_behind(&sources, "not_yet(\"");
    let asked = include_str!("answers.rs");
    let mut there = BTreeSet::new();
    for block in include_str!("../ceg/traits.rs").split("\nimpl ").skip(1) {
        let of = block.split(" for ").next().expect("a trait");
        if TRAITS.contains(&of) {
            there.extend(names_behind(block, "\n    async fn "));
            there.extend(names_behind(block, "\n    fn "));
        }
    }
    for (of, _) in WORK_TRAITS {
        there.extend(names_behind(of, "\n    fn "));
    }
    assert!(there.len() > 100, "{there:?}");
    let named: BTreeMap<&str, &str> = NOT_ASKED
        .iter()
        .flat_map(|(why, names)| names.iter().map(move |n| (*n, *why)))
        .collect();
    let mut wrong = vec![];
    for name in there.difference(&not_yet) {
        let is_asked = asked.contains(&format!("{name}("));
        if is_asked == named.contains_key(name) {
            wrong.push(format!(
                "{name}: asked {is_asked}, named {:?}",
                named.get(name)
            ));
        }
    }
    for name in named
        .keys()
        .filter(|n| !there.contains(*n) || not_yet.contains(*n))
    {
        wrong.push(format!("{name} is named and is no answer of the new store"));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A receipt as a log gives it out: a part of a statement that nobody signs.
fn a_receipt() -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![1])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    let parts = vec![
        Value::Bytes(vec![0xa0]),
        Value::Map(vec![(Value::int(396), vdp)]),
        Value::Null,
        Value::Bytes(vec![1; 64]),
    ];
    ciris_verify_core::cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

/// Twenty statements, each of which names the one before it, the last with a receipt that came later, and the lines of all parts beside them.
async fn a_store_of_everything(home: &Path) -> PathBuf {
    let path = home.join("old.db");
    let old = SqliteBackend::open(path.display().to_string()).await;
    let old = old.expect("open");
    old.run_migrations().await.expect("the tables");
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[2; 32], &[3; 32]);
    let text = |s: &str| Value::Text(s.to_owned());
    let mut before: Option<Id> = None;
    for n in 0..20 {
        let mut payload = vec![
            (text("asserted_at"), Value::Uint(1_000 + n)),
            (text("author"), text("me")),
        ];
        if let Some(before) = before {
            let target = ciris_verify_core::edition2::row_ref(&before);
            let refs = Value::Map(vec![(text("target"), target)]);
            payload.push((text("refs"), refs));
        }
        let (sub, payload) = (format!("sub-{}", n % 3), Value::Map(payload));
        let bytes = ciris_verify_core::edition2::sign_row_statement(
            &key,
            "me",
            &sub,
            "scores",
            "chat:a",
            &payload,
            vec![],
        );
        let row = crate::ask::rows::decode_statement(&bytes.expect("signed")).expect("a row");
        assert!(old.put_edition2_statement(&row).await.expect("put"));
        before = Some(row.row_id.0);
    }
    let last = crate::federation::edition2::names::RowId(before.expect("twenty"));
    let held = old.edition2_voices(&last).await.expect("read").remove(0);
    let more = crate::federation::edition2::receipts::with_receipts(&held, &[a_receipt()]);
    let more = crate::ask::rows::decode_statement(&more.expect("receipts")).expect("a row");
    assert!(!old.put_edition2_statement(&more).await.expect("merged"));
    moved::both::everything(&old).await;
    path
}

fn go(_: At) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn copy_folder(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a folder");
    for entry in std::fs::read_dir(from).expect("a folder") {
        let entry = entry.expect("an entry");
        let to = to.join(entry.file_name());
        if entry.path().is_dir() {
            copy_folder(&entry.path(), &to);
        } else {
            std::fs::copy(entry.path(), to).expect("copied");
        }
    }
}

/// The whole copy of a store, not in use and closed.
struct Copied {
    held: Old,
    folder: PathBuf,
    all: All,
    given: Given,
}

impl Copied {
    async fn of_everything(home: &Path) -> Self {
        let path = a_store_of_everything(home).await;
        let stopped = move_it(&path, &How::default(), &mut |at| match at {
            At::Compared(..) => ControlFlow::Break(()),
            _ => ControlFlow::Continue(()),
        });
        let stopped = stopped.map(|(done, _)| done);
        assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
        let held = Old::take(&path).expect("nobody else has it");
        let given = Given {
            master: held.master().expect("it reads"),
        };
        let all = whole(&held, &How::default(), &given).expect("nothing is damaged");
        Self {
            held,
            folder: folder_of(&path),
            all,
            given,
        }
    }

    fn line_by_line(&self) -> Result<(), Refused> {
        compare(
            &self.held,
            &self.folder,
            &self.all,
            &[],
            &self.given,
            &mut go,
        )
        .map(drop)
    }

    fn by_questions(&self) -> Result<Answers, Refused> {
        the_same(&self.held, &self.folder, &[], &mut go)
    }

    /// The bytes that the old store has.
    fn pieces(&self) -> Vec<Piece> {
        let mut all = vec![];
        for table in parts().filter(|t| t.piece.is_some()) {
            let mut each = |_: String, becomes: Result<super::old::Becomes, _>| {
                all.extend(becomes.ok().and_then(|(_, piece)| piece));
                Ok(())
            };
            let read = self.held.lines(table, &self.given, &mut each);
            read.expect("the lines");
        }
        all
    }

    fn change(&self, change: impl FnOnce(&Copy)) {
        let copy = Copy::open(&self.folder).expect("open");
        change(&copy);
        copy.close().expect("closed");
    }
}

/// The spaces in which a move puts nothing: what the new store writes about its own work, and what SQLite has no record of.
const NOT_BY_A_MOVE: &[&str] = &[
    "DEVICE",
    "ROWS_DROPPING",
    "BLOB_GOING",
    "NAMES_UNDER_WAY",
    // this one where the host goes on without a damaged row: `tests/move_over.rs`
    "LEFT_AT_MOVE",
];
/// The spaces with facts that no read of the store asks for: a wrong one is found by the comparison line by line alone.
const NO_QUESTION: &[&str] = &[
    "BLOB_ROOM",
    "STREAM_COUNT",
    "ROOT_CHILD",
    // there are two copies of it, and one is enough for an answer
    "HALTS",
    // the read of the pair would make one
    "CONTENT_KEM",
    "ROUTES",
];

/// **In every space there is, one fact is taken out of the copy, one is changed, and one is there too many: the comparison line by line stops at each.** So
/// no space is forgotten, whatever reads there are. And the questions miss a fact too, but in the spaces that nobody asks.
#[tokio::test(flavor = "multi_thread")]
async fn one_wrong_fact_in_any_space_is_found() {
    let home = tempfile::tempdir().expect("a folder");
    let copied = Copied::of_everything(home.path()).await;
    let answers = copied.by_questions().map_err(|e| e.to_string());
    let answers = answers.expect("the copy is sound");
    // a read that is an error on both stores compares nothing, and no more does one that goes by the clock
    let asked = the_reads(include_str!("answers.rs"));
    // the reads of a host's service that this build has not are in the source of the questions, and are not asked
    let not_built = |read: &str| {
        let is_of_it =
            |(source, built): &(&str, bool)| !built && source.contains(&format!("fn {read}("));
        WORK_TRAITS.iter().chain(&BY_FEATURE).any(is_of_it)
    };
    let none: Vec<_> = asked
        .iter()
        .filter(|r| !answers.given.contains(**r) && !not_built(r))
        .collect();
    assert!(none.is_empty(), "never answered: {none:?}");
    let far_away = BTreeSet::from(["revocations_for_subject"]);
    assert_eq!(answers.by_the_clock, far_away);
    copied.line_by_line().expect("the copy is sound");
    let sound = home.path().join("sound");
    copy_folder(&copied.folder, &sound);
    let (mut empty, mut no_question) = (vec![], vec![]);
    let as_it_was = || {
        // from the files: the open for the questions takes away what belongs to a blob that it does not find, as every open does
        std::fs::remove_dir_all(&copied.folder).expect("away");
        copy_folder(&sound, &copied.folder);
    };
    // the records of a host whose part is still to come: tasks, thoughts and tickets (70 to 75) have it, in a build that has their services
    let work_is_built = cfg!(all(
        feature = "cirislens_tasks",
        feature = "cirislens_thoughts",
        feature = "cirislens_tickets"
    ));
    let to_come = |space: &ceg_store::types::Space| {
        (76..=102).contains(space) || (!work_is_built && (70..=75).contains(space))
    };
    for &(name, space) in Copy::SPACES.iter().filter(|(_, space)| !to_come(space)) {
        let mut all = vec![];
        copied.change(|copy| {
            all.extend(copy.keys(space).into_iter().map(|key| {
                let value = copy.value(space, &key);
                (key, value)
            }));
        });
        let Some((key, value)) = all.first() else {
            if has_a_part(name) {
                empty.push(name);
            }
            continue;
        };
        let (mut other_key, mut other_value) = (key.clone(), value.clone());
        *other_key.last_mut().expect("a key has bytes") ^= 1;
        if let Some(byte) = other_value.last_mut() {
            *byte ^= 1;
        }
        for kind in ["gone", "changed", "too many"] {
            copied.change(|copy| match kind {
                "gone" => copy.set(space, key, None),
                "changed" if !value.is_empty() => copy.set(space, key, Some(&other_value)),
                "changed" => {
                    copy.set(space, key, None);
                    copy.set(space, &other_key, Some(value));
                }
                _ => copy.set(space, &other_key, Some(value)),
            });
            let by_line = copied.line_by_line();
            assert!(
                matches!(by_line, Err(Refused::Differs(..))),
                "{name}, {kind}: {by_line:?}"
            );
            as_it_was();
        }
        // some facts stand for the whole space, or for what nobody can ask about now: one that a question misses is enough
        let is_missed = all.iter().any(|(key, _)| {
            copied.change(|copy| copy.set(space, key, None));
            let said = copied.by_questions();
            as_it_was();
            match said {
                Ok(_) => false,
                // some facts are read at the open for the questions, and one that does not read lets none be asked
                Err(Refused::Differs(..) | Refused::Store(_)) => true,
                Err(e) => panic!("{name}: {e}"),
            }
        });
        if !is_missed {
            no_question.push(name);
        }
    }
    copied.line_by_line().expect("it is as it was");
    // the first: has the store of this test something in every space?
    assert_eq!((&empty[..], &no_question[..]), (NOT_BY_A_MOVE, NO_QUESTION));
}

/// To whom a record was given stands in the key of a fact. Asked with a set that nobody has, every record is still to be given, whatever stands there. So each set that is known
/// is asked about.
#[tokio::test(flavor = "multi_thread")]
async fn to_whom_a_record_was_given_is_asked() {
    let home = tempfile::tempdir().expect("a folder");
    let copied = Copied::of_everything(home.path()).await;
    let given = "SELECT DISTINCT granted_to FROM local_agent_records WHERE granted_to IS NOT NULL";
    let known = copied.held.with(|c| {
        let mut sets = c.prepare(given)?;
        let sets = sets.query_map([], |r| r.get::<_, Id>(0))?;
        sets.collect::<Result<BTreeSet<Id>, _>>()
    });
    let known = known.expect("the sets");
    let of_it = |s: &&(&str, ceg_store::types::Space)| s.0 == "AGENT_NOTES_GIVEN";
    let space = Copy::SPACES.iter().find(of_it).expect("the space").1;
    let mut keys = vec![];
    copied.change(|copy| keys = copy.keys(space));
    // the agent, the writer, the set, the row
    keys.retain(|key| known.iter().any(|set| key[64..96] == set[..]));
    assert!(!keys.is_empty());
    for key in keys {
        let mut other = key.clone();
        other[64] ^= 1;
        let swap = |from: &[u8], to: &[u8]| {
            copied.change(|copy| {
                copy.set(space, from, None);
                copy.set(space, to, Some(&[]));
            });
        };
        swap(&key, &other);
        let said = copied.by_questions().map(drop);
        assert!(
            matches!(said, Err(Refused::Differs("agent_records_to_grant", _))),
            "{said:?}"
        );
        swap(&other, &key);
    }
}

/// One revocation of a key with a time after the year 9999 makes the answer go by the clock. Which there are is compared all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_is_missed_also_beside_one_that_goes_by_the_clock() {
    let home = tempfile::tempdir().expect("a folder");
    let copied = Copied::of_everything(home.path()).await;
    let of_it = |s: &&(&str, ceg_store::types::Space)| s.0 == "REVOCATIONS";
    let space = Copy::SPACES.iter().find(of_it).expect("the space").1;
    let mut far = vec![];
    copied.change(|copy| {
        for key in copy.keys(space) {
            let value = copy.value(space, &key);
            if value.windows(7).any(|w| w == b"\"+10000") {
                far.push((key, value));
            }
        }
    });
    assert!(!far.is_empty());
    for (key, value) in far {
        copied.change(|copy| copy.set(space, &key, None));
        let said = copied.by_questions().map(drop);
        assert!(
            matches!(said, Err(Refused::Differs("revocations_for_subject", _))),
            "{said:?}"
        );
        copied.change(|copy| copy.set(space, &key, Some(&value)));
    }
}

/// A message can be written down beside the old store. Whoever signs a row writes its family, and only the Constitution's are said as they are.
#[test]
fn a_family_is_said_only_where_it_is_known() {
    assert_eq!(family_said("membership:.stage"), "membership:.stage");
    let said = family_said("somebodys:words");
    assert!(
        said.starts_with("the name ") && !said.contains("words"),
        "{said}"
    );
}

/// The same with the bytes of a blob: taken away, others in their place, some that nobody has.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_bytes_are_found() {
    let home = tempfile::tempdir().expect("a folder");
    let copied = Copied::of_everything(home.path()).await;
    let mut pieces = copied.pieces();
    pieces.retain(|p| !p.bytes.is_empty());
    let Piece { hash, bytes } = pieces.pop().expect("a blob with bytes");
    let mut other = bytes.clone();
    other[0] ^= 1;
    let put = |hash: Id, bytes: &[u8]| {
        copied.change(|copy| {
            let bytes = bytes.to_vec();
            copy.put_bytes(&Piece { hash, bytes }).expect("put");
        });
    };
    let differs = || matches!(copied.line_by_line(), Err(Refused::Differs(..)));
    copied.change(|copy| copy.drop_bytes(&hash));
    assert!(differs(), "gone");
    put(hash, &other);
    assert!(differs(), "others");
    copied.change(|copy| copy.drop_bytes(&hash));
    put(hash, &[&bytes[..], b"more"].concat());
    assert!(differs(), "more");
    copied.change(|copy| copy.drop_bytes(&hash));
    put(hash, &bytes);
    copied.line_by_line().expect("it is as it was");
    put([9; 32], b"nobody has these");
    assert!(differs(), "too many");
}

/// The store with something in all tables goes over whole, and the new one is well. At the next start nothing of Persist's is left in the old file but its history.
#[tokio::test(flavor = "multi_thread")]
async fn a_store_with_something_in_every_table_is_moved() {
    let home = tempfile::tempdir().expect("a folder");
    let path = a_store_of_everything(home.path()).await;
    let before = look(&path).expect("look");
    assert_eq!(before.stops, []);
    for (table, class, rows) in &before.tables {
        let has_rows = *class != Class::Facts || *rows > 0;
        let has_a_part = parts().any(|t| t.name == *table);
        assert!(has_rows || !has_a_part, "{table} has no line in this test");
    }
    let mut said = vec![];
    let done = move_it(&path, &How::default(), &mut |at| {
        said.push(at);
        ControlFlow::Continue(())
    });
    let in_use = |old| Outcome::New {
        folder: folder_of(&path),
        old,
    };
    assert_eq!(done.expect("moved").0, in_use(OldFile::Whole));
    assert!(said
        .iter()
        .any(|at| matches!(at, At::Facts(n, all) if n == all)));
    let after = look(&path).expect("look");
    assert_eq!(after.tables, before.tables, "something went out of it");
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    let news = new.news();
    assert!(
        news.is_well() && news.old_file == OldFile::Empty,
        "{news:?}"
    );
    let left = look(&path).expect("look");
    assert_eq!((left.tables, left.others), (vec![], vec![]));
}

/// **A damaged certificate and a damaged revoked token stop no move, and both stay in the way.** The old store says that it cannot read them, and so does the new one,
/// before the change and after it: nobody is let in because a line was damaged.
#[cfg(feature = "cirislens_wa_cert")]
#[cfg(feature = "cirislens_service_token_revocation")]
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_sign_in_line_stops_no_move_and_lets_nobody_in() {
    use crate::service_token_revocation::ServiceTokenRevocationService as Tokens;
    use crate::wa_cert::{WaCertService as _, WaRole};
    let home = tempfile::tempdir().expect("a folder");
    let path = a_store_of_everything(home.path()).await;
    {
        let c = rusqlite::Connection::open(&path).expect("open");
        for damage in [
            "UPDATE cirislens_wa_cert SET scopes = '[' WHERE wa_id = 'wa 3'",
            "UPDATE cirislens_revoked_service_tokens SET revoked_at = 'no time' WHERE token_hash = 'token 2'",
        ] {
            assert_eq!(c.execute(damage, []).expect("damaged"), 1);
        }
    }
    move_it(&path, &How::default(), &mut go).expect("moved");
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    assert_eq!(new.news().left_at_move.len(), 2, "{:?}", new.news());
    assert!(new.get_wa_cert("wa 3").await.is_err());
    assert!(new.get_by_kid("kid 3").await.is_err());
    assert!(new.list_by_role(WaRole::Root, 10).await.is_err());
    assert!(new.get_wa_cert("wa 2").await.expect("read").is_some());
    assert!(new.check_revocation("token 2").await.is_err());
    assert!(Tokens::list_revocations(&new).await.is_err());
    assert!(new
        .check_revocation("token 1")
        .await
        .expect("read")
        .is_some());
    assert!(new
        .check_revocation("token 9")
        .await
        .expect("read")
        .is_none());
}

/// **A damaged task, thought or ticket is left out and named by its table and its line, and the rest comes over.** The line is the number that SQLite gives a row in its table.
/// A thought whose task was left out comes over too: the old store has no foreign key at the move, and the new one never asked for it.
#[cfg(all(
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_line_of_work_is_left_out_and_named_by_its_number() {
    use crate::tasks::TaskService;
    use crate::thoughts::{ThoughtFilter, ThoughtService};
    use crate::tickets::TicketService;
    let home = tempfile::tempdir().expect("a folder");
    let path = a_store_of_everything(home.path()).await;
    // each of them in its way: a time that is none in a task and in a thought, JSON that is none, and a text that is no text
    let damage = [
        ("cirislens_tasks", 2, "UPDATE cirislens_tasks SET created_at = 'a word of nobody' WHERE task_id = 'task 2'"),
        ("cirislens_thoughts", 5, "UPDATE cirislens_thoughts SET updated_at = 'no time' WHERE thought_id = 'thought 5'"),
        ("cirislens_tickets", 4, "UPDATE cirislens_tickets SET metadata = '{' WHERE ticket_id = 'ticket 4'"),
        ("cirislens_tickets", 6, "UPDATE cirislens_tickets SET notes = CAST(x'ff61' AS TEXT) WHERE ticket_id = 'ticket 6'"),
    ];
    {
        let c = Connection::open(&path).expect("open");
        c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
            .expect("no rules");
        for (table, line, sql) in damage {
            assert_eq!(c.execute(sql, []).expect(table), 1, "{table}");
            let at: i64 = c
                .query_row(
                    &format!(
                        "SELECT rowid FROM {table} ORDER BY rowid LIMIT 1 OFFSET {}",
                        line - 1
                    ),
                    [],
                    |r| r.get(0),
                )
                .expect("a line");
            assert_eq!(at, line, "{table}: the line of the row is its number");
        }
    }
    let seen = look(&path).expect("look");
    assert_eq!(seen.stops, [], "a damaged row stops no look");
    let done = move_it(&path, &How::default(), &mut go).map(|(done, _)| done);
    assert!(matches!(done, Ok(Outcome::New { .. })), "{done:?}");
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    let news = new.news();
    let mut left: Vec<(String, String)> = news
        .left_at_move
        .iter()
        .map(|l| (l.table.clone(), l.key.clone()))
        .collect();
    left.sort();
    let named = |table: &str, line: i64| (table.to_owned(), hex::encode(line.to_be_bytes()));
    let known = [
        named("cirislens_tasks", 2),
        named("cirislens_thoughts", 5),
        named("cirislens_tickets", 4),
        named("cirislens_tickets", 6),
    ];
    assert_eq!(left, known);
    assert!(news.left_at_move.iter().all(|l| l.kind == "unreadable"));
    // no text of a record is in what the host is told
    assert!(
        !format!("{news:?}").contains("what to do")
            && !format!("{news:?}").contains("a word of nobody")
    );
    // the others are there, the ones that were left out are not, and the thoughts of the task that was left out have come over
    let got_task = |id: &'static str| TaskService::get_task(&new, id);
    assert!(got_task("task 2").await.expect("read").is_none());
    assert!(got_task("task 1").await.expect("read").is_some());
    assert!(got_task("task 3").await.expect("read").is_some());
    let got_thought = |id: &'static str| ThoughtService::get_thought(&new, id);
    assert!(got_thought("thought 5").await.expect("read").is_none());
    let one = got_thought("thought 1")
        .await
        .expect("read")
        .expect("it came over");
    assert_eq!(one.source_task_id, "task 2");
    let filter = ThoughtFilter {
        source_task_id: Some("task 2".into()),
        ..ThoughtFilter::default()
    };
    let page = ThoughtService::list_thoughts(&new, filter, None, 100)
        .await
        .expect("read");
    let mut ids: Vec<&str> = page.items.iter().map(|t| &*t.thought_id).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["thought 1", "thought 10"]);
    let got_ticket = |id: &'static str| TicketService::get_ticket(&new, id);
    assert!(got_ticket("ticket 4").await.expect("read").is_none());
    assert!(got_ticket("ticket 6").await.expect("read").is_none());
    assert!(got_ticket("ticket 5").await.expect("read").is_some());
    // the next start empties the old file of all of it: the damaged lines too
    assert_eq!(news.old_file, OldFile::Empty, "{news:?}");
    let left = look(&path).expect("look");
    assert_eq!((left.tables, left.others), (vec![], vec![]));
    for end in ["", "-wal"] {
        let bytes = std::fs::read(format!("{}{end}", path.display())).unwrap_or_default();
        for word in [
            "what to do",
            "what was thought",
            "a note ",
            "a word of nobody",
        ] {
            assert!(
                !bytes.windows(word.len()).any(|w| w == word.as_bytes()),
                "{word} is in the old file{end}"
            );
        }
    }
}

/// **The product's comparison finds a wrong encoder by itself.** In a host's build no question is asked of the new store, and the comparison used to hold the
/// new record against what the same function makes of the old line. Here each of the mistakes of an encoder is made by the copy and by its own check alike, as a
/// wrong encoder does, and no question is asked: the comparison has to refuse every one, and pass with none.
#[cfg(all(
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_encoder_is_found_without_the_questions() {
    use super::over::ask_no_questions;
    ask_no_questions(true);
    for plant in std::iter::once("").chain(moved::planted::ALL.iter().copied()) {
        let home = tempfile::tempdir().expect("a folder");
        moved::planted::set(plant);
        let path = a_store_of_everything(home.path()).await;
        let done = move_it(&path, &How::default(), &mut go);
        moved::planted::set("");
        match (plant, done.map(|(done, _)| done)) {
            ("", Ok(_)) => {}
            ("", other) => panic!("no mistake and no move: {other:?}"),
            (_, Err(Refused::Differs(..))) => {}
            (plant, other) => panic!("{plant}: not found: {other:?}"),
        }
        ask_no_questions(true);
    }
    ask_no_questions(false);
}

/// **One rule for a time, in every list.** A time that the decoder of a service reads (a space for the `T` and no zone; an offset; no fraction) comes over and is
/// in its place by its instant, also where SQLite ordered by the text; a time that it does not read (a `T` and no zone) is a damaged line, left out and named. No
/// time counts as 1970 in silence. (No release of 63 wrote any of these forms; a hand that did is not held to SQLite's order by text.)
#[cfg(all(
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]
#[tokio::test(flavor = "multi_thread")]
async fn a_time_that_a_decoder_reads_is_in_its_place_by_its_instant() {
    use super::over::ask_no_questions;
    use crate::tasks::{TaskFilter, TaskService};
    let home = tempfile::tempdir().expect("a folder");
    let path = a_store_of_everything(home.path()).await;
    let forms = [
        ("form a", "2031-06-01 10:00:00"),
        ("form b", "2031-06-01T10:00:00+02:00"),
        ("form c", "2031-06-01T10:00:00Z"),
        ("form d", "2031-06-01T10:00:00"),
    ];
    {
        let c = Connection::open(&path).expect("open");
        c.execute_batch(
            "CREATE TEMP TABLE one AS SELECT * FROM cirislens_tasks LIMIT 1; \
             UPDATE one SET context_json = NULL, parent_task_id = NULL;",
        )
        .expect("one");
        for (id, at) in forms {
            c.execute(
                "UPDATE one SET task_id = ?1, updated_at = ?2, created_at = ?2",
                [id, at],
            )
            .expect("set");
            c.execute_batch("INSERT INTO cirislens_tasks SELECT * FROM one")
                .expect("put");
        }
    }
    // only the lines of one table are named, so the left out are those of this test
    let old = Old::take(&path).expect("nobody else has it");
    let given = Given {
        master: old.master().expect("reads"),
    };
    let all = whole(
        &old,
        &How {
            without_damaged: true,
            ..How::default()
        },
        &given,
    )
    .expect("read");
    let left: Vec<_> = all
        .left_out
        .iter()
        .filter(|b| b.table == "cirislens_tasks")
        .collect();
    assert_eq!(left.len(), 1, "{left:?}");
    drop(old);
    ask_no_questions(true);
    let how = How {
        without_damaged: true,
        ..How::default()
    };
    let done = move_it(&path, &how, &mut go);
    ask_no_questions(false);
    done.map(|(d, _)| d).expect("it moves");
    let new = CegBackend::open(folder_of(&path)).await.expect("opens");
    let mut order = vec![];
    let mut cursor = None;
    loop {
        let page = TaskService::list_tasks(&new, TaskFilter::default(), cursor.clone(), 5).await;
        let page = page.expect("a list");
        order.extend(page.items.iter().map(|t| t.task_id.clone()));
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    let at = |id: &str| order.iter().position(|o| o == id);
    // later first: the two of 10:00 UTC (a tie, broken by the id) before the one of 08:00 UTC
    assert!(
        at("form a") < at("form b") && at("form c") < at("form b"),
        "{order:?}"
    );
    assert_eq!(at("form d"), None, "{order:?}");
    assert!(TaskService::get_task(&new, "form d")
        .await
        .expect("a get")
        .is_none());
}

/// **A bad page in an index of a moved table stops nothing**: the move reads the table itself. (No question is asked: a question is put through the doors of SQLite's
/// services, which use the index, and that is a test build only.)
#[cfg(all(
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_page_in_an_index_stops_nothing() {
    use super::over::ask_no_questions;
    use std::io::{Seek, SeekFrom, Write};
    let home = tempfile::tempdir().expect("a folder");
    let path = a_store_of_everything(home.path()).await;
    {
        let c = Connection::open(&path).expect("open");
        let _: i64 = c
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
            .expect("checkpoint");
        let root: i64 = c
            .query_row(
                "SELECT rootpage FROM sqlite_master WHERE name = 'tickets_email_recency'",
                [],
                |r| r.get(0),
            )
            .expect("a root page");
        let size: i64 = c
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .expect("a size");
        drop(c);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("open");
        file.seek(SeekFrom::Start(((root - 1) * size) as u64))
            .expect("seek");
        file.write_all(&vec![0; size as usize]).expect("zeros");
        file.sync_all().expect("sync");
    }
    ask_no_questions(true);
    let done = move_it(&path, &How::default(), &mut go);
    ask_no_questions(false);
    done.map(|(d, _)| d).expect("it moves");
}
