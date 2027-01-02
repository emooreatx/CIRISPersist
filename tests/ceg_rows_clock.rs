//! Which time, and so which place in the feed, a statement gets when the clock stands still or goes back
//! (`design/ceg-store/step2/ROWS.md`, CIRISPersist#1389). SQLite and the new store, on the same writes: only what is
//! written takes a time. A test binary of its own, since the clock is the whole process's.
#![cfg(all(feature = "sqlite", feature = "ceg"))]

use chrono::{DateTime, Duration, Utc};
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::genesis::GenesisWrite;
use ciris_persist::federation::edition2::receipts::with_receipts;
use ciris_persist::federation::FederationDirectory;
use ciris_persist::host::clock::{install, FixedClock};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::{Backend, SqliteBackend};
use ciris_verify_core::cde::{self, Value};
use ciris_verify_core::edition2::sign_row_statement;
use std::collections::BTreeMap;
use std::sync::Arc;

const START: &str = "2026-01-02T03:04:05Z";

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// Statement `n`, with these receipts.
fn row(n: u64, receipts: &[u8]) -> AdmittedRow {
    let key = ciris_crypto::composite::CompositeSigningKey::from_seeds(&[7; 32], &[8; 32]);
    let payload = Value::Map(vec![(t("asserted_at"), Value::Uint(n))]);
    let who = "urn:ietf:params:oauth:ckt:sha-256:me";
    let bytes = sign_row_statement(&key, who, who, "scores", "chat:.", &payload, vec![]);
    let receipts: Vec<_> = receipts.iter().map(|n| receipt(*n)).collect();
    let bytes = with_receipts(&bytes.expect("sign"), &receipts).expect("receipts");
    decode_statement(&bytes).expect("decode")
}

fn receipt(n: u8) -> Vec<u8> {
    let proofs = Value::Array(vec![Value::Bytes(vec![n])]);
    let vdp = Value::Map(vec![(Value::int(-1), proofs)]);
    let parts = vec![
        Value::Bytes(vec![0xa0]),
        Value::Map(vec![(Value::int(396), vdp)]),
        Value::Null,
        Value::Bytes(vec![n; 64]),
    ];
    cde::encode(&Value::Tag(18, Box::new(Value::Array(parts))))
}

/// The statements of one write: number, receipts.
type Offered = &'static [(u64, &'static [u8])];

/// Each write: what the clock says, in microseconds from the start; what is offered; whether all of it in one write.
const WRITES: &[(i64, Offered, bool)] = &[
    (0, &[(1, &[])], false),
    // held already: no time is taken
    (0, &[(1, &[])], false),
    (0, &[(2, &[])], false),
    // a merge takes one, and the same receipts again none
    (0, &[(1, &[1])], false),
    (0, &[(1, &[1])], false),
    (0, &[(3, &[])], false),
    // the clock goes back
    (-50, &[(3, &[]), (4, &[])], false),
    // in one write: held, new, merged, new, new and merged at once, a held one, new
    (
        0,
        &[
            (2, &[]),
            (5, &[]),
            (3, &[1]),
            (6, &[]),
            (5, &[2]),
            (1, &[]),
            (7, &[]),
            (7, &[]),
            (7, &[3, 4]),
            (3, &[2]),
            (8, &[5]),
        ],
        true,
    ),
    // nothing new in one write
    (0, &[(8, &[5]), (2, &[])], true),
    (0, &[(9, &[])], false),
    // and it goes on
    (400, &[(9, &[]), (10, &[]), (2, &[7]), (11, &[])], true),
    (400, &[(12, &[])], false),
];

/// After each write: the feed as (number, place, first held), what the write said was new, and the rows it changed.
async fn run(d: &dyn FederationDirectory, clock: &FixedClock) -> Vec<String> {
    let start: DateTime<Utc> = START.parse().expect("an instant");
    let numbers: BTreeMap<_, _> = (1..=12)
        .map(|n| (row(n, &[]).statement_id, (n, row(n, &[]).row_id)))
        .collect();
    let mut said = vec![];
    for (now, offered, in_one) in WRITES {
        clock.set(start + Duration::microseconds(*now));
        let rows: Vec<AdmittedRow> = offered.iter().map(|(n, r)| row(*n, r)).collect();
        let before = d.edition2_generation().await.expect("read").expect("one");
        let mut new = vec![];
        if *in_one {
            let mut write = GenesisWrite::default();
            write.rows = rows;
            d.put_edition2_genesis(&write).await.expect("put");
        } else {
            for r in &rows {
                new.push(d.put_edition2_statement(r).await.expect("put"));
            }
        }
        let mut feed = vec![];
        for s in d.edition2_statements_since(None, 100).await.expect("feed") {
            let (n, row_id) = numbers[&s.cursor.statement_id];
            let held = d.edition2_first_held_us(&row_id).await.expect("read");
            let from = start.timestamp_micros();
            feed.push((n, s.cursor.admitted_us - from, held.expect("held") - from));
        }
        // the first change of a store cannot be said
        let changed = d.edition2_changed_since(&before).await.expect("read");
        let changed = changed.map(|(g, rows)| {
            let n = |r| numbers.values().find(|v| v.1 == r).expect("ours").0;
            (
                g.seq - before.seq,
                rows.into_iter().map(n).collect::<Vec<_>>(),
            )
        });
        said.push(format!(
            "{offered:?}: new {new:?}, changed {changed:?}, feed {feed:?}"
        ));
    }
    said
}

/// What SQLite said after each write. Each place is later than all before, also where the clock goes back; what is held already takes none,
/// and a merge takes a new one and keeps when the row was first held. The first change of a store cannot be said.
const SAID: &[&str] = &[
    "[(1, [])]: new [true], changed None, feed [(1, 0, 0)]",
    "[(1, [])]: new [false], changed Some((0, [])), feed [(1, 0, 0)]",
    "[(2, [])]: new [true], changed Some((1, [2])), feed [(1, 0, 0), (2, 1, 1)]",
    "[(1, [1])]: new [false], changed Some((1, [1])), feed [(2, 1, 1), (1, 2, 0)]",
    "[(1, [1])]: new [false], changed Some((0, [])), feed [(2, 1, 1), (1, 2, 0)]",
    "[(3, [])]: new [true], changed Some((1, [3])), feed [(2, 1, 1), (1, 2, 0), (3, 3, 3)]",
    "[(3, []), (4, [])]: new [false, true], changed Some((1, [4])), feed [(2, 1, 1), (1, 2, 0), (3, 3, 3), (4, 4, 4)]",
    "[(2, []), (5, []), (3, [1]), (6, []), (5, [2]), (1, []), (7, []), (7, []), (7, [3, 4]), (3, [2]), (8, [5])]: new [], changed Some((8, [5, 3, 6, 7, 8])), feed [(2, 1, 1), (1, 2, 0), (4, 4, 4), (6, 7, 7), (5, 8, 5), (7, 10, 9), (3, 11, 3), (8, 12, 12)]",
    "[(8, [5]), (2, [])]: new [], changed Some((0, [])), feed [(2, 1, 1), (1, 2, 0), (4, 4, 4), (6, 7, 7), (5, 8, 5), (7, 10, 9), (3, 11, 3), (8, 12, 12)]",
    "[(9, [])]: new [true], changed Some((1, [9])), feed [(2, 1, 1), (1, 2, 0), (4, 4, 4), (6, 7, 7), (5, 8, 5), (7, 10, 9), (3, 11, 3), (8, 12, 12), (9, 13, 13)]",
    "[(9, []), (10, []), (2, [7]), (11, [])]: new [], changed Some((3, [10, 2, 11])), feed [(1, 2, 0), (4, 4, 4), (6, 7, 7), (5, 8, 5), (7, 10, 9), (3, 11, 3), (8, 12, 12), (9, 13, 13), (10, 400, 400), (2, 401, 1), (11, 402, 402)]",
    "[(12, [])]: new [true], changed Some((1, [12])), feed [(1, 2, 0), (4, 4, 4), (6, 7, 7), (5, 8, 5), (7, 10, 9), (3, 11, 3), (8, 12, 12), (9, 13, 13), (10, 400, 400), (2, 401, 1), (11, 402, 402), (12, 403, 403)]",
];

#[tokio::test(flavor = "multi_thread")]
async fn only_what_is_written_takes_a_time() {
    let clock = Arc::new(FixedClock::new(DateTime::UNIX_EPOCH));
    install(clock.clone());
    let sqlite = SqliteBackend::open_in_memory().await.expect("open"); // AT-THE-CUT
    sqlite.run_migrations().await.expect("migrations"); // AT-THE-CUT
    let ceg = CegBackend::open_in_memory().await.expect("open");
    let one = run(&sqlite, &clock).await; // AT-THE-CUT
    assert_eq!(one, SAID); // AT-THE-CUT
    assert_eq!(run(&ceg, &clock).await, SAID);
    // the clock was behind the last place when statement 4 came, and before it when statement 10 came (number, place, first held)
    let last = SAID[SAID.len() - 1];
    for expected in ["(4, 4, 4)", "(10, 400, 400)", "(2, 401, 1)"] {
        assert!(last.contains(expected), "{expected}: {last}");
    }
}
