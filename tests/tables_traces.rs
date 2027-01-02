//! The traces that a person keeps on their own node alone, on the new store against SQLite (CIRISPersist#1389): the events of a
//! trace and the calls of its LLM. Each scene runs on both. Then the same calls by chance, and after each one the same answer.
//!
//! Where the new store differs from SQLite on purpose (it keeps only a row that no signature vouches for), one scene says so.
//! The rest of the checks, on the files of the store and on `delete_traces_older_than`, are unit tests of
//! `src/store/ceg/tables/traces.rs`.
#![cfg(all(feature = "ceg-under-test", feature = "sqlite"))]

use std::fmt::Debug;

use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::federation::FederationDirectory;
use ciris_persist::schema::{LlmCallStatus, ReasoningEventType, TraceLevel};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::sqlite::SqliteBackend;
use ciris_persist::store::{
    Backend, Error, InsertReport, TraceEventRow, TraceLlmCallRow, VerificationSource,
};

enum Side {
    Sqlite(Box<SqliteBackend>),
    Ceg(Box<CegBackend>),
}

impl Side {
    async fn sqlite() -> Side {
        let backend = SqliteBackend::open_in_memory().await.unwrap();
        backend.run_migrations().await.unwrap();
        Side::Sqlite(Box::new(backend))
    }

    async fn ceg() -> Side {
        Side::Ceg(Box::new(CegBackend::open_in_memory().await.unwrap()))
    }

    fn directory(&self) -> &dyn FederationDirectory {
        match self {
            Side::Sqlite(b) => &**b,
            Side::Ceg(b) => &**b,
        }
    }

    async fn events(&self, rows: &[TraceEventRow]) -> Result<InsertReport, Error> {
        match self {
            Side::Sqlite(b) => b.insert_trace_events_batch(rows).await,
            Side::Ceg(b) => b.insert_trace_events_batch(rows).await,
        }
    }

    async fn calls(&self, rows: &[TraceLlmCallRow]) -> Result<usize, Error> {
        match self {
            Side::Sqlite(b) => b.insert_trace_llm_calls_batch(rows).await,
            Side::Ceg(b) => b.insert_trace_llm_calls_batch(rows).await,
        }
    }

    async fn page(
        &self,
        after: i64,
        limit: i64,
        agent: Option<&str>,
    ) -> Result<Vec<(i64, TraceEventRow)>, Error> {
        match self {
            Side::Sqlite(b) => b.fetch_trace_events_page(after, limit, agent).await,
            Side::Ceg(b) => b.fetch_trace_events_page(after, limit, agent).await,
        }
    }

    async fn erase(&self, agent: &str) -> Result<(u64, u64), Error> {
        let said = match self {
            Side::Sqlite(b) => b.delete_traces_for_agent_id_hash(agent).await?,
            Side::Ceg(b) => b.delete_traces_for_agent_id_hash(agent).await?,
        };
        Ok((said.trace_events, said.trace_llm_calls))
    }
}

fn base() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 5, 1, 12, 0, 0).unwrap()
}

/// An event as `keep_trace_local` writes it: no signature vouches for it.
fn event(
    agent: &str,
    trace: &str,
    thought: &str,
    kind: ReasoningEventType,
    attempt: u32,
    seconds: i64,
) -> TraceEventRow {
    let mut payload = serde_json::Map::new();
    payload.insert("said".into(), format!("words of {trace} {thought}").into());
    if kind == ReasoningEventType::ActionResult {
        payload.insert("audit_sequence_number".into(), 7.into());
        payload.insert("audit_entry_hash".into(), "h".into());
    }
    TraceEventRow {
        trace_id: trace.into(),
        thought_id: thought.into(),
        task_id: Some("task".into()),
        step_point: None,
        event_type: kind,
        attempt_index: attempt,
        ts: base() + Duration::seconds(seconds) + Duration::milliseconds(seconds * 7),
        agent_name: Some("agent".into()),
        agent_id_hash: agent.into(),
        cognitive_state: None,
        trace_level: TraceLevel::FullTraces,
        payload,
        cost_llm_calls: Some(2),
        cost_tokens: None,
        cost_usd: Some(0.25),
        signature: "sig".into(),
        signing_key_id: format!("key-{agent}"),
        signature_verified: false,
        verification_source: VerificationSource::Persist,
        schema_version: "2.7.9".into(),
        pii_scrubbed: false,
        agent_role: None,
        agent_template: Some("tpl".into()),
        deployment_domain: None,
        deployment_type: None,
        deployment_region: None,
        deployment_trust_mode: None,
        original_content_hash: None,
        scrub_key_id: None,
        scrub_timestamp: None,
        admitted_at: None,
        scrub_ner_ran: Some(false),
        scrub_applied_trace_level: None,
        scrub_model_digest: None,
        cohort_scope: "federation".into(),
        cohort_target_id: None,
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
    }
}

fn call(trace: &str, thought: &str, model: Option<&str>, prompt: &str) -> TraceLlmCallRow {
    TraceLlmCallRow {
        trace_id: trace.into(),
        thought_id: thought.into(),
        task_id: None,
        parent_event_id: Some(3),
        parent_event_type: ReasoningEventType::LlmCall,
        parent_attempt_index: 0,
        attempt_index: 1,
        ts: base(),
        duration_ms: 12.5,
        handler_name: "h".into(),
        service_name: "s".into(),
        model: model.map(str::to_owned),
        base_url: None,
        response_model: None,
        prompt_tokens: Some(10),
        completion_tokens: None,
        prompt_bytes: None,
        completion_bytes: None,
        cost_usd: Some(0.5),
        status: LlmCallStatus::Ok,
        error_class: None,
        attempt_count: Some(1),
        retry_count: None,
        prompt_hash: None,
        prompt: Some(prompt.into()),
        response_text: Some(format!("answer to {prompt}")),
    }
}

/// A row as it is read, without the instant that this node gave it, which is its own clock's.
fn shown(page: Result<Vec<(i64, TraceEventRow)>, Error>) -> String {
    match page {
        Ok(rows) => rows
            .into_iter()
            .map(|(id, mut row)| {
                assert!(row.admitted_at.is_some(), "an event is admitted");
                row.admitted_at = None;
                format!("{id} {row:?}")
            })
            .collect::<Vec<_>>()
            .join("\n"),
        Err(e) => format!("err {e}"),
    }
}

fn said<T: Debug>(r: Result<T, Error>) -> String {
    match r {
        Ok(v) => format!("ok {v:?}"),
        Err(e) => format!("err {e}"),
    }
}

async fn on_both<F, Fut>(scene: F)
where
    F: Fn(Side, &'static str) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    scene(Side::sqlite().await, "sqlite").await;
    scene(Side::ceg().await, "ceg").await;
}

use ReasoningEventType::{ActionResult, LlmCall, ThoughtStart};

async fn the_events(side: Side, name: &'static str) {
    let rows = vec![
        event("a1", "t1", "h1", ThoughtStart, 0, 1),
        event("a1", "t1", "h1", ActionResult, 0, 2),
        event("a2", "t2", "h2", ThoughtStart, 0, 3),
    ];
    let said = side.events(&rows).await.unwrap();
    assert_eq!((said.inserted, said.conflicted), (3, 0), "{name}");
    // the same again, and one of them new, and a double inside the batch
    let more = vec![
        rows[0].clone(),
        event("a1", "t1", "h1", ThoughtStart, 1, 1),
        event("a1", "t1", "h1", ThoughtStart, 1, 1),
        // the same but for the time: another event
        event("a1", "t1", "h1", ThoughtStart, 0, 4),
    ];
    let said = side.events(&more).await.unwrap();
    assert_eq!((said.inserted, said.conflicted), (2, 2), "{name}");
    assert_eq!(side.events(&[]).await.unwrap().inserted, 0, "{name}");
    let all = side.page(0, 100, None).await.unwrap();
    // SQLite takes a number for each row it tries, and a double keeps the one it took: 4 and 6 are not there
    assert_eq!(
        all.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        [1, 2, 3, 5, 7],
        "{name}"
    );
    // the anchor of the audit is read from the payload of an ACTION_RESULT alone
    let anchor = |at: usize| all[at].1.payload.get("audit_sequence_number").cloned();
    assert_eq!(anchor(1), Some(7.into()), "{name}");
    // after a number, by agent, with a limit; a limit below 0 is no limit and 0 is none
    let ids = |p: Vec<(i64, TraceEventRow)>| p.into_iter().map(|(id, _)| id).collect::<Vec<_>>();
    assert_eq!(
        ids(side.page(2, 100, None).await.unwrap()),
        [3, 5, 7],
        "{name}"
    );
    assert_eq!(ids(side.page(0, 2, None).await.unwrap()), [1, 2], "{name}");
    assert_eq!(
        ids(side.page(0, -1, None).await.unwrap()),
        [1, 2, 3, 5, 7],
        "{name}"
    );
    assert!(side.page(0, 0, None).await.unwrap().is_empty(), "{name}");
    assert_eq!(
        ids(side.page(1, 100, Some("a1")).await.unwrap()),
        [2, 5, 7],
        "{name}"
    );
    assert!(
        side.page(0, 100, Some("nobody")).await.unwrap().is_empty(),
        "{name}"
    );
    assert!(side.page(7, 100, None).await.unwrap().is_empty(), "{name}");
    assert!(
        side.page(i64::MAX, 100, None).await.unwrap().is_empty(),
        "{name}"
    );
    assert_eq!(ids(side.page(-9, 1, None).await.unwrap()), [1], "{name}");
}

#[tokio::test(flavor = "multi_thread")]
async fn events_are_the_same_on_both() {
    on_both(the_events).await;
}

/// One batch has one instant of admission, and a later batch has a later one.
async fn the_admission(side: Side, name: &'static str) {
    side.events(&[
        event("a1", "t1", "h1", ThoughtStart, 0, 1),
        event("a1", "t1", "h2", ThoughtStart, 0, 1),
    ])
    .await
    .unwrap();
    side.events(&[event("a1", "t1", "h3", ThoughtStart, 0, 1)])
        .await
        .unwrap();
    let at: Vec<_> = side
        .page(0, 10, None)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, r)| r.admitted_at.unwrap())
        .collect();
    assert_eq!(at[0], at[1], "{name}");
    assert!(at[2] > at[1], "{name}");
}

#[tokio::test(flavor = "multi_thread")]
async fn admission_is_the_same_on_both() {
    on_both(the_admission).await;
}

/// A clock that goes back does not hand out an instant that was given: the next batch is a microsecond after the last one, and the
/// next after that another, on both stores. The clock is in the test's hands.
#[tokio::test(flavor = "multi_thread")]
async fn an_admission_after_a_clock_that_went_back() {
    use ciris_persist::host::clock::{install, FixedClock};
    let t1 = Utc.with_ymd_and_hms(2031, 5, 6, 7, 8, 9).unwrap();
    let clock = std::sync::Arc::new(FixedClock::new(t1));
    install(clock.clone());
    for (side, name) in [(Side::sqlite().await, "sqlite"), (Side::ceg().await, "ceg")] {
        clock.set(t1);
        side.events(&[event("a1", "t1", "h1", ThoughtStart, 0, 1)])
            .await
            .unwrap();
        clock.set(t1 - Duration::hours(1));
        side.events(&[event("a1", "t1", "h2", ThoughtStart, 0, 2)])
            .await
            .unwrap();
        side.events(&[event("a1", "t1", "h3", ThoughtStart, 0, 3)])
            .await
            .unwrap();
        let at: Vec<_> = side
            .page(0, 10, None)
            .await
            .unwrap()
            .into_iter()
            .map(|(_, r)| r.admitted_at.unwrap())
            .collect();
        let one = Duration::microseconds(1);
        assert_eq!(at, [t1, t1 + one, t1 + one + one], "{name}");
    }
}

/// A number that was given is never given again, though the row that had it is gone.
async fn the_numbers(side: Side, name: &'static str) {
    side.events(&[
        event("a1", "t1", "h1", ThoughtStart, 0, 1),
        event("a1", "t1", "h1", LlmCall, 0, 2),
    ])
    .await
    .unwrap();
    assert_eq!(side.erase("a1").await.unwrap(), (2, 0), "{name}");
    assert!(side.page(0, 10, None).await.unwrap().is_empty(), "{name}");
    side.events(&[event("a1", "t9", "h1", ThoughtStart, 0, 1)])
        .await
        .unwrap();
    let ids: Vec<_> = side
        .page(0, 10, None)
        .await
        .unwrap()
        .into_iter()
        .map(|(i, _)| i)
        .collect();
    assert_eq!(ids, [3], "{name}");
}

#[tokio::test(flavor = "multi_thread")]
async fn numbers_are_not_given_twice_on_both() {
    on_both(the_numbers).await;
}

/// An erasure of an agent takes its traces whole: every event of them, whoever's, and their calls; and a purge reads who
/// has a trace.
async fn the_erasure(side: Side, name: &'static str) {
    side.events(&[
        event("a1", "t1", "h1", ThoughtStart, 0, 1),
        event("a2", "t1", "h1", LlmCall, 0, 2),
        event("a2", "t2", "h3", ThoughtStart, 0, 2),
        event("a3", "t3", "h4", ThoughtStart, 0, 2),
    ])
    .await
    .unwrap();
    let calls = [
        call("t1", "h1", Some("m1"), "one"),
        call("t1", "h1", None, "two"),
        call("t2", "h3", Some("m1"), "three"),
        call("t3", "h4", Some("m2"), "four"),
    ];
    assert_eq!(side.calls(&calls).await.unwrap(), 4, "{name}");
    assert_eq!(side.calls(&[]).await.unwrap(), 0, "{name}");
    let dir = side.directory();
    // what SQLite names, this store names to nobody: a trace that is kept on this device alone stands in no purge
    let named = |ids: &[&str]| -> Vec<String> {
        if matches!(side, Side::Sqlite(_)) {
            ids.iter().map(|s| (*s).to_owned()).collect()
        } else {
            vec![]
        }
    };
    assert_eq!(
        dir.purge_trace_ids_for_llm_model("m1").await.unwrap(),
        named(&["t1", "t2"]),
        "{name}"
    );
    assert!(
        dir.purge_trace_ids_for_llm_model("zz")
            .await
            .unwrap()
            .is_empty(),
        "{name}"
    );
    assert_eq!(
        dir.purge_trace_ids_signed_by("key-a2").await.unwrap(),
        named(&["t1", "t2"]),
        "{name}"
    );
    assert_eq!(side.erase("a1").await.unwrap(), (2, 2), "{name}");
    let left: Vec<_> = side
        .page(0, 10, None)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, r)| r.trace_id)
        .collect();
    assert_eq!(left, ["t2", "t3"], "{name}");
    assert_eq!(
        dir.purge_trace_ids_for_llm_model("m1").await.unwrap(),
        named(&["t2"]),
        "{name}"
    );
    assert_eq!(side.erase("nobody").await.unwrap(), (0, 0), "{name}");
}

#[tokio::test(flavor = "multi_thread")]
async fn erasure_is_the_same_on_both() {
    on_both(the_erasure).await;
}

/// Spoil the first record of a space of the new store, so that it cannot be read. Its key.
async fn spoil_one(side: &Side, space: &str) -> Vec<u8> {
    let Side::Ceg(b) = side else { unreachable!() };
    let t = b.for_tests();
    let key = t.fact_keys(space).await.unwrap().remove(0);
    t.put_fact(space, &key, b"{not a record").await.unwrap();
    key
}

async fn keys_of(side: &Side, space: &str) -> usize {
    let Side::Ceg(b) = side else { unreachable!() };
    b.for_tests().fact_keys(space).await.unwrap().len()
}

/// An erasure reaches a record that cannot be read: its agent is asked for by its place, and its trace goes with it.
#[tokio::test(flavor = "multi_thread")]
async fn an_erasure_reaches_a_record_that_cannot_be_read() {
    let side = Side::ceg().await;
    side.events(&[
        event("a1", "t1", "h1", ThoughtStart, 0, 1),
        event("a1", "t1", "h1", LlmCall, 0, 2),
        event("a2", "t2", "h2", ThoughtStart, 0, 3),
    ])
    .await
    .unwrap();
    side.calls(&[
        call("t1", "h1", Some("m"), "one"),
        call("t2", "h2", Some("m"), "two"),
    ])
    .await
    .unwrap();
    spoil_one(&side, "TRACE_EVENTS").await;
    let (events, calls) = side.erase("a1").await.unwrap();
    assert_eq!((events, calls), (2, 1));
    assert_eq!(keys_of(&side, "TRACE_EVENTS").await, 1);
    assert_eq!(keys_of(&side, "TRACE_LLM_CALLS").await, 1);
    // the only event of an agent: its trace cannot be named, and the event goes by its place
    let side = Side::ceg().await;
    side.events(&[event("a1", "t1", "h1", ThoughtStart, 0, 1)])
        .await
        .unwrap();
    side.calls(&[call("t1", "h1", Some("m"), "one")])
        .await
        .unwrap();
    spoil_one(&side, "TRACE_EVENTS").await;
    // its calls go with it: the place of the event names the trace
    assert_eq!(side.erase("a1").await.unwrap(), (1, 1));
    assert_eq!(keys_of(&side, "TRACE_EVENTS").await, 0);
    assert_eq!(keys_of(&side, "TRACE_LLM_CALLS").await, 0);
}

/// A trace that is kept on this device alone is named to no purge. Deleting it by key or model takes events that cannot be read
/// by their places, and a call that cannot be read stops the deleting by model: its trace would stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_trace_is_named_to_no_purge_and_is_deleted_here() {
    let side = Side::ceg().await;
    side.events(&[
        event("a2", "t1", "h1", ThoughtStart, 0, 1),
        event("a2", "t1", "h3", ThoughtStart, 0, 1),
        event("a2", "t2", "h2", ThoughtStart, 0, 2),
    ])
    .await
    .unwrap();
    side.calls(&[call("t1", "h1", Some("m"), "one")])
        .await
        .unwrap();
    let dir = side.directory();
    let Side::Ceg(b) = &side else { unreachable!() };
    assert!(dir
        .purge_trace_ids_signed_by("key-a2")
        .await
        .unwrap()
        .is_empty());
    assert!(dir
        .purge_trace_ids_for_llm_model("m")
        .await
        .unwrap()
        .is_empty());
    spoil_one(&side, "TRACE_LLM_CALLS").await;
    b.delete_local_traces_for_llm_model("m")
        .await
        .expect_err("a trace would stay");
    spoil_one(&side, "TRACE_EVENTS").await;
    let (events, calls) = b.delete_local_traces_signed_by("key-a2").await.unwrap();
    assert_eq!((events, calls), (3, 1));
    assert_eq!(keys_of(&side, "TRACE_EVENTS").await, 0);
    assert_eq!(keys_of(&side, "TRACE_LLM_CALLS").await, 0);
}

/// The one difference on purpose: a row that a signature vouches for is not kept here, and is no error.
#[tokio::test(flavor = "multi_thread")]
async fn a_verified_row_is_kept_on_sqlite_and_not_here() {
    let mut row = event("a1", "t1", "h1", ThoughtStart, 0, 1);
    row.signature_verified = true;
    let sqlite = Side::sqlite().await;
    assert_eq!(sqlite.events(&[row.clone()]).await.unwrap().inserted, 1);
    let ceg = Side::ceg().await;
    let said = ceg.events(&[row.clone()]).await.unwrap();
    assert_eq!((said.inserted, said.conflicted), (0, 0));
    assert!(ceg.page(0, 10, None).await.unwrap().is_empty());
    // a mixed batch keeps the local one
    let said = ceg
        .events(&[row, event("a1", "t1", "h1", ThoughtStart, 0, 2)])
        .await
        .unwrap();
    assert_eq!((said.inserted, said.conflicted), (1, 0));
}

/// The store closed and opened again has its rows and its numbers.
#[tokio::test(flavor = "multi_thread")]
async fn the_traces_are_there_after_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let first = {
        let ceg = Side::Ceg(Box::new(CegBackend::open(&path).await.unwrap()));
        ceg.events(&[
            event("a1", "t1", "h1", ThoughtStart, 0, 1),
            event("a1", "t1", "h1", LlmCall, 0, 2),
        ])
        .await
        .unwrap();
        ceg.calls(&[call("t1", "h1", Some("m"), "p")])
            .await
            .unwrap();
        ceg.erase("a1").await.unwrap();
        ceg.events(&[event("a1", "t2", "h1", ThoughtStart, 0, 1)])
            .await
            .unwrap();
        shown(ceg.page(0, 10, None).await)
    };
    let ceg = Side::Ceg(Box::new(CegBackend::open(&path).await.unwrap()));
    assert_eq!(shown(ceg.page(0, 10, None).await), first);
    assert!(first.starts_with("3 "), "{first}");
    // and a number goes on from where it was
    ceg.events(&[event("a1", "t3", "h1", ThoughtStart, 0, 1)])
        .await
        .unwrap();
    let ids: Vec<_> = ceg
        .page(0, 10, None)
        .await
        .unwrap()
        .into_iter()
        .map(|(i, _)| i)
        .collect();
    assert_eq!(ids, [3, 4]);
}

struct Chance(u64);

impl Chance {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

fn a_row(chance: &mut Chance) -> TraceEventRow {
    let kinds = [ThoughtStart, ActionResult, LlmCall];
    let mut row = event(
        chance.pick(&["a1", "a2"]),
        chance.pick(&["t1", "t2", "t3"]),
        chance.pick(&["h1", "h2"]),
        *chance.pick(&kinds),
        chance.below(2) as u32,
        chance.below(3) as i64,
    );
    if chance.below(4) == 0 {
        row.task_id = None;
        row.cost_usd = None;
        row.scrub_ner_ran = None;
        row.payload
            .insert("n".into(), (chance.below(9) as i64).into());
    }
    row
}

async fn a_step(chance: &mut Chance, sides: [&Side; 2]) -> String {
    let (what, a, b): (String, String, String) = match chance.below(20) {
        0..=7 => {
            let rows: Vec<_> = (0..chance.below(4)).map(|_| a_row(chance)).collect();
            let (a, b) = (sides[0].events(&rows).await, sides[1].events(&rows).await);
            let count = |r: Result<InsertReport, Error>| r.map(|r| (r.inserted, r.conflicted));
            ("events".into(), said(count(a)), said(count(b)))
        }
        8..=9 => {
            let rows: Vec<_> = (0..chance.below(3))
                .map(|_| {
                    let model = chance.pick(&[None, Some("m1"), Some("m2")]);
                    call(chance.pick(&["t1", "t2", "t3"]), "h1", *model, "p")
                })
                .collect();
            // this store keeps a call only beside an event of its trace (SQLite keeps it anyway): so only such calls are tried
            let held: Vec<String> = sides[1]
                .page(0, -1, None)
                .await
                .unwrap()
                .into_iter()
                .map(|(_, e)| e.trace_id)
                .collect();
            let rows: Vec<_> = rows
                .into_iter()
                .filter(|r| held.contains(&r.trace_id))
                .collect();
            (
                "calls".into(),
                said(sides[0].calls(&rows).await),
                said(sides[1].calls(&rows).await),
            )
        }
        10..=14 => {
            let after = *chance.pick(&[-1, 0, 1, 2, 5, 9, 40]);
            let limit = *chance.pick(&[-1, 0, 1, 2, 3, 100]);
            let agent = *chance.pick(&[None, Some("a1"), Some("a2"), Some("a3")]);
            (
                format!("page {after} {limit} {agent:?}"),
                shown(sides[0].page(after, limit, agent).await),
                shown(sides[1].page(after, limit, agent).await),
            )
        }
        15 => {
            let agent = *chance.pick(&["a1", "a2", "a3"]);
            (
                format!("erase {agent}"),
                said(sides[0].erase(agent).await),
                said(sides[1].erase(agent).await),
            )
        }
        16 => {
            let model = *chance.pick(&["m1", "m2", "m3"]);
            (
                format!("model {model}"),
                said(
                    sides[0]
                        .directory()
                        .purge_trace_ids_for_llm_model(model)
                        .await
                        .map_err(|e| Error::Backend(e.to_string())),
                ),
                said(
                    sides[1]
                        .directory()
                        .purge_trace_ids_for_llm_model(model)
                        .await
                        .map_err(|e| Error::Backend(e.to_string())),
                ),
            )
        }
        _ => {
            let key = *chance.pick(&["key-a1", "key-a2", "key-a3"]);
            (
                format!("signer {key}"),
                said(
                    sides[0]
                        .directory()
                        .purge_trace_ids_signed_by(key)
                        .await
                        .map_err(|e| Error::Backend(e.to_string())),
                ),
                said(
                    sides[1]
                        .directory()
                        .purge_trace_ids_signed_by(key)
                        .await
                        .map_err(|e| Error::Backend(e.to_string())),
                ),
            )
        }
    };
    // what SQLite names to a purge, this store names to nobody
    let b = if what.starts_with("signer ") || what.starts_with("model ") {
        assert_eq!(b, "ok []", "{what}");
        a.clone()
    } else {
        b
    };
    assert_eq!(a, b, "{what}");
    what
}

async fn by_chance(seed: u64) {
    let (sqlite, ceg) = (Side::sqlite().await, Side::ceg().await);
    let mut chance = Chance(seed);
    let mut seen = vec![];
    for step in 0..400 {
        seen.push(a_step(&mut chance, [&sqlite, &ceg]).await);
        assert!(step < 400);
    }
    assert_eq!(
        shown(sqlite.page(0, -1, None).await),
        shown(ceg.page(0, -1, None).await),
        "the end after {} steps",
        seen.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_calls_by_chance_1() {
    by_chance(0x9E37_79B9_7F4A_7C15).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_calls_by_chance_2() {
    by_chance(0xD1B5_4A32_D192_ED03).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_calls_by_chance_3() {
    by_chance(0x2545_F491_4F6C_DD1D).await;
}

/// A scope that is none of the closed set aborts the whole batch, as SQLite's trigger does: nothing of it is written, and no number is
/// taken for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_scope_that_does_not_exist_is_refused_with_the_whole_batch() {
    let mut said = vec![];
    for side in [Side::sqlite().await, Side::ceg().await] {
        let mut bad = event("a1", "t2", "h2", ThoughtStart, 0, 2);
        bad.cohort_scope = "nowhere".into();
        let both = [event("a1", "t1", "h1", ThoughtStart, 0, 1), bad];
        let refused = side.events(&both).await;
        assert!(refused.is_err(), "a scope that does not exist is refused");
        // nothing of the batch is there, and the next row has the first number
        assert_eq!(shown(side.page(0, -1, None).await), "");
        side.events(&[event("a1", "t3", "h3", ThoughtStart, 0, 3)])
            .await
            .unwrap();
        said.push(shown(side.page(0, -1, None).await));
    }
    assert_eq!(said[0], said[1]);
}
