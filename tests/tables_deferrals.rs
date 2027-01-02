//! Reports of deferrals on SQLite and on the new store (CIRISPersist#1389): the scenes of
//! `src/deferral_reports/sqlite.rs` on both, then the same calls by chance on both, answer by answer.
//!
//! A report names a task and a thought that have to be there. They are made through the services of tasks and
//! thoughts, on both sides, and the delete of a task or thought that a report names is refused on both.
#![cfg(all(
    feature = "sqlite",
    feature = "cirislens_deferral_reports",
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts"
))]

use chrono::{DateTime, Duration, TimeZone, Utc};
use ciris_persist::deferral_reports::sqlite::SqliteDeferralReportBackend;
use ciris_persist::deferral_reports::{
    DeferralFilter, DeferralReport, DeferralReportService, Error,
};
use ciris_persist::store::{Backend, SqliteBackend};
use ciris_persist::tasks::sqlite::SqliteTaskBackend;
use ciris_persist::tasks::{Task, TaskService, TaskStatus};
use ciris_persist::thoughts::sqlite::SqliteThoughtBackend;
use ciris_persist::thoughts::{Thought, ThoughtService, ThoughtStatus, ThoughtType};
use ciris_persist::ClaimResult;

#[cfg(feature = "ceg")]
use ciris_persist::store::ceg::CegBackend;

#[allow(dead_code)]
#[path = "common/answers.rs"]
mod answers;

enum Side {
    Sqlite(SqliteDeferralReportBackend, SqliteBackend),
    #[cfg(feature = "ceg")]
    Ceg(CegBackend),
}

macro_rules! on {
    ($side:expr, $s:ident => $call:expr) => {
        match $side {
            Side::Sqlite($s, _) => $call.await,
            #[cfg(feature = "ceg")]
            Side::Ceg($s) => $call.await,
        }
    };
}

const TASKS: [&str; 3] = ["task-1", "task-2", "Task-3"];
const THOUGHTS: [&str; 3] = ["th-1", "th-2", "Th-3"];

impl Side {
    async fn sqlite() -> Self {
        let b = SqliteBackend::open_in_memory().await.expect("open");
        b.run_migrations().await.expect("migrate");
        Side::Sqlite(SqliteDeferralReportBackend::new(b.conn_handle()), b)
    }

    #[cfg(feature = "ceg")]
    async fn ceg() -> Self {
        Side::Ceg(CegBackend::open_in_memory().await.expect("open"))
    }

    /// Make the tasks and thoughts that reports name. Whether that could be done.
    async fn with_parents(self) -> (Self, bool) {
        let made = match &self {
            Side::Sqlite(_, b) => {
                let (t, h) = (
                    SqliteTaskBackend::new(b.conn_handle()),
                    SqliteThoughtBackend::new(b.conn_handle()),
                );
                parents(&t, &h).await
            }
            #[cfg(feature = "ceg")]
            Side::Ceg(c) => parents(c, c).await,
        };
        (self, made)
    }

    async fn delete_task(&self, id: &str) -> Result<bool, &'static str> {
        match self {
            Side::Sqlite(_, b) => SqliteTaskBackend::new(b.conn_handle())
                .delete_task(id)
                .await
                .map_err(|e| e.kind()),
            #[cfg(feature = "ceg")]
            Side::Ceg(c) => c.delete_task(id).await.map_err(|e| e.kind()),
        }
    }
    async fn delete_thought(&self, id: &str) -> Result<bool, &'static str> {
        match self {
            Side::Sqlite(_, b) => SqliteThoughtBackend::new(b.conn_handle())
                .delete_thought(id)
                .await
                .map_err(|e| e.kind()),
            #[cfg(feature = "ceg")]
            Side::Ceg(c) => c.delete_thought(id).await.map_err(|e| e.kind()),
        }
    }

    async fn record(&self, r: &DeferralReport) -> Result<ClaimResult<DeferralReport>, Error> {
        on!(self, s => s.record_deferral(r.clone()))
    }
    async fn get(&self, id: &str) -> Result<Option<DeferralReport>, Error> {
        on!(self, s => s.get_deferral(id))
    }
    async fn list(&self, f: &DeferralFilter, limit: i64) -> Result<Vec<DeferralReport>, Error> {
        on!(self, s => s.list_active_deferrals(f.clone(), limit))
    }
    async fn resolve(
        &self,
        id: &str,
        at: DateTime<Utc>,
        notes: Option<String>,
    ) -> Result<bool, Error> {
        on!(self, s => s.resolve_deferral(id, at, notes))
    }
}

/// The tasks and thoughts of `TASKS` and `THOUGHTS`. False where the store says that it has no such service yet.
async fn parents(tasks: &impl TaskService, thoughts: &impl ThoughtService) -> bool {
    for id in TASKS {
        let task = Task {
            task_id: id.into(),
            channel_id: "ch-1".into(),
            description: "parent".into(),
            status: TaskStatus::Active,
            priority: 0,
            created_at: base(),
            updated_at: base(),
            parent_task_id: None,
            context: None,
            outcome: None,
            signed_by: None,
            signature: None,
            signed_at: None,
            retry_count: 0,
            updated_info_available: false,
            updated_info_content: None,
            agent_occurrence_id: "occ-test".into(),
            images: None,
        };
        match tasks.upsert_task(task).await {
            Ok(_) => {}
            Err(e) => panic!("a task: {e}"),
        }
    }
    for id in THOUGHTS {
        let thought = Thought {
            thought_id: id.into(),
            source_task_id: TASKS[0].into(),
            channel_id: Some("ch-1".into()),
            thought_type: ThoughtType::standard(),
            status: ThoughtStatus::Pending,
            created_at: base(),
            updated_at: base(),
            round_number: 0,
            content: "parent thought".into(),
            context: None,
            thought_depth: 0,
            ponder_notes: None,
            parent_thought_id: None,
            final_action: None,
            agent_occurrence_id: "occ-test".into(),
        };
        match thoughts.upsert_thought(thought).await {
            Ok(_) => {}
            Err(e) => panic!("a thought: {e}"),
        }
    }
    true
}

fn base() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap()
}

fn at(micros: i64) -> DateTime<Utc> {
    base() + Duration::microseconds(micros)
}

fn report(id: &str, task: &str, thought: &str, created: i64) -> DeferralReport {
    DeferralReport {
        message_id: id.into(),
        task_id: task.into(),
        thought_id: thought.into(),
        package: Some(serde_json::json!({"reason": "out_of_scope"})),
        created_at: at(created),
        resolved_at: None,
        resolution_notes: None,
    }
}

fn stored(said: Result<ClaimResult<DeferralReport>, Error>) -> DeferralReport {
    match said.expect("recorded") {
        ClaimResult::Stored(r) => r,
        ClaimResult::AlreadyClaimed(r) => panic!("already claimed: {r:?}"),
    }
}

fn names(list: &[DeferralReport]) -> Vec<&str> {
    list.iter().map(|r| r.message_id.as_str()).collect()
}

/// A side with its parents. There is no side without them: a report names a task and a thought that are there.
async fn ready(side: Side) -> (Side, bool) {
    side.with_parents().await
}

macro_rules! scenes {
    ($($name:ident),* $(,)?) => {
        mod on_sqlite {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                let (side, made) = super::ready(super::Side::sqlite().await).await;
                super::$name(&side, made).await
            }
            )*
        }
        #[cfg(feature = "ceg")]
        mod on_the_new_store {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                let (side, made) = super::ready(super::Side::ceg().await).await;
                super::$name(&side, made).await
            }
            )*
        }
    };
}

scenes!(
    every_column_comes_back,
    a_second_record_gives_back_the_first,
    a_report_needs_its_task_and_its_thought,
    a_resolved_report_is_not_active,
    the_list_is_filtered_and_in_order,
    resolving_writes_over_the_notes,
    what_is_refused,
    a_named_task_is_not_deleted,
    a_named_thought_is_not_deleted,
    a_named_thought_in_the_cascade_holds_its_task,
);

async fn every_column_comes_back(side: &Side, _parents: bool) {
    let mut r = report("m", TASKS[0], THOUGHTS[0], 3);
    r.resolved_at = Some(at(9));
    r.resolution_notes = Some("noted \"é\"".into());
    r.package = Some(serde_json::Value::Null);
    assert_eq!(stored(side.record(&r).await), r);
    assert_eq!(side.get("m").await.unwrap(), Some(r));
    let mut bare = report("bare", TASKS[1], THOUGHTS[1], 3);
    bare.package = None;
    assert_eq!(stored(side.record(&bare).await), bare);
    assert_eq!(side.get("bare").await.unwrap(), Some(bare));
    assert_eq!(side.get("none").await.unwrap(), None);
}

async fn a_second_record_gives_back_the_first(side: &Side, _parents: bool) {
    let first = report("m", TASKS[0], THOUGHTS[0], 1);
    stored(side.record(&first).await);
    let mut second = report("m", TASKS[1], THOUGHTS[1], 2);
    second.package = None;
    match side.record(&second).await.unwrap() {
        ClaimResult::AlreadyClaimed(held) => assert_eq!(held, first),
        ClaimResult::Stored(_) => panic!("stored twice"),
    }
    assert_eq!(side.get("m").await.unwrap(), Some(first));
}

async fn a_report_needs_its_task_and_its_thought(side: &Side, parents: bool) {
    if !parents {
        eprintln!("LEFT OUT: a report needs its task and its thought");
        return;
    }
    let kind = |e: Error| e.kind();
    let dangling_both = report("a", "no-task", "no-thought", 1);
    assert_eq!(
        side.record(&dangling_both).await.map(|_| ()).map_err(kind),
        Err("deferral_reports_conflict")
    );
    let dangling_thought = report("b", TASKS[0], "no-thought", 1);
    assert_eq!(
        side.record(&dangling_thought)
            .await
            .map(|_| ())
            .map_err(kind),
        Err("deferral_reports_conflict")
    );
    let dangling_task = report("c", "no-task", THOUGHTS[0], 1);
    assert_eq!(
        side.record(&dangling_task).await.map(|_| ()).map_err(kind),
        Err("deferral_reports_conflict")
    );
    assert_eq!(side.get("a").await.unwrap(), None);
    assert!(side
        .list(&DeferralFilter::default(), 10)
        .await
        .unwrap()
        .is_empty());
}

/// SQLite's foreign key: a task that a report names cannot be deleted, and one that no report names can.
async fn a_named_task_is_not_deleted(side: &Side, _parents: bool) {
    let kind = |e: Error| e.kind();
    stored(side.record(&report("m", TASKS[1], THOUGHTS[0], 1)).await);
    assert_eq!(side.delete_task(TASKS[1]).await, Err("tasks_conflict"));
    // it is there still, and so is the report
    assert!(side.get("m").await.unwrap().is_some());
    assert_eq!(
        side.record(&report("n", TASKS[1], THOUGHTS[0], 2))
            .await
            .map(|_| ())
            .map_err(kind),
        Ok(())
    );
    // one that is not named goes
    assert_eq!(side.delete_task(TASKS[2]).await, Ok(true));
    assert_eq!(side.delete_task(TASKS[2]).await, Ok(false));
}

async fn a_named_thought_is_not_deleted(side: &Side, _parents: bool) {
    stored(side.record(&report("m", TASKS[0], THOUGHTS[1], 1)).await);
    assert_eq!(
        side.delete_thought(THOUGHTS[1]).await,
        Err("thoughts_conflict")
    );
    assert_eq!(side.delete_thought(THOUGHTS[2]).await, Ok(true));
    // a resolved report names it still
    assert!(side.resolve("m", at(5), None).await.unwrap());
    assert_eq!(
        side.delete_thought(THOUGHTS[1]).await,
        Err("thoughts_conflict")
    );
    assert!(side.get("m").await.unwrap().is_some());
}

/// The thoughts of a task go with it, and one of them that a report names holds the whole delete.
async fn a_named_thought_in_the_cascade_holds_its_task(side: &Side, _parents: bool) {
    // the report names another task, and a thought of the first one
    stored(side.record(&report("m", TASKS[1], THOUGHTS[1], 1)).await);
    assert_eq!(side.delete_task(TASKS[0]).await, Err("tasks_conflict"));
    assert!(side.get("m").await.unwrap().is_some());
    // nothing went: the other thoughts of it are there, and the delete of one still says what holds it
    assert_eq!(side.delete_thought(THOUGHTS[0]).await, Ok(true));
    assert_eq!(side.delete_task(TASKS[0]).await, Err("tasks_conflict"));
}

async fn a_resolved_report_is_not_active(side: &Side, _parents: bool) {
    for (id, t) in [("a", 1), ("b", 2), ("c", 3)] {
        stored(side.record(&report(id, TASKS[0], THOUGHTS[0], t)).await);
    }
    let all = DeferralFilter::default();
    assert_eq!(names(&side.list(&all, 10).await.unwrap()), ["c", "b", "a"]);
    assert!(side
        .resolve("b", at(10), Some("done".into()))
        .await
        .unwrap());
    assert_eq!(names(&side.list(&all, 10).await.unwrap()), ["c", "a"]);
    let got = side.get("b").await.unwrap().unwrap();
    assert_eq!(
        (got.resolved_at, got.resolution_notes),
        (Some(at(10)), Some("done".into()))
    );
    // a report that was written resolved is not active
    let mut done = report("d", TASKS[0], THOUGHTS[0], 9);
    done.resolved_at = Some(at(9));
    stored(side.record(&done).await);
    assert_eq!(names(&side.list(&all, 10).await.unwrap()), ["c", "a"]);
}

async fn the_list_is_filtered_and_in_order(side: &Side, _parents: bool) {
    // equal times are ordered by the greater id first, as bytes
    for (id, task, thought, t) in [
        ("a", 0, 0, 5),
        ("B", 0, 1, 5),
        ("é", 1, 0, 5),
        ("z", 1, 1, 7),
        ("m", 0, 0, 1),
        ("10", 2, 2, 3),
    ] {
        stored(
            side.record(&report(id, TASKS[task], THOUGHTS[thought], t))
                .await,
        );
    }
    let by = |f: &dyn Fn(&mut DeferralFilter)| {
        let mut filter = DeferralFilter::default();
        f(&mut filter);
        filter
    };
    let run = |f: DeferralFilter, limit: i64| {
        let side = &side;
        async move {
            let l = side.list(&f, limit).await.unwrap();
            names(&l).into_iter().map(str::to_owned).collect::<Vec<_>>()
        }
    };
    assert_eq!(run(by(&|_| ()), 50).await, ["z", "é", "a", "B", "10", "m"]);
    assert_eq!(run(by(&|_| ()), 3).await, ["z", "é", "a"]);
    assert_eq!(
        run(by(&|f| f.task_id = Some(TASKS[0].into())), 50).await,
        ["a", "B", "m"]
    );
    assert_eq!(
        run(by(&|f| f.thought_id = Some(THOUGHTS[1].into())), 50).await,
        ["z", "B"]
    );
    assert_eq!(
        run(
            by(&|f| {
                f.task_id = Some(TASKS[0].into());
                f.thought_id = Some(THOUGHTS[1].into());
            }),
            50
        )
        .await,
        ["B"]
    );
    assert_eq!(
        run(by(&|f| f.created_after = Some(at(5))), 50).await,
        ["z", "é", "a", "B"]
    );
    assert_eq!(
        run(by(&|f| f.created_before = Some(at(3))), 50).await,
        ["10", "m"]
    );
    assert_eq!(
        run(
            by(&|f| {
                f.created_after = Some(at(2));
                f.created_before = Some(at(5));
                f.task_id = Some(TASKS[1].into());
            }),
            50
        )
        .await,
        ["é"]
    );
    assert_eq!(
        run(by(&|f| f.task_id = Some("none".into())), 50).await,
        Vec::<String>::new()
    );
}

async fn resolving_writes_over_the_notes(side: &Side, _parents: bool) {
    assert!(!side.resolve("none", at(1), None).await.unwrap());
    stored(side.record(&report("m", TASKS[0], THOUGHTS[0], 1)).await);
    assert!(side
        .resolve("m", at(5), Some("first".into()))
        .await
        .unwrap());
    // again: the time and the notes are written over, and none is a NULL
    assert!(side.resolve("m", at(6), None).await.unwrap());
    let got = side.get("m").await.unwrap().unwrap();
    assert_eq!((got.resolved_at, got.resolution_notes), (Some(at(6)), None));
    assert!(side
        .list(&DeferralFilter::default(), 5)
        .await
        .unwrap()
        .is_empty());
}

async fn what_is_refused(side: &Side, _parents: bool) {
    let kind = |e: Error| e.kind();
    for bad in 0..3 {
        let mut r = report("x", TASKS[0], THOUGHTS[0], 1);
        match bad {
            0 => r.message_id.clear(),
            1 => r.task_id.clear(),
            _ => r.thought_id.clear(),
        }
        assert_eq!(
            side.record(&r).await.map(|_| ()).map_err(kind),
            Err("deferral_reports_invalid_argument")
        );
    }
    assert_eq!(
        side.get("").await.map_err(kind),
        Err("deferral_reports_invalid_argument")
    );
    assert_eq!(
        side.resolve("", at(1), None).await.map_err(kind),
        Err("deferral_reports_invalid_argument")
    );
    for limit in [0, -1, 10_001] {
        assert_eq!(
            side.list(&DeferralFilter::default(), limit)
                .await
                .map(|_| ())
                .map_err(kind),
            Err("deferral_reports_invalid_argument")
        );
    }
    assert!(side.list(&DeferralFilter::default(), 10_000).await.is_ok());
}

/// After a close and an open the answers are the same.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread")]
async fn the_new_store_answers_the_same_after_it_is_opened_again() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let (side, _) = ready(Side::Ceg(CegBackend::open(&path).await.expect("open"))).await;
    for (id, t) in [("a", 1), ("b", 1), ("c", 2)] {
        stored(side.record(&report(id, TASKS[0], THOUGHTS[0], t)).await);
    }
    side.resolve("b", at(9), Some("n".into())).await.unwrap();
    let f = DeferralFilter {
        task_id: Some(TASKS[0].into()),
        ..Default::default()
    };
    let before = serde_json::to_string(&side.list(&f, 10).await.unwrap()).unwrap();
    drop(side);
    let side = Side::Ceg(CegBackend::open(&path).await.expect("open again"));
    assert_eq!(
        serde_json::to_string(&side.list(&f, 10).await.unwrap()).unwrap(),
        before
    );
    assert_eq!(names(&side.list(&f, 10).await.unwrap()), ["c", "a"]);
    assert_eq!(
        side.get("b")
            .await
            .unwrap()
            .unwrap()
            .resolution_notes
            .as_deref(),
        Some("n")
    );
}

// ---- the same calls by chance on both

#[cfg(feature = "ceg")]
mod by_chance {
    use super::*;

    /// SplitMix64: the same numbers from the same seed, on every machine.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
        fn one_in(&mut self, n: usize) -> bool {
            self.below(n) == 0
        }
        fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
            &from[self.below(from.len())]
        }
    }

    const IDS: [&str; 7] = ["a", "B", "é", "z", "m", "10", "it's \"q\""];
    const PARENT_TASKS: [&str; 4] = ["task-1", "task-2", "Task-3", "no-task"];
    const PARENT_THOUGHTS: [&str; 4] = ["th-1", "th-2", "Th-3", "no-thought"];

    fn moment(r: &mut Rng) -> DateTime<Utc> {
        match r.below(40) {
            0 => {
                Utc.with_ymd_and_hms(1965, 5, 5, 5, 5, 5).unwrap()
                    + Duration::microseconds(r.below(3) as i64)
            }
            1 => Utc.with_ymd_and_hms(9000, 1, 1, 0, 0, 0).unwrap(),
            // some have a part of a microsecond: it is cut off, not rounded
            _ => {
                let part = if r.one_in(3) { r.below(1000) as i64 } else { 0 };
                at(r.below(6) as i64) + Duration::nanoseconds(part)
            }
        }
    }

    fn a_value(r: &mut Rng) -> Option<serde_json::Value> {
        Some(match r.below(6) {
            0 => return None,
            1 => serde_json::Value::Null,
            2 => serde_json::json!({"z": 1, "a": [1, 2.5, null, "é"]}),
            3 => serde_json::json!([]),
            4 => serde_json::json!(1.0),
            _ => serde_json::json!("text \u{0}"),
        })
    }

    fn shown<T: serde::Serialize>(said: Result<T, Error>) -> String {
        match said {
            Ok(v) => serde_json::to_string(&v).unwrap(),
            Err(e) => format!("error {}", e.kind()),
        }
    }

    fn claimed(said: Result<ClaimResult<DeferralReport>, Error>) -> String {
        match said {
            Ok(ClaimResult::Stored(r)) => format!("stored {}", serde_json::to_string(&r).unwrap()),
            Ok(ClaimResult::AlreadyClaimed(r)) => {
                format!("claimed {}", serde_json::to_string(&r).unwrap())
            }
            Err(e) => format!("error {}", e.kind()),
        }
    }

    async fn run(seed: u64, steps: usize) {
        let (old, _) = ready(Side::sqlite().await).await; // AT-THE-CUT
        let (new, _) = ready(Side::ceg().await).await;
        let mut answers = answers::Answers::open("deferrals", seed, steps + steps.div_ceil(25));
        let mut asked = 0;
        let mut r = Rng(seed);
        for step in 0..steps {
            let (what, a, b): (String, String, String) = match r.below(10) {
                0..=3 => {
                    let mut d = report(
                        r.pick(&IDS),
                        r.pick(&PARENT_TASKS),
                        r.pick(&PARENT_THOUGHTS),
                        0,
                    );
                    if r.one_in(25) {
                        match r.below(3) {
                            0 => d.message_id.clear(),
                            1 => d.task_id.clear(),
                            _ => d.thought_id.clear(),
                        }
                    }
                    d.package = a_value(&mut r);
                    d.created_at = moment(&mut r);
                    d.resolved_at = r.one_in(5).then(|| moment(&mut r));
                    d.resolution_notes = r.one_in(5).then(|| "n".to_owned());
                    (
                        format!("record {}", serde_json::to_string(&d).unwrap()),
                        claimed(old.record(&d).await), // AT-THE-CUT
                        claimed(new.record(&d).await),
                    )
                }
                4 => {
                    let id = if r.one_in(20) { "" } else { r.pick(&IDS) };
                    (
                        format!("get {id:?}"),
                        shown(old.get(id).await), // AT-THE-CUT
                        shown(new.get(id).await),
                    )
                }
                5 | 6 => {
                    let id = if r.one_in(20) { "" } else { r.pick(&IDS) };
                    let (when, notes) =
                        (moment(&mut r), r.one_in(2).then(|| "resolved".to_owned()));
                    (
                        format!("resolve {id:?} {when} {notes:?}"),
                        shown(old.resolve(id, when, notes.clone()).await), // AT-THE-CUT
                        shown(new.resolve(id, when, notes).await),
                    )
                }
                _ => {
                    let mut f = DeferralFilter::default();
                    if r.one_in(3) {
                        f.task_id = Some(r.pick(&PARENT_TASKS).to_string());
                    }
                    if r.one_in(3) {
                        f.thought_id = Some(r.pick(&PARENT_THOUGHTS).to_string());
                    }
                    if r.one_in(3) {
                        f.created_after = Some(moment(&mut r));
                    }
                    if r.one_in(3) {
                        f.created_before = Some(moment(&mut r));
                    }
                    let limit = *r.pick(&[1, 2, 3, 50, 10_000, 0, -1, 10_001]);
                    (
                        format!("list {f:?} {limit}"),
                        shown(old.list(&f, limit).await), // AT-THE-CUT
                        shown(new.list(&f, limit).await),
                    )
                }
            };
            answers.check(asked, &what, &a, &b);
            asked += 1;
            assert_eq!(a, b, "seed {seed} step {step}: {what}"); // AT-THE-CUT
            if step % 25 == 0 {
                // every report, as one answer
                let (mut a, mut b) = (String::new(), String::new());
                for id in IDS {
                    a += &shown(old.get(id).await); // AT-THE-CUT
                    b += &shown(new.get(id).await);
                }
                answers.check(asked, &"all", &a, &b);
                asked += 1;
                assert_eq!(a, b, "seed {seed} step {step}: the reports after {what}");
                // AT-THE-CUT
            }
        }
        answers.finish();
    }

    fn steps() -> usize {
        std::env::var("DEFERRALS_STEPS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(3_000)
    }

    macro_rules! seeds {
        ($($name:ident = $seed:literal),*) => {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $name() { run($seed, steps()).await }
            )*
        };
    }
    seeds!(
        seed_1 = 1,
        seed_2 = 2,
        seed_3 = 3,
        seed_7 = 7,
        seed_42 = 42,
        seed_1001 = 1001
    );
}

/// A report that lands as its task or thought is deleted: the report is never left without what it names.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_and_a_delete_at_the_same_moment_leave_no_report_without_its_parent() {
    use std::sync::Arc;
    let Side::Ceg(b) = Side::ceg().await else {
        unreachable!()
    };
    let b = Arc::new(b);
    for round in 0..150 {
        let (task, thought) = (format!("rt-{round}"), format!("rh-{round}"));
        let t = Task {
            task_id: task.clone(),
            channel_id: "ch-1".into(),
            description: "parent".into(),
            status: TaskStatus::Active,
            priority: 0,
            created_at: base(),
            updated_at: base(),
            parent_task_id: None,
            context: None,
            outcome: None,
            signed_by: None,
            signature: None,
            signed_at: None,
            retry_count: 0,
            updated_info_available: false,
            updated_info_content: None,
            agent_occurrence_id: "occ-test".into(),
            images: None,
        };
        b.upsert_task(t).await.unwrap();
        b.upsert_thought(Thought {
            thought_id: thought.clone(),
            source_task_id: task.clone(),
            channel_id: Some("ch-1".into()),
            thought_type: ThoughtType::standard(),
            status: ThoughtStatus::Pending,
            created_at: base(),
            updated_at: base(),
            round_number: 0,
            content: "parent thought".into(),
            context: None,
            thought_depth: 0,
            ponder_notes: None,
            parent_thought_id: None,
            final_action: None,
            agent_occurrence_id: "occ-test".into(),
        })
        .await
        .unwrap();
        let start = Arc::new(tokio::sync::Barrier::new(2));
        let (w, s1) = (b.clone(), start.clone());
        let r = report(&format!("rm-{round}"), &task, &thought, 1);
        let write = tokio::spawn(async move {
            s1.wait().await;
            w.record_deferral(r).await
        });
        let (d, s2) = (b.clone(), start.clone());
        let id = task.clone();
        let delete = tokio::spawn(async move {
            s2.wait().await;
            d.delete_task(&id).await
        });
        let wrote = write.await.unwrap();
        let deleted = delete.await.unwrap();
        // one of them went through, and where the report is held the task is there
        let held = b.get_deferral(&format!("rm-{round}")).await.unwrap();
        let there = b.get_task(&task).await.unwrap().is_some();
        assert!(
            held.is_none() || there,
            "round {round}: a report without its task (wrote {:?}, deleted {:?})",
            wrote.as_ref().map(|_| ()),
            deleted
        );
    }
}
