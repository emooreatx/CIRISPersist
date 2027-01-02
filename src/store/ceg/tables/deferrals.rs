//! Reports of deferrals ([`DeferralReportService`]).
//!
//! A report has the seven columns of `cirislens_deferral_reports`. It refers to a task and a thought, which have to be
//! there when it is written, as SQLite's foreign keys have it. Lists:
//! - the reports that are not resolved, by `created_at`, the newest first: all, by task, by thought;
//! - every report by task, and by thought, whether resolved or not: what a task or a thought is still named by
//!   ([`of_task`], [`of_thought`]).

use chrono::{DateTime, Utc};

use super::{named, time_text, Batch, KeyedBy, Row, Table, Unread};
use crate::deferral_reports::types::{DeferralFilter, DeferralReport};
use crate::deferral_reports::DeferralReportService;
use crate::deferral_reports::Error;
use crate::store::ceg::blobs::facts::is_there;
use crate::store::ceg::{spaces, CegBackend, CegStore};
use crate::ClaimResult;

const OPEN: u8 = 1;
const OPEN_OF_TASK: u8 = 2;
const OPEN_OF_THOUGHT: u8 = 3;
const OF_TASK: u8 = 4;
const OF_THOUGHT: u8 = 5;

pub(crate) const DEFERRALS: Table = Table {
    name: "cirislens_deferral_reports",
    rows: spaces::DEFERRALS,
    lists: spaces::DEFERRALS_LISTED,
    keyed_by: KeyedBy::Texts(&["message_id"]),
    places,
};

/// A time in a place, so that the later one comes first. Every time has its place, also one before 1970.
fn newest_first(at: i64) -> [u8; 8] {
    (!((at as u64) ^ (1 << 63))).to_be_bytes()
}

fn list(tag: u8, id: &str) -> Vec<u8> {
    let mut list = vec![tag];
    list.extend(named(&[id.as_bytes()]));
    list
}

/// A time as `parse_datetime` of SQLite's code reads it.
fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let normalized = if s.contains('T') {
        s.to_owned()
    } else {
        format!("{}+00:00", s.replacen(' ', "T", 1))
    };
    DateTime::parse_from_rfc3339(&normalized)
        .ok()
        .map(|t| t.with_timezone(&Utc))
}

fn text_of<'a>(row: &'a Row, column: &str) -> &'a str {
    row.text_opt(column).ok().flatten().unwrap_or("")
}

fn when(row: &Row) -> i64 {
    let text = row.text_opt("created_at").ok().flatten();
    text.and_then(parse_time)
        .map_or(0, |t| t.timestamp_micros())
}

fn places(row: &Row) -> Vec<Vec<u8>> {
    let (task, thought) = (text_of(row, "task_id"), text_of(row, "thought_id"));
    let mut places = vec![list(OF_TASK, task), list(OF_THOUGHT, thought)];
    if !matches!(row.text_opt("resolved_at"), Ok(Some(_))) {
        let at = newest_first(when(row));
        for mut open in [
            vec![OPEN],
            list(OPEN_OF_TASK, task),
            list(OPEN_OF_THOUGHT, thought),
        ] {
            open.extend_from_slice(&at);
            places.push(open);
        }
    }
    places
}

/// Is a report written that names this task? A task that is named cannot be deleted, as with SQLite's foreign key.
pub(crate) fn of_task(store: &CegStore, task_id: &str) -> Result<bool, ceg_store::Error> {
    names(store, &list(OF_TASK, task_id))
}

/// The same for a thought.
pub(crate) fn of_thought(store: &CegStore, thought_id: &str) -> Result<bool, ceg_store::Error> {
    names(store, &list(OF_THOUGHT, thought_id))
}

fn names(store: &CegStore, list: &[u8]) -> Result<bool, ceg_store::Error> {
    Ok(store
        .facts(DEFERRALS.lists, list, 1)?
        .first()
        .is_some_and(|k| k.starts_with(list)))
}

fn json_text(value: Option<&serde_json::Value>) -> Option<String> {
    value.map(|v| serde_json::to_string(v).unwrap_or_default())
}

fn row_of(r: &DeferralReport) -> Row {
    let mut row = Row::default();
    row.set("message_id", r.message_id.as_str())
        .set("task_id", r.task_id.as_str())
        .set("thought_id", r.thought_id.as_str())
        .set("package", json_text(r.package.as_ref()))
        .set("created_at", time_text(r.created_at))
        .set("resolved_at", r.resolved_at.map(time_text))
        .set("resolution_notes", r.resolution_notes.as_deref());
    row
}

fn time_of(row: &Row, column: &str) -> Result<DateTime<Utc>, Unread> {
    let text = row.text(column)?;
    parse_time(text).ok_or_else(|| Unread(format!("the column {column} is no time")))
}

fn report_of(row: &Row) -> Result<DeferralReport, Unread> {
    Ok(DeferralReport {
        message_id: row.text("message_id")?.to_owned(),
        task_id: row.text("task_id")?.to_owned(),
        thought_id: row.text("thought_id")?.to_owned(),
        package: row.json_opt("package")?,
        created_at: time_of(row, "created_at")?,
        resolved_at: match row.text_opt("resolved_at")? {
            None => None,
            Some(_) => Some(time_of(row, "resolved_at")?),
        },
        resolution_notes: row.text_opt("resolution_notes")?.map(str::to_owned),
    })
}

fn unreadable(e: &ceg_store::Error) -> bool {
    matches!(
        e,
        ceg_store::Error::Damaged { .. } | ceg_store::Error::Invalid(_)
    )
}

fn validate(r: &DeferralReport) -> Result<(), Error> {
    for (name, value) in [
        ("message_id", &r.message_id),
        ("task_id", &r.task_id),
        ("thought_id", &r.thought_id),
    ] {
        if value.is_empty() {
            return Err(Error::InvalidArgument(format!("{name} required")));
        }
    }
    Ok(())
}

impl DeferralReportService for CegBackend {
    async fn record_deferral(
        &self,
        report: DeferralReport,
    ) -> Result<ClaimResult<DeferralReport>, Error> {
        validate(&report)?;
        let row = row_of(&report);
        self.statements("record_deferral", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let key = DEFERRALS.key_of(&row)?;
            // one that is there is given back, and its task and thought are not looked at
            // one that cannot be read is written over: that is the way out of it
            match DEFERRALS.get(store, &key) {
                Ok(Some(held)) => return Ok(ClaimResult::AlreadyClaimed(report_of(&held)?)),
                Ok(None) => {}
                Err(e) if unreadable(&e) => {}
                Err(e) => return Err(e.into()),
            }
            let parent = |space, id: &str| is_there(store, space, &named(&[id.as_bytes()]));
            if !parent(spaces::TASKS, &report.task_id)?
                || !parent(spaces::THOUGHTS, &report.thought_id)?
            {
                return Err(Error::Conflict(
                    "record_deferral insert: FOREIGN KEY constraint failed".into(),
                )
                .into());
            }
            // what does not read back is not kept
            let stored = report_of(&row)?;
            let mut batch = Batch::default();
            DEFERRALS.put(store, &mut batch, &row)?;
            batch.write(store)?;
            Ok(ClaimResult::Stored(stored))
        })
        .await
    }

    async fn get_deferral(&self, message_id: &str) -> Result<Option<DeferralReport>, Error> {
        if message_id.is_empty() {
            return Err(Error::InvalidArgument("message_id required".into()));
        }
        let id = message_id.to_owned();
        let absence = self.absence();
        self.store("get_deferral", move |store| {
            absence.may_lack("get_deferral");
            let row = DEFERRALS.get(store, &DEFERRALS.at(&[&id]))?;
            Ok(row.map(|r| report_of(&r)).transpose()?)
        })
        .await
    }

    async fn list_active_deferrals(
        &self,
        filter: DeferralFilter,
        limit: i64,
    ) -> Result<Vec<DeferralReport>, Error> {
        if !(1..=10_000).contains(&limit) {
            return Err(Error::InvalidArgument(format!(
                "limit must be in [1, 10000], got {limit}"
            )));
        }
        let limit = usize::try_from(limit).unwrap_or(usize::MAX);
        let list = match (&filter.task_id, &filter.thought_id) {
            (Some(task), _) => list(OPEN_OF_TASK, task),
            (None, Some(thought)) => list(OPEN_OF_THOUGHT, thought),
            (None, None) => vec![OPEN],
        };
        let after = filter.created_after.map(time_text);
        let before = filter.created_before.map(time_text);
        // the newest that can be in the result
        let mut from = list.clone();
        if let Some(t) = filter.created_before {
            from.extend_from_slice(&newest_first(t.timestamp_micros()));
        }
        let oldest = filter.created_after.map(|t| t.timestamp_micros());
        let absence = self.absence();
        self.listing("list_active_deferrals", move |store| {
            absence.may_lack("list_active_deferrals");
            let mut items: Vec<DeferralReport> = vec![];
            // a report that cannot be read is left out and counted: the list is for people
            DEFERRALS.serving("list_active_deferrals").each_group_in(
                store,
                &list,
                &from,
                &mut |mut group| {
                    group.sort_by(|a, b| order_key(b).cmp(&order_key(a)));
                    if let (Some(oldest), Some(first)) = (oldest, group.first()) {
                        if when(first) < oldest {
                            return Ok(false);
                        }
                    }
                    for row in group {
                        let created = text_of(&row, "created_at");
                        let fits = !matches!(row.text_opt("resolved_at"), Ok(Some(_)))
                            && filter
                                .task_id
                                .as_deref()
                                .is_none_or(|t| text_of(&row, "task_id") == t)
                            && filter
                                .thought_id
                                .as_deref()
                                .is_none_or(|t| text_of(&row, "thought_id") == t)
                            && after.as_deref().is_none_or(|a| created >= a)
                            && before.as_deref().is_none_or(|b| created <= b);
                        if !fits {
                            continue;
                        }
                        match report_of(&row) {
                            Ok(r) => items.push(r),
                            Err(_) => absence.left_out("list_active_deferrals"),
                        }
                        if items.len() == limit {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                },
            )?;
            Ok(items)
        })
        .await
    }

    async fn resolve_deferral(
        &self,
        message_id: &str,
        resolved_at: DateTime<Utc>,
        resolution_notes: Option<String>,
    ) -> Result<bool, Error> {
        if message_id.is_empty() {
            return Err(Error::InvalidArgument("message_id required".into()));
        }
        let id = message_id.to_owned();
        let resolved = time_text(resolved_at);
        self.statements("resolve_deferral", move |s| {
            let (store, _alone) = (s.store, s.lock());
            let at = DEFERRALS.at(&[&id]);
            let mut row = match DEFERRALS.get(store, &at) {
                Ok(Some(row)) => row,
                Ok(None) => return Ok(false),
                // one that cannot be read is closed: what was in it is lost, and the notes say so
                Err(e) if unreadable(&e) => {
                    let mut row = Row::default();
                    row.set("message_id", id.as_str());
                    row.set("task_id", "");
                    row.set("thought_id", "");
                    row.set("package", None::<String>);
                    row.set("created_at", time_text(resolved_at));
                    let said = "the report could not be read";
                    row.set("resolved_at", resolved.clone());
                    row.set(
                        "resolution_notes",
                        Some(match &resolution_notes {
                            Some(notes) => format!("{said}; {notes}"),
                            None => said.to_owned(),
                        }),
                    );
                    let mut batch = Batch::default();
                    DEFERRALS.put(store, &mut batch, &row)?;
                    batch.write(store)?;
                    return Ok(true);
                }
                Err(e) => return Err(e.into()),
            };
            row.set("resolved_at", resolved);
            row.set("resolution_notes", resolution_notes);
            let mut batch = Batch::default();
            DEFERRALS.put(store, &mut batch, &row)?;
            batch.write(store)?;
            Ok(true)
        })
        .await
    }
}

/// What SQL orders by: the creation time as text, then the id.
fn order_key(row: &Row) -> (&str, &str) {
    (text_of(row, "created_at"), text_of(row, "message_id"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::ceg::blobs::facts::Batch as Facts;
    use chrono::TimeZone;

    fn at(micros: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap() + chrono::Duration::microseconds(micros)
    }

    fn report(id: &str, task: &str, thought: &str, created: i64) -> DeferralReport {
        DeferralReport {
            message_id: id.into(),
            task_id: task.into(),
            thought_id: thought.into(),
            package: Some(serde_json::json!({"why": "x"})),
            created_at: at(created),
            resolved_at: None,
            resolution_notes: None,
        }
    }

    /// Until the tasks and thoughts are on this store, their facts are put in place by hand.
    async fn with_parents() -> CegBackend {
        let b = CegBackend::open_in_memory().await.unwrap();
        b.statements::<_, Error, _>("a test", |s| {
            let _alone = s.lock();
            let mut batch = Facts::default();
            for t in ["t1", "t2"] {
                batch.put(
                    spaces::TASKS,
                    named(&[t.as_bytes()]).to_vec(),
                    b"{}".to_vec(),
                );
            }
            for t in ["h1", "h2"] {
                batch.put(
                    spaces::THOUGHTS,
                    named(&[t.as_bytes()]).to_vec(),
                    b"{}".to_vec(),
                );
            }
            batch.write(s.store)?;
            Ok(())
        })
        .await
        .unwrap();
        b
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_rules_of_the_sqlite_service() {
        let b = with_parents().await;
        let kind = |e: Error| e.to_string();
        // a parent that is not there is a conflict
        assert!(b
            .record_deferral(report("m", "none", "h1", 1))
            .await
            .is_err_and(|e| matches!(e, Error::Conflict(_))));
        assert!(b
            .record_deferral(report("m", "t1", "none", 1))
            .await
            .is_err_and(|e| matches!(e, Error::Conflict(_))));
        assert!(matches!(
            b.record_deferral(report("m1", "t1", "h1", 5))
                .await
                .unwrap(),
            ClaimResult::Stored(_)
        ));
        // the first one stays; the parents of the second are not looked at
        match b
            .record_deferral(report("m1", "gone", "gone", 9))
            .await
            .unwrap()
        {
            ClaimResult::AlreadyClaimed(held) => {
                assert_eq!((held.task_id.as_str(), held.created_at), ("t1", at(5)))
            }
            ClaimResult::Stored(_) => panic!("stored twice"),
        }
        for (id, t, h, c) in [
            ("m2", "t1", "h2", 5),
            ("m3", "t2", "h1", 7),
            ("m4", "t2", "h2", 1),
        ] {
            b.record_deferral(report(id, t, h, c)).await.unwrap();
        }
        let ids = |v: Vec<DeferralReport>| v.into_iter().map(|r| r.message_id).collect::<Vec<_>>();
        let all = DeferralFilter::default();
        // newest first, and the same moment by message id, larger first
        assert_eq!(
            ids(b.list_active_deferrals(all.clone(), 10).await.unwrap()),
            ["m3", "m2", "m1", "m4"]
        );
        let for_task = DeferralFilter {
            task_id: Some("t1".into()),
            ..all.clone()
        };
        assert_eq!(
            ids(b.list_active_deferrals(for_task, 10).await.unwrap()),
            ["m2", "m1"]
        );
        let window = DeferralFilter {
            created_after: Some(at(5)),
            created_before: Some(at(7)),
            ..all.clone()
        };
        assert_eq!(
            ids(b.list_active_deferrals(window, 10).await.unwrap()),
            ["m3", "m2", "m1"]
        );
        // resolving takes a report from the list and writes over the notes
        assert!(b
            .resolve_deferral("m3", at(20), Some("done".into()))
            .await
            .unwrap());
        assert!(b.resolve_deferral("m3", at(30), None).await.unwrap());
        let held = b.get_deferral("m3").await.unwrap().unwrap();
        assert_eq!(
            (held.resolved_at, held.resolution_notes),
            (Some(at(30)), None)
        );
        assert!(!b.resolve_deferral("nope", at(1), None).await.unwrap());
        assert_eq!(
            ids(b.list_active_deferrals(all.clone(), 2).await.unwrap()),
            ["m2", "m1"]
        );
        assert!(b
            .list_active_deferrals(all, 0)
            .await
            .is_err_and(|e| kind(e).contains("limit")));
        // the reports that name a task are found for the refusal of its delete
        b.store::<_, Error, _>("a test", |store| {
            assert!(of_task(store, "t1").unwrap());
            assert!(!of_task(store, "t9").unwrap());
            assert!(of_thought(store, "h2").unwrap());
            Ok(())
        })
        .await
        .unwrap();
    }

    /// The list of the open ones is for people: it serves the rest and counts what it left out. One read by its id is the error, and the
    /// report is written over or closed by its id.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_open_report_that_cannot_be_read_is_left_out_and_counted() {
        let b = with_parents().await;
        b.record_deferral(report("m1", "t1", "h1", 1))
            .await
            .unwrap();
        b.record_deferral(report("m2", "t1", "h2", 2))
            .await
            .unwrap();
        let key = DEFERRALS.at(&["m2"]);
        b.statements::<_, Error, _>("a test", move |s| {
            let _alone = s.lock();
            let mut batch = Facts::default();
            batch.put(DEFERRALS.rows, key, b"no record".to_vec());
            batch.write(s.store)?;
            Ok(())
        })
        .await
        .unwrap();
        for f in [
            DeferralFilter::default(),
            DeferralFilter {
                task_id: Some("t1".into()),
                ..DeferralFilter::default()
            },
        ] {
            let list = b.list_active_deferrals(f, 10).await.unwrap();
            let ids: Vec<_> = list.iter().map(|r| r.message_id.as_str()).collect();
            assert_eq!(ids, ["m1"]);
        }
        assert!(b.for_tests().may_have_lacked("list_active_deferrals") >= 2);
        assert!(b.get_deferral("m2").await.is_err());
        // writing it again is the way out
        let said = b.record_deferral(report("m2", "t1", "h2", 5)).await;
        assert!(
            matches!(said, Ok(ClaimResult::Stored(_))),
            "{:?}",
            said.is_ok()
        );
        assert!(b.get_deferral("m2").await.unwrap().is_some());
    }

    /// Many claims for one message at once: one is stored and the rest are given it back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn one_claim_wins_beside_others() {
        let b = std::sync::Arc::new(with_parents().await);
        for round in 0..40 {
            let mut tasks = vec![];
            for who in 0..6 {
                let b = b.clone();
                tasks.push(tokio::spawn(async move {
                    let task = if who % 2 == 0 { "t1" } else { "t2" };
                    b.record_deferral(report(&format!("m{round}"), task, "h1", who))
                        .await
                        .unwrap()
                }));
            }
            let mut stored = 0;
            for t in tasks {
                stored += usize::from(matches!(t.await.unwrap(), ClaimResult::Stored(_)));
            }
            assert_eq!(stored, 1, "round {round}");
        }
        // and the reports are each in the lists of one task
        let all = DeferralFilter::default();
        assert_eq!(b.list_active_deferrals(all, 100).await.unwrap().len(), 40);
        let of_t1 = DeferralFilter {
            task_id: Some("t1".into()),
            ..DeferralFilter::default()
        };
        let of_t2 = DeferralFilter {
            task_id: Some("t2".into()),
            ..DeferralFilter::default()
        };
        let (one, two) = (
            b.list_active_deferrals(of_t1, 100).await.unwrap().len(),
            b.list_active_deferrals(of_t2, 100).await.unwrap().len(),
        );
        assert_eq!(one + two, 40);
    }

    /// While somebody holds the writers' lock, a write waits for it. The lock is held for a moment by another call.
    async fn waits_for_the_lock<F>(
        b: &std::sync::Arc<CegBackend>,
        name: &'static str,
        bad: &mut Vec<&'static str>,
        call: F,
    ) where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let (held, is_held) = tokio::sync::oneshot::channel();
        let holder = b.clone();
        let hold = tokio::spawn(async move {
            let done = holder.statements::<_, Error, _>("a test", move |s| {
                let _alone = s.lock();
                held.send(()).unwrap();
                std::thread::sleep(std::time::Duration::from_millis(600));
                Ok(())
            });
            done.await.unwrap();
        });
        is_held.await.unwrap();
        let mut call = tokio::spawn(call);
        let early = tokio::time::timeout(std::time::Duration::from_millis(200), &mut call).await;
        if early.is_ok() {
            bad.push(name);
        } else {
            call.await.unwrap();
        }
        hold.await.unwrap();
    }

    /// Each write of the service is under the lock.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_write_waits_for_the_lock() {
        let mut bad = vec![];
        let b = std::sync::Arc::new(with_parents().await);
        b.record_deferral(report("m1", "t1", "h1", 1))
            .await
            .unwrap();
        let c = b.clone();
        waits_for_the_lock(&b, "record_deferral", &mut bad, async move {
            c.record_deferral(report("m2", "t1", "h1", 2))
                .await
                .unwrap();
        })
        .await;
        let c = b.clone();
        waits_for_the_lock(&b, "resolve_deferral", &mut bad, async move {
            c.resolve_deferral("m1", at(5), None).await.unwrap();
        })
        .await;
        // the deletes of a task and of a thought ask whether a report names it under the lock that a report is written under
        #[cfg(all(feature = "cirislens_tasks", feature = "cirislens_thoughts"))]
        {
            use crate::tasks::TaskService as _;
            use crate::thoughts::ThoughtService as _;
            let c = b.clone();
            waits_for_the_lock(&b, "delete_task", &mut bad, async move {
                assert!(!c.delete_task("not-there").await.unwrap());
            })
            .await;
            let c = b.clone();
            waits_for_the_lock(&b, "delete_thought", &mut bad, async move {
                assert!(!c.delete_thought("not-there").await.unwrap());
            })
            .await;
        }
        assert!(
            bad.is_empty(),
            "these writes did not wait for the lock: {bad:?}"
        );
    }
}
