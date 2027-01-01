//! Review only: probes of tasks, thoughts and tickets.
#![cfg(feature = "ceg")]
#![allow(clippy::all)]
use chrono::{DateTime, TimeZone, Utc};
use ciris_persist::deferral_reports::sqlite::SqliteDeferralReportBackend;
use ciris_persist::deferral_reports::types::DeferralReport;
use ciris_persist::deferral_reports::DeferralReportService;
use ciris_persist::host::clock::{install, FixedClock};
use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::sqlite::SqliteBackend;
use ciris_persist::store::Backend;
use ciris_persist::tasks::sqlite::SqliteTaskBackend;
use ciris_persist::tasks::types::TaskUpsertOutcome;
use ciris_persist::tasks::*;
use ciris_persist::thoughts::sqlite::SqliteThoughtBackend;
use ciris_persist::thoughts::types::ThoughtType;
use ciris_persist::thoughts::{Thought, ThoughtFilter, ThoughtService, ThoughtStatus};
use ciris_persist::tickets::{Ticket, TicketFilter, TicketService, TicketStatus};
use ciris_persist::ClaimResult;
use serde_json::json;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::Instant;

fn at(s: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_790_000_000 + s, 123_456_000).unwrap()
}
fn task(id: &str) -> Task {
    Task {
        task_id: id.into(), channel_id: "chan".into(), description: format!("desc-{id}"),
        status: TaskStatus::Pending, priority: 0, created_at: at(0), updated_at: at(0),
        parent_task_id: None, context: None, outcome: None, retry_count: 0, signed_by: None,
        signature: None, signed_at: None, updated_info_available: false, updated_info_content: None,
        agent_occurrence_id: "occ".into(), images: None,
    }
}
fn thought(id: &str, task: &str, parent: Option<&str>) -> Thought {
    Thought {
        thought_id: id.into(), source_task_id: task.into(), channel_id: None,
        thought_type: ThoughtType("standard".into()), status: ThoughtStatus::Pending,
        created_at: at(0), updated_at: at(0), round_number: 0, content: format!("SECRETWORDS {id}"),
        context: None, thought_depth: 0, ponder_notes: None, parent_thought_id: parent.map(Into::into),
        final_action: None, agent_occurrence_id: "occ".into(),
    }
}
fn ticket(id: &str) -> Ticket {
    Ticket {
        ticket_id: id.into(), sop: "sop".into(), ticket_type: "kind".into(), status: TicketStatus::Pending,
        priority: 5, email: "someone@example.org".into(), user_identifier: None, submitted_at: at(0),
        deadline: Some(at(9)), last_updated: at(0), completed_at: None, metadata: json!({}), notes: None,
        automated: false, correlation_id: None, agent_occurrence_id: "occ".into(), created_at: at(0),
    }
}
async fn sqlite() -> SqliteBackend {
    let b = SqliteBackend::open_in_memory().await.unwrap();
    b.run_migrations().await.unwrap();
    b
}
fn short<T: std::fmt::Debug>(t: T) -> String {
    format!("{t:?}").chars().take(160).collect()
}

/// A task whose JSON cannot be read back: SQLite refuses it and keeps nothing.
#[tokio::test]
async fn p1_unreadable_task_is_not_kept() {
    async fn on(name: &str, svc: &impl TaskService) -> Vec<bool> {
        let mut deep = json!(1);
        for _ in 0..200 {
            deep = json!([deep]);
        }
        let mut left = vec![];
        for (what, claim) in [("deep", false), ("deep", true), ("year", false), ("year", true)] {
            let id = format!("{what}-{claim}");
            let mut t = task(&id);
            if what == "deep" {
                t.context = Some(json!({ "x": deep.clone() }));
            } else {
                t.updated_at = Utc.with_ymd_and_hms(12000, 1, 1, 0, 0, 0).unwrap();
            }
            let said = if claim { short(svc.try_claim_shared_task(t).await.map_err(|e| e.kind())) }
                else { short(svc.upsert_task(t).await.map_err(|e| e.kind())) };
            let got = svc.get_task(&id).await;
            println!("{name} {id}: said {said}; then get: {}", short(&got));
            let again = svc.try_claim_shared_task(task(&id)).await;
            println!("   a good claim of the same id then: {}", short(again.map_err(|e| e.kind())));
            left.push(!matches!(got, Ok(None)));
        }
        left
    }
    let b = sqlite().await;
    let one = on("sqlite", &SqliteTaskBackend::new(b.conn_handle())).await;
    let other = on("ceg", &CegBackend::open_in_memory().await.unwrap()).await;
    assert_eq!(one, other, "is something kept");
}

/// SQLite refuses to delete what a deferral names. On the new store the table of deferrals is not there at this commit.
#[tokio::test]
async fn p2_deferral_holds_task_and_thought_on_sqlite() {
    let b = sqlite().await;
    let (tasks, thoughts) = (SqliteTaskBackend::new(b.conn_handle()), SqliteThoughtBackend::new(b.conn_handle()));
    let d = SqliteDeferralReportBackend::new(b.conn_handle());
    tasks.upsert_task(task("t")).await.unwrap();
    thoughts.upsert_thought(thought("th", "t", None)).await.unwrap();
    d.record_deferral(DeferralReport { message_id: "m".into(), task_id: "t".into(), thought_id: "th".into(),
        package: None, created_at: at(0), resolved_at: None, resolution_notes: None }).await.unwrap();
    let (a, c) = (thoughts.delete_thought("th").await, tasks.delete_task("t").await);
    println!("sqlite: delete_thought {a:?}; delete_task {c:?}");
    assert!(a.is_err() && c.is_err());
}

/// Lists of every task, by pages, while others are updated. No task comes or goes, so each list has to have all.
async fn listed_while_updated(svc: Arc<impl TaskService + 'static>, n: usize) -> (usize, usize, usize, usize) {
    for i in 0..n {
        let mut t = task(&format!("t{i:04}"));
        t.updated_at = at(i as i64 - 1_000_000);
        svc.upsert_task(t).await.unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (w, s) = (svc.clone(), stop.clone());
    let writer = tokio::spawn(async move {
        let mut i = 0usize;
        while !s.load(SeqCst) {
            i += 1;
            w.update_task_status(&format!("t{:04}", (i * 37) % n), TaskStatus::Active, None).await.unwrap();
        }
        i
    });
    let (mut short, mut unordered, mut cursor_ahead, rounds) = (0, 0, 0, 200);
    for _ in 0..rounds {
        // one call for all of them
        let page = svc.list_tasks(TaskFilter::default(), None, 10_000).await.unwrap();
        let ids: std::collections::BTreeSet<_> = page.items.iter().map(|t| t.task_id.clone()).collect();
        short += usize::from(ids.len() != n);
        unordered += usize::from(page.items.windows(2).any(|w| w[0].updated_at < w[1].updated_at));
        // a page: no later page may begin above its first
        let page = svc.list_tasks(TaskFilter::default(), None, 100).await.unwrap();
        if let (Some(f), Some(c)) = (page.items.first(), &page.next_cursor) {
            cursor_ahead += usize::from(c.last_ts > f.updated_at);
        }
    }
    stop.store(true, SeqCst);
    println!("   updates meanwhile: {}", writer.await.unwrap());
    (rounds, short, unordered, cursor_ahead)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p3_a_list_beside_updates() {
    let b = sqlite().await;
    let one = listed_while_updated(Arc::new(SqliteTaskBackend::new(b.conn_handle())), 1000).await;
    println!("sqlite (calls, lists that lack a task, lists out of order, cursor above the page): {one:?}");
    let other = listed_while_updated(Arc::new(CegBackend::open_in_memory().await.unwrap()), 1000).await;
    println!("ceg    (calls, lists that lack a task, lists out of order, cursor above the page): {other:?}");
    assert_eq!(one, other);
}

/// A damaged thought goes with its task, and its text with it.
#[tokio::test]
async fn p4_damaged_thought_of_a_deleted_task() {
    let svc = CegBackend::open_in_memory().await.unwrap();
    svc.upsert_task(task("t")).await.unwrap();
    svc.upsert_thought(thought("th", "t", None)).await.unwrap();
    let key = svc.for_tests().fact_keys("THOUGHTS").await.unwrap().remove(0);
    svc.for_tests().put_fact("THOUGHTS", &key, b"{\"content\":\"SECRETWORDS\",").await.unwrap();
    println!("delete_task: {:?}", svc.delete_task("t").await);
    let left = svc.for_tests().fact_keys("THOUGHTS").await.unwrap().len();
    let lists = svc.for_tests().fact_keys("THOUGHTS_LISTED").await.unwrap().len();
    println!("thoughts left {left}, places left {lists}, get_thought {}", short(svc.get_thought("th").await));
    assert_eq!((left, lists), (0, 0));
}

/// A damaged record in a list: SQLite fails the call, here it is silent. What do the cursor and the counts say?
#[tokio::test]
async fn p5_damaged_in_lists() {
    let svc = CegBackend::open_in_memory().await.unwrap();
    for i in 0..10 {
        let mut t = ticket(&format!("k{i}"));
        t.last_updated = at(i);
        svc.upsert_ticket(t).await.unwrap();
    }
    // one whose column is no time
    let keys = svc.for_tests().fact_keys("TICKETS").await.unwrap();
    for key in keys {
        let v = svc.for_tests().fact("TICKETS", &key).await.unwrap().unwrap();
        let s = String::from_utf8(v).unwrap();
        if s.contains("\"k9\"") {
            let s = s.replace("\"priority\":5", "\"priority\":\"five\"");
            svc.for_tests().put_fact("TICKETS", &key, s.as_bytes()).await.unwrap();
        }
    }
    let mut seen = vec![];
    let mut cursor = None;
    loop {
        let p = svc.list_tickets(TicketFilter::default(), cursor, 3).await.unwrap();
        seen.extend(p.items.iter().map(|t| t.ticket_id.clone()));
        cursor = p.next_cursor;
        if cursor.is_none() { break; }
    }
    println!("paged by 3: {seen:?}");
    assert_eq!(seen.len(), 9);
}

/// Claims at once: one wins.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn p6_claims_at_once() {
    let svc = Arc::new(CegBackend::open_in_memory().await.unwrap());
    for round in 0..300 {
        let mut all = vec![];
        for who in 0..8 {
            let svc = svc.clone();
            all.push(tokio::spawn(async move {
                let mut t = task(&format!("shared-{round}"));
                t.description = format!("by {who}");
                let won = matches!(svc.try_claim_shared_task(t).await.unwrap(), ClaimResult::Stored(_));
                let mut t = task(&format!("c-{round}-{who}"));
                t.context = Some(json!({"correlation_id": format!("c-{round}")}));
                let first = matches!(svc.upsert_task(t).await.unwrap(), TaskUpsertOutcome::Stored(_));
                (won, first)
            }));
        }
        let (mut won, mut first) = (0, 0);
        for a in all {
            let (w, f) = a.await.unwrap();
            won += usize::from(w);
            first += usize::from(f);
        }
        assert_eq!((won, first), (1, 1), "round {round}");
    }
}

/// After facts were lost, is a claim that finds nothing said to be unsure?
#[tokio::test]
async fn p7_claim_after_a_loss() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    drop(CegBackend::open(&path).await.unwrap());
    ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).unwrap();
    let svc = CegBackend::open(&path).await.unwrap();
    println!("sure: {}", svc.for_tests().absence_is_sure());
    println!("get {}", short(svc.get_task("t").await));
    println!("claim {}", short(svc.try_claim_shared_task(task("t")).await));
    for r in ["get_task", "try_claim_shared_task", "list_tasks"] {
        println!("{r}: may have lacked {}", svc.for_tests().may_have_lacked(r));
    }
}

fn holds(folder: &std::path::Path, text: &[u8]) -> Vec<String> {
    let mut found = vec![];
    for e in std::fs::read_dir(folder).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() { found.extend(holds(&p, text)); continue; }
        let b = std::fs::read(&p).unwrap();
        if b.windows(text.len()).any(|w| w == text) {
            found.push(p.file_name().unwrap().to_string_lossy().into_owned());
        }
    }
    found
}

/// No text is in a file after an update or a delete.
#[tokio::test]
async fn p8_no_text_is_left() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let svc = CegBackend::open(&path).await.unwrap();
    let mut t = task("TASKWORD");
    t.channel_id = "CHANNELWORD".into();
    t.context = Some(json!({"correlation_id": "CORRWORD"}));
    svc.upsert_task(t).await.unwrap();
    svc.upsert_thought(thought("THOUGHTWORD", "TASKWORD", None)).await.unwrap();
    svc.upsert_ticket(ticket("TICKETWORD")).await.unwrap();
    println!("there now: {:?}", holds(&path, b"SECRETWORDS"));
    assert!(!holds(&path, b"SECRETWORDS").is_empty());
    svc.delete_task("TASKWORD").await.unwrap();
    let mut k = ticket("TICKETWORD");
    k.email = "other@example.org".into();
    svc.upsert_ticket(k).await.unwrap();
    for w in ["SECRETWORDS", "TASKWORD", "CHANNELWORD", "CORRWORD", "THOUGHTWORD", "someone@example.org"] {
        assert_eq!(holds(&path, w.as_bytes()), Vec::<String>::new(), "{w}");
    }
}

/// Large groups, deep trees, big cascades.
#[tokio::test]
async fn p9_large() {
    let svc = CegBackend::open_in_memory().await.unwrap();
    let b = sqlite().await;
    let (st, sh) = (SqliteTaskBackend::new(b.conn_handle()), SqliteThoughtBackend::new(b.conn_handle()));
    svc.upsert_task(task("t")).await.unwrap();
    st.upsert_task(task("t")).await.unwrap();
    for i in 0..3000 {
        let p = (i > 0).then(|| format!("th{}", i - 1));
        let t = thought(&format!("th{i}"), "t", p.as_deref());
        svc.upsert_thought(t.clone()).await.unwrap();
        sh.upsert_thought(t).await.unwrap();
    }
    let s = Instant::now();
    let a = svc.get_descendants("th0").await.unwrap();
    let ceg = s.elapsed();
    let s = Instant::now();
    let c = sh.get_descendants("th0").await.unwrap();
    println!("descendants, a chain of 3,000: ceg {ceg:?}, sqlite {:?}", s.elapsed());
    assert_eq!(a, c);
    // all of one moment
    let s = Instant::now();
    let a = svc.list_thoughts(ThoughtFilter::default(), None, 1).await.unwrap().items;
    let ceg = s.elapsed();
    let s = Instant::now();
    let c = sh.list_thoughts(ThoughtFilter::default(), None, 1).await.unwrap().items;
    println!("the first of 3,000 of one moment: ceg {ceg:?}, sqlite {:?}", s.elapsed());
    assert_eq!(a, c);
    let a = svc.list_thoughts(ThoughtFilter::default(), None, 2999).await.unwrap().items;
    let c = sh.list_thoughts(ThoughtFilter::default(), None, 2999).await.unwrap().items;
    assert_eq!(a, c);
    let s = Instant::now();
    assert!(svc.delete_task("t").await.unwrap());
    let ceg = s.elapsed();
    let s = Instant::now();
    assert!(st.delete_task("t").await.unwrap());
    println!("delete of a task with 3,000 thoughts: ceg {ceg:?}, sqlite {:?}", s.elapsed());
    assert!(svc.for_tests().fact_keys("THOUGHTS_LISTED").await.unwrap().is_empty());
}

/// Times before 1970 and between, on both.
#[tokio::test]
async fn p10_old_times() {
    async fn on(svc: &impl TaskService) -> Vec<String> {
        for (i, y) in [1, 900, 1492, 1905, 1969, 1970, 2026, 9999].into_iter().enumerate() {
            let mut t = task(&format!("x{}", 9 - i));
            t.updated_at = Utc.with_ymd_and_hms(y, 1, 1, 0, 0, 0).unwrap();
            svc.upsert_task(t).await.unwrap();
        }
        let p = svc.list_tasks(TaskFilter::default(), None, 100).await.unwrap();
        let mut all: Vec<String> = p.items.into_iter().map(|t| t.task_id).collect();
        let mut c = None;
        loop {
            let p = svc.list_tasks(TaskFilter::default(), c, 2).await.unwrap();
            all.extend(p.items.into_iter().map(|t| t.task_id));
            c = p.next_cursor;
            if c.is_none() { return all; }
        }
    }
    let b = sqlite().await;
    assert_eq!(on(&SqliteTaskBackend::new(b.conn_handle())).await, on(&CegBackend::open_in_memory().await.unwrap()).await);
}

/// Where the time of an update goes. `moves`: each update has a new time, so the task changes its places every time.
async fn cost(name: &str, svc: &impl TaskService, n: usize, moves: bool) {
    let clock = Arc::new(FixedClock::new(at(2000)));
    install(clock.clone());
    for i in 0..n {
        let mut t = task(&format!("task-{i}"));
        t.channel_id = format!("chan-{}", i % 10);
        t.updated_at = at(i as i64 % 1000);
        t.context = Some(json!({"correlation_id": format!("c-{i}")}));
        svc.upsert_task(t).await.unwrap();
    }
    ceg_store::spent::taken();
    let s = Instant::now();
    for i in 0..1000 {
        if moves { clock.set(at(3000 + i as i64)); }
        let id = format!("task-{}", (i * 7) % n);
        assert!(svc.update_task_status(&id, TaskStatus::Active, None).await.unwrap());
    }
    let all = s.elapsed();
    let [log, wipe, add, flush, facts] = ceg_store::spent::taken();
    println!("{name:26} n={n:6} {}: 1,000 updates {:7.1} ms | facts {facts:6} | log {:6.1} (wipe {:6.1}) index {:6.1} flush {:6.1}",
        if moves { "moving " } else { "as test" }, all.as_secs_f64() * 1e3, log as f64 / 1e6, wipe as f64 / 1e6, add as f64 / 1e6, flush as f64 / 1e6);
}
#[tokio::test]
async fn p11_cost() {
    for n in [20, 2_000, 20_000] {
        for moves in [false, true] {
            cost("ceg memory", &CegBackend::open_in_memory().await.unwrap(), n, moves).await;
        }
    }
    unsafe { std::env::set_var("CIRIS_CEG_INDEX_CACHE", (64 << 20).to_string()) };
    for n in [20, 20_000] {
        cost("ceg memory, 64 MB cache", &CegBackend::open_in_memory().await.unwrap(), n, true).await;
    }
    unsafe { std::env::remove_var("CIRIS_CEG_INDEX_CACHE") };
    for n in [20, 2_000] {
        let folder = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        cost("ceg disk", &CegBackend::open(folder.path().join("s")).await.unwrap(), n, true).await;
        let b = SqliteBackend::open(folder.path().join("q.db").to_string_lossy().into_owned()).await.unwrap();
        b.run_migrations().await.unwrap();
        cost("sqlite disk", &SqliteTaskBackend::new(b.conn_handle()), n, true).await;
    }
}

/// The same with a writer that is mostly idle: one update every `gap` ms, on a task in the older half.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn q1_a_list_beside_few_updates() {
    for (n, limit, gap) in [(300usize, 10_000i64, 20u64), (1000, 10_000, 20), (1000, 10_000, 200), (1000, 100, 5)] {
        let svc = Arc::new(CegBackend::open_in_memory().await.unwrap());
        for i in 0..n {
            let mut t = task(&format!("t{i:04}"));
            t.updated_at = at(i as i64 - 1_000_000);
            svc.upsert_task(t).await.unwrap();
        }
        let stop = Arc::new(AtomicBool::new(false));
        let (w, s) = (svc.clone(), stop.clone());
        let writer = tokio::spawn(async move {
            let mut i = 0usize;
            while !s.load(SeqCst) {
                i += 1;
                w.update_task_status(&format!("t{:04}", (i * 37) % n), TaskStatus::Active, None).await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(gap)).await;
            }
            i
        });
        // all tasks by pages of `limit`; each has to be there
        let (mut lacking, mut out_of_order, walks) = (0, 0, 100);
        let t0 = Instant::now();
        for _ in 0..walks {
            let mut one = std::collections::BTreeSet::new();
            let p = svc.list_tasks(TaskFilter::default(), None, limit).await.unwrap();
            out_of_order += usize::from(p.items.windows(2).any(|w| w[0].updated_at < w[1].updated_at));
            one.extend(p.items.iter().map(|t| t.task_id.clone()));
            lacking += usize::from(one.len() != n.min(limit as usize));
        }
        let took = t0.elapsed() / walks as u32;
        stop.store(true, SeqCst);
        println!("LIST n={n} limit={limit} an update every {gap} ms ({} updates): of {walks} calls of {took:?} each {lacking} lack a task, {out_of_order} are out of order", writer.await.unwrap());
    }
}

/// Lists, in time, on both.
#[tokio::test]
async fn q2_cost_of_lists() {
    async fn on(name: &str, tasks: &impl TaskService, tickets: &impl TicketService) {
        for i in 0..20_000i64 {
            let mut t = task(&format!("t{i}"));
            t.updated_at = at(i);
            t.agent_occurrence_id = format!("o{}", i % 200);
            tasks.upsert_task(t).await.unwrap();
            let mut k = ticket(&format!("k{i}"));
            k.last_updated = at(i);
            tickets.upsert_ticket(k).await.unwrap();
        }
        let time = |what: &'static str, s: Instant| println!("LISTS {name:7} {what}: {:?}", s.elapsed());
        let s = Instant::now(); tasks.list_tasks(TaskFilter::default(), None, 100).await.unwrap(); time("100 newest of 20,000", s);
        let s = Instant::now(); tasks.list_tasks(TaskFilter::default(), None, 10_000).await.unwrap(); time("10,000 of 20,000", s);
        let f = TaskFilter { agent_occurrence_id: Some("o7".into()), ..Default::default() };
        let s = Instant::now(); tasks.list_tasks(f, None, 1000).await.unwrap(); time("100 of one occurrence", s);
        let f = TaskFilter { channel_id: Some("chan".into()), created_before: Some(at(-1)), ..Default::default() };
        let s = Instant::now(); tasks.list_tasks(f, None, 10).await.unwrap(); time("none of 20,000, by created_before", s);
        let f = TicketFilter { deadline_before: Some(at(10)), ..Default::default() };
        let s = Instant::now(); tickets.list_tickets(f, None, 1).await.unwrap(); time("1 of 20,000 tickets that are due", s);
    }
    let b = sqlite().await;
    on("sqlite", &SqliteTaskBackend::new(b.conn_handle()), &ciris_persist::tickets::sqlite::SqliteTicketBackend::new(b.conn_handle())).await;
    let c = CegBackend::open_in_memory().await.unwrap();
    on("ceg", &c, &c).await;
}

fn says<T: std::fmt::Debug, E: std::fmt::Debug>(r: Result<T, E>) -> String { short(r) }

/// A record is lost (not damaged: nobody knows its key), and its places are left.
#[tokio::test]
async fn s2_lost_record_with_places_left() {
    let svc = CegBackend::open_in_memory().await.unwrap();
    let mut a = task("a");
    a.context = Some(json!({"correlation_id": "c"}));
    svc.upsert_task(task("p")).await.unwrap();
    a.parent_task_id = Some("p".into());
    svc.upsert_task(a.clone()).await.unwrap();
    for key in svc.for_tests().fact_keys("TASKS").await.unwrap() {
        let v = svc.for_tests().fact("TASKS", &key).await.unwrap().unwrap();
        if String::from_utf8(v).unwrap().contains("desc-a") { svc.for_tests().delete_fact("TASKS", &key).await.unwrap(); }
    }
    println!("SEVEN lost: delete_task(a) {}", says(svc.delete_task("a").await));
    println!("SEVEN lost: delete_task(p), its parent {}", says(svc.delete_task("p").await));
    let mut b = task("b");
    b.context = a.context.clone();
    println!("SEVEN lost: upsert of b with its correlation {}", says(svc.upsert_task(b.clone()).await));
    let mut again = task("a");
    again.updated_at = at(50);
    again.status = TaskStatus::Active;
    svc.upsert_task(again).await.unwrap();
    let l = svc.list_tasks(TaskFilter::default(), None, 100).await.unwrap().items;
    println!("SEVEN lost: a written anew, all tasks: {:?}", l.iter().map(|t| t.task_id.as_str()).collect::<Vec<_>>());
    println!("SEVEN lost: then b again {}", says(svc.upsert_task(b).await));
    println!("SEVEN lost: then the parent {}", says(svc.delete_task("p").await));
}

/// A change that writes what cannot be read back.
#[tokio::test]
async fn s3_a_change_shuts_a_record() {
    let deep = || { let mut d = json!(1); for _ in 0..200 { d = json!([d]); } d };
    let late = Utc.with_ymd_and_hms(12000, 1, 1, 0, 0, 0).unwrap();
    async fn on(name: &str, t: &impl TaskService, h: &impl ThoughtService, k: &impl TicketService, deep: serde_json::Value, late: DateTime<Utc>) {
        t.upsert_task(task("t")).await.unwrap();
        h.upsert_thought(thought("h", "t", None)).await.unwrap();
        k.upsert_ticket(ticket("k")).await.unwrap();
        println!("SEVEN {name} update_task_status {} then get {}", says(t.update_task_status("t", TaskStatus::Active, Some(deep.clone())).await), says(t.get_task("t").await));
        println!("SEVEN {name} update_thought_status {} then get {}", says(h.update_thought_status("h", ThoughtStatus::Failed, Some(deep.clone())).await), says(h.get_thought("h").await));
        println!("SEVEN {name} update_ticket_status {} then get {}", says(k.update_ticket_status("k", TicketStatus::Completed, Some(late), None).await), says(k.get_ticket("k").await));
        let mut x = thought("x", "t", None); x.context = Some(deep.clone());
        println!("SEVEN {name} upsert_thought {} then get {}", says(h.upsert_thought(x).await), says(h.get_thought("x").await));
        let mut x = ticket("x"); x.metadata = deep;
        println!("SEVEN {name} upsert_ticket {} then get {}", says(k.upsert_ticket(x).await), says(k.get_ticket("x").await));
        println!("SEVEN {name} lists: tasks {}", says(t.list_tasks(TaskFilter::default(), None, 10).await.map(|p| p.items.len())));
    }
    let b = sqlite().await;
    on("sqlite", &SqliteTaskBackend::new(b.conn_handle()), &SqliteThoughtBackend::new(b.conn_handle()), &ciris_persist::tickets::sqlite::SqliteTicketBackend::new(b.conn_handle()), deep(), late).await;
    let c = CegBackend::open_in_memory().await.unwrap();
    on("ceg", &c, &c, &c, deep(), late).await;
}

/// Records that move down a list while it is read: named twice?
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn s4_named_twice() {
    let svc = Arc::new(CegBackend::open_in_memory().await.unwrap());
    let n = 1000usize;
    for i in 0..n {
        let mut t = task(&format!("t{i:04}"));
        t.updated_at = at(i as i64);
        svc.upsert_task(t).await.unwrap();
        let mut k = ticket(&format!("k{i:04}"));
        k.deadline = Some(at(i as i64));
        svc.upsert_ticket(k).await.unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let (w, s) = (svc.clone(), stop.clone());
    let writer = tokio::spawn(async move {
        let mut i = 0i64;
        while !s.load(SeqCst) {
            i += 1;
            // a task whose time goes back, as with a clock that is set back; a ticket whose deadline is put off
            let mut t = task(&format!("t{:04}", n as i64 - 1 - (i % 300)));
            t.updated_at = at(-i);
            w.upsert_task(t).await.unwrap();
            let mut k = ticket(&format!("k{:04}", i % 300));
            k.deadline = Some(at(2000 + i));
            w.upsert_ticket(k).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        i
    });
    let (mut tasks2, mut tickets2) = (0, 0);
    for _ in 0..100 {
        let l = svc.list_tasks(TaskFilter::default(), None, 10_000).await.unwrap().items;
        let ids: std::collections::BTreeSet<_> = l.iter().map(|t| &t.task_id).collect();
        tasks2 += usize::from(ids.len() < l.len());
        let f = TicketFilter { deadline_before: Some(at(10_000_000)), ..Default::default() };
        let l = svc.list_tickets(f, None, 10_000).await.unwrap().items;
        let ids: std::collections::BTreeSet<_> = l.iter().map(|t| &t.ticket_id).collect();
        tickets2 += usize::from(ids.len() < l.len());
    }
    stop.store(true, SeqCst);
    println!("SEVEN twice: {} changes of each; of 100 lists of tasks {tasks2} name one twice, of 100 of due tickets {tickets2}", writer.await.unwrap());
}

/// A damaged thought in the middle of a tree, and one that has a child under another task.
#[tokio::test]
async fn s5_damaged_in_a_tree() {
    let svc = CegBackend::open_in_memory().await.unwrap();
    for t in ["t", "u"] { svc.upsert_task(task(t)).await.unwrap(); }
    svc.upsert_thought(thought("a", "t", None)).await.unwrap();
    svc.upsert_thought(thought("b", "t", Some("a"))).await.unwrap();
    svc.upsert_thought(thought("c", "t", Some("b"))).await.unwrap();
    svc.upsert_thought(thought("other", "u", Some("b"))).await.unwrap();
    println!("SEVEN tree: whole, delete_task {}", says(svc.delete_task("t").await));
    for key in svc.for_tests().fact_keys("THOUGHTS").await.unwrap() {
        let v = svc.for_tests().fact("THOUGHTS", &key).await.unwrap().unwrap();
        if String::from_utf8(v).unwrap().contains("SECRETWORDS b") { svc.for_tests().put_fact("THOUGHTS", &key, b"not a record").await.unwrap(); }
    }
    println!("SEVEN tree: descendants of a {}", says(svc.get_descendants("a").await.map(|v| v.into_iter().map(|t| t.thought_id).collect::<Vec<_>>())));
    println!("SEVEN tree: b damaged, delete_task {}", says(svc.delete_task("t").await));
    println!("SEVEN tree: other {}; b {}", says(svc.get_thought("other").await.map(|t| t.map(|t| t.parent_thought_id))), says(svc.get_thought("b").await));
    // the same column damage on SQLite
    let b = sqlite().await;
    let (ts, th) = (SqliteTaskBackend::new(b.conn_handle()), SqliteThoughtBackend::new(b.conn_handle()));
    ts.upsert_task(task("t")).await.unwrap();
    th.upsert_thought(thought("a", "t", None)).await.unwrap();
    th.upsert_thought(thought("b", "t", Some("a"))).await.unwrap();
    b.conn_handle().lock().execute("UPDATE cirislens_thoughts SET context_json = '{' WHERE thought_id = 'b'", []).unwrap();
    println!("SEVEN tree: sqlite, descendants {}; list {}", says(th.get_descendants("a").await), says(th.list_thoughts(ThoughtFilter::default(), None, 5).await));
}

/// A damaged record under each door of each service.
#[tokio::test]
async fn s6_damaged_under_each_door() {
    for door in ["upsert", "delete", "claim", "update", "assign"] {
        let svc = CegBackend::open_in_memory().await.unwrap();
        let mut t = task("t"); t.context = Some(json!({"correlation_id": "c"}));
        svc.upsert_task(t).await.unwrap();
        svc.upsert_task(task("p")).await.unwrap();
        svc.upsert_thought(thought("h", "p", None)).await.unwrap();
        svc.upsert_ticket(ticket("k")).await.unwrap();
        for space in ["TASKS", "THOUGHTS", "TICKETS"] {
            for key in svc.for_tests().fact_keys(space).await.unwrap() {
                let v = String::from_utf8(svc.for_tests().fact(space, &key).await.unwrap().unwrap()).unwrap();
                if !v.contains("desc-p") { svc.for_tests().put_fact(space, &key, b"not a record").await.unwrap(); }
            }
        }
        let mut new = task("t"); new.updated_at = at(7); new.status = TaskStatus::Failed;
        let mut nh = thought("h", "p", None); nh.updated_at = at(7);
        let mut nk = ticket("k"); nk.last_updated = at(7); nk.deadline = None;
        let said = match door {
            "upsert" => format!("{} | {} | {}", says(svc.upsert_task(new).await.map(|_| ())), says(svc.upsert_thought(nh).await), says(svc.upsert_ticket(nk).await)),
            "delete" => format!("{} | {} | -", says(svc.delete_task("t").await), says(svc.delete_thought("h").await)),
            "claim" => says(svc.try_claim_shared_task(new).await.map(|_| ())),
            "update" => format!("{} | {} | {}", says(svc.update_task_status("t", TaskStatus::Active, None).await), says(svc.update_thought_status("h", ThoughtStatus::Failed, None).await), says(svc.update_ticket_status("k", TicketStatus::Failed, None, None).await)),
            _ => says(svc.assign_ticket("k", "me", None).await),
        };
        let mut lines = vec![];
        for s in ["TASKS_LISTED", "THOUGHTS_LISTED", "TICKETS_LISTED"] { lines.push(svc.for_tests().fact_keys(s).await.unwrap().len()); }
        println!("SEVEN door {door}: {said}; places {lines:?}");
    }
}
