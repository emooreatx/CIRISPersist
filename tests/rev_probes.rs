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

/// The loss of a record is found at the next open, and what `s2` shows is put right there.
#[tokio::test]
async fn t1_a_loss_and_the_next_open() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let svc = CegBackend::open(&path).await.unwrap();
    svc.upsert_task(task("p")).await.unwrap();
    let mut a = task("a");
    a.parent_task_id = Some("p".into());
    a.context = Some(json!({"correlation_id": "c"}));
    svc.upsert_task(a.clone()).await.unwrap();
    for id in ["h", "i"] { svc.upsert_thought(thought(id, "p", None)).await.unwrap(); }
    for key in svc.for_tests().fact_keys("TASKS").await.unwrap() {
        let v = svc.for_tests().fact("TASKS", &key).await.unwrap().unwrap();
        if String::from_utf8(v).unwrap().contains("desc-a") { svc.for_tests().delete_fact("TASKS", &key).await.unwrap(); }
    }
    // a thought that is damaged, and whose places are lost too
    for key in svc.for_tests().fact_keys("THOUGHTS").await.unwrap() {
        let v = svc.for_tests().fact("THOUGHTS", &key).await.unwrap().unwrap();
        if !String::from_utf8(v).unwrap().contains("SECRETWORDS h") { continue; }
        svc.for_tests().put_fact("THOUGHTS", &key, b"{\"thought_id\":\"h\",\"content\":\"SECRETWORDS h\"}").await.unwrap();
        for place in svc.for_tests().fact_keys("THOUGHTS_LISTED").await.unwrap() {
            if place.ends_with(&key) { svc.for_tests().delete_fact("THOUGHTS_LISTED", &place).await.unwrap(); }
        }
    }
    drop(svc);
    ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).unwrap();
    let svc = CegBackend::open(&path).await.unwrap();
    println!("SEVEN loss: places of tasks {}", svc.for_tests().fact_keys("TASKS_LISTED").await.unwrap().len());
    let mut b = task("b");
    b.context = a.context.clone();
    println!("SEVEN loss: b with the lost one's correlation {}", says(svc.upsert_task(b).await.map(|_| ())));
    println!("SEVEN loss: delete the parent {}", says(svc.delete_task("p").await));
    println!("SEVEN loss: thoughts left of the deleted task {}", svc.for_tests().fact_keys("THOUGHTS").await.unwrap().len());
    println!("SEVEN loss: may have lacked: get {}", svc.for_tests().may_have_lacked("get_task"));
}

/// The open after a loss: the disk gives an error for one kind of record, and the disk is full.
#[tokio::test]
async fn t2_the_open_after_a_loss_and_a_bad_disk() {
    for what in ["error, nothing lost", "error", "full, nothing to mend", "full"] {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("store");
        let svc = CegBackend::open(&path).await.unwrap();
        svc.upsert_task(task("a")).await.unwrap();
        svc.upsert_task(task("b")).await.unwrap();
        if what == "full" {
            let place = svc.for_tests().fact_keys("TASKS_LISTED").await.unwrap().remove(0);
            svc.for_tests().delete_fact("TASKS_LISTED", &place).await.unwrap();
        }
        drop(svc);
        if what != "error, nothing lost" {
            ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).unwrap();
            drop(CegBackend::open(&path).await.map(|_| ())); // the first open notes the loss
            if what == "full" {
                let svc = CegBackend::open(&path).await.unwrap();
                let place = svc.for_tests().fact_keys("TASKS_LISTED").await.unwrap().remove(0);
                svc.for_tests().delete_fact("TASKS_LISTED", &place).await.unwrap();
            }
        }
        if what.starts_with("error") { ciris_persist::store::ceg::for_tests::disk_gives_an_error(&path, "TASKS", true); }
        if what.starts_with("full") { std::env::set_var("REV_MUT", "full"); }
        let opened = CegBackend::open(&path).await;
        std::env::remove_var("REV_MUT");
        ciris_persist::store::ceg::for_tests::disk_gives_an_error(&path, "TASKS", false);
        println!("SEVEN open, {what}: {}", says(opened.map(|_| "opens")));
    }
}

/// How long the open takes for it, at every open after a loss.
#[tokio::test]
async fn t3_time_of_the_open_after_a_loss() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("store");
    let svc = CegBackend::open(&path).await.unwrap();
    for i in 0..20_000 { let mut t = task(&format!("t{i}")); t.updated_at = at(i); svc.upsert_task(t).await.unwrap(); }
    drop(svc);
    let s = Instant::now(); drop(CegBackend::open(&path).await.unwrap());
    println!("SEVEN open of 20,000 tasks: {:?}", s.elapsed());
    ciris_persist::store::ceg::for_tests::say_facts_were_lost(&path).unwrap();
    std::env::set_var("REV_MUT", "time");
    for _ in 0..2 { let s = Instant::now(); drop(CegBackend::open(&path).await.unwrap()); println!("SEVEN open after a loss: {:?}", s.elapsed()); }
}

/// How long a writer waits beside lists that never stop, and a list beside writers that never stop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t4_writers_and_lists_wait() {
    for (n, lists, writers) in [(10_000i64, 0usize, 1usize), (10_000, 1, 1), (10_000, 3, 1), (10_000, 1, 4)] {
        let svc = Arc::new(CegBackend::open_in_memory().await.unwrap());
        for i in 0..n { let mut t = task(&format!("t{i}")); t.updated_at = at(i); svc.upsert_task(t).await.unwrap(); }
        let stop = Arc::new(AtomicBool::new(false));
        let mut readers = vec![];
        for _ in 0..lists {
            let (svc, stop) = (svc.clone(), stop.clone());
            readers.push(tokio::spawn(async move {
                let (mut worst, mut count) = (std::time::Duration::ZERO, 0);
                while !stop.load(SeqCst) {
                    let s = Instant::now();
                    assert_eq!(svc.list_tasks(TaskFilter::default(), None, 10_000).await.unwrap().items.len(), n as usize);
                    worst = worst.max(s.elapsed()); count += 1;
                }
                (worst, count)
            }));
        }
        let mut all = vec![];
        for w in 0..writers as i64 {
            let (svc, stop) = (svc.clone(), stop.clone());
            all.push(tokio::spawn(async move {
                let (mut worst, mut count) = (std::time::Duration::ZERO, 0);
                while !stop.load(SeqCst) {
                    let s = Instant::now();
                    svc.update_task_status(&format!("t{}", (count * 7 + w) % n), TaskStatus::Active, None).await.unwrap();
                    worst = worst.max(s.elapsed()); count += 1;
                }
                (worst, count)
            }));
        }
        tokio::time::sleep(std::time::Duration::from_secs(12)).await;
        stop.store(true, SeqCst);
        let (mut r, mut w) = (vec![], vec![]);
        for h in readers { r.push(h.await.unwrap()); }
        for h in all { w.push(h.await.unwrap()); }
        println!("SEVEN wait: {lists} lists {writers} writers, 12 s: (worst, count) writers {w:?} lists {r:?}");
    }
}

/// An old column does not read, and only the status is to change.
#[tokio::test]
async fn t5_status_of_a_record_with_an_old_column_that_does_not_read() {
    let c = CegBackend::open_in_memory().await.unwrap();
    c.upsert_task(task("t")).await.unwrap();
    c.upsert_ticket(ticket("k")).await.unwrap();
    for (space, was, is) in [("TASKS", "\"retry_count\":0", "\"context_json\":\"{\",\"retry_count\":0"), ("TICKETS", "\"metadata\":\"{}\"", "\"metadata\":\"{\"")] {
        for key in c.for_tests().fact_keys(space).await.unwrap() {
            let v = String::from_utf8(c.for_tests().fact(space, &key).await.unwrap().unwrap()).unwrap();
            println!("SEVEN old: {space} {}", v.contains(was));
            c.for_tests().put_fact(space, &key, v.replace(was, is).as_bytes()).await.unwrap();
        }
    }
    println!("SEVEN old: ceg task {} ticket {}", says(c.update_task_status("t", TaskStatus::Failed, None).await), says(c.update_ticket_status("k", TicketStatus::Cancelled, None, None).await));
    let b = sqlite().await;
    let (t, k) = (SqliteTaskBackend::new(b.conn_handle()), ciris_persist::tickets::sqlite::SqliteTicketBackend::new(b.conn_handle()));
    t.upsert_task(task("t")).await.unwrap();
    k.upsert_ticket(ticket("k")).await.unwrap();
    println!("SEVEN old: {:?}", b.conn_handle().lock().execute("UPDATE cirislens_tasks SET context_json = '{'", []));
    println!("SEVEN old: sqlite task {} then get {}", says(t.update_task_status("t", TaskStatus::Failed, None).await), says(t.get_task("t").await));
}

/// The planted faults, under the lists beside a writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t6_planted() {
    for planted in ["none", "norecheck", "nostill", "nolock"] {
        std::env::set_var("REV_MUT", planted);
        let svc = Arc::new(CegBackend::open_in_memory().await.unwrap());
        for i in 0..1000i64 { let mut k = ticket(&format!("k{i}")); k.deadline = Some(at(i)); svc.upsert_ticket(k).await.unwrap(); }
        let stop = Arc::new(AtomicBool::new(false));
        let mut writers = vec![];
        for w in 0..3i64 {
            let (svc, stop) = (svc.clone(), stop.clone());
            writers.push(tokio::spawn(async move {
                let mut i = 0i64;
                while !stop.load(SeqCst) {
                    i += 1;
                    let mut k = ticket(&format!("k{}", (i * 37 + w) % 1000));
                    k.deadline = Some(at(if i % 2 == 0 { 2000 + i } else { -i }));
                    svc.upsert_ticket(k).await.unwrap();
                }
                i
            }));
        }
        let mut wrong = 0;
        for _ in 0..150 {
            let f = TicketFilter { deadline_before: Some(at(10_000_000)), ..Default::default() };
            let l = svc.list_tickets(f, None, 10_000).await.unwrap().items;
            let ids: std::collections::BTreeSet<_> = l.iter().map(|t| &t.ticket_id).collect();
            wrong += usize::from(ids.len() != 1000 || l.len() != 1000);
        }
        stop.store(true, SeqCst);
        let mut n = 0;
        for w in writers { n += w.await.unwrap(); }
        println!("SEVEN planted {planted}: {wrong} of 150 lists wrong, {n} changes");
        if planted == "none" { assert_eq!(wrong, 0); }
    }
    std::env::remove_var("REV_MUT");
}
