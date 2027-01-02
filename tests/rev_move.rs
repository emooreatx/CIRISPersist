//! A review of the move of tasks, thoughts and tickets. Each test prints what it saw, in lines that begin with REV.
#![cfg(all(
    feature = "ceg",
    feature = "host",
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]
#![allow(clippy::all)]

use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::{sqlite::SqliteBackend, Backend};
use ciris_persist::tasks::{sqlite::SqliteTaskBackend, Task, TaskFilter, TaskService, TaskStatus};
use ciris_persist::thoughts::{
    sqlite::SqliteThoughtBackend, Thought, ThoughtFilter, ThoughtService, ThoughtStatus,
};
use ciris_persist::tickets::{sqlite::SqliteTicketBackend, TicketFilter, TicketService};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::time::Instant;

const WHICH: &str = if cfg!(feature = "ceg-under-test") {
    "TESTBUILD"
} else {
    "PRODUCT"
};

macro_rules! rev { ($($t:tt)*) => { println!("REV {WHICH} {}", format!($($t)*)) }; }

fn folder_of(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.ceg", path.display()))
}

async fn empty_store(home: &Path) -> PathBuf {
    std::fs::create_dir_all(home).unwrap();
    let path = home.join("old.db");
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .unwrap();
    b.run_migrations().await.unwrap();
    path
}

fn put_records(path: &Path, tasks: i64, per_task: i64) {
    let mut c = Connection::open(path).unwrap();
    let tx = c.transaction().unwrap();
    let time = |n: &str| {
        format!("strftime('%Y-%m-%dT%H:%M:%S', 1790000000 + {n}, 'unixepoch') || '.' || printf('%06d', ({n}) % 1000000) || 'Z'")
    };
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {tasks}) \
         INSERT INTO cirislens_tasks (task_id, channel_id, description, status, priority, created_at, updated_at, parent_task_id, context_json, agent_occurrence_id) \
         SELECT printf('task %07d', n), 'channel ' || (n % 5), 'WORK-WORDS what to do ' || n, CASE n % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'active' ELSE 'completed' END, n % 9, {c}, {u}, \
         CASE WHEN n % 3 = 0 AND n > 0 THEN printf('task %07d', n - 3) END, '{{\"correlation_id\":\"corr ' || n || '\"}}', 'default' FROM n;",
        c = time("n"), u = time("n * 7"))).unwrap();
    let total = tasks * per_task;
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {total}) \
         INSERT INTO cirislens_thoughts (thought_id, source_task_id, channel_id, thought_type, status, created_at, updated_at, round_number, content, thought_depth, parent_thought_id, agent_occurrence_id) \
         SELECT printf('thought %08d', n), printf('task %07d', n / {per_task}), CASE WHEN n % 2 = 0 THEN 'channel x' END, 'standard', \
         CASE n % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'processing' ELSE 'completed' END, {c}, {u}, n % 4, 'WORK-WORDS what was thought ' || n, n % {per_task}, \
         CASE WHEN n % {per_task} > 0 AND n <> 7 THEN printf('thought %08d', n - 1) END, 'default' FROM n;",
        c = time("n"), u = time("n * 3"))).unwrap();
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {tasks}) \
         INSERT INTO cirislens_tickets (ticket_id, sop, ticket_type, status, priority, email, submitted_at, last_updated, notes, created_at) \
         SELECT printf('ticket %07d', n), 'sop-' || (n % 3), 'kind', CASE n % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'in_progress' ELSE 'completed' END, 1 + n % 10, 'somebody ' || (n % 4), {c}, {u}, 'WORK-WORDS a note ' || n, {c} FROM n;",
        c = time("n"), u = time("n * 5"))).unwrap();
    tx.commit().unwrap();
}

/// (what was asked, the answer)
type Said = Vec<(String, String)>;

async fn ask(
    a: &impl TaskService,
    h: &impl ThoughtService,
    k: &impl TicketService,
    ids: &[Vec<String>; 3],
) -> Said {
    let mut all = vec![];
    let cut = |s: String| s;
    for id in &ids[0] {
        all.push((
            format!("get_task {id:.40}"),
            cut(format!("{:?}", a.get_task(id).await.map_err(drop))),
        ));
        let f = ThoughtFilter {
            source_task_id: Some(id.clone()),
            ..Default::default()
        };
        all.push((
            format!("thoughts of {id:.40}"),
            format!("{:?}", h.list_thoughts(f, None, 1000).await.map_err(drop)),
        ));
        let f = TaskFilter {
            parent_task_id: Some(id.clone()),
            ..Default::default()
        };
        all.push((
            format!("children of {id:.40}"),
            format!("{:?}", a.list_tasks(f, None, 1000).await.map_err(drop)),
        ));
    }
    for id in &ids[1] {
        all.push((
            format!("get_thought {id:.40}"),
            format!("{:?}", h.get_thought(id).await.map_err(drop)),
        ));
    }
    for id in &ids[2] {
        all.push((
            format!("get_ticket {id:.40}"),
            format!("{:?}", k.get_ticket(id).await.map_err(drop)),
        ));
    }
    all.push((
        "all tasks".into(),
        format!(
            "{:?}",
            a.list_tasks(TaskFilter::default(), None, 10_000)
                .await
                .map_err(drop)
        ),
    ));
    all.push((
        "all thoughts".into(),
        format!(
            "{:?}",
            h.list_thoughts(ThoughtFilter::default(), None, 10_000)
                .await
                .map_err(drop)
        ),
    ));
    all.push((
        "all tickets".into(),
        format!(
            "{:?}",
            k.list_tickets(TicketFilter::default(), None, 10_000)
                .await
                .map_err(drop)
        ),
    ));
    let early: chrono::DateTime<chrono::Utc> = "2020-01-01T00:00:00Z".parse().unwrap();
    let f = TaskFilter {
        updated_after: Some(early),
        ..Default::default()
    };
    all.push((
        "tasks since 2020".into(),
        format!("{:?}", a.list_tasks(f, None, 10_000).await.map_err(drop)),
    ));
    let f = TaskFilter {
        status: Some(TaskStatus::Pending),
        ..Default::default()
    };
    all.push((
        "pending tasks".into(),
        format!("{:?}", a.list_tasks(f, None, 10_000).await.map_err(drop)),
    ));
    let f = ThoughtFilter {
        status: Some(ThoughtStatus::Pending),
        updated_after: Some(early),
        ..Default::default()
    };
    all.push((
        "pending thoughts since 2020".into(),
        format!("{:?}", h.list_thoughts(f, None, 10_000).await.map_err(drop)),
    ));
    all
}

fn ids_of(path: &Path) -> [Vec<String>; 3] {
    let c = Connection::open(path).unwrap();
    [
        ("cirislens_tasks", "task_id"),
        ("cirislens_thoughts", "thought_id"),
        ("cirislens_tickets", "ticket_id"),
    ]
    .map(|(t, k)| {
        let mut st = c
            .prepare(&format!("SELECT {k} FROM {t} ORDER BY 1"))
            .unwrap();
        let all: Vec<String> = st
            .query_map([], |r| r.get(0))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        all
    })
}

/// The answers of SQLite's services, of a copy of the file.
async fn of_old(path: &Path, ids: &[Vec<String>; 3]) -> Said {
    let home = tempfile::tempdir().unwrap();
    let copy = home.path().join("copy.db");
    for end in ["", "-wal"] {
        let from = format!("{}{end}", path.display());
        if Path::new(&from).exists() {
            std::fs::copy(from, format!("{}{end}", copy.display())).unwrap();
        }
    }
    let b = SqliteBackend::open(copy.display().to_string())
        .await
        .unwrap();
    let of = || b.conn_handle();
    ask(
        &SqliteTaskBackend::new(of()),
        &SqliteThoughtBackend::new(of()),
        &SqliteTicketBackend::new(of()),
        ids,
    )
    .await
}

fn differs(old: &Said, new: &Said) -> Vec<String> {
    old.iter()
        .zip(new)
        .filter(|(a, b)| a.1 != b.1)
        .map(|(a, _)| a.0.clone())
        .collect()
}

fn has(path: &Path, word: &str) -> bool {
    ["", "-wal"].iter().any(|end| {
        let bytes = std::fs::read(format!("{}{end}", path.display())).unwrap_or_default();
        bytes.windows(word.len()).any(|w| w == word.as_bytes())
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn plants() {
    for plant in [
        "none",
        "swap",
        "cut",
        "drop",
        "double",
        "micro",
        "status",
        "empty",
        "ticket_null",
        "task_flag",
        "place_rare",
        "place_wide",
        "correlation",
    ] {
        let home = tempfile::tempdir().unwrap();
        let path = empty_store(home.path()).await;
        put_records(&path, 40, 3);
        let ids = ids_of(&path);
        let old = of_old(&path, &ids).await;
        unsafe { std::env::set_var("REV_PLANT", plant) };
        let opened = CegBackend::open(folder_of(&path)).await;
        unsafe { std::env::remove_var("REV_PLANT") };
        match opened {
            Err(e) => rev!("plant {plant}: REFUSED: {e}"),
            Ok(new) => {
                let d = differs(&old, &ask(&new, &new, &new, &ids).await);
                let again = match TaskService::get_task(&new, "task 0000005").await {
                    Ok(Some(mut t)) => {
                        t.task_id = "another".into();
                        format!("{:?}", TaskService::upsert_task(&new, t).await)
                            .chars()
                            .take(20)
                            .collect::<String>()
                    }
                    other => format!("{other:?}"),
                };
                rev!("plant {plant}: MOVED, {} answers differ: {:?}; the same correlation again: {again}", d.len(), d.iter().take(6).collect::<Vec<_>>());
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn forms_of_times() {
    for (what, form) in [
        ("canonical", "2027-01-01T10:00:00.000001Z"),
        ("no fraction Z", "2027-01-01T10:00:00Z"),
        ("three digits", "2027-01-01T10:00:00.123Z"),
        ("nine digits", "2027-01-01T10:00:00.123456789Z"),
        ("+00:00", "2027-01-01T10:00:00.000001+00:00"),
        ("+02:00", "2027-01-01T10:00:00.000001+02:00"),
        ("a space, no zone", "2027-01-01 10:00:00"),
        ("a space, a fraction, no zone", "2027-01-01 10:00:00.5"),
        ("a space and a zone", "2027-01-01 10:00:00+00:00"),
        ("T and no zone", "2027-01-01T10:00:00"),
        ("leap second", "2016-12-31T23:59:60.000000Z"),
        ("after 9999", "+10000-01-01T00:00:00.000000Z"),
    ] {
        let home = tempfile::tempdir().unwrap();
        let path = empty_store(home.path()).await;
        put_records(&path, 4, 3);
        {
            let c = Connection::open(&path).unwrap();
            c.execute(
                "UPDATE cirislens_tasks SET updated_at = ?1 WHERE task_id = 'task 0000001'",
                [form],
            )
            .unwrap();
            // near it, in the same second and the same day
            c.execute("UPDATE cirislens_tasks SET updated_at = '2027-01-01T10:00:00.000000Z' WHERE task_id = 'task 0000002'", []).unwrap();
            c.execute("UPDATE cirislens_tasks SET updated_at = '2027-01-01T09:00:00.000000Z' WHERE task_id = 'task 0000003'", []).unwrap();
        }
        let ids = ids_of(&path);
        let old = of_old(&path, &ids).await;
        match CegBackend::open(folder_of(&path)).await {
            Err(e) => rev!("time {what}: REFUSED: {e}"),
            Ok(new) => {
                let d = differs(&old, &ask(&new, &new, &new, &ids).await);
                rev!(
                    "time {what}: MOVED, left out {}, differs: {d:?}",
                    new.news().left_at_move.len()
                );
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn odd_values_by_the_doors() {
    let home = tempfile::tempdir().unwrap();
    let path = empty_store(home.path()).await;
    let long = "x\u{0}\u{1}\"\\\u{2028}ü".repeat(600_000);
    let mut ids: [Vec<String>; 3] = Default::default();
    {
        let b = SqliteBackend::open(path.display().to_string())
            .await
            .unwrap();
        let (a, h, k) = (
            SqliteTaskBackend::new(b.conn_handle()),
            SqliteThoughtBackend::new(b.conn_handle()),
            SqliteTicketBackend::new(b.conn_handle()),
        );
        let deep = format!("{}1{}", "[".repeat(120), "]".repeat(120));
        let names = [
            "plain".to_owned(),
            "a\u{0}b".into(),
            "'; DROP".into(),
            "line\nend".into(),
            "\u{1F600}".into(),
            " ".into(),
            "k".repeat(20_000),
            "é".into(),
            "e\u{301}".into(),
        ];
        for (n, id) in names.iter().enumerate() {
            let at = "2027-01-01T10:00:00.123456789+02:00";
            let corr = [
                "1",
                "1.5",
                "\"true\"",
                "\"\"",
                "[1,2]",
                "{\"b\":1,\"a\":2}",
                "18446744073709551615",
                "null",
                "-0.0",
            ][n];
            let t: Task = serde_json::from_value(serde_json::json!({
                "task_id": id, "channel_id": id, "description": if n == 0 { long.clone() } else { id.clone() }, "status": "rejected",
                "created_at": at, "updated_at": at, "parent_task_id": if n == 2 { Some(id) } else { None },
                "context": serde_json::from_str::<serde_json::Value>(&format!("{{\"correlation_id\":{corr},\"z\":1e300,\"a\":{deep}}}")).unwrap(),
                "outcome": null, "images": [long], "signed_by": "", "signature": "", "signed_at": at, "updated_info_content": "", "priority": i32::MIN, "retry_count": i32::MAX,
                "agent_occurrence_id": "default"})).unwrap();
            a.upsert_task(t).await.unwrap();
            ids[0].push(id.clone());
            let h1: Thought = serde_json::from_value(serde_json::json!({
                "thought_id": id, "source_task_id": id, "channel_id": "", "thought_type": "\u{0}", "status": "deferred", "created_at": at, "updated_at": at,
                "round_number": 0, "content": long, "context": serde_json::json!("text"), "ponder_notes": serde_json::json!([]), "final_action": serde_json::json!({}),
                "parent_thought_id": if n == 0 { None } else { Some(&names[n - 1]) }, "thought_depth": i32::MAX, "agent_occurrence_id": "default"})).unwrap();
            h.upsert_thought(h1).await.unwrap();
            ids[1].push(id.clone());
            let t1 = serde_json::from_value(serde_json::json!({
                "ticket_id": id, "sop": id, "ticket_type": id, "status": "proposed", "priority": 10, "email": id, "user_identifier": "", "submitted_at": at, "last_updated": at,
                "deadline": at, "metadata": null, "notes": "", "automated": true, "correlation_id": "", "agent_occurrence_id": "x", "created_at": at})).unwrap();
            k.upsert_ticket(t1).await.unwrap();
            ids[2].push(id.clone());
        }
    }
    let old = of_old(&path, &ids).await;
    let errors = old.iter().filter(|a| a.1.contains("Err(")).count();
    let began = Instant::now();
    match CegBackend::open(folder_of(&path)).await {
        Err(e) => rev!("odd values: REFUSED: {e}"),
        Ok(new) => {
            let d = differs(&old, &ask(&new, &new, &new, &ids).await);
            rev!("odd values: MOVED in {:.1} s, asked {}, errors before {errors}, left out {}, differs: {d:?}", began.elapsed().as_secs_f64(), old.len(), new.news().left_at_move.len());
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rings_and_chains() {
    for ring in [1_i64, 2, 3, 7, 30] {
        let home = tempfile::tempdir().unwrap();
        let path = empty_store(home.path()).await;
        put_records(&path, 20, 3);
        {
            let c = Connection::open(&path).unwrap();
            // 0..ring is a ring; ring..ring+10 is a chain that hangs from it
            for n in 0..ring {
                c.execute(
                    "UPDATE cirislens_thoughts SET parent_thought_id = ?2 WHERE thought_id = ?1",
                    [
                        format!("thought {n:08}"),
                        format!("thought {:08}", (n + 1) % ring),
                    ],
                )
                .unwrap();
            }
            for n in ring..ring + 10 {
                c.execute(
                    "UPDATE cirislens_thoughts SET parent_thought_id = ?2 WHERE thought_id = ?1",
                    [format!("thought {n:08}"), format!("thought {:08}", n - 1)],
                )
                .unwrap();
            }
        }
        let ids = ids_of(&path);
        let old = of_old(&path, &ids).await;
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            let done = rt.block_on(async {
                let new = CegBackend::open(folder_of(&p))
                    .await
                    .map_err(|e| e.to_string())?;
                let d = differs(&old, &ask(&new, &new, &new, &ids).await);
                let of = ThoughtService::get_descendants(&new, "thought 00000000")
                    .await
                    .map_err(|e| e.to_string())?;
                Ok::<_, String>((d, of.len()))
            });
            let _ = tx.send(done);
        });
        match rx.recv_timeout(std::time::Duration::from_secs(120)) {
            Ok(done) => rev!("ring of {ring}: {done:?}"),
            Err(_) => rev!("ring of {ring}: HANGS"),
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn damage_and_what_hangs_from_it() {
    // what the whole file's check says of one wrong value
    for (what, sql) in [
        (
            "a status that is none",
            "UPDATE cirislens_tasks SET status = 'pendinf' WHERE task_id = 'task 0000001'",
        ),
        (
            "a number below 0",
            "UPDATE cirislens_thoughts SET round_number = -1 WHERE thought_id = 'thought 00000004'",
        ),
        (
            "a priority of 11",
            "UPDATE cirislens_tickets SET priority = 11 WHERE ticket_id = 'ticket 0000002'",
        ),
        (
            "a time that is none",
            "UPDATE cirislens_tasks SET created_at = '2027-13-01T' WHERE task_id = 'task 0000001'",
        ),
        (
            "a parent thought",
            "UPDATE cirislens_thoughts SET updated_at = 'x' WHERE thought_id = 'thought 00000003'",
        ),
    ] {
        let home = tempfile::tempdir().unwrap();
        let path = empty_store(home.path()).await;
        put_records(&path, 400, 3);
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON")
                .unwrap();
            assert_eq!(c.execute(sql, []).unwrap(), 1);
        }
        for word in ["", "again,without-damaged"] {
            unsafe { std::env::set_var("CIRIS_PERSIST_MOVE", word) };
            match CegBackend::open(folder_of(&path)).await {
                Err(e) => rev!("damage, {what}, word '{word}': REFUSED: {e}"),
                Ok(new) => {
                    let news = new.news();
                    let left: Vec<_> = news
                        .left_at_move
                        .iter()
                        .map(|l| (l.table.clone(), l.key.clone()))
                        .collect();
                    rev!("damage, {what}: MOVED, left out {left:?}");
                    if what == "a time that is none" {
                        let t = ThoughtService::get_thought(&new, "thought 00000004")
                            .await
                            .unwrap()
                            .unwrap();
                        rev!(
                            "  its thought is written again: {:?}",
                            ThoughtService::upsert_thought(&new, t).await
                        );
                        rev!(
                            "  the task is deleted: {:?}",
                            TaskService::delete_task(&new, "task 0000001").await
                        );
                        rev!(
                            "  its thought is there still: {}",
                            ThoughtService::get_thought(&new, "thought 00000004")
                                .await
                                .unwrap()
                                .is_some()
                        );
                        // the same on the old store
                        let b = SqliteBackend::open_in_memory().await.unwrap();
                        b.run_migrations().await.unwrap();
                    }
                    if what == "a parent thought" {
                        let t = ThoughtService::get_thought(&new, "thought 00000004")
                            .await
                            .unwrap()
                            .unwrap();
                        rev!(
                            "  its child names {:?} and is written again: {:?}",
                            t.parent_thought_id,
                            ThoughtService::upsert_thought(&new, t.clone()).await
                        );
                    }
                    break;
                }
            }
        }
        unsafe { std::env::remove_var("CIRIS_PERSIST_MOVE") };
    }
    // the same two calls on SQLite, where the damaged row is there
    let home = tempfile::tempdir().unwrap();
    let path = empty_store(home.path()).await;
    put_records(&path, 4, 3);
    Connection::open(&path)
        .unwrap()
        .execute(
            "UPDATE cirislens_tasks SET created_at = '2027-13-01T' WHERE task_id = 'task 0000001'",
            [],
        )
        .unwrap();
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .unwrap();
    let (a, h) = (
        SqliteTaskBackend::new(b.conn_handle()),
        SqliteThoughtBackend::new(b.conn_handle()),
    );
    let t = h.get_thought("thought 00000004").await.unwrap().unwrap();
    rev!(
        "on SQLite: its thought is written again: {:?}",
        h.upsert_thought(t).await
    );
    rev!(
        "on SQLite: the task is deleted: {:?}",
        a.delete_task("task 0000001").await
    );
    rev!(
        "on SQLite: its thought is there still: {}",
        h.get_thought("thought 00000004").await.unwrap().is_some()
    );
}

/// One page of an index, and one of a table that is not moved, are zeros.
#[tokio::test(flavor = "multi_thread")]
async fn one_bad_page() {
    for name in [
        "tickets_email_recency",
        "cirislens_incident_records",
        "cirislens_tickets",
    ] {
        let home = tempfile::tempdir().unwrap();
        let path = empty_store(home.path()).await;
        put_records(&path, 400, 3);
        let (root, size): (i64, i64) = {
            let c = Connection::open(&path).unwrap();
            c.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
            (
                c.query_row(
                    "SELECT rootpage FROM sqlite_master WHERE name = ?1",
                    [name],
                    |r| r.get(0),
                )
                .unwrap(),
                c.query_row("PRAGMA page_size", [], |r| r.get(0)).unwrap(),
            )
        };
        let mut bytes = std::fs::read(&path).unwrap();
        let at = ((root - 1) * size) as usize;
        bytes[at..at + size as usize].fill(0);
        std::fs::write(&path, bytes).unwrap();
        for word in ["", "again,without-damaged"] {
            unsafe { std::env::set_var("CIRIS_PERSIST_MOVE", word) };
            let done = CegBackend::open(folder_of(&path)).await;
            rev!(
                "a page of {name} is zeros, word '{word}': {}",
                done.as_ref()
                    .map_or_else(|e| format!("REFUSED: {e}"), |_| "MOVED".into())
            );
        }
        unsafe { std::env::remove_var("CIRIS_PERSIST_MOVE") };
        // and can SQLite's services use it, as 63.x did?
        let b = SqliteBackend::open(path.display().to_string()).await;
        if let Ok(b) = b {
            let k = SqliteTicketBackend::new(b.conn_handle());
            let n = SqliteThoughtBackend::new(b.conn_handle())
                .list_thoughts(ThoughtFilter::default(), None, 10_000)
                .await
                .map(|p| p.items.len());
            rev!(
                "  on SQLite the thoughts read: {n:?}, a ticket: {:?}",
                k.get_ticket("ticket 0000002")
                    .await
                    .map(|t| t.is_some())
                    .map_err(drop)
            );
        }
    }
}

/// What is deleted on the first day of the new store.
#[tokio::test(flavor = "multi_thread")]
async fn deleted_before_the_next_start() {
    let home = tempfile::tempdir().unwrap();
    let path = empty_store(home.path()).await;
    put_records(&path, 40, 3);
    {
        let c = Connection::open(&path).unwrap();
        c.execute("UPDATE cirislens_thoughts SET content = 'SECRET-OF-A-THOUGHT' WHERE thought_id = 'thought 00000011'", []).unwrap();
        c.execute("UPDATE cirislens_tickets SET notes = 'SECRET-OF-A-TICKET' WHERE ticket_id = 'ticket 0000003'", []).unwrap();
    }
    {
        let new = CegBackend::open(folder_of(&path)).await.unwrap();
        rev!("deleted: the old file is {:?}", new.news().old_file);
        rev!(
            "deleted: {:?}",
            ThoughtService::delete_thought(&new, "thought 00000011").await
        );
        let mut k = TicketService::get_ticket(&new, "ticket 0000003")
            .await
            .unwrap()
            .unwrap();
        k.notes = None;
        TicketService::upsert_ticket(&new, k).await.unwrap();
        rev!("deleted: the thought's text is in the old file: {}, the ticket's old note: {}; the old file is {:?}", has(&path, "SECRET-OF-A-THOUGHT"), has(&path, "SECRET-OF-A-TICKET"), new.news().old_file);
    }
    let new = CegBackend::open(folder_of(&path)).await.unwrap();
    rev!(
        "deleted: after the next start {}, {}; the old file is {:?}",
        has(&path, "SECRET-OF-A-THOUGHT"),
        has(&path, "WORK-WORDS"),
        new.news().old_file
    );
}

async fn timed(what: &str, path: &Path) {
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (d, w, began) = (done.clone(), what.to_owned(), Instant::now());
    let looks = std::thread::spawn(move || {
        let mut last = String::new();
        while !d.load(std::sync::atomic::Ordering::SeqCst) {
            if let Some(at) = ciris_persist::store::moving::under_way() {
                let part = format!("{at:?}").split('(').next().unwrap().to_owned();
                if part != last {
                    rev!("{w}: {:>7.2} s {at:?}", began.elapsed().as_secs_f64());
                    last = part;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    let new = CegBackend::open(folder_of(path))
        .await
        .map_err(|e| e.to_string());
    let took = began.elapsed().as_secs_f64();
    rev!(
        "{what}: MEASURED the first start {took:.2} s, {:?}",
        new.as_ref().map(drop)
    );
    drop(new);
    let again = Instant::now();
    let new = CegBackend::open(folder_of(path))
        .await
        .map_err(|e| e.to_string());
    rev!(
        "{what}: MEASURED the next start {:.2} s, {:?}",
        again.elapsed().as_secs_f64(),
        new.as_ref().map(|n| n.news().old_file)
    );
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    looks.join().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn times_of_moves() {
    let sizes: &[i64] = if cfg!(feature = "ceg-under-test") {
        &[2_000]
    } else {
        &[200, 2_000, 20_000]
    };
    for &tasks in sizes {
        let home = tempfile::tempdir().unwrap();
        let path = empty_store(home.path()).await;
        put_records(&path, tasks, 10);
        timed(&format!("{} thoughts", tasks * 10), &path).await;
    }
    for (what, tasks, per) in [(
        "one task with many, a chain",
        1,
        if sizes.len() == 1 { 5_000 } else { 100_000 },
    )] {
        let home = tempfile::tempdir().unwrap();
        let path = empty_store(home.path()).await;
        put_records(&path, tasks, per);
        timed(&format!("{what}, {per}"), &path).await;
    }
}

#[cfg(feature = "ceg-under-test")]
mod kills {
    use super::*;
    use ciris_persist::store::moving::over::{move_store, How, OldFile, Outcome};

    #[test]
    #[ignore = "a child"]
    fn child() {
        let path = std::env::var("REV_CHILD").unwrap();
        move_store(Path::new(&path), &How::default(), &mut |_| {
            std::ops::ControlFlow::Continue(())
        })
        .unwrap();
    }

    /// The process dies at each step of the emptying of a store with work in it.
    #[tokio::test(flavor = "multi_thread")]
    async fn killed_while_it_is_emptied() {
        let home = tempfile::tempdir().unwrap();
        let first = empty_store(&home.path().join("first")).await;
        put_records(&first, 700, 3);
        let ids = ids_of(&first);
        let old = of_old(&first, &ids).await;
        let go = |p: &Path| {
            move_store(p, &How::default(), &mut |_| {
                std::ops::ControlFlow::Continue(())
            })
        };
        go(&first).unwrap();
        let (mut n, mut died, mut bad) = (1, 0, 0);
        loop {
            let to = home.path().join(format!("try{n}"));
            copy(first.parent().unwrap(), &to);
            let path = to.join("old.db");
            let ok = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "kills::child"])
                .env("REV_CHILD", &path)
                .env("CIRIS_MOVE_DIES_AT", n.to_string())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .unwrap()
                .success();
            if !ok {
                died += 1;
            }
            let done = go(&path).unwrap();
            let emptied = matches!(
                done,
                Outcome::New {
                    old: OldFile::Empty,
                    ..
                }
            );
            let new = CegBackend::open(folder_of(&path)).await.unwrap();
            let d = differs(&old, &ask(&new, &new, &new, &ids).await);
            if !emptied || !d.is_empty() || has(&path, "WORK-WORDS") {
                bad += 1;
                rev!(
                    "killed at {n}: emptied {emptied}, differs {d:?}, words {}",
                    has(&path, "WORK-WORDS")
                );
            }
            drop(new);
            std::fs::remove_dir_all(&to).unwrap();
            if ok {
                break;
            }
            n += 1;
        }
        rev!("killed while it is emptied: {died} kills, {bad} bad");
    }

    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            let to = to.join(e.file_name());
            if e.file_type().unwrap().is_dir() {
                copy(&e.path(), &to)
            } else {
                std::fs::copy(e.path(), to).unwrap();
            }
        }
    }
}
