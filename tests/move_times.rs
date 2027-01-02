//! The times of a move in the product's build (no questions asked), by the phases that `under_way` names. Run by hand, in an optimised build:
//! `cargo test --release --features "<the ceg set without ceg-under-test>" --test move_times -- --ignored --nocapture`. Each line that says MEASURED is a number for
//! the hosts' page; the lines before show where each phase began.
#![cfg(all(
    feature = "ceg",
    feature = "host",
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]

use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::{sqlite::SqliteBackend, Backend};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::time::Instant;

macro_rules! said { ($($t:tt)*) => { println!("TIMES {}", format!($($t)*)) }; }

fn folder_of(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.ceg", path.display()))
}

async fn empty_store(home: &Path) -> PathBuf {
    std::fs::create_dir_all(home).expect("a folder");
    let path = home.join("old.db");
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    b.run_migrations().await.expect("migrate");
    path
}

fn put_records(path: &Path, tasks: i64, per_task: i64) {
    let mut c = Connection::open(path).expect("it works");
    let tx = c.transaction().expect("it works");
    let time = |n: &str| {
        format!("strftime('%Y-%m-%dT%H:%M:%S', 1790000000 + {n}, 'unixepoch') || '.' || printf('%06d', ({n}) % 1000000) || 'Z'")
    };
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {tasks}) \
         INSERT INTO cirislens_tasks (task_id, channel_id, description, status, priority, created_at, updated_at, parent_task_id, context_json, agent_occurrence_id) \
         SELECT printf('task %07d', n), 'channel ' || (n % 5), 'WORK-WORDS what to do ' || n, CASE n % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'active' ELSE 'completed' END, n % 9, {c}, {u}, \
         CASE WHEN n % 3 = 0 AND n > 0 THEN printf('task %07d', n - 3) END, '{{\"correlation_id\":\"corr ' || n || '\"}}', 'default' FROM n;",
        c = time("n"), u = time("n * 7"))).expect("it works");
    let total = tasks * per_task;
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {total}) \
         INSERT INTO cirislens_thoughts (thought_id, source_task_id, channel_id, thought_type, status, created_at, updated_at, round_number, content, thought_depth, parent_thought_id, agent_occurrence_id) \
         SELECT printf('thought %08d', n), printf('task %07d', n / {per_task}), CASE WHEN n % 2 = 0 THEN 'channel x' END, 'standard', \
         CASE n % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'processing' ELSE 'completed' END, {c}, {u}, n % 4, 'WORK-WORDS what was thought ' || n, n % {per_task}, \
         CASE WHEN n % {per_task} > 0 AND n <> 7 THEN printf('thought %08d', n - 1) END, 'default' FROM n;",
        c = time("n"), u = time("n * 3"))).expect("it works");
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {tasks}) \
         INSERT INTO cirislens_tickets (ticket_id, sop, ticket_type, status, priority, email, submitted_at, last_updated, notes, created_at) \
         SELECT printf('ticket %07d', n), 'sop-' || (n % 3), 'kind', CASE n % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'in_progress' ELSE 'completed' END, 1 + n % 10, 'somebody ' || (n % 4), {c}, {u}, 'WORK-WORDS a note ' || n, {c} FROM n;",
        c = time("n"), u = time("n * 5"))).expect("it works");
    tx.commit().expect("it works");
}

/// The first start and the next, with the phase that was under way each time it changed.
async fn timed(what: &str, path: &Path) {
    let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (d, w, began) = (done.clone(), what.to_owned(), Instant::now());
    let looks = std::thread::spawn(move || {
        let mut last = String::new();
        while !d.load(std::sync::atomic::Ordering::SeqCst) {
            if let Some(at) = ciris_persist::store::moving::under_way() {
                let part = format!("{at:?}")
                    .split('(')
                    .next()
                    .expect("a name")
                    .to_owned();
                if part != last {
                    said!("{w}: {:>8.2} s {at:?}", began.elapsed().as_secs_f64());
                    last = part;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    });
    let new = CegBackend::open(folder_of(path)).await;
    said!(
        "{what}: MEASURED the first start {:.2} s, ok {}",
        began.elapsed().as_secs_f64(),
        new.is_ok()
    );
    drop(new);
    let again = Instant::now();
    let new = CegBackend::open(folder_of(path)).await;
    said!(
        "{what}: MEASURED the next start {:.2} s, ok {}",
        again.elapsed().as_secs_f64(),
        new.is_ok()
    );
    done.store(true, std::sync::atomic::Ordering::SeqCst);
    looks.join().expect("the watcher");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "by hand, in an optimised build"]
async fn times_of_moves() {
    for tasks in [200_i64, 2_000, 20_000] {
        let home = tempfile::tempdir().expect("tempdir");
        let path = empty_store(home.path()).await;
        put_records(&path, tasks, 10);
        timed(&format!("{} thoughts", tasks * 10), &path).await;
    }
}
