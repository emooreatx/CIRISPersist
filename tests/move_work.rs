//! The move of a host's tasks, thoughts and tickets (CIRISPersist#1389, step 4): a stopped move goes on, the old file keeps no word of them, and the time it takes
//! follows the size of the store.
#![cfg(all(
    feature = "ceg-under-test",
    feature = "host",
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]

use ciris_persist::store::ceg::CegBackend;
use ciris_persist::store::moving::over::{
    folder_of, move_store, At, How, OldFile, Outcome, Refused,
};
use ciris_persist::store::{sqlite::SqliteBackend, Backend};
use ciris_persist::tasks::{TaskFilter, TaskService, TaskStatus};
use ciris_persist::thoughts::{ThoughtFilter, ThoughtService, ThoughtStatus};
use ciris_persist::tickets::{TicketFilter, TicketService, TicketStatus};
use rusqlite::Connection;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};

/// Is in the text of each record.
const WORD: &[u8] = b"WORK-WORDS";

/// Tasks, and the thoughts of each. The ids of the thoughts are so that a parent comes both before and after its child in the order of the keys.
const TASKS: i64 = 40;
const THOUGHTS_OF_A_TASK: i64 = 12;

async fn empty_store(home: &Path) -> PathBuf {
    let path = home.join("old.db");
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    b.run_migrations().await.expect("migrate");
    path
}

/// `tasks` tasks with `per_task` thoughts each, and a ticket for each task: made by one statement each, so that a large store takes no time to make. Each text has the word in it.
fn put_records(path: &Path, tasks: i64, per_task: i64) {
    let mut c = Connection::open(path).expect("open");
    let tx = c.transaction().expect("begin");
    let time = |n: &str| {
        format!(
            "strftime('%Y-%m-%dT%H:%M:%S', 1790000000 + {n}, 'unixepoch') || '.' || printf('%06d', ({n}) % 1000000) || 'Z'"
        )
    };
    let statuses = "CASE n % 7 WHEN 0 THEN 'pending' WHEN 1 THEN 'active' WHEN 2 THEN 'completed' WHEN 3 THEN 'failed' WHEN 4 THEN 'cancelled' WHEN 5 THEN 'deferred' ELSE 'rejected' END";
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {tasks}) \
         INSERT INTO cirislens_tasks (task_id, channel_id, description, status, priority, created_at, updated_at, parent_task_id, agent_occurrence_id) \
         SELECT printf('task %07d', n), 'channel ' || (n % 5), 'WORK-WORDS what to do ' || n, {statuses}, n % 9, {c}, {u}, \
                CASE WHEN n % 3 = 0 AND n > 0 THEN printf('task %07d', n - 3) END, CASE n % 2 WHEN 0 THEN 'default' ELSE 'occ-b' END FROM n;",
        c = time("n"),
        u = time("n * 7"),
    ))
    .expect("tasks");
    // the thought n of the task t has the number t * per_task + n, and its id is the number turned round, so that parents come before and after their children
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {total}) \
         INSERT INTO cirislens_thoughts (thought_id, source_task_id, channel_id, thought_type, status, created_at, updated_at, round_number, content, thought_depth, parent_thought_id, agent_occurrence_id) \
         SELECT printf('thought %08d', {total} - n), printf('task %07d', n / {per_task}), CASE WHEN n % 2 = 0 THEN 'channel x' END, 'standard', \
                CASE n % 5 WHEN 0 THEN 'pending' WHEN 1 THEN 'processing' WHEN 2 THEN 'completed' WHEN 3 THEN 'failed' ELSE 'deferred' END, {c}, {u}, n % 4, 'WORK-WORDS what was thought ' || n, n % {per_task}, \
                CASE WHEN n % {per_task} > 0 THEN printf('thought %08d', {total} - n + 1) END, CASE n % 2 WHEN 0 THEN 'default' ELSE 'occ-b' END FROM n;",
        total = tasks * per_task,
        c = time("n"),
        u = time("n * 3"),
    ))
    .expect("thoughts");
    tx.execute_batch(&format!(
        "WITH RECURSIVE n(n) AS (SELECT 0 UNION ALL SELECT n + 1 FROM n WHERE n + 1 < {tasks}) \
         INSERT INTO cirislens_tickets (ticket_id, sop, ticket_type, status, priority, email, submitted_at, last_updated, notes, created_at) \
         SELECT printf('ticket %07d', n), 'sop-' || (n % 3), 'kind', CASE n % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'in_progress' ELSE 'completed' END, 1 + n % 10, 'somebody ' || (n % 4), {c}, {u}, 'WORK-WORDS a note ' || n, {c} FROM n;",
        c = time("n"),
        u = time("n * 5"),
    ))
    .expect("tickets");
    tx.commit().expect("commit");
}

async fn store_of(home: &Path, tasks: i64, per_task: i64) -> PathBuf {
    std::fs::create_dir_all(home).expect("a folder");
    let path = empty_store(home).await;
    put_records(&path, tasks, per_task);
    path
}

/// What a store is asked about the records, as text: each by its id, and the lists by every status and with none, in pages of 50.
macro_rules! snapshot {
    ($tasks:expr, $thoughts:expr, $tickets:expr, $n_tasks:expr, $per_task:expr) => {{
        let mut all: Vec<String> = vec![];
        for n in 0..=$n_tasks {
            let id = format!("task {n:07}");
            all.push(format!(
                "{:?}",
                TaskService::get_task($tasks, &id).await.ok()
            ));
            let id = format!("ticket {n:07}");
            all.push(format!(
                "{:?}",
                TicketService::get_ticket($tickets, &id).await.ok()
            ));
        }
        for n in 0..=($n_tasks * $per_task) {
            let id = format!("thought {n:08}");
            all.push(format!(
                "{:?}",
                ThoughtService::get_thought($thoughts, &id).await.ok()
            ));
            if n % 7 == 0 {
                all.push(format!(
                    "{:?}",
                    ThoughtService::get_descendants($thoughts, &id).await.ok()
                ));
            }
        }
        for status in [None, Some(TaskStatus::Pending), Some(TaskStatus::Rejected)] {
            let filter = TaskFilter {
                status,
                ..Default::default()
            };
            let mut cursor = None;
            loop {
                let page = TaskService::list_tasks($tasks, filter.clone(), cursor.clone(), 50)
                    .await
                    .expect("a page");
                all.push(format!("{:?}", page.items));
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
        }
        for status in [
            None,
            Some(ThoughtStatus::Pending),
            Some(ThoughtStatus::Failed),
        ] {
            let filter = ThoughtFilter {
                status,
                ..Default::default()
            };
            let mut cursor = None;
            loop {
                let page =
                    ThoughtService::list_thoughts($thoughts, filter.clone(), cursor.clone(), 50)
                        .await
                        .expect("a page");
                all.push(format!("{:?}", page.items));
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
        }
        for status in [
            None,
            Some(TicketStatus::Pending),
            Some(TicketStatus::Completed),
        ] {
            let filter = TicketFilter {
                status,
                ..Default::default()
            };
            let mut cursor = None;
            loop {
                let page =
                    TicketService::list_tickets($tickets, filter.clone(), cursor.clone(), 50)
                        .await
                        .expect("a page");
                all.push(format!("{:?}", page.items));
                match page.next_cursor {
                    Some(next) => cursor = Some(next),
                    None => break,
                }
            }
        }
        all
    }};
}

async fn of_old(path: &Path, tasks: i64, per_task: i64) -> Vec<String> {
    let b = SqliteBackend::open(path.display().to_string())
        .await
        .expect("open");
    let of = || b.conn_handle();
    let (t, h, k) = (
        ciris_persist::tasks::sqlite::SqliteTaskBackend::new(of()),
        ciris_persist::thoughts::sqlite::SqliteThoughtBackend::new(of()),
        ciris_persist::tickets::sqlite::SqliteTicketBackend::new(of()),
    );
    snapshot!(&t, &h, &k, tasks, per_task)
}

async fn of_new(path: &Path, tasks: i64, per_task: i64) -> Vec<String> {
    let b = CegBackend::open(folder_of(path)).await.expect("open");
    snapshot!(&b, &b, &b, tasks, per_task)
}

fn is_in(folder: &Path, word: &[u8]) -> bool {
    std::fs::read_dir(folder).expect("list").any(|e| {
        let p = e.expect("entry").path();
        if p.is_dir() {
            is_in(&p, word)
        } else {
            let bytes = std::fs::read(p).expect("read");
            bytes.windows(word.len()).any(|w| w == word)
        }
    })
}

/// No word of the records is in the old file or beside it.
fn no_word_is_left(path: &Path) {
    for end in ["", "-wal", "-shm"] {
        let file = PathBuf::from(format!("{}{end}", path.display()));
        let bytes = std::fs::read(&file).unwrap_or_default();
        assert!(
            !bytes.windows(WORD.len()).any(|w| w == WORD),
            "a word is in {file:?}"
        );
    }
}

fn go(_: At) -> ControlFlow<()> {
    ControlFlow::Continue(())
}

fn moves(path: &Path) -> Result<Outcome, Refused> {
    move_store(path, &How::default(), &mut go)
}

/// **A move that is stopped goes on where it was, and what it made answers as the old store did.** The old file holds no word of the records after the next start.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_move_of_work_goes_on_and_the_old_file_keeps_no_word() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = store_of(home.path(), TASKS, THOUGHTS_OF_A_TASK).await;
    assert!(is_in(home.path(), WORD));
    let before = of_old(&path, TASKS, THOUGHTS_OF_A_TASK).await;
    assert!(before
        .iter()
        .any(|a| a.contains("WORK-WORDS what was thought")));
    // stopped after the first batch of facts, and again after a later one: what was put already is put again and is the same
    let mut seen: Vec<u64> = vec![];
    for _ in 0..2 {
        let before = seen.last().copied().unwrap_or(0);
        let stopped = move_store(&path, &How::default(), &mut |at| match at {
            At::Facts(lines, _) if lines > before => {
                seen.push(lines);
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        });
        assert!(matches!(stopped, Err(Refused::Stopped)), "{stopped:?}");
    }
    assert!(seen.len() == 2 && seen[0] < seen[1], "{seen:?}");
    let folder = folder_of(&path);
    let moved = Outcome::New {
        folder: folder.clone(),
        old: OldFile::Whole,
    };
    assert_eq!(moves(&path).expect("moved"), moved);
    // the old file is whole until the next start
    assert!(is_in(path.parent().expect("a folder"), WORD));
    let emptied = Outcome::New {
        folder,
        old: OldFile::Empty,
    };
    assert_eq!(moves(&path).expect("it is in use"), emptied);
    no_word_is_left(&path);
    assert!(is_in(&folder_of(&path), WORD), "the new store has them");
    assert_eq!(of_new(&path, TASKS, THOUGHTS_OF_A_TASK).await, before);
}

/// **The time of a move follows the size of the store.** Twenty thousand thoughts take about ten times what two thousand do, and not a hundred times.
///
/// Each of the two is moved, and the old file is emptied at the next start.
#[tokio::test(flavor = "multi_thread")]
async fn the_time_of_a_move_of_work_follows_the_size_of_the_store() {
    let mut seconds = vec![];
    for (tasks, per_task) in [(200, 10), (2_000, 10)] {
        let home = tempfile::tempdir().expect("tempdir");
        let path = store_of(home.path(), tasks, per_task).await;
        let (mut last, begun) = (String::new(), std::time::Instant::now());
        let done = move_store(&path, &How::default(), &mut |at| {
            let part = format!("{at:?}")
                .split('(')
                .next()
                .expect("a name")
                .to_owned();
            if part != last {
                eprintln!(
                    "{} thoughts: {:>8.2} s  {at:?}",
                    tasks * per_task,
                    begun.elapsed().as_secs_f64()
                );
                last = part;
            }
            ControlFlow::Continue(())
        });
        let moving = begun.elapsed().as_secs_f64();
        assert!(matches!(done, Ok(Outcome::New { .. })), "{done:?}");
        let begun = std::time::Instant::now();
        let again = moves(&path).expect("the next start");
        let emptying = begun.elapsed().as_secs_f64();
        assert!(
            matches!(
                again,
                Outcome::New {
                    old: OldFile::Empty,
                    ..
                }
            ),
            "{again:?}"
        );
        no_word_is_left(&path);
        eprintln!(
            "MEASURED {} thoughts: the move {moving:.2} s, the next start {emptying:.2} s",
            tasks * per_task
        );
        seconds.push(moving + emptying);
    }
    // a little is the same at any size, so a small one may take more than a tenth
    let (small, large) = (seconds[0].max(0.5), seconds[1]);
    eprintln!(
        "MEASURED the large one took {:.1} times the small one",
        large / small
    );
    assert!(large / small < 30.0, "{small:.2} s and {large:.2} s");
}

/// Write zeros over the first page of a table or an index, as a bad disk does. The write-ahead file is in the database first.
fn zero_the_page_of(path: &Path, name: &str) {
    use std::io::{Seek, SeekFrom, Write};
    let (root, size): (i64, i64) = {
        let c = Connection::open(path).expect("open");
        let _: i64 = c
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))
            .expect("checkpoint");
        let root = c
            .query_row(
                "SELECT rootpage FROM sqlite_master WHERE name = ?1",
                [name],
                |r| r.get(0),
            )
            .expect("a root page");
        let size = c
            .query_row("PRAGMA page_size", [], |r| r.get(0))
            .expect("a size");
        (root, size)
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open");
    file.seek(SeekFrom::Start(((root - 1) * size) as u64))
        .expect("seek");
    file.write_all(&vec![0; size as usize]).expect("zeros");
    file.sync_all().expect("sync");
}

/// **A page that is bad in an index, or in a table that is not moved, stops nothing**: the tables that are moved are read to their end, and that is where damage
/// that matters shows. The file's own check is not asked as a whole.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_page_outside_the_moved_tables_stops_nothing() {
    // (a page of an index is in a test of the library: the questions of a test build ask through the index, and the product does not)
    for name in ["cirislens_incident_records"] {
        let home = tempfile::tempdir().expect("tempdir");
        let path = store_of(home.path(), 20, 5).await;
        let before = of_old(&path, 20, 5).await;
        zero_the_page_of(&path, name);
        let done = moves(&path);
        assert!(matches!(done, Ok(Outcome::New { .. })), "{name}: {done:?}");
        assert_eq!(of_new(&path, 20, 5).await, before, "{name}");
    }
}

/// **A bad page inside a table that is moved** cannot be counted, so no limit of damaged lines can be kept: the move stops with a reason of its own, with the word for
/// damaged lines too, and nothing is changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_bad_page_inside_a_moved_table_stops_the_move_with_its_own_reason() {
    for word in [false, true] {
        let home = tempfile::tempdir().expect("tempdir");
        let path = store_of(home.path(), 20, 5).await;
        zero_the_page_of(&path, "cirislens_tickets");
        let how = How {
            without_damaged: word,
            ..How::default()
        };
        let done = move_store(&path, &how, &mut go);
        assert!(matches!(done, Err(Refused::Pages(_))), "{word}: {done:?}");
        let said = done.expect_err("refused").to_string();
        assert!(
            said.contains("Nothing in the old file was changed"),
            "{said}"
        );
        assert!(is_in(home.path(), WORD), "the old file was changed");
    }
}

/// **A line that breaks a CHECK is a line like another, which the decoder of its service judges**: it does not stop the file. A task with a status that no decoder
/// knows is left out, and the others come over.
#[tokio::test(flavor = "multi_thread")]
async fn a_line_that_breaks_a_check_is_judged_like_any_other() {
    let home = tempfile::tempdir().expect("tempdir");
    let path = store_of(home.path(), 20, 5).await;
    {
        let c = Connection::open(&path).expect("open");
        c.execute_batch(
            "PRAGMA ignore_check_constraints = ON; \
             UPDATE cirislens_tasks SET status = 'pendinf' WHERE task_id = 'task 0000005'; \
             UPDATE cirislens_thoughts SET round_number = -1 WHERE thought_id = 'thought 00000050'; \
             UPDATE cirislens_tickets SET priority = 11 WHERE ticket_id = 'ticket 0000005';",
        )
        .expect("the damage");
    }
    let done = moves(&path);
    assert!(matches!(done, Ok(Outcome::New { .. })), "{done:?}");
    let new = CegBackend::open(folder_of(&path)).await.expect("open");
    assert!(!matches!(
        TaskService::get_task(&new, "task 0000005").await,
        Ok(Some(_))
    ));
    assert!(matches!(
        TaskService::get_task(&new, "task 0000006").await,
        Ok(Some(_))
    ));
}
