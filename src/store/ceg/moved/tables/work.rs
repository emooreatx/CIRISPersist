//! Tests: the tasks, thoughts and tickets of a host (`super`; `store::ceg::tables::{tasks, thoughts, tickets}`).
//!
//! Their records are written by SQLite's own services, and moved as `super::TABLES` moves them. Then both stores are asked the same, and a wrong value in any column
//! of a record has to change an answer.
use chrono::{DateTime, TimeZone as _, Utc};
use serde_json::{json, Value};

use super::super::both::{an_old_store, columns_without_a_fact, kept, moved, takes_a_default_for};
use super::*;
use crate::store::ceg::tables::{Cell, Row, Table as Records, TASKS, THOUGHTS, TICKETS};
use crate::store::ceg::{spaces, CegBackend, Failed};
use crate::store::moving::facts::Given;
use crate::store::sqlite::SqliteBackend;
use crate::tasks::sqlite::SqliteTaskBackend as OldTasks;
use crate::tasks::{Task, TaskCursor, TaskFilter, TaskService, TaskStatus};
use crate::thoughts::sqlite::SqliteThoughtBackend as OldThoughts;
use crate::thoughts::{
    Thought, ThoughtCursor, ThoughtFilter, ThoughtService, ThoughtStatus, ThoughtType,
};
use crate::tickets::sqlite::SqliteTicketBackend as OldTickets;
use crate::tickets::{Ticket, TicketCursor, TicketFilter, TicketService, TicketStatus};

/// A time with microseconds.
fn at(n: i64) -> DateTime<Utc> {
    Utc.timestamp_micros(1_790_000_000_000_000 + n * 1_000_001)
        .unwrap()
}

/// A time of a whole second, with no fraction.
fn whole(n: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_790_000_000 + n * 60, 0).unwrap()
}

fn time(n: i64) -> DateTime<Utc> {
    if n % 3 == 0 {
        whole(n)
    } else {
        at(n)
    }
}

const STATUSES_OF_TASKS: [TaskStatus; 7] = [
    TaskStatus::Pending,
    TaskStatus::Active,
    TaskStatus::Completed,
    TaskStatus::Failed,
    TaskStatus::Cancelled,
    TaskStatus::Deferred,
    TaskStatus::Rejected,
];

const STATUSES_OF_THOUGHTS: [ThoughtStatus; 5] = [
    ThoughtStatus::Pending,
    ThoughtStatus::Processing,
    ThoughtStatus::Completed,
    ThoughtStatus::Failed,
    ThoughtStatus::Deferred,
];

const STATUSES_OF_TICKETS: [TicketStatus; 9] = [
    TicketStatus::Proposed,
    TicketStatus::Pending,
    TicketStatus::Assigned,
    TicketStatus::InProgress,
    TicketStatus::Blocked,
    TicketStatus::Deferred,
    TicketStatus::Completed,
    TicketStatus::Cancelled,
    TicketStatus::Failed,
];

const TASKS_MADE: i64 = 9;
const THOUGHTS_MADE: i64 = 12;
const TICKETS_MADE: i64 = 12;

/// With every column set where `n` is even, and with none that can be left empty where it is odd. Two of them in a row have one time of update. One has a parent task.
fn task(n: i64) -> Task {
    let full = n % 2 == 0;
    Task {
        task_id: format!("task {n}"),
        channel_id: format!("channel {}", n % 3),
        description: format!("what to do {n}"),
        status: STATUSES_OF_TASKS[n as usize % 7],
        priority: n as i32 - 3,
        created_at: time(n),
        updated_at: time(n / 2 + 100),
        parent_task_id: (n % 3 == 0).then(|| format!("task {}", n - 2)),
        context: full
            .then(|| json!({"correlation_id": format!("corr {n}"), "deep": [n, null, {"k": "v"}]})),
        outcome: full.then(|| json!({"done": n})),
        retry_count: if full { n as i32 } else { 0 },
        signed_by: full.then(|| format!("signer {n}")),
        signature: full.then(|| format!("signature {n}")),
        signed_at: full.then(|| time(n + 7)),
        updated_info_available: full,
        updated_info_content: full.then(|| format!("news {n}")),
        agent_occurrence_id: ["default", "occ-b"][n as usize % 2].to_owned(),
        images: full.then(|| json!(["a", "b", n])),
    }
}

/// The parent of a thought: none, an earlier one, or the thought itself.
fn parent_of(n: i64) -> Option<String> {
    match n {
        1 => None,
        2 => Some("thought 1".into()),
        3 => Some("thought 3".into()),
        4 => Some("thought 2".into()),
        n if n % 4 == 1 => Some(format!("thought {}", n - 1)),
        _ => None,
    }
}

fn thought(n: i64) -> Thought {
    let full = n % 2 == 0;
    Thought {
        thought_id: format!("thought {n}"),
        source_task_id: format!("task {}", 1 + n % TASKS_MADE),
        channel_id: full.then(|| format!("channel {n}")),
        thought_type: [
            ThoughtType::standard(),
            ThoughtType::reflection(),
            ThoughtType::follow_up(),
            ThoughtType("a host's own kind".into()),
        ][n as usize % 4]
            .clone(),
        status: STATUSES_OF_THOUGHTS[n as usize % 5],
        created_at: time(n),
        updated_at: time(n / 2 + 100),
        round_number: (n % 4) as i32,
        content: format!("what was thought {n}"),
        // one of them says "null", which is not the same as nothing
        context: if n == 6 {
            Some(Value::Null)
        } else {
            full.then(|| json!({"n": n, "tags": ["a"]}))
        },
        thought_depth: (n % 3) as i32,
        ponder_notes: full.then(|| json!(["think", n])),
        parent_thought_id: parent_of(n),
        final_action: full.then(|| json!({"action": "speak"})),
        agent_occurrence_id: ["default", "occ-b"][n as usize % 2].to_owned(),
    }
}

fn ticket(n: i64) -> Ticket {
    let full = n % 2 == 0;
    Ticket {
        ticket_id: format!("ticket {n}"),
        sop: format!("sop-{}", ["a", "b", "c"][n as usize % 3]),
        ticket_type: format!("kind-{}", ["a", "b"][n as usize % 2]),
        status: STATUSES_OF_TICKETS[(n as usize - 1) % 9],
        priority: 1 + (n as i32 * 3) % 10,
        email: format!("somebody {}", n % 4),
        user_identifier: full.then(|| format!("user {n}")),
        submitted_at: time(n + 1),
        deadline: full.then(|| time(n + 40)),
        last_updated: time(n / 2 + 10),
        completed_at: full.then(|| time(n + 50)),
        metadata: if full { json!({"k": [n]}) } else { json!({}) },
        notes: full.then(|| format!("a note {n}")),
        automated: n % 3 == 0,
        correlation_id: full.then(|| format!("corr {n}")),
        // one in three is shared, and one has the name that the table gives
        agent_occurrence_id: ["__shared__", "occ-b", "default"][n as usize % 3].to_owned(),
        created_at: time(n),
    }
}

/// The same records by any store's own doors.
async fn put(
    tasks: &impl TaskService,
    thoughts: &impl ThoughtService,
    tickets: &impl TicketService,
) {
    for n in 1..=TASKS_MADE {
        tasks.upsert_task(task(n)).await.expect("a task");
    }
    for n in 1..=THOUGHTS_MADE {
        thoughts
            .upsert_thought(thought(n))
            .await
            .expect("a thought");
    }
    for n in 1..=TICKETS_MADE {
        tickets.upsert_ticket(ticket(n)).await.expect("a ticket");
    }
}

pub(in crate::store::ceg) async fn fill(old: &SqliteBackend) {
    let of = || old.conn_handle();
    put(
        &OldTasks::new(of()),
        &OldThoughts::new(of()),
        &OldTickets::new(of()),
    )
    .await;
}

async fn the_old_store() -> SqliteBackend {
    let old = an_old_store().await;
    fill(&old).await;
    old
}

/// What a host is told, an error only as that it is one.
fn said<T: std::fmt::Debug, E>(what: &str, answer: Result<T, E>) -> String {
    match answer {
        Ok(answer) => format!("{what}: {answer:?}"),
        Err(_) => format!("{what}: an error"),
    }
}

async fn tasks_of(svc: &impl TaskService, filter: TaskFilter) -> Vec<String> {
    let (mut cursor, mut all): (Option<TaskCursor>, _) = (None, vec![]);
    loop {
        let page = svc.list_tasks(filter.clone(), cursor.clone(), 3).await;
        let next = page.as_ref().ok().and_then(|p| p.next_cursor.clone());
        all.push(said(&format!("{filter:?}"), page));
        match next {
            Some(next) => cursor = Some(next),
            None => return all,
        }
    }
}

async fn thoughts_of(svc: &impl ThoughtService, filter: ThoughtFilter) -> Vec<String> {
    let (mut cursor, mut all): (Option<ThoughtCursor>, _) = (None, vec![]);
    loop {
        let page = svc.list_thoughts(filter.clone(), cursor.clone(), 3).await;
        let next = page.as_ref().ok().and_then(|p| p.next_cursor.clone());
        all.push(said(&format!("{filter:?}"), page));
        match next {
            Some(next) => cursor = Some(next),
            None => return all,
        }
    }
}

async fn tickets_of(svc: &impl TicketService, filter: TicketFilter) -> Vec<String> {
    let (mut cursor, mut all): (Option<TicketCursor>, _) = (None, vec![]);
    loop {
        let page = svc.list_tickets(filter.clone(), cursor.clone(), 3).await;
        let next = page.as_ref().ok().and_then(|p| p.next_cursor.clone());
        all.push(said(&format!("{filter:?}"), page));
        match next {
            Some(next) => cursor = Some(next),
            None => return all,
        }
    }
}

/// Every read, asked about every record and about one that is not there, and every list with every kind of filter, in pages of three.
async fn answers(
    tasks: &impl TaskService,
    thoughts: &impl ThoughtService,
    tickets: &impl TicketService,
) -> Vec<String> {
    let mut all = vec![];
    for n in 0..=TASKS_MADE + 1 {
        let id = format!("task {n}");
        all.push(said(&id, tasks.get_task(&id).await));
    }
    for n in 0..=THOUGHTS_MADE + 1 {
        let id = format!("thought {n}");
        all.push(said(&id, thoughts.get_thought(&id).await));
        // SQLite walks the descendants with `UNION ALL`, and a thought that is its own parent has them for ever: its read never ends there. It is asked of the new store below
        if id != "thought 3" {
            all.push(said(&id, thoughts.get_descendants(&id).await));
        }
    }
    for n in 0..=TICKETS_MADE + 1 {
        let id = format!("ticket {n}");
        all.push(said(&id, tickets.get_ticket(&id).await));
    }
    let ([future, past], middle) = ([at(900_000), at(-900_000)], |n| time(n / 2 + 100));
    for occurrence in ["default", "occ-b", "nobody"] {
        let o = Some(occurrence.to_owned());
        for status in [None, Some(TaskStatus::Pending), Some(TaskStatus::Active)] {
            let filter = TaskFilter {
                agent_occurrence_id: o.clone(),
                status,
                ..Default::default()
            };
            all.extend(tasks_of(tasks, filter).await);
        }
        for status in [
            None,
            Some(ThoughtStatus::Pending),
            Some(ThoughtStatus::Failed),
        ] {
            let filter = ThoughtFilter {
                agent_occurrence_id: o.clone(),
                status,
                ..Default::default()
            };
            all.extend(thoughts_of(thoughts, filter).await);
        }
        for sop in [None, Some("sop-a".to_owned())] {
            let filter = TicketFilter {
                agent_occurrence_id: o.clone(),
                sop,
                ..Default::default()
            };
            all.extend(tickets_of(tickets, filter).await);
        }
    }
    for status in STATUSES_OF_TASKS {
        let filter = TaskFilter {
            status: Some(status),
            ..Default::default()
        };
        all.extend(tasks_of(tasks, filter).await);
    }
    for status in STATUSES_OF_THOUGHTS {
        let filter = ThoughtFilter {
            status: Some(status),
            ..Default::default()
        };
        all.extend(thoughts_of(thoughts, filter).await);
    }
    for status in STATUSES_OF_TICKETS {
        let filter = TicketFilter {
            status: Some(status),
            ..Default::default()
        };
        all.extend(tickets_of(tickets, filter).await);
    }
    for by in ["channel 0", "channel 1", "channel 2", "nobody"] {
        let filter = TaskFilter {
            channel_id: Some(by.into()),
            ..Default::default()
        };
        all.extend(tasks_of(tasks, filter).await);
    }
    for by in ["task 1", "task 4", "task 7", "nobody"] {
        let filter = TaskFilter {
            parent_task_id: Some(by.into()),
            ..Default::default()
        };
        all.extend(tasks_of(tasks, filter).await);
    }
    for n in [0, 1, 2, 3, 5, 9, 10] {
        let filter = ThoughtFilter {
            source_task_id: Some(format!("task {n}")),
            ..Default::default()
        };
        all.extend(thoughts_of(thoughts, filter).await);
    }
    for n in 0..=THOUGHTS_MADE {
        let filter = ThoughtFilter {
            parent_thought_id: Some(format!("thought {n}")),
            ..Default::default()
        };
        all.extend(thoughts_of(thoughts, filter).await);
    }
    for (by, value) in [
        ("email", "somebody 1"),
        ("email", "nobody"),
        ("type", "kind-a"),
        ("type", "kind-b"),
    ] {
        let mut filter = TicketFilter::default();
        match by {
            "email" => filter.email = Some(value.into()),
            _ => filter.ticket_type = Some(value.into()),
        }
        all.extend(tickets_of(tickets, filter).await);
    }
    for automated in [true, false] {
        let filter = TicketFilter {
            automated: Some(automated),
            ..Default::default()
        };
        all.extend(tickets_of(tickets, filter).await);
    }
    // times: each as a bound, with an instant that a record has, between two, and far from all
    for n in [0, 3, 6, 7, 14, 22] {
        let (t, u) = (time(n), middle(n));
        let filters = [
            TaskFilter {
                updated_after: Some(u),
                ..Default::default()
            },
            TaskFilter {
                updated_before: Some(u),
                ..Default::default()
            },
            TaskFilter {
                created_after: Some(t),
                ..Default::default()
            },
            TaskFilter {
                created_before: Some(t),
                ..Default::default()
            },
            TaskFilter {
                updated_after: Some(u),
                updated_before: Some(time(n / 2 + 103)),
                ..Default::default()
            },
        ];
        for filter in filters {
            all.extend(tasks_of(tasks, filter).await);
        }
        let filters = [
            ThoughtFilter {
                updated_after: Some(u),
                ..Default::default()
            },
            ThoughtFilter {
                updated_before: Some(u),
                ..Default::default()
            },
            ThoughtFilter {
                created_after: Some(t),
                ..Default::default()
            },
            ThoughtFilter {
                created_before: Some(t),
                ..Default::default()
            },
            ThoughtFilter {
                updated_after: Some(u),
                updated_before: Some(time(n / 2 + 103)),
                ..Default::default()
            },
        ];
        for filter in filters {
            all.extend(thoughts_of(thoughts, filter).await);
        }
        let (u, v) = (time(n / 2 + 10), time(n + 40));
        let filters = [
            TicketFilter {
                last_updated_after: Some(u),
                ..Default::default()
            },
            TicketFilter {
                last_updated_before: Some(u),
                ..Default::default()
            },
            TicketFilter {
                deadline_before: Some(v),
                ..Default::default()
            },
            TicketFilter {
                last_updated_after: Some(u),
                last_updated_before: Some(time(n / 2 + 13)),
                ..Default::default()
            },
        ];
        for filter in filters {
            all.extend(tickets_of(tickets, filter).await);
        }
    }
    all.extend(
        tasks_of(
            tasks,
            TaskFilter {
                updated_after: Some(future),
                ..Default::default()
            },
        )
        .await,
    );
    all.extend(
        tasks_of(
            tasks,
            TaskFilter {
                created_before: Some(past),
                ..Default::default()
            },
        )
        .await,
    );
    all.extend(
        thoughts_of(
            thoughts,
            ThoughtFilter {
                updated_after: Some(future),
                ..Default::default()
            },
        )
        .await,
    );
    all.extend(
        tickets_of(
            tickets,
            TicketFilter {
                deadline_before: Some(past),
                ..Default::default()
            },
        )
        .await,
    );
    all.extend(tasks_of(tasks, TaskFilter::default()).await);
    all.extend(thoughts_of(thoughts, ThoughtFilter::default()).await);
    all.extend(tickets_of(tickets, TicketFilter::default()).await);
    all
}

async fn old_answers(old: &SqliteBackend) -> Vec<String> {
    let of = || old.conn_handle();
    answers(
        &OldTasks::new(of()),
        &OldThoughts::new(of()),
        &OldTickets::new(of()),
    )
    .await
}

async fn new_answers(new: &CegBackend) -> Vec<String> {
    answers(new, new, new).await
}

#[tokio::test]
async fn tasks_thoughts_and_tickets_answer_as_before() {
    let old = the_old_store().await;
    let new = moved(&old, TABLES, &Given::default()).await;
    let (before, after) = (old_answers(&old).await, new_answers(&new).await);
    // the records are there, the lists are long enough to have pages, and what is not there is not
    assert!(before.len() > 150, "{}", before.len());
    assert!(
        before[0].ends_with("None") && before[1].contains("what to do 1"),
        "{:?}",
        &before[..2]
    );
    assert!(before
        .iter()
        .any(|a| a.contains("what was thought 3") && a.contains("\"thought 3\"")));
    assert!(
        before.iter().all(|a| !a.contains("an error")),
        "an error in a store that is sound"
    );
    assert_eq!(after, before);
    // a thought that is its own parent has itself as its only descendant, and is there once
    let own = ThoughtService::get_descendants(&new, "thought 3")
        .await
        .expect("read");
    let ids: Vec<&str> = own.iter().map(|t| &*t.thought_id).collect();
    assert_eq!(ids, ["thought 3"]);
    // and they are kept as the new store's own doors keep them, the places in their order too
    let own = CegBackend::open_in_memory().await.expect("ceg");
    put(&own, &own, &own).await;
    let of = &[
        spaces::TASKS,
        spaces::TASKS_LISTED,
        spaces::THOUGHTS,
        spaces::THOUGHTS_LISTED,
        spaces::TICKETS,
        spaces::TICKETS_LISTED,
    ];
    let (moved, own) = (kept(&new, of).await, kept(&own, of).await);
    assert!(moved.len() > 100, "{}", moved.len());
    assert_eq!(moved, own);
}

#[tokio::test]
async fn every_column_counts_and_none_gets_a_default() {
    let (old, given) = (the_old_store().await, Given::default());
    for table in ["cirislens_tasks", "cirislens_thoughts", "cirislens_tickets"] {
        let without = columns_without_a_fact(&old, table, TABLES, &given);
        assert!(without.is_empty(), "{table}: {without:?}");
        let defaults = takes_a_default_for(&old, table, TABLES, &given);
        assert!(defaults.is_empty(), "{table}: {defaults:?}");
    }
}

/// Another value of the column that the record can be read with. A time is a microsecond later, a text has one more letter, a number is another.
fn other_value(column: &str, cell: &Cell) -> Cell {
    if std::env::var_os("MUT_SAME_VALUE").is_some() {
        return cell.clone();
    }
    match cell {
        Cell::Int(n) => Cell::Int(n ^ 1),
        Cell::Text(text)
            if [
                "created_at",
                "updated_at",
                "signed_at",
                "submitted_at",
                "deadline",
                "last_updated",
                "completed_at",
            ]
            .contains(&column) =>
        {
            let at = DateTime::parse_from_rfc3339(text).expect("a time");
            let later = at.with_timezone(&Utc) + chrono::Duration::microseconds(1);
            Cell::Text(crate::store::ceg::tables::time_text(later))
        }
        // another JSON that is not the same
        Cell::Text(_) if column.ends_with("_json") || column == "metadata" => {
            Cell::Text("[7]".into())
        }
        Cell::Text(text) => Cell::Text(format!("{text}x")),
        Cell::Real(bits) => Cell::Real(bits ^ 1),
        Cell::Bytes(bytes) => Cell::Bytes([&bytes[..], &[1]].concat()),
    }
}

async fn row_at(new: &CegBackend, table: &'static Records, key: Vec<u8>) -> Row {
    let read = new.store("read", move |store| {
        Ok::<_, Failed<crate::store::Error>>(table.get(store, &key)?)
    });
    read.await.expect("read").expect("it is there")
}

async fn write_row(new: &CegBackend, table: &'static Records, row: Row) {
    let put = new.store("put", move |store| {
        let mut batch = crate::store::ceg::blobs::facts::Batch::default();
        table.put(store, &mut batch, &row)?;
        batch.write(store)?;
        Ok::<_, Failed<crate::store::Error>>(())
    });
    put.await.expect("put");
}

/// **One wrong value in any column of a record is found by the questions.** The new store is the one that is changed, a column at a time, in a record that has every column.
#[tokio::test]
async fn one_wrong_value_in_any_column_is_found() {
    let old = the_old_store().await;
    let new = moved(&old, TABLES, &Given::default()).await;
    let before = old_answers(&old).await;
    assert_eq!(new_answers(&new).await, before);
    let mut tried = 0;
    for (table, id, key_column) in [
        (&TASKS, "task 6", "task_id"),
        (&THOUGHTS, "thought 6", "thought_id"),
        (&TICKETS, "ticket 6", "ticket_id"),
    ] {
        let key = table.at(&[id]);
        let row = row_at(&new, table, key.clone()).await;
        // the key is no column that can change: a record with another key is another record
        let columns: Vec<(String, Cell)> = row
            .cells()
            .filter(|(c, _)| *c != key_column)
            .map(|(c, v)| (c.to_owned(), v.clone()))
            .collect();
        for (column, cell) in columns {
            let mut wrong = row.clone();
            match other_value(&column, &cell) {
                Cell::Int(n) => wrong.set(&column, n),
                Cell::Text(t) => wrong.set(&column, t),
                Cell::Real(bits) => wrong.set(&column, f64::from_bits(bits)),
                Cell::Bytes(b) => wrong.set(&column, b),
            };
            write_row(&new, table, wrong).await;
            assert_ne!(new_answers(&new).await, before, "{}.{column}", table.name);
            write_row(&new, table, row.clone()).await;
            tried += 1;
        }
    }
    // thought 6 has its context as "null", and the others have every column set
    assert!(tried > 40, "{tried}");
    assert_eq!(new_answers(&new).await, before, "it is as it was");
}
