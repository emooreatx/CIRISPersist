//! The records of a host that are no statements (`super`; `store::ceg::tables`): a row of SQLite's table as it is, column by column. So one function does for all
//! of them, and what is compared behind the move is every value of every row.
//!
//! What is **not** carried over stands in `store::moving::tables` with its reason.
use rusqlite::types::ValueRef;
use rusqlite::Row as Line;

#[cfg(feature = "cirislens_tasks")]
use super::super::tables::TASKS;
#[cfg(feature = "cirislens_thoughts")]
use super::super::tables::THOUGHTS;
#[cfg(feature = "cirislens_tickets")]
use super::super::tables::TICKETS;
use super::super::tables::{reads, Cell, Row, Table as Records};
use crate::store::moving::facts::{Fact, NotRead, Table};

/// Every row of one of SQLite's tables, or those of a condition. The host is told of a row by its number in that table, for the key of most is a text.
///
/// A line that does not read as a record of its service is told as damaged ([`reads`]).
#[allow(unused_macros)]
macro_rules! rows_of {
    ($records:path, $name:literal) => {
        rows_of!($records, $name, "1")
    };
    ($records:path, $name:literal, $which:literal) => {
        Table {
            name: $name,
            select: concat!(
                "SELECT rowid AS _line, * FROM ",
                $name,
                " WHERE ",
                $which,
                " ORDER BY rowid"
            ),
            key: &["_line"],
            facts: |line, _| of_a_record(&$records, line),
            ..crate::store::moving::facts::PLAIN
        }
    };
}

/// All of them. Each is a line under the feature of its service: in a build without it the table has no part, and a store with a row in it is refused (`Stop::NotBuilt`).
pub(super) const TABLES: &[Table] = &[
    #[cfg(feature = "cirislens_tasks")]
    rows_of!(TASKS, "cirislens_tasks"),
    #[cfg(feature = "cirislens_thoughts")]
    rows_of!(THOUGHTS, "cirislens_thoughts"),
    #[cfg(feature = "cirislens_tickets")]
    rows_of!(TICKETS, "cirislens_tickets"),
];

/// Columns that no fact has: none, for a record has every column of its row.
#[cfg(test)]
pub(super) const LEFT_OUT: &[(&str, &str, &str)] = &[];

/// A line as the record that the new store keeps.
pub(super) fn of_a_record(records: &Records, line: &Line<'_>) -> Result<Vec<Fact>, NotRead> {
    let mut row = Row::default();
    let columns = line.as_ref().column_names();
    for column in columns.filter(|c| *c != "_line") {
        let value = line.get_ref(column).map_err(|_| NotRead(records.name))?;
        let cell = match value {
            ValueRef::Null => continue,
            ValueRef::Integer(n) => Cell::Int(n),
            ValueRef::Real(n) => Cell::Real(n.to_bits()),
            // a text that is none is damage, and is told as that
            ValueRef::Text(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => Cell::Text(text.to_owned()),
                Err(_) => return Err(NotRead(records.name)),
            },
            ValueRef::Blob(bytes) => Cell::Bytes(bytes.to_vec()),
        };
        row.set(column, cell);
    }
    reads(records, &row).map_err(|_| NotRead(records.name))?;
    let plant = std::env::var("REV_PLANT").unwrap_or_default();
    if plant == "drop" && is(&row, "thought_id", "thought 00000007") {
        return Ok(vec![]);
    }
    planted(&plant, &mut row);
    let mut facts = records.facts_of(&row).map_err(|_| NotRead(records.name))?;
    planted_places(&plant, records, &row, &mut facts);
    let facts = facts.into_iter();
    Ok(facts
        .map(|(space, key, value)| Fact { space, key, value })
        .collect())
}

fn is(row: &Row, column: &str, want: &str) -> bool {
    row.text_opt(column).ok().flatten() == Some(want)
}

/// Mistakes of a review.
fn planted(plant: &str, row: &mut Row) {
    let of = |row: &Row, c: &str| row.text_opt(c).ok().flatten().map(str::to_owned);
    let seven = is(row, "thought_id", "thought 00000007");
    match plant {
        "swap" if seven => {
            let (a, b) = (of(row, "thought_type"), of(row, "content"));
            row.set("thought_type", b).set("content", a);
        }
        "cut" if seven => {
            let mut c = of(row, "content").unwrap_or_default();
            c.pop();
            row.set("content", c);
        }
        "micro" if seven => {
            let at = chrono::DateTime::parse_from_rfc3339(&of(row, "updated_at").unwrap_or_default());
            let at = at.expect("a time").with_timezone(&chrono::Utc);
            let at = at + chrono::Duration::microseconds(1);
            row.set("updated_at", super::super::tables::time_text(at));
        }
        "status" if seven => {
            row.set("status", "deferred");
        }
        "empty" if seven => {
            row.set("parent_thought_id", "");
        }
        "ticket_null" if is(row, "ticket_id", "ticket 0000007") => {
            row.set("notes", None::<String>);
        }
        "task_flag" if is(row, "task_id", "task 0000007") => {
            row.set("updated_info_available", 1_i64);
        }
        _ => {}
    }
}

fn planted_places(
    plant: &str,
    records: &Records,
    row: &Row,
    facts: &mut Vec<(ceg_store::types::Space, Vec<u8>, Vec<u8>)>,
) {
    let wrong = |facts: &mut Vec<(ceg_store::types::Space, Vec<u8>, Vec<u8>)>, tag: u8| {
        for f in facts.iter_mut().filter(|f| f.0 == records.lists && f.1[0] == tag) {
            f.1[1] ^= 1;
        }
    };
    match plant {
        "double" if is(row, "thought_id", "thought 00000007") => {
            let mut other = row.clone();
            other.set("thought_id", "thought 00000007x");
            facts.extend(records.facts_of(&other).expect("facts"));
        }
        // the place by its task, of the last task, and of every one
        "place_rare" if records.name == "cirislens_thoughts" && is(row, "source_task_id", "task 0000039") => {
            wrong(facts, 2);
        }
        "place_wide" if records.name == "cirislens_thoughts" && is(row, "source_task_id", "task 0000001") => {
            wrong(facts, 2);
        }
        "correlation" if records.name == "cirislens_tasks" => wrong(facts, 6),
        _ => {}
    }
}

/// Tests of the tasks, thoughts and tickets of a host, and what they are filled with for the test of the whole move.
#[cfg(test)]
#[cfg(all(
    feature = "cirislens_tasks",
    feature = "cirislens_thoughts",
    feature = "cirislens_tickets"
))]
pub(super) mod work;

#[cfg(test)]
mod tests {
    use super::super::super::tables::{down, micros, named, KeyedBy};
    use super::*;

    const NOTES: Records = Records {
        name: "notes",
        rows: 900,
        lists: 901,
        keyed_by: KeyedBy::Texts(&["id"]),
        places: |row| {
            let at = micros(row.text_opt("at").ok().flatten());
            vec![[&[1][..], &named(&[b"all"]), &down(at)].concat()]
        },
    };

    #[test]
    fn a_row_keeps_every_value_as_it_is() {
        let c = rusqlite::Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE notes (id TEXT, at TEXT, n INTEGER, x REAL, b BLOB, empty TEXT); \
             INSERT INTO notes VALUES ('a', '2027-01-01T00:00:00.000001Z', -5, 1.5, x'00ff', NULL), \
                                      ('b', 'no time', 0, 2.0, x'', NULL), ('c', CAST(x'ff' AS TEXT), 0, 0, x'', NULL)",
        )
        .unwrap();
        let table = rows_of!(NOTES, "notes", "id <> 'd'");
        let mut st = c.prepare(table.select).unwrap();
        let all = st
            .query_map([], |line| {
                let name = table.name_of(line)?;
                assert!(
                    name.len() == 16 && name.ends_with(['1', '2', '3']),
                    "{name}"
                );
                Ok((table.facts)(
                    line,
                    &crate::store::moving::facts::Given::default(),
                ))
            })
            .unwrap();
        let all: Vec<_> = all.map(Result::unwrap).collect();
        let first = all[0].as_ref().unwrap();
        let text = std::str::from_utf8(&first[0].value).unwrap();
        let bits = 1.5_f64.to_bits();
        let said = format!(
            r#"{{"at":"2027-01-01T00:00:00.000001Z","b":{{"b":"00ff"}},"id":"a","n":-5,"x":{{"r":{bits}}}}}"#
        );
        assert_eq!(text, said);
        assert_eq!((first.len(), first[0].space, first[1].space), (2, 900, 901));
        // its place ends with its own key, and has no value
        assert!(first[1].key.ends_with(&first[0].key) && first[1].value.is_empty());
        // a time that is none puts it behind all others, and it is there
        assert!(all[1].as_ref().unwrap()[1].key > first[1].key);
        assert_eq!(all[2].as_ref().unwrap_err(), &NotRead("notes"));
    }
}
