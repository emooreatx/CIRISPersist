//! The records of a host that are no statements (`super`; `store::ceg::tables`): a row of SQLite's table as it is, column by column. So one function does for all
//! of them, and what is compared behind the move is every value of every row.
//!
//! What is **not** carried over stands in `store::moving::tables` with its reason.
//!
//! **How a part puts its tables into the move** (the tasks, thoughts and tickets are the pattern; a longer page is `HOW.md` beside this work):
//! 1. The rows: one `rows_of!(SERVICE_TABLE, "sqlite_table")` in [`TABLES`], under the feature of the service, and the constant re-exported from `store::ceg::tables`.
//!    Without the feature the look refuses a store with a row in that table (`Stop::NotBuilt`): no code for that.
//! 2. The second reading for a damaged row: one arm in `store::ceg::tables::reads`, with the service's own decoder. A line that does not read is left out and named by
//!    table and line number, never with its text. A table whose rows are written in the row's place instead (the sign-in tables, `sign_in.rs`) has its own `facts` function.
//! 3. `KEEP_THEIR_PLACE` (`store::moving::tables`): only a table where a missing line would let somebody in. Every other table stays out of it.
//! 4. The test on an old file with really damaged lines: a few lines made unreadable by SQL (not by a CHECK, for the file's own check refuses such a file), the move
//!    leaves them out, names them, and the undamaged lines of other tables come over (`a_damaged_line_of_work_is_left_out_and_named_by_its_number`).
//! 5. The name goes out of `TO_COME` and into `is_built` (`store/moving/tests.rs`, `tests/move_look.rs`); a `fill` in `both::everything` that sets every column in some
//!    records and leaves every optional one empty in others; the questions in `store/moving/answers.rs`, so that both stores are asked every read.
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
    let facts = records.facts_of(&row).map_err(|_| NotRead(records.name))?;
    let facts = facts.into_iter();
    Ok(facts
        .map(|(space, key, value)| Fact { space, key, value })
        .collect())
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
