# How a table of a host is added to the move

(Beside `src/store/ceg/moved/tables.rs`, whose head has the short form. The tasks, thoughts and tickets are the pattern: `moved/tables.rs`, `moved/tables/work.rs`, `moving/answers.rs`.)

Example: the tasks, thoughts and tickets (`src/store/ceg/moved/tables.rs`, `tables/work.rs`). Five steps, each is a line or a function. Nothing else changes.

1. **The line.** In `src/store/ceg/moved/tables.rs`, in `TABLES`, under the feature of the service:

   ```rust
   #[cfg(feature = "cirislens_secrets")]
   rows_of!(SECRETS, "cirislens_secrets_secrets"),
   ```
   `SECRETS` is the service's `Table` constant. It has to be reachable from `moved`: in `src/store/ceg/tables/mod.rs` add `pub(crate) use secrets::SECRETS;` under the same feature, and the `use` at the top of `moved/tables.rs`. A table with a condition is `rows_of!(X, "name", "column IS NOT NULL")`.
   A build without the feature has no line, and a store with a row in that table is refused by the look (`Stop::NotBuilt`): nothing to write for that.

2. **What "reads" means.** A line that does not read as a record of its service is left out and named (table and line number), and the host goes on without it. Where the new store would serve it
   as an error by its key and pass it over in a list, SQLite gives an error in the list. So the table says what reads: in `tables/mod.rs`, `reads()`, one arm with the service's decoder
   (`to_x`, made `pub(super)`):

   ```rust
   #[cfg(feature = "cirislens_secrets")]
   "cirislens_secrets_secrets" => secrets::to_secret(row).map(drop),
   ```
   A table without an arm has no such check (only a text that is no text, or a missing key, is damage). Never put a table in `KEEP_THEIR_PLACE` unless a line that is missing would let somebody in.

3. **The look and the lists of tests.** `src/store/moving/tests.rs`: take the name out of `TO_COME`, add an arm to `is_built` with its feature. `tests/move_look.rs`: the same two lists in
   `a_row_in_any_table_is_told_and_its_words_are_not` (`not_built`, `has_its_part`). In `one_wrong_fact_in_any_space_is_found` narrow `to_come` (spaces 76..=102 are still to come; a space of the table that is built has to hold a fact in `everything`).

4. **A fill.** A new file `src/store/ceg/moved/tables/<name>.rs` under `#[cfg(test)]` and the feature, with `pub(in crate::store::ceg) async fn fill(old: &SqliteBackend)`, and `pub(super) mod <name>;` in `tables.rs`.
   It writes through SQLite's own services. Every column is set in some records and every optional one is empty in others; times with and without fractions; every status; ties; whatever a foreign key
   allows (a parent, itself as parent). Put the same writes into a function that takes the service traits, so that the new store's own doors can run it too. Then the file has:
   - `answers()`: each read for every id and for one nobody has, each list with each kind of filter page by page (pages of three);
   - the test `..._answer_as_before` (`moved(&old, TABLES, ..)`, both answer alike, and `kept(..)` of the new store's own doors is the same);
   - `every_column_counts_and_none_gets_a_default` (`columns_without_a_fact`, `takes_a_default_for`);
   - `one_wrong_value_in_any_column_is_found`: a column at a time is changed in one full record of the new store, and an answer has to change.
   Call `fill` from `moved::both::everything` under the feature.

5. **The questions of the move.** `src/store/moving/answers.rs`: a struct of what is asked (`Of<Filter>`: ids, filters, roots) made in `About::of` from the old store, and a `the_<name>` that asks both.
   - values of a column: `widest(c, table, column)`: the widest 24 and one nobody has. Never a walk for each row of a column with many values;
   - times: `instants(..)`: the first, the middle, the last of a column; with a far one on each side;
   - the new store is called as `Service::get_x(&self.new, ..)`: `CegBackend` has methods of its own with these names and another shape, and they win over the trait's;
   - the old store as `held.as_x()` in `old.rs`;
   - `self.same("read_name", &hashed(id), &old, &new)?`: an id or a filter is said only as a hash.
   `every_read_is_asked_or_named` reads the service's trait file from `WORK_TRAITS`: add the file there, and its writes to the list "it writes" in `NOT_ASKED`. A read whose name is in no `same(..)` is red.

Things to look at for each table: the foreign keys of its SQLite table (the old store is open with `foreign_keys = OFF` during the move and the emptying, so no cascade and no refusal;
check that by a parent with a lower key and a parent with a higher key); a unique index that the move does not ask for; a column whose value the service writes by itself.

The test of the whole move (`tests/move_work.rs` for this part): a stopped move goes on; after the next start the old file holds no word; and a store of 2,000 and one of 20,000 are moved, with the
seconds written out. Run it in the fork with `--success-output immediate` to read them.


## What the review of the first three tables added (CIRISPersist#1389)

1. **The questions of step 5 run in test builds only** (`ceg-under-test` or `cfg(test)`). A host's build asks nothing of the new store. What it has is `compare` in `over.rs`: every line of the old
   store is read back from the new one and held against it by `hold_against` in `moved/tables.rs`, by code that is not `of_a_record` (columns by position, the record decoded as its value says it, the
   service's decoder, the number of records). The line of a table made by `rows_of!` gets it by itself. A test that plants a mistake in `of_a_record` alone and asks nothing (`a_wrong_encoder_is_found_without_the_questions`,
   `planted` in `moved/tables.rs`) shows it: add a plant for a column of yours that has a form that no other has. **The fixtures have to hold every form that a service can write.**
2. **Look up which form of time each column has**, with the defaults of the schema (`strftime('%Y-%m-%d %H:%M:%f')` is a space and no zone), and which form the writers of the releases 63.0.0 to 63.11.0 wrote: the git history
   of the formatter, and the Python glue that fed it. One rule for all: `tables::read_time`, which is the decoder's and `micros()`'s. A time it does not read makes the line damaged.
3. **A CHECK or a bad page never reaches `reads`.** The file's own check is not asked as a whole (a line that breaks a CHECK is a line like another, which the decoder judges). A bad page inside a moved table is
   `Refused::Pages` and stops the move with a reason of its own. Plant both kinds (`tests/move_work.rs`).
4. **What refers to a line that is left out**: a thought of a task that was left out, a parent that was left out. Deleting and writing again must go the way SQLite's did (SQLite's foreign keys are off during the
   move, and a row with a missing parent is a row); look at the table's `delete_*` and at the check of a reference.
5. **Deleting before the second start**: what a person deletes on the first day is in the old file until the next start, unless the door empties it first (`goes_first`, with the table's key).
6. **A list that no read asks for**, as a unique index, is not found by the questions. Compare it with the store's own doors (`kept`).
7. **Fill a table with more than 500 lines for the kill tests of the emptying** (`move_over`'s kill tests have none of these tables filled).
8. **The new store's own `list_tasks` (and others) wins over the trait's**: `CegBackend` has methods of its own with these names and another shape, so the questions call `TaskService::list_tasks(&self.new, ..)`.

## What it costs (measured, TESTED)

The product's build, optimised, on a runner of the test machine (`tests/move_times.rs`, by hand: `cargo test --release --test move_times -- --ignored --nocapture`).
Phases are as `under_way` names them; the copy is from the first batch of facts to the mark `Compared`, which fires after the first 4,096 lines are compared, so the rest of the compare is
in the last column.

| thoughts (with as many tasks/10 and tickets) | first start | of it, the copy | the rest of the compare | next start (empties the old file) |
|---|---|---|---|---|
| 2,000 | 0.21 s | 0.15 s | 0.02 s | 0.19 s |
| 20,000 | 2.7 s | 1.8 s | 0.7 s | 1.0 s |
| 200,000 | 46 s | 36 s | 8.8 s | 9.7 s |

Linear. Before the first batch the old file is read and counted: 0.2 s, 1.5 s at the two larger sizes.

In a **test build** (`ceg-under-test`, unoptimised) the questions of the move are asked as well, and they are most of the time: 20,000 thoughts took 52 s, of which the copy is about
10 s, the questions about 34 s, the compare about 7 s. They ask lists page by page through SQLite's own doors, which grows faster than the size. Keep each part's test store small.

## The trap of the questions

`CegBackend` has methods of its own (`list_tasks`, `list_thoughts`, ...) with another shape than the service traits, and an inherent method wins over a trait method in `x.list_tasks(..)`. The
questions must call the trait: `TaskService::list_tasks(&self.new, ..)`. Otherwise they ask something other than what a host's code asks.
