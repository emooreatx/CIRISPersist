//! Each planted mistake makes its test go red; with none, all are green.
#![cfg(all(feature = "sqlite", feature = "scrub", feature = "test-anchor"))]
#[path = "shared_traces.rs"]
mod st;

fn red(n: u32, f: fn()) -> bool {
    ciris_persist::ask::trace_rows::set_planted(n);
    let r = std::panic::catch_unwind(f).is_err();
    ciris_persist::ask::trace_rows::set_planted(0);
    r
}

#[test]
fn each_planted_mistake_is_seen() {
    let cases: [(u32, &str, fn()); 7] = [
        (2, "a full pending list is forgotten", st::a_key_proves_more_rows_than_the_list_holds),
        (3, "a waiting withdrawal is not looked at again", st::a_withdrawal_that_waited_moves_the_state),
        (4, "moves count rows the caller may not see", st::the_moves_number_is_of_what_the_caller_may_see),
        (5, "no cache for a page", st::withdrawn_rows_of_one_trace_id_cost_one_look_each),
        (6, "the other window is dropped", st::a_window_of_the_other_kind_is_not_dropped),
        (8, "the old index is served while a lost log is rebuilt", st::a_lost_log_drops_the_index_and_nothing_is_served_meanwhile),
        (7, "the first row counts, readable or not", st::the_first_row_that_can_be_read_counts),
    ];
    let mut unseen = Vec::new();
    for (n, what, f) in cases {
        if !red(n, f) {
            unseen.push(what);
        }
    }
    assert!(unseen.is_empty(), "not seen: {unseen:?}");
}
