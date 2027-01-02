//! Each planted mistake makes its test go red; with none, all are green.
#![cfg(all(feature = "sqlite", feature = "scrub", feature = "test-anchor"))]
#[path = "shared_traces.rs"]
mod st;

fn red(n: u32, f: fn()) -> bool {
    ciris_persist::ask::trace_rows::set_planted(n);
    // A test that hangs under its mistake is red too: it gets 15 seconds.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(f).is_err();
        let _ = tx.send(r);
    });
    let r = rx
        .recv_timeout(std::time::Duration::from_secs(15))
        .unwrap_or(true);
    ciris_persist::ask::trace_rows::set_planted(0);
    eprintln!("planted {n}: red {r}");
    r
}

#[test]
fn each_planted_mistake_is_seen() {
    #[allow(unused_mut)]
    let mut cases: Vec<(u32, &str, fn())> = vec![
        (2, "a_key_proves_more_rows_than_the_list_holds", st::a_key_proves_more_rows_than_the_list_holds),
        (3, "a_withdrawal_that_waited_moves_the_state", st::a_withdrawal_that_waited_moves_the_state),
        (4, "the_moves_number_is_of_what_the_caller_may_see", st::the_moves_number_is_of_what_the_caller_may_see),
        (5, "withdrawn_rows_of_one_trace_id_cost_one_look_each", st::withdrawn_rows_of_one_trace_id_cost_one_look_each),
        (6, "a_window_of_the_other_kind_is_not_dropped", st::a_window_of_the_other_kind_is_not_dropped),
        (7, "the_first_row_that_can_be_read_counts", st::the_first_row_that_can_be_read_counts),
        (8, "a_lost_log_drops_the_index_and_nothing_is_served_meanwhile", st::a_lost_log_drops_the_index_and_nothing_is_served_meanwhile),
        (9, "an_index_never_outlives_its_store", st::an_index_never_outlives_its_store),
        (11, "a_caller_that_gives_up_leaves_nothing_out", st::a_caller_that_gives_up_leaves_nothing_out),
        (12, "a_build_whose_task_dies_is_started_again", st::a_build_whose_task_dies_is_started_again),
        (13, "warm_on_a_built_index_builds_nothing", st::warm_on_a_built_index_builds_nothing),
    ];
    #[cfg(feature = "ceg")]
    cases.push((10, "a failed build is not told", st::a_build_that_fails_is_told));
    let mut unseen = Vec::new();
    for (n, what, f) in cases {
        if !red(n, f) {
            unseen.push(what);
        }
    }
    assert!(unseen.is_empty(), "not seen: {unseen:?}");
}
