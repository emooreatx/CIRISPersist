//! What Python hears of an erasure that could not read all it was to erase.
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use pyo3::prelude::*;
use pyo3::types::PyBytes;

use super::node_seat_view_tests::open_from_python;
use ::ciris_persist::engine::BackendDispatch;
use ::ciris_persist::federation::edition2::names::RowId;
use ::ciris_persist::store::ceg::ERASED_BUT_FOR_DAMAGED;

/// Of two traces of an agent the statement of one is damaged. The call is an error that says so, and no "0 rows, all is erased". An agent without a trace is none.
#[test]
fn python_hears_of_a_trace_that_could_not_be_read() {
    let home = tempfile::tempdir().unwrap();
    let engine = open_from_python("ceg::memory:", "erasure", home.path());
    let BackendDispatch::Ceg(store) = engine.engine_dispatch() else {
        panic!("not the new store");
    };
    let signer = engine.local_signer.clone().unwrap();
    let wait = tokio::runtime::Runtime::new().unwrap();
    Python::attach(|py| {
        engine
            .register_self_federation_key(py, "agent", None, None)
            .expect("registered");
        let mut rows = vec![];
        for n in 0..2 {
            let trace = serde_json::json!({
                "trace_id": format!("t-{n}"),
                "thought_id": format!("th-{n}"),
                "task_id": "task",
                "agent_id_hash": "one",
                "started_at": "2027-01-01T00:00:00.000000Z",
                "completed_at": "2027-01-01T00:00:02.000000Z",
                "trace_level": "generic",
                "trace_schema_version": "2.7.0",
                "components": [{
                    "component_type": "action",
                    "event_type": "ACTION_RESULT",
                    "timestamp": "2027-01-01T00:00:02.000000Z",
                    "data": {"attempt_index": 0, "action_executed": "speak", "run_kind": "production"},
                }],
                "cohort_scope": "federation",
                "signature": "",
                "signature_key_id": "",
            });
            let heads = ::ciris_persist::ask::seats::OwnerHeads::default();
            let level = ::ciris_persist::schema::TraceLevel::Generic;
            let sealed = wait
                .block_on(::ciris_persist::ingest::seal_trace_row(
                    &signer, &trace, level, &heads,
                ))
                .expect("sealed");
            let batch = serde_json::json!({
                "events": [{
                    "event_type": "complete_trace",
                    "trace_level": "generic",
                    "statement": BASE64.encode(&sealed.statement),
                    "trace_blob": BASE64.encode(&sealed.trace_blob),
                }],
                "batch_timestamp": "2027-01-01T00:00:03+00:00",
                "consent_timestamp": "2026-01-01T00:00:00+00:00",
                "trace_level": "generic",
                "trace_schema_version": "2.7.0",
            });
            engine
                .receive_and_persist(py, &PyBytes::new(py, batch.to_string().as_bytes()), false)
                .expect("taken");
            rows.push(RowId::of_statement(&sealed.statement).unwrap());
        }
        engine
            .delete_traces_for_agent_id_hash(py, "nobody")
            .expect("nothing to erase, and all could be read");
        let hurt = wait.block_on(store.for_tests().damage_row(&rows[1].0));
        assert_eq!(hurt.unwrap(), 1);
        let said = engine
            .delete_traces_for_agent_id_hash(py, "one")
            .expect_err("one could not be read")
            .to_string();
        assert!(
            said.contains(ERASED_BUT_FOR_DAMAGED) && said.contains(&rows[1].hex()),
            "{said}"
        );
    });
}
