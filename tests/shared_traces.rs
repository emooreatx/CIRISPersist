//! **The traces a node holds as signed rows**, read as summaries (`Engine::shared_traces`, `shared_traces_state`,
//! `rows_of_trace`). Two nodes: the agent's, which shares the trace, and another, which holds the row and the blob.
//! The same on SQLite and on the new store (`ceg-under-test` opens the new store for every address here).
#![cfg(all(feature = "sqlite", feature = "scrub", feature = "test-anchor"))]

use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::trace_rows::{
    SharedTraceCursor, SharedTraceRead, SharedTracesFilter, SharedTracesPage, TraceOrder,
    UnreadKind,
};
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::ingest::{seal_trace_row, SealedTrace};
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scrub::NullScrubber;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

const AT: i64 = 1_500_000;

fn signer(seed: u8, name: &str) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], name).unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        name.into(),
        Some(Arc::new(mldsa)),
        Some(name.into()),
    ))
}

fn comp(
    kind: ComponentType,
    event: ReasoningEventType,
    at: i64,
    data: serde_json::Value,
) -> TraceComponent {
    TraceComponent {
        component_type: kind,
        event_type: event,
        timestamp: ms(at)
            .to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
            .parse()
            .expect("wire instant"),
        data: {
            // Every component of a sealed trace states its run kind.
            let mut d = data.as_object().cloned().expect("an object");
            d.entry("run_kind").or_insert_with(|| "production".into());
            d
        },
        agent_id_hash: None,
    }
}

fn trace_with(
    agent_hash: &str,
    trace_id: &str,
    scope: &str,
    components: Vec<TraceComponent>,
) -> serde_json::Value {
    let stamp = |t: i64| ms(t).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-shared".into()),
        agent_id_hash: agent_hash.into(),
        started_at: stamp(AT - 2000).parse().expect("wire instant"),
        completed_at: stamp(AT).parse().expect("wire instant"),
        trace_level: TraceLevel::Generic,
        trace_schema_version: SchemaVersion::parse("2.7.0").unwrap(),
        components,
        deployment_profile: None,
        cohort_scope: scope.into(),
        cohort_target_id: None,
        signature: String::new(),
        signature_key_id: String::new(),
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
        run_kind: None,
    };
    serde_json::to_value(&trace).unwrap()
}

/// One action result: the smallest trace a row can carry.
fn plain(agent_hash: &str, trace_id: &str) -> serde_json::Value {
    trace_with(
        agent_hash,
        trace_id,
        "federation",
        vec![comp(
            ComponentType::Action,
            ReasoningEventType::ActionResult,
            AT,
            serde_json::json!({
                "attempt_index": 0, "action_executed": "speak", "success": true,
                "benefit_exchanged": true, "run_kind": "production",
            }),
        )],
    )
}

/// Every kind of component, rows of the same kind that fold (mean, all, any), and a repeat of a component
/// that the table would not take twice.
fn rich(agent_hash: &str, trace_id: &str) -> serde_json::Value {
    use ComponentType as C;
    use ReasoningEventType as E;
    let t = |n: i64| AT - 1000 + n * 10;
    trace_with(
        agent_hash,
        trace_id,
        "federation",
        vec![
            comp(
                C::Context,
                E::SnapshotAndContext,
                t(0),
                serde_json::json!({"attempt_index": 0, "agent_name": "Scout", "cognitive_state": "work",
                    "agent_version": "2.25.0", "verify_version": "1.9.0"}),
            ),
            comp(
                C::Observation,
                E::ThoughtStart,
                t(1),
                serde_json::json!({"attempt_index": 0, "thought_type": "standard", "thought_depth": 2}),
            ),
            comp(
                C::Observation,
                E::ThoughtStart,
                t(2),
                serde_json::json!({"attempt_index": 0, "thought_type": "followup", "thought_depth": 9}),
            ),
            comp(
                C::Rationale,
                E::DmaResults,
                t(3),
                serde_json::json!({"attempt_index": 0, "csdma_plausibility_score": 0.5,
                    "dsdma_domain_alignment": 0.9, "dsdma_domain": "general",
                    "pdma_plausibility_score": 0.25, "pdma_domain_alignment": 0.5,
                    "pdma_ethical_alignment_score": 0.75, "pdma_weight_alignment_score": 1}),
            ),
            comp(
                C::Rationale,
                E::DmaResults,
                t(4),
                serde_json::json!({"attempt_index": 1, "csdma_plausibility_score": 0.7,
                    "dsdma_domain_alignment": 0.7, "dsdma_domain": "legal",
                    "pdma_plausibility_score": 0.75, "pdma_domain_alignment": 0.5,
                    "pdma_ethical_alignment_score": 0.25, "pdma_weight_alignment_score": 0}),
            ),
            comp(
                C::Rationale,
                E::IdmaResult,
                t(5),
                serde_json::json!({"attempt_index": 0, "idma_k_eff": 1.5, "idma_correlation_risk": 0.125,
                    "idma_fragility_flag": false, "idma_phase": "rigidity",
                    "idma_rule_decline": true, "idma_rule_none": false, "idma_change_stated": false}),
            ),
            comp(
                C::Conscience,
                E::ConscienceResult,
                t(6),
                serde_json::json!({"attempt_index": 0, "conscience_passed": true, "action_was_overridden": false,
                    "entropy_passed": true, "coherence_passed": true, "optimization_veto_passed": true,
                    "epistemic_humility_passed": true, "iris_v_failed": false, "iris_g_failed": false,
                    "iris_f_failed": false}),
            ),
            comp(
                C::Conscience,
                E::ConscienceResult,
                t(7),
                serde_json::json!({"attempt_index": 1, "conscience_passed": false, "action_was_overridden": true,
                    "entropy_passed": true, "coherence_passed": false, "optimization_veto_passed": true,
                    "epistemic_humility_passed": true, "iris_v_failed": true, "iris_g_failed": false,
                    "iris_f_failed": false}),
            ),
            comp(
                C::VerbSecondPass,
                E::VerbSecondPassResult,
                t(8),
                serde_json::json!({"attempt_index": 0, "m1_confidence": 0.25}),
            ),
            comp(
                C::VerbSecondPass,
                E::VerbSecondPassResult,
                t(9),
                serde_json::json!({"attempt_index": 1, "m1_confidence": 0.75}),
            ),
            comp(
                C::LlmCall,
                E::LlmCall,
                t(10),
                serde_json::json!({"attempt_index": 0, "handler_name": "h", "service_name": "s",
                    "duration_ms": 12.5, "status": "ok", "parent_event_type": "DMA_RESULTS",
                    "parent_attempt_index": 0, "prompt_tokens": 10, "completion_tokens": 5,
                    "cost_usd": 0.001}),
            ),
            comp(
                C::Action,
                E::ActionResult,
                t(11),
                serde_json::json!({"attempt_index": 0, "action_executed": "speak", "success": true,
                    "benefit_exchanged": true, "requester_kind": "owner", "run_kind": "production",
                    "policy_version": 3, "signed_guidance_in_force": true, "amendment_in_force": false,
                    "id_scoped": true, "advisory_rule": false,
                    "accord_manifest_sha256": "a1".repeat(32), "template_manifest_sha256": "b2".repeat(32),
                    "reasoning_manifest_sha256": "c3".repeat(32), "profile_in_force_sha256": "d4".repeat(32),
                    "profile_in_force_status": "verified",
                    "llm_calls": 2, "tokens_total": 1234, "cost_cents": 50.0}),
            ),
        ],
    )
}

/// One batch of these traces, sealed by `signer`.
async fn batch_of(
    signer: &LocalSigner,
    traces: &[serde_json::Value],
) -> (String, Vec<SealedTrace>) {
    let heads = ciris_persist::ask::seats::OwnerHeads::default();
    let mut sealed = Vec::new();
    for t in traces {
        sealed.push(
            seal_trace_row(signer, t, TraceLevel::Generic, &heads)
                .await
                .expect("sealed"),
        );
    }
    let events: Vec<_> = sealed
        .iter()
        .map(|s| {
            serde_json::json!({
                "event_type": "complete_trace",
                "trace_level": "generic",
                "statement": BASE64.encode(&s.statement),
                "trace_blob": BASE64.encode(&s.trace_blob),
            })
        })
        .collect();
    let batch = serde_json::json!({
        "events": events,
        "batch_timestamp": "1970-01-01T00:25:00+00:00",
        "consent_timestamp": "1970-01-01T00:00:00+00:00",
        "trace_level": "generic",
        "trace_schema_version": "2.7.0",
    });
    (batch.to_string(), sealed)
}

/// An agent's node: its key is its own, and a record of it (kind `agent`) is held.
struct Agent {
    engine: Engine,
    signer: Arc<LocalSigner>,
    iss: String,
    record: Vec<u8>,
    record_row: RowId,
}

async fn agent(seed: u8, name: &str) -> Agent {
    let signer = signer(seed, name);
    let engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let key = composite_public_key(&signer).await.expect("key");
    let record = key_record_draft(&key, &["agent"], 0, None, None).expect("record");
    let record = engine.sign_draft(&record).await.expect("signed");
    engine
        .put_edition2_statement(&record, None)
        .await
        .expect("held");
    let (_, iss) = signer_identity(&signer).await.expect("iss");
    let record_row = RowId::of_statement(&record).expect("row");
    Agent {
        engine,
        signer,
        iss,
        record,
        record_row,
    }
}

/// Another node, which holds the agents' key records.
async fn holder(agents: &[&Agent]) -> Engine {
    let node = signer(0x77, "holder");
    let engine = Engine::with_signer_pre_genesis(node, "sqlite::memory:")
        .await
        .expect("engine");
    for a in agents {
        engine
            .put_edition2_statement(&a.record, None)
            .await
            .expect("record held");
    }
    // The index is built once, on the empty store, in its own task; later rows come by the change log.
    engine.shared_traces_ready().await.expect("built");
    engine
}

async fn receive(engine: &Engine, batch: &str) {
    engine
        .receive_and_persist(batch.as_bytes(), &NullScrubber)
        .await
        .expect("taken");
}

/// The caller of the older tests: anyone, who reads what is for the federation.
fn sc() -> ciris_persist::scope::CallerScope {
    ciris_persist::scope::CallerScope::Unauthenticated
}

/// A caller who is the agent `iss` itself, as seen by `engine`: the reader of its own `self` rows.
async fn scope_of(engine: &Engine, iss: &str) -> ciris_persist::scope::CallerScope {
    ciris_persist::scope::CallerScope::Authenticated {
        admission: ciris_persist::scope::build_caller_admission(engine, &iss.to_string())
            .await
            .expect("admission"),
    }
}

async fn page(engine: &Engine, filter: &SharedTracesFilter) -> SharedTracesPage {
    engine
        .shared_traces(&sc(), filter, None, 1000)
        .await
        .expect("a page")
}

#[cfg(not(feature = "ceg-under-test"))]
fn summary(item: &ciris_persist::ask::trace_rows::SharedTrace) -> serde_json::Value {
    let SharedTraceRead::Summary(s) = &item.read else {
        panic!("no summary: {:?}", item.read);
    };
    let mut s = s.as_ref().clone();
    s.admitted_at = None;
    serde_json::to_value(s).unwrap()
}

/// The summaries `trace_events` gives on the node that made them (SQLite only: the new store keeps no such table).
#[cfg(not(feature = "ceg-under-test"))]
async fn from_trace_events(engine: &Engine, agent_hash: &str) -> Vec<serde_json::Value> {
    use ciris_persist::BackendDispatch;
    let filter = ciris_persist::read::TraceFilter {
        agent_id_hash: Some(agent_hash.to_owned()),
        ..Default::default()
    };
    let BackendDispatch::Sqlite(b) = engine.backend() else {
        panic!("not SQLite");
    };
    let items = ciris_persist::ceg::ReadEngine::list_trace_summaries(
        b.as_ref(),
        filter,
        None,
        100,
        ciris_persist::scope::CallerScope::Unauthenticated,
    )
    .await
    .expect("summaries")
    .items;
    items
        .into_iter()
        .map(|mut s| {
            s.admitted_at = None;
            serde_json::to_value(s).unwrap()
        })
        .collect()
}

fn near(a: Option<f64>, b: f64) {
    assert!((a.expect("a value") - b).abs() < 1e-9, "{a:?} vs {b}");
}

/// The summary of a trace is the one the producer reads from `trace_events`, field by field, for traces with every
/// kind of component; what the folds give is stated here too, so the new store is held to it as well.
#[tokio::test]
async fn the_summary_is_the_one_from_trace_events() {
    let a = agent(0x51, "shared-a").await;
    let traces = [
        rich("hash-a", "t-rich"),
        plain("hash-a", "t-plain"),
        rich("hash-b", "t-rich-b"),
    ];
    let (batch, sealed) = batch_of(&a.signer, &traces).await;
    receive(&a.engine, &batch).await;
    let h = holder(&[&a]).await;
    assert_eq!(
        h.shared_traces_state(&sc()).await.unwrap().held,
        0,
        "nothing is held yet"
    );
    assert!(page(&h, &SharedTracesFilter::default())
        .await
        .items
        .is_empty());
    receive(&h, &batch).await;

    let got = page(&h, &SharedTracesFilter::default()).await;
    assert_eq!(got.items.len(), 3);
    assert_eq!(got.next_cursor, None);
    // One batch: the rows may share the instant, and then follow by row id.
    assert!(got
        .items
        .windows(2)
        .all(|w| (w[0].first_held_at, w[0].row_id) < (w[1].first_held_at, w[1].row_id)));
    let mut ids: Vec<&str> = got
        .items
        .iter()
        .map(|i| i.trace_id.as_deref().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, ["t-plain", "t-rich", "t-rich-b"]);
    for sealed in &sealed {
        let row = RowId::of_statement(&sealed.statement).unwrap();
        let item = got.items.iter().find(|i| i.row_id == row).expect("held");
        assert_eq!(item.agent_identity_ref.as_deref(), Some(a.iss.as_str()));
    }
    let state = h.shared_traces_state(&sc()).await.unwrap();
    assert_eq!(state.held, 3);
    assert_eq!(state.newest_first_held_at, Some(got.items[2].first_held_at));
    let by_id = |id: &str| {
        got.items
            .iter()
            .find(|i| i.trace_id.as_deref() == Some(id))
            .expect("held")
    };

    let SharedTraceRead::Summary(rich_summary) = &by_id("t-rich").read else {
        panic!("no summary");
    };
    let s = rich_summary.as_ref();
    assert_eq!(s.agent_identity_ref.as_deref(), Some(a.iss.as_str()));
    assert_eq!(s.agent_key_id.as_deref(), Some(a.iss.as_str()));
    assert_eq!(s.admitted_at, Some(by_id("t-rich").first_held_at));
    assert!(s.signature_verified);
    assert_eq!(s.thought_type.as_deref(), Some("standard"));
    assert_eq!(s.thought_depth, Some(9), "the greatest of the rows");
    near(s.csdma_plausibility_score, 0.6);
    near(s.pdma_plausibility_score, 0.5);
    near(s.idma_k_eff, 1.5);
    near(s.m1_confidence, 0.5);
    assert_eq!(s.conscience_passed, Some(false), "all of the results");
    assert_eq!(s.action_was_overridden, Some(true), "any of the results");
    assert_eq!(s.entropy_passed, Some(true));
    assert_eq!(s.coherence_passed, Some(false));
    assert_eq!(s.iris_v_failed, Some(true));
    assert_eq!(s.iris_g_failed, Some(false));
    assert_eq!(s.selected_action.as_deref(), Some("speak"));
    assert_eq!(s.action_success, Some(true));
    assert_eq!(s.run_kind.as_deref(), Some("production"));
    assert_eq!(s.requester_kind.as_deref(), Some("owner"));
    assert_eq!(s.policy_version, Some(3));
    assert_eq!(s.llm_calls, Some(2));
    assert_eq!(s.tokens_total, Some(1234));
    near(s.cost_usd, 0.5);
    assert_eq!(s.profile_in_force_status.as_deref(), Some("verified"));
    let SharedTraceRead::Summary(plain_summary) = &by_id("t-plain").read else {
        panic!("no summary");
    };
    assert_eq!(plain_summary.thought_type, None);
    assert_eq!(plain_summary.conscience_passed, None);
    assert_eq!(plain_summary.selected_action.as_deref(), Some("speak"));

    #[cfg(not(feature = "ceg-under-test"))]
    for (hash, ids) in [
        ("hash-a", vec!["t-rich", "t-plain"]),
        ("hash-b", vec!["t-rich-b"]),
    ] {
        let sql = from_trace_events(&a.engine, hash).await;
        assert_eq!(sql.len(), ids.len());
        for s in sql {
            let mine = got
                .items
                .iter()
                .find(|i| i.trace_id.as_deref() == s["trace_id"].as_str())
                .map(summary)
                .expect("the trace is held here");
            assert_eq!(mine, s, "field by field");
        }
    }
}

/// A row whose blob is not here is named as that; the blob comes and the summary is there. A row held by this
/// node is in the state at once.
#[tokio::test]
async fn a_row_without_its_blob_is_named() {
    let a = agent(0x51, "shared-a").await;
    let (batch, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-late")]).await;
    let h = holder(&[&a]).await;
    h.put_edition2_statement(&sealed[0].statement, None)
        .await
        .expect("the row alone");
    let got = page(&h, &SharedTracesFilter::default()).await;
    assert_eq!(got.items.len(), 1, "never silently missing");
    let SharedTraceRead::Unread(u) = &got.items[0].read else {
        panic!("a summary without its blob");
    };
    assert_eq!(u.kind, UnreadKind::BlobNotHeld, "{}", u.reason);
    assert_eq!(got.items[0].trace_id.as_deref(), Some("t-late"));
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 1);
    let rows = h.rows_of_trace(&sc(), "t-late").await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].statements, vec![sealed[0].statement.clone()]);

    receive(&h, &batch).await;
    let got = page(&h, &SharedTracesFilter::default()).await;
    assert_eq!(got.items.len(), 1);
    assert!(matches!(got.items[0].read, SharedTraceRead::Summary(_)));
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 1);
}

/// A trace of the `self` cohort has a sealed blob. A node with no grant on it holds the row and the bytes and says it
/// may not read them.
#[tokio::test]
async fn a_blob_this_node_may_not_read_is_named() {
    let a = agent(0x51, "shared-a").await;
    let raw = trace_with(
        "hash-a",
        "t-sealed",
        "self",
        vec![comp(
            ComponentType::Action,
            ReasoningEventType::ActionResult,
            AT,
            serde_json::json!({"attempt_index": 0, "action_executed": "speak", "run_kind": "production"}),
        )],
    );
    let parsed: CompleteTrace = serde_json::from_value(raw).unwrap();
    let mut blob = ciris_persist::federation::at_rest_cascade::AT_REST_ENVELOPE_MAGIC.to_vec();
    blob.extend_from_slice(&[7u8; 64]);
    let payload =
        ciris_persist::ingest::trace_row_payload(&parsed, &blob, &a.iss).expect("payload");
    let statement = ciris_persist::federation::edition2::produce::sign_row(
        &a.signer,
        &a.iss,
        &a.iss,
        ciris_persist::ingest::TRACE_ROW_TYPE,
        ciris_persist::ingest::TRACE_FAMILY_ID,
        &payload,
    )
    .await
    .expect("signed");
    let batch = serde_json::json!({
        "events": [{
            "event_type": "complete_trace", "trace_level": "generic",
            "statement": BASE64.encode(&statement), "trace_blob": BASE64.encode(&blob),
        }],
        "batch_timestamp": "1970-01-01T00:25:00+00:00",
        "consent_timestamp": "1970-01-01T00:00:00+00:00",
        "trace_level": "generic", "trace_schema_version": "2.7.0",
    })
    .to_string();
    let h = holder(&[&a]).await;
    receive(&h, &batch).await;
    let own = scope_of(&h, &a.iss).await;
    let got = h
        .shared_traces(&own, &SharedTracesFilter::default(), None, 1000)
        .await
        .unwrap();
    assert_eq!(got.items.len(), 1);
    let SharedTraceRead::Unread(u) = &got.items[0].read else {
        panic!("a summary of a sealed blob");
    };
    assert_eq!(u.kind, UnreadKind::BlobNotReadable, "{}", u.reason);
    assert_eq!(h.shared_traces_state(&own).await.unwrap().held, 1);
}

/// The agent withdraws one of two traces: the page has the other; the rows of the withdrawn one are still there.
#[tokio::test]
async fn a_withdrawn_trace_is_not_in_the_page() {
    let a = agent(0x51, "shared-a").await;
    let (batch, sealed) = batch_of(
        &a.signer,
        &[plain("hash-a", "t-keep"), plain("hash-a", "t-gone")],
    )
    .await;
    let h = holder(&[&a]).await;
    receive(&h, &batch).await;
    assert_eq!(
        page(&h, &SharedTracesFilter::default()).await.items.len(),
        2
    );

    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).expect("pen");
    let draft = ciris_persist::ask::produce::claim_withdraw(
        &pen,
        &sealed[1].statement,
        Some(&a.record_row.0),
        u64::try_from(AT).unwrap() + 1000,
    )
    .expect("draft");
    let withdrawal = a.engine.sign_draft(&draft).await.expect("signed");
    h.put_edition2_statement(&withdrawal, None)
        .await
        .expect("held");
    let got = page(&h, &SharedTracesFilter::default()).await;
    let ids: Vec<&str> = got
        .items
        .iter()
        .map(|i| i.trace_id.as_deref().unwrap())
        .collect();
    assert_eq!(ids, ["t-keep"]);
    // Counted as held: the state reads no row.
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 2);
    assert_eq!(h.rows_of_trace(&sc(), "t-gone").await.unwrap().len(), 1);
}

/// Some hundred rows, read in pages, with new ones between the pages: every row once, in order.
#[tokio::test]
async fn paging_is_good_after_new_rows_came() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let mut all = Vec::new();
    for chunk in 0..6 {
        let traces: Vec<_> = (0..40)
            .map(|n| plain("hash-a", &format!("t-{chunk}-{n:02}")))
            .collect();
        let (batch, _) = batch_of(&a.signer, &traces).await;
        receive(&h, &batch).await;
        all.extend(traces.iter().map(|_| ()));
    }
    let filter = SharedTracesFilter::default();
    let mut seen: Vec<(DateTime<Utc>, RowId)> = Vec::new();
    let mut cursor = None;
    let mut pages = 0;
    loop {
        let p = h
            .shared_traces(&sc(), &filter, cursor.as_ref(), 37)
            .await
            .expect("a page");
        seen.extend(p.items.iter().map(|i| (i.first_held_at, i.row_id)));
        pages += 1;
        if pages == 2 {
            // Rows that come between two pages.
            let traces: Vec<_> = (0..10)
                .map(|n| plain("hash-a", &format!("t-new-{n}")))
                .collect();
            let (batch, _) = batch_of(&a.signer, &traces).await;
            receive(&h, &batch).await;
        }
        match p.next_cursor {
            Some(c) => {
                assert_eq!(p.items.len(), 37, "a page that is not the last is full");
                let token = c.to_token();
                cursor = Some(
                    ciris_persist::ask::trace_rows::SharedTraceCursor::from_token(&token).unwrap(),
                );
            }
            None => break,
        }
    }
    assert_eq!(seen.len(), 250, "every row once, the new ones too");
    assert!(
        seen.windows(2).all(|w| w[0] < w[1]),
        "in the order held, then by row id"
    );
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 250);
    // A limit outside the bounds is refused.
    assert!(h.shared_traces(&sc(), &filter, None, 0).await.is_err());
    assert!(h.shared_traces(&sc(), &filter, None, 1001).await.is_err());
}

/// Two agents: one agent's page holds its rows only. The window begins at a row's instant (included) and ends at
/// one (left out).
#[tokio::test]
async fn two_agents_and_the_edges_of_the_window() {
    let a = agent(0x51, "shared-a").await;
    let b = agent(0x52, "shared-b").await;
    let h = holder(&[&a, &b]).await;
    for n in 0..3 {
        let (batch, _) = batch_of(&a.signer, &[plain("hash-a", &format!("a-{n}"))]).await;
        receive(&h, &batch).await;
        let (batch, _) = batch_of(&b.signer, &[plain("hash-b", &format!("b-{n}"))]).await;
        receive(&h, &batch).await;
    }
    let every = page(&h, &SharedTracesFilter::default()).await;
    assert_eq!(every.items.len(), 6);
    let of = |p: &SharedTracesPage| -> Vec<String> {
        p.items
            .iter()
            .map(|i| i.trace_id.clone().unwrap())
            .collect()
    };
    let only_a = page(
        &h,
        &SharedTracesFilter {
            agent: Some(a.iss.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(of(&only_a), ["a-0", "a-1", "a-2"]);
    let only_b = page(
        &h,
        &SharedTracesFilter {
            agent: Some(b.iss.clone()),
            ..Default::default()
        },
    )
    .await;
    assert_eq!(of(&only_b), ["b-0", "b-1", "b-2"]);
    let none = page(
        &h,
        &SharedTracesFilter {
            agent: Some(agent(0x5f, "nobody").await.iss),
            ..Default::default()
        },
    )
    .await;
    assert!(none.items.is_empty());

    let at = |n: usize| every.items[n].first_held_at;
    let window = |from: Option<DateTime<Utc>>, to: Option<DateTime<Utc>>| SharedTracesFilter {
        held_from: from,
        held_to: to,
        ..Default::default()
    };
    let ids = |f: SharedTracesFilter| {
        let h = &h;
        async move { of(&page(h, &f).await) }
    };
    assert_eq!(
        ids(window(Some(at(2)), None)).await.len(),
        4,
        "from is included"
    );
    assert_eq!(
        ids(window(None, Some(at(4)))).await.len(),
        4,
        "to is left out"
    );
    assert_eq!(
        ids(window(Some(at(1)), Some(at(4)))).await,
        of(&every)[1..4]
    );
    assert_eq!(
        ids(window(Some(at(2)), Some(at(2)))).await.len(),
        0,
        "an empty window"
    );
    assert!(ids(window(
        Some(at(5) + chrono::Duration::microseconds(1)),
        None
    ))
    .await
    .is_empty());
    let mixed = SharedTracesFilter {
        agent: Some(b.iss.clone()),
        held_from: Some(at(2)),
        ..Default::default()
    };
    assert_eq!(of(&page(&h, &mixed).await), ["b-1", "b-2"]);
    assert!(h
        .shared_traces(&sc(), &window(Some(at(3)), Some(at(1))), None, 10)
        .await
        .is_err());
    // rows of one trace
    assert_eq!(h.rows_of_trace(&sc(), "a-1").await.unwrap().len(), 1);
    assert!(h.rows_of_trace(&sc(), "nothing").await.unwrap().is_empty());
}

/// A trace kept only here has no row and is in none of the three.
#[cfg(not(feature = "ceg-under-test"))]
#[tokio::test]
async fn a_trace_kept_local_is_in_none() {
    let a = agent(0x51, "shared-a").await;
    a.engine
        .keep_trace_local(&plain("hash-a", "t-local"))
        .await
        .expect("kept");
    a.engine.shared_traces_ready().await.unwrap();
    assert_eq!(a.engine.shared_traces_state(&sc()).await.unwrap().held, 0);
    assert!(page(&a.engine, &SharedTracesFilter::default())
        .await
        .items
        .is_empty());
    assert!(a
        .engine
        .rows_of_trace(&sc(), "t-local")
        .await
        .unwrap()
        .is_empty());
}

/// The numbers: 10,000 held trace rows. Run with `--run-ignored all`; the numbers are printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a timing, 10,000 signed rows"]
async fn timing_with_ten_thousand_held_rows() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let started = Instant::now();
    for chunk in 0..100 {
        let traces: Vec<_> = (0..100)
            .map(|n| plain("hash-a", &format!("t-{chunk:03}-{n:03}")))
            .collect();
        let (batch, _) = batch_of(&a.signer, &traces).await;
        receive(&h, &batch).await;
    }
    eprintln!("TIMING filled 10000 rows in {:?}", started.elapsed());
    let time = |what: &'static str, t: Instant| eprintln!("TIMING {what}: {:?}", t.elapsed());
    let t = Instant::now();
    let state = h.shared_traces_state(&sc()).await.unwrap();
    time("state, first (builds the index)", t);
    assert_eq!(state.held, 10_000);
    for i in 0..3 {
        let t = Instant::now();
        h.shared_traces_state(&sc()).await.unwrap();
        eprintln!("TIMING state, warm #{i}: {:?}", t.elapsed());
    }
    let filter = SharedTracesFilter::default();
    let t = Instant::now();
    let first = h.shared_traces(&sc(), &filter, None, 100).await.unwrap();
    time("page of 100 summaries, the first", t);
    assert_eq!(first.items.len(), 100);
    let t = Instant::now();
    let mut cursor = first.next_cursor;
    let mut n = 100;
    while let Some(c) = cursor {
        let p = h
            .shared_traces(&sc(), &filter, Some(&c), 1000)
            .await
            .unwrap();
        n += p.items.len();
        cursor = p.next_cursor;
    }
    assert_eq!(n, 10_000);
    time("the other 9,900 summaries, pages of 1000", t);
    let t = Instant::now();
    h.rows_of_trace(&sc(), "t-050-050").await.unwrap();
    time("rows_of_trace, warm", t);
    let (batch, _) = batch_of(&a.signer, &[plain("hash-a", "t-after")]).await;
    receive(&h, &batch).await;
    let t = Instant::now();
    let state = h.shared_traces_state(&sc()).await.unwrap();
    time("state after one new row (moved on by the change log)", t);
    assert_eq!(state.held, 10_001);
}

// ---- the second round: scope, marks, repeats, order ---------------------------------

use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use ciris_persist::federation::BlobStorage;
use sha2::{Digest, Sha256};

macro_rules! on {
    ($e:expr, $b:ident => $x:expr) => {
        match $e.backend() {
            ciris_persist::BackendDispatch::Sqlite(b) => {
                let $b = b.as_ref();
                $x
            }
            #[cfg(feature = "ceg")]
            ciris_persist::BackendDispatch::Ceg(b) => {
                let $b = b.as_ref();
                $x
            }
            _ => panic!("backend"),
        }
    };
}

macro_rules! on_arc {
    ($e:expr, $b:ident => $x:expr) => {
        match $e.backend() {
            ciris_persist::BackendDispatch::Sqlite(b) => {
                let $b = b;
                $x
            }
            #[cfg(feature = "ceg")]
            ciris_persist::BackendDispatch::Ceg(b) => {
                let $b = b;
                $x
            }
            _ => panic!("backend"),
        }
    };
}

fn bare(mut t: serde_json::Value) -> Vec<u8> {
    let o = t.as_object_mut().unwrap();
    for m in ciris_persist::ingest::TRACE_SIGNATURE_MEMBERS {
        o.remove(m);
    }
    serde_json::to_vec(&t).unwrap()
}

/// A row signed by hand over any blob.
async fn by_hand(a: &Agent, t: &serde_json::Value, blob: &[u8]) -> Vec<u8> {
    let parsed: CompleteTrace = serde_json::from_value(t.clone()).unwrap();
    let payload = ciris_persist::ingest::trace_row_payload(&parsed, blob, &a.iss).unwrap();
    ciris_persist::federation::edition2::produce::sign_row(
        &a.signer,
        &a.iss,
        &a.iss,
        ciris_persist::ingest::TRACE_ROW_TYPE,
        ciris_persist::ingest::TRACE_FAMILY_ID,
        &payload,
    )
    .await
    .unwrap()
}

fn batch_raw(items: &[(Vec<u8>, Vec<u8>)]) -> String {
    let ev: Vec<_> = items
        .iter()
        .map(|(s, b)| {
            serde_json::json!({"event_type":"complete_trace","trace_level":"generic",
        "statement": BASE64.encode(s), "trace_blob": BASE64.encode(b)})
        })
        .collect();
    serde_json::json!({"events": ev, "batch_timestamp":"1970-01-01T00:25:00+00:00",
        "consent_timestamp":"1970-01-01T00:00:00+00:00",
        "trace_level":"generic","trace_schema_version":"2.7.0"})
    .to_string()
}

/// The trace `t` carried by a row of `a` over `blob`: the row, and the blob.
async fn row_over(a: &Agent, t: &serde_json::Value, blob: Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    (by_hand(a, t, &blob).await, blob)
}

fn ensure(ok: bool, what: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(what.to_owned())
    }
}

fn ids(p: &SharedTracesPage) -> Vec<String> {
    p.items
        .iter()
        .map(|i| i.trace_id.clone().unwrap_or_default())
        .collect()
}

/// A trace of the `self` cohort, its blob sealed, as a batch item.
async fn self_item(a: &Agent, trace_id: &str) -> (Vec<u8>, Vec<u8>, [u8; 32]) {
    use ciris_persist::federation::at_rest_cascade as arc;
    let t = trace_with(
        "hash-a",
        trace_id,
        "self",
        vec![comp(
            ComponentType::Action,
            ReasoningEventType::ActionResult,
            AT,
            serde_json::json!({"attempt_index": 0, "action_executed": "speak", "success": true}),
        )],
    );
    let dek = arc::fresh_dek().unwrap();
    let env = arc::seal(&dek, &bare(t.clone()), None).unwrap().to_bytes();
    let (s, b) = row_over(a, &t, env).await;
    let sha: [u8; 32] = Sha256::digest(&b).into();
    (s, b, sha)
}

/// A standing purge of `plane` naming `record`.
async fn purge(h: &Engine, plane: PurgePlane, record: String) {
    let notice = "77".repeat(32);
    h.federation_directory()
        .purge_put_execution(
            &PurgeExecution {
                notice_id: notice.clone(),
                selection_digest: "d0".repeat(32),
                claimant_key_id: "c".into(),
                legal_basis: "steward_purge".into(),
                record_count: 1,
                notice_jcs: "{}".into(),
                cosignatures_json: "[]".into(),
                executed_by: "n".into(),
                origin: "local".into(),
                executed_at: Utc::now(),
                admitted_at: Utc::now(),
                finalized_at: None,
            },
            &[PurgeTombstone {
                notice_id: notice,
                ordinal: 0,
                plane,
                record_ref: record,
                derived_from: None,
            }],
        )
        .await
        .unwrap();
}

// One scene per rule; each returns Err where the rule does not hold.

async fn sc_digest() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let t = plain("hash-a", "t-1");
    let blob = bare(t.clone());
    let parsed: CompleteTrace = serde_json::from_value(t).unwrap();
    let payload = ciris_persist::ingest::trace_row_payload(&parsed, &blob, &a.iss).unwrap();
    let sha: [u8; 32] = Sha256::digest(&blob).into();
    let mut other = blob.clone();
    other.push(b' ');
    let got = ciris_persist::ask::trace_rows::read_blob_for_tests(other, sha, payload, &a.iss);
    ensure(
        matches!(&got, Err(u) if u.kind == UnreadKind::BlobMismatch),
        "bytes that do not hash to the stated digest are a BlobMismatch",
    )
}

async fn sc_members() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let t1 = plain("hash-a", "t-1");
    let t2 = plain("hash-a", "t-2");
    let parsed: CompleteTrace = serde_json::from_value(t1.clone()).unwrap();
    let payload = ciris_persist::ingest::trace_row_payload(&parsed, &bare(t1), &a.iss).unwrap();
    let other = bare(t2);
    let sha: [u8; 32] = Sha256::digest(&other).into();
    let got = ciris_persist::ask::trace_rows::read_blob_for_tests(other, sha, payload, &a.iss);
    ensure(
        matches!(&got, Err(u) if u.kind == UnreadKind::BlobMismatch),
        "a blob of another trace than the row states is a BlobMismatch",
    )
}

async fn sc_unproven() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[]).await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-1")]).await;
    receive(&h, &b).await;
    let id = RowId::of_statement(&sealed[0].statement).unwrap();
    let state = h.shared_traces_state(&sc()).await.unwrap();
    ensure(
        state.held == 0,
        "a row that proves nothing counts in no number",
    )?;
    ensure(
        page(&h, &SharedTracesFilter::default())
            .await
            .items
            .is_empty(),
        "and is in no page",
    )?;
    let one = h.shared_trace(&sc(), &id).await.unwrap();
    ensure(
        matches!(&one, Some(i) if matches!(&i.read, SharedTraceRead::Unread(u) if u.kind == UnreadKind::RowNotProven)
            && i.agent_identity_ref.is_none()),
        "but is readable by its id as RowNotProven",
    )?;
    let host = h.rows_of_trace_for_host("t-1").await.unwrap();
    ensure(
        host.len() == 1 && !host[0].proven && host[0].signer.is_none(),
        &format!(
            "the host's rows_of_trace says it is not proven: {} rows, first {:?}",
            host.len(),
            host.first().map(|r| (r.proven, r.signer.clone()))
        ),
    )?;
    ensure(
        h.rows_of_trace(&sc(), "t-1").await.unwrap().is_empty(),
        "a scope's rows_of_trace has proven rows only",
    )
}

async fn sc_key_comes() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[]).await;
    let (b, _) = batch_of(&a.signer, &[plain("hash-a", "t-1")]).await;
    receive(&h, &b).await;
    let before = h.shared_traces_state(&sc()).await.unwrap();
    ensure(before.held == 0, "no key, no count")?;
    h.put_edition2_statement(&a.record, None).await.unwrap();
    // The look again is done by the task of the index, in steps, not on the caller's path.
    h.shared_traces_ready().await.unwrap();
    let after = h.shared_traces_state(&sc()).await.unwrap();
    ensure(
        after.held == 1,
        "the key proves the waiting row and it counts",
    )?;
    ensure(
        after.moves != before.moves,
        "and the number that moves moved",
    )
}

async fn sc_wait() -> Result<(), String> {
    // A withdrawal names the row, and the row it is made under is not held.
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-1")]).await;
    receive(&h, &b).await;
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).unwrap();
    let d = ciris_persist::ask::produce::claim_withdraw(
        &pen,
        &sealed[0].statement,
        Some(&[9u8; 32]),
        u64::try_from(AT).unwrap() + 1000,
    )
    .unwrap();
    let w = a.engine.sign_draft(&d).await.unwrap();
    h.put_edition2_statement(&w, None).await.unwrap();
    let got = page(&h, &SharedTracesFilter::default()).await;
    ensure(
        got.items.len() == 1
            && matches!(&got.items[0].read, SharedTraceRead::Unread(u) if u.kind == UnreadKind::WithdrawalWaits),
        "a withdrawal that waits on a row not held is WithdrawalWaits, not none",
    )
}

async fn sc_sealed() -> Result<(), String> {
    use ciris_persist::federation::at_rest_cascade as arc;
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let t = trace_with(
        "hash-a",
        "t-self",
        "self",
        vec![comp(
            ComponentType::Action,
            ReasoningEventType::ActionResult,
            AT,
            serde_json::json!({"attempt_index": 0, "action_executed": "speak", "success": true}),
        )],
    );
    let dek = arc::fresh_dek().unwrap();
    let env = arc::seal(&dek, &bare(t.clone()), None).unwrap().to_bytes();
    let (s, b) = row_over(&a, &t, env.clone()).await;
    h.receive_and_persist(batch_raw(&[(s, b)]).as_bytes(), &NullScrubber)
        .await
        .unwrap();
    let sha: [u8; 32] = Sha256::digest(&env).into();
    on!(h, d => {
        let m = BlobStorage::load_or_init_content_master(d).await.unwrap();
        let w = arc::wrap_dek_for_persist(&m, &dek).unwrap();
        BlobStorage::put_at_rest_grant(d, &sha, arc::PERSIST_SELF_RECIPIENT, arc::WRAP_ALGORITHM_CONTENT_MASTER, &w, "self")
            .await
            .unwrap();
    });
    let own = scope_of(&h, &a.iss).await;
    let got = h
        .shared_traces(&own, &SharedTracesFilter::default(), None, 1000)
        .await
        .unwrap();
    ensure(
        got.items.len() == 1 && matches!(&got.items[0].read, SharedTraceRead::Summary(_)),
        "a sealed blob this node holds a grant for is opened and summarised",
    )
}

async fn sc_marks(plane: PurgePlane) -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-p"), plain("hash-a", "t-q")]).await;
    receive(&h, &b).await;
    ensure(
        page(&h, &SharedTracesFilter::default()).await.items.len() == 2,
        "two rows before the mark",
    )?;
    let sha: [u8; 32] = Sha256::digest(&sealed[0].trace_blob).into();
    let record = match plane {
        PurgePlane::Blob => hex::encode(sha),
        PurgePlane::Trace => "t-p".to_owned(),
        PurgePlane::Attestation => RowId::of_statement(&sealed[0].statement).unwrap().hex(),
    };
    purge(&h, plane, record).await;
    ensure(
        ids(&page(&h, &SharedTracesFilter::default()).await) == ["t-q"],
        "a root's purge holds the row back",
    )?;
    ensure(
        h.rows_of_trace(&sc(), "t-p").await.unwrap().is_empty() || plane == PurgePlane::Blob,
        "a mark by trace id holds back every row of the trace id in rows_of_trace",
    )
}

async fn sc_scope() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (s, b, _) = self_item(&a, "t-room").await;
    h.receive_and_persist(batch_raw(&[(s, b)]).as_bytes(), &NullScrubber)
        .await
        .unwrap();
    let (b2, _) = batch_of(&a.signer, &[plain("hash-a", "t-open")]).await;
    receive(&h, &b2).await;
    ensure(
        ids(&page(&h, &SharedTracesFilter::default()).await) == ["t-open"],
        "a self trace of another is not given to one who is not that agent",
    )?;
    ensure(
        h.shared_traces_state(&sc()).await.unwrap().held == 1,
        "nor counted",
    )?;
    ensure(
        h.rows_of_trace(&sc(), "t-room").await.unwrap().is_empty(),
        "nor named by rows_of_trace",
    )?;
    let own = scope_of(&h, &a.iss).await;
    let mine = h
        .shared_traces(&own, &SharedTracesFilter::default(), None, 100)
        .await
        .unwrap();
    ensure(
        mine.items.len() == 2 && h.shared_traces_state(&own).await.unwrap().held == 2,
        "the agent itself sees both and they are counted",
    )?;
    ensure(
        mine.items.iter().any(|i| i.audience.cohort_scope == "self")
            && mine
                .items
                .iter()
                .any(|i| i.audience.cohort_scope == "federation"),
        "each item names its audience",
    )
}

async fn sc_agent() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x52, "shared-x").await;
    let h = holder(&[&a, &x]).await;
    let (b1, _) = batch_of(&a.signer, &[plain("hash-a", "t-a")]).await;
    let (b2, _) = batch_of(&x.signer, &[plain("hash-x", "t-x")]).await;
    receive(&h, &b1).await;
    receive(&h, &b2).await;
    let f = SharedTracesFilter {
        agent: Some(x.iss.clone()),
        ..Default::default()
    };
    ensure(
        ids(&page(&h, &f).await) == ["t-x"],
        "the agent asked for is the only one given",
    )
}

async fn sc_window_cursor() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let mut firsts = Vec::new();
    for n in 0..3 {
        let (b, _) = batch_of(&a.signer, &[plain("hash-a", &format!("t-{n}"))]).await;
        receive(&h, &b).await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        firsts.push(n);
    }
    let all = page(&h, &SharedTracesFilter::default()).await;
    ensure(all.items.len() == 3, "three rows")?;
    let mut by_time: Vec<_> = all.items.iter().collect();
    by_time.sort_by_key(|i| (i.first_held_at, i.row_id));
    let cursor = SharedTraceCursor {
        key: by_time[0].first_held_at.timestamp_micros(),
        row_id: by_time[0].row_id,
    };
    let f = SharedTracesFilter {
        held_from: Some(by_time[2].first_held_at),
        ..Default::default()
    };
    let got = h.shared_traces(&sc(), &f, Some(&cursor), 10).await.unwrap();
    ensure(
        got.items.len() == 1 && got.items[0].row_id == by_time[2].row_id,
        "a cursor before the window is moved into the window",
    )
}

async fn sc_repeat() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let t = plain("hash-a", "t-twice");
    let b1 = bare(t.clone());
    let mut b2 = b1.clone();
    b2.push(b' ');
    let mut items = vec![];
    for b in [b1, b2] {
        items.push(row_over(&a, &t, b).await);
    }
    h.receive_and_persist(batch_raw(&items).as_bytes(), &NullScrubber)
        .await
        .unwrap();
    let got = page(&h, &SharedTracesFilter::default()).await;
    ensure(got.items.len() == 2, "both rows are items")?;
    let sums = got
        .items
        .iter()
        .filter(|i| matches!(i.read, SharedTraceRead::Summary(_)))
        .count();
    let reps = got
        .items
        .iter()
        .filter(|i| matches!(i.read, SharedTraceRead::Repeat { .. }))
        .count();
    ensure(
        sums == 1 && reps == 1,
        "one trace id of one signer is summarised once, the other names it",
    )?;
    ensure(
        h.shared_traces_state(&sc()).await.unwrap().held == 1,
        "and counts once",
    )
}

async fn sc_size() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let mut t = plain("hash-a", "t-big");
    t["components"][0]["data"]["filler"] = serde_json::json!(
        "x".repeat(ciris_persist::ask::trace_rows::MAX_SUMMARY_BLOB_BYTES as usize + 10)
    );
    let (s, b) = row_over(&a, &t, bare(t.clone())).await;
    let got = h
        .receive_and_persist(batch_raw(&[(s, b)]).as_bytes(), &NullScrubber)
        .await;
    if got.is_err() {
        return Err(format!("the door refused the big trace: {got:?}"));
    }
    let p = page(&h, &SharedTracesFilter::default()).await;
    ensure(
        p.items.len() == 1
            && matches!(&p.items[0].read, SharedTraceRead::Unread(u) if u.kind == UnreadKind::TraceTooLarge),
        "a blob over the stated size is TraceTooLarge and is not summed up",
    )
}

async fn sc_budget() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let traces: Vec<_> = (0..12)
        .map(|n| plain("hash-a", &format!("t-{n:02}")))
        .collect();
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    ciris_persist::ask::trace_rows::set_budget_for_tests(5);
    let p = h
        .shared_traces(&sc(), &SharedTracesFilter::default(), None, 100)
        .await
        .unwrap();
    ciris_persist::ask::trace_rows::set_budget_for_tests(0);
    ensure(
        p.looked_at == 5 && p.more && p.next_cursor.is_some(),
        "a page looks at its budget of rows, then ends with a cursor and says more",
    )
}

async fn sc_sub() -> Result<(), String> {
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x52, "shared-x").await;
    let h = holder(&[&a, &x]).await;
    let t = plain("hash-a", "t-sub");
    let blob = bare(t.clone());
    let parsed: CompleteTrace = serde_json::from_value(t).unwrap();
    let payload = ciris_persist::ingest::trace_row_payload(&parsed, &blob, &a.iss).unwrap();
    let s = ciris_persist::federation::edition2::produce::sign_row(
        &a.signer,
        &a.iss,
        &x.iss,
        ciris_persist::ingest::TRACE_ROW_TYPE,
        ciris_persist::ingest::TRACE_FAMILY_ID,
        &payload,
    )
    .await
    .unwrap();
    let _ = h.put_edition2_statement(&s, None).await;
    ensure(
        h.shared_traces_state(&sc()).await.unwrap().held == 0,
        "a row whose sub is not its signer is no row of an agent and is not counted",
    )
}

type Scenario = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>>>>;

type Case = (&'static str, fn() -> Scenario);

fn scenarios() -> Vec<Case> {
    vec![
        ("digest", || Box::pin(sc_digest())),
        ("members", || Box::pin(sc_members())),
        ("unproven", || Box::pin(sc_unproven())),
        ("wait", || Box::pin(sc_wait())),
        ("sealed", || Box::pin(sc_sealed())),
        ("marks", || Box::pin(sc_marks(PurgePlane::Blob))),
        ("trace mark", || Box::pin(sc_marks(PurgePlane::Trace))),
        ("scope", || Box::pin(sc_scope())),
        ("agent", || Box::pin(sc_agent())),
        ("cursor in window", || Box::pin(sc_window_cursor())),
        ("repeat", || Box::pin(sc_repeat())),
        ("size", || Box::pin(sc_size())),
        ("budget", || Box::pin(sc_budget())),
        ("key comes", || Box::pin(sc_key_comes())),
        ("sub", || Box::pin(sc_sub())),
    ]
}

/// Every rule holds.
#[tokio::test]
async fn the_rules_hold() {
    let mut red = Vec::new();
    for (name, run) in scenarios() {
        ciris_persist::ask::trace_rows::forget_kept_for_tests();
        if let Err(e) = run().await {
            red.push(format!("{name}: {e}"));
        }
    }
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    if let Err(e) = sc_marks(PurgePlane::Attestation).await {
        red.push(format!("marks by row: {e}"));
    }
    assert!(red.is_empty(), "{red:#?}");
}

/// A mean of texts reads each text once, and no more than 400 bytes of it.
#[test]
fn a_long_number_is_read_once() {
    let f = ciris_persist::ask::trace_rows::numeric_prefix_for_tests;
    assert_eq!(f("  12.5abc"), 12.5);
    assert_eq!(f("-3e2x"), -300.0);
    assert_eq!(f("1e"), 1.0);
    assert_eq!(f(".5"), 0.5);
    assert_eq!(f("abc"), 0.0);
    let long = "9".repeat(5_000_000);
    let t = Instant::now();
    let _ = f(&long);
    let took = t.elapsed();
    assert!(took.as_millis() < 200, "one scan: {took:?}");
    let many = format!("{}1", "0".repeat(1_000_000));
    assert!(f(&many).is_finite());
}

/// Newest first, a window on completion, a trace id, and a bad agent name.
#[tokio::test]
async fn order_windows_and_filters() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let mut traces = Vec::new();
    for n in 0..4i64 {
        let mut t = plain("hash-a", &format!("t-{n}"));
        let at = ms(AT + n * 1000).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
        t["completed_at"] = serde_json::json!(at);
        traces.push(t);
    }
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    let f = SharedTracesFilter {
        order: TraceOrder::CompletedNewestFirst,
        ..Default::default()
    };
    assert_eq!(ids(&page(&h, &f).await), ["t-3", "t-2", "t-1", "t-0"]);
    let f = SharedTracesFilter {
        order: TraceOrder::CompletedOldestFirst,
        completed_after: Some(ms(AT)),
        completed_through: Some(ms(AT + 2000)),
        ..Default::default()
    };
    assert_eq!(ids(&page(&h, &f).await), ["t-1", "t-2"]);
    let f = SharedTracesFilter {
        trace_id: Some("t-2".into()),
        ..Default::default()
    };
    assert_eq!(ids(&page(&h, &f).await), ["t-2"]);
    let f = SharedTracesFilter {
        agent: Some("hash-a".into()),
        ..Default::default()
    };
    let e = h
        .shared_traces(&sc(), &f, None, 10)
        .await
        .expect_err("a hash is no agent");
    assert!(e.to_string().contains("identity reference"), "{e}");
}

/// A row the page gave as unread is read again by its id when its blob comes.
#[tokio::test]
async fn an_unread_row_is_read_again_by_its_id() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-late")]).await;
    h.put_edition2_statement(&sealed[0].statement, None)
        .await
        .unwrap();
    let p = page(&h, &SharedTracesFilter::default()).await;
    let SharedTraceRead::Unread(u) = &p.items[0].read else {
        panic!("unread");
    };
    assert_eq!(u.kind, UnreadKind::BlobNotHeld);
    receive(&h, &b).await;
    let one = h
        .shared_trace(&sc(), &p.items[0].row_id)
        .await
        .unwrap()
        .expect("held");
    assert!(matches!(one.read, SharedTraceRead::Summary(_)));
}

/// After a restart, with readers at once, and after a change log that no longer reaches back.
#[tokio::test]
async fn restart_readers_at_once_and_a_lost_log() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let traces: Vec<_> = (0..6).map(|n| plain("hash-a", &format!("t-{n}"))).collect();
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    let first = page(&h, &SharedTracesFilter::default()).await;
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    h.shared_traces_ready().await.unwrap();
    let again = page(&h, &SharedTracesFilter::default()).await;
    assert_eq!(
        first, again,
        "a process that has just started reads the same"
    );
    let f = SharedTracesFilter::default();
    let who = sc();
    let (s1, s2, p1, p2) = tokio::join!(
        h.shared_traces_state(&who),
        h.shared_traces_state(&who),
        h.shared_traces(&who, &f, None, 10),
        h.shared_traces(&who, &f, None, 10),
    );
    assert_eq!(s1.unwrap(), s2.unwrap());
    assert_eq!(p1.unwrap(), p2.unwrap());
    on_arc!(h, d => ciris_persist::ask::trace_rows::break_log_for_tests(d).await);
    let (b2, _) = batch_of(&a.signer, &[plain("hash-a", "t-after")]).await;
    receive(&h, &b2).await;
    // The log is lost: the index is dropped and rebuilt in a task of its own.
    h.shared_traces_ready().await.unwrap();
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 7);
    assert_eq!(page(&h, &f).await.items.len(), 7);
    let (kept, rows, _) = on_arc!(h, d => ciris_persist::ask::trace_rows::kept_for_tests(d).await);
    assert_eq!((kept, rows), (1, 7), "one index per store, rows in place");
}

// ---- the third round: windows, groups, later proofs, the numbers a caller sees ---------------------------------

/// A withdrawal of `statement` by `who`, signed by its engine, put on `h`.
async fn withdraw(h: &Engine, who: &Agent, statement: &[u8], under: &RowId) {
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&who.iss).expect("pen");
    let d = ciris_persist::ask::produce::claim_withdraw(
        &pen,
        statement,
        Some(&under.0),
        u64::try_from(AT).unwrap() + 1000,
    )
    .expect("draft");
    let w = who.engine.sign_draft(&d).await.expect("signed");
    h.put_edition2_statement(&w, None).await.expect("held");
}

/// Every window of a filter holds for every row, whatever the order.
#[tokio::test]
pub async fn a_window_of_the_other_kind_is_not_dropped() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let mut traces = Vec::new();
    for n in 0..4i64 {
        let mut t = plain("hash-a", &format!("t-{n}"));
        t["completed_at"] = serde_json::json!(
            ms(AT + n * 1000).to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
        );
        traces.push(t);
    }
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    for order in [
        TraceOrder::HeldOldestFirst,
        TraceOrder::HeldNewestFirst,
        TraceOrder::CompletedOldestFirst,
        TraceOrder::CompletedNewestFirst,
    ] {
        let f = SharedTracesFilter {
            order,
            completed_after: Some(ms(AT)),
            completed_through: Some(ms(AT + 1000)),
            ..Default::default()
        };
        assert_eq!(ids(&page(&h, &f).await), ["t-1"], "{order:?}");
        let f = SharedTracesFilter {
            order,
            held_from: Some(Utc::now() + chrono::Duration::days(1)),
            ..Default::default()
        };
        assert!(page(&h, &f).await.items.is_empty(), "{order:?}");
    }
}

/// 64 withdrawn rows of one trace id, then 30 more of it: the page finds the row that counts once.
#[tokio::test]
pub async fn withdrawn_rows_of_one_trace_id_cost_one_look_each() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let t = plain("hash-a", "t-same");
    let mut items = Vec::new();
    let mut statements = Vec::new();
    for n in 0..94usize {
        let mut blob = bare(t.clone());
        blob.extend(std::iter::repeat_n(b' ', n));
        let (s, b) = row_over(&a, &t, blob).await;
        statements.push(s.clone());
        items.push((s, b));
    }
    for chunk in items.chunks(47) {
        h.receive_and_persist(batch_raw(chunk).as_bytes(), &NullScrubber)
            .await
            .unwrap();
    }
    for s in statements.iter().take(64) {
        withdraw(&h, &a, s, &a.record_row).await;
    }
    let got = page(&h, &SharedTracesFilter::default()).await;
    let sums = got
        .items
        .iter()
        .filter(|i| matches!(i.read, SharedTraceRead::Summary(_)))
        .count();
    let reps = got
        .items
        .iter()
        .filter(|i| matches!(i.read, SharedTraceRead::Repeat { .. }))
        .count();
    assert_eq!((sums, reps), (1, 29), "{}", got.items.len());
    assert!(
        got.looks <= 94,
        "one look for each row at most: {}",
        got.looks
    );
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 1);
}

/// The first row of a trace id has no blob and never gets one: the same trace sent again is the one that counts.
#[tokio::test]
pub async fn the_first_row_that_can_be_read_counts() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let t = plain("hash-a", "t-twice");
    let b1 = bare(t.clone());
    let mut b2 = b1.clone();
    b2.push(b' ');
    let s1 = by_hand(&a, &t, &b1).await;
    h.put_edition2_statement(&s1, None).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (s2, b2) = row_over(&a, &t, b2).await;
    h.receive_and_persist(batch_raw(&[(s2, b2)]).as_bytes(), &NullScrubber)
        .await
        .unwrap();
    let got = page(&h, &SharedTracesFilter::default()).await;
    assert_eq!(got.items.len(), 2);
    let kinds: Vec<_> = got
        .items
        .iter()
        .map(|i| match &i.read {
            SharedTraceRead::Unread(u) => format!("{:?}", u.kind),
            SharedTraceRead::Summary(_) => "Summary".into(),
            SharedTraceRead::Repeat { .. } => "Repeat".into(),
        })
        .collect();
    assert_eq!(kinds, ["BlobNotHeld", "Summary"]);
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 1);
}

/// More rows wait than the index lists: the key that comes still proves them all.
#[tokio::test]
pub async fn a_key_proves_more_rows_than_the_list_holds() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[]).await;
    ciris_persist::ask::trace_rows::set_pending_limit_for_tests(2);
    let traces: Vec<_> = (0..5).map(|n| plain("hash-a", &format!("t-{n}"))).collect();
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 0);
    h.put_edition2_statement(&a.record, None).await.unwrap();
    // No rebuild: the list held two rows, the family is read again by the task in steps.
    h.shared_traces_ready().await.unwrap();
    let done = h.shared_traces_state(&sc()).await.unwrap();
    ciris_persist::ask::trace_rows::set_pending_limit_for_tests(0);
    assert!(done.ready && !done.may_lack, "{done:?}");
    assert_eq!(done.held, 5, "after the look again: {done:?}");
}

/// A trace row whose `author` is another identity cannot be held: the door refuses it
/// (`edition2_family_invalid`, `iss_not_in_role`, `src/federation/edition2/door.rs`, the role check of the
/// family), so no list can lose such a row. The index still keeps a row that cannot be presented on its
/// pending list (the host sees it as `proven: false`); no door lets one in today, so that is not tested.
#[tokio::test]
async fn a_row_that_cannot_be_presented_cannot_be_held() {
    use ciris_verify_core::cde::Value;
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x52, "shared-x").await;
    let h = holder(&[&a, &x]).await;
    let t = plain("hash-a", "t-author");
    let blob = bare(t.clone());
    let parsed: CompleteTrace = serde_json::from_value(t).unwrap();
    let mut payload = ciris_persist::ingest::trace_row_payload(&parsed, &blob, &a.iss).unwrap();
    let Value::Map(entries) = &mut payload else {
        panic!("a map");
    };
    for (k, v) in entries.iter_mut() {
        if matches!(k, Value::Text(k) if k == "author") {
            *v = Value::Text(x.iss.clone());
        }
    }
    let s = ciris_persist::federation::edition2::produce::sign_row(
        &a.signer,
        &a.iss,
        &a.iss,
        ciris_persist::ingest::TRACE_ROW_TYPE,
        ciris_persist::ingest::TRACE_FAMILY_ID,
        &payload,
    )
    .await
    .unwrap();
    let err = h.put_edition2_statement(&s, None).await.unwrap_err();
    assert!(format!("{err:?}").contains("iss_not_in_role"), "{err:?}");
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 0);
    assert!(h
        .rows_of_trace_for_host("t-author")
        .await
        .unwrap()
        .is_empty());
}

/// `moves` is the caller's own: rows it may not see do not move it, and a stranger's withdrawal moves nothing.
#[tokio::test]
pub async fn the_moves_number_is_of_what_the_caller_may_see() {
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x59, "stranger").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-open")]).await;
    receive(&h, &b).await;
    let own = scope_of(&h, &a.iss).await;
    let (open0, own0) = (
        h.shared_traces_state(&sc()).await.unwrap(),
        h.shared_traces_state(&own).await.unwrap(),
    );
    let (s, blob, _) = self_item(&a, "t-self").await;
    h.receive_and_persist(batch_raw(&[(s, blob)]).as_bytes(), &NullScrubber)
        .await
        .unwrap();
    let (open1, own1) = (
        h.shared_traces_state(&sc()).await.unwrap(),
        h.shared_traces_state(&own).await.unwrap(),
    );
    assert_eq!(
        open0.moves, open1.moves,
        "a self trace moves nothing for a stranger"
    );
    assert_ne!(own0.moves, own1.moves, "but it does for its owner");
    assert_eq!(open0.mark, open1.mark);
    // A withdrawal by somebody whose key is not held moves nothing.
    withdraw(&h, &x, &sealed[0].statement, &a.record_row).await;
    let open2 = h.shared_traces_state(&sc()).await.unwrap();
    assert_eq!(open1.moves, open2.moves);
    // A new build has a mark of its own.
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    h.shared_traces_ready().await.unwrap();
    let open3 = h.shared_traces_state(&sc()).await.unwrap();
    assert_ne!(open2.mark, open3.mark);
    assert!(open3.ready);
}

/// A withdrawal that waited on a row not held, and now counts, moves the state.
#[tokio::test]
pub async fn a_withdrawal_that_waited_moves_the_state() {
    let a = agent(0x51, "shared-a").await;
    let b = agent(0x52, "shared-b").await;
    let h = holder(&[&a]).await;
    let (batch, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-1")]).await;
    receive(&h, &batch).await;
    withdraw(&h, &a, &sealed[0].statement, &b.record_row).await;
    let got = page(&h, &SharedTracesFilter::default()).await;
    assert!(
        matches!(&got.items[0].read, SharedTraceRead::Unread(u) if u.kind == UnreadKind::WithdrawalWaits)
    );
    let before = h.shared_traces_state(&sc()).await.unwrap();
    h.put_edition2_statement(&b.record, None).await.unwrap();
    h.shared_traces_ready().await.unwrap();
    let after = h.shared_traces_state(&sc()).await.unwrap();
    assert_ne!(before.moves, after.moves);
}

/// The change log is lost while a row is withdrawn: no page serves the old index while the new one is built.
#[tokio::test]
pub async fn a_lost_log_drops_the_index_and_nothing_is_served_meanwhile() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (batch, sealed) =
        batch_of(&a.signer, &[plain("hash-a", "t-1"), plain("hash-a", "t-2")]).await;
    receive(&h, &batch).await;
    assert_eq!(
        page(&h, &SharedTracesFilter::default()).await.items.len(),
        2
    );
    on_arc!(h, d => ciris_persist::ask::trace_rows::break_log_for_tests(d).await);
    withdraw(&h, &a, &sealed[0].statement, &a.record_row).await;
    ciris_persist::ask::trace_rows::hold_build_for_tests(true);
    let f = SharedTracesFilter::default();
    let state = h.shared_traces_state(&sc()).await.unwrap();
    let during = h.shared_traces(&sc(), &f, None, 10).await;
    let host = h.rows_of_trace_for_host("t-1").await;
    let by_id = h
        .shared_trace(&sc(), &RowId::of_statement(&sealed[0].statement).unwrap())
        .await;
    ciris_persist::ask::trace_rows::hold_build_for_tests(false);
    assert!(!state.ready, "{state:?}");
    assert!(
        matches!(
            during,
            Err(ciris_persist::ask::trace_rows::TraceRowsError::Building { .. })
        ),
        "no page while the build runs: {during:?}"
    );
    assert!(matches!(
        host,
        Err(ciris_persist::ask::trace_rows::TraceRowsError::Building { .. })
    ));
    assert!(by_id.is_ok(), "one row by its id does not need the index");
    h.shared_traces_ready().await.unwrap();
    assert_eq!(ids(&page(&h, &f).await), ["t-2"]);
}

async fn proofs_kept(e: &Engine) -> usize {
    let rules = ciris_persist::ask::voice_gate::PROOF_RULES;
    on_arc!(e, d => ciris_persist::federation::FederationDirectory::voice_proofs(&**d, rules).await.expect("proofs").len())
}

/// The proofs a build runs are written down at its end: after a clean end of the node and a new open they are there.
#[tokio::test]
async fn the_proofs_of_a_build_are_there_after_a_reopen() {
    let home = tempfile::tempdir().expect("a folder");
    let address = format!("sqlite:///{}/node.db", home.path().display());
    let a = agent(0x51, "shared-a").await;
    let node = signer(0x77, "holder");
    let h = Engine::with_signer_pre_genesis(node.clone(), &address)
        .await
        .expect("engine");
    h.put_edition2_statement(&a.record, None)
        .await
        .expect("record");
    let traces: Vec<_> = (0..5).map(|n| plain("hash-a", &format!("t-{n}"))).collect();
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    let before = proofs_kept(&h).await;
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    h.shared_traces_ready().await.expect("built");
    let after = proofs_kept(&h).await;
    drop(h);
    let h = Engine::with_signer_pre_genesis(node, &address)
        .await
        .expect("engine again");
    let reopened = proofs_kept(&h).await;
    assert!(
        after > 0 && reopened > 0,
        "proofs: before the build {before}, after it {after}, after a reopen {reopened}"
    );
}

// ---- the same calls by chance on SQLite and on the new store, the answers kept as files -------------------------------------------------
//
// What differs on purpose between the two, and why: nothing in the answers below. Left out of them, because they cannot be the same: the
// row ids (the statements are signed anew each run), the times of first holding (each store's own clock), `mark`, `ready`,
// `classified`, `of`, `moves` (each build's own) and `looks` (a count of reads, not of what was answered). Every write step waits for
// the index (`shared_traces_ready`), so `Building` is never seen here: it is tested on its own.

#[cfg(feature = "ceg")]
#[path = "common/answers.rs"]
mod answers;

#[cfg(feature = "ceg")]
struct Chance(u64);

#[cfg(feature = "ceg")]
impl Chance {
    fn next(&mut self, below: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % below
    }
}

#[cfg(feature = "ceg")]
fn said<T>(
    r: Result<T, ciris_persist::ask::trace_rows::TraceRowsError>,
    f: impl Fn(T) -> serde_json::Value,
) -> serde_json::Value {
    match r {
        Ok(v) => f(v),
        Err(e) => {
            serde_json::json!({ "error": format!("{e:?}").split(|c: char| !c.is_alphanumeric()).next().unwrap_or("") })
        }
    }
}

#[cfg(feature = "ceg")]
fn item_said(
    i: &ciris_persist::ask::trace_rows::SharedTrace,
    who: &[(&str, &str)],
) -> serde_json::Value {
    let kind = match &i.read {
        SharedTraceRead::Summary(_) => "Summary".to_owned(),
        SharedTraceRead::Unread(u) => format!("{:?}", u.kind),
        SharedTraceRead::Repeat { .. } => "Repeat".to_owned(),
    };
    let agent = i
        .agent_identity_ref
        .as_deref()
        .and_then(|a| who.iter().find(|w| w.0 == a))
        .map(|w| w.1);
    serde_json::json!([
        i.trace_id,
        agent,
        kind,
        i.completed_at.map(|t| t.timestamp_millis())
    ])
}

#[cfg(feature = "ceg")]
async fn chance_run(seed: u64, steps: usize) {
    let home = tempfile::tempdir().expect("a folder");
    let at = home.path().display();
    let node = signer(0x77, "holder");
    let one = Engine::with_signer_pre_genesis(node.clone(), &format!("sqlite:///{at}/s.db"))
        .await
        .expect("first store"); // AT-THE-CUT
    let other = Engine::with_signer_pre_genesis(node, &format!("ceg://{at}/store"))
        .await
        .expect("the new store");
    let a = agent(0x51, "shared-a").await;
    let b = agent(0x52, "shared-b").await;
    let who = [(a.iss.as_str(), "a"), (b.iss.as_str(), "b")];
    for e in [&one, &other] {
        e.put_edition2_statement(&a.record, None)
            .await
            .expect("record");
        e.shared_traces_ready().await.expect("built");
    }
    let mut answers = answers::Answers::open("traces", seed, steps);
    let mut dice = Chance(seed);
    let mut sent: Vec<(String, usize, Vec<u8>)> = Vec::new();
    let mut b_known = false;
    let mut cursors: [Option<SharedTraceCursor>; 2] = [None, None];
    for n in 0..steps {
        let what: serde_json::Value;
        let (x, y): (serde_json::Value, serde_json::Value);
        match dice.next(10) {
            0..=3 => {
                let who_is = usize::try_from(dice.next(2)).unwrap();
                let id = format!("t-{n}");
                let ag = if who_is == 0 { &a } else { &b };
                let mut t = plain(if who_is == 0 { "hash-a" } else { "hash-b" }, &id);
                t["completed_at"] = serde_json::json!(ms(AT + i64::try_from(n).unwrap() * 1000)
                    .to_rfc3339_opts(chrono::SecondsFormat::Micros, true));
                let (batch, sealed) = batch_of(&ag.signer, &[t]).await;
                for e in [&one, &other] {
                    receive(e, &batch).await;
                    e.shared_traces_ready().await.expect("built");
                }
                sent.push((id.clone(), who_is, sealed[0].statement.clone()));
                what = serde_json::json!(["receive", id, who_is]);
                x = serde_json::json!("ok");
                y = x.clone();
            }
            4 if !sent.is_empty() => {
                let k = usize::try_from(dice.next(sent.len() as u64)).unwrap();
                let (id, who_is, statement) = sent[k].clone();
                let ag = if who_is == 0 { &a } else { &b };
                for e in [&one, &other] {
                    withdraw(e, ag, &statement, &ag.record_row).await;
                    e.shared_traces_ready().await.expect("built");
                }
                what = serde_json::json!(["withdraw", id]);
                x = serde_json::json!("ok");
                y = x.clone();
            }
            5 if !b_known => {
                b_known = true;
                for e in [&one, &other] {
                    e.put_edition2_statement(&b.record, None)
                        .await
                        .expect("record");
                    e.shared_traces_ready().await.expect("built");
                }
                what = serde_json::json!(["key of b"]);
                x = serde_json::json!("ok");
                y = x.clone();
            }
            6 | 7 => {
                let order = if dice.next(2) == 0 {
                    TraceOrder::CompletedOldestFirst
                } else {
                    TraceOrder::CompletedNewestFirst
                };
                let agent_f = match dice.next(3) {
                    0 => Some(a.iss.clone()),
                    1 => Some(b.iss.clone()),
                    _ => None,
                };
                let limit = usize::try_from(dice.next(5)).unwrap() + 1;
                let after = (dice.next(3) == 0)
                    .then(|| ms(AT + i64::try_from(dice.next(steps as u64)).unwrap() * 1000));
                let again = dice.next(2) == 0;
                let f = SharedTracesFilter {
                    order,
                    agent: agent_f.clone(),
                    completed_after: after,
                    ..Default::default()
                };
                let mut out = Vec::new();
                for (k, e) in [&one, &other].into_iter().enumerate() {
                    let cur = if again { cursors[k] } else { None };
                    let p = e.shared_traces(&sc(), &f, cur.as_ref(), limit).await;
                    if let Ok(pg) = &p {
                        cursors[k] = pg.next_cursor;
                    }
                    out.push(said(p, |p| {
                        serde_json::json!({
                            "items": p.items.iter().map(|i| item_said(i, &who)).collect::<Vec<_>>(),
                            "more": p.more, "looked_at": p.looked_at,
                        })
                    }));
                }
                what = serde_json::json!([
                    "page",
                    format!("{order:?}"),
                    agent_f
                        .as_deref()
                        .map(|s| who.iter().find(|w| w.0 == s).unwrap().1),
                    limit,
                    after.map(|t| t.timestamp_millis()),
                    again
                ]);
                (x, y) = (out[0].clone(), out[1].clone());
            }
            8 => {
                let mut out = Vec::new();
                for e in [&one, &other] {
                    out.push(said(
                        e.shared_traces_state(&sc()).await,
                        |s| serde_json::json!({ "held": s.held }),
                    ));
                }
                what = serde_json::json!(["state"]);
                (x, y) = (out[0].clone(), out[1].clone());
            }
            _ if !sent.is_empty() => {
                let k = usize::try_from(dice.next(sent.len() as u64)).unwrap();
                let (id, _, statement) = sent[k].clone();
                let row = RowId::of_statement(&statement).unwrap();
                let mut out = Vec::new();
                for e in [&one, &other] {
                    let rows = said(e.rows_of_trace(&sc(), &id).await, |r| {
                        serde_json::json!(r
                            .iter()
                            .map(|r| (
                                r.proven,
                                r.signer
                                    .as_deref()
                                    .and_then(|s| who.iter().find(|w| w.0 == s))
                                    .map(|w| w.1)
                            ))
                            .collect::<Vec<_>>())
                    });
                    let one_row = said(e.shared_trace(&sc(), &row).await, |r| match r {
                        Some(i) => item_said(&i, &who),
                        None => serde_json::json!(null),
                    });
                    out.push(serde_json::json!([rows, one_row]));
                }
                what = serde_json::json!(["rows of a trace", id]);
                (x, y) = (out[0].clone(), out[1].clone());
            }
            _ => {
                what = serde_json::json!(["nothing"]);
                x = serde_json::json!("ok");
                y = x.clone();
            }
        }
        assert_eq!(x, y, "seed {seed} step {n}: {what}"); // AT-THE-CUT
        answers.check(n, &what, &x, &y);
    }
    answers.finish();
}

/// Four seeds of 150 steps: SQLite's answers are in `tests/answers/traces/`; the new store is compared with them.
#[cfg(feature = "ceg")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_new_store_answers_as_the_files_of_sqlite_do() {
    if cfg!(feature = "ceg-under-test") && answers::recording() {
        panic!("record on a tree whose first store is SQLite");
    }
    for seed in [1u64, 2, 3, 4] {
        chance_run(seed, 150).await;
    }
}

// ---- the third review: a store's own index, failures told, tasks that die, callers that give up -----------------------------

/// An index belongs to the store it was built from: a new empty store opened where a dropped one was never answers for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
pub async fn an_index_never_outlives_its_store() {
    let a = agent(0x51, "shared-a").await;
    let mut wrong = Vec::new();
    for n in 0..24 {
        let h = holder(&[&a]).await;
        let traces: Vec<_> = (0..7).map(|k| plain("hash-a", &format!("t-{k}"))).collect();
        let (b, _) = batch_of(&a.signer, &traces).await;
        receive(&h, &b).await;
        assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 7);
        drop(h);
        // Another store where the first was, with as many rows and other trace ids: an index of the
        // first that was kept for it would list the first store's traces.
        let h = holder(&[&a]).await;
        let traces: Vec<_> = (0..7).map(|k| plain("hash-a", &format!("u-{k}"))).collect();
        let (b, _) = batch_of(&a.signer, &traces).await;
        receive(&h, &b).await;
        h.shared_traces_ready().await.unwrap();
        let got = page(&h, &SharedTracesFilter::default()).await;
        let listed = ids(&got);
        if listed.len() != 7 || listed.iter().any(|i| i.starts_with("t-")) {
            wrong.push((n, listed));
        }
        // The entry of the dropped store is gone: one store is kept, the open one.
        let kept = on_arc!(h, d => ciris_persist::ask::trace_rows::kept_for_tests(d).await);
        assert_eq!(kept.0, 1, "the entry of a dropped store is kept: {kept:?}");
    }
    assert!(
        wrong.is_empty(),
        "a store lists another store's traces: {wrong:?}"
    );
}

/// A caller that gives up (its future dropped at once) leaves no row out of the count.
#[tokio::test]
pub async fn a_caller_that_gives_up_leaves_nothing_out() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[]).await;
    ciris_persist::ask::trace_rows::set_pending_limit_for_tests(2);
    let traces: Vec<_> = (0..6).map(|n| plain("hash-a", &format!("t-{n}"))).collect();
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 0);
    h.put_edition2_statement(&a.record, None).await.unwrap();
    for _ in 0..40 {
        let _ = tokio::time::timeout(
            std::time::Duration::from_micros(200),
            h.shared_traces_state(&sc()),
        )
        .await;
    }
    h.shared_traces_ready().await.unwrap();
    let s = h.shared_traces_state(&sc()).await.unwrap();
    ciris_persist::ask::trace_rows::set_pending_limit_for_tests(0);
    assert!(s.ready && !s.may_lack, "{s:?}");
    assert_eq!(s.held, 6, "{s:?}");
}

/// The task of a build dies (its runtime ends): the next call starts a build, and is not told `Building` for good.
#[tokio::test]
pub async fn a_build_whose_task_dies_is_started_again() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, _) = batch_of(&a.signer, &[plain("hash-a", "t-1")]).await;
    receive(&h, &b).await;
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    ciris_persist::ask::trace_rows::hold_build_for_tests(true);
    // A runtime that starts the build and is shut down with the build still held (dropped on a thread
    // of its own: a runtime cannot be dropped inside another).
    let h2 = h.clone();
    std::thread::spawn(move || {
        let other = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        other.block_on(async { h2.warm_shared_traces() });
        drop(other);
    })
    .join()
    .unwrap();
    ciris_persist::ask::trace_rows::hold_build_for_tests(false);
    let got =
        tokio::time::timeout(std::time::Duration::from_secs(10), h.shared_traces_ready()).await;
    assert!(matches!(got, Ok(Ok(()))), "{got:?}");
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 1);
}

/// `warm` on an index that is built and current does nothing: the same `mark`.
#[tokio::test]
pub async fn warm_on_a_built_index_builds_nothing() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let before = h.shared_traces_state(&sc()).await.unwrap();
    h.warm_shared_traces();
    let after = h.shared_traces_state(&sc()).await.unwrap();
    assert!(after.ready, "{after:?}");
    assert_eq!(before.mark, after.mark);
}

/// A build that fails is told: no old count, no `ready: true`, and the wait ends with the failure.
#[cfg(feature = "ceg")]
#[tokio::test]
pub async fn a_build_that_fails_is_told() {
    let home = tempfile::tempdir().expect("a folder");
    let a = agent(0x51, "shared-a").await;
    let h = Engine::with_signer_pre_genesis(
        signer(0x77, "holder"),
        &format!("ceg://{}/store", home.path().display()),
    )
    .await
    .unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    let traces: Vec<_> = (0..4).map(|k| plain("hash-a", &format!("t-{k}"))).collect();
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    h.shared_traces_ready().await.unwrap();
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 4);
    let ciris_persist::BackendDispatch::Ceg(c) = h.backend() else {
        return;
    };
    on_arc!(h, d => ciris_persist::ask::trace_rows::break_log_for_tests(d).await);
    c.for_tests().fails("edition2_rows_of_family");
    let mut lies = 0;
    for _ in 0..40 {
        if let Ok(s) = h.shared_traces_state(&sc()).await {
            if s.ready || s.held == 4 {
                lies += 1;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert_eq!(lies, 0, "a state gave the old count or said ready");
    let ended =
        tokio::time::timeout(std::time::Duration::from_secs(3), h.shared_traces_ready()).await;
    assert!(
        matches!(ended, Ok(Err(_))),
        "the wait ends with the failure: {ended:?}"
    );
    c.for_tests().works_again();
    let again = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if h.shared_traces_ready().await.is_ok() {
                break;
            }
        }
    })
    .await;
    assert!(again.is_ok());
    assert_eq!(h.shared_traces_state(&sc()).await.unwrap().held, 4);
}

/// Every blob read fails: the page is a list of `StoreReadFailed`, and no error.
#[cfg(feature = "ceg")]
#[tokio::test]
async fn a_page_of_failed_blob_reads_is_a_list_of_unread_rows() {
    let home = tempfile::tempdir().expect("a folder");
    let a = agent(0x51, "shared-a").await;
    let h = Engine::with_signer_pre_genesis(
        signer(0x77, "holder"),
        &format!("ceg://{}/store", home.path().display()),
    )
    .await
    .unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    let traces: Vec<_> = (0..3).map(|k| plain("hash-a", &format!("t-{k}"))).collect();
    let (b, _) = batch_of(&a.signer, &traces).await;
    receive(&h, &b).await;
    h.shared_traces_ready().await.unwrap();
    let ciris_persist::BackendDispatch::Ceg(c) = h.backend() else {
        return;
    };
    c.for_tests().fails("get_blob");
    let got = page(&h, &SharedTracesFilter::default()).await;
    c.for_tests().works_again();
    let kinds: Vec<_> = got
        .items
        .iter()
        .map(|i| match &i.read {
            SharedTraceRead::Unread(u) => u.kind,
            _ => UnreadKind::RowMalformed,
        })
        .collect();
    assert_eq!(kinds, [UnreadKind::StoreReadFailed; 3]);
    assert_eq!(
        page(&h, &SharedTracesFilter::default()).await.items.len(),
        3
    );
}
