#![allow(unused)]
#![cfg(all(feature = "sqlite", feature = "scrub"))]

use ciris_persist::federation::steward_purge::{PurgeExecution, PurgePlane, PurgeTombstone};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::trace_rows::{
    planted, SharedTraceCursor, SharedTraceRead, SharedTracesFilter, SharedTracesPage, TraceOrder,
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

#[path = "common/agent_scene.rs"]
mod agent_scene;
#[path = "common/erase_scene.rs"]
mod erase_scene;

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

fn show(what: &str, p: &SharedTracesPage) {
    let (mut s, mut r, mut u) = (0, 0, vec![]);
    for i in &p.items {
        match &i.read {
            SharedTraceRead::Summary(_) => s += 1,
            SharedTraceRead::Repeat { .. } => r += 1,
            SharedTraceRead::Unread(x) => u.push(x.kind),
        }
    }
    eprintln!(
        "RV {what}: {} items, {s} summaries, {r} repeats, unread {u:?}, looked_at {} more {}",
        p.items.len(),
        p.looked_at,
        p.more
    );
}
fn all() -> SharedTracesFilter {
    SharedTracesFilter::default()
}
async fn withdraw(a: &Agent, h: &Engine, st: &[u8]) {
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).unwrap();
    let d = ciris_persist::ask::produce::claim_withdraw(
        &pen,
        st,
        Some(&a.record_row.0),
        u64::try_from(AT).unwrap() + 1000,
    )
    .unwrap();
    h.put_edition2_statement(&a.engine.sign_draft(&d).await.unwrap(), None)
        .await
        .unwrap();
}

/// 64 withdrawn rows of one trace id, then more rows of it.
#[tokio::test]
async fn rw_repeats_behind_64_dead() {
    let a = agent(0x51, "shared-a").await;
    for dead in [10usize, 64] {
        let h = holder(&[&a]).await;
        let t = plain("hash-a", "t-again");
        let mut b = bare(t.clone());
        for _ in 0..dead {
            b.push(b' ');
            let (s, b) = row_over(&a, &t, b.clone()).await;
            receive(&h, &batch_raw(&[(s.clone(), b)])).await;
            withdraw(&a, &h, &s).await;
        }
        for _ in 0..30 {
            b.push(b' ');
            let x = row_over(&a, &t, b.clone()).await;
            receive(&h, &batch_raw(&[x])).await;
        }
        h.shared_traces_state(&sc()).await.unwrap();
        let t0 = Instant::now();
        let p = page(&h, &all()).await;
        show(
            &format!(
                "{dead} withdrawn then 30 more of one trace id, page took {:?}",
                t0.elapsed()
            ),
            &p,
        );
        eprintln!(
            "RV   held {}",
            h.shared_traces_state(&sc()).await.unwrap().held
        );
    }
}

/// The first row never gets its blob; the agent sends the trace again.
#[tokio::test]
async fn rw_first_without_blob() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let t = plain("hash-a", "t-again");
    let b = bare(t.clone());
    let mut b2 = b.clone();
    b2.push(b' ');
    let one = row_over(&a, &t, b).await;
    let two = row_over(&a, &t, b2).await;
    h.put_edition2_statement(&one.0, None).await.unwrap();
    receive(&h, &batch_raw(&[two])).await;
    show(
        "first without its blob, second whole",
        &page(&h, &all()).await,
    );
}

/// What `moves` tells one who may not see.
#[tokio::test]
async fn rw_moves_tell() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, _) = batch_of(&a.signer, &[plain("hash-a", "t-open")]).await;
    receive(&h, &b).await;
    eprintln!(
        "RV anybody: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
    for n in 0..5 {
        let (s, b, _) = self_item(&a, &format!("t-hidden-{n}")).await;
        receive(&h, &batch_raw(&[(s, b)])).await;
        eprintln!(
            "RV anybody, after a self row: {:?}",
            h.shared_traces_state(&sc()).await.unwrap()
        );
    }
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    eprintln!(
        "RV anybody, after a restart: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
    // a withdrawal by somebody whose key is not held
    let x = agent(0x59, "stranger").await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-target")]).await;
    receive(&h, &b).await;
    let s0 = h.shared_traces_state(&sc()).await.unwrap().moves;
    withdraw(&x, &h, &sealed[0].statement).await;
    let s1 = h.shared_traces_state(&sc()).await.unwrap().moves;
    eprintln!(
        "RV a stranger's unproven withdrawal: moves {s0} -> {s1}, page {}",
        page(&h, &all()).await.items.len()
    );
}

/// A caller that gives up while the index is first built.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rw_build() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    for c in 0..20 {
        let t: Vec<_> = (0..100)
            .map(|n| plain("hash-a", &format!("t-{c}-{n}")))
            .collect();
        let (b, _) = batch_of(&a.signer, &t).await;
        receive(&h, &b).await;
    }
    let mut whole = std::time::Duration::ZERO;
    for _ in 0..3 {
        ciris_persist::ask::trace_rows::forget_kept_for_tests();
        let t0 = Instant::now();
        h.shared_traces_state(&sc()).await.unwrap();
        whole = t0.elapsed();
        eprintln!("RV build of 2000 rows: {whole:?}");
    }
    let t0 = Instant::now();
    h.shared_traces_state(&sc()).await.unwrap();
    eprintln!("RV warm state: {:?}", t0.elapsed());
    // a cold store: another process has no proofs in memory; the nearest here is another engine, see rw_build_cold
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    let who = sc();
    let begin = Instant::now();
    let mut done = false;
    for _ in 0..12 {
        if tokio::time::timeout(whole / 2, h.shared_traces_state(&who))
            .await
            .is_ok()
        {
            done = true;
            break;
        }
    }
    eprintln!(
        "RV twelve callers that wait half of a build each: answered {done}, in {:?}",
        begin.elapsed()
    );
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    let f = all();
    let t0 = Instant::now();
    let (x, y) = tokio::join!(
        async {
            h.shared_traces_state(&who).await.unwrap();
            t0.elapsed()
        },
        async {
            tokio::task::yield_now().await;
            h.shared_traces(&who, &f, None, 1).await.unwrap();
            t0.elapsed()
        }
    );
    eprintln!("RV builder {x:?}, a page beside it {y:?}");
    let t0 = Instant::now();
    let p = h.shared_traces(&who, &f, None, 1000).await.unwrap();
    show(&format!("a page of 1000, took {:?}", t0.elapsed()), &p);
}

/// Rows that prove nothing: the bound on them, and what a key record costs.
#[tokio::test]
async fn rw_unproven() {
    use std::sync::atomic::Ordering::Relaxed;
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x59, "stranger").await;
    let k = agent(0x5a, "another").await;
    let h = holder(&[]).await;
    let junk: Vec<_> = (0..500)
        .map(|n| plain("hash-x", &format!("j-{n}")))
        .collect();
    for c in junk.chunks(100) {
        let (b, _) = batch_of(&x.signer, c).await;
        receive(&h, &b).await;
    }
    h.shared_traces_state(&sc()).await.unwrap();
    h.put_edition2_statement(&k.record, None).await.unwrap();
    let t0 = Instant::now();
    h.shared_traces_state(&sc()).await.unwrap();
    eprintln!(
        "RV one key record with 500 unproven rows held: the next state took {:?}",
        t0.elapsed()
    );
    // the bound, lowered from 10,000 to 500 for this scene
    ciris_persist::ask::trace_rows::UNPROVEN_CAP.store(500, Relaxed);
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    h.shared_traces_state(&sc()).await.unwrap();
    let (b, _) = batch_of(&a.signer, &[plain("hash-a", "t-true")]).await;
    receive(&h, &b).await;
    h.shared_traces_state(&sc()).await.unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    eprintln!(
        "RV full of a stranger's rows, a true trace, then its key: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
    ciris_persist::ask::trace_rows::UNPROVEN_CAP.store(10_000, Relaxed);
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    eprintln!(
        "RV the same after a restart: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
}

/// A trace signed by a further key of the agent comes before the row that adds the key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rw_further_key_later() {
    let w = agent_scene::world().await;
    let s = &w.n1.engine;
    w.settle(s).await;
    let key = signer(0x17, "further");
    let (_, me) = signer_identity(&key).await.unwrap();
    assert_eq!(me, w.a2.pen.iss, "the scene's further key");
    let t = plain("hash-a", "t-further");
    let blob = bare(t.clone());
    let parsed: CompleteTrace = serde_json::from_value(t).unwrap();
    let iss = w.a.pen.iss.clone();
    let payload = ciris_persist::ingest::trace_row_payload(&parsed, &blob, &iss).unwrap();
    let st = ciris_persist::federation::edition2::produce::sign_row(
        &key,
        &iss,
        &iss,
        ciris_persist::ingest::TRACE_ROW_TYPE,
        ciris_persist::ingest::TRACE_FAMILY_ID,
        &payload,
    )
    .await
    .unwrap();
    eprintln!(
        "RV further key, trace first: {:?}",
        s.receive_and_persist(batch_raw(&[(st.clone(), blob)]).as_bytes(), &NullScrubber)
            .await
            .map(|_| ())
    );
    eprintln!(
        "RV   state {:?}",
        s.shared_traces_state(&sc()).await.unwrap()
    );
    let occ = w.added(s).await;
    agent_scene::hold(s, &occ).await;
    eprintln!(
        "RV   the key is added: state {:?}",
        s.shared_traces_state(&sc()).await.unwrap()
    );
    show("  page", &page(s, &all()).await);
    let one = s
        .shared_trace(&sc(), &RowId::of_statement(&st).unwrap())
        .await
        .unwrap();
    eprintln!(
        "RV   asked by its id: summary {:?}",
        one.map(|o| matches!(o.read, SharedTraceRead::Summary(_)))
    );
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    eprintln!(
        "RV   after a restart: state {:?}",
        s.shared_traces_state(&sc()).await.unwrap()
    );
}

/// A withdrawal that waits, and then what it waits for comes.
#[tokio::test]
async fn rw_withdrawal_ripens() {
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x52, "shared-x").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-1"), plain("hash-a", "t-2")]).await;
    receive(&h, &b).await;
    let (_, other) = batch_of(&a.signer, &[plain("hash-a", "t-0")]).await;
    let on = RowId::of_statement(&x.record).unwrap();
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).unwrap();
    let d = ciris_persist::ask::produce::claim_withdraw(
        &pen,
        &sealed[0].statement,
        Some(&on.0),
        u64::try_from(AT).unwrap() + 1000,
    )
    .unwrap();
    h.put_edition2_statement(&a.engine.sign_draft(&d).await.unwrap(), None)
        .await
        .unwrap();
    show("withdrawal waits", &page(&h, &all()).await);
    let s0 = h.shared_traces_state(&sc()).await.unwrap();
    h.put_edition2_statement(&x.record, None).await.unwrap();
    show("what it waits for came", &page(&h, &all()).await);
    eprintln!(
        "RV state moved: {}",
        s0 != h.shared_traces_state(&sc()).await.unwrap()
    );
}

/// An erasure after readers at once; a long number; many withdrawn.
#[tokio::test]
async fn rw_old_points() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(
        &a.signer,
        &[plain("hash-a", "t-keep"), plain("hash-a", "t-erased")],
    )
    .await;
    receive(&h, &b).await;
    let who = sc();
    let _ = tokio::join!(
        h.shared_traces_state(&who),
        h.shared_traces_state(&who),
        h.shared_traces_state(&who)
    );
    withdraw(&a, &h, &sealed[1].statement).await;
    let row = RowId::of_statement(&sealed[1].statement).unwrap();
    eprintln!(
        "RV erased {}",
        h.federation_directory()
            .drop_erased_row(&row, &row, "a stub")
            .await
            .unwrap()
    );
    h.shared_traces_state(&who).await.unwrap();
    eprintln!(
        "RV kept (stores, rows, unproven): {:?}",
        on!(h, d => ciris_persist::ask::trace_rows::kept_for_tests(d).await)
    );
    let h = holder(&[&a]).await;
    let t = trace_with(
        "hash-a",
        "t-long",
        "federation",
        vec![comp(
            ComponentType::Rationale,
            ReasoningEventType::DmaResults,
            AT,
            serde_json::json!({"attempt_index":0,"csdma_plausibility_score": format!("{}x", "1".repeat(1_000_000))}),
        )],
    );
    let x = row_over(&a, &t, bare(t.clone())).await;
    receive(&h, &batch_raw(&[x])).await;
    let t0 = Instant::now();
    let p = page(&h, &all()).await;
    show(&format!("a number of 1 MB, {:?}", t0.elapsed()), &p);
    let h = holder(&[&a]).await;
    for c in 0..8 {
        let t: Vec<_> = (0..50)
            .map(|n| plain("hash-a", &format!("t-{c}-{n}")))
            .collect();
        let (b, sealed) = batch_of(&a.signer, &t).await;
        receive(&h, &b).await;
        for s in &sealed {
            withdraw(&a, &h, &s.statement).await;
        }
    }
    h.shared_traces_state(&who).await.unwrap();
    let t0 = Instant::now();
    let p = h.shared_traces(&who, &all(), None, 1).await.unwrap();
    show(&format!("400 withdrawn, limit 1, {:?}", t0.elapsed()), &p);
}

/// A window of one kind under an order of the other kind.
#[tokio::test]
async fn rx_window_of_the_other_order() {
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
    ] {
        let f = SharedTracesFilter {
            order,
            completed_after: Some(ms(AT)),
            completed_through: Some(ms(AT + 1000)),
            ..all()
        };
        eprintln!(
            "RV completed in (0 s, 1 s], order {order:?}: {:?}",
            ids(&page(&h, &f).await)
        );
        let f = SharedTracesFilter {
            order,
            held_from: Some(Utc::now() + chrono::Duration::days(1)),
            ..all()
        };
        eprintln!(
            "RV held from tomorrow on, order {order:?}: {:?}",
            ids(&page(&h, &f).await)
        );
    }
}

/// The first build of a store that has just been opened from disk, in its parts.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rx_cold() {
    let a = agent(0x51, "shared-a").await;
    for rows in [500usize, 1000, 2000] {
        let home = tempfile::tempdir().unwrap();
        let at = home.path().join("node");
        #[cfg(feature = "ceg-under-test")]
        let dsn = format!("ceg://{}", at.display());
        #[cfg(not(feature = "ceg-under-test"))]
        let dsn = format!("sqlite:///{}", at.display());
        let open = || async {
            Engine::with_signer_pre_genesis(signer(0x77, "holder"), &dsn)
                .await
                .expect("engine")
        };
        let h = open().await;
        h.put_edition2_statement(&a.record, None).await.unwrap();
        for c in 0..rows / 100 {
            let t: Vec<_> = (0..100)
                .map(|n| plain("hash-a", &format!("t-{c}-{n}")))
                .collect();
            let (b, _) = batch_of(&a.signer, &t).await;
            receive(&h, &b).await;
        }
        drop(h);
        for run in 1..=3 {
            ciris_persist::ask::trace_rows::forget_kept_for_tests();
            let t0 = Instant::now();
            let h = open().await;
            let opened = t0.elapsed();
            let d = h.federation_directory();
            let t0 = Instant::now();
            let fam = d
                .edition2_rows_of_family(ciris_persist::ingest::TRACE_FAMILY_ID)
                .await
                .unwrap();
            let family = t0.elapsed();
            let t0 = Instant::now();
            for id in &fam {
                d.edition2_voices(id).await.unwrap();
                d.edition2_first_held_us(id).await.unwrap();
            }
            let reads = t0.elapsed();
            let t0 = Instant::now();
            ciris_persist::ask::rows::load_row(d.as_ref(), &fam[0])
                .await
                .unwrap();
            let first = t0.elapsed();
            let t0 = Instant::now();
            for id in &fam {
                ciris_persist::ask::rows::load_row(d.as_ref(), id)
                    .await
                    .unwrap();
            }
            let loads = t0.elapsed();
            let t0 = Instant::now();
            h.shared_traces_state(&sc()).await.unwrap();
            eprintln!("RV {rows} rows, opening {run}: open {opened:?}, family {family:?}, statements and instants {reads:?}, first load {first:?}, all loads {loads:?}, then the index {:?}", t0.elapsed());
            drop(d);
            drop(h);
        }
        // the index alone after one more opening
        ciris_persist::ask::trace_rows::forget_kept_for_tests();
        let h = open().await;
        let t0 = Instant::now();
        h.shared_traces_state(&sc()).await.unwrap();
        eprintln!(
            "RV {rows} rows, opening 4, the index at once: {:?}",
            t0.elapsed()
        );
    }
}

/// `moves` after a rebuild that a caller gave up on.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rx_moves_go_back() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let mut sealed = vec![];
    for c in 0..5 {
        let t: Vec<_> = (0..100)
            .map(|n| plain("hash-a", &format!("t-{c}-{n}")))
            .collect();
        let (b, s) = batch_of(&a.signer, &t).await;
        receive(&h, &b).await;
        sealed.extend(s);
    }
    h.shared_traces_state(&sc()).await.unwrap();
    for s in sealed.iter().take(3) {
        withdraw(&a, &h, &s.statement).await;
    }
    eprintln!(
        "RV before: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
    on!(h, d => ciris_persist::ask::trace_rows::break_log_for_tests(d).await);
    let who = sc();
    let gave_up = tokio::time::timeout(
        std::time::Duration::from_millis(5),
        h.shared_traces_state(&who),
    )
    .await
    .is_err();
    eprintln!(
        "RV gave up {gave_up}, then: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
}

/// How long an answer takes beside rows the caller may not see.
#[tokio::test]
async fn rx_hidden_rows_time() {
    let a = agent(0x51, "shared-a").await;
    for hidden in [0usize, 500, 2000] {
        let h = holder(&[&a]).await;
        let (b, _) = batch_of(&a.signer, &[plain("hash-a", "t-open")]).await;
        receive(&h, &b).await;
        for c in 0..hidden / 50 {
            let mut items = vec![];
            for n in 0..50 {
                let (s, b, _) = self_item(&a, &format!("h-{c}-{n}")).await;
                items.push((s, b));
            }
            receive(&h, &batch_raw(&items)).await;
        }
        page(&h, &all()).await;
        let mut took: Vec<_> = vec![];
        for _ in 0..50 {
            let t0 = Instant::now();
            let p = page(&h, &all()).await;
            took.push(t0.elapsed());
            assert_eq!(p.looked_at, 1);
        }
        took.sort();
        eprintln!(
            "RV {hidden} hidden rows: a page of anybody, median {:?}, least {:?}",
            took[25], took[0]
        );
    }
}
