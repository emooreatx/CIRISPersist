#![allow(unused)]
#![cfg(all(feature = "sqlite", feature = "scrub"))]

use std::sync::Arc;
use std::time::Instant;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::trace_rows::{
    SharedTraceRead, SharedTracesFilter, SharedTracesPage, UnreadKind,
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

async fn page(engine: &Engine, filter: &SharedTracesFilter) -> SharedTracesPage {
    engine
        .shared_traces(filter, None, 1000)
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

use ciris_persist::ask::trace_rows::{kept_for_review, SharedTraceCursor};
use ciris_persist::federation::at_rest_cascade as arc;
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
    serde_json::json!({"events": ev, "batch_timestamp":"1970-01-01T00:25:00+00:00","consent_timestamp":"1970-01-01T00:00:00+00:00",
        "trace_level":"generic","trace_schema_version":"2.7.0"}).to_string()
}

fn say(what: &str, p: &SharedTracesPage) {
    for i in &p.items {
        let r = match &i.read {
            SharedTraceRead::Summary(s) => format!(
                "SUMMARY action={:?} task={:?} thought={}",
                s.selected_action, s.task_id, s.thought_id
            ),
            SharedTraceRead::Unread(u) => format!("UNREAD {:?} {}", u.kind, u.reason),
        };
        eprintln!(
            "RV {what}: {:?} agent={:?} {r}",
            i.trace_id,
            i.agent_identity_ref.is_some()
        );
    }
    eprintln!(
        "RV {what}: {} items, next {}",
        p.items.len(),
        p.next_cursor.is_some()
    );
}

/// Audience: a community trace (plain) and a self trace whose blob this node has a key for.
#[tokio::test]
async fn rv_audience() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let one = |id: &str, scope: &str| {
        trace_with(
            "hash-a",
            id,
            scope,
            vec![comp(
                ComponentType::Action,
                ReasoningEventType::ActionResult,
                AT,
                serde_json::json!({"attempt_index":0,"action_executed":"speak"}),
            )],
        )
    };
    // community
    let mut t = one("t-room", "community");
    t["cohort_target_id"] = serde_json::json!(format!(
        "group-{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([5u8; 32])
    ));
    let b = bare(t.clone());
    let s = by_hand(&a, &t, &b).await;
    let got = h
        .receive_and_persist(
            batch_raw(&[(s.clone(), b.clone())]).as_bytes(),
            &NullScrubber,
        )
        .await;
    eprintln!("RV community receive: {got:?}");
    say("community", &page(&h, &SharedTracesFilter::default()).await);
    // self, sealed, with the node's own grant
    let t = one("t-self", "self");
    let dek = arc::fresh_dek().unwrap();
    let env = arc::seal(&dek, &bare(t.clone()), None).unwrap().to_bytes();
    let s = by_hand(&a, &t, &env).await;
    let got = h
        .receive_and_persist(batch_raw(&[(s, env.clone())]).as_bytes(), &NullScrubber)
        .await;
    eprintln!("RV self receive: {got:?}");
    let sha: [u8; 32] = Sha256::digest(&env).into();
    on!(h, d => {
        let m = d.load_or_init_content_master().await.unwrap();
        let w = arc::wrap_dek_for_persist(&m, &dek).unwrap();
        d.put_at_rest_grant(&sha, arc::PERSIST_SELF_RECIPIENT, arc::WRAP_ALGORITHM_CONTENT_MASTER, &w, "self").await.unwrap();
    });
    say("self", &page(&h, &SharedTracesFilter::default()).await);
    say("both", &page(&h, &SharedTracesFilter::default()).await);
    #[cfg(not(feature = "ceg-under-test"))]
    {
        let ids: Vec<_> = from_trace_events(&h, "hash-a")
            .await
            .iter()
            .map(|s| s["trace_id"].clone())
            .collect();
        eprintln!("RV the old read, Unauthenticated: {ids:?}");
    }
}

/// A score that is a long text.
#[tokio::test]
async fn rv_long_number() {
    let a = agent(0x51, "shared-a").await;
    for n in [20_000usize, 40_000, 80_000, 160_000] {
        let h = holder(&[&a]).await;
        let t = trace_with(
            "hash-a",
            "t-long",
            "federation",
            vec![
                comp(
                    ComponentType::Rationale,
                    ReasoningEventType::DmaResults,
                    AT,
                    serde_json::json!({"attempt_index":0,"csdma_plausibility_score": format!("{}x", "1".repeat(n))}),
                ),
                comp(
                    ComponentType::Action,
                    ReasoningEventType::ActionResult,
                    AT,
                    serde_json::json!({"attempt_index":0,"action_executed":"speak"}),
                ),
            ],
        );
        let b = bare(t.clone());
        let s = by_hand(&a, &t, &b).await;
        let got = h
            .receive_and_persist(batch_raw(&[(s, b.clone())]).as_bytes(), &NullScrubber)
            .await;
        if n == 20_000 {
            eprintln!("RV long receive: {got:?}");
        }
        let t0 = Instant::now();
        let p = page(&h, &SharedTracesFilter::default()).await;
        eprintln!(
            "RV long n={n} blob={} page took {:?}",
            b.len(),
            t0.elapsed()
        );
        if n == 20_000 {
            say("long", &p);
        }
    }
}

/// Many components in one body.
#[tokio::test]
async fn rv_many_components() {
    let a = agent(0x51, "shared-a").await;
    for n in [1_000usize, 5_000, 50_000] {
        let h = holder(&[&a]).await;
        let t = trace_with(
            "hash-a",
            "t-many",
            "federation",
            (0..n)
                .map(|i| {
                    comp(
                        ComponentType::Action,
                        ReasoningEventType::ActionResult,
                        AT,
                        serde_json::json!({"attempt_index": i}),
                    )
                })
                .collect(),
        );
        let b = bare(t.clone());
        let s = by_hand(&a, &t, &b).await;
        let got = h
            .receive_and_persist(batch_raw(&[(s, b.clone())]).as_bytes(), &NullScrubber)
            .await
            .map(|_| ())
            .map_err(|e| format!("{e:?}").chars().take(200).collect::<String>());
        let t0 = Instant::now();
        let p = page(&h, &SharedTracesFilter::default()).await;
        eprintln!(
            "RV many n={n} taken={got:?} blob={} page took {:?} items {}",
            b.len(),
            t0.elapsed(),
            p.items.len()
        );
    }
}

/// A page of one row behind withdrawn ones; a page of one agent.
#[tokio::test]
async fn rv_withdrawn_and_agent_page() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).unwrap();
    let mut done = 0;
    for upto in [100usize, 400] {
        let traces: Vec<_> = (done..upto)
            .map(|n| plain("hash-a", &format!("t-{n:04}")))
            .collect();
        for c in traces.chunks(50) {
            let (batch, sealed) = batch_of(&a.signer, c).await;
            receive(&h, &batch).await;
            for s in &sealed {
                let d = ciris_persist::ask::produce::claim_withdraw(
                    &pen,
                    &s.statement,
                    Some(&a.record_row.0),
                    u64::try_from(AT).unwrap() + 1000,
                )
                .unwrap();
                h.put_edition2_statement(&a.engine.sign_draft(&d).await.unwrap(), None)
                    .await
                    .unwrap();
            }
        }
        done = upto;
        h.shared_traces_state().await.unwrap();
        let t0 = Instant::now();
        let p = h
            .shared_traces(&SharedTracesFilter::default(), None, 1)
            .await
            .unwrap();
        eprintln!(
            "RV withdrawn {upto}: limit 1 took {:?}, items {} next {}",
            t0.elapsed(),
            p.items.len(),
            p.next_cursor.is_some()
        );
    }
    let h = holder(&[&a]).await;
    let mut done = 0;
    for upto in [200usize, 2000] {
        let traces: Vec<_> = (done..upto)
            .map(|n| plain("hash-a", &format!("g-{n:04}")))
            .collect();
        for c in traces.chunks(100) {
            let (b, _) = batch_of(&a.signer, c).await;
            receive(&h, &b).await;
        }
        done = upto;
        h.shared_traces_state().await.unwrap();
        for who in [None, Some(a.iss.clone())] {
            let f = SharedTracesFilter {
                agent: who.clone(),
                ..Default::default()
            };
            h.shared_traces(&f, None, 1).await.unwrap();
            let t0 = Instant::now();
            for _ in 0..5 {
                h.shared_traces(&f, None, 1).await.unwrap();
            }
            eprintln!(
                "RV agent page, {upto} rows, agent filter {}: limit 1 took {:?}",
                who.is_some(),
                t0.elapsed() / 5
            );
        }
    }
}

/// Somebody whose key record is not held sends rows.
#[tokio::test]
async fn rv_stranger() {
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x59, "stranger").await;
    let h = holder(&[&a]).await;
    let (b, _) = batch_of(&a.signer, &[plain("hash-a", "t-mine")]).await;
    receive(&h, &b).await;
    let before = h.shared_traces_state().await.unwrap();
    let (b, sealed) = batch_of(
        &x.signer,
        &[plain("hash-a", "t-mine"), plain("hash-a", "t-x")],
    )
    .await;
    let got = h.receive_and_persist(b.as_bytes(), &NullScrubber).await;
    eprintln!("RV stranger batch: {got:?}");
    for s in &sealed {
        eprintln!(
            "RV stranger put: {:?}",
            h.put_edition2_statement(&s.statement, None)
                .await
                .map(|_| ())
        );
    }
    let after = h.shared_traces_state().await.unwrap();
    eprintln!("RV stranger state {before:?} -> {after:?}");
    say("stranger", &page(&h, &SharedTracesFilter::default()).await);
    say(
        "stranger, asked by its ref",
        &page(
            &h,
            &SharedTracesFilter {
                agent: Some(x.iss.clone()),
                ..Default::default()
            },
        )
        .await,
    );
    eprintln!(
        "RV stranger rows_of_trace(t-mine): {} rows",
        h.rows_of_trace("t-mine").await.unwrap().len()
    );
    // their key comes: nothing in the state says so
    h.put_edition2_statement(&x.record, None).await.unwrap();
    eprintln!(
        "RV stranger key held: state {:?}",
        h.shared_traces_state().await.unwrap()
    );
    say(
        "stranger, key held",
        &page(&h, &SharedTracesFilter::default()).await,
    );
}

/// One trace shared as two rows: how many summaries, here and from the table.
#[tokio::test]
async fn rv_one_trace_twice() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let t = plain("hash-a", "t-twice");
    let b1 = bare(t.clone());
    let mut b2 = b1.clone();
    b2.push(b' ');
    let mut b3 = b2.clone();
    b3.push(b' ');
    let mut items = vec![];
    for b in [b1, b2, b3] {
        items.push((by_hand(&a, &t, &b).await, b));
    }
    let got = h
        .receive_and_persist(batch_raw(&items).as_bytes(), &NullScrubber)
        .await;
    eprintln!("RV twice receive: {got:?}");
    say("twice", &page(&h, &SharedTracesFilter::default()).await);
    eprintln!(
        "RV twice state {:?}",
        h.shared_traces_state().await.unwrap()
    );
    #[cfg(not(feature = "ceg-under-test"))]
    eprintln!(
        "RV twice, list_trace_summaries: {}",
        from_trace_events(&h, "hash-a").await.len()
    );
}

/// A standing purge of the bytes, and of the trace, before the 72 hours are over.
#[tokio::test]
async fn rv_purged() {
    for plane in [PurgePlane::Blob, PurgePlane::Trace, PurgePlane::Attestation] {
        let a = agent(0x51, "shared-a").await;
        let h = holder(&[&a]).await;
        let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-purged")]).await;
        receive(&h, &b).await;
        let sha: [u8; 32] = Sha256::digest(&sealed[0].trace_blob).into();
        let notice = "77".repeat(32);
        let record = match plane {
            PurgePlane::Blob => hex::encode(sha),
            PurgePlane::Trace => "t-purged".into(),
            PurgePlane::Attestation => RowId::of_statement(&sealed[0].statement).unwrap().hex(),
        };
        let d = h.federation_directory();
        d.purge_put_execution(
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
        eprintln!(
            "RV purge {plane:?}: purge_withheld(bytes) = {:?}",
            h.purge_withheld(&sha).await.unwrap().is_some()
        );
        eprintln!(
            "RV purge {plane:?}: bytes_of = {:?}",
            on!(h, b => ciris_persist::ask::blobs::bytes_of(b, &sha).await.unwrap().is_some())
        );
        say(
            &format!("purge {plane:?}"),
            &page(&h, &SharedTracesFilter::default()).await,
        );
        eprintln!(
            "RV purge {plane:?}: rows_of_trace {}",
            h.rows_of_trace("t-purged").await.unwrap().len()
        );
    }
}

/// Two readers at once, then an erasure: which indexes are kept, and what they still know.
#[tokio::test]
async fn rv_index_after_erasure() {
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(
        &a.signer,
        &[plain("hash-a", "t-keep"), plain("hash-a", "t-erased")],
    )
    .await;
    receive(&h, &b).await;
    let (x, y, z) = tokio::join!(
        h.shared_traces_state(),
        h.shared_traces_state(),
        h.shared_traces_state()
    );
    (x.unwrap(), y.unwrap(), z.unwrap());
    eprintln!(
        "RV kept after three readers at once: {:?}",
        kept_for_review()
    );
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).unwrap();
    let w = ciris_persist::ask::produce::claim_withdraw(
        &pen,
        &sealed[1].statement,
        Some(&a.record_row.0),
        u64::try_from(AT).unwrap() + 1000,
    )
    .unwrap();
    let w = a.engine.sign_draft(&w).await.unwrap();
    h.put_edition2_statement(&w, None).await.unwrap();
    let row = RowId::of_statement(&sealed[1].statement).unwrap();
    let n = h
        .federation_directory()
        .drop_erased_row(&row, &RowId::of_statement(&w).unwrap(), "a stub")
        .await
        .unwrap();
    eprintln!("RV erased statements: {n}");
    for _ in 0..3 {
        h.shared_traces_state().await.unwrap();
    }
    eprintln!(
        "RV state after the erasure: {:?}",
        h.shared_traces_state().await.unwrap()
    );
    say("erased", &page(&h, &SharedTracesFilter::default()).await);
    eprintln!(
        "RV rows_of_trace(t-erased): {}",
        h.rows_of_trace("t-erased").await.unwrap().len()
    );
    eprintln!(
        "RV kept after the erasure and four more reads: {:?}",
        kept_for_review()
    );
}

/// The blob comes after a reader went past its row.
#[tokio::test]
async fn rv_blob_late() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &[plain("hash-a", "t-late")]).await;
    h.put_edition2_statement(&sealed[0].statement, None)
        .await
        .unwrap();
    let s0 = h.shared_traces_state().await.unwrap();
    let p = page(&h, &SharedTracesFilter::default()).await;
    say("late, before", &p);
    let c = SharedTraceCursor {
        held_at_us: p.items[0].first_held_at.timestamp_micros(),
        row_id: p.items[0].row_id,
    };
    receive(&h, &b).await;
    eprintln!(
        "RV late: state moved = {}",
        s0 != h.shared_traces_state().await.unwrap()
    );
    say(
        "late, from the cursor",
        &h.shared_traces(&SharedTracesFilter::default(), Some(&c), 10)
            .await
            .unwrap(),
    );
    say(
        "late, from the start",
        &page(&h, &SharedTracesFilter::default()).await,
    );
}
