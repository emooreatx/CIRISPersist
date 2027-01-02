#![allow(unused)]
#![recursion_limit = "256"]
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

use ciris_persist::federation::at_rest_cascade as arc;
fn say(what: &str, p: &SharedTracesPage) {
    for i in &p.items {
        let r = match &i.read {
            SharedTraceRead::Summary(s) => format!(
                "SUMMARY action={:?} task={:?} thought={}",
                s.selected_action, s.task_id, s.thought_id
            ),
            SharedTraceRead::Unread(u) => format!("UNREAD {:?} {}", u.kind, u.reason),
            SharedTraceRead::Repeat { first } => format!("REPEAT of {}", &first.hex()[..8]),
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
        h.shared_traces_state(&sc()).await.unwrap();
        let t0 = Instant::now();
        let p = h
            .shared_traces(&sc(), &SharedTracesFilter::default(), None, 1)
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
        h.shared_traces_state(&sc()).await.unwrap();
        for who in [None, Some(a.iss.clone())] {
            let f = SharedTracesFilter {
                agent: who.clone(),
                ..Default::default()
            };
            h.shared_traces(&sc(), &f, None, 1).await.unwrap();
            let t0 = Instant::now();
            for _ in 0..5 {
                h.shared_traces(&sc(), &f, None, 1).await.unwrap();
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
    let before = h.shared_traces_state(&sc()).await.unwrap();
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
    let after = h.shared_traces_state(&sc()).await.unwrap();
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
        h.rows_of_trace(&sc(), "t-mine").await.unwrap().len()
    );
    // their key comes: nothing in the state says so
    h.put_edition2_statement(&x.record, None).await.unwrap();
    eprintln!(
        "RV stranger key held: state {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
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
        h.shared_traces_state(&sc()).await.unwrap()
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
            h.rows_of_trace(&sc(), "t-purged").await.unwrap().len()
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
    let who = sc();
    let (x, y, z) = tokio::join!(
        h.shared_traces_state(&who),
        h.shared_traces_state(&who),
        h.shared_traces_state(&who)
    );
    (x.unwrap(), y.unwrap(), z.unwrap());
    eprintln!(
        "RV kept after three readers at once: {:?}",
        on_arc!(h, d => ciris_persist::ask::trace_rows::kept_for_tests(d).await)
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
        h.shared_traces_state(&sc()).await.unwrap();
    }
    eprintln!(
        "RV state after the erasure: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
    say("erased", &page(&h, &SharedTracesFilter::default()).await);
    eprintln!(
        "RV rows_of_trace(t-erased): {}",
        h.rows_of_trace(&sc(), "t-erased").await.unwrap().len()
    );
    eprintln!(
        "RV kept after the erasure and four more reads: {:?}",
        on_arc!(h, d => ciris_persist::ask::trace_rows::kept_for_tests(d).await)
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
    let s0 = h.shared_traces_state(&sc()).await.unwrap();
    let p = page(&h, &SharedTracesFilter::default()).await;
    say("late, before", &p);
    let c = SharedTraceCursor {
        key: p.items[0].first_held_at.timestamp_micros(),
        row_id: p.items[0].row_id,
    };
    receive(&h, &b).await;
    eprintln!(
        "RV late: state moved = {}",
        s0 != h.shared_traces_state(&sc()).await.unwrap()
    );
    say(
        "late, from the cursor",
        &h.shared_traces(&sc(), &SharedTracesFilter::default(), Some(&c), 10)
            .await
            .unwrap(),
    );
    say(
        "late, from the start",
        &page(&h, &SharedTracesFilter::default()).await,
    );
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
        h.shared_traces_ready().await.unwrap();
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
    h.shared_traces_ready().await.unwrap();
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
    h.shared_traces_ready().await.unwrap();
    h.shared_traces_state(&sc()).await.unwrap();
    h.put_edition2_statement(&k.record, None).await.unwrap();
    let t0 = Instant::now();
    h.shared_traces_ready().await.unwrap();
    h.shared_traces_state(&sc()).await.unwrap();
    eprintln!(
        "RV one key record with 500 unproven rows held: the next state took {:?}",
        t0.elapsed()
    );
    // the bound, lowered from 10,000 to 500 for this scene
    ciris_persist::ask::trace_rows::set_pending_limit_for_tests(500);
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    h.shared_traces_ready().await.unwrap();
    h.shared_traces_state(&sc()).await.unwrap();
    let (b, _) = batch_of(&a.signer, &[plain("hash-a", "t-true")]).await;
    receive(&h, &b).await;
    h.shared_traces_ready().await.unwrap();
    h.shared_traces_state(&sc()).await.unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    eprintln!(
        "RV full of a stranger's rows, a true trace, then its key: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
    ciris_persist::ask::trace_rows::set_pending_limit_for_tests(0);
    ciris_persist::ask::trace_rows::forget_kept_for_tests();
    h.shared_traces_ready().await.unwrap();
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
    s.shared_traces_ready().await.unwrap();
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
    h.shared_traces_ready().await.unwrap();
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
        on_arc!(h, d => ciris_persist::ask::trace_rows::kept_for_tests(d).await)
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
    h.shared_traces_ready().await.unwrap();
    h.shared_traces_state(&sc()).await.unwrap();
    for s in sealed.iter().take(3) {
        withdraw(&a, &h, &s.statement).await;
    }
    eprintln!(
        "RV before: {:?}",
        h.shared_traces_state(&sc()).await.unwrap()
    );
    on_arc!(h, d => ciris_persist::ask::trace_rows::break_log_for_tests(d).await);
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

use ciris_persist::ask::trace_rows as tr;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

async fn now(what: &str, h: &Engine) {
    match h.shared_traces_state(&sc()).await {
        Ok(s) => eprintln!(
            "RV {what}: held {} moves {} ready {} ({} of {})",
            s.held, s.moves, s.ready, s.classified, s.of
        ),
        Err(e) => eprintln!("RV {what}: state error {e}"),
    }
}
async fn listed(what: &str, h: &Engine) {
    match h.shared_traces(&sc(), &all(), None, 1000).await {
        Ok(p) => {
            let mut v = ids(&p);
            let n = v.len();
            v.truncate(12);
            show(&format!("{what} {n}: {v:?}"), &p)
        }
        Err(e) => eprintln!("RV {what}: page error {e}"),
    }
}
async fn rows(what: &str, h: &Engine, id: &str) {
    match h.rows_of_trace(&sc(), id).await {
        Ok(r) => eprintln!("RV {what}: rows_of_trace({id}) = {}", r.len()),
        Err(e) => eprintln!("RV {what}: rows_of_trace({id}) error {e}"),
    }
}
async fn erase(h: &Engine, st: &[u8]) {
    let row = RowId::of_statement(st).unwrap();
    assert!(
        h.federation_directory()
            .drop_erased_row(&row, &row, "a stub")
            .await
            .unwrap()
            > 0
    );
}
fn many(tag: &str, n: usize) -> Vec<serde_json::Value> {
    (0..n)
        .map(|k| plain("hash-a", &format!("{tag}-{k}")))
        .collect()
}
fn dsn_at(at: &std::path::Path) -> String {
    if cfg!(feature = "ceg-under-test") {
        format!("ceg://{}", at.display())
    } else {
        format!("sqlite:///{}", at.display())
    }
}
async fn open(dsn: &str) -> Result<Engine, String> {
    Engine::with_signer_pre_genesis(signer(0x77, "holder"), dsn)
        .await
        .map_err(|e| format!("{e:?}").chars().take(160).collect())
}
async fn ready(what: &str, h: &Engine, secs: u64) {
    let t0 = Instant::now();
    let r = tokio::time::timeout(Duration::from_secs(secs), h.shared_traces_ready()).await;
    eprintln!(
        "RV {what}: ready() = {:?} after {:?}",
        r.map(|r| r.map_err(|e| e.to_string())),
        t0.elapsed()
    );
}

/// 1. The log is lost; meanwhile rows are withdrawn, erased and added.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_1a_lost_log() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &many("old", 20)).await;
    receive(&h, &b).await;
    now("lost log, before", &h).await;
    withdraw(&a, &h, &sealed[0].statement).await;
    withdraw(&a, &h, &sealed[1].statement).await;
    erase(&h, &sealed[1].statement).await;
    let (b, _) = batch_of(&a.signer, &many("new", 3)).await;
    receive(&h, &b).await;
    on_arc!(h, d => tr::break_log_for_tests(d).await);
    tr::RV_SLOW_MS.store(50, SeqCst);
    for _ in 0..2 {
        now("lost log, while it is built again", &h).await;
        listed("lost log, while it is built again", &h).await;
        rows("lost log, meanwhile, withdrawn", &h, "old-0").await;
        rows("lost log, meanwhile, erased", &h, "old-1").await;
        rows("lost log, meanwhile, new", &h, "new-0").await;
    }
    tr::RV_SLOW_MS.store(0, SeqCst);
    ready("lost log", &h, 20).await;
    now("lost log, after", &h).await;
    listed("lost log, after", &h).await;
}

/// 1. Changes during the first build, and many askers at once; then warm on a built index.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_1b_first_build() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, sealed) = batch_of(&a.signer, &many("old", 20)).await;
    receive(&h, &b).await;
    tr::forget_kept_for_tests();
    tr::RV_SLOW_MS.store(50, SeqCst);
    now("first build", &h).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    withdraw(&a, &h, &sealed[0].statement).await;
    withdraw(&a, &h, &sealed[1].statement).await;
    erase(&h, &sealed[1].statement).await;
    withdraw(&a, &h, &sealed[18].statement).await;
    let (b, _) = batch_of(&a.signer, &many("new", 3)).await;
    receive(&h, &b).await;
    now("first build, midway", &h).await;
    listed("first build, midway", &h).await;
    rows("first build, midway", &h, "old-0").await;
    let who = sc();
    let f = || h.shared_traces_state(&who);
    let (r1, r2, r3, r4, r5, r6) = tokio::join!(f(), f(), f(), f(), f(), f());
    eprintln!(
        "RV first build, six at once: none is an error {}",
        [r1, r2, r3, r4, r5, r6].iter().all(Result::is_ok)
    );
    ready("first build", &h, 20).await;
    now("first build, after", &h).await;
    listed("first build, after", &h).await;
    let m0 = h.shared_traces_state(&who).await.unwrap().mark;
    h.warm_shared_traces();
    now("warm on a built index", &h).await;
    ready("warm on a built index", &h, 20).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    eprintln!(
        "RV warm on a built index: the mark is another {}",
        h.shared_traces_state(&who).await.unwrap().mark != m0
    );
    tr::RV_SLOW_MS.store(0, SeqCst);
}

/// 1, 7. The engine goes in the middle of a build and is opened again.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_7a_dropped_in_a_build() {
    let a = agent(0x51, "shared-a").await;
    let home = tempfile::tempdir().unwrap();
    let dsn = dsn_at(&home.path().join("node"));
    let h = open(&dsn).await.unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    let (b, _) = batch_of(&a.signer, &many("old", 60)).await;
    receive(&h, &b).await;
    tr::RV_SLOW_MS.store(50, SeqCst);
    h.warm_shared_traces();
    let gave_up = tokio::time::timeout(Duration::from_millis(200), h.shared_traces_ready())
        .await
        .is_err();
    now(&format!("dropped: ready() was given up {gave_up}"), &h).await;
    drop(h);
    let t0 = Instant::now();
    let mut first = None;
    let h = loop {
        match open(&dsn).await {
            Ok(h) => break h,
            Err(e) => {
                first.get_or_insert(e);
            }
        }
        if t0.elapsed() > Duration::from_secs(30) {
            panic!("never opens: {first:?}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    eprintln!(
        "RV dropped in a build: opened again after {:?}, first answer {first:?}",
        t0.elapsed()
    );
    tr::RV_SLOW_MS.store(0, SeqCst);
    ready("dropped in a build, opened again", &h, 20).await;
    now("dropped in a build, opened again", &h).await;
}

/// 7. The runtime that runs the build ends; the engine lives on another.
#[test]
fn rz_7b_runtime_ends() {
    let rt = || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_stack_size(64 << 20)
            .enable_all()
            .build()
            .unwrap()
    };
    let one = rt();
    let h = one.block_on(async {
        let a = agent(0x51, "shared-a").await;
        let h = holder(&[&a]).await;
        let (b, _) = batch_of(&a.signer, &many("old", 30)).await;
        receive(&h, &b).await;
        tr::forget_kept_for_tests();
        tr::RV_SLOW_MS.store(50, SeqCst);
        h.warm_shared_traces();
        tokio::time::sleep(Duration::from_millis(200)).await;
        h
    });
    one.shutdown_timeout(Duration::from_secs(5));
    tr::RV_SLOW_MS.store(0, SeqCst);
    let two = rt();
    two.block_on(async {
        now("the runtime of the build ended", &h).await;
        ready("the runtime of the build ended", &h, 5).await;
        now("the runtime of the build ended", &h).await;
        listed("the runtime of the build ended", &h).await;
    });
}

/// 1, 6. After a restart the first change is a withdrawal.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_6a_restart_then_withdrawal() {
    let a = agent(0x51, "shared-a").await;
    let home = tempfile::tempdir().unwrap();
    let dsn = dsn_at(&home.path().join("node"));
    let h = open(&dsn).await.unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    let (b, sealed) = batch_of(&a.signer, &many("old", 5)).await;
    receive(&h, &b).await;
    drop(h);
    let h = open(&dsn).await.unwrap();
    eprintln!(
        "RV restart: generation seq {:?}",
        h.federation_directory()
            .edition2_generation()
            .await
            .unwrap()
            .map(|g| g.seq)
    );
    ready("restart", &h, 20).await;
    now("restart, before", &h).await;
    for n in 0..2 {
        withdraw(&a, &h, &sealed[n].statement).await;
        now(&format!("restart, after withdrawal {n}"), &h).await;
        listed("restart", &h).await;
    }
}

/// 1. A store that goes and another that comes in its place in memory.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_1c_another_store_at_the_address() {
    let a = agent(0x51, "shared-a").await;
    let mut wrong = vec![];
    for n in 0..12 {
        let h = holder(&[&a]).await;
        let (b, _) = batch_of(&a.signer, &many("first", 7)).await;
        receive(&h, &b).await;
        h.shared_traces_state(&sc()).await.unwrap();
        drop(h);
        let h = Engine::with_signer_pre_genesis(signer(0x77, "holder"), "sqlite::memory:")
            .await
            .unwrap();
        h.put_edition2_statement(&a.record, None).await.unwrap();
        let s = h.shared_traces_state(&sc()).await.unwrap();
        if s.held != 0 {
            wrong.push((n, s.held, s.ready));
        }
    }
    eprintln!("RV an empty store that says it holds traces (try, held, ready): {wrong:?}");
}

/// 4, 8. Reads that fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_4a_failing_reads() {
    let a = agent(0x51, "shared-a").await;
    let home = tempfile::tempdir().unwrap();
    let at = home.path().join("node");
    let h = open(&dsn_at(&at)).await.unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    let (b, sealed) = batch_of(&a.signer, &many("t", 4)).await;
    receive(&h, &b).await;
    ready("failing", &h, 20).await;
    let row = RowId::of_statement(&sealed[1].statement).unwrap();
    #[cfg(feature = "ceg-under-test")]
    {
        let c = match h.backend() {
            ciris_persist::BackendDispatch::Ceg(b) => b.clone(),
            _ => panic!(),
        };
        c.for_tests().fails("get_blob");
        listed("failing, get_blob fails for all", &h).await;
        c.for_tests().works_again();
        // a damaged blob-less row: the record of one trace row
        c.for_tests().damage_row(&row.0).await.unwrap();
        now("damaged trace row", &h).await;
        listed("damaged trace row", &h).await;
        eprintln!(
            "RV damaged trace row by its id: {:?}",
            h.shared_trace(&sc(), &row)
                .await
                .map(|o| o.is_some())
                .map_err(|e| e.to_string())
        );
        eprintln!(
            "RV damaged trace row, for the host: {:?}",
            h.rows_of_trace_for_host("t-1")
                .await
                .map(|r| r.len())
                .map_err(|e| e.to_string())
        );
        h.put_edition2_statement(&sealed[1].statement, None)
            .await
            .unwrap();
        now("damaged trace row, put again", &h).await;
        // a damaged withdrawal
        withdraw(&a, &h, &sealed[2].statement).await;
        listed("withdrawn t-2", &h).await;
        let named = h
            .federation_directory()
            .edition2_rows_naming(
                &RowId::of_statement(&sealed[2].statement).unwrap(),
                "target",
            )
            .await
            .unwrap();
        for w in &named {
            c.for_tests().damage_row(&w.0).await.unwrap();
        }
        listed("withdrawn t-2, the withdrawal is damaged", &h).await;
        let sha: [u8; 32] = Sha256::digest(&sealed[2].trace_blob).into();
        eprintln!(
            "RV the blob door for the same: {:?}",
            ciris_persist::ask::blobs::bytes_of(c.as_ref(), &sha)
                .await
                .map(|b| b.is_some())
                .map_err(|e| e.to_string())
        );
        c.for_tests().fails("edition2_voices");
        tr::forget_kept_for_tests();
        ready("every build read fails", &h, 5).await;
        now("every build read fails", &h).await;
        c.for_tests().works_again();
        tokio::time::sleep(Duration::from_millis(200)).await;
        now("works again, 1", &h).await;
        now("works again, 2", &h).await;
        ready("works again", &h, 5).await;
        // the log lost and the new build fails
        on_arc!(h, d => tr::break_log_for_tests(d).await);
        c.for_tests().fails("edition2_rows_of_family");
        ready("log lost and builds fail", &h, 5).await;
        now("log lost and builds fail", &h).await;
        c.for_tests().works_again();
        ready("log lost, works again", &h, 5).await;
    }
    #[cfg(not(feature = "ceg-under-test"))]
    {
        let db = rusqlite::Connection::open(&at).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let sha: [u8; 32] = Sha256::digest(&sealed[0].trace_blob).into();
        let blob = db.execute(
            "UPDATE federation_blobs SET bytes_inline = 'spoilt' WHERE sha256 = ?1",
            [&sha[..]],
        );
        eprintln!("RV blob record spoilt: {blob:?}");
        listed("one blob record does not read", &h).await;
        let done = db.execute(
            "UPDATE ceg_statements SET bytes = 'spoilt' WHERE row_id = ?1",
            [&row.0[..]],
        );
        eprintln!("RV statement record spoilt: {done:?}");
        for _ in 0..2 {
            now("one statement does not read", &h).await;
        }
        listed("one statement does not read", &h).await;
        tr::forget_kept_for_tests();
        ready("one statement does not read, after a restart", &h, 5).await;
        now("one statement does not read, after a restart", &h).await;
        listed("one statement does not read, after a restart", &h).await;
    }
}

/// 5. A row below the door, as one held from before.
#[tokio::test]
async fn rz_5_below_the_door() {
    use ciris_verify_core::cde::Value;
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x52, "shared-x").await;
    let h = holder(&[&a, &x]).await;
    let t = plain("hash-a", "t-author");
    let blob = bare(t.clone());
    let parsed: CompleteTrace = serde_json::from_value(t).unwrap();
    let mut payload = ciris_persist::ingest::trace_row_payload(&parsed, &blob, &a.iss).unwrap();
    let Value::Map(entries) = &mut payload else {
        panic!("a map")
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
    let st = ciris_persist::ask::rows::decode_statement(&s).unwrap();
    eprintln!(
        "RV below the door: {:?}",
        h.federation_directory()
            .put_edition2_statement(&st)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    );
    now("below the door", &h).await;
    listed("below the door", &h).await;
    let one = h
        .shared_trace(&sc(), &RowId::of_statement(&s).unwrap())
        .await;
    eprintln!(
        "RV below the door by its id: {:?}",
        one.map(|o| o.map(|o| match o.read {
            SharedTraceRead::Unread(u) => format!("{:?}", u.kind),
            r => format!("{r:?}").chars().take(30).collect(),
        }))
        .map_err(|e| e.to_string())
    );
    eprintln!(
        "RV below the door for the host: {:?}",
        h.rows_of_trace_for_host("t-author")
            .await
            .map(|r| r.iter().map(|r| r.proven).collect::<Vec<_>>())
            .map_err(|e| e.to_string())
    );
}

/// A trace by a further key, and what completes its proof comes last; a withdrawal by that key likewise.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rz_2a_what_completes_a_proof() {
    for last in [
        "the occurrence",
        "the owner's binding",
        "the owner's key record",
        "the further key's record",
        "a withdrawal, then the occurrence",
    ] {
        let w = agent_scene::world().await;
        let full = &w.n2.engine;
        w.settle(full).await;
        let occ = w.added(full).await;
        let bound = w.agent_bound().await;
        let s = &w.n1.engine;
        s.shared_traces_ready().await.unwrap();
        let mut first: Vec<Vec<u8>> = w.records().await;
        first.extend(bound.clone());
        first.extend(occ.clone());
        let later: Vec<Vec<u8>> = match last {
            "the owner's binding" => bound,
            "the owner's key record" => vec![w.p.record.clone()],
            "the further key's record" => vec![w.a2.record.clone()],
            _ => occ,
        };
        first.retain(|x| !later.contains(x));
        for st in &first {
            if let Err(e) = s.put_edition2_statement(st, None).await {
                eprintln!(
                    "RV {last} last: a row before it was refused: {}",
                    format!("{e:?}").chars().take(120).collect::<String>()
                );
            }
        }
        let wd = last.starts_with("a withdrawal");
        let key = signer(if wd { 0x16 } else { 0x17 }, "some-key");
        let t = plain("hash-a", "t-x");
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
        s.receive_and_persist(batch_raw(&[(st.clone(), blob)]).as_bytes(), &NullScrubber)
            .await
            .map(|_| ())
            .unwrap();
        if wd {
            let pen = agent_scene::as_identity(&w.a2, &w.a);
            let d = ciris_persist::ask::produce::claim_withdraw(
                &pen,
                &st,
                Some(&agent_scene::id_of(&w.a.record).0),
                u64::try_from(AT).unwrap() + 1000,
            )
            .unwrap();
            s.put_edition2_statement(&w.a2.engine.sign_draft(&d).await.unwrap(), None)
                .await
                .unwrap();
        }
        now(&format!("{last} last, before it"), s).await;
        for st in &later {
            if let Err(e) = s.put_edition2_statement(st, None).await {
                eprintln!(
                    "RV {last} last: refused {}",
                    format!("{e:?}").chars().take(120).collect::<String>()
                );
            }
        }
        now(&format!("{last} last, after it"), s).await;
        listed(&format!("{last} last, after it"), s).await;
        let one = s
            .shared_trace(&sc(), &RowId::of_statement(&st).unwrap())
            .await
            .unwrap();
        eprintln!(
            "RV {last} last, by its id: {:?}",
            one.map(|o| match o.read {
                SharedTraceRead::Unread(u) => format!("{:?}", u.kind),
                SharedTraceRead::Summary(_) => "Summary".into(),
                _ => "Repeat".into(),
            })
        );
        tr::forget_kept_for_tests();
        s.shared_traces_ready().await.unwrap();
        now(&format!("{last} last, after a new build"), s).await;
    }
}

/// 2. 256 withdrawn rows of one trace id, then three more.
#[tokio::test]
async fn rz_2b_behind_256_dead() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let t = plain("hash-a", "t-again");
    let mut b = bare(t.clone());
    let mut items = vec![];
    for _ in 0..259 {
        b.push(b' ');
        items.push(row_over(&a, &t, b.clone()).await);
    }
    for c in items.chunks(40) {
        receive(&h, &batch_raw(c)).await;
    }
    for (s, _) in items.iter().take(256) {
        withdraw(&a, &h, s).await;
    }
    let t0 = Instant::now();
    let p = page(&h, &all()).await;
    show(
        &format!(
            "256 withdrawn then 3 more, looks {}, {:?}",
            p.looks,
            t0.elapsed()
        ),
        &p,
    );
}

/// 6. The blob of the first row comes after the second was summed up; the host asks for it by its id, as the words say.
#[tokio::test]
async fn rz_6b_first_blob_late() {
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
    let p = page(&h, &all()).await;
    show("first blob late, before", &p);
    now("first blob late, before", &h).await;
    receive(&h, &batch_raw(&[one])).await;
    now("first blob late, after", &h).await;
    let got = h
        .shared_trace(&sc(), &p.items[0].row_id)
        .await
        .unwrap()
        .unwrap();
    eprintln!(
        "RV first blob late: asked by its id, a second summary of the same trace: {}",
        matches!(got.read, SharedTraceRead::Summary(_))
    );
}

/// A caller gives up while the family is read again for a full list.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_8a_full_list_given_up() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[]).await;
    tr::set_pending_limit_for_tests(2);
    for c in 0..4 {
        let (b, _) = batch_of(&a.signer, &many(&format!("t{c}"), 100)).await;
        receive(&h, &b).await;
    }
    now("full list", &h).await;
    h.put_edition2_statement(&a.record, None).await.unwrap();
    let who = sc();
    let mut tries = 0;
    while tries < 40
        && tokio::time::timeout(Duration::from_millis(15), h.shared_traces_state(&who))
            .await
            .is_err()
    {
        tries += 1;
    }
    now(
        &format!("full list, {tries} callers gave up after 15 ms, 400 traces are proven"),
        &h,
    )
    .await;
    tr::forget_kept_for_tests();
    h.shared_traces_ready().await.unwrap();
    now("full list, after a new build", &h).await;
    tr::set_pending_limit_for_tests(0);
}

/// What holds the lock: a stranger's rows over the limit and key records; waiting withdrawals; many changes at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_8b_what_holds_the_lock() {
    let a = agent(0x51, "shared-a").await;
    let x = agent(0x59, "stranger").await;
    let h = holder(&[&a]).await;
    tr::set_pending_limit_for_tests(100);
    for c in 0..11 {
        let (b, _) = batch_of(&x.signer, &many(&format!("j{c}"), 100)).await;
        receive(&h, &b).await;
    }
    now("1,100 unprovable rows, the list holds 100", &h).await;
    for n in 0..3u8 {
        let k = agent(0x60 + n, "another").await;
        h.put_edition2_statement(&k.record, None).await.unwrap();
        let t0 = Instant::now();
        h.shared_traces_state(&sc()).await.unwrap();
        eprintln!(
            "RV a key record of anybody, 1,000 rows over the list: the next state took {:?}",
            t0.elapsed()
        );
    }
    tr::set_pending_limit_for_tests(0);
    let h = holder(&[&a]).await;
    let on = [9u8; 32];
    let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).unwrap();
    for c in 0..2 {
        let (b, sealed) = batch_of(&a.signer, &many(&format!("w{c}"), 100)).await;
        receive(&h, &b).await;
        for s in &sealed {
            let d = ciris_persist::ask::produce::claim_withdraw(
                &pen,
                &s.statement,
                Some(&on),
                u64::try_from(AT).unwrap() + 1000,
            )
            .unwrap();
            h.put_edition2_statement(&a.engine.sign_draft(&d).await.unwrap(), None)
                .await
                .unwrap();
        }
    }
    let t0 = Instant::now();
    show("200 withdrawals that wait", &page(&h, &all()).await);
    eprintln!("RV   that page took {:?}", t0.elapsed());
    for n in 0..3u8 {
        let k = agent(0x70 + n, "another").await;
        h.put_edition2_statement(&k.record, None).await.unwrap();
        let t0 = Instant::now();
        h.shared_traces_state(&sc()).await.unwrap();
        eprintln!(
            "RV one change beside 200 that wait: the next state took {:?}",
            t0.elapsed()
        );
    }
    let h = holder(&[&a]).await;
    for c in 0..15 {
        let (b, _) = batch_of(&a.signer, &many(&format!("m{c}"), 100)).await;
        receive(&h, &b).await;
    }
    let t0 = Instant::now();
    h.shared_traces_state(&sc()).await.unwrap();
    eprintln!(
        "RV 1,500 rows came between two states: the next state took {:?}",
        t0.elapsed()
    );
}

/// 3. Who writes the proofs.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn rz_3_proofs() {
    let a = agent(0x51, "shared-a").await;
    let home = tempfile::tempdir().unwrap();
    let dsn = dsn_at(&home.path().join("node"));
    async fn proofs(what: &str, h: &Engine) {
        let n = h
            .federation_directory()
            .voice_proofs(ciris_persist::ask::voice_gate::PROOF_RULES)
            .await
            .map(|v| v.len());
        let c = ciris_persist::ask::counters::counters();
        eprintln!(
            "RV proofs {what}: kept {n:?}; counters {:?}",
            format!("{c:?}")
                .split(", ")
                .filter(|x| x.contains("proof"))
                .collect::<Vec<_>>()
        );
    }
    let h = open(&dsn).await.unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    proofs("after the key record", &h).await;
    for c in 0..3 {
        let (b, _) = batch_of(&a.signer, &many(&format!("t{c}"), 100)).await;
        receive(&h, &b).await;
        proofs(&format!("after batch {c} of 100"), &h).await;
    }
    drop(h);
    let h = open(&dsn).await.unwrap();
    proofs("opened again, nothing read", &h).await;
    h.shared_traces_ready().await.unwrap();
    proofs("the index built", &h).await;
    drop(h);
    let h = open(&dsn).await.unwrap();
    proofs("opened a third time", &h).await;
    let t0 = Instant::now();
    h.shared_traces_ready().await.unwrap();
    eprintln!("RV proofs: that build took {:?}", t0.elapsed());
    proofs("the index built again", &h).await;
}

async fn seq(h: &Engine) -> u64 {
    h.federation_directory()
        .edition2_generation()
        .await
        .unwrap()
        .unwrap()
        .seq
}
/// The index as it is right after an open, then one withdrawal as the first change.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn sz_1_first_change_after_an_open() {
    let a = agent(0x51, "shared-a").await;
    let home = tempfile::tempdir().unwrap();
    let dsn = dsn_at(&home.path().join("node"));
    let h = open(&dsn).await.unwrap();
    h.put_edition2_statement(&a.record, None).await.unwrap();
    let (b, sealed) = batch_of(&a.signer, &many("old", 5)).await;
    receive(&h, &b).await;
    drop(h);
    for n in 0..3usize {
        tr::forget_kept_for_tests();
        let h = open(&dsn).await.unwrap();
        let s0 = seq(&h).await;
        h.shared_traces_ready().await.unwrap();
        let (s1, m1) = (
            seq(&h).await,
            h.shared_traces_state(&sc()).await.unwrap().moves,
        );
        let pen = ciris_persist::ask::produce::Pen::from_identity_ref(&a.iss).unwrap();
        let d = ciris_persist::ask::produce::claim_withdraw(
            &pen,
            &sealed[n].statement,
            Some(&a.record_row.0),
            u64::try_from(AT).unwrap() + 1000,
        )
        .unwrap();
        let d = a.engine.sign_draft(&d).await.unwrap();
        h.put_edition2_statement(&d, None).await.unwrap();
        let (s2, st) = (seq(&h).await, h.shared_traces_state(&sc()).await.unwrap());
        eprintln!("RV open {n}: seq at open {s0}, after the build {s1} (moves {m1}), after one withdrawal {s2} (moves {}, held {})", st.moves, st.held);
        listed(&format!("open {n}"), &h).await;
    }
}

/// The log is lost and every build fails.
#[cfg(feature = "ceg-under-test")]
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn sz_2_builds_fail() {
    let a = agent(0x51, "shared-a").await;
    let h = holder(&[&a]).await;
    let (b, _) = batch_of(&a.signer, &many("old", 5)).await;
    receive(&h, &b).await;
    h.shared_traces_state(&sc()).await.unwrap();
    let (b, _) = batch_of(&a.signer, &many("new", 5)).await;
    receive(&h, &b).await;
    on_arc!(h, d => tr::break_log_for_tests(d).await);
    let c = match h.backend() {
        ciris_persist::BackendDispatch::Ceg(b) => b.clone(),
        _ => panic!(),
    };
    c.for_tests().fails("edition2_rows_of_family");
    let (mut said_ready, mut old, mut err) = (0, 0, 0);
    for _ in 0..200 {
        match h.shared_traces_state(&sc()).await {
            Ok(s) => {
                said_ready += usize::from(s.ready);
                old += usize::from(s.held == 5);
            }
            Err(_) => err += 1,
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    eprintln!("RV builds fail: of 200 states {old} gave the old 5 (10 are held), {said_ready} of them said ready, {err} were errors");
    for _ in 0..5 {
        ready("builds fail", &h, 3).await;
        now("builds fail", &h).await;
    }
}
