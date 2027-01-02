//! **A trace row in a room is seen by the room's members and by nobody else**, in all three reads and in the count
//! (`ask::trace_rows`). The room is a real one: Kernel's minted case `seat.duty.r6_removal_ends_duty_seats` (a room `g`
//! with a roster; `A` is a member and stays, `D` was removed by a count).
//!
//! A trace in a room cannot be taken by the door today: `tests/ceg_room_traces.rs` shows it answers the sender with an
//! error (`owner_of is not carried`) and holds the signed statement all the same, and no blob comes with it. So here the
//! row's statement is held as the door holds it, and the read says `Unread(BlobNotHeld)` for a member.
#![cfg(all(feature = "sqlite", feature = "scrub", feature = "test-anchor"))]

#[path = "common/kernel_cases.rs"]
mod kernel_cases;

use std::sync::Arc;

use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::ask::rows::decode_statement;
use ciris_persist::ask::seats::{group_text, rooms_of};
use ciris_persist::ask::trace_rows::{SharedTraceRead, SharedTracesFilter, UnreadKind};
use ciris_persist::federation::edition2::emit::key_record_draft;
use ciris_persist::federation::edition2::names::RowId;
use ciris_persist::federation::edition2::produce::{composite_public_key, signer_identity};
use ciris_persist::ingest::seal_trace_row;
use ciris_persist::schema::{
    CompleteTrace, ComponentType, ReasoningEventType, SchemaVersion, TraceComponent, TraceLevel,
};
use ciris_persist::scope::CallerScope;
use ciris_persist::signing::LocalSigner;
use ciris_persist::Engine;
use ed25519_dalek::SigningKey;
use kernel_cases::{cases_of, Case};

const AT: i64 = 1_500_000;

fn ms(t: i64) -> DateTime<Utc> {
    DateTime::from_timestamp_millis(t).unwrap()
}

fn case(id: &str) -> Case {
    [
        "seats_minted.json",
        "persons_081_minted.json",
        "voices_minted.json",
    ]
    .iter()
    .flat_map(|f| cases_of(f))
    .find(|c| c.id == id)
    .unwrap_or_else(|| panic!("no case {id}"))
}

fn agent_signer(seed: u8) -> Arc<LocalSigner> {
    let mldsa = MlDsa65SoftwareSigner::from_seed_bytes(&[seed; 32], "room-agent").unwrap();
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[seed; 32]),
        "room-agent".into(),
        Some(Arc::new(mldsa)),
        Some("room-agent".into()),
    ))
}

fn room_trace(trace_id: &str, room: &str) -> serde_json::Value {
    let stamp = |t: i64| ms(t).to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let mut data = serde_json::Map::new();
    data.insert("attempt_index".into(), 0.into());
    data.insert("action_executed".into(), "speak".into());
    data.insert("run_kind".into(), "production".into());
    let trace = CompleteTrace {
        trace_id: trace_id.into(),
        thought_id: format!("th-{trace_id}"),
        task_id: Some("task-room".into()),
        agent_id_hash: "hash-room".into(),
        started_at: stamp(AT - 2000).parse().expect("wire instant"),
        completed_at: stamp(AT).parse().expect("wire instant"),
        trace_level: TraceLevel::Generic,
        trace_schema_version: SchemaVersion::parse("2.7.0").unwrap(),
        components: vec![TraceComponent {
            component_type: ComponentType::Action,
            event_type: ReasoningEventType::ActionResult,
            timestamp: stamp(AT).parse().expect("wire instant"),
            data,
            agent_id_hash: None,
        }],
        deployment_profile: None,
        cohort_scope: "community".into(),
        cohort_target_id: Some(room.into()),
        signature: String::new(),
        signature_key_id: String::new(),
        signature_ml_dsa_65: None,
        pubkey_ml_dsa_65: None,
        pqc_key_id: None,
        run_kind: None,
    };
    serde_json::to_value(&trace).unwrap()
}

async fn caller(eng: &Engine, key: &str) -> CallerScope {
    CallerScope::Authenticated {
        admission: ciris_persist::scope::build_caller_admission(eng, &key.to_string())
            .await
            .expect("admission"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_trace_in_a_room_is_seen_by_its_members_only() {
    let c = case("seat.duty.r6_removal_ends_duty_seats");
    let eng = Engine::with_signer(
        Arc::new(LocalSigner::from_parts(
            SigningKey::from_bytes(&[0x62; 32]),
            "room-holder".into(),
            None,
            None,
        )),
        "sqlite::memory:",
    )
    .await
    .expect("engine");
    for s in &c.stmts {
        if s.row_id.is_none() {
            continue;
        }
        let a = decode_statement(&s.bytes).expect("decode");
        eng.federation_directory()
            .put_edition2_statement(&a)
            .await
            .expect("put statement");
    }
    // The room's own group id, as the roster of `A` names it.
    let rooms = rooms_of(eng.federation_directory().as_ref(), &c.key("A"))
        .await
        .expect("rooms");
    assert_eq!(rooms.rooms.len(), 1, "{:?}", rooms.rooms);
    let room = group_text(&rooms.rooms[0].group);

    // The agent that shares a trace into the room: its key record and its signed row are held.
    let signer = agent_signer(0x5a);
    let (_, iss) = signer_identity(&signer).await.expect("iss");
    let key = composite_public_key(&signer).await.expect("key");
    let agent_engine = Engine::with_signer_pre_genesis(signer.clone(), "sqlite::memory:")
        .await
        .expect("engine");
    let record = key_record_draft(&key, &["agent"], 0, None, None).expect("record");
    let record = agent_engine.sign_draft(&record).await.expect("signed");
    eng.put_edition2_statement(&record, None)
        .await
        .expect("held");
    let heads = ciris_persist::ask::seats::OwnerHeads::default();
    let sealed = seal_trace_row(
        &signer,
        &room_trace("t-room", &room),
        TraceLevel::Generic,
        &heads,
    )
    .await
    .expect("sealed");
    eng.put_edition2_statement(&sealed.statement, None)
        .await
        .expect("held as the door holds it");
    let row = RowId::of_statement(&sealed.statement).unwrap();
    eng.shared_traces_ready().await.expect("built");

    let member = caller(&eng, &c.key("A")).await;
    let removed = caller(&eng, &c.key("D")).await;
    let stranger = caller(&eng, &iss).await;
    let all = SharedTracesFilter::default();

    let adm = member.admission().expect("admission");
    assert!(
        adm.community_key_ids.contains(&room),
        "A's admission does not hold the room {room}: {adm:?}"
    );
    let host = eng.rows_of_trace_for_host("t-room").await.unwrap();
    assert_eq!(host.len(), 1, "the row is held: {host:?}");
    assert!(host[0].proven, "the row is proven: {host:?}");
    let by_id = eng.shared_trace(&member, &row).await.unwrap();
    assert!(
        by_id.is_some(),
        "by id: {by_id:?} audience {:?}",
        host[0].audience
    );

    // A member: in the page, in the count, by its row id, and named by rows_of_trace.
    let page = eng.shared_traces(&member, &all, None, 100).await.unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].audience.cohort_scope, "community");
    assert_eq!(
        page.items[0].audience.cohort_target.as_deref(),
        Some(room.as_str())
    );
    assert!(matches!(
        &page.items[0].read,
        SharedTraceRead::Unread(u) if u.kind == UnreadKind::BlobNotHeld
    ));
    assert_eq!(eng.shared_traces_state(&member).await.unwrap().held, 1);
    assert!(eng.shared_trace(&member, &row).await.unwrap().is_some());
    assert_eq!(eng.rows_of_trace(&member, "t-room").await.unwrap().len(), 1);

    // One who is no member, and one who was removed by a count, are answered the same: nothing, and no count.
    for (who, scope) in [("a stranger", &stranger), ("a member who left", &removed)] {
        let page = eng.shared_traces(scope, &all, None, 100).await.unwrap();
        assert!(page.items.is_empty(), "{who}: the page");
        assert_eq!(
            eng.shared_traces_state(scope).await.unwrap().held,
            0,
            "{who}: the count"
        );
        assert!(
            eng.shared_trace(scope, &row).await.unwrap().is_none(),
            "{who}: by its id"
        );
        assert!(
            eng.rows_of_trace(scope, "t-room").await.unwrap().is_empty(),
            "{who}: rows_of_trace"
        );
    }
}
