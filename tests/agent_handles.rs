//! **The handles over an agent's tables** (`engine::agent_handles`): a call through a handle is the call on the store.
//!
//! For each handle the same calls run twice: through the handle of one engine, and on the store of another one, by the service's trait. The
//! answers must be the same. Then the first engine's store is asked itself, for a handle must write into the store of its engine.
#![cfg(feature = "sqlite")]
#![allow(unreachable_patterns)]

use std::fmt::Debug;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ciris_keyring::MlDsa65SoftwareSigner;
use ciris_persist::signing::LocalSigner;
use ciris_persist::{BackendDispatch, Engine};
use ed25519_dalek::SigningKey;
use serde_json::json;

async fn open(address: &str) -> Engine {
    let pqc = MlDsa65SoftwareSigner::from_seed_bytes(&[0x5D; 32], "handles").expect("a key");
    let signer = Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[0x5D; 32]),
        "handles".into(),
        Some(Arc::new(pqc)),
        Some("handles".into()),
    ));
    Engine::with_signer_pre_genesis(signer, address)
        .await
        .expect("an engine")
}

#[allow(dead_code)] // the secrets take no instant
fn at(s: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_790_000_000 + s, 0).expect("an instant")
}

/// The task and the thought that a thought and a deferral name: each store asks for them.
async fn parents(engine: &Engine) {
    #[cfg(all(feature = "cirislens_tasks", feature = "cirislens_thoughts"))]
    {
        use ciris_persist::{tasks::TaskService as _, thoughts::ThoughtService as _};
        let task = json!({
            "task_id": "task", "channel_id": "chan", "description": "a parent", "status": "active", "priority": 0,
            "created_at": at(0), "updated_at": at(0), "retry_count": 0, "updated_info_available": false,
            "agent_occurrence_id": "occ",
        });
        let task = serde_json::from_value(task).expect("a task");
        engine
            .tasks()
            .upsert_task(task)
            .await
            .expect("a task is put");
        let thought = json!({
            "thought_id": "thought", "source_task_id": "task", "status": "pending", "created_at": at(0), "updated_at": at(0),
            "content": "a parent", "agent_occurrence_id": "occ",
        });
        let thought = serde_json::from_value(thought).expect("a thought");
        engine
            .thoughts()
            .upsert_thought(thought)
            .await
            .expect("a thought is put");
    }
    let _ = engine;
}

/// What was answered, in order. An id or an instant that the store made itself is another one each time and is written `*`.
#[derive(Default, Debug, PartialEq)]
struct Said(Vec<String>);

impl Said {
    fn note(&mut self, call: &str, answer: &impl Debug) {
        let mut text = format!("{call}: ");
        let mut word = String::new();
        for c in format!("{answer:?} ").chars() {
            if c.is_ascii_alphanumeric() || "-:.+/=".contains(c) {
                word.push(c);
            } else {
                text.push_str(if word.len() >= 20 { "*" } else { &word });
                text.push(c);
                word.clear();
            }
        }
        self.0.push(text);
    }
}

macro_rules! note {
    ($said:ident, $s:ident.$call:ident($($arg:expr),*)) => {
        $said.note(stringify!($call), &$s.$call($($arg),*).await)
    };
}

/// The tests of a handle. `scene` makes the calls, `rows` reads what they left.
macro_rules! handle {
    ($name:ident, $feature:literal, $sqlite:ty, { $($scene:item)* }) => {
        #[cfg(feature = $feature)]
        mod $name {
            use super::*;

            async fn same(address: &str) {
                let (ours, other) = (open(address).await, open(address).await);
                parents(&ours).await;
                parents(&other).await;
                let through = scene(&ours.$name()).await;
                let (direct, left, rows_of_other);
                match (other.backend(), ours.backend()) {
                    #[cfg(feature = "ceg")]
                    (BackendDispatch::Ceg(b), BackendDispatch::Ceg(a)) => {
                        direct = scene(&**b).await;
                        left = rows(&**a).await;
                        rows_of_other = rows(&**b).await;
                    }
                    // AT-THE-CUT
                    (BackendDispatch::Sqlite(b), BackendDispatch::Sqlite(a)) => {
                        direct = scene(&<$sqlite>::new(b.conn_handle())).await;
                        left = rows(&<$sqlite>::new(a.conn_handle())).await;
                        rows_of_other = rows(&<$sqlite>::new(b.conn_handle())).await;
                    }
                    _ => panic!("another store"),
                }
                assert!(through.0.len() > 4);
                for (a, b) in through.0.iter().zip(&direct.0) {
                    assert_eq!(a, b, "the handle answers what the store does");
                }
                assert_eq!(through.0.len(), direct.0.len());
                assert_eq!(left, rows_of_other, "the handle wrote into the store of its engine");
                // two of the new store's tables are not written yet, and say so
                let is_written = !left.0[0].contains("ceg: not yet");
                assert!(!is_written || left.0.iter().any(|t| t.contains("kept")), "a row is left: {left:?}");
            }

            /// `ceg-under-test` opens the new store at a SQLite address; then this is the same scene on a folder.
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn on_sqlite() {
                same("sqlite::memory:").await; // AT-THE-CUT
            }

            #[cfg(feature = "ceg")]
            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            async fn on_the_new_store() {
                same("ceg::memory:").await;
            }

            $($scene)*
        }
    };
}

handle!(
    tasks,
    "cirislens_tasks",
    ciris_persist::tasks::sqlite::SqliteTaskBackend,
    {
        use ciris_persist::tasks::{Task, TaskFilter, TaskService, TaskStatus};

        fn task(id: &str, occurrence: &str) -> Task {
            serde_json::from_value(json!({
            "task_id": id, "channel_id": "chan", "description": "what is to do", "status": "pending", "priority": 3,
            "created_at": at(0), "updated_at": at(0), "retry_count": 0, "updated_info_available": false,
            "agent_occurrence_id": occurrence,
        }))
        .expect("a task")
        }

        async fn scene(s: &impl TaskService) -> Said {
            let mut said = Said::default();
            note!(said, s.upsert_task(task("kept", "occ")));
            note!(said, s.upsert_task(task("gone", "occ")));
            note!(
                said,
                s.upsert_task(Task {
                    priority: 9,
                    ..task("kept", "occ")
                })
            );
            note!(said, s.try_claim_shared_task(task("shared", "__shared__")));
            note!(said, s.try_claim_shared_task(task("shared", "__shared__")));
            note!(
                said,
                s.update_task_status("kept", TaskStatus::Completed, Some(json!({"how": "well"})))
            );
            note!(said, s.update_task_status("none", TaskStatus::Active, None));
            note!(said, s.get_task("kept"));
            note!(said, s.list_tasks(TaskFilter::default(), None, 2));
            note!(said, s.list_tasks(TaskFilter::default(), None, -1));
            note!(said, s.delete_task("gone"));
            note!(said, s.delete_task("gone"));
            said
        }

        async fn rows(s: &impl TaskService) -> Said {
            let mut said = Said::default();
            note!(said, s.list_tasks(TaskFilter::default(), None, 100));
            said
        }
    }
);

handle!(
    thoughts,
    "cirislens_thoughts",
    ciris_persist::thoughts::sqlite::SqliteThoughtBackend,
    {
        use ciris_persist::thoughts::{Thought, ThoughtFilter, ThoughtService, ThoughtStatus};

        fn thought(id: &str, parent: Option<&str>) -> Thought {
            serde_json::from_value(json!({
            "thought_id": id, "source_task_id": "task", "thought_type": "standard", "status": "pending",
            "created_at": at(0), "updated_at": at(0), "round_number": 1, "content": "what was thought",
            "thought_depth": 0, "parent_thought_id": parent, "agent_occurrence_id": "occ",
        }))
        .expect("a thought")
        }

        async fn scene(s: &impl ThoughtService) -> Said {
            let mut said = Said::default();
            note!(said, s.upsert_thought(thought("kept", None)));
            note!(said, s.upsert_thought(thought("child", Some("kept"))));
            note!(said, s.upsert_thought(thought("gone", Some("child"))));
            note!(
                said,
                s.update_thought_status(
                    "kept",
                    ThoughtStatus::Completed,
                    Some(json!({"act": "speak"}))
                )
            );
            note!(
                said,
                s.update_thought_status("none", ThoughtStatus::Failed, None)
            );
            note!(said, s.get_thought("kept"));
            note!(said, s.get_descendants("kept"));
            note!(said, s.list_thoughts(ThoughtFilter::default(), None, 2));
            note!(said, s.list_thoughts(ThoughtFilter::default(), None, -1));
            note!(said, s.delete_thought("gone"));
            note!(said, s.delete_thought("gone"));
            said
        }

        async fn rows(s: &impl ThoughtService) -> Said {
            let mut said = Said::default();
            note!(said, s.list_thoughts(ThoughtFilter::default(), None, 100));
            said
        }
    }
);

handle!(
    tickets,
    "cirislens_tickets",
    ciris_persist::tickets::sqlite::SqliteTicketBackend,
    {
        use ciris_persist::tickets::{Ticket, TicketFilter, TicketService, TicketStatus};

        fn ticket(id: &str) -> Ticket {
            serde_json::from_value(json!({
            "ticket_id": id, "sop": "sop", "ticket_type": "kind", "status": "pending", "priority": 5,
            "email": "a@example.org", "submitted_at": at(0), "last_updated": at(0), "metadata": {}, "automated": false,
            "agent_occurrence_id": "occ", "created_at": at(0),
        }))
        .expect("a ticket")
        }

        async fn scene(s: &impl TicketService) -> Said {
            let mut said = Said::default();
            note!(said, s.upsert_ticket(ticket("kept")));
            note!(said, s.upsert_ticket(ticket("second")));
            note!(
                said,
                s.assign_ticket("kept", "somebody", Some(TicketStatus::Assigned))
            );
            note!(said, s.assign_ticket("none", "somebody", None));
            note!(
                said,
                s.update_ticket_status(
                    "kept",
                    TicketStatus::Completed,
                    Some(at(5)),
                    Some("a note".into())
                )
            );
            note!(
                said,
                s.update_ticket_status("none", TicketStatus::Failed, None, None)
            );
            note!(said, s.get_ticket("kept"));
            note!(said, s.list_tickets(TicketFilter::default(), None, 1));
            note!(said, s.list_tickets(TicketFilter::default(), None, -1));
            said
        }

        async fn rows(s: &impl TicketService) -> Said {
            let mut said = Said::default();
            note!(said, s.list_tickets(TicketFilter::default(), None, 100));
            said
        }
    }
);

handle!(
    correlations,
    "cirislens_correlations",
    ciris_persist::correlations::sqlite::SqliteCorrelationBackend,
    {
        use ciris_persist::correlations::{
            Correlation, CorrelationFilter, CorrelationService, CorrelationStatus,
        };

        fn correlation(id: &str) -> Correlation {
            serde_json::from_value(json!({
            "correlation_id": id, "service_type": "llm", "handler_name": "speak", "action_type": "call",
            "created_at": at(0), "updated_at": at(0), "timestamp": at(0), "trace_id": "t", "agent_occurrence_id": "occ",
        }))
        .expect("a correlation")
        }

        async fn scene(s: &impl CorrelationService) -> Said {
            let mut said = Said::default();
            for id in ["kept", "one", "two", "three"] {
                note!(said, s.record_correlation(correlation(id)));
            }
            note!(
                said,
                s.update_correlation_status(
                    "kept",
                    CorrelationStatus::Completed,
                    Some(json!({"said": "yes"}))
                )
            );
            note!(
                said,
                s.update_correlation_status("none", CorrelationStatus::Failed, None)
            );
            note!(said, s.get_correlation("kept"));
            note!(
                said,
                s.query_correlations(CorrelationFilter::default(), None, 2)
            );
            note!(
                said,
                s.query_correlations(CorrelationFilter::default(), None, -1)
            );
            note!(
                said,
                s.delete_correlations(&["one".to_owned(), "none".to_owned()])
            );
            note!(said, s.delete_correlation("two"));
            note!(said, s.delete_correlation("two"));
            said
        }

        async fn rows(s: &impl CorrelationService) -> Said {
            let mut said = Said::default();
            note!(
                said,
                s.query_correlations(CorrelationFilter::default(), None, 100)
            );
            said
        }
    }
);

handle!(
    deferral_reports,
    "cirislens_deferral_reports",
    ciris_persist::deferral_reports::sqlite::SqliteDeferralReportBackend,
    {
        use ciris_persist::deferral_reports::{
            DeferralFilter, DeferralReport, DeferralReportService,
        };

        fn report(id: &str) -> DeferralReport {
            serde_json::from_value(json!({
                "message_id": id, "task_id": "task", "thought_id": "thought", "package": {"why": "a person decides"},
                "created_at": at(0),
            }))
            .expect("a report")
        }

        async fn scene(s: &impl DeferralReportService) -> Said {
            let mut said = Said::default();
            note!(said, s.record_deferral(report("kept")));
            note!(said, s.record_deferral(report("kept")));
            note!(said, s.record_deferral(report("done")));
            note!(
                said,
                s.resolve_deferral("done", at(5), Some("approved".into()))
            );
            note!(said, s.resolve_deferral("none", at(5), None));
            note!(said, s.get_deferral("done"));
            note!(said, s.list_active_deferrals(DeferralFilter::default(), 10));
            note!(said, s.list_active_deferrals(DeferralFilter::default(), -1));
            said
        }

        async fn rows(s: &impl DeferralReportService) -> Said {
            let mut said = Said::default();
            note!(
                said,
                s.list_active_deferrals(DeferralFilter::default(), 100)
            );
            said
        }
    }
);

handle!(
    secrets,
    "secrets",
    ciris_persist::secrets::sqlite::SqliteSecretsBackend,
    {
        use ciris_persist::pipeline::classify::Sensitivity;
        use ciris_persist::secrets::types::{
            DecapsulationContext, DetectedSecret, FilterUpdateRequest, SecretsListFilter,
        };
        use ciris_persist::secrets::SecretsService;

        fn me() -> String {
            "me".to_owned()
        }

        fn detected(id: &str) -> DetectedSecret {
            serde_json::from_value(json!({
            "secret_uuid": id, "value": "a detected value", "description": "kept", "sensitivity": "high",
            "detected_pattern": "regex",
        }))
        .expect("a secret")
        }

        async fn scene(s: &impl SecretsService) -> Said {
            let mut said = Said::default();
            note!(said, s.is_healthy());
            note!(said, s.encrypt("too early"));
            note!(said, s.rotate_master_key(None, me()));
            note!(said, s.test_encryption());
            let sealed = s.encrypt("a payload").await.expect("sealed");
            note!(said, s.decrypt(&sealed));
            note!(
                said,
                s.store_secret("a name".into(), "a value".into(), me())
            );
            note!(said, s.retrieve_secret("a name", me()));
            note!(said, s.retrieve_secret("no name", me()));
            for _ in 0..2 {
                note!(
                    said,
                    s.try_claim_secret(
                        "a claimed value",
                        "claimed",
                        Sensitivity::High,
                        vec!["tool".into()],
                        me()
                    )
                );
            }
            let id = "3f2b6c1e-58a4-4d0b-9c77-1a2b3c4d5e6f";
            for _ in 0..2 {
                note!(said, s.store_detected_secret(detected(id), me()));
            }
            note!(said, s.recall_secret(id, "to see".into(), me(), true));
            let (config_id, new_config) = (
                "global".into(),
                json!({"patterns": [{"regex": "pw-[0-9]+", "description": "pw"}]}),
            );
            note!(
                said,
                s.update_filter_config(
                    FilterUpdateRequest {
                        config_id,
                        new_config
                    },
                    me()
                )
            );
            note!(said, s.get_filter_config());
            note!(
                said,
                s.process_incoming_text("the word is pw-123, he said", "message", me())
            );
            let ctx = DecapsulationContext {
                action_type: "tool".into(),
                accessor: me(),
                purpose: "to act".into(),
                trace_id: None,
                thought_id: None,
            };
            note!(
                said,
                s.decapsulate_secrets_in_parameters(
                    "tool",
                    json!({"p": format!("{{SECRET:{id}:kept}}")}),
                    ctx
                )
            );
            let key = s.rotate_master_key(None, me()).await.expect("another key");
            let change = s
                .reencrypt_all(key.clone(), me())
                .await
                .expect("under the other key");
            said.note(
                "reencrypt_all",
                &(change.success, change.secrets_reencrypted, change.failures),
            );
            note!(said, s.migrate_to_hardware_key(me()));
            note!(
                said,
                s.list_stored_secrets(100, SecretsListFilter::default())
            );
            note!(said, s.get_access_logs(Some(id), 100));
            note!(said, s.get_service_stats());
            let listed = s
                .list_stored_secrets(100, SecretsListFilter::default())
                .await
                .expect("a list");
            let claimed = listed
                .iter()
                .find(|r| r.description == "claimed")
                .expect("the claimed one");
            note!(said, s.forget_secret(&claimed.uuid, me()));
            note!(said, s.forget_secret(&claimed.uuid, me()));
            said
        }

        async fn rows(s: &impl SecretsService) -> Said {
            let mut said = Said::default();
            note!(
                said,
                s.list_stored_secrets(100, SecretsListFilter::default())
            );
            note!(said, s.get_access_logs(None, 100));
            said
        }
    }
);
