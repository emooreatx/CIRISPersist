//! **The tables of an agent's work, as doors that name no store** (CIRISPersist#1389), in the style of [`Engine::graph`].
//!
//! [`Engine::tasks`], [`Engine::thoughts`], [`Engine::tickets`], [`Engine::correlations`], [`Engine::deferral_reports`] and
//! [`Engine::secrets`] give a value that is the service. A host calls the service's trait on it and cannot look inside. Nothing is decided
//! here: each call is the same call on the store.
//!
//! Each call names the trait in full. The new store has functions of its own with the names of the traits', and one that is called on the
//! store by its name alone would be that one.

use std::sync::Arc;

use super::{BackendDispatch, Engine};

macro_rules! handle {
    (
        $(#[doc = $words:literal])* #[cfg($when:meta)]
        $name:ident, $service:ident of $module:ident, $error:ty, $sqlite:ty {
            $(fn $call:ident($($arg:ident: $of:ty),*) -> $gives:ty;)*
        }
    ) => {
        $(#[doc = $words])*
        #[cfg($when)]
        #[derive(Clone)]
        pub struct $name($module::Inside);

        #[cfg($when)]
        mod $module {
            use super::*;

            #[derive(Clone)]
            pub(super) enum Inside {
                #[cfg(feature = "sqlite")]
                Sqlite(Arc<$sqlite>),
                #[cfg(feature = "ceg")]
                Ceg(Arc<crate::store::ceg::CegBackend>),
                #[cfg(feature = "postgres")]
                Postgres(Arc<crate::store::PostgresBackend>),
            }

            impl $name {
                pub(super) fn of(engine: &Engine) -> Self {
                    Self(match &engine.backend {
                        #[cfg(feature = "sqlite")]
                        BackendDispatch::Sqlite(b) => {
                            Inside::Sqlite(Arc::new(<$sqlite>::new(b.conn_handle())))
                        }
                        #[cfg(feature = "ceg")]
                        BackendDispatch::Ceg(b) => Inside::Ceg(b.clone()),
                        #[cfg(feature = "postgres")]
                        BackendDispatch::Postgres(b) => Inside::Postgres(b.clone()),
                    })
                }
            }

            impl crate::$module::$service for $name {
                $(async fn $call(&self, $($arg: $of),*) -> Result<$gives, $error> {
                    match &self.0 {
                        #[cfg(feature = "sqlite")]
                        Inside::Sqlite(b) => crate::$module::$service::$call(&**b, $($arg),*).await,
                        #[cfg(feature = "ceg")]
                        Inside::Ceg(b) => crate::$module::$service::$call(&**b, $($arg),*).await,
                        #[cfg(feature = "postgres")]
                        Inside::Postgres(b) => crate::$module::$service::$call(&**b, $($arg),*).await,
                    }
                })*
            }
        }
    };
}

handle! {
    /// **The tasks of an agent**, in the store that this Engine has open. What [`Engine::tasks`] gives.
    #[cfg(feature = "cirislens_tasks")]
    EngineTasks, TaskService of tasks, crate::tasks::Error, crate::tasks::sqlite::SqliteTaskBackend {
        fn upsert_task(task: crate::tasks::Task) -> crate::tasks::types::TaskUpsertOutcome;
        fn get_task(task_id: &str) -> Option<crate::tasks::Task>;
        fn list_tasks(filter: crate::tasks::TaskFilter, cursor: Option<crate::tasks::TaskCursor>, limit: i64) -> crate::tasks::TaskListPage;
        fn update_task_status(task_id: &str, new_status: crate::tasks::TaskStatus, outcome: Option<serde_json::Value>) -> bool;
        fn try_claim_shared_task(task: crate::tasks::Task) -> crate::ClaimResult<crate::tasks::Task>;
        fn delete_task(task_id: &str) -> bool;
    }
}

handle! {
    /// **The thoughts of an agent**, in the store that this Engine has open. What [`Engine::thoughts`] gives.
    #[cfg(feature = "cirislens_thoughts")]
    EngineThoughts, ThoughtService of thoughts, crate::thoughts::Error, crate::thoughts::sqlite::SqliteThoughtBackend {
        fn upsert_thought(thought: crate::thoughts::Thought) -> ();
        fn get_thought(thought_id: &str) -> Option<crate::thoughts::Thought>;
        fn list_thoughts(filter: crate::thoughts::ThoughtFilter, cursor: Option<crate::thoughts::ThoughtCursor>, limit: i64) -> crate::thoughts::ThoughtListPage;
        fn update_thought_status(thought_id: &str, new_status: crate::thoughts::ThoughtStatus, final_action: Option<serde_json::Value>) -> bool;
        fn get_descendants(thought_id: &str) -> Vec<crate::thoughts::Thought>;
        fn delete_thought(thought_id: &str) -> bool;
    }
}

handle! {
    /// **The tickets**, in the store that this Engine has open. What [`Engine::tickets`] gives.
    #[cfg(feature = "cirislens_tickets")]
    EngineTickets, TicketService of tickets, crate::tickets::Error, crate::tickets::sqlite::SqliteTicketBackend {
        fn upsert_ticket(ticket: crate::tickets::Ticket) -> ();
        fn get_ticket(ticket_id: &str) -> Option<crate::tickets::Ticket>;
        fn list_tickets(filter: crate::tickets::TicketFilter, cursor: Option<crate::tickets::TicketCursor>, limit: i64) -> crate::tickets::TicketListPage;
        fn assign_ticket(ticket_id: &str, user_identifier: &str, new_status: Option<crate::tickets::TicketStatus>) -> bool;
        fn update_ticket_status(ticket_id: &str, new_status: crate::tickets::TicketStatus, completed_at: Option<chrono::DateTime<chrono::Utc>>, notes: Option<String>) -> bool;
    }
}

handle! {
    /// **What an agent's services were asked and answered**, in the store that this Engine has open. What [`Engine::correlations`] gives.
    #[cfg(feature = "cirislens_correlations")]
    EngineCorrelations, CorrelationService of correlations, crate::correlations::Error, crate::correlations::sqlite::SqliteCorrelationBackend {
        fn record_correlation(correlation: crate::correlations::Correlation) -> ();
        fn get_correlation(correlation_id: &str) -> Option<crate::correlations::Correlation>;
        fn update_correlation_status(correlation_id: &str, new_status: crate::correlations::CorrelationStatus, response_data: Option<serde_json::Value>) -> bool;
        fn delete_correlations(correlation_ids: &[String]) -> u64;
        fn delete_correlation(correlation_id: &str) -> bool;
        fn query_correlations(filter: crate::correlations::CorrelationFilter, cursor: Option<crate::correlations::CorrelationCursor>, limit: i64) -> crate::correlations::CorrelationListPage;
    }
}

handle! {
    /// **What an agent deferred to a person**, in the store that this Engine has open. What [`Engine::deferral_reports`] gives.
    #[cfg(feature = "cirislens_deferral_reports")]
    EngineDeferralReports, DeferralReportService of deferral_reports, crate::deferral_reports::Error, crate::deferral_reports::sqlite::SqliteDeferralReportBackend {
        fn record_deferral(report: crate::deferral_reports::DeferralReport) -> crate::ClaimResult<crate::deferral_reports::DeferralReport>;
        fn get_deferral(message_id: &str) -> Option<crate::deferral_reports::DeferralReport>;
        fn list_active_deferrals(filter: crate::deferral_reports::DeferralFilter, limit: i64) -> Vec<crate::deferral_reports::DeferralReport>;
        fn resolve_deferral(message_id: &str, resolved_at: chrono::DateTime<chrono::Utc>, resolution_notes: Option<String>) -> bool;
    }
}

handle! {
    /// **The secrets that were taken out of an agent's texts**, in the store that this Engine has open. What [`Engine::secrets`] gives.
    #[cfg(feature = "secrets")]
    EngineSecrets, SecretsService of secrets, crate::secrets::SecretsError, crate::secrets::sqlite::SqliteSecretsBackend {
        fn store_secret(key: String, value: String, accessor: String) -> ();
        fn retrieve_secret(key: &str, accessor: String) -> Option<String>;
        fn recall_secret(uuid: &str, purpose: String, accessor: String, decrypt: bool) -> Option<crate::secrets::SecretRecallResult>;
        fn list_stored_secrets(limit: usize, filter: crate::secrets::SecretsListFilter) -> Vec<crate::secrets::SecretReference>;
        fn forget_secret(uuid: &str, accessor: String) -> bool;
        fn process_incoming_text(text: &str, source_message_id: &str, accessor: String) -> (String, Vec<crate::secrets::SecretReference>);
        fn decapsulate_secrets_in_parameters(action_type: &str, action_params: serde_json::Value, ctx: crate::secrets::DecapsulationContext) -> serde_json::Value;
        fn encrypt(plaintext: &str) -> String;
        fn decrypt(ciphertext: &str) -> String;
        fn get_filter_config() -> crate::secrets::FilterConfig;
        fn update_filter_config(updates: crate::secrets::FilterUpdateRequest, accessor: String) -> crate::secrets::FilterUpdateResult;
        fn get_service_stats() -> crate::secrets::SecretsServiceStats;
        fn is_healthy() -> bool;
        fn get_access_logs(secret_uuid: Option<&str>, limit: usize) -> Vec<crate::secrets::AccessLogEntry>;
        fn reencrypt_all(new_master_key_ref: crate::secrets::MasterKeyRef, accessor: String) -> crate::secrets::RotationResult;
        fn rotate_master_key(new_master: Option<Vec<u8>>, accessor: String) -> crate::secrets::MasterKeyRef;
        fn test_encryption() -> bool;
        fn migrate_to_hardware_key(accessor: String) -> crate::secrets::MasterKeyRef;
        fn try_claim_secret(plaintext: &str, description: &str, sensitivity: crate::pipeline::classify::Sensitivity, auto_decapsulate_for_actions: Vec<String>, accessor: String) -> crate::ClaimResult<crate::secrets::SecretReference>;
        fn store_detected_secret(payload: crate::secrets::DetectedSecret, accessor: String) -> crate::ClaimResult<crate::secrets::SecretReference>;
    }
}

impl Engine {
    /// **The tasks of an agent**, on whichever store this Engine has: a host calls [`TaskService`](crate::tasks::TaskService) on it.
    #[cfg(feature = "cirislens_tasks")]
    #[must_use]
    pub fn tasks(&self) -> EngineTasks {
        EngineTasks::of(self)
    }

    /// **The thoughts of an agent**, on whichever store this Engine has: a host calls [`ThoughtService`](crate::thoughts::ThoughtService)
    /// on it.
    #[cfg(feature = "cirislens_thoughts")]
    #[must_use]
    pub fn thoughts(&self) -> EngineThoughts {
        EngineThoughts::of(self)
    }

    /// **The tickets**, on whichever store this Engine has: a host calls [`TicketService`](crate::tickets::TicketService) on it.
    #[cfg(feature = "cirislens_tickets")]
    #[must_use]
    pub fn tickets(&self) -> EngineTickets {
        EngineTickets::of(self)
    }

    /// **What an agent's services were asked and answered**, on whichever store this Engine has: a host calls
    /// [`CorrelationService`](crate::correlations::CorrelationService) on it.
    #[cfg(feature = "cirislens_correlations")]
    #[must_use]
    pub fn correlations(&self) -> EngineCorrelations {
        EngineCorrelations::of(self)
    }

    /// **What an agent deferred to a person**, on whichever store this Engine has: a host calls
    /// [`DeferralReportService`](crate::deferral_reports::DeferralReportService) on it.
    #[cfg(feature = "cirislens_deferral_reports")]
    #[must_use]
    pub fn deferral_reports(&self) -> EngineDeferralReports {
        EngineDeferralReports::of(self)
    }

    /// **The secrets that were taken out of an agent's texts**, on whichever store this Engine has: a host calls
    /// [`SecretsService`](crate::secrets::SecretsService) on it.
    #[cfg(feature = "secrets")]
    #[must_use]
    pub fn secrets(&self) -> EngineSecrets {
        EngineSecrets::of(self)
    }
}
