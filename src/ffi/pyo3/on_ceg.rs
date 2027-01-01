//! What the Python calls ask of the new store (`crate::store::ceg`) and no file of the store answers yet. Each function here
//! says "not yet: <its name>", as the store's own do, so that the calls in `pyo3.rs` are written once. **A service that is
//! written for the store takes its block here away**; the compiler names it, for a trait has one implementation for a type.
//! A function of [`AuditOnCeg`] gives way by itself: one of the store's own with the same name goes before it.

use std::sync::Arc;

use chrono::{DateTime, Utc};

#[allow(unused_imports)]
use crate::store::ceg::{not_yet, BackendError, CegBackend};

macro_rules! says_backend {
    ($($(#[$when:meta])* $error:ty),* $(,)?) => {$(
        $(#[$when])*
        impl BackendError for $error {
            fn backend(said: String) -> Self {
                <$error>::Backend(said)
            }
        }
    )*};
}
says_backend!(
    #[cfg(feature = "telemetry")]
    crate::telemetry::Error,
    #[cfg(feature = "cirisincident")]
    crate::incident::Error,
    #[cfg(feature = "cirislens_wa_cert")]
    crate::wa_cert::Error,
    #[cfg(feature = "cirislens_creation_ceremonies")]
    crate::creation_ceremonies::Error,
    #[cfg(feature = "cirislens_service_token_revocation")]
    crate::service_token_revocation::Error,
);

/// What of the audit has no trait.
pub(super) trait AuditOnCeg {
    /// The signer of the audit's heads.
    #[cfg(feature = "cirisaudit")]
    fn set_merkle_signer(&self, signer: Option<Arc<crate::signing::LocalSigner>>);

    /// Every tenant that has an entry, each once.
    #[cfg(feature = "cirisaudit")]
    async fn audit_tenants(&self) -> Result<Vec<String>, crate::audit::Error>;

    async fn register_accord_public_key(
        &self,
        key_id: &str,
        public_key_base64: &str,
        algorithm: &str,
        description: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        added_by: Option<&str>,
    ) -> Result<crate::store::KeyRegistrationOutcome, crate::store::Error>;
}

impl AuditOnCeg for CegBackend {
    #[cfg(feature = "cirisaudit")]
    fn set_merkle_signer(&self, _: Option<Arc<crate::signing::LocalSigner>>) {
        tracing::debug!("ceg: not yet: set_merkle_signer: no head of the audit is made");
    }

    #[cfg(feature = "cirisaudit")]
    async fn audit_tenants(&self) -> Result<Vec<String>, crate::audit::Error> {
        not_yet("audit_tenants")
    }

    async fn register_accord_public_key(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: Option<DateTime<Utc>>,
        _: Option<&str>,
    ) -> Result<crate::store::KeyRegistrationOutcome, crate::store::Error> {
        not_yet("register_accord_public_key")
    }
}

#[cfg(feature = "telemetry")]
mod telemetry {
    use super::*;
    use crate::telemetry::types::*;
    use crate::telemetry::{Error, TelemetryService};

    impl TelemetryService for CegBackend {
        async fn record_metric(&self, _: MetricObservation) -> Result<(), Error> {
            not_yet("record_metric")
        }

        async fn record_metrics_batch(&self, _: &[MetricObservation]) -> Result<u64, Error> {
            not_yet("record_metrics_batch")
        }

        async fn list_metrics(
            &self,
            _: MetricFilter,
            _: Option<MetricCursor>,
            _: i64,
        ) -> Result<MetricListPage, Error> {
            not_yet("list_metrics")
        }

        async fn consolidate_period(
            &self,
            _: ConsolidationRequest,
        ) -> Result<ConsolidationOutcome, Error> {
            not_yet("consolidate_period")
        }

        async fn query_summaries(
            &self,
            _: ConsolidationLevel,
            _: &str,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> Result<Vec<MetricSummary>, Error> {
            not_yet("query_summaries")
        }

        async fn get_summary(
            &self,
            _: ConsolidationLevel,
            _: &str,
            _: &str,
            _: DateTime<Utc>,
        ) -> Result<Option<MetricSummary>, Error> {
            not_yet("get_summary")
        }

        async fn prune_summaries(
            &self,
            _: ConsolidationLevel,
            _: &str,
            _: DateTime<Utc>,
        ) -> Result<u64, Error> {
            not_yet("prune_summaries")
        }

        async fn count_edges_by_relationship_in_window(
            &self,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> Result<std::collections::HashMap<String, u64>, Error> {
            not_yet("count_edges_by_relationship_in_window")
        }

        async fn consolidate_tasks(
            &self,
            _: ConsolidationRequest,
        ) -> Result<TypedConsolidationOutcome, Error> {
            not_yet("consolidate_tasks")
        }

        async fn consolidate_conversations(
            &self,
            _: ConsolidationRequest,
        ) -> Result<TypedConsolidationOutcome, Error> {
            not_yet("consolidate_conversations")
        }

        async fn consolidate_traces(
            &self,
            _: ConsolidationRequest,
        ) -> Result<TypedConsolidationOutcome, Error> {
            not_yet("consolidate_traces")
        }

        async fn consolidate_audit(
            &self,
            _: ConsolidationRequest,
        ) -> Result<TypedConsolidationOutcome, Error> {
            not_yet("consolidate_audit")
        }

        async fn query_summary_nodes(
            &self,
            _: &str,
            _: ConsolidationLevel,
            _: &str,
            _: DateTime<Utc>,
            _: DateTime<Utc>,
        ) -> Result<Vec<serde_json::Value>, Error> {
            not_yet("query_summary_nodes")
        }
    }
}

#[cfg(feature = "cirisincident")]
mod incidents {
    use super::*;
    use crate::incident::types::*;
    use crate::incident::{Error, IncidentService};

    impl IncidentService for CegBackend {
        async fn record_incident(&self, _: Incident) -> Result<String, Error> {
            not_yet("record_incident")
        }

        async fn transition_state(&self, _: IncidentTransition) -> Result<(), Error> {
            not_yet("transition_state")
        }

        async fn list_incidents(
            &self,
            _: IncidentFilter,
            _: Option<IncidentCursor>,
            _: i64,
        ) -> Result<IncidentListPage, Error> {
            not_yet("list_incidents")
        }

        async fn correlate(&self, _: &str, _: &str) -> Result<Vec<IncidentRef>, Error> {
            not_yet("correlate")
        }
    }
}

#[cfg(feature = "cirislens_wa_cert")]
mod certificates {
    use super::*;
    use crate::wa_cert::types::{WaCert, WaRole};
    use crate::wa_cert::{Error, WaCertService};

    impl WaCertService for CegBackend {
        async fn upsert_wa_cert(&self, _: WaCert) -> Result<(), Error> {
            not_yet("upsert_wa_cert")
        }

        async fn get_wa_cert(&self, _: &str) -> Result<Option<WaCert>, Error> {
            not_yet("get_wa_cert")
        }

        async fn get_by_kid(&self, _: &str) -> Result<Option<WaCert>, Error> {
            not_yet("get_by_kid")
        }

        async fn get_by_oauth(&self, _: &str, _: &str) -> Result<Option<WaCert>, Error> {
            not_yet("get_by_oauth")
        }

        async fn list_by_role(&self, _: WaRole, _: i64) -> Result<Vec<WaCert>, Error> {
            not_yet("list_by_role")
        }

        async fn set_active(&self, _: &str, _: bool) -> Result<bool, Error> {
            not_yet("set_active")
        }

        async fn update_last_login(&self, _: &str, _: DateTime<Utc>) -> Result<bool, Error> {
            not_yet("update_last_login")
        }
    }
}

#[cfg(feature = "cirislens_creation_ceremonies")]
mod ceremonies {
    use super::*;
    use crate::creation_ceremonies::{
        CeremonyFilter, CeremonyStatus, CreationCeremony, CreationCeremonyService, Error,
    };

    impl CreationCeremonyService for CegBackend {
        async fn record_ceremony(
            &self,
            _: CreationCeremony,
        ) -> Result<crate::ClaimResult<CreationCeremony>, Error> {
            not_yet("record_ceremony")
        }

        async fn get_ceremony(&self, _: &str) -> Result<Option<CreationCeremony>, Error> {
            not_yet("get_ceremony")
        }

        async fn list_ceremonies(
            &self,
            _: CeremonyFilter,
            _: i64,
        ) -> Result<Vec<CreationCeremony>, Error> {
            not_yet("list_ceremonies")
        }

        async fn update_ceremony_status(&self, _: &str, _: CeremonyStatus) -> Result<bool, Error> {
            not_yet("update_ceremony_status")
        }
    }
}

#[cfg(feature = "cirislens_service_token_revocation")]
mod service_tokens {
    use super::*;
    use crate::service_token_revocation::{
        Error, RevokedServiceToken, ServiceTokenRevocationService,
    };

    impl ServiceTokenRevocationService for CegBackend {
        async fn record_revocation(&self, _: RevokedServiceToken) -> Result<(), Error> {
            not_yet("record_revocation")
        }

        async fn list_revocations(&self) -> Result<Vec<RevokedServiceToken>, Error> {
            not_yet("list_revocations")
        }

        async fn check_revocation(&self, _: &str) -> Result<Option<RevokedServiceToken>, Error> {
            not_yet("check_revocation")
        }
    }
}

/// The tables of an agent 2.8 (`graph_nodes`, `graph_edges`) stood in the same SQLite file. This store never has any, so the
/// answer is SQLite's for a file without them: done, with nothing read.
#[cfg(feature = "cirislens_legacy_migration")]
impl crate::legacy_migration::LegacyMigrationService for CegBackend {
    async fn run_legacy_graph_migration(
        &self,
        options: crate::legacy_migration::LegacyMigrationOptions,
    ) -> Result<crate::legacy_migration::LegacyMigrationStats, crate::legacy_migration::Error> {
        if options.legacy_schema != "public" {
            return Err(crate::legacy_migration::Error::InvalidArgument(format!(
                "this store has no schema namespace; legacy_schema must be \"public\" (got {:?})",
                options.legacy_schema
            )));
        }
        Ok(crate::legacy_migration::LegacyMigrationStats::empty())
    }
}
