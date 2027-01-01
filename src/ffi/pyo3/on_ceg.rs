//! What the Python calls ask of the new store (`crate::store::ceg`) and no file of the store answers yet. Each function here
//! says "not yet: <its name>", as the store's own do, so that the calls in `pyo3.rs` are written once. **A service that is
//! written for the store takes its block here away**; the compiler names it, for a trait has one implementation for a type.
//! A function of [`AuditOnCeg`] gives way by itself: one of the store's own with the same name goes before it.

use std::sync::Arc;

use chrono::{DateTime, Utc};

#[allow(unused_imports)]
use crate::store::ceg::{not_yet, CegBackend};

crate::store::ceg::service_errors!(
    #[cfg(feature = "telemetry")]
    crate::telemetry::Error,
    #[cfg(feature = "cirisincident")]
    crate::incident::Error,
    #[cfg(feature = "cirislens_creation_ceremonies")]
    crate::creation_ceremonies::Error,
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

#[cfg(test)]
mod tests {
    use pyo3::Python;

    use crate::ffi::pyo3::{translate_error_kind, Permanent, Transient};
    use crate::store::ceg::{not_kept, not_yet, BackendError};

    /// What is never on this store comes to Python as an error that no host asks again for, and what a backend says does not.
    fn of<E: BackendError + std::fmt::Display>(kind: fn(&E) -> &'static str) {
        Python::initialize();
        let to_python = |e: E| translate_error_kind(kind(&e), e.to_string());
        Python::attach(|py| {
            for (e, says) in [
                (
                    not_yet::<(), E>("a_call").unwrap_err(),
                    "ceg: not yet: a_call",
                ),
                (
                    not_kept::<(), E>("a_call", "such rows").unwrap_err(),
                    "this store keeps no such rows",
                ),
            ] {
                let said = e.to_string();
                assert!(said.contains(says), "{said}");
                assert!(to_python(e).is_instance_of::<Permanent>(py), "{said}");
            }
            assert!(to_python(E::backend("busy".into())).is_instance_of::<Transient>(py));
        });
    }

    #[test]
    fn what_is_never_on_this_store_is_a_permanent_error() {
        of(crate::maintenance::Error::kind);
        #[cfg(feature = "cirislens_tasks")]
        of(crate::tasks::Error::kind);
        #[cfg(feature = "cirislens_thoughts")]
        of(crate::thoughts::Error::kind);
        #[cfg(feature = "cirislens_tickets")]
        of(crate::tickets::Error::kind);
        #[cfg(feature = "cirislens_correlations")]
        of(crate::correlations::Error::kind);
        #[cfg(feature = "cirislens_deferral_reports")]
        of(crate::deferral_reports::Error::kind);
        #[cfg(feature = "secrets")]
        of(crate::secrets::SecretsError::kind);
        #[cfg(feature = "cirisaudit")]
        of(crate::audit::Error::kind);
        #[cfg(feature = "cirisgraph")]
        of(crate::graph::Error::kind);
        #[cfg(feature = "cirislens_wa_cert")]
        of(crate::wa_cert::Error::kind);
        #[cfg(feature = "cirislens_service_token_revocation")]
        of(crate::service_token_revocation::Error::kind);
        #[cfg(feature = "telemetry")]
        of(crate::telemetry::Error::kind);
        #[cfg(feature = "cirisincident")]
        of(crate::incident::Error::kind);
        #[cfg(feature = "cirislens_creation_ceremonies")]
        of(crate::creation_ceremonies::Error::kind);
    }
}
