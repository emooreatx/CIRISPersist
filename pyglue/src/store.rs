//! The one place that knows which stores there are. Every call of the surface names the table it asks, and [`on_store!`] finds the store.

use std::sync::Arc;

use ::ciris_persist::engine::BackendDispatch;

/// Runs `$body` with `$backend` bound to an `Arc` of what answers for the table `$kind` in the store that is open.
macro_rules! on_store {
    ($self:ident, $kind:ident, |$backend:ident| $body:expr) => {
        match &$self.backend {
            #[cfg(feature = "ceg")]
            ::ciris_persist::engine::BackendDispatch::Ceg(store) => {
                let $backend = store.clone();
                $body
            }
            ::ciris_persist::engine::BackendDispatch::Sqlite(store) => {
                let $backend = on_sqlite!($self, $kind, store);
                $body
            }
            #[allow(unreachable_patterns)] // Persist has more stores with more features
            _ => unreachable!("this crate opens no other store"),
        }
    };
}

/// The type that answers for a table in an SQLite store. The new store answers for all of them itself.
macro_rules! on_sqlite {
    ($self:ident, store, $s:ident) => {
        $s.clone()
    };
    ($self:ident, signed_audit, $s:ident) => {{
        let _ = $s; // its audit with the signer is kept beside it
        $self
            .sqlite_audit
            .clone()
            .expect("an SQLite store has its audit from the start")
    }};
    ($self:ident, secrets, $s:ident) => {
        on_sqlite!(@ $s, secrets::sqlite::SqliteSecretsBackend)
    };
    ($self:ident, graph, $s:ident) => {
        on_sqlite!(@ $s, graph::sqlite::SqliteGraphBackend)
    };
    ($self:ident, wa_cert, $s:ident) => {
        on_sqlite!(@ $s, wa_cert::sqlite::SqliteWaCertBackend)
    };
    ($self:ident, tasks, $s:ident) => {
        on_sqlite!(@ $s, tasks::sqlite::SqliteTaskBackend)
    };
    ($self:ident, thoughts, $s:ident) => {
        on_sqlite!(@ $s, thoughts::sqlite::SqliteThoughtBackend)
    };
    ($self:ident, correlations, $s:ident) => {
        on_sqlite!(@ $s, correlations::sqlite::SqliteCorrelationBackend)
    };
    ($self:ident, audit, $s:ident) => {
        on_sqlite!(@ $s, audit::sqlite::SqliteAuditBackend)
    };
    ($self:ident, tickets, $s:ident) => {
        on_sqlite!(@ $s, tickets::sqlite::SqliteTicketBackend)
    };
    ($self:ident, service_token_revocation, $s:ident) => {
        on_sqlite!(@ $s, service_token_revocation::sqlite::SqliteServiceTokenRevocationBackend)
    };
    ($self:ident, deferral_reports, $s:ident) => {
        on_sqlite!(@ $s, deferral_reports::sqlite::SqliteDeferralReportBackend)
    };
    ($self:ident, maintenance, $s:ident) => {
        on_sqlite!(@ $s, maintenance::sqlite::SqliteMaintenanceBackend)
    };
    ($self:ident, legacy_migration, $s:ident) => {
        on_sqlite!(@ $s, legacy_migration::sqlite::SqliteLegacyMigrationBackend)
    };
    (@ $s:ident, $($path:ident)::+) => {
        ::std::sync::Arc::new(::ciris_persist::$($path)::+::new($s.conn_handle()))
    };
}

/// Gives the audit its signer: without one no head of it is signed. The new store keeps the signer. For SQLite the type that has it is
/// answered, and is kept with the engine.
#[cfg(feature = "cirisaudit")]
pub(crate) fn with_audit_signer(
    backend: &BackendDispatch,
    signer: Option<&Arc<::ciris_persist::signing::LocalSigner>>,
) -> Option<Arc<::ciris_persist::audit::sqlite::SqliteAuditBackend>> {
    match backend {
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(store) => {
            #[allow(unused_imports)] // until the store has its own
            use crate::ffi::pyo3::on_ceg::AuditOnCeg as _;
            if let Some(signer) = signer {
                store.set_merkle_signer(Some(signer.clone()));
            }
            None
        }
        BackendDispatch::Sqlite(store) => {
            let audit =
                ::ciris_persist::audit::sqlite::SqliteAuditBackend::new(store.conn_handle());
            if let Some(signer) = signer {
                audit.set_merkle_signer(Some(signer.clone()));
            }
            Some(Arc::new(audit))
        }
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

/// The upkeep. `force_vacuum` is SQLite's: the new store gives space back as it goes.
pub(crate) async fn maintain(
    backend: &BackendDispatch,
    force_vacuum: bool,
) -> Result<::ciris_persist::maintenance::MaintenanceReport, ::ciris_persist::maintenance::Error> {
    match backend {
        #[cfg(feature = "ceg")]
        BackendDispatch::Ceg(store) => {
            ::ciris_persist::maintenance::MaintenanceService::maintain(&**store).await
        }
        BackendDispatch::Sqlite(store) => {
            ::ciris_persist::maintenance::sqlite::SqliteMaintenanceBackend::new(store.conn_handle())
                .maintain_with(force_vacuum)
                .await
        }
        #[allow(unreachable_patterns)]
        _ => unreachable!("this crate opens no other store"),
    }
}
