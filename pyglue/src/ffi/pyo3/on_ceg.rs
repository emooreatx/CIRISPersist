//! What the Python calls ask of the new store (`::ciris_persist::store::ceg`) and no file of the store answers yet. Each function here
//! says "not yet: <its name>", as the store's own do, so that the calls in `pyo3.rs` are written once. **A service that is
//! written for the store takes its block here away**; the compiler names it, for a trait has one implementation for a type.
//! A function of [`AuditOnCeg`] gives way by itself: one of the store's own with the same name goes before it.

use std::sync::Arc;

use chrono::{DateTime, Utc};

#[allow(unused_imports)]
use ::ciris_persist::store::ceg::CegBackend;

/// What of the audit has no trait.
pub(crate) trait AuditOnCeg {
    /// The signer of the audit's heads.
    #[cfg(feature = "cirisaudit")]
    fn set_merkle_signer(&self, signer: Option<Arc<::ciris_persist::signing::LocalSigner>>);

    /// Every tenant that has an entry, each once.
    #[cfg(feature = "cirisaudit")]
    async fn audit_tenants(&self) -> Result<Vec<String>, ::ciris_persist::audit::Error>;

    async fn register_accord_public_key(
        &self,
        key_id: &str,
        public_key_base64: &str,
        algorithm: &str,
        description: Option<&str>,
        expires_at: Option<DateTime<Utc>>,
        added_by: Option<&str>,
    ) -> Result<::ciris_persist::store::KeyRegistrationOutcome, ::ciris_persist::store::Error>;
}

impl AuditOnCeg for CegBackend {
    #[cfg(feature = "cirisaudit")]
    fn set_merkle_signer(&self, _: Option<Arc<::ciris_persist::signing::LocalSigner>>) {
        tracing::debug!("ceg: not yet: set_merkle_signer: no head of the audit is made");
    }

    #[cfg(feature = "cirisaudit")]
    async fn audit_tenants(&self) -> Result<Vec<String>, ::ciris_persist::audit::Error> {
        Err(::ciris_persist::audit::Error::NotImplemented(
            "audit_tenants",
        ))
    }

    async fn register_accord_public_key(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: Option<DateTime<Utc>>,
        _: Option<&str>,
    ) -> Result<::ciris_persist::store::KeyRegistrationOutcome, ::ciris_persist::store::Error> {
        Err(::ciris_persist::store::Error::NotImplemented(
            "register_accord_public_key",
        ))
    }
}
