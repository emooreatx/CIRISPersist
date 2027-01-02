//! What the Python calls ask of the new store (`::ciris_persist::store::ceg`) and no file of the store answers yet. Each function here
//! says "not yet: <its name>", as the store's own do, so that the calls in `pyo3.rs` are written once. **A service that is
//! written for the store takes its block here away**; the compiler names it, for a trait has one implementation for a type.
//! A function of [`AuditOnCeg`] gives way by itself: one of the store's own with the same name goes before it.

use std::sync::Arc;

use chrono::{DateTime, Utc};

#[allow(unused_imports)]
use ::ciris_persist::store::ceg::{not_yet, CegBackend};

/// What of the audit has no trait.
pub(super) trait AuditOnCeg {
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
    ) -> Result<::ciris_persist::store::KeyRegistrationOutcome, ::ciris_persist::store::Error> {
        not_yet("register_accord_public_key")
    }
}

/// The tables of an agent 2.8 (`graph_nodes`, `graph_edges`) stood in the same SQLite file. This store never has any, so the
/// answer is SQLite's for a file without them: done, with nothing read.
#[cfg(feature = "cirislens_legacy_migration")]
impl ::ciris_persist::legacy_migration::LegacyMigrationService for CegBackend {
    async fn run_legacy_graph_migration(
        &self,
        options: ::ciris_persist::legacy_migration::LegacyMigrationOptions,
    ) -> Result<::ciris_persist::legacy_migration::LegacyMigrationStats, ::ciris_persist::legacy_migration::Error> {
        if options.legacy_schema != "public" {
            return Err(::ciris_persist::legacy_migration::Error::InvalidArgument(format!(
                "this store has no schema namespace; legacy_schema must be \"public\" (got {:?})",
                options.legacy_schema
            )));
        }
        Ok(::ciris_persist::legacy_migration::LegacyMigrationStats::empty())
    }
}

#[cfg(test)]
mod tests {
    use pyo3::Python;

    use crate::ffi::pyo3::how_far;
    use crate::ffi::pyo3::{translate_error_kind, Permanent, Transient};
    use ::ciris_persist::store::ceg::{not_kept, not_yet, said, BackendError};
    use ::ciris_persist::store::moving::over::At;
    use ceg_store::Error as Of;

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
            let damaged = Of::Damaged {
                file: "log-1".into(),
                at: 7,
            };
            let lost = Of::Lost {
                log: ceg_store::log::Which::Statements,
            };
            for stays in [damaged, lost, Of::Newer, Of::Invalid("a long key")] {
                let e = to_python(said::<E>("a_call", &stays));
                assert!(e.is_instance_of::<Permanent>(py), "{e}");
            }
            let no_room = Of::NoRoomForIndex { at_least: 9 };
            let disk = Of::Io(std::io::Error::other("the disk"));
            for passes in [
                disk,
                Of::Full,
                no_room,
                Of::Locked,
                Of::Stopped,
                Of::IndexBroken,
            ] {
                let e = to_python(said::<E>("a_call", &passes));
                assert!(e.is_instance_of::<Transient>(py), "{e}");
            }
        });
    }

    #[test]
    fn what_is_never_on_this_store_is_a_permanent_error() {
        of(::ciris_persist::maintenance::Error::kind);
        #[cfg(feature = "cirislens_tasks")]
        of(::ciris_persist::tasks::Error::kind);
        #[cfg(feature = "cirislens_thoughts")]
        of(::ciris_persist::thoughts::Error::kind);
        #[cfg(feature = "cirislens_tickets")]
        of(::ciris_persist::tickets::Error::kind);
        #[cfg(feature = "cirislens_correlations")]
        of(::ciris_persist::correlations::Error::kind);
        #[cfg(feature = "cirislens_deferral_reports")]
        of(::ciris_persist::deferral_reports::Error::kind);
        #[cfg(feature = "secrets")]
        of(::ciris_persist::secrets::SecretsError::kind);
        #[cfg(feature = "cirisaudit")]
        of(::ciris_persist::audit::Error::kind);
        #[cfg(feature = "cirisgraph")]
        of(::ciris_persist::graph::Error::kind);
        #[cfg(feature = "cirislens_wa_cert")]
        of(::ciris_persist::wa_cert::Error::kind);
        #[cfg(feature = "cirislens_service_token_revocation")]
        of(::ciris_persist::service_token_revocation::Error::kind);
    }

    /// A host builds its display on the words, so the stub has each of them and no other.
    #[test]
    fn the_stub_has_every_step_of_a_move() {
        let stub = include_str!("../../../python/ciris_persist/ciris_persist.pyi");
        let list = stub.split("    step: Literal[").nth(1).expect("the list");
        let list = list.split(']').next().unwrap();
        let listed: Vec<&str> = list.split(", ").map(|w| w.trim_matches('"')).collect();
        let all = [
            (At::Beginning, None, None),
            (At::Statements(1, 2), Some(1), Some(2)),
            (At::Facts(3, 4), Some(3), Some(4)),
            (At::Asked(5), Some(5), None),
            (At::Compared(6, 7), Some(6), Some(7)),
            (At::Looking, None, None),
            (At::Emptying, None, None),
        ];
        let steps: Vec<&str> = all
            .into_iter()
            .map(|(at, done, whole)| {
                let far = how_far(at);
                assert_eq!((far.done, far.whole), (done, whole), "{}", far.step);
                far.step
            })
            .collect();
        assert_eq!(steps, listed);
    }
}
