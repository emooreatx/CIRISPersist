//! What a host does with an error of a service: one word for it, so that no host sorts our errors by their text.

/// What a caller does next. The set is closed: a host maps each of these to an error of its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorClass {
    /// What was asked for is not there.
    NotFound,
    /// Another write came first, or the row is there already. Read again, and do not send the same again.
    Conflict,
    /// The store could not do it now. The same call can succeed later.
    Transient,
    /// The same call will fail again: what was given is wrong, or this store does not do it.
    Permanent,
}

macro_rules! classes {
    ($($(#[$when:meta])* $error:ty { $($variant:pat => $class:ident),* $(,)? })*) => {$(
        $(#[$when])*
        impl $error {
            /// What a caller does next.
            #[must_use]
            pub fn class(&self) -> ErrorClass {
                match self { $($variant => ErrorClass::$class),* }
            }
        }
    )*};
}

// The five kinds that most services have.
macro_rules! five {
    ($($(#[$when:meta])* $error:ty),* $(,)?) => {
        classes!($($(#[$when])* $error {
            Self::NotFound(_) => NotFound,
            Self::Conflict(_) => Conflict,
            Self::Backend(_) => Transient,
            Self::InvalidArgument(_) | Self::Internal(_) => Permanent,
        })*);
    };
}

five!(
    #[cfg(feature = "cirislens_tasks")]
    crate::tasks::Error,
    #[cfg(feature = "cirislens_thoughts")]
    crate::thoughts::Error,
    #[cfg(feature = "cirislens_tickets")]
    crate::tickets::Error,
    #[cfg(feature = "cirislens_correlations")]
    crate::correlations::Error,
    #[cfg(feature = "cirislens_deferral_reports")]
    crate::deferral_reports::Error,
    #[cfg(feature = "cirislens_wa_cert")]
    crate::wa_cert::Error,
    #[cfg(feature = "cirislens_service_token_revocation")]
    crate::service_token_revocation::Error,
    #[cfg(feature = "cirislens_legacy_migration")]
    crate::legacy_migration::Error,
);

classes!(
    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    crate::maintenance::Error {
        Self::Backend(_) => Transient,
        Self::InvalidArgument(_) | Self::Internal(_) => Permanent,
    }
    #[cfg(feature = "cirisgraph")]
    crate::graph::Error {
        Self::NotFound(_) => NotFound,
        Self::Conflict(_) => Conflict,
        Self::Backend(_) => Transient,
        Self::InvalidArgument(_)
        | Self::AttributesTooLarge { .. }
        | Self::NotAuthorized(_)
        | Self::NotImplemented(_)
        | Self::Internal(_) => Permanent,
    }
    // A starved pool is Postgres' alone, and has been told to hosts as an error that stays.
    #[cfg(feature = "cirisaudit")]
    crate::audit::Error {
        Self::NotFound(_) => NotFound,
        Self::Conflict(_) => Conflict,
        Self::Backend(_) => Transient,
        Self::InvalidArgument(_)
        | Self::ChainIntegrity(_)
        | Self::Signature(_)
        | Self::PoolExhausted { .. }
        | Self::NotImplemented(_)
        | Self::Merkle(_)
        | Self::Internal(_) => Permanent,
    }
    #[cfg(feature = "secrets")]
    crate::secrets::SecretsError {
        Self::NotFound(_) => NotFound,
        Self::Backend(_) => Transient,
        Self::InvalidArgument(_)
        | Self::NotAuthorized(_)
        | Self::Crypto(_)
        | Self::PoolExhausted { .. }
        | Self::HardwareKeyUnavailable(_)
        | Self::RotationConflict(_)
        | Self::Internal(_) => Permanent,
    }
);

#[cfg(test)]
mod tests {
    use super::ErrorClass::{self, Conflict, NotFound, Permanent, Transient};

    /// Each kind, as its word is known to hosts, has the class that Python's hosts were given for it until 63.x.
    fn told(errors: Vec<(&'static str, ErrorClass)>, expected: &[(&str, ErrorClass)]) {
        assert_eq!(errors, expected);
    }

    macro_rules! five_kinds {
        ($when:literal, $test:ident, $error:ty, $word:literal) => {
            #[cfg(feature = $when)]
            #[test]
            fn $test() {
                type E = $error;
                let all = [
                    E::NotFound("x".into()),
                    E::Conflict("x".into()),
                    E::Backend("x".into()),
                    E::InvalidArgument("x".into()),
                    E::Internal("x".into()),
                ];
                told(
                    all.iter().map(|e| (e.kind(), e.class())).collect(),
                    &[
                        (concat!($word, "_not_found"), NotFound),
                        (concat!($word, "_conflict"), Conflict),
                        (concat!($word, "_backend"), Transient),
                        (concat!($word, "_invalid_argument"), Permanent),
                        (concat!($word, "_internal"), Permanent),
                    ],
                );
            }
        };
    }

    five_kinds!("cirislens_tasks", tasks, crate::tasks::Error, "tasks");
    five_kinds!(
        "cirislens_thoughts",
        thoughts,
        crate::thoughts::Error,
        "thoughts"
    );
    five_kinds!(
        "cirislens_tickets",
        tickets,
        crate::tickets::Error,
        "tickets"
    );
    five_kinds!(
        "cirislens_correlations",
        correlations,
        crate::correlations::Error,
        "correlations"
    );
    five_kinds!(
        "cirislens_deferral_reports",
        deferrals,
        crate::deferral_reports::Error,
        "deferral_reports"
    );
    five_kinds!(
        "cirislens_wa_cert",
        certificates,
        crate::wa_cert::Error,
        "wa_cert"
    );
    five_kinds!(
        "cirislens_service_token_revocation",
        revoked_tokens,
        crate::service_token_revocation::Error,
        "service_token_revocation"
    );
    five_kinds!(
        "cirislens_legacy_migration",
        legacy_migration,
        crate::legacy_migration::Error,
        "legacy_migration"
    );

    #[cfg(any(feature = "postgres", feature = "sqlite"))]
    #[test]
    fn maintenance() {
        type E = crate::maintenance::Error;
        let all = [
            E::Backend("x".into()),
            E::InvalidArgument("x".into()),
            E::Internal("x".into()),
        ];
        told(
            all.iter().map(|e| (e.kind(), e.class())).collect(),
            &[
                ("maintenance_backend", Transient),
                ("maintenance_invalid_argument", Permanent),
                ("maintenance_internal", Permanent),
            ],
        );
    }

    #[cfg(feature = "cirisgraph")]
    #[test]
    fn graph() {
        type E = crate::graph::Error;
        let all = [
            E::NotFound("x".into()),
            E::Conflict("x".into()),
            E::Backend("x".into()),
            E::InvalidArgument("x".into()),
            E::NotAuthorized("x".into()),
            E::Internal("x".into()),
        ];
        told(
            all.iter().map(|e| (e.kind(), e.class())).collect(),
            &[
                ("cirisgraph_not_found", NotFound),
                ("cirisgraph_conflict", Conflict),
                ("cirisgraph_backend", Transient),
                ("cirisgraph_invalid_argument", Permanent),
                ("cirisgraph_not_authorized", Permanent),
                ("cirisgraph_internal", Permanent),
            ],
        );
    }

    #[cfg(feature = "cirisaudit")]
    #[test]
    fn audit() {
        type E = crate::audit::Error;
        let all = [
            E::NotFound("x".into()),
            E::Conflict("x".into()),
            E::Backend("x".into()),
            E::InvalidArgument("x".into()),
            E::ChainIntegrity("x".into()),
            E::Signature("x".into()),
            E::NotImplemented("x"),
            E::Internal("x".into()),
        ];
        told(
            all.iter().map(|e| (e.kind(), e.class())).collect(),
            &[
                ("audit_not_found", NotFound),
                ("audit_conflict", Conflict),
                ("audit_backend", Transient),
                ("audit_invalid_argument", Permanent),
                ("audit_chain_integrity", Permanent),
                ("audit_signature", Permanent),
                ("audit_not_implemented", Permanent),
                ("audit_internal", Permanent),
            ],
        );
    }

    #[cfg(feature = "secrets")]
    #[test]
    fn secrets() {
        type E = crate::secrets::SecretsError;
        let all = [
            E::NotFound("x".into()),
            E::Backend("x".into()),
            E::InvalidArgument("x".into()),
            E::NotAuthorized("x".into()),
            E::Crypto("x".into()),
            E::HardwareKeyUnavailable("x".into()),
            E::RotationConflict("x".into()),
            E::Internal("x".into()),
        ];
        told(
            all.iter().map(|e| (e.kind(), e.class())).collect(),
            &[
                ("secrets_not_found", NotFound),
                ("secrets_backend", Transient),
                ("secrets_invalid_argument", Permanent),
                ("secrets_not_authorized", Permanent),
                ("secrets_crypto", Permanent),
                ("secrets_hw_unavailable", Permanent),
                ("secrets_rotation_conflict", Permanent),
                ("secrets_internal", Permanent),
            ],
        );
    }

    /// What is never on the new store, and a damaged record, is an error that no host asks again for. A full disk or a store that is
    /// open elsewhere is one that passes.
    #[cfg(feature = "ceg")]
    #[test]
    fn what_the_new_store_says_has_the_class_of_what_helps() {
        use crate::store::ceg::{not_kept, not_yet, said, BackendError};
        use ceg_store::Error as Of;
        fn of<E: BackendError + std::fmt::Display>(class: fn(&E) -> ErrorClass) {
            for e in [
                not_yet::<(), E>("a_call").unwrap_err(),
                not_kept::<(), E>("a_call", "such rows").unwrap_err(),
            ] {
                assert_eq!(class(&e), Permanent, "{e}");
            }
            let damaged = Of::Damaged {
                file: "log-1".into(),
                at: 7,
            };
            let lost = Of::Lost {
                log: ceg_store::log::Which::Statements,
            };
            for stays in [damaged, lost, Of::Newer, Of::Invalid("a long key")] {
                assert_eq!(class(&said::<E>("a_call", &stays)), Permanent, "{stays}");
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
                assert_eq!(class(&said::<E>("a_call", &passes)), Transient, "{passes}");
            }
        }
        of(crate::maintenance::Error::class);
        #[cfg(feature = "cirislens_tasks")]
        of(crate::tasks::Error::class);
        #[cfg(feature = "cirislens_thoughts")]
        of(crate::thoughts::Error::class);
        #[cfg(feature = "cirislens_tickets")]
        of(crate::tickets::Error::class);
        #[cfg(feature = "cirislens_correlations")]
        of(crate::correlations::Error::class);
        #[cfg(feature = "cirislens_deferral_reports")]
        of(crate::deferral_reports::Error::class);
        #[cfg(feature = "secrets")]
        of(crate::secrets::SecretsError::class);
        #[cfg(feature = "cirisaudit")]
        of(crate::audit::Error::class);
        #[cfg(feature = "cirisgraph")]
        of(crate::graph::Error::class);
        #[cfg(feature = "cirislens_wa_cert")]
        of(crate::wa_cert::Error::class);
        #[cfg(feature = "cirislens_service_token_revocation")]
        of(crate::service_token_revocation::Error::class);
        #[cfg(feature = "cirislens_legacy_migration")]
        of(crate::legacy_migration::Error::class);
    }
}
