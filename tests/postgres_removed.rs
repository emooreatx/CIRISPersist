//! 64.0.0 — every way into the Engine that takes an address refuses a
//! PostgreSQL one with `EngineError::PostgresRemoved`, naming PostgreSQL and
//! 63.11.0 as the last release that reads such a store.
#![cfg(feature = "sqlite")]

use std::sync::Arc;

use ciris_persist::signing::LocalSigner;
use ciris_persist::store::HostStoreProfile;
use ciris_persist::{Engine, EngineError};
use ed25519_dalek::SigningKey;

const ADDRESSES: [&str; 2] = ["postgres://u:p@h/d", "postgresql://u:p@h/d"];

fn signer() -> Arc<LocalSigner> {
    Arc::new(LocalSigner::from_parts(
        SigningKey::from_bytes(&[7u8; 32]),
        "postgres-removed".into(),
        None,
        None,
    ))
}

fn classical() -> Arc<ciris_keyring::Ed25519SoftwareSigner> {
    let mut c = ciris_keyring::Ed25519SoftwareSigner::new("postgres-removed");
    c.import_key(&[0x52u8; 32]).expect("import_key");
    Arc::new(c)
}

fn refused<T>(way: &str, dsn: &str, got: Result<T, EngineError>) {
    match got {
        Err(EngineError::PostgresRemoved(said)) => {
            let text = EngineError::PostgresRemoved(said).to_string();
            assert!(text.contains("PostgreSQL"), "{way} {dsn}: {text}");
            assert!(text.contains("63.11.0"), "{way} {dsn}: {text}");
        }
        Err(other) => panic!("{way} {dsn}: wrong kind {other:?}"),
        Ok(_) => panic!("{way} {dsn}: opened a store"),
    }
}

#[tokio::test]
async fn with_signer_refuses_a_postgres_address() {
    for dsn in ADDRESSES {
        refused("with_signer", dsn, Engine::with_signer(signer(), dsn).await);
    }
}

#[tokio::test]
async fn with_signer_on_host_refuses_a_postgres_address() {
    for dsn in ADDRESSES {
        let got = Engine::with_signer_on_host(signer(), dsn, HostStoreProfile::SingleProcess).await;
        refused("with_signer_on_host", dsn, got);
    }
}

#[tokio::test]
async fn with_signer_pre_genesis_refuses_a_postgres_address() {
    for dsn in ADDRESSES {
        let got = Engine::with_signer_pre_genesis(signer(), dsn).await;
        refused("with_signer_pre_genesis", dsn, got);
    }
}

#[tokio::test]
async fn with_hardware_signer_refuses_a_postgres_address() {
    for dsn in ADDRESSES {
        refused(
            "with_hardware_signer",
            dsn,
            Engine::with_hardware_signer(classical(), dsn).await,
        );
    }
}

#[tokio::test]
async fn with_hardware_signer_hybrid_refuses_a_postgres_address() {
    for dsn in ADDRESSES {
        let got = Engine::with_hardware_signer_hybrid(classical(), None, None, dsn).await;
        refused("with_hardware_signer_hybrid", dsn, got);
    }
}
