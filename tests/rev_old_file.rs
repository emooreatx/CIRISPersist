//! Writes a store of sealed pairs as this release makes it, and prints its bytes.
#![cfg(feature = "encrypted-kv")]
use base64::Engine as _;
use ciris_persist::encrypted_kv::EncryptedKVStore as _;
use ciris_persist::store::{sqlite::SqliteBackend, Backend as _};
use ciris_persist::{BackendDispatch, Engine};
use std::sync::Arc;

#[tokio::test(flavor = "multi_thread")]
async fn rev_make() {
    let b64 = base64::engine::general_purpose::STANDARD;
    let b = SqliteBackend::open_in_memory().await.expect("open");
    b.run_migrations().await.expect("migrate");
    b.conn_handle()
        .lock()
        .execute(
            "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) VALUES (0, 'software', ?1, 'a test''s')",
            [b64.encode([0x3c; 32])],
        )
        .expect("the master");
    let mut signer = ciris_keyring::Ed25519SoftwareSigner::new("sealed-pairs");
    signer.import_key(&[0x52; 32]).expect("a key");
    let engine = Engine::from_shared(BackendDispatch::Sqlite(Arc::new(b)), Arc::new(signer));
    let home = tempfile::tempdir().unwrap();
    for (name, n) in [("full", 60), ("unused", 0)] {
        let path = home.path().join(name);
        let (kv, _) = engine.open_mls_state(&path).await.unwrap();
        for n in 0..n {
            let ns = ["mls/one/group_state", "mls/two/group_state", "sessions"][n % 3];
            let value = format!("value {n} ").repeat(n + 1);
            kv.put(ns, format!("key {n}").as_bytes(), value.as_bytes()).await.unwrap();
        }
        // some go and some are written over
        for n in (0..n).step_by(10) {
            let ns = ["mls/one/group_state", "mls/two/group_state", "sessions"][n % 3];
            kv.delete(ns, format!("key {n}").as_bytes()).await.unwrap();
        }
        drop(kv);
        let all: Vec<_> = std::fs::read_dir(home.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        println!("MADE files {all:?}");
        for line in b64.encode(std::fs::read(&path).unwrap()).as_bytes().chunks(4000) {
            println!("MADE {name} {}", String::from_utf8_lossy(line));
        }
    }
}
