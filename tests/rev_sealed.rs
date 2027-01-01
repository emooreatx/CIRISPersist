//! The sealed pairs of a host (`Engine::open_mls_state`), in a SQLite file and in the CEG store: the same scenes and the same calls by chance on both, and the
//! move of a file into the store, with a kill at every step and power cuts.
#![cfg(feature = "encrypted-kv")]

use ciris_persist::encrypted_kv::{EncryptedKVStore as _, KVError, XChaChaKvStore};
use ciris_persist::federation::at_rest_cascade::ContentMasterRow;
use ciris_persist::store::{sqlite::SqliteBackend, Backend as _};
use ciris_persist::{BackendDispatch, Engine};
use std::path::Path;
use std::sync::Arc;

/// An engine on SQLite that has this content master: an earlier release.
async fn on_sqlite(row: &ContentMasterRow) -> Engine {
    let b = SqliteBackend::open_in_memory().await.expect("open");
    b.run_migrations().await.expect("migrate");
    let key = row.master_key_b64.as_ref().map(|k| k.to_string());
    b.conn_handle()
        .lock()
        .execute(
            "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) VALUES (0, ?1, ?2, ?3)",
            rusqlite::params![row.key_kind, key, row.descriptor],
        )
        .expect("the master");
    let mut signer = ciris_keyring::Ed25519SoftwareSigner::new("sealed-pairs");
    signer.import_key(&[0x52; 32]).expect("a key");
    Engine::from_shared(BackendDispatch::Sqlite(Arc::new(b)), Arc::new(signer))
}

/// Any master, for a test on SQLite alone.
fn a_master() -> ContentMasterRow {
    use base64::Engine as _;
    let key = base64::engine::general_purpose::STANDARD.encode([0x3c; 32]);
    ContentMasterRow {
        key_kind: "software".into(),
        master_key_b64: Some(key.into()),
        descriptor: "a test's".into(),
    }
}

async fn open(engine: &Engine, path: &Path) -> XChaChaKvStore {
    match engine.open_mls_state(path).await {
        Ok((kv, _)) => kv,
        Err(e) => panic!("it opens: {e}"),
    }
}

/// The scenes of `src/encrypted_kv.rs`, on the store that this engine opens.
async fn scenes(engine: &Engine, home: &Path) {
    let path = home.join("rooms.db");
    let kv = open(engine, &path).await;
    // a value comes, is written over, and goes
    assert_eq!(kv.get("ns", b"k").await.unwrap(), None);
    kv.delete("ns", b"k").await.expect("nothing to delete");
    kv.put("ns", b"k", b"first").await.unwrap();
    kv.put("ns", b"k", b"second").await.unwrap();
    assert_eq!(kv.get("ns", b"k").await.unwrap().unwrap(), b"second");
    assert_eq!(kv.scan("ns", b"").await.unwrap().len(), 1);
    kv.delete("ns", b"k").await.unwrap();
    assert_eq!(kv.get("ns", b"k").await.unwrap(), None);
    // every byte, an empty value and an empty key, and a long value
    let bytes: Vec<u8> = (0..=255).collect();
    let long = bytes.repeat(12_000);
    for (key, value) in [(&b"\0\x01"[..], &bytes[..]), (b"", b""), (b"long", &long)] {
        kv.put("ns", key, value).await.unwrap();
        assert!(kv.get("ns", key).await.unwrap().unwrap() == value);
    }
    // a prefix, and two namespaces
    for key in ["a/1", "a/2", "b/1"] {
        kv.put("one", key.as_bytes(), key.as_bytes()).await.unwrap();
    }
    kv.put("two", b"a/1", b"other").await.unwrap();
    let mut found = kv.scan("one", b"a/").await.unwrap();
    found.sort();
    let pair = |k: &str| (k.as_bytes().to_vec(), k.as_bytes().to_vec());
    assert_eq!(found, [pair("a/1"), pair("a/2")]);
    assert_eq!(kv.get("two", b"a/1").await.unwrap().unwrap(), b"other");
    assert_eq!(kv.get("two", b"a/2").await.unwrap(), None);
    // the names that no caller can use
    for ns in ["", "__verifier__"] {
        assert!(matches!(
            kv.get(ns, b"k").await,
            Err(KVError::InvalidArgument(_))
        ));
        assert!(matches!(
            kv.put(ns, b"k", b"v").await,
            Err(KVError::InvalidArgument(_))
        ));
        assert!(matches!(
            kv.delete(ns, b"k").await,
            Err(KVError::InvalidArgument(_))
        ));
        assert!(matches!(
            kv.scan(ns, b"").await,
            Err(KVError::InvalidArgument(_))
        ));
    }
    // a second handle on the path sees the same, another path does not
    let again = open(engine, &path).await;
    again.put("one", b"c", b"by the second").await.unwrap();
    assert_eq!(
        kv.get("one", b"c").await.unwrap().unwrap(),
        b"by the second"
    );
    std::fs::create_dir(home.join("other")).unwrap();
    for other in [home.join("calls.db"), home.join("other/rooms.db")] {
        let other = open(engine, &other).await;
        assert_eq!(other.get("one", b"c").await.unwrap(), None);
        other.put("one", b"c", b"its own").await.unwrap();
    }
    assert_eq!(
        kv.get("one", b"c").await.unwrap().unwrap(),
        b"by the second"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_scenes_on_sqlite() {
    let home = tempfile::tempdir().unwrap();
    scenes(&on_sqlite(&a_master()).await, home.path()).await;
    let kv = open(&on_sqlite(&a_master()).await, &home.path().join("rooms.db")).await;
    assert_eq!(kv.get("one", b"a/2").await.unwrap().unwrap(), b"a/2");
}

#[cfg(feature = "ceg-under-test")]
mod in_the_store {
    use super::*;
    use ceg_store::sim::{Disk, Rng, SimFiles};
    use ciris_persist::federation::BlobStorage as _;
    use ciris_persist::signing::LocalSigner;
    use ciris_persist::store::ceg::on_sim::{put_disk, take_disk};
    use ciris_persist::store::ceg::{for_tests, CegBackend};
    use ciris_persist::store::moving::over::{at_each_point, move_store, How, Outcome};
    use rusqlite::Connection;
    use std::collections::BTreeMap;
    use std::ops::ControlFlow;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::Mutex;

    type Pairs = BTreeMap<(String, Vec<u8>), Vec<u8>>;

    const SPACES: [&str; 3] = ["mls/one/group_state", "mls/two/group_state", "sessions"];
    /// In the clear in every key and value that a test puts.
    const WORD: &[u8] = b"A-ROOMS-SECRET-WORDS";

    async fn why(engine: &Engine, path: &Path) -> String {
        let refused = engine.open_mls_state(path).await;
        refused.err().expect("it is refused").to_string()
    }

    /// All that the store has in the namespaces of these tests.
    async fn all(kv: &XChaChaKvStore) -> Pairs {
        let mut pairs = Pairs::new();
        for ns in SPACES {
            for (key, value) in kv.scan(ns, b"").await.expect("scan") {
                assert!(pairs.insert((ns.into(), key), value).is_none());
            }
        }
        pairs
    }

    async fn on_ceg(folder: impl AsRef<Path>) -> Engine {
        let key = ed25519_dalek::SigningKey::from_bytes(&[0x62; 32]);
        let signer = LocalSigner::from_parts(key, "sealed-pairs".into(), None, None);
        let address = format!("ceg://{}", folder.as_ref().display());
        let engine = Engine::with_signer(Arc::new(signer), &address).await;
        engine.expect("an engine on the store")
    }

    fn ceg(engine: &Engine) -> &CegBackend {
        match engine.backend() {
            BackendDispatch::Ceg(b) => b,
            _ => panic!("not the CEG store"),
        }
    }

    async fn master(engine: &Engine) -> ContentMasterRow {
        let row = ceg(engine).load_or_init_content_master_row().await;
        row.expect("a master")
    }

    /// The bytes of a file, and nothing if it is not there.
    fn bytes_of(path: &Path, end: &str) -> Vec<u8> {
        std::fs::read(format!("{}{end}", path.display())).unwrap_or_default()
    }

    fn has(bytes: &[u8], word: &[u8]) -> bool {
        bytes.windows(word.len()).any(|w| w == word)
    }

    /// The sealed bytes of every pair in the file, 16 of each.
    fn sealed_in(path: &Path) -> Vec<Vec<u8>> {
        let c = Connection::open(path).unwrap();
        let mut st = c
            .prepare("SELECT substr(value_ct, 1, 16) FROM encrypted_kv UNION ALL SELECT substr(key_ct, 1, 16) FROM encrypted_kv")
            .unwrap();
        let all = st.query_map([], |r| r.get(0)).unwrap();
        all.collect::<Result<_, _>>().unwrap()
    }

    /// Nothing of these is in the file or beside it, and no older release opens it: it does not begin an empty store there either.
    fn is_emptied(path: &Path, sealed: &[Vec<u8>]) {
        for end in ["", "-wal", "-journal", "-shm"] {
            let bytes = bytes_of(path, end);
            assert!(
                !sealed.iter().any(|s| has(&bytes, s)),
                "{end} has a sealed pair"
            );
        }
        assert!(bytes_of(path, "").len() <= 16_384);
        is_shut(path);
    }

    /// `XChaChaKvStore::open` asks the file just what every release before asked.
    fn is_shut(path: &Path) {
        for _ in 0..2 {
            let why = XChaChaKvStore::open(path, b"any")
                .err()
                .expect("it is shut");
            assert!(
                why.to_string()
                    .contains("these keys were moved into the store of Persist 64"),
                "{why}"
            );
        }
    }

    async fn fill(kv: &XChaChaKvStore, n: usize) {
        for n in 0..n {
            let word = String::from_utf8_lossy(WORD);
            let (key, value) = (format!("{word}/{n}"), WORD.repeat(n % 40 + 1));
            kv.put(SPACES[n % 3], key.as_bytes(), &value).await.unwrap();
        }
    }

    /// A store, its master, and beside it a file of so many pairs that an earlier release left.
    async fn with_a_file(home: &Path, n: usize) -> (ContentMasterRow, Pairs) {
        let engine = on_ceg(home.join("store")).await;
        let row = master(&engine).await;
        let kv = open(&on_sqlite(&row).await, &home.join("rooms.db")).await;
        fill(&kv, n).await;
        let pairs = all(&kv).await;
        assert_eq!(pairs.len(), n);
        (row, pairs)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_scenes_in_the_store() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("store");
        let engine = on_ceg(&store).await;
        scenes(&engine, home.path()).await;
        assert!(!home.path().join("rooms.db").exists(), "it makes no file");
        drop(engine);
        let engine = on_ceg(&store).await;
        let kv = open(&engine, &home.path().join("rooms.db")).await;
        assert_eq!(kv.get("one", b"a/2").await.unwrap().unwrap(), b"a/2");
        // the handle keeps the store open, and goes on without the engine
        drop(engine);
        kv.put("one", b"late", b"1").await.unwrap();
        assert_eq!(kv.get("one", b"late").await.unwrap().unwrap(), b"1");
    }

    /// What the files show of a pair: its two blinds, as SQLite's file did. Of the names and the path nothing.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_stands_in_clear() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("store");
        let engine = on_ceg(&store).await;
        let kv = open(&engine, &home.path().join("a-name-of-rooms.db")).await;
        fill(&kv, 50).await;
        kv.put("a-namespace-in-clear", WORD, WORD).await.unwrap();
        let keys = ceg(&engine)
            .for_tests()
            .fact_keys("SEALED_PAIRS")
            .await
            .unwrap();
        assert_eq!(keys.len(), 52, "51 and the one that tells the key");
        assert!(keys.iter().all(|k| k.len() == 96));
        drop((kv, engine));
        for file in std::fs::read_dir(&store).unwrap() {
            let file = file.unwrap().path();
            if file.is_file() {
                let bytes = std::fs::read(&file).unwrap();
                for word in [
                    WORD,
                    b"a-namespace-in-clear",
                    b"a-name-of-rooms",
                    b"group_state",
                ] {
                    assert!(!has(&bytes, word), "{}", file.display());
                }
            }
        }
    }

    fn kind(e: &KVError) -> &'static str {
        match e {
            KVError::WrongPassphrase => "passphrase",
            KVError::AuthFailure(_) => "auth",
            KVError::InvalidArgument(_) => "argument",
            KVError::Backend(_) => "backend",
            _ => "other",
        }
    }

    /// The same calls on both, with few names so that they meet. The same master gives the same blinds, so also the order of a list is the same.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_same_calls_by_chance_on_both() {
        for seed in 1..=4_u64 {
            let (ours, theirs) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let store = ours.path().join("store");
            let mut new = on_ceg(&store).await;
            let old = on_sqlite(&master(&new).await).await;
            let files = ["rooms.db", "calls.db"];
            let mut kvs = vec![];
            for file in files {
                let a = open(&new, &ours.path().join(file)).await;
                kvs.push((a, open(&old, &theirs.path().join(file)).await));
            }
            let mut rng = Rng(seed);
            for step in 0..2_000 {
                let which = rng.below(2) as usize;
                let (a, b) = &kvs[which];
                let ns = ["", "__verifier__", "one", "two", "one/", "two"][rng.below(6) as usize];
                let key: Vec<u8> = (0..rng.below(4))
                    .map(|_| [0, b'a', 0xff][rng.below(3) as usize])
                    .collect();
                let what = format!("seed {seed}, step {step}");
                match rng.below(20) {
                    0..=7 => {
                        let value = vec![rng.next() as u8; rng.below(300) as usize];
                        let (a, b) = (a.put(ns, &key, &value).await, b.put(ns, &key, &value).await);
                        assert_eq!(a.map_err(|e| kind(&e)), b.map_err(|e| kind(&e)), "{what}");
                    }
                    8..=10 => {
                        let (a, b) = (a.delete(ns, &key).await, b.delete(ns, &key).await);
                        assert_eq!(a.map_err(|e| kind(&e)), b.map_err(|e| kind(&e)), "{what}");
                    }
                    11..=14 => {
                        let (a, b) = (a.get(ns, &key).await, b.get(ns, &key).await);
                        assert_eq!(a.map_err(|e| kind(&e)), b.map_err(|e| kind(&e)), "{what}");
                    }
                    15..=18 => {
                        let (a, b) = (a.scan(ns, &key).await, b.scan(ns, &key).await);
                        assert_eq!(a.map_err(|e| kind(&e)), b.map_err(|e| kind(&e)), "{what}");
                    }
                    _ if step % 5 == 0 => {
                        // all of them are closed and opened again
                        kvs.clear();
                        drop(new);
                        new = on_ceg(&store).await;
                        for file in files {
                            let a = open(&new, &ours.path().join(file)).await;
                            kvs.push((a, open(&old, &theirs.path().join(file)).await));
                        }
                    }
                    _ => {
                        let b = open(&old, &theirs.path().join(files[which])).await;
                        kvs[which] = (open(&new, &ours.path().join(files[which])).await, b);
                    }
                }
            }
        }
    }

    /// Two puts, one behind the other: no list has the second without the first, as no list of SQLite had.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_list_is_of_one_moment() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let kv = Arc::new(open(&engine, &home.path().join("rooms.db")).await);
        for n in 0..40_u32 {
            kv.put("one", &n.to_be_bytes(), &[0; 4]).await.unwrap();
        }
        let puts = kv.clone();
        let puts = tokio::spawn(async move {
            for round in 1..60_u32 {
                for n in 0..40_u32 {
                    let value = round.to_be_bytes();
                    puts.put("one", &n.to_be_bytes(), &value).await.unwrap();
                }
            }
        });
        let mut lists = 0;
        while !puts.is_finished() {
            let mut list = kv.scan("one", b"").await.unwrap();
            list.sort();
            let rounds: Vec<&Vec<u8>> = list.iter().map(|(_, v)| v).collect();
            assert!(rounds.windows(2).all(|w| w[0] >= w[1]), "{rounds:?}");
            assert_eq!(rounds.len(), 40);
            lists += 1;
        }
        puts.await.unwrap();
        assert!(lists > 5, "{lists}");
    }

    /// A pair that cannot be read is an error that says so for good, and no other pair is hurt by it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_damaged_pair_is_no_missing_one() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rooms.db");
        let engine = on_ceg(home.path().join("store")).await;
        let kv = open(&engine, &path).await;
        kv.put("one", b"a", b"1").await.unwrap();
        kv.put("two", b"b", b"2").await.unwrap();
        let t = ceg(&engine).for_tests();
        // the one that tells the key is known by its blinds
        let keys = t.fact_keys("SEALED_PAIRS").await.unwrap();
        let (tells, pairs): (Vec<_>, Vec<_>) = keys
            .into_iter()
            .partition(|k| has(k, b"ciris-persist/enc-kv/verif"));
        let (mut hurt, mut whole) = (0, 0);
        for at in &pairs {
            let value = t.fact("SEALED_PAIRS", at).await.unwrap().unwrap();
            let mut turned = value.clone();
            *turned.last_mut().unwrap() ^= 1;
            for bad in [&turned[..], b"short", &value[..40]] {
                t.put_fact("SEALED_PAIRS", at, bad).await.unwrap();
                for ns in ["one", "two"] {
                    match kv.scan(ns, b"").await {
                        Err(KVError::AuthFailure(_)) => hurt += 1,
                        Ok(list) => whole += list.len(),
                        Err(e) => panic!("{e}"),
                    }
                }
            }
            t.put_fact("SEALED_PAIRS", at, &value).await.unwrap();
        }
        assert_eq!((hurt, whole), (6, 6));
        // without the one that tells the key its copy does it, and without both nothing opens, and nothing new is begun
        t.delete_fact("SEALED_PAIRS", &tells[0]).await.unwrap();
        assert_eq!(
            open(&engine, &path)
                .await
                .get("one", b"a")
                .await
                .unwrap()
                .unwrap(),
            b"1"
        );
        let stores = t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap();
        assert_eq!(stores.len(), 1);
        t.delete_fact("SEALED_PAIRS_LISTED", &stores[0])
            .await
            .unwrap();
        let why = why(&engine, &path).await;
        assert!(why.contains("sealed_store_damaged"), "{why}");
        // with it, and without the store's record
        let sealed = t.fact_keys("SEALED_PAIRS").await.unwrap();
        assert_eq!(sealed.len(), 2, "nothing was sealed anew");
    }

    /// An app that is updated can find all its files in another folder, as on a phone; or the store's folder alone has moved.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_is_found_where_its_folder_has_moved() {
        let home = tempfile::tempdir().unwrap();
        let (first, second) = (home.path().join("first"), home.path().join("second"));
        std::fs::create_dir(&first).unwrap();
        let engine = on_ceg(first.join("store")).await;
        open(&engine, &first.join("rooms.db"))
            .await
            .put("one", b"a", b"1")
            .await
            .unwrap();
        drop(engine);
        std::fs::rename(&first, &second).unwrap();
        let engine = on_ceg(second.join("store")).await;
        let kv = open(&engine, &second.join("rooms.db")).await;
        assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"1");
        drop((kv, engine));
        let deep = home.path().join("deep/er");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::rename(second.join("store"), deep.join("store")).unwrap();
        let engine = on_ceg(deep.join("store")).await;
        let kv = open(&engine, &second.join("rooms.db")).await;
        assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"1");
        // the same path, said in another way
        let kv = open(&engine, &second.join("../second/./rooms.db")).await;
        assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"1");
    }

    /// CIRISEdge's case. The main store was moved, and the app was closed before it asked for the keys: at the next start they are still in SQLite, and open under the
    /// master that came over.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_main_store_was_moved_before_the_keys() {
        let home = tempfile::tempdir().unwrap();
        let (main, path) = (
            home.path().join("main.db"),
            home.path().join("edge-room-state.db"),
        );
        {
            let b = SqliteBackend::open(main.display().to_string())
                .await
                .unwrap();
            b.run_migrations().await.unwrap();
            let row = b.load_or_init_content_master_row().await.unwrap();
            let kv = open(&on_sqlite(&row).await, &path).await;
            fill(&kv, 30).await;
        }
        let sealed = sealed_in(&path);
        let moved = move_store(&main, &How::default(), &mut |_| ControlFlow::Continue(()));
        let Ok(Outcome::New { folder, .. }) = moved else {
            panic!("{moved:?}")
        };
        drop(on_ceg(&folder).await);
        assert_eq!(sealed_in(&path), sealed, "nobody has touched it");
        for _ in 0..2 {
            let engine = on_ceg(&folder).await;
            assert_eq!(all(&open(&engine, &path).await).await.len(), 30);
            is_emptied(&path, &sealed);
        }
    }

    /// Every pair comes over with its bytes, old bytes in free pages go too, and what is put later stays. Hosts' files of one engine do not mix.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_is_taken_over_once() {
        let home = tempfile::tempdir().unwrap();
        let (row, pairs) = with_a_file(home.path(), 700).await;
        let path = home.path().join("rooms.db");
        let old = on_sqlite(&row).await;
        let mut sealed = sealed_in(&path);
        {
            // some are written over, and leave their bytes in free pages
            let kv = open(&old, &path).await;
            for (ns, key) in pairs.keys() {
                kv.put(ns, key, &pairs[&(ns.clone(), key.clone())])
                    .await
                    .unwrap();
            }
        }
        sealed.extend(sealed_in(&path));
        let other = home.path().join("calls.db");
        open(&old, &other)
            .await
            .put("one", b"a", b"calls")
            .await
            .unwrap();

        let engine = on_ceg(home.path().join("store")).await;
        let kv = open(&engine, &path).await;
        assert!(all(&kv).await == pairs);
        is_emptied(&path, &sealed);
        // the bytes are those that were in the file
        let t = ceg(&engine).for_tests();
        let mut there = vec![];
        for at in t.fact_keys("SEALED_PAIRS").await.unwrap() {
            there.extend(t.fact("SEALED_PAIRS", &at).await.unwrap().unwrap());
        }
        let now = &sealed[sealed.len() / 2..];
        assert!(now.iter().step_by(97).all(|s| has(&there, s)));
        kv.put(SPACES[0], b"later", b"1").await.unwrap();
        let calls = open(&engine, &other).await;
        assert_eq!(calls.get("one", b"a").await.unwrap().unwrap(), b"calls");
        assert_eq!(calls.scan(SPACES[0], b"").await.unwrap(), []);
        drop((kv, calls, engine));
        let engine = on_ceg(home.path().join("store")).await;
        assert_eq!(all(&open(&engine, &path).await).await.len(), 701);
        // the host has deleted the empty file
        std::fs::remove_file(&path).unwrap();
        assert_eq!(all(&open(&engine, &path).await).await.len(), 701);
    }

    /// **No case gives an empty store in the place of one that is there**, and what is refused is not touched.
    #[tokio::test(flavor = "multi_thread")]
    async fn no_case_begins_anew() {
        let home = tempfile::tempdir().unwrap();
        let (_, pairs) = with_a_file(home.path(), 40).await;
        let (path, kept) = (home.path().join("rooms.db"), home.path().join("kept.db"));
        std::fs::copy(&path, &kept).unwrap();
        let store = home.path().join("store");

        // a damaged file: SQLite's own look at it says so
        let mut hurt = std::fs::read(&path).unwrap();
        let end = hurt.len();
        hurt[end - 4096..].fill(0xA5);
        std::fs::write(&path, &hurt).unwrap();
        let engine = on_ceg(&store).await;
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_file_"), "{said}");
        assert!(std::fs::read(&path).unwrap() == hurt, "it was touched");
        // no database at all
        std::fs::write(&path, b"something else, and long enough".repeat(100)).unwrap();
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_file_unread"), "{said}");

        // somebody writes in it
        std::fs::copy(&kept, &path).unwrap();
        let somebody = Connection::open(&path).unwrap();
        somebody.execute_batch("BEGIN IMMEDIATE").unwrap();
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_file_in_use"), "{said}");
        somebody.execute_batch("ROLLBACK").unwrap();
        drop(somebody);
        assert!(std::fs::read(&path).unwrap() == std::fs::read(&kept).unwrap());

        let kv = open(&engine, &path).await;
        assert!(all(&kv).await == pairs);
        let emptied = std::fs::read(&path).unwrap();
        // while somebody holds what is left of the file, the store opens
        let somebody = Connection::open(&path).unwrap();
        somebody.execute_batch("BEGIN EXCLUSIVE").unwrap();
        assert!(all(&open(&engine, &path).await).await == pairs);
        drop(somebody);
        // an old file is put back: nobody can say which of the two is right
        std::fs::copy(&kept, &path).unwrap();
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_file_put_back"), "{said}");
        assert!(std::fs::read(&path).unwrap() == std::fs::read(&kept).unwrap());
        std::fs::write(&path, &emptied).unwrap();
        assert!(all(&open(&engine, &path).await).await == pairs);
        drop((kv, engine));
        // another store beside the emptied file, or the same one without its facts
        std::fs::rename(&store, home.path().join("away")).unwrap();
        let engine = on_ceg(&store).await;
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_store_gone"), "{said}");
        assert!(std::fs::read(&path).unwrap() == emptied);
    }

    /// Another connection that is open and idle cannot be seen on most systems. It loses nothing in silence: its next call is an error.
    #[tokio::test(flavor = "multi_thread")]
    async fn who_had_the_file_open_gets_an_error_and_no_empty_store() {
        let home = tempfile::tempdir().unwrap();
        let (row, pairs) = with_a_file(home.path(), 20).await;
        let path = home.path().join("rooms.db");
        let idle = open(&on_sqlite(&row).await, &path).await;
        let (ns, key) = pairs.keys().next().unwrap();
        assert!(idle.get(ns, key).await.unwrap().is_some());
        let engine = on_ceg(home.path().join("store")).await;
        assert!(all(&open(&engine, &path).await).await == pairs);
        assert!(matches!(idle.get(ns, key).await, Err(KVError::Backend(_))));
        assert!(matches!(
            idle.put(ns, key, b"lost?").await,
            Err(KVError::Backend(_))
        ));
        assert!(matches!(
            idle.delete(ns, key).await,
            Err(KVError::Backend(_))
        ));
        assert!(matches!(idle.scan(ns, b"").await, Err(KVError::Backend(_))));
        assert!(all(&open(&engine, &path).await).await == pairs);
    }

    /// An earlier release was killed in the middle of a write: SQLite takes that back from the journal beside the file, and nothing of the journal is left.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_write_that_was_cut_off_is_taken_back_first() {
        let first = tempfile::tempdir().unwrap();
        let (_, pairs) = with_a_file(first.path(), 300).await;
        let (from, home) = (first.path().join("rooms.db"), tempfile::tempdir().unwrap());
        let sealed = sealed_in(&from);
        let c = Connection::open(&from).unwrap();
        // the pages do not stay in memory until the end
        c.execute_batch("PRAGMA cache_size = 2; BEGIN; UPDATE encrypted_kv SET value_ct = zeroblob(length(value_ct))").unwrap();
        copy_folder(first.path(), home.path());
        let path = home.path().join("rooms.db");
        let journal = bytes_of(&path, "-journal");
        assert!(
            sealed.iter().any(|s| has(&journal, s)),
            "no pair is in the journal"
        );
        assert!(journal[..8] != [0; 8], "it is not in use");
        let engine = on_ceg(home.path().join("store")).await;
        assert!(all(&open(&engine, &path).await).await == pairs);
        is_emptied(&path, &sealed);
    }

    /// A volume that does not keep syncs can lose the store's last writes, so the file is moved and keeps its pairs. Where they are lost here, they come from it again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_volume_without_syncs_leaves_the_pairs_in_the_file() {
        let home = tempfile::tempdir().unwrap();
        let (name, path) = (home.path().join("store"), home.path().join("rooms.db"));
        let name = name.display().to_string();
        let disk = SimFiles::from_disk(Disk::default(), true);
        put_disk(&name, &disk);
        let row = master(&on_ceg(&name).await).await;
        let kv = open(&on_sqlite(&row).await, &path).await;
        fill(&kv, 30).await;
        let (pairs, sealed) = (all(&kv).await, sealed_in(&path));
        drop(kv);
        let before = disk.disk();
        for lost in [false, true] {
            let disk = match lost {
                false => disk.clone().says_best_effort(),
                true => SimFiles::from_disk(before.clone(), true).says_best_effort(),
            };
            put_disk(&name, &disk);
            for _ in 0..2 {
                let engine = on_ceg(&name).await;
                assert!(
                    all(&open(&engine, &path).await).await == pairs,
                    "lost: {lost}"
                );
                is_shut(&path);
                let bytes = bytes_of(&path, "");
                assert!(
                    sealed.iter().all(|s| has(&bytes, s)),
                    "the file was emptied"
                );
            }
        }
        take_disk(&name);
    }

    /// The disk is full while the pairs come over: the file is whole and in use, and the next call goes on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_full_disk_loses_nothing() {
        let home = tempfile::tempdir().unwrap();
        let (row, pairs) = with_a_file(home.path(), 300).await;
        let path = home.path().join("rooms.db");
        let engine = on_ceg(home.path().join("store")).await;
        ceg(&engine).for_tests().disk_is_full(true);
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_move_full"), "{said}");
        assert!(all(&open(&on_sqlite(&row).await, &path).await).await == pairs);
        ceg(&engine).for_tests().disk_is_full(false);
        assert!(all(&open(&engine, &path).await).await == pairs);
    }

    /// Facts were lost, the store's record among them: what is left of the pairs says that there was one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_without_its_record_is_no_new_one() {
        let home = tempfile::tempdir().unwrap();
        let (_, pairs) = with_a_file(home.path(), 20).await;
        let (path, store) = (home.path().join("rooms.db"), home.path().join("store"));
        let engine = on_ceg(&store).await;
        open(&engine, &path).await;
        let t = ceg(&engine).for_tests();
        let record = t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap().remove(0);
        t.delete_fact("SEALED_PAIRS_LISTED", &record).await.unwrap();
        drop(engine);
        for_tests::say_facts_were_lost(&store).unwrap();
        let engine = on_ceg(&store).await;
        for _ in 0..2 {
            assert!(all(&open(&engine, &path).await).await == pairs);
        }
        let t = ceg(&engine).for_tests();
        assert_eq!(t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap(), [record]);
    }

    fn copy_folder(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap().path();
            let to = to.join(e.file_name().unwrap());
            if e.is_dir() {
                copy_folder(&e, &to);
            } else {
                std::fs::copy(e, to).unwrap();
            }
        }
    }

    /// Run by other tests in a process of its own.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a child of another test"]
    async fn child() {
        let Ok(home) = std::env::var("CIRIS_SEALED_CHILD") else {
            return;
        };
        let engine = on_ceg(Path::new(&home).join("store")).await;
        open(&engine, &Path::new(&home).join("rooms.db")).await;
    }

    fn a_child(home: &Path) -> Command {
        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--ignored", "--exact", "in_the_store::child"])
            .env("CIRIS_SEALED_CHILD", home);
        child
    }

    /// Whether it came to its end before this step.
    fn comes_to_its_end(home: &Path, step: &str) -> bool {
        let ended = a_child(home)
            .env("CIRIS_MOVE_DIES_AT", step)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ended.stdout).into_owned();
        assert!(!said.contains("FAILED"), "{step}: {said}");
        ended.status.success()
    }

    fn is_marked(path: &Path) -> bool {
        let c = Connection::open(path).unwrap();
        let mark = "SELECT count(*) FROM sqlite_master WHERE name = 'moved_to_the_ceg_store'";
        c.query_row(mark, [], |r| r.get::<_, i64>(0)).unwrap() == 1
    }

    /// The process ends itself at each step in turn. Until the mark an earlier release has all of it, and behind it none opens the file. The next open has every pair;
    /// where the earlier release went on with the file in between, with what it changed there.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_kill_at_every_step() {
        let first = tempfile::tempdir().unwrap();
        let (row, before) = with_a_file(first.path(), 600).await;
        let old = on_sqlite(&row).await;
        let file = first.path().join("rooms.db");
        // Pairs that were deleted leave their bytes in free pages, where SQLite was not built with `secure_delete`: a phone's is not, and a Linux system's is.
        let c = Connection::open(&file).unwrap();
        let last = "SELECT max(rowid) FROM encrypted_kv";
        let last: i64 = c.query_row(last, [], |r| r.get(0)).unwrap();
        let kv = open(&old, &file).await;
        for n in 0..300_u32 {
            kv.put("gone", &n.to_be_bytes(), &[7; 900]).await.unwrap();
        }
        drop(kv);
        let sealed = sealed_in(&file);
        c.execute_batch("PRAGMA secure_delete = OFF").unwrap();
        let gone = "DELETE FROM encrypted_kv WHERE rowid > ?1";
        assert_eq!(c.execute(gone, [last]).unwrap(), 300);
        drop(c);
        let (bytes, now) = (bytes_of(&file, ""), sealed_in(&file));
        let gone = |s: &&Vec<u8>| !now.contains(s);
        let left = sealed
            .iter()
            .filter(gone)
            .filter(|s| has(&bytes, s))
            .count();
        println!("{left} parts of deleted pairs are left in the file");
        assert!(left > 100, "{left}");
        let (mut unmarked, mut marked) = (0, 0);
        for n in 1.. {
            let home = tempfile::tempdir().unwrap();
            copy_folder(first.path(), home.path());
            let path = home.path().join("rooms.db");
            if comes_to_its_end(home.path(), &n.to_string()) {
                break;
            }
            let mut pairs = before.clone();
            if is_marked(&path) {
                is_shut(&path);
                marked += 1;
            } else {
                unmarked += 1;
                let kv = open(&old, &path).await;
                assert!(all(&kv).await == pairs, "step {n}");
                if n % 2 == 0 {
                    let gone = pairs.pop_first().unwrap().0;
                    kv.delete(&gone.0, &gone.1).await.unwrap();
                    let (ns, key) = pairs.keys().last().unwrap().clone();
                    for key in [key, b"another".to_vec()] {
                        kv.put(&ns, &key, b"newer").await.unwrap();
                        pairs.insert((ns.clone(), key), b"newer".to_vec());
                    }
                }
            }
            let engine = on_ceg(home.path().join("store")).await;
            for _ in 0..2 {
                assert!(all(&open(&engine, &path).await).await == pairs, "step {n}");
                is_emptied(&path, &sealed);
            }
        }
        println!("{unmarked} kills before the mark and {marked} behind it");
        assert!(unmarked >= 4 && marked >= 8, "{unmarked} {marked}");
        // when every free page is full of zeros, before the file is made short: later nobody can see it
        let home = tempfile::tempdir().unwrap();
        copy_folder(first.path(), home.path());
        assert!(!comes_to_its_end(home.path(), "no page is free"));
        let bytes = bytes_of(&home.path().join("rooms.db"), "");
        assert!(bytes.len() > 100_000, "it is short already");
        assert!(
            !sealed.iter().any(|s| has(&bytes, s)),
            "a free page has a pair"
        );
    }

    /// Poll it here: without a runtime all work is done on this thread, where the places of a move can be looked at.
    fn here<T>(work: impl std::future::Future<Output = T>) -> T {
        let mut work = std::pin::pin!(work);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        for _ in 0..1_000 {
            if let std::task::Poll::Ready(done) = work.as_mut().poll(&mut cx) {
                return done;
            }
        }
        panic!("it waits for something")
    }

    /// The power goes at every operation on the store's files, with what was not safe there, missing or torn; the file is as it was at that moment.
    #[test]
    fn a_power_cut_under_the_store() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        let (name, path) = (home.path().join("store"), home.path().join("rooms.db"));
        let name = name.display().to_string();
        let disk = SimFiles::from_disk(Disk::default(), true);
        put_disk(&name, &disk);
        let (before, sealed) = rt.block_on(async {
            let row = master(&on_ceg(&name).await).await;
            let kv = open(&on_sqlite(&row).await, &path).await;
            fill(&kv, 300).await;
            (all(&kv).await, sealed_in(&path))
        });
        let disk = SimFiles::from_disk(disk.disk(), true);
        put_disk(&name, &disk);
        let engine = rt.block_on(on_ceg(&name));
        // the file at each place, and how many operations there were
        let begin = disk.record().len();
        let places = Arc::new(Mutex::new(vec![(begin, std::fs::read(&path).unwrap())]));
        let look = (places.clone(), disk.clone(), path.clone());
        at_each_point(move |_| {
            let (places, disk, path) = &look;
            assert_eq!(
                bytes_of(path, "-wal").iter().filter(|b| **b != 0).count(),
                0
            );
            let at = (disk.record().len(), std::fs::read(path).unwrap());
            places.lock().unwrap().push(at);
        });
        assert!(here(engine.open_mls_state(&path)).is_ok());
        at_each_point(|_| ());
        drop(engine);
        let record = disk.record();
        let places = places.lock().unwrap().clone();
        let mut cuts = 0;
        for n in begin..=record.len() {
            let last = places.iter().rposition(|(at, _)| *at < n).unwrap_or(0);
            let now = places
                .iter()
                .enumerate()
                .filter(|(i, (at, _))| *at == n || *i == last);
            for (i, (_, file)) in now {
                for variant in 0..5 {
                    let what = format!("after {n}, kind {variant}, place {i}");
                    for end in ["-wal", "-shm", "-journal"] {
                        _ = std::fs::remove_file(format!("{}{end}", path.display()));
                    }
                    std::fs::write(&path, file).unwrap();
                    let left = record.disk(n, variant, &mut Rng(n as u64));
                    put_disk(&name, &SimFiles::from_disk(left, true));
                    rt.block_on(async {
                        let engine = on_ceg(&name).await;
                        let (kv, _) = engine
                            .open_mls_state(&path)
                            .await
                            .unwrap_or_else(|e| panic!("{what}: {e}"));
                        assert!(all(&kv).await == before, "{what}");
                        is_emptied(&path, &sealed);
                    });
                    cuts += 1;
                }
            }
        }
        take_disk(&name);
        println!(
            "{cuts} cuts at {} operations, {} places",
            record.len() - begin,
            places.len()
        );
        assert!(cuts > 50, "{cuts}");
    }

    enum Op {
        Write(usize, Vec<u8>),
        Cut(usize),
    }

    #[derive(Clone, Default)]
    struct OnDisk {
        /// What a power cut cannot take.
        safe: Arc<Vec<u8>>,
        /// Indexes of what was written since.
        pending: Vec<usize>,
        synced: bool,
    }

    /// Apply one operation. Torn: some of its sectors only.
    fn apply(img: &mut Vec<u8>, op: &Op, torn: Option<&mut Rng>) {
        let (from, bytes) = match op {
            Op::Cut(len) => return img.resize(*len, 0),
            Op::Write(at, bytes) => (*at, bytes),
        };
        if img.len() < from + bytes.len() {
            img.resize(from + bytes.len(), 0);
        }
        let Some(rng) = torn else {
            return img[from..from + bytes.len()].copy_from_slice(bytes);
        };
        for (n, part) in bytes.chunks(512).enumerate() {
            if rng.next() % 2 == 0 {
                img[from + n * 512..][..part.len()].copy_from_slice(part);
            }
        }
    }

    /// Every file of a folder, by its name behind it.
    fn files(folder: &Path, under: &Path, all: &mut BTreeMap<String, OnDisk>) {
        for e in std::fs::read_dir(under).unwrap() {
            let e = e.unwrap().path();
            if e.is_dir() {
                files(folder, &e, all);
                continue;
            }
            let name = format!("/{}", e.strip_prefix(folder).unwrap().display());
            let safe = Arc::new(std::fs::read(&e).unwrap());
            all.insert(
                name,
                OnDisk {
                    safe,
                    pending: vec![],
                    synced: true,
                },
            );
        }
    }

    /// **The power goes at operations all along on the real files of both**, SQLite's too. What a move does to them is written down by
    /// `design/ceg-store/bench/trace.c`. A new, renamed or deleted name counts as safe at once.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "it needs a C compiler"]
    async fn a_power_cut_in_all_files() {
        let home = tempfile::tempdir().unwrap();
        let (first, tools) = (home.path().join("first"), home.path().join("tools"));
        std::fs::create_dir(&tools).unwrap();
        let (_, before) = with_a_file(&first, 300).await;
        let sealed = sealed_in(&first.join("rooms.db"));
        let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("design/ceg-store/bench/trace.c");
        let (library, trace) = (tools.join("trace.so"), tools.join("trace"));
        let made = Command::new("cc")
            .args(["-O2", "-shared", "-fPIC", "-o"])
            .args([&library, &source])
            .args(["-ldl", "-lpthread"])
            .status();
        assert!(made.expect("a C compiler").success());
        let mut disk = BTreeMap::new();
        files(&first, &first, &mut disk);
        let moved = home.path().join("moved");
        copy_folder(&first, &moved);
        let child = a_child(&moved)
            .env("TRACE_DIR", &moved)
            .env("TRACE_OUT", &trace)
            .env("LD_PRELOAD", &library)
            .output()
            .unwrap();
        assert!(child.status.success());
        let trace = std::fs::read(trace).unwrap();

        let (mut names, mut ops, mut disks, mut p) = (Vec::<String>::new(), vec![], vec![], 0);
        while p < trace.len() {
            let num = |at: usize, len: usize| {
                let mut b = [0; 8];
                b[..len].copy_from_slice(&trace[p + at..][..len]);
                u64::from_le_bytes(b) as usize
            };
            let (op, file, off, len) = (trace[p], num(1, 4), num(5, 8), num(13, 8));
            p += 21;
            let data = match op {
                b'w' | b'n' | b'm' => &trace[p..p + len],
                _ => &[],
            };
            p += data.len();
            match op {
                b'n' => names.push(String::from_utf8(data.to_vec()).unwrap()),
                b'm' => {}
                b'r' => {
                    let moved = disk.remove(&names[file]).unwrap_or_default();
                    disk.insert(names[off].clone(), moved);
                }
                b'd' => drop(disk.remove(&names[file])),
                b's' => {
                    let f = disk.entry(names[file].clone()).or_default();
                    for o in std::mem::take(&mut f.pending) {
                        apply(Arc::make_mut(&mut f.safe), &ops[o], None);
                    }
                    f.synced = true;
                }
                b'w' | b't' => {
                    let f = disk.entry(names[file].clone()).or_default();
                    f.pending.push(ops.len());
                    ops.push(if op == b'w' {
                        Op::Write(off, data.to_vec())
                    } else {
                        Op::Cut(len)
                    });
                }
                other => panic!("an unknown record {other}"),
            }
            if !matches!(op, b'n' | b'm') {
                disks.push(disk.clone());
            }
        }
        let (mut marked, mut wrote) = (0, 0);
        for (n, disk) in disks.iter().enumerate() {
            wrote += usize::from(disk.contains_key("/rooms.db-wal"));
            // nothing of what was not safe, all of it, some of it and torn, or the newest alone
            let variant = n % 6;
            let mut rng = Rng(n as u64 + 1);
            let home = tempfile::tempdir().unwrap();
            for (name, f) in disk.iter().filter(|(_, f)| variant != 0 || f.synced) {
                let mut img = f.safe.to_vec();
                for o in &f.pending {
                    match (variant, rng.next() % 4) {
                        (0, _) => {}
                        (5, _) => {
                            if Some(o) == f.pending.last() {
                                apply(&mut img, &ops[*o], None);
                            }
                        }
                        (1, _) | (_, 0 | 1) => apply(&mut img, &ops[*o], None),
                        (_, 2) => apply(&mut img, &ops[*o], Some(&mut rng)),
                        _ => {}
                    }
                }
                let at = home.path().join(name.trim_start_matches('/'));
                std::fs::create_dir_all(at.parent().unwrap()).unwrap();
                std::fs::write(at, img).unwrap();
            }
            let path: PathBuf = home.path().join("rooms.db");
            let what = format!("after {n}, kind {variant}");
            marked += usize::from(is_marked(&path));
            let engine = on_ceg(home.path().join("store")).await;
            let (kv, _) = engine
                .open_mls_state(&path)
                .await
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            assert!(all(&kv).await == before, "{what}");
            is_emptied(&path, &sealed);
        }
        println!("{} cuts, {marked} of them behind the mark", disks.len());
        assert!(
            marked > 20 && disks.len() - marked > 20 && wrote > 20,
            "{marked} of {}, {wrote}",
            disks.len()
        );
    }

    /// A file with 10,000 pairs, and how long it takes.
    #[tokio::test(flavor = "multi_thread")]
    async fn ten_thousand_pairs() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rooms.db");
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        open(&old, &path).await;
        // sealed by a store in memory with the same keys would be the same work: SQLite's syncs are what takes long here
        Connection::open(&path)
            .unwrap()
            .execute_batch("PRAGMA journal_mode = WAL")
            .unwrap();
        let kv = open(&old, &path).await;
        fill(&kv, 10_000).await;
        drop(kv);
        let (pairs, sealed) = (all(&open(&old, &path).await).await, sealed_in(&path));
        let some: Vec<_> = sealed.into_iter().step_by(199).collect();
        let size = bytes_of(&path, "").len() + bytes_of(&path, "-wal").len();
        let begun = std::time::Instant::now();
        let kv = open(&engine, &path).await;
        println!(
            "10,000 pairs, {size} bytes, were moved in {:?}",
            begun.elapsed()
        );
        assert!(all(&kv).await == pairs && pairs.len() == 10_000);
        is_emptied(&path, &some);
        let begun = std::time::Instant::now();
        open(&engine, &path).await;
        println!("the next open took {:?}", begun.elapsed());
    }

    /// 1,000 puts one by one on both. It says how long, and does not judge.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_thousand_puts_one_by_one() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        for round in 0..3 {
            for (on, engine, file) in [("SQLite", &old, "old.db"), ("the store", &engine, "new.db")]
            {
                let kv = open(engine, &home.path().join(file)).await;
                let mut took = vec![];
                for n in 0..1_000_u32 {
                    let begun = std::time::Instant::now();
                    kv.put("one", &(n % 200).to_be_bytes(), &[7; 700])
                        .await
                        .unwrap();
                    took.push(begun.elapsed());
                }
                let whole: std::time::Duration = took.iter().sum();
                took.sort();
                println!(
                    "round {round}, {on}: {whole:?}, the middle one {:?}, one of a hundred {:?}",
                    took[500], took[990]
                );
            }
        }
    }

    const KV: &str = "encrypted_kv";

    /// The entry that was written last goes out of the index of the pairs' table, as where the write of that page was lost. The line itself stays in the table.
    fn index_lacks_its_last(path: &Path) {
        let c = Connection::open(path).unwrap();
        let root =
            "SELECT rootpage FROM sqlite_master WHERE type = 'index' AND tbl_name = 'encrypted_kv'";
        let root: usize = c.query_row(root, [], |r| r.get::<_, i64>(0)).unwrap() as usize;
        drop(c);
        let mut b = std::fs::read(path).unwrap();
        let size = usize::from(u16::from_be_bytes([b[16], b[17]]));
        let o = (root - 1) * size;
        assert_eq!(b[o], 10, "the index is one page");
        let two = |b: &[u8], at: usize| usize::from(u16::from_be_bytes([b[o + at], b[o + at + 1]]));
        let (n, first) = (two(&b, 3), two(&b, 5));
        let mut at: Vec<usize> = (0..n).map(|i| two(&b, 8 + 2 * i)).collect();
        let behind = at.iter().copied().filter(|x| *x > first).min().unwrap();
        at.retain(|x| *x != first);
        let mut set =
            |at: usize, v: usize| b[o + at..o + at + 2].copy_from_slice(&(v as u16).to_be_bytes());
        set(3, n - 1);
        set(5, behind);
        for (i, x) in at.iter().enumerate() {
            set(8 + 2 * i, *x);
        }
        std::fs::write(path, b).unwrap();
        let c = Connection::open(path).unwrap();
        let ask = |q: &str| c.query_row(q, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(ask("PRAGMA quick_check(1)"), "ok");
        println!("integrity_check: {}", ask("PRAGMA integrity_check(1)"));
        assert_ne!(ask("PRAGMA integrity_check(1)"), "ok");
    }

    fn lines(path: &Path, table: &str) -> i64 {
        let c = Connection::open(path).unwrap();
        c.query_row(
            &format!("SELECT count(*) FROM {table} NOT INDEXED"),
            [],
            |r| r.get(0),
        )
        .unwrap_or(-1)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rev1_an_index_that_lacks_a_pair() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 10).await;
        let path = home.path().join("rooms.db");
        index_lacks_its_last(&path);
        assert_eq!(lines(&path, KV), 11);
        let engine = on_ceg(home.path().join("store")).await;
        let opened = engine.open_mls_state(&path).await;
        let n = match &opened {
            Ok((kv, _)) => all(kv).await.len(),
            Err(e) => return println!("refused: {e}"),
        };
        println!(
            "opened with {n} of 10; lines left in the file: {}",
            lines(&path, "moved_pairs")
        );
        assert_eq!(n, 10);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rev2_an_index_that_lacks_the_verifier_under_another_master() {
        let (first, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (row, pairs) = with_a_file(first.path(), 10).await;
        let from = first.path().join("rooms.db");
        let c = Connection::open(&from).unwrap();
        c.execute_batch(
            "CREATE TEMP TABLE v AS SELECT * FROM encrypted_kv WHERE ns_blind = CAST('ciris-persist/enc-kv/verif/ns/v1' AS BLOB); \
             DELETE FROM encrypted_kv WHERE ns_blind = CAST('ciris-persist/enc-kv/verif/ns/v1' AS BLOB); VACUUM; \
             INSERT INTO encrypted_kv SELECT * FROM v;",
        )
        .unwrap();
        drop(c);
        assert!(all(&open(&on_sqlite(&row).await, &from).await).await == pairs);
        index_lacks_its_last(&from);
        let path = home.path().join("rooms.db");
        std::fs::copy(&from, &path).unwrap();
        // a store with a master of its own
        let engine = on_ceg(home.path().join("store")).await;
        assert!(
            master(&engine)
                .await
                .master_key_b64
                .as_ref()
                .map(|k| k.to_string())
                != row.master_key_b64.as_ref().map(|k| k.to_string())
        );
        let opened = engine.open_mls_state(&path).await;
        println!(
            "opened: {}, lines: {} and {}",
            opened.is_ok(),
            lines(&path, KV),
            lines(&path, "moved_pairs")
        );
        assert!(opened.is_err());
    }

    /// A file that another store had marked and not emptied, put beside a store that has its own pairs for that path.
    #[tokio::test(flavor = "multi_thread")]
    async fn rev3_a_marked_file_of_another_store() {
        let (first, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        with_a_file(first.path(), 30).await;
        assert!(!comes_to_its_end(first.path(), "after the mark"));
        let (from, path) = (first.path().join("rooms.db"), home.path().join("rooms.db"));
        assert_eq!(lines(&from, "moved_pairs"), 31);
        let engine = on_ceg(home.path().join("store")).await;
        open(&engine, &path)
            .await
            .put("one", b"a", b"1")
            .await
            .unwrap();
        std::fs::copy(&from, &path).unwrap();
        let opened = engine.open_mls_state(&path).await;
        let n = match &opened {
            Ok((kv, _)) => all(kv).await.len(),
            Err(e) => return println!("refused: {e}"),
        };
        println!(
            "opened, {n} of the 30 are in the store; lines left in the file: {}",
            lines(&path, "moved_pairs")
        );
        assert!(n == 30 || lines(&path, "moved_pairs") == 31);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rev4_the_record_is_damaged_and_the_folder_has_moved() {
        let home = tempfile::tempdir().unwrap();
        let (store, path) = (home.path().join("store"), home.path().join("rooms.db"));
        let engine = on_ceg(&store).await;
        open(&engine, &path)
            .await
            .put("one", b"a", b"1")
            .await
            .unwrap();
        let t = ceg(&engine).for_tests();
        let record = t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap().remove(0);
        t.put_fact("SEALED_PAIRS_LISTED", &record, b"{")
            .await
            .unwrap();
        drop(engine);
        let deep = home.path().join("deep/er");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::rename(&store, deep.join("store")).unwrap();
        let engine = on_ceg(deep.join("store")).await;
        let opened = engine.open_mls_state(&path).await;
        let got = match &opened {
            Ok((kv, _)) => kv.get("one", b"a").await.unwrap(),
            Err(e) => return println!("refused: {e}"),
        };
        println!(
            "opened, the pair is {got:?}; sure: {}",
            ceg(&engine).for_tests().absence_is_sure()
        );
        assert!(got.is_some());
    }

    /// The store's folder alone moves, and then a path is opened that lies to it as the first one lay before.
    #[tokio::test(flavor = "multi_thread")]
    async fn rev5_two_paths_and_one_way() {
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        for f in [&a, &b] {
            std::fs::create_dir(f).unwrap();
        }
        let engine = on_ceg(a.join("store")).await;
        open(&engine, &a.join("rooms.db"))
            .await
            .put("one", b"a", b"of a")
            .await
            .unwrap();
        drop(engine);
        std::fs::rename(a.join("store"), b.join("store")).unwrap();
        let engine = on_ceg(b.join("store")).await;
        let of_a = open(&engine, &a.join("rooms.db"))
            .await
            .get("one", b"a")
            .await
            .unwrap();
        let of_b = open(&engine, &b.join("rooms.db"))
            .await
            .get("one", b"a")
            .await
            .unwrap();
        let again = open(&engine, &a.join("rooms.db"))
            .await
            .get("one", b"a")
            .await
            .unwrap();
        println!("a: {of_a:?}, b, never opened before: {of_b:?}, a again: {again:?}");
        assert!(of_a.is_some() && of_b.is_none() && again.is_some());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn rev6_opens_at_the_same_time() {
        for _ in 0..5 {
            let home = tempfile::tempdir().unwrap();
            let (_, pairs) = with_a_file(home.path(), 200).await;
            let path = home.path().join("rooms.db");
            let engine = Arc::new(on_ceg(home.path().join("store")).await);
            let opens: Vec<_> = (0..4)
                .map(|_| {
                    let (engine, path) = (engine.clone(), path.clone());
                    tokio::spawn(async move { all(&open(&engine, &path).await).await })
                })
                .collect();
            for one in opens {
                assert!(one.await.unwrap() == pairs);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn rev7_an_address_in_memory() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&a_master()).await;
        let mut said = vec![];
        for path in ["file::memory:", "file:rooms?mode=memory"] {
            for engine in [&old, &engine] {
                let path = Path::new(path);
                open(engine, path)
                    .await
                    .put("one", b"a", b"1")
                    .await
                    .unwrap();
                said.push(
                    open(engine, path)
                        .await
                        .get("one", b"a")
                        .await
                        .unwrap()
                        .is_some(),
                );
            }
        }
        println!("is it there at the next open? SQLite, the store: {said:?}");
        assert_eq!(said, [false; 4]);
    }

    /// Whoever can write in the files gives a pair the value of another one.
    #[tokio::test(flavor = "multi_thread")]
    async fn rev8_a_value_under_another_name() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let kv = open(&engine, &home.path().join("rooms.db")).await;
        kv.put("one", b"a", b"of a").await.unwrap();
        kv.put("one", b"b", b"of b").await.unwrap();
        let t = ceg(&engine).for_tests();
        let keys = t.fact_keys("SEALED_PAIRS").await.unwrap();
        let keys: Vec<_> = keys
            .into_iter()
            .filter(|k| !has(k, b"enc-kv/verif"))
            .collect();
        let (x, y) = (
            t.fact("SEALED_PAIRS", &keys[0]).await.unwrap().unwrap(),
            t.fact("SEALED_PAIRS", &keys[1]).await.unwrap().unwrap(),
        );
        t.put_fact("SEALED_PAIRS", &keys[0], &y).await.unwrap();
        t.put_fact("SEALED_PAIRS", &keys[1], &x).await.unwrap();
        let got = kv.get("one", b"a").await;
        println!("one/a gives {got:?}");
        assert!(got.is_err());
    }

    /// Both have moved, and not together. SQLite's file came along with its pairs.
    #[tokio::test(flavor = "multi_thread")]
    async fn rev9_both_have_moved_apart() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("store");
        let engine = on_ceg(&store).await;
        open(&engine, &home.path().join("rooms.db"))
            .await
            .put("one", b"a", b"1")
            .await
            .unwrap();
        drop(engine);
        let (deep, other) = (home.path().join("deep/er"), home.path().join("other"));
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::rename(&store, deep.join("store")).unwrap();
        let engine = on_ceg(deep.join("store")).await;
        let opened = engine.open_mls_state(other.join("rooms.db")).await;
        match &opened {
            Ok((kv, _)) => println!(
                "opened, the pair is {:?}",
                kv.get("one", b"a").await.unwrap()
            ),
            Err(e) => println!("refused: {e}"),
        }
        assert!(opened.is_err());
    }
}
