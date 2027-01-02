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
    use ciris_persist::encrypted_kv::MlsStateDeleted;
    use ciris_persist::federation::BlobStorage as _;
    use ciris_persist::signing::LocalSigner;
    use ciris_persist::store::ceg::on_sim::{put_disk, take_disk};
    use ciris_persist::store::ceg::{for_tests, without_a_pause, CegBackend};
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
        // and of a file that is taken over the store keeps where it is
        let old = on_sqlite(&master(&engine).await).await;
        let moved = home.path().join("a-moved-file.db");
        let t = ceg(&engine).for_tests();
        let before = t.fact_keys("SEALED_PAIRS").await.unwrap();
        drop(open(&old, &moved).await);
        open(&engine, &moved).await;
        let mut keys = t.fact_keys("SEALED_PAIRS").await.unwrap();
        keys.retain(|key| before.contains(key));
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
                    b"a-moved-file",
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
        // most of them only make the list long, so that puts come while it is read
        for n in 0..2_000_u32 {
            kv.put("one", &n.to_be_bytes(), &[0; 4]).await.unwrap();
        }
        let puts = kv.clone();
        let puts = tokio::spawn(async move {
            for round in 1..400_u32 {
                for n in 0..5_u32 {
                    let value = round.to_be_bytes();
                    puts.put("one", &n.to_be_bytes(), &value).await.unwrap();
                }
            }
        });
        let (mut lists, mut others) = (0, std::collections::BTreeSet::new());
        while !puts.is_finished() {
            let mut list = kv.scan("one", b"").await.unwrap();
            list.sort();
            assert_eq!(list.len(), 2_000);
            let rounds: Vec<&Vec<u8>> = list.iter().take(5).map(|(_, v)| v).collect();
            assert!(rounds.windows(2).all(|w| w[0] >= w[1]), "{rounds:?}");
            others.insert(rounds[0].clone());
            lists += 1;
        }
        puts.await.unwrap();
        println!("{lists} lists, at {} different rounds", others.len());
        assert!(others.len() > 5, "{} of {lists}", others.len());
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
        assert_eq!(stores.len(), 2, "the record is there twice");
        for at in &stores {
            let record = t.fact("SEALED_PAIRS_LISTED", at).await.unwrap().unwrap();
            let mut record: serde_json::Value = serde_json::from_slice(&record).unwrap();
            assert!(record["verifier"].take().is_string());
            let record = record.to_string();
            t.put_fact("SEALED_PAIRS_LISTED", at, record.as_bytes())
                .await
                .unwrap();
        }
        let why = why(&engine, &path).await;
        assert!(
            why.contains("sealed_store_damaged") && why.contains("delete_mls_state"),
            "{why}"
        );
        let sealed = t.fact_keys("SEALED_PAIRS").await.unwrap();
        assert_eq!(sealed.len(), 2, "nothing was sealed anew");
        // and it is no dead end
        assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
        assert_eq!(all(&open(&engine, &path).await).await.len(), 0);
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
        let records = t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap();
        for record in &records {
            t.delete_fact("SEALED_PAIRS_LISTED", record).await.unwrap();
        }
        drop(engine);
        for_tests::say_facts_were_lost(&store).unwrap();
        let engine = on_ceg(&store).await;
        for _ in 0..2 {
            assert!(all(&open(&engine, &path).await).await == pairs);
        }
        let t = ceg(&engine).for_tests();
        assert_eq!(t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap(), records);
        // without the file nothing says which path they are of, and that is no reason to begin anew
        for record in &records {
            t.delete_fact("SEALED_PAIRS_LISTED", record).await.unwrap();
        }
        std::fs::remove_file(&path).unwrap();
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_store_unsure"), "{said}");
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
        let path = std::env::var("CIRIS_SEALED_PATH").unwrap_or("rooms.db".into());
        let path = Path::new(&home).join(path);
        if std::env::var_os("CIRIS_SEALED_DELETE").is_some() {
            assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
        } else {
            open(&engine, &path).await;
        }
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

    /// The same of a deletion.
    fn deletes_to_its_end(home: &Path, step: &str) -> bool {
        deletes_it_to_its_end(home, "rooms.db", step)
    }

    fn deletes_it_to_its_end(home: &Path, path: &str, step: &str) -> bool {
        let ended = a_child(home)
            .env("CIRIS_SEALED_PATH", path)
            .env("CIRIS_SEALED_DELETE", "1")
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
    ///
    /// In two halves, which run at the same time: with all steps in one it came near to the time that a test has.
    async fn a_kill_at_every_other_step(from: usize) {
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
        for n in (from..).step_by(2) {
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
                if n / 2 % 2 == 0 {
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
        assert!(unmarked >= 2 && marked >= 4, "{unmarked} {marked}");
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

    #[tokio::test(flavor = "multi_thread")]
    async fn a_kill_at_every_step() {
        a_kill_at_every_other_step(1).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_kill_at_every_step_between() {
        a_kill_at_every_other_step(2).await;
    }

    fn lines(path: &Path, table: &str) -> i64 {
        let c = Connection::open(path).unwrap();
        let all = format!("SELECT count(*) FROM {table} NOT INDEXED");
        c.query_row(&all, [], |r| r.get(0)).unwrap()
    }

    /// A bit turns over in the index entry of the line that was written last. The line itself stays whole in the table.
    fn index_lacks_its_last(path: &Path) {
        let c = Connection::open(path).unwrap();
        let root =
            "SELECT rootpage FROM sqlite_master WHERE type = 'index' AND tbl_name = 'encrypted_kv'";
        let root = c.query_row(root, [], |r| r.get::<_, i64>(0)).unwrap() as usize;
        let quick = |c: &Connection| -> String {
            c.query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
                .unwrap()
        };
        drop(c);
        let mut b = std::fs::read(path).unwrap();
        let page = (root - 1) * usize::from(u16::from_be_bytes([b[16], b[17]]));
        assert_eq!(b[page], 10, "the index is one page");
        let first = usize::from(u16::from_be_bytes([b[page + 5], b[page + 6]]));
        // behind the lengths: 32 bytes of the one blind and 32 of the other
        b[page + first + 20] ^= 1;
        std::fs::write(path, b).unwrap();
        assert_eq!(quick(&Connection::open(path).unwrap()), "ok");
    }

    const TELLS: &str = "ns_blind = CAST('ciris-persist/enc-kv/verif/ns/v1' AS BLOB)";

    /// SQLite's quick look at such a file says "ok". Neither a pair is left behind, nor is a key believed that was not compared.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_index_that_lacks_a_line_is_found() {
        for verifier_last in [false, true] {
            let (first, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            with_a_file(first.path(), 10).await;
            let from = first.path().join("rooms.db");
            if verifier_last {
                let c = Connection::open(&from).unwrap();
                c.execute_batch(&format!(
                    "CREATE TEMP TABLE v AS SELECT * FROM encrypted_kv WHERE {TELLS}; \
                     DELETE FROM encrypted_kv WHERE {TELLS}; VACUUM; INSERT INTO encrypted_kv SELECT * FROM v;"
                ))
                .unwrap();
            }
            index_lacks_its_last(&from);
            // the store that it belongs to, and one with another master
            let path = home.path().join("rooms.db");
            std::fs::copy(&from, &path).unwrap();
            for (folder, path) in [(first.path(), &from), (home.path(), &path)] {
                let before = std::fs::read(path).unwrap();
                let engine = on_ceg(folder.join("store")).await;
                let said = why(&engine, path).await;
                assert!(said.contains("sealed_file_damaged"), "{said}");
                assert!(std::fs::read(path).unwrap() == before, "it was touched");
                assert_eq!(lines(path, "encrypted_kv"), 11);
                let t = ceg(&engine).for_tests();
                assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
            }
        }
    }

    /// No key can be told from another by such a file, so none is taken for its key.
    #[tokio::test(flavor = "multi_thread")]
    async fn pairs_without_the_one_that_tells_the_key_are_refused() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 10).await;
        let path = home.path().join("rooms.db");
        let c = Connection::open(&path).unwrap();
        let gone = format!("DELETE FROM encrypted_kv WHERE {TELLS}");
        assert_eq!(c.execute(&gone, []).unwrap(), 1);
        drop(c);
        let before = std::fs::read(&path).unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_file_damaged"), "{said}");
        assert!(std::fs::read(&path).unwrap() == before, "it was touched");
    }

    /// A file that another store has marked and not emptied, or not to its end, is laid beside a store with pairs of its own for that path.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_marked_file_of_another_store_is_left_whole() {
        for (step, there) in [("after the mark", 31), ("the file is being emptied", 31)] {
            let (first, home) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            with_a_file(first.path(), 30).await;
            assert!(!comes_to_its_end(first.path(), step));
            let (from, path) = (first.path().join("rooms.db"), home.path().join("rooms.db"));
            let engine = on_ceg(home.path().join("store")).await;
            let kv = open(&engine, &path).await;
            kv.put("one", b"a", b"1").await.unwrap();
            drop(Connection::open(&from).unwrap());
            std::fs::copy(&from, &path).unwrap();
            let said = why(&engine, &path).await;
            assert!(said.contains("sealed_file_put_back"), "{step}: {said}");
            assert_eq!(lines(&path, "moved_pairs"), there, "{step}");
            std::fs::remove_file(&path).unwrap();
            let kv = open(&engine, &path).await;
            assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"1");
        }
    }

    /// The number of the move and the pair that tells the key: one of the two is not enough.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_is_emptied_only_if_number_and_key_are_the_stores() {
        for change in [
            "UPDATE moved_to_the_ceg_store SET number = randomblob(32)".to_owned(),
            format!("UPDATE moved_pairs SET nonce = randomblob(24) WHERE {TELLS}"),
            format!("DELETE FROM moved_pairs WHERE {TELLS}"),
            String::new(),
        ] {
            let home = tempfile::tempdir().unwrap();
            let (_, pairs) = with_a_file(home.path(), 30).await;
            assert!(!comes_to_its_end(home.path(), "it is told"));
            let path = home.path().join("rooms.db");
            let c = Connection::open(&path).unwrap();
            c.execute_batch(&change).unwrap();
            drop(c);
            let n = lines(&path, "moved_pairs");
            let engine = on_ceg(home.path().join("store")).await;
            if change.is_empty() {
                assert!(all(&open(&engine, &path).await).await == pairs);
                is_shut(&path);
                assert!(bytes_of(&path, "").len() <= 16_384);
                continue;
            }
            let said = why(&engine, &path).await;
            assert!(said.contains("sealed_file_put_back"), "{change}: {said}");
            assert_eq!(lines(&path, "moved_pairs"), n, "{change}");
        }
    }

    /// Behind the mark and before the emptying something is lost in the store: then the file is the last that has it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_is_not_emptied_while_pairs_are_lost_here() {
        for step in ["it is told", "the file is being emptied"] {
            for how in ["damaged", "lost", "whole"] {
                let home = tempfile::tempdir().unwrap();
                let (path, store) = (home.path().join("rooms.db"), home.path().join("store"));
                with_a_file(home.path(), 30).await;
                assert!(!comes_to_its_end(home.path(), step));
                let engine = on_ceg(&store).await;
                let t = ceg(&engine).for_tests();
                let mut pairs = t.fact_keys("SEALED_PAIRS").await.unwrap();
                pairs.retain(|k| !has(k, b"enc-kv/verif"));
                let one = pairs.remove(7);
                drop(engine);
                match how {
                    "damaged" => assert!(hurt_value(&store, &one) > 0),
                    "lost" => assert!(for_tests::lose_fact(&store, &one).unwrap() > 0),
                    _ => {}
                }
                let engine = on_ceg(&store).await;
                for _ in 0..2 {
                    open(&engine, &path).await;
                    is_shut(&path);
                    if how == "whole" {
                        assert!(bytes_of(&path, "").len() <= 16_384);
                    } else {
                        assert_eq!(lines(&path, "moved_pairs"), 31, "{step}, {how}");
                    }
                }
            }
        }
    }

    /// A bit turns over in the value of this fact, in the store's log; the index is gone, so that the next open reads the log.
    fn hurt_value(store: &Path, key: &[u8]) -> usize {
        let mut hurt = 0;
        for file in std::fs::read_dir(store).unwrap() {
            let file = file.unwrap().path();
            if !file
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("own-")
            {
                continue;
            }
            let mut bytes = std::fs::read(&file).unwrap();
            let at: Vec<usize> = (0..bytes.len().saturating_sub(key.len() + 40))
                .filter(|at| bytes[*at..].starts_with(key))
                .collect();
            hurt += at.len();
            at.into_iter()
                .for_each(|at| bytes[at + key.len() + 30] ^= 1);
            std::fs::write(&file, bytes).unwrap();
        }
        std::fs::remove_file(store.join("index")).unwrap();
        hurt
    }

    /// The file goes while it is being copied: what was copied of it is not taken for all.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_half_copy_is_no_store() {
        for an_empty_one in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let path = home.path().join("rooms.db");
            with_a_file(home.path(), 600).await;
            assert!(!comes_to_its_end(home.path(), "some are copied"));
            std::fs::remove_file(&path).unwrap();
            if an_empty_one {
                let c = Connection::open(&path).unwrap();
                c.execute_batch("CREATE TABLE a (b); DROP TABLE a").unwrap();
            }
            let engine = on_ceg(home.path().join("store")).await;
            let said = why(&engine, &path).await;
            assert!(
                said.contains("sealed_file_gone") && said.contains("delete_mls_state"),
                "{said}"
            );
            assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
            assert!(all(&open(&engine, &path).await).await.is_empty());
        }
    }

    /// The store and the emptied file have both moved, each in its own way: the name in the mark is what is left.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_mark_says_whose_the_file_is() {
        let home = tempfile::tempdir().unwrap();
        let (_, pairs) = with_a_file(home.path(), 20).await;
        open(
            &on_ceg(home.path().join("store")).await,
            &home.path().join("rooms.db"),
        )
        .await;
        let (deep, other) = (home.path().join("deep/er"), home.path().join("other"));
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::rename(home.path().join("store"), deep.join("store")).unwrap();
        std::fs::rename(home.path().join("rooms.db"), other.join("rooms.db")).unwrap();
        for _ in 0..2 {
            let engine = on_ceg(deep.join("store")).await;
            assert!(all(&open(&engine, &other.join("rooms.db")).await).await == pairs);
            // from now on by its path
            _ = std::fs::remove_file(other.join("rooms.db"));
        }
    }

    /// Where nobody can tell whether a path had a store, the open says so, it is counted, and the host's word ends it. What is there of others stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_path_that_may_have_had_a_store_does_not_begin_empty() {
        for how in [
            "damaged",
            "no record",
            "both moved",
            "facts were lost",
            "one damaged",
        ] {
            let home = tempfile::tempdir().unwrap();
            let (mut store, mut path) = (home.path().join("store"), home.path().join("rooms.db"));
            let engine = on_ceg(&store).await;
            let kv = open(&engine, &path).await;
            kv.put("one", b"a", b"1").await.unwrap();
            let t = ceg(&engine).for_tests();
            let records = t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap();
            for at in &records[..match how {
                "damaged" | "no record" => 2,
                "one damaged" => 1,
                _ => 0,
            }] {
                if how == "no record" {
                    t.delete_fact("SEALED_PAIRS_LISTED", at).await.unwrap();
                } else {
                    t.put_fact("SEALED_PAIRS_LISTED", at, b"{").await.unwrap();
                }
            }
            drop((kv, engine));
            if how == "facts were lost" {
                for_tests::say_facts_were_lost(&store).unwrap();
                path = home.path().join("another.db");
            } else {
                let (deep, other) = (home.path().join("deep/er"), home.path().join("other"));
                std::fs::create_dir_all(&deep).unwrap();
                std::fs::create_dir_all(&other).unwrap();
                std::fs::rename(&store, deep.join("store")).unwrap();
                store = deep.join("store");
                if how == "both moved" {
                    path = other.join("rooms.db");
                }
            }
            let engine = on_ceg(&store).await;
            if how == "one damaged" {
                let kv = open(&engine, &path).await;
                assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"1");
                continue;
            }
            if how == "both moved" {
                // a file of another name is none of those that were here
                open(&engine, &home.path().join("new.db")).await;
            }
            let t = ceg(&engine).for_tests();
            for n in 1..3 {
                let said = why(&engine, &path).await;
                assert!(
                    said.contains("sealed_store_unsure") && said.contains("delete_mls_state"),
                    "{how}: {said}"
                );
                assert_eq!(t.may_have_lacked("sealed_store"), n, "{how}");
            }
            let before = t.fact_keys("SEALED_PAIRS").await.unwrap();
            let done = engine.delete_mls_state(&path).await.unwrap();
            let after = t.fact_keys("SEALED_PAIRS").await.unwrap();
            // nothing says that one of them is this path's, so all stay, and those without a record are counted
            let is_nobodys = ["damaged", "no record"].contains(&how);
            assert!(!done.was_there, "{how}");
            assert_eq!(done.without_record, usize::from(is_nobodys), "{how}");
            assert!(after == before, "{how}");
            for _ in 0..2 {
                let kv = open(&engine, &path).await;
                assert_eq!(kv.get("one", b"a").await.unwrap(), None, "{how}");
            }
        }
    }

    /// The store's folder alone has moved, and a path lies to it now as another one lay before.
    #[tokio::test(flavor = "multi_thread")]
    async fn two_paths_never_share_a_store() {
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        for f in [&a, &b] {
            std::fs::create_dir(f).unwrap();
        }
        let of = |f: &Path| f.join("rooms.db");
        let engine = on_ceg(a.join("store")).await;
        let kv = open(&engine, &of(&a)).await;
        kv.put("one", b"a", b"of a").await.unwrap();
        drop((kv, engine));
        // the other path first: it cannot be told from an app whose files have all moved, but then the first one does not begin anew
        copy_folder(&a.join("store"), &b.join("second"));
        std::fs::rename(a.join("store"), b.join("store")).unwrap();
        for folder in ["store", "second"] {
            let engine = on_ceg(b.join(folder)).await;
            if folder == "second" {
                open(&engine, &of(&b)).await;
                let said = why(&engine, &of(&a)).await;
                assert!(said.contains("sealed_store_unsure"), "{said}");
                continue;
            }
            for _ in 0..2 {
                let kv = open(&engine, &of(&a)).await;
                assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"of a");
                let kv = open(&engine, &of(&b)).await;
                assert_eq!(kv.get("one", b"a").await.unwrap(), None);
                kv.put("one", b"b", b"of b").await.unwrap();
            }
        }
        // both stores' ways are their own: all moves together, and each is found
        let c = home.path().join("c");
        std::fs::create_dir(&c).unwrap();
        std::fs::rename(&a, c.join("a")).unwrap();
        std::fs::rename(&b, c.join("b")).unwrap();
        let engine = on_ceg(c.join("b/store")).await;
        let kv = open(&engine, &of(&c.join("b"))).await;
        assert_eq!(kv.get("one", b"b").await.unwrap().unwrap(), b"of b");
        let kv = open(&engine, &of(&c.join("a"))).await;
        assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"of a");
    }

    /// An earlier place of the store's folder, whose record was not brought up to date since, does not take another path's store.
    #[tokio::test(flavor = "multi_thread")]
    async fn one_way_leads_to_one_store() {
        // the stores have random names, and so has the order in which they are looked through
        for _ in 0..8 {
            let home = tempfile::tempdir().unwrap();
            let (a, b, c) = (
                home.path().join("a"),
                home.path().join("b"),
                home.path().join("c"),
            );
            for f in [&a, &b] {
                std::fs::create_dir(f).unwrap();
            }
            let engine = on_ceg(a.join("store")).await;
            for (f, v) in [(&a, b"of a"), (&b, b"of b")] {
                let kv = open(&engine, &f.join("rooms.db")).await;
                kv.put("one", b"a", v).await.unwrap();
            }
            drop(engine);
            // the store comes to `b`, where only the second path is opened; then all of `b` moves
            std::fs::rename(a.join("store"), b.join("store")).unwrap();
            for folder in [&b, &c] {
                if folder == &c {
                    std::fs::rename(&b, &c).unwrap();
                }
                let engine = on_ceg(folder.join("store")).await;
                let kv = open(&engine, &folder.join("rooms.db")).await;
                assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"of b");
            }
            let engine = on_ceg(c.join("store")).await;
            let kv = open(&engine, &a.join("rooms.db")).await;
            assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"of a");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn opens_at_the_same_time_wait_for_each_other() {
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
    async fn an_address_in_memory_is_gone_at_the_next_open() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        for path in ["", ":memory:", "file::memory:", "file:rooms?mode=memory"] {
            for engine in [&old, &engine] {
                let path = Path::new(path);
                let kv = open(engine, path).await;
                kv.put("one", b"a", b"1").await.unwrap();
                drop(kv);
                let kv = open(engine, path).await;
                assert_eq!(kv.get("one", b"a").await.unwrap(), None, "{path:?}");
                assert!(!engine.delete_mls_state(path).await.unwrap().was_there);
            }
        }
        let t = ceg(&engine).for_tests();
        assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
    }

    /// Whoever can write in the store's files gives a pair the place of another one.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pair_in_another_ones_place_is_an_error() {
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
        let other = t.fact("SEALED_PAIRS", &keys[1]).await.unwrap().unwrap();
        t.put_fact("SEALED_PAIRS", &keys[0], &other).await.unwrap();
        let (a, b) = (kv.get("one", b"a").await, kv.get("one", b"b").await);
        let wrong = [a, b]
            .iter()
            .filter(|got| matches!(got, Err(KVError::AuthFailure(_))))
            .count();
        assert_eq!(wrong, 1);
        let list = kv.scan("one", b"").await;
        assert!(matches!(list, Err(KVError::AuthFailure(_))), "{list:?}");
    }

    /// What SQLite has in memory beside a file can be left there by a reader, with whatever was in that memory.
    #[tokio::test(flavor = "multi_thread")]
    async fn nothing_is_left_beside_the_file() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let path = home.path().join("rooms.db");
        let sealed = sealed_in(&path);
        let beside = home.path().join("rooms.db-shm");
        std::fs::write(&beside, sealed.concat().repeat(20)).unwrap();
        open(&on_ceg(home.path().join("store")).await, &path).await;
        is_emptied(&path, &sealed);
        assert!(!beside.exists());
    }

    /// **The host ends a store**: that one and no other, its file and what is beside it. On both, and the next open begins anew.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_is_deleted_by_the_host_alone() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        for (name, engine) in [("old", &old), ("new", &engine)] {
            let dir = home.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            let (path, other) = (dir.join("rooms.db"), dir.join("calls.db"));
            assert!(
                !engine.delete_mls_state(&path).await.unwrap().was_there,
                "{name}"
            );
            let kv = open(engine, &path).await;
            fill(&kv, 50).await;
            let calls = open(engine, &other).await;
            fill(&calls, 20).await;
            for end in ["-wal", "-shm", "-journal"] {
                std::fs::write(format!("{}{end}", path.display()), [0; 40]).unwrap();
            }
            assert!(
                engine.delete_mls_state(&path).await.unwrap().was_there,
                "{name}"
            );
            let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
            assert_eq!(left.len(), usize::from(name == "old"), "{name}: {left:?}");
            if name == "new" {
                for done in [
                    kv.get(SPACES[0], b"x").await.map(drop),
                    kv.scan(SPACES[0], b"").await.map(drop),
                    kv.put(SPACES[0], b"x", b"1").await,
                    kv.delete(SPACES[0], b"x").await,
                ] {
                    let said = done.expect_err("it is deleted").to_string();
                    assert!(said.contains("sealed_store_deleted"), "{said}");
                }
            }
            drop(kv);
            assert!(
                !engine.delete_mls_state(&path).await.unwrap().was_there,
                "{name}"
            );
            let kv = open(engine, &path).await;
            assert!(all(&kv).await.is_empty(), "{name}");
            kv.put("one", b"a", b"1").await.unwrap();
            drop(kv);
            let kv = open(engine, &path).await;
            assert_eq!(kv.get("one", b"a").await.unwrap().unwrap(), b"1");
            assert_eq!(all(&calls).await.len(), 20, "{name}");
        }
        let t = ceg(&engine).for_tests();
        // two stores, each with the pair that tells its key, and one pair and twenty
        assert_eq!(t.fact_keys("SEALED_PAIRS").await.unwrap().len(), 23);
    }

    /// A file that was not moved yet, is moved, is damaged, or lies behind a link goes too, and its old pairs do not come back.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_file_goes_with_the_store() {
        for how in [
            "not moved",
            "marked",
            "moved",
            "damaged",
            "moved and a text",
            "a link",
        ] {
            let home = tempfile::tempdir().unwrap();
            let (row, _) = with_a_file(home.path(), 30).await;
            let path = home.path().join("rooms.db");
            let store = home.path().join("store");
            match how {
                "marked" => assert!(!comes_to_its_end(home.path(), "it is told")),
                "moved" => drop(open(&on_ceg(&store).await, &path).await),
                "damaged" => {
                    let mut bytes = std::fs::read(&path).unwrap();
                    bytes[4096..].fill(7);
                    std::fs::write(&path, bytes).unwrap();
                }
                // a store is known for the path, so whatever is there goes
                "moved and a text" => {
                    drop(open(&on_ceg(&store).await, &path).await);
                    std::fs::write(&path, b"something else".repeat(300)).unwrap();
                }
                #[cfg(unix)]
                "a link" => {
                    std::fs::rename(&path, home.path().join("itself.db")).unwrap();
                    std::os::unix::fs::symlink("itself.db", &path).unwrap();
                }
                _ => {}
            }
            let engine = on_ceg(&store).await;
            assert!(
                engine.delete_mls_state(&path).await.unwrap().was_there,
                "{how}"
            );
            assert!(!path.is_symlink() && !path.exists(), "{how}");
            assert!(!home.path().join("itself.db").exists());
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
            assert!(all(&open(&engine, &path).await).await.is_empty(), "{how}");
            drop(row);
        }
    }

    /// The host has ordered it, so nobody has to ask again: behind the word that it is being deleted, the next open of the store goes on to the end. Before that word all is as it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_that_was_cut_off_goes_on_by_itself() {
        for at in [
            "what is deleted is found",
            "it is written down",
            "its file is deleted",
        ] {
            let home = tempfile::tempdir().unwrap();
            let (_, pairs) = with_a_file(home.path(), 30).await;
            let (path, store) = (home.path().join("rooms.db"), home.path().join("store"));
            open(&on_ceg(&store).await, &path).await;
            assert!(!deletes_to_its_end(home.path(), at));
            assert_eq!(path.exists(), at != "its file is deleted", "{at}");
            let engine = on_ceg(&store).await;
            if at == "what is deleted is found" {
                assert!(all(&open(&engine, &path).await).await == pairs);
                assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
            }
            assert!(!path.exists(), "{at}");
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
            let records = t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap();
            assert!(records.is_empty(), "{at}");
            assert!(all(&open(&engine, &path).await).await.is_empty(), "{at}");
        }
    }

    /// A put at the time of a deletion is there before it and goes, or comes behind it and is an error. No pair is left without a store.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_put_beside_a_deletion_leaves_nothing() {
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rooms.db");
        let engine = on_ceg(home.path().join("store")).await;
        for round in 0..25 {
            let kv = Arc::new(open(&engine, &path).await);
            let puts: Vec<_> = (0..6_u8)
                .map(|who| {
                    let kv = kv.clone();
                    tokio::spawn(async move {
                        for n in 0..=255 {
                            if let Err(e) = kv.put("one", &[who, n], b"1").await {
                                assert!(e.to_string().contains("sealed_store_deleted"), "{e}");
                                return true;
                            }
                        }
                        false
                    })
                })
                .collect();
            tokio::time::sleep(std::time::Duration::from_millis(round)).await;
            assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
            for put in puts {
                assert!(put.await.unwrap(), "all were put before the deletion");
            }
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
        }
    }

    /// The open comes when the deletion has looked and has not deleted yet. What it would take over then would stay.
    #[test]
    fn an_open_waits_for_a_deletion() {
        let rt = || {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap()
        };
        let (home, first) = (tempfile::tempdir().unwrap(), rt());
        first.block_on(with_a_file(home.path(), 50));
        let path = home.path().join("rooms.db");
        let engine = Arc::new(first.block_on(on_ceg(home.path().join("store"))));
        let opens = Arc::new(Mutex::new(None));
        let at_the_point = (opens.clone(), engine.clone(), path.clone());
        at_each_point(move |at| {
            if at == "what is deleted is found" {
                let (engine, path) = (at_the_point.1.clone(), at_the_point.2.clone());
                let open = std::thread::spawn(move || {
                    let opened = rt().block_on(engine.open_mls_state(&path));
                    opened.map(drop).map_err(|e| e.to_string())
                });
                *at_the_point.0.lock().unwrap() = Some(open);
                std::thread::sleep(std::time::Duration::from_millis(700));
            }
        });
        assert!(here(engine.delete_mls_state(&path)).unwrap().was_there);
        at_each_point(|_| ());
        let open = opens.lock().unwrap().take().expect("it came by the point");
        assert_eq!(open.join().unwrap(), Ok(()));
        let left = first.block_on(async { all(&super::open(&engine, &path).await).await });
        assert!(left.is_empty(), "{} are left", left.len());
    }

    /// What is refused is whole behind it: the file and the pairs.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_that_is_refused_touches_nothing() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("store");
        let engine = on_ceg(&store).await;
        let old = on_sqlite(&master(&engine).await).await;
        for (name, engine) in [("old", &old), ("new", &engine)] {
            let path = home.path().join(format!("{name}.db"));
            fill(&open(&old, &path).await, 30).await;
            let whole = std::fs::read(&path).unwrap();
            let refused =
                |said: Result<MlsStateDeleted, KVError>| said.expect_err("refused").to_string();
            let somebody = Connection::open(&path).unwrap();
            somebody.execute_batch("BEGIN IMMEDIATE").unwrap();
            let said = refused(engine.delete_mls_state(&path).await);
            assert!(said.contains("sealed_file_in_use"), "{name}: {said}");
            somebody.execute_batch("ROLLBACK").unwrap();
            drop(somebody);
            assert!(std::fs::read(&path).unwrap() == whole, "{name}");
            let c = Connection::open(&path).unwrap();
            c.execute_batch("CREATE TABLE somebodys (a)").unwrap();
            drop(c);
            let said = refused(engine.delete_mls_state(&path).await);
            assert!(said.contains("sealed_file_shared"), "{name}: {said}");
            assert!(path.exists());
            let said = refused(engine.delete_mls_state(home.path()).await);
            assert!(said.contains("sealed_file_unread"), "{name}: {said}");
        }
        for own in [store.clone(), store.join("index")] {
            let said = engine.delete_mls_state(&own).await;
            assert!(matches!(said, Err(KVError::InvalidArgument(_))));
        }
        assert!(store.join("index").exists());
        let main = home.path().join("main.db");
        let b = SqliteBackend::open(main.display().to_string())
            .await
            .unwrap();
        b.run_migrations().await.unwrap();
        let mut signer = ciris_keyring::Ed25519SoftwareSigner::new("own-file");
        signer.import_key(&[0x52; 32]).unwrap();
        let on_main = Engine::from_shared(BackendDispatch::Sqlite(Arc::new(b)), Arc::new(signer));
        for own in [main.clone(), format!("file:{}", main.display()).into()] {
            let said = on_main.delete_mls_state(&own).await;
            assert!(matches!(said, Err(KVError::InvalidArgument(_))));
        }
        assert!(main.exists());
    }

    /// The store opened while somebody held its file, so the file has the pairs still. Before one of them goes or changes here, it goes from the file.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_pair_does_not_stay_in_the_file_when_it_goes_here() {
        for deletes in [true, false] {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let path = home.path().join("rooms.db");
            let sealed = sealed_in(&path);
            assert!(!comes_to_its_end(home.path(), "it is told"));
            let engine = on_ceg(home.path().join("store")).await;
            let somebody = Connection::open(&path).unwrap();
            somebody
                .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT")
                .unwrap();
            let kv = open(&engine, &path).await;
            let pairs = all(&kv).await;
            assert_eq!(pairs.len(), 30);
            let (ns, key) = pairs.keys().next().unwrap();
            // it is held still: the change is made all the same
            kv.put(ns, key, b"while it is held").await.unwrap();
            drop(somebody);
            without_a_pause(&path);
            kv.put("one", b"a new one", b"1").await.unwrap();
            assert_eq!(lines(&path, "moved_pairs"), 31, "a new pair is not in it");
            if deletes {
                kv.delete(ns, key).await.unwrap();
            } else {
                kv.put(ns, key, b"another").await.unwrap();
            }
            is_emptied(&path, &sealed);
            assert_eq!(all(&kv).await.len(), if deletes { 29 } else { 30 });
        }
    }

    /// On a volume without syncs the file keeps its pairs, and a change is made all the same and stays.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_goes_on_where_the_file_cannot_be_emptied() {
        let home = tempfile::tempdir().unwrap();
        let (name, path) = (home.path().join("store"), home.path().join("rooms.db"));
        let name = name.display().to_string();
        put_disk(
            &name,
            &SimFiles::from_disk(Disk::default(), true).says_best_effort(),
        );
        let engine = on_ceg(&name).await;
        let row = master(&engine).await;
        fill(&open(&on_sqlite(&row).await, &path).await, 30).await;
        let kv = open(&engine, &path).await;
        let mut pairs = all(&kv).await;
        for _ in 0..3 {
            let (ns, key) = pairs.pop_first().unwrap().0;
            kv.delete(&ns, &key).await.unwrap();
        }
        assert_eq!(lines(&path, "moved_pairs"), 31);
        assert!(all(&open(&engine, &path).await).await == pairs);
        take_disk(&name);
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

    /// A copy of the folder whose file of pairs is as a killed process leaves it: every page is in the write-ahead file.
    fn as_a_kill_leaves_it(from: &Path, to: &Path) {
        let c = Connection::open(from.join("rooms.db")).unwrap();
        c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0; VACUUM")
            .unwrap();
        // the connection is open still: its end would cut the file
        copy_folder(from, to);
    }

    /// **A write-ahead file is zeros before it is cut**: SQLite only cuts it, and the keys in it would stay on the disk. Here a killed process left all pairs in one.
    #[test]
    fn a_write_ahead_file_is_zeros_before_it_is_cut() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        let (first, left) = (home.path().join("first"), home.path().join("left"));
        let (_, before) = rt.block_on(with_a_file(&first, 50));
        let sealed = sealed_in(&first.join("rooms.db"));
        as_a_kill_leaves_it(&first, &left);
        let path = left.join("rooms.db");
        let wal = bytes_of(&path, "-wal");
        assert!(sealed.iter().all(|s| has(&wal, s)), "they are not in it");

        let engine = rt.block_on(on_ceg(left.join("store")));
        let seen = Arc::new(Mutex::new(vec![]));
        let look = (seen.clone(), path.clone());
        at_each_point(move |at| {
            if at == "the write-ahead file is zeros" {
                let wal = bytes_of(&look.1, "-wal");
                assert!(wal.iter().all(|b| *b == 0), "it is not zeros");
                look.0.lock().unwrap().push(wal.len());
            }
        });
        let (kv, _) = here(engine.open_mls_state(&path)).unwrap();
        at_each_point(|_| ());
        let seen = seen.lock().unwrap().clone();
        assert!(
            seen.first().is_some_and(|len| *len >= wal.len()),
            "{seen:?}, and it had {}",
            wal.len()
        );
        assert!(rt.block_on(all(&kv)) == before);
        is_emptied(&path, &sealed);
    }

    /// The bytes of each file of a folder, but for the store's.
    fn bytes_in(folder: &Path) -> BTreeMap<String, Vec<u8>> {
        let all = std::fs::read_dir(folder).unwrap().map(|e| e.unwrap());
        all.filter(|e| e.path().is_file())
            .map(|e| {
                let name = e.file_name().into_string().unwrap();
                (name, std::fs::read(e.path()).unwrap())
            })
            .collect()
    }

    /// The store's folder alone has moved, and a path lies to it as the store's own did. What the host deletes there was made by another path, and that one is told: it
    /// does not begin empty.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_that_was_deleted_by_another_path_says_so() {
        for opened_first in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let (a, b) = (home.path().join("a"), home.path().join("b"));
            for f in [&a, &b] {
                std::fs::create_dir(f).unwrap();
            }
            let of = |f: &Path| f.join("rooms.db");
            let engine = on_ceg(a.join("store")).await;
            let kv = open(&engine, &of(&a)).await;
            kv.put("one", b"a", b"of a").await.unwrap();
            drop((kv, engine));
            std::fs::rename(a.join("store"), b.join("store")).unwrap();
            let engine = on_ceg(b.join("store")).await;
            if opened_first {
                open(&engine, &of(&b)).await;
            }
            assert!(engine.delete_mls_state(&of(&b)).await.unwrap().was_there);
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
            // the path that was named begins anew, and is not in the way of the other one
            for _ in 0..2 {
                let kv = open(&engine, &of(&b)).await;
                assert!(all(&kv).await.is_empty());
                let said = why(&engine, &of(&a)).await;
                assert!(
                    said.contains("sealed_store_deleted_elsewhere")
                        && said.contains(", at 20")
                        && said.contains("delete_mls_state"),
                    "{said}"
                );
            }
            assert!(engine.delete_mls_state(&of(&a)).await.unwrap().was_there);
            assert!(!engine.delete_mls_state(&of(&a)).await.unwrap().was_there);
            assert!(all(&open(&engine, &of(&a)).await).await.is_empty());
            // of the new stores none was touched
            assert_eq!(t.fact_keys("SEALED_PAIRS").await.unwrap().len(), 2);
            assert_eq!(t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap().len(), 4);
        }
        // a phone: all has moved together, and the keys are to go
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        std::fs::create_dir(&a).unwrap();
        open(&on_ceg(a.join("store")).await, &a.join("rooms.db")).await;
        std::fs::rename(&a, &b).unwrap();
        let engine = on_ceg(b.join("store")).await;
        let path = b.join("rooms.db");
        assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
        open(&engine, &path).await;
    }

    /// What nothing says of that it is ours stays, to the last byte, and so does what is beside it. What a deletion left that was cut off goes.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_that_is_not_ours_is_not_deleted() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        let made = home.path().join("made");
        let (_, _) = with_a_file(&made, 30).await;
        let ours = std::fs::read(made.join("rooms.db")).unwrap();
        // somebody's database whose process was killed: most of it is in its write-ahead file
        let (live, somebodys) = (home.path().join("live"), home.path().join("somebodys"));
        std::fs::create_dir(&live).unwrap();
        let c = Connection::open(live.join("main.db")).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = WAL; CREATE TABLE t (a); PRAGMA wal_checkpoint; \
             INSERT INTO t VALUES (1); CREATE TABLE of_encrypted_kv (a)",
        )
        .unwrap();
        copy_folder(&live, &somebodys);
        drop(c);
        _ = std::fs::remove_file(somebodys.join("main.db-shm"));
        let zeros_behind = |n: usize| {
            let mut bytes = ours.clone();
            bytes[n..].fill(0);
            bytes
        };
        let head = b"SQLite format 3\0";
        // names of our tables, and nothing else of them
        let by_name = |tables: &str| {
            let path = home.path().join("by name");
            _ = std::fs::remove_file(&path);
            let c = Connection::open(&path).unwrap();
            c.execute_batch(tables).unwrap();
            drop(c);
            std::fs::read(&path).unwrap()
        };
        let a_name =
            by_name("CREATE TABLE encrypted_kv (k, v); INSERT INTO encrypted_kv VALUES (1, 2)");
        let a_mark =
            by_name("CREATE TABLE moved_to_the_ceg_store (a); CREATE TABLE moved_pairs (b)");
        let the_zeros = by_name("CREATE TABLE moved_zeros (z BLOB)");
        for (name, engine) in [("old", &old), ("new", &engine)] {
            let dir = home.path().join(name);
            copy_folder(&somebodys, &dir);
            for (file, bytes) in [
                ("notes.txt", b"a letter".to_vec()),
                ("long.txt", b"a letter".repeat(3_000)),
                ("empty", vec![]),
                ("head", head.to_vec()),
                ("head and more", [&head[..], &[1; 9_000]].concat()),
                ("no main-wal", b"somebody's".to_vec()),
                ("a name", a_name.clone()),
                ("a mark", a_mark.clone()),
                ("the zeros", the_zeros.clone()),
                // it cannot be read, and has one of our names
                (
                    "head and a name",
                    [&head[..], b"encrypted_kv", &[1; 9_000]].concat(),
                ),
                // what a deletion leaves that was cut off, where none was
                ("zeros", vec![0; 9_000]),
                ("a zero", vec![0]),
                ("head and zeros", [&head[..], &[0; 9_000]].concat()),
            ] {
                std::fs::write(dir.join(file), bytes).unwrap();
            }
            let before = bytes_in(&dir);
            assert!(before["main.db-wal"].len() > 4_000);
            for file in before.keys().filter(|f| *f != "empty") {
                let said = engine.delete_mls_state(dir.join(file)).await;
                let said = said.expect_err("it is not ours").to_string();
                let is = ["sealed_file_unread", "sealed_file_shared"];
                assert!(is.iter().any(|is| said.contains(is)), "{file}: {said}");
                assert!(bytes_in(&dir) == before, "{name}: {file}");
                if name == "new" {
                    let said = why(engine, &dir.join(file)).await;
                    assert!(said.contains("sealed_file_unread"), "{file}: {said}");
                    assert!(bytes_in(&dir) == before, "an open changed {file}");
                }
            }
            // nothing is in it, so it is as if it were not there
            let done = engine.delete_mls_state(dir.join("empty")).await.unwrap();
            assert!(!done.was_there && bytes_in(&dir) == before, "{name}");
            if name == "new" {
                open(engine, &dir.join("empty")).await;
                assert!(bytes_in(&dir) == before, "an open has written into it");
                let done = engine.delete_mls_state(dir.join("empty")).await.unwrap();
                assert!(
                    done.was_there && !dir.join("empty").exists(),
                    "a store is known"
                );
                std::fs::write(dir.join("empty"), b"").unwrap();
            }
            let none = engine.delete_mls_state(dir.join("no main")).await.unwrap();
            assert!(!none.was_there && bytes_in(&dir) == before);

            for (how, bytes) in [
                ("whole", ours.clone()),
                ("all but the first page", zeros_behind(4096)),
            ] {
                let path = dir.join("rooms.db");
                std::fs::write(&path, bytes).unwrap();
                std::fs::write(dir.join("rooms.db-wal"), b"ours").unwrap();
                let done = engine.delete_mls_state(&path).await.expect(how);
                assert!(done.was_there && bytes_in(&dir) == before, "{how}");
            }
        }
    }

    /// A copy of a database of somebody whose process was killed in the middle of a write: a part of that write is in the file, and SQLite would take it back with the journal.
    fn in_the_middle_of_a_write(from: &Path, to: &Path) {
        let c = Connection::open(from.join("rooms.db")).unwrap();
        c.execute_batch(
            "PRAGMA journal_mode = DELETE; CREATE TABLE IF NOT EXISTS filler (a); \
             WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 1000) \
             INSERT INTO filler SELECT hex(randomblob(200)) FROM n; \
             PRAGMA cache_size = 1; BEGIN; UPDATE filler SET a = hex(randomblob(200))",
        )
        .unwrap();
        copy_folder(from, to);
    }

    /// Somebody's database with a journal that was not played back: no look and no refused deletion changes a byte of either.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_journal_of_somebody_is_not_played_back() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        // one that has nothing of ours, and one that has our table beside its own
        for has_ours in [false, true] {
            let live = home.path().join(format!("live {has_ours}"));
            std::fs::create_dir(&live).unwrap();
            if has_ours {
                drop(open(&old, &live.join("rooms.db")).await);
            }
            // SQLite reads an address here: each of these signs says something in one
            let left = home.path().join(format!("left {has_ours} 50%25 a#b?c=d&e"));
            in_the_middle_of_a_write(&live, &left);
            let before = bytes_in(&left);
            assert_eq!(before.len(), 2, "{:?}", before.keys());
            let path = left.join("rooms.db");
            for (name, engine, is_known) in [
                ("old", &old, false),
                ("new", &engine, false),
                ("new", &engine, true),
            ] {
                if is_known {
                    for file in before.keys() {
                        std::fs::remove_file(left.join(file)).unwrap();
                    }
                    drop(open(engine, &path).await);
                    for (file, bytes) in &before {
                        std::fs::write(left.join(file), bytes).unwrap();
                    }
                }
                let said = engine.delete_mls_state(&path).await;
                let said = said.expect_err("it is somebody's").to_string();
                assert!(said.contains("sealed_file_shared"), "{name}: {said}");
                assert!(bytes_in(&left) == before, "{name}, known: {is_known}");
                // one with our table is taken over, as each release before read it
                if name == "new" && !has_ours {
                    if is_known {
                        drop(open(engine, &path).await);
                    } else {
                        let said = why(engine, &path).await;
                        assert!(said.contains("sealed_file_unread"), "{said}");
                    }
                    assert!(bytes_in(&left) == before, "open, known: {is_known}");
                }
            }
            if !has_ours {
                // nor where nothing can be read in it before its journal is played back
                let torn = home.path().join("torn");
                copy_folder(&left, &torn);
                let (path, mut bytes) = (torn.join("rooms.db"), before["rooms.db"].clone());
                bytes[100..4096].fill(0xA5);
                std::fs::write(&path, bytes).unwrap();
                let torn_before = bytes_in(&torn);
                let said = why(&engine, &path).await;
                assert!(said.contains("sealed_file_unread"), "{said}");
                let said = engine.delete_mls_state(&path).await.unwrap_err();
                assert!(said.to_string().contains("sealed_file_unread"), "{said}");
                assert!(bytes_in(&torn) == torn_before);
            }
            // and it was one that is played back
            let c = Connection::open(&path).unwrap();
            c.query_row("SELECT count(*) FROM filler", [], |r| r.get::<_, i64>(0))
                .unwrap();
            drop(c);
            assert!(bytes_in(&left) != before && !left.join("rooms.db-journal").exists());
        }
    }

    /// The look that changes nothing sees no write-ahead file. Where a store is known for the path that is not enough, and the file is looked at once more.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_is_only_in_a_write_ahead_file_is_seen() {
        let home = tempfile::tempdir().unwrap();
        let (live, left) = (home.path().join("live"), home.path().join("left"));
        std::fs::create_dir(&live).unwrap();
        let c = Connection::open(live.join("rooms.db")).unwrap();
        c.execute_batch("PRAGMA journal_mode = WAL; CREATE TABLE somebodys (a)")
            .unwrap();
        copy_folder(&live, &left);
        drop(c);
        _ = std::fs::remove_file(left.join("rooms.db-shm"));
        let (before, path) = (bytes_in(&left), left.join("rooms.db"));
        assert_eq!(before.len(), 2);
        let engine = on_ceg(left.join("store")).await;
        let said = engine.delete_mls_state(&path).await;
        let said = said.expect_err("no store is known").to_string();
        assert!(said.contains("sealed_file_unread"), "{said}");
        assert!(bytes_in(&left) == before);
        for file in before.keys() {
            std::fs::remove_file(left.join(file)).unwrap();
        }
        drop(open(&engine, &path).await);
        for (file, bytes) in &before {
            std::fs::write(left.join(file), bytes).unwrap();
        }
        let said = engine.delete_mls_state(&path).await;
        let said = said.expect_err("it is somebody's").to_string();
        assert!(said.contains("sealed_file_shared"), "{said}");
        assert!(bytes_in(&left) == before);
    }

    /// A file of ours with a journal: who writes it is not disturbed, and behind a killed process the deletion takes both.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_of_ours_goes_with_its_journal() {
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        for (name, engine) in [("old", &old), ("new", &engine)] {
            let (live, left) = (
                home.path().join(format!("live {name}")),
                home.path().join(format!("left {name}")),
            );
            std::fs::create_dir(&live).unwrap();
            fill(&open(&old, &live.join("rooms.db")).await, 300).await;
            let c = Connection::open(live.join("rooms.db")).unwrap();
            // the first one has its pages in memory only, and the second one has written some
            for cache in [2_000, 1] {
                c.execute_batch(&format!(
                    "PRAGMA cache_size = {cache}; BEGIN IMMEDIATE; UPDATE encrypted_kv SET value_ct = randomblob(length(value_ct))"
                ))
                .unwrap();
                let before = bytes_in(&live);
                assert_eq!(before.len(), 2, "{:?}", before.keys());
                let said = engine.delete_mls_state(live.join("rooms.db")).await;
                let said = said.expect_err("it is written").to_string();
                assert!(said.contains("sealed_file_in_use"), "{name}: {said}");
                assert!(bytes_in(&live) == before, "{name}");
                if cache == 1 {
                    copy_folder(&live, &left);
                }
                c.execute_batch("ROLLBACK").unwrap();
            }
            let done = engine.delete_mls_state(left.join("rooms.db")).await;
            assert!(done.unwrap().was_there, "{name}");
            assert!(bytes_in(&left).is_empty(), "{name}");
        }
    }

    /// Behind a link, and cut off anywhere: it goes on, and nothing is left, neither the file nor the link nor a pair.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_behind_a_link_goes_on() {
        for at in [
            "it is written down",
            "its file is deleted",
            "its link is deleted",
            "its pairs are deleted",
        ] {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let (path, store) = (home.path().join("rooms.db"), home.path().join("store"));
            let itself = home.path().join("itself.db");
            std::fs::rename(&path, &itself).unwrap();
            std::os::unix::fs::symlink("itself.db", &path).unwrap();
            open(&on_ceg(&store).await, &path).await;
            // so that an open could not tell of either path
            for_tests::say_facts_were_lost(&store).unwrap();
            assert!(!deletes_to_its_end(home.path(), at));
            let has_link = ["it is written down", "its file is deleted"].contains(&at);
            assert_eq!(path.is_symlink(), has_link, "{at}");
            let engine = on_ceg(&store).await;
            assert!(!path.is_symlink() && !itself.exists(), "{at}");
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
            for path in [&path, &itself] {
                assert!(all(&open(&engine, path).await).await.is_empty(), "{at}");
            }
        }
        // a link whose file may come back with its volume is not ours to delete
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rooms.db");
        std::os::unix::fs::symlink("not there", &path).unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let said = engine.delete_mls_state(&path).await.unwrap_err();
        assert!(said.to_string().contains("sealed_file_unread"), "{said}");
        assert!(path.is_symlink());
    }

    /// **Ended at each step, and nobody calls again**: the path has all that it had, or nothing, never an older state and never a part. The other store beside it has its own, and no
    /// pair is left without a record.
    async fn a_deletion_ends_at_each_step(how: &str) {
        let home = tempfile::tempdir().unwrap();
        let (live, first) = (home.path().join("live"), home.path().join("first"));
        let (row, mut pairs) = with_a_file(&live, 60).await;
        let engine = on_ceg(live.join("store")).await;
        fill(&open(&engine, &live.join("calls.db")).await, 9).await;
        drop(engine);
        let file = live.join("rooms.db");
        let c = Connection::open(&file).unwrap();
        if how == "a journal" {
            c.execute_batch(
                "PRAGMA cache_size = 2; BEGIN; UPDATE encrypted_kv SET value_ct = randomblob(length(value_ct))",
            )
            .unwrap();
        } else {
            // the newest pair is in the write-ahead file alone. This one reads too, so the other one is not the last that closes the file
            c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0")
                .unwrap();
            c.query_row("SELECT count(*) FROM encrypted_kv", [], |_| Ok(()))
                .unwrap();
            let kv = open(&on_sqlite(&row).await, &file).await;
            kv.put(SPACES[0], b"newer", b"1").await.unwrap();
            pairs.insert((SPACES[0].into(), b"newer".to_vec()), b"1".to_vec());
        }
        copy_folder(&live, &first);
        drop(c);
        if how == "known" {
            drop(open(&on_ceg(first.join("store")).await, &first.join("rooms.db")).await);
        }
        let whole = bytes_in(&first);
        assert!(how == "known" || whole.len() > 1, "{how}");
        let (mut before, mut gone) = (0, 0);
        for cut in 1.. {
            assert!(cut < 80, "it does not come to its end");
            let left = tempfile::tempdir().unwrap();
            let left = left.path();
            copy_folder(&first, left);
            if deletes_to_its_end(left, &cut.to_string()) {
                break;
            }
            let path = left.join("rooms.db");
            let engine = on_ceg(left.join("store")).await;
            let t = ceg(&engine).for_tests();
            let files = bytes_in(left);
            if files.is_empty() {
                gone += 1;
                let many = t.fact_keys("SEALED_PAIRS").await.unwrap().len();
                assert_eq!(many, 10, "step {cut}: the other store's");
                assert!(all(&open(&engine, &path).await).await.is_empty());
            } else {
                before += 1;
                assert_eq!(gone, 0, "step {cut}: {:?}", files.keys());
                assert!(files == whole, "step {cut}");
                assert!(all(&open(&engine, &path).await).await == pairs, "{cut}");
            }
            let calls = open(&engine, &left.join("calls.db")).await;
            assert_eq!(all(&calls).await.len(), 9, "step {cut}");
            let done = engine.delete_mls_state(&path).await.unwrap();
            assert_eq!(done.without_record, 0, "step {cut}");
            assert!(bytes_in(left).is_empty(), "step {cut}");
        }
        println!("{how}: {before} cuts before the word, {gone} behind it");
        assert!(before >= 1 && gone >= 12, "{before} {gone}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_goes_on_from_every_step() {
        a_deletion_ends_at_each_step("not moved").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_goes_on_from_every_step_of_a_store() {
        a_deletion_ends_at_each_step("known").await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_goes_on_from_every_step_with_a_journal() {
        a_deletion_ends_at_each_step("a journal").await;
    }

    /// Each sync of the wiping comes behind its zeros and before the name goes, the folder's behind all names, and the pairs go with their records, in one commit.
    #[test]
    fn the_order_of_a_deletion() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rooms.db");
        let engine = rt.block_on(async {
            with_a_file(home.path(), 30).await;
            let engine = on_ceg(home.path().join("store")).await;
            drop(open(&engine, &path).await);
            engine
        });
        assert_eq!(bytes_in(home.path()).len(), 1, "the file alone");
        let steps = Arc::new(Mutex::new(vec![]));
        let to = steps.clone();
        at_each_point(move |at| to.lock().unwrap().push(at));
        let done = here(engine.delete_mls_state(&path));
        at_each_point(|_| ());
        assert!(done.unwrap().was_there);
        let (zeros, synced) = ("a part of a file is zeros", "a file is synced");
        assert_eq!(
            *steps.lock().unwrap(),
            [
                "what is deleted is found",
                "a commit of a deletion",
                "it is written down",
                "a file has its sign",
                synced,
                zeros,
                synced,
                zeros,
                synced,
                zeros,
                synced,
                "a file is gone",
                "a folder is synced",
                "its file is deleted",
                "a commit of a deletion",
                "it is written down that its file is gone",
                "a commit of a deletion",
                "its pairs are deleted",
            ]
        );
    }

    /// On SQLite nothing but the file says that a deletion has begun, so what is beside it goes before it.
    #[test]
    fn the_file_itself_goes_last() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        let path = home.path().join("rooms.db");
        let engine = rt.block_on(async {
            let engine = on_sqlite(&a_master()).await;
            drop(open(&engine, &path).await);
            engine
        });
        for end in ["-wal", "-shm", "-journal"] {
            std::fs::write(format!("{}{end}", path.display()), [0; 40]).unwrap();
        }
        let left = Arc::new(Mutex::new(vec![]));
        let (to, folder) = (left.clone(), home.path().to_owned());
        at_each_point(move |at| {
            if at == "a file is gone" {
                to.lock()
                    .unwrap()
                    .push(bytes_in(&folder).into_keys().collect::<Vec<_>>());
            }
        });
        let done = here(engine.delete_mls_state(&path));
        at_each_point(|_| ());
        assert!(done.unwrap().was_there);
        let left = left.lock().unwrap();
        assert_eq!(left.len(), 4, "{left:?}");
        assert_eq!(left[2], ["rooms.db"]);
        assert!(left[3].is_empty());
    }

    /// What holds a deletion up is in the news and in the open of that path. Another path opens, and when the cause is gone the next call goes on.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_that_cannot_go_on_is_told() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let (path, other) = (home.path().join("rooms.db"), home.path().join("calls.db"));
        // an open of a store that is in use here does not wait for who has its file, but it does for a deletion
        open(&on_ceg(home.path().join("store")).await, &path).await;
        assert!(!deletes_to_its_end(home.path(), "it is written down"));
        let somebody = Connection::open(&path).unwrap();
        somebody.execute_batch("BEGIN IMMEDIATE").unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let counted = || {
            let all = ceg(&engine).news().unfinished;
            let ours = all.iter().find(|u| u.work == "sealed_pairs_being_deleted");
            ours.map_or(0, |u| u.left)
        };
        assert_eq!(counted(), 1);
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_file_in_use"), "{said}");
        let said = engine.delete_mls_state(&path).await.unwrap_err();
        assert!(said.to_string().contains("sealed_file_in_use"), "{said}");
        open(&engine, &other).await;
        assert_eq!(counted(), 1);
        somebody.execute_batch("ROLLBACK").unwrap();
        drop(somebody);
        open(&engine, &other).await;
        assert_eq!(counted(), 0);
        assert!(!path.exists());
        assert!(all(&open(&engine, &path).await).await.is_empty());
    }

    /// The store is being deleted by one path, and its record names another one: that one does not open it either.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_that_is_being_deleted_opens_by_no_path() {
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        let (_, pairs) = with_a_file(&a, 30).await;
        open(&on_ceg(a.join("store")).await, &a.join("rooms.db")).await;
        // the store alone has moved, and a copy of the emptied file lies to it as the file itself did
        std::fs::create_dir(&b).unwrap();
        std::fs::rename(a.join("store"), b.join("store")).unwrap();
        std::fs::copy(a.join("rooms.db"), b.join("rooms.db")).unwrap();
        assert!(!deletes_to_its_end(&b, "it is written down"));
        let somebody = Connection::open(b.join("rooms.db")).unwrap();
        somebody.execute_batch("BEGIN IMMEDIATE").unwrap();
        let engine = on_ceg(b.join("store")).await;
        let said = why(&engine, &a.join("rooms.db")).await;
        assert!(said.contains("sealed_file_in_use"), "{said}");
        let t = ceg(&engine).for_tests();
        let many = t.fact_keys("SEALED_PAIRS").await.unwrap().len();
        assert_eq!(many, pairs.len() + 1);
        drop(somebody);
        let said = why(&engine, &a.join("rooms.db")).await;
        assert!(said.contains("sealed_store_"), "{said}");
        assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
    }

    /// Between the cut and the next start all files have moved, or something else came to the path.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_goes_on_where_things_have_changed() {
        // a phone: its files are in another folder now
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        with_a_file(&a, 30).await;
        assert!(!deletes_to_its_end(&a, "it is written down"));
        std::fs::rename(&a, &b).unwrap();
        // and at the old place is one of somebody else's
        std::fs::create_dir(&a).unwrap();
        std::fs::write(a.join("rooms.db"), b"a letter").unwrap();
        let engine = on_ceg(b.join("store")).await;
        assert!(bytes_in(&b).is_empty(), "{:?}", bytes_in(&b).keys());
        assert_eq!(bytes_in(&a).len(), 1);
        assert!(all(&open(&engine, &b.join("rooms.db")).await)
            .await
            .is_empty());

        // the store alone has moved: nobody can say whose the file at the old place is, until the host names it
        let (a, b) = (home.path().join("c"), home.path().join("d/e"));
        with_a_file(&a, 30).await;
        assert!(!deletes_to_its_end(&a, "it is written down"));
        std::fs::create_dir_all(&b).unwrap();
        std::fs::rename(a.join("store"), b.join("store")).unwrap();
        let engine = on_ceg(b.join("store")).await;
        assert!(ceg(&engine)
            .news()
            .unfinished
            .iter()
            .any(|u| u.work == "sealed_pairs_being_deleted"));
        assert!(a.join("rooms.db").exists());
        // the path that lies to the store as that one did is not told that it had nothing
        let way = b.join("rooms.db");
        let said = engine.delete_mls_state(&way).await.unwrap_err();
        assert!(
            said.to_string().contains("sealed_file_not_deleted"),
            "{said}"
        );
        let said = why(&engine, &way).await;
        assert!(said.contains("sealed_file_not_deleted"), "{said}");
        assert!(all(&open(&engine, &a.join("rooms.db")).await)
            .await
            .is_empty());
        assert!(!a.join("rooms.db").exists() && ceg(&engine).news().unfinished.is_empty());

        // all has moved together, and the file was gone by then, which nobody had written down: the host says it once more
        let (a, b) = (home.path().join("h"), home.path().join("i"));
        with_a_file(&a, 30).await;
        assert!(!deletes_to_its_end(&a, "its file is deleted"));
        std::fs::rename(&a, &b).unwrap();
        let engine = on_ceg(b.join("store")).await;
        assert_eq!(being_deleted(&engine), 1);
        let path = b.join("rooms.db");
        assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
        assert_eq!(being_deleted(&engine), 0);
        assert!(all(&open(&engine, &path).await).await.is_empty());
        // the store alone has moved, and the file's folder is away: its volume can come back
        let (a, b) = (home.path().join("j"), home.path().join("k/l"));
        let (row, _) = with_a_file(&a, 30).await;
        assert!(!deletes_to_its_end(&a, "it is written down"));
        std::fs::create_dir_all(&b).unwrap();
        std::fs::rename(a.join("store"), b.join("store")).unwrap();
        std::fs::rename(&a, home.path().join("away")).unwrap();
        let engine = on_ceg(b.join("store")).await;
        assert_eq!(being_deleted(&engine), 1);
        std::fs::rename(home.path().join("away"), &a).unwrap();
        let path = a.join("rooms.db");
        let done = engine.delete_mls_state(&path).await.unwrap();
        assert!(done.was_there && !path.exists() && being_deleted(&engine) == 0);
        drop(row);

        // a letter is at the path since: it stays, and the host hears of it until it is gone, or the host names the path once more
        for is_named in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let (_, pairs) = with_a_file(home.path(), 30).await;
            let (path, store) = (home.path().join("rooms.db"), home.path().join("store"));
            drop(open(&on_ceg(&store).await, &path).await);
            assert!(!deletes_to_its_end(
                home.path(),
                "a part of a file is zeros"
            ));
            std::fs::write(&path, b"a letter").unwrap();
            let engine = on_ceg(&store).await;
            assert_eq!(std::fs::read(&path).unwrap(), b"a letter");
            assert_eq!(being_deleted(&engine), 1);
            let t = ceg(&engine).for_tests();
            let many = t.fact_keys("SEALED_PAIRS").await.unwrap().len();
            assert_eq!(many, pairs.len() + 1);
            let said = why(&engine, &path).await;
            assert!(said.contains("sealed_file_not_deleted"), "{said}");
            assert_eq!(std::fs::read(&path).unwrap(), b"a letter");
            if is_named {
                assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
                assert!(!path.exists());
            } else {
                std::fs::rename(&path, home.path().join("letter")).unwrap();
            }
            assert!(all(&open(&engine, &path).await).await.is_empty());
            assert_eq!(being_deleted(&engine), 0);
            let many = t.fact_keys("SEALED_PAIRS").await.unwrap().len();
            assert_eq!(many, 1, "the new one's");
        }

        // a file that says nothing of itself, and one that is shorter than the sign
        for (bytes, at) in [
            (vec![7; 9_000], "it is written down"),
            (vec![7; 9_000], "a file has its sign"),
            (vec![7; 9_000], "a part of a file is zeros"),
            (b"a letter".to_vec(), "a file has its sign"),
            (vec![], "a file has its sign"),
        ] {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let (path, store) = (home.path().join("rooms.db"), home.path().join("store"));
            drop(open(&on_ceg(&store).await, &path).await);
            std::fs::write(&path, &bytes).unwrap();
            assert!(!deletes_to_its_end(home.path(), at));
            assert!(
                path.exists() && (at == "it is written down") == (bytes_of(&path, "") == bytes)
            );
            let engine = on_ceg(&store).await;
            assert!(!path.exists(), "{at}: {}", bytes.len());
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
            assert_eq!(being_deleted(&engine), 0);
        }
    }

    fn being_deleted(engine: &Engine) -> u64 {
        let all = ceg(engine).news().unfinished;
        let ours = all.iter().find(|u| u.work == "sealed_pairs_being_deleted");
        ours.map_or(0, |u| u.left)
    }

    /// **Two files of one length**, as SQLite makes them: with the same head, old ones or emptied ones. The store's folder moves to the other one between the cut and the next start, and
    /// that one stays to the last byte, also where the one that was named is gone already.
    #[tokio::test(flavor = "multi_thread")]
    async fn another_file_of_the_same_length_is_not_wiped() {
        for emptied in [false, true] {
            for at in [
                "it is written down",
                "a file has its sign",
                "its file is deleted",
                "it is written down that its file is gone",
            ] {
                let what = format!("emptied {emptied}, {at}");
                let home = tempfile::tempdir().unwrap();
                let (a, b) = (home.path().join("a"), home.path().join("b"));
                with_a_file(&a, 30).await;
                let (row, pairs) = with_a_file(&b, 30).await;
                let (named, others) = (a.join("rooms.db"), b.join("rooms.db"));
                if emptied {
                    for folder in [&a, &b] {
                        open(
                            &on_ceg(folder.join("store")).await,
                            &folder.join("rooms.db"),
                        )
                        .await;
                    }
                }
                let whole = bytes_in(&b);
                let (one, two) = (bytes_of(&named, ""), &whole["rooms.db"]);
                assert!(one.len() == two.len() && one[..16] == two[..16] && one != *two);
                assert!(!deletes_to_its_end(&a, at));
                std::fs::rename(b.join("store"), b.join("its own")).unwrap();
                std::fs::rename(a.join("store"), b.join("store")).unwrap();

                let is_known_to_be_gone = at == "it is written down that its file is gone";
                for _ in 0..2 {
                    let engine = on_ceg(b.join("store")).await;
                    assert!(bytes_in(&b) == whole, "{what}");
                    let left = u64::from(!is_known_to_be_gone);
                    assert_eq!(being_deleted(&engine), left, "{what}");
                    let said = why(&engine, &others).await;
                    let waits = said.contains("sealed_file_not_deleted");
                    assert_eq!(waits, !is_known_to_be_gone, "{what}: {said}");
                    assert!(bytes_in(&b) == whole, "{what}");
                }
                let engine = on_ceg(b.join("store")).await;
                let done = engine.delete_mls_state(&named).await.unwrap();
                assert_eq!(done.was_there, !is_known_to_be_gone, "{what}");
                assert!(!named.exists() && being_deleted(&engine) == 0, "{what}");
                assert!(bytes_in(&b) == whole, "{what}");
                let t = ceg(&engine).for_tests();
                assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
                drop(engine);
                if !emptied {
                    let kv = open(&on_sqlite(&row).await, &others).await;
                    assert!(all(&kv).await == pairs, "{what}");
                    continue;
                }
                std::fs::rename(b.join("store"), a.join("store")).unwrap();
                std::fs::rename(b.join("its own"), b.join("store")).unwrap();
                let kv = open(&on_ceg(b.join("store")).await, &others).await;
                assert!(all(&kv).await == pairs, "{what}");
            }
        }
    }

    /// At the path itself: another old file of one length is there at the next start, or one with one other byte. And what was to go is there twice, as it was.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_knows_its_file_by_every_byte() {
        for how in ["another", "a byte", "the same"] {
            let home = tempfile::tempdir().unwrap();
            let (a, b) = (home.path().join("a"), home.path().join("b"));
            with_a_file(&a, 30).await;
            with_a_file(&b, 30).await;
            let path = a.join("rooms.db");
            assert!(!deletes_to_its_end(&a, "it is written down"));
            let mut bytes = bytes_of(&path, "");
            let last = bytes.len() - 1;
            match how {
                "another" => bytes = bytes_of(&b.join("rooms.db"), ""),
                "a byte" => bytes[last] ^= 1,
                _ => {}
            }
            std::fs::write(&path, &bytes).unwrap();
            let engine = on_ceg(a.join("store")).await;
            let stays = how != "the same";
            assert_eq!(being_deleted(&engine), u64::from(stays), "{how}");
            assert_eq!(path.exists(), stays, "{how}");
            if stays {
                assert!(bytes_of(&path, "") == bytes, "{how}");
                assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
                assert!(!path.exists() && being_deleted(&engine) == 0, "{how}");
            }
        }
        // the same bytes at both places: neither goes until one is named
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        with_a_file(&a, 30).await;
        std::fs::create_dir(&b).unwrap();
        std::fs::copy(a.join("rooms.db"), b.join("rooms.db")).unwrap();
        assert!(!deletes_to_its_end(&a, "it is written down"));
        std::fs::rename(a.join("store"), b.join("store")).unwrap();
        let engine = on_ceg(b.join("store")).await;
        assert_eq!(being_deleted(&engine), 1);
        assert!(a.join("rooms.db").exists() && b.join("rooms.db").exists());
        let done = engine.delete_mls_state(a.join("rooms.db")).await.unwrap();
        assert!(done.was_there && being_deleted(&engine) == 0);
        assert!(!a.join("rooms.db").exists() && b.join("rooms.db").exists());
    }

    /// The file's folder is not there at the next start, as with a volume that comes later: the deletion waits for it, and no pair comes back. Where the file is known to be gone nobody
    /// has to wait, and where the volume is lost the host's word is enough.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_waits_for_a_folder_that_is_not_there() {
        for (known, link, comes_back) in [
            (false, false, true),
            (true, false, true),
            (false, true, true),
            (true, true, true),
            (false, false, false),
            (false, true, false),
        ] {
            if link && !cfg!(unix) {
                continue;
            }
            for at in [
                "it is written down",
                "a part of a file is zeros",
                "its file is deleted",
                "it is written down that its file is gone",
            ] {
                let what = format!("known {known}, link {link}, comes back {comes_back}, {at}");
                let home = tempfile::tempdir().unwrap();
                with_a_file(home.path(), 30).await;
                let (volume, away) = (home.path().join("volume"), home.path().join("away"));
                let (file, store) = (volume.join("rooms.db"), home.path().join("store"));
                std::fs::create_dir(&volume).unwrap();
                std::fs::rename(home.path().join("rooms.db"), &file).unwrap();
                let name = if link { "rooms.db" } else { "volume/rooms.db" };
                let path = home.path().join(name);
                #[cfg(unix)]
                if link {
                    std::os::unix::fs::symlink(&file, &path).unwrap();
                }
                if known {
                    drop(open(&on_ceg(&store).await, &path).await);
                }
                assert!(!deletes_it_to_its_end(home.path(), name, at), "{what}");
                std::fs::rename(&volume, &away).unwrap();

                let engine = on_ceg(&store).await;
                let is_known_to_be_gone = at == "it is written down that its file is gone";
                if is_known_to_be_gone {
                    assert_eq!(being_deleted(&engine), 0, "{what}");
                    assert!(!path.is_symlink(), "{what}");
                    continue;
                }
                assert_eq!(being_deleted(&engine), 1, "{what}");
                assert_eq!(path.is_symlink(), link, "{what}");
                let said = why(&engine, &path).await;
                assert!(said.contains("sealed_file_not_deleted"), "{what}: {said}");
                if !comes_back {
                    assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
                    assert_eq!(being_deleted(&engine), 0, "{what}");
                    assert!(!path.is_symlink(), "{what}");
                    continue;
                }
                std::fs::rename(&away, &volume).unwrap();
                for path in [&path, &file] {
                    let kv = open(&engine, path).await;
                    assert!(all(&kv).await.is_empty(), "{what}");
                }
                assert!(!file.exists() && !path.is_symlink(), "{what}");
                assert_eq!(being_deleted(&engine), 0, "{what}");
            }
        }
    }

    /// The path was a link, and the link is not there at the next start, or leads elsewhere.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn a_deletion_waits_where_its_link_is_gone() {
        for (at, elsewhere) in [
            ("it is written down", false),
            ("it is written down", true),
            ("its file is deleted", false),
            ("it is written down that its file is gone", false),
        ] {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let (path, itself) = (home.path().join("rooms.db"), home.path().join("itself.db"));
            std::fs::rename(&path, &itself).unwrap();
            std::os::unix::fs::symlink("itself.db", &path).unwrap();
            assert!(!deletes_to_its_end(home.path(), at));
            std::fs::remove_file(&path).unwrap();
            if elsewhere {
                std::fs::write(home.path().join("letter"), b"a letter").unwrap();
                std::os::unix::fs::symlink("letter", &path).unwrap();
            }
            let engine = on_ceg(home.path().join("store")).await;
            let waits = at != "it is written down that its file is gone";
            assert_eq!(being_deleted(&engine), u64::from(waits), "{at}");
            assert_eq!(itself.exists(), at == "it is written down", "{at}");
            assert_eq!(path.is_symlink(), elsewhere);
            if waits {
                let by = if elsewhere { &itself } else { &path };
                let said = why(&engine, by).await;
                assert!(said.contains("sealed_file_not_deleted"), "{said}");
                assert!(engine.delete_mls_state(by).await.unwrap().was_there);
            }
            assert_eq!(being_deleted(&engine), 0);
            assert!(!itself.exists() && path.is_symlink() == elsewhere);
        }
    }

    /// Who holds the files of other deletions does not make an open wait, nor a start: they are tried once. For the path's own file it waits.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn held_deletions_do_not_add_up() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let (path, store) = (home.path().join("rooms.db"), home.path().join("store"));
        // one more for each other one that is held while it is cut off: a child goes on with those that nobody holds
        let mut holders = vec![];
        for n in 0..4 {
            let name = format!("{n}.db");
            std::fs::copy(&path, home.path().join(&name)).unwrap();
            assert!(!deletes_it_to_its_end(
                home.path(),
                &name,
                "it is written down"
            ));
            let c = Connection::open(home.path().join(&name)).unwrap();
            // the one holds it against who writes, the other against who reads too
            let how = ["IMMEDIATE", "EXCLUSIVE"][n % 2];
            c.execute_batch(&format!("BEGIN {how}")).unwrap();
            holders.push(c);
        }
        let begun = std::time::Instant::now();
        let engine = on_ceg(&store).await;
        let start = begun.elapsed();
        assert_eq!(being_deleted(&engine), 4);
        let begun = std::time::Instant::now();
        open(&engine, &home.path().join("calls.db")).await;
        let other = begun.elapsed();
        assert_eq!(being_deleted(&engine), 4);
        println!("a start with four held: {start:?}, an open of another path: {other:?}");
        assert!(start.as_millis() < 2_000 && other.as_millis() < 2_000);
        // its own one is free again after a while
        let mine = holders.remove(0);
        let frees = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(700));
            drop(mine);
        });
        let kv = open(&engine, &home.path().join("0.db")).await;
        assert!(all(&kv).await.is_empty());
        frees.join().unwrap();
        assert_eq!(being_deleted(&engine), 3);
    }

    /// Both records of each store are damaged or gone.
    async fn lose_records(engine: &Engine, but: &[Vec<u8>], gone: bool) {
        let t = ceg(engine).for_tests();
        for at in t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap() {
            if but.contains(&at) {
                continue;
            }
            if gone {
                t.delete_fact("SEALED_PAIRS_LISTED", &at).await.unwrap();
            } else {
                t.put_fact("SEALED_PAIRS_LISTED", &at, b"{").await.unwrap();
            }
        }
    }

    fn without_a_name(engine: &Engine) -> u64 {
        let all = ceg(engine).news().unfinished;
        let ours = all.iter().find(|u| u.work == "sealed_pairs_without_record");
        ours.map_or(0, |u| u.left)
    }

    /// **A deletion takes no store because it is the only one without a record**: it may be another path's, whose emptied file heals it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_without_a_record_is_not_deleted_by_a_path() {
        for (from_a_file, gone) in [(true, true), (true, false), (false, true), (false, false)] {
            let what = format!("from a file {from_a_file}, gone {gone}");
            let home = tempfile::tempdir().unwrap();
            let (rooms, never) = (home.path().join("rooms.db"), home.path().join("never.db"));
            if from_a_file {
                with_a_file(home.path(), 30).await;
            }
            let engine = on_ceg(home.path().join("store")).await;
            let kv = open(&engine, &rooms).await;
            if !from_a_file {
                fill(&kv, 30).await;
            }
            let pairs = all(&kv).await;
            assert_eq!(pairs.len(), 30);
            drop(kv);
            lose_records(&engine, &[], gone).await;
            let said = why(&engine, &never).await;
            let order = ["open every path", "delete_mls_state", "delete_unnamed"];
            let order = order.map(|word| said.find(word).expect("both ways are named"));
            assert!(
                said.contains("sealed_store_unsure") && order.is_sorted(),
                "{said}"
            );
            for _ in 0..2 {
                let done = engine.delete_mls_state(&never).await.unwrap();
                assert_eq!((done.was_there, done.without_record), (false, 1), "{what}");
                assert_eq!(without_a_name(&engine), 1, "{what}");
            }
            assert!(all(&open(&engine, &never).await).await.is_empty(), "{what}");
            let t = ceg(&engine).for_tests();
            if from_a_file {
                assert!(all(&open(&engine, &rooms).await).await == pairs, "{what}");
                let done = engine.delete_mls_state(&rooms).await.unwrap();
                assert_eq!((done.was_there, done.without_record), (true, 0), "{what}");
                continue;
            }
            // nothing says it is this path's
            let said = why(&engine, &rooms).await;
            assert!(said.contains("sealed_store_unsure"), "{what}: {said}");
            let done = engine.delete_mls_state(&rooms).await.unwrap();
            assert_eq!((done.was_there, done.without_record), (false, 1), "{what}");
            assert_eq!(
                t.fact_keys("SEALED_PAIRS").await.unwrap().len(),
                32,
                "{what}"
            );
        }
        // two, and one of them is healed: the other one is the only one then
        let home = tempfile::tempdir().unwrap();
        let (x, y) = (home.path().join("x.db"), home.path().join("rooms.db"));
        let (_, pairs) = with_a_file(home.path(), 30).await;
        std::fs::copy(&y, &x).unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        for path in [&x, &y] {
            open(&engine, path).await;
        }
        lose_records(&engine, &[], false).await;
        for (never, healed) in [("one", &x), ("two", &y)] {
            let never = engine.delete_mls_state(home.path().join(never)).await;
            assert!(!never.unwrap().was_there);
            assert!(all(&open(&engine, healed).await).await == pairs);
        }
        assert_eq!(without_a_name(&engine), 0);
    }

    /// **The door for what nobody can name**: those stores and no other, and from then on an unknown path begins empty, until more is lost.
    #[tokio::test(flavor = "multi_thread")]
    async fn stores_that_nobody_can_name_are_deleted_by_their_own_door() {
        for many in [1, 2, 3] {
            for gone in [false, true] {
                let what = format!("{many}, gone {gone}");
                let home = tempfile::tempdir().unwrap();
                let store = home.path().join("store");
                let path = |n: usize| home.path().join(format!("{n}.db"));
                let engine = on_ceg(&store).await;
                for n in 0..many {
                    fill(&open(&engine, &path(n)).await, 3).await;
                }
                lose_records(&engine, &[], gone).await;
                // the host has said it of these, and they stay
                for n in 0..many {
                    let done = engine.delete_mls_state(path(n)).await.unwrap();
                    assert_eq!(
                        (done.was_there, done.without_record),
                        (false, many),
                        "{what}"
                    );
                }
                let named = open(&engine, &path(0)).await;
                fill(&named, 5).await;
                let old = why(&engine, &path(10)).await;
                assert!(old.contains("sealed_store_unsure"), "{what}: {old}");
                drop((engine, named));
                // facts were lost besides, and nobody knows which
                for_tests::say_facts_were_lost(&store).unwrap();
                let engine = on_ceg(&store).await;
                let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
                // each with the pair that tells its key
                let (stores, pairs) = (many as u64, many as u64 * 4);
                assert_eq!((done.stores, done.pairs), (stores, pairs), "{what}");
                assert_eq!(without_a_name(&engine), 0, "{what}");
                let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
                assert_eq!((done.stores, done.pairs), (0, 0), "{what}");
                drop(engine);
                let engine = on_ceg(&store).await;
                let t = ceg(&engine).for_tests();
                assert!(!t.absence_is_sure());
                assert_eq!(
                    t.fact_keys("SEALED_PAIRS").await.unwrap().len(),
                    6,
                    "{what}"
                );
                assert_eq!(all(&open(&engine, &path(0)).await).await.len(), 5, "{what}");
                assert!(all(&open(&engine, &path(11)).await).await.is_empty());
                // more is lost: a count, or one more record
                t.count_one_more_loss();
                let said = why(&engine, &path(12)).await;
                assert!(said.contains("sealed_store_unsure"), "{what}: {said}");
                let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
                assert_eq!((done.stores, done.pairs), (0, 0), "{what}");
                open(&engine, &path(12)).await;
                lose_records(&engine, &[], gone).await;
                let said = why(&engine, &path(13)).await;
                assert!(said.contains("sealed_store_unsure"), "{what}: {said}");
            }
        }
        // no loss, no word about one; and on SQLite there is nothing to do
        let home = tempfile::tempdir().unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        let old = on_sqlite(&master(&engine).await).await;
        for engine in [&engine, &old] {
            let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
            assert_eq!((done.stores, done.pairs), (0, 0));
        }
        let t = ceg(&engine).for_tests();
        assert!(t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap().is_empty());
    }

    /// An empty file at a path of which nobody can tell: the host's word is enough, and the file stays as it is.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_file_is_no_dead_end() {
        let home = tempfile::tempdir().unwrap();
        let store = home.path().join("store");
        _ = master(&on_ceg(&store).await).await;
        for_tests::say_facts_were_lost(&store).unwrap();
        let engine = on_ceg(&store).await;
        let path = home.path().join("rooms.db");
        std::fs::write(&path, b"").unwrap();
        let said = why(&engine, &path).await;
        assert!(said.contains("sealed_store_unsure"), "{said}");
        let done = engine.delete_mls_state(&path).await.unwrap();
        assert!(!done.was_there && path.exists());
        assert!(all(&open(&engine, &path).await).await.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), b"");
    }

    /// A copy of the emptied file leads to the store of the other path, and that one is not deleted by it, wherever the copy is. Where only the folders have moved it is no copy.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_of_the_emptied_file_deletes_nothing() {
        for (moved, has_word) in [(false, false), (true, false), (true, true)] {
            let home = tempfile::tempdir().unwrap();
            let (mut at, b) = (home.path().join("a"), home.path().join("b"));
            let (_, pairs) = with_a_file(&at, 30).await;
            open(&on_ceg(at.join("store")).await, &at.join("rooms.db")).await;
            if moved {
                std::fs::rename(&at, &b).unwrap();
                at = b;
            }
            let engine = on_ceg(at.join("store")).await;
            let path = at.join("rooms.db");
            if has_word {
                open(&engine, &path).await;
            }
            std::fs::create_dir(at.join("kept")).unwrap();
            for copy in [at.join("rooms.bak"), at.join("kept/rooms.db")] {
                std::fs::copy(&path, &copy).unwrap();
                let said = engine.delete_mls_state(&copy).await.unwrap_err();
                let said = said.to_string();
                assert!(
                    said.contains("sealed_file_copied") && said.contains("open this path once"),
                    "{said}"
                );
                assert!(copy.exists() && path.exists());
            }
            assert!(all(&open(&engine, &path).await).await == pairs);
            assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
            assert!(!path.exists());
        }
        // a copy of everything, the store too: each has its own
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        let (_, pairs) = with_a_file(&a, 30).await;
        open(&on_ceg(a.join("store")).await, &a.join("rooms.db")).await;
        copy_folder(&a, &b);
        let engine = on_ceg(b.join("store")).await;
        let done = engine.delete_mls_state(b.join("rooms.db")).await.unwrap();
        assert!(done.was_there && bytes_in(&b).is_empty());
        let kv = open(&on_ceg(a.join("store")).await, &a.join("rooms.db")).await;
        assert!(all(&kv).await == pairs && bytes_in(&a).len() == 1);
        // the file itself has gone to another place, where the store finds it by its mark alone
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let engine = on_ceg(home.path().join("store")).await;
        open(&engine, &home.path().join("rooms.db")).await;
        let to = home.path().join("other.db");
        std::fs::rename(home.path().join("rooms.db"), &to).unwrap();
        assert!(engine.delete_mls_state(&to).await.unwrap().was_there);
        assert!(!to.exists());
    }

    /// The same where the store's record is lost: then nothing can tell a copy from the file, and neither deletes the store. An open of the file writes the record anew.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_deletes_nothing_where_the_record_is_lost() {
        for gone in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let (_, pairs) = with_a_file(home.path(), 30).await;
            let engine = on_ceg(home.path().join("store")).await;
            let (path, copy) = (home.path().join("rooms.db"), home.path().join("rooms.bak"));
            drop(open(&engine, &path).await);
            std::fs::copy(&path, &copy).unwrap();
            lose_records(&engine, &[], gone).await;
            let before = bytes_in(home.path());
            for path in [&copy, &path] {
                let said = engine.delete_mls_state(path).await.unwrap_err().to_string();
                let words = ["sealed_store_unsure", "First open every path"];
                assert!(words.iter().all(|word| said.contains(word)), "{said}");
            }
            assert!(bytes_in(home.path()) == before);
            assert!(all(&open(&engine, &path).await).await == pairs);
            let said = engine.delete_mls_state(&copy).await.unwrap_err();
            assert!(said.to_string().contains("sealed_file_copied"), "{said}");
            assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
            let t = ceg(&engine).for_tests();
            assert!(t.fact_keys("SEALED_PAIRS").await.unwrap().is_empty());
        }
        // a copy was opened, so it is the store's path: an open of the original puts that right
        let home = tempfile::tempdir().unwrap();
        let (_, pairs) = with_a_file(home.path(), 30).await;
        let engine = on_ceg(home.path().join("store")).await;
        let (path, copy) = (home.path().join("rooms.db"), home.path().join("rooms.bak"));
        drop(open(&engine, &path).await);
        std::fs::copy(&path, &copy).unwrap();
        drop(open(&engine, &copy).await);
        let said = engine.delete_mls_state(&path).await.unwrap_err();
        assert!(said.to_string().contains("open this path once"), "{said}");
        assert!(all(&open(&engine, &path).await).await == pairs);
        assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
        // no open works any more, and the keys are not wanted: the way out that the error names
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let engine = on_ceg(home.path().join("store")).await;
        let path = home.path().join("rooms.db");
        drop(open(&engine, &path).await);
        lose_records(&engine, &[], true).await;
        assert!(engine.delete_mls_state(&path).await.is_err());
        std::fs::remove_file(&path).unwrap();
        let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
        assert_eq!((done.stores, done.pairs), (1, 31));
        assert!(all(&open(&engine, &path).await).await.is_empty());
    }

    /// **A store that is open is not one that nobody can name**: its record is lost while a handle has it, and no door deletes it. The handle goes on, and the path opens again.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_store_that_is_open_keeps_its_name() {
        for gone in [false, true] {
            for how in ["the door", "an open", "another handle", "its own deletion"] {
                let what = format!("{how}, gone {gone}");
                let home = tempfile::tempdir().unwrap();
                let store = home.path().join("store");
                let engine = on_ceg(&store).await;
                let (path, other) = (home.path().join("rooms.db"), home.path().join("calls.db"));
                let kv = open(&engine, &path).await;
                fill(&kv, 30).await;
                let pairs = all(&kv).await;
                fill(&open(&engine, &other).await, 9).await;
                if how == "another handle" {
                    // of two the first one goes
                    let second = open(&engine, &path).await;
                    drop(kv);
                    lose_records(&engine, &[], gone).await;
                    let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
                    assert_eq!((done.stores, done.pairs), (1, 10), "{what}");
                    assert!(all(&second).await == pairs, "{what}");
                    drop(second);
                    // and nobody has it open now
                    lose_records(&engine, &[], gone).await;
                    let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
                    assert_eq!((done.stores, done.pairs), (1, 31), "{what}");
                    continue;
                }
                lose_records(&engine, &[], gone).await;
                match how {
                    "the door" => {
                        let done = _ = engine.delete_unnamed_mls_states().await.unwrap();
                        // the other one, which nobody has open
                        assert_eq!((done.stores, done.pairs), (1, 10), "{what}");
                        assert_eq!(without_a_name(&engine), 0, "{what}");
                    }
                    "an open" => {
                        why(&engine, &other).await;
                        assert_eq!(without_a_name(&engine), 1, "{what}");
                    }
                    _ => {
                        let done = engine.delete_mls_state(&path).await.unwrap();
                        assert_eq!((done.was_there, done.without_record), (true, 1), "{what}");
                        let said = kv.get(SPACES[0], b"x").await.unwrap_err().to_string();
                        assert!(said.contains("sealed_store_deleted"), "{said}");
                        continue;
                    }
                }
                assert!(all(&kv).await == pairs, "{what}");
                kv.put(SPACES[0], b"later", b"1").await.unwrap();
                drop((kv, engine));
                let kv = open(&on_ceg(&store).await, &path).await;
                assert_eq!(all(&kv).await.len(), 31, "{what}");
            }
        }
    }

    /// All that nobody can name, and the word about the loss, go in one commit: between two of them a path could begin empty and its old pairs be there, or the other way round.
    #[test]
    fn what_nobody_can_name_goes_in_one_commit() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        let engine = rt.block_on(async {
            let engine = on_ceg(home.path().join("store")).await;
            for name in ["1.db", "2.db"] {
                fill(&open(&engine, &home.path().join(name)).await, 3).await;
            }
            lose_records(&engine, &[], false).await;
            ceg(&engine).for_tests().count_one_more_loss();
            engine
        });
        let steps = Arc::new(Mutex::new(vec![]));
        let to = steps.clone();
        at_each_point(move |at| to.lock().unwrap().push(at));
        let done = here(engine.delete_unnamed_mls_states()).unwrap();
        at_each_point(|_| ());
        assert_eq!((done.stores, done.pairs), (2, 8));
        assert_eq!(*steps.lock().unwrap(), ["a commit of a deletion"]);
    }

    /// **A copy of the main store has these keys too**, as they were when it was made: they are in the store itself. A path that got its store later begins empty in the copy, or says that
    /// its file's keys were moved.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_copy_of_the_main_store_has_an_older_state() {
        let home = tempfile::tempdir().unwrap();
        let (_, pairs) = with_a_file(home.path(), 30).await;
        let (store, copy) = (home.path().join("store"), home.path().join("copy"));
        let path = |name: &str| home.path().join(name);
        std::fs::copy(path("rooms.db"), path("moved later.db")).unwrap();
        let engine = on_ceg(&store).await;
        let kv = open(&engine, &path("rooms.db")).await;
        drop(open(&engine, &path("deleted later.db")).await);
        assert!(engine.copy_store(&copy).await.unwrap().is_some());
        kv.put(SPACES[0], b"later", b"1").await.unwrap();
        fill(&open(&engine, &path("made later.db")).await, 3).await;
        drop(open(&engine, &path("moved later.db")).await);
        let done = engine.delete_mls_state(path("deleted later.db")).await;
        assert!(done.unwrap().was_there);
        drop((kv, engine));
        std::fs::rename(&store, home.path().join("the newer one")).unwrap();
        std::fs::rename(&copy, &store).unwrap();
        let engine = on_ceg(&store).await;
        assert!(all(&open(&engine, &path("rooms.db")).await).await == pairs);
        let said = why(&engine, &path("moved later.db")).await;
        assert!(said.contains("sealed_store_gone"), "{said}");
        assert!(all(&open(&engine, &path("made later.db")).await)
            .await
            .is_empty());
        let done = engine.delete_mls_state(path("deleted later.db")).await;
        assert!(done.unwrap().was_there, "it is there again");
    }

    /// One name in two folders, with the emptied files there: only the one that is named goes, wherever all of it has moved.
    #[tokio::test(flavor = "multi_thread")]
    async fn of_one_name_in_two_folders_one_goes() {
        for moved in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let (mut at, to) = (home.path().join("p"), home.path().join("q"));
            with_a_file(&at, 30).await;
            for folder in ["r1", "r2"] {
                std::fs::create_dir(at.join(folder)).unwrap();
                std::fs::copy(at.join("rooms.db"), at.join(folder).join("s.db")).unwrap();
            }
            let engine = on_ceg(at.join("store")).await;
            for folder in ["r1", "r2"] {
                let kv = open(&engine, &at.join(folder).join("s.db")).await;
                kv.put(SPACES[0], b"whose", folder.as_bytes())
                    .await
                    .unwrap();
            }
            drop(engine);
            if moved {
                std::fs::rename(&at, &to).unwrap();
                at = to;
            }
            let engine = on_ceg(at.join("store")).await;
            let (one, two) = (at.join("r1/s.db"), at.join("r2/s.db"));
            assert!(engine.delete_mls_state(&one).await.unwrap().was_there);
            assert!(!one.exists() && two.exists());
            let kv = open(&engine, &two).await;
            assert_eq!(kv.get(SPACES[0], b"whose").await.unwrap().unwrap(), b"r2");
            assert_eq!(all(&kv).await.len(), 31);
            assert!(all(&open(&engine, &one).await).await.is_empty());
        }
    }

    /// Somebody holds what is left of the file: no change of a pair waits for that, and none tries again before the pause is over.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_waits_for_nobody() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let path = home.path().join("rooms.db");
        let sealed = sealed_in(&path);
        assert!(!comes_to_its_end(home.path(), "it is told"));
        let engine = on_ceg(home.path().join("store")).await;
        let somebody = Connection::open(&path).unwrap();
        somebody
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT")
            .unwrap();
        let kv = open(&engine, &path).await;
        let pairs = all(&kv).await;
        let mut of_them = pairs.keys();
        let mut change = async |what: &str| {
            let (ns, key) = of_them.next().unwrap();
            let begun = std::time::Instant::now();
            kv.put(ns, key, b"x").await.unwrap();
            let took = begun.elapsed();
            assert!(took.as_millis() < 1_000, "{what}: {took:?}");
        };
        for _ in 0..3 {
            change("in the pause").await;
        }
        drop(somebody);
        change("it is free, in the pause").await;
        assert_eq!(lines(&path, "moved_pairs"), 31, "it was tried again");
        let somebody = Connection::open(&path).unwrap();
        somebody
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT")
            .unwrap();
        without_a_pause(&path);
        for _ in 0..3 {
            change("behind the pause, and it is held").await;
        }
        drop(somebody);
        change("it is free, behind the pause").await;
        is_emptied(&path, &sealed);
    }

    /// Nor does it wait for an open of another path, which can take long.
    #[test]
    fn a_change_waits_for_no_open() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        rt.block_on(with_a_file(home.path(), 300));
        let (path, other) = (home.path().join("rooms.db"), home.path().join("other.db"));
        std::fs::copy(&path, &other).unwrap();
        assert!(!comes_to_its_end(home.path(), "it is told"));
        let engine = rt.block_on(on_ceg(home.path().join("store")));
        let somebody = Connection::open(&path).unwrap();
        somebody
            .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT")
            .unwrap();
        let kv = Arc::new(rt.block_on(open(&engine, &path)));
        let (ns, key) = rt.block_on(all(&kv)).pop_first().unwrap().0;
        without_a_pause(&path);
        let seen = Arc::new(Mutex::new(vec![]));
        let (look, handle) = (seen.clone(), rt.handle().clone());
        at_each_point(move |at| {
            if at == "some are copied" {
                let (kv, ns, key) = (kv.clone(), ns.clone(), key.clone());
                let (done, is_done) = std::sync::mpsc::channel();
                handle.spawn(async move { _ = done.send(kv.put(&ns, &key, b"x").await.is_ok()) });
                let is_done = is_done.recv_timeout(std::time::Duration::from_secs(5));
                look.lock().unwrap().push(is_done);
            }
        });
        assert!(here(engine.open_mls_state(&other)).is_ok());
        at_each_point(|_| ());
        let seen = seen.lock().unwrap();
        assert!(
            !seen.is_empty() && seen.iter().all(|s| *s == Ok(true)),
            "{seen:?}"
        );
    }

    /// An old file is put back, with all of it in its write-ahead file too, and is held when the store opens. Nobody changes it: not that open, not a change of a pair when it is free
    /// again, and not the open that refuses it.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_without_a_mark_is_never_changed() {
        for with_a_wal in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let (first, left) = (home.path().join("first"), home.path().join("left"));
            with_a_file(&first, 30).await;
            if with_a_wal {
                as_a_kill_leaves_it(&first, &left);
                _ = std::fs::remove_file(left.join("rooms.db-shm"));
            } else {
                copy_folder(&first, &left);
            }
            let kept = bytes_in(&left);
            assert_eq!(kept.len(), if with_a_wal { 2 } else { 1 });
            let path = left.join("rooms.db");
            let engine = on_ceg(left.join("store")).await;
            drop(open(&engine, &path).await);
            let put_back = || {
                for name in bytes_in(&left).keys() {
                    std::fs::remove_file(left.join(name)).unwrap();
                }
                for (name, bytes) in &kept {
                    std::fs::write(left.join(name), bytes).unwrap();
                }
            };
            put_back();
            // held, without a change of it
            let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE;
            let somebody = Connection::open_with_flags(&path, flags).unwrap();
            somebody
                .execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; COMMIT")
                .unwrap();
            let kv = open(&engine, &path).await;
            drop(somebody);
            put_back();
            without_a_pause(&path);
            let pairs = all(&kv).await;
            for (ns, key) in pairs.keys().take(2) {
                kv.put(ns, key, b"x").await.unwrap();
                assert!(bytes_in(&left) == kept, "a put has changed it");
            }
            let said = why(&engine, &path).await;
            assert!(said.contains("sealed_file_put_back"), "{said}");
            assert!(bytes_in(&left) == kept, "an open has changed it");
        }
    }

    /// On SQLite the file is zeros under a handle that is open at the deletion, and its calls are errors.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_handle_of_sqlite_fails_after_the_deletion() {
        let home = tempfile::tempdir().unwrap();
        let (old, path) = (on_sqlite(&a_master()).await, home.path().join("rooms.db"));
        let kv = open(&old, &path).await;
        kv.put("one", b"a", b"1").await.unwrap();
        assert!(old.delete_mls_state(&path).await.unwrap().was_there);
        let got = kv.get("one", b"a").await;
        assert!(matches!(got, Err(KVError::Backend(_))), "{got:?}");
        let put = kv.put("one", b"b", b"2").await;
        assert!(matches!(put, Err(KVError::Backend(_))), "{put:?}");
    }

    /// The two copies of a record are compared at each open. The one that reads counts, and "in use" before "being copied"; and then both are whole again.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_two_copies_of_a_record_are_made_the_same() {
        for (which, how) in [0, 1]
            .into_iter()
            .flat_map(|n| ["damaged", "lost", "says copying", "says ended"].map(|how| (n, how)))
        {
            let home = tempfile::tempdir().unwrap();
            let (store, path) = (home.path().join("store"), home.path().join("rooms.db"));
            let engine = on_ceg(&store).await;
            let kv = open(&engine, &path).await;
            let t = ceg(&engine).for_tests();
            // a copy's key is the store's name and 0 or 1, and `lose_fact` loses all that begins so: one pair in 128 does
            let mut ns = String::new();
            for n in 0.. {
                ns = format!("one {n}");
                let before = t.fact_keys("SEALED_PAIRS").await.unwrap();
                kv.put(&ns, b"a", b"1").await.unwrap();
                let mut new = t.fact_keys("SEALED_PAIRS").await.unwrap();
                new.retain(|key| !before.contains(key));
                if new[0][32] > 1 {
                    break;
                }
            }
            let at = t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap();
            assert_eq!(at.len(), 2);
            let whole = t.fact("SEALED_PAIRS_LISTED", &at[which]).await;
            let whole = whole.unwrap().unwrap();
            let says = |is: &str| {
                let text = String::from_utf8(whole.clone()).unwrap();
                text.replace("\"InUse\"", is).into_bytes()
            };
            let bad = match how {
                "damaged" => b"{".to_vec(),
                "says ended" => says("\"Ended\""),
                _ => says("\"Copying\""),
            };
            assert!(bad != whole);
            if how != "lost" {
                let put = t.put_fact("SEALED_PAIRS_LISTED", &at[which], &bad);
                put.await.unwrap();
            }
            drop((kv, engine));
            if how == "lost" {
                assert!(for_tests::lose_fact(&store, &at[which]).unwrap() > 0);
            }
            let engine = on_ceg(&store).await;
            let kv = open(&engine, &path).await;
            assert_eq!(kv.get(&ns, b"a").await.unwrap().unwrap(), b"1");
            let t = ceg(&engine).for_tests();
            for at in &at {
                let now = t.fact("SEALED_PAIRS_LISTED", at).await.unwrap();
                assert!(now.as_ref() == Some(&whole), "{which}, {how}");
            }
        }
    }

    /// Every write-ahead file of a move is zeros before it is cut.
    #[test]
    fn every_write_ahead_file_is_zeros_before_it_is_cut() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = tempfile::tempdir().unwrap();
        rt.block_on(with_a_file(home.path(), 300));
        let path = home.path().join("rooms.db");
        let engine = rt.block_on(on_ceg(home.path().join("store")));
        let seen = Arc::new(Mutex::new((0, 0, 0)));
        let look = (seen.clone(), path.clone());
        at_each_point(move |at| {
            let wal = bytes_of(&look.1, "-wal");
            let mut seen = look.0.lock().unwrap();
            if at == "the write-ahead file is zeros" {
                seen.0 += 1;
                seen.1 += usize::from(!wal.is_empty());
                seen.2 += usize::from(wal.iter().any(|b| *b != 0));
            }
        });
        assert!(here(engine.open_mls_state(&path)).is_ok());
        at_each_point(|_| ());
        let (points, long, not_zeros) = *seen.lock().unwrap();
        println!("{points} places, {long} with a length, {not_zeros} that are not zeros");
        assert!(points >= 6 && long == points && not_zeros == 0);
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
    ///
    /// And what is cut off a file of SQLite's or goes with its name had no sealed pair in it: nobody can write over it any more, and it stays on the disk.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "it needs a C compiler"]
    async fn a_power_cut_in_all_files() {
        the_power_goes(false).await;
    }

    /// The same where a killed process left all pairs in a write-ahead file.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "it needs a C compiler"]
    async fn a_power_cut_in_all_files_behind_a_kill() {
        the_power_goes(true).await;
    }

    #[cfg(target_os = "linux")]
    async fn the_power_goes(behind_a_kill: bool) {
        let home = tempfile::tempdir().unwrap();
        let (mut first, tools) = (home.path().join("first"), home.path().join("tools"));
        std::fs::create_dir(&tools).unwrap();
        let (_, before) = with_a_file(&first, 300).await;
        let sealed = sealed_in(&first.join("rooms.db"));
        if behind_a_kill {
            let left = home.path().join("left");
            as_a_kill_leaves_it(&first, &left);
            first = left;
        }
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
        // SQLite's files as the system shows them
        let mut shown: BTreeMap<String, Vec<u8>> = disk
            .iter()
            .map(|(name, file)| (name.clone(), file.safe.to_vec()))
            .collect();
        let parts: std::collections::HashSet<&[u8]> = sealed.iter().map(Vec::as_slice).collect();
        let has_some = |bytes: &[u8]| bytes.windows(16).any(|w| parts.contains(w));
        assert!(sealed.iter().all(|s| s.len() == 16) && has_some(&shown["/rooms.db"]));
        let in_it = shown.get("/rooms.db-wal").is_some_and(|wal| has_some(wal));
        assert_eq!(in_it, behind_a_kill);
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
            if let (b'w' | b't' | b'd', Some(name)) = (op, names.get(file)) {
                if name.starts_with("/rooms.db") {
                    let img = shown.entry(name.clone()).or_default();
                    if op == b'w' {
                        apply(img, &Op::Write(off, data.to_vec()), None);
                    } else {
                        let from = if op == b't' { len.min(img.len()) } else { 0 };
                        let gone = img.split_off(from);
                        assert!(
                            !has_some(&gone),
                            "{name}: a sealed pair stays on the disk where the file was cut"
                        );
                    }
                }
            }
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
        // a write-ahead file has many pages: no more than 1,000 of the places then
        let all_of_them = disks.len();
        let disks: Vec<_> = disks.into_iter().step_by(all_of_them / 1_000 + 1).collect();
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
        println!(
            "{} cuts at {all_of_them} operations, {marked} of them behind the mark",
            disks.len()
        );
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

    async fn put1(engine: &Engine, path: &Path, v: &[u8]) {
        open(engine, path).await.put("one", b"a", v).await.unwrap();
    }

    async fn says_open(engine: &Engine, path: &Path) -> String {
        match engine.open_mls_state(path).await {
            Ok((kv, _)) => format!(
                "opened, one/a = {:?}, {} pairs",
                kv.get("one", b"a")
                    .await
                    .map(|v| v.map(|v| String::from_utf8_lossy(&v).into_owned())),
                all(&kv).await.len()
            ),
            Err(e) => format!("refused: {e}").chars().take(190).collect(),
        }
    }

    async fn listed(engine: &Engine) -> Vec<Vec<u8>> {
        let t = ceg(engine).for_tests();
        t.fact_keys("SEALED_PAIRS_LISTED").await.unwrap()
    }

    /// Question 1: one store's records are lost, and the host deletes ANOTHER path.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3a_the_lone_store_of_another_path() {
        for (from_a_file, ended_before, gone, look) in [
            (false, false, false, false),
            (true, false, false, true),
            (true, false, false, false),
            (true, false, true, true),
            (true, false, true, false),
            (true, true, false, false),
        ] {
            let what = format!("file {from_a_file}, ended {ended_before}, gone {gone}");
            let home = tempfile::tempdir().unwrap();
            let (a, c) = (home.path().join("rooms.db"), home.path().join("never.db"));
            if from_a_file {
                with_a_file(home.path(), 30).await;
            }
            let engine = on_ceg(home.path().join("store")).await;
            if ended_before {
                // an unsure path that the host has told once already
                let x = listed(&engine).await;
                put1(&engine, &home.path().join("gone.db"), b"x").await;
                lose_records(&engine, &x, true).await;
                println!("OUTa {what}: first {:?}", engine.delete_mls_state(&c).await);
            }
            let before = listed(&engine).await;
            put1(&engine, &a, b"of a").await;
            lose_records(&engine, &before, gone).await;
            if look {
                // what an open of its own path gives when nobody deletes before
                println!(
                    "OUTa {what}: untouched, a: {}",
                    says_open(&engine, &a).await
                );
                continue;
            }
            println!("OUTa {what}: c: {}", says_open(&engine, &c).await);
            println!(
                "OUTa {what}: deleted c: {:?}",
                engine.delete_mls_state(&c).await
            );
            println!("OUTa {what}: then a: {}", says_open(&engine, &a).await);
        }
    }

    /// Question 1: a copy of what is left of the file, at another path.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3b_a_copy_of_the_emptied_file() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let (a, copy) = (home.path().join("rooms.db"), home.path().join("rooms.bak"));
        let engine = on_ceg(home.path().join("store")).await;
        put1(&engine, &a, b"of a").await;
        std::fs::copy(&a, &copy).unwrap();
        println!(
            "OUTb deleted the copy: {:?}",
            engine.delete_mls_state(&copy).await
        );
        println!("OUTb a: {}", says_open(&engine, &a).await);
    }

    /// Question 1: links.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread")]
    async fn r3c_links() {
        for from_a_file in [true, false] {
            let home = tempfile::tempdir().unwrap();
            if from_a_file {
                with_a_file(home.path(), 30).await;
            }
            let (a, link) = (home.path().join("rooms.db"), home.path().join("link.db"));
            let engine = on_ceg(home.path().join("store")).await;
            put1(&engine, &a, b"of a").await;
            // the link's path had a store of its own before it was a link
            put1(&engine, &link, b"of link").await;
            std::os::unix::fs::symlink("rooms.db", &link).unwrap();
            println!(
                "OUTc {from_a_file} link: {}",
                says_open(&engine, &link).await
            );
            println!(
                "OUTc {from_a_file} deleted link: {:?}",
                engine.delete_mls_state(&link).await
            );
            println!("OUTc {from_a_file} a: {}", says_open(&engine, &a).await);
            println!(
                "OUTc {from_a_file} link: {}",
                says_open(&engine, &link).await
            );
        }
    }

    /// Question 1: one name in two folders, as it is and with the store's folder moved.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3d_one_name_in_two_folders() {
        for moved in ["nothing", "the store", "all", "one of the two"] {
            let home = tempfile::tempdir().unwrap();
            let (p, q) = (home.path().join("p"), home.path().join("q"));
            for f in ["r1", "r2"] {
                std::fs::create_dir_all(p.join(f)).unwrap();
                std::fs::create_dir_all(q.join(f)).unwrap();
            }
            let engine = on_ceg(p.join("store")).await;
            put1(&engine, &p.join("r1/s.db"), b"r1").await;
            put1(&engine, &p.join("r2/s.db"), b"r2").await;
            drop(engine);
            let mut at = p.clone();
            let mut store = p.join("store");
            match moved {
                "the store" => {
                    std::fs::rename(&store, q.join("store")).unwrap();
                    store = q.join("store");
                }
                "all" => {
                    std::fs::remove_dir_all(&q).unwrap();
                    std::fs::rename(&p, &q).unwrap();
                    (at, store) = (q.clone(), q.join("store"));
                }
                "one of the two" => {
                    std::fs::remove_dir_all(p.join("r1")).unwrap();
                    std::fs::rename(p.join("r2"), p.join("r1")).unwrap();
                }
                _ => {}
            }
            let engine = on_ceg(&store).await;
            println!(
                "OUTd {moved}: deleted r1: {:?}",
                engine.delete_mls_state(at.join("r1/s.db")).await
            );
            println!(
                "OUTd {moved}: r1: {}",
                says_open(&engine, &at.join("r1/s.db")).await
            );
            println!(
                "OUTd {moved}: r2: {}",
                says_open(&engine, &at.join("r2/s.db")).await
            );
            println!(
                "OUTd {moved}: a new r3: {}",
                says_open(&engine, &at.join("r3/s.db")).await
            );
            println!(
                "OUTd {moved}: a new other.db: {}",
                says_open(&engine, &at.join("other.db")).await
            );
        }
    }

    /// Question 2: what stays for ever.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3e_dead_ends() {
        for many in [1, 2, 3] {
            let home = tempfile::tempdir().unwrap();
            let store = home.path().join("store");
            let engine = on_ceg(&store).await;
            let path = |n: usize| home.path().join(format!("{n}.db"));
            for n in 0..many {
                put1(&engine, &path(n), b"1").await;
            }
            lose_records(&engine, &[], false).await;
            for n in 0..many {
                println!(
                    "OUTe {many}: deleted {n}: {:?}",
                    engine.delete_mls_state(path(n)).await
                );
                println!("OUTe {many}: {n}: {}", says_open(&engine, &path(n)).await);
            }
            drop(engine);
            let engine = on_ceg(&store).await;
            for n in 10..13 {
                println!(
                    "OUTe {many}: a new path: {}",
                    says_open(&engine, &path(n)).await
                );
                println!(
                    "OUTe {many}: deleted it: {:?}",
                    engine.delete_mls_state(path(n)).await
                );
                println!("OUTe {many}: then: {}", says_open(&engine, &path(n)).await);
            }
            for n in (0..many).chain(10..13) {
                _ = engine.delete_mls_state(path(n)).await.unwrap();
            }
            let t = ceg(&engine).for_tests();
            println!(
                "OUTe {many}: all were deleted once more; pairs {}, records {}, a newer path: {}",
                t.fact_keys("SEALED_PAIRS").await.unwrap().len(),
                listed(&engine).await.len(),
                says_open(&engine, &path(20)).await
            );
            // the empty file at a path that is unsure
            std::fs::write(path(21), b"").unwrap();
            println!(
                "OUTe {many}: empty file, open: {}",
                says_open(&engine, &path(21)).await
            );
            println!(
                "OUTe {many}: empty file, delete: {:?}",
                engine.delete_mls_state(path(21)).await
            );
        }
    }

    /// A database of somebody else's whose process was killed in a write: its journal is hot.
    fn with_a_hot_journal(to: &Path, is_ours: bool) {
        let live = tempfile::tempdir().unwrap();
        let from = live.path().join("main.db");
        let table = if is_ours { "encrypted_kv" } else { "letters" };
        if is_ours {
            drop(XChaChaKvStore::open(&from, b"any").unwrap());
        }
        let c = Connection::open(&from).unwrap();
        c.execute_batch(&format!(
            "PRAGMA journal_mode = DELETE; PRAGMA cache_size = 2; \
             CREATE TABLE IF NOT EXISTS {table} (a); CREATE TABLE IF NOT EXISTS moved_zeros (a);"
        ))
        .unwrap();
        let table = if is_ours { "moved_zeros" } else { "letters" };
        if !is_ours {
            c.execute_batch("DROP TABLE moved_zeros").unwrap();
        }
        c.execute_batch(&format!(
            "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 300) \
             INSERT INTO {table} SELECT zeroblob(900) FROM n; \
             BEGIN; UPDATE {table} SET a = randomblob(900)"
        ))
        .unwrap();
        std::fs::copy(&from, to).unwrap();
        let end = |p: &Path| PathBuf::from(format!("{}-journal", p.display()));
        std::fs::copy(end(&from), end(to)).unwrap();
        assert!(std::fs::metadata(end(to)).unwrap().len() > 4096);
    }

    fn changed(before: &BTreeMap<String, Vec<u8>>, now: &BTreeMap<String, Vec<u8>>) -> Vec<String> {
        let mut all = vec![];
        for (name, bytes) in before {
            match now.get(name) {
                None => all.push(format!("{name} is gone")),
                Some(b) if b != bytes => all.push(format!("{name} changed")),
                _ => {}
            }
        }
        all.extend(
            now.keys()
                .filter(|n| !before.contains_key(*n))
                .map(|n| format!("{n} is new")),
        );
        all
    }

    /// Question 3.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3f_foreign_files() {
        for how in [
            "hot journal",
            "ours, hot journal",
            "zeros",
            "one page of zeros",
            "head and zeros",
        ] {
            for call in ["delete", "delete on SQLite", "open"] {
                let home = tempfile::tempdir().unwrap();
                let dir = home.path().join("files");
                std::fs::create_dir(&dir).unwrap();
                let engine = on_ceg(home.path().join("store")).await;
                let path = dir.join("main.db");
                match how {
                    "hot journal" => with_a_hot_journal(&path, false),
                    "ours, hot journal" => with_a_hot_journal(&path, true),
                    "zeros" => std::fs::write(&path, [0; 9_000]).unwrap(),
                    "one page of zeros" => std::fs::write(&path, [0; 1]).unwrap(),
                    _ => {
                        let mut b = b"SQLite format 3\0".to_vec();
                        b.resize(9_000, 0);
                        std::fs::write(&path, b).unwrap();
                    }
                }
                let before = bytes_in(&dir);
                let said = match call {
                    "delete" => format!("{:?}", engine.delete_mls_state(&path).await),
                    "open" => says_open(&engine, &path).await,
                    _ => {
                        let old = on_sqlite(&master(&engine).await).await;
                        format!("{:?}", old.delete_mls_state(&path).await)
                    }
                };
                println!("OUTf {how}, {call}: {said}");
                println!(
                    "OUTf {how}, {call}: {:?}",
                    changed(&before, &bytes_in(&dir))
                );
            }
        }
    }

    /// Question 4: ended at each step, and then the host OPENS instead of calling again.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3g_an_open_behind_each_step() {
        for how in ["not moved", "only in the wal", "emptied"] {
            for cut in 1..40 {
                let home = tempfile::tempdir().unwrap();
                let (first, left) = (home.path().join("first"), home.path().join("left"));
                let engine = on_ceg(first.join("store")).await;
                let old = on_sqlite(&master(&engine).await).await;
                drop(engine);
                std::fs::create_dir_all(&first).unwrap();
                let path = left.join("rooms.db");
                {
                    let c = Connection::open(first.join("rooms.db")).unwrap();
                    c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0")
                        .unwrap();
                    let kv = open(&old, &first.join("rooms.db")).await;
                    if how != "only in the wal" {
                        kv.put("one", b"a", b"old").await.unwrap();
                        c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
                    }
                    kv.put("one", b"a", b"new").await.unwrap();
                    fill(&kv, 9).await;
                    copy_folder(&first, &left);
                }
                if how == "emptied" {
                    drop(open(&on_ceg(left.join("store")).await, &path).await);
                }
                if cut == 1 {
                    let all = bytes_in(&left);
                    println!(
                        "OUTg {how}: {:?}",
                        all.iter().map(|(n, b)| (n, b.len())).collect::<Vec<_>>()
                    );
                }
                let ended = a_child(&left)
                    .env("CIRIS_SEALED_DELETE", "1")
                    .env("CIRIS_MOVE_DIES_AT", cut.to_string())
                    .output()
                    .unwrap();
                if ended.status.success() {
                    println!("OUTg {how}: it ends by itself at {cut}");
                    break;
                }
                let files = bytes_in(&left);
                let files: Vec<_> = files
                    .iter()
                    .map(|(n, b)| (n, b.len(), b.iter().all(|b| *b == 0)))
                    .collect();
                let engine = on_ceg(left.join("store")).await;
                let said = String::from_utf8_lossy(&ended.stdout).contains("FAILED");
                println!(
                    "OUTg {how}, cut {cut} (failed {said}) {files:?}: {}",
                    says_open(&engine, &path).await
                );
                let done = engine.delete_mls_state(&path).await;
                if said || done.is_err() || !bytes_in(&left).is_empty() {
                    println!(
                        "OUTg {how}, cut {cut}: then deleted: {done:?}, {:?}",
                        bytes_in(&left).keys()
                    );
                    break;
                }
            }
        }
    }

    /// Question 4: a file of ours whose tables are only in its write-ahead file.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3h_a_file_of_ours_that_does_not_say_so() {
        for hot in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let engine = on_ceg(home.path().join("store")).await;
            let old = on_sqlite(&master(&engine).await).await;
            let (live, left) = (home.path().join("live"), home.path().join("left"));
            std::fs::create_dir_all(&live).unwrap();
            let c = Connection::open(live.join("rooms.db")).unwrap();
            c.execute_batch("PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0")
                .unwrap();
            let kv = open(&old, &live.join("rooms.db")).await;
            kv.put("one", b"a", b"1").await.unwrap();
            copy_folder(&live, &left);
            drop((kv, c));
            let path = left.join("rooms.db");
            println!(
                "OUTh {hot}: {:?}",
                bytes_in(&left)
                    .iter()
                    .map(|(n, b)| (n, b.len()))
                    .collect::<Vec<_>>()
            );
            if hot {
                println!("OUTh open: {}", says_open(&engine, &path).await);
            }
            println!("OUTh delete: {:?}", engine.delete_mls_state(&path).await);
            println!("OUTh left: {:?}", bytes_in(&left).keys());
        }
    }

    /// Question 5.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3i_an_empty_file() {
        for how in ["not moved", "being copied", "emptied", "only in the store"] {
            for empty in [true, false] {
                let home = tempfile::tempdir().unwrap();
                with_a_file(home.path(), 300).await;
                let path = home.path().join("rooms.db");
                let store = home.path().join("store");
                match how {
                    "being copied" => assert!(!comes_to_its_end(home.path(), "some are copied")),
                    "emptied" => drop(open(&on_ceg(&store).await, &path).await),
                    "only in the store" => {
                        std::fs::remove_file(&path).unwrap();
                        put1(&on_ceg(&store).await, &path, b"1").await;
                    }
                    _ => {}
                }
                for (name, _) in bytes_in(home.path()) {
                    std::fs::remove_file(home.path().join(name)).unwrap();
                }
                if empty {
                    std::fs::write(&path, b"").unwrap();
                }
                let engine = on_ceg(&store).await;
                println!(
                    "OUTi {how}, empty {empty}: {}",
                    says_open(&engine, &path).await
                );
            }
        }
    }

    /// Question 6: after the deletion one copy or both of an earlier record are there again; and while it lives one copy says something else.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3j_the_copies_and_a_deleted_store() {
        for how in [
            "first",
            "second",
            "both",
            "first, and it was opened again",
            "second, and it was opened again",
        ] {
            let home = tempfile::tempdir().unwrap();
            let engine = on_ceg(home.path().join("store")).await;
            let path = home.path().join("rooms.db");
            put1(&engine, &path, b"of the deleted").await;
            let t = ceg(&engine).for_tests();
            let at = listed(&engine).await;
            let mut old = vec![];
            for at in &at {
                old.push(t.fact("SEALED_PAIRS_LISTED", at).await.unwrap().unwrap());
            }
            assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
            println!(
                "OUTj {how}: {} records behind the deletion",
                listed(&engine).await.len()
            );
            if how.contains("again") {
                put1(&engine, &path, b"of the new").await;
            }
            for (n, (at, old)) in at.iter().zip(&old).enumerate() {
                if how == "both" || how.starts_with(["first", "second"][n]) {
                    t.put_fact("SEALED_PAIRS_LISTED", at, old).await.unwrap();
                }
            }
            for _ in 0..2 {
                println!("OUTj {how}: {}", says_open(&engine, &path).await);
            }
            println!("OUTj {how}: {} records", listed(&engine).await.len());
            println!("OUTj {how}: {:?}", engine.delete_mls_state(&path).await);
            println!("OUTj {how}: then {}", says_open(&engine, &path).await);
        }
    }

    /// Question 2: several stores without a record, whose emptied files are there still.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3l_several_that_their_files_name() {
        for delete_between in [false, true] {
            let home = tempfile::tempdir().unwrap();
            let (x, y) = (home.path().join("x.db"), home.path().join("rooms.db"));
            with_a_file(home.path(), 30).await;
            std::fs::copy(&y, &x).unwrap();
            let engine = on_ceg(home.path().join("store")).await;
            put1(&engine, &x, b"x").await;
            put1(&engine, &y, b"y").await;
            lose_records(&engine, &[], false).await;
            let c = home.path().join("never.db");
            println!(
                "OUTl {delete_between}: deleted c: {:?}",
                engine.delete_mls_state(&c).await
            );
            println!("OUTl {delete_between}: x: {}", says_open(&engine, &x).await);
            if delete_between {
                // one is healed, so the other is the only one
                let d = home.path().join("never either.db");
                println!("OUTl {delete_between}: d: {}", says_open(&engine, &d).await);
                println!(
                    "OUTl {delete_between}: deleted d: {:?}",
                    engine.delete_mls_state(&d).await
                );
            }
            println!("OUTl {delete_between}: y: {}", says_open(&engine, &y).await);
        }
    }

    /// Question 4: an old file whose process was killed in a write, a deletion that is cut off, and an open.
    #[tokio::test(flavor = "multi_thread")]
    async fn r3m_a_hot_journal_of_ours_and_a_cut() {
        for cut in 1..20 {
            let home = tempfile::tempdir().unwrap();
            let (first, left) = (home.path().join("first"), home.path().join("left"));
            let (_, before) = with_a_file(&first, 200).await;
            let c = Connection::open(first.join("rooms.db")).unwrap();
            c.execute_batch(
                "PRAGMA cache_size = 2; BEGIN; \
                 UPDATE encrypted_kv SET value_ct = randomblob(length(value_ct))",
            )
            .unwrap();
            copy_folder(&first, &left);
            drop(c);
            assert!(bytes_of(&left.join("rooms.db"), "-journal").len() > 4096);
            let ended = a_child(&left)
                .env("CIRIS_SEALED_DELETE", "1")
                .env("CIRIS_MOVE_DIES_AT", cut.to_string())
                .output()
                .unwrap();
            if ended.status.success() {
                println!("OUTm it ends by itself at {cut}");
                break;
            }
            let files: Vec<_> = bytes_in(&left)
                .iter()
                .map(|(n, b)| (n.clone(), b.len()))
                .collect();
            let engine = on_ceg(left.join("store")).await;
            let path = left.join("rooms.db");
            let said = match engine.open_mls_state(&path).await {
                Ok((kv, _)) => {
                    let now = all(&kv).await;
                    format!("opened, {} pairs, as before: {}", now.len(), now == before)
                }
                Err(e) => e.to_string().chars().take(120).collect(),
            };
            println!("OUTm cut {cut}: {files:?}: {said}");
        }
    }

    /// Every store that has pairs, by how many.
    async fn stores(engine: &Engine) -> Vec<usize> {
        let t = ceg(engine).for_tests();
        let mut all = BTreeMap::new();
        for at in t.fact_keys("SEALED_PAIRS").await.unwrap() {
            *all.entry(at[..32].to_vec()).or_insert(0) += 1;
        }
        all.into_values().collect()
    }

    fn files_of(folder: &Path) -> Vec<(String, usize)> {
        bytes_in(folder)
            .iter()
            .map(|(n, b)| (n.clone(), b.len()))
            .collect()
    }

    fn unfinished(engine: &Engine) -> Vec<(String, u64)> {
        let all = ceg(engine).news().unfinished;
        all.iter().map(|u| (u.work.to_string(), u.left)).collect()
    }

    /// Copies of an emptied file, where the record is lost, the original is gone, or the copy was opened.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4a_copies() {
        for how in [
            "record lost",
            "the original is gone",
            "the copy was opened",
            "the copy was opened, delete the copy",
        ] {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let (a, copy) = (home.path().join("rooms.db"), home.path().join("rooms.bak"));
            let engine = on_ceg(home.path().join("store")).await;
            put1(&engine, &a, b"of a").await;
            std::fs::copy(&a, &copy).unwrap();
            match how {
                "record lost" => lose_r3(&engine, &[], false).await,
                "the original is gone" => std::fs::remove_file(&a).unwrap(),
                _ => println!("OUTA {how}: open copy: {}", says_open(&engine, &copy).await),
            }
            let which = if how == "the copy was opened" {
                &a
            } else {
                &copy
            };
            println!(
                "OUTA {how}: deleted: {:?}",
                engine.delete_mls_state(which).await
            );
            println!("OUTA {how}: then a: {}", says_open(&engine, &a).await);
            println!("OUTA {how}: then copy: {}", says_open(&engine, &copy).await);
            println!("OUTA {how}: stores {:?}", stores(&engine).await);
        }
    }

    /// The door for the unnamed: a store that is open, one that its file would heal, and what an open says behind it.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4b_the_unnamed() {
        for (from_a_file, is_open, gone) in [
            (true, false, false),
            (false, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let what = format!("file {from_a_file}, open {is_open}, gone {gone}");
            let home = tempfile::tempdir().unwrap();
            if from_a_file {
                with_a_file(home.path(), 30).await;
            }
            let store = home.path().join("store");
            let engine = on_ceg(&store).await;
            let (a, b) = (home.path().join("rooms.db"), home.path().join("other.db"));
            let kv = open(&engine, &a).await;
            kv.put("one", b"a", b"of a").await.unwrap();
            let before = listed(&engine).await;
            put1(&engine, &b, b"of b").await;
            let b_has: Vec<_> = listed(&engine)
                .await
                .into_iter()
                .filter(|x| !before.contains(x))
                .collect();
            let kv = is_open.then_some(kv);
            lose_r3(&engine, &b_has, gone).await;
            if let Some(kv) = &kv {
                println!(
                    "OUTB {what}: the handle reads {:?}, puts {:?}",
                    kv.get("one", b"a").await,
                    kv.put("one", b"b", b"x").await
                );
            }
            println!(
                "OUTB {what}: {:?}",
                engine.delete_unnamed_mls_states().await
            );
            println!(
                "OUTB {what}: again {:?}",
                engine.delete_unnamed_mls_states().await
            );
            if let Some(kv) = &kv {
                println!(
                    "OUTB {what}: the handle reads {:?}, puts {:?}",
                    kv.get("one", b"a").await,
                    kv.put("one", b"b", b"x").await
                );
            }
            println!("OUTB {what}: a: {}", says_open(&engine, &a).await);
            println!("OUTB {what}: b: {}", says_open(&engine, &b).await);
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a child of another test"]
    async fn r4_child() {
        let Ok(home) = std::env::var("CIRIS_SEALED_CHILD") else {
            return;
        };
        let engine = on_ceg(Path::new(&home).join("store")).await;
        _ = engine.delete_unnamed_mls_states().await.unwrap();
    }

    /// Killed in the door for the unnamed.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4c_the_unnamed_is_cut_off() {
        for cut in 1..9 {
            let home = tempfile::tempdir().unwrap();
            let engine = on_ceg(home.path().join("store")).await;
            for n in 0..3 {
                fill(
                    &open(&engine, &home.path().join(format!("{n}.db"))).await,
                    9,
                )
                .await;
            }
            lose_r3(&engine, &[], cut % 2 == 0).await;
            fill(&open_told(&engine, &home.path().join("named.db")).await, 5).await;
            drop(engine);
            let ended = Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "in_the_store::r4_child"])
                .env("CIRIS_SEALED_CHILD", home.path())
                .env("CIRIS_MOVE_DIES_AT", cut.to_string())
                .output()
                .unwrap();
            let engine = on_ceg(home.path().join("store")).await;
            println!(
                "OUTC cut {cut}: ended {}, stores {:?}, unfinished {:?}",
                ended.status.success(),
                stores(&engine).await,
                unfinished(&engine)
            );
            println!(
                "OUTC cut {cut}: named {}",
                says_open(&engine, &home.path().join("named.db")).await
            );
            if ended.status.success() {
                break;
            }
        }
    }

    async fn open_told(engine: &Engine, path: &Path) -> XChaChaKvStore {
        _ = engine.delete_mls_state(path).await.unwrap();
        open(engine, path).await
    }

    async fn lose_r3(engine: &Engine, but: &[Vec<u8>], gone: bool) {
        lose_records(engine, but, gone).await;
    }

    /// A deletion is cut off. At the next start the folder of its file is not there, as of a volume that comes later; or an old file was put back.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4d_what_has_changed_at_the_start() {
        for (known, how) in [
            (false, "volume"),
            (true, "volume"),
            (false, "link"),
            (true, "put back"),
            (false, "put back"),
        ] {
            for at in ["it is written down", "its file is deleted"] {
                let home = tempfile::tempdir().unwrap();
                with_a_file(home.path(), 30).await;
                let (volume, away) = (home.path().join("volume"), home.path().join("away"));
                std::fs::create_dir(&volume).unwrap();
                let file = volume.join("rooms.db");
                std::fs::rename(home.path().join("rooms.db"), &file).unwrap();
                let old = std::fs::read(&file).unwrap();
                let store = home.path().join("store");
                let path = if how == "link" {
                    #[cfg(unix)]
                    std::os::unix::fs::symlink(&file, home.path().join("rooms.db")).unwrap();
                    home.path().join("rooms.db")
                } else {
                    file.clone()
                };
                if known {
                    drop(open(&on_ceg(&store).await, &path).await);
                }
                let ended = Command::new(std::env::current_exe().unwrap())
                    .args(["--ignored", "--exact", "in_the_store::r4_child_path"])
                    .env("CIRIS_SEALED_CHILD", home.path())
                    .env("CIRIS_SEALED_PATH", &path)
                    .env("CIRIS_MOVE_DIES_AT", at)
                    .output()
                    .unwrap();
                assert!(!ended.status.success());
                let what = format!("{how}, known {known}, {at}");
                if how == "put back" {
                    std::fs::write(&file, &old).unwrap();
                } else {
                    std::fs::rename(&volume, &away).unwrap();
                }
                let engine = on_ceg(&store).await;
                println!(
                    "OUTD {what}: at the start: {:?}, stores {:?}",
                    unfinished(&engine),
                    stores(&engine).await
                );
                if how != "put back" {
                    std::fs::rename(&away, &volume).unwrap();
                }
                println!(
                    "OUTD {what}: files {:?}, link {}",
                    files_of(&volume),
                    path.is_symlink()
                );
                println!("OUTD {what}: open: {}", says_open(&engine, &path).await);
                println!(
                    "OUTD {what}: open the file: {}",
                    says_open(&engine, &file).await
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "a child of another test"]
    async fn r4_child_path() {
        let Ok(home) = std::env::var("CIRIS_SEALED_CHILD") else {
            return;
        };
        let engine = on_ceg(Path::new(&home).join("store")).await;
        let path = std::env::var("CIRIS_SEALED_PATH").unwrap();
        _ = engine.delete_mls_state(path).await.unwrap();
    }

    /// The store alone has moved, a deletion is open, and another file OF THE SAME LENGTH lies to it as the deleted one did.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4e_another_file_of_the_same_length() {
        for emptied in [false, true] {
            for at in ["it is written down", "its file is deleted"] {
                let home = tempfile::tempdir().unwrap();
                let (a, b) = (home.path().join("a"), home.path().join("b"));
                with_a_file(&a, 30).await;
                with_a_file(&b, 30).await;
                if emptied {
                    drop(open(&on_ceg(a.join("store")).await, &a.join("rooms.db")).await);
                    drop(open(&on_ceg(b.join("store")).await, &b.join("rooms.db")).await);
                }
                println!(
                    "OUTE {emptied}, {at}: a {:?}, b {:?}",
                    files_of(&a),
                    files_of(&b)
                );
                assert!(!deletes_to_its_end(&a, at));
                std::fs::rename(b.join("store"), b.join("its own")).unwrap();
                std::fs::rename(a.join("store"), b.join("store")).unwrap();
                let engine = on_ceg(b.join("store")).await;
                println!(
                    "OUTE {emptied}, {at}: a {:?}, b {:?}, {:?}, stores {:?}",
                    files_of(&a),
                    files_of(&b),
                    unfinished(&engine),
                    stores(&engine).await
                );
            }
        }
    }

    /// Is the path to be read in the store's files: while it lasts, behind its end, behind a new start, and behind the upkeep?
    #[tokio::test(flavor = "multi_thread")]
    async fn r4f_the_path_in_clear() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let store = home.path().join("store");
        let in_clear = || {
            let all = bytes_in(&store)
                .into_iter()
                .filter(|(_, b)| has(b, b"rooms.db"));
            all.map(|(n, _)| n).collect::<Vec<_>>()
        };
        println!("OUTF before: {:?}", in_clear());
        drop(open(&on_ceg(&store).await, &home.path().join("rooms.db")).await);
        println!("OUTF taken over: {:?}", in_clear());
        assert!(!deletes_to_its_end(home.path(), "its file is deleted"));
        println!("OUTF cut off: {:?}", in_clear());
        let engine = on_ceg(&store).await;
        println!("OUTF ended: {:?}, {:?}", in_clear(), unfinished(&engine));
        drop(engine);
        let engine = on_ceg(&store).await;
        for _ in 0..3 {
            _ = ciris_persist::maintenance::MaintenanceService::maintain(&engine.maintenance())
                .await;
        }
        println!("OUTF behind a start and the upkeep: {:?}", in_clear());
        let kv = open(&engine, &home.path().join("new.db")).await;
        for n in 0..3_000_u32 {
            kv.put("one", &(n % 50).to_be_bytes(), &[7; 2_000])
                .await
                .unwrap();
        }
        for _ in 0..3 {
            _ = ciris_persist::maintenance::MaintenanceService::maintain(&engine.maintenance())
                .await;
        }
        println!("OUTF behind 6 MB more and the upkeep: {:?}", in_clear());
    }

    /// What may be at the path at the first open of an update.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4g_the_first_open() {
        let sql = |path: &Path, text: &str| {
            let c = Connection::open(path).unwrap();
            c.execute_batch(text).unwrap();
        };
        for how in [
            "nothing in it",
            "one zero",
            "a head of ours and no table",
            "user_version alone",
            "write-ahead mode and no table",
            "the table and no pair",
            "the table of another shape",
            "a table of the host and the pairs",
            "a table of the host",
            "ours by name: moved_zeros",
            "somebody's with our word in its first page",
            "a text",
            "the pairs under another master",
        ] {
            let home = tempfile::tempdir().unwrap();
            let engine = on_ceg(home.path().join("store")).await;
            let dir = home.path().join("files");
            std::fs::create_dir(&dir).unwrap();
            let path = dir.join("mls-state.kv");
            let row = master(&engine).await;
            match how {
                "nothing in it" => std::fs::write(&path, b"").unwrap(),
                "one zero" => std::fs::write(&path, [0]).unwrap(),
                "a head of ours and no table" => sql(&path, "CREATE TABLE encrypted_kv (a); DROP TABLE encrypted_kv"),
                "user_version alone" => sql(&path, "PRAGMA user_version = 3"),
                "write-ahead mode and no table" => sql(&path, "PRAGMA journal_mode = WAL"),
                "the table and no pair" => sql(&path, "CREATE TABLE encrypted_kv (ns_blind BLOB NOT NULL, key_blind BLOB NOT NULL, nonce BLOB NOT NULL, value_ct BLOB NOT NULL, key_nonce BLOB NOT NULL, key_ct BLOB NOT NULL, PRIMARY KEY (ns_blind, key_blind))"),
                "the table of another shape" => sql(&path, "CREATE TABLE encrypted_kv (k, v); INSERT INTO encrypted_kv VALUES (1, 2)"),
                "a table of the host and the pairs" => {
                    fill(&open(&on_sqlite(&row).await, &path).await, 9).await;
                    sql(&path, "CREATE TABLE letters (a); INSERT INTO letters VALUES (1)");
                }
                "a table of the host" => sql(&path, "CREATE TABLE letters (a); INSERT INTO letters VALUES (1)"),
                "ours by name: moved_zeros" => sql(&path, "CREATE TABLE moved_zeros (a); INSERT INTO moved_zeros VALUES (1)"),
                "somebody's with our word in its first page" => sql(&path, "CREATE TABLE my_encrypted_kv (a); INSERT INTO my_encrypted_kv VALUES (1)"),
                "a text" => std::fs::write(&path, b"a letter").unwrap(),
                _ => fill(&open(&on_sqlite(&a_master()).await, &path).await, 9).await,
            }
            let before = bytes_in(&dir);
            for n in 0..2 {
                println!("OUTG {how}, open {n}: {}", says_open(&engine, &path).await);
                println!(
                    "OUTG {how}, open {n}: {:?}",
                    changed(&before, &bytes_in(&dir))
                );
            }
            println!(
                "OUTG {how}: delete: {:?}, {:?}",
                engine.delete_mls_state(&path).await,
                files_of(&dir)
            );
            std::fs::write(&path, b"").unwrap();
            let fresh = on_ceg(home.path().join("store2")).await;
            std::fs::remove_file(&path).unwrap();
            for (n, b) in &before {
                std::fs::write(dir.join(n), b).unwrap();
            }
            println!(
                "OUTG {how}: delete before any open: {:?}, {:?}",
                fresh.delete_mls_state(&path).await,
                changed(&before, &bytes_in(&dir))
            );
        }
    }

    /// Cut off, and the start that goes on is cut off at each of its own steps.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4h_cut_off_twice() {
        let first = tempfile::tempdir().unwrap();
        with_a_file(first.path(), 60).await;
        {
            let engine = on_ceg(first.path().join("store")).await;
            fill(&open(&engine, &first.path().join("calls.db")).await, 9).await;
        }
        for known in [false, true] {
            if known {
                drop(
                    open(
                        &on_ceg(first.path().join("store")).await,
                        &first.path().join("rooms.db"),
                    )
                    .await,
                );
            }
            let (mut n, mut bad) = (0, 0);
            for one in [
                "it is written down",
                "a file is synced",
                "a file is gone",
                "its file is deleted",
            ] {
                for cut in 1..60 {
                    // always at one place, as a start on the same device finds it
                    let left = tempfile::tempdir().unwrap();
                    copy_folder(first.path(), left.path());
                    assert!(!deletes_to_its_end(left.path(), one));
                    let done = comes_to_its_end(left.path(), &cut.to_string());
                    let engine = on_ceg(left.path().join("store")).await;
                    n += 1;
                    let files = files_of(left.path());
                    let calls = all(&open(&engine, &left.path().join("calls.db")).await)
                        .await
                        .len();
                    let rooms = says_open(&engine, &left.path().join("rooms.db")).await;
                    if calls != 9
                        || !files.is_empty()
                        || !rooms.contains("0 pairs")
                        || !unfinished(&engine).is_empty()
                    {
                        bad += 1;
                        println!("OUTH {known}, {one}, {cut}: {files:?}, calls {calls}, rooms {rooms}, {:?}", unfinished(&engine));
                    }
                    if done {
                        break;
                    }
                }
            }
            println!("OUTH known {known}: {n} places, {bad} not as they should be");
        }
    }

    /// How long a start and an open of another path wait where deletions are held up.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4i_held_up() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let store = home.path().join("store");
        let paths: Vec<PathBuf> = (0..5)
            .map(|n| home.path().join(format!("{n}.db")))
            .collect();
        for p in &paths {
            std::fs::copy(home.path().join("rooms.db"), p).unwrap();
            let ended = Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "in_the_store::r4_child_path"])
                .env("CIRIS_SEALED_CHILD", home.path())
                .env("CIRIS_SEALED_PATH", p)
                .env("CIRIS_MOVE_DIES_AT", "it is written down")
                .output()
                .unwrap();
            println!(
                "OUTI ended {}, {:?}",
                ended.status.success(),
                files_of(home.path()).len()
            );
        }
        // those that a later child finished are made again and held: each is only one deletion at a time here
        let held: Vec<Connection> = paths
            .iter()
            .filter(|p| p.exists())
            .map(|p| {
                let c = Connection::open(p).unwrap();
                c.execute_batch("BEGIN IMMEDIATE").unwrap();
                c
            })
            .collect();
        let begun = std::time::Instant::now();
        let engine = on_ceg(&store).await;
        println!(
            "OUTI {} held: the start took {:?}, {:?}",
            held.len(),
            begun.elapsed(),
            unfinished(&engine)
        );
        let begun = std::time::Instant::now();
        println!(
            "OUTI another path: {} in {:?}",
            says_open(&engine, &home.path().join("x.db")).await,
            begun.elapsed()
        );
    }

    /// A file that 63.11.0 itself has made, with its master in a main store that is moved.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4j_a_file_of_63_11() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD;
        for (name, text) in [("full", OLD_FULL), ("unused", OLD_UNUSED)] {
            let home = tempfile::tempdir().unwrap();
            let (main, path) = (
                home.path().join("main.db"),
                home.path().join("mls-state.kv"),
            );
            std::fs::write(&path, b64.decode(text).unwrap()).unwrap();
            {
                let b = SqliteBackend::open(main.display().to_string())
                    .await
                    .unwrap();
                b.run_migrations().await.unwrap();
                let row = a_master();
                let key = row.master_key_b64.as_ref().map(|k| k.to_string());
                b.conn_handle()
                    .lock()
                    .execute(
                        "INSERT INTO federation_content_master (id, key_kind, master_key_b64, descriptor) VALUES (0, ?1, ?2, ?3)",
                        rusqlite::params![row.key_kind, key, row.descriptor],
                    )
                    .unwrap();
            }
            let moved = move_store(&main, &How::default(), &mut |_| ControlFlow::Continue(()));
            let Ok(Outcome::New { folder, .. }) = moved else {
                panic!("{moved:?}")
            };
            for n in 0..3 {
                let engine = on_ceg(&folder).await;
                let kv = open(&engine, &path).await;
                let pairs = all(&kv).await;
                let n_all = if name == "full" { 60 } else { 0 };
                let mut right = 0;
                for n in 0..n_all {
                    let ns = ["mls/one/group_state", "mls/two/group_state", "sessions"][n % 3];
                    let want =
                        (n % 10 != 0).then(|| format!("value {n} ").repeat(n + 1).into_bytes());
                    right += usize::from(
                        kv.get(ns, format!("key {n}").as_bytes()).await.unwrap() == want,
                    );
                }
                println!(
                    "OUTJ {name}, open {n}: {} pairs, {right} of {n_all} as they were, file {}",
                    pairs.len(),
                    bytes_of(&path, "").len()
                );
                assert!(right == n_all && pairs.len() == n_all * 9 / 10);
            }
        }
    }

    /// Two stores with one number: a volume that keeps no syncs leaves a marked file full, and two copies of it are opened after the store is deleted.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4k_one_number_twice() {
        let home = tempfile::tempdir().unwrap();
        let (_, pairs) = with_a_file(home.path(), 30).await;
        assert!(!comes_to_its_end(home.path(), "it is told"));
        let (a, x, y) = (
            home.path().join("rooms.db"),
            home.path().join("x.db"),
            home.path().join("y.db"),
        );
        std::fs::copy(&a, &x).unwrap();
        std::fs::copy(&a, &y).unwrap();
        let engine = on_ceg(home.path().join("store")).await;
        println!("OUTK deleted a: {:?}", engine.delete_mls_state(&a).await);
        for p in [&x, &y] {
            println!(
                "OUTK open: {}, {} there",
                says_open(&engine, p).await,
                pairs.len()
            );
        }
        println!("OUTK stores {:?}", stores(&engine).await);
        println!("OUTK deleted x: {:?}", engine.delete_mls_state(&x).await);
        println!("OUTK y: {}", says_open(&engine, &y).await);
        println!("OUTK x: {}", says_open(&engine, &x).await);
    }

    /// The path in clear behind a deletion that nobody cut off, in the same process; and the whole path while it lasts.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4l_the_path_in_clear_of_a_whole_deletion() {
        for known in [false, true] {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let (store, path) = (home.path().join("store"), home.path().join("rooms.db"));
            let engine = on_ceg(&store).await;
            if known {
                drop(open(&engine, &path).await);
            }
            let in_clear = || {
                let all = bytes_in(&store)
                    .into_iter()
                    .filter(|(_, b)| has(b, b"rooms.db"));
                all.map(|(n, b)| (n, b.windows(8).filter(|w| w == b"rooms.db").count()))
                    .collect::<Vec<_>>()
            };
            println!(
                "OUTL known {known}: {:?}",
                engine.delete_mls_state(&path).await
            );
            println!("OUTL known {known}: behind it: {:?}", in_clear());
            fill(&open(&engine, &home.path().join("new.db")).await, 9).await;
            println!("OUTL known {known}: behind nine puts: {:?}", in_clear());
            for _ in 0..2 {
                _ = ciris_persist::maintenance::MaintenanceService::maintain(&engine.maintenance())
                    .await;
            }
            println!("OUTL known {known}: behind the upkeep: {:?}", in_clear());
            drop(engine);
            drop(on_ceg(&store).await);
            println!("OUTL known {known}: behind a start: {:?}", in_clear());
        }
    }

    /// As r4e, and the folder that the store came from is gone.
    #[tokio::test(flavor = "multi_thread")]
    async fn r4m_the_same_and_the_old_folder_is_gone() {
        let home = tempfile::tempdir().unwrap();
        let (a, b) = (home.path().join("a"), home.path().join("b"));
        with_a_file(&a, 30).await;
        let (row, pairs) = with_a_file(&b, 30).await;
        assert!(!deletes_to_its_end(&a, "its file is deleted"));
        std::fs::remove_dir_all(b.join("store")).unwrap();
        std::fs::rename(a.join("store"), b.join("store")).unwrap();
        let engine = on_ceg(b.join("store")).await;
        println!("OUTM b {:?}, {:?}", files_of(&b), unfinished(&engine));
        if b.join("rooms.db").exists() {
            let n = all(&open(&on_sqlite(&row).await, &b.join("rooms.db")).await).await;
            println!("OUTM as before: {}", n == pairs);
        }
    }

    fn child_at(home: &Path, path: &Path, step: &str) -> bool {
        let ended = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "in_the_store::r4_child_path"])
            .env("CIRIS_SEALED_CHILD", home)
            .env("CIRIS_SEALED_PATH", path)
            .env("CIRIS_MOVE_DIES_AT", step)
            .output()
            .unwrap();
        assert!(
            !String::from_utf8_lossy(&ended.stdout).contains("FAILED"),
            "{ended:?}"
        );
        ended.status.success()
    }

    const CUTS: [&str; 6] = [
        "it is written down",
        "a file has its sign",
        "a part of a file is zeros",
        "a file is gone",
        "its file is deleted",
        "it is written down that its file is gone",
    ];

    /// The volume is missing at the start, and its mount point is there and empty.
    #[tokio::test(flavor = "multi_thread")]
    async fn r5a_an_empty_mount_point() {
        for at in CUTS {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let (volume, away) = (home.path().join("volume"), home.path().join("away"));
            std::fs::create_dir(&volume).unwrap();
            let file = volume.join("rooms.db");
            std::fs::rename(home.path().join("rooms.db"), &file).unwrap();
            assert!(!child_at(home.path(), &file, at));
            std::fs::rename(&volume, &away).unwrap();
            std::fs::create_dir(&volume).unwrap();
            let engine = on_ceg(home.path().join("store")).await;
            println!("OUTa5 {at}: start: {:?}", unfinished(&engine));
            std::fs::remove_dir(&volume).unwrap();
            std::fs::rename(&away, &volume).unwrap();
            println!(
                "OUTa5 {at}: files {:?}, open: {}",
                files_of(&volume),
                says_open(&engine, &file).await
            );
        }
    }

    /// The store alone has moved to where another file lies. What the host can do, by each path, and where the old place is there, gone, or comes back later.
    #[tokio::test(flavor = "multi_thread")]
    async fn r5b_the_store_alone_has_moved() {
        for old in ["is there", "is gone", "comes back"] {
            for order in ["old", "new"] {
                let home = tempfile::tempdir().unwrap();
                let (a, b, away) = (
                    home.path().join("a"),
                    home.path().join("b"),
                    home.path().join("away"),
                );
                with_a_file(&a, 30).await;
                let (row, pairs) = with_a_file(&b, 30).await;
                assert!(!deletes_to_its_end(&a, "it is written down"));
                std::fs::remove_dir_all(b.join("store")).unwrap();
                std::fs::rename(a.join("store"), b.join("store")).unwrap();
                match old {
                    "is gone" => std::fs::remove_dir_all(&a).unwrap(),
                    "comes back" => std::fs::rename(&a, &away).unwrap(),
                    _ => {}
                }
                let what = format!("old place {old}, order {order}");
                let engine = on_ceg(b.join("store")).await;
                println!(
                    "OUTb5 {what}: start {:?}, b {:?}",
                    unfinished(&engine),
                    files_of(&b)
                );
                println!(
                    "OUTb5 {what}: open b: {}",
                    says_open(&engine, &b.join("rooms.db")).await
                );
                println!(
                    "OUTb5 {what}: open another: {}",
                    says_open(&engine, &b.join("other.db")).await
                );
                let path = if order == "old" {
                    a.join("rooms.db")
                } else {
                    b.join("rooms.db")
                };
                println!(
                    "OUTb5 {what}: {:?}, {:?}",
                    engine.delete_mls_state(&path).await,
                    unfinished(&engine)
                );
                if old == "comes back" {
                    std::fs::rename(&away, &a).unwrap();
                }
                println!(
                    "OUTb5 {what}: a {:?}",
                    if a.exists() { files_of(&a) } else { vec![] }
                );
                if b.join("rooms.db").exists() {
                    let n = all(&open(&on_sqlite(&row).await, &b.join("rooms.db")).await).await;
                    println!("OUTb5 {what}: b as before {}", n == pairs);
                } else {
                    println!("OUTb5 {what}: b is gone");
                }
                if a.join("rooms.db").exists() {
                    println!(
                        "OUTb5 {what}: open a: {}",
                        says_open(&engine, &a.join("rooms.db")).await
                    );
                }
            }
        }
    }

    /// The whole folder of the app has moved after each step.
    #[tokio::test(flavor = "multi_thread")]
    async fn r5c_all_has_moved_at_each_step() {
        for known in [false, true] {
            let first = tempfile::tempdir().unwrap();
            with_a_file(first.path(), 30).await;
            if known {
                drop(
                    open(
                        &on_ceg(first.path().join("store")).await,
                        &first.path().join("rooms.db"),
                    )
                    .await,
                );
            }
            for cut in 2..60 {
                let home = tempfile::tempdir().unwrap();
                let (a, b) = (home.path().join("a"), home.path().join("b"));
                copy_folder(first.path(), &a);
                if deletes_to_its_end(&a, &cut.to_string()) {
                    break;
                }
                let had = files_of(&a);
                std::fs::rename(&a, &b).unwrap();
                let engine = on_ceg(b.join("store")).await;
                let path = b.join("rooms.db");
                let start = unfinished(&engine);
                println!(
                    "OUTc5 {known} {cut}: had {had:?}, start {start:?}, now {:?}, open {}",
                    files_of(&b),
                    says_open(&engine, &path).await
                );
                if !start.is_empty() {
                    println!(
                        "OUTc5 {known} {cut}: order {:?}, {:?}, open {}",
                        engine.delete_mls_state(&path).await,
                        unfinished(&engine),
                        says_open(&engine, &path).await
                    );
                }
            }
        }
    }

    /// The record is gone while a handle is open, and the host does what the table says for the error that a put gives.
    #[tokio::test(flavor = "multi_thread")]
    async fn r5d_a_put_where_the_record_is_lost() {
        for gone in [false, true] {
            for drops in [false, true] {
                let home = tempfile::tempdir().unwrap();
                let engine = on_ceg(home.path().join("store")).await;
                let path = home.path().join("rooms.db");
                let kv = open(&engine, &path).await;
                fill(&kv, 9).await;
                lose_records(&engine, &[], gone).await;
                println!(
                    "OUTd5 gone {gone}: put {:?}, list {:?}",
                    kv.put("one", b"a", b"1").await,
                    kv.scan("sessions", b"").await.map(|l| l.len())
                );
                if drops {
                    drop(kv);
                }
                println!(
                    "OUTd5 gone {gone}, handle closed first {drops}: open: {}",
                    says_open(&engine, &path).await
                );
                println!(
                    "OUTd5 gone {gone}, handle closed first {drops}: {:?}, open: {}",
                    engine.delete_unnamed_mls_states().await,
                    says_open(&engine, &path).await
                );
            }
        }
    }

    /// A handle stays open over a deletion, and everything else goes on. Does its record come back?
    #[tokio::test(flavor = "multi_thread")]
    async fn r5e_an_old_handle_and_the_records() {
        let home = tempfile::tempdir().unwrap();
        with_a_file(home.path(), 30).await;
        let engine = on_ceg(home.path().join("store")).await;
        let (path, other) = (home.path().join("rooms.db"), home.path().join("other.db"));
        let old = open(&engine, &path).await;
        lose_records(&engine, &[], true).await;
        println!(
            "OUTe5 delete with a handle and no record: {:?}",
            engine.delete_mls_state(&path).await
        );
        println!(
            "OUTe5 stores {:?}, listed {}",
            stores(&engine).await,
            listed(&engine).await.len()
        );
        put1(&engine, &path, b"new").await;
        for _ in 0..2 {
            put1(&engine, &other, b"other").await;
            _ = engine.delete_mls_state(home.path().join("never.db")).await;
            println!(
                "OUTe5 unnamed {:?}",
                engine.delete_unnamed_mls_states().await
            );
        }
        println!(
            "OUTe5 the old handle: {:?}, {:?}",
            old.get("one", b"a").await,
            old.put("one", b"a", b"x").await
        );
        println!(
            "OUTe5 stores {:?}, listed {}",
            stores(&engine).await,
            listed(&engine).await.len()
        );
        println!("OUTe5 path: {}", says_open(&engine, &path).await);
        // a second store comes to the way of a live one
        let third = home.path().join("third.db");
        let kv = open(&engine, &third).await;
        kv.put("one", b"a", b"third").await.unwrap();
        lose_records(&engine, &[], false).await;
        println!(
            "OUTe5 path, record lost, its handle closed: {}",
            says_open(&engine, &path).await
        );
        println!(
            "OUTe5 third, its handle open: {}",
            says_open(&engine, &third).await
        );
    }

    /// Ways to an older state.
    #[tokio::test(flavor = "multi_thread")]
    async fn r5f_older_states() {
        let older = |kv: XChaChaKvStore| async move { kv.put("one", b"a", b"OLD").await.unwrap() };
        for how in [
            "an old file is put back beside the store",
            "an old file is put back after the deletion",
            "an older file while it is copied",
            "an older store folder beside the newer emptied file",
            "a new store beside a marked file that was not emptied",
            "an older store beside a marked file that was not emptied",
            "both copied by hand",
            "a store file older than the emptied file, before the move",
        ] {
            let home = tempfile::tempdir().unwrap();
            let (row, _) = with_a_file(home.path(), 300).await;
            let (store, path, kept) = (
                home.path().join("store"),
                home.path().join("rooms.db"),
                home.path().join("kept"),
            );
            older(open(&on_sqlite(&row).await, &path).await).await;
            std::fs::create_dir(&kept).unwrap();
            let save = |name: &str| {
                _ = std::fs::remove_dir_all(kept.join("store"));
                copy_folder(&store, &kept.join("store"));
                std::fs::copy(&path, kept.join(name)).unwrap();
            };
            let back = || {
                std::fs::remove_dir_all(&store).unwrap();
                copy_folder(&kept.join("store"), &store);
            };
            match how {
                "an older file while it is copied" => {
                    save("old");
                    open(&on_sqlite(&row).await, &path)
                        .await
                        .put("one", b"a", b"NEW")
                        .await
                        .unwrap();
                    assert!(!comes_to_its_end(home.path(), "some are copied"));
                    std::fs::copy(kept.join("old"), &path).unwrap();
                }
                "an old file is put back beside the store"
                | "an old file is put back after the deletion"
                | "a store file older than the emptied file, before the move" => {
                    save("old");
                    let engine = on_ceg(&store).await;
                    put1(&engine, &path, b"NEW").await;
                    if how.contains("deletion") {
                        println!("OUTf5 {how}: {:?}", engine.delete_mls_state(&path).await);
                    }
                    drop(engine);
                    if how.contains("before the move") {
                        back();
                    } else {
                        std::fs::copy(kept.join("old"), &path).unwrap();
                    }
                }
                "an older store folder beside the newer emptied file" | "both copied by hand" => {
                    drop(open(&on_ceg(&store).await, &path).await);
                    save("emptied");
                    put1(&on_ceg(&store).await, &path, b"NEW").await;
                    back();
                }
                _ => {
                    save("old");
                    assert!(!comes_to_its_end(home.path(), "it is told"));
                    let marked = std::fs::read(&path).unwrap();
                    put1(&on_ceg(&store).await, &path, b"NEW").await;
                    // as where somebody held it, or the volume keeps no syncs
                    std::fs::write(&path, marked).unwrap();
                    if how.starts_with("a new") {
                        std::fs::remove_dir_all(&store).unwrap();
                        let engine = on_ceg(&store).await;
                        println!(
                            "OUTf5 {how}, another master: {}",
                            says_open(&engine, &path).await
                        );
                    }
                    back();
                }
            }
            let engine = on_ceg(&store).await;
            println!("OUTf5 {how}: {}", says_open(&engine, &path).await);
        }
    }

    const OLD_FULL: &str = "U1FMaXRlIGZvcm1hdCAzABAAAQEAQCAgAAAARAAAAAwAAAAAAAAAAAAAAAEAAAAEAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABEAC56cQ0P+AACDsQADsQPvwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgXgBBxclJQGDM3RhYmxlZW5jcnlwdGVkX2t2ZW5jcnlwdGVkX2t2AkNSRUFURSBUQUJMRSBlbmNyeXB0ZWRfa3YgKG5zX2JsaW5kICBCTE9CIE5PVCBOVUxMLCBrZXlfYmxpbmQgQkxPQiBOT1QgTlVMTCwgbm9uY2UgICAgIEJMT0IgTk9UIE5VTEwsIHZhbHVlX2N0ICBCTE9CIE5PVCBOVUxMLCBrZXlfbm9uY2UgQkxPQiBOT1QgTlVMTCwga2V5X2N0ICAgIEJMT0IgTk9UIE5VTEwsIFBSSU1BUlkgS0VZIChuc19ibGluZCwga2V5X2JsaW5kKSk3AgYXSyUBAGluZGV4c3FsaXRlX2F1dG9pbmRleF9lbmNyeXB0ZWRfa3ZfMWVuY3J5cHRlZF9rdgMAAAAIAAAAAAUAAAAGD+IAAAAADA/7D/YP8Q/sD+cP4gAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAJOAAAAAgyAAAABywAAAAGJQAAAAUcAAAABBECAAAAAQ+2AAAAAAsPtgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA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";

    const OLD_UNUSED: &str = "U1FMaXRlIGZvcm1hdCAzABAAAQEAQCAgAAAAAgAAAAMAAAAAAAAAAAAAAAEAAAAEAAAAAAAAAAAAAAABAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACAC56cQ0P+AACDsQADsQPvwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAgXgBBxclJQGDM3RhYmxlZW5jcnlwdGVkX2t2ZW5jcnlwdGVkX2t2AkNSRUFURSBUQUJMRSBlbmNyeXB0ZWRfa3YgKG5zX2JsaW5kICBCTE9CIE5PVCBOVUxMLCBrZXlfYmxpbmQgQkxPQiBOT1QgTlVMTCwgbm9uY2UgICAgIEJMT0IgTk9UIE5VTEwsIHZhbHVlX2N0ICBCTE9CIE5PVCBOVUxMLCBrZXlfbm9uY2UgQkxPQiBOT1QgTlVMTCwga2V5X2N0ICAgIEJMT0IgTk9UIE5VTEwsIFBSSU1BUlkgS0VZIChuc19ibGluZCwga2V5X2JsaW5kKSk3AgYXSyUBAGluZGV4c3FsaXRlX2F1dG9pbmRleF9lbmNyeXB0ZWRfa3ZfMWVuY3J5cHRlZF9rdgMAAAAIAAAAAA0AAAABDzgADzgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAARARMTAljaXJpcy1wZXJzaXN0L2VuYy1rdi92ZXJpZi9ucy92MWNpcmlzLXBlcnNpc3QvZW5jLWt2L3ZlcmlmL2tleS8x";
}
