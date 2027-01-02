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
        if std::env::var_os("CIRIS_SEALED_JUDGE").is_some() {
            assert!(engine.copy_was_judged().await.unwrap());
        } else if std::env::var_os("CIRIS_SEALED_DELETE").is_some() {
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
                let done = engine.delete_unnamed_mls_states().await.unwrap();
                // each with the pair that tells its key
                let (stores, pairs) = (many as u64, many as u64 * 4);
                assert_eq!((done.stores, done.pairs), (stores, pairs), "{what}");
                assert_eq!(without_a_name(&engine), 0, "{what}");
                let done = engine.delete_unnamed_mls_states().await.unwrap();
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
                let done = engine.delete_unnamed_mls_states().await.unwrap();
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
            let done = engine.delete_unnamed_mls_states().await.unwrap();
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
        let done = engine.delete_unnamed_mls_states().await.unwrap();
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
                    let done = engine.delete_unnamed_mls_states().await.unwrap();
                    assert_eq!((done.stores, done.pairs), (1, 10), "{what}");
                    assert!(all(&second).await == pairs, "{what}");
                    drop(second);
                    // and nobody has it open now
                    lose_records(&engine, &[], gone).await;
                    let done = engine.delete_unnamed_mls_states().await.unwrap();
                    assert_eq!((done.stores, done.pairs), (1, 31), "{what}");
                    continue;
                }
                lose_records(&engine, &[], gone).await;
                match how {
                    "the door" => {
                        let done = engine.delete_unnamed_mls_states().await.unwrap();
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

    /// The store is taken away, and this copy is in its place.
    fn put_back(home: &Path, copy: &str) {
        let store = home.join("store");
        std::fs::rename(&store, home.join(format!("newer than {copy}"))).unwrap();
        std::fs::rename(home.join(copy), &store).unwrap();
    }

    /// How many states came with the copy and are held, how many were deleted, and whether it is judged.
    fn of_the_copy(engine: &Engine) -> (u64, u64, bool) {
        let from = engine.store_news().unwrap().from_a_copy;
        let from = from.expect("it came from a copy");
        (from.room_states_held, from.room_states_deleted, from.judged)
    }

    async fn is_held(engine: &Engine, path: &Path) {
        let said = why(engine, path).await;
        let words = ["sealed_store_of_a_copy", "copy_was_judged"];
        assert!(words.iter().all(|word| said.contains(word)), "{said}");
    }

    /// The host's word about the copy, in a process that ends at this step.
    fn judges_to_its_end(home: &Path, step: &str) -> bool {
        let ended = a_child(home)
            .env("CIRIS_SEALED_JUDGE", "1")
            .env("CIRIS_MOVE_DIES_AT", step)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ended.stdout).into_owned();
        assert!(!said.contains("FAILED"), "{step}: {said}");
        ended.status.success()
    }

    /// **A copy of the main store has these keys too, in an older state, and that one does not open**: not at the first start and not later, until the host has judged the copy. Then they are
    /// gone, each path begins anew, and the news say how many it were. What was made since the start stays all the time. The host's word is cut off at each of its steps.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_states_of_a_copy_do_not_open_and_go_when_it_is_judged() {
        for cut in [
            "",
            "what came with the copy is found",
            "what came with the copy is deleted",
        ] {
            let home = tempfile::tempdir().unwrap();
            with_a_file(home.path(), 30).await;
            let store = home.path().join("store");
            let path = |name: &str| home.path().join(name);
            std::fs::copy(path("rooms.db"), path("moved later.db")).unwrap();
            let engine = on_ceg(&store).await;
            // one whose record is lost, one from a file, one that began here
            fill(&open(&engine, &path("lost.db")).await, 3).await;
            lose_records(&engine, &[], false).await;
            let kv = open(&engine, &path("rooms.db")).await;
            _ = engine.delete_mls_state(path("calls.db")).await.unwrap();
            fill(&open(&engine, &path("calls.db")).await, 9).await;
            engine.copy_store(path("copy")).await.unwrap().unwrap();
            kv.put(SPACES[0], b"later", b"1").await.unwrap();
            drop(open(&engine, &path("moved later.db")).await);
            drop((kv, engine));
            put_back(home.path(), "copy");

            for start in 0..2 {
                let engine = on_ceg(&store).await;
                assert_eq!(of_the_copy(&engine), (3, 0, false), "start {start}");
                let before = bytes_in(home.path());
                for name in ["rooms.db", "calls.db", "rooms.db"] {
                    is_held(&engine, &path(name)).await;
                }
                assert!(bytes_in(home.path()) == before);
                let many = ceg(&engine).for_tests().fact_keys("SEALED_PAIRS").await;
                assert!(many.unwrap().len() >= 31 + 10 + 4);
                // a new path cannot be told from the one whose record is lost
                if start == 0 {
                    _ = engine.delete_mls_state(path("new.db")).await.unwrap();
                }
                let new = open(&engine, &path("new.db")).await;
                assert_eq!(all(&new).await.len(), start * 7);
                fill(&new, 7).await;
            }

            if !cut.is_empty() {
                assert!(!judges_to_its_end(home.path(), cut));
            }
            let engine = on_ceg(&store).await;
            let is_done = cut == "what came with the copy is deleted";
            if is_done {
                assert_eq!(of_the_copy(&engine), (0, 3, true), "the start ends it");
            } else {
                assert_eq!(of_the_copy(&engine), (3, 0, false), "{cut}");
                is_held(&engine, &path("rooms.db")).await;
            }
            assert_eq!(engine.copy_was_judged().await.unwrap(), !is_done);
            assert!(!engine.copy_was_judged().await.unwrap());
            assert_eq!(of_the_copy(&engine), (0, 3, true), "{cut}");
            let t = ceg(&engine).for_tests();
            let many = t.fact_keys("SEALED_PAIRS").await.unwrap().len();
            assert_eq!(many, 8, "the new one's");
            assert_eq!(without_a_name(&engine), 0);
            // where the emptied file is only its path says
            assert!(path("rooms.db").exists());
            assert_eq!(being_deleted(&engine), 1);
            for name in ["rooms.db", "calls.db", "lost.db"] {
                assert!(all(&open(&engine, &path(name)).await).await.is_empty());
                assert!(!path(name).exists());
            }
            assert_eq!(being_deleted(&engine), 0);
            let said = why(&engine, &path("moved later.db")).await;
            assert!(said.contains("sealed_store_gone"), "{said}");
            let new = open(&engine, &path("new.db")).await;
            assert_eq!(all(&new).await.len(), 7);
            new.put("one", b"a", b"1").await.unwrap();
            fill(&open(&engine, &path("rooms.db")).await, 5).await;
            drop((new, engine));
            let engine = on_ceg(&store).await;
            assert_eq!(of_the_copy(&engine), (0, 3, true));
            let news = engine.store_news().unwrap();
            assert!(news.is_well(), "{news:?}");
            assert_eq!(all(&open(&engine, &path("rooms.db")).await).await.len(), 5);
        }
    }

    /// The first start on a copy that had no state: what begins behind it is no older state, at no later start. And the first start is cut off when it has written down what came.
    #[tokio::test(flavor = "multi_thread")]
    async fn what_begins_on_a_copy_is_not_of_the_copy() {
        let home = tempfile::tempdir().unwrap();
        let (store, path) = (home.path().join("store"), home.path().join("rooms.db"));
        let engine = on_ceg(&store).await;
        engine.copy_store(home.path().join("a")).await.unwrap();
        drop(engine);
        put_back(home.path(), "a");
        let engine = on_ceg(&store).await;
        fill(&open(&engine, &path).await, 5).await;
        drop(engine);
        let engine = on_ceg(&store).await;
        assert_eq!(all(&open(&engine, &path).await).await.len(), 5);
        assert_eq!(of_the_copy(&engine), (0, 0, false));
        // a copy of this one: now it is an older state. The host's word about the first copy says nothing of the second
        for (copy, is_judged) in [("b", false), ("c", true)] {
            let engine = on_ceg(&store).await;
            if is_judged {
                assert!(engine.copy_was_judged().await.unwrap());
                assert_eq!(of_the_copy(&engine), (0, 1, true));
                fill(&open(&engine, &path).await, 5).await;
            }
            engine.copy_store(home.path().join(copy)).await.unwrap();
            drop(engine);
            put_back(home.path(), copy);
            assert!(!comes_to_its_end(
                home.path(),
                "what came with the copy is written down"
            ));
            let engine = on_ceg(&store).await;
            assert_eq!(of_the_copy(&engine), (1, 0, false), "{copy}");
            is_held(&engine, &path).await;
        }
        // for one path the host can say it at once, and then there is nothing left to delete
        let engine = on_ceg(&store).await;
        assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
        assert_eq!(of_the_copy(&engine), (0, 0, false));
        fill(&open(&engine, &path).await, 4).await;
        assert!(engine.copy_was_judged().await.unwrap());
        assert_eq!(of_the_copy(&engine), (0, 0, true));
        assert_eq!(all(&open(&engine, &path).await).await.len(), 4);
    }

    /// A file that the newer store had marked and not emptied has an older state too, whether the copy knew nothing of it or had begun to copy it, before its mark or behind it. One that was not marked is the
    /// newest there is, and is taken over, also where that is cut off behind its mark.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_file_that_the_newer_store_had_marked_is_older_too() {
        for (before, later, opens) in [
            (None, Some("it is told"), false),
            (Some("all are copied"), Some("it is told"), false),
            (Some("after the mark"), None, false),
            (None, None, true),
            (Some("all are copied"), None, true),
        ] {
            let what = format!("before {before:?}, later {later:?}");
            let home = tempfile::tempdir().unwrap();
            let (_, pairs) = with_a_file(home.path(), 30).await;
            let (store, path) = (home.path().join("store"), home.path().join("rooms.db"));
            if let Some(before) = before {
                assert!(!comes_to_its_end(home.path(), before));
            }
            let engine = on_ceg(&store).await;
            engine.copy_store(home.path().join("copy")).await.unwrap();
            drop(engine);
            if let Some(later) = later {
                assert!(!comes_to_its_end(home.path(), later));
            }
            put_back(home.path(), "copy");
            if opens {
                assert!(!comes_to_its_end(home.path(), "after the mark"), "{what}");
                let engine = on_ceg(&store).await;
                assert!(all(&open(&engine, &path).await).await == pairs, "{what}");
                assert!(engine.copy_was_judged().await.unwrap());
                assert!(all(&open(&engine, &path).await).await == pairs, "{what}");
                continue;
            }
            assert_eq!(lines(&path, "moved_pairs"), 31, "{what}");
            let engine = on_ceg(&store).await;
            for is_judged in [false, true] {
                if is_judged {
                    assert!(engine.copy_was_judged().await.unwrap());
                }
                let said = why(&engine, &path).await;
                assert!(said.contains("sealed_store_of_a_copy"), "{what}: {said}");
                assert_eq!(lines(&path, "moved_pairs"), 31, "{what}");
            }
            assert!(engine.delete_mls_state(&path).await.unwrap().was_there);
            assert!(all(&open(&engine, &path).await).await.is_empty(), "{what}");
        }
    }

    /// What is left of the file of a state that was deleted with the copy waits for an open of its path, and only that file goes.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_file_of_a_state_of_a_copy_goes_by_its_mark() {
        for how in ["held", "another", "moved", "cut off"] {
            let home = tempfile::tempdir().unwrap();
            let (a, b) = (home.path().join("a"), home.path().join("b"));
            with_a_file(&a, 30).await;
            let path = a.join("rooms.db");
            // as the newer store left it: marked, and with its pairs
            assert!(!comes_to_its_end(&a, "it is told"));
            let engine = on_ceg(a.join("store")).await;
            engine.copy_store(a.join("copy")).await.unwrap();
            drop(engine);
            put_back(&a, "copy");
            let engine = on_ceg(a.join("store")).await;
            assert!(engine.copy_was_judged().await.unwrap());
            assert_eq!(being_deleted(&engine), 1);
            match how {
                "held" => {
                    let somebody = Connection::open(&path).unwrap();
                    somebody.execute_batch("BEGIN IMMEDIATE").unwrap();
                    let said = why(&engine, &path).await;
                    assert!(said.contains("sealed_file_in_use"), "{said}");
                    assert_eq!(being_deleted(&engine), 1);
                }
                "another" => {
                    std::fs::rename(&path, a.join("kept")).unwrap();
                    with_a_file(&b, 30).await;
                    std::fs::copy(b.join("rooms.db"), &path).unwrap();
                    let whole = bytes_in(&a);
                    let said = why(&engine, &path).await;
                    assert!(said.contains("sealed_file_not_deleted"), "{said}");
                    assert!(bytes_in(&a) == whole);
                    std::fs::rename(a.join("kept"), &path).unwrap();
                }
                "moved" => {
                    drop(engine);
                    std::fs::rename(&a, &b).unwrap();
                    let engine = on_ceg(b.join("store")).await;
                    assert_eq!(being_deleted(&engine), 1);
                    let path = b.join("rooms.db");
                    assert!(all(&open(&engine, &path).await).await.is_empty());
                    assert!(!path.exists() && being_deleted(&engine) == 0);
                    continue;
                }
                _ => {
                    drop(engine);
                    assert!(!comes_to_its_end(&a, "a part of a file is zeros"));
                    assert!(path.exists());
                    let engine = on_ceg(a.join("store")).await;
                    assert_eq!(being_deleted(&engine), 1);
                    assert!(all(&open(&engine, &path).await).await.is_empty());
                    assert!(!path.exists() && being_deleted(&engine) == 0);
                    continue;
                }
            }
            assert!(all(&open(&engine, &path).await).await.is_empty(), "{how}");
            assert!(!path.exists() && being_deleted(&engine) == 0, "{how}");
        }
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
}

#[cfg(feature = "ceg-under-test")]
const MUTANTS: &[(&str, &str)] = &[
    (
        "none",
        "in_the_store::a_file_that_the_newer_store_had_marked_is_older_too",
    ),
    (
        "none",
        "in_the_store::the_file_of_a_state_of_a_copy_goes_by_its_mark",
    ),
    (
        "none",
        "in_the_store::the_states_of_a_copy_do_not_open_and_go_when_it_is_judged",
    ),
    (
        "none",
        "in_the_store::what_begins_on_a_copy_is_not_of_the_copy",
    ),
    (
        "opens_old",
        "in_the_store::the_states_of_a_copy_do_not_open_and_go_when_it_is_judged",
    ),
    (
        "opens_old",
        "in_the_store::what_begins_on_a_copy_is_not_of_the_copy",
    ),
    (
        "marked_opens",
        "in_the_store::a_file_that_the_newer_store_had_marked_is_older_too",
    ),
    (
        "begun_unasked",
        "in_the_store::a_file_that_the_newer_store_had_marked_is_older_too",
    ),
    (
        "number_unasked",
        "in_the_store::a_file_that_the_newer_store_had_marked_is_older_too",
    ),
    (
        "always_older",
        "in_the_store::a_file_that_the_newer_store_had_marked_is_older_too",
    ),
    (
        "none_unwritten",
        "in_the_store::what_begins_on_a_copy_is_not_of_the_copy",
    ),
    (
        "old_word_stays",
        "in_the_store::what_begins_on_a_copy_is_not_of_the_copy",
    ),
    (
        "not_ended_at_start",
        "in_the_store::the_states_of_a_copy_do_not_open_and_go_when_it_is_judged",
    ),
    (
        "not_deleted",
        "in_the_store::the_states_of_a_copy_do_not_open_and_go_when_it_is_judged",
    ),
    (
        "not_deleted",
        "in_the_store::what_begins_on_a_copy_is_not_of_the_copy",
    ),
    (
        "not_deleted",
        "in_the_store::the_file_of_a_state_of_a_copy_goes_by_its_mark",
    ),
    (
        "pairs_stay",
        "in_the_store::the_states_of_a_copy_do_not_open_and_go_when_it_is_judged",
    ),
    (
        "file_unwritten",
        "in_the_store::the_states_of_a_copy_do_not_open_and_go_when_it_is_judged",
    ),
    (
        "file_unwritten",
        "in_the_store::the_file_of_a_state_of_a_copy_goes_by_its_mark",
    ),
    (
        "any_file",
        "in_the_store::the_file_of_a_state_of_a_copy_goes_by_its_mark",
    ),
    (
        "mark_unasked",
        "in_the_store::the_file_of_a_state_of_a_copy_goes_by_its_mark",
    ),
    (
        "sign_unasked_m",
        "in_the_store::the_file_of_a_state_of_a_copy_goes_by_its_mark",
    ),
    (
        "uncounted",
        "in_the_store::the_states_of_a_copy_do_not_open_and_go_when_it_is_judged",
    ),
    (
        "uncounted",
        "in_the_store::what_begins_on_a_copy_is_not_of_the_copy",
    ),
];
#[cfg(feature = "ceg-under-test")]
#[test]
#[ignore = "mutants"]
fn mutants() {
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                while let Some((bad, test)) =
                    MUTANTS.get(next.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
                {
                    let done = std::process::Command::new(std::env::current_exe().unwrap())
                        .args(["--exact", test, "--nocapture", "--include-ignored"])
                        .env("CIRIS_BAD", bad)
                        .output()
                        .unwrap();
                    let out = [done.stdout, done.stderr].concat();
                    let out = String::from_utf8_lossy(&out).into_owned();
                    assert!(out.contains("running 1 test"), "{test}");
                    let why = out
                        .split("panicked at")
                        .nth(1)
                        .unwrap_or("")
                        .lines()
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" ");
                    println!(
                        "MUTANT {} {bad} {test}: {}",
                        if done.status.success() {
                            "LIVES"
                        } else {
                            "red"
                        },
                        why.chars().take(200).collect::<String>()
                    );
                }
            });
        }
    });
}
