//! Probes of a review. Not to be merged.
use super::*;
use std::collections::{BTreeMap as Map, HashMap as Hashed};
use std::time::{Duration, Instant};

macro_rules! planted {
    ($($m:ident $what:literal $t:ident;)*) => {$(
        #[test]
        fn $m() {
            std::env::set_var("REV_MISTAKE", $what);
            $t();
        }
    )*};
}
planted! {
    newest_by_store "store:retrieve_secret" the_one_before_it_is_found_while_the_newest_goes;
    newest_not_compared "not compared" the_one_before_it_is_found_while_the_newest_goes;
    old_file_stays "old file stays" what_is_forgotten_or_changed_goes_from_the_older_file_first;
    any_old_list "old list" no_key_goes_by_what_is_sealed;
    any_other_hash "other hash" no_key_goes_by_what_is_sealed;
    any_short "short" no_key_goes_by_what_is_sealed;
    attack_old_list "old list" the_attack;
    attack_other_hash "other hash" the_attack;
    attack_short "short" the_attack;
}

/// Whatever is sealed, and the HMAC, can be exchanged and every key of the record stays as it is.
#[test]
fn no_key_goes_by_what_is_sealed() {
    let mut row = new_row(Uuid::new_v4(), "a", Sensitivity::Low, "p");
    row.set("created_at", "2027-01-01 00:00:00.000")
        .set("encryption_key_ref", "k")
        .set("source_message_id", "m")
        .set(NTH, 3);
    let keys = |fill: u8| {
        let mut row = row.clone();
        for column in ["encrypted_value", "salt", "nonce", "content_hmac"] {
            row.set(column, vec![fill; 32]);
        }
        let facts = SECRETS.facts_of(&row).unwrap().into_iter();
        facts
            .map(|(space, key, _)| (space, key))
            .collect::<Vec<_>>()
    };
    assert_eq!(keys(1), keys(2));
}

fn sha(parts: &[&[u8]]) -> Vec<u8> {
    use sha2::{Digest as _, Sha256};
    Sha256::digest(parts.concat()).to_vec()
}

/// What each text of four digits would leave, in whatever form: the first 8 bytes of each.
fn traces(keys: &[(&str, Vec<u8>)]) -> Hashed<Vec<u8>, (String, String)> {
    fn forms(name: &str, of: &[u8]) -> Vec<(String, Vec<u8>)> {
        let len = (of.len() as u64).to_be_bytes();
        let mut all = vec![
            (format!("hash of length and {name}"), sha(&[&len, of])),
            (format!("hash of {name}"), sha(&[of])),
            (
                format!("hash of a tag and {name}"),
                named(&[&[9], of]).to_vec(),
            ),
        ];
        for tag in 0..16 {
            all.push((format!("hash of a byte and {name}"), sha(&[&[tag], of])));
        }
        all
    }
    let mut all = Hashed::new();
    for n in 0..10_000 {
        let text = format!("{n:04}");
        let mut left = forms("the text", text.as_bytes());
        for (name, key) in keys {
            let hmac = content_hmac(key, &text);
            left.extend(forms(&format!("the HMAC by the {name} key"), &hmac));
            left.push((format!("the HMAC by the {name} key"), hmac));
        }
        for (form, bytes) in left {
            let hex = hex::encode(&bytes);
            all.insert(
                hex.as_bytes()[..16].to_vec(),
                (text.clone(), format!("{form} in hex")),
            );
            all.insert(bytes[..8].to_vec(), (text.clone(), form));
        }
    }
    all
}

/// Every file is searched at every byte for what any of the 10,000 texts would leave.
fn attack(folder: &std::path::Path, traces: &Hashed<Vec<u8>, (String, String)>) -> String {
    let (mut left, mut found) = (vec![folder.to_path_buf()], Map::new());
    let (mut files, mut size) = (0, 0);
    while let Some(path) = left.pop() {
        if path.is_dir() {
            left.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        let bytes = std::fs::read(&path).unwrap();
        (files, size) = (files + 1, size + bytes.len());
        for at in bytes.windows(8).chain(bytes.windows(16)) {
            if let Some((text, form)) = traces.get(at) {
                let file = path.file_name().unwrap().to_string_lossy().into_owned();
                *found.entry((text.clone(), form.clone(), file)).or_insert(0) += 1;
            }
        }
    }
    format!("{files} files, {size} bytes: {found:?}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_attack() {
    use crate::maintenance::ArchiveWindow;
    for damaged in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("store");
        let mut ceg = CegBackend::open(folder.clone()).await.unwrap();
        let old = ceg.rotate_master_key(None, me()).await.unwrap();
        let claimed = ceg.try_claim_secret("4711", "the door", Sensitivity::High, vec![], me());
        let ClaimResult::Stored(r) = claimed.await.unwrap() else {
            panic!()
        };
        ceg.store_detected_secret(detected(ID, "1234"), me())
            .await
            .unwrap();
        for id in [&r.uuid, ID] {
            ceg.recall_secret(id, "why".into(), me(), true)
                .await
                .unwrap();
        }
        let new = ceg.rotate_master_key(None, me()).await.unwrap();
        let bytes = |k: &MasterKeyRef| software_keys_get(key_ref_of(k)).unwrap().to_vec();
        let traces = traces(&[("old", bytes(&old)), ("new", bytes(&new))]);
        println!("ATTACK stored: {}", attack(&folder, &traces));
        if !damaged {
            assert!(ceg.reencrypt_all(new, me()).await.unwrap().success);
            println!("ATTACK changed: {}", attack(&folder, &traces));
            for id in [&r.uuid, ID] {
                assert!(ceg.forget_secret(id, me()).await.unwrap());
            }
        } else {
            // one byte of the sealed text of the one is hit on the disk, and it is forgotten by its key
            let key = SECRETS.at(&[&r.uuid]);
            let row = held(&ceg, &SECRETS).await;
            let row = row.iter().find(|x| text_of(x, "secret_uuid") == r.uuid);
            let mark = hex::encode(row.unwrap().bytes("encrypted_value").unwrap());
            drop(ceg);
            let file = folder.join("own-00000001");
            let mut all = std::fs::read(&file).unwrap();
            let at = all
                .windows(mark.len())
                .position(|w| w == mark.as_bytes())
                .unwrap();
            all[at] ^= 0x01;
            std::fs::write(&file, all).unwrap();
            ceg = CegBackend::open_anew(&folder).await.unwrap();
            let done = ceg.reencrypt_all(new, me()).await.unwrap();
            println!(
                "ATTACK damaged, changed {:?}: {}",
                done.failures,
                attack(&folder, &traces)
            );
            assert!(ceg.forget_secret(&hex::encode(&key), me()).await.unwrap());
            assert!(ceg.forget_secret(ID, me()).await.unwrap());
        }
        println!(
            "ATTACK damaged {damaged}, forgotten: {}",
            attack(&folder, &traces)
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        ceg.archive_expired(ArchiveWindow::Custom { seconds: 0 })
            .await
            .unwrap();
        drop(ceg);
        let ceg = CegBackend::open_anew(&folder).await.unwrap();
        println!(
            "ATTACK damaged {damaged}, opened again: {}",
            attack(&folder, &traces)
        );
        drop(ceg);
    }
}

fn said(c: Result<ClaimResult<SecretReference>, SecretsError>) -> String {
    match c {
        Ok(ClaimResult::Stored(r)) => format!("stored {}", r.description),
        Ok(ClaimResult::AlreadyClaimed(r)) => format!("there as {}", r.description),
        Err(e) => format!("error {e}"),
    }
}

/// One text twice, under two names, beside a damaged record, and beside a secret that was stored by name.
#[tokio::test]
async fn claims() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    let claim = async |text: &str, name: &str| {
        said(
            ceg.try_claim_secret(text, name, Sensitivity::Low, vec![], me())
                .await,
        )
    };
    println!("CLAIM first: {}", claim("one", "a").await);
    println!("CLAIM again: {}", claim("one", "a").await);
    println!("CLAIM other name: {}", claim("one", "b").await);
    println!("CLAIM other text, same name: {}", claim("two", "a").await);
    ceg.store_secret("c".into(), "three".into(), me())
        .await
        .unwrap();
    println!("CLAIM stored by name before: {}", claim("three", "d").await);
    for n in 0..4 {
        claim(&format!("x{n}"), "x").await;
    }
    let hit = of_name(&ceg, "x").await.remove(0);
    damage(&ceg, &SECRETS, SECRETS.at(&[&hit])).await;
    let given = || ceg.absence().given("try_claim_secret");
    println!(
        "CLAIM one is damaged, known: {} {}",
        claim("one", "e").await,
        given()
    );
    println!(
        "CLAIM one is damaged, new: {} {}",
        claim("new", "f").await,
        given()
    );
    println!(
        "CLAIM one is damaged, again: {} {}",
        claim("new", "g").await,
        given()
    );
}

/// Many claim one text at one time beside others that store, forget and change the key: one is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claims_at_one_time() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.unwrap());
    ceg.rotate_master_key(None, me()).await.unwrap();
    some(&*ceg).await;
    let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let writer = {
        let (ceg, over) = (Arc::clone(&ceg), Arc::clone(&over));
        tokio::spawn(async move {
            let mut changes = 0;
            while !over.load(std::sync::atomic::Ordering::SeqCst) {
                ceg.store_secret("w".into(), "w".into(), me())
                    .await
                    .unwrap();
                let id = of_name(&*ceg, "w").await.remove(0);
                assert!(ceg.forget_secret(&id, me()).await.unwrap());
                assert!(change(&*ceg).await.0);
                changes += 1;
            }
            changes
        })
    };
    let mut wrong = 0;
    for round in 0..25 {
        let claims: Vec<_> = (0..6)
            .map(|_| {
                let ceg = Arc::clone(&ceg);
                tokio::spawn(async move { claim(&*ceg, &format!("text {round}")).await })
            })
            .collect();
        let mut stored = 0;
        for c in claims {
            stored += usize::from(!c.await.unwrap());
        }
        wrong += usize::from(stored != 1);
    }
    over.store(true, std::sync::atomic::Ordering::SeqCst);
    println!(
        "BESIDE: {wrong} of 25 wrong, beside {} changes",
        writer.await.unwrap()
    );
    assert_eq!(wrong, 0);
}

/// How long a claim takes, and how long it holds the writers' lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cost() {
    for n in [0_i64, 1000, 10_000] {
        let dir = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(dir.path()).await.unwrap();
        ceg.rotate_master_key(None, me()).await.unwrap();
        assert!(!claim(&ceg, "one").await);
        let one = held(&ceg, &SECRETS).await.remove(0);
        let many: Vec<Row> = (0..n)
            .map(|n| {
                let mut row = one.clone();
                row.set("secret_uuid", Uuid::new_v4().to_string())
                    .set("description", format!("name {n}"))
                    .set("content_hmac", named(&[&number(n)]).to_vec())
                    .set(NTH, n + 2);
                row
            })
            .collect();
        for some in many.chunks(1000) {
            put(&ceg, &SECRETS, some.to_vec()).await;
        }
        let mut times: Map<&str, Vec<u128>> = Map::new();
        for round in 0..5 {
            let time = Instant::now();
            assert!(!claim(&ceg, &format!("new {round}")).await);
            times
                .entry("new")
                .or_default()
                .push(time.elapsed().as_millis());
            let time = Instant::now();
            assert!(claim(&ceg, "one").await);
            times
                .entry("known")
                .or_default()
                .push(time.elapsed().as_millis());
            let time = Instant::now();
            ceg.store_secret("x".into(), "x".into(), me())
                .await
                .unwrap();
            times
                .entry("by name")
                .or_default()
                .push(time.elapsed().as_millis());
            let walk: Result<u128, SecretsError> = ceg
                .store("a_look", |store| {
                    let time = Instant::now();
                    known(store, &[vec![1; 32]])?;
                    Ok(time.elapsed().as_micros())
                })
                .await;
            times.entry("walk, in us").or_default().push(walk.unwrap());
        }
        println!("COST {n} secrets, ms: {times:?}");
    }
}

/// A secret that came behind the move is forgotten: the old file never had it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_secret_and_the_old_file() {
    use crate::store::moving::over::{folder_of, move_it, How};
    let (from, secrets) = sqlite().await;
    secrets.rotate_master_key(None, me()).await.unwrap();
    some(&secrets).await;
    let home = tempfile::tempdir().unwrap();
    let path = home.path().join("store.db");
    let old = SqliteBackend::open(path.display().to_string())
        .await
        .unwrap();
    old.run_migrations().await.unwrap();
    drop(old);
    let go = &mut |_| std::ops::ControlFlow::Continue(());
    drop(move_it(&path, &How::default(), go).unwrap());
    into_the_file(&path, &SECRETS, &rows_of(&from, &SECRETS));
    let reader = rusqlite::Connection::open(&path).unwrap();
    let count = "SELECT count(*) FROM cirislens_secrets_secrets";
    let n: i64 = reader.query_row(count, [], |r| r.get(0)).unwrap();
    let ceg = CegBackend::open(folder_of(&path)).await.unwrap();
    println!("OLD FILE has {n}, {:?}", ceg.news().old_file);
    drop(reader);
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("new".into(), "new".into(), me())
        .await
        .unwrap();
    println!("OLD FILE behind a new secret: {:?}", ceg.news().old_file);
    let id = of_name(&ceg, "new").await.remove(0);
    assert!(ceg.forget_secret(&id, me()).await.unwrap());
    println!("OLD FILE behind its forget: {:?}", ceg.news().old_file);
}
