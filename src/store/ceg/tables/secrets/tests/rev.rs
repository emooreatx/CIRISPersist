//! Probes of a review. Not to be merged.
use super::*;
use std::time::Instant;

macro_rules! planted {
    ($($m:ident $n:literal: $($t:ident)*;)*) => {$(
        mod $m {
            $(#[test]
            fn $t() {
                std::env::set_var("REV_MISTAKE", $n);
                super::super::$t();
            })*
        }
    )*};
}
planted! {
    m01_active_ignores_loss "1": after_a_loss_no_active_key_is_not_none;
    m02_stored_under_ignores_loss "2": after_a_loss_a_key_without_a_record_is_looked_for_as_a_sealed_one;
    m03_seed_ignores_loss "3": after_a_loss_no_seed_is_made;
    m05_nonce_not_compared "5": an_id_that_has_another_text_during_a_change_keeps_it;
    m08_rotate_without_lock "8": of_many_first_keys_one_is_active;
    m10_waiting_keys_put_away "10": after_each_change_there_is_one_active_key two_changes_at_one_time_leave_one_active_key;
    m11_goes_back_and_stays_put_away "11": after_each_change_there_is_one_active_key;
    m12_change_goes_by_the_list "12": a_change_takes_what_stands_in_no_list after_a_loss_the_lists_are_right_and_a_change_says_it;
    m13_places_not_written_again "13": a_change_takes_what_stands_in_no_list;
    m14_loss_not_said "14": after_a_loss_the_lists_are_right_and_a_change_says_it;
    m15_forget_leaves_places "15": places_without_their_record_are_passed_once;
    m16_upkeep_leaves_places "16": the_upkeep_ends_where_looks_are_lost;
    m17_only_the_first_place "17": places_without_their_record_are_passed_once;
    m18_damaged_keys_stay "18": a_damaged_record_of_an_old_key_goes_with_the_next_change;
    m19_damaged_keys_go_always "19": a_damaged_record_of_an_old_key_goes_with_the_next_change;
    m20_old_hmac_stays "20": a_text_is_known_again_after_a_change_and_not_by_the_old_key;
    m21_other_keys_not_asked "21": a_text_is_known_again_after_a_change_and_not_by_the_old_key a_text_is_known_while_it_goes_under_another_key;
    m22_other_keys_not_compared "22": a_text_is_known_while_it_goes_under_another_key;
    m23_no_number "23": secrets_of_one_moment_come_in_the_order_of_storing;
    m25_lists_not_put_right "25": after_a_loss_the_lists_are_right_and_a_change_says_it;
    m26_old_places_stay_under_a_new_one "26": what_is_stored_over_old_places_is_listed_once;
    m27_seed_beside_a_damaged_key "27": a_damaged_record_of_an_old_key_goes_with_the_next_change;
}
#[cfg(feature = "ceg-under-test")]
planted! {
    m28_healthy_as_before "28": a_store_that_cannot_be_read_is_not_said_to_be_without_a_key;
    m24_not_healthy_for_an_error "24": a_store_that_cannot_be_read_is_not_said_to_be_without_a_key;
}

/// In which files each of these is.
fn found_in(folder: &std::path::Path, marks: &[(&str, Vec<u8>)]) -> String {
    let (mut left, mut all) = (vec![folder.to_path_buf()], vec![]);
    while let Some(path) = left.pop() {
        if path.is_dir() {
            left.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        for (name, mark) in marks {
            let n = bytes.windows(mark.len()).filter(|w| w == mark).count();
            if n > 0 {
                all.push(format!(
                    "{name} x{n} in {}",
                    path.file_name().unwrap().to_string_lossy()
                ));
            }
        }
    }
    all.sort();
    format!("{all:?}")
}

/// Who has the files and the old key asks for each text of four digits.
fn guessed(folder: &std::path::Path, key: &[u8]) -> Vec<String> {
    let mut held = BTreeSet::new();
    for file in std::fs::read_dir(folder).unwrap() {
        let bytes = std::fs::read(file.unwrap().path()).unwrap_or_default();
        for w in bytes.windows(33).filter(|w| w[0] == KNOWN_AGAIN) {
            held.insert(w.to_vec());
        }
    }
    (0..10_000)
        .map(|n| format!("{n:04}"))
        .filter(|t| held.contains(&of(KNOWN_AGAIN, &content_hmac(key, t))))
        .collect()
}

async fn what_is_left(small_segments: bool) {
    use crate::maintenance::ArchiveWindow;
    if small_segments {
        std::env::set_var("CIRIS_CEG_SEGMENTS", "65536,65536");
    }
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("store");
    let ceg = CegBackend::open(folder.clone()).await.unwrap();
    let old = ceg.rotate_master_key(None, me()).await.unwrap();
    let id = match ceg
        .try_claim_secret("4711", "the door", Sensitivity::High, vec![], me())
        .await
        .unwrap()
    {
        ClaimResult::Stored(r) => r.uuid,
        _ => panic!(),
    };
    let old = software_keys_get(key_ref_of(&old)).unwrap();
    let hmac = content_hmac(&old, "4711");
    let marks = [
        ("old hmac, hex", hex::encode(&hmac).into_bytes()),
        ("old hmac, bytes", hmac.clone()),
        ("its place", of(KNOWN_AGAIN, &hmac)),
        ("place of the name", of(OF_NAME, b"the door")),
        ("the name", b"the door".to_vec()),
        ("the uuid", id.clone().into_bytes()),
        ("the text", b"4711".to_vec()),
    ];
    let say = |when: &str| {
        println!(
            "SMALL {small_segments} {when}: {} GUESSED {:?}",
            found_in(&folder, &marks),
            guessed(&folder, &old)
        );
    };
    say("stored");
    println!("change {:?}", change(&ceg).await);
    say("behind a change");
    assert!(ceg.forget_secret(&id, me()).await.unwrap());
    say("behind forget");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    ceg.archive_expired(ArchiveWindow::Custom { seconds: 0 })
        .await
        .unwrap();
    say("looks dropped");
    if small_segments {
        for n in 0..60 {
            let set = FilterUpdateRequest {
                config_id: "global".into(),
                new_config: serde_json::json!({ "x": "y".repeat(4000), "n": n }),
            };
            ceg.update_filter_config(set, me()).await.unwrap();
        }
    }
    let did = ceg.vacuum_substrate().await.unwrap();
    println!("vacuumed {}", did.vacuumed);
    say("behind the upkeep");
    drop(ceg);
    let ceg = CegBackend::open_anew(&folder).await.unwrap();
    say("opened again");
    drop(ceg);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_what_is_left() {
    what_is_left(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_what_is_left_small_segments() {
    what_is_left(true).await;
}

/// What a host gets that reads the failures of a change after a loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_failures_after_a_loss() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let dir = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(dir.path()).await.unwrap();
    ceg.migrate_to_hardware_key(me()).await.unwrap();
    some(&ceg).await;
    let ceg = opened_after_a_loss(ceg, dir.path()).await;
    for _ in 0..2 {
        let (success, n, failures) = change(&ceg).await;
        println!("success {success}, {n}, {failures:?}");
        for f in failures {
            println!("forget: {:?}", ceg.forget_secret(&f, me()).await);
        }
    }
    damage(&ceg, &SECRETS, SECRETS.at(&[ID])).await;
    println!("with one damaged: {:?}", change(&ceg).await);
    println!("to hardware: {:?}", ceg.migrate_to_hardware_key(me()).await);
}

/// The texts under a key whose record is damaged are not known again.
#[tokio::test]
async fn rev_claimed_under_a_damaged_key() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let old = ceg.rotate_master_key(None, me()).await.unwrap();
    some(&ceg).await;
    println!("known before {}", claim(&ceg, "three").await);
    damage(&ceg, &KEYS, KEYS.at(&[key_ref_of(&old)])).await;
    println!("with no active key {:?}", ceg.is_healthy().await);
    let new = ceg.rotate_master_key(None, me()).await.unwrap();
    println!("known under the new key {}", claim(&ceg, "three").await);
    println!("secrets {}", uuids(&ceg).await.len());
    let sealed = ceg.encrypt("held by a caller").await.unwrap();
    println!(
        "{:?}",
        ceg.reencrypt_all(new, me())
            .await
            .map(|d| (d.success, d.failures))
    );
    println!("still opens {:?}", ceg.decrypt(&sealed).await.is_ok());
    println!("keys {:?}", active_keys(&ceg).await.len());
    println!("texts {:?}", texts(&ceg).await);
    println!(
        "old one again: {:?}",
        ceg.reencrypt_all(old, me()).await.map(|_| ())
    );
}

/// How long the calls take that read all lists, with this many secrets. In a build that is not optimized.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_how_long() {
    let dir = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(dir.path()).await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("one".into(), "one".into(), me())
        .await
        .unwrap();
    let one = held(&ceg, &SECRETS).await.remove(0);
    let many: Vec<Row> = (0..5000)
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
    let time = Instant::now();
    println!(
        "unknown: {:?}",
        ceg.forget_secret(&Uuid::new_v4().to_string(), me()).await
    );
    println!("forget of an unknown one {:?}", time.elapsed());
    let there = text_of(&many[7], "secret_uuid").to_owned();
    let time = Instant::now();
    ceg.forget_secret(&there, me()).await.unwrap();
    println!("forget of one {:?}", time.elapsed());
    let time = Instant::now();
    ceg.store_secret("x".into(), "x".into(), me())
        .await
        .unwrap();
    println!("store {:?}", time.elapsed());
    let time = Instant::now();
    drop(ceg);
    let ceg = CegBackend::open_anew(dir.path()).await.unwrap();
    println!("close and open {:?}", time.elapsed());
    let time = Instant::now();
    let ceg = opened_after_a_loss(ceg, dir.path()).await;
    println!("close and open, lost {:?}", time.elapsed());
    let time = Instant::now();
    ceg.store_secret("x".into(), "x".into(), me())
        .await
        .unwrap();
    println!("store, lost {:?}", time.elapsed());
}

/// Lists are read while somebody writes without a pause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_reads_beside_writers() {
    let ceg = Arc::new(CegBackend::open_in_memory().await.unwrap());
    ceg.rotate_master_key(None, me()).await.unwrap();
    some(&*ceg).await;
    let over = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut writers = vec![];
    for n in 0..3 {
        let (ceg, over) = (Arc::clone(&ceg), Arc::clone(&over));
        writers.push(tokio::spawn(async move {
            let mut did = 0;
            while !over.load(std::sync::atomic::Ordering::SeqCst) {
                let set = FilterUpdateRequest {
                    config_id: format!("c{n}"),
                    new_config: serde_json::json!({}),
                };
                ceg.update_filter_config(set, me()).await.unwrap();
                did += 1;
            }
            did
        }));
    }
    let mut longest = std::time::Duration::ZERO;
    for _ in 0..200 {
        let time = Instant::now();
        assert_eq!(uuids(&*ceg).await.len(), 4);
        ceg.get_access_logs(None, 99).await.unwrap();
        longest = longest.max(time.elapsed());
    }
    over.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut did = 0;
    for w in writers {
        did += w.await.unwrap();
    }
    println!("200 reads, the longest {longest:?}, beside {did} writes");
}

/// The puts of facts in the log: space, key, offset.
fn puts(file: &[u8]) -> Vec<(u16, Vec<u8>, usize)> {
    let (mut at, mut all) = (1024, vec![]);
    let u32_at = |o: usize| u32::from_le_bytes(file[o..o + 4].try_into().unwrap()) as usize;
    while at + 56 <= file.len() {
        let len = u32_at(at + 4);
        if file[at] != 0xCE || len < 40 || len % 8 != 0 || at + len > file.len() {
            at += 8;
            continue;
        }
        if file[at + 1] == 2 {
            let short = |o: usize| u16::from_le_bytes([file[o], file[o + 1]]);
            let key_len = usize::from(short(at + 42));
            let key = file[at + 56..at + 56 + key_len].to_vec();
            all.push((short(at + 40), key, at));
        }
        at += len;
    }
    all
}

/// Real damage on the disk: of one secret the record is hit, or its places, and the index is made anew.
async fn real_damage(record: bool) {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let dir = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(dir.path()).await.unwrap();
    // the seed is there before the loss
    ceg.migrate_to_hardware_key(me()).await.unwrap();
    for (name, text) in [("a", "one"), ("b", "two"), ("b", "three")] {
        ceg.store_secret(name.into(), text.into(), me())
            .await
            .unwrap();
    }
    let uuid = of_name(&ceg, if record { "b" } else { "a" })
        .await
        .remove(0);
    if !record {
        // its record is written again behind its places
        ceg.retrieve_secret("a", me()).await.unwrap();
    }
    drop(ceg);
    let (file, key) = (dir.path().join("own-00000001"), SECRETS.at(&[&uuid]));
    let mut bytes = std::fs::read(&file).unwrap();
    let space = if record { SECRETS.rows } else { SECRETS.lists };
    let hit: Vec<usize> = puts(&bytes)
        .into_iter()
        .filter(|(s, k, _)| *s == space && k.ends_with(&key))
        .map(|p| p.2)
        .collect();
    assert!(!hit.is_empty());
    println!("record {record}: hit {}", hit.len());
    for at in hit {
        bytes[at + 41] ^= 0x55;
    }
    std::fs::write(&file, bytes).unwrap();
    std::fs::remove_file(dir.path().join("index")).unwrap();
    let ceg = CegBackend::open_anew(dir.path()).await.unwrap();
    println!(
        "sure {}, places {}",
        ceg.absence().sure(),
        places_of(&ceg, &uuid).await
    );
    for name in ["a", "b"] {
        let read = ceg.retrieve_secret(name, me());
        let read = tokio::time::timeout(std::time::Duration::from_secs(20), read).await;
        let Ok(read) = read else {
            println!("RETRIEVE HAS NOT ANSWERED IN 20 s");
            std::process::exit(7);
        };
        println!("retrieve {name}: {read:?}");
    }
    println!("change {:?}", change(&ceg).await);
    println!(
        "to hardware {:?}",
        ceg.migrate_to_hardware_key(me()).await.is_ok()
    );
    forgotten_by_the_process(&held(&ceg, &KEYS).await);
    println!("behind a restart {:?}", texts(&ceg).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_real_damage_of_a_record() {
    real_damage(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_real_damage_of_places() {
    real_damage(false).await;
}

/// Behind forget: what the key that is the active one tells, and what the name alone tells. On both stores.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev2_behind_forget() {
    async fn scene(s: &impl SecretsService, sealed: bool) -> (Vec<u8>, Vec<u8>) {
        let old = s.rotate_master_key(None, me()).await.unwrap();
        let claimed = s.try_claim_secret("4711", "the door", Sensitivity::High, vec![], me());
        let ClaimResult::Stored(r) = claimed.await.unwrap() else {
            panic!()
        };
        let new = s.rotate_master_key(None, me()).await.unwrap();
        if sealed {
            assert!(s.reencrypt_all(new.clone(), me()).await.unwrap().success);
        }
        assert!(s.forget_secret(&r.uuid, me()).await.unwrap());
        let key = |k: &MasterKeyRef| software_keys_get(key_ref_of(k)).unwrap();
        (key(&old), key(&new))
    }
    for changed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(dir.path()).await.unwrap();
        let (old, new) = scene(&ceg, changed).await;
        ceg.archive_expired(crate::maintenance::ArchiveWindow::Custom { seconds: 0 })
            .await
            .ok();
        println!(
            "NEW STORE changed {changed}: by the old key {:?}, by the new key {:?}, {}",
            guessed(dir.path(), &old),
            guessed(dir.path(), &new),
            found_in(
                dir.path(),
                &[("place of the name", of(OF_NAME, b"the door"))]
            )
        );
        drop(ceg);

        let dir = tempfile::tempdir().unwrap();
        let store = SqliteBackend::open(dir.path().join("old.db").to_string_lossy())
            .await
            .unwrap();
        store.run_migrations().await.unwrap();
        let s = SqliteSecretsBackend::new(store.conn_handle());
        let (old, new) = scene(&s, changed).await;
        let marks = [
            ("by the old key", content_hmac(&old, "4711")),
            ("by the new key", content_hmac(&new, "4711")),
        ];
        println!(
            "SQLITE changed {changed}, open: {}",
            found_in(dir.path(), &marks)
        );
        drop((s, store));
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        println!(
            "SQLITE changed {changed}, closed: {}",
            found_in(dir.path(), &marks)
        );
    }
}
