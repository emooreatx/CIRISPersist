//! Probes of a review. Not to be merged.
use super::*;

macro_rules! with_mistakes {
    ($($m:ident $n:literal;)*) => {$(
        mod $m {
            fn plant() {
                std::env::set_var("REV_MISTAKE", $n);
            }
            #[test]
            fn what_sqlite_sealed_under_a_software_key_opens_here() {
                plant();
                super::super::what_sqlite_sealed_under_a_software_key_opens_here();
            }
            #[test]
            fn what_sqlite_sealed_under_a_seed_opens_here() {
                plant();
                super::super::what_sqlite_sealed_under_a_seed_opens_here();
            }
            #[test]
            fn a_store_with_two_seeds_opens_with_each_what_is_under_it() {
                plant();
                super::super::a_store_with_two_seeds_opens_with_each_what_is_under_it();
            }
            #[test]
            fn a_record_is_written_as_sqlite_writes_it() {
                plant();
                super::super::a_record_is_written_as_sqlite_writes_it();
            }
            #[test]
            fn times_are_in_the_order_of_their_texts() {
                plant();
                super::super::times_are_in_the_order_of_their_texts();
            }
            #[test]
            fn what_comes_during_a_change_goes_to_the_new_key_too() {
                plant();
                super::super::what_comes_during_a_change_goes_to_the_new_key_too();
            }
            #[test]
            fn a_damaged_record_is_never_taken_for_none() {
                plant();
                super::super::a_damaged_record_is_never_taken_for_none();
            }
            #[test]
            fn no_second_seed_is_made_beside_a_half_done_change() {
                plant();
                super::super::no_second_seed_is_made_beside_a_half_done_change();
            }
            #[test]
            fn a_key_without_a_record_is_not_taken() {
                plant();
                super::super::a_key_without_a_record_is_not_taken();
            }
            #[test]
            fn old_looks_go_as_on_sqlite_and_their_numbers_never_come_again() {
                plant();
                super::super::old_looks_go_as_on_sqlite_and_their_numbers_never_come_again();
            }
            #[test]
            fn an_order_of_content_keys_makes_no_second_seed() {
                plant();
                super::super::an_order_of_content_keys_makes_no_second_seed();
            }
            #[test]
            fn no_key_is_put_away_while_a_secret_under_it_cannot_be_read() {
                plant();
                super::super::no_key_is_put_away_while_a_secret_under_it_cannot_be_read();
            }
            #[test]
            fn a_text_that_cannot_be_read_is_not_kept_twice() {
                plant();
                super::super::a_text_that_cannot_be_read_is_not_kept_twice();
            }
            #[test]
            fn settings_that_cannot_be_read_are_not_none() {
                plant();
                super::super::settings_that_cannot_be_read_are_not_none();
            }
            #[test]
            fn calls_at_one_time_lose_nothing() {
                plant();
                super::super::calls_at_one_time_lose_nothing();
            }
            #[test]
            fn numbers_go_on_while_looks_are_dropped() {
                plant();
                super::super::numbers_go_on_while_looks_are_dropped();
            }
            #[test]
            fn there_is_an_active_key_all_the_time() {
                plant();
                super::super::there_is_an_active_key_all_the_time();
            }
            #[test]
            fn the_one_before_it_is_found_while_the_newest_goes() {
                plant();
                super::super::the_one_before_it_is_found_while_the_newest_goes();
            }
            #[test]
            fn each_writing_of_the_settings_counts() {
                plant();
                super::super::each_writing_of_the_settings_counts();
            }
        }
    )*};
}
with_mistakes! {
    mistake_1 "1";
    mistake_2 "2";
    mistake_3 "3";
    mistake_4 "4";
    mistake_5 "5";
    mistake_6 "6";
    mistake_7 "7";
    mistake_8 "8";
    mistake_9 "9";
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
            all.push((
                short(at + 40),
                file[at + 56..at + 56 + key_len].to_vec(),
                at,
            ));
        }
        at += len;
    }
    all
}

/// One bad place on the disk for each of these, and the index is made anew.
fn hurt(folder: &std::path::Path, which: impl Fn(&[(u16, Vec<u8>, usize)]) -> Vec<usize>) {
    let file = folder.join("own-00000001");
    let mut bytes = std::fs::read(&file).unwrap();
    let hit = which(&puts(&bytes));
    println!("hit {} records", hit.len());
    assert!(!hit.is_empty());
    for at in hit {
        bytes[at + 41] ^= 0x55;
    }
    std::fs::write(&file, bytes).unwrap();
    std::fs::remove_file(folder.join("index")).unwrap();
}

async fn facts_of(ceg: &CegBackend, uuid: &str) -> String {
    let key = SECRETS.at(&[uuid]);
    let said: Result<String, SecretsError> = ceg
        .store("a_look", move |store| {
            let mut places = under(store, SECRETS.lists, &[])?;
            places.retain(|p| p.ends_with(&key));
            let row = SECRETS.get(store, &key).map(|r| r.is_some());
            Ok(format!(
                "row {row:?}, has {:?}, places {}",
                SECRETS.has(store, &key),
                places.len()
            ))
        })
        .await;
    said.unwrap()
}

/// The newest writing of a secret's record is lost, and its places are there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_record_lost_places_left_read() {
    record_lost(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_record_lost_places_left_not_read() {
    record_lost(false).await;
}

async fn record_lost(was_read: bool) {
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let uuid = uuids(&ceg).await.remove(0);
    if was_read {
        println!("read: {:?}", ceg.retrieve_secret("a", me()).await);
    }
    println!("before: {}", facts_of(&ceg, &uuid).await);
    drop(ceg);
    let key = SECRETS.at(&[&uuid]);
    hurt(folder.path(), |puts| {
        let last = puts
            .iter()
            .rev()
            .find(|(s, k, _)| *s == SECRETS.rows && *k == key);
        last.iter().map(|p| p.2).collect()
    });
    let ceg = CegBackend::open_anew(folder.path()).await.unwrap();
    println!(
        "sure {}, {}",
        ceg.absence().sure(),
        facts_of(&ceg, &uuid).await
    );
    println!(
        "recall: {:?}",
        ceg.recall_secret(&uuid, "why".into(), me(), true).await
    );
    let read = ceg.retrieve_secret("a", me());
    match tokio::time::timeout(std::time::Duration::from_secs(20), read).await {
        Ok(read) => println!("retrieve: {read:?}"),
        Err(_) => {
            println!("RETRIEVE HAS NOT ANSWERED IN 20 s");
            std::process::exit(7);
        }
    }
}

/// The same made by hand: one fact is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_record_gone_by_hand() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let key = SECRETS.at(&[&uuids(&ceg).await.remove(0)]);
    let gone: Result<(), SecretsError> = ceg
        .store("a_loss", move |store| {
            let mut batch = Batch::default();
            batch.delete(SECRETS.rows, key);
            Ok(batch.write(store)?)
        })
        .await;
    gone.unwrap();
    let read = ceg.retrieve_secret("a", me());
    match tokio::time::timeout(std::time::Duration::from_secs(20), read).await {
        Ok(read) => println!("retrieve: {read:?}"),
        Err(_) => {
            println!("RETRIEVE HAS NOT ANSWERED IN 20 s");
            std::process::exit(7);
        }
    }
}

/// The places of a secret are lost, and its record, which was written again when it was read, is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev_places_lost_record_left() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let uuid = uuids(&ceg).await.remove(0);
    ceg.store_secret("b".into(), "two".into(), me())
        .await
        .unwrap();
    println!("read: {:?}", ceg.retrieve_secret("a", me()).await);
    println!("before: {}", facts_of(&ceg, &uuid).await);
    drop(ceg);
    let key = SECRETS.at(&[&uuid]);
    hurt(folder.path(), |puts| {
        let places = puts
            .iter()
            .filter(|(s, k, _)| *s == SECRETS.lists && k.ends_with(&key));
        places.map(|p| p.2).collect()
    });
    let ceg = CegBackend::open_anew(folder.path()).await.unwrap();
    println!(
        "sure {}, {}",
        ceg.absence().sure(),
        facts_of(&ceg, &uuid).await
    );
    println!("list {:?}", uuids(&ceg).await);
    println!(
        "recall: {:?}",
        ceg.recall_secret(&uuid, "why".into(), me(), true).await
    );
    println!(
        "to hardware: {:?}",
        ceg.migrate_to_hardware_key(me()).await.map(|_| ())
    );
    println!("active {:?}", active_keys(&ceg).await);
    for row in held(&ceg, &SECRETS).await {
        println!(
            "{} under {}",
            text_of(&row, "description"),
            text_of(&row, "encryption_key_ref")
        );
    }
    forgotten_by_the_process(&held(&ceg, &KEYS).await);
    println!(
        "behind a restart: {:?}",
        ceg.recall_secret(&uuid, "why".into(), me(), true).await
    );
}

/// The places of a secret are lost, and its record, which was written again when it was read, is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev2_places_lost_seed_there() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let folder = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(folder.path()).await.unwrap();
    {
        use crate::federation::BlobStorage as _;
        // the store has its seed already
        ceg.load_or_init_content_master_row().await.unwrap();
    }
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let uuid = uuids(&ceg).await.remove(0);
    ceg.store_secret("b".into(), "two".into(), me())
        .await
        .unwrap();
    println!("read: {:?}", ceg.retrieve_secret("a", me()).await);
    println!("before: {}", facts_of(&ceg, &uuid).await);
    drop(ceg);
    let key = SECRETS.at(&[&uuid]);
    hurt(folder.path(), |puts| {
        let places = puts
            .iter()
            .filter(|(s, k, _)| *s == SECRETS.lists && k.ends_with(&key));
        places.map(|p| p.2).collect()
    });
    let ceg = CegBackend::open_anew(folder.path()).await.unwrap();
    println!(
        "sure {}, {}",
        ceg.absence().sure(),
        facts_of(&ceg, &uuid).await
    );
    println!("list {:?}", uuids(&ceg).await);
    println!(
        "recall: {:?}",
        ceg.recall_secret(&uuid, "why".into(), me(), true).await
    );
    let new = ceg.rotate_master_key(None, me()).await.unwrap();
    println!("change: {:?}", ceg.reencrypt_all(new, me()).await);
    println!(
        "to hardware: {:?}",
        ceg.migrate_to_hardware_key(me()).await.map(|_| ())
    );
    println!("active {:?}", active_keys(&ceg).await);
    for row in held(&ceg, &SECRETS).await {
        println!(
            "{} under {}",
            text_of(&row, "description"),
            text_of(&row, "encryption_key_ref")
        );
    }
    forgotten_by_the_process(&held(&ceg, &KEYS).await);
    println!(
        "behind a restart: {:?}",
        ceg.recall_secret(&uuid, "why".into(), me(), true).await
    );
}

async fn two_waiting(s: &impl SecretsService, which: &str) {
    s.rotate_master_key(None, me()).await.unwrap();
    s.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let one = s.rotate_master_key(None, me()).await.unwrap();
    let two = s.rotate_master_key(None, me()).await.unwrap();
    println!("{which} two: {:?}", s.reencrypt_all(two, me()).await);
    println!("{which} one: {:?}", s.reencrypt_all(one, me()).await);
    println!("{which} stats: {:?}", s.get_service_stats().await);
    println!(
        "{which} store: {:?}",
        s.store_secret("b".into(), "two".into(), me()).await
    );
    println!("{which} read: {:?}", s.retrieve_secret("a", me()).await);
}

#[tokio::test]
async fn rev_two_keys_wait() {
    two_waiting(&sqlite().await.1, "sqlite").await;
    two_waiting(&CegBackend::open_in_memory().await.unwrap(), "ceg").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rev_two_change_the_key_at_one_time() {
    let mut none = 0;
    for _ in 0..40 {
        let ceg = CegBackend::open_in_memory().await.unwrap();
        ceg.rotate_master_key(None, me()).await.unwrap();
        ceg.store_secret("a".into(), "one".into(), me())
            .await
            .unwrap();
        let ceg = Arc::new(ceg);
        let calls: Vec<_> = (0..2)
            .map(|_| {
                let ceg = Arc::clone(&ceg);
                tokio::spawn(async move { change(&*ceg).await })
            })
            .collect();
        for call in calls {
            assert!(call.await.unwrap().0);
        }
        none += usize::from(active_keys(&ceg).await.is_empty());
    }
    println!("no active key behind {none} of 40");
}

/// The record of a key that was put away stays damaged. Can the store go to a sealed key?
#[tokio::test]
async fn rev_damaged_key_record_stays() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let old = ceg.rotate_master_key(None, me()).await.unwrap();
    some(&ceg).await;
    println!("change: {:?}", change(&ceg).await);
    damage(&ceg, &KEYS, KEYS.at(&[key_ref_of(&old)])).await;
    println!("change: {:?}", change(&ceg).await);
    println!("to hardware: {:?}", ceg.migrate_to_hardware_key(me()).await);
    println!("again: {:?}", ceg.migrate_to_hardware_key(me()).await);
}

/// What a key that was put away still says of a text.
#[tokio::test]
async fn rev_old_hmac_stays() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let old = ceg.rotate_master_key(None, me()).await.unwrap();
    assert!(!claim(&ceg, "1234").await);
    assert!(change(&ceg).await.0);
    let old = software_keys_get(key_ref_of(&old)).unwrap();
    let row = held(&ceg, &SECRETS).await.remove(0);
    let hmac = row.bytes("content_hmac").unwrap();
    let found = (0..10_000)
        .map(|n| format!("{n:04}"))
        .find(|t| content_hmac(&old, t) == hmac);
    println!("guessed with the old key: {found:?}");
}

/// Two records with each other's sealed columns.
#[tokio::test]
async fn rev_swapped() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    for name in ["one", "two"] {
        ceg.store_secret(name.into(), name.into(), me())
            .await
            .unwrap();
    }
    let rows = held(&ceg, &SECRETS).await;
    let (mut a, mut b) = (rows[0].clone(), rows[1].clone());
    set_sealed(
        &mut a,
        sealed_of(&rows[1]).unwrap(),
        text_of(&rows[1], "encryption_key_ref"),
    );
    set_sealed(
        &mut b,
        sealed_of(&rows[0]).unwrap(),
        text_of(&rows[0], "encryption_key_ref"),
    );
    put(&ceg, &SECRETS, vec![a, b]).await;
    println!("one says {:?}", ceg.retrieve_secret("one", me()).await);
}

/// Two of one name and one moment.
#[tokio::test]
async fn rev_one_moment() {
    let mut said = vec![];
    for _ in 0..16 {
        let (store, secrets) = sqlite().await;
        secrets.rotate_master_key(None, me()).await.unwrap();
        for text in ["first", "second"] {
            secrets
                .store_secret("a".into(), text.into(), me())
                .await
                .unwrap();
        }
        store
            .conn_handle()
            .lock()
            .execute(
                "UPDATE cirislens_secrets_secrets SET created_at = '2027-01-01 00:00:00.000'",
                [],
            )
            .unwrap();
        let ceg = CegBackend::open_in_memory().await.unwrap();
        for table in [&SECRETS, &KEYS] {
            put(&ceg, table, rows_of(&store, table)).await;
        }
        let theirs = secrets.retrieve_secret("a", me()).await.unwrap().unwrap();
        said.push((
            theirs,
            ceg.retrieve_secret("a", me()).await.unwrap().unwrap(),
        ));
    }
    println!("(sqlite, new): {said:?}");
}

/// A change from a sealed key to a sealed key.
#[tokio::test]
async fn rev_sealed_to_sealed() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let a = ceg.migrate_to_hardware_key(me()).await.unwrap();
    let b = ceg.migrate_to_hardware_key(me()).await.unwrap();
    let same = software_keys_get(key_ref_of(&a)) == software_keys_get(key_ref_of(&b));
    println!(
        "other ref {}, the same master {same}",
        key_ref_of(&a) != key_ref_of(&b)
    );
}

/// The record is lost and its places are left: what mends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rev2_what_mends_the_places() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let uuid = uuids(&ceg).await.remove(0);
    let key = SECRETS.at(&[&uuid]);
    let gone: Result<(), SecretsError> = ceg
        .store("a_loss", move |store| {
            let mut batch = Batch::default();
            batch.delete(SECRETS.rows, key);
            Ok(batch.write(store)?)
        })
        .await;
    gone.unwrap();
    println!(
        "forget: {:?}, {}",
        ceg.forget_secret(&uuid, me()).await,
        facts_of(&ceg, &uuid).await
    );
    println!("change: {:?}", change(&ceg).await);
    println!("places behind it: {}", facts_of(&ceg, &uuid).await);
    ceg.store_secret("a".into(), "two".into(), me())
        .await
        .unwrap();
    println!("a newer one: {:?}", ceg.retrieve_secret("a", me()).await);
    for uuid in uuids(&ceg).await {
        println!("forget: {:?}", ceg.forget_secret(&uuid, me()).await);
    }
    let read = ceg.retrieve_secret("a", me());
    if tokio::time::timeout(std::time::Duration::from_secs(20), read)
        .await
        .is_err()
    {
        println!("RETRIEVE HAS NOT ANSWERED IN 20 s");
        std::process::exit(7);
    }
}
