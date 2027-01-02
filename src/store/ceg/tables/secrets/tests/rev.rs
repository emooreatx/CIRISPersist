//! Probes of a review. Not to be merged.
use super::super::super::{MEANWHILE, PAGE};
use super::*;

macro_rules! planted {
    ($($m:ident $what:literal $t:ident: $($n:ident)*;)*) => {$(
        mod $m {
            $(#[test]
            fn $n() {
                std::env::set_var("REV_MISTAKE", $what);
                super::super::$t();
            })*
        }
    )*};
}
// each several times, for these tests go by a window
planted! {
    stats_by_store "store:get_service_stats" the_statistics_are_of_one_moment: a b c d e f;
    stats_not_compared "not compared" the_statistics_are_of_one_moment: a b c d e f;
    stats_right "" the_statistics_are_of_one_moment: a b c;
    newest_by_store "store:retrieve_secret" the_one_before_it_is_found_while_the_newest_goes: a b c d e f;
    newest_not_compared "not compared" the_one_before_it_is_found_while_the_newest_goes: a b c d e f;
    newest_right "" the_one_before_it_is_found_while_the_newest_goes: a b c;
    secrets_by_store "store:list_stored_secrets" the_list_of_secrets_is_of_one_moment: a b c;
    looks_by_store "store:get_access_logs" the_list_of_looks_is_of_one_moment: a b c;
}

/// One record comes and another goes in the middle of the next walk over this space.
async fn meanwhile(
    ceg: &CegBackend,
    space: ceg_store::types::Space,
    table: &'static Table,
    (comes, goes): (Row, Row),
) {
    let at: Result<usize, SecretsError> = ceg
        .store("a_look", |store| Ok(std::ptr::from_ref(store) as usize))
        .await;
    let did = move |store: &CegStore| {
        let mut batch = Batch::default();
        table.put(store, &mut batch, &comes).unwrap();
        let goes = table.key_of(&goes).unwrap();
        assert!(table.delete(store, &mut batch, &goes).unwrap());
        batch.write(store).unwrap();
    };
    let all = (at.unwrap(), space, Box::new(did) as Box<_>);
    MEANWHILE.lock().unwrap().push(all);
}

/// The newest of a name goes, and the one before it comes, when its place was read and its record was not. No window.
#[tokio::test]
async fn sure_newest() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    ceg.rotate_master_key(None, me()).await.unwrap();
    ceg.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let there = held(&ceg, &SECRETS).await.remove(0);
    let mut comes = there.clone();
    comes.set("secret_uuid", Uuid::new_v4().to_string());
    meanwhile(&ceg, SECRETS.lists, &SECRETS, (comes, there)).await;
    let read = ceg.retrieve_secret("a", me()).await.unwrap();
    assert!(MEANWHILE.lock().unwrap().is_empty(), "nothing came between");
    assert_eq!(read.as_deref(), Some("one"));
}

/// The last record goes and the first comes, when the first page of keys was read. No window.
#[tokio::test]
async fn sure_stats() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let mut rows: Vec<Row> = (0..PAGE + 9)
        .map(|_| {
            let mut row = new_row(Uuid::new_v4(), "a", Sensitivity::Low, "p");
            row.set("created_at", filled_in(now()));
            row
        })
        .collect();
    rows.sort_by_key(|row| SECRETS.key_of(row).unwrap());
    let (first, last) = (rows.remove(0), rows.last().unwrap().clone());
    let there = rows.len() as u64;
    put(&ceg, &SECRETS, rows).await;
    meanwhile(&ceg, SECRETS.rows, &SECRETS, (first, last)).await;
    let stats = ceg.get_service_stats().await.unwrap();
    assert!(MEANWHILE.lock().unwrap().is_empty(), "nothing came between");
    assert_eq!(stats.total_secrets, there);
}

macro_rules! planted_here {
    ($($m:ident $what:literal $t:ident;)*) => {$(
        #[test]
        fn $m() {
            std::env::set_var("REV_MISTAKE", $what);
            $t();
        }
    )*};
}
planted_here! {
    sure_newest_by_store "store:retrieve_secret" sure_newest;
    sure_newest_not_compared "not compared" sure_newest;
    sure_stats_by_store "store:get_service_stats" sure_stats;
    sure_stats_not_compared "not compared" sure_stats;
}

/// What a damaged key record still does for a secret, and what is left when it was deleted. And what the host hears.
async fn a_damaged_key(deleted: bool) {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let old = ceg.migrate_to_hardware_key(me()).await.unwrap();
    ceg.store_secret("a".into(), "one".into(), me())
        .await
        .unwrap();
    let was = held(&ceg, &SECRETS).await.remove(0);
    if deleted {
        damage(&ceg, &KEYS, KEYS.at(&[key_ref_of(&old)])).await;
    }
    let healthy = ceg.is_healthy().await;
    println!("DELETED {deleted}: healthy {healthy:?}");
    println!("heard before: {:?}", ceg.news().damaged);
    println!("change: {:?}", change(&ceg).await);
    println!("heard after: {:?}", ceg.news().damaged);
    println!("well: {:?}", ceg.news().is_well());
    let looks = ceg.get_access_logs(None, 2).await.unwrap();
    for look in looks {
        let of = (look.operation, look.success, look.purpose, look.error);
        println!("look: {of:?}");
    }
    let stats = ceg.get_service_stats().await.unwrap();
    println!("rotations {}", stats.rotation_count);
    // somebody puts the record of before the change back, and the process is a new one
    put(&ceg, &SECRETS, vec![was]).await;
    if !deleted {
        damage(&ceg, &KEYS, KEYS.at(&[key_ref_of(&old)])).await;
    }
    software_keys_remove(key_ref_of(&old));
    println!("put back: {:?}", ceg.retrieve_secret("a", me()).await);
    println!("and a change: {:?}", change(&ceg).await);
}

#[tokio::test]
async fn probe_damaged_key_deleted() {
    a_damaged_key(true).await;
}

#[tokio::test]
async fn probe_damaged_key_still_there() {
    a_damaged_key(false).await;
}

/// What a host can notice of a change to a sealed key in a store that lost facts.
#[tokio::test]
async fn probe_what_is_heard_of_a_loss() {
    let _one = ONE.lock().await;
    let _platform = Platform::new();
    let dir = tempfile::tempdir().unwrap();
    let ceg = CegBackend::open(dir.path()).await.unwrap();
    ceg.migrate_to_hardware_key(me()).await.unwrap();
    some(&ceg).await;
    let ceg = opened_after_a_loss(ceg, dir.path()).await;
    println!("lost: {}", ceg.news().records_lost);
    println!("answer: {:?}", ceg.migrate_to_hardware_key(me()).await);
    let look = ceg.get_access_logs(None, 1).await.unwrap().remove(0);
    println!("look: {:?} {:?}", look.success, look.error);
    for answers in ceg.news().answers {
        let said = format!("{answers:?}");
        if said.contains("migrate_to_hardware_key") || said.contains("reencrypt_all") {
            println!("news: {said}");
        }
    }
}

/// The sealed columns of two claimed secrets are exchanged, and then the key is changed.
#[tokio::test]
async fn probe_exchanged_and_changed() {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let key = ceg.rotate_master_key(None, me()).await.unwrap();
    for (text, name) in [("alpha", "of the bank"), ("beta", "of the forum")] {
        ceg.try_claim_secret(text, name, Sensitivity::High, vec![], me())
            .await
            .unwrap();
    }
    let rows = held(&ceg, &SECRETS).await;
    let mut now = rows.clone();
    for (n, from) in [(0, 1), (1, 0)] {
        let under = text_of(&rows[from], "encryption_key_ref");
        set_sealed(&mut now[n], sealed_of(&rows[from]).unwrap(), under);
    }
    put(&ceg, &SECRETS, now).await;
    let say = async |when: &str, key: &MasterKeyRef| {
        let key = software_keys_get(key_ref_of(key)).unwrap();
        for row in held(&ceg, &SECRETS).await {
            let text = sealed_of(&row).unwrap().text(&key).unwrap();
            let fits = row.bytes("content_hmac").unwrap() == content_hmac(&key, &text);
            println!(
                "{when}: {} says {}, its HMAC fits {fits}",
                text_of(&row, "description"),
                String::from_utf8_lossy(&text)
            );
        }
        let again = ceg.try_claim_secret("alpha", "x", Sensitivity::High, vec![], me());
        if let ClaimResult::AlreadyClaimed(r) = again.await.unwrap() {
            println!("{when}: alpha is known as {}", r.description);
        }
    };
    say("exchanged", &key).await;
    let new = ceg.rotate_master_key(None, me()).await.unwrap();
    let done = ceg.reencrypt_all(new.clone(), me()).await.unwrap();
    println!("change {} {:?}", done.success, done.failures);
    say("changed", &new).await;
}

/// The record of a key that was put away is damaged on the disk. What the host hears before and behind the change that deletes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disk_damaged_key() {
    for anew in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let ceg = CegBackend::open(dir.path()).await.unwrap();
        let old = ceg.rotate_master_key(None, me()).await.unwrap();
        some(&ceg).await;
        assert!(change(&ceg).await.0);
        drop(ceg);
        let (file, key) = (
            dir.path().join("own-00000001"),
            KEYS.at(&[key_ref_of(&old)]),
        );
        let mut bytes = std::fs::read(&file).unwrap();
        // the newest writing of this record: its key is in the head, and its value behind it
        let places: Vec<usize> = (0..bytes.len() - 32)
            .filter(|at| bytes[*at..*at + 32] == key[..])
            .collect();
        println!("DISK anew {anew}: the key is at {places:?}");
        for at in places {
            bytes[at + 32 + 12] ^= 0x55;
        }
        std::fs::write(&file, bytes).unwrap();
        if anew {
            std::fs::remove_file(dir.path().join("index")).unwrap();
        }
        let ceg = CegBackend::open_anew(dir.path()).await.unwrap();
        let say = |when: &str| {
            let news = ceg.news();
            println!(
                "{when}: well {}, damaged {:?}, at the open {}, lost {}",
                news.is_well(),
                news.damaged,
                news.damage_at_open.len(),
                news.records_lost
            );
        };
        say("opened");
        let stats = ceg.get_service_stats().await.unwrap();
        println!("rotations {}", stats.rotation_count);
        say("asked");
        let (success, n, failures) = change(&ceg).await;
        println!("change {success} {n} {failures:?}");
        say("changed");
        let look = ceg.get_access_logs(None, 1).await.unwrap().remove(0);
        println!(
            "look {:?} {:?} {:?}",
            look.success, look.purpose, look.error
        );
        let stats = ceg.get_service_stats().await.unwrap();
        println!("rotations {}", stats.rotation_count);
        drop(ceg);
        let ceg = CegBackend::open_anew(dir.path()).await.unwrap();
        println!(
            "opened again: well {}, damaged {:?}",
            ceg.news().is_well(),
            ceg.news().damaged
        );
    }
}
