//! Probe of a review. Every block that is given back to the allocator is searched for the text of a secret first.
#![cfg(all(feature = "secrets", feature = "ceg-under-test"))]
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use ciris_persist::secrets::types::MasterKeyRef;
use ciris_persist::secrets::SecretsService;
use ciris_persist::store::ceg::CegBackend;

const TEXT: &[u8] = b"a-made-up-text-that-nobody-else-has";
const MASTER: [u8; 32] = *b"a-made-up-key-of-thirty-two-byte";

static LOOKS: AtomicBool = AtomicBool::new(false);
static TEXTS: AtomicUsize = AtomicUsize::new(0);
static KEYS: AtomicUsize = AtomicUsize::new(0);

struct Searched;

unsafe fn search(at: *const u8, size: usize) {
    if !LOOKS.load(SeqCst) {
        return;
    }
    // volatile, for the block may have bytes that were never written
    let holds = |mark: &[u8]| {
        (0..(size + 1).saturating_sub(mark.len()))
            .any(|n| (0..mark.len()).all(|m| at.add(n + m).read_volatile() == mark[m]))
    };
    if holds(TEXT) {
        TEXTS.fetch_add(1, SeqCst);
    }
    if holds(&MASTER) {
        KEYS.fetch_add(1, SeqCst);
    }
}

unsafe impl GlobalAlloc for Searched {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        System.alloc(layout)
    }
    unsafe fn dealloc(&self, at: *mut u8, layout: Layout) {
        search(at, layout.size());
        System.dealloc(at, layout);
    }
    // `realloc` is the default one: a new block, a copy, and `dealloc` of the old one
}

#[global_allocator]
static ALL: Searched = Searched;

async fn freed_by_a_change() -> (usize, usize) {
    let ceg = CegBackend::open_in_memory().await.unwrap();
    let me = || "me".to_owned();
    ceg.rotate_master_key(Some(MASTER.to_vec()), me())
        .await
        .unwrap();
    let text = String::from_utf8(TEXT.to_vec()).unwrap();
    ceg.store_secret("a".into(), text, me()).await.unwrap();
    let new: MasterKeyRef = ceg.rotate_master_key(None, me()).await.unwrap();
    LOOKS.store(true, SeqCst);
    let done = ceg.reencrypt_all(new, me()).await;
    LOOKS.store(false, SeqCst);
    assert!(done.unwrap().success);
    (TEXTS.load(SeqCst), KEYS.load(SeqCst))
}

#[tokio::test]
async fn a_change_gives_no_text_back_unwiped() {
    let (texts, keys) = freed_by_a_change().await;
    println!("blocks given back with the text: {texts}, with the old master key: {keys}");
    assert_eq!(texts, 0);
}

#[tokio::test]
async fn a_change_gives_no_text_back_unwiped_planted() {
    std::env::set_var("REV_MISTAKE", "not wiped");
    let (texts, keys) = freed_by_a_change().await;
    println!("planted: with the text: {texts}, with the old master key: {keys}");
    assert_eq!(texts, 0);
}
