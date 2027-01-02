//! `EncryptedKVStore` — app-layer XChaCha20-Poly1305 encrypted key/value
//! store over the bundled rusqlite (v9.2.0, CIRISPersist#243 part 3).
//!
//! # What this is
//!
//! A small, sovereign/edge-local encrypted key/value box. CIRISEdge layers
//! the openmls [`StorageProvider`] cold-state (MLS group state, ratchet
//! trees, secrets) on top of this surface so that the at-rest database file
//! is **opaque** to anyone who reads the bytes off disk without the boot
//! passphrase — the "cold-state opacity" property (CEWP
//! [`FSD/SCOPE_PRIVACY.md`](https://github.com/CIRISAI/CEWP/blob/main/FSD/SCOPE_PRIVACY.md)
//! §7.8 phone-class degraded posture).
//!
//! # Why NOT SQLCipher
//!
//! Operator-ratified: SQLCipher (or rusqlite's `bundled-sqlcipher`) would
//! change the shared `libsqlite3-sys` across all 7 wheel platforms — a
//! cross-platform C-build risk we explicitly reject. Instead the values
//! **and** keys are sealed at the **application layer** with the CIRISVerify
//! v6.3.0 scope-privacy crypto (pure-Rust `chacha20poly1305` / `hmac` /
//! `hkdf`): NO new C dependency, NO change to the shared bundled rusqlite,
//! NO wheel risk. The store uses the same bundled rusqlite every other
//! sqlite-backed surface in persist uses; only the *contents* of the rows
//! are sealed.
//!
//! # On-disk shape (`encrypted_kv` table)
//!
//! | column      | contents                                              |
//! |-------------|-------------------------------------------------------|
//! | `ns_blind`  | `HMAC-SHA3-256(K_blind, ns_bytes)` — namespace blind  |
//! | `key_blind` | `HMAC-SHA3-256(K_blind, ns_bytes ‖ key)` — key blind  |
//! | `nonce`     | 24-byte CSPRNG XChaCha nonce for `value_ct`           |
//! | `value_ct`  | `xchacha::seal(K_value(ns), nonce, value)`            |
//! | `key_nonce` | 24-byte CSPRNG XChaCha nonce for `key_ct`             |
//! | `key_ct`    | `xchacha::seal(K_value(ns), key_nonce, key)`          |
//!
//! `PRIMARY KEY (ns_blind, key_blind)`. **No plaintext namespace, key, or
//! value byte ever touches the file** — the blinds are keyed HMACs (not
//! reversible) and the value/key are AEAD-sealed. The sealed *plaintext
//! key* (`key_ct`) is stored so [`scan`](EncryptedKVStore::scan) can
//! recover plaintext keys for prefix filtering (blinded keys aren't
//! prefix-queryable, by construction).
//!
//! # Key hierarchy (derived from the boot passphrase)
//!
//! All derivations are HKDF-SHA3-256 / HMAC-SHA3-256 — the CIRISVerify
//! v6.3.0 scope-privacy primitives ([`ciris_crypto::kdf::hkdf_sha3_256`],
//! [`ciris_crypto::hmac::sha3_256`]).
//!
//! ```text
//! root      = HKDF-SHA3-256(salt = FIXED_APP_SALT, ikm = passphrase,
//!                           info = "ciris-persist/encrypted-kv/root/v1",  32)
//! K_blind   = HKDF-SHA3-256(salt = root,           ikm = [],
//!                           info = "ciris-persist/encrypted-kv/blind/v1", 32)
//! K_value(ns) = HKDF-SHA3-256(salt = root,         ikm = ns_bytes,
//!                           info = "ciris-persist/encrypted-kv/value/v1", 32)
//! ```
//!
//! `K_value` is namespace-bound (the namespace is the HKDF `ikm`), so a
//! ciphertext sealed under namespace `a` can never be opened under
//! namespace `b` even if an attacker mislabels the row — namespace
//! isolation is cryptographic, not just a `WHERE` clause.
//!
//! # Boot UX — refuse-to-open-without + wrong-passphrase fail-fast
//!
//! On open the store write-once seals a known constant under the
//! `__verifier__` namespace. On every subsequent open it re-opens that
//! sealed constant; a wrong passphrase derives a different `root` →
//! different `K_value("__verifier__")` → the AEAD open fails its Poly1305
//! tag → [`KVError::WrongPassphrase`]. The store **refuses to operate**
//! rather than silently starting with a bad key.
//!
//! # Where the key comes from — two openers
//!
//! - **`Engine::open_mls_state(path)`** (v50.0.0, CIRISPersist#920) — the
//!   durable MLS-state store. persist supplies the key: HKDF(root,
//!   [`MLS_STATE_CONTEXT`]) through CIRISVerify's `derive_symmetric_key`,
//!   where the root is what the persisted content-master row resolves to on
//!   this host — the hardware-sealed seed (TPM / Keystore / Secure Enclave)
//!   or the persisted software content master — and the custody class is
//!   returned by name ([`MlsStateCustody`]). The host passes a path and
//!   nothing else. (v49's `XChaChaKvStore::open_mls_state` is removed.)
//! - **[`XChaChaKvStore::open`] / [`open_in_memory`](XChaChaKvStore::open_in_memory)**
//!   — a caller-supplied passphrase (`&[u8]`). Whoever releases that
//!   passphrase (an operator-held secret, FSD §7.8's phone-class tier) is
//!   the caller's responsibility. A public id (a room id) is not a
//!   passphrase.
//!
//! Derived keys and the passphrase copy are zeroized on drop where
//! practical.
//!
//! # Where the pairs are (CIRISPersist#1389)
//!
//! An engine on the CEG store keeps the pairs of `open_mls_state(path)` in
//! that store, apart for each path, and takes over the SQLite file that an
//! earlier release left at the path. On every other engine, and with a
//! caller's passphrase, they are in the SQLite file at the path. The keys
//! and the sealed bytes are the same in both.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(feature = "ceg")]
use crate::store::ceg::SealedPairs;
use parking_lot::Mutex;
use rusqlite::{Connection, OptionalExtension};
use zeroize::{Zeroize, Zeroizing};

/// v49.0.0 (CIRISPersist#911) — HKDF `context` under which the durable MLS
/// state store's key derives from the content master's root, beside
/// `secrets-store-master-v1` and
/// [`crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT`]
/// (`Engine::open_mls_state`). v50.0.0 (#920): the root is whatever the
/// persisted `federation_content_master` row resolves to on this host — the
/// hardware-sealed seed or the software content master. **Stable wire
/// constant** — changing it derives a different key, and every store opened
/// under the old one then refuses with [`KVError::WrongPassphrase`].
pub const MLS_STATE_CONTEXT: &str = "mls-state-at-rest-v1";

/// v50.0.0 (CIRISPersist#920) — which root keys a durable MLS-state store,
/// never a preference: a software store is a class, not a failure
/// (CC 4.2.2.1), and it is reported by name so a host logs it. It is the
/// persisted content-master row's `key_kind` — except under the v49
/// compatibility arm, where a software row's store proves (by opening) to be
/// keyed from the hardware seed and is reported `Hardware` with a
/// `legacy-v49-hardware-keyed-under-software-row` descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MlsStateCustodyKind {
    /// Derived from the hardware-sealed seed (TPM / Keystore / Secure
    /// Enclave) — the row says `key_kind='hardware'`.
    Hardware,
    /// Derived from the persisted software content master — the row says
    /// `key_kind='software'`. Honest about being software
    /// (`BLOB_ENCRYPTION_AT_REST.md` §4.3).
    Software,
}

impl MlsStateCustodyKind {
    /// `"hardware"` | `"software"` — the row's own vocabulary.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            MlsStateCustodyKind::Hardware => "hardware",
            MlsStateCustodyKind::Software => "software",
        }
    }
}

/// v50.0.0 (CIRISPersist#920) — the custody a durable MLS-state store was
/// opened under, returned beside the store by `Engine::open_mls_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MlsStateCustody {
    /// Hardware or software, from the persisted content-master row.
    pub kind: MlsStateCustodyKind,
    /// Provenance: the root, the HKDF context, and the row's own
    /// descriptor. Carries no key material.
    pub descriptor: String,
}

/// Key id under which the software content master is presented to
/// CIRISVerify's `derive_symmetric_key` (see [`SoftwareRootAsSeed`]).
const SOFTWARE_ROOT_KEY_ID: &str = "federation-content-master-software";

/// v50.0.0 (#920 re-check) — why the hardware root produced no key, TYPED so
/// the opener never reads a message to decide. Under a hardware row both
/// are §11.7 ([`KVError::HardwareCustodyUnavailable`]). Under the v49
/// compatibility arm they part: with no hardware backing v49's opener
/// refused, so no v49-keyed store can exist and a refused store is simply
/// wrong-keyed ([`KVError::WrongPassphrase`]); with backing present but the
/// seed unusable the reason is kept.
#[derive(Debug)]
pub(crate) enum HardwareRootError {
    /// This host's secure storage is not hardware-backed. Constructed only
    /// by the `secrets` derivation; a build without it answers `Unreachable`.
    #[cfg_attr(not(feature = "secrets"), allow(dead_code))]
    NotHardwareBacked(String),
    /// Hardware backing is (or may be) present; the seed cannot be used.
    Unreachable(String),
}

impl std::fmt::Display for HardwareRootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HardwareRootError::NotHardwareBacked(m) => {
                write!(f, "no hardware-backed secure storage on this host: {m}")
            }
            HardwareRootError::Unreachable(m) => {
                write!(f, "the hardware-sealed seed cannot be used: {m}")
            }
        }
    }
}

#[cfg(feature = "secrets")]
impl From<crate::secrets::hardware::HardwareDeriveError> for HardwareRootError {
    fn from(e: crate::secrets::hardware::HardwareDeriveError) -> Self {
        use crate::secrets::hardware::HardwareDeriveError as E;
        match e {
            E::NotHardwareBacked(m) => HardwareRootError::NotHardwareBacked(m),
            E::Unreachable(m) | E::Crypto(m) => HardwareRootError::Unreachable(m),
        }
    }
}

/// What the hardware derivation hook returns: the key and its descriptor.
pub(crate) type HardwareRootResult = Result<(Zeroizing<Vec<u8>>, String), HardwareRootError>;

/// XChaCha20-Poly1305 key length (bytes).
const KEY_LEN: usize = 32;

/// XChaCha20-Poly1305 nonce length (bytes). The 24-byte nonce is what
/// makes random per-seal nonces safe (collision probability negligible).
const NONCE_LEN: usize = ciris_crypto::xchacha::NONCE_LEN;

/// Fixed application salt for the root HKDF. This is a *domain separator*,
/// not a secret: it binds the root derivation to this exact store
/// (`ciris-persist/encrypted-kv`) so the same passphrase used elsewhere
/// derives unrelated keys. Hard-coded (no env override) so a deployment
/// can't accidentally desync the salt and lock itself out.
const FIXED_APP_SALT: &[u8] = b"ciris-persist/encrypted-kv/app-salt/v1";

/// HKDF `info` for the root key.
const INFO_ROOT: &[u8] = b"ciris-persist/encrypted-kv/root/v1";
/// HKDF `info` for the blinding key.
const INFO_BLIND: &[u8] = b"ciris-persist/encrypted-kv/blind/v1";
/// HKDF `info` for the per-namespace value key.
const INFO_VALUE: &[u8] = b"ciris-persist/encrypted-kv/value/v1";

/// Reserved namespace holding the passphrase verifier row. Callers must
/// not use it (rejected with [`KVError::InvalidArgument`]).
const VERIFIER_NS: &str = "__verifier__";
/// The known plaintext sealed under [`VERIFIER_NS`] at first open and
/// re-opened on every subsequent open to detect a wrong passphrase.
const VERIFIER_PLAINTEXT: &[u8] = b"ciris-persist/encrypted-kv/verifier/v1";
/// The fixed key (within [`VERIFIER_NS`]) the verifier row is stored under.
const VERIFIER_KEY: &[u8] = b"verifier";

/// Passphrase-INDEPENDENT `ns_blind` for the verifier row. The verifier
/// must live at a fixed, key-independent location so that on reopen **any**
/// passphrase addresses the *same* row — otherwise a wrong passphrase would
/// derive a different blind, find no row, and silently re-seal a fresh
/// verifier instead of failing. These are fixed SHA3-domain constants
/// (32 bytes each, the HMAC-SHA3-256 output width), not secrets. The
/// `__verifier__` namespace is reserved (callers are rejected), so there is
/// no collision with real `(ns_blind, key_blind)` rows. The AEAD open under
/// the passphrase-derived `K_value(__verifier__)` is the sole discriminator.
const VERIFIER_NS_BLIND: [u8; 32] = *b"ciris-persist/enc-kv/verif/ns/v1";
const VERIFIER_KEY_BLIND: [u8; 32] = *b"ciris-persist/enc-kv/verif/key/1";

/// Typed error for the [`EncryptedKVStore`] surface. Stable shape:
/// callers (CIRISEdge's openmls `StorageProvider` adapter) match on the
/// variant, not the message.
#[derive(Debug)]
pub enum KVError {
    /// The boot passphrase failed the `__verifier__` AEAD check (or a
    /// stored row failed to open). The store refuses to operate.
    WrongPassphrase,
    /// An AEAD open failed for a row that is not the verifier — a tampered
    /// / corrupt ciphertext, or a key/value sealed under a mismatched
    /// namespace. Opaque by design (we don't branch on the AEAD reason).
    AuthFailure(String),
    /// A crypto primitive (HKDF / HMAC / seal / RNG) faulted. Rare.
    Crypto(String),
    /// The underlying rusqlite backend errored.
    Backend(String),
    /// Caller passed an invalid argument (empty namespace, reserved
    /// namespace, etc.).
    InvalidArgument(String),
    /// v49.0.0 (CIRISPersist#911); narrowed in v50.0.0 (#920) —
    /// **`BLOB_ENCRYPTION_AT_REST.md` §11.7**, in two shapes. (1) The
    /// persisted content-master row says `key_kind='hardware'` and the
    /// hardware-sealed seed it was derived from cannot be reached on this
    /// host (the keyring directory is gone, `CIRIS_DATA_DIR` is unset, the
    /// TPM is absent, or the build lacks `secrets`). The store is not
    /// opened and nothing is written; no seed is minted, because a new seed
    /// would be a different root and the content corpus sealed under the
    /// old one would become unreadable. A host WITHOUT hardware is not this
    /// case: its row says software and the store opens under
    /// [`MlsStateCustodyKind::Software`]. (2) The v49 compatibility arm: the
    /// row says software, the store is in use and refuses the software-root
    /// key, and the one other key it may hold — v49's, from the hardware seed
    /// — cannot be used although hardware-backed storage is present; the
    /// message carries that reason. With NO hardware backing v49 could never
    /// have keyed the store, so that case is [`KVError::WrongPassphrase`], as
    /// is a store both keys were tried against. The split is typed
    /// (`HardwareRootError`), never read from a message. A room id is not a
    /// passphrase.
    HardwareCustodyUnavailable(String),
    /// CIRISPersist#1389, the CEG store only — **the content master this file is keyed from is lost or cannot be read**, and none
    /// is made in its place until the host decides. The file was not touched, and opens when the master is back.
    #[cfg(feature = "ceg")]
    ContentKeyMissing(crate::store::ceg::KeyMissing),
    /// CIRISPersist#1389, the CEG store only — **the content master this file was keyed from was lost, and the host ordered a new
    /// one.** The file is whole and was not touched. The device is not out of its rooms: it cannot read what it kept of them.
    #[cfg(feature = "ceg")]
    ContentMasterMadeAnew {
        /// When the new master was made.
        made: chrono::DateTime<chrono::Utc>,
        /// What can be done.
        remedy: &'static str,
        /// What the open said.
        source: Box<KVError>,
    },
}

impl std::fmt::Display for KVError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(feature = "ceg")]
            KVError::ContentKeyMissing(missing) => write!(f, "encrypted-kv: {missing}"),
            #[cfg(feature = "ceg")]
            KVError::ContentMasterMadeAnew {
                made,
                remedy,
                source,
            } => write!(
                f,
                "encrypted-kv: the content master this store is keyed from was missing, and a new one was \
                 ordered at {made}. The file is not touched. {remedy}. ({source})"
            ),
            KVError::WrongPassphrase => write!(
                f,
                "encrypted-kv: wrong passphrase (verifier AEAD open failed) — refusing to operate"
            ),
            KVError::AuthFailure(m) => write!(f, "encrypted-kv: AEAD open failed: {m}"),
            KVError::Crypto(m) => write!(f, "encrypted-kv: crypto fault: {m}"),
            KVError::Backend(m) => write!(f, "encrypted-kv: backend error: {m}"),
            KVError::InvalidArgument(m) => write!(f, "encrypted-kv: invalid argument: {m}"),
            KVError::HardwareCustodyUnavailable(m) => write!(
                f,
                "encrypted-kv: the hardware-sealed seed this store is keyed from is \
                 unreachable — not opened, nothing minted \
                 (BLOB_ENCRYPTION_AT_REST.md §11.7): {m}"
            ),
        }
    }
}

impl std::error::Error for KVError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            #[cfg(feature = "ceg")]
            KVError::ContentMasterMadeAnew { source, .. } => Some(source),
            #[cfg(feature = "ceg")]
            KVError::ContentKeyMissing(missing) => Some(missing),
            _ => None,
        }
    }
}

/// A recovered `(plaintext_key, plaintext_value)` pair — the
/// [`EncryptedKVStore::scan`] element type.
pub type KvPair = (Vec<u8>, Vec<u8>);

impl From<rusqlite::Error> for KVError {
    fn from(e: rusqlite::Error) -> Self {
        KVError::Backend(e.to_string())
    }
}

/// App-layer encrypted key/value store.
///
/// Async surface mirrors the [`crate::federation::BlobStorage`] trait
/// style — `impl Future<Output = …> + Send` (Rust 1.75+ async-fn-in-trait
/// via the desugared form; not object-safe). `ns` is a UTF-8 namespace;
/// `key` / `value` are arbitrary bytes.
pub trait EncryptedKVStore: Send + Sync {
    /// Fetch the value stored at `(ns, key)`, or `None` if absent.
    fn get(
        &self,
        ns: &str,
        key: &[u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, KVError>> + Send;

    /// Store `value` at `(ns, key)`, overwriting any existing value.
    fn put(
        &self,
        ns: &str,
        key: &[u8],
        value: &[u8],
    ) -> impl Future<Output = Result<(), KVError>> + Send;

    /// Delete `(ns, key)`. A no-op (Ok) if the key is absent.
    fn delete(&self, ns: &str, key: &[u8]) -> impl Future<Output = Result<(), KVError>> + Send;

    /// Return every `(plaintext_key, plaintext_value)` in `ns` whose key
    /// starts with `prefix`. O(namespace size) — adequate for MLS group
    /// state. Blinded keys aren't prefix-queryable, so this opens each
    /// row's sealed plaintext key, filters, then opens the value.
    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
    ) -> impl Future<Output = Result<Vec<KvPair>, KVError>> + Send;
}

/// XChaCha20-Poly1305-backed [`EncryptedKVStore`].
///
/// The pairs are in the engine's own store, where that is the CEG store and
/// [`crate::Engine::open_mls_state`] opened this one. **It keeps that store
/// open as long as it lives.** Otherwise it is
/// backed by a **dedicated** rusqlite [`Connection`] (its own DB file,
/// separate from the federation-directory DB) wrapped in
/// `Arc<Mutex<…>>`, mirroring [`crate::store::sqlite::SqliteBackend`]'s
/// sync-`Connection`-in-async pattern. The table is self-created on open
/// (no refinery migration — this is a standalone local store, not part of
/// the versioned federation schema).
pub struct XChaChaKvStore {
    place: Place,
    /// Derived key material. Zeroized on drop.
    keys: Keys,
}

/// Where the sealed pairs are.
enum Place {
    Sqlite(Arc<Mutex<Connection>>),
    #[cfg(feature = "ceg")]
    Ceg(Box<SealedPairs>),
}

/// A pair as it is kept: the columns of `encrypted_kv`. Nothing of it is in
/// clear.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Sealed {
    pub(crate) ns_blind: Vec<u8>,
    pub(crate) key_blind: Vec<u8>,
    pub(crate) nonce: Vec<u8>,
    pub(crate) value_ct: Vec<u8>,
    pub(crate) key_nonce: Vec<u8>,
    pub(crate) key_ct: Vec<u8>,
}

/// Derived key hierarchy. Held only in memory; zeroized on drop.
pub(crate) struct Keys {
    /// Root key (HKDF over the passphrase). Retained so per-namespace
    /// `K_value` can be derived lazily on each op.
    root: [u8; KEY_LEN],
    /// Blinding key for namespace/key HMACs.
    k_blind: [u8; KEY_LEN],
}

impl Drop for Keys {
    fn drop(&mut self) {
        self.root.zeroize();
        self.k_blind.zeroize();
    }
}

impl Keys {
    /// Where the verifier is: the blinds of its namespace and of its key.
    #[cfg(feature = "ceg")]
    pub(crate) const VERIFIER_AT: [[u8; 32]; 2] = [VERIFIER_NS_BLIND, VERIFIER_KEY_BLIND];

    /// A verifier, sealed anew: what the first open of a store writes.
    pub(crate) fn verifier(&self) -> Result<Sealed, KVError> {
        let k_value = self.k_value(VERIFIER_NS.as_bytes())?;
        let (nonce, value_ct) = seal(&k_value, VERIFIER_PLAINTEXT)?;
        let (key_nonce, key_ct) = seal(&k_value, VERIFIER_KEY)?;
        Ok(Sealed {
            ns_blind: VERIFIER_NS_BLIND.to_vec(),
            key_blind: VERIFIER_KEY_BLIND.to_vec(),
            nonce: nonce.to_vec(),
            value_ct,
            key_nonce: key_nonce.to_vec(),
            key_ct,
        })
    }

    /// Does this verifier open under these keys? [`KVError::WrongPassphrase`]
    /// if not.
    pub(crate) fn check(&self, verifier: &Sealed) -> Result<(), KVError> {
        let k_value = self.k_value(VERIFIER_NS.as_bytes())?;
        let nonce = to_nonce(&verifier.nonce)?;
        match ciris_crypto::xchacha::open(&k_value, &nonce, &verifier.value_ct) {
            Ok(opened) if opened.as_slice() == VERIFIER_PLAINTEXT => Ok(()),
            // the derived key is wrong, so the passphrase is
            _ => Err(KVError::WrongPassphrase),
        }
    }

    /// Derive the root + blinding keys from the boot passphrase.
    pub(crate) fn derive(passphrase: &[u8]) -> Result<Keys, KVError> {
        let mut root_v =
            ciris_crypto::kdf::hkdf_sha3_256(passphrase, FIXED_APP_SALT, INFO_ROOT, KEY_LEN)
                .map_err(|e| KVError::Crypto(format!("hkdf root: {e}")))?;
        let mut root = [0u8; KEY_LEN];
        root.copy_from_slice(&root_v);
        root_v.zeroize();

        // K_blind = HKDF(salt = root, ikm = [], info = blind). Empty ikm is
        // valid — the root provides all the entropy as the HKDF salt.
        let mut blind_v = ciris_crypto::kdf::hkdf_sha3_256(&[], &root, INFO_BLIND, KEY_LEN)
            .map_err(|e| KVError::Crypto(format!("hkdf blind: {e}")))?;
        let mut k_blind = [0u8; KEY_LEN];
        k_blind.copy_from_slice(&blind_v);
        blind_v.zeroize();

        Ok(Keys { root, k_blind })
    }

    /// Derive the per-namespace value key. The namespace is the HKDF
    /// `ikm`, binding the AEAD key to the namespace cryptographically.
    /// Returned in a [`Zeroizing`] wrapper so the per-op key is scrubbed
    /// when the caller's frame drops; deref to `&[u8; 32]` for the AEAD.
    fn k_value(&self, ns_bytes: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, KVError> {
        let mut v = ciris_crypto::kdf::hkdf_sha3_256(ns_bytes, &self.root, INFO_VALUE, KEY_LEN)
            .map_err(|e| KVError::Crypto(format!("hkdf value: {e}")))?;
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(&v);
        v.zeroize();
        Ok(Zeroizing::new(k))
    }

    /// Whether the sealed key of this pair is the one that it stands at. A pair that was laid in another one's place has the other's
    /// key with it.
    #[cfg(feature = "ceg")]
    fn is_in_its_place(
        &self,
        ns_bytes: &[u8],
        k_value: &[u8; KEY_LEN],
        pair: &Sealed,
    ) -> Result<(), KVError> {
        let key = Zeroizing::new(unseal(k_value, &pair.key_nonce, &pair.key_ct)?);
        if self.key_blind(ns_bytes, &key)[..] == pair.key_blind[..] {
            return Ok(());
        }
        Err(KVError::AuthFailure(
            "this is the pair of another key".into(),
        ))
    }

    /// `ns_blind = HMAC-SHA3-256(K_blind, ns_bytes)`.
    fn ns_blind(&self, ns_bytes: &[u8]) -> [u8; 32] {
        ciris_crypto::hmac::sha3_256(&self.k_blind, ns_bytes)
    }

    /// `key_blind = HMAC-SHA3-256(K_blind, ns_bytes ‖ key)`. The namespace
    /// prefix means the same key in two namespaces blinds differently.
    fn key_blind(&self, ns_bytes: &[u8], key: &[u8]) -> [u8; 32] {
        let mut msg = Vec::with_capacity(ns_bytes.len() + key.len());
        msg.extend_from_slice(ns_bytes);
        msg.extend_from_slice(key);
        let h = ciris_crypto::hmac::sha3_256(&self.k_blind, &msg);
        msg.zeroize();
        h
    }
}

/// Generate a fresh 24-byte XChaCha nonce from the OS CSPRNG.
fn random_nonce() -> Result<[u8; NONCE_LEN], KVError> {
    let v = ciris_crypto::random::bytes(NONCE_LEN)
        .map_err(|e| KVError::Crypto(format!("random nonce: {e}")))?;
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(&v);
    Ok(n)
}

/// Seal `plaintext` under `key` with a fresh CSPRNG nonce. Returns
/// `(nonce, ciphertext‖tag)`.
pub(crate) fn seal(
    key: &[u8; KEY_LEN],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), KVError> {
    let nonce = random_nonce()?;
    let ct = ciris_crypto::xchacha::seal(key, &nonce, plaintext)
        .map_err(|e| KVError::Crypto(format!("seal: {e}")))?;
    Ok((nonce, ct))
}

impl XChaChaKvStore {
    /// Open (or create) the store at `path` with the boot `passphrase`.
    ///
    /// Self-creates the `encrypted_kv` table, derives the key hierarchy,
    /// and runs the passphrase verifier:
    /// - first open ever → write-once seals the [`VERIFIER_PLAINTEXT`]
    ///   constant under [`VERIFIER_NS`];
    /// - subsequent opens → re-open the verifier row. A wrong passphrase
    ///   ⇒ [`KVError::WrongPassphrase`] and the store is NOT returned.
    ///
    /// `passphrase` is taken by `&[u8]`; the hardware-key custodian that
    /// released it is the caller's responsibility (see module docs).
    pub fn open(path: impl AsRef<Path>, passphrase: &[u8]) -> Result<Self, KVError> {
        let conn = Connection::open(path).map_err(|e| KVError::Backend(e.to_string()))?;
        Self::from_connection(conn, passphrase)
    }

    /// Open an in-memory store (tests). Same key derivation + verifier
    /// path as [`open`](Self::open); the DB lives only for the process.
    pub fn open_in_memory(passphrase: &[u8]) -> Result<Self, KVError> {
        let conn = Connection::open_in_memory().map_err(|e| KVError::Backend(e.to_string()))?;
        Self::from_connection(conn, passphrase)
    }

    /// v50.0.0 (CIRISPersist#920) — **open the durable MLS-state store at
    /// `path` under the root the persisted content-master row names.** The
    /// public door is `Engine::open_mls_state(path)`, which loads (or, on a
    /// host that has sealed nothing yet, initialises) the
    /// `federation_content_master` row and hands its fields here; this
    /// module takes no backend import.
    ///
    /// **Clean break:** v49's bare `XChaChaKvStore::open_mls_state(path)` is
    /// REMOVED. It asked the hardware seed only, so on every software host
    /// (CI, dev, a server without a TPM) it could only refuse.
    ///
    /// The key is HKDF(root, [`MLS_STATE_CONTEXT`]) through CIRISVerify's
    /// `derive_symmetric_key` in both arms — the same function, salt and
    /// `info`; only the root differs:
    ///
    /// - `key_kind = "hardware"` → the hardware-sealed seed, via
    ///   `hardware(create_seed_if_absent = false)`. The row exists, so a seed
    ///   was sealed when it was written; an absent seed is §11.7's lost
    ///   keyring and is refused ([`KVError::HardwareCustodyUnavailable`]),
    ///   never re-minted — not even on the first open of an empty store,
    ///   since a new seed would also move the content master.
    /// - `key_kind = "software"` → the persisted software content master
    ///   (`master_key_b64`), presented to verify as the seed.
    ///
    /// **The row wins** (§10.2): a store created on a software host keeps
    /// opening as software after a TPM appears.
    ///
    /// **v49 compatibility arm** (review of #920, finding 1). v49's opener
    /// keyed every store from the hardware seed regardless of the row, and
    /// CIRISEdge v32.1.0 shipped on it, so a TPM host with a `software` row
    /// can hold a store keyed HKDF(hardware seed, [`MLS_STATE_CONTEXT`]).
    /// Under a software row, and ONLY when the store is already in use and
    /// its verifier refuses the software-derived key, the opener asks
    /// `hardware(false)` (never mint) and tries the v49 key. On success the
    /// custody is reported as [`MlsStateCustodyKind::Hardware`] — the store
    /// IS hardware-keyed — with a `legacy-v49-hardware-keyed-under-software-row`
    /// descriptor. Nothing is re-keyed. The software key is always tried
    /// first, so this is a fallback, never a preference. Hardware-backed
    /// storage present but the v49 seed unusable →
    /// [`KVError::HardwareCustodyUnavailable`] carrying that reason; no
    /// hardware backing at all (v49 refused there, so no v49 store exists) or
    /// both keys tried → [`KVError::WrongPassphrase`].
    ///
    /// **Synchronous / blocking** (TPM + filesystem I/O) — call from
    /// `spawn_blocking`.
    pub(crate) fn open_mls_state_from_row(
        path: impl AsRef<Path>,
        key_kind: &str,
        master_key_b64: Option<&str>,
        row_descriptor: &str,
        hardware: impl FnOnce(bool) -> HardwareRootResult,
    ) -> Result<(Self, MlsStateCustody), KVError> {
        let path = path.as_ref();
        with_key_of_row(key_kind, master_key_b64, row_descriptor, hardware, |key| {
            let conn = Connection::open(path).map_err(|e| KVError::Backend(e.to_string()))?;
            Self::open_rooted(conn, move |_first_open| Ok(key))
        })
    }

    /// The store over pairs that are in the engine's own, whose verifier was
    /// checked.
    #[cfg(feature = "ceg")]
    pub(crate) fn in_the_store(pairs: SealedPairs, keys: Keys) -> Self {
        XChaChaKvStore {
            place: Place::Ceg(Box::new(pairs)),
            keys,
        }
    }

    /// The store half of the MLS-state opener over a supplied derivation,
    /// so it is testable without a TPM (every CI runner):
    /// `derive(first_open)` is told whether the store holds no verifier row
    /// yet. (v49 let the first open seal a seed; since v50 the seed belongs
    /// to the content master's row, and
    /// [`open_mls_state_from_row`](Self::open_mls_state_from_row) never
    /// grants that.)
    fn open_rooted(
        conn: Connection,
        derive: impl FnOnce(bool) -> Result<Zeroizing<Vec<u8>>, KVError>,
    ) -> Result<Self, KVError> {
        let in_use = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'encrypted_kv'",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
            && conn
                .query_row(
                    "SELECT 1 FROM encrypted_kv WHERE ns_blind = ?1 AND key_blind = ?2",
                    rusqlite::params![VERIFIER_NS_BLIND.to_vec(), VERIFIER_KEY_BLIND.to_vec()],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
        let key = derive(!in_use)?;
        Self::from_connection(conn, &key)
    }

    fn from_connection(conn: Connection, passphrase: &[u8]) -> Result<Self, KVError> {
        // Copy the passphrase into a zeroizing buffer for the derivation
        // so the caller's slice isn't the only lifetime we depend on, and
        // our working copy is scrubbed when this scope ends.
        let pass = Zeroizing::new(passphrase.to_vec());
        let keys = Keys::derive(&pass)?;

        conn.execute(
            "CREATE TABLE IF NOT EXISTS encrypted_kv (\
                 ns_blind  BLOB NOT NULL, \
                 key_blind BLOB NOT NULL, \
                 nonce     BLOB NOT NULL, \
                 value_ct  BLOB NOT NULL, \
                 key_nonce BLOB NOT NULL, \
                 key_ct    BLOB NOT NULL, \
                 PRIMARY KEY (ns_blind, key_blind)\
             )",
            [],
        )
        .map_err(|e| KVError::Backend(format!("create table: {e}")))?;

        Self::verify_passphrase(&conn, &keys)?;
        Ok(XChaChaKvStore {
            place: Place::Sqlite(Arc::new(Mutex::new(conn))),
            keys,
        })
    }

    /// Write-once-then-check the `__verifier__` row. Returns
    /// [`KVError::WrongPassphrase`] if the verifier exists but does not
    /// open to the expected constant under the derived key.
    fn verify_passphrase(conn: &Connection, keys: &Keys) -> Result<(), KVError> {
        // Fixed, passphrase-independent blinds so every passphrase addresses
        // the same row — the AEAD open under the derived key is what detects
        // a wrong passphrase. (See VERIFIER_NS_BLIND docs.)
        let existing = conn
            .query_row(
                "SELECT nonce, value_ct FROM encrypted_kv \
                     WHERE ns_blind = ?1 AND key_blind = ?2",
                rusqlite::params![VERIFIER_NS_BLIND.to_vec(), VERIFIER_KEY_BLIND.to_vec()],
                |row| {
                    Ok(Sealed {
                        ns_blind: VERIFIER_NS_BLIND.to_vec(),
                        key_blind: VERIFIER_KEY_BLIND.to_vec(),
                        nonce: row.get("nonce")?,
                        value_ct: row.get("value_ct")?,
                        key_nonce: vec![],
                        key_ct: vec![],
                    })
                },
            )
            .optional()?;
        match existing {
            None => {
                // First open ever — write-once seal the verifier constant.
                let v = keys.verifier()?;
                conn.execute(
                    "INSERT INTO encrypted_kv \
                         (ns_blind, key_blind, nonce, value_ct, key_nonce, key_ct) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![
                        v.ns_blind,
                        v.key_blind,
                        v.nonce,
                        v.value_ct,
                        v.key_nonce,
                        v.key_ct
                    ],
                )?;
                Ok(())
            }
            Some(verifier) => keys.check(&verifier),
        }
    }

    /// Run a blocking rusqlite closure on the tokio blocking pool, keeping
    /// the synchronous `Connection` off the async runtime threads. Mirrors
    /// [`crate::store::sqlite::SqliteBackend`]'s spawn-blocking adapter.
    async fn blocking<T, F>(conn: &Arc<Mutex<Connection>>, f: F) -> Result<T, KVError>
    where
        T: Send + 'static,
        F: FnOnce(&Connection) -> Result<T, KVError> + Send + 'static,
    {
        let conn = Arc::clone(conn);
        crate::host::rt::try_dispatch_blocking(move || {
            let guard = conn.lock();
            f(&guard)
        })
        .await
        .map_err(|e| KVError::Backend(format!("join: {e}")))?
    }

    /// Reject empty / reserved namespaces before any crypto runs.
    fn check_ns(ns: &str) -> Result<(), KVError> {
        if ns.is_empty() {
            return Err(KVError::InvalidArgument(
                "namespace must be non-empty".into(),
            ));
        }
        if ns == VERIFIER_NS {
            return Err(KVError::InvalidArgument(format!(
                "namespace {VERIFIER_NS:?} is reserved"
            )));
        }
        Ok(())
    }
}

/// What [`Engine::delete_mls_state`](crate::Engine::delete_mls_state) did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct MlsStateDeleted {
    /// There was something of this path, and it is gone: its store, its file, or a word that its store was deleted by another path. **Never another path's.** False is no
    /// fault: nothing that is known to be this path's was there, and the path begins anew all the same.
    pub was_there: bool,
    /// **So many stores were left of which nobody can say whose they are**, for their records are lost: this path's old one may be among them. Their
    /// keys stay, sealed, and only for whoever has the master. [`Engine::delete_unnamed_mls_states`](crate::Engine::delete_unnamed_mls_states) takes them away. Always 0 but on
    /// the CEG store.
    pub without_record: usize,
}

/// What [`Engine::delete_unnamed_mls_states`](crate::Engine::delete_unnamed_mls_states) did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[must_use]
pub struct UnnamedMlsStatesDeleted {
    /// So many stores are gone that nobody could name.
    pub stores: u64,
    /// So many sealed pairs were in them. Each store has one that is not the host's: it tells the right key from a wrong one.
    pub pairs: u64,
}

/// The head of every file of SQLite's.
const HEAD: &[u8] = b"SQLite format 3\0";
/// The first page of a file of ours, which has the names of its tables. It is the last that goes.
const FIRST: u64 = 4096;
/// The columns of a table of sealed pairs.
const PAIR: [&str; 6] = [
    "ns_blind",
    "key_blind",
    "nonce",
    "value_ct",
    "key_nonce",
    "key_ct",
];
/// The table of the mark, which only a move makes.
const MARK: &str = "moved_to_the_ceg_store";
/// The tables in a file of sealed pairs, before and behind its move, with what each has to have: a name alone can be anybody's.
const OURS: [(&str, &[&str]); 4] = [
    ("encrypted_kv", &PAIR),
    ("moved_pairs", &PAIR),
    (MARK, &["store", "number", "stage"]),
    ("moved_zeros", &["z"]),
];

/// So long a look waits for who has the file, where a host asks for this file.
pub(crate) const WAIT: Duration = Duration::from_secs(2);

/// Where the sign of a deletion stands in a file that is being wiped ([`ItsFile::wipe`]). It lies over the head's numbers, so no SQLite opens the file from then on.
const SIGN: std::ops::Range<u64> = 16..48;

/// **The file of a store that is to be deleted.** It is looked at first, and that changes no byte of it.
pub(crate) struct ItsFile {
    /// Behind every link.
    file: PathBuf,
    /// The link that led to it.
    pub(crate) link: Option<PathBuf>,
    what: What,
    /// So long it waits for who has the file.
    waits: Duration,
    /// The store that its mark names, and the number of its move.
    pub(crate) mark: Option<TheMark>,
}

/// What a file's mark says: the store, and the number of the move.
pub(crate) type TheMark = ([u8; 32], [u8; 32]);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    /// There is none.
    NotThere,
    /// It is there, and nothing is in it.
    Empty,
    /// It has our tables.
    Ours,
    /// Zeros, or the head of a file of SQLite's and zeros behind it: a deletion that was cut off leaves that, and so does somebody else.
    Zeros,
    /// Nothing in it says that it is ours.
    Unknown,
}

impl ItsFile {
    /// An error where it is surely not to be deleted: somebody else has it open, it has tables that are not this store's, or it cannot be looked at.
    pub(crate) fn look(path: &Path, waits: Duration) -> Result<Self, KVError> {
        use std::io::ErrorKind::NotFound;
        #[cfg(feature = "ceg")]
        let file = crate::store::moving::sealed::file_at(path);
        #[cfg(not(feature = "ceg"))]
        let file = path.to_owned();
        let mut its = Self {
            file,
            link: path.is_symlink().then(|| path.to_owned()),
            what: What::NotThere,
            waits,
            mark: None,
        };
        match std::fs::metadata(&its.file) {
            Ok(m) if m.is_file() => its.file = its.file.canonicalize().map_err(unread)?,
            Ok(_) => return Err(unread("at its path is something else than a file")),
            Err(e) if e.kind() == NotFound => return Ok(its),
            Err(e) => return Err(unread(e)),
        }
        (its.what, _) = looks_like(&its.file).map_err(unread)?;
        if its.what == What::Empty {
            return Ok(its);
        }
        match tables_as_they_lie(&its.file) {
            Ok(Tables { others, .. }) if others > 0 => return Err(is_shared()),
            Ok(Tables { ours, mark, .. }) => {
                its.mark = mark;
                if ours == 0 && its.what == What::Ours {
                    its.what = What::Unknown;
                }
            }
            Err(e) => is_damage(e)?,
        }
        if its.what == What::Ours {
            its.mark = its.is_free()?.or(its.mark);
        }
        Ok(its)
    }

    /// **Only of a file that is ours, or whose path has a store**: an error if somebody else has it open, or if it has tables of somebody else in its write-ahead file. What the
    /// mark says there.
    ///
    /// Behind a process that was killed in a write this does not play its journal back. SQLite says of such a file that it would have to, and that alone says that nobody
    /// is writing.
    fn is_free(&self) -> Result<Option<TheMark>, KVError> {
        use rusqlite::ErrorCode as Code;
        let looked = match is_played_back(&self.file).map_err(unread)? {
            true => is_being_written(&self.file, self.waits).map(|is| (!is).then(Tables::default)),
            false => tables_in(&self.file, self.waits).map(Some),
        };
        let in_use = || {
            let why = "somebody else has this file open. It was not touched";
            says("sealed_file_in_use", why)
        };
        match looked {
            Ok(None) => Err(in_use()),
            Ok(Some(tables)) if tables.others > 0 => Err(is_shared()),
            Ok(Some(tables)) => Ok(tables.mark),
            Err(e) => match e.sqlite_error_code() {
                Some(Code::DatabaseBusy | Code::DatabaseLocked) => Err(in_use()),
                _ => is_damage(e).map(|()| None),
            },
        }
    }

    /// **Whether the host's word takes this file away.** `is_known`: a store is known for its path. Else it goes only if it says itself that it is ours, and what is not there,
    /// or has nothing in it, is let be with all that is beside it.
    pub(crate) fn goes(&self, is_known: bool) -> Result<bool, KVError> {
        match self.what {
            What::NotThere if !is_known && self.link.is_some() => {
                Err(unread("its path is a link to a file that is not there"))
            }
            What::NotThere | What::Empty => Ok(is_known),
            What::Ours => Ok(true),
            What::Zeros | What::Unknown if !is_known => {
                let why = "no store is known for this path, and nothing in the file says that it is one. It was not touched";
                Err(unread(why))
            }
            // it was not asked for yet
            What::Zeros | What::Unknown => self.is_free().map(|_| true),
        }
    }

    #[cfg(feature = "ceg")]
    pub(crate) fn is_there(&self) -> bool {
        self.what != What::NotThere
    }

    /// The hash of all that is in the file itself. None: it is not there.
    #[cfg(feature = "ceg")]
    pub(crate) fn hash(&self) -> Result<Option<String>, KVError> {
        let hash = self.is_there().then(|| hash_of(&self.file));
        hash.transpose().map_err(unread)
    }

    /// The four files that SQLite can have of it. **The file itself last**: as long as it is there, the same call goes on.
    fn all(&self) -> [PathBuf; 4] {
        ["-journal", "-wal", "-shm", ""].map(|end| {
            let mut name = self.file.as_os_str().to_owned();
            name.push(end);
            name.into()
        })
    }

    /// Whether there is anything that [`Self::wipe`] would take away, or a link.
    #[cfg(feature = "ceg")]
    pub(crate) fn has_something(&self) -> bool {
        self.link.is_some() || self.all().iter().any(|f| f.symlink_metadata().is_ok())
    }

    /// **Delete it, and what SQLite has beside it**, where it [`goes`](Self::goes). Whether there was anything. Zeros are written over each first; on a disk that writes
    /// elsewhere they can miss the old bytes, which are sealed.
    ///
    /// `sign`: a random number that is written down for this deletion. **It is in the file and synced before anything else goes**, and stays in it to the end: by it the file is known
    /// again when its bytes are not those that it had ([`is_the_one`]).
    pub(crate) fn wipe(&self, sign: Option<&[u8; 32]>) -> Result<bool, KVError> {
        if let Some(sign) = sign.filter(|_| !crate::encrypted_kv::bad("no_sign")) {
            signed(&self.file, sign).map_err(not_deleted)?;
        }
        let mut some = false;
        for file in self.all() {
            let keeps = sign.is_some() && file == self.file && !crate::encrypted_kv::bad("sign_wiped");
            some |= wiped(&file, keeps).map_err(not_deleted)?;
        }
        folder_synced(&self.file);
        Ok(some)
    }

    /// Whether the file at `path` has this mark too, and is another one. **Nothing is changed by it.**
    #[cfg(feature = "ceg")]
    pub(crate) fn is_a_copy_of(&self, path: &Path) -> Result<bool, KVError> {
        match std::fs::metadata(path) {
            Ok(_) if same_database_file(path, &self.file) => return Ok(false),
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(unread(e)),
        }
        match tables_as_they_lie(path) {
            Ok(there) => Ok(there.mark.is_some() && there.mark == self.mark),
            Err(e) => is_damage(e).map(|()| false),
        }
    }
}

#[cfg(feature = "ceg")]
fn hash_of(file: &Path) -> std::io::Result<String> {
    use sha2::{Digest as _, Sha256};
    let mut hash = Sha256::new();
    std::io::copy(&mut std::fs::File::open(file)?, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}

/// **Whether this is the file that was to be deleted**: all its bytes are those that it had then (`hash`), or it has the sign of that deletion. Nothing less says it: the heads of two
/// files of SQLite's are the same, and often their lengths.
#[cfg(feature = "ceg")]
pub(crate) fn is_the_one(
    file: &Path,
    hash: Option<&str>,
    sign: &[u8; 32],
) -> Result<bool, KVError> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    match std::fs::metadata(file) {
        Ok(m) if m.is_file() => {}
        Ok(_) => return Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(unread(e)),
    }
    let has_sign = || -> std::io::Result<bool> {
        let (mut file, mut there) = (std::fs::File::open(file)?, vec![]);
        file.seek(SeekFrom::Start(SIGN.start))?;
        file.take(SIGN.end - SIGN.start).read_to_end(&mut there)?;
        Ok(there == sign)
    };
    if crate::encrypted_kv::bad("any_is_it") { return Ok(true); }
    if crate::encrypted_kv::bad("sign_not_asked") { return Ok(hash == Some(&hash_of(file).map_err(unread)?)); }
    if crate::encrypted_kv::bad("hash_not_asked") { return has_sign().map_err(unread); }
    Ok(has_sign().map_err(unread)? || hash == Some(&hash_of(file).map_err(unread)?))
}

/// Take the link away whose file is gone. Whether it was there. One that leads to something stays.
pub(crate) fn delete_link(link: &Path) -> Result<bool, KVError> {
    if !link.is_symlink() || link.exists() {
        return Ok(false);
    }
    std::fs::remove_file(link).map_err(not_deleted)?;
    folder_synced(link);
    Ok(true)
}

/// So that a power cut does not bring a name back. Windows gives no folder to sync.
fn folder_synced(of: &Path) {
    if let Some(Ok(folder)) = of.parent().map(std::fs::File::open) {
        _ = folder.sync_all();
        step("a folder is synced");
    }
}

/// **Whether nothing says that this file is one of sealed pairs.** An open leaves such a one alone. Nothing is changed by the look: SQLite would play back the journal of somebody
/// whose process was killed, and write into a file of one zero byte.
///
/// A file of ours whose tables are only in its write-ahead file looks the same. Where there is such a file this says no, and who opens it has to look once more ([`Tables::of`]).
#[cfg(feature = "ceg")]
pub(crate) fn is_somebodys(file: &Path) -> std::io::Result<bool> {
    let (what, has_head) = looks_like(file)?;
    let others = match (what, tables_as_they_lie(file)) {
        // with a head SQLite can tell: a database without a table can look so
        (What::Zeros, _) if !has_head => return Ok(true),
        (_, Ok(tables)) if tables.ours > 0 => return Ok(false),
        // it is damaged, or in the middle of a write, and its first page has our names
        (What::Ours, Err(_)) => return Ok(false),
        (_, tables) => tables.map_or(0, |t| t.others),
    };
    Ok(is_played_back(file)? || others > 0 && !crate::store::moving::look::has_wal(file)?)
}

fn says(name: &str, why: impl std::fmt::Display) -> KVError {
    KVError::Backend(format!("{name}: {why}"))
}

fn unread(why: impl std::fmt::Display) -> KVError {
    says("sealed_file_unread", why)
}

fn not_deleted(why: impl std::fmt::Display) -> KVError {
    says("sealed_file_not_deleted", why)
}

/// Delete the file of a store of SQLite, where nothing but the file knows of it.
pub(crate) fn delete_its_file(path: &Path) -> Result<MlsStateDeleted, KVError> {
    let file = ItsFile::look(path, WAIT)?;
    let mut was_there = false;
    if file.goes(false)? {
        was_there = file.wipe(None)?;
        if let Some(link) = &file.link {
            was_there |= delete_link(link)?;
        }
    }
    Ok(MlsStateDeleted {
        was_there,
        without_record: 0,
    })
}

/// What the bytes say, without SQLite, which could change them; and whether the head is SQLite's.
fn looks_like(file: &Path) -> std::io::Result<(What, bool)> {
    use std::io::Read as _;
    let mut open = std::fs::File::open(file)?;
    let mut first = vec![];
    (&mut open).take(FIRST).read_to_end(&mut first)?;
    if first.is_empty() {
        return Ok((What::Empty, false));
    }
    let has_head = first.starts_with(HEAD);
    let has = |name: &str| first.windows(name.len()).any(|w| w == name.as_bytes());
    // the words that made the table have its columns
    if has_head && (has(MARK) || has(OURS[0].0) && PAIR.iter().all(|column| has(column))) {
        return Ok((What::Ours, has_head));
    }
    // what [`wiped`] leaves where it is cut off: zeros, with the first page or its head as the last that is there
    let mut is_cut_off = if has_head {
        first.len() as u64 == FIRST
    } else {
        first.iter().all(|b| *b == 0)
    };
    let (mut part, mut behind) = (vec![0; 1 << 16], 0);
    while is_cut_off {
        let n = open.read(&mut part)?;
        if n == 0 {
            break;
        }
        behind += n;
        is_cut_off = part[..n].iter().all(|b| *b == 0);
    }
    let what = match is_cut_off && (behind > 0 || !has_head) {
        true => What::Zeros,
        false => What::Unknown,
    };
    Ok((what, has_head))
}

/// These two alone say that a file is damaged. Any other error says that it was not looked at.
fn is_damage(e: rusqlite::Error) -> Result<(), KVError> {
    use rusqlite::ErrorCode as Code;
    match e.sqlite_error_code() {
        Some(Code::NotADatabase | Code::DatabaseCorrupt) => Ok(()),
        _ => Err(unread(e)),
    }
}

fn is_shared() -> KVError {
    let why = "this file has tables that are not of sealed pairs. It was not touched";
    says("sealed_file_shared", why)
}

/// The tables of a file: how many are of sealed pairs and how many are not, and the store that its mark names.
#[derive(Default)]
pub(crate) struct Tables {
    pub(crate) ours: usize,
    pub(crate) others: usize,
    mark: Option<TheMark>,
}

impl Tables {
    pub(crate) fn of(c: &Connection) -> rusqlite::Result<Self> {
        // of a table of somebody else only the name is asked for: one can need a module that is not here
        let tables = format!(
            "SELECT name, CASE WHEN name IN ('{}') THEN (SELECT group_concat(name, ' ') FROM pragma_table_info(t.name)) END FROM sqlite_master t \
             WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'",
            OURS.map(|(name, _)| name).join("', '")
        );
        let mut tables = c.prepare(&tables)?;
        let tables = tables.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        let tables = tables.collect::<rusqlite::Result<Vec<(String, Option<String>)>>>()?;
        let is = |(name, has): &(String, Option<String>)| {
            let has: Vec<_> = has.iter().flat_map(|has| has.split(' ')).collect();
            let ours = OURS.iter().find(|ours| ours.0 == name);
            ours.filter(|ours| crate::encrypted_kv::bad("a_name_is_enough") || ours.1.iter().all(|column| has.contains(column)))
        };
        let ours: Vec<_> = tables.iter().filter_map(is).map(|ours| ours.0).collect();
        // the zeros are of a file that is being emptied, and that one has its mark
        let zeros_alone = !crate::encrypted_kv::bad("zeros_table_is_ours") && ours.contains(&"moved_zeros") && !ours.contains(&MARK);
        let ours = ours.len() - usize::from(zeros_alone);
        let others = tables.len() - ours;
        let mark = "SELECT store, number FROM moved_to_the_ceg_store";
        let mark = c.query_row(mark, [], |r| Ok((r.get(0)?, r.get(1)?))).ok();
        Ok(Self { ours, others, mark })
    }
}

/// **What the file itself has, and nothing is changed by it, whoever's it is**: no lock is taken, nothing is written, no journal is played back, and no file is made beside it. So it says
/// nothing of what is only in a write-ahead file, and behind a write that was cut off it tells of the middle of it.
fn tables_as_they_lie(file: &Path) -> rusqlite::Result<Tables> {
    use rusqlite::OpenFlags;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_URI;
    let address = format!("{}?mode=ro&immutable=1", address_of(file));
    Tables::of(&Connection::open_with_flags(address, flags)?)
}

/// The address by which SQLite opens this file, whose path is a whole one.
fn address_of(file: &Path) -> String {
    let mut path = file.as_os_str().as_encoded_bytes().to_vec();
    if std::path::MAIN_SEPARATOR == '\\' {
        // `\\?\C:\a` and `\\?\UNC\server\a` are how that system says it
        if path.starts_with(br"\\?\UNC\") {
            path.drain(..7);
        } else if path.starts_with(br"\\?\") {
            path.drain(..4);
        }
        path.iter_mut()
            .filter(|b| **b == b'\\')
            .for_each(|b| *b = b'/');
        path.insert(0, b'/');
    }
    let mut address = String::from("file://");
    for b in path {
        if b.is_ascii_alphanumeric() || b"/:._-".contains(&b) {
            address.push(char::from(b));
        } else {
            address.push_str(&format!("%{b:02X}"));
        }
    }
    address
}

/// Whether a rollback journal is beside the file that SQLite would take for one of a write that was cut off, if nobody is writing. It goes by the first byte too.
fn is_played_back(file: &Path) -> std::io::Result<bool> {
    use std::io::Read as _;
    let mut name = file.as_os_str().to_owned();
    name.push("-journal");
    let mut first = [0];
    match std::fs::File::open(name) {
        Ok(mut journal) => Ok(journal.read(&mut first)? == 1 && first != [0]),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// So long this connection waits for who has the file. It reads nothing for that.
fn waits_for(c: &Connection, time: Duration) -> rusqlite::Result<()> {
    c.execute_batch(&format!("PRAGMA busy_timeout = {}", time.as_millis()))
}

/// Whether somebody is writing this file, which has a journal beside it. For who may only read, SQLite does not play one back: it says so.
fn is_being_written(file: &Path, waits: Duration) -> rusqlite::Result<bool> {
    use rusqlite::{ffi::SQLITE_READONLY_ROLLBACK, OpenFlags};
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let c = Connection::open_with_flags(file, flags)?;
    waits_for(&c, waits)?;
    match c.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())) {
        // it found a lock of somebody who writes, and left the journal to them
        Ok(()) => Ok(true),
        Err(e) if e.sqlite_error().map(|e| e.extended_code) == Some(SQLITE_READONLY_ROLLBACK) => {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

/// The same with what is in the write-ahead file, for a file that is ours. It holds the file alone while it looks.
fn tables_in(file: &Path, waits: Duration) -> rusqlite::Result<Tables> {
    let flags =
        rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let c = Connection::open_with_flags(file, flags)?;
    waits_for(&c, waits)?;
    // or its end would bring the write-ahead file into it, and delete that as it is
    c.set_db_config(
        rusqlite::config::DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,
        true,
    )?;
    c.execute_batch("PRAGMA locking_mode = EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT")?;
    Tables::of(&c)
}

/// A place where a test can end the process.
fn step(_name: &'static str) {
    #[cfg(feature = "ceg")]
    crate::store::moving::sealed::step(_name);
}

/// Write the sign of a deletion into this file, if it is there.
fn signed(file: &Path, sign: &[u8; 32]) -> std::io::Result<()> {
    use std::io::{Seek as _, SeekFrom, Write as _};
    let mut open = match std::fs::OpenOptions::new().write(true).open(file) {
        Ok(open) => open,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    open.seek(SeekFrom::Start(SIGN.start))?;
    open.write_all(sign)?;
    step("a file has its sign");
    if crate::encrypted_kv::bad("sign_not_synced") { return Ok(()); }
    synced(&open)
}

/// Write zeros over this file and delete it. Whether it was there. What says that it is ours goes last, so that a file which is half done is known ([`looks_like`]); `keeps_sign`: and
/// the sign of the deletion not at all.
fn wiped(file: &Path, keeps_sign: bool) -> std::io::Result<bool> {
    let mut open = match std::fs::OpenOptions::new().write(true).open(file) {
        Ok(open) => open,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    let len = open.metadata()?.len();
    let (first, head) = (FIRST.min(len), (HEAD.len() as u64).min(len));
    let behind = if keeps_sign { SIGN.end } else { head };
    for (from, to) in [(first, len), (behind, first), (0, head)] {
        if from < to {
            zeros(&mut open, from, to)?;
            synced(&open)?;
        }
    }
    drop(open);
    std::fs::remove_file(file)?;
    step("a file is gone");
    Ok(true)
}

// Each of these says that it was done: a test has the order of them from that.

fn zeros(file: &mut std::fs::File, from: u64, to: u64) -> std::io::Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom};
    file.seek(SeekFrom::Start(from))?;
    std::io::copy(&mut std::io::repeat(0).take(to - from), file)?;
    step("a part of a file is zeros");
    Ok(())
}

fn synced(file: &std::fs::File) -> std::io::Result<()> {
    file.sync_all()?;
    step("a file is synced");
    Ok(())
}

/// The arms of [`XChaChaKvStore::open_mls_state_from_row`], which has the words
/// for them, over whatever holds the pairs: `open` is called with the key that
/// the row names, and where it answers [`KVError::WrongPassphrase`] under a
/// software row, with v49's.
pub(crate) fn with_key_of_row<T>(
    key_kind: &str,
    master_key_b64: Option<&str>,
    row_descriptor: &str,
    hardware: impl FnOnce(bool) -> HardwareRootResult,
    open: impl Fn(Zeroizing<Vec<u8>>) -> Result<T, KVError>,
) -> Result<(T, MlsStateCustody), KVError> {
    // Every arm resolves its root BEFORE `open`, so a refusal leaves nothing
    // behind.
    match key_kind {
        "hardware" => {
            let (key, seed_descriptor) = hardware(false).map_err(|e| {
                KVError::HardwareCustodyUnavailable(format!(
                    "the content master row says hardware; {e}; none is minted in its \
                     place (context={MLS_STATE_CONTEXT})"
                ))
            })?;
            let store = open(key)?;
            Ok((
                store,
                MlsStateCustody {
                    kind: MlsStateCustodyKind::Hardware,
                    descriptor: format!(
                        "hardware root ({seed_descriptor}); content master row: {row_descriptor}"
                    ),
                },
            ))
        }
        "software" => {
            let key = software_mls_state_key(master_key_b64)?;
            match open(key) {
                Ok(store) => Ok((
                    store,
                    MlsStateCustody {
                        kind: MlsStateCustodyKind::Software,
                        descriptor: format!(
                            "software root: the persisted software content master, \
                             HKDF context={MLS_STATE_CONTEXT}; content master row: \
                             {row_descriptor}"
                        ),
                    },
                )),
                // The verifier refused: a store in use under another key.
                // The one other key it may legitimately hold is v49's.
                // Its seed unreachable keeps the reason (§11.7 wording);
                // `WrongPassphrase` means BOTH keys were tried.
                Err(KVError::WrongPassphrase) => {
                    let (legacy, seed_descriptor) = match hardware(false) {
                        Ok(v) => v,
                        // No hardware backing: v49 refused here, so no
                        // v49-keyed store can exist — it is wrong-keyed.
                        Err(HardwareRootError::NotHardwareBacked(_)) => {
                            return Err(KVError::WrongPassphrase)
                        }
                        Err(HardwareRootError::Unreachable(reason)) => {
                            return Err(KVError::HardwareCustodyUnavailable(format!(
                                "the store refuses the software-root key, and the only other \
                                 key it may hold (v49's, from the hardware-sealed seed) is \
                                 unreachable: {reason}"
                            )))
                        }
                    };
                    let store = open(legacy)?;
                    Ok((
                        store,
                        MlsStateCustody {
                            kind: MlsStateCustodyKind::Hardware,
                            descriptor: format!(
                                "legacy-v49-hardware-keyed-under-software-row: hardware root \
                                 ({seed_descriptor}), not re-keyed; content master row: \
                                 {row_descriptor}"
                            ),
                        },
                    ))
                }
                Err(other) => Err(other),
            }
        }
        other => Err(KVError::InvalidArgument(format!(
            "content master row has unknown key_kind {other:?}"
        ))),
    }
}

/// v62.0.0 (slice D, P11) — do `a` and `b` name one database file? Compared
/// canonically where both resolve (an existing file, a native host); by the
/// literal path otherwise (a file not created yet, or a host with no
/// filesystem, where the name IS the identity).
#[must_use]
pub fn same_database_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => a == b,
    }
}

/// Open what [`seal`] sealed. A failure is the row's: the verifier has shown
/// that the key is right.
pub(crate) fn unseal(key: &[u8; KEY_LEN], nonce: &[u8], sealed: &[u8]) -> Result<Vec<u8>, KVError> {
    ciris_crypto::xchacha::open(key, &to_nonce(nonce)?, sealed)
        .map_err(|e| KVError::AuthFailure(e.to_string()))
}

/// Coerce a stored nonce blob to the fixed 24-byte array, rejecting a
/// wrong length (corrupt row) as an auth failure.
fn to_nonce(b: &[u8]) -> Result<[u8; NONCE_LEN], KVError> {
    if b.len() != NONCE_LEN {
        return Err(KVError::AuthFailure(format!(
            "nonce length {} != {NONCE_LEN}",
            b.len()
        )));
    }
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(b);
    Ok(n)
}

// without the CEG store there is one place alone
#[cfg_attr(not(feature = "ceg"), allow(clippy::infallible_destructuring_match))]
impl EncryptedKVStore for XChaChaKvStore {
    fn get(
        &self,
        ns: &str,
        key: &[u8],
    ) -> impl Future<Output = Result<Option<Vec<u8>>, KVError>> + Send {
        let res = (|| {
            Self::check_ns(ns)?;
            let ns_bytes = ns.as_bytes().to_vec();
            let ns_blind = self.keys.ns_blind(&ns_bytes).to_vec();
            let key_blind = self.keys.key_blind(&ns_bytes, key).to_vec();
            let k_value = self.keys.k_value(&ns_bytes)?;
            Ok::<_, KVError>((ns_blind, key_blind, k_value))
        })();
        #[cfg(feature = "ceg")]
        let ns_bytes = ns.as_bytes().to_vec();
        async move {
            let (ns_blind, key_blind, k_value) = res?;
            let conn = match &self.place {
                Place::Sqlite(conn) => conn,
                #[cfg(feature = "ceg")]
                Place::Ceg(pairs) => {
                    let Some(pair) = pairs.get(&ns_blind, &key_blind).await? else {
                        return Ok(None);
                    };
                    self.keys.is_in_its_place(&ns_bytes, &k_value, &pair)?;
                    return unseal(&k_value, &pair.nonce, &pair.value_ct).map(Some);
                }
            };
            let row: Option<(Vec<u8>, Vec<u8>)> = Self::blocking(conn, move |conn| {
                conn.query_row(
                    "SELECT nonce, value_ct FROM encrypted_kv \
                             WHERE ns_blind = ?1 AND key_blind = ?2",
                    rusqlite::params![ns_blind, key_blind],
                    |row| {
                        let nonce: Vec<u8> = row.get("nonce")?;
                        let value_ct: Vec<u8> = row.get("value_ct")?;
                        Ok((nonce, value_ct))
                    },
                )
                .optional()
                .map_err(KVError::from)
            })
            .await?;
            row.map(|(nonce, value_ct)| unseal(&k_value, &nonce, &value_ct))
                .transpose()
        }
    }

    fn put(
        &self,
        ns: &str,
        key: &[u8],
        value: &[u8],
    ) -> impl Future<Output = Result<(), KVError>> + Send {
        let res = (|| {
            Self::check_ns(ns)?;
            let ns_bytes = ns.as_bytes().to_vec();
            let ns_blind = self.keys.ns_blind(&ns_bytes).to_vec();
            let key_blind = self.keys.key_blind(&ns_bytes, key).to_vec();
            let k_value = self.keys.k_value(&ns_bytes)?;
            let (nonce, value_ct) = seal(&k_value, value)?;
            let (key_nonce, key_ct) = seal(&k_value, key)?;
            Ok::<_, KVError>(Sealed {
                ns_blind,
                key_blind,
                nonce: nonce.to_vec(),
                value_ct,
                key_nonce: key_nonce.to_vec(),
                key_ct,
            })
        })();
        async move {
            let pair = res?;
            let conn = match &self.place {
                Place::Sqlite(conn) => conn,
                #[cfg(feature = "ceg")]
                Place::Ceg(pairs) => return pairs.put(pair).await,
            };
            Self::blocking(conn, move |conn| {
                // First-write-wins is NOT the policy here (unlike scope
                // blobs) — a KV store overwrites. UPSERT on the PK.
                conn.execute(
                    "INSERT INTO encrypted_kv \
                         (ns_blind, key_blind, nonce, value_ct, key_nonce, key_ct) \
                         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
                         ON CONFLICT(ns_blind, key_blind) DO UPDATE SET \
                             nonce = excluded.nonce, \
                             value_ct = excluded.value_ct, \
                             key_nonce = excluded.key_nonce, \
                             key_ct = excluded.key_ct",
                    rusqlite::params![
                        pair.ns_blind,
                        pair.key_blind,
                        pair.nonce,
                        pair.value_ct,
                        pair.key_nonce,
                        pair.key_ct
                    ],
                )
                .map(|_| ())
                .map_err(KVError::from)
            })
            .await
        }
    }

    fn delete(&self, ns: &str, key: &[u8]) -> impl Future<Output = Result<(), KVError>> + Send {
        let res = (|| {
            Self::check_ns(ns)?;
            let ns_bytes = ns.as_bytes().to_vec();
            let ns_blind = self.keys.ns_blind(&ns_bytes).to_vec();
            let key_blind = self.keys.key_blind(&ns_bytes, key).to_vec();
            Ok::<_, KVError>((ns_blind, key_blind))
        })();
        async move {
            let (ns_blind, key_blind) = res?;
            let conn = match &self.place {
                Place::Sqlite(conn) => conn,
                #[cfg(feature = "ceg")]
                Place::Ceg(pairs) => return pairs.delete(&ns_blind, &key_blind).await,
            };
            Self::blocking(conn, move |conn| {
                conn.execute(
                    "DELETE FROM encrypted_kv WHERE ns_blind = ?1 AND key_blind = ?2",
                    rusqlite::params![ns_blind, key_blind],
                )
                .map(|_| ())
                .map_err(KVError::from)
            })
            .await
        }
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
    ) -> impl Future<Output = Result<Vec<KvPair>, KVError>> + Send {
        let res = (|| {
            Self::check_ns(ns)?;
            let ns_bytes = ns.as_bytes().to_vec();
            let ns_blind = self.keys.ns_blind(&ns_bytes).to_vec();
            let k_value = self.keys.k_value(&ns_bytes)?;
            Ok::<_, KVError>((ns_blind, k_value))
        })();
        let prefix = prefix.to_vec();
        #[cfg(feature = "ceg")]
        let ns_bytes = ns.as_bytes().to_vec();
        async move {
            let (ns_blind, k_value) = res?;
            // Pull every row in the namespace (exact ns_blind match), then
            // open + filter in this task. O(namespace size).
            let rows: Vec<Sealed> = match &self.place {
                #[cfg(feature = "ceg")]
                Place::Ceg(pairs) => {
                    let all = pairs.all(&ns_blind).await?;
                    for pair in &all {
                        self.keys.is_in_its_place(&ns_bytes, &k_value, pair)?;
                    }
                    all
                }
                Place::Sqlite(conn) => {
                    Self::blocking(conn, move |conn| {
                        let mut stmt = conn.prepare(
                            "SELECT ns_blind, key_blind, nonce, value_ct, key_nonce, key_ct \
                                 FROM encrypted_kv WHERE ns_blind = ?1",
                        )?;
                        let mapped = stmt.query_map(rusqlite::params![ns_blind], |row| {
                            Ok(Sealed {
                                ns_blind: row.get("ns_blind")?,
                                key_blind: row.get("key_blind")?,
                                nonce: row.get("nonce")?,
                                value_ct: row.get("value_ct")?,
                                key_nonce: row.get("key_nonce")?,
                                key_ct: row.get("key_ct")?,
                            })
                        })?;
                        Ok(mapped.collect::<Result<_, _>>()?)
                    })
                    .await?
                }
            };

            let mut result = Vec::new();
            for row in rows {
                let plain_key = unseal(&k_value, &row.key_nonce, &row.key_ct)?;
                if !plain_key.starts_with(&prefix) {
                    continue;
                }
                let plain_value = unseal(&k_value, &row.nonce, &row.value_ct)?;
                result.push((plain_key, plain_value));
            }
            Ok(result)
        }
    }
}

/// The production hardware derivation behind `Engine::open_mls_state`: the
/// hardware-sealed seed under [`MLS_STATE_CONTEXT`], with its descriptor.
pub(crate) fn hardware_mls_state_key(create_seed_if_absent: bool) -> HardwareRootResult {
    #[cfg(feature = "secrets")]
    {
        crate::secrets::hardware::derive_hardware_mls_state_key(create_seed_if_absent)
            .map(|(key, descriptor)| (Zeroizing::new(key), descriptor))
            .map_err(HardwareRootError::from)
    }
    #[cfg(not(feature = "secrets"))]
    {
        // Unreachable, not NotHardwareBacked: this BUILD cannot reach a seed
        // a `secrets` build on the same host may have sealed.
        let _ = create_seed_if_absent;
        Err(HardwareRootError::Unreachable(
            "built without the `secrets` feature — no hardware-sealed seed is reachable".into(),
        ))
    }
}

/// v50.0.0 (#920) — the software arm: HKDF(software content master,
/// [`MLS_STATE_CONTEXT`]), through the SAME CIRISVerify
/// `derive_symmetric_key` the hardware arm uses (HKDF-SHA-256, verify's
/// fixed salt, `info` = the context). Verify's KDF reads its input keying
/// material from a `SecureBlobStorage`, so the persisted master is presented
/// to it through [`SoftwareRootAsSeed`], an in-process, read-only, one-entry
/// storage that says it is NOT hardware-backed. Persist implements no KDF of
/// its own (MISSION §1.4), and the two arms differ in the root alone.
fn software_mls_state_key(master_key_b64: Option<&str>) -> Result<Zeroizing<Vec<u8>>, KVError> {
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
    let b64 = master_key_b64.ok_or_else(|| {
        KVError::InvalidArgument("content master row says software but carries no key bytes".into())
    })?;
    let raw = Zeroizing::new(
        B64.decode(b64)
            .map_err(|e| KVError::InvalidArgument(format!("content-master b64: {e}")))?,
    );
    if raw.len() != KEY_LEN {
        return Err(KVError::InvalidArgument(format!(
            "content master is {} bytes, expected {KEY_LEN}",
            raw.len()
        )));
    }
    let key = Zeroizing::new(
        // v62.0.0: persist's byte-identical copy (Verify 23 moved its own to
        // the `host` tier; I1859 pins them equal).
        crate::verify::named_key::derive_symmetric_key(
            &SoftwareRootAsSeed(raw),
            SOFTWARE_ROOT_KEY_ID,
            MLS_STATE_CONTEXT,
        )
        .map_err(|e| KVError::Crypto(format!("verify derive_symmetric_key failed: {e}")))?,
    );
    if key.len() != KEY_LEN {
        return Err(KVError::Crypto(format!(
            "verify derived a {}-byte key; expected {KEY_LEN}",
            key.len()
        )));
    }
    Ok(key)
}

/// The persisted software content master, presented to CIRISVerify's
/// `derive_symmetric_key` as the seed under [`SOFTWARE_ROOT_KEY_ID`].
/// Read-only and in-process; reports `is_hardware_backed() == false`,
/// because it is not.
struct SoftwareRootAsSeed(Zeroizing<Vec<u8>>);

impl ciris_keyring::SecureBlobStorage for SoftwareRootAsSeed {
    fn store(&self, key_id: &str, _data: &[u8]) -> Result<(), ciris_keyring::KeyringError> {
        Err(ciris_keyring::KeyringError::StorageFailed {
            reason: format!("read-only software root: refusing to store {key_id:?}"),
        })
    }
    fn load(&self, key_id: &str) -> Result<Vec<u8>, ciris_keyring::KeyringError> {
        if key_id == SOFTWARE_ROOT_KEY_ID {
            Ok(self.0.to_vec())
        } else {
            Err(ciris_keyring::KeyringError::KeyNotFound {
                alias: key_id.to_owned(),
            })
        }
    }
    fn exists(&self, key_id: &str) -> bool {
        key_id == SOFTWARE_ROOT_KEY_ID
    }
    fn delete(&self, key_id: &str) -> Result<(), ciris_keyring::KeyringError> {
        Err(ciris_keyring::KeyringError::StorageFailed {
            reason: format!("read-only software root: refusing to delete {key_id:?}"),
        })
    }
    fn list_keys(&self) -> Result<Vec<String>, ciris_keyring::KeyringError> {
        Ok(vec![SOFTWARE_ROOT_KEY_ID.to_owned()])
    }
    fn is_hardware_backed(&self) -> bool {
        false
    }
    fn diagnostics(&self) -> String {
        "persisted software content master (in-process, read-only)".into()
    }
}

pub(crate) fn bad(name: &str) -> bool {
    std::env::var("CIRIS_BAD").is_ok_and(|v| v == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &[u8] = b"correct horse battery staple";

    fn store() -> XChaChaKvStore {
        XChaChaKvStore::open_in_memory(PASS).expect("open in-memory store")
    }

    #[tokio::test]
    async fn get_put_delete_roundtrip() {
        let s = store();
        assert_eq!(s.get("ns", b"k").await.unwrap(), None);
        s.put("ns", b"k", b"value-bytes").await.unwrap();
        assert_eq!(
            s.get("ns", b"k").await.unwrap().as_deref(),
            Some(&b"value-bytes"[..])
        );
        s.delete("ns", b"k").await.unwrap();
        assert_eq!(s.get("ns", b"k").await.unwrap(), None);
    }

    #[tokio::test]
    async fn put_overwrites() {
        let s = store();
        s.put("ns", b"k", b"first").await.unwrap();
        s.put("ns", b"k", b"second").await.unwrap();
        assert_eq!(
            s.get("ns", b"k").await.unwrap().as_deref(),
            Some(&b"second"[..])
        );
    }

    #[tokio::test]
    async fn delete_absent_is_ok() {
        let s = store();
        s.delete("ns", b"missing").await.unwrap();
    }

    #[tokio::test]
    async fn exact_byte_roundtrip_including_empty_and_binary() {
        let s = store();
        let val: Vec<u8> = (0u8..=255).collect();
        s.put("ns", b"\x00\x01\x02", &val).await.unwrap();
        assert_eq!(s.get("ns", b"\x00\x01\x02").await.unwrap().unwrap(), val);
        // Empty value is valid (AEAD over empty plaintext = 16-byte tag).
        s.put("ns", b"empty", b"").await.unwrap();
        assert_eq!(s.get("ns", b"empty").await.unwrap().unwrap(), b"");
    }

    #[tokio::test]
    async fn scan_prefix_filtered_plaintext() {
        let s = store();
        s.put("ns", b"user:1", b"alice").await.unwrap();
        s.put("ns", b"user:2", b"bob").await.unwrap();
        s.put("ns", b"group:1", b"x").await.unwrap();
        let mut got = s.scan("ns", b"user:").await.unwrap();
        got.sort();
        assert_eq!(
            got,
            vec![
                (b"user:1".to_vec(), b"alice".to_vec()),
                (b"user:2".to_vec(), b"bob".to_vec()),
            ]
        );
        // Empty prefix returns every key in the namespace.
        assert_eq!(s.scan("ns", b"").await.unwrap().len(), 3);
    }

    #[tokio::test]
    async fn namespace_isolation() {
        let s = store();
        s.put("a", b"k", b"in-a").await.unwrap();
        // Same key in ns "b" is invisible / distinct.
        assert_eq!(s.get("b", b"k").await.unwrap(), None);
        s.put("b", b"k", b"in-b").await.unwrap();
        assert_eq!(
            s.get("a", b"k").await.unwrap().as_deref(),
            Some(&b"in-a"[..])
        );
        assert_eq!(
            s.get("b", b"k").await.unwrap().as_deref(),
            Some(&b"in-b"[..])
        );
        // scan in "a" never sees "b"'s rows.
        let a = s.scan("a", b"").await.unwrap();
        assert_eq!(a, vec![(b"k".to_vec(), b"in-a".to_vec())]);
    }

    #[tokio::test]
    async fn reserved_and_empty_namespace_rejected() {
        let s = store();
        assert!(matches!(
            s.get(VERIFIER_NS, b"x").await,
            Err(KVError::InvalidArgument(_))
        ));
        assert!(matches!(
            s.put("", b"x", b"v").await,
            Err(KVError::InvalidArgument(_))
        ));
    }

    #[test]
    fn wrong_passphrase_refuses_to_open() {
        // Seal with the right passphrase against a temp file, close, then
        // reopen with the wrong one.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kv.sqlite");
        {
            let s = XChaChaKvStore::open(&path, PASS).unwrap();
            // (drop closes the connection)
            drop(s);
        }
        match XChaChaKvStore::open(&path, b"WRONG passphrase") {
            Err(KVError::WrongPassphrase) => {}
            Err(other) => panic!("expected WrongPassphrase, got {other:?}"),
            Ok(_) => panic!("expected WrongPassphrase, store opened with wrong passphrase"),
        }
        // The correct passphrase still opens.
        XChaChaKvStore::open(&path, PASS).expect("right passphrase reopens");
    }

    #[tokio::test]
    async fn wrong_passphrase_persisted_data_inaccessible() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kv.sqlite");
        {
            let s = XChaChaKvStore::open(&path, PASS).unwrap();
            s.put("ns", b"secret-key", b"secret-value").await.unwrap();
        }
        // Wrong passphrase can't even open.
        assert!(matches!(
            XChaChaKvStore::open(&path, b"nope"),
            Err(KVError::WrongPassphrase)
        ));
        // Right passphrase recovers the value.
        let s = XChaChaKvStore::open(&path, PASS).unwrap();
        assert_eq!(
            s.get("ns", b"secret-key").await.unwrap().as_deref(),
            Some(&b"secret-value"[..])
        );
    }

    // --- COLD-STATE OPACITY (load-bearing — the whole point of part 3) ---

    #[tokio::test]
    async fn cold_state_opacity_no_plaintext_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kv.sqlite");
        let plain_key = b"openmls/group/ABCDEF/secret-tree";
        let plain_value = b"RATCHET-SECRET-MUST-NOT-LEAK-0123456789";
        let plain_ns = "openmls-storage";
        {
            let s = XChaChaKvStore::open(&path, PASS).unwrap();
            s.put(plain_ns, plain_key, plain_value).await.unwrap();
            // flush + close: drop the store so rusqlite finalizes the file.
            drop(s);
        }
        let bytes = std::fs::read(&path).expect("read raw db file");
        assert!(
            !contains(&bytes, plain_value),
            "PLAINTEXT VALUE leaked into the on-disk DB file"
        );
        assert!(
            !contains(&bytes, plain_key),
            "PLAINTEXT KEY leaked into the on-disk DB file"
        );
        assert!(
            !contains(&bytes, plain_ns.as_bytes()),
            "PLAINTEXT NAMESPACE leaked into the on-disk DB file"
        );
        // Sanity: a sealed store with data is non-empty (we actually wrote).
        assert!(
            bytes.len() > 1024,
            "db file unexpectedly tiny: {}",
            bytes.len()
        );
    }

    // --- helpers ---

    /// Naive substring search over the raw file bytes.
    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() || needle.len() > haystack.len() {
            return false;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    // ── v49.0.0 (CIRISPersist#911) — the hardware-rooted MLS-state opener.
    // The TPM branch is unreachable on CI, so the seed policy is driven
    // through `open_rooted` with a stand-in derivation; the derivation
    // itself is witnessed in `secrets::hardware`'s seed-policy tests.

    fn derive_recording(
        key: [u8; 32],
        asked: &std::cell::Cell<Option<bool>>,
    ) -> impl FnOnce(bool) -> Result<Zeroizing<Vec<u8>>, KVError> + '_ {
        move |create| {
            asked.set(Some(create));
            Ok(Zeroizing::new(key.to_vec()))
        }
    }

    /// I184 — only the FIRST open of an empty store may seal a seed; a
    /// store in use re-derives (never mints), and its state survives the
    /// reopen, which is the restart CIRISServer#630 needs.
    #[tokio::test]
    async fn i184_the_first_open_may_seal_a_reopen_never_mints() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let asked = std::cell::Cell::new(None);
        let s = XChaChaKvStore::open_rooted(
            Connection::open(&path).unwrap(),
            derive_recording([7; 32], &asked),
        )
        .unwrap();
        assert_eq!(asked.get(), Some(true), "an empty store may seal the seed");
        s.put("mls", b"group", b"epoch-state").await.unwrap();
        drop(s);

        let asked = std::cell::Cell::new(None);
        let s = XChaChaKvStore::open_rooted(
            Connection::open(&path).unwrap(),
            derive_recording([7; 32], &asked),
        )
        .unwrap();
        assert_eq!(
            asked.get(),
            Some(false),
            "a store in use must never mint a seed"
        );
        assert_eq!(
            s.get("mls", b"group").await.unwrap().as_deref(),
            Some(&b"epoch-state"[..]),
            "the state survives the restart"
        );
    }

    /// I184 — a different key (another context, or a re-minted seed) is
    /// refused by the verifier: the store never opens over state it cannot
    /// read.
    #[test]
    fn i184_a_different_key_is_refused_not_reinitialised() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let asked = std::cell::Cell::new(None);
        drop(
            XChaChaKvStore::open_rooted(
                Connection::open(&path).unwrap(),
                derive_recording([7; 32], &asked),
            )
            .unwrap(),
        );
        let err = XChaChaKvStore::open_rooted(
            Connection::open(&path).unwrap(),
            derive_recording([8; 32], &asked),
        )
        .err()
        .expect("a different key must not open the store");
        assert!(matches!(err, KVError::WrongPassphrase), "got {err}");
    }

    /// I184 — a derivation that refuses (since v50: the §11.7 case, a
    /// hardware row whose seed is unreachable) opens nothing and writes
    /// nothing. The public-id passphrase every host used
    /// (`open_in_memory(room_id)`) is not a fallback.
    #[test]
    fn i184_no_hardware_seed_is_named_and_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let err = XChaChaKvStore::open_rooted(Connection::open(&path).unwrap(), |_| {
            Err(KVError::HardwareCustodyUnavailable("no TPM".into()))
        })
        .err()
        .expect("no seed must not open");
        assert!(
            matches!(err, KVError::HardwareCustodyUnavailable(_)),
            "got {err}"
        );
        assert!(err.to_string().contains("§11.7"));
        let conn = Connection::open(&path).unwrap();
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE name = 'encrypted_kv'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(tables, 0, "a refused open must leave nothing behind");
    }

    // ── v50.0.0 (CIRISPersist#920) — I187: the MLS-state root follows the
    // content master's persisted row. The hardware arm is driven over
    // `secrets::hardware`'s storage double through `derive_with_storage`, as
    // v49's seed-policy tests are; the Engine door is witnessed in
    // `federation::mls_state_root_invariants`.

    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;

    const SOFTWARE_MASTER: [u8; 32] = [0x5a; 32];
    const SOFTWARE_ROW: &str = "software content-at-rest master (no TPM)";
    const HARDWARE_ROW: &str = "hardware-blob-storage seed=… context=content-at-rest-master-v1";

    /// HKDF(`root`, `context`) through CIRISVerify's `derive_symmetric_key`,
    /// over a one-seed storage of the test's own (independent of the
    /// opener's adapter).
    fn verify_hkdf(root: &[u8; 32], context: &str) -> Vec<u8> {
        struct OneSeed(Vec<u8>);
        impl ciris_keyring::SecureBlobStorage for OneSeed {
            fn store(&self, _: &str, _: &[u8]) -> Result<(), ciris_keyring::KeyringError> {
                unreachable!()
            }
            fn load(&self, _: &str) -> Result<Vec<u8>, ciris_keyring::KeyringError> {
                Ok(self.0.clone())
            }
            fn exists(&self, _: &str) -> bool {
                true
            }
            fn delete(&self, _: &str) -> Result<(), ciris_keyring::KeyringError> {
                unreachable!()
            }
            fn list_keys(&self) -> Result<Vec<String>, ciris_keyring::KeyringError> {
                Ok(vec!["seed".into()])
            }
            fn is_hardware_backed(&self) -> bool {
                false
            }
            fn diagnostics(&self) -> String {
                "test one-seed".into()
            }
        }
        crate::verify::named_key::derive_symmetric_key(&OneSeed(root.to_vec()), "seed", context)
            .unwrap()
    }

    fn no_hardware_consulted(_: bool) -> HardwareRootResult {
        panic!("the hardware root must not be consulted under a software row (the row wins)")
    }

    fn open_software(path: &Path) -> Result<(XChaChaKvStore, MlsStateCustody), KVError> {
        XChaChaKvStore::open_mls_state_from_row(
            path,
            "software",
            Some(&B64.encode(SOFTWARE_MASTER)),
            SOFTWARE_ROW,
            no_hardware_consulted,
        )
    }

    fn has_kv_table(path: &Path) -> bool {
        let conn = Connection::open(path).unwrap();
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'encrypted_kv'",
            [],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
            > 0
    }

    /// I187(a) — a software row opens the store, reports `Software` by
    /// name, and the state survives a reopen.
    #[tokio::test]
    async fn i187_a_software_row_opens_reports_software_and_survives_a_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let (s, custody) = open_software(&path).expect("a software host opens its store");
        assert_eq!(custody.kind, MlsStateCustodyKind::Software);
        assert_eq!(custody.kind.as_str(), "software");
        assert!(
            custody.descriptor.contains("software")
                && custody.descriptor.contains(MLS_STATE_CONTEXT),
            "the descriptor must name the class and the context, got: {}",
            custody.descriptor
        );
        assert!(
            !custody.descriptor.contains(&B64.encode(SOFTWARE_MASTER)),
            "the descriptor must carry no key material"
        );
        s.put("mls", b"group", b"epoch-state").await.unwrap();
        drop(s);
        let (s, custody) = open_software(&path).expect("reopen");
        assert_eq!(custody.kind, MlsStateCustodyKind::Software);
        assert_eq!(
            s.get("mls", b"group").await.unwrap().as_deref(),
            Some(&b"epoch-state"[..]),
            "the state survives the restart"
        );
    }

    /// I187(b) — domain separation by context: the store's key is
    /// HKDF(master, MLS_STATE_CONTEXT), which is neither the content master
    /// itself nor HKDF(master, CONTENT_MASTER_CONTEXT). Measured through the
    /// store's own verifier: only the MLS-context key opens it.
    #[test]
    fn i187_b_the_mls_key_is_domain_separated_from_the_content_master() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        drop(open_software(&path).unwrap());
        let content = verify_hkdf(
            &SOFTWARE_MASTER,
            crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT,
        );
        for (what, key) in [
            ("the content master itself", SOFTWARE_MASTER.to_vec()),
            ("HKDF(master, CONTENT_MASTER_CONTEXT)", content),
        ] {
            let err = XChaChaKvStore::open(&path, &key)
                .err()
                .unwrap_or_else(|| panic!("the store opened under {what}: no domain separation"));
            assert!(matches!(err, KVError::WrongPassphrase), "{what}: got {err}");
        }
        XChaChaKvStore::open(&path, &verify_hkdf(&SOFTWARE_MASTER, MLS_STATE_CONTEXT))
            .expect("the key is HKDF(master, MLS_STATE_CONTEXT) through verify's KDF");
    }

    /// I187(c) — a hardware row whose seed is unreachable refuses
    /// `HardwareCustodyUnavailable`, writes nothing, and never asks to mint.
    #[test]
    fn i187_c_a_hardware_row_with_no_reachable_seed_refuses_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let asked = std::cell::Cell::new(None);
        let err =
            XChaChaKvStore::open_mls_state_from_row(&path, "hardware", None, HARDWARE_ROW, |c| {
                asked.set(Some(c));
                Err(HardwareRootError::NotHardwareBacked(
                    "no TPM on this host".into(),
                ))
            })
            .err()
            .expect("a hardware row with no seed must not open");
        assert!(
            matches!(err, KVError::HardwareCustodyUnavailable(_)),
            "got {err}"
        );
        assert_eq!(
            asked.get(),
            Some(false),
            "under a hardware row the opener never asks to mint"
        );
        assert!(
            !has_kv_table(&path),
            "a refused open must leave nothing behind"
        );
    }

    /// I187(c) over the storage double — the TPM is present but the seed is
    /// gone (a lost keyring, §11.7). Even on the FIRST open of an empty
    /// store nothing is minted: a new seed would move the content master too.
    #[cfg(feature = "secrets")]
    #[test]
    fn i187_c_a_present_tpm_with_an_absent_seed_never_mints() {
        use crate::secrets::hardware::test_doubles::FakeHardwareStorage;
        use ciris_keyring::SecureBlobStorage as _;
        let storage = FakeHardwareStorage::empty();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let err =
            XChaChaKvStore::open_mls_state_from_row(&path, "hardware", None, HARDWARE_ROW, |c| {
                crate::secrets::hardware::derive_with_storage_typed(&storage, MLS_STATE_CONTEXT, c)
                    .map(|(k, d)| (Zeroizing::new(k), d))
                    .map_err(HardwareRootError::from)
            })
            .err()
            .expect("an absent seed under a hardware row must refuse");
        assert!(
            matches!(err, KVError::HardwareCustodyUnavailable(_)),
            "got {err}"
        );
        assert!(
            storage.list_keys().unwrap().is_empty(),
            "refusing must not have minted a seed"
        );
        assert!(
            !has_kv_table(&path),
            "a refused open must leave nothing behind"
        );
    }

    /// I187(d) — the hardware branch over the storage double: the row says
    /// hardware, the seed was sealed when the row was written, the store
    /// opens as `Hardware`, and neither the open nor the reopen mints.
    #[cfg(feature = "secrets")]
    #[tokio::test]
    async fn i187_d_the_hardware_branch_reports_hardware_and_reopen_never_mints() {
        use crate::secrets::hardware::{derive_with_storage, test_doubles::FakeHardwareStorage};
        use ciris_keyring::SecureBlobStorage as _;
        let storage = FakeHardwareStorage::empty();
        // The content master's row init sealed the seed (create=true).
        derive_with_storage(
            &storage,
            crate::federation::at_rest_cascade::CONTENT_MASTER_CONTEXT,
            true,
        )
        .unwrap();
        let sealed = storage.list_keys().unwrap();
        let seed = storage.load(&sealed[0]).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let open = || {
            let asked = std::cell::Cell::new(None);
            let r = XChaChaKvStore::open_mls_state_from_row(
                &path,
                "hardware",
                None,
                HARDWARE_ROW,
                |c| {
                    asked.set(Some(c));
                    crate::secrets::hardware::derive_with_storage_typed(
                        &storage,
                        MLS_STATE_CONTEXT,
                        c,
                    )
                    .map(|(k, d)| (Zeroizing::new(k), d))
                    .map_err(HardwareRootError::from)
                },
            );
            assert_eq!(
                asked.get(),
                Some(false),
                "a hardware row never asks to mint"
            );
            r
        };
        let (s, custody) = open().expect("hardware row + present seed opens");
        assert_eq!(custody.kind, MlsStateCustodyKind::Hardware);
        assert_eq!(custody.kind.as_str(), "hardware");
        assert!(
            custody.descriptor.contains("hardware")
                && custody.descriptor.contains(MLS_STATE_CONTEXT),
            "got: {}",
            custody.descriptor
        );
        s.put("mls", b"group", b"epoch-state").await.unwrap();
        drop(s);
        let (s, custody) = open().expect("reopen");
        assert_eq!(custody.kind, MlsStateCustodyKind::Hardware);
        assert_eq!(
            s.get("mls", b"group").await.unwrap().as_deref(),
            Some(&b"epoch-state"[..])
        );
        assert_eq!(storage.list_keys().unwrap(), sealed, "no second seed");
        assert_eq!(
            storage.load(&sealed[0]).unwrap(),
            seed,
            "the seed never re-minted"
        );
    }

    /// I187(e) — the row wins (§10.2): a store created under a software row
    /// still opens as `Software` once a hardware seed is available, because
    /// the row still says software. The hardware root is never consulted.
    #[cfg(feature = "secrets")]
    #[tokio::test]
    async fn i187_e_the_row_wins_a_software_store_ignores_new_hardware() {
        use crate::secrets::hardware::{derive_with_storage, test_doubles::FakeHardwareStorage};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let (s, _) = open_software(&path).unwrap();
        s.put("mls", b"group", b"epoch-state").await.unwrap();
        drop(s);

        // A TPM appears, with a sealed seed.
        let storage = FakeHardwareStorage::empty();
        derive_with_storage(&storage, MLS_STATE_CONTEXT, true).unwrap();
        let consulted = std::cell::Cell::new(false);
        let (s, custody) = XChaChaKvStore::open_mls_state_from_row(
            &path,
            "software",
            Some(&B64.encode(SOFTWARE_MASTER)),
            SOFTWARE_ROW,
            |c| {
                consulted.set(true);
                crate::secrets::hardware::derive_with_storage_typed(&storage, MLS_STATE_CONTEXT, c)
                    .map(|(k, d)| (Zeroizing::new(k), d))
                    .map_err(HardwareRootError::from)
            },
        )
        .expect("the software-created store keeps opening");
        assert!(
            !consulted.get(),
            "the hardware root was consulted under a software row"
        );
        assert_eq!(custody.kind, MlsStateCustodyKind::Software);
        assert_eq!(
            s.get("mls", b"group").await.unwrap().as_deref(),
            Some(&b"epoch-state"[..])
        );
    }

    /// I187 — a malformed row is a refusal, never a fallback.
    #[test]
    fn i187_a_malformed_row_refuses() {
        let dir = tempfile::tempdir().unwrap();
        for (i, (kind, b64)) in [
            ("software", None),
            ("software", Some("!!!not b64!!!".to_owned())),
            ("software", Some(B64.encode([1u8; 16]))),
            ("nonsense", None),
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.path().join(format!("{i}.db"));
            let r = XChaChaKvStore::open_mls_state_from_row(
                &path,
                kind,
                b64.as_deref(),
                SOFTWARE_ROW,
                no_hardware_consulted,
            );
            assert!(r.is_err(), "{kind}/{b64:?} opened");
            assert!(!has_kv_table(&path), "{kind}/{b64:?} left a table behind");
        }
    }

    /// The hardware derivation over the storage double, as production wires
    /// `derive_hardware_mls_state_key`, recording the create flag it was asked.
    #[cfg(feature = "secrets")]
    fn over_double<'a>(
        storage: &'a crate::secrets::hardware::test_doubles::FakeHardwareStorage,
        asked: &'a std::cell::Cell<Option<bool>>,
    ) -> impl FnOnce(bool) -> HardwareRootResult + 'a {
        move |c| {
            asked.set(Some(c));
            crate::secrets::hardware::derive_with_storage_typed(storage, MLS_STATE_CONTEXT, c)
                .map(|(k, d)| (Zeroizing::new(k), d))
                .map_err(HardwareRootError::from)
        }
    }

    /// I187(f) — the v49 compatibility arm (#920 review, finding 1): a store
    /// v49 keyed from the hardware seed on a host whose row says SOFTWARE
    /// (CIRISEdge v32.1.0 on a TPM host) still opens. It reports `Hardware`
    /// — the store IS hardware-keyed — with the legacy descriptor, is not
    /// re-keyed, and nothing is minted.
    #[cfg(feature = "secrets")]
    #[tokio::test]
    async fn i187_f_a_v49_store_under_a_software_row_opens_as_legacy_hardware() {
        use crate::secrets::hardware::{derive_with_storage, test_doubles::FakeHardwareStorage};
        use std::sync::atomic::Ordering;
        let storage = FakeHardwareStorage::empty();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        // The v49 way: `open_rooted` over the hardware seed, first open seals.
        let s = XChaChaKvStore::open_rooted(Connection::open(&path).unwrap(), |c| {
            derive_with_storage(&storage, MLS_STATE_CONTEXT, c)
                .map(|(k, _)| Zeroizing::new(k))
                .map_err(|e| KVError::HardwareCustodyUnavailable(e.to_string()))
        })
        .unwrap();
        s.put("mls", b"group", b"v49-state").await.unwrap();
        drop(s);
        let seals = storage.stores.load(Ordering::SeqCst);

        let asked = std::cell::Cell::new(None);
        let (s, custody) = XChaChaKvStore::open_mls_state_from_row(
            &path,
            "software",
            Some(&B64.encode(SOFTWARE_MASTER)),
            SOFTWARE_ROW,
            over_double(&storage, &asked),
        )
        .expect("a v49 hardware-keyed store under a software row must still open");
        assert_eq!(custody.kind, MlsStateCustodyKind::Hardware);
        assert!(
            custody
                .descriptor
                .contains("legacy-v49-hardware-keyed-under-software-row"),
            "got: {}",
            custody.descriptor
        );
        assert_eq!(
            asked.get(),
            Some(false),
            "the compat arm never asks to mint"
        );
        assert_eq!(
            s.get("mls", b"group").await.unwrap().as_deref(),
            Some(&b"v49-state"[..])
        );
        assert_eq!(
            storage.stores.load(Ordering::SeqCst),
            seals,
            "nothing minted"
        );
        drop(s);
        // Not re-keyed: the v49 key still opens it.
        let (legacy, _) = derive_with_storage(&storage, MLS_STATE_CONTEXT, false).unwrap();
        XChaChaKvStore::open(&path, &legacy).expect("the store was not re-keyed");
    }

    /// I187(f) — the compat arm is a fallback, not a preference: a FRESH
    /// store under a software row with hardware available is `Software`,
    /// and the hardware root is not consulted.
    #[cfg(feature = "secrets")]
    #[test]
    fn i187_f_a_fresh_store_under_a_software_row_stays_software() {
        use crate::secrets::hardware::{derive_with_storage, test_doubles::FakeHardwareStorage};
        let storage = FakeHardwareStorage::empty();
        derive_with_storage(&storage, MLS_STATE_CONTEXT, true).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let asked = std::cell::Cell::new(None);
        let (_s, custody) = XChaChaKvStore::open_mls_state_from_row(
            dir.path().join("mls.db"),
            "software",
            Some(&B64.encode(SOFTWARE_MASTER)),
            SOFTWARE_ROW,
            over_double(&storage, &asked),
        )
        .unwrap();
        assert_eq!(custody.kind, MlsStateCustodyKind::Software);
        assert_eq!(
            asked.get(),
            None,
            "the hardware root was consulted for a fresh store"
        );
    }

    /// I187(f) — the compat arm never mints: a v49 store whose seed is gone
    /// (TPM present, keyring lost) under a software row is `WrongPassphrase`,
    /// and no seed is sealed in the attempt.
    #[cfg(feature = "secrets")]
    #[tokio::test]
    async fn i187_f_the_compat_arm_never_mints() {
        use crate::secrets::hardware::{derive_with_storage, test_doubles::FakeHardwareStorage};
        use std::sync::atomic::Ordering;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        let lost = FakeHardwareStorage::empty();
        let (k, _) = derive_with_storage(&lost, MLS_STATE_CONTEXT, true).unwrap();
        drop(XChaChaKvStore::open(&path, &k).unwrap());

        let present_tpm_no_seed = FakeHardwareStorage::empty();
        let asked = std::cell::Cell::new(None);
        let err = XChaChaKvStore::open_mls_state_from_row(
            &path,
            "software",
            Some(&B64.encode(SOFTWARE_MASTER)),
            SOFTWARE_ROW,
            over_double(&present_tpm_no_seed, &asked),
        )
        .err()
        .expect("neither key opens this store");
        // The v49 seed is unreachable: the reason is kept, not flattened to
        // WrongPassphrase (#920 re-check).
        match &err {
            KVError::HardwareCustodyUnavailable(m) => assert!(
                m.contains("only other key") && m.contains("ABSENT"),
                "the refusal must say which key and why, got: {m}"
            ),
            other => panic!("expected HardwareCustodyUnavailable with the reason, got {other}"),
        }
        assert_eq!(asked.get(), Some(false));
        assert_eq!(
            present_tpm_no_seed.stores.load(Ordering::SeqCst),
            0,
            "the compat arm minted a seed"
        );
    }

    /// I187(f) — `WrongPassphrase` from the compat arm means BOTH keys were
    /// tried: a store keyed by neither the software root nor v49's hardware
    /// key, with the seed present, is refused as a wrong key.
    #[cfg(feature = "secrets")]
    #[test]
    fn i187_f_both_keys_tried_is_wrong_passphrase() {
        use crate::secrets::hardware::{derive_with_storage, test_doubles::FakeHardwareStorage};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        drop(XChaChaKvStore::open(&path, &[9u8; 32]).unwrap());
        let storage = FakeHardwareStorage::empty();
        derive_with_storage(&storage, MLS_STATE_CONTEXT, true).unwrap();
        let asked = std::cell::Cell::new(None);
        let err = XChaChaKvStore::open_mls_state_from_row(
            &path,
            "software",
            Some(&B64.encode(SOFTWARE_MASTER)),
            SOFTWARE_ROW,
            over_double(&storage, &asked),
        )
        .err()
        .expect("neither key opens this store");
        assert_eq!(asked.get(), Some(false), "the v49 key was tried");
        assert!(matches!(err, KVError::WrongPassphrase), "got {err}");
    }

    /// I187(f) twin — with NO hardware backing, v49's opener refused, so no
    /// v49-keyed store can exist: a store that refuses the software key is
    /// wrong-keyed (`WrongPassphrase`), never a §11.7 custody refusal. The
    /// split is typed (`HardwareRootError`), not read from a message.
    #[cfg(feature = "secrets")]
    #[test]
    fn i187_f_no_hardware_backing_is_wrong_passphrase_not_custody() {
        use crate::secrets::hardware::test_doubles::FakeHardwareStorage;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("mls.db");
        drop(XChaChaKvStore::open(&path, &[9u8; 32]).unwrap());
        let software_host = FakeHardwareStorage::not_hardware_backed();
        let asked = std::cell::Cell::new(None);
        let err = XChaChaKvStore::open_mls_state_from_row(
            &path,
            "software",
            Some(&B64.encode(SOFTWARE_MASTER)),
            SOFTWARE_ROW,
            over_double(&software_host, &asked),
        )
        .err()
        .expect("a wrong-keyed store must not open");
        assert_eq!(
            asked.get(),
            Some(false),
            "the compat arm asked, never to mint"
        );
        assert!(matches!(err, KVError::WrongPassphrase), "got {err}");
    }
}
