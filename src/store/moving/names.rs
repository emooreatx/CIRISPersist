//! How a row of the old store is named in an error and in the log. A key can be somebody's name, and a host logs what an open says.
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use sha2::{Digest as _, Sha256};

/// A random value that only this store has. It is in every hash, so nobody who reads the log can try a name and see whether it fits.
type Value = [u8; 16];

/// **The names of the rows of one store.** A row has the same one at every start: the value is in a file beside the old store, made when the first name is asked for.
///
/// It lies there and not in the folder of the new store, because an old store is refused, and its rows are named, before that folder is made; and
/// the folder of a move that did not end is thrown away. The file holds these 16 random bytes and nothing of any row. Who takes a store away by
/// hand takes it along: everything whose name begins with `<file>.ceg`.
pub(crate) struct Names {
    file: PathBuf,
    /// `None`: there is no chance to be had from the system.
    value: OnceLock<Option<Value>>,
}

impl Names {
    /// Those of the store in this file.
    pub(super) fn of(old: &Path) -> Self {
        Self {
            file: super::look::beside(old, ".ceg-names"),
            value: OnceLock::new(),
        }
    }

    /// This key in an error or a log line: 8 hex digits.
    pub(crate) fn hashed(&self, key: impl AsRef<[u8]>) -> String {
        match self.value.get_or_init(|| value_in(&self.file)) {
            Some(value) => {
                let hash = Sha256::new_with_prefix(value).chain_update(key).finalize();
                hex::encode(&hash[..4])
            }
            None => "unnamed".into(),
        }
    }

    /// The same of a key that is in hex.
    pub(crate) fn hashed_hex(&self, key: &str) -> String {
        self.hashed(hex::decode(key).unwrap_or_default())
    }
}

/// The value in this file, or a new one. One that cannot be written is for this start alone.
fn value_in(file: &Path) -> Option<Value> {
    if let Ok(value) = std::fs::read(file)
        .map(Value::try_from)
        .unwrap_or(Err(vec![]))
    {
        return Some(value);
    }
    let mut value = Value::default();
    if let Err(e) = getrandom::getrandom(&mut value) {
        tracing::warn!(error = %e, "no random value to be had, so no row of the old store is named");
        return None;
    }
    if let Err(e) = put(file, &value) {
        tracing::warn!(error = %e, "the names of damaged rows are others at the next start, for what makes them could not be written down");
    }
    Some(value)
}

/// Whole or not at all: a file that a power cut left in pieces is not read as a value. Whoever may read it may read the old store beside it too, which has the keys.
fn put(file: &Path, value: &Value) -> std::io::Result<()> {
    let new = super::look::beside(file, "-new");
    let mut out = std::fs::File::create(&new)?;
    out.write_all(value)?;
    out.sync_all()?;
    drop(out);
    std::fs::rename(&new, file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_has_one_name_at_every_start_and_another_in_another_store() {
        let home = tempfile::tempdir().unwrap();
        let [one, other] = ["one.db", "other.db"].map(|name| home.path().join(name));
        let key = "user/anna";
        let name = Names::of(&one).hashed(key);
        assert_eq!(name.len(), 8);
        assert_eq!(name, Names::of(&one).hashed(key));
        assert_eq!(name, Names::of(&one).hashed_hex(&hex::encode(key)));
        assert_ne!(name, Names::of(&one).hashed("user/bert"));
        assert_ne!(name, Names::of(&other).hashed(key));
        // nobody finds it by trying
        assert_ne!(name, hex::encode(&Sha256::digest(key)[..4]));
        // and a file in pieces is no value
        std::fs::write(home.path().join("one.db.ceg-names"), b"short").unwrap();
        let after = Names::of(&one).hashed(key);
        assert_ne!(name, after);
        assert_eq!(after, Names::of(&one).hashed(key));
    }

    #[test]
    fn a_folder_that_takes_no_file_has_names_all_the_same() {
        let names = Names::of(Path::new("/no such folder/one.db"));
        assert_eq!(names.hashed("a"), names.hashed("a"));
        assert_eq!(names.hashed("a").len(), 8);
    }
}
