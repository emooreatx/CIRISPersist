import sys
B, L, M = "src/store/ceg/backup.rs", "src/store/ceg/lost.rs", "src/store/ceg/mod.rs"
P = [
 (B, "                let _lock = s.lock();\n                copying.take_logs", "                copying.take_logs"),
 (B, "            absence.copy_is_judged();\n", "            _ = &absence;\n"),
 (M, "self.from_a_copy.is_none_or(|from| from.judged)", "self.from_a_copy.is_none_or(|from| from.judged || true)"),
 (B, "            let target = place_for_a_copy(&from, &to)?;", "            let target = ceg_store::files::SystemFiles::new({ _ = &from; std::fs::create_dir_all(&to).map_err(ceg_store::Error::from)?; &to });"),
 (B, 'write!(f, "WrongInCopy({self})")', 'match self { Self::Record(k, key) => write!(f, "Record({k}, {key:?})"), _ => write!(f, "WrongInCopy({self})") }'),
 (B, "            let said = store.copy_was_judged()?;", "            let said = store.copy_was_judged().unwrap_or(true) | { true };"),
 (L, "if let Some(from) = found.from_a_copy.map(super::FromACopy::from) {", "if let Some(from) = found.from_a_copy.map(super::FromACopy::from).filter(|_| false) {"),
]
n = int(sys.argv[1])
if n:
    f, a, b = P[n - 1]; s = open(f).read(); assert s.count(a) == 1, (f, a, s.count(a)); open(f, "w").write(s.replace(a, b))
