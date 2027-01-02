import os, re, subprocess, sys
K, X, B, L, M = "ceg-store/src/store/copied.rs", "ceg-store/src/store/copy_check.rs", "src/store/ceg/backup.rs", "src/store/ceg/lost.rs", "src/store/ceg/mod.rs"
W = "            write_from(files, known.unwrap_or(FromACopy { made: c.made, put_back: now }))?;\n"
T = "            lost::take_away(files, COPIED)?;\n"
ALL = [
    ("no lock of the backend", B, [("let _lock = s.lock();\n                copying", "copying")], "no_work_is_copied", "--lib"),
    ("a cancelled copy gives its place away", K, [("        copying.begin()?;\n        Ok(copying)", "        copying.begin()?;\n        self.copying.store(false, SeqCst);\n        Ok(copying)")], "a_cancelled_copy", "--lib"),
    ("the key of a record is in the words", B, [("        write!(f, \"WrongInCopy({self})\")", "        if let Self::Record(_, key) = self {\n            return write!(f, \"{key:?}\");\n        }\n        write!(f, \"WrongInCopy({self})\")")], "no_words_have", "--lib"),
    ("a store from a copy is well", M, [("            && self.from_a_copy.is_none_or(|from| from.judged)\n", "")], "put_back or judged or first_open", "--test store_copy"),
    ("that it is judged is not in the news", L, [("            from.judged = true;", "            _ = from;")], "", "--test store_copy"),
    ("that it is judged is not written down", B, [("let said = store.copy_was_judged()?;", "let said = true;")], "", "--test store_copy"),
    ("the log warns also when it is judged", L, [("let from = from.filter(|from| !from.judged);", "let from = from.filter(|_| true);")], "the_log_says_it", "--lib"),
    ("the log says nothing", L, [("let from = from.filter(|from| !from.judged);", "let from = from.filter(|_| false);")], "the_log_says_it", "--lib"),
    ("no signal is sent", L, [("            this.met().send(Signal::PutBackFromACopy);\n", "")], "the_log_says_it", "--lib"),
    ("no signal is sent, by the engine", L, [("            this.met().send(Signal::PutBackFromACopy);\n", "")], "put_back_answers", "--test store_copy"),
    ("once it is judged the log says nothing of it", L, [("from.filter(|from| from.judged) {", "from.filter(|_| false) {")], "the_log_says_it", "--lib"),
    ("a store of SQLite says that it was copied", "src/engine/backup_doors.rs", [("            _ => Ok(None),", "            _ => std::fs::create_dir(to.into()).map(|()| None).map_err(|e| crate::store::Error::Backend(e.to_string())),")], "of_sqlite", "--test store_copy"),
    ("what came last is left out", K, [("            if !places.is_empty() {\n", "            if !places.is_empty() && (goes_on || !name.starts_with(\"bytes/\")) {\n"), ("        self.round(true)?;\n        self.settle()\n", "        self.round(true)?;\n        std::thread::sleep(std::time::Duration::from_millis(300));\n        self.settle()\n")], "while_the_node_writes", "--test store_copy"),
]
n, of = map(int, os.environ["SLICE"].split("/"))
bad = 0
for name, f, edits, test, where in ALL[n - 1::of]:
    s = open(f).read()
    new = s
    for a, b in edits:
        assert s.count(a) == 1, (name, s.count(a))
        new = new.replace(a, b)
    open(f, "w").write(new)
    o = subprocess.run(["cargo", "nextest", "run", "--no-fail-fast", "--features", os.environ["F"], *where.split(), "-E", " or ".join(f"test({t})" for t in test.split(" or ")) if test else "all()"], capture_output=True, text=True)
    open(f, "w").write(s)
    out = o.stdout + o.stderr
    failed = sorted(set(re.findall(r"^\s+FAIL .* (\S+)$", out, re.M)))
    said = "SEEN TO FAIL" if failed else "NOT FOUND" if o.returncode == 0 else "BROKEN " + str(re.findall(r"^error.*", out, re.M)[:3])
    bad += not failed
    print(said, name, *failed, *re.findall(r"panicked at.*\n.*", out)[:1], sep=" | ", flush=True)
sys.exit(bad)
