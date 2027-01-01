import os, re, subprocess, sys
K, X, B, L, M = "ceg-store/src/store/copied.rs", "ceg-store/src/store/copy_check.rs", "src/store/ceg/backup.rs", "src/store/ceg/lost.rs", "src/store/ceg/mod.rs"
W = "            write_from(files, known.unwrap_or(FromACopy { made: c.made, put_back: now }))?;\n"
T = "            lost::take_away(files, COPIED)?;\n"
ALL = [
    ("no lock of the backend", B, [("let _lock = s.lock();\n                copying", "copying")], "no_work_is_copied", "--lib"),
    ("blobs that came last are left out", K, [(".filter_map(|n| log::piece_of(n)) {", ".filter_map(|n| log::piece_of(n)).take(0) {"), ("        self.settle()?;\n        self.tidying =", "        std::thread::sleep(std::time::Duration::from_millis(300));\n        self.settle()?;\n        self.tidying =")], "while_the_node_writes", "--test store_copy"),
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
    o = subprocess.run(["cargo", "nextest", "run", "--no-fail-fast", "--features", os.environ["F"], *where.split(), "-E", f"test({test})"], capture_output=True, text=True)
    open(f, "w").write(s)
    out = o.stdout + o.stderr
    failed = sorted(set(re.findall(r"^\s+FAIL .* (\S+)$", out, re.M)))
    said = "SEEN TO FAIL" if failed else "NOT FOUND" if o.returncode == 0 else "BROKEN " + str(re.findall(r"^error.*", out, re.M)[:3])
    bad += not failed
    print(said, name, *failed, *re.findall(r"panicked at.*\n.*", out)[:1], sep=" | ", flush=True)
sys.exit(bad)
