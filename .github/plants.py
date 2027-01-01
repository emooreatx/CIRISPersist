import os, re, subprocess, sys
K, X, B, L, M = "ceg-store/src/store/copied.rs", "ceg-store/src/store/copy_check.rs", "src/store/ceg/backup.rs", "src/store/ceg/lost.rs", "src/store/ceg/mod.rs"
W = "            write_from(files, known.unwrap_or(FromACopy { made: c.made, put_back: now }))?;\n"
T = "            lost::take_away(files, COPIED)?;\n"
ALL = [
    ("the news do not say it", L, "from_a_copy: found.from_a_copy.map(Into::into),", "from_a_copy: None,", "a_copy_put_back"),
    ("no time is given to the store", M, "            now: backup::now(),\n", "", "a_copy_put_back"),
    ("blobs that came last are left out", K, ".filter_map(|n| log::piece_of(n)) {", ".filter_map(|n| log::piece_of(n)).take(0) {", "while_the_node_writes"),
    ("no lock of the backend", B, "let _lock = s.lock();", "", "while_the_node_writes"),
    ("into a folder with something in it", K, "            Ok(_) if has_a_file(&to)? => return Err(NOT_EMPTY),\n", "", "refused_in_words"),
    ("the look names no statement", X, "losses.statements.iter()", "losses.statements.iter().take(0)", "the_look"),
    ("the files are not compared", K, "            if known.is_none() {\n", "            if known.is_some() {\n", "the_look"),
    ("one that is not finished is a store", K, "            Some(_) => return Err(Error::CopyNotWhole { file: None }),", "            Some(_) => {}", "killed_while"),
    ("its word goes first", K, W + T, T + W, "killed_in_the_first"),
]
n, of = map(int, os.environ["SLICE"].split("/"))
bad = 0
for name, f, a, b, test in ALL[n - 1::of]:
    s = open(f).read()
    assert s.count(a) == 1, (name, s.count(a))
    open(f, "w").write(s.replace(a, b))
    o = subprocess.run(["cargo", "nextest", "run", "--no-fail-fast", "--features", os.environ["F"], "--test", "store_copy", "-E", f"test({test})"], capture_output=True, text=True)
    open(f, "w").write(s)
    out = o.stdout + o.stderr
    failed = sorted(set(re.findall(r"^\s+FAIL .*store_copy (\S+)", out, re.M)))
    said = "SEEN TO FAIL" if failed else "NOT FOUND" if o.returncode == 0 else "BROKEN " + str(re.findall(r"^error.*", out, re.M)[:3])
    bad += not failed
    print(said, name, *failed, *re.findall(r"panicked at.*\n.*", out)[:1], sep=" | ", flush=True)
sys.exit(bad)
