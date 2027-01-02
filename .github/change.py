import sys
def put(path, old, new):
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
name = sys.argv[1]
F = "src/ask/seats.rs"
if name == "given":
    put(F, "    match p.read(|sc, spec| seat::name_for(sc, law, spec, key)) {",
        "    if p.stalled.len() < usize::MAX { return Ok(key.clone()); }\n    match p.read(|sc, spec| seat::name_for(sc, law, spec, key)) {")
    put(F, "if p.stalled.iter().any(|s| adds(&s.row)) {", "if false && p.stalled.iter().any(|s| adds(&s.row)) {")
elif name == "stalled":
    put(F, "if p.stalled.iter().any(|s| adds(&s.row)) {", "if false && p.stalled.iter().any(|s| adds(&s.row)) {")
elif name == "pin":
    s = open(F).read()
    i = s.index("    match p.read(|sc, spec| seat::name_for(sc, law, spec, key)) {")
    j = s.index("\n}\n", i)
    open(F, "w").write(s[:i] + "    let _ = law;\n    Ok(key.clone())" + s[j:])
    import shutil
    shutil.copy(".github/old.toml", "Cargo.toml")
    shutil.copy(".github/old.lock", "Cargo.lock")
else:
    raise SystemExit(name)
