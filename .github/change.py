import sys
def put(path, old, new):
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
name = sys.argv[1]
M = "src/ask/moderation.rs"
if name == "left":
    put(M, "(by.as_ref()).is_some_and(|by| kseat::same_person(&persons, by, m))", "by.is_some() && (report.author.as_ref() == Some(*m) || kseat::same_person(&persons, &report.signer, m))")
elif name == "named":
    put(M, "by.is_some_and(|by| keys.contains(&by))", "by.is_some() && keys.contains(&o.reporter)")
elif name == "objection":
    put("src/ask/seats.rs", "if row.family == family_id(P_OBJECTION) {", "if false {")
else:
    raise SystemExit(name)
