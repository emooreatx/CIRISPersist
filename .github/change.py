"""One change of the tree for one part of a run: `change.py <name>`."""
import re, subprocess, sys
name = sys.argv[1]
def put(path, old, new, n=1):
    s = open(path).read()
    assert s.count(old) == n, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
if name == "before":
    subprocess.check_call(["git", "apply", "-R", ".github/base.patch"])
    p = "tests/persons_in_rooms.rs"
    s = open(p).read()
    s = re.sub(r"/// Whom a Commit at.*?\n}\n", "", s, flags=re.S)
    s = s.replace("use ciris_persist::ask::mls::MlsError;\n", "")
    s = re.sub(r"    assert_eq!\(\s*seated_before\(.*?\);\n", "", s, flags=re.S)
    s = re.sub(r"    let seated = seated_before\(.*?;\n    assert_eq!\(seated.*?\);\n", "", s, flags=re.S)
    s = re.sub(r"    // one that is not held is waited.*?Waiting\(r\)\) if r == none\)\);\n", "", s, flags=re.S)
    assert "seated_before" not in s, re.findall(r".*seated_before.*", s)
    open(p, "w").write("#![allow(unused_variables)]\n" + s)
elif name == "occurrences":
    put("src/ask/seats.rs", "    withdrawals_of_occurrences(&mut out, law, errors, raw);\n", "    if false {\n        withdrawals_of_occurrences(&mut out, law, errors, raw);\n    }\n")
elif name == "author":
    put("src/present/seat.rs", "    f.author = row.author.clone();\n", "    f.author = row.author.clone().filter(|_| is_family(row, P_OWNERSHIP));\n")
    put("src/present/seat.rs", '            f.author = text_of(p, "member").or_else(|| row.author.clone());\n', "")
elif name == "held":
    put("src/present/seat.rs", "        self.seat.held_kinds.get(key).copied()\n", "        self.seat.held_kinds.get(key).copied().filter(|_| false)\n")
elif name == "member":
    put("src/ask/seats.rs", "let person = persons.member(k);", "let person = k.clone();")
    put("src/ask/seats.rs", "let persons = seat::Persons::over(", "let _persons = seat::Persons::over(")
elif name == "ballot":
    put("src/ask/moderation.rs", "            w.signer == ballot.signer || (w.author.is_some() && w.author == ballot.author)\n", "            w.signer == ballot.signer\n")
else:
    assert name == "none"
