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
elif name == "kernel0190":
    put("Cargo.toml", 'tag = "kernel-v0.19.1", version = "0.19.1"', 'tag = "kernel-v0.19.0", version = "0.19.0"')
    put("Cargo.lock", 'version = "0.19.1"\nsource = "git+https://github.com/CIRISAI/CIRISKernel?tag=kernel-v0.19.1#daf0b8dbf061603f6bfdf894279da3743cef72c9"', 'version = "0.19.0"\nsource = "git+https://github.com/CIRISAI/CIRISKernel?tag=kernel-v0.19.0#6e5ad846703773fb83c15ec99a7894aa3c6f8a83"')
elif name == "ownnone":
    put("src/present/seat.rs", "    f.author = row.author.clone();\n", "    f.author = row.author.clone().filter(|a| *a != row.signer);\n")
    put("src/present/seat.rs", '            f.author = text_of(p, "member").or_else(|| row.author.clone());\n', '            f.author = text_of(p, "member").or_else(|| row.author.clone()).filter(|a| *a != row.signer);\n')
elif name == "answer":
    put("src/present/seat.rs", "                f.answers = f.of_row;\n", "                f.answers = f.of_row.filter(|_| row.author.as_ref() != Some(&row.signer));\n")
elif name == "takesback":
    put("src/ask/moderation.rs", "                || names_its_key(w)\n                || names_its_key(&ballot)\n", "")
    put("src/ask/moderation.rs", "        let names_its_key = |r: &PRow| r.author.as_ref() == Some(&r.signer);\n", "")
else:
    assert name == "none"
