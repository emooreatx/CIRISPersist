import subprocess, sys
name = sys.argv[1]
if name == "fn":
    subprocess.check_call(["git", "apply", "-R", ".github/fn.patch"])
elif name == "gather":
    p = "src/ask/rows.rs"; s = open(p).read()
    a = "r.identity_key_id.is_none() && !r.targets.is_empty()"
    assert s.count(a) == 1
    open(p, "w").write(s.replace(a, "false && " + a))
