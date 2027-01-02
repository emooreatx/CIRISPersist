import subprocess, sys
name = sys.argv[1]
def put(path, old, new, n=1):
    s = open(path).read()
    assert s.count(old) == n, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
if name == "blob":
    subprocess.check_call(["git", "apply", "-R", ".github/blob.patch"])
else:
    raise SystemExit(name)
