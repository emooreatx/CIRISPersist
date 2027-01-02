import sys
def put(path, old, new):
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
name = sys.argv[1]
if name == "duty":
    put("tests/erasure_stalled.rs", "Signer::Unknown | Signer::RoomKey | Signer::OfASeatThatNamesADevice\n    ) {", "Signer::Unknown | Signer::RoomKey\n    ) {")
elif name == "mends":
    import subprocess; subprocess.check_call(["git", "apply", ".github/mends.patch"])
elif name == "kernel0191":
    import subprocess; subprocess.check_call(["git", "apply", "-R", ".github/pin.patch"])
else:
    raise SystemExit(name)
