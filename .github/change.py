import subprocess, sys, shutil
for f in "persons_in_rooms persons_in_moderation erasure_stalled erasure_room_key acts_of_a_removed_device".split():
    shutil.copy(f".github/{f}.rs", f"tests/{f}.rs")
if sys.argv[1] != "old":
    subprocess.check_call(["git", "apply", ".github/persons.patch"])
