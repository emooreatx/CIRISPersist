import subprocess, sys
def put(path, old, new):
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
mod, aud, seats = "src/ask/moderation.rs", "src/ask/audience.rs", "src/ask/seats.rs"
name = sys.argv[1]
if name == "old":
    subprocess.check_call(["git", "apply", "-R", ".github/persons.patch"])
elif name == "a":
    put(mod, "        kseat::persons_over(c, law, spec, &room_obj).base(&seated)\n", "        seated\n")
elif name == "b":
    put(mod, "            persons.base(&seats),\n", "            seats.clone(),\n")
elif name == "c":
    put(aud, "                    at.extend(kseat::persons_over(c, law, spec, &room).base(&at));\n", "")
elif name == "d":
    put(aud, "cr.keys_of().contains_key(&of(r, \"identity_key_id\")?)", "cr.roster().contains(&of(r, \"identity_key_id\")?)")
elif name == "e":
    put(seats, "    speaks_for.extend(theirs);\n", "    drop(theirs);\n")
elif name == "f":
    put(mod, "seats::keys_of_a_seat(dir, room, member).await", "seats::person_keys_in(dir, member, Some(&seats::group_text(room))).await")
else:
    raise SystemExit(name)
