import sys
def put(path, old, new):
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
name = sys.argv[1]
if name == "objection":
    put("src/ask/seats.rs", "if row.family == family_id(P_OBJECTION) {", "if false {")
elif name == "consent":
    put("src/present/seat.rs", "Some(super::k5::agent_consent::deputy_acts_under(past, law, self))", "{ let _ = (past, law); None }")
elif name == "joiners":
    put("src/present/seat.rs", "self.joiners.get(key).cloned().unwrap_or_default()", "{ let _ = key; Vec::new() }")
elif name == "apart":
    put("src/ask/moderation.rs", "if c.g.row(x).under_edge().is_some() {", "if false {")
elif name == "edge":
    put("src/present/seat.rs", "self.seat.under.as_ref().filter(|_| act)", "self.seat.under.as_ref().filter(|_| act && false)")
else:
    raise SystemExit(name)
