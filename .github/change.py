import sys
def put(path, old, new):
    s = open(path).read()
    assert s.count(old) == 1, (path, s.count(old), old)
    open(path, "w").write(s.replace(old, new))
if sys.argv[1] == "say":
    put("src/present/seat.rs", "Some(super::k5::agent_consent::deputy_acts_under(past, law, self))", "{ let y = super::k5::agent_consent::deputy_acts_under(past, law, self); eprintln!(\"SAY consent {} {y}\", past.row().family); Some(y) }")
    put("src/present/seat.rs", "self.joiners.get(key).cloned().unwrap_or_default()", "{ let y = self.joiners.get(key).cloned().unwrap_or_default(); eprintln!(\"SAY nodes of {key}: {y:?} of {}\", self.joiners.len()); y }")
    put("src/ask/seats/announced.rs", "        let Some((_, rows)) = seat::live_binding(c, law, spec, node) else {", "        eprintln!(\"SAY bound {node}: {:?}\", seat::live_binding(c, law, spec, node));\n        let Some((_, rows)) = seat::live_binding(c, law, spec, node) else {")
    put("tests/deputies.rs", "        let act = w.quarantine(true).await;\n        assert_eq!(w.stands(&act).await, announced, \"announced {announced}\");", "        let act = w.quarantine(true).await;\n        eprintln!(\"SAY agent {} {} public {public} announced {announced}: {}\", w.d.pen.iss, hex::encode(act.0), w.stands(&act).await);")
    put("tests/deputies.rs", "    for announced in [true, false] {\n        let made = Made {\n            public: true,", "    for (public, announced) in [(false, true), (true, true), (true, false)] {\n        let made = Made {\n            public,")
    put("tests/deputies.rs", "    assert!(!w.stands(&act).await, \"a person's key on no node\");", "    assert!(!w.stands(&act).await, \"a person's key on no node\");\n    panic!(\"said\");")
