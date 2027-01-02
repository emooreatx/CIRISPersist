import sys
assert sys.argv[1] == "lane"
p = "src/ask/rows.rs"; s = open(p).read()
a = "    lane.retain(|i| !heads.get(i).is_some_and(|h| withdrawal(h)));\n"
assert s.count(a) == 1
open(p, "w").write(s.replace(a, "    lane.retain(|i| heads.get(i).is_none_or(|h| withdrawal(h) || true));\n"))
