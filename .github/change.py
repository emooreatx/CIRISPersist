import sys
assert sys.argv[1] == "lane"
p = "src/ask/rows.rs"; s = open(p).read()
a = "key_lane_run(dir, keys, false)"
assert s.count(a) == 1
open(p, "w").write(s.replace(a, "key_lane_run(dir, keys, true)"))
