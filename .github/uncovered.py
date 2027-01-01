"""What no test reached: from `cargo llvm-cov report --json`, each line of src that never ran, and each condition that came out only one way.

    uncovered.py <cov.json> <folder of the crate>"""
import json, sys

data = json.load(open(sys.argv[1]))["data"][0]
root = sys.argv[2].rstrip("/") + "/"
total = data["totals"]
for what in ("functions", "lines", "regions", "branches"):
    t = total.get(what)
    if t:
        print(f"TOTAL {what}: {t['covered']} of {t['count']} ({t['percent']:.2f} %)")
for f in sorted(data["files"], key=lambda f: f["filename"]):
    name = f["filename"].split("/ceg-store/")[-1]
    if not name.startswith("src/"):
        continue
    s = f["summary"]
    b = s.get("branches", {"covered": 0, "count": 0})
    print(f"FILE {name}: lines {s['lines']['covered']} of {s['lines']['count']}, branches {b['covered']} of {b['count']}")
for f in sorted(data["files"], key=lambda f: f["filename"]):
    name = f["filename"].split("/ceg-store/")[-1]
    if not name.startswith("src/"):
        continue
    text = open(root + name, encoding="utf-8").read().split("\n")
    # segments: [line, col, count, has_count, is_region_entry, is_gap]
    never, at = set(), None
    segs = f["segments"]
    for a, z in zip(segs, segs[1:] + [[len(text) + 1, 1, 0, False, False, False]]):
        if a[3] and a[2] == 0 and not (len(a) > 5 and a[5]):
            last = z[0] if z[1] > 1 else z[0] - 1
            for n in range(a[0], last + 1):
                part = text[n - 1][(a[1] - 1) if n == a[0] else 0 : (z[1] - 1) if n == z[0] else None]
                if part.strip(" \t{}();,"):
                    never.add(n)
    for n in sorted(never):
        print(f"NEVER {name}:{n}: {text[n - 1].strip()[:170]}")
    # branches: [line, col, line, col, count_true, count_false, file, expanded, kind]
    one = {}
    for b in f.get("branches", []):
        k = (b[0], b[1], b[2], b[3])
        t, n = one.get(k, (0, 0))
        one[k] = (t + b[4], n + b[5])
    for (l, c, l2, c2), (t, n) in sorted(one.items()):
        if (t == 0) != (n == 0):
            cond = text[l - 1][c - 1 : (c2 - 1) if l2 == l else None].strip()[:110]
            print(f"ONE WAY {name}:{l}: always {'false' if t == 0 else 'true'}: {cond}")
