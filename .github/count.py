import re, collections
n, part = collections.defaultdict(collections.Counter), None
t = collections.defaultdict(float)
for l in open("strace.txt", errors="replace"):
    m = re.search(r"MARK-(\w+)", l)
    if m: part = m.group(1); continue
    m = re.search(r"(?:^\d+ +[\d.]+ |^\d+ |\] )?(fsync|fdatasync|pwrite64|pwritev|write)\(", l) or re.search(r"<\.\.\. (fsync|fdatasync|pwrite64|pwritev|write) resumed", l)
    if m and part and "unfinished" not in l:
        n[part][m.group(1)] += 1
        s = re.search(r"<([\d.]+)>$", l.strip())
        if s: t[part, m.group(1)] += float(s.group(1))
for p, c in n.items(): print("SYNCS", p, {k: (v / 200, f"{t[p,k]*1000/200:.3f} ms") for k, v in c.items()}, "a write")
