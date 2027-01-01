"""What one write of a task asks of the system: run under strace; a look for a file that is not there marks where a part begins."""
import json, os, pathlib, sys, tempfile
import ciris_persist as cp
d = pathlib.Path(tempfile.mkdtemp(dir="."))
e = cp.Engine(f"sqlite:///{d/'c.db'}", "syncs")
def task(i, st, text): return json.dumps(dict(task_id=f"t-{i}", channel_id="c", agent_occurrence_id="default", description=text, status=st, priority=1, created_at="2027-01-01T00:00:%02d.000000Z" % (i % 60), updated_at="2027-01-01T00:00:%02d.000000Z" % (i % 60), retry_count=0))
for part, st, text in (("new", "pending", "x"*200), ("again_same", "pending", "x"*200), ("again_other_status", "active", "x"*200)):
    os.access(f"MARK-{part}", os.F_OK)
    for i in range(200): e.task_upsert(task(i, st, text))
os.access("MARK-end", os.F_OK)
