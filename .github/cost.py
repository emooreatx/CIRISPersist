"""200 writes and 200 reads in a row through Python. Medians and 95th of one call, in milliseconds."""
import json, statistics, sys, tempfile, time, pathlib
import ciris_persist as cp

def timed(what, n, call):
    t = []
    for i in range(n):
        a = time.perf_counter()
        try:
            call(i)
        except Exception as e:
            print(f"{what:34} {type(e).__name__}: {str(e)[:150]}"); return
        t.append((time.perf_counter() - a) * 1000)
    t.sort()
    print(f"{what:34} n={n} median {statistics.median(t):8.3f}  p95 {t[int(n*.95)]:8.3f}  sum {sum(t):9.1f} ms")

NOW = "2027-01-01T00:00:%02d.000000+00:00"
for where in ("file", "memory"):
    cp.reset_engine(); cp.engine_teardown_wait()
    d = pathlib.Path(tempfile.mkdtemp(dir="."))
    (d/"s").write_bytes(b"\x11"*32); (d/"p").write_bytes(b"\x22"*32)
    dsn = f"sqlite:///{d/'c.db'}" if where == "file" else "sqlite::memory:"
    a = time.perf_counter()
    e = cp.Engine(dsn, "cost", local_key_id="cost", local_key_path=str(d/"s"), local_pqc_key_id="cost-pqc", local_pqc_key_path=str(d/"p"))
    print(f"== {where}: open {(time.perf_counter()-a)*1000:.0f} ms")
    def task(i, st="pending"):
        return json.dumps(dict(task_id=f"t-{i}", channel_id="c", agent_occurrence_id="default", description="x"*200, status=st, priority=1,
            created_at=NOW % (i % 60), updated_at=NOW % (i % 60), retry_count=0, context={"a": i}))
    timed("task_upsert, new", 200, lambda i: e.task_upsert(task(i)))
    timed("task_upsert, the same again", 200, lambda i: e.task_upsert(task(i, "active")))
    timed("task_upsert, nothing changed", 200, lambda i: e.task_upsert(task(i, "active")))
    timed("task_get", 200, lambda i: e.task_get(f"t-{i}"))
    timed("task_list, 50", 200, lambda i: e.task_list("{}", None, 50))
    timed("maintain", 3, lambda i: e.maintain())
    timed("edition2_statements_since, 100", 200, lambda i: e.edition2_statements_since(None, 100))
    timed("local_derived_key_id", 200, lambda i: e.local_derived_key_id())
    timed("store_space", 200, lambda i: e.store_space())
    e.close(force=True); del e
