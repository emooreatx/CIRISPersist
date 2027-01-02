"""Scenes of an open, a move and a fault, each in a process of its own."""
import json, os, pathlib, signal, sqlite3, subprocess, sys, tempfile, textwrap, time
HEAD = '''
import json, os, sys, threading, time, traceback, pathlib, signal, sqlite3
import ciris_persist as cp
d = pathlib.Path(sys.argv[1]); db = d / "node.db"; OLD = f"sqlite:///{db}"; NEW = f"ceg://{db}.ceg"
(d/"s").write_bytes(b"\\x11"*32); (d/"p").write_bytes(b"\\x22"*32)
T = "2027-01-01T00:00:00.000000Z"; J = json.dumps
def op(dsn, name="calls"):
    return cp.Engine(dsn, name, local_key_id="calls", local_key_path=str(d/"s"), local_pqc_key_id="calls-pqc", local_pqc_key_path=str(d/"p"))
def clean(x): return str(x).replace(str(d), "<dir>")
def say(label, f):
    t = time.time()
    try: r = f(); s = clean(r)
    except BaseException as x:
        s = f"!! {type(x).__mro__[0].__name__} (is Exception: {isinstance(x, Exception)}): {clean(x)}"; r = None
    print(f"  {label} [{time.time()-t:.2f}s] => {s[:700]}", flush=True); return r
def shut(e=None):
    if e is not None: e.close(force=True)
    cp.reset_engine(); cp.engine_teardown_wait()
def cert(i, **k): return J({**dict(wa_id=f"wa-{i}", name="N", role="observer", pubkey="pk", jwt_kid=f"kid-{i}", scopes=["read"], created=T), **k})
def node(i, **k): return J({**dict(node_id=i, scope="LOCAL", node_type="user", attributes={"n": 1}, version=1, updated_by="u", updated_at=T, created_at=T), **k})
def fill(n):
    e = op(OLD); e.register_self_federation_key("node")
    for i in range(n): e.wa_cert_upsert(cert(i))
    e.cirisgraph_upsert_node(node("user/person@example.org"), 0, False)
    e.close(force=True); del e; cp.reset_engine(); cp.engine_teardown_wait()
def look(e): return dict(certs=len(json.loads(e.wa_cert_list_by_role("observer", 10000))), node=bool(e.cirisgraph_get_node("user/person@example.org", "LOCAL")))
'''
def scene(name, body, env=None, pre=(), d=None, kill=None):
    d = d or tempfile.mkdtemp(dir=".")
    print(f"=== {name}", flush=True)
    p = subprocess.Popen([*pre, sys.executable, "-c", HEAD + textwrap.dedent(body), str(pathlib.Path(d).resolve())], env={**os.environ, **(env or {})}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if kill: time.sleep(kill[0]); p.send_signal(kill[1])
    try: out, err = p.communicate(timeout=180)
    except subprocess.TimeoutExpired: p.kill(); out, err = p.communicate(); print("  TIMED OUT")
    print(out.rstrip().replace(os.getcwd(), "<cwd>")); print(f"  exit {p.returncode}")
    if p.returncode: print("  stderr:", err[-900:].replace(os.getcwd(), "<cwd>"))
    return d
ODD = '''
e = op(%s)
big = "k" * 5000
say("node, a stale version", lambda: (e.cirisgraph_upsert_node(node("a", version=3), 0, False), e.cirisgraph_upsert_node(node("a", version=2), 0, False)))
say("node, expected 9", lambda: e.cirisgraph_upsert_node(node("a", version=4), 9, False))
say("node, no such scope", lambda: e.cirisgraph_upsert_node(node("b", scope="local"), 0, False))
say("node, no time", lambda: e.cirisgraph_upsert_node(node("b", updated_at="x"), 0, False))
say("node, id of 5000", lambda: e.cirisgraph_upsert_node(node(big), 0, False))
say("get node, id of 5000", lambda: bool(e.cirisgraph_get_node(big, "LOCAL")))
say("get node, id of 5000 'none'", lambda: e.cirisgraph_get_node(big + "x", "LOCAL"))
say("node, empty id", lambda: e.cirisgraph_upsert_node(node(""), 0, False))
say("node, NUL in id", lambda: (e.cirisgraph_upsert_node(node("a\\0b"), 0, False), bool(e.cirisgraph_get_node("a\\0b", "LOCAL"))))
say("edge to none", lambda: e.cirisgraph_upsert_edge(J(dict(edge_id="e9", source_node_id="a", target_node_id="none", scope="LOCAL", relationship="R", weight=1.0, attributes={}, created_at=T)), False))
say("edges of none", lambda: e.cirisgraph_get_edges_for_node("none", "LOCAL", "both", None))
say("cert, id of 5000", lambda: e.wa_cert_upsert(cert(1, wa_id=big)))
say("cert, kid of 5000", lambda: e.wa_cert_upsert(cert(2, jwt_kid=big)))
say("cert by kid of 5000", lambda: e.wa_cert_get_by_kid(big + "x"))
say("cert by oauth of 5000", lambda: e.wa_cert_get_by_oauth("g", big))
say("cert, no such role", lambda: e.wa_cert_upsert(cert(3, role="king")))
say("list, no such role", lambda: e.wa_cert_list_by_role("king", 5))
say("list, limit 0", lambda: e.wa_cert_list_by_role("observer", 0))
say("list, limit -1", lambda: e.wa_cert_list_by_role("observer", -1))
say("cert, two of one oauth", lambda: (e.wa_cert_upsert(cert(4, oauth_provider="g", oauth_external_id="1")), e.wa_cert_upsert(cert(5, oauth_provider="g", oauth_external_id="1"))))
say("login of none", lambda: e.wa_cert_update_last_login("none", T))
say("revoked, hash of 5000", lambda: e.service_token_revocation_record(J(dict(token_hash=big, revoked_at=T, revoked_by="me"))))
say("check, hash of 5000", lambda: e.service_token_revocation_check(big))
say("lookup of 5000", lambda: e.lookup_public_key(big))
say("lookup of ''", lambda: e.lookup_public_key(""))
say("maintain", lambda: sorted(json.loads(e.maintain())))
say("statements, bad cursor", lambda: e.edition2_statements_since("zz", 5))
say("statements, limit 0", lambda: e.edition2_statements_since(None, 0))
e.close(force=True)
say("after close", lambda: e.wa_cert_get("x"))
'''
scene("odd input, SQLite", ODD % "OLD"); scene("odd input, the new store", ODD % "NEW")
d = scene("2.8 file", '''
c = sqlite3.connect(db); [c.execute(f"CREATE TABLE {t} (id TEXT)") for t in ("tasks", "thoughts", "graph_nodes")]; c.commit(); c.close()
say("by the old address", lambda: op(OLD)); shut()
say("by the new address", lambda: op(NEW)); shut()
print("  beside it:", sorted(p.name for p in d.iterdir()))
db.rename(d / "aside.db")
say("again, set aside", lambda: op(NEW).is_closed)
''')
scene("moved, then the address that the agent gives today", '''
fill(20); e = op(NEW); print("  ", look(e)); shut(e); del e
say("sqlite address", lambda: op(OLD))
''')
scene("only the sqlite address, as the agent", '''
fill(3); e = op(OLD); print("  ", look(e), "folder:", (d / "node.db.ceg").exists())
''')
scene("a panic in the move", '''
fill(20)
import os; os.environ["REV_PANIC"] = "1"
say("first", lambda: op(NEW)); say("under way after it", cp.move_under_way); 
def agent():
    r = {}
    def w():
        try: r["engine"] = op(NEW)
        except Exception as x: r["error"] = x
    t = threading.Thread(target=w); t.start(); t.join()
    if "error" in r: raise r["error"]
    return r["engine"]
say("as the agent's worker", agent)
''')
scene("a panic, and the next start", '''
fill(20)
import subprocess
say("moves after it", lambda: look(op(NEW)))
''')
BROKEN = '''
fill(5)
c = sqlite3.connect(db)
tabs = [r[0] for r in c.execute("select name from sqlite_master where type='table'")]
t = [x for x in tabs if "wa_cert" in x][0]; g = [x for x in tabs if "graph_nodes" in x][0]
for sql in PLANT(t, g):
    try: print("  planted", c.execute(sql).rowcount)
    except Exception as x: print("  not planted:", x)
c.commit(); c.close()
say("refused", lambda: op(NEW))
for p in sorted(d.iterdir()): print("   ", p.name, p.stat().st_size)
import re
'''
P = {"a time that is none": "lambda t, g: [f\"update {t} set created='no time' where wa_id='wa-3'\", f\"update {g} set updated_at='no time'\"]",
 "a column of bytes": "lambda t, g: [f\"update {t} set name=x'ff' where wa_id='wa-3'\", f\"update {g} set node_type=x'ff'\"]",
 "json that is none": "lambda t, g: [f\"update {t} set scopes_json='[' where wa_id='wa-3'\", f\"update {g} set attributes_json='{{'\"]"}
for n, f in P.items():
    b = "PLANT = " + f + "\n" + BROKEN
    scene("rows: " + n, b + 'say("what SQLite says", lambda: None)\n')
    scene("rows: " + n + ", read after it", b + """
os.environ["CIRIS_PERSIST_MOVE"] = "without-damaged"
e = say("with the word", lambda: op(NEW))
if e:
    say("cert", lambda: e.wa_cert_get("wa-3")); say("list", lambda: len(json.loads(e.wa_cert_list_by_role("observer", 100)))); say("node", lambda: e.cirisgraph_get_node("user/person@example.org", "LOCAL"))
""")
    scene("rows: " + n + ", on SQLite", b.replace('say("refused", lambda: op(NEW))', """
e = say("opens", lambda: op(OLD))
say("cert", lambda: e.wa_cert_get("wa-3")); say("list", lambda: len(json.loads(e.wa_cert_list_by_role("observer", 100)))); say("node", lambda: e.cirisgraph_get_node("user/person@example.org", "LOCAL"))
"""))
scene("the store in use", '''
fill(5); c = sqlite3.connect(db, isolation_level=None); c.execute("BEGIN IMMEDIATE")
say("old file held", lambda: op(NEW)); c.execute("ROLLBACK"); c.close()
say("then", lambda: look(op(NEW)))
''')
SLOW = {"REV_SLOW": "300"}
scene("other threads while it moves", '''
fill(1500); got = {}; lines = []; over = threading.Event()
def first(): say("opens", lambda: got.setdefault("e", op(NEW)).is_closed)
t0 = time.time(); a = threading.Thread(target=first); a.start(); time.sleep(0.6)
print("  under way:", cp.move_under_way())
def watch():
    while not over.is_set():
        x = cp.move_under_way()
        if x not in lines: lines.append(x); print(f"    {time.time()-t0:.1f}s {x}", flush=True)
        time.sleep(0.02)
w = threading.Thread(target=watch); w.start()
b = threading.Thread(target=lambda: say("another config", lambda: op(NEW, "other"))); b.start()
c = threading.Thread(target=lambda: say("the same", lambda: op(NEW).is_closed)); c.start()
time.sleep(0.2)
r = threading.Thread(target=lambda: say("reset_engine(0.5)", lambda: cp.reset_engine(0.5))); r.start()
for x in (a, b, c, r): x.join()
over.set(); w.join()
say("the first handle", lambda: look(got["e"]))
''', SLOW)
scene("Ctrl-C in the main thread while it moves", '''
fill(1500); t0 = time.time()
signal.signal(signal.SIGINT, signal.default_int_handler)
threading.Thread(target=lambda: (time.sleep(1), print("    sent", flush=True), os.kill(os.getpid(), signal.SIGINT)), daemon=True).start()
e = None
try: e = op(NEW); print("  opened")
except KeyboardInterrupt: print(f"  interrupted after {time.time()-t0:.1f}s")
say("again", lambda: look(op(NEW)))
''', SLOW)
d = scene("killed while it moves", '''
fill(1500)
def killer():
    while cp.move_under_way() is None: time.sleep(0.01)
    time.sleep(1); print("  killed at:", cp.move_under_way(), flush=True); os.kill(os.getpid(), signal.SIGKILL)
threading.Thread(target=killer, daemon=True).start(); op(NEW); print("  moved")
''', SLOW)
scene("the start after that", 'print("  under way", cp.move_under_way()); say("opens", lambda: look(op(NEW)))', d=d)
scene("a damaged new store", '''
e = op(NEW); [e.wa_cert_upsert(cert(i)) for i in range(2000)]; shut(e); del e
fs = [p for p in pathlib.Path(f"{db}.ceg").rglob("*") if p.is_file()]
for p in fs: print("   ", p.name, p.stat().st_size)
p = max((p for p in fs if "index" not in str(p)), key=lambda p: p.stat().st_size); b = bytearray(p.read_bytes())
for at in range(len(b)//3, len(b)//3 + 200000, 997):
    if at < len(b): b[at] ^= 255
p.write_bytes(b)
e = say("opens", lambda: op(NEW))
if e:
    kinds = {}
    for i in range(2000):
        try: k = "found" if e.wa_cert_get(f"wa-{i}") else "None"
        except BaseException as x: k = f"{type(x).__name__}: {clean(x)[:200]}"
        kinds[k] = kinds.get(k, 0) + 1
    print("  ", kinds); say("list", lambda: len(json.loads(e.wa_cert_list_by_role("observer", 5000))))
    say("write", lambda: e.wa_cert_upsert(cert(1, name="M")))
''')
scene("a read-only folder", '''
fill(3); os.chmod(d, 0o555); say("opens", lambda: look(op(NEW))); os.chmod(d, 0o755)
''')
NOFLOCK = ("strace", "-f", "-o", "/dev/null", "-e", "trace=flock", "-e", "inject=flock:error=EPERM")
scene("flock refused as on iOS, SQLite", 'say("opens", lambda: op(OLD).is_closed)', pre=NOFLOCK)
scene("flock refused as on iOS, the new store", 'say("opens", lambda: op(NEW).is_closed)', pre=NOFLOCK)
d = scene("an old store", "fill(5)")
scene("flock refused as on iOS, a move", 'say("opens", lambda: op(NEW).is_closed); print("  beside:", sorted(p.name for p in d.iterdir())); say("sqlite address", lambda: look(op(OLD)))', pre=NOFLOCK, d=d)
