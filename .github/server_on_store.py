"""A trial: CIRISServer's own suite on this tree of Persist. Changes a clone of CIRISServer, never its repository.

    server_on_store.py <clone of CIRISServer> <clone of CIRISEdge, changed already> <this tree> sqlite|ceg"""
import re, sys

server, edge, persist, store = sys.argv[1:]
path = f"{server}/Cargo.toml"
toml = open(path, encoding="utf-8").read()
if store == "ceg":
    toml, n = re.subn(r'(\nciris-persist +=[^\n]*features = \["sqlite")', r'\1, "ceg", "ceg-under-test"', toml, count=1)
    assert n == 1
for name, folder in (("CIRISPersist", persist), ("CIRISEdge", edge)):
    toml, n = re.subn(rf'git = "https://github.com/CIRISAI/{name}", tag = "[^"]*"', f'path = "{folder}"', toml)
    assert n > 1, (name, n)
if store == "ceg":
    toml += '''
[profile.dev.package.ceg-store]
opt-level = 2
[profile.dev.package.redb]
opt-level = 2
debug-assertions = false
'''
open(path, "w", encoding="utf-8").write(toml)
if store == "ceg":
    path = f"{server}/src/traces/store.rs"
    text = open(path, encoding="utf-8").read()
    for call in ("get_blob(sha256)", "fetch_trace_events_page(after, PAGE, agent_id_hash)"):
        line = f"BackendDispatch::Sqlite(b) => b.{call}.await,\n"
        assert text.count(line) == 1, line
        text = text.replace(line, line + f"            BackendDispatch::Ceg(b) => b.{call}.await,\n")
    open(path, "w", encoding="utf-8").write(text)
if store == "ceg":
    path = f"{server}/src/store_maintenance.rs"
    text = open(path, encoding="utf-8").read()
    line = "EngineMaintenance::Postgres(m) => m.maintain().await,\n"
    assert text.count(line) == 1, line
    text = text.replace(line, line + "        EngineMaintenance::Ceg(m) => ciris_persist::maintenance::MaintenanceService::maintain(m.as_ref()).await,\n")
    open(path, "w", encoding="utf-8").write(text)
print("changed for", store)
