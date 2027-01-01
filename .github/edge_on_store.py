"""A trial: CIRISEdge's own suite on this tree of Persist. Changes a clone of CIRISEdge, never its repository.

    edge_on_store.py <clone of CIRISEdge> <this tree> sqlite|ceg"""
import re, sys

edge, persist, store = sys.argv[1:]


def change(path, *pairs):
    text = open(f"{edge}/{path}", encoding="utf-8").read()
    for old, new in pairs:
        assert text.count(old) == 1, (path, text.count(old), old[:90])
        text = text.replace(old, new)
    open(f"{edge}/{path}", "w", encoding="utf-8").write(text)


toml = open(f"{edge}/Cargo.toml", encoding="utf-8").read()
head, dev = toml.split("[dev-dependencies]")
if store == "ceg":
    dev, n = re.subn(r'(ciris-persist = \{[^}]*features = \[[^\]]*)\]', r'\1, "ceg", "ceg-under-test"]', dev, count=1)
    assert n == 1
toml = head + "[dev-dependencies]" + dev
# not by [patch]: Cargo.lock holds the released version, and a patch of another one is then passed over with a warning
toml, n = re.subn(r'git = "https://github.com/CIRISAI/CIRISPersist", tag = "[^"]*"', f'path = "{persist}"', toml)
assert n == 2, n
if store == "ceg":
    toml += '''
[profile.dev.package.ceg-store]
opt-level = 2
[profile.dev.package.redb]
opt-level = 2
debug-assertions = false
'''
open(f"{edge}/Cargo.toml", "w", encoding="utf-8").write(toml)

# The engine has a door for each thing that the port asks of SQLite itself.
change(
    "src/store_port/persist/blobs.rs",
    ("with_backend!(self, b => Ok(b.inline_bytes_cap()))", "Ok(self.engine.inline_bytes_cap())"),
    ("with_backend!(self, b => eb::get(b, sha).await.map_err(|e| plane_error(&e)))", "self.engine.blob(sha).await.map_err(|e| plane_error(&e))"),
    ("with_backend!(self, b => eb::has(b, shas).await.map_err(|e| plane_error(&e)))", "self.engine.has_blobs(shas).await.map_err(|e| plane_error(&e))"),
    (
        "with_backend!(self, b => eb::cut_if_withdrawn(b, &EngineRowId(row.0), &me)\n                    .await\n                    .map_err(|e| plane_error(&e)))",
        "self.engine.cut_withdrawn_file_blob(&EngineRowId(row.0), &me)\n                    .await\n                    .map_err(|e| plane_error(&e))",
    ),
)
text = open(f"{edge}/src/store_port/persist/live_blobs.rs", encoding="utf-8").read()
i = text.index("    let cut = match s.engine.backend() {")
j = text.index("    };\n", i) + len("    };\n")
text = text[:i] + '''    let cut = Box::pin(ciris_persist::ask::own_copy::with_device_keys(
        Some(std::collections::BTreeSet::new()),
        s.engine.cut_withdrawn_file_blob(&row_engine(&row), &other),
    ))
    .await
    .expect("the cut");
''' + text[j:]
open(f"{edge}/src/store_port/persist/live_blobs.rs", "w", encoding="utf-8").write(text)
# three kinds of errors that only a build with the new store has
if store == "ceg":
    change(
        "src/store_port/persist.rs",
        (
            '        KVError::HardwareCustodyUnavailable(_) => "sealed_kv_hardware_custody_unavailable",\n',
            '        KVError::HardwareCustodyUnavailable(_) => "sealed_kv_hardware_custody_unavailable",\n'
            '        KVError::ContentKeyMissing(_) => "sealed_kv_content_key_missing",\n'
            '        KVError::ContentMasterMadeAnew { .. } => "sealed_kv_content_master_made_anew",\n',
        ),
        ("        B::Backend(_) | B::DiskPressureProxyRefused { .. } => {\n", "        B::Backend(_) | B::ContentKeyMissing(_) | B::DiskPressureProxyRefused { .. } => {\n"),
    )
print("changed for", store)
