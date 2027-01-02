import re,sys,pathlib
for p in pathlib.Path('src').rglob('*.rs'):
    if p.parts[1]=='ffi' and p.name!='teardown.rs': continue
    t=p.read_text(); u=re.sub(r'\bpub\((?:crate|super|self|in [^)]*)\)','pub',t)
    u=re.sub(r'(?m)^( *)mod (\w+);',r'\1pub mod \2;',u)
    if u!=t: p.write_text(u)
