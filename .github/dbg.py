p="src/ask/seats.rs"; s=open(p).read()
a="    for id in &order {\n        out.push(done[id].clone());\n    }\n"
assert s.count(a)==1
s=s.replace(a,a+'''    if std::env::var("ZZ_DBG").is_ok() {
        eprintln!("DBG presented {} rows, withdraws {}", out.len(), out.iter().filter(|r| r.row_type == "withdraws").count());
        if out.iter().any(|r| r.row_type == "withdraws") {
            let ok: Vec<bool> = with_concluded(&out, law, |c, _| out.iter().map(|r| c.g.idx(&r.id).is_some_and(|i| c.concluded(i))).collect());
            for (r, ok) in out.iter().zip(ok) {
                let f = &r.seat;
                eprintln!("DBG {} {} {} concl {ok} kind {:?} conf {:?} scope {:?} obj {:?} to {:?} target {:?} author {:?} signer {} voices {:?} names {:?} room {:?} head {:?}",
                    &r.id.hex()[..8], r.row_type, r.family, f.kind, f.conf, f.scope, f.obj, f.to, f.target, f.author, r.signer, r.voices.iter().map(|v| v.key.clone()).collect::<Vec<_>>(), r.names.iter().map(|n| n.hex()[..8].to_string()).collect::<Vec<_>>(), f.room, f.head);
            }
        }
    }
''')
open(p,"w").write(s)
