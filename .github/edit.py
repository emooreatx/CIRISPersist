p="tests/removal_closes_the_room.rs"; s=open(p).read()
a='                assert_eq!(got, want, "{r:?}");'
assert s.count(a)==1
s=s.replace(a,'''                let n = [("A", &self.a), ("B", &self.b), ("phone", &self.phone), ("tablet", &self.tablet), ("relay", &relay), ("stranger", &stranger)];
                let n = n.iter().find(|x| &x.1.pen.iss == peer).map(|x| x.0);
                println!("HEARS {r:?} {n:?}: {got:?}, wanted {want:?}");
                let _ = (got, want);''')
a="            w.is_off_and_its_key_closed().await;\n        } else {"
assert s.count(a)==1
s=s.replace(a,'''            println!("LEAVES {:?}", w.leaves_to_take_out(&st).await);
            w.is_off_and_its_key_closed().await;
        } else {''')
s=s.replace('''        put(&w.store, by, &back.expect("take it back")).await;
        if its_own''','''        let b = put(&w.store, by, &back.expect("take it back")).await;
        println!("WITHDRAWAL {b:?} its own {its_own}");
        if its_own''')
open(p,"w").write(s)
p="src/ask/mls.rs"; s=open(p).read()
a="    over_subset(rows, law, |sub, sub_spec| {\n        key_end::revoked_at"
assert s.count(a)==1
s=s.replace(a,'''    println!("KEYENDED rows {} withdraws {}", rows.len(), rows.iter().filter(|r| r.seat.kind == crate::present::k5::seat::SeatKind::Withdraw).count());
'''+a)
open(p,"w").write(s)
