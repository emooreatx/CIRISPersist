
/// What a room's seat that names a device is owed (CC 4.5.4: the seat is its person's; CC 3.3.2: a mint goes to
/// every live key of the voice, and one signed by no live key of its minter concludes nothing).
async fn a_seat_that_names_a_device_is_owed_the_rooms_key(dsn: &str) {
    use ciris_persist::ask::key_grants::{grant_reading, GrantReading};
    use ciris_persist::ask::produce::{key_grant, GrantAt, GrantAxis, GrantTo};
    use ciris_persist::ask::seats::wrap_set_to;
    let mut wrong = Vec::new();
    for (names_d1, d1_off) in [(false, false), (false, true), (true, false), (true, true)] {
        let w = if names_d1 { a_room_that_names_d1(dsn).await } else { a_room_that_names(dsn, false).await };
        let (a, p, d1, e) = (&w.ra, &w.p.a, &w.p.b, person(dsn).await);
        let mut tip = adds_with_d1(&w, &e).await;
        if d1_off {
            tip = takes_off(&w, p, &[p, &e], d1, &tip, &[w.head], T0 + 20).await;
        }
        let dir = w.engine().federation_directory();
        let wrap = wrap_set_to(dir.as_ref(), &gid(&w)).await.expect("the wrap set");
        let who = [("A", a), ("P", p), ("D1", d1), ("E", &e), ("C", &w.rc)];
        let name = |k: &str| who.iter().find(|x| x.1.pen.iss == k).map_or("?", |x| x.0);
        let mints = [
            ("A's own", a, a, a, true),
            ("P's name, signed by P", p, p, p, true),
            ("E's own", &e, p, &e, true),
            ("D1's own", d1, p, d1, !d1_off),
        ];
        for (n, (what, by, as_whom, minter, good)) in mints.into_iter().enumerate() {
            for to in &wrap {
                let mut roster = vec![tip, id(&a.record), id(&w.rc.record)];
                roster.sort_unstable();
                let g = key_grant(
                    &pen(by, as_whom),
                    &GrantTo { voice: &to.voice, key: &to.key, roster: &roster },
                    &GrantAxis::Epoch { community: &w.group, minter: &minter.pen.iss, epoch: n as u64 + 1 },
                    &GrantAt::Room { kind: GroupKind::Community, id: &w.group, head: &w.head.0, further_heads: &[] },
                    "xwing_hpke_aes256_gcm_hkdf_sha256",
                    b"wrapped",
                    T0 + 50,
                );
                let st = sign(by, &g.expect("a grant")).await;
                let row = w.put(&st, "a grant").await;
                let got = grant_reading(dir.as_ref(), &row).await.expect("a reading");
                let word = format!("{got:?}").split_whitespace().next().unwrap().to_owned();
                let line = format!("the seat names {}, D1 off {d1_off}: {what}, to {} of {}: {word}, expected concludes {good}", if names_d1 { "D1" } else { "P" }, name(&to.key), name(&to.voice));
                println!("SCENE {line}");
                if matches!(got, GrantReading::Concludes { .. }) != good { wrong.push(line); }
            }
        }
    }
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}
both!(
    sqlite_a_seat_that_names_a_device_is_owed_the_rooms_key,
    postgres_a_seat_that_names_a_device_is_owed_the_rooms_key,
    a_seat_that_names_a_device_is_owed_the_rooms_key
);
