
mod zz {
    use super::*;
    use ciris_persist::ask::key_grants::{grant_reading, grantable_all, mint_is_open, unreached, GrantSigner};
    use ciris_persist::ask::produce::{key_grant, GrantAt, GrantAxis, GrantTo};
    use ciris_persist::ask::seats::wrap_set_to;

    pub async fn zz_probe_grants(dsn: &str) {
        for stage in ["D1 on", "E too", "D1 off"] {
            let w = a_room_that_names_d1(dsn).await;
            let (a, p, d1, e) = (&w.ra, &w.p.a, &w.p.b, person(dsn).await);
            let name = |k: &str| {
                let all = [("A", a), ("P", p), ("D1", d1), ("E", &e), ("C", &w.rc)];
                all.iter().find(|x| x.1.pen.iss == k).map_or("?".to_string(), |x| x.0.to_string())
            };
            let mut tip = w.p.d1_add;
            if stage != "D1 on" { tip = adds_with_d1(&w, &e).await; }
            if stage == "D1 off" { tip = takes_off(&w, p, &[p, &e], d1, &tip, &[w.head], T0 + 20).await; }
            let dir = w.engine().federation_directory();
            let room = concluded_room(dir.as_ref(), &gid(&w)).await.expect("read");
            println!("PROBE grants [{stage}]: roster {:?}", room.roster().iter().map(|k| name(k)).collect::<Vec<_>>());
            for t in wrap_set_to(dir.as_ref(), &gid(&w)).await.expect("wrap") {
                println!("PROBE grants [{stage}]: wrap to voice {} key {}, heads {}", name(&t.voice), name(&t.key), t.roster_heads.iter().map(|h| h.hex()[..8].to_string()).collect::<Vec<_>>().join(","));
            }
            let a_rec = id(&a.record);
            let mut epoch = 10;
            for (who, whom, minter) in [(a, a, a), (p, p, p), (d1, p, d1), (d1, p, p), (&e, p, &e), (&e, p, p), (&e, p, d1)] {
                if stage == "D1 on" && who.pen.iss == e.pen.iss { continue; }
                epoch += 1;
                for voice in [p, d1, a] {
                    for key in [p, d1, &e, a] {
                        if (voice.pen.iss == a.pen.iss) != (key.pen.iss == a.pen.iss) { continue; }
                        let mut roster = vec![tip, a_rec];
                        roster.sort_unstable();
                        let g = key_grant(&pen(who, whom), &GrantTo { voice: &voice.pen.iss, key: &key.pen.iss, roster: &roster },
                            &GrantAxis::Epoch { community: &w.group, minter: &minter.pen.iss, epoch },
                            &GrantAt::Room { kind: GroupKind::Community, id: &w.group, head: &w.head.0, further_heads: &[] },
                            "xwing_hpke_aes256_gcm_hkdf_sha256", b"wrapped", T0 + 50).expect("grant");
                        let st = sign(who, &g).await;
                        let r = match w.engine().put_edition2_statement(&st, None).await {
                            Err(x) => format!("refused {x:?}"),
                            Ok(_) => format!("{:?}", grant_reading(dir.as_ref(), &id(&st)).await),
                        };
                        println!("PROBE grants [{stage}]: by {} as {}, minter {}, to voice {} key {}: {}", name(&who.pen.iss), name(&whom.pen.iss), name(&minter.pen.iss), name(&voice.pen.iss), name(&key.pen.iss), r.split_whitespace().next().unwrap_or("").to_string() + if r.contains("Err") { &r } else { "" });
                    }
                }
            }
            // as a host is told
            for (who, whom) in [(a, a), (d1, p), (&e, p), (p, p), (d1, d1), (&e, d1)] {
                if stage == "D1 on" && who.pen.iss == e.pen.iss { continue; }
                let signer = GrantSigner { voice: &whom.pen.iss, key: &who.pen.iss };
                let first = grantable_all(dir.as_ref(), &w.group, &[], signer).await.expect("told");
                let mint = if first.mint_as.is_empty() { who.pen.iss.clone() } else { first.mint_as.clone() };
                let signer = GrantSigner { voice: &whom.pen.iss, key: &who.pen.iss };
                let told = grantable_all(dir.as_ref(), &w.group, &[(mint.clone(), 90)], signer).await.expect("told");
                println!("PROBE told [{stage}]: {} as {}: seated {}, mint_as {}, next {}, {:?}", name(&who.pen.iss), name(&whom.pen.iss), told.signer_seated, name(&mint), told.mint_next,
                    told.mints.iter().flat_map(|m| m.to.iter().map(|r| (name(&r.to.voice), name(&r.to.key), r.head.is_some()))).collect::<Vec<_>>());
                for m in &told.mints { for r in &m.to {
                    let Some(h) = r.head else { continue };
                    let mut roster = r.to.roster_heads.clone();
                    roster.extend(&told.signer_roster_heads); roster.extend(&r.cite); roster.sort_unstable(); roster.dedup();
                    let fh: Vec<[u8; 32]> = r.further_heads.iter().map(|h| h.0).collect();
                    let g = key_grant(&pen(who, whom), &GrantTo { voice: &r.to.voice, key: &r.to.key, roster: &roster },
                        &GrantAxis::Epoch { community: &w.group, minter: &mint, epoch: 90 },
                        &GrantAt::Room { kind: GroupKind::Community, id: &w.group, head: &h.0, further_heads: &fh },
                        "xwing_hpke_aes256_gcm_hkdf_sha256", b"wrapped", T0 + 60).expect("grant");
                    let st = sign(who, &g).await;
                    w.put(&st, "a grant").await;
                    println!("PROBE told [{stage}]: {} as {} to {} {}: {:?}", name(&who.pen.iss), name(&whom.pen.iss), name(&r.to.voice), name(&r.to.key), grant_reading(dir.as_ref(), &id(&st)).await.map(|x| format!("{x:?}").split_whitespace().next().unwrap().to_string()));
                } }
                let left = unreached(dir.as_ref(), &w.group, &mint, 90).await.expect("unreached");
                let open = mint_is_open(dir.as_ref(), &w.group, &mint, 90).await;
                println!("PROBE told [{stage}]: {}: not reached {:?}, open {open:?}", name(&who.pen.iss), left.iter().map(|t| name(&t.key)).collect::<Vec<_>>());
            }
        }
    }
}
use zz::zz_probe_grants;
both!(sqlite_zz_probe, postgres_zz_probe, zz_probe_grants);
