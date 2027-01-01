
/// Prints the keys of a voice after one of its room keys takes back its own place.
async fn zz_probe_voice(dsn: &str, dsn_b: &str) {
    use ciris_persist::ask::produce::claim_withdraw;
    for which in ["its place", "its record"] {
        let w = pair(dsn, dsn_b).await;
        seed(&w).await;
        let a = person(dsn_b, "user").await;
        let (st_a, _, _) = add_room_key(&w, &a, 7, &w.head_b, 2_000).await;
        keep_everywhere(&w, "A's seat", &st_a).await;
        let id = ciris_verify_core::edition2::identity_ref(&a.pen.kid);
        let n = voice_keys(&w, "before", &st_a[1..], &[&a]).await;
        println!("PROBE voice, before: {} keys, A among them {}", n.len(), n.contains(&id));
        let target = if which == "its place" { &st_a[1] } else { &st_a[0] };
        for iss in [a.pen.iss.clone(), w.rb.pen.iss.clone()] {
            let pen = Pen { kid: a.pen.kid, iss: iss.clone() };
            let own = iss == a.pen.iss;
            let d = match claim_withdraw(&pen, target, None, 5_000) {
                Ok(d) => d,
                Err(e) => {
                    println!("PROBE voice, {which}, as itself {own}: no draft: {e:?}");
                    continue;
                }
            };
            let wd = a.engine.sign_draft(&d).await.expect("sign");
            for e in [&w.store_a, &w.store_b] {
                println!("PROBE voice, {which}, as itself {own}: put {:?}", e.put_edition2_statement(&wd, None).await);
            }
            let n = voice_keys(&w, "after", &st_a[1..], &[&a]).await;
            println!("PROBE voice, {which}, as itself {own}: {} keys, A among them {}", n.len(), n.contains(&id));
        }
    }
}
both!(zz_probe, zz_probe_voice);
