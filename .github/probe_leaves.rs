
/// Prints the keys of a voice after a further room key took back the row that gives it its place, or
/// its record, in each way such a row can be written.
async fn zz_probe_leaves(dsn: &str, dsn_b: &str) {
    use ciris_persist::ask::produce::claim_withdraw_voiced;
    use ciris_persist::ask::seats::{concluded_room, group_id32, person_keys};
    for (what, of_record, in_voice, names_head, cites) in [
        ("place, as the voice, names its head", false, true, true, false),
        ("place, as itself, names its head", false, false, true, false),
        ("place, as the voice, names nothing", false, true, false, false),
        ("place, as itself, names nothing", false, false, false, false),
        ("place, as the voice, names its head and the record", false, true, true, true),
        ("record, as the voice, names its head", true, true, true, false),
        ("record, as itself, names its head", true, false, true, false),
    ] {
        let w = pair(dsn, dsn_b).await;
        seed(&w).await;
        let a = person(dsn_b, "user").await;
        let (st_a, _, occ_a) = add_room_key(&w, &a, 7, &w.head_b, 2_000).await;
        keep_everywhere(&w, "A's seat", &st_a).await;
        let me = a.pen.iss.clone();
        let pen = Pen { kid: a.pen.kid, iss: if in_voice { w.rb.pen.iss.clone() } else { me.clone() } };
        let cites: &[[u8; 32]] = if cites { &[w.head_b.0] } else { &[] };
        let target = &st_a[if of_record { 0 } else { 1 }];
        let d = claim_withdraw_voiced(&pen, target, None, names_head.then_some(&occ_a.0), cites, 5_000).expect("draft");
        println!("PROBE leaves [{what}]: me {me} voice {} row {:?}", w.rb.pen.iss, ciris_verify_core::cde::decode(&d.payload));
        let wd = a.engine.sign_draft(&d).await.expect("sign");
        let out = w.store_a.put_edition2_statement(&wd, None).await;
        println!("PROBE leaves [{what}]: door {:?}", out.map(|_| ()));
        std::env::set_var("ZZ_DBG", "1");
        let dir = w.store_a.federation_directory();
        let list = person_keys(dir.as_ref(), &w.rb.pen.iss).await.map(|k| (k.len(), k.contains(&me)));
        println!("PROBE leaves [{what}]: the list (keys, A among them) {list:?}");
        let gid = group_id32(&w.group).expect("gid");
        let room = concluded_room(dir.as_ref(), &gid).await.expect("room");
        println!("PROBE leaves [{what}]: in the room, A among them {}", room.wrap_keys().contains(&me));
        std::env::remove_var("ZZ_DBG");
    }
}
both!(zz_probe, zz_probe_leaves);
