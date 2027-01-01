
/// `who`'s yes to `proposal`, as P, with `cited` among the rows it names.
async fn naming(p: &Person, who: &Person, proposal: &RowId, cited: Option<&RowId>, asker: &str) -> Vec<u8> {
    use ciris_verify_core::cde::{self, Value};
    let dir = p.engine.federation_directory();
    let at = u64::try_from(now_ms()).unwrap() + 4_000;
    let mut d = ciris_persist::ask::moderation::roster_vote(
        dir.as_ref(), &who.pen, VoteState::Assent, &p.pen.iss, &proposal.0, asker, None, at,
    )
    .await
    .expect("vote");
    let Some(cited) = cited else { return sign(who, &d).await };
    let Value::Map(mut m) = cde::decode(&d.payload).unwrap() else { panic!() };
    for (k, v) in &mut m {
        if *k == Value::Text("refs".into()) {
            let Value::Map(r) = v else { panic!() };
            let Some(a) = r.iter().find(|(k, _)| *k == Value::Text("answers".into())).map(|x| x.1.clone()) else { panic!() };
            let Value::Array(mut one) = a else { panic!() };
            let Value::Array(hash) = &mut one[1] else { panic!() };
            hash[1] = Value::Bytes(cited.0.to_vec());
            let one = Value::Array(one);
            let also = Value::Map(vec![(Value::Text("cites".into()), Value::Array(vec![one]))]);
            r.insert(0, (Value::Text("also".into()), also));
        }
    }
    d.payload = cde::encode(&Value::Map(m));
    d.sig_structure = ciris_verify_core::edition2::sig_structure(&d.protected, &d.payload);
    sign(who, &d).await
}

/// Prints what the list reads after each of several withdrawals.
#[tokio::test(flavor = "multi_thread")]
async fn zz_probe_withdrawals() {
    let dsn = "sqlite::memory:";
    let show = async |w: &RosterWorld, what: &str| {
        let name = |k: &String| {
            if *k == w.a.pen.iss { "A" } else if *k == w.b.pen.iss { "B" } else if *k == w.d2.pen.iss { "D2" } else { "D3" }
        };
        match read(w).await {
            Ok(s) => println!("PROBE {what}: {:?}", s.iter().map(name).collect::<BTreeSet<_>>()),
            Err(e) => println!("PROBE {what}: error {e:?}"),
        }
    };
    // 1. a stranger withdraws a landed addition, and an open one
    let w = roster_world(dsn).await;
    let x = person(dsn).await;
    put(&w.a.engine, &x.record).await;
    withdraw(&w, &x, &w.d1_add_st).await;
    show(&w, "stranger, landed").await;
    withdraw(&w, &x, &w.prop_st).await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &yes).await;
    show(&w, "stranger, open, then assent").await;
    // 2. another device of the list withdraws an open addition
    let w = roster_world(dsn).await;
    let wd = withdraw(&w, &w.b, &w.prop_st).await;
    show(&w, "other device, open").await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &yes).await;
    show(&w, "other device, open, then assent").await;
    let _ = wd;
    // 3. the key that is asked for withdraws: open, then assent; and landed
    let w = roster_world(dsn).await;
    withdraw(&w, &w.d2, &w.prop_st).await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &yes).await;
    show(&w, "asked key, open, then assent").await;
    let w = roster_world(dsn).await;
    let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
    put(&w.a.engine, &yes).await;
    withdraw(&w, &w.d2, &w.prop_st).await;
    show(&w, "asked key, landed").await;
    // 4. the proposer withdraws, and the assent has the withdrawal in its past
    let w = roster_world(dsn).await;
    let wd = withdraw(&w, &w.a, &w.prop_st).await;
    let yes = naming(&w.a, &w.b, &w.prop, Some(&wd), &w.a.pen.iss).await;
    put(&w.a.engine, &yes).await;
    show(&w, "proposer, open, assent naming it").await;
    // 5. as 4, by a proposer that the list has removed since. A, B and D2 are on the list; B asks
    // for D3 and takes it back; A and D2 remove B; then A and D2 assent to D3.
    for (names_it, known) in [(true, false), (true, true), (false, true)] {
        let w = roster_world(dsn).await;
        let yes = w.vote(&w.b, VoteState::Assent, &w.prop).await;
        let yes_id = put(&w.a.engine, &yes).await;
        let dir = w.a.engine.federation_directory();
        let p = w.a.pen.iss.clone();
        let names = next_list_change(dir.as_ref(), &p, &w.b.pen.iss, &[]).await.unwrap();
        let d3 = w.new_device(dsn).await;
        // (the statement again, to withdraw it)
        let as_p = Pen { kid: w.b.pen.kid, iss: p.clone() };
        let mut add = add_at(&w.a, &w.prop, &d3, u64::try_from(now_ms()).unwrap() + 3_000, BindingScope::SelfScope);
        add.head = &names.head;
        add.further_heads = &names.further_heads;
        add.cites = &names.cites;
        let st = sign(&w.b, &occurrence(&as_p, &add).unwrap()).await;
        let row = put(&w.a.engine, &st).await;
        let voice = sign(&d3, &further_voice(&st, &d3.pen).unwrap()).await;
        put(&w.a.engine, &voice).await;
        show(&w, "5: asked").await;
        let wd = withdraw(&w, &w.b, &st).await;
        show(&w, "5: taken back").await;
        let at = u64::try_from(now_ms()).unwrap() + 3_000;
        let mut cites = vec![RowId::of_statement(&w.a.record).unwrap().0, yes_id.0];
        if known {
            cites.push(wd.0);
        }
        let d = evict_device(&w.a.pen, &Eviction {
            placement: GrantPlacement::SelfScope,
            identity_key_id: &p,
            occurrence_key_id: &w.b.pen.iss,
            author: None,
            for_key_id: None,
            revoked_at_ms: at,
            effective_at_ms: at,
            head: &w.prop.0,
            further_heads: &[],
            cites: &cites,
            trusted_through: &[],
            asserted_at_ms: at,
        });
        let out = put(&w.a.engine, &sign(&w.a, &d.unwrap()).await).await;
        let yes = w.vote(&w.d2, VoteState::Assent, &out).await;
        put(&w.a.engine, &yes).await;
        show(&w, "5: B removed").await;
        for who in [&w.a, &w.d2] {
            let yes = if names_it {
                naming(&w.a, who, &row, Some(&wd), &w.b.pen.iss).await
            } else {
                naming(&w.a, who, &row, None, &w.b.pen.iss).await
            };
            put(&w.a.engine, &yes).await;
        }
        show(&w, &format!("5: assents, naming the withdrawal {names_it}, the removal names it {known}")).await;
    }
}
