//! How long a room of 3, 30 and 128 members takes to be read.
#![cfg(feature = "sqlite")]
#[macro_use]
#[path = "common/unread_world.rs"]
mod uw;
use ciris_persist::ask::counters;
use ciris_persist::ask::produce::{
    accept_invitation, counted_widening, found_room, further_voice, propose_member, Change, Founder,
    Founding, GroupKind, Proposal, RoomVoice, VoiceEntries,
};
use ciris_persist::ask::seats::{concluded_room, group_id32};
use ciris_persist::federation::edition2::names::RowId;
use std::time::Instant;
use uw::{fresh, person, sign, Person, DAY_MS, T0};

async fn sizes(dsn: &str) {
    let arg = std::env::var("ZZ").expect("ZZ");
    let (n, how) = arg.split_once(' ').expect("size and kind");
    let (n, how): (usize, String) = (n.parse().expect("size"), how.into());
    let all: Vec<Person> = {
        let mut v = Vec::new();
        for _ in 0..=n {
            v.push(person("sqlite::memory:").await);
        }
        v
    };
    {
        {
            let listed = how == "founders";
            let begun = Instant::now();
            let store = person(dsn).await;
            let e = &store.engine;
            let ps = &all[..n];
            for p in &all {
                e.put_edition2_statement(&p.record, None).await.expect("rec");
            }
            let first = if listed { ps } else { &ps[..1] };
            let founders: Vec<Founder> = first
                .iter()
                .map(|q| Founder { key: q.pen.iss.clone(), role: Some("founder".into()) })
                .collect();
            let holder = [ps[0].pen.iss.as_str()];
            let duties: [(&str, &[&str]); 1] = [("moderate", &holder)];
            let f = found_room(
                &ps[0].pen,
                &Founding {
                    kind: if listed { GroupKind::Community } else { GroupKind::Family },
                    name: "sizes",
                    founders: &founders,
                    duty_holders: if listed { &duties } else { &[] },
                    consensus_protocol: if listed { "majority" } else { "founder_only" },
                    founded_at_ms: 1000,
                    nonce: &fresh(),
                    membership: None,
                    cites: &[],
                    voice: None,
                },
            )
            .expect("found");
            let fa = sign(&ps[0], &f.draft).await;
            e.put_edition2_statement(&fa, None).await.expect("put");
            let mut head = RowId::of_statement(&fa).unwrap();
            for p in &first[1..] {
                let v = sign(p, &further_voice(&fa, &p.pen).unwrap()).await;
                e.put_edition2_statement(&v, None).await.expect("put");
            }
            let (kind, voice) = (if listed { GroupKind::Community } else { GroupKind::Family }, RoomVoice::Public);
            if !listed {
                for (i, p) in ps[1..].iter().enumerate() {
                    let at = T0 + 100 * i as u64;
                    let ask = Proposal {
                        kind, group: &f.group, head: &head.0, role: None, asserted_at_ms: at,
                        expires_at_ms: at + DAY_MS, voice, voice_entries: VoiceEntries::NoneCited,
                    };
                    let d = propose_member(&ps[0].pen, &p.pen.iss, &ask).expect("proposal");
                    let st = sign(&ps[0], &d).await;
                    e.put_edition2_statement(&st, None).await.expect("put");
                    let to = RowId::of_statement(&st).unwrap();
                    let d = accept_invitation(&p.pen, kind, &f.group, &to.0, None, &voice, &[], at + 1);
                    let st = sign(p, &d.expect("yes")).await;
                    e.put_edition2_statement(&st, None).await.expect("put");
                    let yes = RowId::of_statement(&st).unwrap();
                    let c = Change {
                        voice_entries: VoiceEntries::NoneCited, kind, group: &f.group, member: &p.pen.iss,
                        head: &head.0, further_heads: &[], effective_at_ms: at + 2, asserted_at_ms: at + 2, voice,
                    };
                    let d = counted_widening(&ps[0].pen, &c, &yes.0, None, at + 2).expect("widening");
                    let st = sign(&ps[0], &d).await;
                    e.put_edition2_statement(&st, None).await.expect("put");
                    head = RowId::of_statement(&st).unwrap();
                }
            }
            let gid = group_id32(&f.group).unwrap();
            let dir = e.federation_directory();
            println!("SIZE n={n} {how}: written in {:.1} s", begun.elapsed().as_secs_f64());
            let (mut ms, mut asks) = (Vec::new(), Vec::new());
            for k in 0..7u64 {
                let ask = Proposal {
                    kind, group: &f.group, head: &head.0, role: None, asserted_at_ms: T0 + 900_000 + k,
                    expires_at_ms: T0 + 900_000 + k + DAY_MS, voice, voice_entries: VoiceEntries::NoneCited,
                };
                let d = propose_member(&ps[0].pen, &all[n].pen.iss, &ask).expect("proposal");
                let st = sign(&ps[0], &d).await;
                e.put_edition2_statement(&st, None).await.expect("put");
                let before = counters::counters().rows_read;
                let t = Instant::now();
                let cr = concluded_room(dir.as_ref(), &gid).await.expect("room");
                ms.push(t.elapsed().as_secs_f64() * 1e3);
                asks.push(counters::counters().rows_read - before);
                assert_eq!(cr.roster().len(), n);
                assert_eq!(cr.wrap_keys().len(), n);
            }
            ms.sort_by(f64::total_cmp);
            println!("SIZE n={n} {} median {:.1} ms (least {:.1}, most {:.1}), rows read {:?}",
                if listed { "founders" } else { "admitted" }, ms[3], ms[0], ms[6], asks);
        }
    }
}
#[test]
fn zz_sizes() {
    let dir = tempfile::tempdir().expect("dir");
    let dsn = format!("sqlite:///{}/s.db", dir.path().display());
    on_a_big_stack!(sizes, dsn);
}
