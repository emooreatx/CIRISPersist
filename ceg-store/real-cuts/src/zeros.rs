//! One block of 4096 bytes of a file of the store is zeros, and the rest is as it was: what does an open say, and what can still be read?
//! `real-cuts zeros rows= names= keys= size= facts= folder=`. The store is not closed before, as after a cut, and no device is looked at.
use crate::{
    run::Settings as Given,
    shape::{self, Shape, Shaped},
};
use ceg_store::{
    log::Change,
    sim::Rng,
    store::{Settings, Store, Text},
    types::Put,
};
use std::{
    fs,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

const BLOCK: u64 = 4096;

fn copy(from: &Path, to: &Path) {
    _ = fs::remove_dir_all(to);
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap().map(Result::unwrap) {
        let to = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &to)
        } else {
            _ = fs::copy(e.path(), to).unwrap()
        }
    }
}

pub fn zeros(args: &[&str]) {
    let s = Given::of(args);
    let (rows, facts) = (s.number("rows", 10_000), s.number("facts", 10));
    let folder = PathBuf::from(s.get("folder", "/var/tmp")).join(format!("real-cuts-zeros-{}", std::process::id()));
    let (whole, hurt) = (folder.join("whole"), folder.join("hurt"));
    let (shape, mut rng) = (Shape::of(&s), Rng(7));
    fs::create_dir_all(&whole).unwrap();
    let id = shape::hash;
    let (store, _) = Store::open_folder(&whole, Shaped, Settings::default()).unwrap();
    let texts: Vec<_> = (0..rows).map(|n| shape.row(&mut rng, n)).collect();
    for n in 0..rows {
        let bytes = &texts[n as usize];
        let put = Put { statement: id(shape::STATEMENT, n), row: id(shape::ROW, n), first_held: 5, bytes };
        store.put(&[put]).unwrap();
        if n * facts / rows != (n + 1) * facts / rows {
            store.change(&[Change { space: 7, key: &n.to_be_bytes(), value: Some(b"a fact") }]).unwrap();
        }
    }
    // all that was written, as it is while the store is open
    let kept = folder.join("kept");
    copy(&whole, &kept);
    drop(store);
    println!("\n== zeros {}", args.join(" "));
    let log = "log-00000001";
    let long = fs::metadata(kept.join(log)).unwrap().len();
    let last = (long - 1) / BLOCK;
    println!("  the log: {long} bytes, {} blocks", last + 1);
    let cases: [(&str, &[(&str, u64)]); 9] = [
        ("nothing", &[]),
        ("the first block", &[(log, 0)]),
        ("the second", &[(log, 1)]),
        ("one in the middle", &[(log, last / 2)]),
        ("the last", &[(log, last)]),
        ("`confirmed`", &[("confirmed", 0)]),
        ("`confirmed` and the first", &[("confirmed", 0), (log, 0)]),
        ("`confirmed` and the last", &[("confirmed", 0), (log, last)]),
        ("the facts' first", &[("own-00000001", 0)]),
    ];
    for (what, blocks) in cases {
        for index in [true, false] {
            copy(&kept, &hurt);
            for (file, block) in blocks.iter().filter(|(file, block)| *file != log || *block <= last) {
                let Ok(f) = fs::OpenOptions::new().write(true).open(hurt.join(file)) else { continue };
                let n = (f.metadata().unwrap().len() - block * BLOCK).min(BLOCK);
                f.write_all_at(&vec![0; n as usize], block * BLOCK).unwrap();
            }
            if !index {
                fs::remove_file(hurt.join("index")).unwrap();
            }
            println!("\n  zeros: {what}; the index {}", if index { "kept" } else { "gone" });
            for time in ["first", "second"] {
                let (store, o) = match Store::open_folder(&hurt, Shaped, Settings::default()) {
                    Ok(it) => it,
                    Err(e) => {
                        println!("    {time} open: refused: {e}");
                        break;
                    }
                };
                let (mut read, mut damaged, mut gone) = (0, vec![], vec![]);
                for n in 0..rows {
                    match store.statement(&id(shape::STATEMENT, n)) {
                        Ok(Some(v)) if v.text == Text::Whole(texts[n as usize].clone()) => read += 1,
                        Ok(Some(v)) => {
                            assert_eq!(v.text, Text::Damaged, "a wrong text");
                            damaged.push(n);
                        }
                        Ok(None) => gone.push(n),
                        Err(_) => damaged.push(n),
                    }
                }
                let of = |all: &[u64]| match all {
                    [] => "0".into(),
                    [a, .., b] => format!("{} ({a} to {b})", all.len()),
                    [a] => format!("1 ({a})"),
                };
                let found: Vec<_> =
                    o.damage.iter().map(|d| format!("{:?} {} {}+{}", d.kind, d.file, d.at, d.len)).collect();
                println!(
                    "    {time} open: readable {read}, damaged {}, not found {}; cut {}, made again {}, statements_lost {}, facts_lost {}, {found:?}",
                    of(&damaged), of(&gone), o.cut, o.index_made_again, o.statements_lost, o.facts_lost
                );
                let bytes = shape.row(&mut Rng(9), 1);
                let put = Put {
                    statement: id(shape::STATEMENT, rows + 1),
                    row: id(shape::ROW, rows + 1),
                    first_held: 5,
                    bytes: &bytes,
                };
                if let Err(e) = store.put(&[put]) {
                    println!("    a put after it: {e}");
                }
            }
        }
    }
    fs::remove_dir_all(&folder).unwrap();
}
