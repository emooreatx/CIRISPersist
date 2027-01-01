//! Review only: run the three test files with each planted mistake, and say which are not noticed.
#![cfg(feature = "ceg")]
use std::process::{Command, Stdio};

fn binaries() -> Vec<std::path::PathBuf> {
    let me = std::env::current_exe().unwrap();
    let mut all = vec![];
    for stem in ["tables_tasks-", "tables_thoughts-", "tables_tickets-"] {
        let dir = std::fs::read_dir(me.parent().unwrap()).unwrap();
        let mut found: Vec<_> = dir
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_none() && p.file_name().unwrap().to_string_lossy().starts_with(stem))
            .collect();
        found.sort_by_key(|p| std::fs::metadata(p).unwrap().modified().unwrap());
        all.push(found.pop().expect(stem));
    }
    all
}

fn mistakes(which: &[&str]) {
    let bins = binaries();
    let mut tests = vec![];
    for b in &bins {
        let out = Command::new(b).args(["--list", "--format", "terse"]).output().unwrap();
        for l in String::from_utf8(out.stdout).unwrap().lines() {
            if let Some(name) = l.strip_suffix(": test") {
                tests.push((b.clone(), name.to_owned()));
            }
        }
    }
    println!("{} tests", tests.len());
    for m in which
    {
        let red: Vec<String> = std::thread::scope(|s| {
            let parts: Vec<_> = (0..4).map(|k| {
                let tests = &tests;
                s.spawn(move || {
                    tests.iter().skip(k).step_by(4).filter(|(b, t)| {
                        !Command::new(b).args([t, "--exact"]).env("REV_MUT", m)
                            .stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success()
                    }).map(|(_, t)| t.clone()).collect::<Vec<_>>()
                })
            }).collect();
            parts.into_iter().flat_map(|p| p.join().unwrap()).collect()
        });
        println!("MUTANT {m:16} red {:2}: {}", red.len(), red.iter().take(4).cloned().collect::<Vec<_>>().join(", "));
    }
}

macro_rules! part { ($($n:ident = [$($m:expr),*];)*) => {$(#[test] fn $n() { mistakes(&[$($m),*]); })*} }
part! {
    a1 = ["first-children", "t-created", "t-same-user"];
    a2 = ["t-due", "t-automated", "t-due-tie"];
    a3 = ["t-oldest", "t-notes"];
}
