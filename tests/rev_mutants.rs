//! Review only: are times that are rounded noticed?
#![cfg(feature = "ceg")]
#[test]
fn rounded_times() {
    let me = std::env::current_exe().unwrap();
    for e in std::fs::read_dir(me.parent().unwrap()).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if p.extension().is_some() || !["tables_tasks-", "tables_thoughts-", "tables_tickets-"].iter().any(|s| name.starts_with(s)) { continue; }
        let out = std::process::Command::new(&p).args(["--list", "--format", "terse"]).output().unwrap();
        let (mut red, mut all) = (vec![], 0);
        for t in String::from_utf8(out.stdout).unwrap().lines().filter_map(|l| l.strip_suffix(": test")) {
            if t.contains("costs_the_same") { continue; }
            all += 1;
            if !std::process::Command::new(&p).args([t, "--exact"]).env("REV_MUT", "round").output().unwrap().status.success() { red.push(t.to_owned()); }
        }
        println!("SEVEN round {name}: {} of {all} red {:?}", red.len(), red);
    }
}
