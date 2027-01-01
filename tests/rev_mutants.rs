//! Review only: can the probe of claims at once fail?
#![cfg(feature = "ceg")]
#[test]
fn claims_without_the_lock() {
    let me = std::env::current_exe().unwrap();
    for e in std::fs::read_dir(me.parent().unwrap()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none() && p.file_name().unwrap().to_string_lossy().starts_with("rev_probes-") {
            for m in ["", "no-lock"] {
                let out = std::process::Command::new(&p).args(["p6_claims_at_once", "--exact", "--nocapture"]).env("REV_MUT", m).output().unwrap();
                println!("CLAIMS [{m}] ok {}: {}", out.status.success(), String::from_utf8_lossy(&out.stderr).chars().take(400).collect::<String>().replace('\n', " | "));
            }
        }
    }
}
