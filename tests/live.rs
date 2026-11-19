//! Real resolutions against the internet's root servers.
//! Ignored by default: `cargo test --test live -- --ignored --nocapture`.

use std::time::Instant;

use dnsr::resolver::{Config, Outcome, Resolver, Trace};
use dnsr::wire::{Name, RType};

fn timed(r: &Resolver, name: &str, t: RType) -> (dnsr::Resolution, f64, u64) {
    let before = r.queries_sent();
    let start = Instant::now();
    let mut trace = Trace::default();
    let res = r
        .resolve_traced(&Name::parse(name).unwrap(), t, &mut trace)
        .unwrap_or_else(|e| panic!("{name} {t}: {e}"));
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    (res, ms, r.queries_sent() - before)
}

#[test]
#[ignore = "needs internet access (UDP/TCP port 53 to the root servers)"]
fn resolves_real_names_cold_then_cached() {
    let r = Resolver::new(Config::internet());
    let cases = [
        ("example.com", RType::A),
        ("www.github.com", RType::A),
        ("gmail.com", RType::MX),
        ("wikipedia.org", RType::AAAA),
        ("ubuntu.com", RType::NS),
        ("google.com", RType::TXT),
    ];
    println!(
        "{:<18} {:<5} {:>9} {:>8} {:>9} {:>8}",
        "name", "type", "cold ms", "queries", "cached ms", "queries"
    );
    for (name, t) in cases {
        let (res, cold, q1) = timed(&r, name, t);
        assert_eq!(res.outcome, Outcome::Answer, "{name}");
        assert!(!res.answers.is_empty());
        let (res2, warm, q2) = timed(&r, name, t);
        assert!(res2.from_cache);
        assert_eq!(q2, 0);
        println!(
            "{name:<18} {:<5} {cold:>9.1} {q1:>8} {warm:>9.3} {q2:>8}",
            t.to_string()
        );
    }
    let (res, _, _) = timed(&r, "does-not-exist.invalid", RType::A);
    assert_eq!(res.outcome, Outcome::NxDomain);
}
