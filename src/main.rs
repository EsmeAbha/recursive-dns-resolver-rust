use std::net::{SocketAddr, UdpSocket};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use dnsr::resolver::{Config, Outcome, Resolver, Trace};
use dnsr::wire::{Name, RType};

const USAGE: &str = "\
dnsr - recursive DNS resolver from scratch

USAGE:
    dnsr resolve <name> [type] [--trace] [--repeat N] [--timeout-ms N] [--no-edns]
    dnsr serve [--listen 127.0.0.1:5353]

    type      A (default), AAAA, NS, CNAME, SOA, MX, TXT, ANY or TYPEnnn
    --trace   print every query sent, like dig +trace
    --repeat  resolve N times in one process (shows the cache at work)
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("resolve") => resolve(&args[1..]),
        Some("serve") => serve(&args[1..]),
        _ => {
            eprint!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1))
        .map(String::as_str)
}

fn resolve(args: &[String]) -> ExitCode {
    let mut positional = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--repeat" | "--timeout-ms" => i += 1,
            a if a.starts_with("--") => {}
            a => positional.push(a),
        }
        i += 1;
    }
    let Some(name) = positional.first() else {
        eprint!("{USAGE}");
        return ExitCode::from(2);
    };
    let name = match Name::parse(name) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("dnsr: {e}");
            return ExitCode::from(2);
        }
    };
    let qtype = match positional.get(1) {
        None => RType::A,
        Some(t) => match RType::parse(t) {
            Some(t) => t,
            None => {
                eprintln!("dnsr: unknown type {t}");
                return ExitCode::from(2);
            }
        },
    };
    let trace = args.iter().any(|a| a == "--trace");
    let repeat: usize = flag_value(args, "--repeat")
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let mut cfg = Config::internet();
    if let Some(ms) = flag_value(args, "--timeout-ms").and_then(|v| v.parse().ok()) {
        cfg.query.timeout = Duration::from_millis(ms);
    }
    if args.iter().any(|a| a == "--no-edns") {
        cfg.query.edns_payload = None;
    }
    let resolver = Resolver::new(cfg);
    let mut code = ExitCode::SUCCESS;
    for run in 1..=repeat.max(1) {
        let mut t = Trace::default();
        let sent_before = resolver.queries_sent();
        let start = Instant::now();
        let result = resolver.resolve_traced(&name, qtype, &mut t);
        let elapsed = start.elapsed();
        if trace {
            for e in &t.events {
                println!("{e}");
            }
        }
        match result {
            Ok(res) => {
                let status = match res.outcome {
                    Outcome::Answer => "NOERROR",
                    Outcome::NoData => "NOERROR (no data)",
                    Outcome::NxDomain => "NXDOMAIN",
                };
                println!(";; {name} {qtype}: {status}");
                for r in &res.answers {
                    println!("{r}");
                }
                if let Some(soa) = &res.soa {
                    println!(";; authority: {soa}");
                }
                if res.outcome == Outcome::NxDomain {
                    code = ExitCode::from(1);
                }
            }
            Err(e) => {
                println!(";; {name} {qtype}: SERVFAIL ({e})");
                code = ExitCode::from(1);
            }
        }
        println!(
            ";; run {run}: {:.3} ms, {} queries sent",
            elapsed.as_secs_f64() * 1000.0,
            resolver.queries_sent() - sent_before
        );
        if run < repeat {
            println!();
        }
    }
    code
}

fn serve(args: &[String]) -> ExitCode {
    let listen: SocketAddr = match flag_value(args, "--listen").unwrap_or("127.0.0.1:5353").parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("dnsr: bad --listen address: {e}");
            return ExitCode::from(2);
        }
    };
    let sock = match UdpSocket::bind(listen) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("dnsr: bind {listen}: {e}");
            return ExitCode::from(1);
        }
    };
    eprintln!("dnsr: answering stub queries on udp://{listen}");
    let resolver = Arc::new(Resolver::new(Config::internet()));
    match dnsr::server::serve(resolver, sock) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("dnsr: {e}");
            ExitCode::from(1)
        }
    }
}
