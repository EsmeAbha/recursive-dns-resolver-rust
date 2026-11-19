//! Resolution against an in-process fake hierarchy (root -> TLD -> auth),
//! all on 127.0.0.1. No network access needed.

mod common;

use std::net::{IpAddr, UdpSocket};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use common::*;
use dnsr::resolver::{HopResult, Outcome, ResolveError, Resolver, Trace, TraceEvent};
use dnsr::wire::{rcode, Message, Question, RData, RType, Record};

fn resolve(r: &Resolver, name: &str, t: RType) -> (Result<dnsr::Resolution, ResolveError>, Trace) {
    let mut trace = Trace::default();
    let res = r.resolve_traced(&n(name), t, &mut trace);
    for e in &trace.events {
        println!("{e}");
    }
    (res, trace)
}

fn a_record(res: &dnsr::Resolution) -> Vec<IpAddr> {
    res.addresses()
}

#[test]
fn follows_referrals_from_root_to_answer() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.example.test", RType::A);
    let res = res.unwrap();
    assert_eq!(res.outcome, Outcome::Answer);
    assert_eq!(a_record(&res), vec![IpAddr::V4(ip("192.0.2.10"))]);
    let results: Vec<_> = trace.hops().map(|h| h.result.clone()).collect();
    assert_eq!(results.len(), 3, "root, TLD, authoritative");
    assert!(matches!(&results[0], HopResult::Referral { zone, glue: 1, .. } if zone == &n("test")));
    assert!(
        matches!(&results[1], HopResult::Referral { zone, ns: 2, glue: 2 } if zone == &n("example.test"))
    );
    assert!(matches!(results[2], HopResult::Answer { records: 1, aa: true }));
}

#[test]
fn second_lookup_is_served_from_cache_and_cached_delegations_are_reused() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    resolve(&r, "www.example.test", RType::A).0.unwrap();
    let sent = r.queries_sent();
    let (res, trace) = resolve(&r, "www.example.test", RType::A);
    assert!(res.unwrap().from_cache);
    assert_eq!(r.queries_sent(), sent, "no packets for a cached answer");
    assert_eq!(trace.hops().count(), 0);
    // A different name in the same zone goes straight to example.test.
    let (res, trace) = resolve(&r, "example.test", RType::MX);
    assert_eq!(res.unwrap().answers.len(), 1);
    assert_eq!(trace.hops().count(), 1);
    assert_eq!(trace.hops().next().unwrap().zone, n("example.test"));
}

#[test]
fn resolves_nameserver_names_that_came_without_glue() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.glueless.test", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip("192.0.2.20"))]);
    // The NS name ns.provider.net was looked up as a nested (depth 1) query.
    let nested: Vec<_> = trace.hops().filter(|h| h.depth == 1).collect();
    assert!(!nested.is_empty());
    assert!(nested.iter().all(|h| h.qname == n("ns.provider.net")));
}

#[test]
fn in_zone_nameserver_without_glue_fails_cleanly() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.inzone.test", RType::A);
    assert!(matches!(res, Err(ResolveError::AllServersFailed { zone, .. }) if zone == n("inzone.test")));
    assert!(trace
        .events
        .iter()
        .any(|e| matches!(e, TraceEvent::Note { text, .. } if text.contains("without glue"))));
}

#[test]
fn circular_glueless_delegation_terminates() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let start = Instant::now();
    let (res, _) = resolve(&r, "www.circ-a.test", RType::A);
    assert!(res.is_err());
    assert!(start.elapsed() < Duration::from_secs(5));
    assert!(r.queries_sent() <= 10, "sent {}", r.queries_sent());
}

#[test]
fn follows_cname_inside_zone_and_across_zones() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    // In-zone: the server includes the target's A; the resolver caches it.
    let (res, trace) = resolve(&r, "alias.example.test", RType::A);
    let res = res.unwrap();
    assert_eq!(res.answers.len(), 2);
    assert_eq!(res.answers[0].rtype, RType::CNAME);
    assert_eq!(a_record(&res), vec![IpAddr::V4(ip("192.0.2.10"))]);
    assert_eq!(trace.hops().count(), 3);
    assert!(trace
        .events
        .iter()
        .any(|e| matches!(e, TraceEvent::CacheHit { .. })));
    // Cross-zone: ext.example.test -> cdn.provider.net, resolved from the root.
    let (res, _) = resolve(&r, "ext.example.test", RType::A);
    let res = res.unwrap();
    assert_eq!(res.answers[0].data, RData::Cname(n("cdn.provider.net")));
    assert_eq!(a_record(&res), vec![IpAddr::V4(ip("198.51.100.7"))]);
}

#[test]
fn cname_loop_is_detected() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let (res, _) = resolve(&r, "loop1.example.test", RType::A);
    assert!(matches!(res, Err(ResolveError::CnameLoop(_))), "{res:?}");
}

#[test]
fn truncated_udp_answer_is_retried_over_tcp() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "big.example.test", RType::TXT);
    let res = res.unwrap();
    let RData::Txt(parts) = &res.answers[0].data else {
        panic!()
    };
    assert_eq!(parts.len(), 3);
    let last = trace.hops().last().unwrap();
    assert!(last.truncated && last.via_tcp);
    assert_eq!(
        h.server(EXAMPLE_NS1)
            .tcp_queries
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
}

#[test]
fn timeout_moves_on_to_the_next_server() {
    let h = Hierarchy::start_with(|fake, inner| {
        if fake == ip(EXAMPLE_NS1) {
            Arc::new(|_, _| vec![]) // black hole
        } else {
            inner
        }
    });
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.example.test", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip("192.0.2.10"))]);
    let hops: Vec<_> = trace.hops().collect();
    assert!(matches!(&hops[2].result, HopResult::Failed(e) if e.contains("timeout")));
    assert!(hops[2].elapsed >= Duration::from_millis(300));
    assert_eq!(hops[3].server, n("ns2.example.test"));
}

#[test]
fn refused_and_lame_servers_are_skipped() {
    let h = Hierarchy::start_with(|fake, inner| {
        if fake == ip(EXAMPLE_NS1) {
            // Lame: answers with a referral back up to the root.
            Arc::new(|q, _| {
                let mut m = reply_to(q);
                m.authority
                    .push(Record::new(n("."), 3600, RData::Ns(n("a.root.test"))));
                vec![Packet::Msg(m)]
            })
        } else if fake == ip(EXAMPLE_NS2) {
            Arc::new(move |q, p| {
                // REFUSED for MX, normal otherwise
                if q.questions[0].qtype == RType::MX {
                    let mut m = reply_to(q);
                    m.header.rcode = rcode::REFUSED;
                    vec![Packet::Msg(m)]
                } else {
                    inner(q, p)
                }
            })
        } else {
            inner
        }
    });
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.example.test", RType::A);
    assert!(res.is_ok());
    assert!(trace
        .hops()
        .any(|h| matches!(&h.result, HopResult::Lame(s) if s.contains("not below"))));
    let (res, _) = resolve(&r, "example.test", RType::MX);
    assert!(matches!(res, Err(ResolveError::AllServersFailed { .. })));
}

// ------------------------------------------------------- spoofing tests ---

const POISON: &str = "6.6.6.6";

/// ns1.example.test answers, but an attacker races it with forged replies
/// for www.example.test. `forge(query)` returns the packets the attacker
/// manages to land before the real answer.
fn spoofed_hierarchy(forge: fn(&Message) -> Vec<Packet>) -> Hierarchy {
    Hierarchy::start_with(move |fake, inner| {
        if fake == ip(EXAMPLE_NS1) {
            for_query("www.example.test", inner, move |q, p, inner| {
                let mut out = if p == Proto::Udp { forge(q) } else { vec![] };
                out.extend(inner(q, p));
                out
            })
        } else {
            inner
        }
    })
}

fn poisoned_reply(q: &Message) -> Message {
    let mut m = reply_to(q);
    m.header.aa = true;
    m.answers
        .push(Record::new(n("www.example.test"), 86400, RData::A(ip(POISON))));
    m
}

fn wrong_id(q: &Message) -> Vec<Packet> {
    // 50 guesses at the ID, none of them right.
    (1..=50u16)
        .map(|k| {
            let mut m = poisoned_reply(q);
            m.header.id = q.header.id.wrapping_add(k);
            Packet::Msg(m)
        })
        .collect()
}

#[test]
fn forged_replies_with_wrong_id_are_dropped() {
    let h = spoofed_hierarchy(wrong_id);
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.example.test", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip("192.0.2.10"))]);
    assert_eq!(trace.hops().last().unwrap().rejected, 50);
}

/// The defence is what makes the test above pass: the same attack against
/// a resolver that takes the first packet it gets (the insecure test switch)
/// poisons the answer and the cache.
#[test]
fn without_response_matching_the_same_attack_poisons_the_cache() {
    let h = spoofed_hierarchy(wrong_id);
    let mut cfg = h.cfg.clone();
    cfg.query.insecure_accept_any_response = true;
    let r = Resolver::new(cfg);
    let (res, _) = resolve(&r, "www.example.test", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip(POISON))]);
    // ...and it sticks: the next lookup is a cache hit for the forged record.
    let (res, _) = resolve(&r, "www.example.test", RType::A);
    let res = res.unwrap();
    assert!(res.from_cache);
    assert_eq!(a_record(&res), vec![IpAddr::V4(ip(POISON))]);
}

#[test]
fn forged_reply_with_right_id_but_wrong_question_is_dropped() {
    let h = spoofed_hierarchy(|q| {
        let mut m = poisoned_reply(q);
        m.questions[0].qtype = RType::AAAA; // attacker didn't know the question exactly
        vec![Packet::Msg(m)]
    });
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.example.test", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip("192.0.2.10"))]);
    assert_eq!(trace.hops().last().unwrap().rejected, 1);
}

#[test]
fn forged_reply_from_wrong_source_port_is_dropped() {
    // Correct ID and question (as if the attacker could see the query), but
    // sent from another port than the one we queried.
    let h = spoofed_hierarchy(|q| vec![Packet::FromOtherPort(poisoned_reply(q))]);
    let r = Resolver::new(h.cfg.clone());
    let (res, trace) = resolve(&r, "www.example.test", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip("192.0.2.10"))]);
    assert_eq!(trace.hops().last().unwrap().rejected, 1);
}

#[test]
fn out_of_bailiwick_records_are_not_cached() {
    // example.test's server slips in an answer for a name it doesn't own.
    let h = Hierarchy::start_with(|fake, inner| {
        if fake == ip(EXAMPLE_NS1) {
            for_query("ext.example.test", inner, |q, p, inner| {
                let mut out = inner(q, p);
                if let Some(Packet::Msg(m)) = out.first_mut() {
                    m.answers
                        .push(Record::new(n("cdn.provider.net"), 86400, RData::A(ip(POISON))));
                }
                out
            })
        } else {
            inner
        }
    });
    let r = Resolver::new(h.cfg.clone());
    let (res, _) = resolve(&r, "ext.example.test", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip("198.51.100.7"))]);
    let (res, _) = resolve(&r, "cdn.provider.net", RType::A);
    assert_eq!(a_record(&res.unwrap()), vec![IpAddr::V4(ip("198.51.100.7"))]);
}

#[test]
fn random_query_ids_and_ports() {
    // Every query to the server should come from a fresh random port with a
    // fresh random ID.
    use std::sync::Mutex;
    let seen: Arc<Mutex<Vec<u16>>> = Arc::default();
    let s2 = seen.clone();
    let h = Hierarchy::start_with(move |fake, inner| {
        if fake == ip(ROOT) {
            let s2 = s2.clone();
            Arc::new(move |q, p| {
                s2.lock().unwrap().push(q.header.id);
                inner(q, p)
            })
        } else {
            inner
        }
    });
    for _ in 0..20 {
        let r = Resolver::new(h.cfg.clone());
        resolve(&r, "www.example.test", RType::A).0.unwrap();
    }
    let mut ids = seen.lock().unwrap().clone();
    assert_eq!(ids.len(), 20);
    ids.sort();
    ids.dedup();
    assert!(ids.len() >= 19, "IDs repeat: {ids:?}");
    let s1 = dnsr::net::bind_random_udp(&"127.0.0.1:53".parse().unwrap()).unwrap();
    let s2 = dnsr::net::bind_random_udp(&"127.0.0.1:53".parse().unwrap()).unwrap();
    assert_ne!(s1.local_addr().unwrap().port(), s2.local_addr().unwrap().port());
}

// ----------------------------------------------------- negative caching ---

#[test]
fn nxdomain_is_cached_for_the_soa_minimum_then_expires() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let (res, _) = resolve(&r, "nope.example.test", RType::A);
    let res = res.unwrap();
    assert_eq!(res.outcome, Outcome::NxDomain);
    assert!(res.soa.is_some());
    let auth = h.server(EXAMPLE_NS1);
    let before = auth.queries();
    // NXDOMAIN covers every type at the name: no packets for these.
    for t in [RType::A, RType::AAAA, RType::MX] {
        let (res, trace) = resolve(&r, "nope.example.test", t);
        assert_eq!(res.unwrap().outcome, Outcome::NxDomain);
        assert_eq!(trace.hops().count(), 0);
    }
    assert_eq!(auth.queries(), before);
    // SOA MINIMUM is 2s; after that the server is asked again.
    thread::sleep(Duration::from_millis(2100));
    let (res, trace) = resolve(&r, "nope.example.test", RType::A);
    assert_eq!(res.unwrap().outcome, Outcome::NxDomain);
    assert_eq!(trace.hops().count(), 1);
    assert_eq!(auth.queries(), before + 1);
}

#[test]
fn nodata_is_cached_per_type() {
    let h = Hierarchy::start();
    let r = Resolver::new(h.cfg.clone());
    let (res, _) = resolve(&r, "www.example.test", RType::AAAA);
    assert_eq!(res.unwrap().outcome, Outcome::NoData);
    let sent = r.queries_sent();
    let (res, _) = resolve(&r, "www.example.test", RType::AAAA);
    assert!(res.unwrap().from_cache);
    assert_eq!(r.queries_sent(), sent);
    // A different type at the same name is not covered.
    let (res, _) = resolve(&r, "www.example.test", RType::A);
    assert_eq!(res.unwrap().outcome, Outcome::Answer);
    assert_eq!(r.queries_sent(), sent + 1);
}

// ------------------------------------------------------------ stub mode ---

#[test]
fn stub_server_answers_queries_from_clients() {
    let h = Hierarchy::start();
    let resolver = Arc::new(Resolver::new(h.cfg.clone()));
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    thread::spawn(move || dnsr::server::serve(resolver, sock));

    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let ask = |name: &str, id: u16| {
        let q = Message::query(id, Question::new(n(name), RType::A), true, None);
        client.send_to(&q.encode().unwrap(), addr).unwrap();
        let mut buf = [0u8; 1500];
        let (len, _) = client.recv_from(&mut buf).unwrap();
        Message::decode(&buf[..len]).unwrap()
    };
    let resp = ask("alias.example.test", 0x4242);
    assert_eq!(resp.header.id, 0x4242);
    assert!(resp.header.qr && resp.header.ra);
    assert_eq!(resp.header.rcode, rcode::NOERROR);
    assert_eq!(resp.answers.len(), 2);
    let resp = ask("nope.example.test", 7);
    assert_eq!(resp.header.rcode, rcode::NXDOMAIN);
    assert_eq!(resp.authority[0].rtype, RType::SOA);
}
