//! Parser tests on real packets captured from root, TLD and public
//! resolvers (tests/fixtures/*.hex, one hex line per packet, `#` comments).

use std::net::{Ipv4Addr, Ipv6Addr};

use dnsr::wire::{from_hex, rcode, Message, Name, RData, RType};

pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}.hex", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let hex: String = text.lines().filter(|l| !l.starts_with('#')).collect();
    from_hex(&hex).expect("valid hex")
}

pub const ALL: [&str; 12] = [
    "root_referral_example_com",
    "gtld_referral_example_com",
    "a_example_com",
    "aaaa_example_com",
    "mx_gmail_com",
    "cname_www_github_com",
    "soa_example_com",
    "txt_example_com",
    "nodata_compact_denial_cloudflare",
    "nxdomain_root_invalid",
    "truncated_txt_google_com",
    "ns_com",
];

fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

/// Size the names in a message would take without compression.
fn uncompressed_name_bytes(m: &Message) -> usize {
    let mut total: usize = m.questions.iter().map(|q| q.name.wire_len()).sum();
    for r in m.answers.iter().chain(&m.authority).chain(&m.additional) {
        total += r.name.wire_len();
        total += match &r.data {
            RData::Ns(x) | RData::Cname(x) | RData::Ptr(x) => x.wire_len(),
            RData::Mx { exchange, .. } => exchange.wire_len(),
            RData::Soa(s) => s.mname.wire_len() + s.rname.wire_len(),
            _ => 0,
        };
    }
    total
}

#[test]
fn every_fixture_decodes_and_reencodes_identically() {
    for f in ALL {
        let wire = fixture(f);
        let m = Message::decode(&wire).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert_eq!(m.header.id, 0xbeef, "{f}");
        assert!(m.header.qr, "{f}");
        let again = m.encode().unwrap();
        assert_eq!(Message::decode(&again).unwrap(), m, "{f}: round trip");
        // Our compressor makes the same choices as BIND/NSD/Google here.
        assert_eq!(again, wire, "{f}: byte-identical re-encode");
    }
}

#[test]
fn root_referral_uses_heavy_compression() {
    let wire = fixture("root_referral_example_com");
    let m = Message::decode(&wire).unwrap();
    assert!(m.header.tc, "no EDNS, so the root truncated the glue");
    assert!(m.answers.is_empty());
    assert_eq!(m.authority.len(), 13);
    assert!(m
        .authority
        .iter()
        .all(|r| r.name == n("com") && r.rtype == RType::NS));
    let l = m
        .additional
        .iter()
        .find(|r| r.name == n("l.gtld-servers.net"))
        .unwrap();
    assert_eq!(l.data, RData::A(Ipv4Addr::new(192, 41, 162, 30)));
    // The names alone would be bigger than the whole packet uncompressed.
    let names = uncompressed_name_bytes(&m);
    assert!(names > wire.len(), "names {names} B vs packet {} B", wire.len());
}

#[test]
fn gtld_referral_has_glue_for_both_nameservers() {
    let m = Message::decode(&fixture("gtld_referral_example_com")).unwrap();
    assert!(!m.header.aa);
    let ns: Vec<_> = m
        .authority
        .iter()
        .map(|r| match &r.data {
            RData::Ns(x) => x.to_string(),
            _ => panic!(),
        })
        .collect();
    assert_eq!(ns, ["hera.ns.cloudflare.com.", "elliott.ns.cloudflare.com."]);
    assert_eq!(m.additional.len(), 12);
    assert_eq!(m.additional.iter().filter(|r| r.rtype == RType::AAAA).count(), 6);
}

#[test]
fn answers_of_each_type() {
    let a = Message::decode(&fixture("a_example_com")).unwrap();
    assert_eq!(a.answers.len(), 2);
    assert_eq!(a.answers[0].data, RData::A(Ipv4Addr::new(172, 66, 147, 243)));

    let aaaa = Message::decode(&fixture("aaaa_example_com")).unwrap();
    assert_eq!(
        aaaa.answers[0].data,
        RData::Aaaa("2606:4700:10::6814:179a".parse::<Ipv6Addr>().unwrap())
    );

    let mx = Message::decode(&fixture("mx_gmail_com")).unwrap();
    let mut prefs: Vec<_> = mx
        .answers
        .iter()
        .map(|r| match &r.data {
            RData::Mx { preference, exchange } => {
                assert!(exchange.is_subdomain_of(&n("l.google.com")));
                *preference
            }
            _ => panic!(),
        })
        .collect();
    prefs.sort();
    assert_eq!(prefs, [5, 10, 20, 30, 40]);

    let cname = Message::decode(&fixture("cname_www_github_com")).unwrap();
    assert_eq!(cname.answers[0].data, RData::Cname(n("github.com")));
    assert_eq!(cname.answers[1].rtype, RType::A);

    let soa = Message::decode(&fixture("soa_example_com")).unwrap();
    let RData::Soa(s) = &soa.answers[0].data else {
        panic!()
    };
    assert_eq!(s.mname, n("elliott.ns.cloudflare.com"));
    assert_eq!(s.minimum, 1800);

    let txt = Message::decode(&fixture("txt_example_com")).unwrap();
    assert!(txt
        .answers
        .iter()
        .any(|r| r.data == RData::Txt(vec![b"v=spf1 -all".to_vec()])));

    let ns = Message::decode(&fixture("ns_com")).unwrap();
    assert_eq!(ns.answers.len(), 13);
}

#[test]
fn negative_answers() {
    let nx = Message::decode(&fixture("nxdomain_root_invalid")).unwrap();
    assert_eq!(nx.header.rcode, rcode::NXDOMAIN);
    assert!(nx.header.aa);
    let RData::Soa(s) = &nx.authority[0].data else {
        panic!()
    };
    assert_eq!(nx.authority[0].name, Name::root());
    assert_eq!(s.minimum, 86400);

    // Cloudflare answers non-existent names with NOERROR + SOA ("compact
    // denial"), which a resolver must treat as NODATA, not as NXDOMAIN.
    let nodata = Message::decode(&fixture("nodata_compact_denial_cloudflare")).unwrap();
    assert_eq!(nodata.header.rcode, rcode::NOERROR);
    assert!(nodata.answers.is_empty());
    assert_eq!(nodata.authority[0].rtype, RType::SOA);
}

#[test]
fn truncated_response_has_tc_and_no_records() {
    let m = Message::decode(&fixture("truncated_txt_google_com")).unwrap();
    assert!(m.header.tc);
    assert_eq!(m.questions[0].qtype, RType::TXT);
    assert!(m.answers.is_empty());
}

#[test]
fn every_prefix_of_every_fixture_fails_cleanly() {
    // Cutting a packet anywhere must give an error (or a valid shorter
    // message if the cut falls exactly after a record), never a panic.
    let mut cuts = 0;
    for f in ALL {
        let wire = fixture(f);
        for len in 0..wire.len() {
            let _ = Message::decode(&wire[..len]);
            cuts += 1;
        }
        assert!(Message::decode(&wire[..wire.len() - 1]).is_err(), "{f}");
    }
    assert!(cuts > 1500);
}
