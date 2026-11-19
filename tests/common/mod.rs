//! An in-process fake DNS hierarchy for offline tests.
//!
//! Every fake nameserver is a UDP socket plus a TCP listener on the same
//! 127.0.0.1 port, running a tiny authoritative server over in-memory zones.
//! Zone data uses "public" addresses (10.x.x.x); the resolver's `addr_map`
//! sends those to the right loopback port. Tests wrap a server's handler to
//! make it drop packets, refuse, forge replies, and so on.
#![allow(dead_code)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use dnsr::resolver::Config;
use dnsr::wire::{rcode, Header, Message, Name, RData, RType, Record, Soa};

pub fn n(s: &str) -> Name {
    Name::parse(s).unwrap()
}

pub fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

/// What a fake server sends back for one query.
pub enum Packet {
    /// A normal reply from the server's own socket.
    Msg(Message),
    /// A reply sent from a different UDP socket (wrong source port).
    FromOtherPort(Message),
}

pub type Handler = Arc<dyn Fn(&Message, Proto) -> Vec<Packet> + Send + Sync>;

/// (child zone, NS names, glue)
pub type Delegation = (Name, Vec<Name>, Vec<(Name, Ipv4Addr)>);

#[derive(Clone)]
pub struct Zone {
    pub origin: Name,
    pub soa: Record,
    pub records: Vec<Record>,
    /// (child zone, NS names, glue)
    pub delegations: Vec<Delegation>,
}

impl Zone {
    pub fn new(origin: &str, soa_ttl: u32, soa_minimum: u32) -> Zone {
        let o = n(origin);
        Zone {
            soa: Record::new(
                o.clone(),
                soa_ttl,
                RData::Soa(Soa {
                    mname: o.child("ns").unwrap(),
                    rname: o.child("hostmaster").unwrap(),
                    serial: 2026111901,
                    refresh: 3600,
                    retry: 600,
                    expire: 86400,
                    minimum: soa_minimum,
                }),
            ),
            origin: o,
            records: Vec::new(),
            delegations: Vec::new(),
        }
    }

    pub fn rec(mut self, name: &str, ttl: u32, data: RData) -> Zone {
        self.records.push(Record::new(n(name), ttl, data));
        self
    }

    pub fn delegate(mut self, child: &str, ns: &[&str], glue: &[(&str, &str)]) -> Zone {
        self.delegations.push((
            n(child),
            ns.iter().map(|s| n(s)).collect(),
            glue.iter().map(|(h, a)| (n(h), ip(a))).collect(),
        ));
        self
    }
}

pub fn reply_to(q: &Message) -> Message {
    Message {
        header: Header {
            id: q.header.id,
            qr: true,
            rd: q.header.rd,
            ..Header::default()
        },
        questions: q.questions.clone(),
        ..Message::default()
    }
}

/// Minimal authoritative logic: referrals, in-zone CNAME chasing, NODATA,
/// NXDOMAIN with SOA, REFUSED for zones it doesn't serve.
pub fn authoritative(zones: &[Zone], q: &Message) -> Message {
    let mut resp = reply_to(q);
    let Some(question) = q.questions.first() else {
        resp.header.rcode = rcode::FORMERR;
        return resp;
    };
    let qname = &question.name;
    let Some(zone) = zones
        .iter()
        .filter(|z| qname.is_subdomain_of(&z.origin))
        .max_by_key(|z| z.origin.label_count())
    else {
        resp.header.rcode = rcode::REFUSED;
        return resp;
    };
    // Delegation below this zone?
    if let Some((child, ns, glue)) = zone
        .delegations
        .iter()
        .filter(|(c, _, _)| qname.is_subdomain_of(c))
        .max_by_key(|(c, _, _)| c.label_count())
    {
        for nsn in ns {
            resp.authority
                .push(Record::new(child.clone(), 3600, RData::Ns(nsn.clone())));
        }
        for (h, a) in glue {
            resp.additional.push(Record::new(h.clone(), 3600, RData::A(*a)));
        }
        return resp;
    }
    resp.header.aa = true;
    let mut cur = qname.clone();
    for _ in 0..8 {
        let exact: Vec<Record> = zone
            .records
            .iter()
            .filter(|r| r.name.eq_ignore_case(&cur) && r.rtype == question.qtype)
            .cloned()
            .collect();
        if !exact.is_empty() {
            resp.answers.extend(exact);
            return resp;
        }
        let cname = zone
            .records
            .iter()
            .find(|r| r.name.eq_ignore_case(&cur) && r.rtype == RType::CNAME)
            .cloned();
        match cname {
            Some(c) => {
                let RData::Cname(t) = &c.data else { unreachable!() };
                let t = t.clone();
                resp.answers.push(c);
                if !t.is_subdomain_of(&zone.origin) {
                    return resp;
                }
                cur = t;
            }
            None => break,
        }
    }
    let exists = zone.records.iter().any(|r| r.name.is_subdomain_of(&cur));
    if !exists {
        resp.header.rcode = rcode::NXDOMAIN;
    }
    resp.authority.push(zone.soa.clone());
    resp
}

/// Serve `zones`; over UDP, replies bigger than 512 bytes are truncated
/// (TC=1, empty sections), as a server without EDNS would do.
pub fn zone_handler(zones: Vec<Zone>) -> Handler {
    Arc::new(move |q, proto| {
        let mut resp = authoritative(&zones, q);
        if proto == Proto::Udp && resp.encode().unwrap().len() > 512 {
            resp.header.tc = true;
            resp.answers.clear();
            resp.authority.clear();
            resp.additional.clear();
        }
        vec![Packet::Msg(resp)]
    })
}

pub struct FakeServer {
    pub addr: SocketAddr,
    pub udp_queries: Arc<AtomicUsize>,
    pub tcp_queries: Arc<AtomicUsize>,
}

impl FakeServer {
    pub fn queries(&self) -> usize {
        self.udp_queries.load(Ordering::SeqCst) + self.tcp_queries.load(Ordering::SeqCst)
    }
}

/// Bind UDP and TCP on the same loopback port and serve `handler` on both.
/// Threads run until the test process exits.
pub fn spawn(handler: Handler) -> FakeServer {
    let (udp, tcp) = loop {
        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if let Ok(tcp) = TcpListener::bind(("127.0.0.1", port)) {
            break (udp, tcp);
        }
    };
    let addr = udp.local_addr().unwrap();
    let udp_queries = Arc::new(AtomicUsize::new(0));
    let tcp_queries = Arc::new(AtomicUsize::new(0));
    {
        let (h, count) = (handler.clone(), udp_queries.clone());
        thread::spawn(move || {
            let other = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut buf = [0u8; 4096];
            loop {
                let Ok((len, from)) = udp.recv_from(&mut buf) else {
                    continue; // e.g. Windows ConnectionReset after ICMP
                };
                let Ok(q) = Message::decode(&buf[..len]) else {
                    continue;
                };
                count.fetch_add(1, Ordering::SeqCst);
                for p in h(&q, Proto::Udp) {
                    match p {
                        Packet::Msg(m) => {
                            let _ = udp.send_to(&m.encode().unwrap(), from);
                        }
                        Packet::FromOtherPort(m) => {
                            let _ = other.send_to(&m.encode().unwrap(), from);
                        }
                    }
                }
            }
        });
    }
    {
        let (h, count) = (handler, tcp_queries.clone());
        thread::spawn(move || {
            for stream in tcp.incoming() {
                let Ok(mut s) = stream else { continue };
                let (h, count) = (h.clone(), count.clone());
                thread::spawn(move || {
                    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    let mut len = [0u8; 2];
                    if s.read_exact(&mut len).is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
                    if s.read_exact(&mut buf).is_err() {
                        return;
                    }
                    let Ok(q) = Message::decode(&buf) else { return };
                    count.fetch_add(1, Ordering::SeqCst);
                    if let Some(Packet::Msg(m)) = h(&q, Proto::Tcp).into_iter().next() {
                        let w = m.encode().unwrap();
                        let mut out = (w.len() as u16).to_be_bytes().to_vec();
                        out.extend_from_slice(&w);
                        let _ = s.write_all(&out);
                    }
                });
            }
        });
    }
    FakeServer {
        addr,
        udp_queries,
        tcp_queries,
    }
}

// ------------------------------------------------------------ hierarchy ---

pub const ROOT: &str = "10.0.0.1";
pub const TEST_TLD: &str = "10.1.0.1";
pub const NET_TLD: &str = "10.2.0.1";
pub const EXAMPLE_NS1: &str = "10.3.0.1";
pub const EXAMPLE_NS2: &str = "10.3.0.2";
pub const PROVIDER: &str = "10.4.0.1";

/// The zones each fake address serves.
///
/// ```text
/// .              @10.0.0.1  -> test. (glue), net. (glue)
/// test.          @10.1.0.1  -> example.test (2 NS, glue)
///                              glueless.test (NS ns.provider.net, no glue)
///                              circ-a.test <-> circ-b.test (NS point at each other, no glue)
///                              inzone.test (NS ns.inzone.test, glue missing)
/// net.           @10.2.0.1  -> provider.net (glue)
/// example.test   @10.3.0.1, @10.3.0.2
/// provider.net   @10.4.0.1  (also serves glueless.test)
/// ```
pub fn standard_zones() -> Vec<(&'static str, Vec<Zone>)> {
    let root = Zone::new(".", 86400, 86400)
        .delegate("test", &["ns.nic.test"], &[("ns.nic.test", TEST_TLD)])
        .delegate("net", &["ns.nic.net"], &[("ns.nic.net", NET_TLD)]);
    let test = Zone::new("test", 900, 900)
        .delegate(
            "example.test",
            &["ns1.example.test", "ns2.example.test"],
            &[
                ("ns1.example.test", EXAMPLE_NS1),
                ("ns2.example.test", EXAMPLE_NS2),
            ],
        )
        .delegate("glueless.test", &["ns.provider.net"], &[])
        .delegate("circ-a.test", &["ns.circ-b.test"], &[])
        .delegate("circ-b.test", &["ns.circ-a.test"], &[])
        .delegate("inzone.test", &["ns.inzone.test"], &[]);
    let net = Zone::new("net", 900, 900).delegate(
        "provider.net",
        &["ns.provider.net"],
        &[("ns.provider.net", PROVIDER)],
    );
    let big_txt: Vec<Vec<u8>> = (0..3).map(|i| vec![b'a' + i; 250]).collect();
    // Negative TTL = min(SOA TTL 60, MINIMUM 2) = 2 seconds.
    let example = Zone::new("example.test", 60, 2)
        .rec("example.test", 300, RData::Ns(n("ns1.example.test")))
        .rec("example.test", 300, RData::Ns(n("ns2.example.test")))
        .rec("ns1.example.test", 300, RData::A(ip(EXAMPLE_NS1)))
        .rec("ns2.example.test", 300, RData::A(ip(EXAMPLE_NS2)))
        .rec("www.example.test", 300, RData::A(ip("192.0.2.10")))
        .rec(
            "example.test",
            300,
            RData::Mx {
                preference: 10,
                exchange: n("mail.example.test"),
            },
        )
        .rec("alias.example.test", 300, RData::Cname(n("www.example.test")))
        .rec("ext.example.test", 300, RData::Cname(n("cdn.provider.net")))
        .rec("loop1.example.test", 300, RData::Cname(n("loop2.example.test")))
        .rec("loop2.example.test", 300, RData::Cname(n("loop1.example.test")))
        .rec("big.example.test", 300, RData::Txt(big_txt));
    let provider = Zone::new("provider.net", 300, 300)
        .rec("ns.provider.net", 300, RData::A(ip(PROVIDER)))
        .rec("cdn.provider.net", 300, RData::A(ip("198.51.100.7")));
    let glueless =
        Zone::new("glueless.test", 300, 300).rec("www.glueless.test", 300, RData::A(ip("192.0.2.20")));
    vec![
        (ROOT, vec![root]),
        (TEST_TLD, vec![test]),
        (NET_TLD, vec![net]),
        (EXAMPLE_NS1, vec![example.clone()]),
        (EXAMPLE_NS2, vec![example]),
        (PROVIDER, vec![provider, glueless]),
    ]
}

pub struct Hierarchy {
    pub servers: HashMap<Ipv4Addr, FakeServer>,
    pub cfg: Config,
}

impl Hierarchy {
    pub fn start() -> Hierarchy {
        Hierarchy::start_with(|_, h| h)
    }

    /// `tweak(fake_ip, handler)` may wrap any server's handler.
    pub fn start_with(tweak: impl Fn(Ipv4Addr, Handler) -> Handler) -> Hierarchy {
        let mut servers = HashMap::new();
        let mut addr_map = HashMap::new();
        for (fake, zones) in standard_zones() {
            let fake = ip(fake);
            let s = spawn(tweak(fake, zone_handler(zones)));
            addr_map.insert(IpAddr::V4(fake), s.addr);
            servers.insert(fake, s);
        }
        let mut cfg = Config::with_roots(vec![(n("a.root.test"), IpAddr::V4(ip(ROOT)))]);
        cfg.addr_map = addr_map;
        cfg.query.timeout = Duration::from_millis(300);
        Hierarchy { servers, cfg }
    }

    pub fn server(&self, fake: &str) -> &FakeServer {
        &self.servers[&ip(fake)]
    }

    pub fn total_queries(&self) -> usize {
        self.servers.values().map(|s| s.queries()).sum()
    }
}

/// Wrap a handler so it only applies when `name`/`qtype` match the query.
pub fn for_query(
    name: &'static str,
    inner: Handler,
    f: impl Fn(&Message, Proto, &Handler) -> Vec<Packet> + Send + Sync + 'static,
) -> Handler {
    let name = n(name);
    Arc::new(move |q, p| {
        if q.questions
            .first()
            .is_some_and(|qq| qq.name.eq_ignore_case(&name))
        {
            f(q, p, &inner)
        } else {
            inner(q, p)
        }
    })
}
