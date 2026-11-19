//! Iterative resolution from the root servers.
//!
//! For each name the resolver starts at the closest delegation it has cached
//! (the root if none), asks one of that zone's servers, and then either gets
//! an answer, a CNAME to chase, a negative answer, or a referral one step
//! closer to the name. Referrals bring glue (addresses for the new servers);
//! when they don't, the server names are resolved first, as a nested lookup.
//!
//! Limits: nested lookups are capped by `max_depth`, referrals per lookup by
//! `max_referrals`, CNAME chains by `max_cname_chain`, and every query by the
//! UDP/TCP timeout. A server that times out, refuses, or answers nonsense is
//! skipped and the next one is tried.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::cache::{Cache, CacheHit, NegativeKind};
use crate::net::{self, QueryOptions};
use crate::wire::{rcode, Message, Name, Question, RData, RType, Record, CLASS_IN};

/// IANA root hints (named.root), IPv4 addresses of a..m.root-servers.net.
pub const ROOT_HINTS: [(&str, [u8; 4]); 13] = [
    ("a.root-servers.net", [198, 41, 0, 4]),
    ("b.root-servers.net", [170, 247, 170, 2]),
    ("c.root-servers.net", [192, 33, 4, 12]),
    ("d.root-servers.net", [199, 7, 91, 13]),
    ("e.root-servers.net", [192, 203, 230, 10]),
    ("f.root-servers.net", [192, 5, 5, 241]),
    ("g.root-servers.net", [192, 112, 36, 4]),
    ("h.root-servers.net", [198, 97, 190, 53]),
    ("i.root-servers.net", [192, 36, 148, 17]),
    ("j.root-servers.net", [192, 58, 128, 30]),
    ("k.root-servers.net", [193, 0, 14, 129]),
    ("l.root-servers.net", [199, 7, 83, 42]),
    ("m.root-servers.net", [202, 12, 27, 33]),
];

#[derive(Debug, Clone)]
pub struct Config {
    pub roots: Vec<(Name, IpAddr)>,
    /// Port used for every nameserver address (53 on the internet).
    pub port: u16,
    /// Per-address override of where to send packets. Lets tests put a
    /// whole fake hierarchy on 127.0.0.1 while the zone data still says
    /// "ns1 is 10.0.0.1".
    pub addr_map: HashMap<IpAddr, SocketAddr>,
    pub query: QueryOptions,
    pub use_ipv6: bool,
    /// Nesting limit for lookups started by a lookup (NS names without glue).
    pub max_depth: usize,
    pub max_referrals: usize,
    pub max_cname_chain: usize,
    /// Addresses tried per nameserver name.
    pub max_addrs_per_ns: usize,
}

impl Config {
    pub fn internet() -> Config {
        Config::with_roots(
            ROOT_HINTS
                .iter()
                .map(|(n, ip)| (Name::parse(n).unwrap(), IpAddr::from(*ip)))
                .collect(),
        )
    }

    pub fn with_roots(roots: Vec<(Name, IpAddr)>) -> Config {
        Config {
            roots,
            port: 53,
            addr_map: HashMap::new(),
            query: QueryOptions::default(),
            use_ipv6: false,
            max_depth: 6,
            max_referrals: 16,
            max_cname_chain: 8,
            max_addrs_per_ns: 2,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Answer,
    NxDomain,
    NoData,
}

#[derive(Debug, Clone)]
pub struct Resolution {
    pub outcome: Outcome,
    /// CNAME chain (if any) followed by the final RRset.
    pub answers: Vec<Record>,
    /// SOA that justified a negative answer.
    pub soa: Option<Record>,
    /// The last step came from the cache.
    pub from_cache: bool,
}

impl Resolution {
    /// Addresses in the final RRset (A and AAAA).
    pub fn addresses(&self) -> Vec<IpAddr> {
        self.answers
            .iter()
            .filter_map(|r| match r.data {
                RData::A(a) => Some(IpAddr::V4(a)),
                RData::Aaaa(a) => Some(IpAddr::V6(a)),
                _ => None,
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResolveError {
    DepthExceeded,
    TooManyReferrals,
    CnameLoop(Name),
    CnameChainTooLong,
    /// Every server for `zone` failed (timeouts, errors, lame answers).
    AllServersFailed {
        zone: Name,
        qname: Name,
    },
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResolveError::DepthExceeded => write!(f, "too many nested lookups"),
            ResolveError::TooManyReferrals => write!(f, "too many referrals"),
            ResolveError::CnameLoop(n) => write!(f, "CNAME loop at {n}"),
            ResolveError::CnameChainTooLong => write!(f, "CNAME chain too long"),
            ResolveError::AllServersFailed { zone, qname } => {
                write!(f, "no server for zone {zone} answered for {qname}")
            }
        }
    }
}

impl std::error::Error for ResolveError {}

// ---------------------------------------------------------------- trace ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HopResult {
    Answer {
        records: usize,
        aa: bool,
    },
    Cname(Name),
    Referral {
        zone: Name,
        ns: usize,
        glue: usize,
    },
    NxDomain,
    NoData,
    /// The server answered but the answer was useless (wrong referral,
    /// SERVFAIL, REFUSED...).
    Lame(String),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct Hop {
    pub depth: usize,
    pub qname: Name,
    pub qtype: RType,
    pub zone: Name,
    pub server: Name,
    pub addr: SocketAddr,
    pub elapsed: Duration,
    pub via_tcp: bool,
    pub truncated: bool,
    pub rejected: u32,
    pub result: HopResult,
}

#[derive(Debug, Clone)]
pub enum TraceEvent {
    Hop(Hop),
    CacheHit {
        depth: usize,
        qname: Name,
        qtype: RType,
        what: String,
    },
    Note {
        depth: usize,
        text: String,
    },
}

#[derive(Debug, Default, Clone)]
pub struct Trace {
    pub events: Vec<TraceEvent>,
    /// Lookups currently in progress (for dependency-loop detection).
    in_flight: Vec<(Name, RType)>,
}

impl Trace {
    pub fn hops(&self) -> impl Iterator<Item = &Hop> {
        self.events.iter().filter_map(|e| match e {
            TraceEvent::Hop(h) => Some(h),
            _ => None,
        })
    }
}

impl fmt::Display for TraceEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TraceEvent::Hop(h) => {
                let pad = "  ".repeat(h.depth);
                write!(
                    f,
                    ";; {pad}{} {} @{} ({}) zone {} {:.1} ms",
                    h.qname,
                    h.qtype,
                    h.addr.ip(),
                    h.server,
                    h.zone,
                    h.elapsed.as_secs_f64() * 1000.0
                )?;
                if h.truncated {
                    write!(f, " [TC=1, retried over TCP]")?;
                }
                if h.rejected > 0 {
                    write!(f, " [dropped {} mismatched packets]", h.rejected)?;
                }
                match &h.result {
                    HopResult::Answer { records, aa } => {
                        write!(
                            f,
                            " -> ANSWER {records} record(s){}",
                            if *aa { " (aa)" } else { "" }
                        )
                    }
                    HopResult::Cname(t) => write!(f, " -> CNAME {t}"),
                    HopResult::Referral { zone, ns, glue } => {
                        write!(f, " -> referral to {zone} ({ns} NS, {glue} glue)")
                    }
                    HopResult::NxDomain => write!(f, " -> NXDOMAIN"),
                    HopResult::NoData => write!(f, " -> NODATA"),
                    HopResult::Lame(r) => write!(f, " -> lame: {r}"),
                    HopResult::Failed(r) => write!(f, " -> failed: {r}"),
                }
            }
            TraceEvent::CacheHit {
                depth,
                qname,
                qtype,
                what,
            } => write!(f, ";; {}{qname} {qtype} cache hit: {what}", "  ".repeat(*depth)),
            TraceEvent::Note { depth, text } => write!(f, ";; {}{text}", "  ".repeat(*depth)),
        }
    }
}

// ------------------------------------------------------------- resolver ---

#[derive(Debug, Clone)]
struct NsTarget {
    name: Name,
    addrs: Vec<IpAddr>,
}

enum Step {
    Answer {
        records: Vec<Record>,
        from_cache: bool,
    },
    Cname {
        record: Record,
        target: Name,
    },
    Negative {
        kind: NegativeKind,
        soa: Option<Record>,
        from_cache: bool,
    },
}

enum Class {
    Final(Step, HopResult),
    Referral {
        child: Name,
        servers: Vec<NsTarget>,
        result: HopResult,
    },
    Bad(String),
}

enum ZoneReply {
    Final(Step),
    Referral { zone: Name, servers: Vec<NsTarget> },
}

pub struct Resolver {
    cfg: Config,
    cache: Mutex<Cache>,
    queries_sent: AtomicU64,
}

impl Resolver {
    pub fn new(cfg: Config) -> Resolver {
        Resolver {
            cfg,
            cache: Mutex::new(Cache::default()),
            queries_sent: AtomicU64::new(0),
        }
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    /// Number of queries sent to servers so far (cache hits send none).
    pub fn queries_sent(&self) -> u64 {
        self.queries_sent.load(Ordering::Relaxed)
    }

    pub fn clear_cache(&self) {
        self.cache.lock().unwrap().clear();
    }

    pub fn resolve(&self, name: &Name, qtype: RType) -> Result<Resolution, ResolveError> {
        let mut t = Trace::default();
        self.resolve_traced(name, qtype, &mut t)
    }

    pub fn resolve_traced(
        &self,
        name: &Name,
        qtype: RType,
        trace: &mut Trace,
    ) -> Result<Resolution, ResolveError> {
        self.lookup(name, qtype, 0, trace)
    }

    /// Resolve, following CNAMEs.
    fn lookup(
        &self,
        qname: &Name,
        qtype: RType,
        depth: usize,
        trace: &mut Trace,
    ) -> Result<Resolution, ResolveError> {
        if depth > self.cfg.max_depth {
            return Err(ResolveError::DepthExceeded);
        }
        trace.in_flight.push((qname.to_lowercase(), qtype));
        let result = self.follow_cnames(qname, qtype, depth, trace);
        trace.in_flight.pop();
        result
    }

    fn follow_cnames(
        &self,
        qname: &Name,
        qtype: RType,
        depth: usize,
        trace: &mut Trace,
    ) -> Result<Resolution, ResolveError> {
        let mut chain: Vec<Record> = Vec::new();
        let mut seen: Vec<Name> = Vec::new();
        let mut current = qname.clone();
        loop {
            if seen.iter().any(|n| n.eq_ignore_case(&current)) {
                return Err(ResolveError::CnameLoop(current));
            }
            if seen.len() > self.cfg.max_cname_chain {
                return Err(ResolveError::CnameChainTooLong);
            }
            seen.push(current.clone());
            match self.lookup_one(&current, qtype, depth, trace)? {
                Step::Answer { records, from_cache } => {
                    chain.extend(records);
                    return Ok(Resolution {
                        outcome: Outcome::Answer,
                        answers: chain,
                        soa: None,
                        from_cache,
                    });
                }
                Step::Cname { record, target } => {
                    chain.push(record);
                    current = target;
                }
                Step::Negative {
                    kind,
                    soa,
                    from_cache,
                } => {
                    return Ok(Resolution {
                        outcome: match kind {
                            NegativeKind::NxDomain => Outcome::NxDomain,
                            NegativeKind::NoData => Outcome::NoData,
                        },
                        answers: chain,
                        soa,
                        from_cache,
                    });
                }
            }
        }
    }

    /// One name, one type, no CNAME following.
    fn lookup_one(
        &self,
        name: &Name,
        qtype: RType,
        depth: usize,
        trace: &mut Trace,
    ) -> Result<Step, ResolveError> {
        let now = Instant::now();
        let hit = self.cache.lock().unwrap().lookup(name, qtype, now);
        if let Some(hit) = hit {
            let (step, what) = match hit {
                CacheHit::Records(records) => (
                    Step::Answer {
                        records: records.clone(),
                        from_cache: true,
                    },
                    format!("{} record(s)", records.len()),
                ),
                CacheHit::Cname(record) => {
                    let target = match &record.data {
                        RData::Cname(t) => t.clone(),
                        _ => unreachable!("cache returned non-CNAME as CNAME"),
                    };
                    let what = format!("CNAME {target}");
                    (Step::Cname { record, target }, what)
                }
                CacheHit::Negative { kind, soa } => {
                    let what = format!("{kind:?} (negative, {}s left)", soa.ttl);
                    (
                        Step::Negative {
                            kind,
                            soa: Some(soa),
                            from_cache: true,
                        },
                        what,
                    )
                }
            };
            trace.events.push(TraceEvent::CacheHit {
                depth,
                qname: name.clone(),
                qtype,
                what,
            });
            return Ok(step);
        }

        let (mut zone, mut servers) = self.closest_servers(name, now);
        let mut from_cached_delegation = !zone.is_root();
        if from_cached_delegation {
            trace.events.push(TraceEvent::Note {
                depth,
                text: format!("{name} {qtype}: starting at cached delegation for {zone}"),
            });
        }
        let mut referrals = 0;
        loop {
            match self.ask_zone(&zone, &servers, name, qtype, depth, trace) {
                Ok(ZoneReply::Final(step)) => return Ok(step),
                Ok(ZoneReply::Referral { zone: z, servers: s }) => {
                    referrals += 1;
                    if referrals > self.cfg.max_referrals {
                        return Err(ResolveError::TooManyReferrals);
                    }
                    zone = z;
                    servers = s;
                }
                Err(e @ ResolveError::AllServersFailed { .. }) if from_cached_delegation => {
                    // Cached delegation may be stale; start again from the root.
                    trace.events.push(TraceEvent::Note {
                        depth,
                        text: format!("{e}; retrying from the root"),
                    });
                    from_cached_delegation = false;
                    zone = Name::root();
                    servers = self.root_servers();
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn root_servers(&self) -> Vec<NsTarget> {
        self.cfg
            .roots
            .iter()
            .map(|(n, ip)| NsTarget {
                name: n.clone(),
                addrs: vec![*ip],
            })
            .collect()
    }

    /// Deepest cached NS RRset at or above `name`, else the roots.
    fn closest_servers(&self, name: &Name, now: Instant) -> (Name, Vec<NsTarget>) {
        let cache = self.cache.lock().unwrap();
        let mut zone = Some(name.clone());
        while let Some(z) = zone {
            if z.is_root() {
                break;
            }
            if let Some(ns) = cache.positive(&z, RType::NS, now) {
                let servers = ns
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::Ns(n) => Some(n.clone()),
                        _ => None,
                    })
                    .map(|n| {
                        let mut addrs = Vec::new();
                        for t in [RType::A, RType::AAAA] {
                            for r in cache.positive(&n, t, now).unwrap_or_default() {
                                match r.data {
                                    RData::A(a) => addrs.push(IpAddr::V4(a)),
                                    RData::Aaaa(a) => addrs.push(IpAddr::V6(a)),
                                    _ => {}
                                }
                            }
                        }
                        NsTarget { name: n, addrs }
                    })
                    .collect();
                return (z, servers);
            }
            zone = z.parent();
        }
        drop(cache);
        (Name::root(), self.root_servers())
    }

    fn socket_addr(&self, ip: IpAddr) -> SocketAddr {
        self.cfg
            .addr_map
            .get(&ip)
            .copied()
            .unwrap_or(SocketAddr::new(ip, self.cfg.port))
    }

    /// Ask the servers of `zone`, in order, until one gives a usable reply.
    fn ask_zone(
        &self,
        zone: &Name,
        servers: &[NsTarget],
        name: &Name,
        qtype: RType,
        depth: usize,
        trace: &mut Trace,
    ) -> Result<ZoneReply, ResolveError> {
        // Servers we already have addresses for go first.
        let ordered = servers
            .iter()
            .filter(|s| !s.addrs.is_empty())
            .chain(servers.iter().filter(|s| s.addrs.is_empty()));
        let question = Question::new(name.clone(), qtype);
        for ns in ordered {
            let addrs = if !ns.addrs.is_empty() {
                ns.addrs.clone()
            } else if ns.name.is_subdomain_of(zone) {
                // ns1.example.com for example.com with no glue: finding its
                // address would need the very zone we are trying to reach.
                trace.events.push(TraceEvent::Note {
                    depth,
                    text: format!("{} is inside {zone} but came without glue; skipping", ns.name),
                });
                continue;
            } else if trace
                .in_flight
                .iter()
                .any(|(n, t)| *t == RType::A && n.eq_ignore_case(&ns.name))
            {
                // We are already resolving this NS name further up the stack:
                // zone A's servers live in zone B and B's live in A.
                trace.events.push(TraceEvent::Note {
                    depth,
                    text: format!(
                        "{} is already being resolved (dependency loop); skipping",
                        ns.name
                    ),
                });
                continue;
            } else {
                trace.events.push(TraceEvent::Note {
                    depth,
                    text: format!("no glue for {}; resolving it first", ns.name),
                });
                match self.lookup(&ns.name, RType::A, depth + 1, trace) {
                    Ok(res) => res.addresses(),
                    Err(e) => {
                        trace.events.push(TraceEvent::Note {
                            depth,
                            text: format!("could not resolve {}: {e}", ns.name),
                        });
                        continue;
                    }
                }
            };
            let usable = addrs
                .iter()
                .filter(|ip| ip.is_ipv4() || self.cfg.use_ipv6)
                .take(self.cfg.max_addrs_per_ns);
            for ip in usable {
                let addr = self.socket_addr(*ip);
                self.queries_sent.fetch_add(1, Ordering::Relaxed);
                let mut hop = Hop {
                    depth,
                    qname: name.clone(),
                    qtype,
                    zone: zone.clone(),
                    server: ns.name.clone(),
                    addr,
                    elapsed: Duration::ZERO,
                    via_tcp: false,
                    truncated: false,
                    rejected: 0,
                    result: HopResult::Failed(String::new()),
                };
                let started = Instant::now();
                let ex = match net::query(addr, &question, &self.cfg.query) {
                    Ok(ex) => ex,
                    Err(e) => {
                        if let net::QueryError::Timeout { rejected } = e {
                            hop.rejected = rejected;
                        }
                        hop.elapsed = started.elapsed();
                        hop.result = HopResult::Failed(e.to_string());
                        trace.events.push(TraceEvent::Hop(hop));
                        continue;
                    }
                };
                hop.elapsed = ex.elapsed;
                hop.via_tcp = ex.via_tcp;
                hop.truncated = ex.truncated;
                hop.rejected = ex.rejected;
                match self.classify(zone, name, qtype, &ex.response) {
                    Class::Final(step, result) => {
                        hop.result = result;
                        trace.events.push(TraceEvent::Hop(hop));
                        return Ok(ZoneReply::Final(step));
                    }
                    Class::Referral {
                        child,
                        servers,
                        result,
                    } => {
                        hop.result = result;
                        trace.events.push(TraceEvent::Hop(hop));
                        return Ok(ZoneReply::Referral { zone: child, servers });
                    }
                    Class::Bad(reason) => {
                        hop.result = HopResult::Lame(reason);
                        trace.events.push(TraceEvent::Hop(hop));
                    }
                }
            }
        }
        Err(ResolveError::AllServersFailed {
            zone: zone.clone(),
            qname: name.clone(),
        })
    }

    /// Decide what a response from a server of `zone` means, and cache the
    /// parts we trust. Only records inside `zone` ("in bailiwick") are kept:
    /// a server for example.com does not get to tell us where bank.com is.
    fn classify(&self, zone: &Name, name: &Name, qtype: RType, resp: &Message) -> Class {
        let h = &resp.header;
        if h.opcode != 0 || (h.rcode != rcode::NOERROR && h.rcode != rcode::NXDOMAIN) {
            return Class::Bad(rcode::name(h.rcode).to_string());
        }
        let now = Instant::now();
        let mut cache = self.cache.lock().unwrap();
        let in_zone = |r: &&Record| r.class == CLASS_IN && r.name.is_subdomain_of(zone);

        // 1. The RRset we asked for.
        let rrset: Vec<Record> = resp
            .answers
            .iter()
            .filter(in_zone)
            .filter(|r| r.name.eq_ignore_case(name) && (r.rtype == qtype || qtype == RType::ANY))
            .cloned()
            .collect();
        if !rrset.is_empty() {
            cache.insert_records(&rrset, now);
            let result = HopResult::Answer {
                records: rrset.len(),
                aa: h.aa,
            };
            return Class::Final(
                Step::Answer {
                    records: rrset,
                    from_cache: false,
                },
                result,
            );
        }

        // 2. A CNAME at the name. Any in-zone records the server added for
        //    the target are cached, so chasing it may not need another query.
        if qtype != RType::CNAME {
            let cname = resp
                .answers
                .iter()
                .filter(in_zone)
                .find(|r| r.name.eq_ignore_case(name) && r.rtype == RType::CNAME);
            if let Some(c) = cname {
                if let RData::Cname(target) = &c.data {
                    let extra: Vec<Record> = resp.answers.iter().filter(in_zone).cloned().collect();
                    cache.insert_records(&extra, now);
                    return Class::Final(
                        Step::Cname {
                            record: c.clone(),
                            target: target.clone(),
                        },
                        HopResult::Cname(target.clone()),
                    );
                }
            }
        }

        // SOA for a negative answer: owned by an ancestor of the name,
        // inside the zone we asked.
        let soa = resp
            .authority
            .iter()
            .find(|r| r.rtype == RType::SOA && name.is_subdomain_of(&r.name) && r.name.is_subdomain_of(zone))
            .cloned();

        // 3. NXDOMAIN.
        if h.rcode == rcode::NXDOMAIN {
            if let Some(s) = &soa {
                cache.insert_negative(name, qtype, NegativeKind::NxDomain, s, now);
            }
            return Class::Final(
                Step::Negative {
                    kind: NegativeKind::NxDomain,
                    soa,
                    from_cache: false,
                },
                HopResult::NxDomain,
            );
        }

        // 4. Referral to a zone strictly below this one and above the name.
        let child = resp
            .authority
            .iter()
            .find(|r| {
                r.rtype == RType::NS
                    && name.is_subdomain_of(&r.name)
                    && r.name.is_subdomain_of(zone)
                    && !r.name.eq_ignore_case(zone)
            })
            .map(|r| r.name.clone());
        if let Some(child) = child {
            let ns_records: Vec<Record> = resp
                .authority
                .iter()
                .filter(|r| r.rtype == RType::NS && r.name.eq_ignore_case(&child))
                .cloned()
                .collect();
            let mut servers = Vec::new();
            let mut glue = Vec::new();
            for r in &ns_records {
                let RData::Ns(ns_name) = &r.data else { continue };
                let mut addrs = Vec::new();
                // Glue must be in bailiwick of the server that sent it.
                for g in resp.additional.iter().filter(in_zone) {
                    if !g.name.eq_ignore_case(ns_name) {
                        continue;
                    }
                    match g.data {
                        RData::A(a) => addrs.push(IpAddr::V4(a)),
                        RData::Aaaa(a) => addrs.push(IpAddr::V6(a)),
                        _ => continue,
                    }
                    glue.push(g.clone());
                }
                servers.push(NsTarget {
                    name: ns_name.clone(),
                    addrs,
                });
            }
            cache.insert_records(&ns_records, now);
            cache.insert_records(&glue, now);
            let result = HopResult::Referral {
                zone: child.clone(),
                ns: servers.len(),
                glue: glue.len(),
            };
            return Class::Referral {
                child,
                servers,
                result,
            };
        }

        // 5. NOERROR, no answer, no referral: NODATA if it's authoritative.
        if soa.is_some() || h.aa {
            if let Some(s) = &soa {
                cache.insert_negative(name, qtype, NegativeKind::NoData, s, now);
            }
            return Class::Final(
                Step::Negative {
                    kind: NegativeKind::NoData,
                    soa,
                    from_cache: false,
                },
                HopResult::NoData,
            );
        }
        let up = resp.authority.iter().find(|r| r.rtype == RType::NS);
        match up {
            Some(r) => Class::Bad(format!("referral to {} is not below {zone}", r.name)),
            None => Class::Bad("no answer, no referral, not authoritative".into()),
        }
    }
}
