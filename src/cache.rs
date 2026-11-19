//! TTL cache for RRsets plus negative caching (RFC 2308).
//!
//! Entries are keyed by (lower-cased owner name, type). NXDOMAIN is cached
//! once per name and answers every type; NODATA is cached per (name, type).
//! Negative entries live for min(SOA TTL, SOA MINIMUM), as RFC 2308 s5 says;
//! a negative answer without an SOA is not cached at all.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::wire::{Name, RData, RType, Record};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NegativeKind {
    NxDomain,
    NoData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheHit {
    /// The RRset, TTLs reduced by the time spent in the cache.
    Records(Vec<Record>),
    /// A CNAME at this name (and no RRset of the asked type).
    Cname(Record),
    Negative {
        kind: NegativeKind,
        soa: Record,
    },
}

#[derive(Debug, Clone)]
enum Entry {
    Positive {
        records: Vec<Record>,
        stored: Instant,
        expires: Instant,
    },
    Negative {
        kind: NegativeKind,
        soa: Record,
        stored: Instant,
        expires: Instant,
    },
}

impl Entry {
    fn expires(&self) -> Instant {
        match self {
            Entry::Positive { expires, .. } | Entry::Negative { expires, .. } => *expires,
        }
    }
}

/// Key type used for NXDOMAIN (covers every type at the name).
const NX_KEY: RType = RType(0);

pub struct Cache {
    entries: HashMap<(Name, RType), Entry>,
    max_entries: usize,
    max_ttl: u32,
    max_negative_ttl: u32,
}

impl Default for Cache {
    fn default() -> Self {
        Cache::new(100_000)
    }
}

impl Cache {
    pub fn new(max_entries: usize) -> Cache {
        Cache {
            entries: HashMap::new(),
            max_entries,
            max_ttl: 86_400,
            // RFC 2308 s5 suggests capping negative TTLs at 1-3 hours.
            max_negative_ttl: 10_800,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Store one RRset (all records must share owner and type).
    pub fn insert_rrset(&mut self, records: &[Record], now: Instant) {
        let Some(first) = records.first() else {
            return;
        };
        let ttl = records.iter().map(|r| r.ttl).min().unwrap_or(0).min(self.max_ttl);
        if ttl == 0 {
            return;
        }
        let key = (first.name.to_lowercase(), first.rtype);
        self.make_room(now);
        self.entries.insert(
            key,
            Entry::Positive {
                records: records.to_vec(),
                stored: now,
                expires: now + Duration::from_secs(ttl as u64),
            },
        );
    }

    /// Group arbitrary records into RRsets and store each.
    pub fn insert_records(&mut self, records: &[Record], now: Instant) {
        let mut sets: HashMap<(Name, RType), Vec<Record>> = HashMap::new();
        for r in records {
            if r.rtype == RType::OPT {
                continue;
            }
            sets.entry((r.name.to_lowercase(), r.rtype))
                .or_default()
                .push(r.clone());
        }
        for set in sets.values() {
            self.insert_rrset(set, now);
        }
    }

    pub fn insert_negative(
        &mut self,
        name: &Name,
        qtype: RType,
        kind: NegativeKind,
        soa: &Record,
        now: Instant,
    ) {
        let RData::Soa(s) = &soa.data else {
            return;
        };
        let ttl = soa.ttl.min(s.minimum).min(self.max_negative_ttl);
        if ttl == 0 {
            return;
        }
        let key_type = match kind {
            NegativeKind::NxDomain => NX_KEY,
            NegativeKind::NoData => qtype,
        };
        self.make_room(now);
        self.entries.insert(
            (name.to_lowercase(), key_type),
            Entry::Negative {
                kind,
                soa: soa.clone(),
                stored: now,
                expires: now + Duration::from_secs(ttl as u64),
            },
        );
    }

    /// Look up (name, qtype). Order: exact RRset, CNAME, NXDOMAIN, NODATA.
    pub fn lookup(&self, name: &Name, qtype: RType, now: Instant) -> Option<CacheHit> {
        let lname = name.to_lowercase();
        if let Some(records) = self.positive(&lname, qtype, now) {
            return Some(CacheHit::Records(records));
        }
        if qtype != RType::CNAME {
            if let Some(mut c) = self.positive(&lname, RType::CNAME, now) {
                return Some(CacheHit::Cname(c.remove(0)));
            }
        }
        for key_type in [NX_KEY, qtype] {
            if let Some(Entry::Negative {
                kind,
                soa,
                stored,
                expires,
            }) = self.entries.get(&(lname.clone(), key_type))
            {
                if *expires > now {
                    let mut soa = soa.clone();
                    soa.ttl = remaining(soa.ttl, *stored, *expires, now);
                    return Some(CacheHit::Negative {
                        kind: kind.clone(),
                        soa,
                    });
                }
            }
        }
        None
    }

    /// Only the positive RRset of exactly this type.
    pub fn positive(&self, lname: &Name, rtype: RType, now: Instant) -> Option<Vec<Record>> {
        match self.entries.get(&(lname.to_lowercase(), rtype)) {
            Some(Entry::Positive {
                records,
                stored,
                expires,
            }) if *expires > now => Some(
                records
                    .iter()
                    .map(|r| {
                        let mut r = r.clone();
                        r.ttl = remaining(r.ttl, *stored, *expires, now);
                        r
                    })
                    .collect(),
            ),
            _ => None,
        }
    }

    fn make_room(&mut self, now: Instant) {
        if self.entries.len() < self.max_entries {
            return;
        }
        self.entries.retain(|_, e| e.expires() > now);
        if self.entries.len() >= self.max_entries {
            // Still full of live entries: drop the ones closest to expiry.
            let mut by_expiry: Vec<_> = self
                .entries
                .iter()
                .map(|(k, e)| (e.expires(), k.clone()))
                .collect();
            by_expiry.sort_by_key(|(t, _)| *t);
            for (_, k) in by_expiry.into_iter().take(self.max_entries / 10 + 1) {
                self.entries.remove(&k);
            }
        }
    }
}

fn remaining(orig: u32, stored: Instant, expires: Instant, now: Instant) -> u32 {
    let elapsed = now.saturating_duration_since(stored).as_secs() as u32;
    let left = expires.saturating_duration_since(now).as_secs() as u32;
    orig.saturating_sub(elapsed).min(left.max(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Soa;
    use std::net::Ipv4Addr;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }
    fn soa(ttl: u32, minimum: u32) -> Record {
        Record::new(
            n("example.test"),
            ttl,
            RData::Soa(Soa {
                mname: n("ns.example.test"),
                rname: n("admin.example.test"),
                serial: 1,
                refresh: 1,
                retry: 1,
                expire: 1,
                minimum,
            }),
        )
    }

    #[test]
    fn positive_ttl_counts_down_and_expires() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        let a = Record::new(n("www.Example.test"), 300, RData::A(Ipv4Addr::new(192, 0, 2, 1)));
        c.insert_rrset(&[a], t0);
        let hit = c.lookup(&n("WWW.example.TEST"), RType::A, t0 + Duration::from_secs(100));
        match hit {
            Some(CacheHit::Records(r)) => assert_eq!(r[0].ttl, 200),
            other => panic!("{other:?}"),
        }
        assert!(c
            .lookup(&n("www.example.test"), RType::A, t0 + Duration::from_secs(301))
            .is_none());
        assert!(c.lookup(&n("www.example.test"), RType::AAAA, t0).is_none());
    }

    #[test]
    fn rrset_uses_minimum_ttl() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        let rs = vec![
            Record::new(n("x.test"), 300, RData::A(Ipv4Addr::new(192, 0, 2, 1))),
            Record::new(n("x.test"), 30, RData::A(Ipv4Addr::new(192, 0, 2, 2))),
        ];
        c.insert_records(&rs, t0);
        assert!(c
            .lookup(&n("x.test"), RType::A, t0 + Duration::from_secs(29))
            .is_some());
        assert!(c
            .lookup(&n("x.test"), RType::A, t0 + Duration::from_secs(31))
            .is_none());
    }

    #[test]
    fn negative_ttl_is_min_of_soa_ttl_and_minimum() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        // RFC 2308: TTL = min(SOA TTL 3600, MINIMUM 60) = 60
        c.insert_negative(
            &n("nope.example.test"),
            RType::A,
            NegativeKind::NxDomain,
            &soa(3600, 60),
            t0,
        );
        // NXDOMAIN covers every type
        for t in [RType::A, RType::MX, RType::TXT] {
            assert!(matches!(
                c.lookup(&n("nope.example.test"), t, t0 + Duration::from_secs(59)),
                Some(CacheHit::Negative {
                    kind: NegativeKind::NxDomain,
                    ..
                })
            ));
        }
        assert!(c
            .lookup(&n("nope.example.test"), RType::A, t0 + Duration::from_secs(61))
            .is_none());
    }

    #[test]
    fn nodata_is_per_type_and_needs_soa() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        c.insert_negative(
            &n("example.test"),
            RType::AAAA,
            NegativeKind::NoData,
            &soa(30, 900),
            t0,
        );
        assert!(c.lookup(&n("example.test"), RType::AAAA, t0).is_some());
        assert!(c.lookup(&n("example.test"), RType::A, t0).is_none());
        assert!(c
            .lookup(&n("example.test"), RType::AAAA, t0 + Duration::from_secs(31))
            .is_none());
        // a non-SOA record is ignored
        let a = Record::new(n("x.test"), 300, RData::A(Ipv4Addr::LOCALHOST));
        c.insert_negative(&n("y.test"), RType::A, NegativeKind::NoData, &a, t0);
        assert!(c.lookup(&n("y.test"), RType::A, t0).is_none());
    }

    #[test]
    fn cname_is_returned_for_other_types() {
        let mut c = Cache::default();
        let t0 = Instant::now();
        c.insert_rrset(&[Record::new(n("www.test"), 60, RData::Cname(n("web.test")))], t0);
        assert!(matches!(
            c.lookup(&n("www.test"), RType::A, t0),
            Some(CacheHit::Cname(_))
        ));
        assert!(matches!(
            c.lookup(&n("www.test"), RType::CNAME, t0),
            Some(CacheHit::Records(_))
        ));
    }

    #[test]
    fn size_is_bounded() {
        let mut c = Cache::new(100);
        let t0 = Instant::now();
        for i in 0..1000u32 {
            let name = n(&format!("h{i}.test"));
            c.insert_rrset(&[Record::new(name, 60 + i, RData::A(Ipv4Addr::LOCALHOST))], t0);
        }
        assert!(c.len() <= 100);
    }
}
