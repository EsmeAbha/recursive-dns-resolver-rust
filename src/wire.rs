//! RFC 1035 wire format: names (with compression), header, questions and
//! resource records.
//!
//! The decoder treats every packet as hostile. Every read is bounds-checked,
//! compression pointers must point strictly backwards (so they cannot loop),
//! labels are capped at 63 bytes and names at 255, and the RDATA of known
//! types must exactly fill RDLENGTH.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_LABEL_LEN: usize = 63;
pub const MAX_NAME_LEN: usize = 255;
/// Upper bound on compression jumps in one name. Backward-only pointers
/// already make loops impossible; this caps the work per name anyway.
pub const MAX_POINTER_JUMPS: usize = 32;
const HEADER_LEN: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireError {
    /// The packet ended in the middle of a field.
    Truncated,
    LabelTooLong,
    NameTooLong,
    /// A compression pointer that does not point strictly backwards.
    BadPointer,
    TooManyPointers,
    /// Label type 0x40 / 0x80 (extended labels, never standardised).
    BadLabelType,
    /// RDATA of a known type did not exactly fill RDLENGTH.
    BadRdata,
    /// Presentation-format name could not be parsed.
    BadName(String),
    /// Message would exceed 65535 bytes.
    TooLarge,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WireError::Truncated => write!(f, "packet truncated"),
            WireError::LabelTooLong => write!(f, "label longer than 63 bytes"),
            WireError::NameTooLong => write!(f, "name longer than 255 bytes"),
            WireError::BadPointer => write!(f, "compression pointer does not point backwards"),
            WireError::TooManyPointers => write!(f, "too many compression pointers"),
            WireError::BadLabelType => write!(f, "unsupported label type"),
            WireError::BadRdata => write!(f, "RDATA does not match RDLENGTH"),
            WireError::BadName(s) => write!(f, "invalid name: {s}"),
            WireError::TooLarge => write!(f, "message larger than 65535 bytes"),
        }
    }
}

impl std::error::Error for WireError {}

// ---------------------------------------------------------------- names ---

/// A domain name as a list of raw labels (root = no labels).
/// Equality is byte-exact; use [`Name::eq_ignore_case`] for DNS comparison.
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    pub fn root() -> Name {
        Name { labels: Vec::new() }
    }

    /// Parse presentation format (`www.example.com` or `www.example.com.`).
    /// `\.` and `\\` escapes are accepted inside labels.
    pub fn parse(s: &str) -> Result<Name, WireError> {
        let s = s.trim();
        if s == "." || s.is_empty() {
            return Ok(Name::root());
        }
        let mut labels = Vec::new();
        let mut cur = Vec::new();
        let mut chars = s.bytes().peekable();
        while let Some(c) = chars.next() {
            match c {
                b'\\' => match chars.next() {
                    Some(e) => cur.push(e),
                    None => return Err(WireError::BadName(s.to_string())),
                },
                b'.' => {
                    if cur.is_empty() {
                        return Err(WireError::BadName(s.to_string()));
                    }
                    labels.push(std::mem::take(&mut cur));
                }
                _ => cur.push(c),
            }
        }
        if !cur.is_empty() {
            labels.push(cur);
        }
        Name::from_labels(labels)
    }

    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Name, WireError> {
        let mut total = 1;
        for l in &labels {
            if l.is_empty() {
                return Err(WireError::BadName("empty label".into()));
            }
            if l.len() > MAX_LABEL_LEN {
                return Err(WireError::LabelTooLong);
            }
            total += l.len() + 1;
        }
        if total > MAX_NAME_LEN {
            return Err(WireError::NameTooLong);
        }
        Ok(Name { labels })
    }

    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    pub fn is_root(&self) -> bool {
        self.labels.is_empty()
    }

    pub fn label_count(&self) -> usize {
        self.labels.len()
    }

    /// Length on the wire without compression.
    pub fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| l.len() + 1).sum::<usize>() + 1
    }

    pub fn to_lowercase(&self) -> Name {
        Name {
            labels: self.labels.iter().map(|l| l.to_ascii_lowercase()).collect(),
        }
    }

    pub fn eq_ignore_case(&self, other: &Name) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// True if `self` equals `zone` or lies below it (case-insensitive).
    pub fn is_subdomain_of(&self, zone: &Name) -> bool {
        if zone.labels.len() > self.labels.len() {
            return false;
        }
        let skip = self.labels.len() - zone.labels.len();
        self.labels[skip..]
            .iter()
            .zip(&zone.labels)
            .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    pub fn parent(&self) -> Option<Name> {
        if self.labels.is_empty() {
            None
        } else {
            Some(Name {
                labels: self.labels[1..].to_vec(),
            })
        }
    }

    /// Prepend one label (used to build test names).
    pub fn child(&self, label: &str) -> Result<Name, WireError> {
        let mut labels = vec![label.as_bytes().to_vec()];
        labels.extend(self.labels.iter().cloned());
        Name::from_labels(labels)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.labels.is_empty() {
            return write!(f, ".");
        }
        for l in &self.labels {
            for &b in l {
                match b {
                    b'.' | b'\\' | b'"' => write!(f, "\\{}", b as char)?,
                    0x21..=0x7e => write!(f, "{}", b as char)?,
                    _ => write!(f, "\\{:03}", b)?,
                }
            }
            write!(f, ".")?;
        }
        Ok(())
    }
}

impl fmt::Debug for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Name({self})")
    }
}

impl std::str::FromStr for Name {
    type Err = WireError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Name::parse(s)
    }
}

// ---------------------------------------------------------------- types ---

/// Record type. A newtype rather than an enum so unknown types round-trip.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RType(pub u16);

impl RType {
    pub const A: RType = RType(1);
    pub const NS: RType = RType(2);
    pub const CNAME: RType = RType(5);
    pub const SOA: RType = RType(6);
    pub const PTR: RType = RType(12);
    pub const MX: RType = RType(15);
    pub const TXT: RType = RType(16);
    pub const AAAA: RType = RType(28);
    pub const OPT: RType = RType(41);
    pub const ANY: RType = RType(255);

    pub fn parse(s: &str) -> Option<RType> {
        let up = s.to_ascii_uppercase();
        Some(match up.as_str() {
            "A" => RType::A,
            "NS" => RType::NS,
            "CNAME" => RType::CNAME,
            "SOA" => RType::SOA,
            "PTR" => RType::PTR,
            "MX" => RType::MX,
            "TXT" => RType::TXT,
            "AAAA" => RType::AAAA,
            "ANY" => RType::ANY,
            _ => return up.strip_prefix("TYPE")?.parse().ok().map(RType),
        })
    }
}

impl fmt::Display for RType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            RType::A => write!(f, "A"),
            RType::NS => write!(f, "NS"),
            RType::CNAME => write!(f, "CNAME"),
            RType::SOA => write!(f, "SOA"),
            RType::PTR => write!(f, "PTR"),
            RType::MX => write!(f, "MX"),
            RType::TXT => write!(f, "TXT"),
            RType::AAAA => write!(f, "AAAA"),
            RType::OPT => write!(f, "OPT"),
            RType::ANY => write!(f, "ANY"),
            RType(n) => write!(f, "TYPE{n}"),
        }
    }
}

impl fmt::Debug for RType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

pub const CLASS_IN: u16 = 1;

pub mod rcode {
    pub const NOERROR: u8 = 0;
    pub const FORMERR: u8 = 1;
    pub const SERVFAIL: u8 = 2;
    pub const NXDOMAIN: u8 = 3;
    pub const NOTIMP: u8 = 4;
    pub const REFUSED: u8 = 5;

    pub fn name(r: u8) -> &'static str {
        match r {
            NOERROR => "NOERROR",
            FORMERR => "FORMERR",
            SERVFAIL => "SERVFAIL",
            NXDOMAIN => "NXDOMAIN",
            NOTIMP => "NOTIMP",
            REFUSED => "REFUSED",
            _ => "RCODE?",
        }
    }
}

// -------------------------------------------------------------- records ---

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Soa {
    pub mname: Name,
    pub rname: Name,
    pub serial: u32,
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
    pub minimum: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ns(Name),
    Cname(Name),
    Ptr(Name),
    Soa(Soa),
    Mx {
        preference: u16,
        exchange: Name,
    },
    Txt(Vec<Vec<u8>>),
    /// Any other type, kept as opaque bytes (RFC 3597).
    Other(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub rtype: RType,
    pub class: u16,
    pub ttl: u32,
    pub data: RData,
}

impl Record {
    pub fn new(name: Name, ttl: u32, data: RData) -> Record {
        let rtype = match &data {
            RData::A(_) => RType::A,
            RData::Aaaa(_) => RType::AAAA,
            RData::Ns(_) => RType::NS,
            RData::Cname(_) => RType::CNAME,
            RData::Ptr(_) => RType::PTR,
            RData::Soa(_) => RType::SOA,
            RData::Mx { .. } => RType::MX,
            RData::Txt(_) => RType::TXT,
            RData::Other(_) => panic!("use a struct literal for opaque RDATA"),
        };
        Record {
            name,
            rtype,
            class: CLASS_IN,
            ttl,
            data,
        }
    }
}

impl fmt::Display for RData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RData::A(a) => write!(f, "{a}"),
            RData::Aaaa(a) => write!(f, "{a}"),
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => write!(f, "{n}"),
            RData::Soa(s) => write!(
                f,
                "{} {} {} {} {} {} {}",
                s.mname, s.rname, s.serial, s.refresh, s.retry, s.expire, s.minimum
            ),
            RData::Mx { preference, exchange } => write!(f, "{preference} {exchange}"),
            RData::Txt(parts) => {
                for (i, p) in parts.iter().enumerate() {
                    if i > 0 {
                        write!(f, " ")?;
                    }
                    write!(f, "\"")?;
                    for &b in p {
                        match b {
                            b'"' | b'\\' => write!(f, "\\{}", b as char)?,
                            0x20..=0x7e => write!(f, "{}", b as char)?,
                            _ => write!(f, "\\{:03}", b)?,
                        }
                    }
                    write!(f, "\"")?;
                }
                Ok(())
            }
            RData::Other(b) => {
                write!(f, "\\# {}", b.len())?;
                if !b.is_empty() {
                    write!(f, " ")?;
                    for x in b {
                        write!(f, "{x:02x}")?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let class = if self.class == CLASS_IN {
            "IN".to_string()
        } else {
            format!("CLASS{}", self.class)
        };
        write!(
            f,
            "{:<30} {:<6} {:<3} {:<6} {}",
            self.name.to_string(),
            self.ttl,
            class,
            self.rtype.to_string(),
            self.data
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: RType,
    pub qclass: u16,
}

impl Question {
    pub fn new(name: Name, qtype: RType) -> Question {
        Question {
            name,
            qtype,
            qclass: CLASS_IN,
        }
    }

    /// DNS question comparison: name case-insensitive, type and class exact.
    pub fn matches(&self, other: &Question) -> bool {
        self.qtype == other.qtype && self.qclass == other.qclass && self.name.eq_ignore_case(&other.name)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    /// The three Z/AD/CD bits, kept so packets round-trip.
    pub z: u8,
    pub rcode: u8,
}

impl Header {
    fn flags(&self) -> u16 {
        (self.qr as u16) << 15
            | ((self.opcode & 0xf) as u16) << 11
            | (self.aa as u16) << 10
            | (self.tc as u16) << 9
            | (self.rd as u16) << 8
            | (self.ra as u16) << 7
            | ((self.z & 0x7) as u16) << 4
            | (self.rcode & 0xf) as u16
    }

    fn from_flags(id: u16, f: u16) -> Header {
        Header {
            id,
            qr: f & 0x8000 != 0,
            opcode: ((f >> 11) & 0xf) as u8,
            aa: f & 0x0400 != 0,
            tc: f & 0x0200 != 0,
            rd: f & 0x0100 != 0,
            ra: f & 0x0080 != 0,
            z: ((f >> 4) & 0x7) as u8,
            rcode: (f & 0xf) as u8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    /// A query for one question. `edns_payload` adds an EDNS(0) OPT record
    /// (RFC 6891) advertising that UDP payload size.
    pub fn query(id: u16, q: Question, rd: bool, edns_payload: Option<u16>) -> Message {
        let mut m = Message {
            header: Header {
                id,
                rd,
                ..Header::default()
            },
            questions: vec![q],
            ..Message::default()
        };
        if let Some(size) = edns_payload {
            m.additional.push(Record {
                name: Name::root(),
                rtype: RType::OPT,
                class: size,
                ttl: 0,
                data: RData::Other(Vec::new()),
            });
        }
        m
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        let mut w = Writer::new();
        w.u16(self.header.id);
        w.u16(self.header.flags());
        for n in [
            self.questions.len(),
            self.answers.len(),
            self.authority.len(),
            self.additional.len(),
        ] {
            w.u16(u16::try_from(n).map_err(|_| WireError::TooLarge)?);
        }
        for q in &self.questions {
            w.name(&q.name, true);
            w.u16(q.qtype.0);
            w.u16(q.qclass);
        }
        for r in self.answers.iter().chain(&self.authority).chain(&self.additional) {
            w.record(r)?;
        }
        if w.buf.len() > u16::MAX as usize {
            return Err(WireError::TooLarge);
        }
        Ok(w.buf)
    }

    pub fn decode(buf: &[u8]) -> Result<Message, WireError> {
        let mut r = Reader { buf, pos: 0 };
        if buf.len() < HEADER_LEN {
            return Err(WireError::Truncated);
        }
        let id = r.u16()?;
        let flags = r.u16()?;
        let qd = r.u16()?;
        let an = r.u16()?;
        let ns = r.u16()?;
        let ar = r.u16()?;
        let mut m = Message {
            header: Header::from_flags(id, flags),
            ..Message::default()
        };
        // Counts come from the attacker; don't pre-allocate from them.
        for _ in 0..qd {
            let name = r.name()?;
            let qtype = RType(r.u16()?);
            let qclass = r.u16()?;
            m.questions.push(Question { name, qtype, qclass });
        }
        for _ in 0..an {
            m.answers.push(r.record()?);
        }
        for _ in 0..ns {
            m.authority.push(r.record()?);
        }
        for _ in 0..ar {
            m.additional.push(r.record()?);
        }
        Ok(m)
    }
}

// --------------------------------------------------------------- reader ---

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], WireError> {
        let end = self.pos.checked_add(n).ok_or(WireError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(WireError::Truncated)?;
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, WireError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn name(&mut self) -> Result<Name, WireError> {
        let (name, end) = read_name(self.buf, self.pos)?;
        self.pos = end;
        Ok(name)
    }

    fn record(&mut self) -> Result<Record, WireError> {
        let name = self.name()?;
        let rtype = RType(self.u16()?);
        let class = self.u16()?;
        let ttl = self.u32()?;
        let rdlen = self.u16()? as usize;
        let start = self.pos;
        let end = start.checked_add(rdlen).ok_or(WireError::Truncated)?;
        if end > self.buf.len() {
            return Err(WireError::Truncated);
        }
        // Names inside RDATA may point anywhere earlier in the packet, so we
        // read from the whole buffer, then insist we ended exactly at `end`.
        let data = match rtype {
            RType::A => {
                let b = self.take(rdlen)?;
                RData::A(Ipv4Addr::from(
                    <[u8; 4]>::try_from(b).map_err(|_| WireError::BadRdata)?,
                ))
            }
            RType::AAAA => {
                let b = self.take(rdlen)?;
                RData::Aaaa(Ipv6Addr::from(
                    <[u8; 16]>::try_from(b).map_err(|_| WireError::BadRdata)?,
                ))
            }
            RType::NS => RData::Ns(self.name_within(end)?),
            RType::CNAME => RData::Cname(self.name_within(end)?),
            RType::PTR => RData::Ptr(self.name_within(end)?),
            RType::MX => {
                if rdlen < 3 {
                    return Err(WireError::BadRdata);
                }
                let preference = self.u16()?;
                RData::Mx {
                    preference,
                    exchange: self.name_within(end)?,
                }
            }
            RType::SOA => {
                let mname = self.name_within(end)?;
                let rname = self.name_within(end)?;
                if end - self.pos != 20 {
                    return Err(WireError::BadRdata);
                }
                RData::Soa(Soa {
                    mname,
                    rname,
                    serial: self.u32()?,
                    refresh: self.u32()?,
                    retry: self.u32()?,
                    expire: self.u32()?,
                    minimum: self.u32()?,
                })
            }
            RType::TXT => {
                let mut parts = Vec::new();
                while self.pos < end {
                    let len = self.u8()? as usize;
                    if self.pos + len > end {
                        return Err(WireError::BadRdata);
                    }
                    parts.push(self.take(len)?.to_vec());
                }
                if parts.is_empty() {
                    return Err(WireError::BadRdata);
                }
                RData::Txt(parts)
            }
            _ => RData::Other(self.take(rdlen)?.to_vec()),
        };
        let exact_types = [RType::NS, RType::CNAME, RType::PTR, RType::MX];
        if exact_types.contains(&rtype) && self.pos != end {
            return Err(WireError::BadRdata);
        }
        debug_assert_eq!(self.pos, end);
        Ok(Record {
            name,
            rtype,
            class,
            ttl,
            data,
        })
    }

    /// A name that must end at or before `limit` (the end of RDATA).
    fn name_within(&mut self, limit: usize) -> Result<Name, WireError> {
        let (name, end) = read_name(self.buf, self.pos)?;
        if end > limit {
            return Err(WireError::BadRdata);
        }
        self.pos = end;
        Ok(name)
    }
}

/// Read a possibly-compressed name starting at `start`. Returns the name and
/// the offset just after it in the original (uncompressed) position.
///
/// Loop protection: a pointer must target an offset strictly before the start
/// of the label run that contains it. Each jump therefore moves strictly
/// backwards, so a chain of pointers always terminates, and
/// `MAX_POINTER_JUMPS` bounds the work on top of that.
pub fn read_name(buf: &[u8], start: usize) -> Result<(Name, usize), WireError> {
    let mut labels: Vec<Vec<u8>> = Vec::new();
    let mut pos = start;
    let mut run_start = start;
    let mut end: Option<usize> = None;
    let mut jumps = 0;
    let mut total = 1; // the root byte
    loop {
        let len = *buf.get(pos).ok_or(WireError::Truncated)?;
        match len & 0xC0 {
            0x00 => {
                if len == 0 {
                    let end = end.unwrap_or(pos + 1);
                    return Ok((Name { labels }, end));
                }
                let l = len as usize;
                let label = buf.get(pos + 1..pos + 1 + l).ok_or(WireError::Truncated)?;
                total += l + 1;
                if total > MAX_NAME_LEN {
                    return Err(WireError::NameTooLong);
                }
                labels.push(label.to_vec());
                pos += 1 + l;
            }
            0xC0 => {
                let lo = *buf.get(pos + 1).ok_or(WireError::Truncated)?;
                let target = ((len & 0x3F) as usize) << 8 | lo as usize;
                if target >= run_start {
                    return Err(WireError::BadPointer);
                }
                jumps += 1;
                if jumps > MAX_POINTER_JUMPS {
                    return Err(WireError::TooManyPointers);
                }
                if end.is_none() {
                    end = Some(pos + 2);
                }
                run_start = target;
                pos = target;
            }
            _ => return Err(WireError::BadLabelType),
        }
    }
}

// --------------------------------------------------------------- writer ---

struct Writer {
    buf: Vec<u8>,
    /// Suffix (exact label bytes) -> offset where it was first written.
    names: HashMap<Vec<Vec<u8>>, u16>,
}

impl Writer {
    fn new() -> Writer {
        Writer {
            buf: Vec::with_capacity(512),
            names: HashMap::new(),
        }
    }
    fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    /// Write a name, replacing the longest previously written suffix with a
    /// pointer. Matching is byte-exact so decoding preserves case.
    fn name(&mut self, name: &Name, compress: bool) {
        let labels = name.labels();
        for i in 0..labels.len() {
            let suffix = &labels[i..];
            if compress {
                if let Some(&off) = self.names.get(suffix) {
                    self.u16(0xC000 | off);
                    return;
                }
                // Pointers have 14 bits of offset.
                if self.buf.len() < 0x4000 {
                    self.names.insert(suffix.to_vec(), self.buf.len() as u16);
                }
            }
            self.buf.push(labels[i].len() as u8);
            self.buf.extend_from_slice(&labels[i]);
        }
        self.buf.push(0);
    }

    fn record(&mut self, r: &Record) -> Result<(), WireError> {
        self.name(&r.name, true);
        self.u16(r.rtype.0);
        self.u16(r.class);
        self.u32(r.ttl);
        let len_at = self.buf.len();
        self.u16(0);
        let start = self.buf.len();
        match &r.data {
            RData::A(a) => self.buf.extend_from_slice(&a.octets()),
            RData::Aaaa(a) => self.buf.extend_from_slice(&a.octets()),
            // RFC 3597 s4: compression only in the RFC 1035 well-known types.
            RData::Ns(n) | RData::Cname(n) | RData::Ptr(n) => self.name(n, true),
            RData::Mx { preference, exchange } => {
                self.u16(*preference);
                self.name(exchange, true);
            }
            RData::Soa(s) => {
                self.name(&s.mname, true);
                self.name(&s.rname, true);
                for v in [s.serial, s.refresh, s.retry, s.expire, s.minimum] {
                    self.u32(v);
                }
            }
            RData::Txt(parts) => {
                for p in parts {
                    if p.len() > 255 {
                        return Err(WireError::BadRdata);
                    }
                    self.buf.push(p.len() as u8);
                    self.buf.extend_from_slice(p);
                }
            }
            RData::Other(b) => self.buf.extend_from_slice(b),
        }
        let rdlen = self.buf.len() - start;
        let rdlen = u16::try_from(rdlen).map_err(|_| WireError::TooLarge)?;
        self.buf[len_at..len_at + 2].copy_from_slice(&rdlen.to_be_bytes());
        Ok(())
    }
}

/// Decode a hex string, ignoring whitespace. Used by tests and fixtures.
pub fn from_hex(s: &str) -> Option<Vec<u8>> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> Name {
        Name::parse(s).unwrap()
    }

    #[test]
    fn name_parse_and_display() {
        assert_eq!(n("www.Example.com").to_string(), "www.Example.com.");
        assert_eq!(n("www.example.com.").label_count(), 3);
        assert!(n(".").is_root());
        assert_eq!(n("a\\.b.c").label_count(), 2);
        assert_eq!(n("a\\.b.c").to_string(), "a\\.b.c.");
        assert!(Name::parse("a..b").is_err());
        assert_eq!(Name::parse(&"x".repeat(64)).unwrap_err(), WireError::LabelTooLong);
        let long = vec!["a".repeat(63); 4].join(".");
        assert_eq!(Name::parse(&long).unwrap_err(), WireError::NameTooLong);
    }

    #[test]
    fn subdomain_and_case() {
        assert!(n("www.EXAMPLE.com").is_subdomain_of(&n("example.COM")));
        assert!(n("example.com").is_subdomain_of(&n("example.com")));
        assert!(n("example.com").is_subdomain_of(&Name::root()));
        assert!(!n("badexample.com").is_subdomain_of(&n("example.com")));
        assert!(!n("com").is_subdomain_of(&n("example.com")));
        assert!(n("A.b").eq_ignore_case(&n("a.B")));
    }

    #[test]
    fn header_flags_roundtrip() {
        let h = Header {
            id: 0xbeef,
            qr: true,
            opcode: 2,
            aa: true,
            tc: true,
            rd: false,
            ra: true,
            z: 5,
            rcode: 3,
        };
        assert_eq!(Header::from_flags(h.id, h.flags()), h);
    }

    #[test]
    fn query_encoding_is_byte_exact() {
        // Same bytes as `dig +noedns example.com A` with id 0x1234 and RD set.
        let q = Message::query(0x1234, Question::new(n("example.com"), RType::A), true, None);
        let expected =
            from_hex("1234 0100 0001 0000 0000 0000 07 6578616d706c65 03 636f6d 00 0001 0001").unwrap();
        assert_eq!(q.encode().unwrap(), expected);
    }

    #[test]
    fn encoder_compresses_repeated_suffixes() {
        let mut m = Message::query(1, Question::new(n("example.com"), RType::NS), false, None);
        m.header.qr = true;
        for host in ["a.iana-servers.example.com", "b.iana-servers.example.com"] {
            m.answers
                .push(Record::new(n("example.com"), 3600, RData::Ns(n(host))));
        }
        let wire = m.encode().unwrap();
        // Owner names are 2-byte pointers to the question; the second NS
        // target is "\x01b" + pointer to "iana-servers.example.com".
        let uncompressed: usize = 12
            + n("example.com").wire_len()
            + 4
            + 2 * (n("example.com").wire_len() + 10 + n("a.iana-servers.example.com").wire_len());
        assert!(
            wire.len() < uncompressed - 40,
            "{} vs {}",
            wire.len(),
            uncompressed
        );
        assert_eq!(Message::decode(&wire).unwrap(), m);
        // the first answer's owner name is a pointer to offset 12
        let first_rr = 12 + n("example.com").wire_len() + 4;
        assert_eq!(&wire[first_rr..first_rr + 2], &[0xC0, 0x0C]);
    }

    #[test]
    fn pointer_loop_is_rejected() {
        // header + a name at offset 12 that is a pointer to itself
        let mut p = from_hex("0000 8000 0001 0000 0000 0000").unwrap();
        p.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1]);
        assert_eq!(Message::decode(&p).unwrap_err(), WireError::BadPointer);
        // two names pointing at each other: 12: "\x01a" ptr->16 ; 16: "\x01b" ptr->12
        let mut p = from_hex("0000 8000 0000 0000 0000 0000").unwrap();
        p.extend_from_slice(&[1, b'a', 0xC0, 16, 1, b'b', 0xC0, 12]);
        assert_eq!(read_name(&p, 12).unwrap_err(), WireError::BadPointer);
        assert_eq!(read_name(&p, 16).unwrap_err(), WireError::BadPointer);
    }

    #[test]
    fn forward_pointer_is_rejected() {
        let mut p = from_hex("0000 8000 0001 0000 0000 0000").unwrap();
        p.extend_from_slice(&[0xC0, 18, 0, 1, 0, 1, 0]);
        assert_eq!(Message::decode(&p).unwrap_err(), WireError::BadPointer);
    }

    #[test]
    fn long_pointer_chain_is_bounded() {
        // Offset 12 holds a root name; then 40 pointers each pointing at the
        // previous one: a legal backward chain longer than the jump limit.
        let mut p = vec![0u8; 12];
        p.push(0);
        let mut prev = 12u16;
        for _ in 0..40 {
            let here = p.len() as u16;
            p.extend_from_slice(&(0xC000 | prev).to_be_bytes());
            prev = here;
        }
        assert_eq!(
            read_name(&p, prev as usize).unwrap_err(),
            WireError::TooManyPointers
        );
        assert!(read_name(&p, 13 + 2 * 10).is_ok());
    }

    #[test]
    fn decompressed_name_over_255_is_rejected() {
        // 4 labels of 63 = 256 bytes with root, built across a pointer.
        let mut p = vec![0u8; 12];
        let l63 = |p: &mut Vec<u8>| {
            p.push(63);
            p.extend([b'a'; 63]);
        };
        l63(&mut p);
        l63(&mut p);
        l63(&mut p);
        p.push(0);
        let second = p.len();
        l63(&mut p);
        p.extend_from_slice(&[0xC0, 12]);
        assert!(read_name(&p, 12).is_ok());
        assert_eq!(read_name(&p, second).unwrap_err(), WireError::NameTooLong);
    }

    #[test]
    fn rdata_length_must_match() {
        let mut m = Message::query(7, Question::new(n("x.test"), RType::A), false, None);
        m.answers.push(Record::new(
            n("x.test"),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, 1)),
        ));
        let mut wire = m.encode().unwrap();
        // grow RDLENGTH from 4 to 5 and add a byte
        let rdlen_at = wire.len() - 6;
        wire[rdlen_at + 1] = 5;
        wire.push(0);
        assert_eq!(Message::decode(&wire).unwrap_err(), WireError::BadRdata);
    }

    #[test]
    fn all_types_roundtrip() {
        let mut m = Message::query(9, Question::new(n("example.org"), RType::ANY), false, None);
        m.header.qr = true;
        m.header.aa = true;
        let o = n("example.org");
        m.answers = vec![
            Record::new(o.clone(), 1, RData::A(Ipv4Addr::new(192, 0, 2, 1))),
            Record::new(o.clone(), 2, RData::Aaaa("2001:db8::1".parse().unwrap())),
            Record::new(o.clone(), 3, RData::Ns(n("ns1.example.org"))),
            Record::new(n("www.example.org"), 4, RData::Cname(o.clone())),
            Record::new(
                o.clone(),
                5,
                RData::Mx {
                    preference: 10,
                    exchange: n("mail.example.org"),
                },
            ),
            Record::new(
                o.clone(),
                6,
                RData::Txt(vec![b"v=spf1 -all".to_vec(), b"x\"y".to_vec()]),
            ),
        ];
        m.authority = vec![Record::new(
            o.clone(),
            7,
            RData::Soa(Soa {
                mname: n("ns1.example.org"),
                rname: n("hostmaster.example.org"),
                serial: 2026111901,
                refresh: 7200,
                retry: 3600,
                expire: 1209600,
                minimum: 300,
            }),
        )];
        m.additional = vec![Record {
            name: n("ns1.example.org"),
            rtype: RType(99),
            class: CLASS_IN,
            ttl: 8,
            data: RData::Other(vec![1, 2, 3]),
        }];
        let wire = m.encode().unwrap();
        assert_eq!(Message::decode(&wire).unwrap(), m);
    }
}
