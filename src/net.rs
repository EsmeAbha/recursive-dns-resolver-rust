//! Sending one query to one server: UDP first, TCP when the answer is
//! truncated, and strict matching of responses to the query.
//!
//! Why the matching matters: an off-path attacker who can't see our packets
//! can still flood us with forged responses. Each forged packet must guess
//! the 16-bit query ID *and* the UDP source port we sent from, and must echo
//! the exact question. With a random ID and a random port that is roughly
//! 2^16 * ~2^15 guesses per query instead of 2^16 (Kaminsky, 2008). A packet
//! that fails any check is dropped and we keep listening until the timeout,
//! so junk packets can't make us give up on the real answer either.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

use crate::wire::{Message, Question, WireError};

#[derive(Debug, Clone)]
pub struct QueryOptions {
    pub timeout: Duration,
    /// Advertise this EDNS(0) UDP payload size; `None` = plain 512-byte DNS.
    pub edns_payload: Option<u16>,
    /// Testing only: accept the first packet that arrives on the socket,
    /// whatever its source, ID or question. Exists so a test can show that
    /// the spoofing defence is what makes the spoofing test pass.
    pub insecure_accept_any_response: bool,
}

impl Default for QueryOptions {
    fn default() -> Self {
        QueryOptions {
            timeout: Duration::from_millis(1500),
            edns_payload: Some(1232),
            insecure_accept_any_response: false,
        }
    }
}

#[derive(Debug)]
pub struct Exchange {
    pub response: Message,
    pub via_tcp: bool,
    /// UDP said TC=1 and we retried over TCP.
    pub truncated: bool,
    /// Packets dropped because source, ID or question did not match.
    pub rejected: u32,
    pub elapsed: Duration,
}

#[derive(Debug)]
pub enum QueryError {
    Timeout {
        rejected: u32,
    },
    Io(io::Error),
    /// TCP answer that didn't parse or didn't match (no retrying on TCP).
    BadResponse(String),
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryError::Timeout { rejected: 0 } => write!(f, "timeout"),
            QueryError::Timeout { rejected } => {
                write!(f, "timeout ({rejected} mismatched packets dropped)")
            }
            QueryError::Io(e) => write!(f, "{e}"),
            QueryError::BadResponse(s) => write!(f, "bad response: {s}"),
        }
    }
}

impl From<io::Error> for QueryError {
    fn from(e: io::Error) -> Self {
        QueryError::Io(e)
    }
}

impl From<WireError> for QueryError {
    fn from(e: WireError) -> Self {
        QueryError::BadResponse(e.to_string())
    }
}

pub fn random_u16() -> u16 {
    let mut b = [0u8; 2];
    getrandom::getrandom(&mut b).expect("OS random number generator failed");
    u16::from_be_bytes(b)
}

/// Bind a UDP socket on a random high port chosen by us, not by the OS
/// (some OSes hand out ephemeral ports sequentially, which is guessable).
pub fn bind_random_udp(for_server: &SocketAddr) -> io::Result<UdpSocket> {
    let any: IpAddr = match for_server {
        SocketAddr::V4(a) if a.ip().is_loopback() => Ipv4Addr::LOCALHOST.into(),
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(a) if a.ip().is_loopback() => Ipv6Addr::LOCALHOST.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    for _ in 0..16 {
        let port = 1024 + random_u16() % (65535 - 1024);
        if let Ok(s) = UdpSocket::bind(SocketAddr::new(any, port)) {
            return Ok(s);
        }
    }
    UdpSocket::bind(SocketAddr::new(any, 0))
}

/// Does `resp` answer the query `id`/`q`? (QR set, same ID, same question.)
pub fn response_matches(resp: &Message, id: u16, q: &Question) -> bool {
    resp.header.qr && resp.header.id == id && resp.questions.len() == 1 && resp.questions[0].matches(q)
}

/// Query one server. UDP first; on TC=1 repeat the query over TCP.
pub fn query(server: SocketAddr, q: &Question, opts: &QueryOptions) -> Result<Exchange, QueryError> {
    let start = Instant::now();
    let (resp, rejected) = query_udp(server, q, opts)?;
    if resp.header.tc {
        let resp = query_tcp(server, q, opts)?;
        return Ok(Exchange {
            response: resp,
            via_tcp: true,
            truncated: true,
            rejected,
            elapsed: start.elapsed(),
        });
    }
    Ok(Exchange {
        response: resp,
        via_tcp: false,
        truncated: false,
        rejected,
        elapsed: start.elapsed(),
    })
}

fn query_udp(server: SocketAddr, q: &Question, opts: &QueryOptions) -> Result<(Message, u32), QueryError> {
    let id = random_u16();
    let wire = Message::query(id, q.clone(), false, opts.edns_payload).encode()?;
    let sock = bind_random_udp(&server)?;
    sock.send_to(&wire, server)?;
    let deadline = Instant::now() + opts.timeout;
    let mut buf = vec![0u8; 65535];
    let mut rejected = 0;
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(QueryError::Timeout { rejected });
        }
        sock.set_read_timeout(Some(deadline - now))?;
        let (len, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Err(QueryError::Timeout { rejected });
            }
            Err(e) => return Err(e.into()),
        };
        let Ok(msg) = Message::decode(&buf[..len]) else {
            rejected += 1;
            continue;
        };
        if opts.insecure_accept_any_response {
            return Ok((msg, rejected));
        }
        if from != server || !response_matches(&msg, id, q) {
            rejected += 1;
            continue;
        }
        return Ok((msg, rejected));
    }
}

fn query_tcp(server: SocketAddr, q: &Question, opts: &QueryOptions) -> Result<Message, QueryError> {
    let id = random_u16();
    let wire = Message::query(id, q.clone(), false, None).encode()?;
    let mut s = TcpStream::connect_timeout(&server, opts.timeout).map_err(map_timeout)?;
    s.set_read_timeout(Some(opts.timeout))?;
    s.set_write_timeout(Some(opts.timeout))?;
    // RFC 1035 s4.2.2: two-byte length prefix. One write so the prefix and
    // message go out in one segment.
    let mut framed = (wire.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    s.write_all(&framed).map_err(map_timeout)?;
    let mut len = [0u8; 2];
    s.read_exact(&mut len).map_err(map_timeout)?;
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).map_err(map_timeout)?;
    let msg = Message::decode(&buf)?;
    if !opts.insecure_accept_any_response && !response_matches(&msg, id, q) {
        return Err(QueryError::BadResponse(
            "TCP response does not match the query".into(),
        ));
    }
    Ok(msg)
}

fn map_timeout(e: io::Error) -> QueryError {
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => QueryError::Timeout { rejected: 0 },
        _ => QueryError::Io(e),
    }
}
