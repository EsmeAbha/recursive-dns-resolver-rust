//! A small UDP server that answers stub queries (RD=1) by resolving them.
//! Meant for localhost: `dnsr serve --listen 127.0.0.1:5353`, then
//! `dig @127.0.0.1 -p 5353 example.com`.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::thread;

use crate::resolver::{Outcome, Resolver};
use crate::wire::{rcode, Header, Message, CLASS_IN};

/// Build the response to one stub query.
pub fn answer(resolver: &Resolver, query: &Message) -> Message {
    let mut resp = Message {
        header: Header {
            id: query.header.id,
            qr: true,
            opcode: query.header.opcode,
            rd: query.header.rd,
            ra: true,
            ..Header::default()
        },
        questions: query.questions.clone(),
        ..Message::default()
    };
    if query.header.qr || query.header.opcode != 0 {
        resp.header.rcode = rcode::NOTIMP;
        return resp;
    }
    if query.questions.len() != 1 {
        resp.header.rcode = rcode::FORMERR;
        return resp;
    }
    let q = &query.questions[0];
    if q.qclass != CLASS_IN {
        resp.header.rcode = rcode::NOTIMP;
        return resp;
    }
    match resolver.resolve(&q.name, q.qtype) {
        Ok(res) => {
            resp.answers = res.answers;
            resp.header.rcode = match res.outcome {
                Outcome::NxDomain => rcode::NXDOMAIN,
                _ => rcode::NOERROR,
            };
            resp.authority.extend(res.soa);
        }
        Err(_) => resp.header.rcode = rcode::SERVFAIL,
    }
    resp
}

/// Serve forever on `sock`, one thread per query.
pub fn serve(resolver: Arc<Resolver>, sock: UdpSocket) -> io::Result<()> {
    let sock = Arc::new(sock);
    let mut buf = [0u8; 4096];
    loop {
        let (len, from) = match sock.recv_from(&mut buf) {
            Ok(x) => x,
            // Windows reports ICMP port-unreachable from an earlier reply
            // as an error on the next recv; that is not fatal for a server.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e),
        };
        let Ok(query) = Message::decode(&buf[..len]) else {
            continue;
        };
        let (resolver, sock) = (resolver.clone(), sock.clone());
        thread::spawn(move || reply(&resolver, &sock, &query, from));
    }
}

fn reply(resolver: &Resolver, sock: &UdpSocket, query: &Message, to: SocketAddr) {
    let mut resp = answer(resolver, query);
    let Ok(mut wire) = resp.encode() else { return };
    // No EDNS on this side: anything over 512 bytes is truncated and the
    // client is told to retry over TCP (which this server does not offer).
    if wire.len() > 512 {
        resp.answers.clear();
        resp.authority.clear();
        resp.header.tc = true;
        let Ok(w) = resp.encode() else { return };
        wire = w;
    }
    let _ = sock.send_to(&wire, to);
}
