//! Local DNS resolver for profile namespaces (127.77.0.53:53, UDP and TCP).
//!
//! NRPT sends only the profiles' namespaces here. For each query the
//! handler decides: forward to a VPN's DNS servers (and install host routes
//! for the A records *before* the answer is released, so the first
//! connection already goes through the tunnel), forward to the normal DNS,
//! or refuse (a "block" profile whose tunnel is down).
//!
//! AAAA and HTTPS/SVCB queries for VPN names get an empty answer: tunnels
//! carry IPv4 only, and an IPv6 address would bypass the tunnel.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub const LISTEN: Ipv4Addr = Ipv4Addr::new(127, 77, 0, 53);
const MAX_INFLIGHT: usize = 256;

pub const TYPE_A: u16 = 1;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_SVCB: u16 = 64;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_REFUSED: u8 = 5;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub id: u16,
    pub name: String,
    pub qtype: u16,
    /// Offset just past the question section.
    pub end: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnswerInfo {
    pub rcode: u8,
    pub cname_chain: Vec<String>,
    pub records: Vec<(IpAddr, u32)>,
}

/// What to do with one query.
pub enum Verdict {
    /// Forward to these servers; `profile` set for VPN names.
    Forward { profile: Option<String>, servers: Vec<IpAddr> },
    /// Answer with an empty NOERROR (AAAA for a VPN name).
    Empty,
    /// Answer with this rcode.
    Fail(u8),
}

pub trait Handler: Send + Sync + 'static {
    fn decide(&self, q: &Question) -> Verdict;
    /// Called with a VPN answer before it is returned to the client.
    fn on_answer(&self, profile: &str, q: &Question, a: &AnswerInfo);
}

fn read_name(msg: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    let mut jumps = 0;
    loop {
        let len = *msg.get(pos)? as usize;
        if len & 0xC0 == 0xC0 {
            let ptr = ((len & 0x3F) << 8) | *msg.get(pos + 1)? as usize;
            if end.is_none() {
                end = Some(pos + 2);
            }
            jumps += 1;
            if jumps > 32 || ptr >= msg.len() {
                return None;
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        if len == 0 {
            let name = labels.join(".").to_ascii_lowercase();
            return Some((name, end.unwrap_or(pos + 1)));
        }
        let label = msg.get(pos + 1..pos + 1 + len)?;
        labels.push(String::from_utf8_lossy(label).into_owned());
        if labels.len() > 127 {
            return None;
        }
        pos += 1 + len;
    }
}

fn u16_at(m: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*m.get(p)?, *m.get(p + 1)?]))
}

fn u32_at(m: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_be_bytes([*m.get(p)?, *m.get(p + 1)?, *m.get(p + 2)?, *m.get(p + 3)?]))
}

/// A standard query with exactly one question.
pub fn parse_query(msg: &[u8]) -> Option<Question> {
    if msg.len() < 12 || msg[2] & 0x80 != 0 || u16_at(msg, 4)? != 1 {
        return None;
    }
    let (name, p) = read_name(msg, 12)?;
    let qtype = u16_at(msg, p)?;
    u16_at(msg, p + 2)?;
    Some(Question { id: u16_at(msg, 0)?, name, qtype, end: p + 4 })
}

/// A and CNAME records from the answer section of a response.
pub fn parse_answer(msg: &[u8]) -> Option<AnswerInfo> {
    if msg.len() < 12 || msg[2] & 0x80 == 0 {
        return None;
    }
    let rcode = msg[3] & 0x0F;
    let qd = u16_at(msg, 4)?;
    let an = u16_at(msg, 6)?;
    let mut p = 12;
    for _ in 0..qd {
        let (_, e) = read_name(msg, p)?;
        p = e + 4;
    }
    let mut info = AnswerInfo { rcode, ..Default::default() };
    for _ in 0..an {
        let (_, e) = read_name(msg, p)?;
        let rtype = u16_at(msg, e)?;
        let ttl = u32_at(msg, e + 4)?;
        let rdlen = u16_at(msg, e + 8)? as usize;
        let rd = e + 10;
        msg.get(rd..rd + rdlen)?;
        match rtype {
            TYPE_A if rdlen == 4 => {
                info.records.push((IpAddr::V4(Ipv4Addr::new(msg[rd], msg[rd + 1], msg[rd + 2], msg[rd + 3])), ttl));
            }
            TYPE_CNAME => {
                if let Some((target, _)) = read_name(msg, rd) {
                    info.cname_chain.push(target);
                }
            }
            _ => {}
        }
        p = rd + rdlen;
    }
    Some(info)
}

/// Response with the query's question and no answers.
pub fn reply_without_answers(query: &[u8], q: &Question, rcode: u8) -> Vec<u8> {
    let mut r = query[..q.end.min(query.len())].to_vec();
    r[2] = 0x80 | (query[2] & 0x01); // QR=1, keep RD
    r[3] = 0x80 | (rcode & 0x0F); // RA=1
    r[6..12].fill(0); // ancount, nscount, arcount
    r
}

fn forward_udp(query: &[u8], servers: &[IpAddr]) -> Option<Vec<u8>> {
    for s in servers {
        let bind: SocketAddr = if s.is_ipv4() { "0.0.0.0:0".parse().unwrap() } else { "[::]:0".parse().unwrap() };
        let Ok(sock) = UdpSocket::bind(bind) else { continue };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(2500)));
        for _ in 0..2 {
            if sock.send_to(query, (*s, 53)).is_err() {
                break;
            }
            let mut buf = vec![0u8; 4096];
            if let Ok((n, from)) = sock.recv_from(&mut buf) {
                if from.ip() == *s && n >= 12 && buf[..2] == query[..2] {
                    buf.truncate(n);
                    return Some(buf);
                }
            }
        }
    }
    None
}

fn forward_tcp(query: &[u8], servers: &[IpAddr]) -> Option<Vec<u8>> {
    for s in servers {
        let Ok(mut c) = TcpStream::connect_timeout(&SocketAddr::new(*s, 53), Duration::from_secs(3)) else { continue };
        let _ = c.set_read_timeout(Some(Duration::from_secs(4)));
        let mut out = (query.len() as u16).to_be_bytes().to_vec();
        out.extend_from_slice(query);
        if c.write_all(&out).is_err() {
            continue;
        }
        let mut len = [0u8; 2];
        if c.read_exact(&mut len).is_err() {
            continue;
        }
        let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
        if c.read_exact(&mut buf).is_ok() {
            return Some(buf);
        }
    }
    None
}

/// Resolve one query according to the handler. `tcp` selects the upstream transport.
pub fn answer(h: &dyn Handler, query: &[u8], tcp: bool) -> Option<Vec<u8>> {
    let q = parse_query(query)?;
    match h.decide(&q) {
        Verdict::Empty => Some(reply_without_answers(query, &q, 0)),
        Verdict::Fail(rc) => Some(reply_without_answers(query, &q, rc)),
        Verdict::Forward { profile, servers } => {
            let resp = if tcp { forward_tcp(query, &servers) } else { forward_udp(query, &servers) };
            let Some(resp) = resp else { return Some(reply_without_answers(query, &q, RCODE_SERVFAIL)) };
            if let Some(p) = profile {
                if let Some(info) = parse_answer(&resp) {
                    h.on_answer(&p, &q, &info);
                }
            }
            Some(resp)
        }
    }
}

/// Start the UDP and TCP listeners. Fails if the address is taken.
pub fn start(h: Arc<dyn Handler>) -> std::io::Result<()> {
    let udp = UdpSocket::bind((LISTEN, 53))?;
    let tcp = TcpListener::bind((LISTEN, 53))?;
    let inflight = Arc::new(AtomicUsize::new(0));
    {
        let h = h.clone();
        let udp = Arc::new(udp);
        std::thread::Builder::new().name("dns-udp".into()).spawn(move || loop {
            let mut buf = vec![0u8; 4096];
            let Ok((n, from)) = udp.recv_from(&mut buf) else { continue };
            if !from.ip().is_loopback() {
                continue;
            }
            if inflight.load(Ordering::Relaxed) >= MAX_INFLIGHT {
                continue;
            }
            buf.truncate(n);
            inflight.fetch_add(1, Ordering::Relaxed);
            let (h, udp, inflight) = (h.clone(), udp.clone(), inflight.clone());
            std::thread::spawn(move || {
                if let Some(r) = answer(h.as_ref(), &buf, false) {
                    let _ = udp.send_to(&r, from);
                }
                inflight.fetch_sub(1, Ordering::Relaxed);
            });
        })?;
    }
    std::thread::Builder::new().name("dns-tcp".into()).spawn(move || {
        for c in tcp.incoming().flatten() {
            if !c.peer_addr().map(|a| a.ip().is_loopback()).unwrap_or(false) {
                continue;
            }
            let h = h.clone();
            std::thread::spawn(move || {
                let mut c = c;
                let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
                loop {
                    let mut len = [0u8; 2];
                    if c.read_exact(&mut len).is_err() {
                        return;
                    }
                    let mut q = vec![0u8; u16::from_be_bytes(len) as usize];
                    if c.read_exact(&mut q).is_err() {
                        return;
                    }
                    let Some(r) = answer(h.as_ref(), &q, true) else { return };
                    let mut out = (r.len() as u16).to_be_bytes().to_vec();
                    out.extend_from_slice(&r);
                    if c.write_all(&out).is_err() {
                        return;
                    }
                }
            });
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(name: &str, qtype: u16) -> Vec<u8> {
        let mut m = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for l in name.split('.') {
            m.push(l.len() as u8);
            m.extend_from_slice(l.as_bytes());
        }
        m.push(0);
        m.extend_from_slice(&qtype.to_be_bytes());
        m.extend_from_slice(&1u16.to_be_bytes());
        m
    }

    /// Response: www.example.com CNAME abc.example.com (compressed), A 172.30.1.10 ttl 120.
    fn response() -> Vec<u8> {
        let mut m = query("www.example.com", TYPE_A);
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 2; // ancount
        // CNAME: name ptr to 12, type 5, class 1, ttl 300, rdata "abc" + ptr to "example.com" (offset 16)
        m.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 1, 44, 0, 6, 3, b'a', b'b', b'c', 0xC0, 16]);
        let cname_target = m.len() - 6;
        m.extend_from_slice(&[0xC0, cname_target as u8, 0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 172, 30, 1, 10]);
        m
    }

    #[test]
    fn parses_query() {
        let q = parse_query(&query("Abc.Example.com", TYPE_AAAA)).unwrap();
        assert_eq!(q.name, "abc.example.com");
        assert_eq!(q.qtype, TYPE_AAAA);
        assert_eq!(q.id, 0x1234);
    }

    #[test]
    fn parses_answer_with_compression_and_cname() {
        let a = parse_answer(&response()).unwrap();
        assert_eq!(a.rcode, 0);
        assert_eq!(a.cname_chain, vec!["abc.example.com"]);
        assert_eq!(a.records, vec![("172.30.1.10".parse().unwrap(), 120)]);
    }

    #[test]
    fn empty_reply_keeps_question() {
        let qm = query("abc.example.com", TYPE_AAAA);
        let q = parse_query(&qm).unwrap();
        let r = reply_without_answers(&qm, &q, 0);
        assert_eq!(r[..2], qm[..2]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
        assert_eq!(&r[12..], &qm[12..]);
        let f = reply_without_answers(&qm, &q, RCODE_SERVFAIL);
        assert_eq!(f[3] & 0x0F, RCODE_SERVFAIL);
    }

    #[test]
    fn rejects_garbage_and_loops() {
        assert!(parse_query(&[0; 5]).is_none());
        let mut m = query("a.b", TYPE_A);
        m[12] = 0xC0;
        m[13] = 12; // pointer to itself
        assert!(parse_query(&m).is_none());
        assert!(parse_answer(&query("x.y", TYPE_A)).is_none(), "a query is not an answer");
    }

    struct Fixed(Verdict);
    impl Handler for Fixed {
        fn decide(&self, _: &Question) -> Verdict {
            match &self.0 {
                Verdict::Empty => Verdict::Empty,
                Verdict::Fail(r) => Verdict::Fail(*r),
                Verdict::Forward { .. } => Verdict::Forward { profile: None, servers: vec![] },
            }
        }
        fn on_answer(&self, _: &str, _: &Question, _: &AnswerInfo) {}
    }

    #[test]
    fn verdicts_produce_answers() {
        let qm = query("abc.example.com", TYPE_A);
        let r = answer(&Fixed(Verdict::Fail(RCODE_REFUSED)), &qm, false).unwrap();
        assert_eq!(r[3] & 0x0F, RCODE_REFUSED);
        let r = answer(&Fixed(Verdict::Forward { profile: None, servers: vec![] }), &qm, false).unwrap();
        assert_eq!(r[3] & 0x0F, RCODE_SERVFAIL, "no servers => SERVFAIL, never a silent drop");
    }
}
