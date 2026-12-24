//! Native `NETLINK_SOCK_DIAG` (INET_DIAG) reader.
//!
//! For LISTEN sockets the kernel reports the current accept-queue length in
//! `idiag_rqueue` (`sk_ack_backlog`) and the effective queue limit in
//! `idiag_wqueue` (`sk_max_ack_backlog` = min(listen() backlog, somaxconn)).
//! `/proc/net/tcp` does not expose the limit, which is why this reader exists.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::sysroot::{ReadError, Sysroot};

const SOCK_DIAG_BY_FAMILY: u16 = 20;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_DUMP: u16 = 0x300;
const NLMSG_HDRLEN: usize = 16;
const INET_DIAG_MSG_LEN: usize = 72;

pub const TCP_LISTEN: u8 = 10;
pub const TCP_TIME_WAIT: u8 = 6;
#[cfg(test)]
pub const TCP_ESTABLISHED: u8 = 1;

/// A TCP listening socket with its accept-queue state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    pub family: u8,
    pub addr: String,
    pub port: u16,
    /// Connections completed by the kernel but not yet `accept()`ed.
    pub ack_backlog: u32,
    /// Effective accept-queue limit.
    pub max_ack_backlog: u32,
    pub inode: u64,
    pub uid: u32,
}

impl Listener {
    /// `tcp 0.0.0.0:443` or `tcp6 [::]:443`.
    pub fn endpoint(&self) -> String {
        if self.addr.contains(':') {
            format!("{} [{}]:{}", self.proto(), self.addr, self.port)
        } else {
            format!("{} {}:{}", self.proto(), self.addr, self.port)
        }
    }

    pub fn proto(&self) -> &'static str {
        if self.family == libc::AF_INET6 as u8 {
            "tcp6"
        } else {
            "tcp"
        }
    }
}

/// A non-listening TCP socket (fixture representation and parser output).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub state: u8,
    pub local: String,
    pub lport: u16,
    pub remote: String,
    pub rport: u16,
}

/// Aggregate view of non-listening TCP sockets.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConnectionSummary {
    pub total: u64,
    pub by_state: BTreeMap<u8, u64>,
    /// Sockets whose local port is inside the ephemeral range, grouped by
    /// remote endpoint; only the busiest destinations are kept.
    pub top_destinations: Vec<(String, u16, u64)>,
    pub ephemeral_in_use: u64,
    /// Destinations dropped because the grouping table hit its bound; counts
    /// for the kept destinations remain exact.
    pub destinations_truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FixtureSockets {
    #[serde(default)]
    listeners: Vec<Listener>,
    #[serde(default)]
    connections: Vec<Connection>,
}

/// Maximum sockets processed in one connection summary dump.
pub const MAX_SOCKETS: u64 = 4_000_000;
/// Maximum distinct destinations tracked while grouping.
const MAX_DESTINATIONS: usize = 65_536;

pub fn listeners(root: &Sysroot) -> Result<Vec<Listener>, ReadError> {
    if let Some(fx) = root.fixture_json::<FixtureSockets>("sockets.json") {
        return fx.map(|f| f.listeners);
    }
    let mut out = Vec::new();
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        dump(family, 1 << TCP_LISTEN, &mut |m| {
            out.push(Listener {
                family: m.family,
                addr: m.src.to_string(),
                port: m.sport,
                ack_backlog: m.rqueue,
                max_ack_backlog: m.wqueue,
                inode: m.inode as u64,
                uid: m.uid,
            });
            Ok(())
        })?;
    }
    out.sort_by(|a, b| (a.port, &a.addr).cmp(&(b.port, &b.addr)));
    Ok(out)
}

/// Streams all non-listening TCP sockets and summarises them without
/// retaining the socket list. Fails closed (`TooLarge`) when more than
/// [`MAX_SOCKETS`] are seen, rather than reporting a partial count.
pub fn connections(
    root: &Sysroot,
    ephemeral: Option<(u16, u16)>,
) -> Result<ConnectionSummary, ReadError> {
    let mut acc = Accumulator::new(ephemeral);
    if let Some(fx) = root.fixture_json::<FixtureSockets>("sockets.json") {
        for c in fx?.connections {
            acc.add(c.state, c.lport, &c.remote, c.rport)?;
        }
        return Ok(acc.finish());
    }
    let states: u32 = ((1u32 << 13) - 1) & !(1 << TCP_LISTEN) & !1;
    for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
        dump(family, states, &mut |m| {
            acc.add(m.state, m.sport, &m.dst.to_string(), m.dport)
        })?;
    }
    Ok(acc.finish())
}

struct Accumulator {
    ephemeral: Option<(u16, u16)>,
    summary: ConnectionSummary,
    dests: HashMap<(String, u16), u64>,
}

impl Accumulator {
    fn new(ephemeral: Option<(u16, u16)>) -> Self {
        Accumulator {
            ephemeral,
            summary: ConnectionSummary::default(),
            dests: HashMap::new(),
        }
    }

    fn add(&mut self, state: u8, lport: u16, remote: &str, rport: u16) -> Result<(), ReadError> {
        // Charge the budget before doing any work for this socket.
        if self.summary.total >= MAX_SOCKETS {
            return Err(ReadError::TooLarge(MAX_SOCKETS));
        }
        self.summary.total += 1;
        *self.summary.by_state.entry(state).or_default() += 1;
        if let Some((lo, hi)) = self.ephemeral {
            if (lo..=hi).contains(&lport) {
                self.summary.ephemeral_in_use += 1;
                let key = (remote.to_string(), rport);
                if let Some(c) = self.dests.get_mut(&key) {
                    *c += 1;
                } else if self.dests.len() < MAX_DESTINATIONS {
                    self.dests.insert(key, 1);
                } else {
                    self.summary.destinations_truncated = true;
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> ConnectionSummary {
        let mut v: Vec<_> = self
            .dests
            .into_iter()
            .map(|((a, p), c)| (a, p, c))
            .collect();
        v.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| (&a.0, a.1).cmp(&(&b.0, b.1))));
        v.truncate(5);
        self.summary.top_destinations = v;
        self.summary
    }
}

/// A decoded `inet_diag_msg`.
#[derive(Debug, Clone, PartialEq)]
pub struct DiagMsg {
    pub family: u8,
    pub state: u8,
    pub sport: u16,
    pub dport: u16,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub rqueue: u32,
    pub wqueue: u32,
    pub uid: u32,
    pub inode: u32,
}

fn u32_ne(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn decode_addr(family: u8, raw: &[u8]) -> IpAddr {
    if family == libc::AF_INET6 as u8 {
        let mut a = [0u8; 16];
        a.copy_from_slice(&raw[..16]);
        let v6 = Ipv6Addr::from(a);
        match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        }
    } else {
        IpAddr::V4(Ipv4Addr::new(raw[0], raw[1], raw[2], raw[3]))
    }
}

pub fn decode_inet_diag_msg(p: &[u8]) -> Option<DiagMsg> {
    if p.len() < INET_DIAG_MSG_LEN {
        return None;
    }
    let family = p[0];
    Some(DiagMsg {
        family,
        state: p[1],
        sport: u16::from_be_bytes([p[4], p[5]]),
        dport: u16::from_be_bytes([p[6], p[7]]),
        src: decode_addr(family, &p[8..24]),
        dst: decode_addr(family, &p[24..40]),
        rqueue: u32_ne(p, 56),
        wqueue: u32_ne(p, 60),
        uid: u32_ne(p, 64),
        inode: u32_ne(p, 68),
    })
}

/// Result of parsing one datagram of a dump.
#[derive(Debug, PartialEq)]
pub enum Parsed {
    More,
    Done,
}

/// Parses every netlink message in `buf`, invoking `f` for each diag reply.
/// Bounds are checked on every header; a truncated or inconsistent message
/// is an error, never silently skipped.
pub fn parse_datagram(
    buf: &[u8],
    seq: u32,
    f: &mut dyn FnMut(DiagMsg) -> Result<(), ReadError>,
) -> Result<Parsed, ReadError> {
    let mut off = 0usize;
    while off + NLMSG_HDRLEN <= buf.len() {
        let len = u32_ne(buf, off) as usize;
        let ty = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        let mseq = u32_ne(buf, off + 8);
        if len < NLMSG_HDRLEN || off + len > buf.len() {
            return Err(ReadError::Io(format!(
                "malformed netlink message (len {len})"
            )));
        }
        let payload = &buf[off + NLMSG_HDRLEN..off + len];
        if mseq == seq {
            match ty {
                NLMSG_DONE => return Ok(Parsed::Done),
                NLMSG_ERROR => {
                    let errno = if payload.len() >= 4 {
                        -(u32_ne(payload, 0) as i32)
                    } else {
                        0
                    };
                    if errno == 0 {
                        return Ok(Parsed::Done);
                    }
                    let e = std::io::Error::from_raw_os_error(errno);
                    return Err(ReadError::from_io(&e));
                }
                SOCK_DIAG_BY_FAMILY => {
                    let m = decode_inet_diag_msg(payload)
                        .ok_or_else(|| ReadError::Io("short inet_diag_msg".into()))?;
                    f(m)?;
                }
                _ => {}
            }
        }
        off += (len + 3) & !3;
    }
    Ok(Parsed::More)
}

struct Fd(i32);
impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: the descriptor is owned by this guard and closed once.
        unsafe {
            libc::close(self.0);
        }
    }
}

fn last_os_error() -> ReadError {
    ReadError::from_io(&std::io::Error::last_os_error())
}

fn dump(
    family: u8,
    states: u32,
    f: &mut dyn FnMut(DiagMsg) -> Result<(), ReadError>,
) -> Result<(), ReadError> {
    // SAFETY: plain socket(2) call; the result is checked before use.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw < 0 {
        return Err(last_os_error());
    }
    let fd = Fd(raw);
    let tv = libc::timeval {
        tv_sec: 3,
        tv_usec: 0,
    };
    // SAFETY: tv is a valid timeval for SO_RCVTIMEO with the correct length.
    unsafe {
        libc::setsockopt(
            fd.0,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as u32,
        );
    }

    let seq: u32 = 0x6864_7230 ^ family as u32;
    // nlmsghdr (16) + inet_diag_req_v2 (56).
    let mut req = [0u8; 72];
    req[0..4].copy_from_slice(&72u32.to_ne_bytes());
    req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
    req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    req[8..12].copy_from_slice(&seq.to_ne_bytes());
    req[16] = family;
    req[17] = libc::IPPROTO_TCP as u8;
    req[20..24].copy_from_slice(&states.to_ne_bytes());

    // SAFETY: sockaddr_nl is plain data; zeroed is a valid value.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    // SAFETY: req and sa are valid for the lengths passed.
    let sent = unsafe {
        libc::sendto(
            fd.0,
            req.as_ptr() as *const libc::c_void,
            req.len(),
            0,
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as u32,
        )
    };
    if sent < 0 {
        return Err(last_os_error());
    }

    let mut buf = vec![0u8; 64 * 1024];
    loop {
        // SAFETY: buf is valid for writes of buf.len() bytes.
        let n = unsafe { libc::recv(fd.0, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(ReadError::from_io(&err));
        }
        if n == 0 {
            return Err(ReadError::Io(
                "netlink socket closed before NLMSG_DONE".into(),
            ));
        }
        if parse_datagram(&buf[..n as usize], seq, f)? == Parsed::Done {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(seq: u32, ty: u16, payload: &[u8]) -> Vec<u8> {
        let len = (NLMSG_HDRLEN + payload.len()) as u32;
        let mut v = Vec::new();
        v.extend_from_slice(&len.to_ne_bytes());
        v.extend_from_slice(&ty.to_ne_bytes());
        v.extend_from_slice(&0u16.to_ne_bytes());
        v.extend_from_slice(&seq.to_ne_bytes());
        v.extend_from_slice(&0u32.to_ne_bytes());
        v.extend_from_slice(payload);
        while v.len() % 4 != 0 {
            v.push(0);
        }
        v
    }

    fn diag(port: u16, rq: u32, wq: u32, inode: u32) -> Vec<u8> {
        let mut p = vec![0u8; INET_DIAG_MSG_LEN];
        p[0] = libc::AF_INET as u8;
        p[1] = TCP_LISTEN;
        p[4..6].copy_from_slice(&port.to_be_bytes());
        p[8..12].copy_from_slice(&[10, 0, 0, 1]);
        p[56..60].copy_from_slice(&rq.to_ne_bytes());
        p[60..64].copy_from_slice(&wq.to_ne_bytes());
        p[68..72].copy_from_slice(&inode.to_ne_bytes());
        p
    }

    #[test]
    fn decodes_listen_queue_fields() {
        let mut buf = msg(7, SOCK_DIAG_BY_FAMILY, &diag(7547, 2048, 2048, 99));
        buf.extend(msg(7, NLMSG_DONE, &[0, 0, 0, 0]));
        let mut seen = Vec::new();
        let r = parse_datagram(&buf, 7, &mut |m| {
            seen.push(m);
            Ok(())
        });
        assert_eq!(r, Ok(Parsed::Done));
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].sport, 7547);
        assert_eq!(seen[0].rqueue, 2048);
        assert_eq!(seen[0].wqueue, 2048);
        assert_eq!(seen[0].inode, 99);
        assert_eq!(seen[0].src.to_string(), "10.0.0.1");
    }

    #[test]
    fn truncated_message_is_an_error() {
        let mut buf = msg(1, SOCK_DIAG_BY_FAMILY, &diag(80, 0, 128, 1));
        buf.truncate(buf.len() - 8);
        // Header claims more bytes than present.
        assert!(parse_datagram(&buf, 1, &mut |_| Ok(())).is_err());
        // Short payload with a consistent header.
        let short = msg(1, SOCK_DIAG_BY_FAMILY, &[0u8; 20]);
        assert!(parse_datagram(&short, 1, &mut |_| Ok(())).is_err());
    }

    #[test]
    fn netlink_error_is_propagated() {
        let buf = msg(3, NLMSG_ERROR, &(-(libc::EACCES)).to_ne_bytes());
        assert_eq!(
            parse_datagram(&buf, 3, &mut |_| Ok(())),
            Err(ReadError::PermissionDenied)
        );
    }

    #[test]
    fn other_sequence_numbers_are_ignored() {
        let buf = msg(9, NLMSG_DONE, &[0; 4]);
        assert_eq!(parse_datagram(&buf, 3, &mut |_| Ok(())), Ok(Parsed::More));
    }

    #[test]
    fn v4_mapped_v6_is_shown_as_v4() {
        let mut raw = [0u8; 16];
        raw[10] = 0xff;
        raw[11] = 0xff;
        raw[12..16].copy_from_slice(&[192, 0, 2, 1]);
        assert_eq!(
            decode_addr(libc::AF_INET6 as u8, &raw).to_string(),
            "192.0.2.1"
        );
    }

    #[test]
    fn accumulator_budget_and_grouping() {
        let mut a = Accumulator::new(Some((32768, 60999)));
        a.add(TCP_ESTABLISHED, 40000, "10.0.0.9", 5432).unwrap();
        a.add(TCP_TIME_WAIT, 40001, "10.0.0.9", 5432).unwrap();
        a.add(TCP_ESTABLISHED, 22, "10.0.0.8", 50000).unwrap();
        let s = a.finish();
        assert_eq!(s.total, 3);
        assert_eq!(s.ephemeral_in_use, 2);
        assert_eq!(s.top_destinations[0], ("10.0.0.9".to_string(), 5432, 2));

        let mut a = Accumulator::new(None);
        a.summary.total = MAX_SOCKETS - 1;
        assert!(a.add(1, 1, "x", 1).is_ok());
        assert_eq!(a.add(1, 1, "x", 1), Err(ReadError::TooLarge(MAX_SOCKETS)));
    }
}
