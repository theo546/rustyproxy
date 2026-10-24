//! Header prepended by the edge to every tunnelled TCP stream and UDP datagram.
//!
//! ```text
//! 0      1      2             4                  8
//! +------+------+-------------+------------------+
//! | ver  | fam  | listener    | service key      |
//! +------+------+-------------+------------------+
//! | client ip (4|16) | client port | local ip (4|16) | local port |
//! ```
//!
//! All integers are big endian. A TCP tunnel connection starts with one header. A UDP
//! tunnel datagram carries one or more records: a header, the payload length (u16)
//! and the payload. The agent echoes the header in front of UDP replies, which lets
//! the edge stay stateless.

use std::net::{IpAddr, Ipv6Addr, SocketAddr};

const VERSION: u8 = 1;
const V4: u8 = 4;
const V6: u8 = 6;
pub const PREFIX_LEN: usize = 8;
pub const MAX_LEN: usize = PREFIX_LEN + 2 * (16 + 2);

/// FNV-1a, stable across builds and platforms.
pub fn service_key(id: &str) -> u32 {
    id.bytes().fold(0x811c_9dc5, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(test, derive(Debug))]
pub struct Header {
    /// Index of the edge UDP socket that received the datagram, opaque to the agent.
    pub listener: u16,
    pub service: u32,
    pub client: SocketAddr,
    /// Address the client connected to on the edge.
    pub local: SocketAddr,
}

impl Header {
    pub fn new(listener: u16, service: u32, client: SocketAddr, local: SocketAddr) -> Self {
        let (client, local) = match (unmap(client), unmap(local)) {
            (c @ SocketAddr::V4(_), l @ SocketAddr::V4(_))
            | (c @ SocketAddr::V6(_), l @ SocketAddr::V6(_)) => (c, l),
            (c, l) => (map(c), map(l)),
        };
        Self {
            listener,
            service,
            client,
            local,
        }
    }

    pub const fn len(&self) -> usize {
        Self::len_for(self.client.is_ipv4())
    }

    const fn len_for(v4: bool) -> usize {
        if v4 {
            PREFIX_LEN + 2 * (4 + 2)
        } else {
            MAX_LEN
        }
    }

    /// Total header length announced by the first [`PREFIX_LEN`] bytes.
    pub fn len_from_prefix(prefix: &[u8]) -> Option<usize> {
        match prefix {
            [VERSION, V4, ..] => Some(Self::len_for(true)),
            [VERSION, V6, ..] => Some(Self::len_for(false)),
            _ => None,
        }
    }

    /// Writes the header into `out`, which must be at least [`Self::len`] bytes long.
    pub fn write(&self, out: &mut [u8]) {
        out[0] = VERSION;
        out[1] = if self.client.is_ipv4() { V4 } else { V6 };
        out[2..4].copy_from_slice(&self.listener.to_be_bytes());
        out[4..8].copy_from_slice(&self.service.to_be_bytes());
        let rest = put_addr(&mut out[PREFIX_LEN..], self.client);
        put_addr(rest, self.local);
    }

    /// Parses a header at the start of `buf`, returning it with its length.
    pub fn read(buf: &[u8]) -> Option<(Self, usize)> {
        let len = Self::len_from_prefix(buf)?;
        let buf = buf.get(..len)?;
        let v4 = buf[1] == V4;
        let (client, rest) = take_addr(&buf[PREFIX_LEN..], v4)?;
        let (local, _) = take_addr(rest, v4)?;
        let header = Self {
            listener: u16::from_be_bytes([buf[2], buf[3]]),
            service: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
            client,
            local,
        };
        Some((header, len))
    }
}

fn put_addr(out: &mut [u8], addr: SocketAddr) -> &mut [u8] {
    let rest = match addr.ip() {
        IpAddr::V4(ip) => {
            out[..4].copy_from_slice(&ip.octets());
            &mut out[4..]
        }
        IpAddr::V6(ip) => {
            out[..16].copy_from_slice(&ip.octets());
            &mut out[16..]
        }
    };
    rest[..2].copy_from_slice(&addr.port().to_be_bytes());
    &mut rest[2..]
}

fn take_addr(buf: &[u8], v4: bool) -> Option<(SocketAddr, &[u8])> {
    let (ip, rest) = if v4 {
        let (ip, rest) = buf.split_first_chunk::<4>()?;
        (IpAddr::from(*ip), rest)
    } else {
        let (ip, rest) = buf.split_first_chunk::<16>()?;
        (IpAddr::from(*ip), rest)
    };
    let (port, rest) = rest.split_first_chunk::<2>()?;
    Some((SocketAddr::new(ip, u16::from_be_bytes(*port)), rest))
}

/// Iterates over the records of a UDP tunnel datagram, stopping at the first
/// malformed one.
pub fn records(datagram: &[u8]) -> Records<'_> {
    Records(datagram)
}

pub struct Records<'a>(&'a [u8]);

impl<'a> Iterator for Records<'a> {
    type Item = (Header, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let record = || {
            let (header, len) = Header::read(self.0)?;
            let (size, rest) = self.0[len..].split_first_chunk::<2>()?;
            let size = usize::from(u16::from_be_bytes(*size));
            Some((header, rest.get(..size)?, &rest[size..]))
        };
        if let Some((header, payload, rest)) = record() {
            self.0 = rest;
            Some((header, payload))
        } else {
            self.0 = &[];
            None
        }
    }
}

/// Turns IPv4-mapped IPv6 addresses (as seen on dual-stack sockets) into plain IPv4.
pub fn unmap(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

pub fn map(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        SocketAddr::V6(_) => addr,
    }
}

pub fn to_v6(ip: IpAddr) -> Ipv6Addr {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(header: Header) {
        let mut buf = [0; MAX_LEN + 3];
        header.write(&mut buf[..header.len()]);
        assert_eq!(Header::len_from_prefix(&buf), Some(header.len()));
        assert_eq!(Header::read(&buf), Some((header, header.len())));
        assert_eq!(Header::read(&buf[..header.len() - 1]), None);
    }

    #[test]
    fn round_trips_both_families() {
        round_trip(Header::new(
            7,
            service_key("gmod"),
            "203.0.113.9:40000".parse().unwrap(),
            "198.51.100.1:27015".parse().unwrap(),
        ));
        round_trip(Header::new(
            65535,
            u32::MAX,
            "[2001:db8::9]:40000".parse().unwrap(),
            "[2001:db8::1]:27015".parse().unwrap(),
        ));
    }

    #[test]
    fn unmaps_dual_stack_addresses() {
        let header = Header::new(
            0,
            1,
            "[::ffff:203.0.113.9]:40000".parse().unwrap(),
            "[::ffff:198.51.100.1]:25565".parse().unwrap(),
        );
        assert_eq!(header.client, "203.0.113.9:40000".parse().unwrap());
        assert_eq!(header.len(), 20);
    }

    #[test]
    fn maps_mixed_families_to_v6() {
        let header = Header::new(
            0,
            1,
            "203.0.113.9:40000".parse().unwrap(),
            "[2001:db8::1]:25565".parse().unwrap(),
        );
        assert_eq!(header.client, "[::ffff:203.0.113.9]:40000".parse().unwrap());
        assert_eq!(header.len(), MAX_LEN);
    }

    #[test]
    fn iterates_packed_records() {
        let first = Header::new(
            1,
            2,
            "203.0.113.9:1".parse().unwrap(),
            "198.51.100.1:2".parse().unwrap(),
        );
        let second = Header::new(
            3,
            4,
            "[2001:db8::9]:5".parse().unwrap(),
            "[2001:db8::1]:6".parse().unwrap(),
        );
        let mut datagram = Vec::new();
        for (header, payload) in [(first, &b"abc"[..]), (second, b""), (first, b"z")] {
            let mut buf = [0; MAX_LEN];
            header.write(&mut buf[..header.len()]);
            datagram.extend_from_slice(&buf[..header.len()]);
            datagram.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            datagram.extend_from_slice(payload);
        }
        let parsed: Vec<_> = records(&datagram).collect();
        assert_eq!(parsed, [(first, &b"abc"[..]), (second, b""), (first, b"z")]);
        let truncated: Vec<_> = records(&datagram[..datagram.len() - 1]).collect();
        assert_eq!(truncated.len(), 2);
    }

    #[test]
    fn rejects_unknown_versions() {
        assert_eq!(Header::len_from_prefix(&[2, 4, 0, 0, 0, 0, 0, 0]), None);
        assert_eq!(Header::len_from_prefix(&[1, 5, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn service_key_is_fnv1a() {
        assert_eq!(service_key(""), 0x811c_9dc5);
        assert_eq!(service_key("a"), 0xe40c_292c);
    }
}
