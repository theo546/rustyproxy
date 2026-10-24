//! PROXY protocol headers sent to upstreams, see
//! <https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt>.

use std::net::{IpAddr, SocketAddr};

use crate::config::{ProxyVersion, Transport};
use crate::proto::to_v6;

const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The longest v2 header: IPv6 addresses, and no TLVs.
pub const V2_MAX_LEN: usize = 52;

/// `client` and `local` share an address family, as [`crate::proto::Header`] guarantees.
pub fn header(
    version: ProxyVersion,
    client: SocketAddr,
    local: SocketAddr,
    transport: Transport,
) -> Vec<u8> {
    match version {
        ProxyVersion::V1 => {
            let family = if client.is_ipv4() { "TCP4" } else { "TCP6" };
            format!(
                "PROXY {family} {} {} {} {}\r\n",
                client.ip(),
                local.ip(),
                client.port(),
                local.port()
            )
            .into_bytes()
        }
        ProxyVersion::V2 => {
            let transport = match transport {
                Transport::Tcp => 0x01,
                Transport::Udp => 0x02,
            };
            let mut out = Vec::with_capacity(V2_MAX_LEN);
            out.extend_from_slice(&SIGNATURE);
            out.push(0x21);
            if let (IpAddr::V4(src), IpAddr::V4(dst)) = (client.ip(), local.ip()) {
                out.push(0x10 | transport);
                out.extend_from_slice(&12u16.to_be_bytes());
                out.extend_from_slice(&src.octets());
                out.extend_from_slice(&dst.octets());
            } else {
                out.push(0x20 | transport);
                out.extend_from_slice(&36u16.to_be_bytes());
                out.extend_from_slice(&to_v6(client.ip()).octets());
                out.extend_from_slice(&to_v6(local.ip()).octets());
            }
            out.extend_from_slice(&client.port().to_be_bytes());
            out.extend_from_slice(&local.port().to_be_bytes());
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_tcp4() {
        let header = header(
            ProxyVersion::V1,
            "203.0.113.9:40000".parse().unwrap(),
            "198.51.100.1:25565".parse().unwrap(),
            Transport::Tcp,
        );
        assert_eq!(
            header,
            b"PROXY TCP4 203.0.113.9 198.51.100.1 40000 25565\r\n"
        );
    }

    #[test]
    fn v1_tcp6() {
        let header = header(
            ProxyVersion::V1,
            "[2001:db8::9]:40000".parse().unwrap(),
            "[2001:db8::1]:25565".parse().unwrap(),
            Transport::Tcp,
        );
        assert_eq!(
            header,
            b"PROXY TCP6 2001:db8::9 2001:db8::1 40000 25565\r\n"
        );
    }

    #[test]
    fn v2_udp4() {
        let header = header(
            ProxyVersion::V2,
            "203.0.113.9:40000".parse().unwrap(),
            "198.51.100.1:27015".parse().unwrap(),
            Transport::Udp,
        );
        let mut expected = SIGNATURE.to_vec();
        expected.extend_from_slice(&[0x21, 0x12, 0, 12, 203, 0, 113, 9, 198, 51, 100, 1]);
        expected.extend_from_slice(&[0x9c, 0x40, 0x69, 0x87]);
        assert_eq!(header, expected);
    }

    #[test]
    fn v2_tcp6() {
        let header = header(
            ProxyVersion::V2,
            "[2001:db8::9]:40000".parse().unwrap(),
            "[2001:db8::1]:25565".parse().unwrap(),
            Transport::Tcp,
        );
        assert_eq!(header.len(), V2_MAX_LEN);
        assert_eq!(&header[12..16], &[0x21, 0x21, 0, 36]);
        assert_eq!(
            header[16..32],
            "2001:db8::9"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
        assert_eq!(&header[48..], &[0x9c, 0x40, 0x63, 0xdd]);
    }
}
