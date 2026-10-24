//! The Ethernet frames of UDP datagrams, as AF_XDP hands them over and takes them.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const ETHERNET: usize = 14;
const IPV4: usize = 20;
const IPV6: usize = 40;
const UDP: usize = 8;
const ETHERTYPE_IPV4: [u8; 2] = [0x08, 0x00];
const ETHERTYPE_IPV6: [u8; 2] = [0x86, 0xdd];
const PROTOCOL_UDP: u8 = 17;

/// A UDP datagram received in an Ethernet frame.
pub struct Datagram<'a> {
    /// Where the frame came from: the next hop back to `source`.
    pub peer: [u8; 6],
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: &'a [u8],
}

/// The datagram `frame` carries, as the kernel would have taken it: `None` for a
/// frame that holds no UDP datagram whole, or with a wrong checksum. Senders on the
/// same host leave the UDP checksum for the device to finish, which the kernel
/// trusts, and so does this.
pub fn parse(frame: &[u8]) -> Option<Datagram<'_>> {
    let (ethernet, packet) = frame.split_first_chunk::<ETHERNET>()?;
    let peer = ethernet[6..12].try_into().ok()?;
    // Of the pseudo header first: addresses, protocol and length.
    let mut sum = Sum::default();
    let (source, destination, udp): (IpAddr, IpAddr, &[u8]) = match [ethernet[12], ethernet[13]] {
        ETHERTYPE_IPV4 => {
            let (ip, rest) = packet.split_first_chunk::<IPV4>()?;
            let mut header = Sum::default();
            header.add(ip);
            if ip[0] != 0x45 || ip[9] != PROTOCOL_UDP || header.finish() != 0 {
                return None;
            }
            let len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
            let udp = rest.get(..len.checked_sub(IPV4)?)?;
            sum.add(&ip[12..20]);
            sum.add(&[0, PROTOCOL_UDP]);
            sum.add(udp.get(4..6)?);
            let address = |at: usize| Ipv4Addr::new(ip[at], ip[at + 1], ip[at + 2], ip[at + 3]);
            (address(12).into(), address(16).into(), udp)
        }
        ETHERTYPE_IPV6 => {
            let (ip, rest) = packet.split_first_chunk::<IPV6>()?;
            if ip[6] != PROTOCOL_UDP {
                return None;
            }
            let len = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
            let udp = rest.get(..len)?;
            sum.add(&ip[8..40]);
            sum.add(&[0, PROTOCOL_UDP]);
            sum.add(udp.get(4..6)?);
            let address =
                |at: usize| Some(Ipv6Addr::from(<[u8; 16]>::try_from(&ip[at..at + 16]).ok()?));
            (address(8)?.into(), address(24)?.into(), udp)
        }
        _ => return None,
    };
    let (header, _) = udp.split_first_chunk::<UDP>()?;
    let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
    let payload = udp.get(UDP..len)?;
    let checksum = u16::from_be_bytes([header[6], header[7]]);
    // Optional over IPv4, where 0 means none.
    if source.is_ipv6() || checksum != 0 {
        let partial = !sum.finish();
        sum.add(&udp[..len]);
        // One's complement has two zeros.
        let unfinished = checksum == partial
            || [checksum, partial] == [0, 0xffff]
            || [checksum, partial] == [0xffff, 0];
        if sum.finish() != 0 && !unfinished {
            return None;
        }
    }
    let port = |at: usize| u16::from_be_bytes([header[at], header[at + 1]]);
    Some(Datagram {
        peer,
        source: SocketAddr::new(source, port(0)),
        destination: SocketAddr::new(destination, port(2)),
        payload,
    })
}

/// Writes the frame of a datagram from `source` to `destination`, which share an
/// address family, into `frame` and returns its length; `None` if it does not fit.
/// `macs` are the frame's destination and source.
pub fn build(
    frame: &mut [u8],
    macs: [[u8; 6]; 2],
    source: SocketAddr,
    destination: SocketAddr,
    payload: &[u8],
) -> Option<usize> {
    let ip_len = if source.is_ipv4() { IPV4 } else { IPV6 };
    let total = ETHERNET + ip_len + UDP + payload.len();
    let frame = frame.get_mut(..total)?;
    let udp_len = u16::try_from(UDP + payload.len()).ok()?;
    let (ethernet, packet) = frame.split_at_mut(ETHERNET);
    ethernet[..6].copy_from_slice(&macs[0]);
    ethernet[6..12].copy_from_slice(&macs[1]);
    let (ip, rest) = packet.split_at_mut(ip_len);
    let (udp, data) = rest.split_at_mut(UDP);
    let mut sum = Sum::default();
    match (source.ip(), destination.ip()) {
        (IpAddr::V4(from), IpAddr::V4(to)) => {
            ethernet[12..].copy_from_slice(&ETHERTYPE_IPV4);
            ip[..12].copy_from_slice(&[0x45, 0, 0, 0, 0, 0, 0x40, 0, 64, PROTOCOL_UDP, 0, 0]);
            ip[2..4].copy_from_slice(&(udp_len + IPV4 as u16).to_be_bytes());
            ip[12..16].copy_from_slice(&from.octets());
            ip[16..20].copy_from_slice(&to.octets());
            let mut header = Sum::default();
            header.add(ip);
            ip[10..12].copy_from_slice(&header.finish().to_be_bytes());
            sum.add(&ip[12..20]);
        }
        (IpAddr::V6(from), IpAddr::V6(to)) => {
            ethernet[12..].copy_from_slice(&ETHERTYPE_IPV6);
            ip[..8].copy_from_slice(&[0x60, 0, 0, 0, 0, 0, PROTOCOL_UDP, 64]);
            ip[4..6].copy_from_slice(&udp_len.to_be_bytes());
            ip[8..24].copy_from_slice(&from.octets());
            ip[24..40].copy_from_slice(&to.octets());
            sum.add(&ip[8..40]);
        }
        _ => return None,
    }
    udp[..2].copy_from_slice(&source.port().to_be_bytes());
    udp[2..4].copy_from_slice(&destination.port().to_be_bytes());
    udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
    udp[6..].fill(0);
    data.copy_from_slice(payload);
    sum.add(&[0, PROTOCOL_UDP]);
    sum.add(&udp_len.to_be_bytes());
    sum.add(udp);
    sum.add(data);
    // 0 would mean no checksum.
    let checksum = match sum.finish() {
        0 => 0xffff,
        checksum => checksum,
    };
    udp[6..].copy_from_slice(&checksum.to_be_bytes());
    Some(total)
}

/// The Internet checksum (RFC 1071), of parts that each start at an even offset.
#[derive(Clone, Copy, Default)]
struct Sum(u64);

impl Sum {
    fn add(&mut self, data: &[u8]) {
        let (words, rest) = data.as_chunks::<4>();
        for &word in words {
            self.0 += u64::from(u32::from_be_bytes(word));
        }
        let mut last = [0; 4];
        last[..rest.len()].copy_from_slice(rest);
        self.0 += u64::from(u32::from_be_bytes(last));
    }

    /// The checksum to send; 0 for data that holds a correct one.
    fn finish(self) -> u16 {
        let mut sum = self.0;
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MACS: [[u8; 6]; 2] = [[2, 0, 0, 0, 0, 2], [2, 0, 0, 0, 0, 1]];

    /// "hello-v" from port 41000 to 27015, as Linux 7.3 sent it over a veth pair
    /// without checksum offload, between two network namespaces (`tcpdump -xx`).
    const LINUX: [(&str, &str, &str); 2] = [
        (
            "192.0.2.1:41000",
            "192.0.2.2:27015",
            "020000000002020000000001080045000023 9eec 4000401117da c0000201c0000202\
             a0286987000fb81c 68656c6c6f2d76",
        ),
        (
            "[2001:db8::1]:41000",
            "[2001:db8::2]:27015",
            "02000000000202000000000186dd 6001eed1 000f1140\
             20010db8000000000000000000000001 20010db8000000000000000000000002\
             a0286987000fe0ab 68656c6c6f2d76",
        ),
    ];

    fn hex(text: &str) -> Vec<u8> {
        let digits: Vec<u8> = text.bytes().filter(u8::is_ascii_hexdigit).collect();
        (digits.chunks(2))
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn reads_what_linux_sends() {
        for (source, destination, frame) in LINUX {
            let frame = hex(frame);
            let datagram = parse(&frame).unwrap();
            assert_eq!(datagram.peer, MACS[1]);
            assert_eq!(datagram.source, source.parse().unwrap());
            assert_eq!(datagram.destination, destination.parse().unwrap());
            assert_eq!(datagram.payload, b"hello-v");
        }
    }

    /// The same frames, but for what Linux varies from one datagram to the next: the
    /// IPv4 identification, with the header checksum, and the IPv6 flow label.
    #[test]
    fn writes_what_linux_sends() {
        for (source, destination, linux) in LINUX {
            let mut linux = hex(linux);
            if source.starts_with('[') {
                linux[15..18].fill(0);
            } else {
                linux[18..20].fill(0);
                linux[24..26].fill(0);
                let mut header = Sum::default();
                header.add(&linux[14..34]);
                linux[24..26].copy_from_slice(&header.finish().to_be_bytes());
            }
            let mut frame = [0; 100];
            let (source, destination) = (source.parse().unwrap(), destination.parse().unwrap());
            let len = build(&mut frame, MACS, source, destination, b"hello-v").unwrap();
            assert_eq!(&frame[..len], linux);
        }
    }

    #[test]
    fn round_trips_both_families_and_any_length() {
        for (source, destination) in [
            ("203.0.113.9:40000", "198.51.100.1:27015"),
            ("[2001:db8::9]:40000", "[2001:db8::1]:27015"),
        ] {
            let (source, destination) = (source.parse().unwrap(), destination.parse().unwrap());
            for len in [0, 1, 2, 3, 300, 1401] {
                let payload: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
                // Ethernet pads short frames: the lengths inside are what count.
                let mut frame = [0xa5; 1500];
                let n = build(&mut frame, MACS, source, destination, &payload).unwrap();
                let datagram = parse(&frame[..n.max(60)]).unwrap();
                assert_eq!(datagram.peer, MACS[1]);
                assert_eq!(
                    (datagram.source, datagram.destination),
                    (source, destination)
                );
                assert_eq!(datagram.payload, payload);
                // A bit flipped anywhere a checksum covers: rejected. The IPv6 header
                // has none of its own. Short frames only, which Miri checks in seconds.
                let covered = if source.is_ipv4() {
                    ETHERNET
                } else {
                    ETHERNET + 8
                };
                for at in (covered..n).filter(|_| len <= 300) {
                    frame[at] ^= 0x10;
                    assert!(parse(&frame[..n]).is_none(), "byte {at} of {len}");
                    frame[at] ^= 0x10;
                }
            }
        }
    }

    /// As sent over a veth pair with checksum offload: only the pseudo header summed.
    #[test]
    fn trusts_checksums_left_to_the_device() {
        let mut frame = hex(LINUX[0].2);
        let mut pseudo = Sum::default();
        pseudo.add(&frame[26..34]);
        pseudo.add(&[0, PROTOCOL_UDP]);
        pseudo.add(&frame[38..40]);
        frame[40..42].copy_from_slice(&(!pseudo.finish()).to_be_bytes());
        assert!(parse(&frame).is_some());
        frame[41] ^= 1;
        assert!(parse(&frame).is_none());
    }

    /// IP and UDP lengths that lie, with a header checksum that holds, as anyone can
    /// send, in frames padded as Ethernet does and cut anywhere: never a panic.
    #[test]
    fn survives_lengths_that_lie() {
        for (_, _, frame) in LINUX {
            let original = hex(frame);
            let v4 = original[12..14] == ETHERTYPE_IPV4;
            for at in if v4 { [16, 38] } else { [18, 58] } {
                for len in [0, 1, 7, 8, 20, 24, 25, 26, 27, 28, 40, 47, 48, 0xffff] {
                    let mut frame = original.clone();
                    frame[at..at + 2].copy_from_slice(&u16::to_be_bytes(len));
                    if v4 {
                        frame[24..26].fill(0);
                        let mut header = Sum::default();
                        header.add(&frame[14..34]);
                        frame[24..26].copy_from_slice(&header.finish().to_be_bytes());
                    }
                    frame.resize(frame.len().max(60), 0);
                    for end in 0..=frame.len() {
                        let _ = parse(&frame[..end]);
                    }
                }
            }
        }
    }

    #[test]
    fn fits_or_says_so() {
        let source = "203.0.113.9:40000".parse().unwrap();
        let destination = "198.51.100.1:27015".parse().unwrap();
        let mut frame = [0; 100];
        assert_eq!(
            build(&mut frame, MACS, source, destination, &[1; 58]),
            Some(100)
        );
        assert_eq!(build(&mut frame, MACS, source, destination, &[1; 59]), None);
    }
}
