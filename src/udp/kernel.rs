//! A stand-in for the kernel under Miri, which cannot make system calls: `recvmmsg`
//! and `sendmmsg` read and write through message headers the way Linux does, so that
//! Miri checks every pointer the parent module hands over.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::RawFd;
use std::{mem, ptr, slice};

use libc::{c_int, c_uint};

use super::{read_sockaddr, write_sockaddr};

/// A datagram waiting to be received.
pub struct Incoming {
    pub payload: Vec<u8>,
    pub source: SocketAddr,
    /// Reported in `IP_PKTINFO` or `IPV6_PKTINFO`.
    pub destination: Option<IpAddr>,
    /// For a run GRO coalesced, the size of its datagrams.
    pub gro: Option<c_int>,
}

/// A message sent, as the datagrams it became.
#[derive(Debug, PartialEq)]
pub struct Sent {
    pub to: Option<SocketAddr>,
    pub source: Option<IpAddr>,
    /// Whether `UDP_SEGMENT` cut it.
    pub gso: bool,
    pub datagrams: Vec<Vec<u8>>,
}

thread_local! {
    pub static INCOMING: RefCell<VecDeque<Incoming>> = RefCell::default();
    pub static SENT: RefCell<Vec<Sent>> = RefCell::default();
    /// The error of messages carrying `UDP_SEGMENT`, if they are refused.
    pub static REFUSE_GSO: Cell<Option<c_int>> = const { Cell::new(None) };
}

/// Delivers queued datagrams, each scattered over its message's iovecs, with its name
/// and control messages as far as their buffers reach.
///
/// # Safety
/// The `vlen` messages must point at buffers of the lengths they advertise.
pub unsafe fn recvmmsg(
    _fd: c_int,
    msgs: *mut libc::mmsghdr,
    vlen: c_uint,
    _flags: c_int,
    _timeout: *mut libc::timespec,
) -> c_int {
    let mut filled = 0;
    while filled < vlen as usize {
        let Some(datagram) = INCOMING.with_borrow_mut(VecDeque::pop_front) else {
            break;
        };
        // SAFETY: guaranteed by the caller.
        unsafe { deliver(&mut *msgs.add(filled), &datagram) };
        filled += 1;
    }
    if filled == 0 {
        // SAFETY: errno is this thread's.
        unsafe { *libc::__errno_location() = libc::EAGAIN };
        return -1;
    }
    filled as c_int
}

/// # Safety
/// The message must point at buffers of the lengths it advertises.
unsafe fn deliver(msg: &mut libc::mmsghdr, datagram: &Incoming) {
    let hdr = &mut msg.msg_hdr;
    let payload = &datagram.payload[..];
    let mut copied = 0;
    // SAFETY: guaranteed by the caller.
    unsafe {
        for v in 0..hdr.msg_iovlen {
            let iov = ptr::read(hdr.msg_iov.add(v));
            let n = iov.iov_len.min(payload.len() - copied);
            ptr::copy_nonoverlapping(payload[copied..].as_ptr(), iov.iov_base.cast(), n);
            copied += n;
        }
        let mut name = mem::zeroed::<libc::sockaddr_in6>();
        let len = write_sockaddr(&mut name, datagram.source, datagram.source.is_ipv6());
        let room = len.min(hdr.msg_namelen) as usize;
        ptr::copy_nonoverlapping(ptr::from_ref(&name).cast::<u8>(), hdr.msg_name.cast(), room);
        hdr.msg_namelen = len;
    }
    hdr.msg_flags = if copied < payload.len() {
        libc::MSG_TRUNC
    } else {
        0
    };
    let mut used = 0;
    match datagram.destination {
        Some(IpAddr::V4(ip)) => {
            let info = libc::in_pktinfo {
                ipi_ifindex: 1,
                ipi_spec_dst: libc::in_addr { s_addr: 0 },
                ipi_addr: libc::in_addr {
                    s_addr: u32::from(ip).to_be(),
                },
            };
            put(hdr, &mut used, libc::IPPROTO_IP, libc::IP_PKTINFO, info);
        }
        Some(IpAddr::V6(ip)) => {
            let info = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: ip.octets(),
                },
                ipi6_ifindex: 1,
            };
            put(hdr, &mut used, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info);
        }
        None => {}
    }
    if let Some(size) = datagram.gro {
        put(hdr, &mut used, libc::SOL_UDP, libc::UDP_GRO, size);
    }
    hdr.msg_controllen = used;
    msg.msg_len = copied as c_uint;
}

/// Appends a control message if it fits, as the kernel's `put_cmsg` does.
fn put<T>(hdr: &mut libc::msghdr, used: &mut usize, level: c_int, ty: c_int, data: T) {
    // SAFETY: CMSG_SPACE only does arithmetic, and the message stays within the
    // control buffer, which the caller of `recvmmsg` vouches for.
    unsafe {
        let space = libc::CMSG_SPACE(size_of::<T>() as _) as usize;
        if *used + space > hdr.msg_controllen {
            hdr.msg_flags |= libc::MSG_CTRUNC;
            return;
        }
        let cmsg = hdr
            .msg_control
            .cast::<u8>()
            .add(*used)
            .cast::<libc::cmsghdr>();
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<T>() as _) as _;
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = ty;
        ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast(), data);
        *used += space;
    }
}

/// Sends `msgs`, each cut into datagrams by its `UDP_SEGMENT` size if it has one.
///
/// # Safety
/// Every message must point at buffers of the lengths it advertises.
pub unsafe fn sendmmsg(_fd: RawFd, msgs: &mut [libc::mmsghdr]) -> libc::c_long {
    for (k, msg) in msgs.iter_mut().enumerate() {
        // SAFETY: guaranteed by the caller.
        match unsafe { send(&msg.msg_hdr) } {
            Ok(sent) => {
                msg.msg_len = sent.datagrams.iter().map(Vec::len).sum::<usize>() as c_uint;
                SENT.with_borrow_mut(|all| all.push(sent));
            }
            // As in Linux: what went is reported, the error waits for the next call.
            Err(_) if k > 0 => return k as libc::c_long,
            Err(errno) => {
                // SAFETY: errno is this thread's.
                unsafe { *libc::__errno_location() = errno };
                return -1;
            }
        }
    }
    msgs.len() as libc::c_long
}

/// Reads the message's name, control messages and every byte of its iovecs.
///
/// # Safety
/// The message must point at buffers of the lengths it advertises.
unsafe fn send(hdr: &libc::msghdr) -> Result<Sent, c_int> {
    // SAFETY: guaranteed by the caller.
    unsafe {
        let mut name = mem::zeroed::<libc::sockaddr_in6>();
        let len = (hdr.msg_namelen as usize).min(size_of_val(&name));
        ptr::copy_nonoverlapping(
            hdr.msg_name.cast(),
            ptr::from_mut(&mut name).cast::<u8>(),
            len,
        );
        let to = (len > 0).then(|| read_sockaddr(&name)).flatten();
        let (mut segment, mut source) = (None, None);
        let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
        while !cmsg.is_null() {
            let end = cmsg.byte_offset_from(hdr.msg_control) as usize + (*cmsg).cmsg_len;
            if end > hdr.msg_controllen {
                return Err(libc::EINVAL);
            }
            match ((*cmsg).cmsg_level, (*cmsg).cmsg_type) {
                (libc::SOL_UDP, libc::UDP_SEGMENT) => segment = Some(data::<u16>(cmsg)?),
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = data::<libc::in_pktinfo>(cmsg)?;
                    source = Some(Ipv4Addr::from(u32::from_be(info.ipi_spec_dst.s_addr)).into());
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = data::<libc::in6_pktinfo>(cmsg)?;
                    source = Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).into());
                }
                _ => return Err(libc::EINVAL),
            }
            cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
        }
        let mut payload = Vec::new();
        for v in 0..hdr.msg_iovlen {
            let iov = ptr::read(hdr.msg_iov.add(v));
            if iov.iov_len > 0 {
                payload.extend_from_slice(slice::from_raw_parts(iov.iov_base.cast(), iov.iov_len));
            }
        }
        if payload.len() > 65_507 {
            return Err(libc::EMSGSIZE);
        }
        if segment.is_some()
            && let Some(errno) = REFUSE_GSO.get()
        {
            return Err(errno);
        }
        let datagrams = match segment {
            // UDP_MAX_SEGMENTS.
            Some(size) if payload.len().div_ceil(usize::from(size)) > 64 => {
                return Err(libc::EINVAL);
            }
            Some(size) => payload
                .chunks(usize::from(size))
                .map(<[u8]>::to_vec)
                .collect(),
            None => vec![payload],
        };
        Ok(Sent {
            to,
            source,
            gso: segment.is_some(),
            datagrams,
        })
    }
}

/// The data of a control message, which must be exactly a `T`, as Linux requires.
///
/// # Safety
/// `cmsg` must lie within the control buffer.
unsafe fn data<T>(cmsg: *const libc::cmsghdr) -> Result<T, c_int> {
    // SAFETY: guaranteed by the caller, and the length is checked before reading.
    unsafe {
        if (*cmsg).cmsg_len != libc::CMSG_LEN(size_of::<T>() as _) as usize {
            return Err(libc::EINVAL);
        }
        Ok(ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::udp::{Dest, Packer, RecvBatch, SendBuf};

    fn record(header: &[u8], payload: &[u8]) -> Vec<u8> {
        [header, &(payload.len() as u16).to_be_bytes(), payload].concat()
    }

    /// Records to one destination fill datagrams of one size, sent as one GSO message;
    /// another destination's shorter last datagram ends its run.
    #[test]
    fn packer_sends_runs_as_one_message() {
        let (a, b) = ("10.0.0.1:1".parse().unwrap(), "10.0.0.2:2".parse().unwrap());
        let mut packer = Packer::new(false);
        // Two 30-byte records per datagram.
        packer.limits.extend([(a, 64), (b, 64)]);
        let records: Vec<_> = (0..9u8).map(|k| record(&[7; 8], &[k; 20])).collect();
        for (k, record) in records.iter().enumerate() {
            packer.push(0, if k < 6 { a } else { b }, &[7; 8], &record[10..]);
        }
        packer.flush(0);
        let pair = |k: usize| [&records[k][..], &records[k + 1]].concat();
        assert_eq!(
            SENT.take(),
            [
                Sent {
                    to: Some(a),
                    source: None,
                    gso: true,
                    datagrams: vec![pair(0), pair(2), pair(4)],
                },
                Sent {
                    to: Some(b),
                    source: None,
                    gso: true,
                    datagrams: vec![pair(6), records[8].clone()],
                },
            ]
        );
    }

    /// A refused GSO message goes again as separate datagrams; after EIO, which
    /// devices without checksum offload return, GSO is no longer tried.
    #[test]
    fn falls_back_when_gso_is_refused() {
        let a = "10.0.0.1:1".parse().unwrap();
        let mut packer = Packer::new(false);
        packer.limits.insert(a, 64);
        let mut send = |refuse| {
            REFUSE_GSO.set(refuse);
            for k in 0..4u8 {
                packer.push(0, a, &[7; 8], &[k; 20]);
            }
            packer.flush(0);
            REFUSE_GSO.set(None);
            SENT.take().iter().map(|sent| sent.gso).collect::<Vec<_>>()
        };
        assert_eq!(send(Some(libc::EINVAL)), [false, false]);
        assert_eq!(send(None), [true]);
        assert_eq!(send(Some(libc::EIO)), [false, false]);
        assert_eq!(send(None), [false, false]);
    }

    /// Runs of a batch carry the prefix and the source address, over IPv4 and IPv6;
    /// on a connected socket, neither name nor control message.
    #[test]
    fn send_batch_runs_carry_prefix_and_source() {
        let mut sends = SendBuf::new();
        let prefixed = |payload: &[u8]| [&[9; 4][..], payload].concat();
        let payloads = [[1; 16], [2; 16], [3; 16]];
        let short = [4; 10];
        for (to, other, source, v6) in [
            ("10.0.0.1:1", "10.0.0.2:2", "192.0.2.1", false),
            ("[2001:db8::1]:1", "10.0.0.2:2", "2001:db8::2", true),
        ] {
            let (to, other) = (to.parse().unwrap(), other.parse().unwrap());
            let source = source.parse().unwrap();
            let dest = |addr| {
                Some(Dest {
                    addr,
                    source: Some(source),
                    v6,
                })
            };
            let mut out = sends.batch();
            for payload in &payloads {
                out.push(payload, dest(to));
            }
            out.push(&short, dest(to));
            out.push(&payloads[0], dest(other));
            assert!(out.flush(0, &[9; 4]).is_none());
            let mut run: Vec<_> = payloads.iter().map(|p| prefixed(p)).collect();
            run.push(prefixed(&short));
            let other = if v6 { crate::proto::map(other) } else { other };
            assert_eq!(
                SENT.take(),
                [
                    Sent {
                        to: Some(if v6 { crate::proto::map(to) } else { to }),
                        source: Some(source),
                        gso: true,
                        datagrams: run,
                    },
                    Sent {
                        to: Some(other),
                        source: Some(source),
                        gso: false,
                        datagrams: vec![prefixed(&payloads[0])],
                    },
                ]
            );
        }
        let mut out = sends.batch();
        for payload in &payloads {
            out.push(payload, None);
        }
        assert!(out.flush(0, &[]).is_none());
        assert_eq!(
            SENT.take(),
            [Sent {
                to: None,
                source: None,
                gso: true,
                datagrams: payloads.iter().map(|p| p.to_vec()).collect(),
            }]
        );
    }

    /// A run GRO coalesced comes out as its datagrams, an empty datagram as itself,
    /// each with its source and destination; twice, as headers are reset between calls.
    #[test]
    fn receives_runs_coalesced_by_gro() {
        let mut batch = RecvBatch::new();
        let (v4, v6): (IpAddr, IpAddr) =
            ("192.0.2.1".parse().unwrap(), "2001:db8::1".parse().unwrap());
        for round in 0..2u8 {
            let incoming = [
                Incoming {
                    payload: (0..25).map(|i| i + round).collect(),
                    source: "10.0.0.9:7".parse().unwrap(),
                    destination: Some(v4),
                    gro: Some(10),
                },
                Incoming {
                    payload: Vec::new(),
                    source: "[2001:db8::9]:7".parse().unwrap(),
                    destination: Some(v6),
                    gro: None,
                },
                Incoming {
                    payload: vec![round; 8],
                    source: "10.0.0.8:8".parse().unwrap(),
                    destination: None,
                    gro: None,
                },
            ];
            let expected: Vec<_> = incoming
                .iter()
                .map(|datagram| (datagram.source, datagram.destination))
                .collect();
            INCOMING.with_borrow_mut(|queue| queue.extend(incoming));
            assert_eq!(batch.recv(0).unwrap(), 3);
            let first: Vec<u8> = (0..25).map(|i| i + round).collect();
            assert!(batch.datagrams(0).eq(first.chunks(10)));
            assert!(batch.datagrams(1).eq([&[] as &[u8]]));
            assert!(batch.datagrams(2).eq([&[round; 8][..]]));
            for (i, (source, destination)) in expected.into_iter().enumerate() {
                assert_eq!(batch.source(i), Some(source));
                assert_eq!(batch.destination(i), destination);
            }
        }
        let error = batch.recv(0).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }
}
