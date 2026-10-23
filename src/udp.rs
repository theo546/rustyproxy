//! Batched datagram I/O: `recvmmsg(2)`, `sendmmsg(2)` and an `epoll(7)` wrapper.
//!
//! Small game datagrams are packed into tunnel datagrams up to the path MTU by
//! [`Packer`]: WireGuard and phantun pay per packet, not per byte. Packing only uses
//! what one receive call returned, so it never delays anything.
//!
//! Message headers point into buffers, which never move. Under Rust's aliasing
//! rules, writing a buffer through a reference invalidates older pointers into it:
//! receive buffers, which only the kernel writes, are pointed to once, from
//! `Vec::as_mut_ptr`; send buffers, written between calls, right before each call.

use std::collections::HashMap;
use std::io;
use std::mem::{take, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::time::Instant;

use libc::c_int;

use crate::{net, proto};

const BATCH: usize = 64;
const SLOT: usize = 1 << 16;
// SAFETY: CMSG_SPACE only does arithmetic.
const CONTROL: usize = unsafe { libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as _) } as usize;
const SEND_CAPACITY: usize = 1024;
const EVENTS: usize = 64;
const DRAIN_ROUNDS: usize = 4;

/// Room for one `IP_PKTINFO` or `IPV6_PKTINFO` control message.
#[repr(C, align(8))]
struct Control([u8; CONTROL]);

/// All-zero values of the C structs below are valid.
fn zeroed_vec<T>(len: usize) -> Vec<T> {
    // SAFETY: only called with plain C structs, for which all-zero is valid.
    (0..len).map(|_| unsafe { zeroed() }).collect()
}

pub struct Epoll(OwnedFd);

impl Epoll {
    pub fn new() -> io::Result<Self> {
        // SAFETY: plain syscall; a non-negative result is a descriptor we own.
        let fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just created and is owned by nobody else.
        Ok(Self(unsafe { OwnedFd::from_raw_fd(fd) }))
    }

    pub fn add(&self, fd: RawFd, token: u64) -> io::Result<()> {
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: token,
        };
        // SAFETY: `event` is valid for the duration of the call.
        let ret =
            unsafe { libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &raw mut event) };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn delete(&self, fd: RawFd) {
        // SAFETY: a null event is allowed for EPOLL_CTL_DEL.
        unsafe { libc::epoll_ctl(self.0.as_raw_fd(), libc::EPOLL_CTL_DEL, fd, ptr::null_mut()) };
    }

    /// Calls `ready` with the token of every ready descriptor: waits for the first
    /// ones, then only picks up what became ready meanwhile, for a few rounds. Under
    /// load this lets more datagrams share one packing pass, without ever waiting for
    /// them.
    pub fn drain(&self, mut ready: impl FnMut(u64)) -> io::Result<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        let mut timeout = -1;
        for _ in 0..DRAIN_ROUNDS {
            // SAFETY: `events` has room for the advertised number of entries.
            let n = unsafe {
                libc::epoll_wait(
                    self.0.as_raw_fd(),
                    events.as_mut_ptr(),
                    EVENTS as c_int,
                    timeout,
                )
            };
            match usize::try_from(n) {
                Ok(0) => break,
                Ok(n) => events[..n].iter().for_each(|event| ready(event.u64)),
                Err(_) => {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        break;
                    }
                    return Err(error);
                }
            }
            timeout = 0;
        }
        Ok(())
    }
}

pub struct RecvBatch {
    data: Vec<u8>,
    msgs: Vec<libc::mmsghdr>,
    iovs: Vec<libc::iovec>,
    names: Vec<libc::sockaddr_in6>,
    controls: Vec<Control>,
    /// Messages filled by the last call.
    filled: usize,
}

impl RecvBatch {
    pub fn new() -> Self {
        let mut batch = Self {
            data: vec![0; BATCH * SLOT],
            msgs: zeroed_vec(BATCH),
            iovs: zeroed_vec(BATCH),
            names: zeroed_vec(BATCH),
            controls: zeroed_vec(BATCH),
            filled: BATCH,
        };
        let (data, iovs) = (batch.data.as_mut_ptr(), batch.iovs.as_mut_ptr());
        let (names, controls) = (batch.names.as_mut_ptr(), batch.controls.as_mut_ptr());
        for (i, msg) in batch.msgs.iter_mut().enumerate() {
            let hdr = &mut msg.msg_hdr;
            // SAFETY: `i` is within every buffer.
            unsafe {
                iovs.add(i).write(libc::iovec {
                    iov_base: data.add(i * SLOT).cast(),
                    iov_len: SLOT,
                });
                hdr.msg_iov = iovs.add(i);
                hdr.msg_name = names.add(i).cast();
                hdr.msg_control = controls.add(i).cast();
            }
            hdr.msg_iovlen = 1;
        }
        batch
    }

    /// Receives up to [`BATCH`] datagrams. With `wait`, blocks until the first one
    /// arrives (or the socket's receive timeout expires).
    pub fn recv(&mut self, fd: RawFd, wait: bool) -> io::Result<usize> {
        for msg in &mut self.msgs[..self.filled] {
            msg.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in6>() as _;
            msg.msg_hdr.msg_controllen = CONTROL as _;
        }
        let flags = if wait {
            libc::MSG_WAITFORONE
        } else {
            libc::MSG_DONTWAIT
        };
        // SAFETY: every header points at live buffers of the advertised sizes.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                self.msgs.as_mut_ptr(),
                BATCH as _,
                flags as _,
                ptr::null_mut(),
            )
        };
        self.filled = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        Ok(self.filled)
    }

    pub fn datagram(&self, i: usize) -> &[u8] {
        &self.data[i * SLOT..i * SLOT + self.msgs[i].msg_len as usize]
    }

    pub fn source(&self, i: usize) -> Option<SocketAddr> {
        read_sockaddr(&self.names[i])
    }

    /// Destination address of a received datagram, from `IP_PKTINFO` or
    /// `IPV6_PKTINFO`, whichever the socket enabled.
    pub fn destination(&self, i: usize) -> Option<IpAddr> {
        let hdr = &self.msgs[i].msg_hdr;
        // SAFETY: the kernel filled `msg_control` up to `msg_controllen` for this message.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(hdr);
            if cmsg.is_null() {
                return None;
            }
            let data = libc::CMSG_DATA(cmsg);
            match ((*cmsg).cmsg_level, (*cmsg).cmsg_type) {
                (libc::IPPROTO_IP, libc::IP_PKTINFO) => {
                    let info = ptr::read_unaligned(data.cast::<libc::in_pktinfo>());
                    Some(Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)).into())
                }
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO) => {
                    let info = ptr::read_unaligned(data.cast::<libc::in6_pktinfo>());
                    Some(Ipv6Addr::from(info.ipi6_addr.s6_addr).into())
                }
                _ => None,
            }
        }
    }
}

pub struct Dest {
    pub addr: SocketAddr,
    /// Source address to send from, for sockets bound to a wildcard address.
    pub source: Option<IpAddr>,
    /// Whether the sending socket is `AF_INET6`.
    pub v6: bool,
}

/// Storage reused by [`SendBatch`] across event loop iterations.
pub struct SendBuf {
    count: usize,
    msgs: Vec<libc::mmsghdr>,
    /// A prefix shared by the whole batch, then the payload.
    iovs: Vec<[libc::iovec; 2]>,
    names: Vec<libc::sockaddr_in6>,
    controls: Vec<Control>,
}

impl SendBuf {
    pub fn new() -> Self {
        Self {
            count: 0,
            msgs: zeroed_vec(SEND_CAPACITY),
            iovs: zeroed_vec(SEND_CAPACITY),
            names: zeroed_vec(SEND_CAPACITY),
            controls: zeroed_vec(SEND_CAPACITY),
        }
    }

    /// Datagrams queued on the returned batch borrow their payloads for `'a`.
    pub fn batch(&mut self) -> SendBatch<'_> {
        self.count = 0;
        SendBatch { buf: self }
    }
}

/// Datagrams pointing into received buffers, sent without copying their payload.
pub struct SendBatch<'a> {
    buf: &'a mut SendBuf,
}

impl<'a> SendBatch<'a> {
    pub fn is_full(&self) -> bool {
        self.buf.count == SEND_CAPACITY
    }

    /// Queues `payload`, addressed to `to` unless the socket is connected.
    pub fn push(&mut self, payload: &'a [u8], to: Option<Dest>) {
        let buf = &mut *self.buf;
        let i = buf.count;
        buf.iovs[i][1] = libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        };
        let hdr = &mut buf.msgs[i].msg_hdr;
        (hdr.msg_namelen, hdr.msg_controllen) = match to {
            Some(dest) => (
                write_sockaddr(&mut buf.names[i], dest.addr, dest.v6),
                dest.source.map_or(0, |source| {
                    write_pktinfo(&mut buf.controls[i], source, dest.v6)
                }) as _,
            ),
            None => (0, 0),
        };
        buf.count += 1;
    }

    /// Sends everything queued so far on `fd`, each datagram preceded by `prefix`.
    /// Datagrams the kernel refuses are dropped, and so is the rest of the batch once
    /// the socket buffer is full. Returns the last error other than a full buffer.
    pub fn flush(&mut self, fd: RawFd, prefix: &[u8]) -> Option<io::Error> {
        let buf = &mut *self.buf;
        let count = take(&mut buf.count);
        let (iovs, names, controls) = (
            buf.iovs.as_mut_ptr(),
            buf.names.as_mut_ptr(),
            buf.controls.as_mut_ptr(),
        );
        for (i, msg) in buf.msgs[..count].iter_mut().enumerate() {
            let hdr = &mut msg.msg_hdr;
            // SAFETY: `i` is within every buffer.
            unsafe {
                (*iovs.add(i))[0] = libc::iovec {
                    iov_base: prefix.as_ptr().cast_mut().cast(),
                    iov_len: prefix.len(),
                };
                hdr.msg_iov = iovs.add(i).cast();
                hdr.msg_name = names.add(i).cast();
                hdr.msg_control = controls.add(i).cast();
            }
            hdr.msg_iovlen = 2;
        }
        // SAFETY: payloads are borrowed for `'a` and `prefix` for the call; everything
        // else lives in `buf`.
        unsafe { send_all(fd, &mut buf.msgs[..count]) }
    }
}

/// Packs records (header, payload length, payload) into datagrams that reach their
/// destination unfragmented. A record larger than that travels alone.
pub struct Packer {
    data: Vec<u8>,
    count: usize,
    /// Datagram still accepting records, per destination.
    open: Vec<(SocketAddr, usize)>,
    /// Payload limits by destination, measured again every [`net::MTU_REFRESH`].
    limits: HashMap<SocketAddr, usize>,
    measured: Instant,
    v6: bool,
    msgs: Vec<libc::mmsghdr>,
    iovs: Vec<libc::iovec>,
    names: Vec<libc::sockaddr_in6>,
}

impl Packer {
    /// `v6` tells whether the socket datagrams will be sent on is `AF_INET6`.
    pub fn new(v6: bool) -> Self {
        Self {
            data: vec![0; BATCH * SLOT],
            count: 0,
            open: Vec::new(),
            limits: HashMap::new(),
            measured: Instant::now(),
            v6,
            msgs: zeroed_vec(BATCH),
            iovs: zeroed_vec(BATCH),
            names: zeroed_vec(BATCH),
        }
    }

    pub fn push(&mut self, fd: RawFd, dest: SocketAddr, header: &[u8], payload: &[u8]) {
        let size = header.len() + 2 + payload.len();
        if size > SLOT {
            return;
        }
        let limit = *self
            .limits
            .entry(dest)
            .or_insert_with(|| net::max_payload(dest));
        let open = self
            .open
            .iter()
            .find(|(to, _)| *to == dest)
            .map(|&(_, i)| i);
        let index = match open {
            Some(i) if self.iovs[i].iov_len + size <= limit => i,
            _ => {
                if self.count == BATCH {
                    self.flush(fd);
                }
                let i = self.count;
                self.count += 1;
                self.iovs[i].iov_len = 0;
                self.msgs[i].msg_hdr.msg_namelen =
                    write_sockaddr(&mut self.names[i], dest, self.v6);
                self.open.retain(|(to, _)| *to != dest);
                self.open.push((dest, i));
                i
            }
        };
        let start = index * SLOT + self.iovs[index].iov_len;
        let out = &mut self.data[start..start + size];
        let (head, rest) = out.split_at_mut(header.len());
        head.copy_from_slice(header);
        rest[..2].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        rest[2..].copy_from_slice(payload);
        self.iovs[index].iov_len += size;
    }

    pub fn flush(&mut self, fd: RawFd) {
        let (data, iovs, names) = (
            self.data.as_mut_ptr(),
            self.iovs.as_mut_ptr(),
            self.names.as_mut_ptr(),
        );
        for (i, msg) in self.msgs[..self.count].iter_mut().enumerate() {
            let hdr = &mut msg.msg_hdr;
            // SAFETY: `i` is within every buffer.
            unsafe {
                (*iovs.add(i)).iov_base = data.add(i * SLOT).cast();
                hdr.msg_iov = iovs.add(i);
                hdr.msg_name = names.add(i).cast();
            }
            hdr.msg_iovlen = 1;
        }
        // SAFETY: messages `0..count` point into buffers owned by `self`.
        if let Some(e) = unsafe { send_all(fd, &mut self.msgs[..self.count]) } {
            debug!("tunnel send: {e}");
        }
        self.count = 0;
        self.open.clear();
        if self.measured.elapsed() >= net::MTU_REFRESH {
            self.limits.clear();
            self.measured = Instant::now();
        }
    }
}

/// # Safety
/// Every message must point at buffers that stay valid for the duration of the call.
unsafe fn send_all(fd: RawFd, msgs: &mut [libc::mmsghdr]) -> Option<io::Error> {
    let mut sent = 0;
    let mut failed = None;
    while sent < msgs.len() {
        let rest = &mut msgs[sent..];
        // The system call itself: on 64-bit targets, musl's `sendmmsg` makes one
        // `sendmsg` per message. Its headers have padding fields, which the zeroed
        // buffers leave at 0, so they have the kernel's layout.
        // SAFETY: guaranteed by the caller.
        let n = unsafe {
            libc::syscall(
                libc::SYS_sendmmsg,
                libc::c_long::from(fd),
                rest.as_mut_ptr(),
                rest.len(),
                libc::c_long::from(libc::MSG_DONTWAIT),
            )
        };
        if let Ok(n) = usize::try_from(n) {
            sent += n;
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            break;
        }
        sent += 1;
        failed = Some(error);
    }
    failed
}

fn read_sockaddr(name: &libc::sockaddr_in6) -> Option<SocketAddr> {
    match i32::from(name.sin6_family) {
        libc::AF_INET => {
            // SAFETY: the kernel wrote a sockaddr_in, which fits in a sockaddr_in6.
            let v4 = unsafe { &*ptr::from_ref(name).cast::<libc::sockaddr_in>() };
            let ip = Ipv4Addr::from(u32::from_be(v4.sin_addr.s_addr));
            Some(SocketAddrV4::new(ip, u16::from_be(v4.sin_port)).into())
        }
        libc::AF_INET6 => {
            let ip = Ipv6Addr::from(name.sin6_addr.s6_addr);
            let port = u16::from_be(name.sin6_port);
            Some(SocketAddrV6::new(ip, port, name.sin6_flowinfo, name.sin6_scope_id).into())
        }
        _ => None,
    }
}

fn write_sockaddr(name: &mut libc::sockaddr_in6, addr: SocketAddr, v6: bool) -> libc::socklen_t {
    let addr = if v6 { proto::map(addr) } else { addr };
    match addr {
        SocketAddr::V4(addr) => {
            // SAFETY: a sockaddr_in fits in, and is no more aligned than, a sockaddr_in6.
            let v4 = unsafe { &mut *ptr::from_mut(name).cast::<libc::sockaddr_in>() };
            v4.sin_family = libc::AF_INET as _;
            v4.sin_port = addr.port().to_be();
            v4.sin_addr.s_addr = u32::from(*addr.ip()).to_be();
            v4.sin_zero = [0; 8];
            size_of::<libc::sockaddr_in>() as _
        }
        SocketAddr::V6(addr) => {
            name.sin6_family = libc::AF_INET6 as _;
            name.sin6_port = addr.port().to_be();
            name.sin6_flowinfo = addr.flowinfo();
            name.sin6_addr.s6_addr = addr.ip().octets();
            name.sin6_scope_id = addr.scope_id();
            size_of::<libc::sockaddr_in6>() as _
        }
    }
}

/// Writes a control message selecting the source address, and returns its length.
fn write_pktinfo(control: &mut Control, source: IpAddr, v6: bool) -> usize {
    let cmsg = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
    // SAFETY: `Control` is aligned for a cmsghdr and has room for the largest message.
    unsafe {
        if v6 {
            let info = libc::in6_pktinfo {
                ipi6_addr: libc::in6_addr {
                    s6_addr: proto::to_v6(source).octets(),
                },
                ipi6_ifindex: 0,
            };
            put_cmsg(cmsg, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, info)
        } else {
            let ip = match source.to_canonical() {
                IpAddr::V4(ip) => ip,
                IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
            };
            let info = libc::in_pktinfo {
                ipi_ifindex: 0,
                ipi_spec_dst: libc::in_addr {
                    s_addr: u32::from(ip).to_be(),
                },
                ipi_addr: libc::in_addr { s_addr: 0 },
            };
            put_cmsg(cmsg, libc::IPPROTO_IP, libc::IP_PKTINFO, info)
        }
    }
}

/// # Safety
/// `cmsg` must be aligned and have room for a control message carrying a `T`.
unsafe fn put_cmsg<T>(cmsg: *mut libc::cmsghdr, level: c_int, ty: c_int, data: T) -> usize {
    // SAFETY: guaranteed by the caller.
    unsafe {
        (*cmsg).cmsg_level = level;
        (*cmsg).cmsg_type = ty;
        (*cmsg).cmsg_len = libc::CMSG_LEN(size_of::<T>() as _) as _;
        ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast(), data);
        libc::CMSG_SPACE(size_of::<T>() as _) as _
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;

    use super::*;
    use crate::proto::Header;

    /// Datagrams already queued come out of one call, each with its source and the
    /// address it was sent to; twice, as the headers are reset between calls.
    #[test]
    fn receives_batches() {
        let mut batch = RecvBatch::new();
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            // Hosts without IPv6 skip it.
            let Ok(socket) = net::udp_bind(ip.parse().unwrap(), true) else {
                continue;
            };
            let to = socket.local_addr().unwrap();
            let client = UdpSocket::bind(ip).unwrap();
            for _ in 0..2 {
                let datagrams = [vec![1], vec![2; 2000], vec![3; 3]];
                for datagram in &datagrams {
                    client.send_to(datagram, to).unwrap();
                }
                assert_eq!(batch.recv(socket.as_raw_fd(), false).unwrap(), 3);
                for (i, datagram) in datagrams.iter().enumerate() {
                    assert_eq!(batch.datagram(i), datagram);
                    assert_eq!(batch.source(i), client.local_addr().ok());
                    assert_eq!(batch.destination(i), Some(to.ip()));
                }
            }
        }
    }

    /// Small records to one agent, large ones to another: each gets its own
    /// datagrams, filled up to the path MTU, and every record comes out unchanged.
    #[test]
    fn packs_records_per_destination() {
        let tunnel = UdpSocket::bind("127.0.0.1:0").unwrap();
        let agents = [(); 2].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
        let client = "203.0.113.9:1".parse().unwrap();
        let header = Header::new(1, 2, client, "198.51.100.1:2".parse().unwrap());
        let mut prefix = [0; proto::MAX_LEN];
        let prefix = &mut prefix[..header.len()];
        header.write(prefix);
        let payloads: Vec<_> = (0..40u8)
            .map(|i| vec![i; if i % 2 == 0 { 100 } else { 6000 }])
            .collect();
        let mut packer = Packer::new(false);
        for (i, payload) in payloads.iter().enumerate() {
            let agent = agents[i % 2].local_addr().unwrap();
            packer.push(tunnel.as_raw_fd(), agent, prefix, payload);
        }
        // Larger than a slot: dropped.
        let mut buf = vec![0; SLOT];
        let agent = agents[0].local_addr().unwrap();
        packer.push(tunnel.as_raw_fd(), agent, prefix, &buf);
        packer.flush(tunnel.as_raw_fd());

        // 20 records of 122 bytes fit in one datagram; 20 of 6022, in two of 10.
        for (i, agent) in agents.iter().enumerate() {
            agent.set_nonblocking(true).unwrap();
            let (mut datagrams, mut received) = (0, Vec::new());
            while let Ok(n) = agent.recv(&mut buf) {
                datagrams += 1;
                for (record, payload) in proto::records(&buf[..n]) {
                    assert_eq!(record, header);
                    received.push(payload.to_vec());
                }
            }
            assert_eq!(datagrams, i + 1);
            assert!(received.iter().eq(payloads.iter().skip(i).step_by(2)));
        }
    }
}
