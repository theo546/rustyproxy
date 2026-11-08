//! Batched datagram I/O: `recvmmsg(2)`, `sendmmsg(2)` and an `epoll(7)` wrapper.
//!
//! Small game datagrams are packed into tunnel datagrams up to the path MTU by
//! [`Packer`]: WireGuard and its tunnels pay per packet, not per byte. Packing only
//! uses what one receive call returned, so it never delays anything.
//!
//! Large datagrams cost per packet too, in the kernel: runs of them to one destination
//! are sent as one UDP GSO message, and the kernel hands over runs it received as one
//! (UDP GRO), so that the stack is crossed once per run.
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
use std::time::{Duration, Instant};

use libc::c_int;
#[cfg(not(miri))]
use libc::recvmmsg;

#[cfg(miri)]
use self::kernel::{recvmmsg, sendmmsg};
use crate::uring::{Ring, Sqe};
use crate::{net, proto};

/// Under Miri, which cannot make system calls, a stand-in kernel.
#[cfg(miri)]
mod kernel;

pub const BATCH: usize = 64;
const SLOT: usize = 1 << 16;
// SAFETY: CMSG_SPACE only does arithmetic.
const CONTROL: usize = unsafe {
    libc::CMSG_SPACE(size_of::<libc::in6_pktinfo>() as _)
        + libc::CMSG_SPACE(size_of::<c_int>() as _)
} as usize;
const SEND_CAPACITY: usize = 1024;
/// What the kernel takes in one UDP GSO message: segments, and bytes in all.
const GSO_SEGMENTS: usize = 64;
const GSO_BYTES: usize = 65_507;
const EVENTS: usize = 64;
const DRAIN_ROUNDS: usize = 4;

/// Room for an `IP_PKTINFO` or `IPV6_PKTINFO` control message, and a GRO or GSO one.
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

    /// Calls `ready` with the tokens of the ready descriptors: waits for the first
    /// ones, up to `timeout` if any, then only picks up what became ready meanwhile,
    /// for a few rounds. Under load this lets more datagrams share one packing pass,
    /// without ever waiting for them.
    pub fn drain(
        &self,
        timeout: Option<Duration>,
        mut ready: impl FnMut(&[u64]),
    ) -> io::Result<()> {
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; EVENTS];
        let mut tokens = [0; EVENTS];
        let mut timeout = timeout.map_or(-1, |timeout| timeout.as_millis() as c_int);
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
                Ok(n) => {
                    for (token, event) in tokens.iter_mut().zip(&events[..n]) {
                        *token = event.u64;
                    }
                    ready(&tokens[..n]);
                }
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
    /// What [`Self::recv_each`] got for each message: its length, or an error.
    results: Vec<i32>,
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
            results: vec![0; BATCH],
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

    /// Readies the messages the last call filled for another.
    fn reset(&mut self) {
        for msg in &mut self.msgs[..self.filled] {
            msg.msg_hdr.msg_namelen = size_of::<libc::sockaddr_in6>() as _;
            msg.msg_hdr.msg_controllen = CONTROL as _;
        }
    }

    /// Receives up to [`BATCH`] datagrams, without waiting.
    pub fn recv(&mut self, fd: RawFd) -> io::Result<usize> {
        self.reset();
        // SAFETY: every header points at live buffers of the advertised sizes.
        let n = unsafe {
            recvmmsg(
                fd,
                self.msgs.as_mut_ptr(),
                BATCH as _,
                libc::MSG_DONTWAIT as _,
                ptr::null_mut(),
            )
        };
        self.filled = usize::try_from(n).map_err(|_| io::Error::last_os_error())?;
        Ok(self.filled)
    }

    /// Receives a message on each of up to [`BATCH`] sockets, message `k` on `fds[k]`,
    /// all with a single system call; [`Self::result`] tells how each went.
    pub fn recv_each(&mut self, ring: &mut Ring, fds: &[RawFd]) {
        assert!(fds.len() <= BATCH, "more sockets than messages");
        self.reset();
        let msgs = self.msgs.as_mut_ptr();
        let entries = fds.iter().enumerate().map(|(k, &fd)| {
            // SAFETY: `k` is within the batch.
            let msg = unsafe { &raw mut (*msgs.add(k)).msg_hdr };
            Sqe::recvmsg(fd, msg, k as u64)
        });
        let results = &mut self.results;
        // SAFETY: the messages point at buffers of the batch, which outlives the call.
        unsafe { ring.run(entries, |k, res| results[k as usize] = res) };
        for (msg, &res) in self.msgs.iter_mut().zip(&self.results[..fds.len()]) {
            msg.msg_len = res.max(0) as _;
        }
        self.filled = fds.len();
    }

    /// The length of message `k` received by [`Self::recv_each`], or its error.
    pub fn result(&self, k: usize) -> io::Result<usize> {
        let res = self.results[k];
        usize::try_from(res).map_err(|_| io::Error::from_raw_os_error(-res))
    }

    /// What message `i` holds: one datagram, or several coalesced by GRO.
    pub fn data(&self, i: usize) -> &[u8] {
        &self.data[i * SLOT..i * SLOT + self.msgs[i].msg_len as usize]
    }

    /// Where all messages are, at their own offset.
    pub fn buffer(&self) -> &[u8] {
        &self.data
    }

    /// The datagrams of message `i`: GRO coalesces datagrams of one size, the last
    /// possibly shorter.
    pub fn datagrams(&self, i: usize) -> impl Iterator<Item = &[u8]> {
        let data = self.data(i);
        let size = self
            .control::<c_int>(i, libc::SOL_UDP, libc::UDP_GRO)
            .map_or(data.len(), |size| size as usize)
            .max(1);
        (0..data.len().div_ceil(size).max(1))
            .map(move |k| &data[k * size..((k + 1) * size).min(data.len())])
    }

    pub fn source(&self, i: usize) -> Option<SocketAddr> {
        read_sockaddr(&self.names[i])
    }

    /// Destination address of a received datagram, from `IP_PKTINFO` or
    /// `IPV6_PKTINFO`, whichever the socket enabled.
    pub fn destination(&self, i: usize) -> Option<IpAddr> {
        let v4 = self.control::<libc::in_pktinfo>(i, libc::IPPROTO_IP, libc::IP_PKTINFO);
        let v6 = || self.control::<libc::in6_pktinfo>(i, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO);
        v4.map(|info| Ipv4Addr::from(u32::from_be(info.ipi_addr.s_addr)).into())
            .or_else(|| v6().map(|info| Ipv6Addr::from(info.ipi6_addr.s6_addr).into()))
    }

    /// The data of message `i`'s control message `level`/`ty`, if it came with one.
    fn control<T>(&self, i: usize, level: c_int, ty: c_int) -> Option<T> {
        let hdr = &self.msgs[i].msg_hdr;
        // SAFETY: the kernel filled `msg_control` up to `msg_controllen` for this
        // message, and the messages it writes there carry a `T`.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(hdr);
            while !cmsg.is_null() {
                if ((*cmsg).cmsg_level, (*cmsg).cmsg_type) == (level, ty) {
                    return Some(ptr::read_unaligned(libc::CMSG_DATA(cmsg).cast()));
                }
                cmsg = libc::CMSG_NXTHDR(hdr, cmsg);
            }
        }
        None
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
    /// Destination and source address, which datagrams sharing a GSO message share.
    dests: Vec<Option<(SocketAddr, Option<IpAddr>)>>,
    gso: Gso,
}

impl SendBuf {
    pub fn new() -> Self {
        Self {
            count: 0,
            msgs: zeroed_vec(SEND_CAPACITY),
            iovs: zeroed_vec(SEND_CAPACITY),
            names: zeroed_vec(SEND_CAPACITY),
            controls: zeroed_vec(SEND_CAPACITY),
            dests: vec![None; SEND_CAPACITY],
            gso: Gso::new(SEND_CAPACITY),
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
        buf.dests[i] = to.as_ref().map(|dest| (dest.addr, dest.source));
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
        let len = |i: usize| prefix.len() + buf.iovs[i][1].iov_len;
        let same = |a: usize, b: usize| buf.dests[a] == buf.dests[b];
        // SAFETY: payloads are borrowed for `'a` and `prefix` for the call; everything
        // else lives in `buf`.
        unsafe { buf.gso.send(fd, &mut buf.msgs[..count], len, same) }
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
    /// Destination and payload limit of each datagram.
    dests: Vec<(SocketAddr, usize)>,
    gso: Gso,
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
            dests: vec![(SocketAddr::from(([0, 0, 0, 0], 0)), 0); BATCH],
            gso: Gso::new(BATCH),
        }
    }

    pub fn push(&mut self, fd: RawFd, dest: SocketAddr, header: &[u8], payload: &[u8]) {
        let size = header.len() + 2 + payload.len();
        if size > SLOT {
            return;
        }
        // Once per batch: flushing an empty packer then costs no clock read.
        if self.count == 0 && self.measured.elapsed() >= net::MTU_REFRESH {
            self.limits.clear();
            self.measured = Instant::now();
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
                self.dests[i] = (dest, limit);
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

    /// Inlined, so that flushing an empty packer costs a comparison, not a call.
    #[inline]
    pub fn flush(&mut self, fd: RawFd) {
        if self.count > 0 {
            self.send(fd);
        }
    }

    fn send(&mut self, fd: RawFd) {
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
        let len = |i: usize| self.iovs[i].iov_len;
        // A datagram over the path MTU, a single record, travels alone, fragmented.
        let same = |a: usize, b: usize| {
            let (dest, limit) = self.dests[a];
            dest == self.dests[b].0 && len(a) <= limit
        };
        // SAFETY: messages `0..count` point into buffers owned by `self`.
        if let Some(e) = unsafe { self.gso.send(fd, &mut self.msgs[..self.count], len, same) } {
            debug!("tunnel send: {e}");
        }
        self.count = 0;
        self.open.clear();
    }
}

/// Merges datagrams into UDP GSO messages: a run to one destination, of one size but
/// for a shorter last one, goes through the stack once and is cut by the kernel or
/// the NIC.
struct Gso {
    msgs: Vec<libc::mmsghdr>,
    controls: Vec<Control>,
    /// First datagram, and how many, of each message.
    runs: Vec<(usize, usize)>,
    /// Off for good once refused with `EIO`, as devices without checksum offload do.
    enabled: bool,
}

impl Gso {
    fn new(capacity: usize) -> Self {
        Self {
            msgs: zeroed_vec(capacity),
            controls: zeroed_vec(capacity),
            runs: Vec::with_capacity(capacity),
            enabled: true,
        }
    }

    /// Sends `datagrams`, complete messages whose iovecs follow one another in memory.
    /// `len` gives their size, and `same` whether two may share a message. A message
    /// the kernel refuses goes again as separate datagrams. Returns the last error.
    ///
    /// # Safety
    /// The datagrams' buffers must stay valid for the call.
    unsafe fn send(
        &mut self,
        fd: RawFd,
        datagrams: &mut [libc::mmsghdr],
        len: impl Fn(usize) -> usize,
        same: impl Fn(usize, usize) -> bool,
    ) -> Option<io::Error> {
        self.runs.clear();
        let mut first = 0;
        while first < datagrams.len() {
            let size = len(first);
            let mut end = first + 1;
            while self.enabled
                && size > 0
                && end < datagrams.len()
                && end - first < GSO_SEGMENTS
                && (end - first + 1) * size <= GSO_BYTES
                && same(first, end)
                && len(end) <= size
            {
                end += 1;
                if len(end - 1) < size {
                    break;
                }
            }
            self.runs.push((first, end - first));
            first = end;
        }
        let controls = self.controls.as_mut_ptr();
        for (k, &(first, count)) in self.runs.iter().enumerate() {
            let mut msg = datagrams[first];
            if count > 1 {
                let hdr = &mut msg.msg_hdr;
                // Their types vary between glibc and musl.
                let (iovlen, used): (usize, usize) = (hdr.msg_iovlen as _, hdr.msg_controllen as _);
                hdr.msg_iovlen = (iovlen * count) as _;
                // SAFETY: `k` is within `controls`, where the datagram's own control
                // message leaves room for one more.
                unsafe {
                    let control = controls.add(k).cast::<u8>();
                    if used > 0 {
                        ptr::copy_nonoverlapping(hdr.msg_control.cast::<u8>(), control, used);
                    }
                    let size = len(first) as u16;
                    let added = put_cmsg(
                        control.add(used).cast(),
                        libc::SOL_UDP,
                        libc::UDP_SEGMENT,
                        size,
                    );
                    hdr.msg_control = control.cast();
                    hdr.msg_controllen = (used + added) as _;
                }
            }
            self.msgs[k] = msg;
        }
        let (runs, enabled, mut last) = (&self.runs, &mut self.enabled, None);
        // SAFETY: the messages point into the datagrams' buffers and `controls`.
        unsafe {
            send_all(fd, &mut self.msgs[..runs.len()], |k, error| {
                let (first, count) = runs[k];
                if count == 1 {
                    last = Some(error);
                    return;
                }
                *enabled &= error.raw_os_error() != Some(libc::EIO);
                send_all(fd, &mut datagrams[first..first + count], |_, error| {
                    last = Some(error);
                });
            });
        }
        last
    }
}

/// Sends `msgs` and reports each one the kernel refuses; once the socket buffer is
/// full, the rest are dropped.
///
/// # Safety
/// Every message must point at buffers that stay valid for the duration of the call.
unsafe fn send_all(
    fd: RawFd,
    msgs: &mut [libc::mmsghdr],
    mut failed: impl FnMut(usize, io::Error),
) {
    let mut sent = 0;
    while sent < msgs.len() {
        // SAFETY: guaranteed by the caller.
        let n = unsafe { sendmmsg(fd, &mut msgs[sent..]) };
        if let Ok(n) = usize::try_from(n) {
            sent += n;
            continue;
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::WouldBlock {
            break;
        }
        failed(sent, error);
        sent += 1;
    }
}

/// The system call itself: on 64-bit targets, musl's `sendmmsg` makes one `sendmsg`
/// per message. Its headers have padding fields, which the zeroed buffers leave at 0,
/// so they have the kernel's layout.
///
/// # Safety
/// Every message must point at buffers that stay valid for the duration of the call.
#[cfg(not(miri))]
unsafe fn sendmmsg(fd: RawFd, msgs: &mut [libc::mmsghdr]) -> libc::c_long {
    // SAFETY: guaranteed by the caller.
    unsafe {
        libc::syscall(
            libc::SYS_sendmmsg,
            libc::c_long::from(fd),
            msgs.as_mut_ptr(),
            msgs.len(),
            libc::c_long::from(libc::MSG_DONTWAIT),
        )
    }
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
    #[cfg_attr(miri, ignore = "real sockets")]
    fn receives_batches() {
        let mut batch = RecvBatch::new();
        for ip in ["127.0.0.1:0", "[::1]:0"] {
            // Hosts without IPv6 skip it.
            let Ok(mut sockets) = net::udp_group(ip.parse().unwrap(), 1, true) else {
                continue;
            };
            let socket = sockets.remove(0);
            let to = socket.local_addr().unwrap();
            let client = UdpSocket::bind(ip).unwrap();
            for _ in 0..2 {
                let datagrams = [vec![1], vec![2; 2000], vec![3; 3]];
                for datagram in &datagrams {
                    client.send_to(datagram, to).unwrap();
                }
                assert_eq!(batch.recv(socket.as_raw_fd()).unwrap(), 3);
                for (i, datagram) in datagrams.iter().enumerate() {
                    assert_eq!(batch.data(i), datagram);
                    assert_eq!(batch.source(i), client.local_addr().ok());
                    assert_eq!(batch.destination(i), Some(to.ip()));
                }
            }
        }
    }

    /// Runs of one size to one destination leave as GSO messages: a socket without GRO
    /// gets them one by one, a socket with it as fewer messages, split again here.
    #[test]
    #[cfg_attr(miri, ignore = "real sockets")]
    fn sends_and_receives_runs_whole() {
        let tunnel = UdpSocket::bind("127.0.0.1:0").unwrap();
        let plain = UdpSocket::bind("127.0.0.1:0").unwrap();
        plain.set_nonblocking(true).unwrap();
        let mut buf = vec![0; SLOT];
        // Read after each run: 50 datagrams fit in a default socket buffer.
        let mut received = || -> Vec<_> {
            std::iter::from_fn(|| plain.recv(&mut buf).ok().map(|n| buf[..n].to_vec())).collect()
        };
        let mut sockets = net::udp_group("127.0.0.1:0".parse().unwrap(), 1, false).unwrap();
        let coalescing = sockets.remove(0);
        let client = "203.0.113.9:1".parse().unwrap();
        let header = Header::new(1, 2, client, "198.51.100.1:2".parse().unwrap());
        let mut prefix = [0; proto::MAX_LEN];
        let prefix = &mut prefix[..header.len()];
        header.write(prefix);
        let payloads: Vec<_> = (0..50u8).map(|i| vec![i; 1000]).collect();

        let mut packer = Packer::new(false);
        for receiver in [&plain, &coalescing] {
            let dest = receiver.local_addr().unwrap();
            // As behind a 1500-byte MTU: one record per datagram.
            packer.limits.insert(dest, 1472);
            for payload in &payloads {
                packer.push(tunnel.as_raw_fd(), dest, prefix, payload);
            }
            packer.flush(tunnel.as_raw_fd());
        }
        let datagrams = received();
        assert_eq!(datagrams.len(), payloads.len());
        for (datagram, payload) in datagrams.iter().zip(&payloads) {
            assert_eq!(
                proto::records(datagram).collect::<Vec<_>>(),
                [(header, &payload[..])]
            );
        }

        let mut sends = SendBuf::new();
        let mut out = sends.batch();
        for payload in &payloads {
            let addr = plain.local_addr().unwrap();
            out.push(
                payload,
                Some(Dest {
                    addr,
                    source: None,
                    v6: false,
                }),
            );
        }
        assert!(out.flush(tunnel.as_raw_fd(), &[]).is_none());
        assert_eq!(received(), payloads);
        tunnel.connect(plain.local_addr().unwrap()).unwrap();
        for payload in &payloads {
            out.push(payload, None);
        }
        assert!(out.flush(tunnel.as_raw_fd(), &[7; 4]).is_none());
        let prefixed: Vec<_> = payloads.iter().map(|p| [&[7; 4][..], p].concat()).collect();
        assert_eq!(received(), prefixed);

        let mut batch = RecvBatch::new();
        let messages = batch.recv(coalescing.as_raw_fd()).unwrap();
        let records: Vec<_> = (0..messages)
            .flat_map(|i| batch.datagrams(i))
            .flat_map(proto::records)
            .map(|(_, payload)| payload.to_vec())
            .collect();
        assert!(
            messages < records.len(),
            "{messages} messages: not coalesced"
        );
        assert_eq!(records, payloads);
    }

    /// A datagram from each of several sockets with one call: one at a time from
    /// a busy socket, a run that GRO coalesced split again, and nothing from an idle
    /// socket.
    #[test]
    #[cfg_attr(miri, ignore = "real sockets")]
    fn receives_from_many_sockets() {
        let Ok(mut ring) = Ring::new(64) else {
            return eprintln!("no io_uring here");
        };
        let [busy, idle] = [(); 2].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
        let coalescing = net::udp_group("127.0.0.1:0".parse().unwrap(), 1, false)
            .unwrap()
            .remove(0);
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        for datagram in [&b"one"[..], b"two"] {
            client
                .send_to(datagram, busy.local_addr().unwrap())
                .unwrap();
        }
        let run: Vec<_> = (0..3u8).map(|i| vec![i; 500]).collect();
        let mut sends = SendBuf::new();
        let mut out = sends.batch();
        let to = coalescing.local_addr().unwrap();
        for payload in &run {
            let dest = Dest {
                addr: to,
                source: None,
                v6: false,
            };
            out.push(payload, Some(dest));
        }
        assert!(out.flush(client.as_raw_fd(), &[]).is_none());

        let mut batch = RecvBatch::new();
        let fds = [&busy, &idle, &coalescing].map(AsRawFd::as_raw_fd);
        batch.recv_each(&mut ring, &fds);
        assert_eq!(batch.result(0).unwrap(), 3);
        assert_eq!(batch.data(0), b"one");
        assert_eq!(
            batch.result(1).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(batch.result(2).unwrap(), 1500);
        assert!(batch.datagrams(2).eq(&run));
        batch.recv_each(&mut ring, &fds[..1]);
        assert_eq!(batch.data(0), b"two");
    }

    /// Small records to one agent, large ones to another: each gets its own
    /// datagrams, filled up to the path MTU, and every record comes out unchanged.
    #[test]
    #[cfg_attr(miri, ignore = "real sockets")]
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
