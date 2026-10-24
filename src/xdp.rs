//! Kernel bypass for the edge's UDP listeners, through AF_XDP: an XDP program hands
//! the datagrams addressed to them over to sockets that read the network card's
//! frames as they are, one per receive queue; replies leave as frames too, built
//! here. The kernel still takes everything else, and the replies of clients these
//! sockets have not seen.

mod bpf;
pub mod frame;

use std::collections::HashSet;
use std::ffi::CString;
use std::io;
use std::mem::zeroed;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};
use std::time::Duration;

use libc::{c_int, xdp_desc};

use crate::mmap::Map;

/// Missing from libc for musl.
const AF_XDP: c_int = 44;
/// The smallest frames the kernel takes, which still hold a standard Ethernet frame
/// after the room the kernel keeps in front of it.
const FRAME: u32 = 2048;
/// `XDP_PACKET_HEADROOM`.
const HEADROOM: u32 = 256;
/// Frames of each socket's rings: as many receiving as sending, each ring able to
/// hold all of its own.
const RING: u32 = 1024;
const RECEIVING: u64 = RING as u64 * FRAME as u64;
/// Addresses at most, all listeners and interfaces together.
const ADDRESSES: u32 = 4096;
/// How often the interfaces' addresses are read again, as they come and go: the
/// kernel takes the datagrams of those not seen yet.
pub const REFRESH: Duration = Duration::from_secs(5);

/// The program, on each interface, and the addresses whose datagrams it hands over.
pub struct Xdp {
    addresses: bpf::Map,
    keys: HashSet<bpf::Key>,
    /// The listeners' addresses, and whether each is dual-stack.
    listeners: Vec<(SocketAddr, bool)>,
    interfaces: Vec<Attached>,
}

struct Attached {
    name: String,
    /// Keeps the program, and its maps, until closed, as it is when the process goes.
    _link: OwnedFd,
}

/// The AF_XDP sockets of a lane: of the queues `q` such that `q % lanes` is its
/// index, both halves of each, for its thread each way.
#[derive(Default)]
pub struct Lane {
    pub rx: Vec<Rx>,
    pub tx: Vec<Tx>,
}

impl Xdp {
    /// Sets up `interfaces`, handing their queues' sockets over to `lanes` lanes.
    /// Datagrams only reach them once [`Self::listen`] gave the addresses.
    pub fn start(interfaces: &[String], lanes: usize) -> io::Result<(Self, Vec<Lane>)> {
        let addresses = bpf::Map::addresses(ADDRESSES)
            .map_err(|e| io::Error::new(e.kind(), format!("xdp: {e}")))?;
        let mut xdp = Self {
            addresses,
            keys: HashSet::new(),
            listeners: Vec::new(),
            interfaces: Vec::new(),
        };
        let mut sockets: Vec<Lane> = (0..lanes).map(|_| Lane::default()).collect();
        for name in interfaces {
            let with_name = |e: io::Error| io::Error::new(e.kind(), format!("xdp on {name}: {e}"));
            let interface = Interface::new(name).map_err(with_name)?;
            let queues = bpf::Map::sockets(interface.queues).map_err(with_name)?;
            let program = bpf::Program::load(&xdp.addresses, &queues, (FRAME - HEADROOM) as i32)
                .map_err(with_name)?;
            let (link, mode) = program
                .attach(interface.index, bpf::NATIVE)
                .map(|link| (link, "native"))
                .or_else(|_| {
                    program
                        .attach(interface.index, bpf::GENERIC)
                        .map(|link| (link, "generic"))
                })
                .map_err(with_name)?;
            let mut copy = false;
            for queue in 0..interface.queues {
                let (rx, tx) = open(&interface, queue).map_err(with_name)?;
                queues
                    .insert(&queue, &rx.socket.fd.as_raw_fd())
                    .map_err(with_name)?;
                copy |= !rx.socket.zerocopy;
                let lane = &mut sockets[queue as usize % lanes];
                lane.rx.push(rx);
                lane.tx.push(tx);
            }
            info!(
                "xdp on {name}: {} mode, {} queue{}, {}",
                mode,
                interface.queues,
                if interface.queues == 1 { "" } else { "s" },
                if copy { "copying frames" } else { "zero copy" }
            );
            xdp.interfaces.push(Attached {
                name: name.clone(),
                _link: link,
            });
        }
        Ok((xdp, sockets))
    }

    /// Hands over the datagrams addressed to `listeners`, each with whether it is
    /// dual-stack, and no other: a wildcard address stands for those of the
    /// interfaces, of its family, or both for a dual-stack socket.
    pub fn listen(&mut self, listeners: Vec<(SocketAddr, bool)>) -> io::Result<()> {
        self.listeners = listeners;
        self.refresh()
    }

    /// Follows the interfaces' addresses, which may well come after the edge started.
    pub fn refresh(&mut self) -> io::Result<()> {
        let names: Vec<_> = self.interfaces.iter().map(|i| i.name.as_str()).collect();
        let local = addresses(&names)?;
        let mut keys = HashSet::new();
        for &(addr, dual_stack) in &self.listeners {
            if !addr.ip().is_unspecified() {
                keys.insert(bpf::key(addr));
                continue;
            }
            let wanted = |ip: &IpAddr| ip.is_ipv4() == addr.is_ipv4() || dual_stack;
            for &ip in local.iter().filter(|ip| wanted(ip)) {
                keys.insert(bpf::key(SocketAddr::new(ip, addr.port())));
            }
        }
        if keys.len() > ADDRESSES as usize {
            return Err(io::Error::other("too many addresses"));
        }
        // Each change noted as made, so that a failure leaves `keys` as the map is.
        let gone: Vec<_> = self.keys.difference(&keys).copied().collect();
        for key in gone {
            self.addresses.remove(&key)?;
            self.keys.remove(&key);
        }
        for key in keys {
            if !self.keys.contains(&key) {
                self.addresses.insert(&key, &1u8)?;
                self.keys.insert(key);
            }
        }
        Ok(())
    }
}

struct Interface {
    index: u32,
    mac: [u8; 6],
    /// Of the largest frame it sends.
    max: usize,
    queues: u32,
}

impl Interface {
    fn new(name: &str) -> io::Result<Self> {
        let read = |what: &str| std::fs::read_to_string(format!("/sys/class/net/{name}/{what}"));
        let invalid = |what: &str| io::Error::new(io::ErrorKind::InvalidData, what.to_owned());
        let cname = CString::new(name).map_err(|_| invalid("interface name"))?;
        // SAFETY: a valid C string.
        let index = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if index == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut mac = [0; 6];
        let address = read("address")?;
        let mut octets = address.trim().split(':');
        for octet in &mut mac {
            let part = octets.next().ok_or_else(|| invalid("MAC address"))?;
            *octet = u8::from_str_radix(part, 16).map_err(|_| invalid("MAC address"))?;
        }
        let mtu: usize = read("mtu")?.trim().parse().map_err(|_| invalid("MTU"))?;
        let max = mtu + 14;
        if max > (FRAME - HEADROOM) as usize {
            return Err(invalid(&format!("an MTU of {mtu}, more than frames hold")));
        }
        let queues = std::fs::read_dir(format!("/sys/class/net/{name}/queues"))?
            .filter(|entry| {
                (entry.as_ref())
                    .is_ok_and(|entry| entry.file_name().to_string_lossy().starts_with("rx-"))
            })
            .count();
        Ok(Self {
            index,
            mac,
            max,
            queues: u32::try_from(queues.max(1)).unwrap_or(1),
        })
    }
}

/// The addresses of the interfaces `names`.
fn addresses(names: &[&str]) -> io::Result<Vec<IpAddr>> {
    let mut list = ptr::null_mut();
    // SAFETY: `list` is a valid out-pointer.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = Vec::new();
    let mut entry = list;
    while !entry.is_null() {
        // SAFETY: an entry of the list getifaddrs made, which stays until freed below.
        let ifa = unsafe { &*entry };
        entry = ifa.ifa_next;
        // SAFETY: as above; names are C strings.
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) };
        if ifa.ifa_addr.is_null() || !names.iter().any(|n| n.as_bytes() == name.to_bytes()) {
            continue;
        }
        // SAFETY: the address of an entry, of the family it gives.
        let ip = unsafe {
            match i32::from((*ifa.ifa_addr).sa_family) {
                libc::AF_INET => {
                    let v4 = &*ifa.ifa_addr.cast::<libc::sockaddr_in>();
                    IpAddr::from(v4.sin_addr.s_addr.to_ne_bytes())
                }
                libc::AF_INET6 => {
                    let v6 = &*ifa.ifa_addr.cast::<libc::sockaddr_in6>();
                    IpAddr::from(v6.sin6_addr.s6_addr)
                }
                _ => continue,
            }
        };
        found.push(ip);
    }
    // SAFETY: the list getifaddrs made, which nothing uses any more.
    unsafe { libc::freeifaddrs(list) };
    Ok(found)
}

fn sockopt<T>(fd: RawFd, name: c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` is the option's type, valid for the call.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_XDP,
            name,
            ptr::from_ref(value).cast(),
            size_of::<T>() as _,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// An AF_XDP socket, which both halves share, and its frames.
struct Socket {
    fd: OwnedFd,
    /// Frames `0..RING` receive, the others send.
    umem: Map,
    zerocopy: bool,
}

/// The socket of `queue` on `interface`, in its two halves.
fn open(interface: &Interface, queue: u32) -> io::Result<(Rx, Tx)> {
    // SAFETY: plain syscall; a non-negative result is a descriptor we own.
    let fd = unsafe { libc::socket(AF_XDP, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: just created, owned by nobody else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let umem = Map::anonymous(2 * RECEIVING as usize)?;
    let reg = libc::xdp_umem_reg {
        addr: umem.ptr().expose_provenance() as u64,
        len: umem.len() as u64,
        chunk_size: FRAME,
        headroom: 0,
        flags: 0,
        tx_metadata_len: 0,
    };
    let raw = fd.as_raw_fd();
    sockopt(raw, libc::XDP_UMEM_REG, &reg)?;
    for ring in [
        libc::XDP_UMEM_FILL_RING,
        libc::XDP_UMEM_COMPLETION_RING,
        libc::XDP_RX_RING,
        libc::XDP_TX_RING,
    ] {
        sockopt(raw, ring, &RING)?;
    }
    // SAFETY: plain C struct, for which all-zero is valid.
    let mut offsets: libc::xdp_mmap_offsets = unsafe { zeroed() };
    let mut len = size_of::<libc::xdp_mmap_offsets>() as libc::socklen_t;
    // SAFETY: `offsets` and `len` are valid out-pointers of the advertised size.
    let ret = unsafe {
        libc::getsockopt(
            raw,
            libc::SOL_XDP,
            libc::XDP_MMAP_OFFSETS,
            (&raw mut offsets).cast(),
            &raw mut len,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    // Without copying, where the driver can: frames then are the card's own buffers.
    let bind = |mode: u16| {
        let addr = libc::sockaddr_xdp {
            sxdp_family: AF_XDP as u16,
            sxdp_flags: mode | libc::XDP_USE_NEED_WAKEUP,
            sxdp_ifindex: interface.index,
            sxdp_queue_id: queue,
            sxdp_shared_umem_fd: 0,
        };
        // SAFETY: `addr` is a valid sockaddr_xdp of the advertised size.
        let ret = unsafe {
            libc::bind(
                raw,
                (&raw const addr).cast(),
                size_of::<libc::sockaddr_xdp>() as _,
            )
        };
        if ret == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    };
    let zerocopy = bind(libc::XDP_ZEROCOPY).is_ok();
    if !zerocopy {
        bind(libc::XDP_COPY)?;
    }
    let socket = Arc::new(Socket { fd, umem, zerocopy });
    let mut rx = Rx {
        received: Ring::new(raw, &offsets.rx, libc::XDP_PGOFF_RX_RING)?,
        fill: Ring::new(
            raw,
            &offsets.fr,
            libc::XDP_UMEM_PGOFF_FILL_RING as libc::off_t,
        )?,
        socket: socket.clone(),
    };
    let tx = Tx {
        sending: Ring::new(raw, &offsets.tx, libc::XDP_PGOFF_TX_RING)?,
        sent: Ring::new(
            raw,
            &offsets.cr,
            libc::XDP_UMEM_PGOFF_COMPLETION_RING as libc::off_t,
        )?,
        free: (0..u64::from(RING))
            .map(|i| RECEIVING + i * u64::from(FRAME))
            .collect(),
        queued: false,
        mac: interface.mac,
        max: interface.max,
        socket,
    };
    for i in 0..u64::from(RING) {
        rx.fill.push(i * u64::from(FRAME));
    }
    rx.fill.submit();
    Ok((rx, tx))
}

/// One of a socket's rings, which the kernel shares: `T` is what it carries, an
/// address in the frames or the descriptor of one. On our side, we either produce,
/// for the kernel to consume, or consume what it produces.
struct Ring<T> {
    _map: Map,
    producer: *const AtomicU32,
    consumer: *const AtomicU32,
    flags: *const AtomicU32,
    items: *mut T,
    mask: u32,
    /// Ours to move: the producer index if we produce, the consumer index otherwise.
    next: u32,
}

// SAFETY: the pointers lead into the ring's own mapping, which goes with it; each
// ring is used by one thread.
unsafe impl<T> Send for Ring<T> {}

impl<T: Copy> Ring<T> {
    fn new(fd: RawFd, offsets: &libc::xdp_ring_offset, page: libc::off_t) -> io::Result<Self> {
        let len = offsets.desc as usize + RING as usize * size_of::<T>();
        let map = Map::shared(fd, len, page)?;
        // SAFETY: the kernel gave these offsets into the mapping, aligned for their type.
        unsafe {
            Ok(Self {
                producer: map.at(offsets.producer),
                consumer: map.at(offsets.consumer),
                flags: map.at(offsets.flags),
                items: map.at(offsets.desc),
                mask: RING - 1,
                next: 0,
                _map: map,
            })
        }
    }

    /// Producing: adds an item, which the kernel only sees once submitted. The caller
    /// knows there is room.
    fn push(&mut self, item: T) {
        // SAFETY: within the ring, in a slot the kernel consumed already.
        unsafe { self.items.add((self.next & self.mask) as usize).write(item) };
        self.next = self.next.wrapping_add(1);
    }

    fn submit(&self) {
        // SAFETY: an index in our mapping, whose items before it are written.
        unsafe { (*self.producer).store(self.next, Release) };
    }

    /// Producing: how far the kernel consumed.
    fn consumed(&self) -> u32 {
        // SAFETY: an index in our mapping.
        unsafe { (*self.consumer).load(Acquire) }
    }

    /// Consuming: how many items the kernel produced that are left to take.
    fn available(&self) -> u32 {
        // SAFETY: an index in our mapping.
        unsafe { (*self.producer).load(Acquire) }.wrapping_sub(self.next)
    }

    /// Consuming: the `i`th item left, which must be available.
    fn get(&self, i: u32) -> T {
        // SAFETY: within the ring, in a slot the kernel produced already.
        unsafe {
            self.items
                .add((self.next.wrapping_add(i) & self.mask) as usize)
                .read()
        }
    }

    /// Consuming: gives back the slots of the first `n` items left.
    fn release(&mut self, n: u32) {
        self.next = self.next.wrapping_add(n);
        // SAFETY: an index in our mapping.
        unsafe { (*self.consumer).store(self.next, Release) };
    }

    fn needs_wakeup(&self) -> bool {
        // SAFETY: flags in our mapping.
        let flags = unsafe { (*self.flags).load(Relaxed) };
        flags & libc::XDP_RING_NEED_WAKEUP != 0
    }
}

/// The receiving half of a socket: frames received, and those handed back for the
/// kernel to fill.
pub struct Rx {
    socket: Arc<Socket>,
    received: Ring<xdp_desc>,
    fill: Ring<u64>,
}

impl Rx {
    pub fn fd(&self) -> RawFd {
        self.socket.fd.as_raw_fd()
    }

    /// Passes each frame received to `each`, then hands them back.
    pub fn recv(&mut self, mut each: impl FnMut(&[u8])) {
        let n = self.received.available();
        for i in 0..n {
            let desc = self.received.get(i);
            // SAFETY: a receiving frame the kernel filled, ours until handed back.
            let frame = unsafe {
                std::slice::from_raw_parts(self.socket.umem.at::<u8>(desc.addr), desc.len as usize)
            };
            each(frame);
            self.fill.push(desc.addr);
        }
        self.received.release(n);
        self.fill.submit();
        // Drivers without frames to fill may wait to be told there are.
        if self.fill.needs_wakeup() {
            // SAFETY: plain syscall without buffers.
            unsafe {
                libc::recvfrom(
                    self.fd(),
                    ptr::null_mut(),
                    0,
                    libc::MSG_DONTWAIT,
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
        }
    }
}

/// The sending half of a socket: frames to send, and those sent.
pub struct Tx {
    socket: Arc<Socket>,
    sending: Ring<xdp_desc>,
    sent: Ring<u64>,
    /// Sending frames neither queued nor in flight.
    free: Vec<u64>,
    /// Whether frames were queued since the last flush.
    queued: bool,
    /// The interface's.
    pub mac: [u8; 6],
    /// Largest frame the interface sends.
    max: usize,
}

impl Tx {
    /// Queues the frame `build` writes in a free one and returns the length of; or
    /// says it did not, for want of a free frame, or of room in one.
    pub fn send(&mut self, build: impl FnOnce(&mut [u8]) -> Option<usize>) -> bool {
        let Some(addr) = self.free.pop() else {
            return false;
        };
        // SAFETY: a sending frame, which the kernel does not use until queued.
        let frame =
            unsafe { std::slice::from_raw_parts_mut(self.socket.umem.at::<u8>(addr), self.max) };
        let Some(len) = build(frame) else {
            self.free.push(addr);
            return false;
        };
        debug_assert!(len <= self.max);
        self.sending.push(xdp_desc {
            addr,
            len: len as u32,
            options: 0,
        });
        self.queued = true;
        true
    }

    /// Whether queued frames wait for the driver, which had no room for them.
    pub fn waiting(&self) -> bool {
        self.sending.consumed() != self.sending.next
    }

    /// Sends what was queued, and takes back the frames sent since the last time.
    pub fn flush(&mut self) {
        if self.queued {
            self.queued = false;
            self.sending.submit();
        }
        if self.waiting() {
            self.kick();
        }
        let n = self.sent.available();
        for i in 0..n {
            self.free.push(self.sent.get(i));
        }
        self.sent.release(n);
    }

    /// Without its own buffers, the driver needs a system call for every few frames
    /// (32): the kernel copies them for it then.
    fn kick(&self) {
        let mut consumed = self.sending.consumed();
        while consumed != self.sending.next
            && (!self.socket.zerocopy || self.sending.needs_wakeup())
        {
            // SAFETY: plain syscall without buffers.
            unsafe {
                libc::sendto(
                    self.socket.fd.as_raw_fd(),
                    ptr::null(),
                    0,
                    libc::MSG_DONTWAIT,
                    ptr::null(),
                    0,
                )
            };
            let now = self.sending.consumed();
            if now == consumed {
                break;
            }
            consumed = now;
        }
    }
}
