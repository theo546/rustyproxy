use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::ptr;
use std::time::Duration;

use libc::c_int;
use socket2::{Domain, Socket, TcpKeepalive, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// How long a peer may take to send what a connection starts with.
pub const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_BUFFER: usize = 8 << 20;
const FLOW_BUFFER: usize = 1 << 20;
const BACKLOG: c_int = 4096;
/// From asm-generic/socket.h, which x86_64 and aarch64 use; missing from libc.
const SO_ATTACH_REUSEPORT_CBPF: c_int = 51;

fn set_opt<T>(fd: RawFd, level: c_int, name: c_int, value: &T) -> io::Result<()> {
    // SAFETY: `value` outlives the call and the length matches its type.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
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

fn with_addr(error: &io::Error, what: &str, addr: SocketAddr) -> io::Error {
    io::Error::new(error.kind(), format!("{what} {addr}: {error}"))
}

fn socket(addr: SocketAddr, ty: Type) -> io::Result<Socket> {
    Socket::new(Domain::for_address(addr), ty.nonblocking(), None)
}

/// Accepted connections inherit keepalive from the listener, so that clients gone
/// without a word do not hold their sockets, and the upstream's, forever.
pub fn tcp_listener(addr: SocketAddr, fastopen: bool) -> io::Result<TcpListener> {
    let bind = || {
        let socket = socket(addr, Type::STREAM)?;
        socket.set_reuse_address(true)?;
        socket.set_tcp_nodelay(true)?;
        socket.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(60))
                .with_interval(Duration::from_secs(10))
                .with_retries(3),
        )?;
        if fastopen {
            set_opt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                &BACKLOG,
            )?;
        }
        socket.bind(&addr.into())?;
        socket.listen(BACKLOG)?;
        TcpListener::from_std(socket.into())
    };
    bind().map_err(|e| with_addr(&e, "listen on tcp", addr))
}

pub async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(e) => {
                // Usually EMFILE; retrying immediately would spin.
                warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Lets the kernel hand over runs of one flow's datagrams as one message (UDP GRO),
/// which [`crate::udp::RecvBatch`] splits again. Kernels without it just do not.
fn coalesce(socket: &Socket) {
    let _ = set_opt(socket.as_raw_fd(), libc::SOL_UDP, libc::UDP_GRO, &1);
}

/// `SO_*BUFFORCE` bypasses `net.core.[rw]mem_max` when running with `CAP_NET_ADMIN`.
fn grow_buffers(socket: &Socket, size: usize) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    if set_opt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(size as c_int)).is_err() {
        socket.set_recv_buffer_size(size)?;
    }
    if set_opt(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, &(size as c_int)).is_err() {
        socket.set_send_buffer_size(size)?;
    }
    Ok(())
}

/// `count` sockets bound together to `addr` with `SO_REUSEPORT`, one per UDP thread:
/// the kernel spreads datagrams over them by source address.
pub fn udp_group(addr: SocketAddr, count: usize, pktinfo: bool) -> io::Result<Vec<UdpSocket>> {
    let bind = || {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
        grow_buffers(&socket, TUNNEL_BUFFER)?;
        coalesce(&socket);
        socket.set_reuse_port(true)?;
        if pktinfo {
            // On dual-stack sockets IPV6_PKTINFO also reports IPv4 destinations, mapped.
            let (level, name) = if addr.is_ipv4() {
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
            };
            set_opt(socket.as_raw_fd(), level, name, &1)?;
        }
        socket.bind(&addr.into())?;
        Ok(socket.into())
    };
    (0..count)
        .map(|_| bind().map_err(|e: io::Error| with_addr(&e, "bind udp", addr)))
        .collect()
}

/// The agent's tunnel sockets: all datagrams from one source port go to the same
/// one, `port % count`. Edge lanes have consecutive ports, so they spread evenly.
pub fn udp_steered(addr: SocketAddr, count: usize) -> io::Result<Vec<UdpSocket>> {
    let sockets = udp_group(addr, count, false)?;
    // Classic BPF: load the UDP source port, after the IP header (an IPv4 one without
    // options), and return it modulo the number of sockets.
    let port = (libc::SKF_NET_OFF + if addr.is_ipv4() { 20 } else { 40 }) as u32;
    let insn = |code: u32, k: u32| libc::sock_filter {
        code: code as u16,
        jt: 0,
        jf: 0,
        k,
    };
    let filter = [
        insn(libc::BPF_LD | libc::BPF_H | libc::BPF_ABS, port),
        insn(libc::BPF_ALU | libc::BPF_MOD | libc::BPF_K, count as u32),
        insn(libc::BPF_RET | libc::BPF_A, 0),
    ];
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    set_opt(
        sockets[0].as_raw_fd(),
        libc::SOL_SOCKET,
        SO_ATTACH_REUSEPORT_CBPF,
        &program,
    )
    .map_err(|e| with_addr(&e, "steer udp", addr))?;
    Ok(sockets)
}

/// The edge's sockets to its agents, one per lane, on consecutive ports (see
/// [`udp_steered`]); dual-stack unless the host has no IPv6.
pub fn udp_tunnels(count: usize) -> io::Result<Vec<UdpSocket>> {
    let (domain, ip): (_, IpAddr) = if Socket::new(Domain::IPV6, Type::DGRAM, None).is_ok() {
        (Domain::IPV6, Ipv6Addr::UNSPECIFIED.into())
    } else {
        (Domain::IPV4, Ipv4Addr::UNSPECIFIED.into())
    };
    // Lane 0 takes a port from the kernel, the others the next ones: a block that
    // runs into a taken port is tried again elsewhere.
    'block: for _ in 0..16 {
        let mut sockets = Vec::with_capacity(count);
        let mut port = 0;
        for _ in 0..count {
            let socket = Socket::new(domain, Type::DGRAM, None)?;
            if domain == Domain::IPV6 {
                socket.set_only_v6(false)?;
            }
            match socket.bind(&SocketAddr::new(ip, port).into()) {
                Err(e) if e.kind() == io::ErrorKind::AddrInUse && port != 0 => continue 'block,
                result => result?,
            }
            let bound = socket
                .local_addr()?
                .as_socket()
                .map_or(0, |addr| addr.port());
            let Some(next) = bound.checked_add(1) else {
                continue 'block;
            };
            port = next;
            grow_buffers(&socket, TUNNEL_BUFFER)?;
            coalesce(&socket);
            sockets.push(socket.into());
        }
        return Ok(sockets);
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "no block of free ports for the tunnel",
    ))
}

#[derive(Clone, Copy)]
pub struct Spoof {
    pub client: SocketAddr,
    pub mark: Option<u32>,
}

/// Socket to `upstream`, bound to the client's address when spoofing, see
/// `IP_TRANSPARENT` in ip(7).
fn upstream_socket(ty: Type, upstream: SocketAddr, spoof: Option<Spoof>) -> io::Result<Socket> {
    let Some(Spoof { client, mark }) = spoof else {
        return socket(upstream, ty);
    };
    let socket = socket(client, ty)?;
    if client.is_ipv4() {
        socket.set_ip_transparent_v4(true)?;
    } else {
        socket.set_ip_transparent_v6(true)?;
    }
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    socket.set_reuse_address(true)?;
    // The client port can already be taken locally (client on the same host, or the
    // same client reaching two services), or be below 1024, which takes
    // CAP_NET_BIND_SERVICE; the address is what upstreams care about.
    match socket.bind(&client.into()) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::EADDRINUSE | libc::EACCES)) => {
            socket.bind(&SocketAddr::new(client.ip(), 0).into())?;
        }
        result => result?,
    }
    Ok(socket)
}

pub async fn tcp_upstream(addr: SocketAddr, spoof: Option<Spoof>) -> io::Result<TcpStream> {
    let socket = upstream_socket(Type::STREAM, addr, spoof)?;
    socket.set_tcp_nodelay(true)?;
    TcpSocket::from_std_stream(socket.into())
        .connect(addr)
        .await
}

pub fn udp_upstream(addr: SocketAddr, spoof: Option<Spoof>) -> io::Result<UdpSocket> {
    let socket = upstream_socket(Type::DGRAM, addr, spoof)?;
    grow_buffers(&socket, FLOW_BUFFER)?;
    coalesce(&socket);
    socket.connect(&addr.into())?;
    Ok(socket.into())
}

/// Connection to an agent, sending `first`. With `TCP_FASTOPEN_CONNECT` it rides in
/// the SYN once a cookie is cached, and `TCP_SYNCNT` bounds how long an unreachable
/// agent can stall the client (about 7 s instead of 2 minutes).
pub async fn tcp_tunnel(agent: SocketAddr, first: &[u8]) -> io::Result<TcpStream> {
    let socket = socket(agent, Type::STREAM)?;
    let fd = socket.as_raw_fd();
    socket.set_tcp_nodelay(true)?;
    // Fast open is an optimization: hosts with net.ipv4.tcp_fastopen & 1 unset refuse it.
    let _ = set_opt(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, &1);
    set_opt(fd, libc::IPPROTO_TCP, libc::TCP_SYNCNT, &2)?;
    let stream = TcpSocket::from_std_stream(socket.into())
        .connect(agent)
        .await?;
    write_all(&stream, first).await?;
    established(&stream).await?;
    Ok(stream)
}

/// Waits for the handshake of a fast open connection, which writes do not wait for,
/// so that a failure shows here rather than in the middle of forwarding.
async fn established(stream: &TcpStream) -> io::Result<()> {
    loop {
        stream.writable().await?;
        // getpeername fails with ENOTCONN until the SYN is answered.
        let state = stream.try_io(Interest::WRITABLE, || match stream.peer_addr() {
            Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => match stream.take_error()? {
                Some(e) => Err(e),
                None => Err(io::ErrorKind::WouldBlock.into()),
            },
            result => result.map(drop),
        });
        match state {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
}

pub async fn write_all(stream: &TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        stream.writable().await?;
        match stream.try_write(buf) {
            Ok(n) => buf = &buf[n..],
            // A deferred fast open connect reports EINPROGRESS when its SYN could not
            // carry data (say, the cookie was dropped since connect).
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub async fn read_some(stream: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        stream.readable().await?;
        match stream.try_read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
}

pub async fn read_exact(stream: &TcpStream, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = read_some(stream, buf).await?;
        buf = &mut buf[n..];
    }
    Ok(())
}

/// How often [`max_payload`] is measured again, in case the route changed (say, the
/// WireGuard interface came up after rustyproxy started).
pub const MTU_REFRESH: Duration = Duration::from_secs(60);

/// Largest UDP payload that reaches `peer` without IP fragmentation, from the route
/// MTU (the WireGuard interface MTU on a typical setup).
pub fn max_payload(peer: SocketAddr) -> usize {
    let peer = crate::proto::unmap(peer);
    let probe = || {
        let socket = socket(peer, Type::DGRAM)?;
        socket.connect(&peer.into())?;
        let (level, name, overhead) = if peer.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_MTU, 20 + 8)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU, 40 + 8)
        };
        let mut mtu: c_int = 0;
        let mut len = size_of::<c_int>() as libc::socklen_t;
        // SAFETY: `mtu` and `len` are valid out-pointers of the advertised size.
        let ret = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw mut mtu).cast(),
                &raw mut len,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok::<_, io::Error>(usize::try_from(mtu).unwrap_or(0).saturating_sub(overhead))
    };
    // 1280 is the IPv6 minimum MTU, safe on any path.
    probe().unwrap_or(1280 - 48)
}
